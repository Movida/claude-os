//! Les copies entre la mémoire du noyau et celle du programme en cours :
//! le seul chemin par lequel le noyau touche à la mémoire d'un programme
//! (copy_from_user et copy_to_user de Linux).
//!
//! Un appel système reçoit des adresses choisies par le programme, qui
//! peuvent désigner n'importe quoi : la mémoire du noyau, une page absente,
//! une page qui disparaîtra (étape 6 : un autre fil du programme fait
//! munmap pendant l'appel). Deux protections :
//!
//!   1. LES BORNES D'ABORD : toute la plage doit être dans les adresses
//!      des programmes (sous ADRESSE_MAX, le TASK_SIZE_MAX de Linux). En
//!      anneau 0, le bit UTILISATEUR des pages ne protège RIEN : sans cette
//!      vérification, un `write(1, adresse_du_noyau, n)` ferait afficher
//!      au noyau sa propre mémoire. C'est access_ok() dans Linux.
//!
//!   2. LA FAUTE PRÉVUE : dans les bornes, une page peut quand même être
//!      absente. Plutôt que de parcourir les tables avant chaque copie
//!      (lent, et faux dès qu'une autre tâche peut les changer pendant la
//!      copie), on copie directement, par le processeur, et on PRÉVOIT la
//!      faute de page : l'adresse de l'instruction de copie est rangée
//!      dans la TABLE D'EXCEPTIONS (la section __ex_table), avec une
//!      adresse de reprise. Le gestionnaire de faute de page, quand une
//!      faute du noyau tombe sur une instruction de la table, SERT la
//!      faute si une zone du programme la permet (la pagination à la
//!      demande : une page jamais touchée, la copie à l'écriture de la page
//!      de zéros), et la copie reprend où elle en était ; sinon, il reprend
//!      l'exécution à l'adresse de reprise au lieu de paniquer
//!      (faute_de_page.rs) : la copie s'arrête là, et l'appel rend EFAULT.
//!      C'est le mécanisme de Linux (arch/x86/mm/extable.c).
//!
//! Une seule routine de copie, `rep movsb`, pour les deux sens (et, à
//! côté, `lock cmpxchg` pour les futex : `cmpxchg_u32`) : elle copie RCX
//! octets de [RSI] vers [RDI] ; interrompue par une faute, elle laisse
//! dans RCX le nombre d'octets NON copiés. Sur les processeurs récents
//! (FSRM, depuis 2019), c'est aussi la copie la plus rapide ; Linux la
//! choisit alors. Sur les anciens, une boucle déroulée irait plus vite
//! pour les grosses copies : on verra si ça compte.
//!
//! SMAP (Supervisor Mode Access Prevention, Intel 2014, AMD 2017) : quand
//! le processeur l'a, le noyau ne peut plus toucher une page UTILISATEUR,
//! sauf si le drapeau AC de RFLAGS vaut 1. Une erreur du noyau qui
//! suivrait un pointeur fourni par un programme sans passer par ici fait
//! alors une faute, au lieu de lire ou d'écrire ce que le programme a
//! préparé. La copie ouvre la porte (`stac`, AC = 1) juste avant
//! `rep movsb` et la referme (`clac`) juste après. Sans SMAP, `stac` et
//! `clac` sont des instructions invalides : on les saute, d'après un octet
//! lu à chaque fois (SMAP_ACTIF). Linux, lui, réécrit son propre code au
//! démarrage (les « alternatives ») pour ne garder que les instructions
//! utiles : plus rapide, mais un mécanisme entier pour quelques cycles.
//!
//! Jamais sous un verrou : une copie peut fauter, et servir la faute prend
//! la mémoire du processus, un verrou qui dort (et, plus tard, attendra le
//! disque) ; ni la mémoire tenue, qu'elle redemanderait (`peut_fauter`). On copie
//! dans un tampon du noyau, puis on s'en sert. Une exception : la lecture
//! d'un futex sous le verrou de son seau (futex.rs), faite sans servir de
//! faute (`tache::sans_faute_servie`) ; une page absente la fait échouer,
//! et elle recommence après l'avoir fait venir, verrou rendu.

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::espace_utilisateur::ADRESSE_MAX;
use crate::faillible::VecFaillible;

/// SMAP est-il en service ? Lu par l'assembleur (un octet : AtomicBool a
/// la taille et la représentation d'un u8), dans la copie et en tête de
/// chaque talon d'interruption.
#[unsafe(no_mangle)]
pub static SMAP_ACTIF: AtomicBool = AtomicBool::new(false);

/// L'adresse est hors du programme, ou une page est absente (EFAULT).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Faute;

global_asm!(
    r#"
    .section .text
    /* copie_brute(destination (rdi), source (rsi), n (rdx)) : rend le
       nombre d'octets NON copiés (0 : tout est copié). */
    .global copie_brute
copie_brute:
    .cfi_startproc
    mov rcx, rdx
    cmp byte ptr [rip + SMAP_ACTIF], 0
    je 1f
    stac
1:  cld
2:  rep movsb
3:  cmp byte ptr [rip + SMAP_ACTIF], 0
    je 4f
    clac
4:  mov rax, rcx
    ret
    .cfi_endproc

    /* L'entrée de la table d'exceptions : une faute sur `rep movsb` (2)
       reprend à 3, avec dans RCX ce qui restait à copier. */
    .pushsection __ex_table, "a"
    .balign 8
    .quad 2b, 3b
    .popsection

    /* cmpxchg_brut(adresse (rdi), attendu (esi), nouveau (edx)) : un
       `lock cmpxchg` de 32 bits sur la mémoire du programme. Rend dans
       rax la valeur trouvée (le cmpxchg a réussi si c'est `attendu`), ou
       2^32 si l'accès a fait faute (l'entrée de la table d'exceptions :
       11 reprend à 13). */
    .global cmpxchg_brut
cmpxchg_brut:
    .cfi_startproc
    mov eax, esi
    cmp byte ptr [rip + SMAP_ACTIF], 0
    je 10f
    stac
10:
11: lock cmpxchg dword ptr [rdi], edx
12: cmp byte ptr [rip + SMAP_ACTIF], 0
    je 14f
    clac
14: ret
13: mov rax, 1 << 32
    jmp 12b
    .cfi_endproc
    .pushsection __ex_table, "a"
    .balign 8
    .quad 11b, 13b
    .popsection

    /* lire_octet_direct(adresse (rdi)) : lit un octet SANS ouvrir SMAP ;
       rend l'octet, ou -1 si la lecture a fait faute. Ne sert qu'à
       vérifier, au démarrage, que SMAP protège vraiment. */
    .global lire_octet_direct
lire_octet_direct:
    .cfi_startproc
    xor eax, eax
5:  mov al, [rdi]
    ret
6:  mov rax, -1
    ret
    .cfi_endproc
    .pushsection __ex_table, "a"
    .balign 8
    .quad 5b, 6b
    .popsection
    "#
);

unsafe extern "C" {
    fn copie_brute(destination: *mut u8, source: *const u8, n: usize) -> usize;
    fn lire_octet_direct(adresse: u64) -> i64;
    fn cmpxchg_brut(adresse: u64, attendu: u32, nouveau: u32) -> u64;
    // Les bornes de la table d'exceptions (linker.ld).
    static __debut_ex_table: [u64; 0];
    static __fin_ex_table: [u64; 0];
}

/// Une copie va peut-être fauter, et servir la faute peut dormir (la
/// mémoire du processus est un verrou qui dort, depuis 6i) : jamais sous un
/// verrou court, ni interruptions coupées (la faute d'une telle copie
/// arrête le noyau : faute_de_page.rs), ni sous la mémoire du processus que
/// la tâche tient déjà (elle s'attendrait elle-même). Vérifié à CHAQUE copie, et pas seulement
/// quand la page manque, comme le `__might_fault` de Linux : une copie mal
/// placée se voit au premier passage, pas le jour rare où sa page est
/// absente. Sauf pour une tâche qui ne fait pas servir ses fautes
/// (`tache::sans_faute_servie`, la lecture d'un futex sous le verrou de son
/// seau : sa faute rend EFAULT, rien ne dort), ou qui n'a pas de processus
/// (le test du démarrage, une tâche du noyau).
#[track_caller]
fn peut_fauter() {
    if !crate::tache::en_service() {
        return;
    }
    let t = crate::tache::courante();
    if !t.faute_servie() || t.processus().is_none() {
        return;
    }
    let tenus = crate::verrou::tenus();
    assert!(tenus == 0, "copie depuis ou vers un programme sous {} verrou(s) court(s)", tenus);
    assert!(crate::cpu::interruptions_actives(), "copie depuis ou vers un programme interruptions coupees");
    assert!(!t.tient_sa_memoire(), "copie depuis ou vers un programme sous le verrou de sa memoire");
}

/// Compare l'entier de 32 bits à `adresse` du programme à `attendu`, et
/// le remplace par `nouveau` s'il lui est égal, en une instruction
/// indivisible (`lock cmpxchg`, le `futex_atomic_cmpxchg_inatomic` de
/// Linux) : rend la valeur trouvée. Une adresse hors du programme, non
/// alignée sur 4, ou une page absente qu'on ne sert pas : Faute.
#[track_caller]
pub fn cmpxchg_u32(adresse: u64, attendu: u32, nouveau: u32) -> Result<u32, Faute> {
    peut_fauter();
    if adresse % 4 != 0 || !dans_les_bornes(adresse, 4) {
        return Err(Faute);
    }
    // SAFETY: l'adresse est dans la moitié basse, alignée ; une faute est
    // reprise par la table d'exceptions (la page est servie, ou la copie
    // échoue, comme pour copie_brute).
    let r = unsafe { cmpxchg_brut(adresse, attendu, nouveau) };
    if r >> 32 != 0 { Err(Faute) } else { Ok(r as u32) }
}

/// La plage [adresse, adresse + n[ est-elle dans les adresses des
/// programmes ? (access_ok de Linux.) Même vide : une adresse du noyau
/// reste refusée, comme Linux (read(fd, adresse_du_noyau, 0) : EFAULT).
pub fn dans_les_bornes(adresse: u64, n: u64) -> bool {
    adresse.checked_add(n).is_some_and(|fin| fin <= ADRESSE_MAX)
}

/// Copie `destination.len()` octets depuis l'adresse `source` du programme
/// en cours. En cas de faute, une partie a pu être copiée : le contenu de
/// `destination` n'a alors pas de sens.
#[track_caller]
pub fn copier_depuis_utilisateur(destination: &mut [u8], source: u64) -> Result<(), Faute> {
    peut_fauter();
    if !dans_les_bornes(source, destination.len() as u64) {
        return Err(Faute);
    }
    // SAFETY: `destination` est à nous ; la source est dans les adresses
    // des programmes (vérifié), lue par `rep movsb` sous la protection de
    // la table d'exceptions : une page absente fait reprendre la copie à
    // son adresse de reprise, jamais une lecture hors des bornes.
    let reste = unsafe { copie_brute(destination.as_mut_ptr(), source as *const u8, destination.len()) };
    if reste == 0 { Ok(()) } else { Err(Faute) }
}

/// Copie `source` à l'adresse `destination` du programme en cours.
#[track_caller]
pub fn copier_vers_utilisateur(destination: u64, source: &[u8]) -> Result<(), Faute> {
    peut_fauter();
    if !dans_les_bornes(destination, source.len() as u64) {
        return Err(Faute);
    }
    // SAFETY: comme copier_depuis_utilisateur, dans l'autre sens. Les
    // pages du programme en lecture seule font faute (CR0.WP : le noyau
    // respecte les droits des pages).
    let reste = unsafe { copie_brute(destination as *mut u8, source.as_ptr(), source.len()) };
    if reste == 0 { Ok(()) } else { Err(Faute) }
}

/// Comme `copier_depuis_utilisateur`, mais ce qui a été copié avant une
/// faute compte : rend le nombre d'octets copiés (tous, sans faute ; 0 hors
/// des bornes). Pour read et write, qui rendent ce qu'ils ont transféré
/// (pour POSIX, un transfert partiel n'est pas une erreur : un programme
/// qui écrit 300 octets dont les 100 premiers sont valides apprend que 100
/// sont écrits, et ils le sont). `rep movsb` laisse dans RCX ce qui reste :
/// la copie s'est arrêtée exactement à la première page absente.
#[track_caller]
pub fn copier_depuis_utilisateur_partiel(destination: &mut [u8], source: u64) -> usize {
    peut_fauter();
    if !dans_les_bornes(source, destination.len() as u64) {
        return 0;
    }
    // SAFETY: comme copier_depuis_utilisateur.
    let reste = unsafe { copie_brute(destination.as_mut_ptr(), source as *const u8, destination.len()) };
    destination.len() - reste
}

/// Copie `source` à l'adresse `destination` du programme, comme
/// `copier_depuis_utilisateur_partiel` : rend le nombre d'octets copiés.
#[track_caller]
pub fn copier_vers_utilisateur_partiel(destination: u64, source: &[u8]) -> usize {
    peut_fauter();
    if !dans_les_bornes(destination, source.len() as u64) {
        return 0;
    }
    // SAFETY: comme copier_vers_utilisateur.
    let reste = unsafe { copie_brute(destination as *mut u8, source.as_ptr(), source.len()) };
    source.len() - reste
}

/// Comme `copier_vers_utilisateur_partiel`, depuis `n` octets du noyau à
/// `source`, désignés par un pointeur brut plutôt qu'une tranche : une page
/// de fichier qu'une autre tâche peut écrire pendant la copie (vfs.rs).
///
/// # Safety
/// [source, source + n[ est de la mémoire du noyau, lisible, qui reste
/// allouée pendant la copie.
#[track_caller]
pub unsafe fn copier_vers_utilisateur_brut(destination: u64, source: *const u8, n: usize) -> usize {
    peut_fauter();
    if !dans_les_bornes(destination, n as u64) {
        return 0;
    }
    // SAFETY: la source, d'après l'appelant ; la destination, comme
    // copier_vers_utilisateur.
    let reste = unsafe { copie_brute(destination as *mut u8, source, n) };
    n - reste
}

/// Comme `copier_depuis_utilisateur_partiel`, vers `n` octets du noyau à
/// `destination`, désignés par un pointeur brut (vfs.rs).
///
/// # Safety
/// [destination, destination + n[ est de la mémoire du noyau, inscriptible,
/// qui reste allouée pendant la copie, et qu'aucune référence Rust ne
/// désigne.
#[track_caller]
pub unsafe fn copier_depuis_utilisateur_brut(destination: *mut u8, source: u64, n: usize) -> usize {
    peut_fauter();
    if !dans_les_bornes(source, n as u64) {
        return 0;
    }
    // SAFETY: la destination, d'après l'appelant ; la source, comme
    // copier_depuis_utilisateur.
    let reste = unsafe { copie_brute(destination, source as *const u8, n) };
    n - reste
}

/// Copie `n` octets d'une zone du noyau à une autre par la même routine
/// (`rep movsb`), qui ne suppose rien de ce que d'autres tâches font de la
/// source pendant la copie : une page de fichier, qu'un autre fil peut
/// écrire en même temps (sendfile, copy_file_range, 6i ; vfs.rs). Une copie
/// Rust (`copy_nonoverlapping`) le supposerait. Ni l'une ni l'autre des
/// zones n'est au programme : aucune faute n'est prévue, ni servie.
///
/// # Safety
/// [source, source + n[ est de la mémoire du noyau lisible, [destination,
/// destination + n[ du noyau inscriptible, toutes deux allouées pendant la
/// copie. Aucune n'est désignée par une référence Rust, sinon l'emprunt
/// d'où vient son pointeur (exclusif pour la destination, partagé pour la
/// source : un tampon du noyau à l'appelant) ; et celle que d'autres tâches
/// peuvent écrire pendant la copie, la page d'un fichier, par aucune.
pub unsafe fn copier_dans_le_noyau(destination: *mut u8, source: *const u8, n: usize) {
    // SAFETY: d'après l'appelant ; deux zones du noyau présentes : aucune
    // faute, la copie va jusqu'au bout.
    let reste = unsafe { copie_brute(destination, source, n) };
    debug_assert!(reste == 0, "copie dans le noyau interrompue");
}

/// L'adresse de reprise prévue pour une faute du noyau à l'adresse `rip`,
/// s'il y en a une (search_exception_tables de Linux). La table est petite
/// (une entrée par instruction qui touche la mémoire des programmes, plus les
/// deux de la lecture et de l'écriture d'un MSR qui peut manquer, cpu.rs) : on
/// la parcourt ; Linux, qui en a des milliers, la trie et cherche par
/// dichotomie.
pub fn reprise(rip: u64) -> Option<u64> {
    // SAFETY: la table est rangée par l'éditeur de liens entre ces deux
    // symboles (linker.ld), en paires d'adresses de 8 octets, en lecture
    // seule.
    let table = unsafe {
        let debut = &raw const __debut_ex_table as *const u64;
        let fin = &raw const __fin_ex_table as *const u64;
        core::slice::from_raw_parts(debut, fin.offset_from(debut) as usize)
    };
    table.chunks_exact(2).find(|e| e[0] == rip).map(|e| e[1])
}

/// Les protections que le processeur offre au noyau contre les programmes,
/// pour l'affichage.
pub struct Protections {
    pub smep: bool,
    pub smap: bool,
    pub umip: bool,
}

/// Met en service SMEP, SMAP et UMIP, si le processeur les a :
///   - SMEP (Supervisor Mode Execution Prevention, CR4 bit 20) : le noyau
///     ne peut pas exécuter une page UTILISATEUR. Une erreur du noyau qui
///     sauterait à une adresse choisie par un programme fait une faute au
///     lieu d'exécuter son code avec les droits du noyau ;
///   - SMAP (CR4 bit 21) : voir plus haut ;
///   - UMIP (User Mode Instruction Prevention, CR4 bit 11) : `sgdt`, `sidt`,
///     `sldt`, `smsw` et `str` deviennent interdits aux programmes. Ils
///     donneraient l'adresse des tables du noyau, une aide pour une
///     attaque. (Linux les imite pour les vieux programmes qui s'en
///     servent ; nous les refusons simplement.)
/// Tous trois sont décrits par CPUID, feuille 7 : SMEP bit 7 et SMAP bit 20
/// d'EBX, UMIP bit 2 d'ECX.
pub fn activer_protections() -> Protections {
    use core::arch::x86_64::__cpuid;
    let a_la_feuille_7 = __cpuid(0).eax >= 7;
    let feuille = if a_la_feuille_7 { __cpuid(7) } else { __cpuid(0) };
    let p = Protections {
        smep: a_la_feuille_7 && feuille.ebx & 1 << 7 != 0,
        smap: a_la_feuille_7 && feuille.ebx & 1 << 20 != 0,
        umip: a_la_feuille_7 && feuille.ecx & 1 << 2 != 0,
    };
    let bits = (p.smep as u64) << 20 | (p.smap as u64) << 21 | (p.umip as u64) << 11;
    // SMAP_ACTIF avant CR4 : dès que SMAP est en service, les talons
    // doivent faire `clac`.
    SMAP_ACTIF.store(p.smap, Ordering::Relaxed);
    // SAFETY: on n'active que ce que CPUID annonce ; le noyau ne touche la
    // mémoire des programmes que par les copies de ce module, et n'exécute
    // jamais leurs pages.
    unsafe {
        asm!("mov {t}, cr4", "or {t}, {bits}", "mov cr4, {t}", t = out(reg) _, bits = in(reg) bits,
             options(nostack));
    }
    p
}

/// SMAP protège-t-il vraiment ? Une lecture directe, sans `stac`, d'une
/// page du programme projetée à `adresse` doit faire faute. (Sans SMAP,
/// elle réussit : rien à vérifier.)
pub fn smap_verifie(adresse: u64) -> bool {
    // SAFETY: la lecture est protégée par la table d'exceptions ;
    // `adresse` est une page projetée de l'espace actif.
    unsafe { lire_octet_direct(adresse) == -1 }
}

/// Copie la chaîne terminée par un octet nul à l'adresse `source` du
/// programme (un chemin, le plus souvent), dans un bloc du tas : au plus
/// `max` octets, zéro compris (PATH_MAX pour un chemin). Rend ses octets,
/// sans le zéro. La copie avance page par page et s'arrête au zéro : elle
/// ne touche jamais une page au-delà, qui pourrait ne pas exister (le
/// `strncpy_from_user` de Linux).
#[track_caller]
pub fn chaine_depuis_utilisateur(source: u64, max: usize) -> Result<alloc::vec::Vec<u8>, ErreurChaine> {
    peut_fauter();
    let mut chaine = alloc::vec::Vec::new();
    chaine.try_reserve_exact(max).map_err(|_| ErreurChaine::PlusDeMemoire)?;
    let mut adresse = source;
    while chaine.len() < max {
        // Jusqu'à la fin de la page, ou de la place.
        let n = ((4096 - adresse % 4096) as usize).min(max - chaine.len());
        let debut = chaine.len();
        chaine.redimensionner(debut + n, 0).map_err(|_| ErreurChaine::PlusDeMemoire)?;
        copier_depuis_utilisateur(&mut chaine[debut..], adresse).map_err(|_| ErreurChaine::Faute)?;
        if let Some(zero) = chaine[debut..].iter().position(|&o| o == 0) {
            chaine.truncate(debut + zero);
            return Ok(chaine);
        }
        adresse += n as u64;
    }
    Err(ErreurChaine::TropLongue)
}

/// Pourquoi une chaîne n'a pas pu être copiée.
pub enum ErreurChaine {
    /// Une adresse invalide (EFAULT).
    Faute,
    /// Pas de zéro dans les `max` premiers octets (ENAMETOOLONG).
    TropLongue,
    /// Pas de mémoire pour la copie (ENOMEM).
    PlusDeMemoire,
}
