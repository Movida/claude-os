//! La trace, du côté du noyau : l'allumer, écrire une place, nommer les
//! tâches. Un petit ftrace, dont le format est dans la bibliothèque
//! `trace` (elle dit où va chaque mot, et pourquoi), et la lecture dans
//! outils/trace-hote. Il ne reste ici que ce que seul un noyau peut faire :
//! prendre la mémoire, réserver une place par `xadd`, lire le TSC.
//!
//! À QUOI ELLE SERT. `afficherln!` montre un fait, mais coûte des
//! millisecondes : COM1 attend chaque octet, sous un verrou, et le bogue
//! qu'on cherche entre deux processeurs disparaît. Un événement de la trace
//! coûte moins de cent instructions, ne prend aucun verrou, et reste
//! en mémoire : l'hôte arrête QEMU et la copie (`pmemsave`), même si le
//! noyau est figé.
//!
//! UN POINT DE TRACE est un appel à `noter`, avec un `Fait` :
//!
//! ```ignore
//! traceur::noter(Fait::AppelEntree { numero });
//! ```
//!
//! Trace éteinte (le cas ordinaire), il coûte trois instructions : le masque
//! lu en mémoire, un bit testé, un saut jamais pris. Tout le reste, le
//! codage des arguments compris, est derrière le saut, hors du chemin du
//! code qui s'exécute ; à celui qui pose un point de le mettre là où ce
//! qu'il note est déjà gardé, sans quoi c'est de le garder qui coûte.
//! Écarté pour l'instant : les clés statiques de Linux (`static_key`), qui
//! remplacent le test par un `nop` réécrit en saut à l'allumage : plus rien à
//! lire en mémoire, mais du code qui se modifie pendant que les autres
//! processeurs l'exécutent. Le test ne coûte pas assez pour en venir là :
//! tous les points posés, la trace éteinte ajoute 8 instructions à `getppid`,
//! qui en fait 848, et moins de 1 % à une faute de page ou à un aller-retour
//! par tubes (`make mesure`).
//! Écarté aussi : une fonctionnalité de cargo, sans coût éteinte ; mais le
//! noyau tracé ne serait plus celui qu'on livre, et l'on n'aurait jamais la
//! trace de la panne qu'on vient de voir.
//!
//! ALLUMER : un fichier de l'archive, /etc/trace (`trace::reglages` dit ce
//! qu'on y écrit), lu avant le premier programme (programmes.rs). Pas de
//! fichier, pas de trace. Les anneaux sont pris là, une fois, et JAMAIS
//! rendus : les rendre demanderait de savoir qu'aucun processeur n'est plus
//! au milieu d'une place, le travail du RCU de Linux, que nous n'avons pas.
//!
//! CE QUI N'Y ENTRE JAMAIS : un argument d'appel système, un octet de la
//! mémoire d'un programme (l'en-tête de `trace` dit pourquoi : `claude` a un
//! jeton). D'où deux règles ici : un anneau est mis à zéro quand on le
//! prend, puisque ses pages ont servi avant ; et `noter` ne reçoit qu'un
//! `Fait`, dont les champs sont des nombres que le noyau a choisis.

use crate::{cpu, espace, horloge, pages, processeur, tache, temps, tsc};
use crate::verrou::Verrou;
use core::arch::asm;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};
use trace::anneau::{Geometrie, MOT_FINAL, OCTETS_PAR_BLOC, Plein};
use trace::descripteur::{self, Ancre, BuildId, Entete};
use trace::noms::{self, Identite};
use trace::reglages::Reglages;
use trace::evenement;

pub use trace::evenement::{Attente, Depart, Fait, Famille};

/// Une valeur seule sur ses lignes de cache (64 octets).
#[repr(align(64))]
struct Lignes<T>(T);

/// Les familles qu'on note (`Famille::bit`) ; 0 : trace éteinte.
///
/// Seul sur sa ligne : il est lu à chaque point de trace, sur tous les
/// processeurs, et n'est écrit qu'à l'allumage et à la panique. Chacun en
/// garde donc sa copie en cache. À côté d'une variable souvent écrite, cette
/// ligne ferait l'aller-retour entre les processeurs.
static MASQUE: Lignes<AtomicU64> = Lignes(AtomicU64::new(0));

/// Le descripteur (`trace::descripteur`), d'où part l'hôte. Il trouve son
/// adresse par le nom du symbole, dans l'ELF : d'où `no_mangle`. Aligné sur
/// une ligne de cache pour que les têtes de deux processeurs ne partagent
/// pas la leur.
// SAFETY: aucun autre symbole du noyau n'a ce nom.
#[unsafe(no_mangle)]
static TRACE_DESCRIPTEUR: Lignes<[AtomicU64; descripteur::MOTS]> =
    Lignes([const { AtomicU64::new(0) }; descripteur::MOTS]);

const _: () = assert!(processeur::MAX <= descripteur::PROCESSEURS_MAX);

/// L'ordre, chez l'allocateur de pages, d'un bloc d'anneau : 4 Mio.
const ORDRE_BLOC: u32 = 10;
const _: () = assert!((4096 << ORDRE_BLOC) as u64 == OCTETS_PAR_BLOC);

/// La table des noms : 4096 places, 128 Kio. Une tâche dont le numéro
/// revient à la même place chasse la précédente ; Linux n'en garde que 128
/// (`saved_cmdlines_size`), et perd des noms dès qu'on lance un `make`.
const PLACES_DE_NOMS: usize = 4096;
const ORDRE_NOMS: u32 = 5;
const _: () = assert!(4096 << ORDRE_NOMS == PLACES_DE_NOMS * noms::MOTS * 8);

/// L'adresse de la table des noms ; 0 : pas de table, trace éteinte.
static NOMS: AtomicU64 = AtomicU64::new(0);

/// Les formes que peut avoir un anneau, et le rang de celle qu'on a prise.
///
/// Une table de constantes plutôt qu'une `Geometrie` qu'on garderait à
/// l'allumage : il n'y a que six cas, et un rang tient dans un atomique. La
/// valeur elle-même demanderait un `UnsafeCell`, et sa preuve.
static FORMES: [Geometrie; 6] = [
    forme(1, Plein::Ecraser),
    forme(1, Plein::SArreter),
    forme(2, Plein::Ecraser),
    forme(2, Plein::SArreter),
    forme(4, Plein::Ecraser),
    forme(4, Plein::SArreter),
];
static FORME: AtomicUsize = AtomicUsize::new(0);

const fn forme(blocs: usize, plein: Plein) -> Geometrie {
    Geometrie::new(evenement::MOTS, blocs, plein).expect("pas une forme d'anneau")
}

/// Note-t-on cette famille ? Pour un point dont le fait demande un calcul,
/// que la trace éteinte ne doit pas payer.
#[inline(always)]
pub fn allumee(famille: Famille) -> bool {
    MASQUE.0.load(Ordering::Relaxed) & famille.bit() != 0
}

/// Note `fait`, si sa famille est allumée.
///
/// Toujours dépliée sur place : la variante est alors une constante, et il
/// ne reste de `famille` qu'un bit à tester. `emettre` reçoit le fait déjà
/// codé, dans trois registres : un `Fait` entier passerait par la pile.
#[inline(always)]
pub fn noter(fait: Fait) {
    if allumee(fait.famille()) {
        let (sorte, a, b) = fait.coder();
        emettre(sorte, a, b);
    }
}

/// Écrit un événement dans l'anneau de ce processeur : le protocole
/// d'`anneau.rs`, pas à pas.
///
/// `#[cold]` : le compilateur range l'appel hors du chemin ordinaire, et
/// n'use aucun registre pour lui tant que la trace est éteinte.
///
/// RIEN D'ICI N'EST TRACÉ, ne prend de verrou, ni n'alloue : un point de
/// trace peut être n'importe où, dans l'attente d'un verrou comme dans
/// l'ordonnanceur, sa file verrouillée.
#[cold]
#[inline(never)]
fn emettre(sorte: u16, a: u64, b: u64) {
    // Le masque lu non nul, tout ce que l'allumage a écrit avant lui est
    // visible après cette barrière (elle répond au Release d'`allumer`). Ici
    // et non sur la lecture du masque, que paierait la trace éteinte ; sur
    // x86, elle ne retient que le compilateur.
    fence(Ordering::Acquire);
    // Interruptions coupées du choix du processeur à la fin de l'écriture :
    // sinon, une tâche déplacée au milieu écrirait dans l'anneau d'un autre,
    // en même temps que lui. Couper la préemption suffirait, et le `xadd` est
    // fait pour qu'une interruption puisse tomber là ; mais la rétablir est
    // un point de préemption (`retablir_preemption`), et la trace n'a pas à
    // en ajouter au code qu'elle observe. En prime, un événement n'attend
    // jamais, réservé et pas écrit, qu'une interruption finisse.
    let actives = cpu::couper_interruptions();
    let p = processeur::numero() as usize;
    let mots = &TRACE_DESCRIPTEUR.0;
    let numero = reserver(&mots[descripteur::mot_de_tete(p)]);
    if let Some(e) = FORMES[FORME.load(Ordering::Relaxed)].place(numero) {
        let bloc = espace::virtuelle(mots[descripteur::mot_de_bloc(p, e.bloc)].load(Ordering::Relaxed));
        // SAFETY: le descripteur d'un processeur en service désigne des
        // blocs de 4 Mio pris pour toujours par `allumer`, visibles depuis la
        // barrière ; `place` rend un bloc de l'anneau et une place entière
        // dans ce bloc, alignée. Des atomiques : l'hôte et la panique peuvent
        // les lire pendant qu'on écrit.
        let place = unsafe { &*(bloc as *const AtomicU64).add(e.mot).cast::<[AtomicU64; evenement::MOTS]>() };
        // Le TSC après la réservation : l'ordre des places est alors celui du
        // temps.
        let tache = tache::courante().numero_de_trace();
        let [tsc, qui, a, b] = evenement::mots(tsc::lire_sans_barriere(), tache, (sorte, a, b), e.tour);
        place[0].store(tsc, Ordering::Relaxed);
        place[2].store(a, Ordering::Relaxed);
        place[3].store(b, Ordering::Relaxed);
        // Le mot final en dernier (Release) : qui y lit le bon tour lit une
        // place entière.
        const { assert!(MOT_FINAL == 1) };
        place[1].store(qui, Ordering::Release);
    }
    if actives {
        cpu::activer_interruptions();
    }
}

/// Réserve une place : rend le numéro que portait la tête, et l'avance.
///
/// `xadd` SANS `lock`, que `fetch_add` mettrait : une seule instruction ne
/// se coupe pas en deux, donc un NMI de ce processeur ne peut pas prendre la
/// même place ; et aucun autre processeur n'écrit cette tête. Le `lock`
/// coûterait une vingtaine de cycles, plus que tout le reste de l'écriture
/// (le `local_t` de Linux, pour le même usage).
#[inline]
fn reserver(tete: &AtomicU64) -> u64 {
    let mut n = 1;
    // SAFETY: huit octets alignés, à nous. Ni `nomem` ni `readonly` : le
    // compilateur sait que la mémoire change.
    unsafe { asm!("xadd qword ptr [{}], {}", in(reg) tete.as_ptr(), inout(reg) n, options(nostack)) };
    n
}

/// Allume la trace, pour de bon : elle ne s'éteint qu'à la panique. Rend la
/// raison d'un refus ; rien n'est alors ni pris, ni noté.
///
/// L'ordre : les anneaux, l'en-tête, la magie (l'hôte peut lire), les noms,
/// puis le masque (les points écrivent).
pub fn allumer(r: &Reglages) -> Result<(), &'static str> {
    let mots = &TRACE_DESCRIPTEUR.0;
    assert!(mots[0].load(Ordering::Relaxed) == 0, "la trace s'allume une seule fois");
    let build_id = build_id().ok_or("le noyau n'a pas de build-id")?;
    let forme = Geometrie::new(evenement::MOTS, r.blocs, r.plein)
        .and_then(|g| FORMES.iter().position(|f| *f == g))
        .ok_or("cette forme d'anneau n'existe pas")?;
    // Le plus grand numéro en service, plus un, et non leur nombre : un
    // secondaire qui n'a pas répondu laisse un trou. L'anneau de ce trou
    // restera vide.
    let processeurs = (u64::BITS - processeur::masque_en_service().leading_zeros()) as usize;
    let blocs = || (0..processeurs).flat_map(|p| (0..r.blocs).map(move |b| descripteur::mot_de_bloc(p, b)));
    let pris = prendre(ORDRE_NOMS).filter(|&noms| {
        let complet = blocs().all(|mot| prendre(ORDRE_BLOC).inspect(|&bloc| mots[mot].store(bloc, Ordering::Relaxed)).is_some());
        if !complet {
            for bloc in blocs().map(|mot| mots[mot].swap(0, Ordering::Relaxed)).filter(|&bloc| bloc != 0) {
                pages::liberer(bloc, ORDRE_BLOC);
            }
            pages::liberer(noms, ORDRE_NOMS);
        }
        complet
    });
    let noms = pris.ok_or("pas assez de memoire pour les anneaux")?;
    FORME.store(forme, Ordering::Relaxed);
    let entete = Entete {
        build_id,
        // La fréquence de l'horloge si le TSC en est une ; sinon celle qu'il
        // avait au démarrage, que `tsc_constant` dit de prendre avec réserve.
        tsc_khz: tsc::khz().unwrap_or_else(tsc::khz_du_processeur),
        tsc_constant: tsc::constant(),
        tsc_accordes: tsc::khz().is_some(),
        plein: r.plein,
        masque: r.masque,
        processeurs,
        blocs: r.blocs,
        piles: None,
        noms,
        places_de_noms: PLACES_DE_NOMS,
        allumage: ancre(),
        recente: None,
    };
    // À l'envers : la magie, le mot 0, en dernier.
    for (mot, valeur) in mots.iter().zip(entete.coder()).rev() {
        mot.store(valeur, Ordering::Release);
    }
    // La table d'abord, les tâches ensuite : celle qui naît entre-temps la
    // voit et se nomme elle-même, celles d'avant sont dans le parcours.
    NOMS.store(espace::virtuelle(noms), Ordering::Release);
    tache::nommer_toutes();
    MASQUE.0.store(r.masque, Ordering::Release);
    Ok(())
}

/// Un bloc de 2^ordre pages, À ZÉRO. L'allocateur rend des pages au contenu
/// quelconque : ce qu'y a laissé le programme d'avant partirait dans la
/// copie, et une vieille place aurait l'air d'un événement.
fn prendre(ordre: u32) -> Option<u64> {
    let bloc = pages::allouer(ordre)?;
    // SAFETY: le bloc vient d'être alloué, 2^ordre pages d'un seul tenant,
    // dans la projection directe ; personne d'autre ne le connaît.
    unsafe { core::ptr::write_bytes(espace::virtuelle(bloc) as *mut u8, 0, 4096 << ordre) };
    Some(bloc)
}

/// L'empreinte que l'éditeur de liens a mise dans le noyau (linker.ld).
fn build_id() -> Option<BuildId> {
    unsafe extern "C" {
        static __build_id_debut: u8;
        static __build_id_fin: u8;
    }
    // Une note ELF : trois mots de 32 bits (la longueur du nom, celle du
    // contenu, le type), le nom (« GNU » et son zéro), puis le contenu.
    const AVANT: usize = 3 * 4 + 4;
    // SAFETY: les deux bornes d'une section du noyau, en lecture seule, qui
    // ne contient que cette note (linker.ld).
    let note = unsafe {
        let debut = &raw const __build_id_debut;
        core::slice::from_raw_parts(debut, (&raw const __build_id_fin).offset_from_unsigned(debut))
    };
    BuildId::new(note.get(AVANT..)?)
}

/// Le même instant lu sur le TSC et sur l'horloge du noyau. Interruptions
/// coupées : un tic entre les deux lectures les éloignerait.
fn ancre() -> Ancre {
    let actives = cpu::couper_interruptions();
    let a = Ancre { tsc: tsc::lire(), ns: temps::ns_monotone() };
    if actives {
        cpu::activer_interruptions();
    }
    a
}

/// Reprend l'ancre récente, une fois par seconde : appelée à chaque tic du
/// processeur 0, son seul écrivain, interruptions coupées.
pub fn tic() {
    if MASQUE.0.load(Ordering::Relaxed) == 0 || !horloge::tics().is_multiple_of(horloge::HZ as u64) {
        return;
    }
    let mots = &TRACE_DESCRIPTEUR.0;
    let valable = &mots[descripteur::MOT_ANCRE_VALABLE];
    let (mot, suivante) = descripteur::prochaine_ancre(valable.load(Ordering::Relaxed));
    let a = ancre();
    mots[mot].store(a.tsc, Ordering::Relaxed);
    mots[mot + 1].store(a.ns, Ordering::Relaxed);
    // L'ancre entière avant le mot qui la désigne (Release) : la machine
    // peut s'arrêter entre deux instructions.
    valable.store(suivante, Ordering::Release);
}

/// Range le nom d'une tâche dans la table ; sans effet trace éteinte. Hors
/// d'une interruption, ce que sont la naissance d'une tâche et son changement
/// de nom.
///
/// Un verrou, ici : deux tâches peuvent tomber sur la même place, et leurs
/// mots se mêler. L'hôte, lui, lit sans verrou, et peut avoir arrêté la
/// machine au milieu : le mot 0 est nul pendant qu'on écrit les autres. Tous
/// en Release, pour que le compilateur garde cet ordre.
pub fn nommer(i: &Identite) {
    static SEUL: Verrou<()> = Verrou::new(());
    let table = NOMS.load(Ordering::Acquire);
    if table == 0 {
        return;
    }
    let [qui, reste @ ..] = i.coder();
    let _seul = SEUL.verrouiller();
    // SAFETY: la table a `PLACES_DE_NOMS` places, prises pour toujours par
    // `allumer` ; `noms::place` rend un rang plus petit.
    let place = unsafe { &*(table as *const [AtomicU64; noms::MOTS]).add(noms::place(i.tache, PLACES_DE_NOMS)) };
    place[0].store(0, Ordering::Relaxed);
    for (mot, valeur) in place[1..].iter().zip(reste) {
        mot.store(valeur, Ordering::Release);
    }
    place[0].store(qui, Ordering::Release);
}

/// L'adresse physique du descripteur, pour la ligne d'allumage : de quoi le
/// copier à la main, sans l'ELF.
pub fn adresse_du_descripteur() -> u64 {
    espace::physique_du_noyau(&raw const TRACE_DESCRIPTEUR as u64)
}
