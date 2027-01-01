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

use crate::{cpu, echantillonneur, espace, horloge, pages, processeur, tache, temps, tsc};
use crate::verrou::Verrou;
use crate::console::urgence;
use core::arch::asm;
use core::fmt;
use core::ops::Range;
use core::panic::Location;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};
use trace::anneau::{Geometrie, MOT_FINAL, OCTETS_PAR_BLOC, Place, Plein};
use trace::descripteur::{self, Ancre, BuildId, Entete, Piles};
use trace::evenement::{Dit, Evenement, Noms};
use trace::noms::{self, Genre, Identite};
use trace::pile::{self, Pile};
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

/// Les formes que peut avoir un anneau, d'événements ou de piles, et le rang
/// de celle qu'on a prise : le même pour les deux, qui ont autant de blocs.
///
/// Une table de constantes plutôt qu'une `Geometrie` qu'on garderait à
/// l'allumage : il n'y a que six cas, et un rang tient dans un atomique. La
/// valeur elle-même demanderait un `UnsafeCell`, et sa preuve.
static FORMES: [Geometrie; 6] = formes(evenement::MOTS);
static FORMES_DES_PILES: [Geometrie; 6] = formes(pile::MOTS);
static FORME: AtomicUsize = AtomicUsize::new(0);

const fn formes(mots: usize) -> [Geometrie; 6] {
    const fn forme(mots: usize, blocs: usize, plein: Plein) -> Geometrie {
        Geometrie::new(mots, blocs, plein).expect("pas une forme d'anneau")
    }
    [
        forme(mots, 1, Plein::Ecraser),
        forme(mots, 1, Plein::SArreter),
        forme(mots, 2, Plein::Ecraser),
        forme(mots, 2, Plein::SArreter),
        forme(mots, 4, Plein::Ecraser),
        forme(mots, 4, Plein::SArreter),
    ]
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
        let place: &[_; evenement::MOTS] = place(descripteur::mot_de_bloc(p, e.bloc), e.mot);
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

/// Écrit la pile que vient de prendre un NMI (echantillonneur.rs), par le
/// même protocole, dans l'anneau des piles de ce processeur : lui seul y
/// écrit, et il n'est coupé par personne. Rien une fois la trace éteinte.
pub fn noter_pile(pile: &Pile) {
    if MASQUE.0.load(Ordering::Acquire) == 0 {
        return;
    }
    let p = processeur::numero() as usize;
    let numero = reserver(&TRACE_DESCRIPTEUR.0[descripteur::mot_de_tete_des_piles(p)]);
    if let Some(e) = FORMES_DES_PILES[FORME.load(Ordering::Relaxed)].place(numero) {
        let place: &[_; pile::MOTS] = place(descripteur::mot_de_bloc_des_piles(p, e.bloc), e.mot);
        let mots = pile.coder(e.tour);
        for (i, mot) in mots.iter().enumerate().filter(|&(i, _)| i != MOT_FINAL) {
            place[i].store(*mot, Ordering::Relaxed);
        }
        place[MOT_FINAL].store(mots[MOT_FINAL], Ordering::Release);
    }
}

/// La place de `N` mots qui commence au mot `mot` d'un bloc : celui dont
/// l'adresse est au mot `bloc` du descripteur. Seulement d'après
/// `Geometrie::place`, et pour un numéro que la tête de l'anneau a déjà
/// donné : il n'y en a pas sans anneau.
#[inline]
fn place<const N: usize>(bloc: usize, mot: usize) -> &'static [AtomicU64; N] {
    let bloc = espace::virtuelle(TRACE_DESCRIPTEUR.0[bloc].load(Ordering::Relaxed));
    // SAFETY: le descripteur d'un processeur en service désigne des blocs de
    // 4 Mio pris pour toujours par `allumer`, et la tête n'avance qu'une fois
    // le masque levé, après eux ; `Geometrie::place` rend un bloc de l'anneau
    // et une place entière dans ce bloc, alignée. Des atomiques : l'hôte et la
    // panique peuvent les lire pendant qu'on écrit.
    unsafe { &*(bloc as *const AtomicU64).add(mot).cast() }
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
/// le masque (les points écrivent), puis l'échantillonneur.
pub fn allumer(r: &Reglages) -> Result<(), &'static str> {
    let mots = &TRACE_DESCRIPTEUR.0;
    assert!(mots[0].load(Ordering::Relaxed) == 0, "la trace s'allume une seule fois");
    let build_id = build_id().ok_or("le noyau n'a pas de build-id")?;
    let forme = Geometrie::new(evenement::MOTS, r.blocs, r.plein)
        .and_then(|g| FORMES.iter().position(|f| *f == g))
        .ok_or("cette forme d'anneau n'existe pas")?;
    let echantillonneur = r.piles.map(echantillonneur::preparer).transpose()?;
    // Le plus grand numéro en service, plus un, et non leur nombre : un
    // secondaire qui n'a pas répondu laisse un trou. L'anneau de ce trou
    // restera vide.
    let processeurs = (u64::BITS - processeur::masque_en_service().leading_zeros()) as usize;
    // Les mots du descripteur qui attendent l'adresse d'un bloc.
    let anneaux: &[fn(usize, usize) -> usize] = match r.piles {
        None => &[descripteur::mot_de_bloc],
        Some(_) => &[descripteur::mot_de_bloc, descripteur::mot_de_bloc_des_piles],
    };
    let blocs = || {
        (0..processeurs).flat_map(|p| anneaux.iter().flat_map(move |mot| (0..r.blocs).map(move |b| mot(p, b))))
    };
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
        piles: r.piles.map(|hz| Piles { blocs: r.blocs, hz }),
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
    if let Some(e) = echantillonneur {
        e.allumer();
    }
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
pub fn build_id() -> Option<BuildId> {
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
    let place = place_du_nom(table, i.tache);
    place[0].store(0, Ordering::Relaxed);
    for (mot, valeur) in place[1..].iter().zip(reste) {
        mot.store(valeur, Ordering::Release);
    }
    place[0].store(qui, Ordering::Release);
}

/// La place de la tâche `tache` dans la table des noms, à l'adresse `table`
/// (`NOMS`, non nulle).
fn place_du_nom(table: u64, tache: u32) -> &'static [AtomicU64; noms::MOTS] {
    // SAFETY: la table a `PLACES_DE_NOMS` places, prises pour toujours par
    // `allumer` ; `noms::place` rend un rang plus petit.
    unsafe { &*(table as *const [AtomicU64; noms::MOTS]).add(noms::place(tache, PLACES_DE_NOMS)) }
}

/// L'adresse physique du descripteur, pour la ligne d'allumage : de quoi le
/// copier à la main, sans l'ELF.
pub fn adresse_du_descripteur() -> u64 {
    espace::physique_du_noyau(&raw const TRACE_DESCRIPTEUR as u64)
}

/// Ce que la panique montre de chaque processeur.
const DERNIERS: u64 = 32;

/// Le TSC à l'extinction ; 0 : rien à montrer (trace éteinte, ou déjà dite).
static EXTINCTION: AtomicU64 = AtomicU64::new(0);

/// Éteint la trace, au tout début d'une panique (console.rs) : les anneaux
/// gardent ce qui l'a précédée, et pas l'arrêt des autres processeurs ni
/// l'affichage du message, qui en écriraient bien plus que trente-deux.
pub fn eteindre() {
    echantillonneur::eteindre();
    if MASQUE.0.swap(0, Ordering::Relaxed) != 0 {
        EXTINCTION.store(tsc::lire_sans_barriere().max(1), Ordering::Relaxed);
    }
}

/// Montre les derniers événements de chaque processeur, une seule fois :
/// après le message d'une panique, les autres processeurs arrêtés.
///
/// MÊLÉS PAR LE TEMPS, comme le `ftrace_dump` de Linux, et non un
/// processeur après l'autre : ce qu'on cherche entre deux processeurs est
/// un ordre. `DERNIERS` de chacun, et pas les derniers de tous : un
/// processeur bavard chasserait celui qui s'est tu, et c'est souvent lui
/// qu'on cherche.
///
/// Sur COM1 seul : l'écran n'a que vingt-cinq lignes, et le message de la
/// panique, plus utile, en sortirait.
///
/// SANS VERROU NI MÉMOIRE : celui qui panique tient peut-être n'importe
/// lequel, et le tas peut être la cause. Les anneaux s'en passent : une
/// place dit elle-même si elle est entière (`Place`). Si cette lecture
/// plantait à son tour, le message de la panique serait déjà parti, et on ne
/// la recommencerait pas.
pub fn dire_la_fin() {
    let fin = EXTINCTION.swap(0, Ordering::Relaxed);
    if fin == 0 {
        return;
    }
    let forme = &FORMES[FORME.load(Ordering::Relaxed)];
    let khz = tsc::khz().unwrap_or_else(tsc::khz_du_processeur).max(1);
    // Ce qui reste à montrer de chaque processeur : des numéros de places. Un
    // processeur absent n'a jamais avancé sa tête : rien.
    let mut arretes = 0;
    let mut restes: [Range<u64>; descripteur::PROCESSEURS_MAX] = core::array::from_fn(|p| {
        let tete = TRACE_DESCRIPTEUR.0[descripteur::mot_de_tete(p)].load(Ordering::Acquire);
        arretes += (forme.plein() == Plein::SArreter && forme.perdus(tete) > 0) as u32;
        let r = forme.presents(tete);
        r.end.saturating_sub(DERNIERS).max(r.start)..r.end
    });
    urgence(format_args!("[trace] Les {DERNIERS} derniers evenements de chaque processeur (ns, la panique a 0 ; processeur ; tache : quoi) :\n"));
    let (mut dits, mut illisibles) = (0, 0);
    loop {
        // Le plus ancien parmi le premier de chacun. Une place réservée et
        // pas écrite (un NMI a arrêté son processeur au milieu) se passe.
        let mut premier: Option<(usize, Evenement)> = None;
        for (p, reste) in restes.iter_mut().enumerate() {
            while let Some(numero) = reste.clone().next() {
                if let Some(e) = relire(forme, p, numero) {
                    if premier.is_none_or(|(_, avant)| e.tsc < avant.tsc) {
                        premier = Some((p, e));
                    }
                    break;
                }
                reste.start += 1;
                illisibles += 1;
            }
        }
        let Some((p, e)) = premier else { break };
        restes[p].start += 1;
        dits += 1;
        // Signé : un autre processeur a pu écrire un instant après nous.
        let ns = (e.tsc.wrapping_sub(fin) as i64) as i128 * 1_000_000 / khz as i128;
        urgence(format_args!("[trace] {ns:>13} {p:>3}  {} : {}\n", Qui(e.tache), Dit(&e.fait, &NomsDuNoyau)));
    }
    // Avec `plein s-arreter`, ces derniers événements peuvent dater de bien
    // avant la panique : à dire.
    if arretes > 0 {
        urgence(format_args!("[trace] Attention : {arretes} anneaux, pleins, ne notaient plus rien.\n"));
    }
    // La dernière ligne compte : une trace coupée en route se voit.
    urgence(format_args!("[trace] Fin : {dits} evenements, {illisibles} places illisibles.\n"));
}

/// L'événement `numero` du processeur `p` ; `None` : pas entier.
fn relire(forme: &Geometrie, p: usize, numero: u64) -> Option<Evenement> {
    let e = forme.place(numero)?;
    let place: &[_; evenement::MOTS] = place(descripteur::mot_de_bloc(p, e.bloc), e.mot);
    // Le mot final d'abord (Acquire) : s'il est du bon tour, les trois autres
    // sont écrits.
    let qui = place[MOT_FINAL].load(Ordering::Acquire);
    let [tsc, _, a, b] = core::array::from_fn(|i| place[i].load(Ordering::Relaxed));
    match Evenement::lire([tsc, qui, a, b], e.tour) {
        Place::Ecrite(e) => Some(e),
        Place::Inachevee | Place::Illisible => None,
    }
}

/// Une tâche, nommée comme par l'hôte (`nom_de_tache`, outils/trace-hote) :
/// `claude/312` pour un programme, `reseau#7` pour une tâche du noyau, `#7`
/// si son nom n'est plus dans la table. Lue sans verrou : au pire, un nom à
/// moitié changé. Échappé : un programme choisit le sien, et une séquence
/// d'échappement agirait sur le terminal de qui lit COM1.
struct Qui(u32);

impl fmt::Display for Qui {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tache = self.0;
        let table = NOMS.load(Ordering::Acquire);
        let lue = (table != 0).then(|| place_du_nom(table, tache).each_ref().map(|m| m.load(Ordering::Acquire)));
        match lue.and_then(Identite::lire).filter(|i| i.tache == tache) {
            Some(i) if i.genre == Genre::Programme => write!(f, "{}/{}", i.octets_du_nom().escape_ascii(), i.tid),
            Some(i) => write!(f, "{}#{tache}", i.octets_du_nom().escape_ascii()),
            None => write!(f, "#{tache}"),
        }
    }
}

/// Les noms que le noyau connaît : ceux des tâches, et le fichier et la
/// ligne d'une prise de verrou, qu'on ne retrouverait pas dans la liste des
/// symboles (un `Location` n'en a pas). Un verrou statique, lui, en a un :
/// son adresse suffit (`nm`).
struct NomsDuNoyau;

impl Noms for NomsDuNoyau {
    fn tache(&self, tache: u32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Qui(tache))
    }

    fn lieu(&self, lieu: u32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unsafe extern "C" {
            static __lecture_seule_debut: u8;
            static __build_id_debut: u8;
        }
        // Le noyau est dans les deux derniers Gio : les 32 bits du haut sont
        // tous à 1, une extension de signe les rend.
        let adresse = lieu as i32 as usize;
        let constantes = &raw const __lecture_seule_debut as usize..&raw const __build_id_debut as usize - size_of::<Location>();
        if !constantes.contains(&adresse) || !adresse.is_multiple_of(align_of::<Location>()) {
            return write!(f, "{lieu:#x}");
        }
        // SAFETY: seul `verrou::attendre` remplit ce champ, d'un
        // `Location::caller()`, une constante du noyau, qui ne change ni ne
        // disparaît ; l'événement est entier (`relire`). Les bornes, pour une
        // mémoire abîmée : on lit au moins le noyau, et pas n'importe où.
        let l = unsafe { &*(adresse as *const Location<'static>) };
        write!(f, "{}:{}", l.file(), l.line())
    }
}
