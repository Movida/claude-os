//! L'épreuve du dérouleur, pendant que le noyau travaille (`make tests-qemu`,
//! la fonctionnalité test-piles).
//!
//! Une suite d'appels fausse ne se voit pas : elle ressemble à une vraie. Ce
//! noyau-là en déroule donc des dizaines de milliers, à chaque tic et à
//! chaque NMI (l'hôte en envoie sans arrêt, et un NMI tombe n'importe où, même
//! interruptions coupées), pendant que l'archive des programmes de test
//! s'exécute, et compare chaque pas à une AUTRE source : les pointeurs de
//! cadre, que le compilateur met quand on le lui demande. Chaque fonction
//! range alors le RBP de son appelant au pied de son cadre, et y fait
//! pointer RBP :
//!
//! ```text
//! [RBP + 8]   l'adresse de retour
//! [RBP]       le RBP de l'appelant, donc le maillon suivant
//! ```
//!
//! La table de ce noyau est déduite des seuls `push`, `pop` et `sub rsp`
//! (`--tout-deduire`) : sans cela, elle dirait elle-même « suivre RBP », et
//! l'épreuve comparerait RBP à RBP.
//!
//! Pourquoi une table, si ces pointeurs suffisent à la vérifier ? Ils ne
//! suffisent pas : coupée dans ses premières instructions, une fonction n'a
//! pas encore son cadre, et son appelant leur échappe. Et ils prennent un
//! registre à tout le noyau. Linux a quitté les pointeurs de cadre pour une
//! table, sur x86_64, pour les mêmes raisons (CONFIG_UNWINDER_ORC).
//!
//! Pourquoi un noyau à part ? Dans le noyau ordinaire, rien ne donne une
//! seconde réponse. Il faudrait un QEMU qui note chaque `call` et chaque
//! `ret` : cela a été fait, une fois ; c'est trop long pour le refaire à
//! chaque vérification.
//!
//! Rien n'est affiché depuis une interruption, et rien n'est alloué : des
//! compteurs, et le premier désaccord gardé pour la fin (`conclure`).

use crate::derouler::{self, Lecteur};
use crate::interruptions::Cadre;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use trace::derouleur::{Derouleur, Pas, Registres};

/// Ce que le processeur faisait quand on l'a coupé. Toutes les suites sont
/// comparées ; les compter à part dit ce que vaut l'épreuve : sur quatre
/// processeurs, le plus gros du temps est du repos, toujours la même pile.
#[derive(Clone, Copy)]
pub enum Ou {
    Noyau,
    Programme,
    Repos,
}

impl Ou {
    /// D'après l'endroit coupé.
    pub fn coupe(depuis_programme: bool, rip: u64) -> Ou {
        if depuis_programme {
            return Ou::Programme;
        }
        // Le repos : l'instruction d'avant est `hlt` (un octet, 0xf4).
        // SAFETY: l'octet qui précède une instruction du noyau : dans son
        // code, projeté en lecture, et qui ne commence pas par elle.
        if unsafe { (rip as *const u8).sub(1).read_volatile() } == 0xf4 { Ou::Repos } else { Ou::Noyau }
    }
}

/// Les suites déroulées, par `Ou`.
static SUITES: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
/// Celles qu'un NMI a prises dans le noyau.
static PAR_NMI: AtomicU64 = AtomicU64::new(0);
/// Les pas où RBP désignait le cadre de la fonction : deux mots comparés.
static MAILLONS: AtomicU64 = AtomicU64::new(0);
/// Les autres (voir `comparer`), et ceux d'une bascule coupée au milieu.
static SANS_CADRE: AtomicU64 = AtomicU64::new(0);
static BASCULES: AtomicU64 = AtomicU64::new(0);
/// Les suites qui n'ont pas trouvé leur fin, et celles où les deux sources ne
/// disent pas la même chose.
static INACHEVEES: AtomicU64 = AtomicU64::new(0);
static DIFFERENTES: AtomicU64 = AtomicU64::new(0);

/// La première mauvaise suite : les registres avant et après le pas en cause.
static PREMIERE_PRISE: AtomicBool = AtomicBool::new(false);
static PREMIERE: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

fn retenir(avant: Registres, apres: Registres) {
    if !PREMIERE_PRISE.swap(true, Relaxed) {
        let mots = [avant.rip, avant.rsp, avant.rbp, apres.rip, apres.rsp, apres.rbp];
        PREMIERE.iter().zip(mots).for_each(|(case, mot)| case.store(mot, Relaxed));
    }
}

/// Un NMI, qui a coupé `cadre`.
pub fn nmi(cadre: &Cadre) {
    let ou = Ou::coupe(cadre.cs & 3 == 3, cadre.rip);
    PAR_NMI.fetch_add(matches!(ou, Ou::Noyau) as u64, Relaxed);
    eprouver(ou);
}

/// Déroule d'ici jusqu'à la racine, et compare chaque pas. Peut être appelée
/// de n'importe où, NMI compris.
#[inline(never)] // Un seul départ, dont `ici` prend les registres.
pub fn eprouver(ou: Ou) {
    let Ok(table) = derouler::table() else { return };
    SUITES[ou as usize].fetch_add(1, Relaxed);
    let (mut d, mut lecteur) = (Derouleur::ici(table, derouler::ici()), Lecteur::new());
    loop {
        let avant = d.registres();
        match d.remonter(|a| lecteur.lire(a)) {
            Pas::Appelant => {
                // Un niveau coupé par une interruption : son RIP est celui de
                // l'instruction, pas une adresse de retour.
                let interruption = d.adresse() == d.registres().rip;
                if !comparer(avant, d.registres(), interruption, &mut lecteur) {
                    DIFFERENTES.fetch_add(1, Relaxed);
                    return retenir(avant, d.registres());
                }
            }
            // Au bout de la table, la chaîne des RBP doit être au bout aussi :
            // zéro pour une tâche neuve (`preparer`), le RBP du programme
            // pour un appel système. S'il désigne encore une pile du noyau,
            // il restait un appelant que la table n'a pas vu.
            Pas::Racine | Pas::Programme => {
                if lecteur.lire(avant.rbp).is_some() {
                    DIFFERENTES.fetch_add(1, Relaxed);
                    retenir(avant, avant);
                }
                return;
            }
            Pas::Perdu(_) => {
                INACHEVEES.fetch_add(1, Relaxed);
                return retenir(avant, avant);
            }
        }
    }
}

/// Un pas, d'après la table, contre la chaîne des RBP.
fn comparer(avant: Registres, apres: Registres, interruption: bool, lecteur: &mut Lecteur) -> bool {
    // La fonction a son cadre, et RBP le désigne : le maillon. Une fonction
    // qui a changé de pile (`sur_la_pile_d_interruption`) aussi.
    if avant.rbp.wrapping_add(16) == apres.rsp {
        MAILLONS.fetch_add(1, Relaxed);
        return lecteur.lire(avant.rbp) == Some(apres.rbp) && lecteur.lire(avant.rbp + 8) == Some(apres.rip);
    }
    // `basculer`, coupée entre son changement de RSP et son `pop rbp` : RBP
    // est encore celui de l'AUTRE tâche, et c'est la table qui a raison. Le
    // RBP qu'elle a trouvé sera jugé au pas suivant : ce doit être le cadre
    // de l'appelant.
    if avant.rbp != apres.rbp && crate::tache::dans_la_bascule(avant.rip) {
        BASCULES.fetch_add(1, Relaxed);
        return true;
    }
    // La fonction n'a pas de cadre (de l'assembleur, une fonction qui n'en
    // appelle pas d'autre), ou pas encore, ou plus : RBP est celui d'un
    // appelant. Il ne bouge donc pas, et il est plus haut que tout ce qu'on
    // vient de remonter ; sinon, la table a sauté un cadre. (Une interruption
    // peut ramener à une autre pile : plus haut n'y veut rien dire.)
    SANS_CADRE.fetch_add(1, Relaxed);
    avant.rbp == apres.rbp && (interruption || !(avant.rsp..apres.rsp).contains(&avant.rbp))
}

/// Dit ce que l'épreuve a trouvé, une fois l'archive exécutée.
pub fn conclure() {
    let lire = |c: &AtomicU64| c.load(Relaxed);
    let [noyau, programme, repos, nmi] = [&SUITES[0], &SUITES[1], &SUITES[2], &PAR_NMI].map(lire);
    afficherln!("[noyau] Derouleur : {} suites d'appels ({} dans le noyau, dont {} par un NMI, {} sous un programme, {} au repos) ; {} maillons, {} pas sans cadre, {} dans une bascule.",
                noyau + programme + repos, noyau, nmi, programme, repos, lire(&MAILLONS), lire(&SANS_CADRE), lire(&BASCULES));
    let (inachevees, differentes) = (lire(&INACHEVEES), lire(&DIFFERENTES));
    if PREMIERE_PRISE.load(Relaxed) {
        let m = PREMIERE.each_ref().map(lire);
        afficherln!("[noyau] Derouleur : la premiere, de RIP={:#x} RSP={:#x} RBP={:#x} a RIP={:#x} RSP={:#x} RBP={:#x}.",
                    m[0], m[1], m[2], m[3], m[4], m[5]);
    }
    // Assez de suites prises dans le noyau, et assez par un NMI, le seul à
    // tomber dans ce que les interruptions coupées protègent : sans elles,
    // zéro désaccord ne voudrait rien dire.
    let assez = noyau >= 1000 && nmi >= 100;
    afficherln!("[noyau] Derouleur, contre les pointeurs de cadre : {} inachevees, {} differentes : {}.",
                inachevees, differentes, if inachevees + differentes == 0 && assez { "ok" } else { "ECHEC" });
}
