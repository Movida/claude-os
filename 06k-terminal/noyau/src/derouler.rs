//! Dérouler les piles du noyau : qui a appelé qui, jusqu'à la racine.
//!
//! La table qui dit où sont les adresses de retour (trace/src/table.rs) est
//! dans l'image, et la façon de la suivre dans trace/src/derouleur.rs. Ici,
//! ce que seul le noyau sait faire : trouver sa table, lire ses piles sans
//! jamais faire de faute, et prendre ses propres registres.
//!
//! La panique s'en sert pour dire d'où elle vient (`dire_les_appels`),
//! l'échantillonneur pour dire où passe le temps (echantillonneur.rs), et
//! essai_piles.rs l'éprouve (`make tests-qemu`).

use crate::pagination;
use core::arch::asm;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
use trace::derouleur::{Derouleur, Pas, Registres};
use trace::suite;
use trace::table::{Erreur, Table};

/// La table, une fois vérifiée. Écrite une fois, au démarrage, par le premier
/// processeur ; lue ensuite sans verrou : celui qui déroule une pile peut
/// avoir interrompu n'importe qui, le détenteur d'un verrou compris.
struct Verifiee {
    prete: AtomicBool,
    table: UnsafeCell<Option<Table<'static>>>,
}

// SAFETY: `table` n'est écrite que par `initialiser`, avant que `prete` soit
// vrai, et lue seulement après (`table`).
unsafe impl Sync for Verifiee {}

static TABLE: Verifiee = Verifiee { prete: AtomicBool::new(false), table: UnsafeCell::new(None) };

/// Les mots de la section que remplit outils/table-des-piles (linker.ld).
fn mots() -> &'static [u64] {
    unsafe extern "C" {
        static __table_des_piles_debut: u64;
        static __table_des_piles_fin: u64;
    }
    // SAFETY: les deux bornes d'une section du noyau, alignée sur 8 octets,
    // en lecture seule, entière dans l'image.
    unsafe {
        let debut = &raw const __table_des_piles_debut;
        core::slice::from_raw_parts(debut, (&raw const __table_des_piles_fin).offset_from_unsigned(debut))
    }
}

/// La table. Avant `initialiser`, elle se vérifie à chaque fois : une panique
/// au tout début en a le temps, et n'en demande qu'une.
pub fn table() -> Result<Table<'static>, Erreur> {
    if TABLE.prete.load(Ordering::Acquire) {
        // SAFETY: `prete` : `initialiser` a fini de l'écrire, et n'y touche
        // plus.
        if let Some(t) = unsafe { *TABLE.table.get() } {
            return Ok(t);
        }
    }
    Table::lire(mots())
}

/// Vérifie la table, puis déroule d'ici jusqu'à `_start` : rend le nombre de
/// ses lignes, et si la racine est au bout. Une seule fois, au tout début du
/// démarrage : ce qui suit peut paniquer.
pub fn initialiser() -> Result<(usize, bool), Erreur> {
    let t = Table::lire(mots())?;
    // SAFETY: le premier processeur est seul, et personne n'a encore lu la
    // case : `prete` est faux.
    unsafe { *TABLE.table.get() = Some(t) };
    TABLE.prete.store(true, Ordering::Release);
    let (mut d, mut lecteur) = (Derouleur::ici(t, ici()), Lecteur::new());
    let fin = loop {
        match d.remonter(|a| lecteur.lire(a)) {
            Pas::Appelant => {}
            fin => break fin,
        }
    };
    Ok((t.lignes().len(), fin == Pas::Racine))
}

/// Les registres de l'endroit du code qui l'appelle : RIP y suit une
/// instruction, comme le veut `Derouleur::ici`. `inline(always)` : ceux
/// d'une fonction déjà revenue ne vaudraient plus rien.
#[inline(always)]
pub fn ici() -> Registres {
    let (rip, rsp, rbp);
    // SAFETY: ne fait que lire trois registres.
    unsafe {
        asm!("lea {}, [rip]", "mov {}, rsp", "mov {}, rbp", out(reg) rip, out(reg) rsp, out(reg) rbp,
             options(nomem, nostack, preserves_flags));
    }
    Registres { rip, rsp, rbp }
}

/// Lit des mots dans les piles du noyau, et nulle part ailleurs.
///
/// JAMAIS DE FAUTE, quoi que vaille l'adresse demandée : la pile est
/// peut-être ce qui a provoqué la panique, et une faute de page dans un NMI
/// en laisserait entrer un autre sur la même pile. On ne lit donc une page
/// que si c'est celle d'une pile (`pagination::est_une_pile`), ce qui ne se
/// vérifie qu'une fois par page : une suite d'appels en traverse une ou deux.
///
/// Écarté : les bornes des piles de chaque processeur, comme le
/// `get_stack_info` de Linux. Il part de la tâche courante ; or le temps
/// d'une bascule, la tâche courante et RSP ne sont plus d'accord, et une
/// panique peut venir de là.
pub struct Lecteur {
    /// La dernière page reconnue.
    page: Option<u64>,
}

impl Lecteur {
    pub const fn new() -> Lecteur {
        Lecteur { page: None }
    }

    pub fn lire(&mut self, adresse: u64) -> Option<u64> {
        // Un mot aligné tient dans une page.
        if !adresse.is_multiple_of(8) {
            return None;
        }
        let page = adresse & !(pagination::PAGE - 1);
        if self.page != Some(page) {
            if !pagination::est_une_pile(page) {
                return None;
            }
            self.page = Some(page);
        }
        // SAFETY: un mot aligné d'une page de pile, projetée. Volatile : un
        // autre processeur peut être en train d'écrire dans la sienne, et un
        // mot aligné se lit toujours entier.
        Some(unsafe { (adresse as *const u64).read_volatile() })
    }
}

/// Une panique est en train de dire ses appels. Une faute à ce moment-là
/// donnerait une panique dans la panique, qui la referait : elle se dit donc
/// sans la suite des appels. Une panique venue d'ailleurs a la sienne.
static EN_COURS: AtomicBool = AtomicBool::new(false);

/// De quoi finir la ligne qu'une telle panique vient de couper.
pub fn fin_de_ligne_coupee() -> &'static str {
    if EN_COURS.load(Ordering::Relaxed) { "\n" } else { "" }
}

/// Dit d'où vient la panique : la suite des appels, à l'écran et sur COM1.
/// Ni verrou ni mémoire du tas.
///
/// Elle part d'elle-même, et non du cadre que la faute a laissé : dérouler
/// traverse les exceptions et les changements de pile, et le même code sert
/// à un `panic!` et à une faute de page.
pub fn dire_les_appels() {
    if EN_COURS.swap(true, Ordering::Relaxed) {
        return;
    }
    match table() {
        Ok(t) => {
            let mut lecteur = Lecteur::new();
            suite::dire(crate::traceur::build_id(), Derouleur::ici(t, ici()), |a| lecteur.lire(a), crate::console::_afficher);
        }
        Err(e) => suite::dire_sans_table(e, crate::console::_afficher),
    }
    EN_COURS.store(false, Ordering::Relaxed);
}
