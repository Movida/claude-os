//! L'épreuve de l'échantillonneur : une charge dont on connaît d'avance le
//! profil (`make tests-qemu`, la fonctionnalité test-profil).
//!
//! Un profil faux ressemble à un vrai : rien, dans un flamegraph, ne dit que
//! ses proportions sont justes. On donne donc à l'instrument une charge
//! étalon, comme un poids à une balance :
//!
//! ```text
//! grande   70 % du temps, dont 50 interruptions coupées
//! petite   30 % du temps, interruptions permises
//! ```
//!
//! et on la pèse DEUX FOIS, par l'échantillonneur, puis par le tic, avec le
//! même dérouleur, le même anneau et le même outil sur l'hôte. Seule change
//! l'interruption qui prend la pile. Par le tic, l'épreuve doit ÉCHOUER : il
//! attend la fin de chaque moitié coupée, et la met au compte de celle qui
//! rétablit les interruptions. Il voit `petite` plus grosse que `grande`. Une
//! épreuve que passerait aussi un instrument qu'on sait faussé ne prouverait
//! rien du bon.
//!
//! Chacune de ces deux pesées est une tâche, dont le nom dit la source :
//! l'hôte les sépare par là (outils/charge-connue.awk).

use crate::interruptions::Cadre;
use crate::programmes::NomCourt;
use crate::{cpu, echantillonneur, ordonnanceur, tache, tsc};
use core::hint::{black_box, spin_loop};
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// Le processeur de la charge : pas le premier, qui tient l'heure et attend
/// les cartes.
const PROCESSEUR: usize = 1;
/// La durée de chaque pesée : cinq mille piles, soit un écart type de 0,65
/// point sur une part de 70 %. Les cinq points de tolérance ne laissent rien
/// au hasard.
const SECONDES: u64 = 5;

/// Le numéro de trace de la tâche que le tic mesure, à la place de
/// l'échantillonneur ; un numéro que personne n'a, d'ici là.
static PAR_LE_TIC: AtomicU32 = AtomicU32::new(u32::MAX);

/// La tâche courante est-elle celle que mesure le tic ?
pub fn par_le_tic() -> bool {
    tache::courante().numero_de_trace() == PAR_LE_TIC.load(Relaxed)
}

/// Une interruption ordinaire a coupé `cadre`.
pub fn interruption(vecteur: u8, cadre: &Cadre) {
    if vecteur == crate::apic::VECTEUR_TIMER && par_le_tic() {
        echantillonneur::prendre(cadre);
    }
}

/// Occupe le processeur pendant `cycles` du TSC. Le temps, et non un nombre de
/// tours : c'est du temps que mesure un profil.
#[inline(always)]
fn occuper(cycles: u64) {
    let debut = tsc::lire_sans_barriere();
    while tsc::lire_sans_barriere().wrapping_sub(debut) < cycles {
        spin_loop();
    }
}

/// Les deux fonctions de la charge. Jamais dépliées, et pas tout à fait
/// pareilles : le compilateur n'en ferait qu'une.
#[inline(never)]
fn grande(cycles: u64) {
    occuper(black_box(cycles));
    black_box(70);
}

#[inline(never)]
fn petite(cycles: u64) {
    occuper(black_box(cycles));
    black_box(30);
}

/// La charge, pendant `SECONDES`.
///
/// Un tour dure cent fois `unite`, de 100 à 300 microsecondes : bien moins
/// que les mille qui séparent deux tics, comme les sections que garde un vrai
/// verrou. (Plus longues qu'un tic, elles en feraient perdre.) Et jamais deux
/// fois la même durée : une charge régulière pourrait battre avec l'horloge
/// qui la mesure.
#[inline(never)]
fn charge(khz: u64) {
    let debut = tsc::lire_sans_barriere();
    let mut hasard = 1u32;
    while tsc::lire_sans_barriere().wrapping_sub(debut) < SECONDES * 1000 * khz {
        // Le générateur minimal de Park et Miller.
        hasard = (hasard as u64 * 48_271 % 0x7FFF_FFFF) as u32;
        let unite = khz / 1000 + hasard as u64 % (khz / 500);
        cpu::couper_interruptions();
        grande(50 * unite);
        cpu::activer_interruptions();
        grande(20 * unite);
        petite(30 * unite);
    }
}

/// Pèse la charge des deux façons, l'une après l'autre, puis panique.
pub fn lancer() {
    tache::lancer_detachee(NomCourt::de(b"par-nmi"), || {
        peser();
        tache::lancer_detachee(NomCourt::de(b"par-tic"), || {
            PAR_LE_TIC.store(tache::courante().numero_de_trace(), Relaxed);
            peser();
            // Une panique pendant que le PIT bat : aucun autre essai n'en
            // provoque. L'hôte copie ensuite la trace, comme on le ferait
            // après une vraie.
            panic!("charge connue pesee deux fois : panique voulue");
        });
    });
}

fn peser() {
    let moi = tache::courante();
    moi.poser_affinite(1 << PROCESSEUR);
    ordonnanceur::affinite_changee(moi);
    charge(tsc::khz_du_processeur());
}
