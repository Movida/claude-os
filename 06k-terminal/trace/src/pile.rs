//! La pile des appels, prise au vol : un échantillon, en seize mots.
//!
//! ```text
//! mot 0       : le TSC                                                  64 bits
//! mot 1       : l'état (8) | le nombre d'adresses (8) | le tour (16) | la tâche (32)
//! mots 2 à 15 : 28 adresses de 32 bits, de l'appel le plus profond vers la racine
//! ```
//!
//! À intervalles réguliers, l'échantillonneur demande à chaque processeur ce
//! qu'il est en train de faire, et note la suite des appels qui l'y a mené.
//! Une fonction qui prend 30 % du temps est dans 30 % des échantillons :
//! c'est tout le principe d'un profil, et du flamegraph qui le dessine.
//!
//! UN ANNEAU À PART, avec le même protocole (anneau.rs). L'échantillonneur
//! vit dans un NMI, qui peut couper l'écriture d'un événement : chacun son
//! anneau, aucun ne peut gêner l'autre. Et 1000 échantillons par seconde
//! tiennent bien plus longtemps que 100 000 événements : mêlés, les seconds
//! recouvriraient les premiers.
//!
//! 32 BITS PAR ADRESSE. Le noyau est lié dans les deux derniers Gio : la
//! moitié haute est toujours la même (`HAUT`).
//!
//! DES ADRESSES À CHERCHER, pas des adresses de retour. Celle que `call`
//! empile est celle de l'instruction SUIVANTE. Si l'appel est la dernière de
//! sa fonction (elle appelle une fonction qui ne revient pas), la suivante
//! est déjà dans la fonction d'après, et l'hôte nommerait celle-là. Le
//! dérouleur enlève donc 1 à chaque adresse de retour ; pas à celle qu'une
//! interruption a coupée, qui est l'instruction elle-même. Lui seul sait
//! distinguer les deux : c'est à lui de le faire, pas à l'hôte.
//!
//! RIEN D'UN PROGRAMME. Dans l'anneau 3, on note qu'on y est, et c'est tout :
//! lire sa pile pourrait fauter dans le NMI, et regarderait chez lui.
//!
//! Écarté : noter un bout brut de la pile, que l'hôte déroulerait (`perf
//! record --call-graph dwarf`). Ce sont des Kio par échantillon, et la pile
//! du noyau peut porter ce qu'il copie pour un programme.

use crate::anneau::{Place, mot_final};

/// Le nombre de mots d'un échantillon : 128 octets, deux lignes de cache.
/// Un bloc de 4 Mio en tient 32 768, soit 33 secondes à 997 par seconde.
pub const MOTS: usize = 16;

/// Le nombre d'adresses qu'il tient.
pub const ADRESSES_MAX: usize = 28;

/// La moitié haute de toute adresse du code et des constantes du noyau.
pub const HAUT: u64 = 0xffff_ffff_0000_0000;

/// Ce que vaut la suite des appels. Une pile qu'on n'a pas su finir est
/// marquée, jamais jetée (elle fausserait les proportions) ni complétée.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Etat {
    /// Le processeur exécutait un programme (anneau 3) : aucune adresse.
    Programme = 1,
    /// Il n'avait rien à faire, et attendait dans `hlt` : aucune adresse.
    Repos = 2,
    /// Toute la suite des appels, jusqu'à la racine.
    Complete = 3,
    /// Il y en avait plus de 28 : on a les plus profonds.
    Tronquee = 4,
    /// Le dérouleur s'est arrêté avant la racine : sa table ne sait pas, ou
    /// l'adresse suivante sortait de la pile. Il reste au moins l'endroit
    /// coupé.
    Incomplete = 5,
}

impl Etat {
    const TOUS: [Etat; 5] = [Etat::Programme, Etat::Repos, Etat::Complete, Etat::Tronquee, Etat::Incomplete];

    /// Combien d'adresses vont avec : une autre quantité est impossible.
    const fn accepte(self, nombre: usize) -> bool {
        match self {
            Etat::Programme | Etat::Repos => nombre == 0,
            Etat::Tronquee => nombre == ADRESSES_MAX,
            Etat::Complete | Etat::Incomplete => 1 <= nombre && nombre <= ADRESSES_MAX,
        }
    }
}

/// Un échantillon.
///
/// Il se construit comme on déroule, et à tout moment il dit vrai : une pile
/// est `Incomplete` tant que le dérouleur n'a pas annoncé la racine. S'il
/// abandonne au milieu, il n'a rien à faire de plus.
///
/// ```
/// # use trace::pile::{Etat, Pile};
/// let mut p = Pile::noyau(1000, 7, 0x8010_1234); // l'instruction coupée
/// p.appelant(0x8010_5678 - 1);                   // une adresse de retour
/// assert_eq!(p.etat(), Etat::Incomplete);
/// p.racine();
/// assert_eq!(p.etat(), Etat::Complete);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pile {
    pub tsc: u64,
    /// La tâche qui s'exécutait (evenement.rs).
    pub tache: u32,
    etat: Etat,
    nombre: u8,
    adresses: [u32; ADRESSES_MAX],
}

impl Pile {
    const fn vide(tsc: u64, tache: u32, etat: Etat) -> Pile {
        Pile { tsc, tache, etat, nombre: 0, adresses: [0; ADRESSES_MAX] }
    }

    /// Un programme s'exécutait.
    pub const fn programme(tsc: u64, tache: u32) -> Pile {
        Pile::vide(tsc, tache, Etat::Programme)
    }

    /// Le processeur attendait.
    pub const fn repos(tsc: u64, tache: u32) -> Pile {
        Pile::vide(tsc, tache, Etat::Repos)
    }

    /// Le noyau s'exécutait, à l'adresse `coupee`.
    pub const fn noyau(tsc: u64, tache: u32, coupee: u32) -> Pile {
        let mut p = Pile::vide(tsc, tache, Etat::Incomplete);
        p.adresses[0] = coupee;
        p.nombre = 1;
        p
    }

    /// Ajoute l'appelant de la dernière adresse. Faux : il n'y a plus de
    /// place, la pile est tronquée, inutile de continuer. Un échantillon qui
    /// n'est pas en train de se dérouler n'en veut pas non plus.
    pub const fn appelant(&mut self, adresse: u32) -> bool {
        if !matches!(self.etat, Etat::Incomplete) {
            return false;
        }
        if self.nombre as usize == ADRESSES_MAX {
            self.etat = Etat::Tronquee;
            return false;
        }
        self.adresses[self.nombre as usize] = adresse;
        self.nombre += 1;
        true
    }

    /// Il n'y a plus d'appelant : la dernière adresse est la racine.
    pub const fn racine(&mut self) {
        if matches!(self.etat, Etat::Incomplete) {
            self.etat = Etat::Complete;
        }
    }

    pub const fn etat(&self) -> Etat {
        self.etat
    }

    /// Les adresses, de l'endroit coupé vers la racine, entières.
    pub fn adresses(&self) -> impl DoubleEndedIterator<Item = u64> + ExactSizeIterator + '_ {
        self.adresses[..self.nombre as usize].iter().map(|&a| HAUT | a as u64)
    }

    /// Les seize mots de la place, pour le tour `tour` de l'anneau. Tous, y
    /// compris ceux des adresses qui manquent : ils effacent celles du tour
    /// d'avant.
    pub const fn coder(&self, tour: u16) -> [u64; MOTS] {
        let mut m = [0; MOTS];
        m[0] = self.tsc;
        m[1] = mot_final(self.etat as u16 | (self.nombre as u16) << 8, tour, self.tache);
        let mut i = 0;
        while i < ADRESSES_MAX {
            m[2 + i / 2] |= (self.adresses[i] as u64) << (32 * (i % 2));
            i += 1;
        }
        m
    }

    /// Relit une place où l'on attend le tour `tour` (anneau.rs).
    pub fn lire(mots: [u64; MOTS], tour: u16) -> Place<Pile> {
        Place::lire(mots[1], tour, |quoi, tache| {
            let etat = Etat::TOUS.into_iter().find(|&e| e as u8 == quoi as u8)?;
            let mut p = Pile::vide(mots[0], tache, etat);
            p.nombre = (quoi >> 8) as u8;
            for (i, a) in p.adresses.iter_mut().enumerate() {
                *a = (mots[2 + i / 2] >> (32 * (i % 2))) as u32;
            }
            let reste = p.adresses.get(p.nombre as usize..)?;
            (etat.accepte(p.nombre as usize) && reste.iter().all(|&a| a == 0)).then_some(p)
        })
    }
}
