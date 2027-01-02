//! L'anneau : où va la n-ième écriture, et ce qu'il en reste.
//!
//! UN ANNEAU PAR PROCESSEUR. Un tampon commun demanderait un verrou, que les
//! processeurs s'arracheraient à chaque événement, et qu'un NMI ne pourrait
//! pas prendre. Chacun écrit donc chez lui, et l'hôte remet tout dans
//! l'ordre du temps.
//!
//! LE PROTOCOLE, que suit l'écrivain (le noyau) :
//!   1. préemption coupée, du choix du processeur jusqu'à la fin : sinon,
//!      une tâche déplacée au milieu ferait écrire deux processeurs au même
//!      endroit ;
//!   2. réserver : `xadd` sur la TÊTE de l'anneau, sans `lock`. Une seule
//!      instruction ne peut pas être coupée en deux par une interruption du
//!      même processeur, et aucun autre n'écrit ici. Elle rend le numéro de
//!      notre place, même si une interruption en prend une juste après ;
//!   3. `Geometrie::place` dit où elle est, et quel tour y inscrire ;
//!   4. écrire tous les mots de la place sauf le mot 1, puis celui-là, le
//!      MOT FINAL, qui porte le tour. x86 garde l'ordre des écritures : qui
//!      lit le bon tour lit la bonne place.
//!
//! DEUX ANNEAUX par processeur suivent ce protocole : celui des événements
//! (evenement.rs, des places de 4 mots) et celui des piles (pile.rs, 16
//! mots), qu'écrit un NMI.
//!
//! LE TOUR, compté à partir de 1, dit au lecteur à qui il a affaire. À la
//! place n, il attend le tour de n ; il y trouve celui d'avant si l'écrivain
//! a réservé sans finir (la machine s'est arrêtée au milieu), et zéro si
//! rien n'y a jamais été écrit. D'où une exigence : l'anneau est MIS À ZÉRO
//! quand on le prend. Une page que rend l'allocateur garde ce qu'y avait
//! laissé le programme d'avant ; sans cela, la copie l'emporterait.
//!
//! PLEIN, deux façons de continuer (`Plein`) :
//!   - écraser les plus anciens, l'enregistreur de vol d'un avion : on garde
//!     ce qui précède la panne ;
//!   - s'arrêter, pour garder le début. La tête, elle, continue d'avancer.
//! Dans les deux cas, la tête dit combien d'écritures ont été perdues : une
//! trace qui a des trous l'annonce.

use core::ops::Range;

/// Un anneau est fait de blocs de 4 Mio, le plus grand que donne
/// l'allocateur de pages du noyau (ordre 10).
pub const OCTETS_PAR_BLOC: u64 = 4 << 20;
/// Le nombre de blocs d'un anneau : 1, 2 ou 4. Une puissance de deux, pour
/// que `place` n'ait que des décalages à faire : une division coûterait
/// autant que tout le reste de l'écriture.
pub const BLOCS_MAX: usize = 4;

/// Le mot qu'on écrit EN DERNIER : il porte le numéro du tour, et tant qu'il
/// n'est pas celui qu'attend le lecteur, la place est inachevée.
pub const MOT_FINAL: usize = 1;

/// Le mot final d'une place : ce qu'elle contient (`quoi`, jamais nul), le
/// tour, et la tâche.
#[inline]
pub const fn mot_final(quoi: u16, tour: u16, tache: u32) -> u64 {
    quoi as u64 | (tour as u64) << 16 | (tache as u64) << 32
}

/// Ce que contient la place où l'on attendait un `T` du tour `tour`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place<T> {
    /// Le `T` attendu.
    Ecrite(T),
    /// Réservée, mais son écrivain n'a pas fini : elle porte encore le tour
    /// d'avant, ou zéro au premier.
    Inachevee,
    /// Ni l'un ni l'autre : un tour impossible, un contenu inconnu. La trace
    /// est abîmée, ou vient d'un autre format.
    Illisible,
}

impl<T> Place<T> {
    /// Relit une place d'après son mot final, `mot`. `decoder` reçoit `quoi` et la
    /// tâche, et rend `None` s'il n'y reconnaît rien.
    pub fn lire(mot: u64, tour: u16, decoder: impl FnOnce(u16, u32) -> Option<T>) -> Place<T> {
        let lu = (mot >> 16) as u16;
        if lu != tour {
            // Le tour d'avant : au premier tour, 0, celui d'une place vierge.
            return if lu == tour.wrapping_sub(1) { Place::Inachevee } else { Place::Illisible };
        }
        decoder(mot as u16, (mot >> 32) as u32).map_or(Place::Illisible, Place::Ecrite)
    }
}

/// Que faire quand l'anneau est plein.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Plein {
    Ecraser,
    SArreter,
}

/// La forme d'un anneau.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Geometrie {
    /// Les tailles, en puissances de deux : les mots d'une place, les places
    /// d'un bloc, les blocs de l'anneau.
    mots: u32,
    places: u32,
    blocs: u32,
    plein: Plein,
}

/// Où écrire, et sous quel tour.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Endroit {
    pub bloc: usize,
    /// Le rang du premier mot de la place dans son bloc.
    pub mot: usize,
    pub tour: u16,
}

impl Geometrie {
    /// Un anneau de `blocs` blocs, à places de `mots` mots. `None` : pas une
    /// puissance de deux, ou trop grand.
    pub const fn new(mots: usize, blocs: usize, plein: Plein) -> Option<Geometrie> {
        let mots_par_bloc = OCTETS_PAR_BLOC as usize / 8;
        if !mots.is_power_of_two() || mots > mots_par_bloc || !blocs.is_power_of_two() || blocs > BLOCS_MAX {
            return None;
        }
        Some(Geometrie {
            mots: mots.trailing_zeros(),
            places: (mots_par_bloc / mots).trailing_zeros(),
            blocs: blocs.trailing_zeros(),
            plein,
        })
    }

    /// Le nombre de places.
    pub const fn capacite(&self) -> u64 {
        1 << (self.places + self.blocs)
    }

    /// Où va l'écriture `numero` (le nombre de réservations avant elle).
    /// `None` : l'anneau est plein et garde le début ; elle est perdue.
    ///
    /// Le tour tient sur 16 bits et peut revenir à zéro : le lecteur ne le
    /// compare qu'au tour d'avant, et le mot final d'une place écrite n'est
    /// jamais nul (`mot_final`).
    #[inline]
    pub const fn place(&self, numero: u64) -> Option<Endroit> {
        let tour = numero >> (self.places + self.blocs);
        if tour != 0 && matches!(self.plein, Plein::SArreter) {
            return None;
        }
        Some(Endroit {
            bloc: (numero >> self.places) as usize & ((1 << self.blocs) - 1),
            mot: (numero as usize & ((1 << self.places) - 1)) << self.mots,
            tour: (tour as u16).wrapping_add(1),
        })
    }

    /// Les numéros encore dans l'anneau, quand sa tête vaut `tete`.
    pub const fn presents(&self, tete: u64) -> Range<u64> {
        match self.plein {
            Plein::Ecraser => tete.saturating_sub(self.capacite())..tete,
            Plein::SArreter if tete > self.capacite() => 0..self.capacite(),
            Plein::SArreter => 0..tete,
        }
    }

    /// Combien d'écritures manquent : les plus anciennes si l'on écrase, les
    /// plus récentes si l'on s'arrête.
    pub const fn perdus(&self, tete: u64) -> u64 {
        tete.saturating_sub(self.capacite())
    }

    pub const fn plein(&self) -> Plein {
        self.plein
    }
}
