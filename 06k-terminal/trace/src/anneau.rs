//! L'anneau : où va le n-ième événement, et ce qu'il en reste.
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
//!   4. écrire les mots 0, 2 et 3, puis le mot 1, qui porte le tour. x86
//!      garde l'ordre des écritures : qui lit le bon tour lit le bon
//!      événement.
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
//! Dans les deux cas, la tête dit combien d'événements ont été perdus : une
//! trace qui a des trous l'annonce.

use core::ops::Range;

/// Un anneau est fait de blocs de 4 Mio, le plus grand que donne
/// l'allocateur de pages du noyau (ordre 10).
pub const OCTETS_PAR_BLOC: u64 = 4 << 20;
/// Le nombre de blocs d'un anneau : 1, 2 ou 4. Une puissance de deux, pour
/// que `place` n'ait que des décalages à faire : une division coûterait
/// autant que tout le reste de l'écriture.
pub const BLOCS_MAX: usize = 4;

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

    /// Où va l'événement `numero` (le nombre de réservations avant lui).
    /// `None` : l'anneau est plein et garde le début ; il est perdu.
    ///
    /// Le tour tient sur 16 bits et peut revenir à zéro : le lecteur ne le
    /// compare qu'au tour d'avant, et le mot final d'un événement écrit
    /// n'est jamais nul (`evenement`, la sorte).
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

    /// Combien d'événements manquent : les plus anciens si l'on écrase, les
    /// plus récents si l'on s'arrête.
    pub const fn perdus(&self, tete: u64) -> u64 {
        tete.saturating_sub(self.capacite())
    }

    pub const fn plein(&self) -> Plein {
        self.plein
    }
}
