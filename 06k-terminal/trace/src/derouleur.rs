//! Le dérouleur : d'un appelant au suivant, jusqu'à la racine.
//!
//! On part des registres d'un endroit du noyau (celui qu'une interruption a
//! coupé, ou celui d'une panique), et la table (table.rs) dit à chaque pas
//! où est l'adresse de retour, et ce que valaient RSP et RBP chez
//! l'appelant :
//!
//! ```text
//! chercher la ligne de RIP        rsp + 48, rbp a -16
//! le haut du cadre                H = rsp + 48
//! l'appelant                      RIP = [H - 8], RSP = H, RBP = [H - 16]
//! ```
//!
//! IL NE TOUCHE À AUCUNE MÉMOIRE. Il demande chaque mot à la fonction `lire`
//! qu'on lui donne, et qui a le droit de refuser. C'est elle, dans le noyau,
//! qui connaît les bornes des piles et porte l'`unsafe` : une lecture hors
//! d'une pile peut tomber sur sa page de garde, et une faute de page dans un
//! NMI est pire qu'une panique (son `iretq` rouvre la porte aux NMI). Sur
//! l'hôte, `lire` rend les mots d'une fausse pile : les tests sont là.
//!
//! IL N'INVENTE RIEN. Une adresse de retour n'est annoncée que si c'est du
//! code que la table couvre. Sinon il s'arrête et dit pourquoi (`Perte`) ; ce
//! qui était déjà déroulé reste vrai.
//!
//! IL FINIT TOUJOURS, même sur une pile écrasée. Un pas fait monter RSP d'au
//! moins un mot : une pile a une fin. Seuls deux pas peuvent le faire
//! descendre, ceux qui passent d'une pile à une autre (une interruption
//! arrivée sur la sienne, une fonction qui a changé de pile et gardé
//! l'ancienne par RBP) ; ils sont comptés, et un processeur n'a pas
//! `CHANGEMENTS_MAX` piles. C'est la vérification de Linux (« stack going in
//! the wrong direction? », `unwind_next_frame`), qui, lui, connaît les
//! bornes de chaque pile.
//!
//! L'ADRESSE À CHERCHER n'est pas toujours RIP. Celle que `call` empile est
//! celle de l'instruction suivante, parfois déjà dans la fonction d'après :
//! on cherche un octet plus bas, dans le `call`. Celle qu'une interruption a
//! coupée est l'instruction elle-même (pile.rs, « des adresses à chercher »).

use crate::pile::Pile;
use crate::table::{Base, Regle, Table};

/// Combien de fois une même suite d'appels peut changer de pile. La
/// machine a, par processeur, la pile de la tâche, celle des interruptions
/// et quatre piles de l'IST (NMI, #DB, #MC, double faute) : les traverser
/// toutes fait cinq changements.
pub const CHANGEMENTS_MAX: u32 = 8;

/// Les registres dont le dérouleur a besoin.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Registres {
    pub rip: u64,
    pub rsp: u64,
    pub rbp: u64,
}

/// Ce qu'a donné un pas.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pas {
    /// On est chez l'appelant ; `adresse` dit où.
    Appelant,
    /// Personne n'a appelé ce code : la suite est entière.
    Racine,
    /// Une interruption, ou une exception, avait coupé un programme : la
    /// suite du noyau est entière, et le reste ne nous regarde pas.
    Programme,
    /// La suite s'arrête là, sans qu'on ait vu sa racine.
    Perdu(Perte),
}

/// Pourquoi l'on s'est arrêté.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Perte {
    /// La table n'a pas de règle pour cette adresse.
    SansRegle,
    /// `lire` a refusé un mot : on sortait de la pile.
    HorsPile,
    /// Ce qui devait être une adresse de retour n'est pas du code.
    PasDuCode,
    /// Trop de changements de pile : on tourne en rond.
    EnRond,
}

/// Une suite d'appels, en train de se dérouler.
#[derive(Clone, Copy, Debug)]
pub struct Derouleur<'a> {
    table: Table<'a>,
    registres: Registres,
    /// RIP est une adresse de retour, pas celle d'une instruction coupée.
    retour: bool,
    changements: u32,
}

impl<'a> Derouleur<'a> {
    /// Part d'une instruction coupée : les registres du cadre d'une
    /// interruption, ou d'une exception.
    pub const fn coupe(table: Table<'a>, registres: Registres) -> Derouleur<'a> {
        Derouleur { table, registres, retour: false, changements: 0 }
    }

    /// Part d'un endroit du code qui prend ses propres registres : RIP y est
    /// l'adresse qui SUIT une instruction, comme après un `call`.
    pub const fn ici(table: Table<'a>, registres: Registres) -> Derouleur<'a> {
        Derouleur { table, registres, retour: true, changements: 0 }
    }

    /// L'adresse à chercher, dans la table comme dans les symboles.
    pub const fn adresse(&self) -> u64 {
        self.registres.rip.wrapping_sub(self.retour as u64)
    }

    pub const fn registres(&self) -> Registres {
        self.registres
    }

    /// Passe à l'appelant. `lire(a)` rend le mot de 8 octets à l'adresse `a`,
    /// ou `None` si elle n'est pas dans une pile du noyau, projetée et
    /// alignée. Rien ne bouge si le pas échoue : un autre donnerait la même
    /// réponse.
    pub fn remonter(&mut self, mut lire: impl FnMut(u64) -> Option<u64>) -> Pas {
        match self.appelant(&mut lire) {
            Ok(suivant) => {
                *self = suivant;
                Pas::Appelant
            }
            Err(fin) => fin,
        }
    }

    fn appelant(&self, lire: &mut dyn FnMut(u64) -> Option<u64>) -> Result<Derouleur<'a>, Pas> {
        let perdu = |p| Pas::Perdu(p);
        let (cadre, interruption) = match self.table.regle(self.adresse()) {
            None | Some(Regle::Inconnue) => return Err(perdu(Perte::SansRegle)),
            Some(Regle::Racine) => return Err(Pas::Racine),
            Some(Regle::Appel(c)) => (c, false),
            Some(Regle::Interruption(c)) => (c, true),
        };
        let base = match cadre.base {
            Base::Rsp => self.registres.rsp,
            Base::Rbp => self.registres.rbp,
        };
        // Rien de ce qui suit ne déborde ni ne panique, quoi que contiennent
        // les registres et la pile : une adresse impossible est un refus.
        let haut = base.checked_add(cadre.haut as u64).ok_or(perdu(Perte::HorsPile))?;
        let mut sous = |n: u32| haut.checked_sub(n as u64).and_then(&mut *lire).ok_or(perdu(Perte::HorsPile));
        let (rip, rsp) = if interruption {
            // CS, au-dessus de RIP : ses deux bits du bas sont l'anneau.
            if sous(32)? & 3 != 0 {
                return Err(Pas::Programme);
            }
            (sous(40)?, sous(16)?)
        } else {
            (sous(8)?, haut)
        };
        let rbp = match cadre.rbp {
            Some(n) => sous(n)?,
            None => self.registres.rbp,
        };
        let descend = rsp <= self.registres.rsp;
        let suivant = Derouleur {
            table: self.table,
            registres: Registres { rip, rsp, rbp },
            retour: !interruption,
            changements: self.changements + descend as u32,
        };
        if self.table.regle(suivant.adresse()).is_none() {
            return Err(perdu(Perte::PasDuCode));
        }
        if suivant.changements > CHANGEMENTS_MAX {
            return Err(perdu(Perte::EnRond));
        }
        Ok(suivant)
    }

    /// Déroule tout, dans un échantillon (pile.rs). Il dit lui-même ce qu'il
    /// vaut : entier, tronqué à sa capacité, ou incomplet.
    pub fn echantillon(mut self, tsc: u64, tache: u32, mut lire: impl FnMut(u64) -> Option<u64>) -> Pile {
        let mut pile = Pile::noyau(tsc, tache, self.adresse() as u32);
        loop {
            match self.remonter(&mut lire) {
                Pas::Appelant => {
                    if !pile.appelant(self.adresse() as u32) {
                        return pile;
                    }
                }
                Pas::Racine | Pas::Programme => {
                    pile.racine();
                    return pile;
                }
                Pas::Perdu(_) => return pile,
            }
        }
    }
}
