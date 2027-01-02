//! Les réglages de la trace, tels qu'on les écrit dans `/etc/trace`.
//!
//! ```text
//! # Un commentaire, jusqu'à la fin de la ligne.
//! familles appels bascules     les familles d'événements, ou `toutes`
//! blocs 2                      les blocs de 4 Mio de chaque anneau : 1, 2 ou 4
//! plein s-arreter              un anneau plein : `ecraser` ou `s-arreter`
//! piles 997                    la pile de chaque processeur, 997 fois par seconde
//! ```
//!
//! Un réglage absent garde son défaut : un fichier vide allume tous les
//! événements. C'est le fichier lui-même qui demande la trace ; sans lui, pas
//! de trace.
//!
//! LES PILES SE DEMANDENT, elles ne sont dans aucun défaut. Un événement est
//! noté par le code qui passe là ; une pile est prise de force, par une
//! interruption non masquable. Tant que le noyau en attend, il ne peut plus
//! prendre celle qui viendrait d'ailleurs (le bouton d'une machine figée, le
//! moniteur de QEMU) pour ce qu'elle est : un ordre d'arrêt.
//!
//! REFUSER PLUTÔT QUE DEVINER. Un mot inconnu, un réglage répété, une valeur
//! de trop : la ligne est refusée avec son numéro, et rien n'est réglé. Une
//! faute de frappe ignorée (`familes bascules`) allumerait une autre trace
//! que celle qu'on croit lire, et on ne s'en apercevrait qu'après coup, ou
//! jamais. Linux fait de même pour `set_event` ; son `trace_event=` de la
//! ligne de commande, lui, ne se plaint que dans le journal.
//!
//! Écarté : `clef=valeur`, sur une ligne, comme la ligne de commande de
//! Linux. Une liste de familles y demande un second séparateur, et un
//! fichier n'a pas de raison de tenir sur une ligne.
//!
//! Ici et non dans le noyau : c'est du texte et des nombres, donc testable
//! sur l'hôte, et un autre noyau qui reprend la trace la règle pareil.

use crate::anneau::{BLOCS_MAX, Plein};
use crate::descripteur::HZ_MAX;
use crate::evenement::Famille;
use core::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reglages {
    /// Les familles à noter (`Famille::bit`) ; au moins une.
    pub masque: u64,
    /// Les blocs de chaque anneau, d'événements comme de piles : 1, 2 ou 4.
    pub blocs: usize,
    pub plein: Plein,
    /// Les piles à prendre, par seconde et par processeur. Une source
    /// d'interruptions n'en permet pas autant qu'on veut : au noyau de
    /// refuser ce que la sienne ne sait pas faire.
    pub piles: Option<u32>,
}

impl Default for Reglages {
    /// Tous les événements, le plus longtemps possible, et la fin plutôt que
    /// le début : ce qu'on veut d'une trace allumée sans savoir encore ce
    /// qu'on cherche.
    fn default() -> Reglages {
        Reglages { masque: Famille::MASQUE, blocs: BLOCS_MAX, plein: Plein::Ecraser, piles: None }
    }
}

/// Ce qui se règle.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reglage {
    Familles,
    Blocs,
    Plein,
    Piles,
}

/// Une ligne refusée. `ligne` commence à 1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Faute<'a> {
    pub ligne: usize,
    pub raison: Raison<'a>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Raison<'a> {
    /// Des octets qui ne sont pas de l'UTF-8.
    PasDuTexte,
    Inconnu(&'a str),
    Repete(Reglage),
    /// Une valeur impossible, absente, ou de trop.
    Valeur(Reglage, Option<&'a str>),
}

impl Reglage {
    const TOUS: [Reglage; 4] = [Reglage::Familles, Reglage::Blocs, Reglage::Plein, Reglage::Piles];

    const fn nom(self) -> &'static str {
        match self {
            Reglage::Familles => "familles",
            Reglage::Blocs => "blocs",
            Reglage::Plein => "plein",
            Reglage::Piles => "piles",
        }
    }
}

const TOUTES: &str = "toutes";
const ECRASER: &str = "ecraser";
const SARRETER: &str = "s-arreter";

/// Le mot de `/etc/trace` pour `p`.
const fn nom_de_plein(p: Plein) -> &'static str {
    match p {
        Plein::Ecraser => ECRASER,
        Plein::SArreter => SARRETER,
    }
}

impl Reglages {
    /// Lit `/etc/trace`. La première ligne fautive arrête tout.
    pub fn lire(octets: &[u8]) -> Result<Reglages, Faute<'_>> {
        let texte = core::str::from_utf8(octets).map_err(|e| {
            let avant = &octets[..e.valid_up_to()];
            Faute { ligne: 1 + avant.iter().filter(|&&o| o == b'\n').count(), raison: Raison::PasDuTexte }
        })?;
        let mut r = Reglages::default();
        let mut vus = [false; Reglage::TOUS.len()];
        for (i, ligne) in texte.lines().enumerate() {
            let utile = ligne.split_once('#').map_or(ligne, |(avant, _)| avant);
            r.regler(utile, &mut vus).map_err(|raison| Faute { ligne: i + 1, raison })?;
        }
        Ok(r)
    }

    /// Applique une ligne sans commentaire. `vus` : les réglages déjà faits.
    fn regler<'a>(&mut self, ligne: &'a str, vus: &mut [bool; Reglage::TOUS.len()]) -> Result<(), Raison<'a>> {
        let mut mots = ligne.split_whitespace();
        let Some(nom) = mots.next() else {
            return Ok(());
        };
        let reglage = Reglage::TOUS.into_iter().find(|r| r.nom() == nom).ok_or(Raison::Inconnu(nom))?;
        if core::mem::replace(&mut vus[reglage as usize], true) {
            return Err(Raison::Repete(reglage));
        }
        let refus = |valeur| Raison::Valeur(reglage, valeur);
        let valeur = mots.next().ok_or(refus(None))?;
        match reglage {
            Reglage::Familles => {
                self.masque = famille(valeur).ok_or(refus(Some(valeur)))?;
                // La seule liste : elle prend tout ce qui reste de la ligne.
                for v in mots.by_ref() {
                    self.masque |= famille(v).ok_or(refus(Some(v)))?;
                }
            }
            Reglage::Blocs => {
                self.blocs = match valeur {
                    "1" => 1,
                    "2" => 2,
                    "4" => 4,
                    _ => return Err(refus(Some(valeur))),
                }
            }
            Reglage::Plein => {
                self.plein = [Plein::Ecraser, Plein::SArreter]
                    .into_iter()
                    .find(|&p| nom_de_plein(p) == valeur)
                    .ok_or(refus(Some(valeur)))?;
            }
            Reglage::Piles => {
                // `parse` accepterait « +997 ».
                let hz = valeur.bytes().all(|o| o.is_ascii_digit()).then(|| valeur.parse().ok()).flatten();
                self.piles = Some(hz.filter(|hz| (1..=HZ_MAX).contains(hz)).ok_or(refus(Some(valeur)))?);
            }
        }
        match mots.next() {
            None => Ok(()),
            trop => Err(refus(trop)),
        }
    }
}

/// Les réglages, avec les mots de `/etc/trace`, sur une seule ligne : ce que
/// le noyau dit en allumant.
impl fmt::Display for Reglages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "familles {}, blocs {}, plein {}", Familles(self.masque), self.blocs, nom_de_plein(self.plein))?;
        self.piles.iter().try_for_each(|hz| write!(f, ", piles {hz}"))
    }
}

/// Le masque d'un mot de la liste des familles.
fn famille(mot: &str) -> Option<u64> {
    if mot == TOUTES {
        return Some(Famille::MASQUE);
    }
    Famille::TOUTES.into_iter().find(|f| f.nom() == mot).map(Famille::bit)
}

/// Les familles de `masque`, comme on les écrirait dans `/etc/trace`.
struct Familles(u64);

impl fmt::Display for Familles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == Famille::MASQUE {
            return f.write_str(TOUTES);
        }
        let mut separateur = "";
        for x in Famille::TOUTES.into_iter().filter(|x| self.0 & x.bit() != 0) {
            write!(f, "{separateur}{}", x.nom())?;
            separateur = " ";
        }
        Ok(())
    }
}

/// Sans accents, et ce qui vient du fichier échappé (`escape_default`, tout
/// en ASCII) : le noyau l'affiche tel quel.
impl fmt::Display for Faute<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ligne {} : ", self.ligne)?;
        match self.raison {
            Raison::PasDuTexte => f.write_str("pas du texte (UTF-8)"),
            Raison::Inconnu(nom) => {
                write!(f, "reglage inconnu \"{}\" (il y a", nom.escape_default())?;
                Reglage::TOUS.iter().try_for_each(|r| write!(f, " {}", r.nom()))?;
                f.write_str(")")
            }
            Raison::Repete(r) => write!(f, "{} deja regle plus haut", r.nom()),
            Raison::Valeur(r, valeur) => {
                match valeur {
                    Some(v) => write!(f, "{} : \"{}\" n'est pas attendu ici (", r.nom(), v.escape_default())?,
                    None => write!(f, "{} : sans valeur (", r.nom())?,
                }
                match r {
                    Reglage::Familles => {
                        write!(f, "{TOUTES}, ou une liste :")?;
                        Famille::TOUTES.iter().try_for_each(|x| write!(f, " {}", x.nom()))?;
                    }
                    Reglage::Blocs => f.write_str("1, 2 ou 4")?,
                    Reglage::Plein => write!(f, "{ECRASER} ou {SARRETER}")?,
                    Reglage::Piles => write!(f, "combien par seconde, de 1 a {HZ_MAX}")?,
                }
                f.write_str(")")
            }
        }
    }
}
