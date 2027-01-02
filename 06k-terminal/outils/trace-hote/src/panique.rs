//! La suite des appels d'une panique, avec les noms : ce que le noyau a écrit
//! sur son port série (trace/src/suite.rs, son format), relu dans le journal.
//!
//! Un journal est fait de tout ce que la machine a écrit, des programmes
//! compris. On n'y prend que les lignes qui portent le préfixe, et ce qui n'y
//! a pas la forme attendue se montre tel quel : une suite où il manque un
//! appel sans qu'on le dise égarerait plus qu'elle n'aide.

use crate::symboles::{Symboles, nom_court};
use std::io::{self, Write};
use trace::pile::HAUT;
use trace::suite::PREFIXE;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Ligne {
    /// Une adresse à chercher ; `coupee` : son instruction a été coupée par
    /// une exception ou une interruption.
    Appel { adresse: u64, coupee: bool },
    /// Tant d'appels que le noyau a passés.
    Passes(u32),
    Illisible(String),
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Suite {
    /// Le début du build-id du noyau qui parle, en hexadécimal.
    pub noyau: String,
    pub lignes: Vec<Ligne>,
    /// Comment elle finit. `None` : le journal s'arrête avant, ou une autre
    /// panique l'a coupée.
    pub fin: Option<String>,
}

/// Les suites d'un journal, dans l'ordre. Plusieurs : un redémarrage, ou une
/// panique pendant une panique.
pub fn lire(journal: &str) -> Vec<Suite> {
    let mut suites: Vec<Suite> = Vec::new();
    for l in journal.lines() {
        // Pas forcément au début : la ligne d'un programme a pu être coupée.
        let Some((_, l)) = l.split_once(PREFIXE) else { continue };
        let l = l.trim();
        if let Some(reste) = l.strip_prefix("Noyau ") {
            let noyau = reste.split(',').next().unwrap_or(reste);
            suites.push(Suite { noyau: noyau.into(), ..Suite::default() });
            continue;
        }
        let Some(suite) = suites.last_mut() else { continue };
        if let Some(fin) = l.strip_prefix("Fin : ") {
            suite.fin = Some(fin.into());
        } else if let Some(fin) = &mut suite.fin {
            // Une suite perdue dit ses registres sur une ligne de plus.
            *fin = format!("{fin} {l}");
        } else if let Some(n) = l.strip_prefix("... ").and_then(|l| l.strip_suffix(" autres ...")?.parse().ok()) {
            suite.lignes.push(Ligne::Passes(n));
        } else {
            suite.lignes.extend(l.split_whitespace().map(une_adresse));
        }
    }
    suites
}

fn une_adresse(mot: &str) -> Ligne {
    let (coupee, bas) = match mot.strip_prefix('*') {
        Some(bas) => (true, bas),
        None => (false, mot),
    };
    // Huit chiffres, ni plus ni moins : à moins, il en manque.
    match u32::from_str_radix(bas, 16) {
        Ok(a) if bas.len() == 8 && !bas.starts_with('+') => Ligne::Appel { adresse: HAUT | a as u64, coupee },
        _ => Ligne::Illisible(mot.into()),
    }
}

/// Écrit la suite, un appel par ligne.
pub fn nommer(suite: &Suite, symboles: &Symboles, sortie: &mut dyn Write) -> io::Result<()> {
    writeln!(sortie, "noyau {}, du dernier appel au premier (* : coupe la) :", suite.noyau)?;
    for l in &suite.lignes {
        match l {
            Ligne::Appel { adresse, coupee } => {
                write!(sortie, "{} {adresse:#x}  ", if *coupee { '*' } else { ' ' })?;
                match symboles.chercher(*adresse) {
                    Some((nom, ecart)) => writeln!(sortie, "{}+{ecart:#x}", nom_court(nom))?,
                    None => writeln!(sortie, "?")?,
                }
            }
            Ligne::Passes(n) => writeln!(sortie, "  ... {n} autres ...")?,
            Ligne::Illisible(mot) => writeln!(sortie, "  illisible : {mot:?}")?,
        }
    }
    writeln!(sortie, "fin : {}", suite.fin.as_deref().unwrap_or("elle s'arrete la, sans dire pourquoi"))
}
