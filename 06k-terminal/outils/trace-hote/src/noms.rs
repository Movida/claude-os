//! Des noms à la place des numéros : les tâches (la table que le noyau a
//! remplie), les appels système (un fichier), les verrous et les endroits du
//! code (l'ELF du noyau).
//!
//! Tout est facultatif sauf la table des tâches. Sans l'ELF, la chronologie
//! garde des adresses ; mieux vaut un nombre qu'un nom deviné.

use crate::copie::Copie;
use crate::elf::Elf;
use crate::symboles::{Symboles, nom_court};
use std::collections::HashMap;
use std::fmt;
use trace::evenement::Noms;
use trace::noms::{Genre, Identite};

pub struct Nommeur<'a> {
    pub taches: &'a HashMap<u32, Identite>,
    pub appels: HashMap<u32, String>,
    pub noyau: Option<(Elf, Symboles)>,
}

impl<'a> Nommeur<'a> {
    /// Les seuls noms que porte la copie elle-même.
    pub fn new(copie: &'a Copie) -> Nommeur<'a> {
        Nommeur { taches: &copie.noms, appels: HashMap::new(), noyau: None }
    }

    /// Le nom d'un appel système, ou son numéro.
    pub fn nom_d_appel(&self, numero: u32) -> String {
        self.appels.get(&numero).cloned().unwrap_or_else(|| format!("appel {numero}"))
    }

    /// Une tâche : `claude/312` (son nom et son tid) pour un programme,
    /// `reseau#7` (son numéro dans la trace) pour une tâche du noyau, qui
    /// n'a pas de tid à elle ; `#7` si son nom n'est plus dans la table.
    pub fn nom_de_tache(&self, tache: u32) -> String {
        match self.taches.get(&tache) {
            Some(i) if i.genre == Genre::Programme => format!("{}/{}", lisible(i.octets_du_nom()), i.tid),
            Some(i) => format!("{}#{tache}", lisible(i.octets_du_nom())),
            None => format!("#{tache}"),
        }
    }

    /// La fonction du noyau où tombe `adresse`, ou l'adresse.
    pub fn fonction(&self, adresse: u64) -> String {
        match self.noyau.as_ref().and_then(|(_, s)| s.chercher(adresse)) {
            Some((nom, _)) => nom_court(nom),
            None => format!("{adresse:#x}"),
        }
    }

    pub fn genre(&self, tache: u32) -> Option<Genre> {
        self.taches.get(&tache).map(|i| i.genre)
    }

    /// Est-ce la tâche que désigne `choix` : son nom, son tid, ou `#n`, son
    /// numéro dans la trace ?
    pub fn designe(&self, choix: &str, tache: u32) -> bool {
        if let Some(n) = choix.strip_prefix('#') {
            return n.parse() == Ok(tache);
        }
        self.taches.get(&tache).is_some_and(|i| {
            lisible(i.octets_du_nom()) == choix || i.genre == Genre::Programme && choix.parse() == Ok(i.tid)
        })
    }
}

impl Noms for Nommeur<'_> {
    fn appel(&self, numero: u32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.appels.get(&numero) {
            Some(nom) => f.write_str(nom),
            None => write!(f, "{numero}"),
        }
    }

    fn tache(&self, tache: u32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.nom_de_tache(tache))
    }

    fn verrou(&self, adresse: u64, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.noyau.as_ref().and_then(|(_, s)| s.chercher(adresse)) {
            Some((nom, 0)) => f.write_str(&nom_court(nom)),
            Some((nom, ecart)) => write!(f, "{}+{ecart:#x}", nom_court(nom)),
            // Un verrou du tas n'a pas de nom.
            None => write!(f, "{adresse:#x}"),
        }
    }

    fn lieu(&self, lieu: u32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.noyau.as_ref().and_then(|(elf, _)| elf.lieu(lieu)) {
            Some(l) => write!(f, "{}:{}", l.fichier, l.ligne),
            None => write!(f, "{lieu:#x}"),
        }
    }
}

/// Le nom qu'une tâche s'est donné, sans danger pour un terminal : un
/// programme peut y mettre n'importe quels octets, dont une séquence
/// d'échappement. Du texte ordinaire passe tel quel ; sinon, chaque octet
/// spécial s'écrit `\xNN`.
pub fn lisible(nom: &[u8]) -> String {
    match std::str::from_utf8(nom) {
        Ok(s) if s.chars().all(|c| c.is_alphanumeric() || c == ' ' || c.is_ascii_graphic()) => s.into(),
        _ => nom.escape_ascii().to_string(),
    }
}

/// Lit les noms des appels système : une ligne `numero nom` chacun, `#`
/// commence un commentaire. L'erreur nomme la ligne.
///
/// Un fichier et pas une table dans le code : l'outil sert à tout noyau, et
/// un autre que le nôtre peut avoir d'autres appels.
pub fn lire_appels(texte: &str) -> Result<HashMap<u32, String>, String> {
    let mut noms = HashMap::new();
    for (i, l) in texte.lines().enumerate() {
        let l = l.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        let lu = l.split_once(' ').and_then(|(n, nom)| Some((n.parse().ok()?, nom.trim().to_string())));
        let (numero, nom) = lu.ok_or_else(|| format!("ligne {} : « numero nom » attendu, pas {l:?}", i + 1))?;
        if noms.insert(numero, nom).is_some() {
            return Err(format!("ligne {} : le numero {numero} est deja donne", i + 1));
        }
    }
    Ok(noms)
}

/// Sépare un chemin de Rust après son premier module : `reseau::tcp::Tcb`
/// donne `reseau` et `tcp::Tcb`. Pas à l'intérieur d'une parenthèse, ni juste
/// avant une fermeture (`{closure#0}`), qui n'a de sens qu'avec le nom de sa
/// fonction. `None` : il n'y a plus rien à séparer.
pub fn separer(chemin: &str) -> Option<(&str, &str)> {
    let mut profondeur = 0;
    for (i, c) in chemin.char_indices() {
        match c {
            '<' | '(' | '[' | '{' => profondeur += 1,
            '>' | ')' | ']' | '}' => profondeur -= 1,
            ':' if profondeur == 0 && chemin[i..].starts_with("::") => {
                let suite = &chemin[i + 2..];
                return (!suite.starts_with('{') && !suite.is_empty()).then_some((&chemin[..i], suite));
            }
            _ => {}
        }
    }
    None
}
