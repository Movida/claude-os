//! La pile déduite des instructions elles-mêmes.
//!
//! `push` descend RSP de 8, `sub rsp, 40` de 40 : en suivant une fonction de
//! son entrée à chacune de ses fins, on sait partout de combien il est
//! descendu, sans que personne l'ait écrit. C'est ce que fait `objtool` pour
//! tout le noyau Linux. Nous avons mieux pour l'essentiel, `.eh_frame`
//! (cfi.rs) ; la déduction sert à trois choses :
//!
//!   1. LE CODE SANS DESCRIPTION. La bibliothèque `core` est livrée compilée
//!      sans : 400 fonctions, dont `memcpy` et tout l'affichage.
//!   2. LES TROUS DE LA DESCRIPTION. Le compilateur ne regarde pas dans un
//!      `asm!`. Entre le `pushfq` et le `pop` de `couper_interruptions`, il
//!      croit RSP où il l'avait laissé, et l'adresse de retour serait lue un
//!      mot trop bas. Ce n'est qu'une instruction, mais une interruption ou
//!      un NMI peuvent tomber dessus.
//!   3. LA CONTRE-ÉPREUVE. Partout ailleurs, les deux doivent dire la même
//!      chose. Deux sources indépendantes, comparées à chaque construction :
//!      un désaccord est une erreur, dans l'une ou dans l'autre, et la table
//!      ne se fabrique pas. C'est ce qui vérifie aussi la description écrite
//!      à la main de l'assembleur.
//!
//! COMMENT. On part de l'entrée avec un état connu, on exécute l'effet de
//! chaque instruction (instructions.rs), on suit les deux côtés des
//! branches. Deux chemins qui se rejoignent doivent y arriver avec la même
//! pile : c'est une propriété de tout code compilé.
//!
//! CE QU'ELLE NE SAIT PAS SUIVRE :
//!   - un saut calculé (le `match` à beaucoup de cas) : les blocs où il mène
//!     ne sont atteints par aucun chemin. Mais ils le sont avec la pile du
//!     saut : si tous les sauts calculés de la fonction ont la même, c'est la
//!     leur. Ceux qui la quittent (un appel en fin de fonction, par un
//!     pointeur) se reconnaissent : la pile y est celle de l'entrée. Écarté :
//!     retrouver la table du saut dans `.rodata`, comme `objtool` ; il faut
//!     deviner sa forme, qui change avec le compilateur ;
//!   - RSP qui reçoit une valeur venue d'ailleurs (`mov rsp, [rsi]`, une
//!     bascule de tâche). La description doit alors se prononcer juste
//!     après, même pour répéter ce qu'elle disait : c'est ainsi que l'auteur
//!     dit qu'il y a pensé (l'`UNWIND_HINT` de Linux). Si elle se tait, on ne
//!     la croit pas.
//!
//! UN APPEL QUI NE REVIENT PAS (`panic_fmt`) n'a pas de suite : ce qui le
//! suit est le bloc d'à côté, avec une autre pile. Une fonction sans `ret`,
//! et d'où aucun saut ne sort, ne revient pas : fabrique.rs les repère
//! d'abord. Linux tient leur liste à la main (`tools/objtool/noreturns.h`),
//! parce qu'il analyse un fichier objet à la fois ; nous avons tout le noyau.
//! Et un `ud2` derrière un `call` dit la même chose, de la part du
//! compilateur, dont la description peut être fausse à cet endroit (vu :
//! LLVM y décrit la pile d'une fonction déjà finie).

use crate::cfi::Description;
use crate::instructions::{self, Effet, Instruction, Suite};
use std::collections::HashSet;
use std::fmt;
use trace::table::{Base, Cadre, Regle};

/// Ce qu'on sait de la pile avant une instruction. Les distances sont en
/// octets, comptées vers le bas depuis le haut du cadre.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Etat {
    /// Où est RSP.
    rsp: Option<i64>,
    /// Ce qu'un `asm!` a empilé sans que la description en parle.
    tu: i64,
    /// Où est rangé le RBP de l'appelant. `None` : dans RBP.
    range: Option<i64>,
    /// Où pointe RBP, quand il sert de repère.
    rbp: Option<i64>,
}

impl Etat {
    /// À l'entrée d'une fonction : `call` vient d'empiler le retour.
    const ENTREE: Etat = Etat { rsp: Some(8), tu: 0, range: None, rbp: None };

    /// Après une instruction. RSP et RBP ne se perdent que l'un par l'autre
    /// ou par une valeur inconnue.
    fn apres(mut self, effet: Effet) -> Etat {
        match effet {
            Effet::Rien => {}
            Effet::Monte(n) => self.rsp = self.rsp.map(|p| p - n),
            Effet::EmpileRbp => {
                self.rsp = self.rsp.map(|p| p + 8);
                // Le premier `push rbp` range celui de l'appelant ; un autre
                // n'empile qu'une valeur.
                self.range = self.range.or(self.rsp);
            }
            Effet::DepileRbp => {
                self.range = self.range.filter(|&n| self.rsp != Some(n));
                self.rsp = self.rsp.map(|p| p - 8);
                self.rbp = None;
            }
            Effet::RbpDepuisRsp(n) => self.rbp = self.rsp.map(|p| p - n),
            Effet::RspDepuisRbp(n) => self.rsp = self.rbp.map(|p| p - n),
            Effet::Leave => return self.apres(Effet::RspDepuisRbp(0)).apres(Effet::DepileRbp),
            Effet::PerdRsp => self.rsp = None,
            Effet::PerdRbp => self.rbp = None,
        }
        self
    }

    /// La règle qu'il donne, pour une fonction ordinaire. RSP d'abord : la
    /// table ne dépend de RBP que quand elle ne peut pas faire autrement.
    fn regle(&self) -> Regle {
        let cadre = |base, haut: i64| {
            let rbp = self.range.map(u32::try_from).transpose().ok()?;
            Some(Regle::Appel(Cadre { base, haut: haut.try_into().ok()?, rbp }))
        };
        let regle = match (self.rsp, self.rbp) {
            (Some(p), _) => cadre(Base::Rsp, p),
            (None, Some(p)) => cadre(Base::Rbp, p),
            (None, None) => None,
        };
        regle.filter(|r| r.coder().is_some()).unwrap_or(Regle::Inconnue)
    }
}

/// Un morceau de code à analyser : une fonction, d'un bout à l'autre.
pub struct Code<'a> {
    pub debut: u64,
    pub octets: &'a [u8],
    pub description: Option<&'a Description>,
    /// Les fonctions qui ne reviennent pas.
    pub sans_retour: &'a HashSet<u64>,
}

/// Ce que l'analyse n'a pas pu expliquer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Probleme {
    /// Une instruction que l'outil ne connaît pas.
    Illisible,
    /// Un saut au milieu d'une instruction.
    SautDansUneInstruction,
    /// RSP a changé de valeur, et la description se tait.
    PileChangee,
    /// La description dit quelque chose que la table ne sait pas dire.
    Indescriptible,
    /// La description et les instructions ne disent pas la même chose.
    Desaccord { description: Regle, instructions: Regle },
    /// Deux chemins arrivent avec deux piles différentes.
    Croisement(Regle, Regle),
    /// `ret`, et ce que désigne RSP n'est pas l'adresse de retour.
    RetourAilleurs(Regle),
    /// Des blocs qu'aucun chemin n'atteint, et pas une seule pile possible.
    Inatteignable,
    /// Un saut vers une autre fonction, qui attend une autre pile.
    MauvaiseEntree { attendue: Regle, trouvee: Regle },
    /// Du code dont personne ne dit rien, de tant d'octets.
    SansDescription(u64),
}

impl fmt::Display for Probleme {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Probleme::Illisible => f.write_str("instruction inconnue de l'outil"),
            Probleme::SautDansUneInstruction => f.write_str("un saut tombe au milieu d'une instruction"),
            Probleme::PileChangee => f.write_str("RSP change de pile, et rien ne dit ou est le cadre (.cfi_def_cfa apres)"),
            Probleme::Indescriptible => f.write_str("une description .cfi que la table ne sait pas dire"),
            Probleme::Desaccord { description, instructions } => {
                write!(f, "la description dit \"{description}\", les instructions \"{instructions}\"")
            }
            Probleme::Croisement(a, b) => write!(f, "deux chemins, deux piles : \"{a}\" et \"{b}\""),
            Probleme::RetourAilleurs(r) => write!(f, "ret, la pile a \"{r}\""),
            Probleme::Inatteignable => f.write_str("du code qu'aucun chemin n'atteint"),
            Probleme::MauvaiseEntree { attendue, trouvee } => {
                write!(f, "saut vers du code qui attend \"{attendue}\", avec \"{trouvee}\"")
            }
            Probleme::SansDescription(n) => write!(f, "{n} octets de code sans description (.cfi_startproc)"),
        }
    }
}

#[derive(Default)]
pub struct Analyse {
    /// La règle de chaque instruction, par adresse.
    pub regles: Vec<(u64, Regle)>,
    /// Les sauts vers une autre fonction : d'où, vers où, avec quelle pile.
    pub sorties: Vec<(u64, u64, Regle)>,
    pub problemes: Vec<(u64, Probleme)>,
    /// Combien d'instructions étaient dans un trou de la description.
    pub trous: usize,
}

/// Ce morceau de code peut-il rendre la main à qui l'a appelé ? Non s'il n'a
/// ni `ret`, ni saut qui en sorte. Dans le doute, oui : la suite de l'appel
/// sera suivie, et la contre-épreuve jugera.
pub fn peut_revenir(debut: u64, octets: &[u8]) -> bool {
    let dedans = debut..debut + octets.len() as u64;
    let mut a = debut;
    while a < dedans.end {
        let Some(i) = instructions::lire(&octets[(a - debut) as usize..], a) else { return true };
        match i.suite {
            Suite::Retour | Suite::SautCalcule => return true,
            Suite::Saut(cible) | Suite::Branche(cible) if !dedans.contains(&cible) => return true,
            _ => a += i.longueur,
        }
    }
    false
}

/// Une analyse en cours.
struct Suivi<'a> {
    instructions: Vec<Instruction>,
    /// Ce que dit la description à chaque instruction, et si elle s'y est
    /// prononcée. Vide sans description.
    dit: Vec<(Regle, bool)>,
    /// L'état avant chaque instruction, une fois atteinte.
    etats: Vec<Option<Etat>>,
    a_suivre: Vec<usize>,
    code: &'a Code<'a>,
    analyse: Analyse,
}

/// Analyse un morceau de code. `tout_deduire` : la table ne garde de la
/// description que ce que les instructions ne savent pas ; sinon c'est
/// l'inverse, elles ne font que la vérifier et la compléter.
pub fn analyser(code: &Code, tout_deduire: bool) -> Analyse {
    let mut s = Suivi {
        instructions: Vec::new(),
        dit: Vec::new(),
        etats: Vec::new(),
        a_suivre: Vec::new(),
        code,
        analyse: Analyse::default(),
    };
    let mut o = 0;
    while o < code.octets.len() {
        let a = code.debut + o as u64;
        let Some(i) = instructions::lire(&code.octets[o..], a) else {
            // Rien à suivre : la description seule, s'il y en a une.
            let dit = code.description.map_or(vec![(code.debut, Regle::Inconnue)], |d| {
                d.lignes.iter().map(|(a, e)| (*a, e.regle().unwrap_or(Regle::Inconnue))).collect()
            });
            return Analyse { regles: dit, problemes: vec![(a, Probleme::Illisible)], ..Analyse::default() };
        };
        o += i.longueur as usize;
        s.instructions.push(i);
    }
    s.lire_la_description();
    s.etats = vec![None; s.instructions.len()];
    if s.analyse.problemes.is_empty() && !s.instructions.is_empty() {
        s.entrer(0);
        s.suivre();
        s.atteindre_le_reste();
    }
    s.conclure(tout_deduire)
}

impl Suivi<'_> {
    /// Le premier problème d'une fonction, dans l'ordre où elle s'exécute.
    /// Les suivants n'en seraient le plus souvent que l'écho.
    fn probleme(&mut self, i: usize, p: Probleme) {
        if self.analyse.problemes.is_empty() {
            self.analyse.problemes.push((self.instructions[i].adresse, p));
        }
    }

    fn lire_la_description(&mut self) {
        let Some(d) = self.code.description else { return };
        let mut lignes = d.lignes.iter().peekable();
        let (mut regle, mut muette) = (Regle::Inconnue, None);
        for i in &self.instructions {
            let mut prononce = false;
            while let Some((a, etat)) = lignes.next_if(|l| l.0 <= i.adresse) {
                prononce = *a == i.adresse;
                regle = etat.regle().unwrap_or_else(|| {
                    muette = muette.or(Some(*a));
                    Regle::Inconnue
                });
            }
            self.dit.push((regle, prononce));
        }
        self.analyse.problemes.extend(muette.map(|a| (a, Probleme::Indescriptible)));
    }

    /// L'état que donne la seule description à l'instruction `i` ; sans
    /// elle, celui de l'entrée d'une fonction.
    fn etat_dit(&self, i: usize) -> Etat {
        let vide = Etat { rsp: None, tu: 0, range: None, rbp: None };
        match self.dit.get(i) {
            None => Etat::ENTREE,
            Some((Regle::Appel(c) | Regle::Interruption(c), _)) => {
                let (haut, range) = (Some(c.haut as i64), c.rbp.map(i64::from));
                match c.base {
                    Base::Rsp => Etat { rsp: haut, range, ..vide },
                    Base::Rbp => Etat { rbp: haut, range, ..vide },
                }
            }
            Some((Regle::Racine | Regle::Inconnue, _)) => vide,
        }
    }

    fn entrer(&mut self, i: usize) {
        self.etats[i] = Some(self.etat_dit(i));
        self.a_suivre.push(i);
    }

    fn suivre(&mut self) {
        while let Some(i) = self.a_suivre.pop() {
            let ici = self.instructions[i];
            let Some(avant) = self.etats[i] else { continue };
            let apres = avant.apres(ici.effet);
            let suivante = ici.adresse + ici.longueur;
            match ici.suite {
                Suite::Suivante => self.aller(i, suivante, apres),
                Suite::Appel(cible) => {
                    // Rien derrière, ou un piège : elle n'est pas attendue.
                    let attendue = self.instructions.get(i + 1).is_some_and(|n| n.suite != Suite::Piege);
                    if attendue && cible.is_none_or(|c| !self.code.sans_retour.contains(&c)) {
                        self.aller(i, suivante, apres);
                    }
                }
                Suite::Saut(cible) => self.aller(i, cible, apres),
                Suite::Branche(cible) => {
                    self.aller(i, cible, apres);
                    self.aller(i, suivante, apres);
                }
                Suite::Retour => {
                    if avant.rsp.is_some_and(|p| p != 8) || avant.range.is_some() {
                        self.probleme(i, Probleme::RetourAilleurs(avant.regle()));
                    }
                }
                Suite::SautCalcule | Suite::Fin | Suite::Piege => {}
            }
        }
    }

    /// L'instruction `de` mène à l'adresse `vers`, avec la pile `etat`.
    fn aller(&mut self, de: usize, vers: u64, etat: Etat) {
        let fin = self.code.debut + self.code.octets.len() as u64;
        if !(self.code.debut..fin).contains(&vers) {
            let regle = self.regle(de, &etat, true);
            self.analyse.sorties.push((self.instructions[de].adresse, vers, regle));
            return;
        }
        let Ok(i) = self.instructions.binary_search_by_key(&vers, |i| i.adresse) else {
            return self.probleme(de, Probleme::SautDansUneInstruction);
        };
        let etat = self.confronter(de, i, etat);
        match self.etats[i] {
            None => {
                self.etats[i] = Some(etat);
                self.a_suivre.push(i);
            }
            Some(deja) if deja == etat => {}
            Some(deja) => {
                // Ce qu'un des chemins ne sait pas, personne ne le sait. Mais
                // s'ils savent et se contredisent, l'un des deux est faux.
                let commun = |a: Option<i64>, b| a.filter(|_| a == b);
                let contredit = |a: Option<i64>, b: Option<i64>| a.is_some() && b.is_some() && a != b;
                if contredit(deja.rsp, etat.rsp) || deja.range != etat.range {
                    return self.probleme(i, Probleme::Croisement(deja.regle(), etat.regle()));
                }
                let reste = Etat { rsp: commun(deja.rsp, etat.rsp), rbp: commun(deja.rbp, etat.rbp), ..deja };
                if reste != deja {
                    self.etats[i] = Some(reste);
                    self.a_suivre.push(i);
                }
            }
        }
    }

    /// Compare l'état déduit à ce que dit la description en `i`, où l'on
    /// arrive de `de`. Rend celui avec lequel continuer.
    fn confronter(&mut self, de: usize, i: usize, mut etat: Etat) -> Etat {
        let Some(&(regle, prononce)) = self.dit.get(i) else { return etat };
        let dit = self.etat_dit(i);
        let (Regle::Appel(cadre) | Regle::Interruption(cadre)) = regle else {
            // La racine : la pile n'y compte pas.
            return dit;
        };
        let accord = match cadre.base {
            Base::Rbp => etat.rbp == dit.rbp,
            Base::Rsp => match (etat.rsp, dit.rsp) {
                (Some(p), Some(q)) => {
                    // Ce que l'on sait empilé et que la description n'a pas
                    // vu. Il ne naît et ne meurt que d'un `push` ou d'un
                    // `pop` après lequel elle n'a pas bougé. De RBP aussi :
                    // une fois rangé, c'est un registre comme un autre, où
                    // le compilateur garde volontiers les drapeaux.
                    //
                    // À zéro, les deux disent la même chose : il n'y a rien
                    // à reprocher, même à une description qui vient de
                    // rattraper un retard (LLVM glisse parfois une
                    // instruction entre le `push` et elle).
                    let tu = p - q;
                    let un_mot = matches!(self.instructions[de].effet, Effet::Monte(8 | -8) | Effet::EmpileRbp | Effet::DepileRbp);
                    let en_silence = un_mot && regle == self.dit[de].0;
                    let accord = tu == 0 || tu == etat.tu || en_silence && tu > 0;
                    etat.tu = tu;
                    accord
                }
                _ if prononce => return dit,
                _ => {
                    self.probleme(i, Probleme::PileChangee);
                    return dit;
                }
            },
        };
        // RBP : la description l'annonce rangé un peu après le `push` (à la
        // fin de l'entrée de la fonction), tant qu'il n'a pas changé ; elle
        // peut se taire, pas dire autre chose.
        let accord = accord && dit.range.is_none_or(|n| etat.range == Some(n) || etat.range.is_none() && etat.rsp.is_some_and(|p| n > p));
        if !accord {
            self.probleme(i, Probleme::Desaccord { description: regle, instructions: etat.regle() });
            return dit;
        }
        etat
    }

    /// Les blocs qu'aucun chemin n'a atteints : ceux où mène un saut calculé.
    fn atteindre_le_reste(&mut self) {
        // La pile des sauts calculés, si c'est partout la même. Ceux qui ont
        // la pile de l'entrée quittent la fonction, sauf s'il n'y a qu'eux :
        // elle n'a alors pas de cadre, et les deux se valent.
        let sauts = self.instructions.iter().zip(&self.etats).filter(|(i, _)| i.suite == Suite::SautCalcule);
        let (sorties, internes): (Vec<Etat>, _) = sauts.filter_map(|(_, e)| *e).partition(|e| *e == Etat::ENTREE);
        let internes = if internes.is_empty() { sorties } else { internes };
        let du_saut = internes.first().copied().filter(|p| internes.iter().all(|e| e == p));
        for i in 0..self.instructions.len() {
            // Le remplissage devant une boucle n'est pas un bloc, un piège
            // non plus.
            let vide = self.instructions[i].remplissage || self.instructions[i].suite == Suite::Piege;
            if self.etats[i].is_some() || vide {
                continue;
            }
            if self.code.description.is_some() {
                self.entrer(i);
            } else if let Some(etat) = du_saut {
                self.etats[i] = Some(etat);
                self.a_suivre.push(i);
            } else {
                return self.probleme(i, Probleme::Inatteignable);
            }
            self.suivre();
        }
    }

    /// La règle de l'instruction `i`, dans l'état `etat`.
    fn regle(&self, i: usize, etat: &Etat, tout_deduire: bool) -> Regle {
        let Some(&(regle, _)) = self.dit.get(i) else { return etat.regle() };
        // Où est RBP, les instructions le savent mieux (confronter).
        let rbp = etat.range.and_then(|n| n.try_into().ok());
        match (regle, etat.rsp) {
            (Regle::Interruption(c), Some(p)) if c.base == Base::Rsp => {
                Regle::Interruption(Cadre { haut: p as u32, rbp, ..c })
            }
            (Regle::Appel(c), _) if c.base == Base::Rsp || tout_deduire => etat.regle(),
            (Regle::Appel(c), _) => Regle::Appel(Cadre { rbp, ..c }),
            _ => regle,
        }
    }

    fn conclure(mut self, tout_deduire: bool) -> Analyse {
        for (i, instruction) in self.instructions.iter().enumerate() {
            let regle = match &self.etats[i] {
                Some(etat) => {
                    self.analyse.trous += (etat.tu != 0) as usize;
                    self.regle(i, etat, tout_deduire)
                }
                None => self.dit.get(i).map_or(Regle::Inconnue, |d| d.0),
            };
            self.analyse.regles.push((instruction.adresse, regle));
        }
        self.analyse
    }
}
