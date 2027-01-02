//! Le profil : les piles regroupées par suite d'appels.
//!
//! Mille piles ne se lisent pas une par une. On les range dans un arbre, la
//! racine en haut : la tâche, puis chaque fonction sous celle qui l'a
//! appelée. Le poids d'un nœud est le nombre d'échantillons qui passent par
//! lui, donc la part du temps qu'il a prise.
//!
//! LE FORMAT PLIÉ (« folded stacks », de Brendan Gregg) est cet arbre à
//! plat, une ligne par chemin : `tache;fonction;...;fonction nombre`. C'est
//! du texte : `grep`, `sort`, `diff` entre deux noyaux, et speedscope.app ou
//! flamegraph.pl le lisent tel quel.
//!
//! CE QU'UNE PILE NE SAIT PAS SE VOIT. Il manque à une pile inachevée ou
//! tronquée le côté de la racine : ses fonctions pendent sous un nœud entre
//! crochets, qui le dit. La jeter ferait croire que ce temps n'existe pas,
//! et les autres parts seraient fausses ; la ranger sans rien dire
//! laisserait croire que la tâche appelle directement ces fonctions.
//!
//! LE REPOS est compté, pas rangé : un processeur sur quatre qui attend
//! écraserait tout le reste. Son nombre est donné avec l'état de la trace.
//!
//! Une fonction que le compilateur a mise en ligne dans une autre
//! (« inline ») n'a pas de symbole : son temps est à celle qui l'a reçue.
//! Écarté : la retrouver par les tables DWARF de l'ELF, dont le lecteur
//! serait plus gros que le reste de l'outil. `#[inline(never)]` la fait
//! réapparaître le temps d'une mesure.

use crate::copie::Copie;
use crate::noms::{Nommeur, lisible};
use std::collections::BTreeMap;
use std::io::{self, Write};
use trace::pile::{Etat, Pile};

/// Ce que montre un échantillon pris dans l'anneau 3.
pub const PROGRAMME: &str = "programme (anneau 3)";

/// Un nœud de l'arbre. Les enfants sont rangés par nom, pas dans l'ordre du
/// temps : l'arbre est le même quel que soit l'ordre des échantillons, et
/// deux profils se comparent.
#[derive(Default, PartialEq, Eq, Debug)]
pub struct Noeud {
    /// Le poids de tout ce qui passe par ici.
    pub total: u64,
    /// Le poids de ce qui s'arrête ici : le travail de la fonction elle-même.
    pub soi: u64,
    pub enfants: BTreeMap<String, Noeud>,
}

impl Noeud {
    /// Ajoute un chemin, de la racine à la feuille. Le poids est ici un
    /// nombre d'échantillons ; ce pourrait être une durée.
    pub fn ajouter(&mut self, chemin: impl IntoIterator<Item = String>, poids: u64) {
        self.total += poids;
        let mut ici = self;
        for nom in chemin {
            ici = ici.enfants.entry(nom).or_default();
            ici.total += poids;
        }
        ici.soi += poids;
    }

    /// Une ligne par chemin qui a un poids à lui.
    fn plier(&self, chemin: &mut Vec<String>, sortie: &mut dyn Write) -> io::Result<()> {
        if self.soi > 0 && !chemin.is_empty() {
            writeln!(sortie, "{} {}", chemin.join(";"), self.soi)?;
        }
        for (nom, enfant) in &self.enfants {
            // Le point-virgule sépare : aucun nom ne doit en contenir
            // (`[u64; 7]` en a un).
            chemin.push(nom.replace(';', ":"));
            enfant.plier(chemin, sortie)?;
            chemin.pop();
        }
        Ok(())
    }
}

/// Le profil d'une trace.
pub struct Profil {
    /// Sans nom, au-dessus des tâches.
    pub racine: Noeud,
    /// Les échantillons au repos, qui n'y sont pas.
    pub repos: u64,
}

impl Profil {
    /// `choix` : une tâche seulement (`Nommeur::designe`).
    pub fn new(copie: &Copie, noms: &Nommeur, choix: Option<&str>) -> Profil {
        let mut p = Profil { racine: Noeud::default(), repos: 0 };
        for pile in copie.piles.iter().flat_map(|a| &a.lus) {
            if choix.is_some_and(|c| !noms.designe(c, pile.tache)) {
                continue;
            }
            match pile.etat() {
                Etat::Repos => p.repos += 1,
                _ => p.racine.ajouter(chemin(pile, noms), 1),
            }
        }
        p
    }

    /// Le profil au format plié.
    pub fn plier(&self, sortie: &mut dyn Write) -> io::Result<()> {
        self.racine.plier(&mut vec![], sortie)
    }
}

/// Ce qui manque à une pile, dit à la place de ce qui manque.
fn manque(etat: Etat) -> Option<&'static str> {
    match etat {
        Etat::Incomplete => Some("[pile incomplete]"),
        Etat::Tronquee => Some("[pile tronquee]"),
        Etat::Complete | Etat::Programme | Etat::Repos => None,
    }
}

/// Un nom qui dit un manque, pas une fonction.
pub fn est_un_manque(nom: &str) -> bool {
    [Etat::Incomplete, Etat::Tronquee].into_iter().any(|e| manque(e) == Some(nom))
}

/// Le chemin d'une pile, de la tâche à la fonction interrompue.
///
/// La tâche par son seul nom, sans numéro : les huit fils « HTTP Client »
/// font un seul groupe. `--tache` en isole un.
fn chemin(pile: &Pile, noms: &Nommeur) -> Vec<String> {
    let tache = match noms.taches.get(&pile.tache) {
        Some(i) => lisible(i.octets_du_nom()),
        None => noms.nom_de_tache(pile.tache),
    };
    let mut c = vec![tache];
    c.extend(manque(pile.etat()).map(String::from));
    c.extend((pile.etat() == Etat::Programme).then(|| PROGRAMME.into()));
    c.extend(pile.adresses().rev().map(|a| noms.fonction(a)));
    c
}
