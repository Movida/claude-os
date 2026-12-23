//! La trace en texte : ce que chaque processeur a fait, une ligne par
//! événement, puis une ligne par appel système.

use crate::copie::Copie;
use crate::noms::Nommeur;
use crate::temps::{Horloge, Microsecondes};
use std::collections::HashMap;
use std::io::{self, Write};
use trace::evenement::{Dit, Evenement, Fait, Resultat};

/// Une ligne par événement, tous processeurs mêlés dans l'ordre du temps.
/// `choix` : seulement les événements de cette tâche (`Nommeur::designe`),
/// et ceux qui parlent d'elle (la bascule vers elle, son réveil).
pub fn chronologie(copie: &Copie, noms: &Nommeur, choix: Option<&str>, sortie: &mut dyn Write) -> io::Result<()> {
    let horloge = Horloge::new(&copie.entete);
    writeln!(sortie, "# {:>13} {:>4}  {:<24} evenement", "temps (us)", "proc", "tache")?;
    for (p, e) in copie.dans_l_ordre() {
        let autre = match e.fait {
            Fait::Bascule { vers, .. } => Some(vers),
            Fait::Reveil { tache, .. } => Some(tache),
            _ => None,
        };
        if choix.is_some_and(|c| !noms.designe(c, e.tache) && !autre.is_some_and(|t| noms.designe(c, t))) {
            continue;
        }
        let temps = Microsecondes(horloge.instant(e.tsc));
        writeln!(sortie, "{temps:>15} {p:>4}  {:<24} {}", noms.nom_de_tache(e.tache), Dit(&e.fait, noms))?;
    }
    Ok(())
}

/// Un appel système, de son entrée à son résultat.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Appel {
    pub tache: u32,
    pub numero: u32,
    /// Le TSC de l'entrée. `None` : elle est d'avant la trace, ou perdue.
    pub entree: Option<u64>,
    /// Le TSC de la sortie, et le résultat. `None` : pas encore sorti (il
    /// dort, ou c'est `exit`).
    pub sortie: Option<(u64, i64)>,
}

impl Appel {
    /// Sa durée en cycles, sommeil compris, si l'on a vu ses deux bouts.
    pub fn duree(&self) -> Option<u64> {
        Some(self.sortie?.0.saturating_sub(self.entree?))
    }
}

/// Les appels de la trace, dans l'ordre où ils ont commencé (ou fini, pour
/// ceux dont on n'a pas vu le début).
pub fn appels<'a>(evenements: impl Iterator<Item = &'a Evenement>) -> Vec<Appel> {
    let mut appels: Vec<Appel> = vec![];
    // Là où chaque tâche est entrée : une seule à la fois.
    let mut en_cours: HashMap<u32, usize> = HashMap::new();
    for e in evenements {
        let tache = e.tache;
        match e.fait {
            Fait::AppelEntree { numero } => {
                en_cours.insert(tache, appels.len());
                appels.push(Appel { tache, numero, entree: Some(e.tsc), sortie: None });
            }
            Fait::AppelSortie { numero, resultat } => {
                let sortie = Some((e.tsc, resultat));
                match en_cours.remove(&tache).filter(|&i| appels[i].numero == numero) {
                    Some(i) => appels[i].sortie = sortie,
                    None => appels.push(Appel { tache, numero, entree: None, sortie }),
                }
            }
            _ => {}
        }
    }
    appels
}

/// Les appels de la trace, ou d'une tâche.
fn choisis(copie: &Copie, noms: &Nommeur, choix: Option<&str>) -> Vec<Appel> {
    let mut a = appels(copie.dans_l_ordre().into_iter().map(|(_, e)| e));
    a.retain(|a| choix.is_none_or(|c| noms.designe(c, a.tache)));
    a
}

/// Une ligne par appel, à la façon de `strace -f -T`, sans les arguments :
/// la trace ne les garde pas, ils pourraient montrer ce qu'un programme a en
/// mémoire.
pub fn liste_des_appels(copie: &Copie, noms: &Nommeur, choix: Option<&str>, sortie: &mut dyn Write) -> io::Result<()> {
    let horloge = Horloge::new(&copie.entete);
    writeln!(sortie, "# {:>13}  {:<24} appel = resultat <duree en us>", "temps (us)", "tache")?;
    for a in choisis(copie, noms, choix) {
        let quand = a.entree.or(a.sortie.map(|s| s.0)).unwrap_or(0);
        let temps = Microsecondes(horloge.instant(quand));
        write!(sortie, "{temps:>15}  {:<24} {} = ", noms.nom_de_tache(a.tache), noms.nom_d_appel(a.numero))?;
        match a.sortie {
            Some((_, r)) => write!(sortie, "{} ", Resultat(r))?,
            None => write!(sortie, "? ")?,
        }
        match a.duree() {
            Some(d) => writeln!(sortie, "<{}>", Microsecondes::duree(horloge.duree(d)))?,
            None => writeln!(sortie, "<{}>", if a.entree.is_none() { "debut inconnu" } else { "pas revenu" })?,
        }
    }
    Ok(())
}

/// Le plus petit élément d'une liste triée que `pour_mille` millièmes
/// d'entre eux ne dépassent pas (le « rang le plus proche ») : toujours une
/// durée qui a vraiment eu lieu, pas une moyenne de deux.
fn centile(triees: &[u64], pour_mille: usize) -> u64 {
    triees[(triees.len() * pour_mille).div_ceil(1000).max(1) - 1]
}

/// Un tableau, une ligne par appel système, le plus coûteux d'abord. La
/// moyenne n'y est pas : un appel qui dort une fois une seconde la rend
/// inutile. La médiane dit le cas ordinaire, le 99e centile et le maximum
/// disent la queue.
pub fn tableau(copie: &Copie, noms: &Nommeur, choix: Option<&str>, sortie: &mut dyn Write) -> io::Result<()> {
    let horloge = Horloge::new(&copie.entete);
    let mut durees: HashMap<u32, Vec<u64>> = HashMap::new();
    let mut incomplets = 0;
    for a in choisis(copie, noms, choix) {
        match a.duree() {
            Some(d) => durees.entry(a.numero).or_default().push(horloge.duree(d)),
            None => incomplets += 1,
        }
    }
    let mut lignes: Vec<_> = durees
        .into_iter()
        .map(|(numero, mut d)| {
            d.sort_unstable();
            (d.iter().fold(0, |total: u64, d| total.saturating_add(*d)), numero, d)
        })
        .collect();
    lignes.sort_unstable_by_key(|(total, numero, _)| (std::cmp::Reverse(*total), *numero));
    writeln!(sortie, "# durees en us, sommeil compris")?;
    writeln!(
        sortie,
        "{:<24} {:>9} {:>15} {:>13} {:>13} {:>13}",
        "appel", "nombre", "total", "mediane", "99e centile", "maximum"
    )?;
    for (total, numero, d) in lignes {
        let us = Microsecondes::duree;
        writeln!(
            sortie,
            "{:<24} {:>9} {:>15} {:>13} {:>13} {:>13}",
            noms.nom_d_appel(numero),
            d.len(),
            us(total),
            us(centile(&d, 500)),
            us(centile(&d, 990)),
            us(d[d.len() - 1])
        )?;
    }
    if incomplets > 0 {
        writeln!(sortie, "# appels sans leur debut ou leur fin dans la trace, non comptes : {incomplets}")?;
    }
    Ok(())
}
