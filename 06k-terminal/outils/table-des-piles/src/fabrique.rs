//! De l'ELF à la table : chaque octet du code a sa règle, ou un aveu.
//!
//! Le code se partage en trois :
//!   - ce qu'une description de `.eh_frame` couvre : le compilateur, et
//!     l'assembleur annoté ;
//!   - les fonctions déclarées (`STT_FUNC`) sans description, celles de la
//!     bibliothèque `core` : déduites de leurs instructions ;
//!   - le reste, entre deux : du remplissage, et rien d'autre. S'il y a là du
//!     code, c'est de l'assembleur que personne n'a décrit : un problème.

use crate::cfi::{self, Description};
use crate::deduction::{Analyse, Code, Probleme, analyser, peut_revenir};
use crate::elf::{Elf, Section};
use crate::instructions;
use std::collections::{BTreeSet, HashSet};
use trace::table::{MOTS_ENTETE, Regle, coder_entete, coder_ligne};

/// La table, et comment on y est arrivé.
#[derive(Default)]
pub struct Table {
    /// Ses lignes, par adresse ; la dernière est la fin du code.
    pub lignes: Vec<(u64, Regle)>,
    /// Ce qui empêche d'y croire, par adresse.
    pub problemes: Vec<(u64, Probleme)>,
    /// Les morceaux de code décrits, et ceux qu'on a dû déduire.
    pub decrits: usize,
    pub deduits: usize,
    /// Combien d'instructions en tout, et combien d'entre elles étaient dans
    /// un trou de la description.
    pub instructions: usize,
    pub trous: usize,
}

/// Fabrique la table de tout le code de `elf`. `tout_deduire` : voir
/// `deduction::analyser`.
pub fn fabriquer(elf: &Elf, tout_deduire: bool) -> Result<Table, String> {
    let descriptions = match elf.section(".eh_frame") {
        Some(s) => cfi::lire(s)?,
        None => return Err("pas de .eh_frame : -C force-unwind-tables=yes, et la garder a l'edition de liens".into()),
    };
    let morceaux = morceaux(elf, &descriptions);
    if morceaux.is_empty() {
        return Err("pas de code".into());
    }
    // D'abord, celles qui ne reviennent pas : l'analyse de leurs appelants en
    // dépend.
    let sans_retour = morceaux.iter().flat_map(|(_, m)| m).filter(|m| !peut_revenir(m.debut, m.octets)).map(|m| m.debut).collect();
    let mut t = Table::default();
    let mut sorties = Vec::new();
    for (section, morceaux) in &morceaux {
        t.section(elf, section, morceaux, &sans_retour, tout_deduire, &mut sorties);
    }
    // Un saut d'une fonction à une autre : la seconde doit trouver la pile
    // qu'elle attend.
    for (de, vers, trouvee) in sorties {
        let attendue = t.regle(vers);
        if trouvee != attendue && trouvee != Regle::Racine {
            t.problemes.push((de, Probleme::MauvaiseEntree { attendue, trouvee }));
        }
    }
    t.problemes.sort_by_key(|p| p.0);
    t.lignes.dedup_by_key(|l| l.1);
    Ok(t)
}

/// Un morceau de code : une description et ce qu'elle couvre, ou une fonction
/// qui n'en a pas.
struct Morceau<'a> {
    debut: u64,
    octets: &'a [u8],
    description: Option<&'a Description>,
}

/// Les sections de code, par adresse, et les morceaux de chacune, qui ne se
/// recouvrent pas.
fn morceaux<'a>(elf: &'a Elf, descriptions: &'a [Description]) -> Vec<(&'a Section<'a>, Vec<Morceau<'a>>)> {
    let mut sections: Vec<_> = elf.sections.iter().filter(|s| s.code && !s.octets.is_empty()).collect();
    sections.sort_by_key(|s| s.adresse);
    let des_descriptions = descriptions.iter().map(|d| (d.debut, d.fin, Some(d)));
    let fonctions = elf.symboles.iter().filter(|f| f.fonction).map(|f| (f.adresse, f.adresse.saturating_add(f.taille), None));
    let mut tous: Vec<_> = des_descriptions.chain(fonctions).collect();
    // Une description passe devant la fonction qu'elle décrit.
    tous.sort_by_key(|m| (m.0, m.2.is_none()));
    let dans = |s: &'a Section| {
        let mut ici = s.adresse;
        let morceaux = tous.iter().filter_map(|&(debut, fin, description)| {
            // Déjà couvert : la fonction d'une description, ou deux noms pour
            // les mêmes octets.
            let place = |a: u64| usize::try_from(a.checked_sub(s.adresse)?).ok();
            let octets = s.octets.get(place(debut)?..place(fin)?).filter(|o| !o.is_empty() && ici <= debut)?;
            ici = fin;
            Some(Morceau { debut, octets, description })
        });
        (s, morceaux.collect())
    };
    sections.into_iter().map(dans).collect()
}

impl Table {
    fn regle(&self, adresse: u64) -> Regle {
        let i = self.lignes.partition_point(|l| l.0 <= adresse);
        self.lignes[..i].last().map_or(Regle::Inconnue, |l| l.1)
    }

    fn section(
        &mut self,
        elf: &Elf,
        s: &Section,
        morceaux: &[Morceau],
        sans_retour: &HashSet<u64>,
        tout_deduire: bool,
        sorties: &mut Vec<(u64, u64, Regle)>,
    ) {
        let mut ici = s.adresse;
        for &Morceau { debut, octets, description } in morceaux {
            self.entre_deux(elf, s, ici, debut);
            let a = analyser(&Code { debut, octets, description, sans_retour }, tout_deduire);
            *if description.is_some() { &mut self.decrits } else { &mut self.deduits } += 1;
            self.ajouter(a, sorties);
            ici = debut + octets.len() as u64;
        }
        let fin = s.adresse + s.octets.len() as u64;
        self.entre_deux(elf, s, ici, fin);
        self.lignes.push((fin, Regle::Inconnue));
    }

    fn ajouter(&mut self, a: Analyse, sorties: &mut Vec<(u64, u64, Regle)>) {
        self.instructions += a.regles.len();
        self.trous += a.trous;
        self.lignes.extend(a.regles);
        self.problemes.extend(a.problemes);
        sorties.extend(a.sorties);
    }

    /// Ce qu'il y a entre deux morceaux : du remplissage, ou du code oublié.
    /// Un problème par étiquette, pour que l'auteur sache quoi décrire.
    fn entre_deux(&mut self, elf: &Elf, s: &Section, debut: u64, fin: u64) {
        if debut == fin {
            return;
        }
        self.lignes.push((debut, Regle::Inconnue));
        let etiquettes = elf.symboles.iter().map(|e| e.adresse).filter(|a| (debut..fin).contains(a));
        let bornes: Vec<u64> = BTreeSet::from_iter(etiquettes.chain([debut, fin])).into_iter().collect();
        for b in bornes.windows(2) {
            let mut a = b[0];
            while a < b[1] {
                match instructions::lire(&s.octets[(a - s.adresse) as usize..(b[1] - s.adresse) as usize], a) {
                    Some(i) if i.remplissage => a += i.longueur,
                    _ => break,
                }
            }
            if a < b[1] {
                self.problemes.push((a, Probleme::SansDescription(b[1] - a)));
            }
        }
    }

    /// Les mots de la table, au format de `trace::table`.
    pub fn mots(&self) -> Result<Vec<u64>, String> {
        let base = self.lignes.first().ok_or("table vide")?.0;
        let combien = self.lignes.len().try_into().map_err(|_| "trop de lignes")?;
        let mut mots = Vec::with_capacity(MOTS_ENTETE + self.lignes.len());
        mots.extend(coder_entete(base, combien));
        for (a, r) in &self.lignes {
            let ecart = u32::try_from(a - base).map_err(|_| "plus de 4 Gio de code")?;
            mots.push(coder_ligne(ecart, *r).ok_or_else(|| format!("{a:#x} : \"{r}\" ne se code pas"))?);
        }
        Ok(mots)
    }
}
