//! La copie de la trace : un dossier, une région de mémoire par fichier.
//!
//! La copie se fait en deux temps, la machine arrêtée d'un bout à l'autre
//! (`stop` au moniteur de QEMU) :
//!   1. le descripteur, dont l'adresse est dans l'ELF du noyau ;
//!   2. ce qu'il désigne : les blocs des anneaux (événements et piles) et la
//!      table des noms.
//!      `regions` en fait la liste, une commande `pmemsave` chacune.
//!
//! Rien d'autre n'est copié. Prendre toute la mémoire serait plus simple (une
//! commande, pas de second temps), mais emporterait celle des programmes,
//! dont le jeton de `claude`.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::Path;
use trace::anneau::{Geometrie, OCTETS_PAR_BLOC, Place};
use trace::descripteur::{Anneau, Entete, Processeur, Refus};
use trace::evenement::{self, Evenement};
use trace::noms::{self, Identite};
use trace::pile::{self, Pile};

/// Le fichier du descripteur, dans le dossier de la copie.
pub const DESCRIPTEUR: &str = "descripteur.bin";
const NOMS: &str = "noms.bin";

/// Une région de mémoire physique à copier.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Region {
    pub adresse: u64,
    pub octets: u64,
    /// Le fichier où la mettre, dans le dossier de la copie.
    pub fichier: String,
}

/// Pourquoi une copie ne se lit pas.
#[derive(Debug)]
pub enum Erreur {
    Descripteur(Refus),
    Fichier(String, io::Error),
    Taille { fichier: String, octets: usize, attendus: u64 },
}

impl fmt::Display for Erreur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Erreur::Descripteur(r) => r.fmt(f),
            Erreur::Fichier(nom, e) => write!(f, "{nom} : {e}"),
            Erreur::Taille { fichier, octets, attendus } => {
                write!(f, "{fichier} : {octets} octets au lieu de {attendus} (copie interrompue ?)")
            }
        }
    }
}

impl From<Refus> for Erreur {
    fn from(r: Refus) -> Erreur {
        Erreur::Descripteur(r)
    }
}

/// Ce qu'un anneau contenait : des événements, ou des piles.
pub struct AnneauLu<T> {
    /// Dans l'ordre du temps.
    pub lus: Vec<T>,
    /// Combien ont été perdus, l'anneau étant plein.
    pub perdus: u64,
    /// Combien étaient rangés avant un plus ancien qu'eux : une interruption
    /// tombée entre la réservation d'une place et la lecture du TSC. C'est
    /// normal, et remis dans l'ordre.
    pub reclasses: usize,
    /// Les places réservées dont l'écrivain n'a pas fini.
    pub inachevees: usize,
    /// Les places qui ne contiennent rien de connu : leurs numéros.
    pub illisibles: Vec<u64>,
    /// Les places jamais réservées qui ne sont pourtant pas nulles.
    pub sales: usize,
}

/// Une trace relue.
pub struct Copie {
    pub entete: Entete,
    /// Les événements, un anneau par processeur.
    pub anneaux: Vec<AnneauLu<Evenement>>,
    /// Les piles, de même ; aucun anneau si l'on n'en prenait pas.
    pub piles: Vec<AnneauLu<Pile>>,
    pub noms: HashMap<u32, Identite>,
}

/// Les octets en mots. Ceux qui ne font pas un mot entier, à la fin, sont
/// ignorés : la taille est vérifiée par ailleurs.
fn mots(octets: &[u8]) -> Vec<u64> {
    octets.as_chunks().0.iter().map(|m| u64::from_le_bytes(*m)).collect()
}

/// Les deux sortes d'anneaux, par le début du nom de leurs fichiers.
const EVENEMENTS: &str = "anneau";
const PILES: &str = "piles";

fn fichier_de_bloc(sorte: &str, p: usize, b: usize) -> String {
    format!("{sorte}-{p}-{b}.bin")
}

/// Ce qu'il faut copier après le descripteur, que voici.
pub fn regions(descripteur: &[u8]) -> Result<Vec<Region>, Erreur> {
    let m = mots(descripteur);
    let entete = Entete::lire(&m)?;
    let octets = (entete.places_de_noms * noms::MOTS * 8) as u64;
    let mut r = vec![Region { adresse: entete.noms, octets, fichier: NOMS.into() }];
    for p in 0..entete.processeurs {
        let Processeur { evenements, piles } = Processeur::lire(&m, &entete, p)?;
        let blocs_de_piles = entete.piles.map_or(0, |x| x.blocs);
        for (sorte, anneau, blocs) in [(EVENEMENTS, evenements, entete.blocs), (PILES, piles, blocs_de_piles)] {
            for (b, &adresse) in anneau.blocs[..blocs].iter().enumerate() {
                r.push(Region { adresse, octets: OCTETS_PAR_BLOC, fichier: fichier_de_bloc(sorte, p, b) });
            }
        }
    }
    Ok(r)
}

impl Copie {
    /// Relit la copie rangée dans `dossier`.
    pub fn charger(dossier: &Path) -> Result<Copie, Erreur> {
        Copie::lire(&mut |fichier| std::fs::read(dossier.join(fichier)))
    }

    /// Relit une copie dont `source` rend chaque fichier (un dossier, ou la
    /// mémoire des tests).
    pub fn lire(source: &mut dyn FnMut(&str) -> io::Result<Vec<u8>>) -> Result<Copie, Erreur> {
        let mut prendre = |fichier: &str| source(fichier).map_err(|e| Erreur::Fichier(fichier.into(), e));
        let descripteur = prendre(DESCRIPTEUR)?;
        let mut fichiers = HashMap::new();
        for r in regions(&descripteur)? {
            let octets = prendre(&r.fichier)?;
            if octets.len() as u64 != r.octets {
                return Err(Erreur::Taille { fichier: r.fichier, octets: octets.len(), attendus: r.octets });
            }
            fichiers.insert(r.fichier, mots(&octets));
        }
        let descripteur = mots(&descripteur);
        let entete = Entete::lire(&descripteur)?;
        let (mut anneaux, mut piles) = (vec![], vec![]);
        for p in 0..entete.processeurs {
            let processeur = Processeur::lire(&descripteur, &entete, p)?;
            let blocs = |sorte, combien| (0..combien).map(|b| &fichiers[&fichier_de_bloc(sorte, p, b)][..]).collect::<Vec<_>>();
            let g = geometrie(evenement::MOTS, entete.blocs, &entete)?;
            anneaux.push(AnneauLu::lire(&g, &blocs(EVENEMENTS, entete.blocs), &processeur.evenements, Evenement::lire, |e| e.tsc));
            if let Some(x) = entete.piles {
                let g = geometrie(pile::MOTS, x.blocs, &entete)?;
                piles.push(AnneauLu::lire(&g, &blocs(PILES, x.blocs), &processeur.piles, Pile::lire, |p| p.tsc));
            }
        }
        let noms = fichiers[NOMS].as_chunks().0.iter().filter_map(|m| Identite::lire(*m)).map(|i| (i.tache, i)).collect();
        Ok(Copie { entete, anneaux, piles, noms })
    }

    /// Tous les événements, du plus ancien au plus récent, avec leur
    /// processeur. À TSC égal, l'ordre de chaque processeur est gardé.
    pub fn dans_l_ordre(&self) -> Vec<(usize, &Evenement)> {
        let mut tous: Vec<_> =
            self.anneaux.iter().enumerate().flat_map(|(p, a)| a.lus.iter().map(move |e| (p, e))).collect();
        tous.sort_by_key(|(_, e)| e.tsc);
        tous
    }
}

fn geometrie(mots: usize, blocs: usize, entete: &Entete) -> Result<Geometrie, Refus> {
    Geometrie::new(mots, blocs, entete.plein).ok_or(Refus::Champ("blocs par anneau", blocs as u64))
}

impl<T> AnneauLu<T> {
    /// Relit un anneau à places de `N` mots, que `lire` décode, et dont
    /// `tsc` rend la date.
    fn lire<const N: usize>(
        g: &Geometrie,
        blocs: &[&[u64]],
        anneau: &Anneau,
        lire: fn([u64; N], u16) -> Place<T>,
        tsc: fn(&T) -> u64,
    ) -> AnneauLu<T> {
        let tete = anneau.tete;
        let mut lu =
            AnneauLu { lus: vec![], perdus: g.perdus(tete), reclasses: 0, inachevees: 0, illisibles: vec![], sales: 0 };
        let place = |n: u64| {
            let e = g.place(n)?;
            let mots: [u64; N] = blocs[e.bloc][e.mot..e.mot + N].try_into().ok()?;
            Some((mots, e.tour))
        };
        for n in g.presents(tete) {
            match place(n).map(|(mots, tour)| lire(mots, tour)) {
                Some(Place::Ecrite(e)) => lu.lus.push(e),
                Some(Place::Inachevee) => lu.inachevees += 1,
                Some(Place::Illisible) | None => lu.illisibles.push(n),
            }
        }
        // Au premier tour, tout ce qui suit la tête n'a jamais servi.
        for n in tete..g.capacite() {
            lu.sales += place(n).is_some_and(|(mots, _)| mots != [0; N]) as usize;
        }
        lu.reclasses = lu.lus.windows(2).filter(|w| tsc(&w[1]) < tsc(&w[0])).count();
        // Un tri stable : à TSC égal, l'ordre des réservations.
        lu.lus.sort_by_key(tsc);
        lu
    }
}
