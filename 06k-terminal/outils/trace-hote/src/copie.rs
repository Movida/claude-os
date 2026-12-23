//! La copie de la trace : un dossier, une région de mémoire par fichier.
//!
//! La copie se fait en deux temps, la machine arrêtée d'un bout à l'autre
//! (`stop` au moniteur de QEMU) :
//!   1. le descripteur, dont l'adresse est dans l'ELF du noyau ;
//!   2. ce qu'il désigne : les blocs des anneaux et la table des noms.
//!      `regions` en fait la liste, une commande `pmemsave` chacune.
//!
//! Rien d'autre n'est copié. Prendre toute la mémoire serait plus simple (une
//! commande, pas de second temps), mais emporterait celle des programmes,
//! dont le jeton de `claude`.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::Path;
use trace::anneau::{Geometrie, OCTETS_PAR_BLOC};
use trace::descripteur::{Anneau, Entete, Refus};
use trace::evenement::{self, Evenement, Place};
use trace::noms::{self, Identite};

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

/// Ce qu'un anneau contenait.
#[derive(Default)]
pub struct AnneauLu {
    /// Dans l'ordre du temps.
    pub evenements: Vec<Evenement>,
    /// Combien ont été perdus, l'anneau étant plein.
    pub perdus: u64,
    /// Combien d'événements étaient rangés avant un plus ancien qu'eux : une
    /// interruption tombée entre la réservation d'une place et la lecture du
    /// TSC. C'est normal, et remis dans l'ordre.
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
    /// Un par processeur.
    pub anneaux: Vec<AnneauLu>,
    pub noms: HashMap<u32, Identite>,
}

/// Les octets en mots. Ceux qui ne font pas un mot entier, à la fin, sont
/// ignorés : la taille est vérifiée par ailleurs.
fn mots(octets: &[u8]) -> Vec<u64> {
    octets.as_chunks().0.iter().map(|m| u64::from_le_bytes(*m)).collect()
}

fn fichier_de_bloc(p: usize, b: usize) -> String {
    format!("anneau-{p}-{b}.bin")
}

/// Ce qu'il faut copier après le descripteur, que voici.
pub fn regions(descripteur: &[u8]) -> Result<Vec<Region>, Erreur> {
    let m = mots(descripteur);
    let entete = Entete::lire(&m)?;
    let octets = (entete.places_de_noms * noms::MOTS * 8) as u64;
    let mut r = vec![Region { adresse: entete.noms, octets, fichier: NOMS.into() }];
    for p in 0..entete.processeurs {
        let anneau = Anneau::lire(&m, &entete, p)?;
        for (b, &adresse) in anneau.blocs[..entete.blocs].iter().enumerate() {
            r.push(Region { adresse, octets: OCTETS_PAR_BLOC, fichier: fichier_de_bloc(p, b) });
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
        let geometrie = Geometrie::new(evenement::MOTS, entete.blocs, entete.plein)
            .ok_or(Refus::Champ("blocs par anneau", entete.blocs as u64))?;
        let mut anneaux = vec![];
        for p in 0..entete.processeurs {
            let blocs: Vec<&[u64]> = (0..entete.blocs).map(|b| &fichiers[&fichier_de_bloc(p, b)][..]).collect();
            anneaux.push(AnneauLu::lire(&geometrie, &blocs, Anneau::lire(&descripteur, &entete, p)?.tete));
        }
        let noms = fichiers[NOMS].as_chunks().0.iter().filter_map(|m| Identite::lire(*m)).map(|i| (i.tache, i)).collect();
        Ok(Copie { entete, anneaux, noms })
    }

    /// Tous les événements, du plus ancien au plus récent, avec leur
    /// processeur. À TSC égal, l'ordre de chaque processeur est gardé.
    pub fn dans_l_ordre(&self) -> Vec<(usize, &Evenement)> {
        let mut tous: Vec<_> =
            self.anneaux.iter().enumerate().flat_map(|(p, a)| a.evenements.iter().map(move |e| (p, e))).collect();
        tous.sort_by_key(|(_, e)| e.tsc);
        tous
    }
}

impl AnneauLu {
    fn lire(g: &Geometrie, blocs: &[&[u64]], tete: u64) -> AnneauLu {
        let mut lu = AnneauLu { perdus: g.perdus(tete), ..AnneauLu::default() };
        let place = |n: u64| {
            let e = g.place(n)?;
            let mots: [u64; evenement::MOTS] = blocs[e.bloc][e.mot..e.mot + evenement::MOTS].try_into().ok()?;
            Some((mots, e.tour))
        };
        for n in g.presents(tete) {
            match place(n).map(|(mots, tour)| Evenement::lire(mots, tour)) {
                Some(Place::Ecrite(e)) => lu.evenements.push(e),
                Some(Place::Inachevee) => lu.inachevees += 1,
                Some(Place::Illisible) | None => lu.illisibles.push(n),
            }
        }
        // Au premier tour, tout ce qui suit la tête n'a jamais servi.
        for n in tete..g.capacite() {
            lu.sales += place(n).is_some_and(|(mots, _)| mots != [0; evenement::MOTS]) as usize;
        }
        lu.reclasses = lu.evenements.windows(2).filter(|w| w[1].tsc < w[0].tsc).count();
        // Un tri stable : à TSC égal, l'ordre des réservations.
        lu.evenements.sort_by_key(|e| e.tsc);
        lu
    }
}
