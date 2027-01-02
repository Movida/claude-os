//! Le descripteur : le point de départ de l'hôte.
//!
//! C'est une variable statique du noyau. L'hôte trouve son adresse dans
//! l'ELF (`nm`), la copie, et y lit tout le reste : où sont les anneaux en
//! mémoire physique, jusqu'où ils sont remplis, comment convertir le TSC.
//! Le noyau n'a rien à dire, rien à afficher : s'il est figé, la trace se
//! lit quand même.
//!
//! ```text
//! mots 0 à 31                    l'en-tête
//! mots 32 + 16 p, 16 mots        les anneaux du processeur p :
//!     mot 0                        la tête des événements, que `xadd` avance
//!     mot 1                        la tête des piles, de même
//!     mots 2 à 7                   (libres)
//!     mots 8 à 11                  l'adresse physique de chaque bloc des
//!                                  événements
//!     mots 12 à 15                 celle de chaque bloc des piles
//! ```
//!
//! Les têtes d'un processeur ont leur ligne de cache (64 octets, 8 mots) :
//! elles sont écrites à chaque événement, et deux processeurs qui écriraient
//! sur la même ligne se la reprendraient sans cesse. Le noyau aligne donc le
//! descripteur sur 64 octets. Les adresses, lues à chaque événement mais
//! jamais changées, sont sur la suivante.
//!
//! L'ORDRE, à l'allumage : les processeurs, l'en-tête, et la MAGIE en tout
//! dernier (le mot 0). Sans elle, l'hôte dit « pas allumée » au lieu de lire
//! un descripteur à moitié rempli.
//!
//! LE TEMPS. Une ANCRE est un couple (TSC, nanosecondes) pris au même
//! moment. Deux ancres éloignées donnent la pente, donc la conversion, plus
//! juste que la fréquence mesurée au démarrage. La première est prise à
//! l'allumage, la seconde rafraîchie chaque seconde par le tic. Mais une
//! ancre a deux mots, et la machine peut s'arrêter entre les deux écritures :
//! l'hôte lirait le TSC de maintenant avec l'heure d'il y a une seconde, une
//! pente fausse, et rien ne le dirait. Il y a donc deux places pour l'ancre
//! récente, et un mot qui dit laquelle est bonne : on écrit dans l'autre,
//! puis on le bascule (`prochaine_ancre`). C'est le `seqcount_latch` de
//! Linux, celui de son horloge lisible depuis un NMI.

use crate::anneau::{BLOCS_MAX, Plein};
use core::fmt;

/// « os-trace », lu dans l'ordre des octets.
pub const MAGIE: u64 = u64::from_le_bytes(*b"os-trace");
/// À changer avec le format. L'hôte n'en lit qu'une, la sienne : le noyau et
/// l'outil sortent du même commit, il n'y a pas d'ancienne trace à relire.
pub const VERSION: u64 = 2;

/// Le plus grand nombre de processeurs que le descripteur sait décrire.
pub const PROCESSEURS_MAX: usize = 64;
/// Le build-id, 32 octets au plus (20 pour un SHA-1, 8 pour le défaut de
/// lld).
pub const BUILD_ID_MAX: usize = 32;

pub const MOTS_ENTETE: usize = 32;
pub const MOTS_PROCESSEUR: usize = 16;
/// La taille du descripteur, en mots.
pub const MOTS: usize = MOTS_ENTETE + PROCESSEURS_MAX * MOTS_PROCESSEUR;

/// Le mot qui dit laquelle des ancres récentes est bonne : 0, aucune
/// encore ; 1 ou 2. Le seul mot de l'en-tête qui change en marche, avec les
/// ancres elles-mêmes.
pub const MOT_ANCRE_VALABLE: usize = 14;
/// Les ancres : celle de l'allumage, puis les deux récentes, deux mots
/// chacune.
const MOT_ANCRES: usize = 16;
/// Les piles : les blocs de leurs anneaux (0 : on n'en prend pas), et leur
/// fréquence.
const MOT_PILES: usize = 22;

/// Dans les mots d'un processeur, le premier des adresses de ses blocs
/// d'événements, et le premier de celles de ses blocs de piles.
const MOT_BLOCS: usize = 8;
const MOT_BLOCS_DES_PILES: usize = 12;

/// Le plus de piles par seconde qu'on puisse demander : à une microseconde
/// l'une de l'autre, il ne resterait déjà plus rien à observer.
pub const HZ_MAX: u32 = 1_000_000;

/// Où écrire la prochaine ancre récente (deux mots, le TSC puis les
/// nanosecondes), et ce qu'il faut mettre ensuite dans `MOT_ANCRE_VALABLE`,
/// dont `valable` est la valeur actuelle.
pub const fn prochaine_ancre(valable: u64) -> (usize, u64) {
    let suivante = if valable == 1 { 2 } else { 1 };
    (MOT_ANCRES + 2 * suivante as usize, suivante)
}

/// Le premier mot du processeur `p` : la tête de ses événements.
#[inline]
pub const fn mot_de_tete(p: usize) -> usize {
    MOTS_ENTETE + p * MOTS_PROCESSEUR
}

/// Où est l'adresse physique du bloc `b` des événements du processeur `p`.
/// L'écrivain la lit ici même à chaque événement, sur la ligne de cache qui
/// suit celle de la tête : en garder une copie ailleurs ferait deux vérités.
#[inline]
pub const fn mot_de_bloc(p: usize, b: usize) -> usize {
    mot_de_tete(p) + MOT_BLOCS + b
}

/// La tête des piles du processeur `p`.
#[inline]
pub const fn mot_de_tete_des_piles(p: usize) -> usize {
    mot_de_tete(p) + 1
}

/// Où est l'adresse physique du bloc `b` des piles du processeur `p`.
#[inline]
pub const fn mot_de_bloc_des_piles(p: usize, b: usize) -> usize {
    mot_de_tete(p) + MOT_BLOCS_DES_PILES + b
}

/// L'empreinte que l'éditeur de liens met dans l'ELF (`--build-id`). Le
/// noyau la recopie ici : l'hôte refuse de nommer les adresses d'une trace
/// avec les symboles d'un autre noyau, ce qui donnerait des noms faux et
/// plausibles.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BuildId {
    octets: [u8; BUILD_ID_MAX],
    longueur: usize,
}

impl BuildId {
    /// `None` : vide, ou trop long.
    pub fn new(octets: &[u8]) -> Option<BuildId> {
        let mut b = BuildId { octets: [0; BUILD_ID_MAX], longueur: octets.len() };
        if octets.is_empty() {
            return None;
        }
        b.octets.get_mut(..octets.len())?.copy_from_slice(octets);
        Some(b)
    }

    pub fn octets(&self) -> &[u8] {
        &self.octets[..self.longueur]
    }
}

impl fmt::Display for BuildId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.octets().iter().try_for_each(|o| write!(f, "{o:02x}"))
    }
}

/// Le même instant, lu sur deux horloges.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ancre {
    pub tsc: u64,
    pub ns: u64,
}

/// L'en-tête du descripteur.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entete {
    pub build_id: BuildId,
    /// La fréquence mesurée au démarrage ; 0 : inconnue.
    pub tsc_khz: u64,
    /// Le TSC avance à une fréquence constante.
    pub tsc_constant: bool,
    /// Les TSC des processeurs disent la même heure.
    pub tsc_accordes: bool,
    pub plein: Plein,
    /// Les familles notées (`Famille::bit`).
    pub masque: u64,
    pub processeurs: usize,
    /// Les blocs de chaque anneau d'événements.
    pub blocs: usize,
    /// L'échantillonneur, s'il est allumé.
    pub piles: Option<Piles>,
    /// La table des noms : son adresse physique, et ses places (une
    /// puissance de deux).
    pub noms: u64,
    pub places_de_noms: usize,
    /// L'ancre de l'allumage, et la dernière prise depuis.
    pub allumage: Ancre,
    pub recente: Option<Ancre>,
}

/// Les réglages de l'échantillonneur.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Piles {
    /// Les blocs de chaque anneau de piles.
    pub blocs: usize,
    /// Combien d'échantillons par seconde et par processeur on a DEMANDÉS.
    /// L'hôte les compare à ceux qu'il trouve : une source qui en perd (un
    /// hyperviseur, une machine chargée) se voit.
    pub hz: u32,
}

/// Un anneau d'un processeur.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Anneau {
    /// Le nombre de places réservées depuis l'allumage.
    pub tete: u64,
    /// L'adresse physique de chaque bloc ; 0 au-delà de ceux qu'il a.
    pub blocs: [u64; BLOCS_MAX],
}

/// Les anneaux d'un processeur.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Processeur {
    pub evenements: Anneau,
    /// Vide si l'on ne prend pas de piles.
    pub piles: Anneau,
}

/// Pourquoi l'hôte refuse un descripteur. Sans accents, comme tout ce que
/// disent nos outils.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refus {
    /// Moins de mots qu'il n'en faut.
    Tronque(usize),
    /// La magie est nulle : le noyau n'a jamais allumé la trace.
    Eteinte,
    Magie(u64),
    Version(u64),
    /// Un champ dont la valeur est impossible.
    Champ(&'static str, u64),
}

impl fmt::Display for Refus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refus::Tronque(n) => write!(f, "descripteur tronque : {n} mots au lieu de {MOTS}"),
            Refus::Eteinte => write!(f, "la trace n'a pas ete allumee (descripteur vide)"),
            Refus::Magie(m) => write!(f, "ce n'est pas un descripteur de trace (magie {m:#x})"),
            Refus::Version(v) => write!(f, "format de trace {v}, cet outil lit le format {VERSION}"),
            Refus::Champ(nom, v) => write!(f, "descripteur abime : {nom} = {v:#x}"),
        }
    }
}

const CONSTANT: u64 = 1 << 0;
const ACCORDES: u64 = 1 << 1;
const SARRETER: u64 = 1 << 2;

impl Entete {
    /// Les mots de l'en-tête. Le mot 0 (la magie) s'écrit en dernier.
    pub fn coder(&self) -> [u64; MOTS_ENTETE] {
        let mut m = [0; MOTS_ENTETE];
        m[0] = MAGIE;
        m[1] = VERSION;
        m[2] = self.build_id.longueur as u64;
        for (i, o) in self.build_id.octets.iter().enumerate() {
            m[3 + i / 8] |= (*o as u64) << (8 * (i % 8));
        }
        m[7] = if self.tsc_constant { CONSTANT } else { 0 }
            | if self.tsc_accordes { ACCORDES } else { 0 }
            | if self.plein == Plein::SArreter { SARRETER } else { 0 };
        m[8] = self.tsc_khz;
        m[9] = self.masque;
        m[10] = self.processeurs as u64;
        m[11] = self.blocs as u64;
        m[12] = self.noms;
        m[13] = self.places_de_noms as u64;
        [m[MOT_ANCRES], m[MOT_ANCRES + 1]] = [self.allumage.tsc, self.allumage.ns];
        if let Some(a) = self.recente {
            let (mot, valable) = prochaine_ancre(0);
            [m[mot], m[mot + 1]] = [a.tsc, a.ns];
            m[MOT_ANCRE_VALABLE] = valable;
        }
        if let Some(p) = self.piles {
            [m[MOT_PILES], m[MOT_PILES + 1]] = [p.blocs as u64, p.hz as u64];
        }
        m
    }

    /// Relit l'en-tête d'un descripteur copié. Chaque champ dont dépend une
    /// adresse ou une taille est vérifié : une copie abîmée est refusée avec
    /// sa raison, elle ne fait pas lire n'importe quoi.
    pub fn lire(m: &[u64]) -> Result<Entete, Refus> {
        if m.len() < MOTS {
            return Err(Refus::Tronque(m.len()));
        }
        match m[0] {
            MAGIE => {}
            0 => return Err(Refus::Eteinte),
            autre => return Err(Refus::Magie(autre)),
        }
        if m[1] != VERSION {
            return Err(Refus::Version(m[1]));
        }
        let mut octets = [0; BUILD_ID_MAX];
        for (i, o) in octets.iter_mut().enumerate() {
            *o = (m[3 + i / 8] >> (8 * (i % 8))) as u8;
        }
        let build_id = usize::try_from(m[2])
            .ok()
            .and_then(|n| BuildId::new(octets.get(..n)?))
            .ok_or(Refus::Champ("longueur du build-id", m[2]))?;
        if m[7] & !(CONSTANT | ACCORDES | SARRETER) != 0 {
            return Err(Refus::Champ("drapeaux", m[7]));
        }
        if !(1..=PROCESSEURS_MAX as u64).contains(&m[10]) {
            return Err(Refus::Champ("nombre de processeurs", m[10]));
        }
        if !matches!(m[11], 1 | 2 | 4) {
            return Err(Refus::Champ("blocs par anneau", m[11]));
        }
        let piles = match m[MOT_PILES] {
            0 => None,
            n @ (1 | 2 | 4) => Some(Piles { blocs: n as usize, hz: frequence(m[MOT_PILES + 1])? }),
            n => return Err(Refus::Champ("blocs par anneau de piles", n)),
        };
        adresse("adresse des noms", m[12])?;
        if !m[13].is_power_of_two() || m[13] > 1 << 20 {
            return Err(Refus::Champ("places de noms", m[13]));
        }
        let ancre = |i: usize| Ancre { tsc: m[MOT_ANCRES + 2 * i], ns: m[MOT_ANCRES + 2 * i + 1] };
        let recente = match m[MOT_ANCRE_VALABLE] {
            0 => None,
            i @ (1 | 2) => Some(ancre(i as usize)),
            i => return Err(Refus::Champ("ancre valable", i)),
        };
        Ok(Entete {
            build_id,
            tsc_khz: m[8],
            tsc_constant: m[7] & CONSTANT != 0,
            tsc_accordes: m[7] & ACCORDES != 0,
            plein: if m[7] & SARRETER != 0 { Plein::SArreter } else { Plein::Ecraser },
            masque: m[9],
            processeurs: m[10] as usize,
            blocs: m[11] as usize,
            piles,
            noms: m[12],
            places_de_noms: m[13] as usize,
            allumage: ancre(0),
            recente,
        })
    }
}

impl Processeur {
    /// Les mots du processeur, à écrire à partir de `mot_de_tete(p)`.
    pub fn coder(&self) -> [u64; MOTS_PROCESSEUR] {
        let mut m = [0; MOTS_PROCESSEUR];
        [m[0], m[1]] = [self.evenements.tete, self.piles.tete];
        m[MOT_BLOCS..MOT_BLOCS_DES_PILES].copy_from_slice(&self.evenements.blocs);
        m[MOT_BLOCS_DES_PILES..].copy_from_slice(&self.piles.blocs);
        m
    }

    /// Les anneaux du processeur `p` d'un descripteur entier, dont `entete`
    /// est l'en-tête.
    pub fn lire(m: &[u64], entete: &Entete, p: usize) -> Result<Processeur, Refus> {
        let m = m.get(mot_de_tete(p)..mot_de_tete(p) + MOTS_PROCESSEUR).ok_or(Refus::Tronque(m.len()))?;
        let anneau = |tete: usize, adresses: usize, blocs: usize| {
            let mut a = Anneau { tete: m[tete], ..Anneau::default() };
            for (i, b) in a.blocs.iter_mut().take(blocs).enumerate() {
                *b = adresse("adresse d'un bloc", m[adresses + i])?;
            }
            Ok(a)
        };
        Ok(Processeur {
            evenements: anneau(0, MOT_BLOCS, entete.blocs)?,
            piles: entete.piles.map_or(Ok(Anneau::default()), |piles| anneau(1, MOT_BLOCS_DES_PILES, piles.blocs))?,
        })
    }
}

/// Une fréquence d'échantillonnage possible.
fn frequence(hz: u64) -> Result<u32, Refus> {
    if hz == 0 || hz > HZ_MAX as u64 { Err(Refus::Champ("frequence des piles", hz)) } else { Ok(hz as u32) }
}

/// Une adresse physique plausible : ni nulle, ni de travers, ni au-delà des
/// 52 bits de x86_64.
fn adresse(nom: &'static str, a: u64) -> Result<u64, Refus> {
    if a == 0 || a % 4096 != 0 || a >> 52 != 0 { Err(Refus::Champ(nom, a)) } else { Ok(a) }
}
