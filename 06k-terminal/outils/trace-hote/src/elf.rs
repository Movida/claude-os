//! Ce que l'outil lit dans l'ELF du noyau : son build-id, et les endroits
//! du code que la trace ne désigne que par une adresse.
//!
//! Le noyau est lié à une adresse fixe et n'est jamais relogé : les
//! pointeurs que contient le fichier sont déjà les bons, et une adresse du
//! noyau en marche se lit directement dans le fichier, par ses segments.

use trace::descripteur::BuildId;

/// La moitié haute de toute adresse du noyau, lié dans les deux derniers
/// Gio (trace::evenement::Attente::lieu n'en garde que la moitié basse).
const HAUT: u64 = 0xffff_ffff_0000_0000;

const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const NT_GNU_BUILD_ID: u32 = 3;

struct Segment {
    sorte: u32,
    /// Où il est dans le fichier et en mémoire, et sa taille dans le fichier.
    fichier: u64,
    adresse: u64,
    taille: u64,
}

pub struct Elf {
    octets: Vec<u8>,
    segments: Vec<Segment>,
}

/// Un endroit du code : un `core::panic::Location`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Lieu {
    pub fichier: String,
    pub ligne: u32,
}

/// Un nombre petit-boutiste de `N` octets, à l'octet `o`.
fn nombre<const N: usize>(octets: &[u8], o: usize) -> Option<u64> {
    let mut n = [0; 8];
    n[..N].copy_from_slice(octets.get(o..o.checked_add(N)?)?);
    Some(u64::from_le_bytes(n))
}

impl Elf {
    /// `None` : ce n'est pas un ELF x86_64.
    pub fn lire(octets: Vec<u8>) -> Option<Elf> {
        const X86_64: u64 = 62;
        if !octets.starts_with(b"\x7fELF\x02\x01") || nombre::<2>(&octets, 18)? != X86_64 {
            return None;
        }
        let debut = nombre::<8>(&octets, 32)? as usize;
        let (pas, combien) = (nombre::<2>(&octets, 54)? as usize, nombre::<2>(&octets, 56)? as usize);
        let segments = (0..combien)
            .map(|i| {
                let e = debut.checked_add(i * pas)?;
                let mot = |o: usize| nombre::<8>(&octets, e.checked_add(o)?);
                Some(Segment {
                    sorte: nombre::<4>(&octets, e)? as u32,
                    fichier: mot(8)?,
                    adresse: mot(16)?,
                    taille: mot(32)?,
                })
            })
            .collect::<Option<_>>()?;
        Some(Elf { octets, segments })
    }

    /// `n` octets du noyau à l'adresse `adresse`.
    pub fn a(&self, adresse: u64, n: u64) -> Option<&[u8]> {
        let s = self.segments.iter().find(|s| {
            s.sorte == PT_LOAD && adresse >= s.adresse && adresse - s.adresse < s.taille && n <= s.taille - (adresse - s.adresse)
        })?;
        let debut = s.fichier.checked_add(adresse - s.adresse)?;
        self.octets.get(debut as usize..debut.checked_add(n)? as usize)
    }

    /// Le build-id, dans les notes : [taille du nom, taille, sorte], le nom
    /// (« GNU »), puis l'empreinte, chacun complété à 4 octets.
    pub fn build_id(&self) -> Option<BuildId> {
        for s in self.segments.iter().filter(|s| s.sorte == PT_NOTE) {
            let fin = s.fichier.checked_add(s.taille)? as usize;
            let mut o = s.fichier as usize;
            while o < fin {
                let champ = |i: usize| nombre::<4>(&self.octets, o + 4 * i);
                let (nom, taille, sorte) = (champ(0)? as usize, champ(1)? as usize, champ(2)? as u32);
                let debut = o + 12 + nom.next_multiple_of(4);
                if sorte == NT_GNU_BUILD_ID && self.octets.get(o + 12..o + 12 + nom)? == b"GNU\0" {
                    return BuildId::new(self.octets.get(debut..debut + taille)?);
                }
                o = debut + taille.next_multiple_of(4);
            }
        }
        None
    }

    /// Le `Location` dont l'adresse finit par `lieu`.
    ///
    /// Sa forme n'est pas promise par Rust : l'adresse et la longueur du nom
    /// de fichier, la ligne, la colonne, c'est ce qu'écrit la version figée
    /// de `rustc`. Un essai (tests/symboles.rs) compile un petit noyau avec
    /// elle et y relit une ligne connue : un changement de version qui la
    /// bougerait se verrait là.
    pub fn lieu(&self, lieu: u32) -> Option<Lieu> {
        let l = self.a(HAUT | lieu as u64, 24)?;
        let (adresse, longueur) = (nombre::<8>(l, 0)?, nombre::<8>(l, 8)?);
        let fichier = std::str::from_utf8(self.a(adresse, longueur)?).ok()?.trim_end_matches('\0');
        let ligne = nombre::<4>(l, 16)? as u32;
        (!fichier.is_empty() && !fichier.contains(char::is_control)).then(|| Lieu { fichier: fichier.into(), ligne })
    }
}
