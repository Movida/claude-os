//! Ce que l'outil lit dans l'ELF du noyau : ses sections, ses symboles.
//!
//! Le noyau est lié à une adresse fixe : les adresses du fichier sont celles
//! du noyau en marche.

/// Un curseur sur des octets. Chaque lecture rend `None` au bout, jamais une
/// panique : le fichier n'est pas à nous.
#[derive(Clone)]
pub struct Curseur<'a> {
    octets: &'a [u8],
    pub position: usize,
}

impl<'a> Curseur<'a> {
    pub fn new(octets: &'a [u8], position: usize) -> Curseur<'a> {
        Curseur { octets, position }
    }

    pub fn prendre(&mut self, n: usize) -> Option<&'a [u8]> {
        let fin = self.position.checked_add(n)?;
        let pris = self.octets.get(self.position..fin)?;
        self.position = fin;
        Some(pris)
    }

    /// Un nombre petit-boutiste de `n` octets (8 au plus).
    pub fn nombre(&mut self, n: usize) -> Option<u64> {
        let mut mot = [0; 8];
        mot.get_mut(..n)?.copy_from_slice(self.prendre(n)?);
        Some(u64::from_le_bytes(mot))
    }

    /// Le même, signé.
    pub fn signe(&mut self, n: usize) -> Option<i64> {
        let vide = 64 - 8 * n as u32;
        Some((self.nombre(n)? << vide) as i64 >> vide)
    }

    /// Une chaîne finie par un zéro.
    pub fn chaine(&mut self) -> Option<&'a str> {
        let n = self.octets.get(self.position..)?.iter().position(|&o| o == 0)?;
        let s = std::str::from_utf8(self.prendre(n)?).ok()?;
        self.position += 1;
        Some(s)
    }

    pub fn fini(&self) -> bool {
        self.position >= self.octets.len()
    }
}

pub struct Section<'a> {
    pub nom: &'a str,
    pub adresse: u64,
    pub octets: &'a [u8],
    /// Du code : chargé, et exécutable.
    pub code: bool,
}

pub struct Symbole<'a> {
    pub nom: &'a str,
    pub adresse: u64,
    /// Nulle pour une étiquette de l'assembleur, qui n'en déclare pas.
    pub taille: u64,
    /// Une fonction, déclarée telle (`STT_FUNC`).
    pub fonction: bool,
}

pub struct Elf<'a> {
    pub sections: Vec<Section<'a>>,
    /// Ceux du code, par adresse.
    pub symboles: Vec<Symbole<'a>>,
}

impl<'a> Elf<'a> {
    /// `None` : ce n'est pas un ELF x86_64, ou il est abîmé.
    pub fn lire(octets: &'a [u8]) -> Option<Elf<'a>> {
        const X86_64: u64 = 62;
        let nombre = |o: usize, n: usize| Curseur::new(octets, o).nombre(n);
        if !octets.starts_with(b"\x7fELF\x02\x01") || nombre(18, 2)? != X86_64 {
            return None;
        }
        /// Un en-tête de section, tel quel.
        struct Entete {
            nom: usize,
            sorte: u64,
            drapeaux: u64,
            adresse: u64,
            debut: usize,
            taille: usize,
            lien: usize,
        }
        const NOBITS: u64 = 8;
        const SYMTAB: u64 = 2;
        const CHARGEE_EXECUTABLE: u64 = 0x2 | 0x4;
        let (table, pas) = (nombre(40, 8)? as usize, nombre(58, 2)? as usize);
        let (combien, noms) = (nombre(60, 2)? as usize, nombre(62, 2)? as usize);
        let entetes = (0..combien)
            .map(|i| {
                let e = table.checked_add(i * pas)?;
                let champ = |o: usize, n: usize| nombre(e.checked_add(o)?, n);
                Some(Entete {
                    nom: champ(0, 4)? as usize,
                    sorte: champ(4, 4)?,
                    drapeaux: champ(8, 8)?,
                    adresse: champ(16, 8)?,
                    debut: champ(24, 8)? as usize,
                    taille: champ(32, 8)? as usize,
                    lien: champ(40, 4)? as usize,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let contenu = |e: &Entete| match e.sorte {
            NOBITS => Some(&[][..]),
            _ => Curseur::new(octets, e.debut).prendre(e.taille),
        };
        let des_noms = contenu(entetes.get(noms)?)?;
        let sections = entetes
            .iter()
            .map(|e| {
                // Toutes ses adresses existent : plus rien ne déborde ensuite.
                e.adresse.checked_add(e.taille as u64)?;
                let code = e.drapeaux & CHARGEE_EXECUTABLE == CHARGEE_EXECUTABLE;
                Some(Section { nom: Curseur::new(des_noms, e.nom).chaine()?, adresse: e.adresse, octets: contenu(e)?, code })
            })
            .collect::<Option<Vec<_>>>()?;
        let mut symboles = Vec::new();
        for t in entetes.iter().filter(|e| e.sorte == SYMTAB) {
            let des_noms = contenu(entetes.get(t.lien)?)?;
            let mut c = Curseur::new(contenu(t)?, 0);
            while !c.fini() {
                let (nom, info, _, section) = (c.nombre(4)?, c.nombre(1)?, c.nombre(1)?, c.nombre(2)?);
                let (adresse, taille) = (c.nombre(8)?, c.nombre(8)?);
                if sections.get(section as usize).is_some_and(|s| s.code) {
                    let nom = Curseur::new(des_noms, nom as usize).chaine()?;
                    symboles.push(Symbole { nom, adresse, taille, fonction: info & 0xf == 2 });
                }
            }
        }
        symboles.sort_by_key(|s| s.adresse);
        Some(Elf { sections, symboles })
    }

    pub fn section(&self, nom: &str) -> Option<&Section<'a>> {
        self.sections.iter().find(|s| s.nom == nom)
    }

    /// Où est `adresse`, pour un message : `nom+0x12`. Le nom est celui du
    /// fichier, codé par `rustc` ; `c++filt` ou `nm -C` le décodent.
    pub fn lieu(&self, adresse: u64) -> String {
        let avant = self.symboles.partition_point(|s| s.adresse <= adresse);
        // À la même adresse, plusieurs noms (`__texte_debut` et `_start`) :
        // le premier qui n'est pas une borne de l'éditeur de liens.
        let ici = self.symboles[..avant].chunk_by(|a, b| a.adresse == b.adresse).next_back().unwrap_or(&[]);
        match ici.iter().find(|s| !s.nom.starts_with("__")).or(ici.first()) {
            Some(s) if s.adresse == adresse => s.nom.into(),
            Some(s) => format!("{}+{:#x}", s.nom, adresse - s.adresse),
            None => format!("{adresse:#x}"),
        }
    }
}
