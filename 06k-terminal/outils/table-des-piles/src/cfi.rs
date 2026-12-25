//! `.eh_frame` : ce que le compilateur, ou l'auteur d'un morceau
//! d'assembleur, dit de la pile de chaque instruction.
//!
//! C'est la table qu'emploient les exceptions de C++ et les débogueurs (le
//! format DWARF, « Call Frame Information »). Notre noyau n'a pas
//! d'exceptions, mais `rustc` l'écrit si on la demande
//! (`-C force-unwind-tables=yes`), et l'assembleur la remplit par ses
//! directives `.cfi_...` : une seule source pour les deux.
//!
//! LE FORMAT est un petit langage. Chaque fonction a une fiche (FDE), qui
//! renvoie à une fiche commune (CIE) ; dans les deux, un programme : « avance
//! de 3 octets ; le cadre est maintenant à rsp + 24 ; rbp est rangé à
//! cadre - 16 ». On l'exécute, et l'on note l'état à chaque avance.
//!
//! Le noyau ne lit pas `.eh_frame` lui-même. Linux l'a fait ; il y a renoncé
//! deux fois (2006, puis les annotations de `entry_64.S`, ôtées en 2015) :
//! un interpréteur, à exécuter quand le noyau va déjà mal. ORC, comme notre
//! table, est ce langage exécuté d'avance.
//!
//! Le CFA de DWARF (« Canonical Frame Address ») est notre haut du cadre.

use crate::elf::{Curseur, Section};
use trace::table::{Base, CADRE_IRET, Cadre, Regle};

/// La description d'un morceau de code.
pub struct Description {
    pub debut: u64,
    pub fin: u64,
    /// L'état à chaque endroit où le programme s'est arrêté, par adresse. Le
    /// premier est au début. Deux lignes voisines peuvent être égales : la
    /// seconde dit que l'auteur s'est prononcé là (deduction.rs).
    pub lignes: Vec<(u64, Etat)>,
}

/// Où est un registre de l'appelant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Rangement {
    /// Rien n'en est dit : on n'y a pas touché. Pour RSP, c'est le haut du
    /// cadre lui-même, par définition.
    Intact,
    /// À cette distance du haut du cadre.
    Range(i64),
    /// Il n'existe pas. Pour RIP : personne n'a appelé ce code.
    Aucun,
    /// Une expression, un autre registre : ce que notre table ne sait pas
    /// dire.
    Autre,
}

/// L'état de la description à une adresse.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Etat {
    /// Le registre (son numéro DWARF) et la distance. `None` : une expression.
    cfa: Option<(u64, i64)>,
    rip: Rangement,
    rsp: Rangement,
    rbp: Rangement,
}

// Les numéros DWARF des registres sur x86_64.
const RBP: u64 = 6;
const RSP: u64 = 7;
const RIP: u64 = 16;

impl Etat {
    const VIERGE: Etat =
        Etat { cfa: None, rip: Rangement::Intact, rsp: Rangement::Intact, rbp: Rangement::Intact };

    /// La règle que la table en retient. `None` : elle ne sait pas la dire.
    pub fn regle(&self) -> Option<Regle> {
        if self.rip == Rangement::Aucun {
            return Some(Regle::Racine);
        }
        let base = match self.cfa?.0 {
            RSP => Base::Rsp,
            RBP => Base::Rbp,
            _ => return None,
        };
        let sous = |r: Rangement| match r {
            Rangement::Range(n) => n.checked_neg().and_then(|n| u32::try_from(n).ok()),
            _ => None,
        };
        let haut = self.cfa?.1.try_into().ok()?;
        let rbp = match self.rbp {
            Rangement::Intact => None,
            // À la fin d'une fonction, le compilateur ne dit pas que `pop
            // rbp` l'a repris. Mais sa place est alors sous RSP : elle n'est
            // plus à nous, et RBP est de nouveau celui de l'appelant.
            r => Some(sous(r)?).filter(|&n| base == Base::Rbp || n <= haut),
        };
        let cadre = Cadre { base, haut, rbp };
        // L'iret se reconnaît à ses places : RIP cinq mots sous le haut du
        // cadre, et le RSP interrompu deux mots dessous.
        let regle = match (sous(self.rip)?, self.rsp) {
            (8, Rangement::Intact) => Regle::Appel(cadre),
            (CADRE_IRET, Rangement::Range(-16)) => Regle::Interruption(cadre),
            _ => return None,
        };
        regle.coder().map(|_| regle)
    }

    fn registre(&mut self, numero: u64) -> Option<&mut Rangement> {
        match numero {
            RIP => Some(&mut self.rip),
            RSP => Some(&mut self.rsp),
            RBP => Some(&mut self.rbp),
            // Les autres ne servent pas à dérouler.
            _ => None,
        }
    }
}

/// La fiche commune.
struct Commune<'a> {
    facteur_code: u64,
    facteur_donnees: i64,
    /// Comment les fiches écrivent leurs adresses.
    codage: u8,
    /// Une zone de données, avec sa taille, précède le programme (« z »).
    augmentee: bool,
    programme: &'a [u8],
}

/// Un entier de longueur variable (LEB128) : sept bits par octet, le bit du
/// haut dit s'il en vient un autre.
fn leb(c: &mut Curseur) -> Option<u64> {
    let mut valeur = 0;
    for rang in (0..64).step_by(7) {
        let o = c.nombre(1)?;
        valeur |= (o & 0x7f) << rang;
        if o & 0x80 == 0 {
            return Some(valeur);
        }
    }
    None
}

/// Le même, signé : le bit 6 du dernier octet est le signe.
fn leb_signe(c: &mut Curseur) -> Option<i64> {
    let debut = c.position;
    let valeur = leb(c)?;
    let bits = 7 * (c.position - debut) as u32;
    let vide = 64u32.saturating_sub(bits);
    Some((valeur << vide) as i64 >> vide)
}

/// Un nombre, de la forme que dit la moitié basse de `codage`.
fn nombre(c: &mut Curseur, codage: u8) -> Option<u64> {
    match codage & 0x0f {
        0x00 | 0x04 | 0x0c => c.nombre(8),
        0x03 => c.nombre(4),
        0x0b => c.signe(4).map(|n| n as u64),
        _ => None,
    }
}

/// Une adresse. La moitié haute de `codage` dit relative à quoi ; `ici` est
/// l'adresse de ses octets.
fn adresse(c: &mut Curseur, codage: u8, ici: u64) -> Option<u64> {
    const RELATIVE: u8 = 0x10;
    let valeur = nombre(c, codage)?;
    match codage & 0xf0 {
        0 => Some(valeur),
        RELATIVE => Some(ici.wrapping_add(valeur)),
        _ => None,
    }
}

/// Toutes les descriptions de la section, par adresse. L'erreur dit où, dans
/// la section, se trouve ce que l'outil n'a pas compris.
pub fn lire(section: &Section) -> Result<Vec<Description>, String> {
    let mut descriptions = Vec::new();
    let mut c = Curseur::new(section.octets, 0);
    while !c.fini() {
        let debut = c.position;
        let fiche = fiche(section, &mut c).ok_or_else(|| format!("{} : fiche illisible a {debut:#x}", section.nom))?;
        descriptions.extend(fiche.filter(|d| d.debut < d.fin));
    }
    descriptions.sort_by_key(|d| d.debut);
    if let Some(paire) = descriptions.windows(2).find(|p| p[0].fin > p[1].debut) {
        return Err(format!("{} : deux descriptions pour {:#x}", section.nom, paire[1].debut));
    }
    Ok(descriptions)
}

/// Lit une fiche. `Some(None)` : une fiche commune, ou la marque de fin.
fn fiche(section: &Section, c: &mut Curseur) -> Option<Option<Description>> {
    let taille = c.nombre(4)? as usize;
    // Une taille nulle marque la fin d'un des morceaux qu'a mis bout à bout
    // l'éditeur de liens ; 0xffffffff annonce une fiche de plus de 4 Gio.
    if taille == 0 {
        return Some(None);
    }
    let debut = c.position;
    let corps = c.prendre(taille)?;
    let renvoi = Curseur::new(corps, 0).nombre(4)? as usize;
    if renvoi == 0 {
        // Lue quand une description y renvoie, mais vérifiée ici.
        return commune(corps).map(|_| None);
    }
    // Le renvoi compte en arrière, depuis lui-même.
    let mut tete = Curseur::new(section.octets, debut.checked_sub(renvoi)?);
    let taille = tete.nombre(4)? as usize;
    let commune = commune(tete.prendre(taille)?)?;

    let mut c = Curseur::new(corps, 4);
    let ici = section.adresse.checked_add((debut + 4) as u64)?;
    let premiere = adresse(&mut c, commune.codage, ici)?;
    // La longueur a la même forme, mais n'est relative à rien.
    let fin = premiere.checked_add(nombre(&mut c, commune.codage)?)?;
    if commune.augmentee {
        let n = leb(&mut c)?;
        c.prendre(n.try_into().ok()?)?;
    }
    let mut machine = Machine { adresse: premiere, etat: Etat::VIERGE, depart: Etat::VIERGE, gardes: Vec::new(), lignes: Vec::new() };
    machine.executer(commune.programme, &commune)?;
    machine.depart = machine.etat;
    machine.lignes.clear();
    machine.executer(corps.get(c.position..)?, &commune)?;
    machine.noter();
    // Ce qui est dit de l'adresse de fin, ou d'après, ne concerne plus rien.
    machine.lignes.retain(|l| l.0 < fin);
    Some(Some(Description { debut: premiere, fin, lignes: machine.lignes }))
}

fn commune(corps: &[u8]) -> Option<Commune<'_>> {
    let mut c = Curseur::new(corps, 0);
    let (zero, version) = (c.nombre(4)?, c.nombre(1)?);
    if zero != 0 || !matches!(version, 1 | 3) {
        return None;
    }
    let lettres = c.chaine()?;
    let (facteur_code, facteur_donnees) = (leb(&mut c)?, leb_signe(&mut c)?);
    let retour = if version == 1 { c.nombre(1)? } else { leb(&mut c)? };
    if retour != RIP {
        return None;
    }
    let mut codage = 0;
    let augmentee = lettres.starts_with('z');
    if augmentee {
        let taille = leb(&mut c)?;
        let mut zone = Curseur::new(c.prendre(taille.try_into().ok()?)?, 0);
        for lettre in lettres.chars().skip(1) {
            match lettre {
                'R' => codage = zone.nombre(1)? as u8,
                // `.cfi_signal_frame` : pour qui n'a que l'adresse de retour,
                // ne pas en ôter 1. Nous le savons par la place de RIP.
                'S' => {}
                // Pour les exceptions, dont un noyau n'a pas ; mais tout
                // programme ordinaire en a, celui des tests compris.
                'P' => {
                    let codage = zone.nombre(1)? as u8;
                    nombre(&mut zone, codage)?;
                }
                'L' => _ = zone.nombre(1)?,
                _ => return None,
            }
        }
    } else if !lettres.is_empty() {
        return None;
    }
    Some(Commune { facteur_code, facteur_donnees, codage, augmentee, programme: corps.get(c.position..)? })
}

/// Le petit langage, en train de s'exécuter.
struct Machine {
    adresse: u64,
    etat: Etat,
    /// L'état que donne la fiche commune : `DW_CFA_restore` y revient.
    depart: Etat,
    gardes: Vec<Etat>,
    lignes: Vec<(u64, Etat)>,
}

impl Machine {
    fn noter(&mut self) {
        // Plusieurs états à la même adresse : le dernier est le bon.
        self.lignes.pop_if(|l| l.0 == self.adresse);
        self.lignes.push((self.adresse, self.etat));
    }

    fn avancer(&mut self, n: u64, commune: &Commune) -> Option<()> {
        self.noter();
        self.adresse = self.adresse.checked_add(n.checked_mul(commune.facteur_code)?)?;
        Some(())
    }

    fn ranger(&mut self, numero: u64, ou: Rangement) {
        if let Some(r) = self.etat.registre(numero) {
            *r = ou;
        }
    }

    /// Exécute un programme. Les numéros sont ceux de DWARF 5, 7.24.
    fn executer(&mut self, programme: &[u8], commune: &Commune) -> Option<()> {
        let mut c = Curseur::new(programme, 0);
        // Les distances non signées et signées, en unités de la fiche commune.
        let distance = |n: u64| i64::try_from(n).ok()?.checked_mul(commune.facteur_donnees);
        while !c.fini() {
            let code = c.nombre(1)?;
            let bas = code & 0x3f;
            match (code >> 6, bas) {
                (1, n) => self.avancer(n, commune)?,
                (2, r) => {
                    let n = distance(leb(&mut c)?)?;
                    self.ranger(r, Rangement::Range(n));
                }
                (3, r) => self.rendre(r),
                (_, 0x00) => {}
                (_, 0x02) => self.avancer(c.nombre(1)?, commune)?,
                (_, 0x03) => self.avancer(c.nombre(2)?, commune)?,
                (_, 0x04) => self.avancer(c.nombre(4)?, commune)?,
                (_, 0x05) => {
                    let (r, n) = (leb(&mut c)?, distance(leb(&mut c)?)?);
                    self.ranger(r, Rangement::Range(n));
                }
                (_, 0x06) => {
                    let r = leb(&mut c)?;
                    self.rendre(r);
                }
                (_, 0x07) => {
                    let r = leb(&mut c)?;
                    self.ranger(r, Rangement::Aucun);
                }
                (_, 0x08) => {
                    let r = leb(&mut c)?;
                    self.ranger(r, Rangement::Intact);
                }
                (_, 0x09) => {
                    let (r, _) = (leb(&mut c)?, leb(&mut c)?);
                    self.ranger(r, Rangement::Autre);
                }
                (_, 0x0a) => self.gardes.push(self.etat),
                (_, 0x0b) => self.etat = self.gardes.pop()?,
                (_, 0x0c) => self.etat.cfa = Some((leb(&mut c)?, leb(&mut c)?.try_into().ok()?)),
                (_, 0x0d) => {
                    let r = leb(&mut c)?;
                    self.etat.cfa = self.etat.cfa.map(|(_, n)| (r, n));
                }
                (_, 0x0e) => {
                    let n = leb(&mut c)?.try_into().ok()?;
                    self.etat.cfa = self.etat.cfa.map(|(r, _)| (r, n));
                }
                (_, 0x0f) => {
                    let n = leb(&mut c)?;
                    c.prendre(n.try_into().ok()?)?;
                    self.etat.cfa = None;
                }
                (_, 0x10 | 0x16) => {
                    let (r, n) = (leb(&mut c)?, leb(&mut c)?);
                    c.prendre(n.try_into().ok()?)?;
                    self.ranger(r, Rangement::Autre);
                }
                (_, 0x11) => {
                    let (r, n) = (leb(&mut c)?, leb_signe(&mut c)?.checked_mul(commune.facteur_donnees)?);
                    self.ranger(r, Rangement::Range(n));
                }
                (_, 0x12) => {
                    let (r, n) = (leb(&mut c)?, leb_signe(&mut c)?.checked_mul(commune.facteur_donnees)?);
                    self.etat.cfa = Some((r, n));
                }
                (_, 0x13) => {
                    let n = leb_signe(&mut c)?.checked_mul(commune.facteur_donnees)?;
                    self.etat.cfa = self.etat.cfa.map(|(r, _)| (r, n));
                }
                // `DW_CFA_GNU_args_size` : pour les exceptions.
                (_, 0x2e) => _ = leb(&mut c)?,
                // On ne sait pas combien d'octets sauter : on s'arrête.
                _ => return None,
            }
        }
        Some(())
    }

    fn rendre(&mut self, numero: u64) {
        let mut depart = self.depart;
        if let Some(r) = depart.registre(numero) {
            self.ranger(numero, *r);
        }
    }
}
