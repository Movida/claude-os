//! La table des piles : pour chaque instruction du noyau, où est l'adresse
//! de retour de la fonction en cours.
//!
//! LE PROBLÈME. Une pile n'est qu'une suite de mots : rien n'y dit lesquels
//! sont des adresses de retour. Au milieu d'une fonction, RSP est descendu
//! d'autant d'octets qu'elle a réservé de place ; le compilateur le sait,
//! mais pas nous.
//!
//! LA TABLE le dit, instruction par instruction. Une ligne couvre toutes
//! celles qui la suivent, jusqu'à la prochaine :
//!
//! ```text
//! +0x4d0   rsp + 8              push rbx          à l'entrée, RSP désigne le retour
//! +0x4d1   rsp + 16             sub rsp, 32       un mot empilé
//! +0x4d5   rsp + 48             mov rbx, rdi      et 32 octets réservés
//! ...
//! ```
//!
//! « rsp + 48 » est LE HAUT DU CADRE : la valeur qu'aura RSP une fois la
//! fonction revenue. L'adresse de retour est juste dessous, à rsp + 48 - 8.
//! Dérouler une pile (derouleur.rs), c'est chercher la ligne de l'adresse où
//! l'on est, lire ce mot, et recommencer chez l'appelant.
//!
//! C'est l'ORC de Linux (`arch/x86/include/asm/orc_types.h`,
//! `Documentation/arch/x86/orc-unwinder.rst`). Le noyau n'en paie rien tant
//! que personne ne lit la table. Écarté : les POINTEURS DE CADRE, où chaque
//! fonction empile RBP et le fait pointer sur elle ; la pile devient une
//! liste chaînée, sans table, mais tout le noyau en paie le prix tout le
//! temps (+7 à 9 % d'instructions par appel système, mesuré).
//!
//! ELLE EST FABRIQUÉE sur l'hôte, à partir de l'ELF du noyau
//! (outils/table-des-piles), et lue ici. Un seul code pour les deux côtés,
//! comme pour la trace.
//!
//! ```text
//! mot 0         : la magie
//! mot 1         : la version (32) | le nombre de lignes (32)
//! mot 2         : la base, l'adresse de la première instruction couverte
//! mots 3 et +   : les lignes : la règle (32) | l'adresse, moins la base (32)
//! ```
//!
//! UNE LIGNE EST UN MOT, l'adresse dans la moitié haute : la table est triée
//! dès que ses mots le sont. ORC en a deux morceaux, les adresses d'un côté
//! et les règles de l'autre (10 octets par ligne), plus un index par blocs
//! de 256 octets de code pour raccourcir la recherche. Une dichotomie sur
//! 40 000 lignes fait seize lectures ; nos piles se prennent mille fois par
//! seconde, pas à chaque allocation comme chez Linux : l'index ne se
//! justifie pas. Écarté aussi, un dictionnaire des règles (il y en a
//! quelques centaines de différentes) : un quart de place gagnée, un
//! aller-retour de plus à chaque recherche.
//!
//! LA DERNIÈRE LIGNE est « on ne sait pas », et son adresse est la fin du
//! code : ce qui la suit n'est pas couvert.

use core::fmt;

/// « os-piles », lu dans l'ordre des octets.
pub const MAGIE: u64 = u64::from_le_bytes(*b"os-piles");
/// À changer avec le format.
pub const VERSION: u32 = 1;
/// Les mots avant la première ligne.
pub const MOTS_ENTETE: usize = 3;

/// D'où l'on compte pour trouver le haut du cadre.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Base {
    /// RSP : presque partout.
    Rsp,
    /// RBP : une fonction qui aligne sa pile (`and rsp, -64`) ne sait plus de
    /// combien RSP est descendu ; elle garde l'ancien dans RBP. Celle qui
    /// change de pile fait pareil. ORC suit RBP pour les mêmes raisons.
    Rbp,
}

/// Le cadre de la fonction en cours.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Cadre {
    pub base: Base,
    /// Le haut du cadre, en octets au-dessus de la base.
    pub haut: u32,
    /// Où la fonction a rangé le RBP de l'appelant, en octets SOUS le haut du
    /// cadre. `None` : elle n'y a pas touché. Il faut le suivre même dans les
    /// fonctions qui n'en ont pas besoin : un de leurs appelants peut compter
    /// à partir de lui.
    pub rbp: Option<u32>,
}

/// Comment passer d'une instruction à celle qui l'a appelée.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Regle {
    /// On ne sait pas : du remplissage entre deux fonctions, ou du code que
    /// rien ne décrit.
    Inconnue,
    /// Personne n'a appelé ce code : l'entrée d'un appel système, le premier
    /// départ d'une tâche. La pile s'arrête ici.
    Racine,
    /// Une fonction ordinaire, arrivée par `call` : l'adresse de retour est
    /// le mot juste sous le haut du cadre.
    Appel(Cadre),
    /// Du code arrivé par une interruption ou une exception. Juste sous le
    /// haut du cadre, les cinq mots qu'empile le processeur : RIP, CS,
    /// RFLAGS, RSP, SS, de bas en haut. Le RSP interrompu se lit là, au lieu
    /// de se déduire : le processeur a pu aligner la pile, ou en changer.
    Interruption(Cadre),
}

/// La taille de ce qu'empile le processeur pour une interruption.
pub const CADRE_IRET: u32 = 40;

// Une règle, sur 32 bits :
//   bits 0 et 1   : la sorte
//   bit 2         : la base, RBP
//   bits 3 à 19   : le haut du cadre, en octets
//   bits 20 à 31  : où est RBP, en mots sous le haut ; 0 : intact
//
// Le haut n'est pas toujours un nombre de mots : une fonction qui n'en
// appelle pas d'autres peut descendre RSP de 20 octets. Mais ce qu'elle
// empile l'est depuis le haut, mot par mot.
const RACINE: u32 = 1;
const APPEL: u32 = 2;
const INTERRUPTION: u32 = 3;
const PAR_RBP: u32 = 1 << 2;
const HAUT_MAX: u32 = (1 << 17) - 1;
const RBP_MAX: u32 = ((1 << 12) - 1) * 8;

impl Cadre {
    /// Un cadre qui se tient : assez haut pour ce qui doit y être (`minimum`
    /// octets), et le RBP rangé dedans, pas ailleurs.
    fn se_tient(&self, minimum: u32) -> bool {
        // Rien n'est rangé sous RSP. Sous RBP, si.
        let fond = match self.base {
            Base::Rsp => self.haut,
            Base::Rbp => u32::MAX,
        };
        let range = |n: u32| n % 8 == 0 && n <= RBP_MAX && minimum < n && n <= fond;
        self.haut <= HAUT_MAX && minimum <= fond && self.rbp.is_none_or(range)
    }

    fn coder(&self) -> u32 {
        let base = match self.base {
            Base::Rsp => 0,
            Base::Rbp => PAR_RBP,
        };
        base | self.haut << 3 | self.rbp.unwrap_or(0) / 8 << 20
    }
}

impl Regle {
    /// Les 32 bits de la règle. `None` : ils ne savent pas la dire.
    pub fn coder(&self) -> Option<u32> {
        match self {
            Regle::Inconnue => Some(0),
            Regle::Racine => Some(RACINE),
            Regle::Appel(c) if c.se_tient(8) => Some(APPEL | c.coder()),
            Regle::Interruption(c) if c.se_tient(CADRE_IRET) => Some(INTERRUPTION | c.coder()),
            _ => None,
        }
    }

    /// Relit une règle. Ce qu'elle accepte, `coder` l'aurait écrit au bit
    /// près.
    pub fn lire(bits: u32) -> Option<Regle> {
        let cadre = Cadre {
            base: if bits & PAR_RBP != 0 { Base::Rbp } else { Base::Rsp },
            haut: bits >> 3 & HAUT_MAX,
            rbp: Some((bits >> 20) * 8).filter(|&n| n != 0),
        };
        let regle = match bits & 3 {
            RACINE => Regle::Racine,
            APPEL => Regle::Appel(cadre),
            INTERRUPTION => Regle::Interruption(cadre),
            _ => Regle::Inconnue,
        };
        (regle.coder() == Some(bits)).then_some(regle)
    }
}

/// Le texte de la règle, pour qui relit la table : `rsp + 48, rbp a -16`.
impl fmt::Display for Regle {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let (cadre, suite) = match self {
            Regle::Inconnue => return f.write_str("?"),
            Regle::Racine => return f.write_str("racine"),
            Regle::Appel(c) => (c, ""),
            Regle::Interruption(c) => (c, ", interruption"),
        };
        let base = match cadre.base {
            Base::Rsp => "rsp",
            Base::Rbp => "rbp",
        };
        write!(f, "{base} + {}", cadre.haut)?;
        if let Some(n) = cadre.rbp {
            write!(f, ", rbp a -{n}")?;
        }
        f.write_str(suite)
    }
}

/// Une ligne : son adresse, moins la base, et sa règle. `None` : la règle ne
/// se code pas.
pub fn coder_ligne(adresse: u32, regle: Regle) -> Option<u64> {
    Some(regle.coder()? as u64 | (adresse as u64) << 32)
}

/// Les mots de l'en-tête d'une table de `lignes` lignes.
pub const fn coder_entete(base: u64, lignes: u32) -> [u64; MOTS_ENTETE] {
    [MAGIE, VERSION as u64 | (lignes as u64) << 32, base]
}

/// Pourquoi une table est refusée.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Erreur {
    /// Pas de table ici. Une place réservée que personne n'a remplie est à
    /// zéro : c'est ce que dira un noyau construit sans l'outil.
    Absente,
    Version(u32),
    /// Elle annonce plus de lignes qu'il n'y a de mots.
    Coupee,
    /// La ligne de ce rang n'est pas après la précédente, sa règle ne veut
    /// rien dire, ou les deux bouts manquent.
    Ligne(u32),
}

impl fmt::Display for Erreur {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Erreur::Absente => f.write_str("pas de table"),
            Erreur::Version(v) => write!(f, "table de version {v}, ce code lit la {VERSION}"),
            Erreur::Coupee => f.write_str("table coupee"),
            Erreur::Ligne(n) => write!(f, "table abimee a la ligne {n}"),
        }
    }
}

/// Une table vérifiée. Elle emprunte ses mots : le noyau la lit là où
/// l'éditeur de liens l'a mise.
#[derive(Clone, Copy, Debug)]
pub struct Table<'a> {
    base: u64,
    lignes: &'a [u64],
}

impl<'a> Table<'a> {
    /// Vérifie une table, une fois pour toutes : triée, chaque règle lisible,
    /// et la dernière ligne à sa place. Après quoi la recherche n'a plus rien
    /// à vérifier. Quelques dizaines de milliers de mots à lire : au
    /// démarrage, pas dans un NMI.
    pub fn lire(mots: &'a [u64]) -> Result<Table<'a>, Erreur> {
        let [MAGIE, forme, base, lignes @ ..] = mots else {
            return Err(Erreur::Absente);
        };
        if *forme as u32 != VERSION {
            return Err(Erreur::Version(*forme as u32));
        }
        let lignes = lignes.get(..(forme >> 32) as usize).ok_or(Erreur::Coupee)?;
        // Tout le code couvert a une adresse : rien ne déborde en l'ajoutant.
        let [premiere, .., derniere] = lignes else {
            return Err(Erreur::Ligne(0));
        };
        if premiere >> 32 != 0 {
            return Err(Erreur::Ligne(0));
        }
        for (i, l) in lignes.iter().enumerate() {
            let suit = i == 0 || lignes[i - 1] >> 32 < l >> 32;
            if !suit || Regle::lire(*l as u32).is_none() {
                return Err(Erreur::Ligne(i as u32));
            }
        }
        if *derniere as u32 != 0 || base.checked_add(derniere >> 32).is_none() {
            return Err(Erreur::Ligne(lignes.len() as u32 - 1));
        }
        Ok(Table { base: *base, lignes })
    }

    /// La règle de l'instruction dont `adresse` est un octet. `None` : la
    /// table ne couvre pas cette adresse, ce n'est pas du code du noyau.
    pub fn regle(&self, adresse: u64) -> Option<Regle> {
        let adresse = adresse.checked_sub(self.base)?;
        let apres = self.lignes.partition_point(|l| l >> 32 <= adresse);
        if apres == self.lignes.len() {
            return None;
        }
        Regle::lire(*self.lignes.get(apres.checked_sub(1)?)? as u32)
    }

    /// Ses lignes : l'adresse entière, et la règle.
    pub fn lignes(&self) -> impl ExactSizeIterator<Item = (u64, Regle)> + 'a {
        let base = self.base;
        self.lignes.iter().map(move |l| (base + (l >> 32), Regle::lire(*l as u32).unwrap_or(Regle::Inconnue)))
    }
}
