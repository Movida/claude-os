//! Ce que la trace note : un événement, en quatre mots.
//!
//! ```text
//! mot 0 : le TSC                                             64 bits
//! mot 1 : la sorte (16) | le tour de l'anneau (16) | la tâche (32)
//! mot 2 : a                                                  64 bits
//! mot 3 : b                                                  64 bits
//! ```
//!
//! TAILLE FIXE, 32 octets. L'anneau de Linux (`ring_buffer.c`, 7805 lignes)
//! a des événements de taille variable : il y gagne de la place, et y perd
//! la simplicité. À taille fixe, le n-ième événement est à une adresse qu'on
//! calcule (anneau.rs), une place abîmée n'empêche pas de lire la suivante,
//! et 32 octets font deux événements par ligne de cache. Le prix : deux
//! arguments par événement, pas un de plus.
//!
//! LE TSC BRUT, jamais converti ici : convertir demande la fréquence, donc
//! le seqlock de l'horloge du noyau, et un NMI tombé pendant sa mise à jour
//! tournerait sans fin. L'hôte convertit, avec les ancres du descripteur.
//!
//! LA TÂCHE est un numéro propre à la trace, donné à chaque création et
//! jamais réutilisé ; pas le tid : toutes les tâches du noyau et toutes les
//! inactives ont le tid 0. 0 : aucune (avant la première tâche).

use core::fmt;

/// Le nombre de mots d'un événement.
pub const MOTS: usize = 4;

/// Le mot qu'on écrit EN DERNIER : il porte le numéro du tour, et tant qu'il
/// n'est pas celui qu'attend le lecteur, la place est inachevée (anneau.rs).
pub const MOT_FINAL: usize = 1;

/// Pourquoi la tâche qui part rend le processeur.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Depart {
    /// Forcée : elle reste prête (le tic, un réveil qui passe avant elle,
    /// sched_yield). Aussi l'inactive, toujours : elle n'est dans aucune
    /// file, mais elle ne dort jamais.
    Prete = 0,
    /// Volontaire : elle dort, seule sa file la réveillera.
    Dort = 1,
    /// Volontaire : elle dort, un signal la réveillera aussi.
    DortInterruptible = 2,
    /// Morte : elle ne reviendra pas.
    Morte = 3,
}

/// Ce qui est arrivé. L'ordre des numéros (`coder`) est celui du format : on
/// ajoute à la fin, on ne renumérote pas sans changer
/// `descripteur::VERSION`.
///
/// Un type à champs nommés, plutôt que (sorte, a, b) à chaque point du
/// noyau : on ne peut ni oublier un argument, ni les échanger. Dépliée sur
/// une variante connue à la compilation, `coder` ne laisse que des
/// constantes : le confort ne coûte rien.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fait {
    /// Un programme entre dans un appel système. Le numéro sur 32 bits,
    /// comme Linux, qui ne lit qu'EAX : les 32 autres sont ce que le
    /// programme a laissé dans RAX, et n'ont rien à faire dans une trace.
    AppelEntree { numero: u32 },
    /// L'appel a son résultat.
    AppelSortie { numero: u32, resultat: i64 },
    /// Ce processeur passe de la tâche de l'événement à `vers`.
    Bascule { vers: u32, depart: Depart },
    /// `tache` redevient prête, dans la file de `processeur`.
    Reveil { tache: u32, processeur: u32 },
    InterruptionDebut { vecteur: u8 },
    InterruptionFin { vecteur: u8 },
    SoftirqDebut { sorte: u8 },
    SoftirqFin { sorte: u8 },
    /// Une faute de page : l'adresse qui l'a causée (CR2) et le code
    /// d'erreur du processeur.
    FauteDebut { adresse: u64, cause: u32 },
    FauteFin { adresse: u64, cause: u32 },
    /// Un verrou pris par un autre : l'attente commence, puis finit (le
    /// verrou est à nous). Une prise sans attente ne se note pas.
    VerrouDebut(Attente),
    VerrouFin(Attente),
}

/// L'attente d'un verrou.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Attente {
    /// L'adresse du verrou.
    pub verrou: u64,
    /// L'endroit du code qui le demande : les 32 bits bas de l'adresse d'un
    /// `core::panic::Location`. Le noyau est lié dans les deux derniers Gio
    /// des adresses, la moitié haute est toujours la même ; l'hôte lit le
    /// fichier et la ligne dans l'ELF.
    pub lieu: u32,
    /// Le processeur qui le tient, s'il s'est déjà nommé.
    pub detenteur: Option<u32>,
}

/// Les familles d'événements, qu'on allume une par une : un bit du masque
/// chacune. Par famille et non par sorte : des débuts sans leurs fins ne
/// voudraient rien dire.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Famille {
    Appels = 0,
    Bascules = 1,
    Reveils = 2,
    Interruptions = 3,
    Softirqs = 4,
    Fautes = 5,
    Verrous = 6,
}

impl Famille {
    pub const TOUTES: [Famille; 7] = [
        Famille::Appels,
        Famille::Bascules,
        Famille::Reveils,
        Famille::Interruptions,
        Famille::Softirqs,
        Famille::Fautes,
        Famille::Verrous,
    ];
    /// Le masque qui les a toutes.
    pub const MASQUE: u64 = (1 << Famille::TOUTES.len()) - 1;

    #[inline]
    pub const fn bit(self) -> u64 {
        1 << self as u32
    }

    /// Son nom, pour les réglages et pour l'outil de l'hôte (sans accent :
    /// le noyau aussi l'affiche).
    pub const fn nom(self) -> &'static str {
        match self {
            Famille::Appels => "appels",
            Famille::Bascules => "bascules",
            Famille::Reveils => "reveils",
            Famille::Interruptions => "interruptions",
            Famille::Softirqs => "softirqs",
            Famille::Fautes => "fautes",
            Famille::Verrous => "verrous",
        }
    }
}

impl Fait {
    /// La sorte et les deux arguments. La sorte commence à 1 : le mot final
    /// d'un événement écrit n'est ainsi jamais nul, et zéro veut dire
    /// « jamais écrit » sans exception.
    ///
    /// `always` : là où la variante est écrite en clair, il n'en reste que
    /// trois registres à remplir. Un vrai appel prendrait le `Fait` par son
    /// adresse, et il faudrait le poser sur la pile avant même de savoir
    /// s'il sera noté.
    #[inline(always)]
    pub const fn coder(&self) -> (u16, u64, u64) {
        match *self {
            Fait::AppelEntree { numero } => (1, numero as u64, 0),
            Fait::AppelSortie { numero, resultat } => (2, numero as u64, resultat as u64),
            Fait::Bascule { vers, depart } => (3, vers as u64, depart as u64),
            Fait::Reveil { tache, processeur } => (4, tache as u64, processeur as u64),
            Fait::InterruptionDebut { vecteur } => (5, vecteur as u64, 0),
            Fait::InterruptionFin { vecteur } => (6, vecteur as u64, 0),
            Fait::SoftirqDebut { sorte } => (7, sorte as u64, 0),
            Fait::SoftirqFin { sorte } => (8, sorte as u64, 0),
            Fait::FauteDebut { adresse, cause } => (9, adresse, cause as u64),
            Fait::FauteFin { adresse, cause } => (10, adresse, cause as u64),
            Fait::VerrouDebut(a) => (11, a.verrou, a.coder()),
            Fait::VerrouFin(a) => (12, a.verrou, a.coder()),
        }
    }

    /// L'inverse. `None` : ce n'est pas ce que `coder` écrit.
    ///
    /// On décode d'abord sans regarder les bits en trop, puis on recode : le
    /// résultat doit être celui qu'on a lu. Une seule règle, vraie pour
    /// toutes les sortes, au lieu d'un contrôle par champ qu'on oublierait
    /// d'écrire pour la prochaine.
    pub fn decoder(sorte: u16, a: u64, b: u64) -> Option<Fait> {
        let fait = match sorte {
            1 => Fait::AppelEntree { numero: a as u32 },
            2 => Fait::AppelSortie { numero: a as u32, resultat: b as i64 },
            3 => {
                let depart = match b {
                    0 => Depart::Prete,
                    1 => Depart::Dort,
                    2 => Depart::DortInterruptible,
                    3 => Depart::Morte,
                    _ => return None,
                };
                Fait::Bascule { vers: a as u32, depart }
            }
            4 => Fait::Reveil { tache: a as u32, processeur: b as u32 },
            5 => Fait::InterruptionDebut { vecteur: a as u8 },
            6 => Fait::InterruptionFin { vecteur: a as u8 },
            7 => Fait::SoftirqDebut { sorte: a as u8 },
            8 => Fait::SoftirqFin { sorte: a as u8 },
            9 => Fait::FauteDebut { adresse: a, cause: b as u32 },
            10 => Fait::FauteFin { adresse: a, cause: b as u32 },
            11 => Fait::VerrouDebut(Attente::decoder(a, b)),
            12 => Fait::VerrouFin(Attente::decoder(a, b)),
            _ => return None,
        };
        (fait.coder() == (sorte, a, b)).then_some(fait)
    }

    #[inline]
    pub const fn famille(&self) -> Famille {
        match self {
            Fait::AppelEntree { .. } | Fait::AppelSortie { .. } => Famille::Appels,
            Fait::Bascule { .. } => Famille::Bascules,
            Fait::Reveil { .. } => Famille::Reveils,
            Fait::InterruptionDebut { .. } | Fait::InterruptionFin { .. } => Famille::Interruptions,
            Fait::SoftirqDebut { .. } | Fait::SoftirqFin { .. } => Famille::Softirqs,
            Fait::FauteDebut { .. } | Fait::FauteFin { .. } => Famille::Fautes,
            Fait::VerrouDebut(_) | Fait::VerrouFin(_) => Famille::Verrous,
        }
    }
}

impl Attente {
    /// Le mot `b` : le lieu, puis le détenteur plus un (0 : personne ne
    /// s'est encore nommé), comme le garde le verrou lui-même.
    #[inline]
    const fn coder(&self) -> u64 {
        let detenteur = match self.detenteur {
            Some(p) => p.wrapping_add(1),
            None => 0,
        };
        self.lieu as u64 | (detenteur as u64) << 32
    }

    const fn decoder(verrou: u64, b: u64) -> Attente {
        Attente { verrou, lieu: b as u32, detenteur: ((b >> 32) as u32).checked_sub(1) }
    }
}

/// Les quatre mots d'un événement dont le fait est déjà codé
/// (`Fait::coder`).
///
/// À part de `Evenement::coder` pour l'écrivain : le point de trace code
/// son fait sur place, où sa variante est connue, et n'envoie plus loin que
/// trois registres. Lui passer un `Fait` entier le ferait passer par la
/// pile, et redemander sa variante à l'exécution.
#[inline]
pub const fn mots(tsc: u64, tache: u32, (sorte, a, b): (u16, u64, u64), tour: u16) -> [u64; MOTS] {
    [tsc, sorte as u64 | (tour as u64) << 16 | (tache as u64) << 32, a, b]
}

/// Un événement : quand, qui, quoi.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Evenement {
    pub tsc: u64,
    /// La tâche qui s'exécutait.
    pub tache: u32,
    pub fait: Fait,
}

/// Ce que contient la place où l'on attendait un événement du tour `tour`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    /// L'événement attendu.
    Ecrite(Evenement),
    /// Réservée, mais son écrivain n'a pas fini : elle porte encore le tour
    /// d'avant, ou zéro au premier.
    Inachevee,
    /// Ni l'un ni l'autre : un tour impossible, une sorte inconnue. La
    /// trace est abîmée, ou vient d'un autre format.
    Illisible,
}

impl Evenement {
    /// Les quatre mots de la place, pour le tour `tour` de l'anneau.
    #[inline]
    pub const fn coder(&self, tour: u16) -> [u64; MOTS] {
        mots(self.tsc, self.tache, self.fait.coder(), tour)
    }

    /// Relit une place où l'on attend le tour `tour` (anneau.rs).
    pub fn lire(mots: [u64; MOTS], tour: u16) -> Place {
        let [tsc, qui, a, b] = mots;
        let lu = (qui >> 16) as u16;
        if lu != tour {
            // Le tour d'avant : au premier tour, 0, celui d'une place vierge.
            return if lu == tour.wrapping_sub(1) { Place::Inachevee } else { Place::Illisible };
        }
        match Fait::decoder(qui as u16, a, b) {
            Some(fait) => Place::Ecrite(Evenement { tsc, tache: (qui >> 32) as u32, fait }),
            None => Place::Illisible,
        }
    }
}

/// Comment nommer ce qu'un événement ne porte que par un numéro.
///
/// Le même texte sert deux fois : la panique du noyau, qui affiche les
/// derniers événements et ne connaît que des numéros, et la chronologie de
/// l'hôte, qui a les noms. Une seule phrase par sorte d'événement, et chacun
/// remplit les trous comme il peut : par défaut, le numéro.
pub trait Noms {
    fn appel(&self, numero: u32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{numero}")
    }
    fn tache(&self, tache: u32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{tache}")
    }
    fn verrou(&self, adresse: u64, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{adresse:#x}")
    }
    /// `lieu` : les 32 bits bas de l'adresse d'un `Location`.
    fn lieu(&self, lieu: u32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{lieu:#x}")
    }
}

/// Des numéros, faute de noms.
pub struct SansNoms;

impl Noms for SansNoms {}

/// Un fait, dit avec les noms de `N`. Sans accents : le noyau l'affiche
/// aussi, et la police du BIOS ne connaît pas l'UTF-8.
pub struct Dit<'a, N>(pub &'a Fait, pub &'a N);

impl<N: Noms> fmt::Display for Dit<'_, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let noms = self.1;
        let attente = |quoi: &str, a: &Attente, par: &str, f: &mut fmt::Formatter<'_>| {
            f.write_str(quoi)?;
            noms.verrou(a.verrou, f)?;
            f.write_str(" a ")?;
            noms.lieu(a.lieu, f)?;
            match a.detenteur {
                Some(p) => write!(f, ", {par} le processeur {p}"),
                None => Ok(()),
            }
        };
        match *self.0 {
            Fait::AppelEntree { numero } => {
                f.write_str("appel ")?;
                noms.appel(numero, f)
            }
            Fait::AppelSortie { numero, resultat } => {
                f.write_str("retour ")?;
                noms.appel(numero, f)?;
                write!(f, " = {}", Resultat(resultat))
            }
            Fait::Bascule { vers, depart } => {
                f.write_str("bascule vers ")?;
                noms.tache(vers, f)?;
                f.write_str(match depart {
                    Depart::Prete => " (reste prete)",
                    Depart::Dort => " (dort)",
                    Depart::DortInterruptible => " (dort, interruptible)",
                    Depart::Morte => " (morte)",
                })
            }
            Fait::Reveil { tache, processeur } => {
                f.write_str("reveille ")?;
                noms.tache(tache, f)?;
                write!(f, " sur le processeur {processeur}")
            }
            Fait::InterruptionDebut { vecteur } => write!(f, "interruption {vecteur:#x} : debut"),
            Fait::InterruptionFin { vecteur } => write!(f, "interruption {vecteur:#x} : fin"),
            Fait::SoftirqDebut { sorte } => write!(f, "softirq {sorte} : debut"),
            Fait::SoftirqFin { sorte } => write!(f, "softirq {sorte} : fin"),
            Fait::FauteDebut { adresse, cause } => write!(f, "faute de page a {adresse:#x} (code {cause:#x}) : debut"),
            Fait::FauteFin { adresse, cause } => write!(f, "faute de page a {adresse:#x} (code {cause:#x}) : fin"),
            Fait::VerrouDebut(ref a) => attente("attend le verrou ", a, "tenu par", f),
            Fait::VerrouFin(ref a) => attente("obtient le verrou ", a, "qu'avait", f),
        }
    }
}

/// Le résultat d'un appel : une petite valeur en décimal (les erreurs sont
/// entre -4095 et -1), une grande en hexadécimal (une adresse de `mmap`).
pub struct Resultat(pub i64);

impl fmt::Display for Resultat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.unsigned_abs() < 1 << 32 { write!(f, "{}", self.0) } else { write!(f, "{:#x}", self.0) }
    }
}
