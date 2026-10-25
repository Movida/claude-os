//! Les verrous de fichiers (fs/locks.c de Linux).
//!
//! Deux familles, qui s'ignorent l'une l'autre (Linux, depuis 2.0) :
//!   - les verrous de PLAGES d'octets de fcntl (F_SETLK, F_SETLKW,
//!     F_GETLK), de lecture (partagés) ou d'écriture (exclusifs). Leur
//!     PROPRIÉTAIRE est le processus (les verrous « POSIX », le
//!     `files_struct` de Linux), ou la description de fichier ouverte (les
//!     verrous « OFD », F_OFD_*, Linux 3.15). Un propriétaire n'est jamais
//!     en conflit avec lui-même : il remplace ses propres verrous, les
//!     fusionne quand ils se touchent et sont du même genre, les coupe
//!     quand une nouvelle demande d'un autre genre (ou F_UNLCK) en recouvre
//!     une partie (`posix_lock_inode`). Les POSIX d'un processus tombent
//!     dès qu'il ferme UN descripteur du fichier, même un autre que celui
//!     du verrou (le défaut célèbre de POSIX, que les OFD corrigent :
//!     `locks_remove_posix`, depuis `filp_flush`), sauf un descripteur
//!     O_PATH, et à sa fin ; les OFD, à la dernière fermeture de leur
//!     description (`locks_remove_file`) ;
//!   - les verrous de flock(2), sur tout le fichier, partagés ou exclusifs,
//!     à la description de fichier ouverte ; une conversion (partagé vers
//!     exclusif, ou l'inverse) rend d'abord l'ancien, puis demande le
//!     nouveau, sans rien garantir entre les deux (`flock_lock_inode`).
//!
//! Une demande qui en gêne une autre : EAGAIN, ou l'attente pour F_SETLKW,
//! F_OFD_SETLKW et flock sans LOCK_NB (voir `attendre_sans_fin` : un seul
//! programme tourne à la fois, et celui qui gêne, c'est lui).
//!
//! Une seule table pour toute la machine, sous un verrou court, plutôt
//! qu'une liste par inode (le `file_lock_context` de Linux) : il y a peu de
//! verrous à la fois (aucun, le plus souvent : la fermeture d'un
//! descripteur le voit sans prendre le verrou, `OCCUPEE`), et un inode du
//! tmpfs n'a pas à porter ce que seul fcntl demande. Option écartée : les
//! verrous obligatoires (mandatory locking), retirés de Linux en 5.15.

use crate::descripteurs::Fichier;
use crate::verrou::Verrou;
use crate::{cpu, tache};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use fichiers::tmpfs::Numero;

const EINTR: i64 = 4;
const EAGAIN: i64 = 11;
const ENOLCK: i64 = 37;

/// La plus grande position d'un verrou (l'OFFSET_MAX de Linux) : une
/// longueur nulle verrouille jusque-là, « jusqu'à la fin, même plus tard ».
pub const POSITION_MAX: u64 = i64::MAX as u64;

/// Le propriétaire d'un verrou de plage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proprietaire {
    /// Un processus (son pid) : les verrous POSIX.
    Processus(u32),
    /// Une description de fichier ouverte : les verrous OFD.
    Fichier(Fichier),
}

/// Un verrou de plage, ou une demande : [debut, fin], fin comprise, sur
/// l'inode `objet`.
#[derive(Clone, Copy, Debug)]
pub struct Plage {
    pub objet: Numero,
    pub proprietaire: Proprietaire,
    pub ecriture: bool,
    pub debut: u64,
    pub fin: u64,
}

impl Plage {
    fn recouvre(&self, autre: &Plage) -> bool {
        self.objet == autre.objet && self.debut <= autre.fin && autre.debut <= self.fin
    }

    /// `posix_locks_conflict` : sur le même objet, d'un autre propriétaire,
    /// des plages qui se recouvrent, et au moins une écriture.
    fn en_conflit(&self, autre: &Plage) -> bool {
        self.proprietaire != autre.proprietaire && self.recouvre(autre) && (self.ecriture || autre.ecriture)
    }
}

/// Un verrou de flock : tout l'objet, pour une description de fichier.
#[derive(Clone, Copy)]
struct Flock {
    objet: Numero,
    fichier: Fichier,
    exclusif: bool,
}

struct Table {
    /// Groupées par objet et propriétaire, chaque groupe trié par début
    /// (l'ordre de la liste `flc_posix` de Linux, que suit F_GETLK).
    plages: Vec<Plage>,
    flocks: Vec<Flock>,
}

static TABLE: Verrou<Table> = Verrou::new(Table { plages: Vec::new(), flocks: Vec::new() });
/// Y a-t-il un verrou (une plage ou un flock) ? Lu sans le verrou par les
/// fermetures : sans verrou, rien à faire (le `i_flctx` nul de Linux).
static OCCUPEE: AtomicBool = AtomicBool::new(false);

impl Table {
    fn conflit(&self, d: &Plage) -> Option<Plage> {
        self.plages.iter().find(|p| d.en_conflit(p)).copied()
    }

    /// Applique la demande `d` (de son propriétaire, sans conflit avec
    /// personne : vérifié avant) : ses verrous du même genre qui touchent
    /// la plage s'y fondent, ceux d'un autre genre qui la recouvrent sont
    /// coupés ; puis la plage, si ce n'est pas F_UNLCK (`genre` : None).
    /// La place d'abord : un verrou coupé en deux, et le nouveau (ENOLCK
    /// sinon, rien n'a changé).
    fn appliquer(&mut self, d: &Plage, genre: Option<bool>) -> Result<(), i64> {
        self.plages.try_reserve(2).map_err(|_| -ENOLCK)?;
        // La place du groupe dans la table, gardée même s'il se vide le
        // temps de fondre ou de couper : Linux change ses verrous EN PLACE
        // dans sa liste, et F_GETLK rend le premier qui gêne dans cet ordre.
        // Les retraits sont tous à cet indice ou après : il reste juste.
        let ancre = self.plages.iter().position(|q| q.objet == d.objet && q.proprietaire == d.proprietaire);
        let (mut debut, mut fin) = (d.debut, d.fin);
        let mut i = 0;
        while i < self.plages.len() {
            let p = self.plages[i];
            if p.objet != d.objet || p.proprietaire != d.proprietaire {
                i += 1;
                continue;
            }
            let touche = p.debut <= d.fin.saturating_add(1) && d.debut <= p.fin.saturating_add(1);
            if genre == Some(p.ecriture) && touche {
                debut = debut.min(p.debut);
                fin = fin.max(p.fin);
                self.plages.remove(i);
                continue;
            }
            if p.debut <= d.fin && d.debut <= p.fin {
                self.plages.remove(i);
                if p.debut < d.debut {
                    self.inserer(Plage { fin: d.debut - 1, ..p }, ancre);
                }
                if p.fin > d.fin {
                    self.inserer(Plage { debut: d.fin + 1, ..p }, ancre);
                }
                // Les morceaux insérés sont triés : la recherche reprend du
                // début du groupe, sans les revoir (ils ne recouvrent plus
                // la demande).
                i = 0;
                continue;
            }
            i += 1;
        }
        if let Some(ecriture) = genre {
            self.inserer(Plage { ecriture, debut, fin, ..*d }, ancre);
        }
        Ok(())
    }

    /// Insère `p` dans son groupe (objet, propriétaire), trié par début ; un
    /// groupe vidé à sa place d'avant (`ancre`), un groupe neuf à la fin. La
    /// place est réservée (`appliquer` : deux de plus au plus, pour un
    /// verrou coupé en deux et le nouveau) : `insert` n'alloue pas.
    fn inserer(&mut self, p: Plage, ancre: Option<usize>) {
        let meme = |q: &Plage| q.objet == p.objet && q.proprietaire == p.proprietaire;
        let i = match self.plages.iter().position(meme) {
            Some(premier) => {
                self.plages[premier..].iter().position(|q| !meme(q) || q.debut > p.debut).map_or(self.plages.len(), |k| premier + k)
            }
            None => ancre.unwrap_or(self.plages.len()).min(self.plages.len()),
        };
        self.plages.insert(i, p);
    }

    /// OCCUPEE suit la table ; une liste vide rend sa mémoire (le contrôle
    /// « memoire rendue » de la fin de chaque programme le verrait).
    fn mettre_a_jour(&mut self) {
        if self.plages.is_empty() {
            self.plages = Vec::new();
        }
        if self.flocks.is_empty() {
            self.flocks = Vec::new();
        }
        OCCUPEE.store(!self.plages.is_empty() || !self.flocks.is_empty(), Ordering::Relaxed);
    }
}

/// L'attente d'un verrou qui gêne (F_SETLKW, F_OFD_SETLKW, flock sans
/// LOCK_NB). Un seul programme tourne à la fois, sans fils : le verrou qui
/// gêne est à l'appelant lui-même, par une autre de ses descriptions
/// ouvertes (un OFD, un flock ; ses verrous POSIX ne le gênent jamais, ils
/// ont tous le même propriétaire). Personne ne le rendra. Linux attend
/// alors sans fin : il ne cherche l'interblocage qu'entre processus qui
/// attendent des verrous POSIX (`posix_locks_deadlock`), et un OFD ou un
/// flock n'attend personne. Nous aussi : le programme dort jusqu'à ce que
/// son temps soit épuisé (tache.rs), l'appel rend alors EINTR, et le
/// programme est arrêté au retour (SIGXCPU) : comme Linux, dont l'attente
/// est interrompue par un signal fatal. Écarté : EDEADLK, que Linux ne rend
/// pas ici, et qui laisserait le programme continuer comme si le verrou
/// pouvait se refuser.
fn attendre_sans_fin() -> i64 {
    loop {
        // Vérifier interruptions coupées, puis dormir : voir pourquoi dans
        // cpu::attendre_interruption.
        cpu::couper_interruptions();
        if tache::budget_epuise() {
            cpu::activer_interruptions();
            return -EINTR;
        }
        cpu::attendre_interruption();
    }
}

/// F_GETLK, F_OFD_GETLK : le premier verrou qui empêcherait la demande
/// `d` (`posix_test_lock`), s'il y en a un. F_OFD_GETLK de F_UNLCK
/// (`deverrouiller`, Linux 6.10) : le premier verrou du MÊME propriétaire
/// qui recouvre la plage (« F_UNLCK checks any locks on the same fd »).
pub fn tester(d: &Plage, deverrouiller: bool) -> Option<Plage> {
    let t = TABLE.verrouiller();
    if deverrouiller {
        return t.plages.iter().find(|p| p.proprietaire == d.proprietaire && d.recouvre(p)).copied();
    }
    t.conflit(d)
}

/// F_SETLK, F_SETLKW et leurs OFD : pose (`genre` : Some(ecriture)) ou
/// rend (None) la plage `d`. Un conflit : EAGAIN sans `attendre_le_verrou`,
/// sinon l'attente.
pub fn poser(d: &Plage, genre: Option<bool>, attendre_le_verrou: bool) -> Result<(), i64> {
    let demande = Plage { ecriture: genre.unwrap_or(false), ..*d };
    let mut t = TABLE.verrouiller();
    if genre.is_some() && t.conflit(&demande).is_some() {
        drop(t);
        return Err(if attendre_le_verrou { attendre_sans_fin() } else { -EAGAIN });
    }
    t.appliquer(&demande, genre)?;
    t.mettre_a_jour();
    Ok(())
}

/// flock(2) sur l'objet `objet` par la description `fichier` : LOCK_SH
/// (`exclusif` faux), LOCK_EX, ou LOCK_UN (`genre` : None). Une conversion
/// rend d'abord l'ancien verrou, puis demande le nouveau. Un conflit :
/// EWOULDBLOCK (EAGAIN) avec LOCK_NB, sinon l'attente.
pub fn flock(objet: Numero, fichier: Fichier, genre: Option<bool>, attendre_le_verrou: bool) -> Result<(), i64> {
    let mut t = TABLE.verrouiller();
    if let Some(i) = t.flocks.iter().position(|f| f.objet == objet && f.fichier == fichier) {
        if genre == Some(t.flocks[i].exclusif) {
            return Ok(());
        }
        t.flocks.swap_remove(i);
    }
    let resultat = match genre {
        None => Ok(()),
        Some(exclusif) if t.flocks.iter().any(|f| f.objet == objet && f.fichier != fichier && (f.exclusif || exclusif)) => {
            Err(None)
        }
        Some(exclusif) => match t.flocks.try_reserve(1) {
            Ok(()) => {
                t.flocks.push(Flock { objet, fichier, exclusif });
                Ok(())
            }
            Err(_) => Err(Some(-ENOLCK)),
        },
    };
    t.mettre_a_jour();
    drop(t);
    match resultat {
        Ok(()) => Ok(()),
        Err(Some(e)) => Err(e),
        Err(None) if attendre_le_verrou => Err(attendre_sans_fin()),
        Err(None) => Err(-EAGAIN),
    }
}

/// Le processus `pid` ferme un descripteur de l'objet `objet` : tous ses
/// verrous POSIX sur lui tombent (`locks_remove_posix`).
pub fn fermeture(pid: u32, objet: Numero) {
    retirer(|p| p.proprietaire == Proprietaire::Processus(pid) && p.objet == objet, |_| false);
}

/// La dernière référence à la description `fichier` s'en va (`__fput`,
/// `locks_remove_file`) : ses verrous OFD et son flock tombent. Sous le
/// verrou des fichiers (descripteurs.rs, `Ouverts::lacher`) : avant que
/// sa case ne puisse resservir à une autre description.
pub fn derniere_fermeture(fichier: Fichier) {
    retirer(|p| p.proprietaire == Proprietaire::Fichier(fichier), |f| f.fichier == fichier);
}

/// Le processus `pid` finit : ses verrous POSIX tombent, sur tous les
/// objets (ses descripteurs sont fermés : chacun l'aurait fait).
pub fn fin_du_processus(pid: u32) {
    retirer(|p| p.proprietaire == Proprietaire::Processus(pid), |_| false);
}

fn retirer(plage: impl Fn(&Plage) -> bool, flock: impl Fn(&Flock) -> bool) {
    if !OCCUPEE.load(Ordering::Relaxed) {
        return;
    }
    let mut t = TABLE.verrouiller();
    t.plages.retain(|p| !plage(p));
    t.flocks.retain(|f| !flock(f));
    t.mettre_a_jour();
}
