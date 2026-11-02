//! Les verrous de fichiers (fs/locks.c de Linux).
//!
//! Deux familles, qui s'ignorent l'une l'autre (Linux, depuis 2.0) :
//!   - les verrous de PLAGES d'octets de fcntl (F_SETLK, F_SETLKW,
//!     F_GETLK), de lecture (partagés) ou d'écriture (exclusifs). Leur
//!     PROPRIÉTAIRE est le processus (les verrous « POSIX », le
//!     `files_struct` de Linux : nos fils partagent la table des
//!     descripteurs, comme les siens), ou la description de fichier ouverte
//!     (les verrous « OFD », F_OFD_*, Linux 3.15). Un propriétaire n'est
//!     jamais en conflit avec lui-même : il remplace ses propres verrous, les
//!     fusionne quand ils se touchent et sont du même genre, les coupe
//!     quand une nouvelle demande d'un autre genre (ou F_UNLCK) en recouvre
//!     une partie (`posix_lock_inode`). Les POSIX d'un processus tombent
//!     dès qu'il ferme UN descripteur du fichier, même un autre que celui
//!     du verrou (le défaut célèbre de POSIX, que les OFD corrigent :
//!     `locks_remove_posix`, depuis `filp_flush`), sauf un descripteur
//!     O_PATH, et à sa fin ; les OFD, à la dernière fermeture de leur
//!     description (`locks_remove_file`). F_SETLKW attend ; un processus
//!     qui attendrait, de proche en proche, un verrou qu'il tient :
//!     EDEADLK (`posix_locks_deadlock`, dix maillons au plus ; pas pour les
//!     OFD, qui n'ont pas de processus) ;
//!   - les verrous de flock(2), sur tout le fichier, partagés ou exclusifs,
//!     à la description de fichier ouverte ; une conversion (partagé vers
//!     exclusif, ou l'inverse) rend d'abord l'ancien, puis demande le
//!     nouveau, sans rien garantir entre les deux (`flock_lock_inode`).
//!
//! Une demande qui en gêne une autre : EAGAIN, ou l'attente pour F_SETLKW,
//! F_OFD_SETLKW et flock sans LOCK_NB : la tâche dort (`attendre`) jusqu'à
//! ce qu'un verrou soit rendu ou réduit, revoit alors sa demande, et se
//! rendort si elle gêne encore. Un signal l'interrompt : ERESTARTSYS
//! (F_SETLKW, F_OFD_SETLKW et flock sont repris avec SA_RESTART, signal(7)).
//!
//! Une seule table pour toute la machine, sous un verrou court, plutôt
//! qu'une liste par inode (le `file_lock_context` de Linux) : il y a peu de
//! verrous à la fois (aucun, le plus souvent : la fermeture d'un
//! descripteur le voit sans prendre le verrou, `OCCUPEE`), et un inode du
//! tmpfs n'a pas à porter ce que seul fcntl demande. Une seule file
//! d'attente aussi, réveillée à chaque verrou rendu ou réduit, chacun
//! revoyant sa demande, plutôt que la liste des demandes bloquées par chaque
//! verrou (`fl_blocked_requests`) : les attentes sont rares, et chacune
//! revoit sa demande sous le verrou de la table. Option écartée : les
//! verrous obligatoires (mandatory locking), retirés de Linux en 5.15.

use crate::attente::{self, FileAttente, Sommeil};
use crate::cpu;
use crate::descripteurs::Fichier;
use crate::tache::{self, Reveil};
use crate::verrou::Verrou;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};
use fichiers::montages::Objet;

const EAGAIN: i64 = 11;
const EDEADLK: i64 = 35;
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
/// `objet`, d'un système de fichiers quelconque (le tmpfs, ou un système
/// monté : le verrou ne dépend que de l'identité de l'objet).
#[derive(Clone, Copy, Debug)]
pub struct Plage {
    pub objet: Objet,
    pub proprietaire: Proprietaire,
    /// La description de fichier par laquelle il a été posé (le `flc_file`
    /// de Linux) : /proc/<pid>/fdinfo ne montre un verrou POSIX que sous
    /// elle (`fdinfo`). Elle vit tant qu'il vit : un processus perd ses
    /// verrous POSIX sur l'objet dès qu'il en ferme un descripteur.
    pub fichier: Fichier,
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

/// Un verrou de flock : tout l'objet, pour une description de fichier, et
/// le processus qui l'a posé (le `flc_pid`, que montre fdinfo).
#[derive(Clone, Copy)]
struct Flock {
    objet: Objet,
    fichier: Fichier,
    exclusif: bool,
    pid: u32,
}

struct Table {
    /// Groupées par objet et propriétaire, chaque groupe trié par début
    /// (l'ordre de la liste `flc_posix` de Linux, que suit F_GETLK).
    plages: Vec<Plage>,
    flocks: Vec<Flock>,
    /// Les demandes POSIX qui attendent : qui attend, et qui tient le
    /// verrou qu'il attend (le `blocked_hash` et son `fl_blocker`), pour
    /// EDEADLK.
    attentes: Vec<(Proprietaire, Proprietaire)>,
    /// Compte chaque verrou rendu ou réduit : qui attend revoit sa demande
    /// quand il a changé.
    generation: u64,
    /// Les tâches qui attendent un verrou, réveillées toutes ensemble.
    file: FileAttente,
}

static TABLE: Verrou<Table> =
    Verrou::new(Table { plages: Vec::new(), flocks: Vec::new(), attentes: Vec::new(), generation: 0, file: FileAttente::new() });
/// Y a-t-il un verrou (une plage ou un flock) ? Lu sans le verrou par les
/// fermetures : sans verrou, rien à faire (le `i_flctx` nul de Linux).
static OCCUPEE: AtomicBool = AtomicBool::new(false);

impl Table {
    fn conflit(&self, d: &Plage) -> Option<Plage> {
        self.plages.iter().find(|p| d.en_conflit(p)).copied()
    }

    /// EDEADLK : le propriétaire de `bloquant` attend-il, de proche en
    /// proche, `demandeur` ? Dix maillons au plus, comme Linux
    /// (MAX_DEADLK_ITERATIONS) : au-delà, on attend.
    fn interblocage(&self, demandeur: Proprietaire, mut bloquant: Proprietaire) -> bool {
        for _ in 0..=10 {
            let Some(&(_, suivant)) = self.attentes.iter().find(|(qui, _)| *qui == bloquant) else { return false };
            if suivant == demandeur {
                return true;
            }
            bloquant = suivant;
        }
        false
    }

    /// Un verrou a été rendu ou réduit : réveille qui attend (sous le
    /// verrou de la table : celui qui s'inscrit a vu la même génération).
    fn reveiller(&mut self) {
        self.generation += 1;
        self.file.reveiller_toutes();
    }

    /// Applique la demande `d` (de son propriétaire, sans conflit avec
    /// personne : vérifié avant) : ses verrous du même genre qui touchent
    /// la plage s'y fondent, ceux d'un autre genre qui la recouvrent sont
    /// coupés ; puis la plage, si ce n'est pas F_UNLCK (`genre` : None).
    /// La place d'abord : un verrou coupé en deux, et le nouveau (ENOLCK
    /// sinon, rien n'a changé). Vrai si un verrou a été rendu ou réduit.
    /// Sa description (`fichier`), comme Linux, qui étend en place le
    /// premier verrou qu'une demande touche : celle du premier qui s'y
    /// fond, dans l'ordre du groupe ; mais celle de la demande, si un verrou
    /// d'un autre genre qu'elle recouvre entièrement la précède (`posix_lock_inode`
    /// le remplace par une COPIE de la demande, `locks_copy_lock`, et les verrous
    /// du même genre qui touchent ensuite se fondent dans cette copie) ; celle
    /// de la demande aussi, si rien ne s'y fond ; un morceau coupé garde la sienne.
    fn appliquer(&mut self, d: &Plage, genre: Option<bool>) -> Result<bool, i64> {
        self.plages.try_reserve(2).map_err(|_| -ENOLCK)?;
        // La place du groupe dans la table, gardée même s'il se vide le
        // temps de fondre ou de couper : Linux change ses verrous EN PLACE
        // dans sa liste, et F_GETLK rend le premier qui gêne dans cet ordre.
        // Les retraits sont tous à cet indice ou après : il reste juste.
        let ancre = self.plages.iter().position(|q| q.objet == d.objet && q.proprietaire == d.proprietaire);
        let (mut debut, mut fin) = (d.debut, d.fin);
        let mut fichier = None;
        let mut reduit = false;
        let mut i = 0;
        while i < self.plages.len() {
            let p = self.plages[i];
            if p.objet != d.objet || p.proprietaire != d.proprietaire {
                i += 1;
                continue;
            }
            let touche = p.debut <= d.fin.saturating_add(1) && d.debut <= p.fin.saturating_add(1);
            if genre == Some(p.ecriture) && touche {
                fichier.get_or_insert(p.fichier);
                debut = debut.min(p.debut);
                fin = fin.max(p.fin);
                self.plages.remove(i);
                continue;
            }
            if p.debut <= d.fin && d.debut <= p.fin {
                // Recouvert entièrement : le verrou est remplacé par une copie
                // de la demande, qui a sa description (voir plus haut).
                if p.debut >= d.debut && p.fin <= d.fin {
                    fichier.get_or_insert(d.fichier);
                }
                self.plages.remove(i);
                reduit = true;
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
            self.inserer(Plage { ecriture, debut, fin, fichier: fichier.unwrap_or(d.fichier), ..*d }, ancre);
        }
        Ok(reduit)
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
        if self.attentes.is_empty() {
            self.attentes = Vec::new();
        }
        OCCUPEE.store(!self.plages.is_empty() || !self.flocks.is_empty(), Ordering::Relaxed);
    }
}

/// Attend que la table change (un verrou rendu ou réduit) depuis la
/// génération `vue`, lue sous le verrou de la table avec la demande qui
/// gêne : comme un futex, s'inscrire sous le verrou, interruptions
/// coupées, puis dormir, interruptible (un signal : ERESTARTSYS). Une tâche
/// réveillée par la file n'y est plus : elle revoit sa demande ; sinon
/// (un réveil sans raison), elle se rendort.
fn attendre(vue: u64) -> Result<(), i64> {
    let interruptions = cpu::couper_interruptions();
    let r = loop {
        let t = TABLE.verrouiller();
        if t.generation != vue {
            break Ok(());
        }
        t.file.inscrire();
        drop(t);
        let reveil = attente::dormir(None, Sommeil::Interruptible);
        let moi = tache::courante();
        let t = TABLE.verrouiller();
        let encore = t.file.contient(moi);
        t.file.retirer(moi);
        drop(t);
        if !encore {
            break Ok(());
        }
        if reveil == Reveil::Signal {
            break Err(-crate::reprise::ERESTARTSYS);
        }
    };
    if interruptions {
        cpu::activer_interruptions();
    }
    r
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
/// rend (None) la plage `d`. Un conflit : EAGAIN sans `attendre_le_verrou` ;
/// sinon EDEADLK pour un processus qui s'attendrait lui-même, ou l'attente.
pub fn poser(d: &Plage, genre: Option<bool>, attendre_le_verrou: bool) -> Result<(), i64> {
    let demande = Plage { ecriture: genre.unwrap_or(false), ..*d };
    loop {
        let mut t = TABLE.verrouiller();
        if genre.is_some()
            && let Some(c) = t.conflit(&demande)
        {
            if !attendre_le_verrou {
                return Err(-EAGAIN);
            }
            let posix = matches!(d.proprietaire, Proprietaire::Processus(_));
            if posix && t.interblocage(d.proprietaire, c.proprietaire) {
                return Err(-EDEADLK);
            }
            if posix {
                t.attentes.try_reserve(1).map_err(|_| -ENOLCK)?;
                t.attentes.push((d.proprietaire, c.proprietaire));
            }
            let vue = t.generation;
            drop(t);
            let r = attendre(vue);
            if posix {
                let mut t = TABLE.verrouiller();
                if let Some(i) = t.attentes.iter().position(|&a| a == (d.proprietaire, c.proprietaire)) {
                    t.attentes.swap_remove(i);
                }
                t.mettre_a_jour();
            }
            r?;
            continue;
        }
        let reduit = t.appliquer(&demande, genre)?;
        t.mettre_a_jour();
        // Un verrou rendu, réduit ou coupé peut en libérer d'autres ; un
        // verrou en écriture neuf ne libère rien.
        if reduit || genre != Some(true) {
            t.reveiller();
        }
        return Ok(());
    }
}

/// flock(2) sur l'objet `objet` par la description `fichier`, pour le
/// processus `pid` : LOCK_SH (`exclusif` faux), LOCK_EX, ou LOCK_UN
/// (`genre` : None). Une conversion rend d'abord l'ancien verrou (les autres
/// sont réveillés), puis demande le nouveau, au nom de `pid`. Un conflit :
/// EWOULDBLOCK (EAGAIN) avec LOCK_NB, sinon l'attente. Chercher l'ancien, le
/// rendre et poser le nouveau se font sous une seule prise de la table, à
/// chaque tour, comme Linux (`flock_lock_inode`) : entre deux prises, un
/// autre fil de la même description poserait le sien, et LOCK_UN n'en
/// rendrait qu'un ; et une conversion en partage, que rien ne gêne, se
/// verrait refusée par celui qu'elle vient de réveiller.
pub fn flock(objet: Objet, fichier: Fichier, pid: u32, genre: Option<bool>, attendre_le_verrou: bool) -> Result<(), i64> {
    loop {
        let mut t = TABLE.verrouiller();
        let ancien = t.flocks.iter().position(|f| f.objet == objet && f.fichier == fichier);
        if let Some(i) = ancien {
            if genre == Some(t.flocks[i].exclusif) {
                return Ok(());
            }
            t.flocks.swap_remove(i);
        }
        let conflit = genre.is_some_and(|exclusif| t.flocks.iter().any(|f| f.objet == objet && (f.exclusif || exclusif)));
        if let Some(exclusif) = genre.filter(|_| !conflit) {
            // L'ancien, s'il y en avait un, a laissé sa place : un refus ne
            // le perd pas.
            t.flocks.try_reserve(1).map_err(|_| -ENOLCK)?;
            t.flocks.push(Flock { objet, fichier, exclusif, pid });
        }
        t.mettre_a_jour();
        if ancien.is_some() {
            t.reveiller();
        }
        if !conflit {
            return Ok(());
        }
        if !attendre_le_verrou {
            return Err(-EAGAIN);
        }
        let vue = t.generation;
        drop(t);
        attendre(vue)?;
    }
}

/// Le processus `pid` ferme un descripteur de l'objet `objet` : tous ses
/// verrous POSIX sur lui tombent (`locks_remove_posix`).
pub fn fermeture(pid: u32, objet: Objet) {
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

/// Les verrous que /proc/<pid>/fdinfo montre sous la description `fichier`
/// de l'objet `objet`, d'un descripteur du processus `pid`
/// (`show_fd_locks`), une ligne « lock: » chacun, numérotés de 1, au
/// format de /proc/locks (`lock_get_status`) : son flock d'abord, puis les
/// plages posées par elle (la liste `flc_posix`, dans son ordre), POSIX si
/// leur processus est `pid`, OFD si elles sont à elle ; le processus de
/// chacun (-1 pour un OFD), le périphérique et l'inode de l'objet
/// (`peripherique`, `ino`), la plage (« EOF » jusqu'au bout).
pub fn fdinfo(e: &mut dyn Write, objet: Objet, fichier: Fichier, pid: u32, (majeur, mineur): (u32, u32), ino: u64) -> fmt::Result {
    if !OCCUPEE.load(Ordering::Relaxed) {
        return Ok(());
    }
    let t = TABLE.verrouiller();
    let mut numero = 0;
    for f in t.flocks.iter().filter(|f| f.objet == objet && f.fichier == fichier) {
        numero += 1;
        writeln!(e, "lock:\t{}: FLOCK  ADVISORY  {} {} {:02x}:{:02x}:{} 0 EOF", numero, if f.exclusif { "WRITE" } else { "READ" }, f.pid,
                 majeur, mineur, ino)?;
    }
    let montrees = |p: &&Plage| {
        p.objet == objet && p.fichier == fichier
            && (p.proprietaire == Proprietaire::Processus(pid) || p.proprietaire == Proprietaire::Fichier(fichier))
    };
    for p in t.plages.iter().filter(montrees) {
        numero += 1;
        let (genre, qui) = match p.proprietaire {
            Proprietaire::Processus(q) => ("POSIX ", q as i64),
            Proprietaire::Fichier(_) => ("OFDLCK", -1),
        };
        write!(e, "lock:\t{}: {} ADVISORY  {} {} {:02x}:{:02x}:{} {} ", numero, genre, if p.ecriture { "WRITE" } else { "READ" }, qui,
               majeur, mineur, ino, p.debut)?;
        if p.fin == POSITION_MAX { writeln!(e, "EOF")? } else { writeln!(e, "{}", p.fin)? }
    }
    Ok(())
}

fn retirer(plage: impl Fn(&Plage) -> bool, flock: impl Fn(&Flock) -> bool) {
    if !OCCUPEE.load(Ordering::Relaxed) {
        return;
    }
    let mut t = TABLE.verrouiller();
    let avant = t.plages.len() + t.flocks.len();
    t.plages.retain(|p| !plage(p));
    t.flocks.retain(|f| !flock(f));
    let retires = avant != t.plages.len() + t.flocks.len();
    t.mettre_a_jour();
    if retires {
        t.reveiller();
    }
}
