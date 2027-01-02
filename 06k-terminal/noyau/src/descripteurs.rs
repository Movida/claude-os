//! Les fichiers ouverts et les descripteurs : ce que désigne le « 3 » d'un
//! `read(3, ...)`.
//!
//! Deux étages, comme dans Linux :
//!   - le FICHIER OUVERT (la `struct file`) : ce qu'a créé un `open`. Il
//!     tient l'inode, la position dans le fichier, le mode d'ouverture
//!     (lecture, écriture, O_APPEND, O_NONBLOCK), et sa SORTE, qui dit ce
//!     que font read, write, lseek... sur lui (les `file_operations` de
//!     Linux : un fichier du tmpfs, un dossier, /dev/null, la console...).
//!     Il est partagé : `dup` en fait un second descripteur, avec la même
//!     position (fork en fera autant, en 6l). Il vit tant qu'on le tient
//!     (un compteur), dans une table du noyau (`Ouverts`) ;
//!   - le DESCRIPTEUR : un petit nombre propre à un processus (la
//!     `files_struct` de Linux, dans l'entrée du processus sous son propre
//!     verrou, le `file_lock` : processus.rs, `descripteurs`), qui désigne
//!     un fichier ouvert, avec un seul drapeau à lui, « fermer à l'exec »
//!     (FD_CLOEXEC). Le plus petit numéro libre est toujours pris, comme le
//!     veut POSIX : c'est ce qui permet le vieux `close(1); open(...)` des
//!     shells.
//! Un appel système qui se sert d'un descripteur TIENT son fichier ouvert
//! jusqu'à sa fin (appels_fichiers::FichierTenu, le `fdget` de Linux) : un
//! autre fil du programme peut fermer le descripteur pendant ce temps, le
//! fichier ne disparaîtra qu'à la fin de l'appel.
//! Options écartées :
//!   - un seul étage (le numéro désigne directement l'inode et la
//!     position) : `dup` ne partagerait pas la position, ce que POSIX
//!     exige (deux processus qui écrivent à la suite dans le même journal) ;
//!   - des `Rc` pour les fichiers ouverts : leur allocation ne sait pas
//!     échouer, et une allocation demandée par un programme doit pouvoir
//!     rendre ENOMEM. Une table à index, avec un compteur explicite.
//! Une sorte de plus (les sockets, 6g), c'est une ligne de plus dans chaque
//! `match` des appels (appels_fichiers.rs). Certaines ont des données à elles, de deux
//! façons : sous le verrou des fichiers (la source d'un fichier de /proc :
//! `Donnees`), ou dans un objet du noyau qui a son propre verrou, et dont se
//! servent sans celui des fichiers les appels qui tiennent le fichier (un
//! eventfd, un epoll, depuis 6f : `Prive`). Un fichier ouvert connaît aussi
//! les éléments d'epoll qui le surveillent (`surveillants`) : à son dernier
//! `close`, ils meurent avant que sa case ne puisse resservir.

use alloc::vec::Vec;

use crate::faillible::VecFaillible;
use crate::partage::Arc;
use crate::programmes::NomCourt;
use fichiers::montages::Objet;
use fichiers::noyaufs::Sequence;
use fichiers::tmpfs::{Numero, Ouvert, Tmpfs};

/// Ce que font les appels sur un fichier ouvert (les file_operations).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sorte {
    /// Un fichier ordinaire du tmpfs : ses pages.
    Fichier,
    /// Un dossier : getdents64, pas read.
    Dossier,
    /// Ouvert avec O_PATH : ni lecture ni écriture, seulement un point de
    /// départ (fstat, fchdir, les appels *at).
    Chemin,
    /// /dev/null : rien à lire, tout s'écrit dans le vide.
    Null,
    /// /dev/zero : des zéros à lire, tout s'écrit dans le vide.
    Zero,
    /// /dev/full : des zéros à lire, plus de place pour écrire (ENOSPC).
    Plein,
    /// /dev/random et /dev/urandom : de l'aléa (le même, comme Linux
    /// depuis 5.6). Seul /dev/random (`random`) sait dire « prêt » à epoll
    /// (il attendait jadis que la réserve d'aléa soit pleine).
    Aleatoire { random: bool },
    /// /dev/console : l'écran et le port série. Pas encore un terminal
    /// (6k) : la lecture rend « fin de fichier ».
    Console,
    /// Un compteur que se partagent ceux qui s'attendent (eventfd, 6d) :
    /// son objet dans `Prive::EventFd`.
    EventFd,
    /// Une liste de fichiers à surveiller (epoll, 6d) : son objet dans
    /// `Prive::Epoll`.
    Epoll,
    /// Un bout de tube (6f) : son objet dans `Prive::Tube`, son inode dans
    /// le tmpfs (sans nom ; ou celui d'un tube nommé).
    Tube,
    /// Une socket (6g) : son objet dans `Prive::Socket`, son inode dans le
    /// tmpfs (sans nom, celui de sockfs chez Linux).
    Socket,
    /// Une instance d'inotify (6i) : son objet dans `Prive::Inotify`.
    Inotify,
    /// Un minuteur (timerfd, 6f) : son objet dans `Prive::TimerFd`.
    TimerFd,
    /// Des signaux lus comme un fichier (signalfd, 6f) : son masque dans
    /// `Prive::SignalFd`.
    SignalFd,
    /// Un processus ou un fil (pidfd, 6f) : son objet dans `Prive::PidFd`,
    /// son inode dans pidfs (`Objet::Pidfs`).
    PidFd,
    /// Un fichier d'un système du noyau (/proc, /sys, 6d), dont le contenu
    /// est fabriqué à la lecture (`Donnees::Noyau`), d'une des trois façons
    /// de Linux.
    Noyau { lecture: Lecture },
}

/// Comment se lit un fichier d'un système du noyau (mesuré sous Linux
/// 6.18 : trois comportements).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lecture {
    /// Des enregistrements, comme le `seq_file` de Linux (/proc/<pid>/maps,
    /// statm) : se lit par morceaux, à toute position ; lseek SEEK_SET et
    /// SEEK_CUR seulement.
    Sequence,
    /// Une valeur de /proc/sys (`proc_dointvec`) : tout d'un coup à la
    /// position 0, rien ailleurs ; lseek de `default_llseek`, d'un fichier
    /// de taille nulle.
    Valeur,
    /// Un attribut de sysfs (kernfs) : comme une séquence d'un seul
    /// enregistrement, mais lseek de `generic_file_llseek`, d'un fichier
    /// d'une page.
    Attribut,
}

impl Sorte {
    /// Ce fichier sait-il dire s'il est prêt, et réveiller qui l'attend (il
    /// a une opération `poll`, le `file_can_poll` de Linux) ? Seuls ceux-là
    /// peuvent être surveillés par epoll (EPERM sinon). Un fichier ordinaire
    /// ou un dossier est toujours prêt : on ne le surveille pas. Mesuré sous
    /// Linux 6.18 : /dev/null, /dev/zero, /dev/full et /dev/urandom refusés,
    /// /dev/random et les terminaux acceptés.
    pub fn sait_attendre(self) -> bool {
        matches!(self, Sorte::Aleatoire { random: true } | Sorte::Console | Sorte::EventFd | Sorte::Epoll | Sorte::Tube
                       | Sorte::Socket | Sorte::Inotify | Sorte::TimerFd | Sorte::SignalFd | Sorte::PidFd
                       | Sorte::Noyau { lecture: Lecture::Valeur | Lecture::Attribut })
    }
}

/// Les données propres à certaines sortes de fichiers ouverts, sous le
/// verrou des fichiers.
pub enum Donnees {
    Aucune,
    /// D'où vient le contenu d'un fichier d'un système du noyau (une source
    /// du noyau et son argument : procfs.rs), et où en est sa lecture.
    Noyau { source: u32, argument: u64, sequence: Sequence },
}

/// L'objet du noyau derrière un fichier ouvert qui en a un (le
/// `private_data` de Linux). Il a son propre verrou : un appel qui tient le
/// fichier en garde un Arc (appels_fichiers::FichierTenu), et s'en sert
/// sans le verrou des fichiers, même pour attendre. Option écartée, celle de
/// 6e : le compteur d'un eventfd sous le verrou des fichiers, repris à
/// chaque essai ; mais un `poll` ou un epoll qui attend un eventfd doit
/// s'inscrire dans sa file et l'y laisser, hors de tout appel sur lui, et
/// un réveil ne doit pas avoir à prendre le verrou de tous les fichiers.
#[derive(Clone)]
pub enum Prive {
    Aucun,
    EventFd(Arc<crate::evenements::EventFd>),
    Epoll(Arc<crate::epoll::Epoll>),
    /// Un bout de tube, et ce qu'il retient du compte des ouvertures en
    /// écriture (le `f_pipe` de Linux, voir `Tube::sonder`).
    Tube(Arc<crate::tube::Tube>, u32),
    Socket(Arc<crate::reseau::socket::Socket>),
    Inotify(Arc<crate::surveillance::Groupe>),
    TimerFd(Arc<crate::timerfd::TimerFd>),
    SignalFd(Arc<crate::signalfd::SignalFd>),
    PidFd(Arc<crate::pidfd::PidFd>),
}

/// Ce que tient un fichier ouvert : un inode du tmpfs, avec ce qu'a rendu
/// son ouverture (s'il compte parmi ses écrivains), ou un objet d'un
/// système de fichiers du noyau (6d : rien à rendre, ses inodes sont au
/// noyau).
#[derive(Clone, Copy, Debug)]
pub enum Tenu {
    Tmpfs(Ouvert),
    Noyau(Objet),
}

/// Un fichier ouvert (la `struct file`).
pub struct FichierOuvert {
    pub sorte: Sorte,
    pub tenu: Tenu,
    pub lecture: bool,
    pub ecriture: bool,
    /// Les drapeaux d'état qui restent (O_APPEND, O_NONBLOCK...), comme
    /// les rend F_GETFL.
    pub drapeaux: u32,
    /// Il sait lire et écrire sans attendre à la demande, sans O_NONBLOCK :
    /// preadv2 et pwritev2 y acceptent RWF_NOWAIT (le FMODE_NOWAIT de Linux,
    /// propre au fichier ouvert, pas à l'inode : voir `new`).
    pub sans_attente: bool,
    /// La position (pour un dossier : celle de `lire_dossier`).
    pub position: u64,
    /// Ce qui est propre à sa sorte, sous le verrou des fichiers (/proc)...
    pub donnees: Donnees,
    /// ... ou dans un objet à lui (eventfd, epoll).
    pub prive: Prive,
    /// Les éléments d'epoll qui le surveillent (le `f_ep` de Linux).
    pub surveillants: Vec<Arc<crate::epoll::Element>>,
    /// Son propriétaire (F_SETOWN, F_SETSIG, O_ASYNC), à la première demande (`f_owner`).
    pub proprietaire: Option<Arc<crate::asynchrone::Proprietaire>>,
    /// Le nom de base du chemin par lequel il a été ouvert, pour les
    /// messages (« dans libc.so.6[...] »).
    pub nom: NomCourt,
    /// Son chemin absolu et canonique (le `d_path` de Linux), calculé à
    /// l'ouverture : celui que montre /proc/self/maps. Vide s'il n'a pas pu
    /// l'être (plus de PATH_MAX octets, plus de mémoire) : ouvrir ne doit
    /// pas échouer pour un nom. Linux le recalcule à chaque lecture (un
    /// renommage s'y voit) ; nous gardons celui de l'ouverture, un écart
    /// voulu : il faudrait au tmpfs le parent de chaque fichier, qu'un lien
    /// physique rend ambigu (Linux tient le `dentry` de l'ouverture).
    pub chemin: Vec<u8>,
    /// Le dossier et l'entrée par lesquels il a été ouvert, s'il est du
    /// tmpfs et a un nom (6i) : à qui inotify adresse ses événements, comme
    /// au parent de son `dentry` chez Linux. Un renommage le suit (vfs.rs).
    /// Il tient son dossier : rendu à la fermeture (`Systeme::lacher`).
    pub lieu: Option<crate::surveillance::Lieu>,
    /// Combien le tiennent : ses descripteurs, les zones qui le projettent,
    /// et les appels système qui s'en servent (appels_fichiers::FichierTenu).
    references: u32,
}

impl FichierOuvert {
    pub fn new(sorte: Sorte, tenu: Tenu, lecture: bool, ecriture: bool, drapeaux: u32, chemin: &[u8]) -> FichierOuvert {
        let nom = NomCourt::de(chemin.rsplit(|&o| o == b'/').find(|n| !n.is_empty()).unwrap_or(chemin));
        // FMODE_NOWAIT, là où Linux 6.18 le met à l'ouverture (mesuré par
        // `linux/fichiers.c`) : /dev/null, /dev/zero, /dev/random et
        // /dev/urandom (la table `devlist` de drivers/char/mem.c ; pas
        // /dev/full), toute socket (`sock_alloc_file`), un eventfd, un
        // timerfd et un signalfd (`anon_inode_getfile_fmode`). Un tube
        // seulement s'il vient de pipe2 (`create_pipe_files`) : pas un tube
        // nommé, ni un tube rouvert par /proc/<pid>/fd, qui passent par
        // `fifo_open` (tube.rs : `pipe2` le met lui-même). Ni un fichier du
        // tmpfs (shmem ne le met pas), ni un dossier, ni la console (un
        // terminal).
        let sans_attente = matches!(sorte, Sorte::Null | Sorte::Zero | Sorte::Aleatoire { .. } | Sorte::Socket | Sorte::EventFd
                                           | Sorte::TimerFd | Sorte::SignalFd);
        FichierOuvert { sorte, tenu, lecture, ecriture, drapeaux, sans_attente, position: 0, donnees: Donnees::Aucune, prive: Prive::Aucun,
                       surveillants: Vec::new(), proprietaire: None, nom, chemin: Vec::new(), lieu: None, references: 1 }
    }

    /// Le même, avec son chemin canonique.
    pub fn avec_chemin(mut self, chemin: Vec<u8>) -> FichierOuvert {
        self.chemin = chemin;
        self
    }

    /// L'objet ouvert, dans la vue de tous les systèmes de fichiers.
    pub fn objet(&self) -> Objet {
        match self.tenu {
            Tenu::Tmpfs(o) => Objet::Tmpfs(o.numero),
            Tenu::Noyau(o) => o,
        }
    }

    /// Son inode du tmpfs, s'il en est un.
    pub fn numero(&self) -> Option<Numero> {
        match self.tenu {
            Tenu::Tmpfs(o) => Some(o.numero),
            Tenu::Noyau(_) => None,
        }
    }

    /// Le nom qui l'a ouvert a-t-il disparu (le `d_unlinked` de son dentry,
    /// que /proc dit « (deleted) ») ? Par son lieu, s'il en a un au tmpfs :
    /// son entrée n'est plus, même si un autre lien physique garde l'inode,
    /// et un fichier O_TMPFILE n'en a jamais eu, même lié ensuite par
    /// linkat (mesuré : « /tmp/#123 (deleted) » après le lien). Sans lieu
    /// (un dossier rouvert par « . » une fois effacé, la racine, ce
    /// qu'ouvre le noyau), par le nombre de liens de l'inode. Un tube ou une
    /// socket sans nom, jamais : leur inode a un lien (pipefs, sockfs).
    pub fn efface(&self, fs: &Tmpfs) -> bool {
        let Some(n) = self.numero() else { return false };
        match &self.lieu {
            Some(l) if let Objet::Tmpfs(d) = l.dossier => !fs.a_l_entree(d, l.cookie, n),
            _ => fs.attributs(n).nlink == 0,
        }
    }

    /// L'inode du tmpfs d'un fichier dont la sorte ne vient que du tmpfs (un
    /// fichier ordinaire, un périphérique de /dev) : l'ouverture l'a choisie
    /// ainsi (appels_fichiers::sorte).
    pub fn inode(&self) -> Numero {
        self.numero().expect("une sorte du tmpfs sur un objet d'un systeme monte")
    }
}

/// Le numéro d'un fichier ouvert dans la table du noyau.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fichier(u32);

impl Fichier {
    /// Le numéro tel que le garde une zone de fichier (../zones).
    pub fn de(numero: u32) -> Fichier {
        Fichier(numero)
    }

    pub fn numero(self) -> u32 {
        self.0
    }
}

/// L'inode de pidfs que tient un fichier ouvert O_PATH (`ajouter`) ; un pidfd tient le
/// sien par son objet (`Prive::PidFd`).
fn inode_de_pidfs(f: &FichierOuvert) -> Option<u32> {
    match (&f.sorte, &f.tenu) {
        (Sorte::Chemin, Tenu::Noyau(Objet::Pidfs(n))) => Some(*n),
        _ => None,
    }
}

/// La table des fichiers ouverts, sous le verrou du système de fichiers
/// (vfs.rs).
#[derive(Default)]
pub struct Ouverts {
    cases: Vec<Option<FichierOuvert>>,
}

impl Ouverts {
    /// Range un fichier ouvert neuf (tenu une fois). ENOMEM si la table ne
    /// peut pas grandir.
    pub fn ajouter(&mut self, f: FichierOuvert) -> Result<Fichier, FichierOuvert> {
        // Un O_PATH d'un inode de pidfs le tient tant qu'il est ouvert (pidfd.rs,
        // INODES) : pris ici, rendu à la dernière fermeture (`lacher_en`), le seul
        // passage de tout fichier ouvert, d'où qu'il vienne (un chemin, /proc/<pid>/fd).
        let inode = inode_de_pidfs(&f);
        if let Some(n) = inode
            && crate::pidfd::tenir_inode(n).is_err()
        {
            return Err(f);
        }
        // Un fichier ouvert de /proc ou de /sys tient l'inode de son objet
        // (inodes_du_noyau.rs) : ses dates restent tant qu'il est ouvert,
        // même invalide (un descripteur fermé, un processus parti).
        let monte = match f.tenu {
            Tenu::Noyau(o @ Objet::Monte(..)) => Some(o),
            _ => None,
        };
        if let Some(i) = self.cases.iter().position(Option::is_none) {
            if let Some(o) = monte {
                crate::inodes_du_noyau::tenir(o);
            }
            self.cases[i] = Some(f);
            return Ok(Fichier(i as u32));
        }
        if let Err(Some(f)) = self.cases.ajouter_ou_rendre(Some(f)) {
            if let Some(n) = inode {
                crate::pidfd::lacher_inode(n);
            }
            return Err(f);
        }
        if let Some(o) = monte {
            crate::inodes_du_noyau::tenir(o);
        }
        Ok(Fichier(self.cases.len() as u32 - 1))
    }

    pub fn fichier(&mut self, f: Fichier) -> &mut FichierOuvert {
        self.cases[f.0 as usize].as_mut().expect("fichier ouvert disparu")
    }

    /// Le fichier ouvert `f`, s'il l'est encore, à lire.
    pub fn voir(&self, f: Fichier) -> Option<&FichierOuvert> {
        self.cases.get(f.0 as usize).and_then(Option::as_ref)
    }

    /// Le fichier ouvert `f`, s'il l'est encore.
    pub fn peut_etre(&mut self, f: Fichier) -> Option<&mut FichierOuvert> {
        self.cases.get_mut(f.0 as usize).and_then(Option::as_mut)
    }

    /// Tous les fichiers ouverts (pour suivre un renommage : vfs.rs).
    pub fn tous(&mut self) -> impl Iterator<Item = &mut FichierOuvert> {
        self.cases.iter_mut().flatten()
    }

    /// Un fichier ouvert tient-il l'entrée `cookie` du dossier `dossier`
    /// (son lieu) : le `dentry` de Linux est-il encore tenu ?
    pub fn tient_l_entree(&self, dossier: Numero, cookie: u64) -> bool {
        self.cases.iter().flatten().any(|f| f.lieu.as_ref().is_some_and(|l| l.dossier == Objet::Tmpfs(dossier) && l.cookie == cookie))
    }

    /// Combien le tiennent (`file_count`).
    pub fn references(&self, f: Fichier) -> u32 {
        self.voir(f).map_or(0, |o| o.references)
    }

    /// Le fichier est tenu une fois de plus (dup).
    pub fn prendre(&mut self, f: Fichier) {
        self.fichier(f).references += 1;
    }

    /// Le fichier est tenu une fois de moins : au dernier, il est retiré
    /// de la table, et rendu à l'appelant pour qu'il le ferme (qu'il rende
    /// l'inode au tmpfs). Une table vide rend sa mémoire. Avant que sa case
    /// ne puisse resservir, les éléments d'epoll qui le surveillaient
    /// meurent, et, si c'est un epoll, les siens quittent leurs fichiers
    /// (epoll::fichier_ferme, le `eventpoll_release` de Linux) : un élément
    /// ne tient pas son fichier, il le désigne par sa case.
    pub fn lacher(&mut self, f: Fichier) -> Option<FichierOuvert> {
        self.lacher_en(f, true)
    }

    /// Comme `lacher`, pour le fichier d'une ouverture qui n'a pas abouti
    /// (vfs.rs, `abandonner`) : le bout d'un tube n'est pas fermé (pas de
    /// `pipe_release`), son compte seulement défait
    /// (`tube::fichier_jamais_ouvert`).
    pub fn abandonner(&mut self, f: Fichier) -> Option<FichierOuvert> {
        self.lacher_en(f, false)
    }

    fn lacher_en(&mut self, f: Fichier, ouvert: bool) -> Option<FichierOuvert> {
        let fichier = self.fichier(f);
        fichier.references -= 1;
        if fichier.references > 0 {
            return None;
        }
        let mut ferme = self.cases[f.0 as usize].take();
        if let Some(o) = ferme.as_mut() {
            // Ses verrous OFD et son flock (`locks_remove_file`).
            crate::verrous_de_fichiers::derniere_fermeture(f);
            crate::epoll::fichier_ferme(self, o);
            if ouvert {
                crate::tube::fichier_ferme(o, f);
            } else {
                crate::tube::fichier_jamais_ouvert(o);
            }
            if let Tenu::Noyau(objet @ Objet::Monte(..)) = o.tenu {
                crate::inodes_du_noyau::lacher(objet);
            }
            crate::reseau::socket::fichier_ferme(o, f);
            crate::surveillance::fichier_ferme(o, f);
            if let Some(n) = inode_de_pidfs(o) {
                crate::pidfd::lacher_inode(n);
            }
        }
        while self.cases.last().is_some_and(Option::is_none) {
            self.cases.pop();
        }
        if self.cases.is_empty() {
            self.cases = Vec::new();
        }
        ferme
    }
}

/// Un descripteur : le fichier ouvert qu'il désigne, et son drapeau.
#[derive(Clone, Copy, Debug)]
pub struct Descripteur {
    pub fichier: Fichier,
    /// FD_CLOEXEC : fermé par execve (6l).
    pub fermer_a_l_exec: bool,
}

/// La limite du nombre de descripteurs (RLIMIT_NOFILE) de Linux par défaut
/// : 1024, que le programme peut relever jusqu'à 4096 (la limite dure).
pub const LIMITE_DESCRIPTEURS: (u64, u64) = (1024, 4096);

/// Une case de la table des descripteurs.
#[derive(Clone, Copy, Debug)]
enum Case {
    Libre,
    /// Prise par un appel en cours (openat, dup, eventfd...), qui y
    /// installera son fichier : le numéro n'est plus libre, mais rien ne s'y
    /// lit encore. C'est l'état d'un numéro entre le `get_unused_fd_flags` et
    /// le `fd_install` de Linux : un autre fil qui s'en sert entre les deux
    /// reçoit EBADF (pas de fichier), et un `dup2` vers lui EBUSY.
    Reservee,
    Ouverte(Descripteur),
}

/// Pourquoi la table refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refus {
    /// Plus de numéro libre sous la limite (EMFILE).
    PlusDeNumero,
    /// La table ne peut pas grandir (ENOMEM).
    PlusDeMemoire,
    /// Le numéro est réservé par un appel en cours (EBUSY, pour dup2).
    Reserve,
}

/// Les descripteurs d'un processus (la `files_struct` de Linux).
///
/// Un numéro s'obtient en deux temps, comme dans Linux : RÉSERVÉ
/// (`reserver`, le plus petit libre, la table agrandie s'il le faut), puis
/// le fichier INSTALLÉ (`installer`, qui ne peut plus échouer). Entre les
/// deux, l'appel fait ce qui peut échouer (résoudre un chemin, ouvrir), et
/// rend le numéro s'il échoue (`liberer`). Choisir le numéro et l'occuper
/// dans la même section est ce qui empêche deux fils qui ouvrent en même
/// temps de recevoir le même. Option écartée : chercher un numéro libre
/// (sans le prendre) au début, et installer à la fin, comme jusqu'à 6d ;
/// avec un seul fil, personne ne pouvait le prendre entre les deux.
pub struct Descripteurs {
    cases: Vec<Case>,
    /// RLIMIT_NOFILE : (courante, dure). Aucun descripteur à cette valeur
    /// ou au-delà.
    pub limite: (u64, u64),
    /// Le plus grand numéro jamais pris : de lui vient la taille qu'aurait
    /// la table de Linux (`taille_linux`).
    plus_haut: u64,
}

impl Drop for Descripteurs {
    /// Une table jetée avec ses fichiers (un lancement refusé après l'avoir
    /// remplie : programmes.rs) les ferme. Une table vide (la fin ordinaire
    /// d'un processus, qui ferme les siens d'abord : Processus::drop) ne
    /// prend aucun verrou.
    fn drop(&mut self) {
        self.fermer_tous();
    }
}

impl Default for Descripteurs {
    /// Une table vide : ce que `fil_termine` laisse à la place de celle du
    /// processus qui finit (`core::mem::take`).
    fn default() -> Descripteurs {
        Descripteurs::new()
    }
}

impl Descripteurs {
    pub fn new() -> Descripteurs {
        Descripteurs { cases: Vec::new(), limite: LIMITE_DESCRIPTEURS, plus_haut: 0 }
    }

    /// Ferme tous les descripteurs : chaque fichier est tenu une fois de
    /// moins. Jamais sous le verrou des fichiers (on le prend).
    pub fn fermer_tous(&mut self) {
        loop {
            let Some(fd) = self.ouverts(0, u64::MAX).next() else { break };
            if let Some(d) = self.retirer(fd) {
                crate::vfs::avec_systeme(|s, cadres| s.lacher(d.fichier, cadres));
            }
        }
    }

    /// La case `fd` (libre au-delà de la fin de la table). Linux ne regarde
    /// que les 32 bits bas d'un numéro (un `unsigned int`).
    fn case(&self, fd: u64) -> Case {
        self.cases.get(fd as u32 as usize).copied().unwrap_or(Case::Libre)
    }

    /// Le descripteur `fd`, s'il est ouvert (pas s'il est seulement réservé).
    pub fn get(&self, fd: u64) -> Option<Descripteur> {
        match self.case(fd) {
            Case::Ouverte(d) => Some(d),
            Case::Libre | Case::Reservee => None,
        }
    }

    pub fn get_mut(&mut self, fd: u64) -> Option<&mut Descripteur> {
        match self.cases.get_mut(fd as u32 as usize) {
            Some(Case::Ouverte(d)) => Some(d),
            _ => None,
        }
    }

    /// La table, assez grande pour la case `fd` ; ENOMEM si elle ne peut pas
    /// grandir (rien n'a changé).
    fn agrandir(&mut self, fd: u64) -> Result<(), Refus> {
        let i = fd as usize;
        if i >= self.cases.len() {
            self.cases.redimensionner(i + 1, Case::Libre).map_err(|_| Refus::PlusDeMemoire)?;
        }
        self.plus_haut = self.plus_haut.max(fd);
        Ok(())
    }

    /// La taille qu'aurait la table de Linux (le `max_fds` de sa `fdtable`) :
    /// 64 cases d'abord, puis la puissance de deux qui contient le plus
    /// grand numéro jamais pris (`alloc_fdtable`), jamais moins. `select`
    /// ne regarde pas au-delà (ni ne lit, ni n'écrit les bits suivants des
    /// ensembles du programme). La nôtre rétrécit quand on ferme ; il faut
    /// donc s'en souvenir.
    pub fn taille_linux(&self) -> u64 {
        (self.plus_haut + 1).next_power_of_two().max(64)
    }

    /// Le numéro `fd` est-il pris, ouvert ou seulement réservé (son bit
    /// dans l'`open_fds` de Linux, posé dès `alloc_fd`) ?
    pub fn pris(&self, fd: u64) -> bool {
        !matches!(self.case(fd), Case::Libre)
    }

    /// Réserve le plus petit numéro libre, `minimum` ou au-delà, sous la
    /// limite (le `alloc_fd` de Linux) : EMFILE s'il n'y en a plus, ENOMEM si
    /// la table ne peut pas grandir.
    pub fn reserver(&mut self, minimum: u64) -> Result<u64, Refus> {
        let fd = (minimum..self.limite.0).find(|&fd| matches!(self.case(fd), Case::Libre)).ok_or(Refus::PlusDeNumero)?;
        self.agrandir(fd)?;
        self.cases[fd as usize] = Case::Reservee;
        Ok(fd)
    }

    /// Installe `d` au numéro `fd`, réservé par `reserver` (le `fd_install`
    /// de Linux) : la table a déjà sa place, rien ne peut échouer. Sur une
    /// case qui n'est pas réservée, c'est une erreur du noyau : on s'arrête
    /// (le `BUG_ON` de Linux), plutôt que d'écraser un descripteur ouvert
    /// dont le fichier ne serait jamais lâché.
    pub fn installer(&mut self, fd: u64, d: Descripteur) {
        let case = &mut self.cases[fd as usize];
        assert!(matches!(case, Case::Reservee), "installer sur un numero non reserve");
        *case = Case::Ouverte(d);
    }

    /// Rend le numéro réservé `fd`, sans fichier installé (l'appel a échoué
    /// : le `put_unused_fd` de Linux).
    pub fn liberer(&mut self, fd: u64) {
        let case = &mut self.cases[fd as usize];
        assert!(matches!(case, Case::Reservee), "liberer un numero non reserve");
        *case = Case::Libre;
        self.rogner();
    }

    /// Range `d` au numéro `fd` (sous la limite), à la place de celui qui y
    /// était, rendu : à l'appelant de lâcher son fichier (dup2). Un numéro
    /// réservé par un autre appel : EBUSY (le `do_dup2` de Linux) ; ENOMEM si
    /// la table ne peut pas grandir. Rien n'a changé en cas de refus.
    pub fn remplacer(&mut self, fd: u64, d: Descripteur) -> Result<Option<Descripteur>, Refus> {
        self.agrandir(fd)?;
        let case = &mut self.cases[fd as usize];
        match core::mem::replace(case, Case::Ouverte(d)) {
            Case::Libre => Ok(None),
            Case::Ouverte(ancien) => Ok(Some(ancien)),
            Case::Reservee => {
                *case = Case::Reservee;
                Err(Refus::Reserve)
            }
        }
    }

    /// Retire le descripteur ouvert `fd` (pas un numéro seulement réservé :
    /// close y voit EBADF, comme Linux) : à l'appelant de lâcher son fichier.
    pub fn retirer(&mut self, fd: u64) -> Option<Descripteur> {
        let case = self.cases.get_mut(fd as u32 as usize)?;
        let Case::Ouverte(d) = *case else { return None };
        *case = Case::Libre;
        self.rogner();
        Some(d)
    }

    /// Les cases libres de la fin rendues ; une table vide rend sa mémoire
    /// (le contrôle « memoire rendue » des programmes le verrait).
    fn rogner(&mut self) {
        while self.cases.last().is_some_and(|c| matches!(c, Case::Libre)) {
            self.cases.pop();
        }
        if self.cases.is_empty() {
            self.cases = Vec::new();
        }
    }

    /// Les numéros des descripteurs ouverts dans [premier, dernier].
    pub fn ouverts(&self, premier: u64, dernier: u64) -> impl Iterator<Item = u64> + '_ {
        let fin = (self.cases.len() as u64).min(dernier.saturating_add(1));
        (premier..fin).filter(|&fd| self.get(fd).is_some())
    }
}
