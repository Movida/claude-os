//! TCP dans le noyau (6h) : les sockets de flux d'IPv4. Les règles d'une
//! connexion sont dans inet::tcp (la machine à états, testée sur l'hôte),
//! celles des ports dans inet::ports_tcp ; ici, ce qui les relie aux
//! programmes et au réseau : la socket et sa possession (attente.rs), la
//! table des ports, les écoutes et leurs filles, TIME_WAIT, l'émission des
//! segments, les attentes et les copies.
//!
//! LA SOCKET. Une socket TCP est une `Socket` de 6g (son fichier, ses
//! options de SOL_SOCKET et SOL_IP sous son `Mutex`, SO_RCVBUF et
//! SO_SNDBUF), plus un FLUX : une `Possession<Partie>`. La partie possédée
//! tient ce que font les appels (l'adresse, le port, la connexion entière
//! ou l'écoute) ; son premier étage (`Premier`), ce que lisent `poll` et
//! epoll même quand un appel possède la socket.
//!
//! L'ÉCOUTE et ses FILLES (plan de 6h, section 4) : un SYN reçu par une
//! écoute crée une fille (SYN_RECEIVED, une `Tcb` neuve), qui reste une
//! valeur dans la file de l'écoute jusqu'à `accept`, comme la
//! `request_sock` de Linux avant le troisième ACK (Linux, lui, en fait une
//! socket entière dès la poignée de main finie). Choix gardé : la socket
//! (son Arc, son inode, sa partie possédée) ne naît que dans l'appel
//! système qui la donne au programme, où sa mémoire peut manquer sans rien
//! perdre (la fille reste en file) ; un client du dehors ne fait allouer
//! au noyau que la petite valeur de la fille, sous la borne de la file. Le
//! prix : une fille établie n'est pas une socket, et ce qui la concerne
//! (poll de l'écoute, accept, un RST, une erreur ICMP) passe par l'écoute
//! (`Fille::prete`, `ranger_filles`). La table des ports la désigne par
//! « l'écoute, et sa fille de tel numéro » ; `accept4`, dans l'appel
//! système, la sort de la file et lui fait sa socket. Deux files, deux
//! bornes (`tcp_conn_request`, mesurées) : la file des demandes (les filles
//! encore en SYN_RECEIVED) est pleine quand elle en compte plus que `backlog` ;
//! un SYN reçoit alors un cookie (inet::cookies, `tcp_syncookies` : 1) au lieu
//! d'une demande, et rien n'est gardé, la fille naissant du dernier ACK ; la file
//! d'acceptation (les prêtes) est pleine quand elle en compte plus que `backlog`
//! (`sk_acceptq_is_full`) : le SYN, ou l'ACK d'un cookie, est jeté.
//!
//! LA FIN. Le dernier `close` (différé, socket.rs) envoie FIN, ou RST s'il
//! reste des données non lues (RFC 2525, mesuré) ; la socket devient
//! ORPHELINE : la table des ports la garde vivante jusqu'à la fin de la
//! connexion. Une connexion qui arrive en TIME_WAIT (orpheline ou non),
//! ou orpheline en FIN_WAIT_2, devient une petite entrée de TIME_WAIT
//! (`TempsAttente`), et la socket est rendue, comme `tcp_time_wait`.
//!
//! LES MINUTEURS (commit 6 : la retransmission, l'ACK retardé, la sonde de
//! fenêtre) sont tenus par la connexion (inet::tcp, `echeance` et
//! `minuteur`) ; la socket inscrit la prochaine échéance de sa connexion,
//! ou de ses filles pour une écoute, dans les échéances du
//! réseau (tache.rs, sous le numéro de la socket), et la tâche du réseau
//! la réveille à l'heure (`minuteur_du_reseau` : tout de suite, ou par un
//! drapeau que verra la possession rendue). Une entrée de TIME_WAIT prend
//! un numéro neuf, pour sa place dans la table et pour son échéance.
//!
//! LES VERROUS, dans l'ordre de Linux : la possession d'une socket, son
//! verrou court, puis la table des ports (au plus profond). Ce qui se fait
//! sous le verrou court se fait dans le contexte réseau (contexte.rs) :
//! ce qui part par `lo` y est déposé, livré à la fin.

use super::boucle;
use super::contexte;
use super::horodatage;
use super::ipv4;
use super::filtre::{self, Filtre, Verdict};
use super::paquet::{self, Contexte, Paquet, Retenue};
use super::snmp::MIB;
use super::zerocopie::{self, Avis};
use super::socket::{self, Protocole, Socket};
use crate::attente::{FileAttente, Garde, Possede, Possession, Sommeil};
use crate::faillible::{self, FileFaillible, VecFaillible};
use crate::partage::{Arc, ArcVide, Weak};
use crate::sondage::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI, POLLRDNORM, POLLWRNORM};
use crate::tache::Reveil;
use crate::verrou::Verrou;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use formats::reseau::ethernet as fethernet;
use formats::reseau::ipv4 as fipv4;
use formats::reseau::Erreur;
use formats::reseau::tcp::{self as ftcp, Tcp};
use inet::cookies::{self, Debordement, OptionsCachees, Quadruplet, Sort};
use inet::groupes::{Choix, Refus as RefusDeGroupe};
use inet::ports_tcp::{self, Destinataire, Lien, Sorte};
use inet::routes::Portee;
use inet::snmp::{Icmp as CompteurIcmp, Ip as CompteurIp, Tcp as Compteur};
use inet::tcp::{self as itcp, Charge, Compte, Etat, Recu, Tcb};

const EINVAL: i64 = 22;
const EAGAIN: i64 = 11;
const EINTR: i64 = 4;
const EPIPE: i64 = 32;
const EACCES: i64 = 13;
const EADDRINUSE: i64 = 98;
const EADDRNOTAVAIL: i64 = 99;
const ENFILE: i64 = 23;
const EAFNOSUPPORT: i64 = 97;
const EISCONN: i64 = 106;
const ENOTCONN: i64 = 107;
const EALREADY: i64 = 114;
const EINPROGRESS: i64 = 115;
const ENOBUFS: i64 = 105;
const ENOMEM: i64 = 12;
const ECONNABORTED: i64 = 103;

/// SOCK_STREAM, et le protocole d'IPv4.
pub const SOCK_STREAM: u64 = 1;
/// Un drapeau du noyau pour `recevoir_programme` (ceux d'un programme
/// tiennent dans 32 bits) : sendfile d'une socket vers un tube
/// (`tcp_splice_read`, 6i), qui rend dès qu'il a quelque chose, sans
/// regarder SO_RCVLOWAT.
pub const MSG_EPISSER: u64 = 1 << 32;
pub const IPPROTO_TCP: u64 = 6;

/// Les tailles de départ des tampons d'une socket TCP (`tcp_rmem[1]`,
/// `tcp_wmem[1]`, mesurées : 131 072 et 16 384) ; leurs plafonds dépendent de
/// la mémoire de la machine (`RECEPTION_MAX`, `ENVOI_MAX`).
pub const RCVBUF_DEFAUT: u32 = 131_072;
pub const SNDBUF_DEFAUT: u32 = 16_384;
/// La plus longue file d'écoute (`somaxconn`).
pub const SOMAXCONN: usize = 4096;
/// `tcp_syncookies` : 1, comme Linux 6.18 : un SYN que la file des demandes ne peut plus garder reçoit
/// un cookie (inet::cookies). Ni 0 (jeter) ni 2 (toujours) : rien ne change ce réglage ici (écrire
/// dans /proc/sys demande root, qu'aucun de nos programmes n'est), mais le tri d'un SYN
/// (`cookies::sort_du_syn`) sait les trois.
pub const SYNCOOKIES: u8 = 1;
/// Le temps en TIME_WAIT (TCP_TIMEWAIT_LEN, 60 s), et celui d'une orpheline
/// en FIN_WAIT_2 sans TCP_LINGER2 (`tcp_fin_timeout`, 60 s aussi).
pub const TEMPS_ATTENTE: u64 = 60_000_000_000;
/// Le nombre d'entrées de la table des ports et de TIME_WAIT
/// (`tcp_max_tw_buckets`, en plus petit).
const MAX_PORTS: usize = 1024 + MAX_TW;
pub const MAX_TW: usize = 4096;

/// Une charge reçue : le paquet, réduit à sa charge TCP. Pour la fusion à l'arrivée
/// (inet, tcp/recus.rs) : venu d'une carte, ses octets sont dans sa tête (linéaire) ;
/// venu par lo, c'est le clone du `sk_buff` de l'émetteur (sa taille vraie, dans son
/// `Contexte`) : ses octets sont dans ses fragments, sa tête pèse 960 octets, et il est
/// partagé tant que l'émetteur tient le sien.
impl Charge for Paquet {
    fn octets(&self) -> &[u8] {
        self.donnees()
    }
    fn avancer(&mut self, n: usize) {
        let n = n.min(self.longueur());
        let _ = self.retirer_entete(n);
    }
    fn taille_vraie(&self) -> usize {
        Paquet::taille_vraie(self)
    }
    fn neuve(n: usize) -> Option<Paquet> {
        Paquet::vide(n)
    }
    fn completer(&mut self, o: &[u8]) {
        if let Some(d) = self.ajouter_fin(o.len()) {
            d.copy_from_slice(o);
        }
    }
    fn place_au_bout(&self) -> usize {
        Paquet::place_au_bout(self)
    }
    fn segments(&self) -> u32 {
        u32::from(self.contexte().segments).max(1)
    }
    fn taille_des_segments(&self) -> u32 {
        u32::from(self.contexte().taille_segments)
    }
    fn clonee(&self) -> bool {
        self.partage()
    }
    fn lineaire(&self) -> bool {
        self.contexte().taille_vraie == 0
    }
    fn fragments(&self) -> u32 {
        u32::from(self.contexte().fragments)
    }
    fn tete(&self) -> usize {
        if self.contexte().taille_vraie == 0 { Paquet::taille_vraie(self) } else { paquet::TAILLE_VIDE }
    }
    fn tete_rendue(&mut self) {
        self.rendre_tete();
    }
}

/// À qui va un segment, dans la table des ports.
#[derive(Clone)]
pub enum Cible {
    Socket(Arc<Socket>),
    /// La fille `numero` de l'écoute.
    Fille(Arc<Socket>, u64),
}

/// Une entrée de TIME_WAIT : ses règles (inet::tcp::attente), et ce que le
/// noyau en garde.
#[derive(Clone, Copy)]
struct TempsAttente {
    /// Son numéro à elle, dans la table et la liste des échéances (pas
    /// celui de la socket : voir `ports_tcp::Table::temps_attente`).
    numero: u64,
    locale: [u8; 4],
    distante: [u8; 4],
    regles: itcp::attente::Attente,
    /// Le TOS de la socket quand elle y est entrée (`tw_tos`) : celui de ses
    /// ACK.
    tos: u8,
    /// La liaison de la socket à une interface (`tw_bound_dev_if`) : celle de
    /// ses ACK et de ses RST (sa table la garde aussi) ; et son IP_TRANSPARENT
    /// (`tw_transparent` : leur source peut ne pas être à nous).
    interface: u32,
    transparent: bool,
    /// Son échéance (/proc/net/tcp la montre).
    echeance: u64,
    /// Le hachage du flux de la connexion (`tw_txhash`) : celui de ses ACK et de ses RST.
    hachage: u32,
}

/// La table des ports ; ses groupes SO_REUSEPORT (inet::groupes) gardent leur
/// programme (filtre.rs).
static TABLE: Verrou<Option<ports_tcp::Table<Cible, Arc<Filtre>>>> = Verrou::new(None);

/// La clé secrète du hachage des flux qui choisit dans un groupe SO_REUSEPORT
/// (`inet_ehash_secret`), comme celle d'UDP (udp.rs).
static CLE_GROUPES: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// Le hachage du flux de `distante`:`port_distant` vers `locale`:`port`
/// (`inet_ehashfn`), comme celui d'UDP (udp.rs).
fn hachage_du_flux(locale: [u8; 4], port: u16, distante: [u8; 4], port_distant: u16) -> u32 {
    let cle = [CLE_GROUPES[0].load(Ordering::Relaxed), CLE_GROUPES[1].load(Ordering::Relaxed)];
    let ports = (port as u32) << 16 | port_distant as u32;
    crypto::siphash::siphash_3u32(u32::from_ne_bytes(locale), u32::from_ne_bytes(distante), ports, &cle) as u32
}

/// La mémoire de TCP de toute la machine (le `tcp_memory_allocated` de
/// Linux), en octets : les pages que les connexions ont prises dans leur
/// réserve (`inet::reserve`), pour ce qu'elles gardent en réception (taille
/// vraie) et en attente d'acquittement, et leur avance. Chaque socket y
/// compte les siennes après chaque événement (`Partie::compter`), et les
/// rend en disparaissant.
/// Sans elle, chaque socket est bornée seule, mais pas leur somme : un
/// programme ordinaire, ouvrant des connexions qu'il ne lit pas, ferait
/// garder toute la mémoire de la machine au noyau.
static MEMOIRE: AtomicUsize = AtomicUsize::new(0);
/// Ses seuils (`tcp_mem`), posés au démarrage : 4,7 %, 6,25 % et 9,4 % de la
/// mémoire.
static SEUILS: [AtomicUsize; 3] = [AtomicUsize::new(usize::MAX), AtomicUsize::new(usize::MAX), AtomicUsize::new(usize::MAX)];
/// La pression (`tcp_memory_pressure`) : entrée au-delà du deuxième seuil, sortie
/// seulement sous le premier (une hystérésis : la mémoire qui hésite autour d'un
/// seuil ne ferait pas battre les fenêtres de toutes les connexions).
static PRESSION: AtomicBool = AtomicBool::new(false);
/// Les sockets TCP vivantes (`tcp_sockets_allocated`), pour la juste part de chacune.
static SOCKETS: AtomicUsize = AtomicUsize::new(0);
/// Les plafonds des tampons d'une connexion que la machine permet
/// (`tcp_rmem[2]`, `tcp_wmem[2]`), posés au démarrage. L'échelle de fenêtre
/// que proposent les connexions dépend du premier (et de `rmem_max`,
/// `itcp::echelle`) ; SO_SNDBUF grandit jusqu'au second.
static RECEPTION_MAX: AtomicUsize = AtomicUsize::new(RCVBUF_DEFAUT as usize);
static ENVOI_MAX: AtomicUsize = AtomicUsize::new(itcp::SNDBUF_MAX);

/// `tcp_mem`, en octets.
pub fn seuils_memoire() -> [usize; 3] {
    [SEUILS[0].load(Ordering::Relaxed), SEUILS[1].load(Ordering::Relaxed), SEUILS[2].load(Ordering::Relaxed)]
}

/// `tcp_rmem[1]` et `tcp_rmem[2]`.
pub fn reception_reglee() -> (u32, usize) {
    (RCVBUF_DEFAUT, RECEPTION_MAX.load(Ordering::Relaxed))
}

/// `tcp_wmem[1]` et `tcp_wmem[2]`.
pub fn envoi_regle() -> (u32, usize) {
    (SNDBUF_DEFAUT, ENVOI_MAX.load(Ordering::Relaxed))
}

/// La plus grande place de réception possible, pour l'échelle de fenêtre
/// (`tcp_select_initial_window` : `tcp_rmem[2]`, au moins `rmem_max`).
fn reception_max() -> usize {
    RECEPTION_MAX.load(Ordering::Relaxed).max(socket::TAMPON_MAX as usize)
}

/// Où en est la mémoire de TCP de toute la machine (`__sk_mem_raise_allocated`,
/// `__sk_mem_reduce_allocated`).
fn niveau_memoire() -> itcp::Memoire {
    let m = MEMOIRE.load(Ordering::Relaxed);
    if m <= SEUILS[0].load(Ordering::Relaxed) {
        PRESSION.store(false, Ordering::Relaxed);
    } else if m > SEUILS[1].load(Ordering::Relaxed) {
        PRESSION.store(true, Ordering::Relaxed);
    }
    if m > SEUILS[2].load(Ordering::Relaxed) {
        itcp::Memoire::Limite
    } else if PRESSION.load(Ordering::Relaxed) {
        itcp::Memoire::Pression
    } else if m > SEUILS[0].load(Ordering::Relaxed) {
        itcp::Memoire::Souple
    } else {
        itcp::Memoire::Libre
    }
}

/// Le niveau pour une socket qui garde `m` octets : sous pression, celle qui a
/// plus que sa juste part de la limite se fait refuser ce qui dépasse le minimum
/// (`__sk_mem_raise_allocated`, « Try to be fair among all the sockets »). `sk_mem_pages`
/// compte en pages.
fn niveau_pour(niveau: itcp::Memoire, m: usize) -> itcp::Memoire {
    let part = SOCKETS.load(Ordering::Relaxed).saturating_mul(m.div_ceil(4096) * 4096);
    if niveau == itcp::Memoire::Pression && SEUILS[2].load(Ordering::Relaxed) <= part { itcp::Memoire::Excedent } else { niveau }
}

static TW: Verrou<Vec<TempsAttente>> = Verrou::new(Vec::new());
/// Les sockets orphelines (fermées par le programme, connexion pas finie) :
/// le repos du réseau les attend.
static ORPHELINES: AtomicUsize = AtomicUsize::new(0);
/// Les sockets qui ont une échéance inscrite (le détecteur
/// d'interblocage : un minuteur peut encore réveiller un programme).
static MINUTEURS: AtomicUsize = AtomicUsize::new(0);

/// Fait la table des ports et celle des TIME_WAIT. Au démarrage.
pub fn initialiser() {
    // Tout d'après les pages LIBRES à cet instant (`nr_free_buffer_pages`),
    // pas toute la mémoire : l'image et le noyau n'en font pas partie.
    let libres = crate::pages::libres();
    // Les seuils de `tcp_mem` (`tcp_init_mem`) : un seizième de ces pages,
    // au moins 128 ; 3/4 de cela, cela, puis le double du premier.
    let limite = (libres / 16).max(128);
    SEUILS[0].store(limite / 4 * 3 * 4096, Ordering::Relaxed);
    SEUILS[1].store(limite * 4096, Ordering::Relaxed);
    SEUILS[2].store(limite / 4 * 3 * 2 * 4096, Ordering::Relaxed);
    // `tcp_rmem[2]` et `tcp_wmem[2]` (`tcp_init`) : un 128e de ces pages, au
    // plus 32 Mio et 4 Mio, au moins 128 Kio et 64 Kio. Sur la machine de
    // l'étape (2 Gio) : 12 à 15 Mio selon l'image, une échelle de 8.
    let par_socket = libres * 4096 / 128;
    RECEPTION_MAX.store(par_socket.min(32 << 20).max(131_072), Ordering::Relaxed);
    ENVOI_MAX.store(par_socket.min(itcp::SNDBUF_MAX).max(64 << 10), Ordering::Relaxed);
    *TABLE.verrouiller() = ports_tcp::Table::new(MAX_PORTS, crate::aleatoire::u32).map(|t| t.avec_processeur(processeur_de));
    for k in &CLE_GROUPES {
        k.store(crate::aleatoire::u64(), Ordering::Relaxed);
    }
    let mut tw = TW.verrouiller();
    if TABLE.verrouiller().is_none() || tw.try_reserve_exact(MAX_TW).is_err() {
        afficherln!("[reseau] plus de memoire pour les tables de TCP.");
    }
}

/// Les orphelines en vie (le repos du réseau).
pub fn orphelines() -> usize {
    ORPHELINES.load(Ordering::Relaxed)
}

/// Les sockets dont un minuteur est armé (le détecteur d'interblocage).
pub fn minuteurs_armes() -> usize {
    MINUTEURS.load(Ordering::Relaxed)
}

/// L'heure, pour les connexions (en nanosecondes).
fn maintenant() -> u64 {
    crate::temps::ns_monotone()
}

/// L'adresse locale et distante, le port local et distant d'une socket.
#[derive(Clone, Copy, Default)]
pub struct Adresses {
    pub lie: bool,
    /// L'adresse de `bind`, gardée à la fin d'une connexion
    /// (SOCK_BINDADDR_LOCK) ; avec IP_BIND_ADDRESS_NO_PORT, elle peut être
    /// là sans port (`lie` faux).
    pub adresse_choisie: bool,
    pub adresse: [u8; 4],
    pub port: u16,
    pub port_choisi: bool,
    pub distante: [u8; 4],
    pub port_distant: u16,
    /// L'adresse source de la connexion.
    pub source: [u8; 4],
}

/// Une fille d'une écoute, avant `accept`.
pub struct Fille {
    numero: u64,
    tcb: Box<Tcb<Paquet>>,
    locale: [u8; 4],
    distante: [u8; 4],
    identifiant: u16,
    /// Sa poignée de main a abouti : elle est dans la file d'acceptation
    /// (`inet_csk_reqsk_queue_add`), et y reste jusqu'à `accept`, quoi
    /// qu'elle devienne : CLOSE_WAIT (le client a envoyé sa requête et son
    /// FIN avant l'accept : HTTP/1.0, une sonde de santé), ou fermée par un
    /// RST (accept la rend, sa première lecture dit ECONNRESET).
    etablie: bool,
    /// Le TTL, le TOS et l'interface du segment qui a fini sa poignée de
    /// main (`tcp_v4_syn_recv_sock` : `mc_ttl`, `rcv_tos`, `mc_index`), que
    /// sa socket gardera (IP_PKTOPTIONS, IP_MULTICAST_TTL).
    arrivee: (u8, u8, u32),
    /// Ses options IP : l'écho de celles de son SYN (`tcp_v4_save_options`),
    /// celles de son SYN-ACK et de ses segments, que sa socket gardera.
    options: fipv4::OptionsSortantes,
    /// La liaison de son écoute à une interface quand son SYN est arrivé (l'`ir_iif`
    /// de sa demande, `inet_request_bound_dev_if`) : l'interface de ses segments,
    /// et celle de sa socket (`inet_csk_clone_lock` : `sk_bound_dev_if`), même si
    /// l'écoute en change ensuite. De même IP_TRANSPARENT de l'écoute (le
    /// `no_srccheck` de sa demande).
    interface: u32,
    transparent: bool,
    /// Le processeur qui a reçu son dernier segment depuis sa naissance (-1
    /// avant), que sa socket gardera (`sk_clone_lock`, puis `tcp_v4_rcv` :
    /// SO_INCOMING_CPU) ; l'heure d'arrivée de ses dernières données (voir
    /// `Partie::horodatage`).
    processeur: i32,
    horodatage: u64,
    /// Le filtre de son écoute quand elle est née, que sa socket gardera
    /// (`sk_clone_lock` : une copie, comptée dans sa mémoire des options) : celui
    /// qui a jugé le segment qui l'a fait naître (`traiter_ecoute`).
    filtre: Option<Arc<Filtre>>,
    /// SO_MARK de son écoute quand son SYN est arrivé (l'`ir_mark` de sa demande,
    /// `inet_request_mark`), que sa socket gardera (`inet_csk_clone_lock` : `sk_mark`) :
    /// mesuré, une marque posée sur l'écoute ensuite ne compte pas, même avant la naissance.
    marque: u32,
    /// Ce que sa socket prendra de son écoute, tel qu'à sa naissance (`Heritage`) : la
    /// place est prise à son SYN, le contenu écrit à sa naissance (`naitre`).
    heritage: Box<Heritage>,
}

/// Ce que la socket d'une fille prend de son écoute, tel qu'à sa naissance : `sk_clone_lock`
/// y copie toute la socket de l'écoute (inet::tcp::Heritage dit pourquoi à ce moment-là, et ce
/// qu'en prend la connexion elle-même) ; ce que l'écoute change ensuite ne vaut que pour les
/// filles suivantes. Les options de la socket (`socket`, d'après le miroir de l'écoute,
/// `Mode::Ecoute`), celles de SOL_TCP (`tcp`), ses drapeaux, ses tampons et IP_MULTICAST_ALL ;
/// déjà corrigés de ce que la naissance remet ou prend ailleurs (`naitre`), tels que sa socket
/// les aura. Une fille née est déjà une socket chez Linux : jusqu'à l'`accept`, ses segments
/// (`Fille::ip`) et IP_RECVERR de ses erreurs ICMP suivent ces réglages-là, pas ceux de l'écoute.
///
/// Choix de conception : la copie à la naissance, dans le contexte du réseau (le segment qui
/// finit la poignée de main), d'après un miroir des options de l'écoute que setsockopt tient
/// à jour (`options_changees`, `copies_changees`). Écartés : tout copier à l'`accept` (une
/// option posée sur l'écoute entre la naissance et l'`accept` vaudrait pour cette fille-là,
/// pas chez Linux) ; lire les options de l'écoute à la naissance (elles sont sous un `Mutex`
/// qui dort, que le contexte du réseau ne peut pas prendre).
///
/// Dans le tas, à part, comme sa connexion : plus de 500 octets, qui ne doivent ni grossir
/// chaque `Fille` que déplacent la file des filles et l'`accept`, ni manquer à la naissance,
/// qui arrive au milieu d'un segment que la poignée de main a déjà accepté. La place est donc
/// prise au SYN, avec celle de la connexion (`traiter_ecoute`), comme la file des filles
/// réserve la sienne (`try_reserve`).
struct Heritage {
    /// Ce que sa connexion prendra de son écoute (inet::tcp::Heritage), redit avant chaque
    /// segment de sa poignée de main (`preparer_naissance`), et prêté à celui-ci.
    connexion: itcp::Heritage,
    socket: socket::Options,
    tcp: OptionsTcp,
    /// Les drapeaux de réception et SO_TIMESTAMPING (`Socket::drapeaux`, `tsflags`), le
    /// compteur des clés d'OPT_ID ; SO_RCVBUF et SO_SNDBUF ; SO_PEEK_OFF ; IP_MULTICAST_ALL.
    drapeaux: u16,
    tsflags: u32,
    cle_emission: u32,
    rcvbuf: u32,
    sndbuf: u32,
    peek_off: i32,
    mc_all: bool,
    /// La part de la clé des horodatages qu'elle compte depuis sa naissance, que sa socket
    /// reprend à l'`accept`, et qu'une fille morte avant rend en disparaissant.
    part: socket::PartDeCle,
}

impl Heritage {
    /// Ce qu'elle a avant de naître : rien ne s'en sert encore.
    const AVANT: Heritage = Heritage {
        connexion: itcp::Heritage {
            rcvbuf: 0, sndbuf: 0, rcvbuf_fixe: false, sndbuf_fixe: false, mss_utilisateur: 0, mss_route: itcp::MSS_DEFAUT,
            reglages: itcp::Reglages::DEFAUT, controle: itcp::Controle::DEFAUT, txrehash: true, rcvlowat: 1,
            pacing_max: itcp::PACING_MAX, rythme_interne: false, ping_pong: false,
        },
        socket: socket::Options::DEFAUT, tcp: OptionsTcp::DEFAUT, drapeaux: 0, tsflags: 0, cle_emission: 0, rcvbuf: 0,
        sndbuf: 0, peek_off: -1, mc_all: true, part: socket::PartDeCle::AUCUNE,
    };
}

/// La place de l'héritage d'une fille, prise à son SYN (`Heritage`) ; écrite à part, comme
/// `tcb_de_syn` : plus de 500 octets qui ne doivent pas passer par la pile de qui l'appelle.
#[inline(never)]
fn heritage_avant(place: Box<MaybeUninit<Heritage>>) -> Box<Heritage> {
    Box::write(place, Heritage::AVANT)
}

impl Fille {
    /// Ce que ses segments mettent dans leur en-tête IPv4 : ses options (l'écho de celles de
    /// son SYN) et sa liaison (celle de son écoute à son SYN) ; le reste, d'après `ecoute`
    /// (celui de son écoute) avant sa naissance (sa demande, chez Linux, n'a pas de réglages à
    /// elle : son SYN-ACK prend ceux de l'écoute, et IP_TRANSPARENT de son SYN), puis d'après
    /// les siens (`Heritage`).
    fn ip(&self, ecoute: Ip) -> Ip {
        if self.etablie {
            Ip::de(&self.heritage.tcp)
        } else {
            Ip { options: self.options, oif: self.interface, transparent: self.transparent, ..ecoute }
        }
    }

    /// Ce que sa connexion prendra de son écoute si le segment qui arrive la fait naître
    /// (inet::tcp::Heritage, dans le sien) : l'écoute `ecoute`, ses options de SOL_TCP `tcp` ; le MSS de
    /// la route de sa socket à naître (celle de ses segments, par sa liaison et la portée de
    /// l'écoute, `inet_csk_route_child_sock`). Hors de `traiter_ecoute`, qui est sur le
    /// chemin le plus profond du réseau.
    #[inline(never)]
    fn preparer_naissance(&mut self, ecoute: &Socket, tcp: &OptionsTcp) {
        let ip = self.ip(Ip::de(tcp));
        let reglages = OptionsTcp { defer_accept: 0, ..*tcp }.reglages(false);
        self.heritage.connexion = itcp::Heritage {
            rcvbuf: ecoute.rcvbuf.load(Ordering::Relaxed) as usize, sndbuf: ecoute.sndbuf.load(Ordering::Relaxed) as usize,
            rcvbuf_fixe: tcp.rcvbuf_fixe, sndbuf_fixe: tcp.sndbuf_fixe, mss_utilisateur: tcp.maxseg,
            mss_route: mss_vers(ip.vers(self.distante), ip.oif, ip.portee), reglages, controle: tcp.controle,
            txrehash: tcp.txrehash, rcvlowat: tcp.rcvlowat, pacing_max: ecoute.rythme_max.load(Ordering::Relaxed),
            rythme_interne: tcp.rythme_interne, ping_pong: !tcp.quickack,
        };
    }

    /// Elle naît : son héritage (`Heritage`) est la copie de son écoute `ecoute` (None : une
    /// écoute qui se ferme, que personne n'acceptera plus ; ses tampons et SO_PEEK_OFF restent ceux
    /// d'avant), de ses options de SOL_TCP `tcp` et du miroir de celles de sa socket, `miroir` ;
    /// sauf ce que la naissance remet : SO_PRIORITY à 0 (`sk_clone_lock`, mesuré), TCP_DEFER_ACCEPT
    /// (à la file d'acceptation, vidée par `inet_csk_clone_lock`) ; et ce qu'elle tient
    /// d'ailleurs : sa marque et sa liaison de son SYN, ses options IP (l'écho de son SYN,
    /// `ireq_opt`), le TTL, le TOS et l'interface du segment qui l'a fait naître
    /// (IP_MULTICAST_TTL, IP_PKTOPTIONS : `tcp_v4_syn_recv_sock`). Ses segments suivent
    /// désormais ses réglages (`ip`) : elle est établie, dans la file d'acceptation. Hors de
    /// `traiter_ecoute`, sur le chemin le plus profond du réseau : ses copies ne grossissent
    /// pas son cadre.
    #[inline(never)]
    fn naitre(&mut self, ecoute: Option<&Socket>, tcp: &OptionsTcp, miroir: &socket::Options) {
        let (mc_ttl, rcv_tos, mc_index) = self.arrivee;
        let (ip_options, interface) = (self.options, self.interface);
        let h = &mut self.heritage;
        h.socket = socket::Options { priority: 0, mark: self.marque, interface, ip_options, mc_ttl, rcv_tos, mc_index, ..*miroir };
        h.tcp = OptionsTcp { defer_accept: 0, ip_options, interface, ..*tcp };
        if let Some(e) = ecoute {
            let d = e.drapeaux.load(Ordering::Relaxed);
            h.drapeaux = d;
            h.tsflags = e.tsflags.load(Ordering::Relaxed);
            h.cle_emission = e.cle_emission.load(Ordering::Relaxed);
            h.rcvbuf = e.rcvbuf.load(Ordering::Relaxed);
            h.sndbuf = e.sndbuf.load(Ordering::Relaxed);
            h.peek_off = e.peek_off.load(Ordering::Relaxed);
            h.mc_all = e.mc_all.load(Ordering::Relaxed);
            h.part = socket::PartDeCle::de(d);
        }
        self.etablie = true;
    }

    /// Émet ce qu'elle a à envoyer (`emettre_tcb`), avec `ecoute` (voir `ip`). Le RST qui
    /// répond à un segment, avant sa naissance, est celui de l'écoute (`tcp_check_req` :
    /// `send_reset` avec la socket de l'écoute), et porte son hachage, `hachage_ecoute` ;
    /// tout le reste, celui de la fille (sa demande, `tcp_rsk(req)->txhash`, puis sa socket).
    fn emettre(&mut self, ecoute: Ip, recu: Option<&ipv4::EnteteRecu>, hachage_ecoute: u32) {
        let ip = self.ip(ecoute);
        let rst = (!self.etablie).then_some(hachage_ecoute);
        emettre_tcb(&mut self.tcb, self.locale, self.distante, &mut self.identifiant, ip, recu, None, None, rst);
    }

    /// Prête pour `accept` (`inet_csk_listen_poll` : la file d'acceptation
    /// n'est pas vide), la seule définition, pour poll, accept, l'admission
    /// d'un SYN et /proc/net/tcp.
    fn prete(&self) -> bool {
        self.etablie
    }
}

/// Après un événement des filles d'une écoute : celles dont la poignée de
/// main vient d'aboutir entrent dans la file d'acceptation ; une fille
/// fermée quitte la table (elle ne reçoit plus rien), et la file si sa
/// poignée de main n'avait pas abouti (un SYN-ACK resté sans réponse, un
/// RST, une erreur ICMP : `inet_csk_reqsk_queue_drop`).
fn ranger_filles(filles: &mut VecDeque<Fille>) {
    for f in filles.iter_mut() {
        f.etablie |= matches!(f.tcb.etat(), Etat::Etablie | Etat::AttenteFermeture);
        if f.tcb.etat() == Etat::Fermee
            && let Some(t) = TABLE.verrouiller().as_mut()
        {
            t.retirer(f.numero);
        }
    }
    filles.retain(|f| f.tcb.etat() != Etat::Fermee || f.etablie);
}

/// Ce que `connect`, `listen` et `shutdown` savent de la connexion (le `sock->state` de Linux,
/// `socket_state`), à côté de l'état de TCP (`Tcb::etat`, le `sk_state`).
///
/// Choix de conception : deux états, comme Linux. Celui de TCP change seul, au gré des
/// segments et des minuteurs ; celui-ci, seulement dans un appel système : il dit ce que le
/// programme a vu. Une connexion refusée est TCP_CLOSE, que le programme ait déjà eu
/// l'échec par `connect` ou pas encore : seul ce second état les distingue (pas vu :
/// `listen` refuse, EINVAL ; vu, la socket est redevenue neuve). Écartés : tout tirer de
/// l'état de TCP (ces deux cas-là s'y confondent) ; deux booléens (« établie un jour »,
/// « connect non bloquant en cours »), qui ne savent pas dire un `connect` bloquant
/// interrompu par un signal (encore en cours : le suivant rend 0 quand elle est établie).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtatSocket {
    /// SS_UNCONNECTED : neuve, une écoute, ou défaite (AF_UNSPEC, `shutdown` en SYN_SENT, un
    /// `connect` qui a vu l'échec).
    NonConnectee,
    /// SS_CONNECTING : un `connect` l'a lancée, et aucun ne l'a encore vue aboutir ou échouer.
    EnConnexion,
    /// SS_CONNECTED : un `connect` l'a vue établie (ou `shutdown`, pendant qu'elle était en
    /// cours), ou c'est une fille rendue par `accept`.
    Connectee,
    /// SS_DISCONNECTING : `shutdown` pendant qu'elle était en cours sans être établie
    /// (SYN_RECEIVED, ou déjà fermée) : `connect` et `listen` refusent (EINVAL) jusqu'à
    /// AF_UNSPEC.
    EnDeconnexion,
}

/// Ce que garde une écoute, à côté de ses filles : la longueur de sa file (`listen`), et le
/// miroir des options de sa socket (`socket::Options`, sous le `Mutex` de ses appels, qui
/// dort) : ce que ses filles en copient à leur naissance, dans le contexte du réseau, qui ne
/// peut pas le prendre (`Fille::naitre`). Le miroir suit chaque changement : sous la
/// possession qui pose la copie de TCP pour une option qui en a une (`copies_changees`),
/// après l'option pour les autres (`options_changees`). Dans le tas : plus de 150 octets qui ne
/// doivent pas grossir chaque `Partie`, que des cadres du chemin le plus profond du réseau
/// construisent ou copient.
pub struct Ecoute {
    backlog: usize,
    miroir: socket::Options,
    /// L'heure du dernier cookie qu'elle a envoyé (`ts_recent_stamp`, `tcp_synq_overflow`) : un ACK
    /// n'est pris pour un cookie que dans les deux minutes qui suivent (`debordement_recent`). Celle
    /// de son groupe SO_REUSEPORT, s'il y en a un, la remplace (la table des ports la garde).
    debordement: Debordement,
}

/// Ce qu'est la socket.
pub enum Mode {
    Neuve,
    /// Une écoute : ses filles, et le reste (`Ecoute`).
    Ecoute { filles: VecDeque<Fille>, ecoute: Box<Ecoute> },
    /// Dans le tas, comme la `tcp_sock` de Linux (`sk_prot_alloc`) : plus d'un Kio qui ne doit
    /// ni passer par la pile de 16 Kio de qui la manipule, ni grossir chaque `Partie`.
    Connexion(Box<Tcb<Paquet>>),
}

/// Ce que la file d'erreurs d'une socket TCP (ses horodatages d'émission,
/// horodatage.rs) et sa connexion savent l'une de l'autre : Linux les compte
/// dans le même `sk_rmem_alloc`, que borne SO_RCVBUF quand une entrée arrive
/// (`sock_queue_err_skb`) et que voient les fenêtres de la connexion
/// (`tcp_space`, `tcp_can_ingest`...). Partagé par la socket et sa `Partie`,
/// en atomiques : une entrée entre dans la file à la sortie du contexte
/// réseau, qui peut tomber pendant que la réception tient le verrou court de
/// cette socket même (le vidage de `lo`, `Possede::traiter`) ; elle ne peut
/// donc ni le prendre, ni posséder. Écarté : le premier étage (`Premier`),
/// sous ce verrou court.
pub struct CompteReception {
    /// Ce que garde la connexion (sa file de lecture et sa file hors
    /// d'ordre, `Tcb::memoire_du_flux`) et son SO_RCVBUF (qui grandit), tels
    /// qu'à la fin du dernier événement (`Partie::rafraichir`) ; SO_RCVBUF à
    /// 0 : pas de connexion, celui de la socket.
    flux: AtomicUsize,
    rcvbuf: AtomicUsize,
    /// La mémoire de la file d'erreurs, posée par la socket à chaque
    /// changement, sous le verrou de sa réception ; la connexion la prend
    /// quand on la prend (`Possede::descendre`).
    erreurs: AtomicUsize,
}

impl CompteReception {
    fn new() -> CompteReception {
        CompteReception { flux: AtomicUsize::new(0), rcvbuf: AtomicUsize::new(0), erreurs: AtomicUsize::new(0) }
    }

    /// Une entrée de `taille` tient-elle dans la file d'erreurs, qui garde
    /// déjà `erreurs` (`sock_queue_err_skb` : refusée si `sk_rmem_alloc` et
    /// elle atteignent SO_RCVBUF) ? `rcvbuf` : celui de la socket, pour une
    /// socket sans connexion.
    pub fn admet(&self, erreurs: usize, taille: usize, rcvbuf: usize) -> bool {
        let rcvbuf = match self.rcvbuf.load(Ordering::Relaxed) {
            0 => rcvbuf,
            r => r,
        };
        self.flux.load(Ordering::Relaxed) + erreurs + taille < rcvbuf
    }

    /// Ce que garde la socket dans ses files de lecture, hors d'ordre et d'erreurs
    /// (`sk_rmem_alloc`), tel qu'à la fin du dernier événement.
    pub fn memoire(&self) -> usize {
        self.flux.load(Ordering::Relaxed) + self.erreurs.load(Ordering::Relaxed)
    }

    /// La file d'erreurs garde maintenant `octets`.
    pub fn poser_erreurs(&self, octets: usize) {
        self.erreurs.store(octets, Ordering::Relaxed);
    }
}

/// La partie possédée.
pub struct Partie {
    pub numero: u64,
    pub mode: Mode,
    pub adresses: Adresses,
    /// L'identifiant IP des paquets de la connexion (`inet_id`).
    identifiant: u16,
    /// Fermée par le programme.
    orpheline: bool,
    /// L'entrée de la table n'est plus à elle (rendue, ou en TIME_WAIT).
    hors_table: bool,
    /// Les options de SOL_TCP.
    pub options: OptionsTcp,
    /// Ce qu'en savent `connect`, `listen` et `shutdown` (`sock->state`).
    pub etat_socket: EtatSocket,
    /// Les déconnexions (`sk_disconnects`) : AF_UNSPEC, et un `connect` qui voit l'échec ;
    /// un `connect` bloquant qui en voit passer une pendant qu'il dort rend EPIPE.
    deconnexions: u32,
    /// L'échéance inscrite dans la liste du réseau pour cette socket, et si elle est servie à
    /// l'instant dit (`armer_precis`) plutôt qu'au tic de la roue.
    echeance_armee: Option<(u64, bool)>,
    /// La mémoire que la socket a comptée dans celle de TCP (`MEMOIRE`).
    memoire_comptee: usize,
    /// L'erreur d'une socket redevenue neuve (`sk_err`, après `tcp_disconnect`) : plus de connexion
    /// pour la tenir, mais SO_ERROR, `poll` et la lecture la disent encore.
    erreur_seule: i32,
    /// Ce que la carte a encore d'elle (`sk_wmem_alloc`, TSQ).
    retenue: Arc<Retenue>,
    /// Ce qu'elle partage avec sa file d'erreurs (`sk_rmem_alloc`).
    compte: Arc<CompteReception>,
    /// La route de la connexion a été oubliée (`sk_dst_reset`, par SO_BINDTODEVICE,
    /// SO_DONTROUTE ou un IP_TOS qui change) et pas encore retrouvée : IP_MTU dit
    /// ENOTCONN jusqu'au prochain segment qui en trouve une (`ip_queue_xmit` la
    /// regarde : mesuré).
    route_oubliee: bool,
    /// L'heure d'arrivée (paquet::Contexte) du dernier segment qui a apporté
    /// des octets à lire, à la suite : ce que rend SO_TIMESTAMP à une lecture
    /// (`recevoir_programme_horodate`). Linux rend celle du dernier `sk_buff`
    /// qu'a touché la lecture (`tcp_update_recv_tstamps`), et un `sk_buff`
    /// prend celle de chaque segment qu'il absorbe (`tcp_try_coalesce`) : une
    /// lecture de tout ce qui est là, la règle d'un flux, a donc celle du
    /// dernier arrivé, la nôtre. Ses `sk_buff` séparent leurs segments
    /// selon la mémoire qu'ils prennent, un détail de son allocateur : une
    /// lecture qui s'arrête au milieu peut chez lui dire une heure plus
    /// ancienne ; rien de ce qu'un programme demande ne le fixe.
    horodatage: u64,
    /// La socket des demandes d'horodatage d'émission de ses envois
    /// (SO_TIMESTAMPING, horodatage.rs ; posée par la première) : les
    /// demandes elles-mêmes sont aux tranches de la connexion, une par
    /// `sk_buff` comme chez Linux (inet, tranches.rs, `Horodatage`), qui les
    /// portent quand elles partent et les rendent à l'ACK.
    horodatee: Option<Weak<Socket>>,
    /// Les avis de MSG_ZEROCOPY des envois (zerocopie.rs), dans l'ordre de
    /// leurs octets (`AvisGarde`) : Linux lâche les pages d'un envoi quand
    /// les `sk_buff` qui les tiennent sont acquittés, ou jetés avec les files
    /// de la connexion.
    avis: VecDeque<AvisGarde>,
}

/// Un avis de MSG_ZEROCOPY gardé par la connexion jusqu'à ce que ses pages
/// soient lâchées (le `ubuf_info` de Linux et ses références) : son
/// identité (`id`, le premier de ses numéros, que notent les tranches d'inet
/// qui tiennent ses pages : un `sk_buff` n'en tient qu'un), le numéro de son
/// premier octet (`debut` : quand les files sont jetées, dit s'il est encore
/// tout entier à partir), et les envois en cours qui le tiennent (`envois` :
/// la référence que `tcp_sendmsg_locked` garde jusqu'à sa fin, même quand il
/// attend la place). Il vient quand ni un envoi ni une tranche ne le tient
/// plus : son dernier `sk_buff` acquitté, ou jeté.
struct AvisGarde {
    id: u32,
    debut: u32,
    envois: u32,
    avis: Box<Avis>,
}

/// Les options de SOL_TCP.
#[derive(Clone, Copy)]
pub struct OptionsTcp {
    pub nodelay: bool,
    pub cork: bool,
    pub keepidle: u32,
    pub keepintvl: u32,
    pub keepcnt: u32,
    pub syncnt: u32,
    pub linger2: i32,
    pub maxseg: u16,
    pub quickack: bool,
    pub defer_accept: u32,
    pub user_timeout: u32,
    /// Les copies de SO_KEEPALIVE et SO_OOBINLINE (gardées sous le Mutex
    /// de la socket, que la réception ne peut pas prendre : une fille les
    /// hérite de son écoute dans la tâche du réseau), et SO_SNDBUF et
    /// SO_RCVBUF fixés par le programme (`SOCK_SNDBUF_LOCK`,
    /// `SOCK_RCVBUF_LOCK`).
    pub keepalive: bool,
    pub oobinline: bool,
    pub sndbuf_fixe: bool,
    pub rcvbuf_fixe: bool,
    /// La copie de SO_TXREHASH, pour la même raison.
    pub txrehash: bool,
    /// Les copies de SO_RCVLOWAT (le seuil de poll et de recv), d'IP_TTL et
    /// d'IP_TOS (ceux de chaque segment émis), pour la même raison.
    pub rcvlowat: u32,
    pub ttl: u8,
    pub tos: u8,
    /// La copie d'IP_MTU_DISCOVER (DF, et la MTU à suivre), pour la même raison.
    pub pmtudisc: u8,
    /// La copie d'IP_MINTTL, pour la même raison : un segment reçu, ou une
    /// erreur ICMP, de TTL plus petit est jeté.
    pub minttl: u8,
    /// La copie d'IP_OPTIONS, pour la même raison : les options de chaque segment.
    pub ip_options: fipv4::OptionsSortantes,
    /// La copie de SO_BINDTODEVICE, pour la même raison : l'interface de la
    /// route de chaque segment (`sk_bound_dev_if`, la seule de TCP :
    /// IP_UNICAST_IF ne compte pas).
    pub interface: u32,
    /// La copie d'IP_TRANSPARENT : ses segments peuvent partir d'une adresse
    /// qui n'est pas à nous (FLOWI_FLAG_ANYSRC, `inet_sk_flowi_flags`).
    pub transparent: bool,
    /// La copie de SO_DONTROUTE : chaque route de la socket est de portée
    /// « lien » (`ip_sock_rt_scope`) ; une fille en hérite (`sk_clone`).
    pub dontroute: bool,
    /// TCP_WINDOW_CLAMP (0 : rien), d'une socket pas encore connectée, et d'une
    /// écoute : ses filles en héritent (`tcp_openreq_init_rwin`).
    pub window_clamp: u32,
    /// TCP_CONGESTION : le contrôle de la socket, et de ses filles
    /// (`tcp_ca_openreq_child`).
    pub controle: itcp::Controle,
    /// Le rythme interne (`sk_pacing_status` à SK_PACING_NEEDED) : SO_MAX_PACING_RATE
    /// a posé un plafond fini, une fois au moins ; il reste, même revenu à l'infini.
    /// Pour les connexions à venir, et les filles (le plafond est dans la socket :
    /// `Socket::rythme_max`).
    pub rythme_interne: bool,
    /// Ce que la socket garde d'une connexion (TCP_MAXSEG, TCP_INFO, SIOCOUTQ le
    /// montrent hors connexion, et la suivante en reprend une part) : rien pour une
    /// socket neuve, puis ce que lui laisse chaque connexion.
    pub hors_connexion: itcp::Restes,
}

impl OptionsTcp {
    /// `syncnt` à 0 : celui du système (TCP_SYNCNT se lit alors 6), comme
    /// le `icsk_syn_retries` de Linux ; une fille en hérite pour ses
    /// SYN-ACK (5 par défaut).
    pub const DEFAUT: OptionsTcp = OptionsTcp {
        nodelay: false, cork: false, keepidle: 7200, keepintvl: 75, keepcnt: 9, syncnt: 0, linger2: 60, maxseg: 0,
        quickack: true, defer_accept: 0, user_timeout: 0, keepalive: false, oobinline: false, sndbuf_fixe: false,
        rcvbuf_fixe: false, txrehash: true, rcvlowat: 1, ttl: ipv4::TTL_DEFAUT, tos: 0, pmtudisc: 1, minttl: 0, ip_options: fipv4::OptionsSortantes::AUCUNE, window_clamp: 0,
        controle: itcp::Controle::DEFAUT, interface: 0, transparent: false, dontroute: false, rythme_interne: false,
        hors_connexion: itcp::Restes::NEUF,
    };

    /// Ce que la connexion en retient (TCP_USER_TIMEOUT est en ms, les
    /// délais du keepalive en secondes).
    pub fn reglages(&self, orpheline: bool) -> itcp::Reglages {
        const S: u64 = 1_000_000_000;
        itcp::Reglages {
            syn_essais: self.syncnt, delai_utilisateur: self.user_timeout as u64 * 1_000_000, orpheline,
            nodelay: self.nodelay, cork: self.cork, keepalive: self.keepalive, keepidle: self.keepidle as u64 * S,
            keepintvl: self.keepintvl as u64 * S, keepcnt: self.keepcnt, oobinline: self.oobinline, defer_accept: self.defer_accept,
        }
    }
}

/// Le premier étage, lu par `poll` sous le verrou court.
#[derive(Clone, Copy)]
pub struct Premier {
    pub etat: Option<Etat>,
    pub ecoute: bool,
    pub lisibles: usize,
    /// Tout ce qui est reçu et pas lu (`rcv_nxt - copied_seq`), l'octet urgent compris ; et RCV.NXT.
    pub en_file: usize,
    pub rcv_nxt: u32,
    pub fin_recue: bool,
    pub erreur: i32,
    /// SO_SNDBUF moins la file d'envoi (en taille vraie : un retour de place se voit), et
    /// si un programme peut écrire (`__sk_stream_is_writeable`).
    pub place: usize,
    pub ecrivable: bool,
    pub sndbuf: usize,
    /// SO_RCVBUF (la borne de la file `backlog`).
    pub rcvbuf: usize,
    /// Les filles établies, prêtes pour `accept`, et la longueur de la file d'écoute.
    pub pretes: usize,
    pub file: usize,
    /// Un octet urgent à lire (POLLPRI).
    pub urgent: bool,
    pub arret: u8,
    /// SO_RCVLOWAT, et une fenêtre de réception presque fermée (moins d'un
    /// segment : POLLIN quand même, sans quoi un seuil plus grand que la
    /// place ne serait jamais atteint, `tcp_epollin_ready`).
    pub rcvlowat: usize,
    pub fenetre_basse: bool,
    /// `poll` a trouvé le tampon d'envoi trop plein (SOCK_NOSPACE) : à dire à la
    /// connexion (`Possede::descendre`), qu'il ne peut pas toucher.
    pub sans_place: bool,
    /// Combien de pointeurs urgents neufs vus (`tcp_check_urg` : `sk_send_sigurg`).
    pub urgents: u32,
    /// IP_MINTTL, pour la réception quand un appel possède (`somme_fausse_vers`).
    pub minttl: u8,
}

/// Ce qui arrive à une socket depuis le réseau : un segment, ou une
/// erreur ICMP pour un de ses paquets.
pub enum Arrivee {
    Segment(Segment),
    /// L'errno (`icmp_err_convert`), le réseau ou la machine injoignables
    /// (RFC 6069), le numéro de séquence du segment d'origine (vérifié
    /// contre ce qui est en vol), la fille visée ; IP_RECVERR de la socket ;
    /// le TTL de l'en-tête recopié dans le message (IP_MINTTL).
    Erreur { errno: i32, injoignable: bool, seq: u32, fille: Option<u64>, recverr: bool, abandon: bool, ttl: u8 },
    /// « Fragmentation nécessaire » : la MTU qu'elle dit, et de même le numéro, la fille, le TTL.
    Mtu { info: u32, seq: u32, fille: Option<u64>, ttl: u8 },
}

/// Un segment reçu, pour une socket (ou la fille d'une écoute).
pub struct Segment {
    entete: Tcp,
    /// Sa charge : le paquet, et ceux que la file `backlog` y a fondus (`tcp_add_backlog`).
    charge: Recu<Paquet>,
    source: [u8; 4],
    destination: [u8; 4],
    /// Ce que la réception a gardé de son en-tête IPv4 (le TTL, le TOS, les
    /// options : leur écho, pour lui répondre), l'interface d'arrivée.
    ip: ipv4::EnteteRecu,
    interface: u32,
    /// Sa destination est une diffusion ou un groupe, dans une trame pour
    /// nous seuls (le RTCF_BROADCAST | RTCF_MULTICAST de sa route) : une
    /// écoute de 0.0.0.0 la voit, mais n'en fait jamais de fille.
    diffusion: bool,
    fille: Option<u64>,
    /// Un SYN qui reprend le quadruplet d'une entrée de TIME_WAIT : le
    /// numéro initial de la fille, plus loin que tout ce que l'ancienne
    /// connexion a envoyé (RFC 1122 4.2.2.13, `tw_isn`).
    isn: Option<u32>,
    /// Sa somme est fausse, et il a plus de 76 octets : Linux ne l'a pas encore
    /// vu (`skb_checksum_init` ne vérifie tout de suite que jusqu'à CHECKSUM_BREAK),
    /// et l'achève une fois la socket trouvée (`tcp_checksum_complete`) : ce
    /// qu'il en fait dépend d'elle (`recevoir`).
    somme_fausse: bool,
    /// Le processeur qui l'a reçu (SO_INCOMING_CPU), noté à son arrivée : une
    /// file `backlog` le fait traiter plus tard, ailleurs.
    processeur: i32,
    /// La carte qui l'a reçu, et la longueur de son en-tête TCP, retiré de
    /// `charge` : ce que voit un filtre (`filtrer`).
    carte: inet::filtre::Carte,
    longueur_entete: u8,
}

impl Segment {
    /// Les segments qu'il porte (`gso_segs` : plusieurs pour un `sk_buff` venu entier
    /// par lo), qu'il compte s'il est jeté (`sk_drops_skbadd`).
    fn segments(&self) -> u32 {
        self.charge.segments()
    }
}

/// La taille vraie de ce qui arrive, pour la borne de la file `backlog`.
fn taille(a: &Arrivee) -> usize {
    match a {
        Arrivee::Segment(s) => s.charge.taille_vraie(),
        Arrivee::Erreur { .. } | Arrivee::Mtu { .. } => 64,
    }
}

impl Partie {
    /// Le premier étage d'après la partie ; `sndbuf` : SO_SNDBUF d'une
    /// socket sans connexion (une connexion a le sien, qui grandit).
    fn premier(&self, arret: u8, sndbuf: usize, rcvbuf: usize) -> Premier {
        let (etat, lisibles, fin_recue, erreur, place, ecrivable, sndbuf, rcvbuf, urgent, fenetre_basse) = match &self.mode {
            Mode::Connexion(t) => (Some(t.etat()), t.lisibles_dans_le_flux(), t.fin_recue(), t.erreur(), t.sndbuf.saturating_sub(t.memoire_envoi()),
                                   t.ecrivable(), t.sndbuf, t.rcvbuf, t.urgent_a_lire(), t.fenetre_presque_fermee()),
            _ => (None, 0, false, self.erreur_seule, sndbuf, true, sndbuf, rcvbuf, false, false),
        };
        let (ecoute, pretes, file) = match &self.mode {
            Mode::Ecoute { filles, ecoute } => (true, filles.iter().filter(|f| f.prete()).count(), ecoute.backlog),
            _ => (false, 0, 0),
        };
        Premier {
            etat, ecoute, lisibles, fin_recue, erreur, place, ecrivable, sndbuf, rcvbuf, pretes, file, urgent, arret, rcvlowat: self.options.rcvlowat as usize,
            fenetre_basse, sans_place: false,
            en_file: if let Mode::Connexion(t) = &self.mode { t.lisibles() } else { 0 },
            rcv_nxt: if let Mode::Connexion(t) = &self.mode { t.numeros().2 } else { 0 },
            urgents: if let Mode::Connexion(t) = &self.mode { t.urgents_annonces() } else { 0 },
            minttl: self.options.minttl,
        }
    }

    /// Recopie le premier étage, et rend les événements qui ont changé
    /// (pour réveiller).
    fn rafraichir(&self, court: &mut Premier) -> u32 {
        let (flux, rcvbuf) = match &self.mode {
            Mode::Connexion(t) => (t.memoire_du_flux(), t.rcvbuf),
            _ => (0, 0),
        };
        self.compte.flux.store(flux, Ordering::Relaxed);
        self.compte.rcvbuf.store(rcvbuf, Ordering::Relaxed);
        let mut neuf = self.premier(court.arret, court.sndbuf, court.rcvbuf);
        neuf.sans_place = court.sans_place;
        let mut m = 0;
        // La fenêtre qui se ferme réveille aussi (`tcp_data_queue`, qui appelle `sk_data_ready` en
        // jetant un segment faute de mémoire) : qui attend plus d'octets que la place n'en laisse
        // venir (SO_RCVLOWAT) doit lire ce qu'il a, rien d'autre n'arrivera avant.
        let ferme = neuf.fenetre_basse && !court.fenetre_basse && neuf.lisibles > 0;
        if neuf.lisibles > court.lisibles || neuf.fin_recue != court.fin_recue || neuf.pretes > court.pretes || ferme {
            m |= POLLIN | POLLRDNORM;
        }
        if neuf.ecrivable && (neuf.place > court.place || !court.ecrivable) {
            m |= POLLOUT | POLLWRNORM;
        }
        if neuf.etat != court.etat || neuf.erreur != court.erreur {
            m |= POLLIN | POLLOUT | POLLERR | POLLHUP;
        }
        if neuf.urgent && !court.urgent {
            m |= POLLPRI;
        }
        m |= Partie::evenements_asynchrones(court, &neuf);
        *court = neuf;
        m
    }

    /// Ce qu'il y a à dire à ceux qui veulent un signal (`sk_wake_async`), d'après ce qui a changé : ce
    /// que `sk_data_ready` et `tcp_fin` (la lecture), `tcp_rcv_synsent_state_process` (établie),
    /// `sk_error_report`, `sk_stream_write_space` (la place : la file d'envoi sous SO_SNDBUF, le libre au
    /// moins sa moitié, `ecrivable`) et `tcp_check_urg`.
    fn evenements_asynchrones(avant: &Premier, neuf: &Premier) -> u32 {
        use crate::asynchrone::{A_COUPURE, A_ERREUR, A_ETABLIE, A_FIN, A_LECTURE, A_OCTET_URGENT, A_PLACE, A_URGENT};
        let mut m = 0;
        // `tcp_data_ready` : à chaque avancée, si `tcp_epollin_ready` (tout ce qui est reçu compte,
        // l'octet urgent compris) ou si le FIN est là. Le FIN seul y passe donc aussi, en plus de
        // ce que dit `tcp_fin`.
        let assez = neuf.en_file >= neuf.rcvlowat || neuf.fenetre_basse || neuf.fin_recue;
        if (neuf.rcv_nxt != avant.rcv_nxt && assez) || neuf.pretes > avant.pretes {
            m |= A_LECTURE;
        }
        if neuf.fin_recue && !avant.fin_recue {
            // Pas de POLL_HUP pour une fermeture à moitié (`tcp_fin`).
            let fini = neuf.arret == socket::ARRET_LECTURE | socket::ARRET_ECRITURE || neuf.etat == Some(Etat::Fermee);
            m |= if fini { A_COUPURE } else { A_FIN };
        }
        let en_syn = |e: Option<Etat>| matches!(e, Some(Etat::SynEnvoye | Etat::SynRecu));
        if en_syn(avant.etat) && !en_syn(neuf.etat) && neuf.etat != Some(Etat::Fermee) {
            m |= A_ETABLIE;
        }
        if neuf.erreur != 0 && neuf.erreur != avant.erreur {
            m |= A_ERREUR;
        }
        if neuf.place > avant.place && neuf.ecrivable && neuf.arret & socket::ARRET_ECRITURE == 0 {
            m |= A_PLACE;
        }
        if neuf.urgents != avant.urgents {
            m |= A_URGENT;
        }
        if neuf.urgent && !avant.urgent {
            m |= A_OCTET_URGENT;
        }
        m
    }

    /// Émet ce que la connexion a à envoyer.
    fn emettre(&mut self) {
        self.emettre_apres(None);
    }

    /// Une écriture du programme (`Tcb::ecrire`, `produire`) : ce qu'elle fait partir
    /// en route (`tcp_push_one`) part comme ce que fait `emettre`. None : pas de connexion.
    fn ecrire_et_emettre<R>(&mut self, produire: impl FnOnce(&mut Tcb<Paquet>, u64, bool, &mut dyn FnMut(itcp::Sortant)) -> R) -> Option<R> {
        let Mode::Connexion(t) = &mut self.mode else { return None };
        let ip = Ip::de(&self.options);
        let (routee, r) = emettre_tcb_par(t, self.adresses.source, self.adresses.distante, &mut self.identifiant, ip, None, Some(&self.retenue),
                                          self.horodatee.as_ref(), None, produire);
        if routee {
            self.route_oubliee = false;
        }
        Some(r)
    }

    /// Le même, juste après avoir reçu un segment de l'en-tête IPv4 `recu`,
    /// auquel peut répondre la connexion (un RST).
    fn emettre_apres(&mut self, recu: Option<&ipv4::EnteteRecu>) {
        let Mode::Connexion(t) = &mut self.mode else { return };
        let ip = Ip::de(&self.options);
        if emettre_tcb(t, self.adresses.source, self.adresses.distante, &mut self.identifiant, ip, recu, Some(&self.retenue), self.horodatee.as_ref(), None) {
            self.route_oubliee = false;
        }
    }

    /// Après un événement : ce que devient la connexion (`apres_l_etat`),
    /// puis sa mémoire comptée dans celle de TCP, et le niveau de celle-ci
    /// dit à la connexion (et aux filles d'une écoute) pour la suite.
    fn apres(&mut self) {
        // Une connexion finie a jeté ses files (`tcp_write_queue_purge`, de
        // `tcp_done`) : ses demandes d'horodatage avec ses tranches, sans
        // entrée ; ses avis de MSG_ZEROCOPY, eux, viennent (les pages lâchées).
        if !self.avis.is_empty() && !matches!(&self.mode, Mode::Connexion(t) if t.etat() != Etat::Fermee) {
            let nxt = if let Mode::Connexion(t) = &self.mode { Some(t.numeros().1) } else { None };
            jeter_les_avis(&mut self.avis, nxt);
        }
        self.apres_l_etat();
        self.compter();
    }

    /// Un envoi de la socket `s` vient d'écrire (`tcp_tx_timestamp`, à la fin
    /// de `tcp_sendmsg_locked`) : s'il demande un horodatage d'émission (`tx`,
    /// ses drapeaux TX_* : ceux de la socket, ou de son message de contrôle),
    /// la demande pour son dernier octet de données, sur la dernière tranche
    /// (inet, `Tcb::horodater` : la queue de la file d'émission, ou le dernier
    /// `sk_buff` parti). Rien si tout est déjà acquitté, ou la connexion finie,
    /// ses files jetées (Linux n'a plus de `sk_buff` où la poser).
    fn demander_horodatage(&mut self, s: &Arc<Socket>, tx: u32) {
        let Mode::Connexion(t) = &mut self.mode else { return };
        let tx = tx & socket::SOF_TX_RECORD_MASK;
        if tx != 0 && t.etat() != Etat::Fermee && t.horodater(tx) && self.horodatee.is_none() {
            self.horodatee = Some(Arc::downgrade(s));
        }
    }

    /// L'avis d'un envoi de `taille` octets de la socket `s` avec
    /// MSG_ZEROCOPY (`tcp_sendmsg_locked`), par son identité : celui que tient
    /// la tranche en queue de la file d'émission, si elle n'est pas encore
    /// partie, allongé s'il le peut
    /// (`msg_zerocopy_realloc(sk, size, skb_zcopy(tcp_write_queue_tail(sk)))`,
    /// zerocopie.rs) ; sinon un neuf, gardé ici dès maintenant. L'envoi le
    /// tient jusqu'à sa fin (`finir_l_avis`). None : sans SO_ZEROCOPY, ou 0
    /// octet ; ENOBUFS : l'avis n'a pas pu être fait ou allongé.
    fn avis_de_l_envoi(&mut self, s: &Arc<Socket>, taille: usize) -> Result<Option<u32>, i64> {
        let queue = if let Mode::Connexion(t) = &self.mode { t.avis_de_la_queue() } else { None };
        if let Some(id) = queue
            && let Some(g) = self.avis.iter_mut().find(|g| g.id == id)
            && zerocopie::allonger_tcp(s, &mut g.avis, taille)?
        {
            g.envois += 1;
            return Ok(Some(id));
        }
        let Some(a) = zerocopie::preparer(s, taille)? else { return Ok(None) };
        if self.avis.try_reserve(1).is_err() {
            zerocopie::annuler(s, a);
            return Err(-ENOBUFS);
        }
        let debut = if let Mode::Connexion(t) = &self.mode { t.fin_des_donnees() } else { 0 };
        let id = a.premier();
        self.avis.ajouter_derriere_dans_la_place(AvisGarde { id, debut, envois: 1, avis: a });
        Ok(Some(id))
    }

    /// L'envoi qui tenait l'avis `id` finit, après avoir écrit `fait` octets
    /// (le `net_zcopy_put` de la fin de `tcp_sendmsg_locked`). Rien d'écrit :
    /// son numéro est rendu (`msg_zerocopy_put_abort`), et l'avis neuf qui
    /// n'était qu'à lui, annulé, sans entrée. Puis l'avis vient si plus rien
    /// ne le tient : tout acquitté pendant l'envoi, ou la connexion finie.
    fn finir_l_avis(&mut self, s: &Arc<Socket>, id: u32, fait: usize) {
        let Some(i) = self.avis.iter().position(|g| g.id == id) else { return };
        let g = &mut self.avis[i];
        g.envois = g.envois.saturating_sub(1);
        if fait == 0 {
            if g.avis.nombre() == 1 && g.envois == 0 {
                if let Some(g) = self.avis.remove(i) {
                    zerocopie::annuler(s, g.avis);
                }
                return;
            }
            zerocopie::raccourcir(s, &mut g.avis);
        }
        match &self.mode {
            Mode::Connexion(t) => acquitter_les_avis(&mut self.avis, t),
            _ => jeter_les_avis(&mut self.avis, None),
        }
    }

    /// Les pages que la socket a prises (la réserve de chaque connexion,
    /// `Tcb::reserve`), comptées dans `MEMOIRE` (la différence avec ce
    /// qu'elle y avait déjà) ; et pour chaque connexion, le niveau de la
    /// mémoire de TCP, que sa réserve consultera quand son avance ne suffira
    /// plus : sa juste part compte toute sa mémoire, file d'erreurs et avance
    /// comprises (`Tcb::memoire_de_la_part`).
    fn compter(&mut self) {
        let niveau = niveau_memoire();
        let m = match &mut self.mode {
            Mode::Connexion(t) => {
                t.memoire = niveau_pour(niveau, t.memoire_de_la_part());
                t.reserve.prises()
            }
            Mode::Ecoute { filles, .. } => filles
                .iter_mut()
                .map(|f| {
                    f.tcb.memoire = niveau_pour(niveau, f.tcb.memoire_de_la_part());
                    f.tcb.reserve.prises()
                })
                .sum(),
            Mode::Neuve => 0,
        };
        if m > self.memoire_comptee {
            MEMOIRE.fetch_add(m - self.memoire_comptee, Ordering::Relaxed);
        } else {
            MEMOIRE.fetch_sub(self.memoire_comptee - m, Ordering::Relaxed);
        }
        self.memoire_comptee = m;
    }

    /// Ce qu'une connexion devient après un événement : TIME_WAIT (ou
    /// orpheline en FIN_WAIT_2) : une entrée de TIME_WAIT, la socket n'a
    /// plus d'entrée dans la table ; fermée et orpheline : l'entrée rendue.
    /// (Fermée, le programme la tenant encore : elle quitte son quadruplet, et
    /// rend son port s'il n'est pas de `bind`.)
    fn apres_l_etat(&mut self) {
        let Mode::Connexion(t) = &self.mode else {
            self.armer();
            return;
        };
        if self.hors_table {
            return;
        }
        // Finie, et liée de nouveau depuis (`lier`) : l'entrée est celle de ce `bind`, pas de la
        // connexion ; c'est `close` qui la rendra (`fermer`).
        if t_ferme(self) && self.liee() {
            self.armer();
            return;
        }
        let etat = t.etat();
        let fin_orpheline = self.orpheline && etat == Etat::FinAttente2;
        if fin_orpheline && self.options.linger2 < 0 {
            // TCP_LINGER2 négatif : une orpheline n'attend pas en
            // FIN_WAIT_2, elle coupe la connexion (RST, `tcp_close` et
            // `tcp_rcv_state_process`, TCPAbortOnLinger).
            if let Mode::Connexion(t) = &mut self.mode {
                t.avorter();
            }
            self.emettre();
            if let Some(t) = TABLE.verrouiller().as_mut() {
                t.retirer(self.numero);
            }
            self.desarmer();
            self.quitter_la_table();
            return;
        }
        if etat == Etat::TempsAttente || fin_orpheline {
            // Une orpheline en FIN_WAIT_2 attend TCP_LINGER2 (60 s par
            // défaut, `tcp_fin_timeout`), au moins 3,5 RTO (`tcp_fin_time`) ;
            // TIME_WAIT, 60 s.
            let duree = if fin_orpheline {
                let linger2 = if self.options.linger2 > 0 { self.options.linger2 as u64 * 1_000_000_000 } else { TEMPS_ATTENTE };
                let rto = t.congestion().2;
                linger2.max(4 * rto - rto / 2)
            } else {
                TEMPS_ATTENTE
            };
            let echeance = crate::temps::ns_monotone() + duree;
            let numero = socket::nouveau_numero();
            let e = TempsAttente {
                numero, locale: self.adresses.source, distante: self.adresses.distante, regles: t.en_attente(fin_orpheline), tos: self.options.tos,
                interface: self.options.interface, transparent: self.options.transparent, echeance, hachage: t.hachage(),
            };
            // L'entrée de TIME_WAIT prend un numéro neuf, et l'échéance
            // qui va avec ; la socket n'a plus d'entrée dans la table.
            self.desarmer();
            let mut tw = TW.verrouiller();
            // La place prise au démarrage : MAX_TW entrées, ou aucune si le
            // tas n'avait pas pu la donner (`initialiser`).
            if tw.len() < tw.capacity() {
                tw.ajouter_dans_la_place(e);
                drop(tw);
                if let Some(t) = TABLE.verrouiller().as_mut() {
                    t.temps_attente(self.numero, numero);
                }
                super::tache::armer(numero, Some(echeance));
            } else {
                drop(tw);
                // Pleine : pas de TIME_WAIT, comme Linux au-delà de
                // `tcp_max_tw_buckets`.
                if let Some(t) = TABLE.verrouiller().as_mut() {
                    t.retirer(self.numero);
                }
            }
            self.quitter_la_table();
        } else if etat == Etat::Fermee && self.orpheline {
            if let Some(t) = TABLE.verrouiller().as_mut() {
                t.retirer(self.numero);
            }
            self.desarmer();
            self.quitter_la_table();
        } else if etat == Etat::Fermee {
            // Finie, mais le programme tient le descripteur (`tcp_done`, `tcp_set_state`) : elle ne
            // garde pas son quadruplet : un SYN du même client irait à une connexion morte. Son port
            // reste s'il vient de `bind` ; sinon, il est rendu (`inet_put_port`).
            if let Some(t) = TABLE.verrouiller().as_mut() {
                if self.adresses.port_choisi {
                    t.redevenir_liee(self.numero, self.adresses.source);
                } else {
                    t.retirer(self.numero);
                    self.quitter_la_table();
                }
            }
            if self.hors_table {
                self.desarmer();
            } else {
                self.armer();
            }
        } else {
            self.armer();
        }
    }

    /// Inscrit la prochaine échéance de la connexion (ou de ses filles)
    /// dans la liste du réseau, si elle a changé.
    fn armer(&mut self) {
        if self.hors_table {
            return;
        }
        let e = match &self.mode {
            Mode::Connexion(t) => t.echeance(),
            Mode::Ecoute { filles, .. } => filles.iter().filter_map(|f| f.tcb.echeance()).min(),
            Mode::Neuve => None,
        };
        // Une fin d'émission a rappelé la socket, sans passer par ici : son échéance à
        // elle (tout de suite) tient jusqu'à ce qu'elle tombe.
        let e = if self.retenue.a_pousser() { Some(0) } else { e };
        // Celles qui n'attendent pas le tic de la roue (`echeance_fine`) : la compression des
        // SACK, moins d'une milliseconde (`compressed_ack_timer`), et le rythme interne
        // (`pacing_timer`) : deux hrtimer chez Linux.
        let fine = match &self.mode {
            Mode::Connexion(t) => t.echeance_fine(),
            Mode::Ecoute { filles, .. } => filles.iter().filter_map(|f| f.tcb.echeance_fine()).min(),
            Mode::Neuve => None,
        };
        // Une seule échéance inscrite par socket, la plus proche. Quand une fine attend derrière
        // elle (un ACK retardé, puis le rythme), la plus proche est servie à l'instant dit, elle
        // aussi : servie au tic de la roue, elle y entraînerait la fine (jusqu'à un tic de retard
        // pour le rythme, le débit voulu non tenu). Elle ne prend pas de place de plus dans la
        // liste précise : un objet n'est que dans l'une des deux, et celui-ci y serait juste
        // après. La même heure, inscrite autrement (une fine vient d'apparaître derrière elle),
        // se réinscrit. Écarté : deux échéances par socket, comme Linux a deux minuteurs (la roue
        // et un hrtimer) : deux inscriptions à tenir pour chaque connexion, pour ce que ceci
        // règle.
        let armee = e.map(|t| (t, t == 0 || fine.is_some()));
        if armee == self.echeance_armee {
            return;
        }
        match (self.echeance_armee, armee) {
            (None, Some(_)) => {
                MINUTEURS.fetch_add(1, Ordering::Relaxed);
            }
            (Some(_), None) => {
                MINUTEURS.fetch_sub(1, Ordering::Relaxed);
            }
            _ => {}
        }
        self.echeance_armee = armee;
        match armee {
            Some((t, true)) => {
                super::tache::armer_precis(self.numero, t);
            }
            _ => {
                super::tache::armer(self.numero, e);
            }
        }
    }

    /// La socket n'a plus d'échéance : retirée de la liste.
    fn desarmer(&mut self) {
        if self.echeance_armee.is_some() {
            super::tache::armer(self.numero, None);
            self.oublier_echeance();
        }
    }

    /// L'échéance n'est plus dans la liste (tombée, ou reprise par une
    /// entrée de TIME_WAIT) : la socket l'oublie.
    fn oublier_echeance(&mut self) {
        if self.echeance_armee.take().is_some() {
            MINUTEURS.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// La socket redevient neuve (TCP_CLOSE), et peut se connecter à nouveau
    /// ou écouter : après un `connect` qui n'a pas abouti (refusé, abandonné),
    /// ou `connect(AF_UNSPEC)` (`oublier_la_connexion`, qui efface aussi ce
    /// qu'efface `tcp_disconnect`). Son entrée de la table est rendue ; un
    /// port choisi par `bind` est gardé (SOCK_BINDPORT_LOCK), lié de nouveau
    /// à son adresse.
    fn redevenir_neuve(&mut self, s: &Arc<Socket>) {
        let nxt = if let Mode::Connexion(t) = &self.mode { Some(t.numeros().1) } else { None };
        // Ce que les tampons sont devenus reste (`tcp_disconnect` n'y touche pas), et ce
        // que la connexion laisse du MSS.
        if let Mode::Connexion(t) = &self.mode {
            s.rcvbuf.store(t.rcvbuf.min(i32::MAX as usize) as u32, Ordering::Relaxed);
            s.sndbuf.store(t.sndbuf.min(i32::MAX as usize) as u32, Ordering::Relaxed);
            self.options.hors_connexion = t.restes();
        }
        let a = self.adresses;
        // L'adresse du moment, gardée si `bind` en a nommé une (SOCK_BINDADDR_LOCK) : celle d'une
        // connexion est sa source, même quand `bind` avait nommé une diffusion.
        let adresse = match &self.mode {
            _ if !a.adresse_choisie => [0; 4],
            Mode::Connexion(_) => a.source,
            _ => a.adresse,
        };
        // Le port d'une socket déjà fermée, et liée depuis (`lier`), lui reste, choisi ou non :
        // `tcp_disconnect` ne repasse pas par `tcp_set_state`, qui l'aurait rendu.
        let garde = a.port_choisi || self.liee();
        let dans_la_table = !self.hors_table;
        if dans_la_table
            && let Some(t) = TABLE.verrouiller().as_mut()
        {
            // Le port de `bind` n'a jamais été rendu (une fille n'en a pas : voir `accepter`).
            if garde {
                t.redevenir_liee(self.numero, adresse);
            } else {
                t.retirer(self.numero);
            }
        }
        self.desarmer();
        self.mode = Mode::Neuve;
        // Ses files jetées (`tcp_write_queue_purge`, de `tcp_disconnect`) lâchent les pages de
        // ses envois de MSG_ZEROCOPY : leurs avis viennent, comme pour une connexion finie (`apres`).
        jeter_les_avis(&mut self.avis, nxt);
        self.hors_table = false;
        self.etat_socket = EtatSocket::NonConnectee;
        // L'adresse de `bind` reste (SOCK_BINDADDR_LOCK), avec ou sans son port. Un port qui
        // n'était pas de `bind` est rendu, mais getsockname le montre encore (`inet_sport`, que
        // `inet_put_port` ne remet pas à 0 : mesuré), sans que la socket le tienne (`lie` faux :
        // IP_PROTOCOL dit 0, et `bind`, `listen` ou `connect` en prendra un).
        self.adresses = Adresses { adresse, adresse_choisie: a.adresse_choisie, port: a.port, ..Adresses::default() };
        if garde && dans_la_table {
            self.adresses = Adresses { lie: true, port_choisi: a.port_choisi, ..self.adresses };
        } else if a.port_choisi {
            let op = s.appels.verrouiller().options;
            let lien = Lien {
                sorte: Sorte::Liee, adresse, port: a.port, distante: [0; 4], port_distant: 0, reuseaddr: op.reuseaddr,
                reuseport: op.reuseport, uid: s.uid, par_connect: false, plage: op.local_port_range, interface: op.interface,
            };
            let lie = TABLE.verrouiller().as_mut().map(|t| t.lier(self.numero, lien, Cible::Socket(s.clone()), crate::aleatoire::u32()));
            if let Some(Ok(port)) = lie {
                self.adresses = Adresses { lie: true, port, port_choisi: true, ..self.adresses };
            }
        }
        // Ce qu'elle tenait est rendu : `tcp_mem` n'a plus à le compter.
        self.compter();
    }

    /// `tcp_disconnect`, depuis `connect(AF_UNSPEC)` et `shutdown` : plus rien de la connexion ou de
    /// l'écoute ; un RST s'il en faut un, et l'erreur que verra le programme.
    fn deconnecter(&mut self, s: &Arc<Socket>) {
        let _contexte = contexte::entrer();
        let ip = Ip::de(&self.options);
        match &mut self.mode {
            Mode::Connexion(t) => {
                let (rst, erreur) = t.deconnexion();
                if erreur {
                    self.erreur_seule = inet::tcp::ECONNRESET;
                } else {
                    self.erreur_seule = t.prendre_erreur();
                }
                if rst {
                    t.avorter_sur_donnees();
                    self.emettre();
                }
            }
            Mode::Ecoute { filles, .. } => arreter_les_filles(filles, ip, self.options.hors_connexion.hachage),
            Mode::Neuve => {}
        }
        self.oublier_la_connexion(s);
    }

    /// `tcp_disconnect` : la socket redevient neuve, et oublie `rx_opt` (TCP_MAXSEG :
    /// mesuré, la connexion suivante annonce le MSS de sa route) ; ce qu'elle garde de la
    /// connexion devient ce qu'en laisse `tcp_disconnect` (`Restes::deconnecte`), une fois
    /// de plus si elle n'en avait déjà plus (AF_UNSPEC sur une socket neuve, ou défaite par un
    /// autre fil : la suite des numéros saute encore, comme chez Linux). Ce que fait aussi
    /// `connect`, quand il voit qu'une connexion n'a pas abouti (`__inet_stream_connect`,
    /// `sock_error`).
    fn oublier_la_connexion(&mut self, s: &Arc<Socket>) {
        self.redevenir_neuve(s);
        self.options.maxseg = 0;
        self.options.hors_connexion = self.options.hors_connexion.deconnecte(maintenant());
    }

    /// Un `connect` voit que la connexion n'a pas abouti (`sock_error`) : la socket est
    /// défaite (`tcp_disconnect`, une déconnexion de plus), SS_UNCONNECTED.
    fn voir_l_echec(&mut self, s: &Arc<Socket>) {
        self.oublier_la_connexion(s);
        self.deconnexions = self.deconnexions.wrapping_add(1);
    }

    /// La socket ne tient plus d'entrée dans la table : une connexion finie,
    /// ou passée à TIME_WAIT. Un port qui n'était pas de `bind` est rendu
    /// (`tcp_set_state`, TCP_CLOSE : `inet_put_port` sans SOCK_BINDPORT_LOCK) :
    /// IP_PROTOCOL dit 0 (`lie` faux), getsockname le montre encore (mesuré,
    /// coupée par un RST comme en TIME_WAIT) ; un port de `bind` se dit
    /// encore tenu (en TIME_WAIT, l'entrée de la table le tient pour elle).
    fn quitter_la_table(&mut self) {
        self.hors_table = true;
        if !self.adresses.port_choisi {
            self.adresses.lie = false;
        }
        if self.orpheline {
            ORPHELINES.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Son entrée de la table est-elle celle d'un `bind`, sans plus ? D'une connexion finie, cela dit
    /// que la socket a été liée de nouveau depuis (`lier`), ou que son port vient de `bind`.
    fn liee(&self) -> bool {
        TABLE.verrouiller().as_ref().and_then(|t| t.lien(self.numero)).is_some_and(|l| l.sorte == Sorte::Liee)
    }
}

impl Drop for Partie {
    /// Une socket rendue : elle ne compte plus pour le détecteur (son
    /// échéance, si elle en avait encore une, tombera sur une socket
    /// absente, sans effet), et rend sa mémoire à celle de TCP.
    fn drop(&mut self) {
        self.oublier_echeance();
        MEMOIRE.fetch_sub(self.memoire_comptee, Ordering::Relaxed);
        SOCKETS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Ce qu'une connexion met dans l'en-tête IPv4 de ses segments : IP_TTL,
/// IP_TOS et IP_OPTIONS de sa socket (ses copies, dans les options) ; une
/// fille, l'écho des options de son SYN. Et ce que demande leur route :
/// l'interface (`oif` : la liaison, SO_BINDTODEVICE ; 0 : aucune), et une
/// source qui peut ne pas être à nous (`transparent` : IP_TRANSPARENT,
/// FLOWI_FLAG_ANYSRC ; sinon, une source qui n'est pas à nous n'a pas de
/// route, `ip_route_output_key_hash_rcu` : un segment pour une adresse
/// d'ailleurs, livré ici par lo, ne reçoit aucune réponse).
#[derive(Clone, Copy)]
struct Ip {
    ttl: u8,
    tos: u8,
    pmtudisc: u8,
    options: fipv4::OptionsSortantes,
    oif: u32,
    transparent: bool,
    /// La portée de ses routes (« lien » avec SO_DONTROUTE).
    portee: Portee,
}

impl Ip {
    /// Celui d'une réponse sans socket (un RST, l'ACK d'une fille ou d'une
    /// entrée de TIME_WAIT : `ip_send_unicast_reply`, par la socket de
    /// contrôle de TCP, `ipv4_tcp_sk`) au segment reçu `recu`, venu de
    /// `source` : le TTL du système, 64 (celui de la socket de contrôle,
    /// pas l'IP_TTL de la connexion), DF (`IP_PMTUDISC_DO`, `tcp_sk_init`),
    /// le TOS `tos`, et l'écho des options du segment ; sa route par `oif`
    /// (l'`arg.bound_dev_if` d'`ip_send_unicast_reply` : la liaison de la
    /// socket qui répond, celle de son écoute pour une fille, celle d'une
    /// entrée de TIME_WAIT ; 0 sans socket, et pour l'ACK d'une demande,
    /// `tcp_v4_reqsk_send_ack`), une source qui n'est pas à nous permise si
    /// cette socket est `transparent` (IP_REPLY_ARG_NOSRCCHECK). None : l'écho
    /// est impossible, et Linux ne répond pas.
    fn reponse(recu: &ipv4::EnteteRecu, source: [u8; 4], tos: u8, oif: u32, transparent: bool) -> Option<Ip> {
        let options = fipv4::options_echo(recu.options(), &recu.compilees, source, &ipv4::unicast).ok()?;
        Some(Ip { ttl: ipv4::TTL_DEFAUT, tos, pmtudisc: 2, options, oif, transparent, portee: Portee::Univers })
    }

    fn de(o: &OptionsTcp) -> Ip {
        Ip {
            ttl: o.ttl, tos: o.tos, pmtudisc: o.pmtudisc, options: o.ip_options, oif: o.interface, transparent: o.transparent,
            portee: if o.dontroute { Portee::Lien } else { Portee::Univers },
        }
    }

    /// Où vont les paquets pour `distante` : d'abord à la première étape d'une
    /// route source (`faddr`).
    fn vers(&self, distante: [u8; 4]) -> [u8; 4] {
        if self.options.places.route_source != 0 { self.options.premier_saut } else { distante }
    }
}

/// Émet les segments de la connexion `t`, de `source` à `distante`, avec ce
/// que dit `ip` de leur en-tête IPv4 et de leur route ; `recu` : l'en-tête du
/// segment qu'elle vient de recevoir, s'il y en a un, dont ses réponses
/// prennent le leur. Leur route est cherchée une fois, avant (la même pour
/// tous : `__sk_dst_check`, puis `ip_route_output_ports`) ; sa MTU vérifie
/// le MSS ; une réponse cherche la sienne. `retenue` : ce que la carte a
/// encore de la socket (TSQ ; ni une fille, ni une réponse sans socket), que
/// la connexion lit avant d'émettre, et que tient chaque segment numéroté
/// jusqu'à la fin d'émission. Par lo, les segments d'un morceau (un
/// `sk_buff`, inet : `Morceau`) partent en un paquet, sa TSO : l'en-tête du
/// premier, les drapeaux PSH et FIN du dernier (ceux du `sk_buff`), un
/// identifiant IP par segment, OutSegs pour chacun ; au-delà de ce que lo
/// prend d'un coup (64 Kio, `tient_dans_lo`), et par une carte, chacun le
/// sien (ce que fait GSO, après IP, qui compte le `sk_buff` une fois). Un
/// segment qui porte la demande d'horodatage de sa tranche (son `Timbre`) la
/// donne à son paquet, pour la socket `horodatee` (une connexion de socket ;
/// pas une fille : `demande_du_timbre`), à chaque envoi : Linux la garde sur le
/// `skb_shared_info` qu'il partage avec chaque copie qu'il émet (`skb_clone`).
/// Sauf quand la copie d'avant est encore tenue (dans une file de la carte :
/// `pskb_copy`, qui ne recopie pas la demande), un hasard de sa mémoire, que
/// rien ne fixe ici : chaque renvoi la porte. Rend vrai si un de ses segments
/// (pas une réponse) a trouvé sa route.
#[allow(clippy::too_many_arguments)]
fn emettre_tcb(t: &mut Tcb<Paquet>, source: [u8; 4], distante: [u8; 4], identifiant: &mut u16, ip: Ip, recu: Option<&ipv4::EnteteRecu>,
               retenue: Option<&Arc<Retenue>>, horodatee: Option<&Weak<Socket>>, hachage_rst: Option<u32>) -> bool {
    emettre_tcb_par(t, source, distante, identifiant, ip, recu, retenue, horodatee, hachage_rst, |t, heure, route, sortir| t.emettre_route(heure, route, sortir)).0
}

/// `emettre_tcb`, les segments venant de `produire` (l'émission, ou une écriture qui en
/// fait partir en route : `Tcb::ecrire`), à l'heure et avec la route qu'il reçoit ; rend
/// aussi ce qu'il rend.
#[allow(clippy::too_many_arguments)]
fn emettre_tcb_par<R>(t: &mut Tcb<Paquet>, source: [u8; 4], distante: [u8; 4], identifiant: &mut u16, ip: Ip, recu: Option<&ipv4::EnteteRecu>,
                      retenue: Option<&Arc<Retenue>>, horodatee: Option<&Weak<Socket>>, hachage_rst: Option<u32>,
                      produire: impl FnOnce(&mut Tcb<Paquet>, u64, bool, &mut dyn FnMut(itcp::Sortant)) -> R) -> (bool, R) {
    if let Some(r) = retenue {
        t.poser_en_file(r.octets(), r.rendu());
    }
    let route = route_de_segment(&ip, source, distante, false);
    if let Some((c, d)) = route {
        t.verifier_mtu(ipv4::mtu_vers(&c, d));
    }
    let mut a_envoyer: Vec<itcp::Sortant> = Vec::new();
    let mut route_trouvee = false;
    let heure = maintenant();
    let produit = produire(t, heure, route.is_some(), &mut |s| {
        // Sans place, le segment ne part pas : la retransmission y pourvoira, et personne ne doit
        // le croire encore dans la carte. Il compte comme un paquet que Linux n'a pas pu faire.
        let (numero, compte) = (s.numero, s.compte);
        if a_envoyer.ajouter(s).is_err() {
            compte.compter(&MIB, true, false);
            if let Some(r) = retenue
                && numero != 0
            {
                r.envoi_perdu(numero);
            }
        }
    });
    // Le morceau (le `sk_buff`) en cours : ses segments dans le lot, [début, fin) ; et
    // s'il tient entier dans une trame de lo (`tient_dans_lo`).
    let mut morceau = (0, 0);
    let mut tient = true;
    let mut k = 0;
    while let Some(&s) = a_envoyer.get(k) {
        if s.morceau.is_some() || k >= morceau.1 {
            morceau = (k, fin_du_morceau(&a_envoyer, k));
            tient = tient_dans_lo(&a_envoyer[morceau.0..morceau.1], usize::from(ip.options.longueur));
        }
        // La réponse à un segment refusé (le RST d'une connexion ou d'une
        // fille, l'ACK d'une fille à un segment hors de sa fenêtre) part comme
        // celle d'un segment sans connexion, pas avec ce qu'a demandé la socket
        // (`tcp_v4_send_reset`, `tcp_v4_reqsk_send_ack`, puis
        // `ip_send_unicast_reply`) : le TOS du segment sans ses bits ECN,
        // l'écho de ses options, rien si l'écho est impossible. Une réponse
        // naît d'un segment reçu, et part juste après lui : `recu` est là.
        // Un RST part par la liaison de la socket (celle de l'écoute pour une
        // fille) ; l'ACK d'une fille en SYN_RECEIVED, sans (`tcp_v4_reqsk_send_ack`).
        let (ip, sa_route) = match (s.compte, recu) {
            (Compte::Reponse { rst }, Some(r)) => match Ip::reponse(r, distante, r.tos & !ipv4::ECN, if rst { ip.oif } else { 0 }, ip.transparent) {
                Some(ip) => (ip, route_de_segment(&ip, source, distante, true)),
                None => {
                    s.compte.compter(&MIB, false, false);
                    k += 1;
                    continue;
                }
            },
            _ => (ip, route),
        };
        let reponse = matches!(s.compte, Compte::Reponse { .. });
        let par_lo = sa_route.as_ref().is_some_and(|(c, _)| ipv4::par_lo(c));
        // Par lo, le morceau part entier, en un paquet (sa TSO : inet, `Morceau`), s'il
        // tient dans une trame ; plus grand, ou par une carte, segment par segment (ce
        // qu'en fait GSO).
        let entier = par_lo && tient;
        let paquet = if entier && k == morceau.0 { morceau.1 } else { k + 1 };
        let lot = &a_envoyer[k..paquet];
        let dernier = lot[lot.len() - 1];
        // Un ACK pur, un RST ne tiennent pas la socket (`skb_is_tcp_pure_ack`) ; un
        // paquet de plusieurs segments, par le numéro du dernier (la Retenue ne garde
        // que le plus grand numéro rendu).
        let suivi = retenue.filter(|_| dernier.numero != 0).map(|r| (r, dernier.numero));
        let demande = match (s.timbre, horodatee) {
            (Some(_), Some(h)) => demande_du_timbre(h, t, &a_envoyer, k, morceau, heure, entier),
            _ => None,
        };
        // Son hachage, celui de la connexion (`skb_set_hash_from_sk`, `tcp_v4_send_reset`), sauf
        // le RST d'une fille pas née (voir `Fille::emettre`).
        let hachage = match (s.compte, hachage_rst) {
            (Compte::Reponse { rst: true }, Some(h)) => h,
            _ => t.hachage(),
        };
        let mut entete = s.entete;
        entete.drapeaux |= dernier.entete.drapeaux & (ftcp::PSH | ftcp::FIN);
        let longueur = lot.iter().map(|x| x.longueur).sum();
        let mut gso = match (par_lo, entier) {
            (true, true) => Gso::du_morceau(t, &a_envoyer, k, paquet, morceau.0),
            (true, false) => Gso::du_segment(t, &s),
            (false, _) => Gso::default(),
        };
        // Un segment qui suit le premier de son morceau, parti seul : GSO a découpé le
        // `sk_buff` après IP, qui l'a compté une fois.
        gso.suite = k > morceau.0 && k < morceau.1;
        let routee = envoyer_segment(&entete, s.compte, source, distante, identifiant, ip, sa_route, longueur, gso, suivi, demande, hachage, |o| {
            t.copier_envoi(s.debut, o)
        });
        route_trouvee |= routee && !reponse;
        k = paquet;
    }
    if t.prendre_etrangle()
        && let Some(r) = retenue
    {
        r.etrangler();
    }
    (route_trouvee, produit)
}

/// Ce qu'un paquet de TCP porte de son `sk_buff` (paquet.rs, `Contexte`), par lo : ses
/// segments et leur taille (`gso_segs`, `gso_size` ; 0 pour un seul segment,
/// `tcp_set_skb_tso_segs`), sa taille vraie à l'émetteur (rien pour un segment sans
/// données, un ACK, un RST, sauf un FIN seul : sa tête), ses fragments et son partage
/// avec le `sk_buff` de l'émetteur, dont il est le clone (inet, `Tcb::pour_lo`). Rien par
/// une carte : ce qu'elle reçoit va à une autre machine.
#[derive(Default)]
struct Gso {
    segments: u16,
    taille: u16,
    taille_vraie: u32,
    fragments: u8,
    partage: Option<itcp::Livre>,
    /// Il suit le premier segment de son `sk_buff`, découpé après IP (par une carte, ou
    /// par lo au-delà de 64 Kio) : `ipv4::Envoi::suite_gso`.
    suite: bool,
}

impl Gso {
    /// Celui du paquet que font les segments [k, fin) du lot `lot`, du morceau qui commence
    /// au segment `debut` : sa taille vraie est celle du morceau, moins les octets qui n'en
    /// partent pas avec lui (la mémoire a manqué en route : la tête reste à la première
    /// part, `tcp_fragment`).
    fn du_morceau(t: &mut Tcb<Paquet>, lot: &[itcp::Sortant], k: usize, fin: usize, debut: usize) -> Gso {
        let segments = (fin - k) as u16;
        let taille = if segments > 1 { lot[k].longueur as u16 } else { 0 };
        let s = &lot[k];
        match lot[debut].morceau {
            Some(m) if debut == k => {
                let dernier = &lot[fin - 1];
                let bout = dernier.entete.seq.wrapping_add(dernier.longueur as u32);
                let taille_vraie = m.taille_vraie.saturating_sub(m.fin.wrapping_sub(bout));
                let (partage, fragments) = t.pour_lo(s.entete.seq, bout.wrapping_sub(s.entete.seq), false);
                Gso { segments, taille, taille_vraie, fragments, partage, suite: false }
            }
            // Le FIN seul d'une connexion : un `sk_buff` sans octets (`tcp_send_fin`), sa tête.
            _ if s.longueur == 0 && s.entete.drapeaux & ftcp::FIN != 0 && matches!(s.compte, Compte::Neuf | Compte::Renvoi) => {
                Gso { segments, taille, taille_vraie: paquet::TAILLE_VIDE as u32, ..Gso::default() }
            }
            _ => Gso { segments, taille, ..Gso::default() },
        }
    }

    /// Celui du segment `s` d'un morceau que GSO découpe avant lo (`tient_dans_lo` : seul
    /// un morceau de plusieurs segments, tous avec des octets) : un `sk_buff` neuf
    /// (`skb_segment`), pas un clone, sa tête à lui (les en-têtes, `__alloc_skb` : la
    /// taille de celle de TCP, mesuré, 960) et ses octets dans les pages du morceau, dont
    /// il tient les fragments (`__skb_frag_ref`), et la page des copies (inet, `pour_lo`).
    fn du_segment(t: &mut Tcb<Paquet>, s: &itcp::Sortant) -> Gso {
        let (partage, fragments) = t.pour_lo(s.entete.seq, s.longueur as u32, true);
        Gso { segments: 1, taille: 0, taille_vraie: (paquet::TAILLE_VIDE + s.longueur) as u32, fragments, partage, suite: false }
    }
}

/// Le morceau `m` (ses segments, à la suite) passe-t-il entier par lo, avec `options` octets
/// d'options IP ? Linux ne le découpe pas tant que sa trame, en-têtes compris (Ethernet, IP,
/// TCP), reste sous ce que lo prend d'un coup (`gso_features_check` : `skb->len` contre son
/// `gso_ipv4_max_size`) ; au-delà, GSO en fait ses segments avant le pilote
/// (`validate_xmit_skb`, `skb_gso_segment`), chacun sa trame. Seul un morceau de deux
/// segments de plus de 32 Kio peut dépasser (inet : un `sk_buff` ne grandit au-delà de
/// `sk_gso_max_size` que par le minimum de deux segments de `tcp_tso_segs`) ; sans cette
/// limite, la longueur de l'en-tête IP (16 bits) déborde, et le récepteur perd la fin.
fn tient_dans_lo(m: &[itcp::Sortant], options: usize) -> bool {
    let [premier, _, ..] = m else { return true };
    let octets: usize = m.iter().map(|s| s.longueur).sum();
    fethernet::ENTETE + fipv4::ENTETE + options + ftcp::longueur_entete(&premier.entete.options) + octets < boucle::GSO_MAX
}

/// Où finit, dans le lot `lot`, le morceau (le `sk_buff`) que commence son segment `k` :
/// l'indice qui suit son dernier segment, ceux qui le suivent à la suite, neufs, avant la
/// fin que dit son `Morceau` ; `k + 1` pour un segment qui n'en commence pas.
fn fin_du_morceau(lot: &[itcp::Sortant], k: usize) -> usize {
    let Some(m) = lot[k].morceau else { return k + 1 };
    let mut bout = lot[k].entete.seq.wrapping_add(lot[k].longueur as u32);
    let mut j = k + 1;
    while let Some(suivant) = lot.get(j) {
        if suivant.entete.seq != bout || suivant.longueur == 0 || !itcp::avant(bout, m.fin) || suivant.compte != Compte::Neuf
            || suivant.morceau.is_some()
        {
            break;
        }
        bout = bout.wrapping_add(suivant.longueur as u32);
        j += 1;
    }
    j
}

/// La demande d'horodatage que porte le segment `k` du lot `lot` que vient de
/// faire la connexion `t` (son `Timbre`), dans le morceau [debut, fin) du lot
/// (`morceau`), pour la socket `socket`, à l'heure `heure`, s'il part par lo
/// (`par_lo`) ou par une carte. Ses points : SCHED au premier segment d'un
/// morceau (le `sk_buff` qui part), qui le voit entier ; par lo, le pilote
/// aussi, qui le reçoit entier (sa TSO : le paquet est le morceau) ; par une
/// carte, qui ne découpe pas (la nôtre : GSO le fait en logiciel, et ne timbre
/// que le segment de la clé, `tcp_gso_tstamp`), au segment de la clé
/// seulement, qui ne voit que lui. Par une carte, le morceau entier, pour
/// SCHED : les octets de ses segments qui suivent dans le lot (du tampon), et
/// les drapeaux de son dernier (PSH, FIN : le `sk_buff` les porte), qu'ajoute
/// à sa trame l'entrée (horodatage.rs, `Demande::suite`). Avec les
/// statistiques, si sa socket les veut (`stats_du_segment`). À part :
/// `emettre_tcb` est sur le chemin le plus profond du réseau (lo reçoit sur
/// la pile de qui émet), et son cadre n'a pas à garder la place de ce
/// travail.
#[inline(never)]
fn demande_du_timbre(socket: &Weak<Socket>, t: &Tcb<Paquet>, lot: &[itcp::Sortant], k: usize, morceau: (usize, usize), heure: u64,
                     par_lo: bool) -> Option<Box<horodatage::Demande>> {
    let s = &lot[k];
    let tb = s.timbre?;
    let mut permis = 0;
    if tb.premier {
        permis |= horodatage::SCHED | if par_lo { horodatage::PILOTE } else { 0 };
    }
    if tb.cle && !par_lo {
        permis |= horodatage::PILOTE;
    }
    let mut demande = horodatage::demande_aux(socket, tb.horodatage.tx, tb.horodatage.cle, permis)?;
    let suite = &lot[(k + 1).min(morceau.1)..morceau.1];
    if tb.premier && !par_lo
        && let Some(dernier) = suite.last()
    {
        // Les segments du même morceau qui suivent dans le lot, à la suite.
        let debut = s.entete.seq.wrapping_add(s.longueur as u32);
        let n: usize = suite.iter().map(|x| x.longueur).sum();
        // Plus de mémoire : l'entrée du premier segment seul.
        let octets = Paquet::vide(n).and_then(|mut p| {
            let o = p.ajouter_fin(n)?;
            t.copier_depuis_le_numero(debut, o).then_some(p)
        });
        if let Some(octets) = octets {
            demande = demande.avec_suite(octets, dernier.entete.drapeaux & (ftcp::PSH | ftcp::FIN));
        }
    }
    Some(if demande.veut_stats() { demande.avec_stats(stats_du_segment(t, lot, morceau, heure)) } else { demande })
}

/// Ce que dit OPT_STATS (horodatage.rs, `StatsTcp`) quand le morceau [debut,
/// fin) du lot `lot` (`morceau` : un `sk_buff`) passe SCHED et SND, à l'heure
/// `heure`. Linux le lit à ce passage, le `sk_buff` déjà compté entier
/// (`__tcp_transmit_skb` : `data_segs_out` de tous ses segments, `bytes_sent`,
/// et pour un renvoi `total_retrans` et `bytes_retrans`, avant `queue_xmit`),
/// mais SND.NXT pas encore avancé pour lui (`tcp_event_new_data_sent`, après :
/// mesuré, 3 octets envoyés, BYTES_NOTSENT 3 au passage). Notre connexion a
/// compté tout le lot avant qu'en parte le premier : ce que comptent les
/// segments d'après le morceau est retiré, et ce qu'apportent de neuf le
/// morceau et les suivants est remis dans ce qui n'est pas parti. Dans le tas
/// (None : plus de mémoire), et faites à part, pour la même raison que
/// `demande_du_timbre`.
#[inline(never)]
fn stats_du_segment(t: &Tcb<Paquet>, lot: &[itcp::Sortant], morceau: (usize, usize), heure: u64) -> Option<Box<horodatage::StatsTcp>> {
    let mut info = t.info(heure);
    for (j, s) in lot.iter().enumerate().skip(morceau.0) {
        let n = s.longueur as u64;
        if n == 0 {
            continue;
        }
        if s.compte == Compte::Neuf {
            info.non_envoyes = info.non_envoyes.saturating_add(n as u32);
        }
        if j >= morceau.1 {
            info.data_segs_out = info.data_segs_out.saturating_sub(1);
            info.octets_envoyes = info.octets_envoyes.saturating_sub(n);
            if s.compte == Compte::Renvoi {
                info.total_retrans = info.total_retrans.saturating_sub(1);
                info.octets_renvoyes = info.octets_renvoyes.saturating_sub(n);
            }
        }
    }
    faillible::boite(horodatage::StatsTcp { info, en_file: t.a_acquitter(), depart: heure, ttl: None }).ok()
}

/// Ce que voudront les entrées ACK (horodatage.rs, `acquitte`) de ce qu'était
/// la connexion juste avant l'ACK qui les fait (`avant_l_ack`) : les demandes
/// qu'il fera venir, avec la copie des octets de leur tranche, et ce que dit
/// TCP_INFO (dans le tas : `recevoir_avec_demandes` est sur le chemin le plus
/// profond du réseau quand une connexion a des demandes).
struct AvantAck {
    venues: Vec<(itcp::Horodatage, Option<Paquet>)>,
    info: Option<Box<itcp::Info>>,
}

/// Ce que voudront les entrées ACK des demandes TX_ACK de la socket `socket`
/// que le segment reçu `h` fera venir, si la connexion `t` le prend (inet,
/// `horodatages_a_l_ack` : les tranches qu'il rendra ou rognera), pris avant
/// qu'il ne la change :
/// - les octets que tiendra la tranche de chacune (le `sk_buff` que copie
///   `__skb_tstamp_tx`), que l'ACK va retirer du tampon ; rien pour une
///   socket qui a OPT_TSONLY (l'entrée sera vide). Les copier ici plutôt que
///   de les garder depuis l'émission : rien n'est tenu pour une demande qui
///   attend son ACK. Plus de mémoire : pas de copie, et pas d'entrée (le
///   `skb_clone` qui échoue) ;
/// - pour une socket qui veut les statistiques (OPT_STATS), TCP_INFO d'avant
///   l'ACK (`acquitter_les_demandes` dit ce qu'il en garde).
///
/// `acquitter_les_demandes` dira, une fois l'ACK vu, lesquelles servent.
fn avant_l_ack(socket: &Weak<Socket>, t: &Tcb<Paquet>, h: &Tcp) -> AvantAck {
    let mut avant = AvantAck { venues: Vec::new(), info: None };
    let Some(s) = socket.upgrade() else { return avant };
    if h.drapeaux & ftcp::ACK == 0 {
        return avant;
    }
    let stats = horodatage::veut_stats(&s);
    let tsonly = s.tsflags.load(Ordering::Relaxed) & socket::SOF_OPT_TSONLY != 0;
    t.horodatages_a_l_ack(h.ack, |d, debut, fin| {
        if d.tx & socket::SOF_TX_ACK == 0 {
            return;
        }
        let octets = if stats || tsonly {
            None
        } else {
            let n = fin.wrapping_sub(debut) as usize;
            let copie = Paquet::vide(n).and_then(|mut p| {
                let o = p.ajouter_fin(n)?;
                t.copier_depuis_le_numero(debut, o).then_some(p)
            });
            let Some(copie) = copie else { return };
            Some(copie)
        };
        let _ = avant.venues.ajouter((d, octets));
    });
    if stats && !avant.venues.is_empty() {
        avant.info = info_en_boite(t);
    }
    avant
}

/// L'ACK de TTL `ttl` a fait passer SND.UNA de la connexion `t` de `una` à
/// sa valeur : chaque demande que `avant` attendait de lui et dont il a passé
/// la clé fait son entrée ACK (`tcp_ack_tstamp`, quand le `sk_buff` est rendu
/// ou rogné), avec sa copie, ou les statistiques d'OPT_STATS. Linux les lit
/// au milieu de l'ACK, dans `tcp_clean_rtx_queue` : SND.UNA avancé, les
/// segments livrés comptés, les blocs SACK lus (les D-SACK, le
/// réordonnancement), les renvois de la retransmission oubliés
/// (`icsk_retransmits`) ; mais le RTT, la fenêtre de congestion, son seuil et
/// sa phase, le rythme et le débit pas encore revus par cet ACK (mesuré : le
/// débit à 0 au premier ACK) : ceux-là, et les temps d'envoi, sont pris de
/// TCP_INFO d'avant l'ACK, le reste d'après.
fn acquitter_les_demandes(socket: &Weak<Socket>, una: u32, t: &Tcb<Paquet>, ttl: u8, avant: AvantAck) {
    let apres = t.numeros().0;
    let AvantAck { venues, info } = avant;
    let Some(s) = socket.upgrade() else { return };
    for (d, octets) in venues {
        if !itcp::avant(d.cle, una) && itcp::avant(d.cle, apres) {
            horodatage::acquitte(s.clone(), octets, d.cle, || stats_de_l_ack(t, info.as_deref(), d.depart, ttl));
        }
    }
}

/// Les avis de MSG_ZEROCOPY que plus rien ne tient (ni un envoi en cours, ni
/// une tranche de la connexion `t`) : leurs pages lâchées (zerocopie.rs),
/// dans l'ordre (celui où Linux rend leurs derniers `sk_buff`), après les
/// entrées ACK des horodatages (`tcp_ack_tstamp`, avant de libérer le
/// `sk_buff`). À part, comme `recevoir_avec_demandes`.
#[inline(never)]
fn acquitter_les_avis(avis: &mut VecDeque<AvisGarde>, t: &Tcb<Paquet>) {
    let mut i = 0;
    while i < avis.len() {
        if avis[i].envois == 0
            && !t.tient_avis(avis[i].id)
            && let Some(g) = avis.remove(i)
        {
            zerocopie::finir(g.avis);
        } else {
            i += 1;
        }
    }
}

/// Les files de la connexion jetées (`tcp_write_queue_purge`) : la file
/// d'émission d'abord, puis celle de retransmission, chaque avis venant quand
/// son dernier `sk_buff` est libéré. Celui dont rien n'est parti (son premier
/// octet à SND.NXT `nxt` ou après) vient donc avant ceux qui ont une part en
/// vol (mesuré : [64, 92], puis [0, 63] ; dans cet ordre, la file d'erreurs ne
/// les fond pas). Sans `nxt` (plus de connexion), dans l'ordre des octets.
/// Celui qu'un envoi tient encore viendra à sa fin (`finir_l_avis`).
fn jeter_les_avis(avis: &mut VecDeque<AvisGarde>, nxt: Option<u32>) {
    let mut i = 0;
    while i < avis.len() {
        if avis[i].envois == 0
            && nxt.is_some_and(|n| !itcp::avant(avis[i].debut, n))
            && let Some(g) = avis.remove(i)
        {
            zerocopie::finir(g.avis);
        } else {
            i += 1;
        }
    }
    let mut i = 0;
    while i < avis.len() {
        if avis[i].envois == 0
            && let Some(g) = avis.remove(i)
        {
            zerocopie::finir(g.avis);
        } else {
            i += 1;
        }
    }
}

/// La connexion `t`, dont la socket `socket` a demandé des horodatages,
/// reçoit le segment d'en-tête `h` et de charge `charge`, de TTL `ttl` : ce
/// que voudront les entrées ACK (`avant_l_ack`), le segment, puis les
/// demandes qu'il a fait venir (`acquitter_les_demandes`). À part :
/// `traiter_arrivee` est sur le chemin le plus profond du réseau (lo reçoit
/// sur la pile de qui émet), et son cadre n'a pas à garder la place de ce
/// travail, que ne fait pas une connexion sans demande.
#[inline(never)]
fn recevoir_avec_demandes(socket: &Weak<Socket>, t: &mut Tcb<Paquet>, h: &Tcp, charge: Recu<Paquet>, ttl: u8) {
    let (una, avant) = (t.numeros().0, avant_l_ack(socket, t, h));
    t.recevoir(h, charge, maintenant());
    acquitter_les_demandes(socket, una, t, ttl, avant);
}

/// TCP_INFO de la connexion `t`, dans le tas (None : plus de mémoire).
#[inline(never)]
fn info_en_boite(t: &Tcb<Paquet>) -> Option<Box<itcp::Info>> {
    faillible::boite(t.info(maintenant())).ok()
}

/// Les attributs d'OPT_STATS d'une entrée ACK (voir `acquitter_les_demandes`) :
/// TCP_INFO de la connexion `t` après l'ACK, ce qu'il n'a pas encore revu pris
/// de celui d'avant, `avant` ; `depart`, l'heure du dernier départ du segment ;
/// `ttl`, celui de l'ACK. À part, pour la même raison que `stats_du_segment`.
#[inline(never)]
fn stats_de_l_ack(t: &Tcb<Paquet>, avant: Option<&itcp::Info>, depart: u64, ttl: u8) -> Option<Paquet> {
    let mut info = t.info(maintenant());
    if let Some(a) = avant {
        (info.occupe, info.fenetre_limitee, info.tampon_limite) = (a.occupe, a.fenetre_limitee, a.tampon_limite);
        (info.rtt, info.min_rtt, info.cwnd, info.ssthresh, info.phase) = (a.rtt, a.min_rtt, a.cwnd, a.ssthresh, a.phase);
        (info.pacing, info.debit, info.debit_limite) = (a.pacing, a.debit, a.debit_limite);
    }
    horodatage::StatsTcp { info, en_file: t.a_acquitter(), depart, ttl: Some(ttl) }.attributs()
}

/// La route d'un segment de `source` à `distante`, avec ce que dit `ip` : par
/// `ip.oif` (sa liaison), d'une source à nous sauf `ip.transparent`, vers la
/// première étape d'une route source. Une route source stricte dont la
/// première étape n'est pas une voisine : pas de route pour un segment d'une
/// socket (`__ip_queue_xmit`, `inet_csk_route_req`) ; une réponse sans socket
/// (`reponse`) part quand même (`ip_send_unicast_reply` ne la regarde pas).
fn route_de_segment(ip: &Ip, source: [u8; 4], distante: [u8; 4], reponse: bool) -> Option<(inet::routes::Chemin, [u8; 4])> {
    ipv4::router_depuis(ip.vers(distante), source, ip.oif, ip.transparent, ip.portee).ok().map(|(c, d, _)| (c, d)).filter(|(c, d)| {
        !ip.options.places.stricte || reponse || !matches!(c, inet::routes::Chemin::Unicast { prochain, .. } if *prochain != *d)
    })
}

/// Écrit et émet un segment : l'en-tête `h`, `longueur` octets de charge
/// remplis par `remplir`, de `source` à `distante`, avec ce que dit `ip`
/// de l'en-tête IPv4 (DF et la MTU d'après IP_MTU_DISCOVER), par `route`
/// (`route_de_segment` ; None : il n'en a pas). La somme n'est pas calculée
/// par `lo` (comme Linux) ; elle prend la vraie destination
/// (`tcp_v4_send_check` : `inet_daddr`), et l'en-tête IPv4 va à la première
/// étape d'une route source. Un segment qui ne part pas (plus de mémoire,
/// pas de route) est perdu, comme sur un câble. Il compte dans
/// /proc/net/snmp ce que dit `compte`. `suivi` : la `Retenue` de sa socket
/// et le numéro de son envoi, qu'il tient jusqu'à la fin d'émission (TSQ).
/// Il porte la `demande` d'horodatage, s'il en a une. Rend vrai s'il a une
/// route.
#[allow(clippy::too_many_arguments)]
fn envoyer_segment(h: &Tcp, compte: Compte, source: [u8; 4], distante: [u8; 4], identifiant: &mut u16, ip: Ip,
                   route: Option<(inet::routes::Chemin, [u8; 4])>, longueur: usize, gso: Gso, suivi: Option<(&Arc<Retenue>, u64)>,
                   demande: Option<Box<horodatage::Demande>>, hachage: u32, remplir: impl FnOnce(&mut [u8])) -> bool {
    let n = ftcp::longueur_entete(&h.options);
    let paquet = Paquet::vide(n + longueur);
    let routee = route.is_some();
    let suite_gso = gso.suite;
    // Chacun de ses segments compte (`TCP_ADD_STATS(OUTSEGS, tcp_skb_pcount)`) ; IP, le
    // paquet une fois.
    let segments = u32::from(gso.segments).max(1);
    for _ in 0..segments {
        compte.compter(&MIB, routee, paquet.is_some());
    }
    let (Some((chemin, destination)), Some(mut p)) = (route, paquet) else {
        // Il ne partira pas : personne ne le rendra.
        if let Some((r, numero)) = suivi {
            r.envoi_perdu(numero);
        }
        return routee;
    };
    // Le hachage du flux, et ce qu'il porte de son `sk_buff`, que lo garde jusqu'à
    // l'arrivée (paquet.rs, `Contexte`).
    p.poser_contexte(Contexte {
        hachage, segments: gso.segments, taille_segments: gso.taille, taille_vraie: gso.taille_vraie, fragments: gso.fragments, ..Contexte::default()
    });
    p.poser_partage(gso.partage);
    let Some(o) = p.ajouter_fin(n + longueur) else { return routee };
    remplir(&mut o[n..]);
    let finale = if ip.options.places.route_source != 0 { distante } else { destination };
    // Sa somme : par lo, la partielle que Linux y laisse (CHECKSUM_PARTIAL, que
    // personne n'achève) ; entière par une carte, qui ne la calcule pas (notre
    // virtio-net ne demande pas VIRTIO_NET_F_CSUM : Linux la finirait en logiciel,
    // `skb_checksum_help`), et pour une réponse sans socket, que Linux calcule
    // toujours (`ip_send_unicast_reply`).
    let complete = !ipv4::par_lo(&chemin) || matches!(compte, Compte::Reponse { .. });
    ftcp::ecrire(o, h, source, finale, complete);
    if let Some((r, numero)) = suivi {
        p.attacher(r, numero);
    }
    if let Some(d) = demande {
        p.poser_demande(d);
    }
    // Un identifiant par segment (`ip_select_ident_segs`) : le paquet porte le premier.
    let id = identifiant.wrapping_add(1);
    *identifiant = identifiant.wrapping_add(segments as u16);
    let envoi = ipv4::Envoi {
        source, destination, protocole: fipv4::TCP, ttl: ip.ttl, tos: ip.tos, identifiant: id,
        ne_pas_fragmenter: ipv4::ne_pas_fragmenter(ip.pmtudisc, destination), mtu: ipv4::mtu_d_envoi(ip.pmtudisc, &chemin, destination), confirmer: false,
        // TCP ne parle jamais à un groupe (`connect` le refuse, un SYN pour
        // un groupe est jeté) : IP_MULTICAST_LOOP n'a rien à régler.
        options: ip.options, destination_finale: finale, boucle_mc: true, suite_gso,
    };
    ipv4::emettre(chemin, &envoi, p);
    true
}

/// Répond à un segment sans connexion (RST), de `locale` à `distante`, avec
/// le TOS du segment (`recu`) sans ses bits ECN (`tcp_v4_send_reset`) et
/// l'écho de ses options, par l'interface `oif` (la liaison de la socket qui
/// le refuse, une écoute ou une entrée de TIME_WAIT ; 0 sans socket : « When
/// socket is gone, all binding information is lost », dit Linux), de
/// `locale` à nous sauf pour une socket `transparent`. Impossible : rien ne
/// part, mais le RST compte (`tcp_v4_send_reset` compte après
/// `ip_send_unicast_reply`, qui s'est tue).
#[allow(clippy::too_many_arguments)]
fn repondre_rst(h: &Tcp, longueur_charge: usize, locale: [u8; 4], distante: [u8; 4], recu: &ipv4::EnteteRecu, oif: u32, transparent: bool,
                hachage: u32) {
    if let Some(r) = itcp::reponse_sans_connexion(h, longueur_charge) {
        let Some(ip) = Ip::reponse(recu, distante, recu.tos & !ipv4::ECN, oif, transparent) else {
            return Compte::Reponse { rst: true }.compter(&MIB, false, false);
        };
        let mut id = crate::aleatoire::u32() as u16;
        let route = route_de_segment(&ip, locale, distante, true);
        envoyer_segment(&r, Compte::Reponse { rst: true }, locale, distante, &mut id, ip, route, 0, Gso::default(), None, None, hachage, |_| {});
    }
}

/// Les en-têtes de `tcp_add_backlog` : `s` suit exactement `d` (son premier numéro est
/// le bout de `d`, SYN et FIN compris), au même TOS (`ip_dsfield`, ECN compris), sans SYN,
/// RST ni URG d'un côté ou de l'autre, avec ACK des deux, les mêmes ECE, CWR et AE, et un
/// en-tête de même longueur aux options identiques octet pour octet (lues dans le paquet,
/// juste avant la charge : des horodatages égaux, la même milliseconde). Linux ne regarde
/// pas les adresses : une connexion n'en a qu'un jeu, et une écoute reçoit des SYN, exclus ;
/// nous les comparons pour qu'aucun hasard des numéros ne mêle deux flux.
///
/// Rien ne se fond pour une fille (la socket d'une écoute, ou sa demande), ni quand une somme
/// est fausse, ni entre deux TTL différents : Linux n'a pas de file `backlog` pour une fille
/// (une `request_sock`, ou une socket que personne ne possède avant `accept`), et jette un
/// segment de somme fausse (`tcp_checksum_complete`, en tête de `tcp_add_backlog`), ou sous
/// IP_MINTTL (`tcp_v4_rcv`), AVANT la file ; chez nous ces deux règles, et le filtre d'une
/// fille, se jugent plus tard, sur le premier segment d'une série fondue seul : un segment abîmé
/// fondu à un bon serait livré, un forgé de loin passerait IP_MINTTL, et une coupe du filtre ne
/// raccourcirait que la tête de la série.
fn se_fondent(d: &Segment, s: &Segment) -> bool {
    if d.fille.is_some() || s.fille.is_some() || d.somme_fausse || s.somme_fausse || d.ip.ttl != s.ip.ttl {
        return false;
    }
    let (a, b) = (&d.entete, &s.entete);
    let bout = a.seq.wrapping_add(d.charge.longueur() as u32 + u32::from(a.drapeaux & ftcp::SYN != 0) + u32::from(a.drapeaux & ftcp::FIN != 0));
    let meme_flux = d.source == s.source && d.destination == s.destination && a.source == b.source && a.destination == b.destination;
    let drapeaux = (a.drapeaux | b.drapeaux) & (ftcp::SYN | ftcp::RST | ftcp::URG) == 0
        && a.drapeaux & b.drapeaux & ftcp::ACK != 0
        && (a.drapeaux ^ b.drapeaux) & (ftcp::ECE | ftcp::CWR) == 0;
    if !meme_flux || bout != b.seq || d.ip.tos != s.ip.tos || !drapeaux || d.longueur_entete != s.longueur_entete {
        return false;
    }
    let n = d.longueur_entete as usize;
    match (d.charge.tete().entete_retiree(n), s.charge.tete().entete_retiree(n)) {
        (Some(x), Some(y)) if n >= ftcp::ENTETE => x[12] & ftcp::AE == y[12] & ftcp::AE && x[ftcp::ENTETE..] == y[ftcp::ENTETE..],
        _ => false,
    }
}

impl Possede for Partie {
    type Court = Premier;
    type Element = Arrivee;

    fn traiter(&mut self, a: Arrivee) {
        // Le garde ici, à part du reste : `lo` se vide quand il tombe, et ce vidage reçoit à
        // son tour, sur la même pile : autant que le cadre de ce qui suit n'y soit plus.
        let _contexte = contexte::entrer();
        self.traiter_arrivee(a);
    }

    fn publier(&self, court: &mut Premier) -> u32 {
        self.rafraichir(court)
    }

    fn descendre(&mut self, court: &mut Premier) {
        if let Mode::Connexion(t) = &mut self.mode {
            if core::mem::take(&mut court.sans_place) {
                t.marquer_sans_place();
            }
            t.memoire_erreurs = self.compte.erreurs.load(Ordering::Relaxed);
        }
    }

    /// `tcp_add_backlog` : le segment `e` se fond au dernier de la file `backlog` (voir
    /// `se_fondent`) si leurs charges se fondent (inet, tcp/recus.rs : sinon, il y entre à
    /// part). Le dernier prend alors son bout, son ACK et sa fenêtre si l'ACK n'a pas
    /// reculé, ses drapeaux (FIN compris : sans quoi le chemin rapide de
    /// `tcp_rcv_established` le prendrait), et son heure d'arrivée ; ses segments
    /// s'additionnent, leur taille est la plus grande. Mesuré sous le Linux de référence :
    /// deux ACK arrivés pendant qu'un `send` tient la socket ne font qu'un, qui porte la
    /// cwnd de 10 à 20 d'un coup.
    fn fondre(dernier: &mut Arrivee, e: Arrivee) -> Result<usize, Arrivee> {
        let Arrivee::Segment(mut s) = e else { return Err(e) };
        let Arrivee::Segment(d) = dernier else { return Err(Arrivee::Segment(s)) };
        if !se_fondent(d, &s) {
            return Err(Arrivee::Segment(s));
        }
        let (h, heure) = (s.entete, s.charge.tete().contexte().horodatage);
        match d.charge.fondre(s.charge) {
            Ok(delta) => {
                if !itcp::avant(h.ack, d.entete.ack) {
                    (d.entete.ack, d.entete.fenetre) = (h.ack, h.fenetre);
                }
                d.entete.drapeaux |= h.drapeaux;
                if heure != 0 {
                    let tete = d.charge.tete_mut();
                    let mut c = tete.contexte();
                    c.horodatage = heure;
                    tete.poser_contexte(c);
                }
                Ok(delta)
            }
            Err(c) => {
                s.charge = c;
                Err(Arrivee::Segment(s))
            }
        }
    }

    /// L'échéance de la socket est tombée (elle n'est plus dans la liste) :
    /// la connexion, ou chaque fille d'une écoute, fait ce qui est échu ;
    /// une fille dont les SYN-ACK sont restés sans réponse s'en va.
    fn minuteur(&mut self) {
        let _contexte = contexte::entrer();
        self.oublier_echeance();
        let maintenant = maintenant();
        let ip = Ip::de(&self.options);
        let (defer, syncnt, hachage_ecoute) = (self.options.defer_accept, self.options.syncnt, self.options.hors_connexion.hachage);
        let pousse = self.retenue.pousse();
        match &mut self.mode {
            Mode::Connexion(t) => {
                t.minuteur(maintenant);
                if pousse {
                    t.fin_d_emission();
                }
            }
            Mode::Ecoute { filles, ecoute } => {
                let embryons = filles.iter().filter(|f| f.tcb.etat() == Etat::SynRecu);
                let qlen = embryons.clone().count() as u32;
                let jeunes = embryons.filter(|f| f.tcb.fille_jeune()).count() as u32;
                let essais = itcp::essais_de_filles(syncnt, qlen, jeunes, ecoute.backlog as u32);
                for f in filles.iter_mut() {
                    // Une demande suit son écoute (`reqsk_timer_handler` lit les siens) ; une
                    // fille née a les siens (`Heritage`).
                    if f.tcb.etat() == Etat::SynRecu {
                        f.tcb.reglages.defer_accept = defer;
                        f.tcb.reglages.syn_essais = syncnt;
                    }
                    f.tcb.reduire_essais(essais);
                    f.tcb.minuteur(maintenant);
                    f.emettre(ip, None, hachage_ecoute);
                }
                ranger_filles(filles);
            }
            Mode::Neuve => {}
        }
        self.emettre();
        self.apres();
    }
}

impl Partie {
    /// IP_MINTTL (RFC 5082, GTSM) : un segment ou une erreur ICMP de TTL
    /// `ttl` est-il jeté ? Oui sous le minimum, pour la socket, et pour une
    /// fille née sous le sien (celui de son écoute à sa naissance, `Heritage`) ;
    /// pas pour une fille dont la poignée de main n'a pas abouti (`tcp_v4_rcv`
    /// et `tcp_v4_err` servent une `request_sock` avant de regarder). L'erreur
    /// ICMP compare le TTL de l'en-tête recopié, comme `tcp_v4_err` (son
    /// `iph`). Linux compte TCPMinTTLDrop, que nous n'avons pas (pas de
    /// /proc/net/netstat).
    fn ttl_trop_petit(&self, ttl: u8, fille: Option<u64>) -> bool {
        match (&self.mode, fille) {
            (Mode::Ecoute { filles, .. }, Some(n)) => match filles.iter().find(|f| f.numero == n) {
                Some(f) if f.tcb.etat() == Etat::SynRecu => false,
                Some(f) => ttl < f.heritage.tcp.minttl,
                // Une fille partie entre-temps : le segment ira à l'écoute, qui regarde.
                None => ttl < self.options.minttl,
            },
            // Plus rien n'écoute : Linux ne la trouverait pas, et répondrait
            // RST quel que soit le TTL.
            (Mode::Neuve, _) => false,
            _ => ttl < self.options.minttl,
        }
    }

    /// « Fragmentation nécessaire » (`tcp_v4_err`, TCP_MTU_REDUCED_DEFERRED) : ignorée si
    /// le segment d'origine n'est pas en vol (la route non plus ne change pas : mesuré) ;
    /// sinon la route la retient, et la connexion suit. Ni une écoute, ni une fille en
    /// SYN_RECEIVED (`tcp_req_err` : ses SYN-ACK sont toujours petits).
    fn mtu_reduite(&mut self, info: u32, seq: u32, fille: Option<u64>) {
        // IP_MTU_DISCOVER et la portée de la socket (SO_DONTROUTE) : ceux d'une fille née
        // pas encore acceptée sont les siens (`Heritage`).
        let (t, distante, ip) = match (&mut self.mode, fille) {
            (Mode::Connexion(t), None) => (t, self.adresses.distante, Ip::de(&self.options)),
            (Mode::Ecoute { filles, .. }, Some(n)) => {
                let Some(f) = filles.iter_mut().find(|f| f.numero == n && f.tcb.etat() != Etat::SynRecu) else { return };
                (&mut f.tcb, f.distante, Ip::de(&f.heritage.tcp))
            }
            _ => return,
        };
        let (pmtudisc, portee, oif) = (ip.pmtudisc, ip.portee, ip.oif);
        let (una, nxt, _) = t.numeros();
        if itcp::avant(seq, una) || itcp::apres(seq, nxt) {
            return;
        }
        ipv4::apprendre_mtu(distante, info);
        let Ok((c, d)) = ipv4::router(distante, oif, portee) else { return };
        // (`ip_sk_accept_pmtu`, et IP_PMTUDISC_DONT.)
        let suivre = !matches!(pmtudisc, 0 | 4 | 5);
        t.mtu_reduite(info, ipv4::mtu_vers(&c, d), ipv4::ne_pas_fragmenter(pmtudisc, d), suivre);
    }

    /// Une erreur ICMP (`tcp_v4_err`) : ignorée si le segment d'origine
    /// n'est pas en vol (entre SND.UNA et SND.NXT : un ICMP forgé ne peut
    /// pas couper une connexion sans connaître ses numéros) ; sinon la
    /// connexion décide, inet::tcp::erreur_icmp. Une fille en SYN_RECEIVED
    /// (`tcp_req_err`) : retirée seulement pour son SYN-ACK (le numéro
    /// exact) et une erreur d'`abandon` (réseau ou hôte injoignable, TTL
    /// dépassé, paramètre), sans rien dire ; une autre erreur (un « port
    /// injoignable » forgé) ne la touche pas.
    fn erreur_icmp(&mut self, errno: i32, injoignable: bool, seq: u32, fille: Option<u64>, recverr: bool, abandon: bool) {
        let en_vol = |t: &Tcb<Paquet>| {
            let (una, nxt, _) = t.numeros();
            !itcp::avant(seq, una) && !itcp::apres(seq, nxt)
        };
        match (&mut self.mode, fille) {
            (Mode::Connexion(t), None) if en_vol(t) => {
                t.erreur_icmp(errno, seq, injoignable, recverr, maintenant());
            }
            (Mode::Ecoute { filles, .. }, Some(n)) => {
                let Some(f) = filles.iter_mut().find(|f| f.numero == n) else { return };
                if f.tcb.etat() == Etat::SynRecu {
                    if abandon && seq == f.tcb.numeros().0 {
                        if let Some(t) = TABLE.verrouiller().as_mut() {
                            t.retirer(n);
                        }
                        filles.retain(|f| f.numero != n);
                    }
                } else if en_vol(&f.tcb) {
                    // Une fille établie, en attente d'accept : une connexion
                    // comme une autre (chez Linux, déjà une socket), sous son
                    // IP_RECVERR à elle (`Heritage`), pas celui de l'écoute.
                    f.tcb.erreur_icmp(errno, seq, injoignable, f.heritage.socket.recverr, maintenant());
                    ranger_filles(filles);
                }
            }
            _ => {}
        }
    }

    /// Ce qui vient d'arriver du réseau.
    #[inline(never)]
    fn traiter_arrivee(&mut self, a: Arrivee) {
        // Finie, et liée de nouveau (`lier`) entre la recherche de ce segment et son tour : elle n'a
        // plus de pair, à qui répondre serait écrire à 0.0.0.0. Jeté (`tcp_rcv_state_process`, TCP_CLOSE).
        if matches!(self.mode, Mode::Connexion(_)) && self.adresses.distante == [0; 4] {
            return;
        }
        let s = match a {
            Arrivee::Segment(s) => s,
            Arrivee::Erreur { errno, injoignable, seq, fille, recverr, abandon, ttl } => {
                if !self.ttl_trop_petit(ttl, fille) {
                    self.erreur_icmp(errno, injoignable, seq, fille, recverr, abandon);
                }
                self.emettre();
                self.apres();
                return;
            }
            Arrivee::Mtu { info, seq, fille, ttl } => {
                if !self.ttl_trop_petit(ttl, fille) {
                    self.mtu_reduite(info, seq, fille);
                }
                self.emettre();
                self.apres();
                return;
            }
        };
        // IP_MINTTL (`tcp_v4_rcv`, après la recherche) : une connexion, une
        // fille établie (une socket chez Linux), une écoute (ses SYN) ; pas
        // une fille en SYN_RECEIVED (une `request_sock`, servie avant). Une
        // perte pour elle (`discard_and_relse`).
        if self.ttl_trop_petit(s.ip.ttl, s.fille) {
            self.perte_pour(s.fille, s.segments());
            return;
        }
        if s.somme_fausse && !matches!(self.mode, Mode::Ecoute { .. }) {
            self.somme_fausse(s.segments());
            return;
        }
        let recu = s.ip;
        match &mut self.mode {
            Mode::Connexion(t) => {
                let (avant, heure) = (t.lisibles_dans_le_flux(), s.charge.tete().contexte().horodatage);
                match &self.horodatee {
                    None => {
                        t.recevoir(&s.entete, s.charge, maintenant());
                    }
                    Some(h) => recevoir_avec_demandes(h, t, &s.entete, s.charge, recu.ttl),
                }
                if !self.avis.is_empty() {
                    acquitter_les_avis(&mut self.avis, t);
                }
                if t.lisibles_dans_le_flux() > avant {
                    self.horodatage = heure;
                }
                // Ce que la connexion a jeté : des pertes de la socket.
                let n = t.prendre_pertes();
                if n > 0 {
                    perte(self.numero, n);
                }
            }
            Mode::Ecoute { .. } => self.traiter_ecoute(s),
            Mode::Neuve => {
                // Plus rien n'écoute ici (un `listen` défait par un
                // `connect` qui a échoué...) : RST, par sa liaison.
                repondre_rst(&s.entete, s.charge.longueur(), s.destination, s.source, &recu, self.options.interface,
                             self.options.transparent, self.options.hors_connexion.hachage);
            }
        }
        self.emettre_apres(Some(&recu));
        self.apres();
    }

    /// Une perte pour qui reçoit le segment (IP_MINTTL), de ses `segments` : la
    /// socket, ou une fille établie (une socket à part chez Linux, qui l'emportera à
    /// l'`accept`).
    fn perte_pour(&mut self, fille: Option<u64>, segments: u32) {
        if let (Mode::Ecoute { filles, .. }, Some(n)) = (&mut self.mode, fille)
            && let Some(f) = filles.iter_mut().find(|f| f.numero == n)
            && f.tcb.etat() != Etat::SynRecu
        {
            f.tcb.compter_pertes(segments);
            return;
        }
        perte(self.numero, segments);
    }

    /// Un segment à la somme fausse, de plus de 76 octets, pour une socket que personne
    /// ne possédait (une écoute et ses filles : `traiter_ecoute`) : une erreur reçue, et
    /// une perte seulement pour une connexion ESTABLISHED, qui achève la somme dans
    /// `tcp_rcv_established` (`csum_error` : `tcp_drop_reason`) ; dans un autre état,
    /// `tcp_v4_do_rcv` la jette sans la compter (`csum_err`). Une socket sans connexion,
    /// que Linux ne trouverait pas : l'erreur seule, et pas de RST. La perte compte ses
    /// `segments`.
    fn somme_fausse(&mut self, segments: u32) {
        erreur_de_somme();
        if let Mode::Connexion(t) = &self.mode
            && t.etat() == Etat::Etablie
        {
            perte(self.numero, segments);
        }
    }

    /// Un segment pour une écoute : un SYN (une fille neuve), ou un
    /// segment d'une fille.
    #[inline(never)]
    fn traiter_ecoute(&mut self, mut s: Segment) {
        let ip = Ip::de(&self.options);
        let mut defer = self.options.defer_accept;
        let numero_ecoute = self.numero;
        let hachage_ecoute = self.options.hors_connexion.hachage;
        let Mode::Ecoute { filles, ecoute: e } = &mut self.mode else { return };
        let (backlog, miroir) = (e.backlog, &e.miroir);
        // Sa connexion est peut-être née depuis que la table l'a donné à l'écoute.
        if s.fille.is_none() {
            s.fille = nee_depuis(&s);
        }
        // Sa fille naît de ce segment, qui est un cookie : le filtre de l'écoute l'a déjà jugé
        // (`vers_la_socket`), elle ne le rejuge pas (plus bas).
        let mut de_cookie = false;
        // L'ACK qui rend un cookie (`tcp_v4_cookie_check`) fait naître sa fille, puis suit le chemin
        // de tout segment pour sa fille (plus bas), comme chez Linux, où `tcp_child_process` lui donne
        // ce même ACK : PAWS, numéros, fenêtre, ESTABLISHED, RTT, tout y est. Elle naît toujours de ce
        // premier segment : il commence à RCV.NXT (le cookie lie son numéro à celui du SYN), que
        // `dans_la_fenetre` accepte quelle que soit sa longueur, et ses horodatages sont ceux
        // qu'elle a reconstitués. Sans TCP_DEFER_ACCEPT, que `cookie_v4_check` ne regarde pas. Un cookie que la file d'acceptation pleine
        // n'accueille pas est jeté en silence (`tcp_v4_syn_recv_sock` : ListenOverflows, pas de RST).
        if s.fille.is_none()
            && !s.somme_fausse
            && !s.diffusion
            && s.entete.drapeaux & (ftcp::ACK | ftcp::RST | ftcp::SYN) == ftcp::ACK
            && let Some((mss, options)) =
                cookie_rendu(numero_ecoute, e.debordement, &s.entete, s.destination, s.source, maintenant())
        {
            if filles.iter().filter(|f| f.prete()).count() > backlog {
                perte(numero_ecoute, s.segments());
                return;
            }
            let naissance = Naissance::Cookie { mss, options };
            match creer_fille(filles, &self.options, numero_ecoute, miroir, &s, naissance) {
                Ok(Creee::Fille(numero)) => {
                    s.fille = Some(numero);
                    de_cookie = true;
                    defer = 0;
                }
                _ => {
                    perte(numero_ecoute, s.segments());
                    return;
                }
            }
        }
        if let Some(n) = s.fille {
            if let Some(f) = filles.iter_mut().find(|f| f.numero == n) {
                // La somme fausse d'un segment de plus de 76 octets : une erreur ;
                // une perte pour une fille née ESTABLISHED (une socket chez Linux :
                // `tcp_rcv_established`), pas pour une en SYN_RECEIVED (la `request_sock`
                // de `tcp_v4_rcv` : `csum_error`).
                let deja_nee = !matches!(f.tcb.etat(), Etat::SynRecu | Etat::Fermee);
                // Une fille née, une socket chez Linux : le filtre qu'elle a pris de
                // l'écoute à sa naissance (une perte pour elle), puis le processeur,
                // puis sa somme (`vers_la_socket`).
                if deja_nee {
                    if let Some(filtre) = &f.filtre
                        && !filtrer(filtre, &mut s)
                    {
                        f.tcb.compter_pertes(s.segments());
                        return;
                    }
                    f.processeur = s.processeur;
                }
                if s.somme_fausse {
                    erreur_de_somme();
                    if f.tcb.etat() == Etat::Etablie {
                        f.tcb.compter_pertes(s.segments());
                    }
                    return;
                }
                let en_poignee = f.tcb.etat() == Etat::SynRecu;
                // Une fille en SYN_RECEIVED, une demande : le filtre de l'écoute, après
                // la somme (`tcp_v4_rcv`, TCP_NEW_SYN_RECV : `tcp_filter` avec l'écoute) ;
                // ce qu'il jette est une perte de l'écoute. Le segment qui la fait naître
                // lui en laisse une copie (`sk_clone_lock`), avec tout le reste de l'écoute
                // d'alors, et ce qu'il porte (`tcp_v4_syn_recv_sock`).
                let ecoute = if en_poignee { par_numero(numero_ecoute) } else { None };
                let filtre = ecoute.as_ref().and_then(|e| filtre::de(e));
                if let Some(filtre) = &filtre
                    && !de_cookie
                    && !filtrer(filtre, &mut s)
                {
                    perte(numero_ecoute, s.segments());
                    return;
                }
                // Une demande suit son écoute ; ce qu'elle en prendra si ce segment la fait
                // naître, sa connexion le prend avant de s'établir (inet::tcp::Heritage).
                if en_poignee {
                    f.tcb.reglages.defer_accept = defer;
                    if let Some(e) = &ecoute {
                        f.preparer_naissance(e, &self.options);
                    }
                }
                let (avant, heure) = (f.tcb.lisibles_dans_le_flux(), s.charge.tete().contexte().horodatage);
                if en_poignee && ecoute.is_some() {
                    f.tcb.recevoir_fille(&s.entete, s.charge, maintenant(), &f.heritage.connexion);
                } else {
                    f.tcb.recevoir(&s.entete, s.charge, maintenant());
                }
                if f.tcb.lisibles_dans_le_flux() > avant {
                    f.horodatage = heure;
                }
                let nee = !matches!(f.tcb.etat(), Etat::SynRecu | Etat::Fermee);
                if en_poignee && nee {
                    f.arrivee = (s.ip.ttl, s.ip.tos, s.interface);
                    f.filtre = filtre;
                    f.naitre(ecoute.as_deref(), &self.options, miroir);
                    // Sa place dans la table permet ce que permet sa socket (`sk_reuse`,
                    // `sk_reuseport`, copiés : un `bind` les compare).
                    if let Some(t) = TABLE.verrouiller().as_mut() {
                        t.reutiliser(f.numero, f.heritage.socket.reuseaddr, f.heritage.socket.reuseport);
                    }
                    f.processeur = s.processeur;
                }
                // Ce qu'une fille en SYN_RECEIVED jette est une perte de l'écoute (le
                // `discard_and_relse` de `tcp_v4_rcv`, quand `tcp_check_req` rend NULL) ;
                // ce que jette une fille née, la sienne (une socket chez Linux, dès
                // `tcp_v4_syn_recv_sock` : `accept` la lui donnera).
                if en_poignee && !nee {
                    let n = f.tcb.prendre_pertes();
                    if n > 0 {
                        perte(numero_ecoute, n);
                    }
                }
                f.emettre(ip, Some(&s.ip), hachage_ecoute);
                ranger_filles(filles);
                return;
            }
            // La fille n'est plus là depuis que le segment l'a trouvée dans
            // la table. Acceptée entre-temps : la table désigne sa socket,
            // une autre, à qui il va. Retirée (un RST, ses SYN-ACK restés
            // sans réponse) : il est traité ici, comme un segment de
            // l'écoute, jamais relivré par la table, qui le rendrait à
            // l'écoute elle-même, dont nous pouvons tenir le verrou court
            // (`du_reseau`). La fille d'une autre écoute (un groupe
            // SO_REUSEPORT : `nee_depuis`) : ni un RST, qui la couperait, ni
            // sa livraison sous notre verrou court (deux écoutes se
            // prendraient l'une l'autre) : jeté, le client le renverra, et la
            // table le lui donnera.
            let objet = TABLE.verrouiller().as_ref().and_then(|t| t.objet(n));
            if let Some(Cible::Fille(..)) = objet {
                perte(numero_ecoute, s.segments());
                return;
            }
            if let Some(Cible::Socket(sock)) = objet {
                vers_la_socket(&sock, Segment { fille: None, ..s }, true);
                return;
            }
            s.fille = None;
            // Comme un segment de l'écoute (`tcp_v4_rcv` la retrouve, par sa recherche ou
            // `req_stolen`) : son filtre aussi, avant la somme, une perte pour elle s'il le
            // jette (IP_MINTTL l'a déjà regardé, `ttl_trop_petit`). La table l'avait livré à la
            // fille, sans le filtre (`vers_socket`).
            if let Some(filtre) = par_numero(numero_ecoute).and_then(|e| filtre::de(&e))
                && !filtrer(&filtre, &mut s)
            {
                perte(numero_ecoute, s.segments());
                return;
            }
        }
        // La somme fausse d'un segment pour l'écoute : une erreur (`tcp_v4_do_rcv` :
        // `csum_err`), sans perte.
        if s.somme_fausse {
            erreur_de_somme();
            return;
        }
        let h = s.entete;
        // Ce que l'écoute jette est une perte pour elle (`sk_drops`) : un RST, des drapeaux
        // qui ne demandent rien (`tcp_rcv_state_process`, TCP_LISTEN : `tcp_drop_reason`),
        // un SYN qu'elle ne prend pas (`tcp_listendrop`) ; pas un ACK, qui a son RST.
        let segments = s.segments();
        let perdu = || perte(numero_ecoute, segments);
        if h.drapeaux & ftcp::RST != 0 {
            perdu();
            return;
        }
        if h.drapeaux & ftcp::ACK != 0 {
            // Un ACK pour une fille qu'on n'a plus : RST (`tcp_rcv_state_process`, TCP_LISTEN),
            // par la liaison de l'écoute.
            repondre_rst(&h, s.charge.longueur(), s.destination, s.source, &s.ip, ip.oif, ip.transparent, hachage_ecoute);
            return;
        }
        // Ni un SYN, ni un SYN|FIN : rien, pas même un RST : ce que distinguent les balayages FIN et
        // NULL (`TCP_FLAGS`). Un SYN vers une diffusion ou un groupe : rien non plus
        // (`tcp_v4_conn_request`, ListenDrops). (Un ACK vers eux a tenté plus haut son RST : il
        // compte, mais n'a pas de route, sauf de la diffusion d'un réseau pour une écoute
        // IP_TRANSPARENT.)
        if h.drapeaux & ftcp::SYN == 0 || h.drapeaux & ftcp::FIN != 0 || s.diffusion {
            perdu();
            return;
        }
        // Un SYN. La file des demandes est pleine quand elle en compte PLUS que `backlog` (mesuré :
        // `inet_csk_reqsk_queue_is_full`, `>` et pas `>=` : un backlog de 3 garde quatre demandes) ; alors
        // `tcp_syncookies` décide : un cookie (le cas de Linux 6.18) ou rien. La file d'acceptation est
        // pleine quand ses filles prêtes dépassent `backlog` (`sk_acceptq_is_full`) : le SYN est jeté,
        // même quand un cookie était voulu (mesuré : ListenOverflows compte après les cookies). Les
        // demandes ne comptent pas dans la file d'acceptation, ni l'inverse : deux files, deux bornes.
        let pretes = filles.iter().filter(|f| f.prete()).count();
        // Un SYN qui reprend une entrée de TIME_WAIT (`s.isn`, `tcp_tw_isn`) fait toujours une demande,
        // file des demandes pleine ou non, cookies à 2 ou non (`tcp_conn_request` : « TW buckets are
        // converted to open requests without limitations, they conserve resources and peer is evidently
        // real one », `if (!isn)`) ; seule la file d'acceptation pleine le jette (`pretes`, plus bas).
        let sort = if s.isn.is_some() { Sort::Demande } else { cookies::sort_du_syn(SYNCOOKIES, filles.len() - pretes > backlog) };
        if sort == Sort::Jeter || pretes > backlog {
            perdu();
            return;
        }
        let naissance = if sort == Sort::Cookie {
            // Le MSS du SYN, borné par TCP_MAXSEG de l'écoute (`tcp_parse_options`, `user_mss`) ; sans
            // MSS (ou 0), 536 (`mss_clamp` de départ) : la première entrée de la table.
            let maxseg = self.options.maxseg;
            let mss_du_syn = match h.options.mss {
                Some(m) if m != 0 => if maxseg != 0 && maxseg < m { maxseg } else { m },
                _ => 536,
            };
            Naissance::SynAck { indice: cookies::arrondir_mss(mss_du_syn).0 }
        } else {
            Naissance::Demande
        };
        // Ce qui part, part d'ici, une fois `creer_fille` rendue : son cadre ne reste pas sous `emettre_tcb`
        // (1 Kio), sur le chemin le plus profond du réseau.
        match creer_fille(filles, &self.options, numero_ecoute, miroir, &s, naissance) {
            // Une demande envoie son SYN-ACK ; elle est la dernière de la file.
            Ok(Creee::Fille(_)) => {
                if let Some(f) = filles.back_mut() {
                    f.emettre(ip, None, hachage_ecoute);
                }
            }
            // Le SYN-ACK d'un cookie part, et c'est tout : ni file, ni table, ni minuteur. La `Tcb` s'en va avec
            // ce cadre (`reqsk_free` après `send_synack`). La note du débordement : un ACK qui vient n'est cru
            // que dans les deux minutes qui suivent.
            Ok(Creee::SansEtat(mut tcb, ip_fille)) => {
                let mut identifiant = crate::aleatoire::u32() as u16;
                emettre_tcb(&mut tcb, s.destination, s.source, &mut identifiant, ip_fille, None, None, None, None);
                noter_debordement(numero_ecoute, &mut e.debordement, maintenant());
            }
            Err(()) => perdu(),
        }
    }
}

/// De quoi naît la fille d'un segment que l'écoute reçoit sans en avoir une (`traiter_ecoute`).
///
/// Choix de conception : une seule fabrication pour les trois, `creer_fille`, qui ne se distingue
/// que là où Linux se distingue (le numéro de séquence, le SYN-ACK, ce qui part ou reste). Le SYN-ACK
/// d'un cookie est fait par la `Tcb` d'une demande qu'on jette ensuite, et la fille qui naît de
/// l'ACK, par celle d'une demande dont le SYN-ACK est parti : aucun second code pour choisir le MSS,
/// la fenêtre, l'échelle, les horodatages, SACK, qui dériverait du premier (Linux fait de même :
/// `cookie_v4_check` refait la `request_sock` que `tcp_conn_request` avait faite). Écarté : un SYN-ACK
/// fabriqué à la main d'après le SYN, qui dupliquerait ces choix.
#[derive(Clone, Copy)]
enum Naissance {
    /// Un SYN que la file garde : une demande (`tcp_conn_request`), son SYN-ACK part avec elle.
    Demande,
    /// Un SYN que la file ne garde pas (`want_cookie`) : son SYN-ACK part, de numéro le cookie (le MSS
    /// de la table que porte `indice`), et rien n'est gardé : la `Tcb` qui l'a fait est jetée.
    SynAck { indice: u32 },
    /// L'ACK qui rend un cookie (`cookie_v4_check`) : sa fille naît, avec le MSS qu'il portait
    /// et les options que son TSecr redisait.
    Cookie { mss: u16, options: OptionsCachees },
}

/// Ce que `creer_fille` a fait d'un segment.
enum Creee {
    /// La fille est la dernière de la file de l'écoute, sous ce numéro. Une demande doit encore envoyer son
    /// SYN-ACK ; celle d'un cookie, née de l'ACK, n'a rien à envoyer.
    Fille(u64),
    /// Le SYN-ACK d'un cookie : la `Tcb` éphémère qui doit l'envoyer, et l'`Ip` de ses segments. Rien n'est
    /// gardé (ni file, ni table) ; elle est jetée une fois le SYN-ACK parti.
    SansEtat(Box<Tcb<Paquet>>, Ip),
}

/// Fait la fille de `s` selon sa `naissance`, et lui donne ce que lui donne son écoute (`options`,
/// `miroir`). `Err` quand elle ne peut pas naître : pas de route, de place, de numéro. Sans rien envoyer :
/// l'appelant émet une fois ce cadre rendu, qui ne reste pas sous l'émission.
///
/// Choix de conception : en trois temps, chacun une fonction à part (`preparer_fille`, `tcb_de_fille`,
/// `inscrire_fille`), pour que le cadre de celle-ci ne garde que ce qu'ils se passent (`Pour`). Un seul
/// bloc gardait tout ce que demandent les trois sous la `Tcb` de la fille (`tcb_de_fille` : plus d'un Kio
/// et demi, deux fois) : sur la pile des softirqs, où se vide `lo`, la création d'une fille est, avec
/// l'émission d'un segment, le chemin le plus long de TCP (mesuré : 10 664 octets de 12 288 permis).
#[inline(never)]
fn creer_fille(filles: &mut VecDeque<Fille>, options: &OptionsTcp, numero_ecoute: u64, miroir: &socket::Options,
               s: &Segment, naissance: Naissance) -> Result<Creee, ()> {
    // La place de sa connexion d'abord (une demande sans place est jetée, comme chez Linux).
    let place = faillible::boite_vide().map_err(|_| ())?;
    let pour = preparer_fille(options, numero_ecoute, s, naissance)?;
    let tcb = tcb_de_fille(place, &pour);
    if let Naissance::SynAck { .. } = naissance {
        return Ok(Creee::SansEtat(tcb, pour.ip_fille));
    }
    inscrire_fille(filles, tcb, &pour, numero_ecoute, miroir, s).map(Creee::Fille)
}

/// Ce qu'il faut savoir pour faire la `Tcb` d'une fille, et l'inscrire : décidé une fois par
/// `preparer_fille`, passé aux deux temps suivants.
struct Pour<'a> {
    h: &'a Tcp,
    iss: u32,
    mss: u16,
    rcvbuf: usize,
    sndbuf: usize,
    echelle: u8,
    options: &'a OptionsTcp,
    moi: Arc<Socket>,
    /// L'`Ip` de ses segments : celle de l'écoute, et l'écho des options du SYN.
    ip_fille: Ip,
    locale: [u8; 4],
    distante: [u8; 4],
    sans_file: bool,
    naissance: Naissance,
}

/// Premier temps : ce que le segment et l'écoute disent de la fille à faire, ou pourquoi elle ne naîtra pas.
#[inline(never)]
fn preparer_fille<'a>(options: &'a OptionsTcp, numero_ecoute: u64, s: &'a Segment, naissance: Naissance) -> Result<Pour<'a>, ()> {
    let ip = Ip::de(options);
    let h = &s.entete;
    // L'écho des options du SYN (`tcp_v4_save_options` : impossible, aucune) : celles du SYN-ACK et de la
    // fille, qui leur laisse leur place dans son MSS (`tcp_v4_syn_recv_sock`) ; avec une route source, la
    // route va à sa première étape (`inet_csk_route_req`). Pour un cookie, celles de l'ACK : Linux espère
    // qu'il porte les mêmes (`cookie_v4_check`).
    let echo = fipv4::options_echo(s.ip.options(), &s.ip.compilees, s.source, &ipv4::unicast).unwrap_or(fipv4::OptionsSortantes::AUCUNE);
    let ip_fille = Ip { options: echo, ..ip };
    // La route du SYN-ACK d'abord (`tcp_conn_request` : `route_req`, `inet_csk_route_req`) : celle de ses
    // segments, par la liaison de l'écoute, de l'adresse visée, sa route source stricte comprise ; sans
    // elle, pas de demande, le SYN est jeté (OutNoRoutes ; et ListenDrops, un compteur que nous n'avons
    // pas). Ainsi une adresse d'ailleurs, livrée ici par lo, n'a pas de fille, sauf pour une écoute
    // IP_TRANSPARENT. L'ACK d'un cookie a la sienne (`cookie_v4_check` : `ip_route_output_key`), qui ne
    // compte rien quand elle manque.
    if route_de_segment(&ip_fille, s.destination, s.source, false).is_none() {
        if !matches!(naissance, Naissance::Cookie { .. }) {
            MIB.ip(CompteurIp::OutNoRoutes);
        }
        return Err(());
    }
    let vers = ip_fille.vers(s.source);
    let mss = mss_vers(vers, ip.oif, ip.portee);
    let moi = par_numero(numero_ecoute).ok_or(())?;
    let iss = match naissance {
        Naissance::Demande => s.isn.unwrap_or_else(|| numero_initial(s.destination, s.source, h.destination, h.source)),
        // Le cookie : sa demande, que seul quelqu'un qui reçoit notre SYN-ACK peut redire.
        Naissance::SynAck { indice } => cookies::numero(&cle_cookies(), &quadruplet(s), h.seq, indice, maintenant()),
        // Son ACK rend notre numéro plus un.
        Naissance::Cookie { .. } => h.ack.wrapping_sub(1),
    };
    // Une fille hérite des tampons de son écoute, et de SO_SNDBUF fixé (`sk_clone_lock` : `sk_sndbuf`,
    // `sk_rcvbuf`, `sk_userlocks`) : c'est ainsi qu'un serveur règle ses connexions, et la fenêtre que la
    // fille annonce (son échelle est choisie ici, au SYN).
    let rcvbuf = moi.rcvbuf.load(Ordering::Relaxed) as usize;
    let sndbuf = moi.sndbuf.load(Ordering::Relaxed) as usize;
    let echelle = itcp::echelle(rcvbuf, options.rcvbuf_fixe, reception_max(), options.window_clamp);
    Ok(Pour {
        h, iss, mss, rcvbuf, sndbuf, echelle, options, moi, ip_fille, locale: s.destination, distante: s.source,
        sans_file: sans_carte(vers, ip.oif, ip.portee), naissance,
    })
}

/// Troisième temps, pour une fille qui reste (pas le SYN-ACK d'un cookie) : sa place dans la table des ports
/// et dans la file de l'écoute, son numéro.
#[inline(never)]
fn inscrire_fille(filles: &mut VecDeque<Fille>, tcb: Box<Tcb<Paquet>>, p: &Pour, numero_ecoute: u64, miroir: &socket::Options,
                  s: &Segment) -> Result<u64, ()> {
    let h = &s.entete;
    // La place de ce que sa socket prendra de l'écoute à sa naissance (`Heritage`), et celle de la file :
    // avant tout changement de la table, comme un SYN sans place est jeté.
    let place_heritage = faillible::boite_vide().map_err(|_| ())?;
    filles.try_reserve(1).map_err(|_| ())?;
    let numero = socket::nouveau_numero();
    // Elle hérite de ce que l'écoute permet (`sk_clone_lock`) : un serveur SO_REUSEADDR doit pouvoir
    // redémarrer tant que vivent ses connexions, et jusqu'en TIME_WAIT (`tw_reuse`) ; et de sa liaison à
    // une interface.
    let ajoutee = TABLE.verrouiller().as_mut().is_some_and(|t| {
        let (reuseaddr, reuseport, uid, plage) =
            t.lien(numero_ecoute).map_or((false, false, 0, 0), |l| (l.reuseaddr, l.reuseport, l.uid, l.plage));
        let lien = Lien {
            sorte: Sorte::Connectee, adresse: s.destination, port: h.destination, distante: s.source, port_distant: h.source,
            reuseaddr, reuseport, uid, par_connect: false, plage, interface: p.options.interface,
        };
        t.ajouter_fille(numero, lien, Cible::Fille(p.moi.clone(), numero)).is_ok()
    });
    if !ajoutee {
        return Err(());
    }
    let f = Fille {
        numero, tcb, locale: s.destination, distante: s.source, identifiant: crate::aleatoire::u32() as u16, etablie: false,
        arrivee: (0, 0, 0), options: p.ip_fille.options, interface: p.ip_fille.oif, transparent: p.ip_fille.transparent, processeur: -1,
        horodatage: 0, filtre: None, marque: miroir.mark, heritage: heritage_avant(place_heritage),
    };
    // La place est prise plus haut, avant tout changement.
    filles.ajouter_derriere_dans_la_place(f);
    Ok(numero)
}

/// La `Tcb` d'une fille, avec ce que son écoute lui donne : à part, comme `tcb_de_syn` (plus d'un Kio
/// qui ne doit pas rester sur la pile de qui l'appelle).
#[inline(never)]
fn tcb_de_fille(place: Box<MaybeUninit<Tcb<Paquet>>>, p: &Pour) -> Box<Tcb<Paquet>> {
    let mut tcb = match p.naissance {
        Naissance::Cookie { mss, options } => tcb_de_cookie(place, p, mss, options),
        _ => tcb_de_syn(place, p.h, p.iss, p.mss, p.rcvbuf, p.sndbuf, p.echelle),
    };
    // Ce que l'écoute garde d'une connexion passée, s'il y en a eu une (`sk_clone_lock` copie sa
    // `tcp_sock`, et la naissance n'en remet qu'une part).
    tcb.naitre_de(&p.options.hors_connexion);
    tcb.poser_mss_utilisateur(p.options.maxseg);
    tcb.poser_options_ip(p.ip_fille.options.longueur);
    tcb.window_clamp = p.options.window_clamp;
    tcb.rcvbuf_fixe = p.options.rcvbuf_fixe;
    tcb.rcvbuf_max = RECEPTION_MAX.load(Ordering::Relaxed);
    tcb.rcvlowat = p.options.rcvlowat;
    // Pas de programme encore : `accept` la lui donnera.
    tcb.attachee = false;
    tcb.decalage_horodatages(decalage_horodatages(p.locale, p.distante, p.h.destination, p.h.source));
    tcb.reglages = p.options.reglages(false);
    tcb.sndbuf_fixe = p.options.sndbuf_fixe;
    tcb.txrehash = p.options.txrehash;
    tcb.sndbuf_max = ENVOI_MAX.load(Ordering::Relaxed);
    tcb.memoire = niveau_memoire();
    tcb.poser_controle(p.options.controle);
    tcb.poser_rythme(p.moi.rythme_max.load(Ordering::Relaxed), p.options.rythme_interne);
    tcb.sans_file = p.sans_file;
    // En dernier : ce qui dépend de tout ce que l'écoute vient de lui donner (la fenêtre annoncée,
    // l'échelle, le MSS).
    match p.naissance {
        Naissance::Demande => {}
        Naissance::SynAck { .. } => tcb.poser_cookie_syn(),
        Naissance::Cookie { .. } => tcb.syn_ack_parti(),
    }
    tcb
}

/// Le quadruplet d'un segment que nous recevons, vu de notre côté (inet::cookies).
fn quadruplet(s: &Segment) -> Quadruplet {
    Quadruplet { distante: s.source, locale: s.destination, port_distant: s.entete.source, port_local: s.entete.destination }
}

/// Les deux clés des SYN cookies (`syncookie_secret` : deux clés de SipHash, l'une pour le quadruplet et
/// le numéro du client, l'autre pour le temps), tirées au premier usage, comme `cle_secrete`.
fn cle_cookies() -> [crypto::siphash::Cle; 2] {
    static CLES: Verrou<Option<[crypto::siphash::Cle; 2]>> = Verrou::new(None);
    if let Some(c) = *CLES.verrouiller() {
        return c;
    }
    let c = [[crate::aleatoire::u64(), crate::aleatoire::u64()], [crate::aleatoire::u64(), crate::aleatoire::u64()]];
    *CLES.verrouiller().get_or_insert(c)
}

/// Un cookie vient de partir d'une écoute (`tcp_synq_overflow`) : l'heure de son groupe SO_REUSEPORT s'il
/// en a un (que ses membres se partagent), la sienne (`propre`) sinon.
fn noter_debordement(numero_ecoute: u64, propre: &mut Debordement, maintenant: u64) {
    let dans_le_groupe = TABLE.verrouiller().as_mut().is_some_and(|t| t.noter_debordement(numero_ecoute, maintenant));
    if !dans_le_groupe {
        cookies::noter_debordement(propre, maintenant);
    }
}

/// La connexion du segment `s`, que la table a donné à une écoute, est-elle née depuis ? Il a pu
/// attendre dans la file `backlog` de l'écoute (un appel la tenait : `accept`), ou derrière un autre
/// processeur, pendant que le SYN ou l'ACK qu'il suit faisait naître sa fille. Rend son numéro.
///
/// Linux n'a pas cette attente : une écoute n'a pas de file `backlog` (`tcp_v4_rcv` la sert sans
/// `lock_sock`), et deux segments servis ensemble par deux processeurs se départagent à
/// l'insertion (`inet_ehash_insert`, notre `ajouter_fille`) : le perdant est jeté. Sans ce
/// regard, un SYN dupliqué en route faisait une seconde fille du même client ; et l'ACK et le
/// premier segment de données d'un client à cookie, qui portent tous deux le cookie, faisaient
/// chacun la leur : deux connexions pour un `connect`, l'une sans ses premiers octets, l'autre qui
/// n'en reçoit plus, et un client acquitté qui attend sa réponse. Écarté : l'insertion qui
/// refuse, seule : juste, mais le segment jeté ne reviendrait qu'à la retransmission, alors qu'il
/// est là, et que sa fille sait quoi en faire (un SYN répété : son SYN-ACK de nouveau). À part :
/// `traiter_ecoute` est sur le chemin le plus profond du réseau.
#[inline(never)]
fn nee_depuis(s: &Segment) -> Option<u64> {
    TABLE.verrouiller().as_ref().and_then(|t| t.connexion(s.source, s.entete.source, s.destination, s.entete.destination, s.interface))
}

/// Un ACK pour une écoute qui n'a pas sa fille : rend-il un cookie valide (`tcp_v4_cookie_check`,
/// `cookie_v4_check`) ? Rend le MSS de la table que le cookie portait, et les options du SYN que
/// son TSecr redisait (notre décalage retiré : seulement d'un TSecr non nul, comme Linux ; sans
/// horodatage, elles sont perdues, `Tcb::depuis_cookie`). Rien : `tcp_syncookies` à 0, un ACK sans
/// cookie envoyé depuis deux minutes (`tcp_synq_no_recent_overflow` : le seul débordement est
/// celui de l'écoute, ou de son groupe), un faux cookie, un vieux : l'appelant répond RST. Pas
/// d'aléa non plus : un ACK vide d'un client qui ne sait rien de nous ne passe qu'une fois sur 2^22.
#[inline(never)]
fn cookie_rendu(numero_ecoute: u64, propre: Debordement, h: &Tcp, locale: [u8; 4], distante: [u8; 4], maintenant: u64)
                -> Option<(u16, OptionsCachees)> {
    if SYNCOOKIES == 0 {
        return None;
    }
    let note = TABLE.verrouiller().as_ref().and_then(|t| t.debordement(numero_ecoute)).unwrap_or(propre);
    if !cookies::debordement_recent(note, maintenant) {
        return None;
    }
    let q = Quadruplet { distante, locale, port_distant: h.source, port_local: h.destination };
    let mss = cookies::verifier(&cle_cookies(), &q, h.ack.wrapping_sub(1), h.seq.wrapping_sub(1), maintenant)?;
    let options = cookies::options_de_l_ack(h.options.horodatage, decalage_horodatages(locale, distante, h.destination, h.source));
    Some((mss, options))
}

/// Écrit dans sa place du tas le bloc d'une fille, à part : `Tcb::depuis_syn` le rend par
/// valeur, plus d'un Kio qui resterait sur la pile de qui l'appelle, tant qu'il dure, et
/// qu'elle copierait (`Tcb::fille_vide` : le bloc s'écrit ici, puis `naitre_du_syn` y remplit ce
/// que dit le SYN, sans le recopier).
#[inline(never)]
fn tcb_de_syn(place: Box<MaybeUninit<Tcb<Paquet>>>, h: &Tcp, iss: u32, mss: u16, rcvbuf: usize, sndbuf: usize, echelle: u8) -> Box<Tcb<Paquet>> {
    let mut t = Box::write(place, Tcb::fille_vide(&MIB, h, iss, mss, rcvbuf, sndbuf));
    t.naitre_du_syn(h, echelle);
    // Le hachage de son flux, celui de sa demande (`tcp_conn_request` : `net_tx_rndhash`).
    t.poser_hachage(crate::aleatoire::u32());
    t
}

/// De même pour la fille que fait naître l'ACK d'un cookie (`Tcb::depuis_cookie`) : `mss` et `options`,
/// ce que le cookie portait du SYN ; le reste, de `p`. Son hachage est neuf, comme celui de la
/// demande que `cookie_v4_check` refait (`tcp_create_openreq_child` : `sk_set_txhash`).
#[inline(never)]
fn tcb_de_cookie(place: Box<MaybeUninit<Tcb<Paquet>>>, p: &Pour, mss: u16, options: OptionsCachees) -> Box<Tcb<Paquet>> {
    let syn = Tcb::<Paquet>::syn_de_cookie(p.h, mss, options);
    let mut t = Box::write(place, Tcb::fille_vide(&MIB, &syn, p.h.ack.wrapping_sub(1), p.mss, p.rcvbuf, p.sndbuf));
    t.naitre_du_syn(&syn, p.echelle);
    t.poser_hachage(crate::aleatoire::u32());
    t
}

/// De même pour `connect`, qui dort ensuite sur sa pile, jusqu'à la fin de la poignée de main.
#[inline(never)]
fn tcb_de_connect(place: Box<MaybeUninit<Tcb<Paquet>>>, port: u16, port_distant: u16, iss: u32, mss: u16, rcvbuf: usize, sndbuf: usize, echelle: u8) -> Box<Tcb<Paquet>> {
    let mut t = Box::write(place, Tcb::connecter(&MIB, port, port_distant, iss, mss, rcvbuf, sndbuf, echelle));
    // Le hachage de son flux (`tcp_v4_connect` : `sk_set_txhash`).
    t.poser_hachage(crate::aleatoire::u32());
    t
}

/// Le numéro de séquence initial d'une connexion (`secure_tcp_seq`, RFC
/// 6528) : SipHash du quadruplet sous une clé secrète, plus l'horloge du
/// calendrier en unités de 64 ns (`seq_scale` : elle fait le tour des 32
/// bits en 274 s, et deux connexions successives du même quadruplet ne se
/// recouvrent pas). Le calendrier plutôt que le temps depuis le démarrage :
/// c'est celle de Linux, et elle ne repart pas de zéro avec la machine.
pub fn numero_initial(locale: [u8; 4], distante: [u8; 4], port: u16, port_distant: u16) -> u32 {
    (hachage_du_quadruplet(locale, distante, port, port_distant) as u32).wrapping_add((crate::temps::ns_calendrier() >> 6) as u32)
}

/// Le décalage des horodatages d'une connexion : les 32 bits hauts du même
/// SipHash que son numéro initial (`secure_tcp_seq_and_ts_off`), les ports
/// compris. Notre heure de démarrage reste cachée, et une connexion ne dit
/// rien des autres. Écarté : un décalage par couple d'adresses, sous une clé
/// à part (`ts_secret`) : la règle de Linux tant que PAWS supposait une seule
/// horloge par machine distante (`tcp_tw_recycle`, retiré en 2017), dont la
/// série stable de 6.18 (notre référence, 6.18.33) est revenue : le décalage
/// commun à toutes les connexions de deux machines laissait un tiers trouver,
/// par les SYN cookies, le port source d'une connexion qu'il ne voit pas.
fn decalage_horodatages(locale: [u8; 4], distante: [u8; 4], port: u16, port_distant: u16) -> u32 {
    (hachage_du_quadruplet(locale, distante, port, port_distant) >> 32) as u32
}

/// SipHash du quadruplet sous la clé secrète : un seul calcul donne le
/// numéro initial (ses 32 bits bas) et le décalage des horodatages (ses 32
/// bits hauts), comme l'union `tcp_seq_and_ts_off` de Linux.
fn hachage_du_quadruplet(locale: [u8; 4], distante: [u8; 4], port: u16, port_distant: u16) -> u64 {
    crypto::siphash::siphash_3u32(u32::from_ne_bytes(locale), u32::from_ne_bytes(distante),
                                  (port as u32) << 16 | port_distant as u32, &cle_secrete())
}

/// La clé secrète des numéros de séquence et des ports (`net_secret`),
/// tirée au premier usage.
fn cle_secrete() -> crypto::siphash::Cle {
    static CLE: Verrou<Option<crypto::siphash::Cle>> = Verrou::new(None);
    if let Some(c) = *CLE.verrouiller() {
        return c;
    }
    let c = [crate::aleatoire::u64(), crate::aleatoire::u64()];
    *CLE.verrouiller().get_or_insert(c)
}

/// Vers cette adresse, un paquet n'attend-il dans aucune carte (`lo`) ?
/// (Par l'interface `oif`, la liaison de la socket, et de la portée de ses
/// routes, comme ses segments.)
fn sans_carte(distante: [u8; 4], oif: u32, portee: Portee) -> bool {
    ipv4::router(distante, oif, portee).is_ok_and(|(c, _)| ipv4::par_lo(&c))
}

/// Le MSS qu'on annonce pour parler à `distante` par l'interface `oif` (0 :
/// toute), aux routes de portée `portee` : la MTU du chemin moins 40 (les
/// en-têtes d'IPv4 et de TCP).
fn mss_vers(distante: [u8; 4], oif: u32, portee: Portee) -> u16 {
    // (`ipv4_default_advmss` : d'après la MTU du chemin, ce qu'on en a appris compris, et au
    // moins `ip_rt_min_advmss`.)
    match ipv4::router(distante, oif, portee) {
        Ok((c, d)) => (ipv4::mtu_vers(&c, d).saturating_sub(40)).clamp(256, 65_495) as u16,
        Err(_) => itcp::MSS_DEFAUT,
    }
}

/// Le processeur que dit la cible (SO_INCOMING_CPU) : une écoute qui dit celui
/// qui cherche l'emporte à note égale, et choisit dans son groupe SO_REUSEPORT
/// (ports_tcp, inet::groupes) ; une fille n'en dit aucun.
fn processeur_de(c: &Cible) -> i32 {
    match c {
        Cible::Socket(s) => s.processeur.load(Ordering::Relaxed),
        Cible::Fille(..) => -1,
    }
}

/// À qui va le segment `s`, d'après la table (ports_tcp) : le programme d'un groupe
/// SO_REUSEPORT le voit sans son en-tête (filtre.rs, `index_ip`) ; le hachage du flux
/// ne se calcule que s'il sert. Jamais dans le cadre de `livrer` : il le grossirait de
/// ce que la recherche demande, sous toute la suite (les piles du noyau).
#[inline(never)]
fn destinataire(s: &Segment) -> Option<Destinataire<Cible>> {
    let h = s.entete;
    let hachage = || hachage_du_flux(s.destination, h.destination, s.source, h.source);
    let programme = |f: &Arc<Filtre>| filtre::index_ip(f, s.charge.tete(), s.longueur_entete as usize, true, s.carte);
    let c = Choix { ici: s.processeur, processeur: &processeur_de, hachage: &hachage, programme: Some(&programme) };
    TABLE.verrouiller().as_ref().and_then(|t| t.trouver(s.source, h.source, s.destination, h.destination, s.interface, &c))
}

/// Livre un segment à sa cible, d'après la table : à une socket
/// (`vers_la_socket`), ou à une fille, par son écoute (`traiter_ecoute`).
fn livrer(s: Segment) {
    let h = s.entete;
    let cible = destinataire(&s);
    match cible {
        Some(Destinataire::Connexion(Cible::Socket(sock))) => vers_la_socket(&sock, Segment { fille: None, ..s }, true),
        Some(Destinataire::Ecoute(Cible::Socket(sock))) => vers_la_socket(&sock, Segment { fille: None, ..s }, false),
        Some(Destinataire::Connexion(Cible::Fille(ecoute, n))) | Some(Destinataire::Ecoute(Cible::Fille(ecoute, n))) => {
            vers_socket(&ecoute, Arrivee::Segment(Segment { fille: Some(n), ..s }));
        }
        // Sans socket, ou en TIME_WAIT, la somme fausse achevée : une erreur, sans
        // RST (`no_tcp_socket`, `do_time_wait` : `csum_error`).
        Some(Destinataire::TempsAttente(_)) | None if s.somme_fausse => erreur_de_somme(),
        Some(Destinataire::TempsAttente(n)) => temps_attente(n, s),
        // Sans socket, un RST seulement pour une de nos adresses
        // (`tcp_v4_send_reset` : la route du segment reçu doit être
        // RTN_LOCAL) : pas pour une diffusion ou un groupe, ni pour une
        // adresse d'ailleurs que lo nous a livrée (le SYN d'une socket liée à
        // lo vers 192.0.2.1), sans rien compter.
        None if ipv4::est_a_nous(s.destination) => {
            repondre_rst(&h, s.charge.longueur(), s.destination, s.source, &s.ip, 0, false, 0);
        }
        None => {}
    }
}

/// Le segment `s` pour la socket `sock` (une `connexion`, ou une écoute), dans
/// l'ordre de `tcp_v4_rcv` : IP_MINTTL (qui jette plus tard, `Partie::traiter`) ;
/// son filtre (`tcp_filter`), qui jette (une perte pour elle) ou coupe ; puis une
/// connexion note le processeur qui l'a reçu (`sk_incoming_cpu_update` : pas pour
/// ce que ces deux-là jettent, ni pour une écoute) ; puis sa somme, achevée
/// (`somme_fausse_vers`), ou la socket (`vers_socket`). Dans le cadre de qui
/// l'appelle : sur le chemin le plus profond du réseau, un cadre de plus garderait
/// une copie du segment sous toute la suite.
#[inline(always)]
fn vers_la_socket(sock: &Arc<Socket>, mut s: Segment, connexion: bool) {
    let ttl_bas = sock.flux.as_ref().is_some_and(|f| f.court(|p| ttl_bas(p, s.ip.ttl)));
    if !ttl_bas {
        if let Some(f) = filtre::de(sock)
            && !filtrer(&f, &mut s)
        {
            sock.pertes.fetch_add(s.segments(), Ordering::Relaxed);
            return;
        }
        if connexion {
            sock.processeur.store(s.processeur, Ordering::Relaxed);
        }
    }
    if s.somme_fausse {
        somme_fausse_vers(sock, s);
    } else {
        vers_socket(sock, Arrivee::Segment(s));
    }
}

/// Le filtre `f` sur le segment `s` (`tcp_filter`, `sk_filter_trim_cap`, filtre.rs) :
/// au moins son en-tête, la charge après lui. Faux : jeté ; sinon sa charge,
/// peut-être coupée (le reste reviendra par une retransmission). Sa somme a été
/// vérifiée sur le segment entier (`recevoir`) : chez Linux, un segment d'une carte
/// qui ne vérifie pas les sommes, de plus de 76 octets, la vérifie après le filtre,
/// sur le segment coupé, et la trouve fausse (`skb->csum` garde le pseudo-en-tête
/// de sa longueur d'avant) ; virtio-net la vérifie pour Linux
/// (VIRTIO_NET_HDR_F_DATA_VALID), et lo ne la vérifie jamais : ce cas n'arrive pas
/// à un Linux sous QEMU, et nous n'en faisons pas une règle. À part : le programme
/// tourne au plus profond du réseau (lo reçoit sur la pile de qui émet), et son
/// cadre ne doit pas rester sous la suite du chemin.
#[inline(never)]
fn filtrer(f: &Filtre, s: &mut Segment) -> bool {
    let h = s.longueur_entete as usize;
    match filtre::passer_ip(f, s.charge.tete(), h, h, s.carte, h as u32) {
        Verdict::Jeter => false,
        Verdict::Garder(n) => {
            s.charge.tete_mut().couper(n - h);
            true
        }
    }
}

/// IP_MINTTL jette-t-il un segment de TTL `ttl` pour la socket que décrit `p` ?
/// Une connexion, ou une écoute (voir `Partie::ttl_trop_petit`).
fn ttl_bas(p: &Premier, ttl: u8) -> bool {
    let connexion = !p.ecoute && p.etat.is_some_and(|e| e != Etat::Fermee);
    (connexion || p.ecoute) && ttl < p.minttl
}

/// Donne le segment à la socket : traité tout de suite, ou mis dans sa
/// file `backlog` si un appel la possède (bornée comme `tcp_add_backlog` :
/// ce que la file et la file de lecture gardent, sans le segment qui arrive
/// (`sk_rcvqueues_full`), ne dépasse pas deux fois SO_RCVBUF plus la moitié
/// de SO_SNDBUF plus 64 Kio ; une file de lecture pleine laisse donc à la
/// file `backlog` à peu près SO_RCVBUF, la moitié de SO_SNDBUF et 64 Kio ;
/// au-delà, une perte, `sk_drops`).
fn vers_socket(sock: &Arc<Socket>, a: Arrivee) {
    let Some(flux) = sock.flux.as_ref() else { return };
    let limite = flux.court(|c| 2 * c.rcvbuf + c.sndbuf / 2 + 65_536);
    let ailleurs = sock.compte_tcp.as_ref().map_or(0, |c| c.memoire());
    let t = taille(&a);
    let segments = match &a {
        Arrivee::Segment(s) => s.segments(),
        _ => 1,
    };
    if !flux.du_reseau(a, t, limite, ailleurs) {
        sock.pertes.fetch_add(segments, Ordering::Relaxed);
    }
}

/// Une somme fausse achevée (`csum_error`, `csum_err`) : InCsumErrors, et InErrs.
fn erreur_de_somme() {
    MIB.tcp(Compteur::InCsumErrors);
    MIB.tcp(Compteur::InErrs);
}

/// `n` pertes de plus pour la socket `numero` (`sk_drops`), si elle est encore là.
fn perte(numero: u64, n: u32) {
    if let Some(s) = par_numero(numero) {
        s.pertes.fetch_add(n, Ordering::Relaxed);
    }
}

/// Un segment à la somme fausse, de plus de 76 octets, pour la socket `sock`
/// (une connexion, une écoute ; pas une fille) : traité par elle si personne ne la
/// possède (`Partie::somme_fausse`) ; sinon jeté ici, comme `tcp_add_backlog`, qui
/// achève la somme avant de garder quoi que ce soit : une perte et une erreur, pour
/// une connexion dans tout état ; pour une écoute (que Linux sert sans la file
/// `backlog`), l'erreur seule. IP_MINTTL passe avant (`tcp_v4_rcv`) : sous lui,
/// une perte, et pas d'erreur de somme. Une socket sans connexion : l'erreur seule.
fn somme_fausse_vers(sock: &Arc<Socket>, s: Segment) {
    let Some(flux) = sock.flux.as_ref() else { return };
    let (ttl, segments) = (s.ip.ttl, s.segments());
    let verdict = flux.du_reseau_ou(Arrivee::Segment(s), |p: &Premier| {
        let connexion = !p.ecoute && p.etat.is_some_and(|e| e != Etat::Fermee);
        let ttl_bas = ttl_bas(p, ttl);
        (connexion || ttl_bas, !ttl_bas)
    });
    if let Some((perdu, erreur)) = verdict {
        if erreur {
            erreur_de_somme();
        }
        if perdu {
            sock.pertes.fetch_add(segments, Ordering::Relaxed);
        }
    }
}

/// Une erreur ICMP pour un segment TCP que nous avons envoyé (`tcp_v4_err`) :
/// la connexion trouvée par l'en-tête recopié dans le message (ses ports,
/// son numéro de séquence), puis la règle d'`icmp_err_convert`. Une entrée
/// de TIME_WAIT, une écoute : rien.
pub fn erreur(e: &super::icmp::ErreurRecue) {
    let i = &e.interne;
    let Some((port_source, port_destination)) = formats::reseau::icmp::ports(e.origine, i) else { return };
    let tcp = e.origine.get(i.longueur_entete..).unwrap_or(&[]);
    let Some(seq) = tcp.get(4..8).map(|o| u32::from_be_bytes([o[0], o[1], o[2], o[3]])) else { return };
    // (Ses 20 premiers octets au moins sont là : `icmp::ports` les a lus.)
    let ttl = e.origine.get(8).copied().unwrap_or(0);
    // (Cherchée par l'interface de la route du message, `inet_iif` de `tcp_v4_err`.)
    // (Sans le paquet : une écoute, et donc un groupe, n'y sert pas.)
    let hachage = || hachage_du_flux(i.source, port_source, i.destination, port_destination);
    // UNIPROCESSEUR : le processeur qui cherche, le seul qui tourne : le 0.
    let c = Choix { ici: 0, processeur: &processeur_de, hachage: &hachage, programme: None };
    let cible = TABLE.verrouiller().as_ref().and_then(|t| t.trouver(i.destination, port_destination, i.source, port_source, e.iif, &c));
    let (sock, fille) = match cible {
        Some(Destinataire::Connexion(Cible::Socket(s))) => (s, None),
        Some(Destinataire::Connexion(Cible::Fille(ecoute, n))) => (ecoute, Some(n)),
        // Une entrée de TIME_WAIT l'ignore. Sans connexion (une écoute ne compte pas :
        // `__inet_lookup_established` ne les cherche pas), une erreur pour rien.
        Some(Destinataire::TempsAttente(_)) => return,
        Some(Destinataire::Ecoute(_)) | None => {
            MIB.icmp(CompteurIcmp::InErrors);
            return;
        }
    };
    use formats::reseau::icmp;
    // « Fragmentation nécessaire » : la MTU du chemin, qui réduit le MSS
    // (`tcp_v4_mtu_reduced`), jamais une erreur, même avec IP_RECVERR (mesuré).
    if e.genre == icmp::INJOIGNABLE && e.code == icmp::FRAGMENTATION {
        let _contexte = contexte::entrer();
        vers_socket(&sock, Arrivee::Mtu { info: e.info, seq, fille, ttl });
        return;
    }
    let Some((errno, _)) = super::udp::convertir(e.genre, e.code, true) else { return };
    let injoignable = e.genre == icmp::INJOIGNABLE && (e.code == icmp::RESEAU || e.code == icmp::HOTE);
    // Ce qui retire une fille (l'`abort` de `tcp_req_err`).
    let abandon = injoignable || e.genre == icmp::TEMPS_DEPASSE || e.genre == icmp::PARAMETRE;
    let recverr = sock.recverr.load(Ordering::Relaxed);
    let _contexte = contexte::entrer();
    vers_socket(&sock, Arrivee::Erreur { errno, injoignable, seq, fille, recverr, abandon, ttl });
}

/// Le segment `s` a-t-il une écoute ? `livrer` la choisira (dans son groupe
/// SO_REUSEPORT, par son programme : une seule fois). Jamais dans le cadre de
/// `livrer`, où `temps_attente` entre (voir `destinataire`).
#[inline(never)]
fn a_une_ecoute(s: &Segment) -> bool {
    let h = s.entete;
    let hachage = || hachage_du_flux(s.destination, h.destination, s.source, h.source);
    let c = Choix { ici: s.processeur, processeur: &processeur_de, hachage: &hachage, programme: None };
    TABLE.verrouiller().as_ref().and_then(|t| t.ecoute(s.destination, h.destination, s.interface, &c)).is_some()
}

/// Un segment pour une entrée de TIME_WAIT : ses règles disent quoi faire
/// (inet::tcp::attente). Un SYN qui reprend le quadruplet va à l'écoute,
/// s'il y en a une ; sinon, l'entrée lui répond par un ACK.
fn temps_attente(n: u64, s: Segment) {
    let maintenant = crate::temps::ns_monotone();
    let h = s.entete;
    let (issue, e) = {
        let mut tw = TW.verrouiller();
        let Some(e) = tw.iter_mut().find(|e| e.numero == n) else { return };
        let issue = e.regles.recevoir(&h, s.charge.longueur() as u32, maintenant);
        if issue.prolonger {
            e.echeance = maintenant + TEMPS_ATTENTE;
        }
        (issue, *e)
    };
    if let Some(isn) = issue.reprendre {
        if a_une_ecoute(&s) {
            effacer_temps_attente(n);
            livrer(Segment { isn: Some(isn), ..s });
        } else {
            envoyer_ack_tw(&e, &s.ip, false);
        }
        return;
    }
    if issue.prolonger {
        super::tache::armer(n, Some(e.echeance));
    }
    if issue.effacer {
        effacer_temps_attente(n);
    }
    if issue.rst {
        repondre_rst(&h, s.charge.longueur(), s.destination, s.source, &s.ip, e.interface, e.transparent, e.hachage);
    }
    if issue.ack {
        envoyer_ack_tw(&e, &s.ip, issue.hors_fenetre);
    }
}

/// L'ACK d'une entrée de TIME_WAIT (`tcp_v4_timewait_ack`), en réponse au
/// segment reçu `recu` : avec l'écho de ses options ; impossible, rien ne
/// part, mais il compte (comme un RST). Son TOS est celui de la socket,
/// gardé par l'entrée (`tw_tos`), sans les bits ECN s'il répond à un
/// segment `hors_fenetre` (`TCP_TW_ACK_OOW`) ; par sa liaison.
fn envoyer_ack_tw(e: &TempsAttente, recu: &ipv4::EnteteRecu, hors_fenetre: bool) {
    let r = e.regles.entete_ack(crate::temps::ns_monotone());
    let tos = if hors_fenetre { e.tos & !ipv4::ECN } else { e.tos };
    let Some(ip) = Ip::reponse(recu, e.distante, tos, e.interface, e.transparent) else {
        return Compte::Reponse { rst: false }.compter(&MIB, false, false);
    };
    let mut id = crate::aleatoire::u32() as u16;
    let route = route_de_segment(&ip, e.locale, e.distante, true);
    envoyer_segment(&r, Compte::Reponse { rst: false }, e.locale, e.distante, &mut id, ip, route, 0, Gso::default(), None, None, e.hachage, |_| {});
}

fn effacer_temps_attente(n: u64) {
    TW.verrouiller().retain(|e| e.numero != n);
    if let Some(t) = TABLE.verrouiller().as_mut() {
        t.retirer(n);
    }
    super::tache::armer(n, None);
}

/// Une échéance du réseau pour l'objet `n` : une entrée de TIME_WAIT
/// échue (effacée), ou le minuteur d'une socket.
pub fn echeance(n: u64) -> bool {
    if TW.verrouiller().iter().any(|e| e.numero == n) {
        effacer_temps_attente(n);
        return true;
    }
    if let Some(s) = par_numero(n)
        && let Some(f) = s.flux.as_ref()
    {
        f.minuteur_du_reseau();
        return true;
    }
    false
}

/// La socket de numéro `n`, d'après la table des ports.
fn par_numero(n: u64) -> Option<Arc<Socket>> {
    match TABLE.verrouiller().as_ref()?.objet(n)? {
        Cible::Socket(s) => Some(s),
        Cible::Fille(..) => None,
    }
}

/// Un segment TCP reçu par `interface` (`p` : le segment, en-tête
/// compris ; `recu` : ce que la réception a gardé de son en-tête IPv4), par
/// la route de `iif` (`inet_iif` : par lo, celle de notre adresse visée),
/// de `source` pour `destination`, dans la tâche du réseau ou un
/// vidage de `lo` (`tcp_v4_rcv`) : l'en-tête et la somme (pas pour `lo`),
/// puis la socket. Un segment faux est jeté sans rien dire ; il compte
/// dans InSegs comme les autres (« même mauvais », `tcp_v4_rcv`), et dans
/// InErrs s'il a un en-tête faux (`bad_packet`) ou une somme fausse (avec
/// InCsumErrors) ; pas s'il est trop court pour son en-tête (`discard_it`).
/// La somme d'un segment de plus de 76 octets (CHECKSUM_BREAK) n'est vue
/// qu'une fois sa socket trouvée, comme chez Linux (`Segment::somme_fausse`).
/// `diffusion` : sa destination est une diffusion ou un groupe.
pub fn recevoir(ip: &fipv4::Ipv4, recu: &ipv4::EnteteRecu, i: &super::interface::Interface, iif: u32, diffusion: bool, mut p: Paquet) {
    MIB.tcp(Compteur::InSegs);
    let (source, destination, par_lo) = (ip.source, ip.destination, i.boucle());
    let tout_de_suite = !par_lo && p.longueur() <= 76;
    let (h, charge) = match ftcp::lire(p.donnees(), source, destination, tout_de_suite) {
        Ok(x) => x,
        Err(e) => {
            if e == Erreur::Somme {
                MIB.tcp(Compteur::InCsumErrors);
            }
            if e != Erreur::Tronque {
                MIB.tcp(Compteur::InErrs);
            }
            return;
        }
    };
    let somme_fausse = !par_lo && !tout_de_suite && !ftcp::somme_juste(p.donnees(), source, destination);
    let entete = p.longueur() - charge.len();
    let _ = p.retirer_entete(entete);
    let _contexte = contexte::entrer();
    livrer(Segment {
        entete: h, charge: Recu::from(p), source, destination, ip: *recu, interface: iif, diffusion, fille: None, isn: None, somme_fausse,
        // UNIPROCESSEUR : le processeur qui le reçoit, le seul qui tourne : le 0.
        processeur: 0, carte: filtre::carte(i), longueur_entete: entete as u8,
    });
}

// --- Les appels ---

/// Une socket TCP neuve (`tcp_v4_init_sock`) : SO_RCVBUF et SO_SNDBUF de
/// TCP, son flux, et ce qu'il partage avec la file d'erreurs de la socket.
pub fn nouvelle(numero: u64) -> Option<(Possession<Partie>, Arc<CompteReception>)> {
    let retenue = Arc::new(Retenue::new(numero)).ok()?;
    let compte = Arc::new(CompteReception::new()).ok()?;
    SOCKETS.fetch_add(1, Ordering::Relaxed);
    let partie = Partie {
        numero, mode: Mode::Neuve, adresses: Adresses::default(), identifiant: 0, orpheline: false, hors_table: false,
        options: OptionsTcp::DEFAUT, etat_socket: EtatSocket::NonConnectee, deconnexions: 0, echeance_armee: None, memoire_comptee: 0, erreur_seule: 0, retenue,
        compte: compte.clone(), route_oubliee: false, horodatage: 0, horodatee: None, avis: VecDeque::new(),
    };
    let premier = partie.premier(0, SNDBUF_DEFAUT as usize, RCVBUF_DEFAUT as usize);
    Some((Possession::new(partie, premier), compte))
}

fn flux(s: &Socket) -> &Possession<Partie> {
    s.flux.as_ref().expect("une socket TCP a son flux")
}

/// Lit une adresse d'IPv4 pour `bind` et `connect` : au moins 16 octets
/// (EINVAL), la famille AF_INET (bind : EAFNOSUPPORT ; AF_UNSPEC permis
/// avec 0.0.0.0, comme `__inet_bind`).
fn adresse(o: &[u8]) -> Result<socket::AdresseInet, i64> {
    socket::lire_adresse(o).ok_or(-EINVAL)
}

/// bind (`__inet_bind`, `inet_csk_get_port`) : l'adresse comme UDP
/// (`datagramme::adresse_de_bind` : à nous, une diffusion ou une
/// multidiffusion, que `connect` remplacera par celle de sa route, ou toute
/// adresse avec IP_FREEBIND ou IP_TRANSPARENT) ; avec
/// IP_BIND_ADDRESS_NO_PORT, le port 0 n'en prend pas : il viendra à
/// `listen` ou à `connect`, et un second `bind` reste permis. L'adresse est
/// vérifiée avant de prendre la socket, comme Linux (elle prend la table
/// des routes) ; la liaison à une interface et SO_REUSEADDR sont lus et
/// inscrits dans la table sous le `Mutex` des appels, qui les change
/// (`lier_a_une_interface`, `reutilisation_changee`) : un SO_BINDTODEVICE
/// qui passe pendant le `bind` est vu par la table, avant ou après lui
/// (`__inet_bind` tient la socket, `lock_sock`, et `inet_csk_get_port` lit
/// `sk_bound_dev_if` et `sk_reuse` sous elle). L'ordre est celui de
/// `lier_a_une_interface` : la possession, le `Mutex`, la table.
///
/// Il ne demande qu'une socket à TCP_CLOSE et sans port (`inet_num` à 0) : une neuve, ou une
/// dont la connexion est finie, refusée, coupée ou passée à TIME_WAIT, qu'un `connect` l'ait
/// vu ou non. Elle change d'adresse et n'a plus de pair, mais garde tout le reste : l'erreur en
/// attente, les octets à lire, ce que `connect` et `listen` en savent (`sock->state`). Écarté :
/// la remettre à neuf d'abord, ce que seul `tcp_disconnect` fait : l'erreur et les octets se
/// perdraient (mesuré : ils restent).
pub fn lier(s: &Arc<Socket>, o: &[u8]) -> Result<(), i64> {
    let a = adresse(o)?;
    if a.famille != socket::AF_INET && !(a.famille == socket::AF_UNSPEC && a.adresse == [0; 4]) {
        return Err(-EAFNOSUPPORT);
    }
    let libre = {
        let op = &s.appels.verrouiller().options;
        op.freebind || op.transparent
    };
    if !super::datagramme::adresse_de_bind(a.adresse, libre, false) {
        return Err(-EADDRNOTAVAIL);
    }
    if a.port != 0 && a.port < ports_tcp::PRIVILEGIE && !super::socket::appelant_privilegie() {
        return Err(-EACCES);
    }
    let mut g = flux(s).posseder();
    let p = g.donnee();
    if p.adresses.lie || !(matches!(p.mode, Mode::Neuve) || t_ferme(p)) {
        return Err(-EINVAL);
    }
    let appels = s.appels.verrouiller();
    let op = &appels.options;
    // Plus de pair, de route (`sk_dst_reset`), ni de port montré ; l'adresse vaut aussi pour une
    // connexion finie, qui se nomme par sa source. Une adresse une fois choisie le reste
    // (SOCK_BINDADDR_LOCK ne s'efface pas).
    let adresse_choisie = p.adresses.adresse_choisie || a.adresse != [0; 4];
    let adresses = Adresses { adresse: a.adresse, source: a.adresse, adresse_choisie, ..Adresses::default() };
    if a.port == 0 && op.bind_no_port {
        p.adresses = adresses;
        p.route_oubliee = true;
        return Ok(());
    }
    let lien = Lien {
        sorte: Sorte::Liee, adresse: a.adresse, port: a.port, distante: [0; 4], port_distant: 0, reuseaddr: op.reuseaddr,
        reuseport: op.reuseport, uid: s.uid, par_connect: false, plage: op.local_port_range, interface: op.interface,
    };
    let port = match TABLE.verrouiller().as_mut() {
        Some(t) => t.lier(p.numero, lien, Cible::Socket(s.clone()), crate::aleatoire::u32()),
        None => return Err(-ENOBUFS),
    };
    // Linux pose l'adresse, puis demande le port : un port refusé l'efface (mesuré).
    if port.is_err() {
        (p.adresses.adresse, p.adresses.source) = ([0; 4], [0; 4]);
    }
    let port = port.map_err(|e| match e {
        ports_tcp::Refus::Pris => -EADDRINUSE,
        ports_tcp::Refus::Plein => -ENOBUFS,
        ports_tcp::Refus::Memoire => -ENOMEM,
    })?;
    p.adresses = Adresses { lie: true, port, port_choisi: a.port != 0, ..adresses };
    p.route_oubliee = true;
    p.hors_table = false;
    Ok(())
}

/// listen (`inet_listen`) : une socket neuve (liée, ou un port éphémère),
/// ou qui écoute déjà (le backlog change) ; une socket connectée, ou dont un `connect`
/// n'a pas encore vu la fin (SS_CONNECTING, même refusée) : EINVAL.
pub fn ecouter(s: &Arc<Socket>, backlog: i32) -> Result<(), i64> {
    // Comparé sans signe : un négatif, le plus grand permis (`__sys_listen_socket`).
    let backlog = (backlog as u32 as usize).min(SOMAXCONN);
    let mut g = flux(s).posseder();
    let p = g.donnee();
    if p.etat_socket != EtatSocket::NonConnectee {
        return Err(-EINVAL);
    }
    match &mut p.mode {
        Mode::Ecoute { ecoute, .. } => {
            ecoute.backlog = backlog;
            g.publier(|p, c| p.rafraichir(c));
            return Ok(());
        }
        // Ni CLOSE ni LISTEN (`__inet_listen_sk`) ; une connexion est toujours vue d'un
        // `connect` (SS_CONNECTING ou après), refusée plus haut.
        Mode::Connexion(_) => return Err(-EINVAL),
        Mode::Neuve => {}
    }
    // La place de ce que garde l'écoute d'abord (`Ecoute` : sa file, le miroir de ses options),
    // avant tout changement : sans mémoire, ENOMEM. Le miroir est lu sous la possession, comme
    // à chaque changement qui le suivra (`options_changees`) : aucun ne peut passer entre deux.
    let op = s.appels.verrouiller().options;
    let Ok(ecoute) = faillible::boite(Ecoute { backlog, miroir: op, debordement: None }) else { return Err(-ENOMEM) };
    let p = g.donnee();
    if !p.adresses.lie {
        // L'adresse d'un `bind` sans port (IP_BIND_ADDRESS_NO_PORT), s'il y en a eu un.
        let lien = Lien {
            sorte: Sorte::Liee, adresse: p.adresses.adresse, port: 0, distante: [0; 4], port_distant: 0, reuseaddr: op.reuseaddr,
            reuseport: op.reuseport, uid: s.uid, par_connect: false, plage: op.local_port_range, interface: op.interface,
        };
        let port = TABLE.verrouiller().as_mut().map(|t| t.lier(p.numero, lien, Cible::Socket(s.clone()), crate::aleatoire::u32()));
        match port {
            Some(Ok(port)) => p.adresses = Adresses { lie: true, port, ..p.adresses },
            _ => return Err(-EADDRINUSE),
        }
    }
    p.hors_table = false;
    // Le conflit d'un port partagé (EADDRINUSE), puis le groupe SO_REUSEPORT
    // (`inet_hash` : ENOMEM).
    match TABLE.verrouiller().as_mut().map(|t| t.ecouter(p.numero)) {
        Some(Ok(())) => {}
        Some(Err(ports_tcp::Refus::Memoire)) => return Err(-ENOMEM),
        _ => return Err(-EADDRINUSE),
    }
    p.mode = Mode::Ecoute { filles: VecDeque::new(), ecoute };
    // `inet_csk_listen_start` efface l'état des ACK : TCP_QUICKACK à 0 ne survit pas à `listen`.
    p.options.quickack = true;
    g.publier(|p, c| p.rafraichir(c));
    Ok(())
}

/// connect (`inet_stream_connect`, `tcp_v4_connect`). Une adresse trop courte
/// pour dire sa famille : EINVAL ; puis l'état de la socket ; et l'adresse
/// n'est lue que pour une socket neuve : un second connect rend EISCONN ou
/// EALREADY quelle que soit la sienne.
pub fn connecter(s: &Arc<Socket>, o: &[u8], non_bloquant: bool) -> Result<(), i64> {
    if o.len() < 2 {
        return Err(-EINVAL);
    }
    if socket::famille(o) == Some(socket::AF_UNSPEC) {
        // Déconnecter (`tcp_disconnect`), une connexion ou une écoute ; un `connect` bloquant
        // qui dort sur elle le verra (`sk_disconnects`).
        let mut g = flux(s).posseder();
        let p = g.donnee();
        p.deconnecter(s);
        p.deconnexions = p.deconnexions.wrapping_add(1);
        g.avec_court(|_, c| c.arret = 0);
        g.publier(|p, c| p.rafraichir(c));
        // Un `accept` en attente n'a pas d'état qui change à voir (`sk_error_report`).
        flux(s).file().reveiller_toutes();
        return Ok(());
    }
    let delai = s.appels.verrouiller().options.sndtimeo;
    let mut g = flux(s).posseder();
    let mut deja = false;
    {
        let p = g.donnee();
        // Selon ce que les `connect` d'avant ont vu (`__inet_stream_connect`) : défaite par
        // `shutdown` pendant qu'elle était en cours : EINVAL ; vue établie : EISCONN, même
        // fermée depuis (l'erreur reste en attente, mesuré) ; une écoute : EISCONN.
        match p.etat_socket {
            EtatSocket::EnDeconnexion => return Err(-EINVAL),
            EtatSocket::Connectee => return Err(-EISCONN),
            EtatSocket::NonConnectee | EtatSocket::EnConnexion => {}
        }
        match &mut p.mode {
            Mode::Ecoute { .. } => return Err(-EISCONN),
            Mode::Connexion(t) => {
                // En cours (SS_CONNECTING) : EALREADY (non bloquant), ou attendre encore
                // (bloquant, refait après un signal) ; établie depuis : 0, une fois (mesuré) ;
                // fermée sans qu'un `connect` l'ait vu (refusée, abandonnée, ou coupée après
                // l'établissement) : son erreur, ou ECONNABORTED si elle a déjà été lue
                // (`sock_error`) ; la socket redevient neuve, et c'est le `connect` suivant
                // qui repart.
                match t.etat() {
                    Etat::SynEnvoye | Etat::SynRecu => {
                        if non_bloquant {
                            return Err(-EALREADY);
                        }
                        // Bloquant : attendre encore (la suite), EALREADY
                        // si le délai passe (`inet_stream_connect`).
                        deja = true;
                    }
                    Etat::Fermee => {
                        let e = t.prendre_erreur();
                        p.voir_l_echec(s);
                        g.publier(|p, c| p.rafraichir(c));
                        return Err(if e != 0 { -(e as i64) } else { -ECONNABORTED });
                    }
                    _ => {
                        p.etat_socket = EtatSocket::Connectee;
                        return Ok(());
                    }
                }
            }
            Mode::Neuve => {
                let a = adresse(o)?;
                if a.famille != socket::AF_INET {
                    return Err(-EAFNOSUPPORT);
                }
                // La route, la source, le port. La source : l'adresse de
                // `bind` (même sans port), sauf une diffusion ou une
                // multidiffusion (`inet_saddr` à 0 : celle de la route) ;
                // ses contrôles et le hack de vic/vat sont ceux d'UDP
                // (`ip_route_connect` : `ipv4::router_depuis`) ; une qui
                // n'est pas à nous (IP_FREEBIND) : ENETUNREACH, sauf avec
                // IP_TRANSPARENT.
                // Une route source (`tcp_v4_connect`) : une vraie destination
                // (EINVAL pour 0.0.0.0), gardée telle quelle ; la route va à sa
                // première étape.
                let ip = Ip::de(&p.options);
                let srr = ip.options.places.route_source != 0;
                if srr && a.adresse == fipv4::AUCUNE {
                    return Err(-EINVAL);
                }
                let op = s.appels.verrouiller().options;
                let liee = Some(p.adresses.adresse).filter(|&x| x != [0; 4] && !super::datagramme::diffusion(x));
                // Par la liaison (`tcp_v4_connect` : `sk_bound_dev_if`, seule ;
                // IP_UNICAST_IF ne compte pas) : une interface qui n'existe pas
                // (SO_BINDTOIFINDEX ne le vérifie pas) : ENODEV.
                const ENETUNREACH: i64 = 101;
                let (chemin, routee) = match liee {
                    Some(x) => ipv4::router_depuis(ip.vers(a.adresse), x, ip.oif, op.transparent, ip.portee).map(|(c, d, _)| (c, d)),
                    None => ipv4::router(ip.vers(a.adresse), ip.oif, ip.portee),
                }
                .map_err(|e| if e == -ENETUNREACH { super::datagramme::sans_route() } else { e })?;
                let destination = if srr { a.adresse } else { routee };
                let source = liee.unwrap_or_else(|| chemin.source());
                // Ni une diffusion, ni un groupe (`tcp_v4_connect` :
                // RTCF_BROADCAST, RTCF_MULTICAST) : une route trouvée, sans
                // OutNoRoutes.
                if matches!(chemin, inet::routes::Chemin::Diffusion { .. } | inet::routes::Chemin::Multidiffusion { .. }) {
                    return Err(-ENETUNREACH);
                }
                let place = faillible::boite_vide().map_err(|_| -ENOBUFS)?;
                let lien = Lien {
                    sorte: Sorte::Liee, adresse: source, port: 0, distante: [0; 4], port_distant: 0, reuseaddr: op.reuseaddr,
                    reuseport: op.reuseport, uid: s.uid, par_connect: false, plage: op.local_port_range, interface: op.interface,
                };
                let cle = cle_secrete();
                let decalage = crypto::siphash::siphash_4u32(u32::from_ne_bytes(source), u32::from_ne_bytes(destination), a.port as u32,
                                                             (crate::temps::ns_monotone() / 10_000_000_000) as u32, &cle);
                // Une entrée de TIME_WAIT du quadruplet peut être reprise
                // (`tcp_twsk_unique`) : ses règles le disent ; la neuve part de
                // son numéro et de ses horodatages.
                let boucle = fipv4::boucle(source) || fipv4::boucle(destination);
                let heure = maintenant();
                let mut reprise = None;
                let port = TABLE.verrouiller().as_mut().map(|t| {
                    t.connecter(p.numero, source, destination, a.port, lien, Cible::Socket(s.clone()), decalage, crate::aleatoire::u32(), |n, lie| {
                        let r = TW.verrouiller().iter().find(|e| e.numero == n).and_then(|e| e.regles.reprise(lie, boucle, heure));
                        if r.is_some() {
                            reprise = r.map(|(isn, ts)| (n, isn, ts));
                        }
                        r.is_some()
                    })
                });
                let port = match port {
                    Some(Ok(port)) => port,
                    Some(Err(ports_tcp::Refus::Plein)) | None => return Err(-ENOBUFS),
                    Some(Err(_)) => return Err(-EADDRNOTAVAIL),
                };
                p.adresses = Adresses { lie: true, port, distante: destination, port_distant: a.port, source, ..p.adresses };
                p.hors_table = false;
                // Le numéro du SYN : celui que donne une connexion en TIME_WAIT reprise
                // (`tcp_twsk_unique`), sinon celui que la socket garde d'une connexion
                // passée, sinon un neuf (`tcp_v4_connect` : seulement si `write_seq` vaut 0).
                let iss = reprise.map_or_else(
                    || p.options.hors_connexion.numero_de_depart().unwrap_or_else(|| numero_initial(source, destination, port, a.port)),
                    |(_, isn, _)| isn,
                );
                if let Some((n, _, _)) = reprise {
                    TW.verrouiller().retain(|e| e.numero != n);
                    super::tache::armer(n, None);
                }
                let rcvbuf = s.rcvbuf.load(Ordering::Relaxed) as usize;
                let echelle = itcp::echelle(rcvbuf, p.options.rcvbuf_fixe, reception_max(), p.options.window_clamp);
                let mut t = tcb_de_connect(place, port, a.port, iss, mss_vers(ip.vers(destination), ip.oif, ip.portee), rcvbuf,
                                           s.sndbuf.load(Ordering::Relaxed) as usize, echelle);
                // Ce que la socket garde de ses connexions passées (rien pour une neuve).
                t.reprendre(&p.options.hors_connexion);
                t.mss_utilisateur = p.options.maxseg;
                t.poser_options_ip(ip.options.longueur);
                t.window_clamp = p.options.window_clamp;
                t.rcvbuf_fixe = p.options.rcvbuf_fixe;
                t.rcvbuf_max = RECEPTION_MAX.load(Ordering::Relaxed);
                t.rcvlowat = p.options.rcvlowat;
                t.reglages = p.options.reglages(false);
                t.sndbuf_fixe = p.options.sndbuf_fixe;
                t.txrehash = p.options.txrehash;
                t.sndbuf_max = ENVOI_MAX.load(Ordering::Relaxed);
                t.memoire = niveau_memoire();
                t.poser_controle(p.options.controle);
                t.poser_rythme(s.rythme_max.load(Ordering::Relaxed), p.options.rythme_interne);
                t.sans_file = sans_carte(ip.vers(destination), ip.oif, ip.portee);
                // TCP_QUICKACK à 0 (`inet_csk_enter_pingpong_mode`), posé avant.
                if !p.options.quickack {
                    t.quickack(false);
                }
                t.proposer_horodatages(decalage_horodatages(source, destination, port, a.port));
                t.proposer_sack();
                if let Some((_, _, ts)) = reprise {
                    t.reprendre_horodatages(ts);
                }
                p.mode = Mode::Connexion(t);
                p.identifiant = crate::aleatoire::u32() as u16;
                p.etat_socket = EtatSocket::EnConnexion;
                // Une connexion neuve repart sans erreur (`tcp_connect_init`).
                p.erreur_seule = 0;
                let _contexte = contexte::entrer();
                p.emettre();
                p.apres();
                drop(_contexte);
                g.publier(|p, c| p.rafraichir(c));
                if non_bloquant {
                    return Err(-EINPROGRESS);
                }
            }
        }
    }
    // Attendre l'établissement ou l'erreur.
    let deconnexions = g.donnee().deconnexions;
    let echeance = delai.map(|d| crate::temps::ns_monotone().saturating_add(d));
    let r = g.attendre(flux(s).file(), Sommeil::Interruptible, echeance, |c| !matches!(c.etat, Some(Etat::SynEnvoye | Etat::SynRecu)));
    let p = g.donnee();
    match r {
        Reveil::Reveillee => {}
        Reveil::Echeance => return Err(if deja { -EALREADY } else { -EINPROGRESS }),
        Reveil::Signal => return Err(if delai.is_some() { -EINTR } else { -crate::reprise::ERESTARTSYS }),
    }
    // Défaite par AF_UNSPEC d'un autre fil pendant qu'on dormait : EPIPE, et son erreur
    // (ECONNRESET) reste en attente (mesuré).
    if p.deconnexions != deconnexions {
        return Err(-EPIPE);
    }
    match &mut p.mode {
        // Défaite par `shutdown` d'un autre fil (en SYN_SENT : `tcp_disconnect`) : son erreur.
        Mode::Neuve => {
            let e = core::mem::take(&mut p.erreur_seule);
            p.voir_l_echec(s);
            g.publier(|p, c| p.rafraichir(c));
            Err(if e != 0 { -(e as i64) } else { -ECONNABORTED })
        }
        // Un connect bloquant qui échoue remet la socket à neuf
        // (`tcp_disconnect`) : elle peut se reconnecter, et poll ne dit
        // plus que POLLOUT | POLLHUP. Son erreur déjà lue par un autre fil : ECONNABORTED.
        Mode::Connexion(t) if t.etat() == Etat::Fermee => {
            let e = t.prendre_erreur();
            p.voir_l_echec(s);
            g.publier(|p, c| p.rafraichir(c));
            Err(if e != 0 { -(e as i64) } else { -ECONNABORTED })
        }
        // Établie. Ou, défaite puis mise à l'écoute par d'autres fils avant que celui-ci ne
        // reprenne la main : ni fermée ni en cours, Linux la dit connectée aussi, et rend 0.
        Mode::Connexion(_) | Mode::Ecoute { .. } => {
            p.etat_socket = EtatSocket::Connectee;
            Ok(())
        }
    }
}

impl Possession<Partie> {
    /// La file d'attente de la socket (lecteurs, écrivains, poll).
    pub fn file(&self) -> &FileAttente {
        &self.file
    }
}

/// accept4 (`inet_accept`) : la première fille établie, devenue une
/// socket ; rien : EAGAIN (non bloquant), ou attendre. Rend la socket
/// neuve et l'adresse du pair.
pub fn accepter(s: &Arc<Socket>, non_bloquant: bool) -> Result<(Arc<Socket>, [u8; 4], u16), i64> {
    // SO_RCVTIMEO de l'écoute borne l'attente. (La socket neuve, elle, prend les options de
    // l'écoute telles qu'à la naissance de sa fille : `Heritage`.)
    let delai = s.appels.verrouiller().options.rcvtimeo;
    let echeance = delai.map(|d| crate::temps::ns_monotone().saturating_add(d));
    // La socket neuve est à qui accepte, pas à qui écoute (`sock_graft` : `sk_uid` devient celui
    // de l'inode que `do_accept` vient de faire) : un serveur qui écoute, puis change
    // d'utilisateur. Hors d'un programme (l'autotest du démarrage) : celui de l'écoute.
    let uid = crate::processus::essayer_avec(|p| p.identite.uid).unwrap_or(s.uid);
    let mut g = flux(s).posseder();
    loop {
        if let Some(r) = sortir_une_fille(&mut g, uid) {
            return r;
        }
        if non_bloquant {
            return Err(-EAGAIN);
        }
        match g.attendre(flux(s).file(), Sommeil::Interruptible, echeance, |c| c.pretes > 0 || !c.ecoute) {
            Reveil::Reveillee => {}
            Reveil::Echeance => return Err(-EAGAIN),
            Reveil::Signal => return Err(if delai.is_some() { -EINTR } else { -crate::reprise::ERESTARTSYS }),
        }
    }
}

/// La première fille prête de l'écoute que possède `g`, devenue une socket de l'utilisateur `uid` ;
/// None : aucune (EINVAL : ce n'est plus une écoute). À part d'`accepter`, que ses copies grossiraient de plus de 3 Kio : c'est
/// son cadre qui reste sous la possession rendue (à la fin, ou pour attendre), et rendre celle d'une écoute
/// traite ce qui attendait dans sa file `backlog`, sur la pile de l'appel : un SYN, l'ACK d'un cookie, ce
/// qu'ils font envoyer (mesuré, quatre clients à cookies : 12 936 octets de pile, au-delà des trois quarts).
#[inline(never)]
fn sortir_une_fille(g: &mut Garde<'_, Partie>, uid: u32) -> Option<Result<(Arc<Socket>, [u8; 4], u16), i64>> {
    let p = g.donnee();
    let Mode::Ecoute { filles, .. } = &mut p.mode else { return Some(Err(-EINVAL)) };
    let i = filles.iter().position(|f| f.prete())?;
    // La place de la socket neuve d'abord : sans mémoire, la fille
    // reste dans la file, pour un prochain accept (ENFILE, comme le
    // `sock_alloc` de `do_accept`).
    let (Ok(place_flux), Ok(place_socket), Ok(retenue), Ok(compte), Some(enfant)) =
        (faillible::boite_vide(), ArcVide::new(), Arc::new(Retenue::new(filles[i].numero)), Arc::new(CompteReception::new()),
         Socket::new(Protocole::Tcp, SOCK_STREAM as u16, IPPROTO_TCP as u16, uid))
    else { return Some(Err(-ENFILE)) };
    let f = filles.remove(i).expect("la fille");
    let (port, distante, port_distant, locale) = (f.tcb.port_local, f.distante, f.tcb.port_distant, f.locale);
    let (numero, mut h, processeur, horodatage) = (f.numero, f.heritage, f.processeur, f.horodatage);
    let filtre = f.filtre;
    let enfant = enfant.avec_numero(numero);
    // Une fille fermée avant l'accept (un RST) a déjà quitté la
    // table, et rendu son port : sa lecture dira son erreur.
    let hors_table = f.tcb.etat() == Etat::Fermee;
    let mut tcb = f.tcb;
    tcb.attachee = true;
    // Son plafond et son rythme interne : ceux de l'écoute à sa naissance (`sk_clone_lock`),
    // pas ceux d'aujourd'hui (mesuré : posé sur l'écoute entre la poignée de main et
    // l'accept, il ne vaut que pour les suivantes).
    let (rythme_max, rythme_interne) = tcb.rythme();
    // Ce qu'elle a jeté depuis sa naissance est à elle (`sk_clone_lock` remet
    // `sk_drops` à zéro, puis la socket fille compte les siennes).
    let pertes = tcb.prendre_pertes();
    SOCKETS.fetch_add(1, Ordering::Relaxed);
    let partie = Partie {
        numero, mode: Mode::Connexion(tcb),
        // Ses verrous de `bind` sont ceux de son écoute (`sk_userlocks`, recopié), sauf
        // celui du port (`sk_clone_lock` : `& ~SOCK_BINDPORT_LOCK`) : déconnectée (AF_UNSPEC,
        // un RST, la fin), elle garde l'adresse que `bind` a nommée, mais rend le port,
        // que l'écoute tient (mesuré : l'écoute fermée, un `bind` de ce port est permis,
        // la fille ouverte). Écarté : le lui laisser tenir : un serveur relancé ne
        // retrouverait pas son port tant qu'une connexion finie garde son descripteur.
        adresses: Adresses { lie: !hors_table, port, distante, port_distant, source: locale, port_choisi: false, ..p.adresses },
        identifiant: f.identifiant, orpheline: false, hors_table,
        // Celles de son écoute à sa naissance (`Heritage`, `Fille::naitre`).
        options: OptionsTcp { rythme_interne, ..h.tcp },
        etat_socket: EtatSocket::Connectee, deconnexions: 0, echeance_armee: None, memoire_comptee: 0, erreur_seule: 0, retenue,
        compte: compte.clone(), route_oubliee: false, horodatage, horodatee: None, avis: VecDeque::new(),
    };
    let premier = partie.premier(0, SNDBUF_DEFAUT as usize, RCVBUF_DEFAUT as usize);
    let flux = alloc::boxed::Box::write(place_flux, Possession::new(partie, premier));
    let enfant = place_socket.remplir(enfant.avec_flux(flux, compte));
    // Une copie de l'écoute à sa naissance (`sk_clone_lock`) : ses tampons, SO_PEEK_OFF,
    // ses drapeaux de réception et d'horodatage, avec la part de la clé que la fille
    // compte depuis, et les copies de ses options que lit le réseau ; le processeur de
    // son dernier segment (SO_INCOMING_CPU).
    enfant.rcvbuf.store(h.rcvbuf, Ordering::Relaxed);
    enfant.sndbuf.store(h.sndbuf, Ordering::Relaxed);
    enfant.pertes.store(pertes, Ordering::Relaxed);
    enfant.recverr.store(h.socket.recverr, Ordering::Relaxed);
    enfant.pmtudisc.store(h.socket.pmtudisc, Ordering::Relaxed);
    enfant.rfc4884.store(h.socket.rfc4884, Ordering::Relaxed);
    enfant.pktinfo.store(h.socket.pktinfo, Ordering::Relaxed);
    enfant.peek_off.store(h.peek_off, Ordering::Relaxed);
    enfant.mc_all.store(h.mc_all, Ordering::Relaxed);
    enfant.heriter(h.drapeaux, h.tsflags, h.cle_emission, &mut h.part);
    enfant.processeur.store(processeur, Ordering::Relaxed);
    // Le filtre de l'écoute à sa naissance, compté dans sa mémoire des options
    // (`sk_clone_lock` : `sk_filter_charge`, qui passe toujours : la socket neuve
    // n'y compte rien encore, et l'écoute l'a déjà fait tenir sous OPTMEM_MAX).
    *enfant.filtre.verrouiller() = filtre;
    enfant.rythme_max.store(rythme_max, Ordering::Relaxed);
    enfant.appels.verrouiller().options = h.socket;
    if let Some(t) = TABLE.verrouiller().as_mut() {
        t.changer_objet(numero, Cible::Socket(enfant.clone()));
    }
    // Ses minuteurs et sa mémoire : à sa socket maintenant, sous son
    // numéro ; ceux de l'écoute, recalculés sans elle.
    p.compter();
    if let Some(f) = enfant.flux.as_ref() {
        let mut g = f.posseder();
        g.donnee().armer();
        g.donnee().compter();
    }
    p.armer();
    g.publier(|p, c| p.rafraichir(c));
    Some(Ok((enfant, distante, port_distant)))
}

/// L'adresse locale (getsockname : celle où la socket reçoit, et son port,
/// ou le dernier qu'elle a eu, `inet_sport`) et distante (getpeername ;
/// None : pas connectée).
pub fn nom(s: &Socket) -> ([u8; 4], u16) {
    let mut g = flux(s).posseder();
    let a = g.donnee().adresses;
    (if matches!(g.donnee().mode, Mode::Connexion(_)) { a.source } else { a.adresse }, a.port)
}

/// L'adresse où la socket reçoit (`inet_rcv_saddr` : sa source si elle
/// est connectée, l'adresse de `bind` sinon) et son port (`inet_num` : 0
/// sans port), pour IP_PKTOPTIONS et IP_PROTOCOL.
pub fn nom_lie(s: &Socket) -> ([u8; 4], u16) {
    let mut g = flux(s).posseder();
    let a = g.donnee().adresses;
    (if matches!(g.donnee().mode, Mode::Connexion(_)) { a.source } else { a.adresse }, if a.lie { a.port } else { 0 })
}

/// Le pair d'une connexion (getpeername, `inet_getname`) : ENOTCONN (None)
/// en TCP_CLOSE et TCP_SYN_SENT ; une connexion en TIME_WAIT, Linux l'a
/// déjà rendue à TCP_CLOSE pour sa socket (`tcp_time_wait`, `tcp_done`).
pub fn pair(s: &Socket) -> Option<([u8; 4], u16)> {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    match &p.mode {
        Mode::Connexion(t) if !matches!(t.etat(), Etat::Fermee | Etat::SynEnvoye | Etat::TempsAttente) => {
            Some((p.adresses.distante, p.adresses.port_distant))
        }
        _ => None,
    }
}

/// Le compteur des clés d'une socket qui pose OPT_ID (`sock_set_timestamping`) :
/// SND.UNA, ou avec OPT_ID_TCP (`depuis_l_ecrit`) le numéro qui suit tout ce
/// qui est écrit (`write_seq`), d'où la clé d'un octet est son numéro moins
/// celui-ci (mesuré : OPT_ID puis 10 et 5 octets, clés 9 et 14 ; OPT_ID_TCP
/// puis 2 octets, clé 1). None en TCP_CLOSE ou en TCP_LISTEN, qui refusent
/// OPT_ID : neuve, une écoute, ou une connexion finie (TIME_WAIT compris : la
/// socket, elle, est déjà fermée, voir `pair`).
pub fn cle_opt_id(s: &Socket, depuis_l_ecrit: bool) -> Option<u32> {
    let mut g = flux(s).posseder();
    match &g.donnee().mode {
        Mode::Connexion(t) if !matches!(t.etat(), Etat::Fermee | Etat::TempsAttente) => {
            Some(if depuis_l_ecrit { t.write_seq() } else { t.numeros().0 })
        }
        _ => None,
    }
}

/// Le pair d'une connexion pour SO_PEERNAME (`inet_getname(..., 2)`) : celui
/// que la socket garde (`inet_dport` non nul), quel que soit son état ;
/// SYN_SENT, et TCP_CLOSE après un RST, un SYN refusé que seul un
/// `connect` non bloquant a lancé (mesuré : SO_ERROR lu, il reste), ou la
/// fin de la connexion, compris. Rien (ENOTCONN) une fois défaite
/// (`tcp_disconnect` : AF_UNSPEC, ou un `connect` bloquant qui voit l'échec ;
/// `redevenir_neuve` efface le pair), ni pour une socket neuve ou une écoute.
pub fn pair_garde(s: &Socket) -> Option<([u8; 4], u16)> {
    let mut g = flux(s).posseder();
    let a = g.donnee().adresses;
    (a.port_distant != 0).then_some((a.distante, a.port_distant))
}

/// Envoie `longueur` octets remplis par `remplir` (`tcp_sendmsg`) :
/// attendre la place (sauf MSG_DONTWAIT : EAGAIN si rien n'a pu être
/// écrit), SO_SNDTIMEO ; pas connectée : EPIPE (mesuré : une socket neuve
/// ou une écoute) ou ENOTCONN pendant la poignée de main d'un non
/// bloquant... ; l'écriture arrêtée : EPIPE (et SIGPIPE, sauf
/// MSG_NOSIGNAL : l'appelant). MSG_OOB : le dernier octet écrit est
/// urgent (`tcp_mark_urg`) ; MSG_MORE : le dernier segment, incomplet,
/// attend la suite (sauf quand l'envoi attend la place : ce qui est écrit
/// part). `tx` : les drapeaux TX_* de SO_TIMESTAMPING de l'envoi (ceux de la
/// socket, ou de son message de contrôle), ou le refus de ce message
/// (EINVAL, EPERM), que Linux garde (`sockc_err` de `tcp_sendmsg_locked`) et
/// ne rend qu'après l'avis de MSG_ZEROCOPY et l'attente de la connexion :
/// pas connectée, ou l'écriture fermée, EPIPE d'abord ; établie ou
/// CLOSE_WAIT, lui, avant toute erreur de la connexion (mesuré). Tout envoi
/// qui écrit demande ainsi
/// l'horodatage de son dernier octet (`Partie::demander_horodatage`) : avant
/// d'émettre ce qu'il a écrit en dernier, ou en rendant moins que voulu
/// (le `out:` de `tcp_sendmsg_locked` : si tout est déjà parti, le dernier
/// `sk_buff` parti la porte ; son ACK la rendra). Rend ce qui a été écrit.
pub fn envoyer(s: &Arc<Socket>, longueur: usize, drapeaux: u64, tx: Result<u32, i64>, pages: Option<itcp::PagesDuProgramme>,
               mut remplir: impl FnMut(usize, &mut [u8]) -> Result<(), i64>) -> Result<usize, i64> {
    const MSG_OOB: u64 = 1;
    const MSG_DONTWAIT: u64 = 0x40;
    const MSG_EOR: u64 = 0x80;
    const MSG_MORE: u64 = 0x8000;
    let non_bloquant = drapeaux & MSG_DONTWAIT != 0;
    let delai = s.appels.verrouiller().options.sndtimeo;
    let echeance = delai.map(|d| crate::temps::ns_monotone().saturating_add(d));
    let mut g = flux(s).posseder();
    // L'avis de MSG_ZEROCOPY d'abord, avant même l'état de la connexion
    // (`tcp_sendmsg_locked`) ; rendu, et son numéro, si rien n'est écrit.
    let mut avis = if drapeaux & zerocopie::MSG_ZEROCOPY != 0 { g.donnee().avis_de_l_envoi(s, longueur)? } else { None };
    let (tx, refus) = match tx {
        Ok(tx) => (tx, None),
        Err(e) => (0, Some(e)),
    };
    let mut fait = 0;
    let mut demandee = false;
    {
        let p = g.donnee();
        let retenue = p.retenue.octets();
        if let Mode::Connexion(t) = &mut p.mode {
            t.verifier_app_limite(retenue);
        }
    }
    let r = (|| loop {
        let arret = g.avec_court(|_, c| c.arret);
        let p = g.donnee();
        let Mode::Connexion(t) = &mut p.mode else {
            // Une socket neuve, l'erreur de sa déconnexion d'abord.
            let e = core::mem::take(&mut p.erreur_seule);
            g.publier(|p, c| p.rafraichir(c));
            return Err(if e != 0 { -(e as i64) } else { -EPIPE });
        };
        // Établie ou CLOSE_WAIT, la poignée de main finie (`sk_stream_wait_connect`) :
        // le refus du message de contrôle, avant l'erreur de la connexion.
        if let Some(e) = refus
            && arret & socket::ARRET_ECRITURE == 0
            && matches!(t.etat(), Etat::Etablie | Etat::AttenteFermeture)
        {
            return Err(e);
        }
        // Des octets déjà pris : rendus ; l'erreur attend l'appel suivant (`do_error`).
        if t.erreur() != 0 {
            if fait > 0 {
                return Ok(fait);
            }
            let e = t.prendre_erreur();
            g.publier(|p, c| p.rafraichir(c));
            return Err(-(e as i64));
        }
        if arret & socket::ARRET_ECRITURE != 0 || !matches!(t.etat(), Etat::Etablie | Etat::AttenteFermeture | Etat::SynEnvoye | Etat::SynRecu) {
            return if fait > 0 { Ok(fait) } else { Err(-EPIPE) };
        }
        let poignee = matches!(t.etat(), Etat::SynEnvoye | Etat::SynRecu);
        if !poignee {
            // L'écriture découpe en `sk_buff` (inet, tranches.rs) et fait partir en
            // route les pleins (`tcp_push_one`) : dans le contexte réseau, comme `emettre`.
            let mut decalage = fait;
            let d = itcp::Drapeaux { eor: drapeaux & MSG_EOR != 0, oob: drapeaux & MSG_OOB != 0, plus: drapeaux & MSG_MORE != 0 };
            // MSG_ZEROCOPY compte les pages du programme (`skb_zerocopy_iter_stream`).
            let depuis = fait;
            let pages_ici = |x: usize| pages.map_or((0, 0), |f| f(depuis + x));
            let zerocopie = match (avis, pages) {
                (Some(avis), Some(_)) => Some(itcp::EnvoiZerocopie { avis, pages: &pages_ici }),
                _ => None,
            };
            let _contexte = contexte::entrer();
            let ecrit = p.ecrire_et_emettre(|t, heure, route, sortir| {
                let r = t.ecrire(longueur - fait, d, zerocopie, |o| {
                    remplir(decalage, o)?;
                    decalage += o.len();
                    Ok::<(), i64>(())
                }, heure, route, sortir);
                // La fin de l'envoi (`tcp_push`) : l'octet urgent, MSG_MORE.
                if let Ok(e) = &r {
                    if drapeaux & MSG_OOB != 0 && e.octets > 0 {
                        t.marquer_urgent();
                    }
                    t.plus_a_venir = drapeaux & MSG_MORE != 0 && fait + e.octets == longueur;
                }
                r
            });
            // Une copie qui faute après des octets déjà écrits : ceux-là
            // (`tcp_sendmsg_locked`).
            let (n, manque_de_place) = match ecrit {
                Some(Ok(e)) => (e.octets, e.attendre),
                Some(Err(_)) | None if fait > 0 => return Ok(fait),
                Some(Err(e)) => return Err(e),
                None => return Err(-EPIPE),
            };
            fait += n;
            if fait == longueur && fait > 0 {
                p.demander_horodatage(s, tx);
                demandee = true;
            }
            if fait == longueur
                && let Some(id) = avis.take()
            {
                p.finir_l_avis(s, id, fait);
            }
            p.emettre();
            p.apres();
            drop(_contexte);
            g.publier(|p, c| p.rafraichir(c));
            if fait == longueur {
                return Ok(fait);
            }
            // Une écriture qui n'a ni fini ni manqué de place s'est arrêtée sur une faute de la
            // copie (`do_error:` de `tcp_sendmsg_locked`) : ce qui est copié est rendu aussitôt,
            // sans attendre une place qui ne changerait rien (un pair qui ne lit plus la ferait
            // attendre pour toujours).
            if fait > 0 && !manque_de_place {
                return Ok(fait);
            }
        }
        // (`sk_stream_wait_memory` : SOCKWQ_ASYNC_NOSPACE.) La place est
        // revue derrière le drapeau, sous le verrou court de la socket.
        flux(s).asynchrone.marquer_sans_place(|| g.avec_court(|_, c| c.place == 0));
        if non_bloquant {
            return if fait > 0 { Ok(fait) } else { Err(-EAGAIN) };
        }
        // Pendant la poignée de main, attendre qu'elle aboutisse
        // (`sk_stream_wait_connect`) ; ensuite, la place. À la limite de la
        // mémoire de TCP, la place peut revenir sans que la socket le sache
        // (d'autres rendent la leur) : un nouveau regard toutes les 200 ms
        // au plus, comme le `vm_wait` de `sk_stream_wait_memory`.
        let limite = niveau_memoire() == itcp::Memoire::Limite;
        let regard = limite.then(|| crate::temps::ns_monotone() + 200_000_000);
        if poignee {
            if let Mode::Connexion(t) = &mut g.donnee().mode {
                t.ecrivains_en_attente += 1;
            }
        }
        let echeance_ici = match (echeance, regard) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let r = g.attendre(flux(s).file(), Sommeil::Interruptible, echeance_ici, |c| {
            let vivante = matches!(c.etat, Some(Etat::Etablie | Etat::AttenteFermeture | Etat::SynEnvoye | Etat::SynRecu));
            let fin_poignee = !matches!(c.etat, Some(Etat::SynEnvoye | Etat::SynRecu));
            c.erreur != 0 || !vivante || if poignee { fin_poignee } else { c.ecrivable }
        });
        if poignee {
            if let Mode::Connexion(t) = &mut g.donnee().mode {
                t.ecrivains_en_attente = t.ecrivains_en_attente.saturating_sub(1);
            }
        }
        match r {
            Reveil::Reveillee => {}
            // Le regard de la mémoire, avant l'échéance du programme.
            Reveil::Echeance if regard.is_some() && echeance.is_none_or(|e| crate::temps::ns_monotone() < e) => {
                let _contexte = contexte::entrer();
                g.donnee().compter();
            }
            _ if fait > 0 => return Ok(fait),
            Reveil::Echeance => return Err(-EAGAIN),
            Reveil::Signal => return Err(if delai.is_some() { -EINTR } else { -crate::reprise::ERESTARTSYS }),
        }
    })();
    if fait > 0 && !demandee {
        g.donnee().demander_horodatage(s, tx);
    }
    if let Some(id) = avis {
        let _contexte = contexte::entrer();
        g.donnee().finir_l_avis(s, id, fait);
    }
    r
}

/// Reçoit au plus `longueur` octets par `copier` (`tcp_recvmsg`) : ce qui
/// est en file ; rien : 0 si l'autre a fermé, l'erreur en attente,
/// EAGAIN sans attendre, sinon attendre (SO_RCVTIMEO) ; MSG_PEEK laisse
/// les octets ; MSG_WAITALL attend tout ; MSG_TRUNC les jette. Pas
/// connectée : ENOTCONN.
pub fn recevoir_programme(s: &Arc<Socket>, longueur: usize, drapeaux: u64, non_bloquant: bool,
                          copier: impl FnMut(usize, &[u8]) -> Result<usize, i64>) -> Result<usize, i64> {
    recevoir_programme_horodate(s, longueur, drapeaux, non_bloquant, copier).map(|(n, _)| n)
}

/// `recevoir_programme`, et l'heure d'arrivée qu'en dit SO_TIMESTAMP (voir
/// `Partie::horodatage`) : celle de la connexion quand la lecture a touché
/// des octets reçus (`tcp_recvmsg_locked` : chaque `sk_buff` qu'elle
/// parcourt, même pour n'en sauter que l'octet urgent, puis le FIN : 0
/// octet rendu, et l'heure quand même, mesuré) ; None sinon.
pub fn recevoir_programme_horodate(s: &Arc<Socket>, longueur: usize, drapeaux: u64, non_bloquant: bool,
                                   mut copier: impl FnMut(usize, &[u8]) -> Result<usize, i64>) -> Result<(usize, Option<u64>), i64> {
    const MSG_PEEK: u64 = 2;
    const MSG_TRUNC: u64 = 0x20;
    const MSG_DONTWAIT: u64 = 0x40;
    const MSG_WAITALL: u64 = 0x100;
    let (delai, rcvlowat) = {
        let i = s.appels.verrouiller();
        (i.options.rcvtimeo, i.options.rcvlowat as usize)
    };
    let echeance = delai.map(|d| crate::temps::ns_monotone().saturating_add(d));
    let non_bloquant = non_bloquant || drapeaux & MSG_DONTWAIT != 0 || delai == Some(0);
    let peek = drapeaux & MSG_PEEK != 0;
    // Combien rendre avant de revenir (`sock_rcvlowat`) : tout avec
    // MSG_WAITALL, sinon SO_RCVLOWAT (1 par défaut), jamais plus que la
    // place ; pour sendfile, un octet.
    let cible = if drapeaux & MSG_WAITALL != 0 {
        longueur
    } else if drapeaux & MSG_EPISSER != 0 {
        1
    } else {
        rcvlowat.min(longueur)
    };
    let mut g = flux(s).posseder();
    let mut fait = 0;
    // MSG_PEEK : où l'on regarde, depuis le début de ce qui est à lire (`peek_seq`) : SO_PEEK_OFF,
    // puis ce qu'on a déjà vu ; et la lecture à laquelle cela se rapporte.
    let decalage_de_depart = if peek { s.decalage_de_peek() } else { 0 };
    let mut debut = decalage_de_depart;
    let mut lu_au_depart = None;
    let mut heure = None;
    loop {
        let arret = g.avec_court(|_, c| c.arret);
        let p = g.donnee();
        let Mode::Connexion(t) = &mut p.mode else {
            // Une socket neuve, l'erreur de sa déconnexion d'abord.
            let e = core::mem::take(&mut p.erreur_seule);
            g.publier(|p, c| p.rafraichir(c));
            return Err(if e != 0 { -(e as i64) } else { -ENOTCONN });
        };
        // Un autre lecteur a retiré des octets pendant qu'on attendait (« Application bug, race in
        // MSG_PEEK ») : on repart de là où il en est.
        if peek {
            let lu = t.numero_lu();
            if lu_au_depart.is_some_and(|l| l != lu) {
                debut = decalage_de_depart;
            }
            lu_au_depart = Some(lu);
        }
        // À la marque urgente (`tcp_recvmsg_locked`), une lecture s'arrête : ce qu'elle a déjà suffit,
        // même MSG_WAITALL ; et rien encore : un signal passe d'abord, sans doute SIGURG, pour que
        // le programme lise l'octet urgent avant de continuer.
        if t.a_la_marque_depuis(debut) {
            if fait > 0 {
                return Ok((fait, heure));
            }
            if crate::tache::signal_en_attente() {
                return Err(if non_bloquant {
                    -EAGAIN
                } else if delai.is_some() {
                    -EINTR
                } else {
                    -crate::reprise::ERESTARTSYS
                });
            }
        }
        // L'octet urgent seul en tête, hors du flux : MSG_PEEK n'a rien à
        // voir ; une lecture le passe (et l'oublie : `urg_data` effacé, un
        // recv(MSG_OOB) suivant rend EINVAL, comme Linux), puis regarde ce
        // qui suit, ou attend.
        let a_lire = if peek { t.lisibles_depuis(debut) } else { t.lisibles() };
        if a_lire > 0 {
            heure = Some(p.horodatage);
            let lu = if drapeaux & MSG_TRUNC != 0 && peek {
                // Rien n'est retiré, rien n'est copié : on compte (`tcp_recvmsg_locked`).
                t.lire_depuis(&mut debut, longueur - fait, true, |o| Ok::<usize, i64>(o.len()))
            } else if drapeaux & MSG_TRUNC != 0 {
                Ok(t.jeter(longueur - fait))
            } else {
                let mut decalage = fait;
                t.lire_depuis(&mut debut, longueur - fait, peek, |o| {
                    let n = copier(decalage, o)?;
                    decalage += n;
                    Ok::<usize, i64>(n)
                })
            };
            // Une copie qui faute : ce qui a déjà été pris est rendu
            // (`tcp_recvmsg_locked`) ; l'erreur, seulement si rien ne l'a
            // été.
            let (n, faute) = match lu {
                Ok(n) => (n, None),
                Err(e) => (0, Some(e)),
            };
            fait += n;
            if peek {
                s.peek_avance(n);
            } else {
                s.peek_recule(n);
                // Le FIN qui suit, passé par cette lecture si elle a encore de la place.
                t.lecture_finie(fait < longueur);
            }
            let _contexte = contexte::entrer();
            t.lu(n, maintenant());
            p.emettre();
            p.apres();
            drop(_contexte);
            g.publier(|p, c| p.rafraichir(c));
            match faute {
                Some(e) if fait == 0 => return Err(e),
                Some(_) => return Ok((fait, heure)),
                None => {}
            }
            if fait == longueur || fait >= cible.max(1) {
                return Ok((fait, heure));
            }
            continue;
        }
        if fait >= cible.max(1) {
            return Ok((fait, heure));
        }
        let p = g.donnee();
        let Mode::Connexion(t) = &mut p.mode else { return Ok((fait, heure)) };
        // Rien de copié : le FIN d'abord (SOCK_DONE), puis l'erreur : un RST après le FIN laisse
        // lire la fin (`tcp_recvmsg_locked`), SO_ERROR dira l'erreur. Des octets copiés : ils sont
        // rendus, l'erreur attend l'appel suivant.
        if t.erreur() != 0 && !t.fin_recue() {
            if fait > 0 {
                return Ok((fait, heure));
            }
            let e = t.prendre_erreur();
            g.publier(|p, c| p.rafraichir(c));
            return Err(-(e as i64));
        }
        if t.fin_recue() || arret & socket::ARRET_LECTURE != 0 || t.etat() == Etat::Fermee {
            if !peek {
                t.lecture_finie(true);
            }
            return Ok((fait, heure));
        }
        if matches!(t.etat(), Etat::SynEnvoye | Etat::SynRecu) && non_bloquant {
            return Err(-EAGAIN);
        }
        if non_bloquant {
            return if fait > 0 { Ok((fait, heure)) } else { Err(-EAGAIN) };
        }
        // Ce qui arrive de neuf, par le numéro attendu, pas par le compte des octets à lire : MSG_PEEK
        // a déjà vu ceux qui sont là, et un autre lecteur peut les prendre entre-temps ; ce qui arrive
        // ensuite serait alors moins que ce qu'on a vu, et nous laisserait dormir (Linux regarde si la
        // fin de la file a changé, `sk_wait_data`).
        let attendu = t.numeros().2;
        flux(s).asynchrone.attendre_donnees(true);
        let r = g.attendre(flux(s).file(), Sommeil::Interruptible, echeance, |c| {
            c.rcv_nxt != attendu || c.fin_recue || c.erreur != 0 || c.arret & socket::ARRET_LECTURE != 0 || c.etat == Some(Etat::Fermee)
        });
        flux(s).asynchrone.attendre_donnees(false);
        match r {
            // Une place de 0 : un seul tour, attente comprise (le `while (len > 0)` de
            // `tcp_recvmsg_locked`), et 0 quoi qu'il en sorte, même si le délai est passé (mesuré).
            Reveil::Reveillee | Reveil::Echeance if longueur == 0 => return Ok((0, heure)),
            Reveil::Reveillee => {}
            _ if fait > 0 => return Ok((fait, heure)),
            Reveil::Echeance => return Err(-EAGAIN),
            Reveil::Signal => return Err(if delai.is_some() { -EINTR } else { -crate::reprise::ERESTARTSYS }),
        }
    }
}

/// recv(MSG_OOB) (`tcp_recv_urg`) : l'octet urgent, rendu par `copier`
/// (Some(0) : MSG_TRUNC ou une place nulle, l'octet pris sans être copié ;
/// None : il ne viendra plus, 0 octet) ; MSG_PEEK le laisse. Une écoute :
/// ENOTCONN ; sans octet urgent : EINVAL ; pas encore arrivé : EAGAIN.
pub fn recevoir_urgent(s: &Arc<Socket>, drapeaux: u64, place: usize, copier: impl FnOnce(u8) -> Result<(), i64>) -> Result<Option<usize>, i64> {
    const MSG_PEEK: u64 = 2;
    const MSG_TRUNC: u64 = 0x20;
    const EINVAL_: i64 = 22;
    let mut g = flux(s).posseder();
    let arret = g.avec_court(|_, c| c.arret);
    let p = g.donnee();
    let t = match &mut p.mode {
        Mode::Ecoute { .. } => return Err(-ENOTCONN),
        Mode::Neuve => return Err(-EINVAL_),
        Mode::Connexion(t) => t,
    };
    let r = match t.lire_urgent(drapeaux & MSG_PEEK != 0) {
        Ok(Some(o)) if place > 0 && drapeaux & MSG_TRUNC == 0 => copier(o).map(|()| Some(1)),
        Ok(Some(_)) => Ok(Some(0)),
        Ok(None) => Ok(None),
        // Pas encore là, et la lecture est fermée : il ne viendra plus (`tcp_recv_urg`).
        Err(inet::tcp::EAGAIN) if arret & socket::ARRET_LECTURE != 0 => Ok(None),
        Err(e) => Err(-(e as i64)),
    };
    g.publier(|p, c| p.rafraichir(c));
    r
}

/// shutdown (`inet_shutdown`, `tcp_shutdown`) : les drapeaux posés ;
/// SHUT_WR d'une connexion envoie FIN. Pas connectée : ENOTCONN, mais les
/// drapeaux posés (mesuré). Une écoute : SHUT_RD la défait, SHUT_WR ne fait rien ; en
/// SYN_SENT, la connexion est défaite (`tcp_disconnect`), et ce n'est pas une erreur.
pub fn arreter(s: &Arc<Socket>, arret: u8) -> Result<(), i64> {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    let (ecoute, etat) = match &p.mode {
        Mode::Ecoute { .. } => (true, None),
        Mode::Connexion(t) => (false, Some(t.etat())),
        Mode::Neuve => (false, None),
    };
    let en_syn = etat == Some(Etat::SynEnvoye);
    // Une connexion en cours aux yeux de `connect` : établie, elle le devient pour lui
    // (SS_CONNECTED) ; sinon, défaite pour lui (SS_DISCONNECTING, sauf en SYN_SENT, défaite
    // plus bas), il refusera (EINVAL) jusqu'à AF_UNSPEC (`inet_shutdown`, mesuré). Une
    // connexion en TIME_WAIT est TCP_CLOSE pour la socket (`pair`).
    if p.etat_socket == EtatSocket::EnConnexion {
        p.etat_socket = if matches!(etat, Some(Etat::SynEnvoye | Etat::SynRecu | Etat::Fermee | Etat::TempsAttente)) {
            EtatSocket::EnDeconnexion
        } else {
            EtatSocket::Connectee
        };
    }
    if en_syn || (ecoute && arret & socket::ARRET_LECTURE != 0) {
        g.donnee().deconnecter(s);
        g.avec_court(|_, c| c.arret = 0);
        g.publier(|p, c| p.rafraichir(c));
        flux(s).file().reveiller_toutes();
        return Ok(());
    }
    if ecoute {
        return Ok(());
    }
    // TCP_CLOSE, TIME_WAIT compris (`pair`) : l'arrêt est noté, mais ENOTCONN.
    let connectee = matches!(&g.donnee().mode, Mode::Connexion(t) if !matches!(t.etat(), Etat::Fermee | Etat::TempsAttente));
    g.avec_court(|_, c| c.arret |= arret);
    if arret & socket::ARRET_LECTURE != 0
        && let Mode::Connexion(t) = &mut g.donnee().mode
    {
        t.fermer_lecture();
    }
    if arret & socket::ARRET_ECRITURE != 0 {
        let p = g.donnee();
        if let Mode::Connexion(t) = &mut p.mode {
            t.fermer_envoi();
            let _contexte = contexte::entrer();
            p.emettre();
            p.apres();
        }
    }
    g.publier(|p, c| p.rafraichir(c));
    flux(s).file().reveiller(0, 0);
    if connectee { Ok(()) } else { Err(-ENOTCONN) }
}

/// Le dernier `close`, différé (socket.rs) : une écoute réinitialise ses
/// filles ; une connexion envoie FIN, ou RST s'il reste des données non
/// lues ou SO_LINGER 0 ; la socket devient orpheline, et la table la garde
/// jusqu'à la fin de la connexion.
pub fn fermer(s: &Arc<Socket>) {
    let linger = s.appels.verrouiller().options.linger;
    let mut g = flux(s).posseder();
    // Une connexion : RST s'il reste des données non lues (RFC 2525,
    // mesuré) ou avec SO_LINGER 0 ; sinon FIN, et avec SO_LINGER d'un délai,
    // attendre au plus ce délai que le FIN soit acquitté
    // (`sk_stream_wait_close`), avant d'en faire une orpheline.
    let mut attendre = false;
    {
        let p = g.donnee();
        if let Mode::Connexion(t) = &mut p.mode {
            if t.lisibles() > 0 {
                t.avorter_sur_donnees();
            } else if linger.0 && linger.1 == 0 {
                t.avorter();
            } else {
                t.fermer_envoi();
                attendre = linger.0;
            }
            let _contexte = contexte::entrer();
            p.emettre();
            p.apres();
        }
    }
    if attendre {
        g.publier(|p, c| p.rafraichir(c));
        let echeance = maintenant().saturating_add(linger.1.saturating_mul(1_000_000_000 / super::socket::HZ));
        let _ = g.attendre(flux(s).file(), Sommeil::Interruptible, Some(echeance), |c| {
            !matches!(c.etat, Some(Etat::FinAttente1 | Etat::Fermeture | Etat::DernierAck))
        });
    }
    let p = g.donnee();
    let _contexte = contexte::entrer();
    let ip = Ip::de(&p.options);
    match &mut p.mode {
        Mode::Neuve => {
            if p.adresses.lie && let Some(t) = TABLE.verrouiller().as_mut() {
                t.retirer(p.numero);
            }
            p.desarmer();
            p.hors_table = true;
        }
        Mode::Ecoute { filles, .. } => {
            arreter_les_filles(filles, ip, p.options.hors_connexion.hachage);
            if let Some(t) = TABLE.verrouiller().as_mut() {
                t.retirer(p.numero);
            }
            p.desarmer();
            p.hors_table = true;
        }
        Mode::Connexion(t) => {
            // Orpheline : personne n'attend plus la fin, elle abandonnera
            // plus tôt (`tcp_orphan_retries`), et plus personne ne lira.
            t.reglages.orpheline = true;
            t.attachee = false;
            t.fermer_lecture();
            if !p.hors_table {
                p.orpheline = true;
                ORPHELINES.fetch_add(1, Ordering::Relaxed);
            }
            p.emettre();
            p.apres();
            if t_ferme(p) && !p.hors_table {
                if let Some(tb) = TABLE.verrouiller().as_mut() {
                    tb.retirer(p.numero);
                }
                p.desarmer();
                p.quitter_la_table();
            }
        }
    }
    // La socket n'a plus de descripteur : son groupe SO_REUSEPORT est oublié, même
    // si sa connexion continue (`sk_destruct` ; plus personne ne peut le lire).
    if let Some(t) = TABLE.verrouiller().as_mut() {
        t.detruire(p.numero);
    }
    drop(_contexte);
    g.publier(|p, c| p.rafraichir(c));
}

/// Les filles d'une écoute qui s'arrête (`inet_csk_listen_stop`) : coupées, rendues.
/// Celles de la file d'accept reçoivent un RST (`inet_child_forget`, `tcp_disconnect`) ;
/// pas une fille encore en SYN_RECEIVED : chez Linux, une demande, qui s'en va sans
/// rien dire à son prochain minuteur (`reqsk_timer_handler`) ; l'ACK qui arrivera
/// trouvera le RST d'un port fermé.
fn arreter_les_filles(filles: &mut VecDeque<Fille>, ip: Ip, hachage_ecoute: u32) {
    for f in filles.iter_mut() {
        if f.tcb.etat() != Etat::SynRecu {
            f.tcb.avorter();
            f.emettre(ip, None, hachage_ecoute);
        }
        if let Some(t) = TABLE.verrouiller().as_mut() {
            t.retirer(f.numero);
        }
    }
    filles.clear();
}

/// La connexion est-elle finie ? TIME_WAIT compris : sa socket est alors déjà à TCP_CLOSE
/// (`tcp_time_wait`, `tcp_done`).
fn t_ferme(p: &Partie) -> bool {
    matches!(&p.mode, Mode::Connexion(t) if matches!(t.etat(), Etat::Fermee | Etat::TempsAttente))
}

/// Ce qu'on peut faire de la socket sans attendre (`tcp_poll`) : aussi
/// POLLERR quand sa file d'erreurs n'est pas vide (les horodatages
/// d'émission), sauf pour une écoute (`inet_csk_listen_poll`, avant) ; jamais
/// POLLPRI pour elle, même avec SO_SELECT_ERR_QUEUE (mesuré : 0x8).
pub fn sonder(s: &Socket) -> u32 {
    let file_d_erreurs = if s.reception.verrouiller().erreurs.is_empty() { 0 } else { POLLERR };
    flux(s).court(|c| {
        let m = masque(c) | if c.ecoute { 0 } else { file_d_erreurs };
        // Pas écrivable : la connexion devra le savoir (`tcp_poll`, SOCK_NOSPACE), et O_ASYNC aussi.
        if m & POLLOUT == 0 && !c.ecoute && !matches!(c.etat, Some(Etat::SynEnvoye | Etat::SynRecu)) {
            c.sans_place = true;
            // Sous le verrou court, que prend aussi qui rend de la place : la
            // revue derrière le drapeau trouve le même masque.
            flux(s).asynchrone.marquer_sans_place(|| masque(c) & POLLOUT == 0);
        }
        m
    })
}

/// Le masque de `tcp_poll`, d'après le premier étage.
fn masque(c: &Premier) -> u32 {
    use socket::{ARRET_ECRITURE, ARRET_LECTURE, POLLRDHUP};
    if c.ecoute {
        return if c.pretes > 0 { POLLIN | POLLRDNORM } else { 0 };
    }
    let mut m = 0;
    // TIME_WAIT est, pour le programme, une socket fermée (Linux : la
    // connexion passée à sa petite structure, la socket en TCP_CLOSE).
    let fermee = matches!(c.etat, None | Some(Etat::Fermee | Etat::TempsAttente));
    let arret_total = c.arret == ARRET_LECTURE | ARRET_ECRITURE;
    // POLLHUP : les deux sens arrêtés, ou la socket fermée (une neuve
    // compte : mesuré, POLLOUT | POLLHUP).
    if arret_total || fermee {
        m |= POLLHUP;
    }
    // Une connexion morte (un RST, un refus, un abandon) a ses deux sens
    // arrêtés (`tcp_done` : SHUTDOWN_MASK) ; un connect BLOQUANT qui échoue
    // la remet neuve (`tcp_disconnect`), sans eux.
    if c.arret & ARRET_LECTURE != 0 || c.fin_recue || c.etat == Some(Etat::Fermee) {
        m |= POLLIN | POLLRDNORM | POLLRDHUP;
    }
    if !matches!(c.etat, Some(Etat::SynEnvoye | Etat::SynRecu)) {
        // SO_RCVLOWAT (`tcp_epollin_ready`) : assez d'octets, ou une
        // fenêtre presque fermée.
        if c.lisibles > 0 && (c.lisibles >= c.rcvlowat || c.fenetre_basse) {
            m |= POLLIN | POLLRDNORM;
        }
        if c.arret & ARRET_ECRITURE == 0 {
            // La file d'envoi sous SO_SNDBUF, le libre au moins sa moitié
            // (`__sk_stream_is_writeable`).
            if fermee || c.ecrivable {
                m |= POLLOUT | POLLWRNORM;
            }
        } else {
            m |= POLLOUT | POLLWRNORM;
        }
    }
    if c.urgent {
        m |= POLLPRI;
    }
    if c.erreur != 0 {
        m |= POLLERR;
    }
    m
}

/// L'erreur en attente seule, lue et effacée (`sock_error`) : sans l'erreur douce d'un ICMP,
/// que SO_ERROR y ajoute (`prendre_erreur`).
pub fn prendre_erreur_seule(s: &Socket) -> i32 {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    let e = match &mut p.mode {
        Mode::Connexion(t) => t.prendre_erreur(),
        _ => core::mem::take(&mut p.erreur_seule),
    };
    g.publier(|p, c| p.rafraichir(c));
    e
}

/// Repose l'erreur `erreur`, que l'appel suivant rendra (recvmmsg).
pub fn poser_erreur(s: &Socket, erreur: i32) {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    match &mut p.mode {
        Mode::Connexion(t) => t.poser_erreur(erreur),
        _ => p.erreur_seule = erreur,
    }
    g.publier(|p, c| p.rafraichir(c));
}

/// SO_ERROR : l'erreur en attente, lue et effacée.
pub fn prendre_erreur(s: &Socket) -> i32 {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    let e = match &mut p.mode {
        Mode::Connexion(t) => t.prendre_erreur_so(),
        _ => core::mem::take(&mut p.erreur_seule),
    };
    g.publier(|p, c| p.rafraichir(c));
    e
}

/// Les octets à lire (FIONREAD), ceux pas encore acquittés et pas
/// encore envoyés (SIOCOUTQ, SIOCOUTQNSD), et la lecture à la marque
/// urgente (SIOCATMARK). Une écoute : EINVAL.
pub fn files(s: &Socket) -> Result<(usize, usize, usize, bool), i64> {
    let mut g = flux(s).posseder();
    match &g.donnee().mode {
        Mode::Connexion(t) => Ok((t.lisibles_fionread(), t.non_acquittes(), t.non_envoyes(), t.a_la_marque())),
        Mode::Ecoute { .. } => Err(-EINVAL),
        // Ce que la socket garde des numéros d'une connexion passée (0 pour une neuve).
        Mode::Neuve => {
            let r = &g.donnee().options.hors_connexion;
            Ok((0, r.non_acquittes() as usize, r.non_envoyes() as usize, false))
        }
    }
}

/// Lit ou change les options de SOL_TCP sous la possession ; puis ce que
/// le changement fait partir (TCP_NODELAY, TCP_CORK retiré), et les
/// minuteurs (le keepalive).
pub fn avec_options<R>(s: &Socket, f: impl FnOnce(&mut OptionsTcp, Option<&mut Tcb<Paquet>>) -> R) -> R {
    avec_options_et_route(s, false, f)
}

/// Le même ; avec `oublier_la_route`, la route gardée de la connexion est
/// oubliée sous la même possession (`sk_dst_reset` : SO_DONTROUTE posé ou
/// retiré, un IP_TOS qui change) : IP_MTU dit ENOTCONN jusqu'au segment
/// suivant qui en trouve une (mesuré).
pub fn avec_options_et_route<R>(s: &Socket, oublier_la_route: bool, f: impl FnOnce(&mut OptionsTcp, Option<&mut Tcb<Paquet>>) -> R) -> R {
    posseder_les_options(s, oublier_la_route, |op, t, _| f(op, t))
}

/// Le corps d'`avec_options_et_route` et de `copies_changees` : `f` reçoit aussi le miroir
/// d'une écoute.
fn posseder_les_options<R>(s: &Socket, oublier_la_route: bool,
                           f: impl FnOnce(&mut OptionsTcp, Option<&mut Tcb<Paquet>>, Option<&mut socket::Options>) -> R)
                           -> R {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    p.route_oubliee |= oublier_la_route;
    let (tcb, miroir) = match &mut p.mode {
        Mode::Connexion(t) => (Some(&mut **t), None),
        Mode::Ecoute { ecoute, .. } => (None, Some(&mut ecoute.miroir)),
        Mode::Neuve => (None, None),
    };
    let r = f(&mut p.options, tcb, miroir);
    let _contexte = contexte::entrer();
    p.emettre();
    p.apres();
    drop(_contexte);
    g.publier(|p, c| p.rafraichir(c));
    r
}

/// La fin d'un sendfile vers la socket (`tcp_splice_eof`) : ce que la
/// dernière ronde, envoyée avec MSG_MORE, a gardé part selon les règles
/// ordinaires (Nagle, TCP_CORK : le `tcp_push` d'un envoi sans MSG_MORE),
/// par le chemin d'un changement d'options qui ne change rien.
pub fn fin_d_episse(s: &Socket) {
    avec_options(s, |_, t| {
        if let Some(t) = t {
            t.plus_a_venir = false;
        }
    });
}

/// Une option de SOL_SOCKET ou de SOL_IP dont TCP garde une copie a changé (TCP émet et
/// reçoit sans le `Mutex` des appels) : `f` pose cette copie d'après les options de la
/// socket `o`, lues sous la possession, qui range les changements : deux setsockopt à la
/// fois ne peuvent pas y laisser le plus ancien (le dernier à posséder voit les deux ; Linux
/// pose et applique sous le même `lock_sock`). Le miroir d'une écoute est pris de la même
/// lecture, sous la même possession, où naissent aussi ses filles : chacune copie les deux
/// d'avant ou les deux d'après. Écarté : laisser le miroir à `options_changees`, après le
/// retour de l'option, dans une autre possession : une fille née entre les deux garderait
/// toute sa vie la copie de TCP nouvelle et le miroir ancien (getsockopt(SO_KEEPALIVE) à 0
/// pendant que ses sondes partent) ; Linux n'en a qu'une, que `sk_clone_lock` prend d'un coup.
/// Ordre : la possession, puis le `Mutex` (celui de TCP) ; les appelants l'ont rendu.
pub fn copies_changees(s: &Socket, oublier_la_route: bool, f: impl FnOnce(&socket::Options, &mut OptionsTcp, Option<&mut Tcb<Paquet>>)) {
    posseder_les_options(s, oublier_la_route, |op, t, miroir| {
        let o = s.appels.verrouiller().options;
        f(&o, op, t);
        if let Some(m) = miroir {
            *m = o;
        }
    });
}

/// SO_KEEPALIVE, SO_OOBINLINE ou SO_DONTROUTE a changé : la connexion en
/// tient compte (le keepalive armé ou arrêté ; SO_DONTROUTE, la portée des
/// routes de ses segments suivants, `Ip::de`, et sa route gardée oubliée,
/// `oublier_la_route`).
pub fn options_socket_changees(s: &Socket, oublier_la_route: bool) {
    copies_changees(s, oublier_la_route, |o, op, t| {
        (op.keepalive, op.oobinline, op.dontroute) = (o.keepalive, o.oobinline, o.dontroute);
        if let Some(t) = t {
            t.regler(op.reglages(t.reglages.orpheline), maintenant());
        }
    });
}

/// Une option de SOL_SOCKET ou de SOL_IP a pu changer (setsockopt, appels_reseau.rs) : une
/// écoute en garde le miroir (`Mode::Ecoute`), que copient ses filles à leur naissance (celles
/// dont TCP garde une copie l'ont déjà mis à jour : `copies_changees`). Relu
/// sous la possession, qui range les changements : deux setsockopt à la fois ne peuvent pas
/// y laisser le plus ancien (chacun relit après le sien, le dernier à posséder voit les deux).
/// Linux n'en a pas besoin : `sk_clone_lock` copie la socket elle-même, sous le verrou de
/// l'écoute que prend aussi son setsockopt (`lock_sock`) ; nos options sont sous un `Mutex`
/// qui dort, que le contexte du réseau ne peut pas prendre.
pub fn options_changees(s: &Socket) {
    let mut g = flux(s).posseder();
    if let Mode::Ecoute { ecoute, .. } = &mut g.donnee().mode {
        ecoute.miroir = s.appels.verrouiller().options;
    }
}

/// SO_SNDBUF de la connexion, qui grandit (`tcp_sndbuf_expand`) ; sans
/// connexion, celui de la socket.
pub fn sndbuf(s: &Socket) -> u32 {
    let mut g = flux(s).posseder();
    match &g.donnee().mode {
        Mode::Connexion(t) => t.sndbuf.min(i32::MAX as usize) as u32,
        _ => s.sndbuf.load(Ordering::Relaxed),
    }
}

/// SO_MEMINFO d'une socket TCP (`sk_get_meminfo`) : la réception gardée par
/// le flux, en taille vraie (les files de lecture et hors d'ordre : avec la
/// file d'erreurs, que compte l'appelant, le `sk_rmem_alloc`) ; ce que la
/// carte n'a pas fini d'envoyer (`sk_wmem_alloc`, la `Retenue`) ; la file
/// d'envoi (`sk_wmem_queued`, `Tcb::memoire_envoi`) ; la file `backlog`
/// (`sk_backlog.len`), lue avant de posséder la socket, qui la viderait ;
/// l'avance de sa réserve (`sk_forward_alloc`, négative quand des pages de
/// MSG_ZEROCOPY ont été chargées sans prévision). Une écoute ne garde rien :
/// ses filles sont à elles.
pub fn memoire(s: &Socket) -> ([usize; 4], i64) {
    let backlog = s.flux.as_ref().map_or(0, |f| f.taille_backlog());
    let mut g = flux(s).posseder();
    let p = g.donnee();
    let (reception, envoi, avance) = match &p.mode {
        Mode::Connexion(t) => (t.memoire_du_flux(), t.memoire_envoi(), t.reserve.avance()),
        _ => (0, 0, 0),
    };
    ([reception, p.retenue.octets(), envoi, backlog], avance)
}

/// Pour l'auto-test : la source et le port, SND.UNA et SND.NXT d'une connexion.
pub fn numeros_de(s: &Socket) -> Option<([u8; 4], u16, u32, u32)> {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    let Mode::Connexion(t) = &p.mode else { return None };
    let (una, nxt, _) = t.numeros();
    Some((p.adresses.source, p.adresses.port, una, nxt))
}

/// Pour l'auto-test : TCP_MAXSEG et `tcpi_pmtu`.
pub fn mss_et_pmtu(s: &Socket) -> Option<(u16, u32)> {
    avec_options(s, |_, t| t.map(|t| (t.mss(), t.info(maintenant()).pmtu)))
}

/// Pour l'auto-test : TCP_MAXSEG et TCP_INFO d'une connexion.
pub fn mss_et_info(s: &Socket) -> Option<(u16, itcp::Info)> {
    avec_options(s, |_, t| t.map(|t| (t.mss(), t.info(maintenant()))))
}

/// Pour l'auto-test : les demandes d'une écoute, ses filles encore en SYN_RECEIVED (celles que la file des
/// demandes compte).
pub fn demandes_de(s: &Socket) -> Option<usize> {
    let mut g = flux(s).posseder();
    let Mode::Ecoute { filles, .. } = &g.donnee().mode else { return None };
    Some(filles.iter().filter(|f| !f.prete()).count())
}

/// Pour l'auto-test : `tcpi_advmss`.
pub fn advmss_de(s: &Socket) -> Option<u32> {
    avec_options(s, |_, t| t.map(|t| t.info(maintenant()).advmss))
}

/// IP_MTU d'une connexion (`dst_mtu`), par sa liaison ; None : pas de
/// connexion, ou sa route oubliée (ENOTCONN : `sk_dst_get` nul).
pub fn mtu_du_chemin(s: &Socket) -> Option<u32> {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    if !matches!(p.mode, Mode::Connexion(_)) || p.route_oubliee {
        return None;
    }
    ipv4::router(p.adresses.distante, p.options.interface, Ip::de(&p.options).portee).ok().map(|(c, d)| ipv4::mtu_vers(&c, d))
}

/// SO_RCVBUF, qui grandit de même (reception.rs).
pub fn rcvbuf(s: &Socket) -> u32 {
    let mut g = flux(s).posseder();
    match &g.donnee().mode {
        Mode::Connexion(t) => t.rcvbuf.min(i32::MAX as usize) as u32,
        _ => s.rcvbuf.load(Ordering::Relaxed),
    }
}

/// `tcp_set_rcvlowat` (SO_RCVLOWAT) : borné par la moitié de SO_RCVBUF fixé, sinon de
/// `tcp_rmem[2]` ; et SO_RCVBUF grandit pour le tenir, sauf s'il est fixé. Rend le seuil.
pub fn poser_rcvlowat(s: &Socket, v: u32) -> u32 {
    avec_options(s, |op, t| {
        let lu = match t {
            Some(t) => t.poser_rcvlowat(v),
            None => {
                let plafond = if op.rcvbuf_fixe { s.rcvbuf.load(Ordering::Relaxed) >> 1 } else { RECEPTION_MAX.load(Ordering::Relaxed) as u32 >> 1 };
                let val = v.min(plafond);
                // Le rapport de départ : 50 % (`tcp_space_from_win`).
                if !op.rcvbuf_fixe && val.saturating_mul(2) > s.rcvbuf.load(Ordering::Relaxed) {
                    s.rcvbuf.store(val.saturating_mul(2), Ordering::Relaxed);
                }
                val.max(1)
            }
        };
        op.rcvlowat = lu;
        lu
    })
}

/// Une ligne de /proc/net/tcp, complétée à 149 colonnes (le `seq_setwidth`
/// de Linux), dans un tampon de la pile (une allocation ne doit pas pouvoir
/// faire paniquer le noyau).
struct LigneProc {
    octets: [u8; 160],
    longueur: usize,
}

impl core::fmt::Write for LigneProc {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(149 - self.longueur);
        self.octets[self.longueur..self.longueur + n].copy_from_slice(&s.as_bytes()[..n]);
        self.longueur += n;
        Ok(())
    }
}

/// Une adresse comme la montre /proc/net : le mot gros-boutiste lu comme
/// un nombre de la machine.
fn hexa(a: [u8; 4]) -> u32 {
    u32::from_le_bytes(a)
}

/// Des nanosecondes en `clock_t` (USER_HZ, 100 par seconde).
fn clock_t(ns: u64) -> u64 {
    ns / 10_000_000
}

/// L'entrée de la table des ports que montre une ligne de /proc/net/tcp : son rang, son numéro,
/// son lien et ce qu'elle désigne.
type EntreeProc = (u64, u64, Lien, Option<Cible>);

/// La première entrée de rang `rang` ou plus (`ports_tcp::Table::suivante`).
fn entree_proc(rang: u64) -> Option<EntreeProc> {
    TABLE.verrouiller().as_ref()?.suivante(rang).map(|(r, n, l, o)| (r, n, l, o.cloned()))
}

/// L'entrée est-elle encore celle qu'on a lue ? À demander en tenant la socket (ou l'écoute d'une
/// fille) : une entrée ne change que sous cette possession. Sinon, entre la lecture de la table et
/// la possession, elle est partie, passée en TIME_WAIT, ou sa fille acceptée.
fn meme_entree(e: &EntreeProc) -> bool {
    entree_proc(e.0).is_some_and(|f| {
        (f.0, f.1, f.2.sorte) == (e.0, e.1, e.2.sorte) && matches!(f.3, Some(Cible::Fille(..))) == matches!(e.3, Some(Cible::Fille(..)))
    })
}

/// La ligne de /proc/net/tcp où en est `curseur` (`tcp4_seq_show`), et le curseur de la
/// suivante : l'en-tête (0), puis les écoutes, les connexions (les filles d'une écoute comprises)
/// et les TIME_WAIT, dans l'ordre de la table des ports, aux trois formats de Linux
/// (`get_tcp4_sock`, `get_openreq4`, `get_timewait4_sock`). Les adresses de noyau (`%pK`) sont
/// des zéros, ce que voit un programme sans CAP_SYSLOG. None : il n'y en a plus.
///
/// Le curseur dit où reprendre dans la table, par rang (`suivante` dit pourquoi pas un compte
/// d'entrées) : le rang de la prochaine entrée, plus un (0 : l'en-tête). Ses seize bits bas gardent
/// le numéro de la ligne (`sl`, modulo 65 536 : plus que la table n'a de places), qui compte les
/// lignes montrées ; les 48 bits du rang ne reviendront jamais à zéro.
pub fn ligne_proc(curseur: u64, sortie: &mut dyn core::fmt::Write) -> Result<Option<u64>, core::fmt::Error> {
    use core::fmt::Write;
    let mut l = LigneProc { octets: [b' '; 160], longueur: 0 };
    let (rang, sl) = (curseur >> 16, curseur & 0xffff);
    let suivant = if rang == 0 {
        l.write_str("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode")?;
        1 << 16
    } else {
        // L'entrée, prise sous le verrou de la table ; ce qu'on en montre, après (sa possession
        // peut faire dormir). Changée entre les deux, on la relit : elle est partie, ou une autre
        // tâche vient de la faire avancer.
        loop {
            let Some(e) = entree_proc(rang - 1) else { return Ok(None) };
            l = LigneProc { octets: [b' '; 160], longueur: 0 };
            write!(l, "{:4}: ", sl)?;
            if montrer(&mut l, &e)? {
                break (e.0 + 2) << 16 | (sl + 1) & 0xffff;
            }
        }
    };
    while l.longueur < 149 {
        l.longueur += 1;
    }
    sortie.write_str(core::str::from_utf8(&l.octets[..l.longueur]).unwrap_or(""))?;
    sortie.write_char('\n')?;
    Ok(Some(suivant))
}

/// Ce qu'une ligne de /proc/net/tcp dit de l'entrée `e`, après son numéro. false : elle a changé
/// depuis qu'on l'a lue (`meme_entree`).
fn montrer(l: &mut LigneProc, e: &EntreeProc) -> Result<bool, core::fmt::Error> {
    use core::fmt::Write;
    let (_, numero, lien, objet) = e;
    write!(l, "{:08X}:{:04X} {:08X}:{:04X} ", hexa(lien.adresse), lien.port, hexa(lien.distante), lien.port_distant)?;
    let maintenant = maintenant();
    match (lien.sorte, objet) {
        (Sorte::TempsAttente, _) => {
            let t = TW.verrouiller().iter().find(|t| t.numero == *numero).copied();
            let (etat, reste) = t.map_or((6, 0), |t| (if t.regles.fin_attente2 { 5 } else { 6 }, t.echeance.saturating_sub(maintenant)));
            write!(l, "{:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x}", etat, 0, 0, 3, clock_t(reste), 0, 0, 0, 0, 1, 0)?;
        }
        (_, Some(Cible::Socket(s))) => {
            let mut g = flux(s).posseder();
            if !meme_entree(e) {
                return Ok(false);
            }
            let inode = s.inode.load(Ordering::Relaxed);
            match &g.donnee().mode {
                Mode::Ecoute { filles, .. } => {
                    let pretes = filles.iter().filter(|f| f.prete()).count();
                    write!(l, "{:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x} {} {} {} {} {}",
                           10, 0, pretes, 0, 0, 0, s.uid, 0, inode, 1, 0, clock_t(itcp::RTO_INITIAL), 0, 0, itcp::CWND_INITIALE, 0)?;
                }
                Mode::Connexion(t) => ligne_connexion(l, t, maintenant, s.uid, inode)?,
                Mode::Neuve => write!(l, "{:02X}", 7)?,
            }
        }
        (_, Some(Cible::Fille(ecoute, num))) => {
            let mut g = flux(ecoute).posseder();
            if !meme_entree(e) {
                return Ok(false);
            }
            if let Mode::Ecoute { filles, .. } = &g.donnee().mode
                && let Some(f) = filles.iter().find(|f| f.numero == *num)
            {
                if f.tcb.etat() == Etat::SynRecu {
                    let i = f.tcb.info(maintenant);
                    write!(l, "{:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x}", 3, 0, 0, 1,
                           clock_t(i.t_retrans.unwrap_or(0)), i.retransmissions, ecoute.uid, 0, 0, 0, 0)?;
                } else {
                    ligne_connexion(l, &f.tcb, maintenant, ecoute.uid, 0)?;
                }
            }
        }
        _ => {}
    }
    Ok(true)
}

/// La fin d'une ligne de /proc/net/tcp pour une connexion
/// (`get_tcp4_sock`) : l'état, les files, le minuteur (1 : la
/// retransmission, 4 : la sonde, 2 : le keepalive), les retransmissions,
/// l'utilisateur, les sondes, l'inode, le RTO et l'ATO, les ACK rapides et
/// le ping-pong, la fenêtre de congestion et le seuil (-1 au démarrage
/// lent du début).
fn ligne_connexion(l: &mut LigneProc, t: &Tcb<Paquet>, maintenant: u64, uid: u32, inode: u32) -> core::fmt::Result {
    use core::fmt::Write;
    let i = t.info(maintenant);
    let (minuteur, quand) = match (i.t_retrans, i.t_keepalive) {
        (Some(q), _) => (if i.sonde { 4 } else { 1 }, q),
        (None, Some(q)) => (2, q),
        _ => (0, 0),
    };
    let ssthresh = if i.demarrage_lent { -1 } else { i.ssthresh as i64 };
    write!(l, "{:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x} {} {} {} {} {}",
           i.etat, t.a_acquitter(), t.en_reception(), minuteur, clock_t(quand), i.retransmissions, uid, i.sondes, inode, 1, 0,
           clock_t(i.rto as u64 * 1000), clock_t(i.ato as u64 * 1000), i.ack_rapides << 1 | u32::from(i.pingpong), i.cwnd, ssthresh)
}

/// La socket écoute-t-elle (SO_ACCEPTCONN) ?
pub fn ecoute(s: &Socket) -> bool {
    flux(s).court(|c| c.ecoute)
}

/// Une écoute : ses filles prêtes, et la longueur de sa file (TCP_INFO).
pub fn file_d_ecoute(s: &Socket) -> (u32, u32) {
    flux(s).court(|c| (c.pretes as u32, c.file as u32))
}

/// Quelqu'un attend-il sur une socket TCP (le détecteur d'interblocage) ?
pub fn attentes() -> usize {
    let mut n = 0;
    if let Some(t) = TABLE.verrouiller().as_ref() {
        t.pour_chaque(|_, _, o| {
            if let Some(Cible::Socket(s)) = o
                && let Some(f) = s.flux.as_ref()
            {
                n += f.file().active() as usize;
            }
        });
    }
    n
}

/// SO_BINDTODEVICE ou SO_BINDTOIFINDEX (`sock_bindtoindex_locked`), sous la
/// possession de la socket (le `lock_sock` de Linux), puis son `Mutex` : `poser`
/// vérifie et pose la liaison dans ses options. Puis la table l'apprend (Linux
/// la lit sur la socket à chaque recherche et à chaque conflit, son écoute ou
/// sa connexion comprises), ses segments suivants partent par elle (sa
/// copie : chacun cherche sa route), et sa route gardée est oubliée
/// (`sk_dst_reset`).
pub fn lier_a_une_interface(s: &Socket, poser: impl FnOnce(&mut socket::Inet) -> Result<u32, i64>) -> Result<(), i64> {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    let k = poser(&mut s.appels.verrouiller())?;
    if let Some(t) = TABLE.verrouiller().as_mut() {
        t.changer_interface(p.numero, k);
    }
    p.options.interface = k;
    p.route_oubliee = true;
    Ok(())
}

/// SO_REUSEADDR ou SO_REUSEPORT a changé : la table le lit au moment des
/// conflits.
pub fn reutilisation_changee(s: &Socket, inet: &socket::Inet) {
    if let Some(t) = TABLE.verrouiller().as_mut() {
        t.reutiliser(s.numero, inet.options.reuseaddr, inet.options.reuseport);
    }
}

/// SO_INCOMING_CPU (`reuseport_update_incoming_cpu`) : comme pour UDP
/// (udp.rs, `processeur_change`), sous le verrou de la table.
pub fn processeur_change(s: &Socket, v: i32) {
    let mut t = TABLE.verrouiller();
    let ancien = s.processeur.swap(v, Ordering::Relaxed);
    if let Some(t) = t.as_mut() {
        t.processeur_change(s.numero, ancien, v);
    }
}

/// SO_ATTACH_REUSEPORT_CBPF (ports_tcp, inet::groupes) : rend l'ancien
/// programme, à rendre hors du verrou. Sous le `Mutex` des appels.
pub fn attacher_programme(s: &Socket, inet: &socket::Inet, f: Arc<Filtre>) -> Result<Option<Arc<Filtre>>, RefusDeGroupe> {
    match TABLE.verrouiller().as_mut() {
        Some(t) => t.attacher_programme(s.numero, f, inet.options.reuseport, s.processeur.load(Ordering::Relaxed)),
        None => Err(RefusDeGroupe::Invalide),
    }
}

/// SO_DETACH_REUSEPORT_BPF (ports_tcp, inet::groupes).
pub fn detacher_programme(s: &Socket, inet: &socket::Inet) -> Result<Arc<Filtre>, RefusDeGroupe> {
    match TABLE.verrouiller().as_mut() {
        Some(t) => t.detacher_programme(s.numero, inet.options.reuseport),
        None => Err(RefusDeGroupe::Invalide),
    }
}

/// SO_TXREHASH a changé : la connexion le suit dès son prochain RTO, une
/// écoute le donne à ses filles (`sk_clone_lock` le recopie). Relu sous la
/// possession, comme `options_socket_changees` : la connexion et getsockopt
/// voient le même (Linux n'en a qu'une copie, `sk_txrehash`). Une demande
/// (une fille en SYN_RECEIVED) n'en a pas à elle : son SYN-ACK renvoyé suit
/// celui de l'écoute au moment du renvoi (`tcp_rtx_synack` lit
/// `sk_txrehash` de l'écoute) ; une fille née garde le sien.
pub fn txrehash_change(s: &Socket) {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    let o = s.appels.verrouiller().options;
    let oui = o.txrehash != 0;
    p.options.txrehash = oui;
    match &mut p.mode {
        Mode::Connexion(t) => t.txrehash = oui,
        Mode::Ecoute { filles, ecoute } => {
            // Le miroir de la même lecture (voir `copies_changees`).
            ecoute.miroir = o;
            for f in filles.iter_mut().filter(|f| f.tcb.etat() == Etat::SynRecu) {
                f.tcb.txrehash = oui;
            }
        }
        Mode::Neuve => {}
    }
}

/// SO_MAX_PACING_RATE (`sk_setsockopt`) : le plafond `max` (déjà dans la socket) vaut
/// pour la connexion, qui borne aussitôt son débit et le suit au segment suivant ; sans
/// connexion, pour le débit que la socket garde (TCP_INFO le montre). Les filles d'une
/// écoute le prennent à leur naissance (inet::tcp::Heritage). Un plafond fini allume le
/// rythme interne, pour toujours.
pub fn plafonner_le_rythme(s: &Socket, max: u64) {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    p.options.rythme_interne |= max != itcp::PACING_MAX;
    let interne = p.options.rythme_interne;
    match &mut p.mode {
        Mode::Connexion(t) => t.poser_rythme(max, interne),
        Mode::Ecoute { .. } | Mode::Neuve => p.options.hors_connexion.plafonner(max),
    }
}

/// SO_CNX_ADVICE 1 (appels_reseau.rs, `conseil_negatif`) : d'abord un autre
/// hachage du flux (`sk_rethink_txhash`), s'il en a un et que SO_TXREHASH le
/// permet : celui de la connexion (inet), ou, sans connexion, celui que la
/// socket garde de la dernière (ses RST d'écoute le portent), tiré au hasard
/// comme chez Linux (`net_tx_rndhash`). Puis la route de la connexion est
/// oubliée si elle expire, c'est-à-dire si une MTU apprise mène vers le pair
/// (`ipv4_negative_advice`) ; le segment suivant en cherche une autre.
pub fn conseil_negatif(s: &Socket) {
    let mut g = flux(s).posseder();
    let p = g.donnee();
    match &mut p.mode {
        Mode::Connexion(t) => t.conseil_negatif(),
        Mode::Ecoute { .. } | Mode::Neuve => {
            let h = &mut p.options.hors_connexion.hachage;
            if *h != 0 && p.options.txrehash {
                *h = crate::aleatoire::u32().max(1);
            }
        }
    }
    if matches!(p.mode, Mode::Connexion(_)) && ipv4::mtu_apprise(p.adresses.distante) {
        p.route_oubliee = true;
    }
}

/// SO_RCVBUF, SO_SNDBUF ou SO_BUF_LOCK a changé (`sndbuf_change`,
/// `rcvbuf_change` : les tailles qui ont changé) : la connexion suit les
/// verrous des tampons de la socket (socket::VERROU_SNDBUF, VERROU_RCVBUF)
/// et ses tailles, relus sous la possession (`copies_changees`). Un SO_SNDBUF verrouillé ne grandit plus de
/// lui-même, un SO_RCVBUF verrouillé non plus, et borne l'échelle de
/// fenêtre de la connexion à venir ; SO_BUF_LOCK peut les déverrouiller,
/// et la connexion recommence à les faire grandir (`tcp_sndbuf_expand`,
/// `tcp_rcvbuf_grow` regardent `sk_userlocks` à chaque fois).
pub fn tampons_changes(s: &Socket, sndbuf_change: bool, rcvbuf_change: bool) {
    copies_changees(s, false, |o, op, t| {
        let verrous = o.verrous_tampons;
        let (r, e) = (s.rcvbuf.load(Ordering::Relaxed) as usize, s.sndbuf.load(Ordering::Relaxed) as usize);
        let (sndbuf_fixe, rcvbuf_fixe) = (verrous & super::socket::VERROU_SNDBUF != 0, verrous & super::socket::VERROU_RCVBUF != 0);
        op.sndbuf_fixe = sndbuf_fixe;
        op.rcvbuf_fixe = rcvbuf_fixe;
        if let Some(t) = t {
            // Seulement la taille qui a changé : l'autre a pu grandir depuis.
            if rcvbuf_change {
                t.rcvbuf = r;
            }
            if sndbuf_change {
                t.sndbuf = e;
            }
            t.rcvbuf_fixe = rcvbuf_fixe;
            t.sndbuf_fixe = sndbuf_fixe;
        }
    });
}
