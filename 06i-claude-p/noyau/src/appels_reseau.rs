//! Les appels système des sockets (net/socket.c), et ce que font read,
//! write, ioctl sur une socket (le `socket_file_ops` de Linux).
//!
//! Chaque appel suit l'ordre de Linux, parce qu'un programme voit l'ordre
//! des vérifications dans ses erreurs : d'abord ce que vérifie net/socket.c
//! (les drapeaux, le descripteur : EBADF, puis ENOTSOCK ; les adresses
//! copiées comme `move_addr_to_kernel`, 128 octets au plus), puis la
//! famille (af_inet.c), puis le protocole (udp.rs). Ce qui touche la
//! mémoire du programme est ici ; les règles des sockets sont dans
//! reseau/socket.rs et reseau/udp.rs, qui ne copient jamais rien
//! eux-mêmes (on leur passe de quoi le faire : une adresse déjà copiée, une
//! fonction qui copie la charge).
//!
//! Les familles : AF_INET (UDP, ping, et TCP depuis 6h) et AF_UNIX (6h,
//! reseau/unix.rs) ; une autre rend EAFNOSUPPORT, comme un Linux qui ne
//! l'a pas compilée.

use crate::appels_fichiers::{self, FichierTenu, NumeroReserve, Prepare, installer_fichier};
use crate::copie_utilisateur::{copier_depuis_utilisateur, copier_vers_utilisateur};
use crate::descripteurs::{FichierOuvert, Prive, Sorte, Tenu};
use crate::partage::{Arc, ArcVide};
use crate::reseau::socket::{self, Protocole, Socket, AF_INET, ARRET_ECRITURE, ARRET_LECTURE, IPPROTO_IP, IPPROTO_MAX,
                            IPPROTO_ICMP, IPPROTO_UDP, NPROTO, RCVBUF_MIN, SNDBUF_MIN, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_MAX,
                            SOCK_NONBLOCK, SOCK_RAW, TAMPON_MAX};
use crate::reseau::datagramme::{self, Controle};
use crate::reseau::{filtre, ipv4, ping, tcp, udp, unix};
use crate::faillible::{self, VecFaillible};
use crate::{processus, temps, vfs};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use fichiers::tmpfs::Ouvert;
use formats::reseau::ipv4 as format_ipv4;

const EPERM: i64 = 1;
const ENOENT: i64 = 2;
const EBUSY: i64 = 16;
const EBADF: i64 = 9;
const EAGAIN: i64 = 11;
const ENOMEM: i64 = 12;
const EACCES: i64 = 13;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const ENFILE: i64 = 23;
const ENOTTY: i64 = 25;
const EDOM: i64 = 33;
const ERANGE: i64 = 34;
const ENODATA: i64 = 61;
const ENOTSOCK: i64 = 88;
const EMSGSIZE: i64 = 90;
const ENOPROTOOPT: i64 = 92;
const EPROTONOSUPPORT: i64 = 93;
const ESOCKTNOSUPPORT: i64 = 94;
const EOPNOTSUPP: i64 = 95;
const EAFNOSUPPORT: i64 = 97;
const ENOBUFS: i64 = 105;
const ENOTCONN: i64 = 107;
const EPIPE: i64 = 32;
const EPROTO: i64 = 71;
const EADDRNOTAVAIL: i64 = 99;

const O_RDWR: u32 = 2;
const O_NONBLOCK: u32 = 0o4000;

/// La plus longue adresse que copie un appel (`sizeof(struct
/// sockaddr_storage)`).
const ADRESSE_MAX: usize = 128;
/// SOCK_PACKET, la vieille façon d'AF_INET d'ouvrir une socket « paquet » :
/// Linux la renvoie à AF_PACKET.
const SOCK_PACKET: i32 = 10;

// Les drapeaux de sendmsg et recvmsg.
const MSG_OOB: u64 = 1;
const MSG_TRUNC: u32 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_CTRUNC: u32 = 0x08;
const MSG_ERRQUEUE: u64 = 0x2000;
const MSG_WAITFORONE: u64 = 0x10000;
const MSG_CMSG_COMPAT: u64 = 0x8000_0000;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;

// Les niveaux et les options.
const SOL_IP: i32 = 0;
const SOL_SOCKET: i32 = 1;
const SOL_UDP: i32 = 17;
const UDP_CORK: i32 = 1;
// UDP_SEGMENT et UDP_GRO (include/uapi/linux/udp.h) : l'envoi par segments, et la réception de
// tous les segments d'un coup.
const UDP_SEGMENT: i32 = 103;
const UDP_GRO: i32 = 104;
const SOL_TCP: i32 = 6;
// Les options de SOL_TCP (include/uapi/linux/tcp.h).
const TCP_NODELAY: i32 = 1;
const TCP_MAXSEG: i32 = 2;
const TCP_CORK: i32 = 3;
const TCP_KEEPIDLE: i32 = 4;
const TCP_KEEPINTVL: i32 = 5;
const TCP_KEEPCNT: i32 = 6;
const TCP_SYNCNT: i32 = 7;
const TCP_LINGER2: i32 = 8;
const TCP_DEFER_ACCEPT: i32 = 9;
const TCP_WINDOW_CLAMP: i32 = 10;
const TCP_INFO: i32 = 11;
const TCP_QUICKACK: i32 = 12;
const TCP_CONGESTION: i32 = 13;
const TCP_USER_TIMEOUT: i32 = 18;
const SO_DEBUG: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_DONTROUTE: i32 = 5;
const SO_BROADCAST: i32 = 6;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_KEEPALIVE: i32 = 9;
const SO_OOBINLINE: i32 = 10;
const SO_NO_CHECK: i32 = 11;
const SO_PRIORITY: i32 = 12;
const SO_LINGER: i32 = 13;
const SO_BSDCOMPAT: i32 = 14;
const SO_REUSEPORT: i32 = 15;
const SO_RCVLOWAT: i32 = 18;
const SO_SNDLOWAT: i32 = 19;
const SO_PASSCRED: i32 = 16;
const SO_PEERCRED: i32 = 17;
const SO_PEERNAME: i32 = 28;
const SO_PEERGROUPS: i32 = 59;
const SO_MEMINFO: i32 = 55;
const SO_RESERVE_MEM: i32 = 73;
const SO_PASSRIGHTS: i32 = 83;
const SO_PASSPIDFD: i32 = 76;
const SO_PEERPIDFD: i32 = 77;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const SO_ACCEPTCONN: i32 = 30;
const SO_PROTOCOL: i32 = 38;
const SO_PEEK_OFF: i32 = 42;
const SO_BINDTODEVICE: i32 = 25;
const SO_BINDTOIFINDEX: i32 = 62;
const SO_DOMAIN: i32 = 39;
const SO_BUF_LOCK: i32 = 72;
const SO_SNDBUFFORCE: i32 = 32;
const SO_RCVBUFFORCE: i32 = 33;
const SO_PASSSEC: i32 = 34;
const SO_WIFI_STATUS: i32 = 41;
const SO_NOFCS: i32 = 43;
const SO_BUSY_POLL: i32 = 46;
const SO_CNX_ADVICE: i32 = 53;
const SO_INCOMING_NAPI_ID: i32 = 56;
const SO_COOKIE: i32 = 57;
const SO_TXTIME: i32 = 61;
const SCM_TXTIME: i32 = SO_TXTIME;
/// La clé d'OPT_ID d'un envoi, à la place de celle du compteur.
const SCM_TS_OPT_ID: i32 = 81;
/// Les statistiques de TCP d'une entrée d'horodatage (OPT_STATS, horodatage.rs).
const SCM_TIMESTAMPING_OPT_STATS: i32 = 54;
const SO_PREFER_BUSY_POLL: i32 = 69;
const SO_BUSY_POLL_BUDGET: i32 = 70;
const SO_NETNS_COOKIE: i32 = 71;
const SO_TXREHASH: i32 = 74;
const SO_DEVMEM_DONTNEED: i32 = 80;
const SO_ZEROCOPY: i32 = 60;
const SO_MAX_PACING_RATE: i32 = 47;
/// La réception : l'horodatage, sous ses quatre formes
/// (_OLD : `timeval` et `timespec` de 64 bits sur x86_64, comme les _NEW ; seul
/// le numéro du message de contrôle les distingue), les pertes, la marque et
/// la priorité des datagrammes, le processeur d'arrivée, et SO_INQ
/// d'AF_UNIX.
const SO_TIMESTAMP_OLD: i32 = 29;
const SO_TIMESTAMPNS_OLD: i32 = 35;
const SO_TIMESTAMP_NEW: i32 = 63;
const SO_TIMESTAMPNS_NEW: i32 = 64;
const SO_MARK: i32 = 36;
const SO_RXQ_OVFL: i32 = 40;
const SO_INCOMING_CPU: i32 = 49;
const SO_RCVMARK: i32 = 75;
const SO_RCVPRIORITY: i32 = 82;
const SO_INQ: i32 = 84;
const SCM_INQ: i32 = SO_INQ;
/// POLLPRI avec POLLERR (`Socket::erreur_prioritaire`).
const SO_SELECT_ERR_QUEUE: i32 = 45;
/// SO_TIMESTAMPING, sous ses deux formes, qui sont aussi
/// les numéros de son message de contrôle (SCM_TIMESTAMPING), et les drapeaux
/// SOF_TIMESTAMPING_* que la réception ne regarde pas (socket.rs a les siens) :
/// les 19 connus (MASK), OPT_ID, OPT_TSONLY, OPT_STATS, BIND_PHC, OPT_ID_TCP.
const SO_TIMESTAMPING_OLD: i32 = 37;
const SO_TIMESTAMPING_NEW: i32 = 65;
const SOF_MASK: u32 = (1 << 19) - 1;
const SOF_BIND_PHC: u32 = 1 << 15;
const SOF_OPT_ID_TCP: u32 = 1 << 16;
/// Les horloges que SO_TXTIME accepte (`sockopt_validate_clockid`).
const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_TAI: i32 = 11;
/// Ses drapeaux : SOF_TXTIME_DEADLINE_MODE, SOF_TXTIME_REPORT_ERRORS.
const SOF_TXTIME_FLAGS_MASK: u32 = 3;
/// Le cookie de notre seul espace réseau (SO_NETNS_COOKIE, `net_cookie` :
/// un numéro propre à l'espace, que Linux tire au démarrage pour
/// `init_net` ; seule l'égalité a un sens).
const NETNS_COOKIE: u64 = 1;
const SO_RCVTIMEO_NEW: i32 = 66;
const SO_SNDTIMEO_NEW: i32 = 67;
/// Les filtres (reseau/filtre.rs) : SO_GET_FILTER est
/// SO_ATTACH_FILTER relu, et SO_DETACH_BPF vaut SO_DETACH_FILTER.
const SO_ATTACH_FILTER: i32 = 26;
const SO_DETACH_FILTER: i32 = 27;
const SO_GET_FILTER: i32 = SO_ATTACH_FILTER;
const SO_LOCK_FILTER: i32 = 44;
const SO_BPF_EXTENSIONS: i32 = 48;
const SO_ATTACH_BPF: i32 = 50;
/// Les groupes SO_REUSEPORT (inet::groupes) : leur
/// programme, de BPF classique ou d'eBPF ; aucun ne se relit (ENOPROTOOPT).
const SO_ATTACH_REUSEPORT_CBPF: i32 = 51;
const SO_ATTACH_REUSEPORT_EBPF: i32 = 52;
const SO_DETACH_REUSEPORT_BPF: i32 = 68;
const IP_TOS: i32 = 1;
const IP_TTL: i32 = 2;
const IP_HDRINCL: i32 = 3;
const IP_OPTIONS: i32 = 4;
const IP_ROUTER_ALERT: i32 = 5;
const IP_RECVOPTS: i32 = 6;
const IP_RETOPTS: i32 = 7;
const IP_PKTINFO: i32 = 8;
const IP_PKTOPTIONS: i32 = 9;
const IP_MTU_DISCOVER: i32 = 10;
const IP_RECVERR: i32 = 11;
const IP_RECVTTL: i32 = 12;
const IP_RECVTOS: i32 = 13;
const IP_MTU: i32 = 14;
const IP_FREEBIND: i32 = 15;
const IP_IPSEC_POLICY: i32 = 16;
const IP_XFRM_POLICY: i32 = 17;
const IP_PASSSEC: i32 = 18;
const IP_TRANSPARENT: i32 = 19;
const IP_RECVORIGDSTADDR: i32 = 20;
/// Le message de contrôle que demande IP_RECVORIGDSTADDR (le même numéro).
const IP_ORIGDSTADDR: i32 = IP_RECVORIGDSTADDR;
const IP_MINTTL: i32 = 21;
const IP_NODEFRAG: i32 = 22;
const IP_CHECKSUM: i32 = 23;
const IP_BIND_ADDRESS_NO_PORT: i32 = 24;
const IP_RECVFRAGSIZE: i32 = 25;
const IP_RECVERR_RFC4884: i32 = 26;
const IP_MULTICAST_IF: i32 = 32;
const IP_MULTICAST_TTL: i32 = 33;
const IP_MULTICAST_LOOP: i32 = 34;
const IP_ADD_MEMBERSHIP: i32 = 35;
const IP_DROP_MEMBERSHIP: i32 = 36;
const IP_UNBLOCK_SOURCE: i32 = 37;
const IP_BLOCK_SOURCE: i32 = 38;
const IP_ADD_SOURCE_MEMBERSHIP: i32 = 39;
const IP_DROP_SOURCE_MEMBERSHIP: i32 = 40;
const IP_MSFILTER: i32 = 41;
const MCAST_JOIN_GROUP: i32 = 42;
const MCAST_BLOCK_SOURCE: i32 = 43;
const MCAST_UNBLOCK_SOURCE: i32 = 44;
const MCAST_LEAVE_GROUP: i32 = 45;
const MCAST_JOIN_SOURCE_GROUP: i32 = 46;
const MCAST_LEAVE_SOURCE_GROUP: i32 = 47;
const MCAST_MSFILTER: i32 = 48;
/// Les tailles des structures de la multidiffusion : `ip_mreq_source`,
/// `ip_msfilter` sans ses sources (`IP_MSFILTER_SIZE(0)`), `group_req`,
/// `group_source_req`, `group_filter` sans ses sources
/// (`GROUP_FILTER_SIZE(0)`), et une `sockaddr_storage` (sa famille au
/// début, l'adresse d'une `sockaddr_in` 4 octets plus loin).
const MREQ_SOURCE: usize = 12;
const MSFILTER: usize = 16;
const GROUP_REQ: usize = 136;
const GROUP_SOURCE_REQ: usize = 264;
const GROUP_FILTER: usize = 144;
const STOCKAGE: usize = 128;
const IP_UNICAST_IF: i32 = 50;
const IP_MULTICAST_ALL: i32 = 49;
const IP_LOCAL_PORT_RANGE: i32 = 51;
const IP_PROTOCOL: i32 = 52;
/// Les options du routage de la multidiffusion (MRT_INIT à MRT_FLUSH,
/// `ip_mroute_opt`) : seulement d'une socket brute d'IGMP.
const MRT: core::ops::RangeInclusive<i32> = 200..=212;
const IP_PMTUDISC_OMIT: i32 = 5;
const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;
const SCM_PIDFD: i32 = 4;

/// Le tic des délais des sockets (1 / HZ) : 1 ms, celui de notre horloge
/// (6e).
const TIC: u64 = 1_000_000_000 / socket::HZ;

fn en_i64(r: Result<i64, i64>) -> i64 {
    r.unwrap_or_else(|e| e)
}

/// La socket du descripteur `fd` (le `sockfd_lookup` de Linux) : EBADF
/// (pas de descripteur, ou ouvert en O_PATH), ENOTSOCK (un autre fichier).
fn tenir(fd: u64) -> Result<FichierTenu, i64> {
    socket_de(tenir_fichier(fd)?)
}

/// Le fichier du descripteur `fd`, quel qu'il soit (le `CLASS(fd)` de
/// Linux) : EBADF, aussi pour un fichier ouvert en O_PATH (`fdget` ne les
/// rend pas).
fn tenir_fichier(fd: u64) -> Result<FichierTenu, i64> {
    let o = appels_fichiers::tenir(fd)?;
    if o.sorte == Sorte::Chemin {
        return Err(-EBADF);
    }
    Ok(o)
}

/// Le fichier `o` est-il une socket (`sock_from_file`) ? ENOTSOCK sinon.
fn socket_de(o: FichierTenu) -> Result<FichierTenu, i64> {
    if o.sorte == Sorte::Socket { Ok(o) } else { Err(-ENOTSOCK) }
}

/// Le fichier est-il en O_NONBLOCK ?
fn non_bloquant(o: &FichierTenu) -> bool {
    o.drapeaux & O_NONBLOCK != 0
}

/// Une adresse copiée du programme (`move_addr_to_kernel`) : une longueur
/// négative ou de plus de 128 octets : EINVAL ; la copie : EFAULT.
struct Adresse {
    octets: [u8; ADRESSE_MAX],
    longueur: usize,
}

impl Adresse {
    fn octets(&self) -> &[u8] {
        &self.octets[..self.longueur]
    }
}

fn copier_adresse(adresse: u64, longueur: u64) -> Result<Adresse, i64> {
    let longueur = longueur as i32;
    if longueur < 0 || longueur as usize > ADRESSE_MAX {
        return Err(-EINVAL);
    }
    let mut a = Adresse { octets: [0; ADRESSE_MAX], longueur: longueur as usize };
    if longueur > 0 {
        copier_depuis_utilisateur(&mut a.octets[..longueur as usize], adresse).map_err(|_| -EFAULT)?;
    }
    Ok(a)
}

/// Rend l'adresse `k` au programme (`move_addr_to_user`) : la place
/// qu'il donne lue à `longueur` (EFAULT ; négative : EINVAL), sa vraie
/// longueur écrite à `longueur`, puis l'adresse, coupée à cette place : si
/// elle ne se copie pas (EFAULT), la longueur est déjà écrite.
fn rendre_adresse(k: &[u8], adresse: u64, longueur: u64) -> Result<(), i64> {
    let mut l = [0u8; 4];
    copier_depuis_utilisateur(&mut l, longueur).map_err(|_| -EFAULT)?;
    let place = i32::from_le_bytes(l);
    if place < 0 {
        return Err(-EINVAL);
    }
    copier_vers_utilisateur(longueur, &(k.len() as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
    let n = (place as usize).min(k.len());
    if n > 0 {
        copier_vers_utilisateur(adresse, &k[..n]).map_err(|_| -EFAULT)?;
    }
    Ok(())
}

/// Le protocole d'une socket qu'on crée, dans l'ordre de `__sock_create`
/// et d'`inet_create` : une famille hors de 0..NPROTO : EAFNOSUPPORT ; une
/// sorte hors de 0..SOCK_MAX : EINVAL ; une famille absente : EAFNOSUPPORT ;
/// un protocole hors de 0..IPPROTO_MAX : EINVAL ; une sorte sans protocole
/// inscrit : ESOCKTNOSUPPORT ; un protocole qui n'est pas celui de la
/// sorte : EPROTONOSUPPORT.
fn choisir(famille: i32, sorte: i32, protocole: i32) -> Result<(Protocole, u16), i64> {
    if famille < 0 || famille as u64 >= NPROTO {
        return Err(-EAFNOSUPPORT);
    }
    if sorte < 0 || sorte as u64 >= SOCK_MAX {
        return Err(-EINVAL);
    }
    if famille as u16 == unix::AF_UNIX {
        // `unix_create` : le protocole d'abord (0, ou PF_UNIX), puis la
        // sorte (SOCK_RAW devient SOCK_DGRAM ; SOCK_RDM : ESOCKTNOSUPPORT,
        // mesuré).
        if protocole != 0 && protocole != unix::AF_UNIX as i32 {
            return Err(-EPROTONOSUPPORT);
        }
        return match unix::Sorte::de(sorte as u16) {
            Some(_) => Ok((Protocole::Unix, protocole as u16)),
            None => Err(-ESOCKTNOSUPPORT),
        };
    }
    if famille as u16 != AF_INET || sorte == SOCK_PACKET {
        return Err(-EAFNOSUPPORT);
    }
    if protocole < 0 || protocole as u64 >= IPPROTO_MAX {
        return Err(-EINVAL);
    }
    // La table `inetsw` de 6g : SOCK_DGRAM a UDP (le protocole par défaut)
    // et ping (IPPROTO_ICMP : `ping_group_range` les permet à tous, voir
    // reseau/ping.rs) ; SOCK_RAW a son entrée, au protocole joker
    // (IPPROTO_IP), qui accepte tout protocole sauf 0 lui-même (la boucle
    // d'`inet_create` ne s'arrête sur un joker que pour un protocole
    // demandé : sinon EPROTONOSUPPORT), et demande CAP_NET_RAW : EPERM (un
    // écart pour root, qui l'a chez Linux : nous n'avons pas de sockets
    // RAW, et aucun de nos programmes n'est root) ; SOCK_STREAM (TCP, 6h)
    // n'a encore rien.
    match (sorte as u64, protocole as u64) {
        (SOCK_DGRAM, IPPROTO_IP | IPPROTO_UDP) => Ok((Protocole::Udp, IPPROTO_UDP as u16)),
        (SOCK_DGRAM, IPPROTO_ICMP) => Ok((Protocole::Ping, IPPROTO_ICMP as u16)),
        (SOCK_DGRAM, _) => Err(-EPROTONOSUPPORT),
        // TCP (6h) : le protocole par défaut de SOCK_STREAM.
        (tcp::SOCK_STREAM, IPPROTO_IP | tcp::IPPROTO_TCP) => Ok((Protocole::Tcp, tcp::IPPROTO_TCP as u16)),
        (tcp::SOCK_STREAM, _) => Err(-EPROTONOSUPPORT),
        (SOCK_RAW, IPPROTO_IP) => Err(-EPROTONOSUPPORT),
        (SOCK_RAW, _) => Err(-EPERM),
        // SOCK_STREAM compris.
        _ => Err(-ESOCKTNOSUPPORT),
    }
}

/// Les drapeaux qui accompagnent la sorte (`SOCK_CLOEXEC`,
/// `SOCK_NONBLOCK`) ; un autre : EINVAL.
fn separer(sorte: u64) -> Result<(i32, u64), i64> {
    let sorte = sorte as i32;
    let drapeaux = (sorte & !0xf) as u32 as u64;
    if drapeaux & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != 0 {
        return Err(-EINVAL);
    }
    Ok((sorte & 0xf, drapeaux))
}

/// Le « chemin » d'une socket dans /proc/<pid>/fd : « socket:[inode] ».
fn nom(numero: u32) -> Vec<u8> {
    let mut t = [0u8; 10];
    let n = vfs::decimal(numero, &mut t);
    faillible::concatenation(&[b"socket:[", n, b"]"]).unwrap_or_default()
}

/// socket(famille, sorte, protocole) : la socket (son protocole choisi),
/// son inode (S_IFSOCK 0777, sans nom : ENFILE s'il n'y en a plus, le
/// `sock_alloc`), et son fichier ouvert en lecture et écriture, O_NONBLOCK
/// si demandé (F_GETFL le rend).
pub fn socket(famille: u64, sorte: u64, protocole: u64) -> i64 {
    let (sorte, drapeaux) = match separer(sorte) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (p, proto) = match choisir(famille as i32, sorte, protocole as i32) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let identite = processus::avec(|p| p.identite);
    // Dans l'ordre de `__sock_create` : la socket d'abord (`sock_alloc` :
    // ENFILE), puis ce que demande son protocole (`sk_alloc` : ENOBUFS).
    let Ok(place) = ArcVide::new() else { return -ENFILE };
    let s = match creer(p, sorte, proto, identite.uid, place) {
        Ok(s) => s,
        Err(e) => return e,
    };
    installer(s, drapeaux)
}

/// La socket d'un protocole choisi : TCP a son flux, AF_UNIX sa partie (sa
/// sorte : SOCK_RAW y devient SOCK_DGRAM), inscrite. ENOBUFS : plus de
/// mémoire.
fn creer(p: Protocole, sorte: i32, proto: u16, uid: u32, place: ArcVide<Socket>) -> Result<Arc<Socket>, i64> {
    let s = match p {
        Protocole::Tcp => Socket::new(p, sorte as u16, proto, uid).and_then(Socket::tcp),
        Protocole::Unix => {
            let u = unix::Sorte::de(sorte as u16).ok_or(-ESOCKTNOSUPPORT)?;
            Socket::new(p, u.linux(), proto, uid).and_then(|s| s.unix(u))
        }
        _ => Socket::new(p, sorte as u16, proto, uid),
    };
    let s = place.remplir(s.ok_or(-ENOBUFS)?);
    if p == Protocole::Unix {
        unix::inscrire(&s)?;
    }
    Ok(s)
}

/// Installe une socket neuve dans un descripteur du programme : son fichier
/// (`fichier_de_socket`), O_NONBLOCK et FD_CLOEXEC si demandés.
fn installer(s: Arc<Socket>, drapeaux: u64) -> i64 {
    let identite = processus::avec(|p| p.identite);
    match fichier_de_socket(s, identite, drapeaux & SOCK_NONBLOCK != 0) {
        Ok(f) => installer_fichier(f, drapeaux & SOCK_CLOEXEC != 0),
        Err(e) => e,
    }
}

/// Le fichier ouvert d'une socket neuve (`sock_alloc_file`) : son inode
/// (S_IFSOCK 0777, sans nom, à `identite` : ENFILE s'il n'y en a plus),
/// ouvert en lecture et écriture, O_NONBLOCK si demandé. Pour un programme
/// Linux (`installer`), et pour un programme WebAssembly, qui a sa propre
/// table de descripteurs (wasi.rs).
pub fn fichier_de_socket(s: Arc<Socket>, identite: fichiers::Identite, non_bloquant: bool) -> Result<FichierOuvert, i64> {
    let mut f = fichier_sans_socket(identite, non_bloquant)?;
    attacher(&mut f, s);
    Ok(f)
}

/// Le fichier ouvert d'une socket, encore sans elle : `accept` le prépare
/// AVANT de prendre la connexion, comme le `do_accept` de Linux
/// (`sock_alloc`, `sock_alloc_file`, puis `ops->accept`) : sans inode
/// (ENFILE), la connexion reste dans la file de l'écoute. Refusé, il se
/// rend par `appels_fichiers::rendre_fichier`.
pub fn fichier_sans_socket(identite: fichiers::Identite, non_bloquant: bool) -> Result<FichierOuvert, i64> {
    let maintenant = temps::maintenant();
    let Ok(numero) = vfs::avec(|fs, _| {
        let n = fs.creer_socket(identite, maintenant)?;
        fs.prendre(n);
        Ok::<_, fichiers::Erreur>(n)
    }) else {
        return Err(-ENFILE);
    };
    let ouvert = Ouvert { numero, cree: false, tronquer: false, ecrivain: false };
    let mut f = FichierOuvert::new(Sorte::Socket, Tenu::Tmpfs(ouvert), true, true,
                                   O_RDWR | if non_bloquant { O_NONBLOCK } else { 0 }, b"socket");
    f.chemin = nom(numero.0);
    Ok(f)
}

/// Met la socket `s` dans le fichier `f`, de `fichier_sans_socket` : elle y
/// apprend son inode (/proc/net/tcp, /proc/net/unix).
pub fn attacher(f: &mut FichierOuvert, s: Arc<Socket>) {
    s.inode.store(f.inode().0, Ordering::Relaxed);
    f.prive = Prive::Socket(s);
}

/// Les deux numéros d'une paire, réservés et écrits dans le tableau d'`int` du
/// programme, l'un après l'autre (deux `put_user`).
fn reserver_paire(tableau: u64) -> Result<(NumeroReserve, NumeroReserve), i64> {
    let (a, b) = (appels_fichiers::reserver()?, appels_fichiers::reserver()?);
    for (adresse, n) in [(tableau, &a), (tableau.wrapping_add(4), &b)] {
        copier_vers_utilisateur(adresse, &(n.numero() as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
    }
    Ok((a, b))
}

/// Le fichier d'une socket neuve de `socketpair`, rangé au numéro réservé, mais
/// pas encore installé (`Prepare`) ; O_NONBLOCK si demandé. Une erreur ne ferme
/// pas la socket.
fn preparer(numero: NumeroReserve, s: Arc<Socket>, drapeaux: u64) -> Result<Prepare, i64> {
    let identite = processus::avec(|p| p.identite);
    appels_fichiers::preparer_fichier(numero, fichier_de_socket(s, identite, drapeaux & SOCK_NONBLOCK != 0)?)
}

/// socketpair(famille, sorte, protocole, tableau), dans l'ordre de Linux
/// (`__sys_socketpair`) : les drapeaux (EINVAL) ; les deux descripteurs
/// réservés (EMFILE) et leurs numéros écrits (EFAULT), AVANT de créer les
/// sockets : une fois la paire faite, plus rien ne peut empêcher de la rendre
/// au programme. Un appel qui échoue ensuite rend les descripteurs, mais laisse
/// leurs numéros dans le tableau. Puis la socket (les erreurs de `socket`), et
/// EOPNOTSUPP : une paire n'a de sens que dans une même machine (AF_UNIX, 6h),
/// et AF_INET n'en fait pas (`sock_no_socketpair`).
pub fn socketpair(famille: u64, sorte: u64, protocole: u64, tableau: u64) -> i64 {
    let (sorte, drapeaux) = match separer(sorte) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (a, b) = match reserver_paire(tableau) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (p, proto) = match choisir(famille as i32, sorte, protocole as i32) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if p != Protocole::Unix {
        return -EOPNOTSUPP;
    }
    // AF_UNIX (`unix_socketpair`) : deux sockets connectées l'une à
    // l'autre, puis leurs fichiers ; les deux descripteurs ne sont installés
    // qu'à la fin, quand plus rien ne peut échouer.
    let identite = processus::avec(|p| p.identite);
    let Ok(place) = ArcVide::new() else { return -ENFILE };
    let premiere = match creer(p, sorte, proto, identite.uid, place) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let seconde = match unix::paire(&premiere) {
        Ok(s) => s,
        Err(e) => {
            unix::fermer(&premiere);
            return e;
        }
    };
    let a = match preparer(a, premiere.clone(), drapeaux) {
        Ok(a) => a,
        Err(e) => {
            unix::fermer(&premiere);
            unix::fermer(&seconde);
            return e;
        }
    };
    let b = match preparer(b, seconde.clone(), drapeaux) {
        Ok(b) => b,
        // Le fichier de la première, jamais installé, est lâché avec `a` : il
        // ferme sa socket.
        Err(e) => {
            unix::fermer(&seconde);
            return e;
        }
    };
    let fermer_a_l_exec = drapeaux & SOCK_CLOEXEC != 0;
    a.installer(fermer_a_l_exec);
    b.installer(fermer_a_l_exec);
    0
}

/// bind(fd, adresse, longueur).
pub fn bind(fd: u64, adresse: u64, longueur: u64) -> i64 {
    en_i64((|| {
        let o = tenir(fd)?;
        let a = copier_adresse(adresse, longueur)?;
        match o.socket().protocole {
            Protocole::Udp | Protocole::Ping => datagramme::lier(o.socket(), a.octets()).map(|()| 0),
            Protocole::Tcp => tcp::lier(o.socket(), a.octets()).map(|()| 0),
            Protocole::Unix => unix::lier(o.socket(), a.octets()).map(|()| 0),
        }
    })())
}

/// connect(fd, adresse, longueur) : le descripteur (EBADF), l'adresse
/// copiée (EINVAL, EFAULT), puis seulement ENOTSOCK (`__sys_connect` :
/// bind, lui, regarde ENOTSOCK avant l'adresse).
pub fn connect(fd: u64, adresse: u64, longueur: u64) -> i64 {
    en_i64((|| {
        let o = tenir_fichier(fd)?;
        let a = copier_adresse(adresse, longueur)?;
        let o = socket_de(o)?;
        match o.socket().protocole {
            Protocole::Udp | Protocole::Ping => datagramme::connecter(o.socket(), a.octets()).map(|()| 0),
            Protocole::Tcp => tcp::connecter(o.socket(), a.octets(), non_bloquant(&o)).map(|()| 0),
            Protocole::Unix => unix::connecter(o.socket(), a.octets(), non_bloquant(&o)).map(|()| 0),
        }
    })())
}

/// listen(fd, file) : EOPNOTSUPP pour une socket sans connexion
/// (`sock_no_listen`) ; TCP (`inet_listen`).
pub fn listen(fd: u64, file: u64) -> i64 {
    match tenir(fd) {
        Ok(o) if o.socket().protocole == Protocole::Tcp => en_i64(tcp::ecouter(o.socket(), file as i32).map(|()| 0)),
        Ok(o) if o.socket().protocole == Protocole::Unix => en_i64(unix::ecouter(o.socket(), file as i32).map(|()| 0)),
        Ok(_) => -EOPNOTSUPP,
        Err(e) => e,
    }
}

/// accept4(fd, adresse, longueur, drapeaux), dans l'ordre de Linux 6.18
/// (`__sys_accept4_file`, puis `do_accept`) : le descripteur (EBADF), les
/// drapeaux (EINVAL), puis ENOTSOCK, puis EOPNOTSUPP (`sock_no_accept`) ;
/// puis, AVANT de prendre une connexion, le numéro du descripteur (EMFILE)
/// et le fichier de la socket (ENFILE) : sans eux, la connexion reste dans
/// la file de l'écoute, pour un `accept` suivant. Puis la connexion, et
/// l'adresse du pair copiée avant d'installer le descripteur : une faute
/// (EFAULT) ferme la connexion, et le numéro est rendu, comme chez Linux
/// (`fput` du fichier neuf). Seule la place de la table des fichiers peut
/// encore manquer après (ENOMEM) : la connexion est alors fermée aussi.
pub fn accept4(fd: u64, adresse: u64, longueur: u64, drapeaux: u64) -> i64 {
    en_i64((|| {
        let o = tenir_fichier(fd)?;
        let drapeaux = drapeaux as u32 as u64;
        if drapeaux & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != 0 {
            return Err(-EINVAL);
        }
        let o = socket_de(o)?;
        let protocole = o.socket().protocole;
        if !matches!(protocole, Protocole::Tcp | Protocole::Unix) {
            return Err(-EOPNOTSUPP);
        }
        let numero = appels_fichiers::reserver()?;
        let identite = processus::avec(|p| p.identite);
        let mut f = fichier_sans_socket(identite, drapeaux & SOCK_NONBLOCK != 0)?;
        // La fille, et l'adresse de son pair : pour AF_UNIX, celle du
        // client (sans nom, la famille seule, mesuré) ; pour TCP, son
        // adresse et son port.
        let mut pair = [0u8; ADRESSE_MAX];
        let pris = if protocole == Protocole::Unix {
            unix::accepter(o.socket(), non_bloquant(&o)).map(|enfant| {
                let nom = unix::pair(&enfant).ok().unwrap_or_else(|| unix::nom(&enfant));
                pair[..nom.octets().len()].copy_from_slice(nom.octets());
                (enfant, nom.octets().len())
            })
        } else {
            tcp::accepter(o.socket(), non_bloquant(&o)).map(|(enfant, distante, port)| {
                pair[..socket::SOCKADDR_IN].copy_from_slice(&socket::sockaddr_in(distante, port));
                (enfant, socket::SOCKADDR_IN)
            })
        };
        let (enfant, n) = match pris {
            Ok(p) => p,
            Err(e) => {
                appels_fichiers::rendre_fichier(f);
                return Err(e);
            }
        };
        attacher(&mut f, enfant.clone());
        // Le fichier neuf qui n'atteint pas la table ne fermera pas la
        // socket : elle se ferme ici, comme à son dernier `close`.
        let abandonner = |f, e| {
            appels_fichiers::rendre_fichier(f);
            socket::fermer(&enfant);
            Err(e)
        };
        if adresse != 0
            && let Err(e) = rendre_adresse(&pair[..n], adresse, longueur)
        {
            return abandonner(f, e);
        }
        match appels_fichiers::installer_reserve_puis(numero, f, drapeaux & SOCK_CLOEXEC != 0, |_| {}) {
            Ok(fd) => Ok(fd as i64),
            Err(f) => abandonner(f, -ENOMEM),
        }
    })())
}

/// getsockname(fd, adresse, longueur) : l'adresse locale (0.0.0.0:0 avant
/// `bind`), en 16 octets.
pub fn getsockname(fd: u64, adresse: u64, longueur: u64) -> i64 {
    en_i64((|| {
        let o = tenir(fd)?;
        if o.socket().protocole == Protocole::Unix {
            return rendre_adresse(unix::nom(o.socket()).octets(), adresse, longueur).map(|()| 0);
        }
        let (a, port) = match o.socket().protocole {
            Protocole::Tcp => tcp::nom(o.socket()),
            _ => datagramme::nom(o.socket()),
        };
        rendre_adresse(&socket::sockaddr_in(a, port), adresse, longueur).map(|()| 0)
    })())
}

/// getpeername(fd, adresse, longueur) : l'adresse distante ; pas
/// connectée : ENOTCONN, avant de rien lire.
pub fn getpeername(fd: u64, adresse: u64, longueur: u64) -> i64 {
    en_i64((|| {
        let o = tenir(fd)?;
        if o.socket().protocole == Protocole::Unix {
            return rendre_adresse(unix::pair(o.socket())?.octets(), adresse, longueur).map(|()| 0);
        }
        let (a, port) = match o.socket().protocole {
            Protocole::Tcp => tcp::pair(o.socket()),
            _ => datagramme::pair(o.socket()),
        }
        .ok_or(-ENOTCONN)?;
        rendre_adresse(&socket::sockaddr_in(a, port), adresse, longueur).map(|()| 0)
    })())
}

/// Copie `octets` dans les morceaux du programme, à la suite ; rend ce qui
/// a été copié (au plus la place des morceaux). Une faute : EFAULT.
fn copier_vers_morceaux(morceaux: &[(u64, u64)], octets: &[u8]) -> Result<usize, i64> {
    let mut fait = 0;
    for &(base, longueur) in morceaux {
        if fait == octets.len() {
            break;
        }
        let n = (longueur as usize).min(octets.len() - fait);
        copier_vers_utilisateur(base, &octets[fait..fait + n]).map_err(|_| -EFAULT)?;
        fait += n;
    }
    Ok(fait)
}

/// Copie `octets` dans les morceaux du programme à partir de l'octet
/// `decalage` de leur suite ; rend ce qui a été copié. Une faute : EFAULT
/// si rien n'a été copié, sinon ce qui l'a été.
fn copier_vers_morceaux_depuis(morceaux: &[(u64, u64)], decalage: usize, octets: &[u8]) -> Result<usize, i64> {
    let (mut saute, mut fait) = (decalage, 0);
    for &(base, longueur) in morceaux {
        let longueur = longueur as usize;
        if saute >= longueur {
            saute -= longueur;
            continue;
        }
        let n = (longueur - saute).min(octets.len() - fait);
        let c = crate::copie_utilisateur::copier_vers_utilisateur_partiel(base + saute as u64, &octets[fait..fait + n]);
        fait += c;
        if c < n {
            return if fait == 0 { Err(-EFAULT) } else { Ok(fait) };
        }
        saute = 0;
        if fait == octets.len() {
            break;
        }
    }
    Ok(fait)
}

/// Remplit `destination` des morceaux du programme, à partir de l'octet
/// `decalage` de leur suite.
fn copier_des_morceaux(morceaux: &[(u64, u64)], decalage: usize, destination: &mut [u8]) -> Result<(), i64> {
    let (mut saute, mut fait) = (decalage, 0);
    for &(base, longueur) in morceaux {
        let longueur = longueur as usize;
        if saute >= longueur {
            saute -= longueur;
            continue;
        }
        let n = (longueur - saute).min(destination.len() - fait);
        copier_depuis_utilisateur(&mut destination[fait..fait + n], base + saute as u64).map_err(|_| -EFAULT)?;
        saute = 0;
        fait += n;
        if fait == destination.len() {
            break;
        }
    }
    Ok(())
}

/// La longueur totale des morceaux (déjà plafonnée à MAX_RW_COUNT).
fn total(morceaux: &[(u64, u64)]) -> usize {
    morceaux.iter().map(|&(_, l)| l as usize).sum()
}

/// Envoie les morceaux `morceaux` (le `sock_sendmsg` de Linux), à `nom`
/// (None : la destination de la connexion), avec `drapeaux` et les messages
/// de contrôle `controle`.
fn envoyer(o: &FichierTenu, nom: Option<&[u8]>, morceaux: &[(u64, u64)], drapeaux: u64, controle: Result<Controle, i64>, scm: unix::Scm) -> i64 {
    // Où est chaque octet chez le programme : ce que compte MSG_ZEROCOPY (les pages
    // épinglées de TCP), et jusqu'où va son morceau de l'iovec.
    let pages = |mut decalage: usize| {
        for &(adresse, longueur) in morceaux {
            if decalage < longueur as usize {
                return (adresse + decalage as u64, longueur as usize - decalage);
            }
            decalage -= longueur as usize;
        }
        (0, 0)
    };
    envoyer_avec(o, nom, total(morceaux), Some(&pages), |decalage, d: &mut [u8]| copier_des_morceaux(morceaux, decalage, d), drapeaux, controle, scm)
}

/// `envoyer`, les octets venant de `remplir` (`longueur` en tout) : ceux
/// du programme, ou depuis 6i ceux du noyau (`ecrire_noyau`).
#[allow(clippy::too_many_arguments)]
fn envoyer_avec(o: &FichierTenu, nom: Option<&[u8]>, longueur: usize, pages: Option<inet::tcp::PagesDuProgramme>,
                remplir: impl FnMut(usize, &mut [u8]) -> Result<(), i64>, mut drapeaux: u64, controle: Result<Controle, i64>, scm: unix::Scm) -> i64 {
    if non_bloquant(o) {
        drapeaux |= MSG_DONTWAIT;
    }
    let r = match o.socket().protocole {
        Protocole::Udp => udp::envoyer(o.socket(), nom, longueur, drapeaux, controle, pages, remplir),
        Protocole::Ping => ping::envoyer(o.socket(), nom, longueur, drapeaux, controle, remplir),
        // TCP : l'adresse donnée est ignorée (mesuré) ; EPIPE envoie aussi
        // SIGPIPE, sauf MSG_NOSIGNAL (`sk_stream_error`). Un message de
        // contrôle refusé ne se dit qu'une fois la connexion attendue
        // (`tcp::envoyer`).
        Protocole::Tcp => {
            // Les drapeaux d'émission de SO_TIMESTAMPING : ceux du message de
            // contrôle, sinon ceux de la socket (`sockcm_init`).
            let tx = controle.map(|c| c.horodatage.unwrap_or(o.socket().tsflags.load(Ordering::Relaxed)) & socket::SOF_TX_RECORD_MASK);
            let r = tcp::envoyer(o.socket(), longueur, drapeaux, tx, pages, remplir);
            if r == Err(-EPIPE) && drapeaux & MSG_NOSIGNAL == 0 {
                crate::signaux::au_fil_courant(13);
            }
            r
        }
        // AF_UNIX décide lui-même de SIGPIPE : pas pour tout EPIPE (`out_pipe`).
        Protocole::Unix => {
            if let Err(e) = controle {
                return e;
            }
            unix::envoyer(o.socket(), nom, longueur, drapeaux, scm, remplir)
        }
    };
    en_i64(r.map(|n| n as i64))
}

/// Ce qu'a rendu une réception, et ce qu'il faut en dire au programme.
struct Reception {
    recu: socket::Recu,
    /// L'adresse de l'émetteur d'un DGRAM AF_UNIX (None : sans nom).
    nom_unix: Option<unix::Nom>,
    /// MSG_TRUNC, MSG_CTRUNC, MSG_ERRQUEUE.
    drapeaux: u32,
    /// L'erreur prise de la file d'erreurs (MSG_ERRQUEUE).
    erreur: Option<socket::ErreurEnFile>,
    /// Les descripteurs arrivés par AF_UNIX (SCM_RIGHTS), et ses droits s'il y en a à dire.
    fichiers: Vec<FichierTenu>,
    droits: Option<unix::Droits>,
    /// Ce qu'en disent les messages de contrôle de SOL_SOCKET.
    socket: ControleSocket,
}

/// Les messages de contrôle de SOL_SOCKET d'une réception, que calcule toute
/// lecture (elle tient à jour l'heure que rend SIOCGSTAMP) et qu'écrit
/// `recvmsg` : SO_TIMESTAMP sous la forme posée (son numéro et ses 16
/// octets), SCM_TIMESTAMPING (`Horodatages`), SO_RXQ_OVFL, SO_MARK,
/// SO_PRIORITY, SCM_INQ (AF_UNIX en flux), et SCM_TIMESTAMPING_OPT_STATS
/// (une entrée de la file d'erreurs qui porte les statistiques de TCP).
/// Qui en dit quoi, comme Linux (mesuré) : UDP, tout (`sock_recv_cmsgs`) ;
/// ping et la file d'erreurs, l'heure seule (`sock_recv_timestamp`) ;
/// AF_UNIX, l'heure d'un DGRAM ou d'un SEQPACKET (`__sock_recv_timestamp`),
/// SCM_INQ d'un flux ; TCP, l'heure (`tcp_recv_timestamp`).
#[derive(Default)]
struct ControleSocket {
    horodatage: Option<(i32, [u8; 16])>,
    horodatages: Option<Horodatages>,
    pertes: Option<u32>,
    marque: Option<u32>,
    priorite: Option<u32>,
    inq: Option<i32>,
    stats: bool,
}

/// SO_TIMESTAMP de la socket `s`, si elle l'a, pour l'heure `ns` (de la date,
/// en nanosecondes ; 0 : aucune, et la lecture donne la sienne, le
/// `false_tstamp` d'`__sock_recv_timestamp`) : un `timeval` (les
/// microsecondes) ou, avec SO_TIMESTAMPNS, un `timespec`, et le numéro de la
/// forme posée (_NEW ou _OLD : les mêmes 16 octets sur x86_64).
fn heure_demandee(s: &Socket, ns: u64) -> Option<(i32, [u8; 16])> {
    if !s.drapeau(socket::RCVTSTAMP) {
        return None;
    }
    let ns = if ns == 0 { crate::temps::ns_calendrier() } else { ns };
    let nano = s.drapeau(socket::RCVTSTAMPNS);
    let sorte = match (nano, s.drapeau(socket::TSTAMP_NEW)) {
        (false, false) => SO_TIMESTAMP_OLD,
        (false, true) => SO_TIMESTAMP_NEW,
        (true, false) => SO_TIMESTAMPNS_OLD,
        (true, true) => SO_TIMESTAMPNS_NEW,
    };
    let reste = ns % 1_000_000_000;
    let mut o = [0u8; 16];
    o[..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
    o[8..].copy_from_slice(&(if nano { reste } else { reste / 1000 }).to_le_bytes());
    Some((sorte, o))
}

/// SCM_TIMESTAMPING : son numéro (la forme posée, _NEW ou _OLD) et ses trois
/// `timespec` (les mêmes 48 octets sur x86_64) : l'heure logicielle, un champ
/// d'autrefois toujours nul, et celle de la carte, qu'aucune des nôtres ne
/// donne (SOF_TIMESTAMPING_RAW_HARDWARE n'y trouve jamais rien).
type Horodatages = (i32, [u8; 48]);

/// Ce que dit une lecture de l'heure `ns` d'un paquet (`__sock_recv_timestamp`) :
/// SO_TIMESTAMP si la socket l'a (une heure nulle, un paquet arrivé sans clé,
/// devient celle de la lecture, et vaut alors pour la suite : le
/// `false_tstamp`) ; SCM_TIMESTAMPING si elle a SOF_TIMESTAMPING_SOFTWARE et
/// que le paquet a une heure, prise pour elle (RX_SOFTWARE), ou pour une
/// autre si elle n'a pas OPT_RX_FILTER, ou que c'est une entrée de la file
/// d'erreurs (`file_erreurs`).
fn heures_dites(s: &Socket, ns: u64, file_erreurs: bool) -> (Option<(i32, [u8; 16])>, Option<Horodatages>) {
    let ns = if ns == 0 && s.drapeau(socket::RCVTSTAMP) { crate::temps::ns_calendrier() } else { ns };
    let ts = s.tsflags.load(Ordering::Relaxed);
    let dites = ts & socket::SOF_SOFTWARE != 0
        && (ts & socket::SOF_RX_SOFTWARE != 0 || file_erreurs || ts & socket::SOF_OPT_RX_FILTER == 0)
        && ns != 0;
    let horodatages = dites.then(|| {
        let mut o = [0u8; 48];
        o[..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
        o[8..16].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
        (if s.drapeau(socket::TSTAMP_NEW) { SO_TIMESTAMPING_NEW } else { SO_TIMESTAMPING_OLD }, o)
    });
    (heure_demandee(s, ns), horodatages)
}

/// L'heure d'une lecture d'UDP, de ping ou de la file d'erreurs
/// (`sock_recv_timestamp`) : dite (`heures_dites`) si la socket a SO_TIMESTAMP,
/// SOF_TIMESTAMPING_RX_SOFTWARE, ou SOFTWARE et que le paquet a une heure ;
/// sinon, elle devient celle que rendra SIOCGSTAMP (`sock_write_timestamp`),
/// même sans SOCK_TIMESTAMP : un paquet qui a une heure (la clé allumée par
/// une autre socket) la laisse à SIOCGSTAMP ; un paquet sans heure y met 0, et
/// SIOCGSTAMP prendra la sienne. (La lecture d'UDP sans aucun drapeau, elle,
/// suit l'autre branche de `sock_recv_cmsgs` : `controle_udp`.)
fn heure_lue(s: &Socket, ns: u64, file_erreurs: bool) -> (Option<(i32, [u8; 16])>, Option<Horodatages>) {
    let ts = s.tsflags.load(Ordering::Relaxed);
    if s.drapeau(socket::RCVTSTAMP) || ts & socket::SOF_RX_SOFTWARE != 0 || (ns != 0 && ts & socket::SOF_SOFTWARE != 0) {
        return heures_dites(s, ns, file_erreurs);
    }
    s.horodatage.store(ns as i64, Ordering::Relaxed);
    (None, None)
}

/// Ce que dit la lecture d'un datagramme UDP (`sock_recv_cmsgs`) : si la socket
/// a l'un de ses quatre drapeaux, ou SOF_TIMESTAMPING_SOFTWARE ou RAW_HARDWARE
/// (SOCK_TIMESTAMPING_ANY), l'heure (`heure_lue`), les pertes d'avant lui
/// s'il y en a eu, sa marque, sa priorité ; sinon, avec SOCK_TIMESTAMP
/// (SIOCGSTAMP l'a demandé), l'heure gardée pour SIOCGSTAMP ; sinon, la
/// première lecture garde 0 (SIOCGSTAMP prendra la sienne, plus ENOENT).
fn controle_udp(s: &Socket, r: &socket::Recu) -> ControleSocket {
    let d = s.drapeaux.load(Ordering::Relaxed);
    let ts = s.tsflags.load(Ordering::Relaxed);
    let mut c = ControleSocket::default();
    if d & (socket::RXQ_OVFL | socket::RCVTSTAMP | socket::RCVMARK | socket::RCVPRIORITY) != 0
        || ts & (socket::SOF_SOFTWARE | socket::SOF_RAW_HARDWARE) != 0
    {
        (c.horodatage, c.horodatages) = heure_lue(s, r.contexte.horodatage, false);
        c.pertes = (d & socket::RXQ_OVFL != 0 && r.pertes != 0).then_some(r.pertes);
        c.marque = (d & socket::RCVMARK != 0).then_some(r.contexte.marque);
        c.priorite = (d & socket::RCVPRIORITY != 0).then_some(r.contexte.priorite);
    } else if d & socket::TIMESTAMP != 0 {
        s.horodatage.store(r.contexte.horodatage as i64, Ordering::Relaxed);
    } else {
        let _ = s.horodatage.compare_exchange(socket::HORODATAGE_AUCUN, 0, Ordering::Relaxed, Ordering::Relaxed);
    }
    c
}

/// Reçoit dans les morceaux `morceaux` (le `sock_recvmsg`) : une socket de
/// ping refuse MSG_OOB avant tout (`ping_recvmsg` : EOPNOTSUPP ; UDP
/// l'ignore) ; MSG_ERRQUEUE : la première erreur de la file d'erreurs
/// (`ip_recv_error` : EAGAIN s'il n'y en a pas, sans attendre ; ce qu'elle
/// porte, coupé à la place donnée, MSG_TRUNC le dit ; l'adresse visée par
/// le paquet d'origine).
fn recevoir(o: &FichierTenu, morceaux: &[(u64, u64)], drapeaux: u64) -> Result<Reception, i64> {
    if drapeaux & MSG_OOB != 0 && o.socket().protocole == Protocole::Ping {
        return Err(-EOPNOTSUPP);
    }
    // AF_UNIX n'a pas de file d'erreurs, et ne regarde pas ce drapeau.
    if drapeaux & MSG_ERRQUEUE != 0 && o.socket().protocole != Protocole::Unix {
        let s = o.socket();
        let e = s.prendre_en_file().ok_or(-EAGAIN)?;
        let total = e.donnees.longueur();
        let copie = copier_vers_morceaux(morceaux, e.donnees.donnees())?;
        // Un horodatage, un avis de MSG_ZEROCOPY, n'ont pas d'adresse à rendre (`ipv4_datagram_support_addr` :
        // ni ICMP, ni locale, ni port) ; son IP_PKTINFO dit l'adresse locale, sa
        // source (`ipv4_datagram_support_cmsg` la pose), quand celui d'une erreur
        // ICMP dit 0.0.0.0 (rien ne l'a préparé).
        let horodatage = e.origine == socket::ORIGINE_HORODATAGE;
        let recu = socket::Recu {
            vide: horodatage || e.origine == socket::ORIGINE_ZEROCOPIE, longueur: copie, source: e.adresse, port: e.port, destination: e.arrivee,
            pktinfo: (e.interface, if horodatage { e.emetteur } else { [0; 4] }), coupe: copie < total, gso: 0,
            ip: e.controle(s.tsflags.load(Ordering::Relaxed)), contexte: Default::default(), pertes: 0,
        };
        let d = if recu.coupe { MSG_TRUNC } else { 0 } | MSG_ERRQUEUE as u32;
        let (horodatage, horodatages) = heure_lue(s, e.horodatage, true);
        // Ses statistiques (OPT_STATS), après l'heure et seulement avec elle
        // (`__sock_recv_timestamp`), entières même si la place les a coupées.
        let stats = e.stats && horodatages.is_some() && total > 0;
        let socket = ControleSocket { horodatage, horodatages, stats, ..Default::default() };
        return Ok(Reception { recu, nom_unix: None, drapeaux: d, erreur: Some(e), fichiers: Vec::new(), droits: None, socket });
    }
    if o.socket().protocole == Protocole::Tcp && drapeaux & MSG_OOB != 0 {
        // L'octet urgent (`tcp_recv_urg`) : MSG_OOB dans `msg_flags`, et
        // MSG_TRUNC s'il n'y avait pas de place pour lui.
        let place = total(morceaux);
        let n = tcp::recevoir_urgent(o.socket(), drapeaux, place, |octet| copier_vers_morceaux(morceaux, &[octet]).map(|_| ()))?;
        let recu = socket::Recu::sans_emetteur(n.unwrap_or(0), false);
        let d = if n.is_some() { MSG_OOB as u32 | if place == 0 { MSG_TRUNC } else { 0 } } else { 0 };
        return Ok(Reception { recu, nom_unix: None, drapeaux: d, erreur: None, fichiers: Vec::new(), droits: None, socket: Default::default() });
    }
    if o.socket().protocole == Protocole::Unix {
        // Un morceau se copie en entier, ou pas du tout (`skb_copy_datagram_msg`) : une faute au
        // milieu ne consomme rien de lui.
        let u = unix::recevoir(o.socket(), total(morceaux), drapeaux, non_bloquant(o), |decalage, octets| {
            let c = copier_vers_morceaux_depuis(morceaux, decalage, octets)?;
            if c < octets.len() { Err(-EFAULT) } else { Ok(c) }
        })?;
        let recu = socket::Recu::sans_emetteur(u.longueur, u.coupe);
        let d = if u.coupe { MSG_TRUNC } else { 0 } | if u.urgent { MSG_OOB as u32 } else { 0 };
        let droits = u.scm.then_some(u.droits);
        // L'heure d'un message lu (un DGRAM, un SEQPACKET), seulement avec
        // SO_TIMESTAMP (`unix_dgram_recvmsg` : SO_TIMESTAMPING seule n'en dit
        // rien) ; ce qui reste à lire d'un flux, après toute lecture qui
        // réussit, même vide (la fin) ou MSG_PEEK, mais pas l'octet urgent
        // (`unix_stream_read_generic`).
        let s = o.socket();
        let flux = s.sorte == unix::SOCK_STREAM;
        let (horodatage, horodatages) =
            if !flux && u.scm && s.drapeau(socket::RCVTSTAMP) { heures_dites(s, u.horodatage, false) } else { (None, None) };
        let socket = ControleSocket {
            horodatage,
            horodatages,
            inq: if flux && !u.urgent && s.drapeau(socket::INQ) { unix::a_lire(s).ok().map(|n| n as i32) } else { None },
            ..Default::default()
        };
        return Ok(Reception { recu, nom_unix: u.adresse, drapeaux: d, erreur: None, fichiers: u.fichiers, droits, socket });
    }
    if o.socket().protocole == Protocole::Tcp {
        // Un flux : les octets à la suite dans les morceaux, sans émetteur
        // (`recvfrom` rend une adresse de longueur 0, mesuré).
        let (n, heure) = tcp::recevoir_programme_horodate(o.socket(), total(morceaux), drapeaux, non_bloquant(o), |decalage, octets| {
            copier_vers_morceaux_depuis(morceaux, decalage, octets)
        })?;
        let recu = socket::Recu::sans_emetteur(n, false);
        // Une heure seulement si la lecture a touché des octets reçus avec une
        // heure, et jamais la sienne (`tcp_recv_timestamp` : une heure nulle ne
        // dit rien) ; SCM_TIMESTAMPING sans regarder la file d'erreurs.
        let (horodatage, horodatages) = match heure.filter(|&h| h != 0) {
            Some(h) => heures_dites(o.socket(), h, false),
            None => (None, None),
        };
        let socket = ControleSocket { horodatage, horodatages, ..Default::default() };
        return Ok(Reception { recu, nom_unix: None, drapeaux: 0, erreur: None, fichiers: Vec::new(), droits: None, socket });
    }
    let recu = socket::prendre(o.socket(), total(morceaux), drapeaux, non_bloquant(o), |octets| copier_vers_morceaux(morceaux, octets))?;
    let drapeaux = if recu.coupe { MSG_TRUNC } else { 0 };
    // Rien de lu (la lecture arrêtée) : rien à dire (`skb` nul).
    let s = o.socket();
    let socket = match s.protocole {
        _ if recu.vide => ControleSocket::default(),
        Protocole::Udp => controle_udp(s, &recu),
        _ => {
            let (horodatage, horodatages) = heure_lue(s, recu.contexte.horodatage, false);
            ControleSocket { horodatage, horodatages, ..Default::default() }
        }
    };
    Ok(Reception { recu, nom_unix: None, drapeaux, erreur: None, fichiers: Vec::new(), droits: None, socket })
}

/// sendto(fd, tampon, longueur, drapeaux, adresse, longueur de l'adresse) :
/// le tampon vérifié d'abord (EFAULT), puis le descripteur, puis
/// l'adresse (si `adresse` n'est pas nulle : même vide, elle compte).
pub fn sendto(fd: u64, tampon: u64, longueur: u64, drapeaux: u64, adresse: u64, longueur_adresse: u64) -> i64 {
    let longueur = longueur.min(0x7fff_f000);
    if !crate::copie_utilisateur::dans_les_bornes(tampon, longueur) {
        return -EFAULT;
    }
    en_i64((|| {
        let o = tenir(fd)?;
        let a = if adresse != 0 { Some(copier_adresse(adresse, longueur_adresse)?) } else { None };
        Ok(envoyer(&o, a.as_ref().map(Adresse::octets), &[(tampon, longueur)], drapeaux as u32 as u64, Ok(Controle::default()), unix::Scm::default()))
    })())
}

/// recvfrom(fd, tampon, longueur, drapeaux, adresse, longueur de
/// l'adresse) : l'émetteur rendu si `adresse` n'est pas nulle, après la
/// réception (une faute là rend EFAULT, le datagramme pris).
pub fn recvfrom(fd: u64, tampon: u64, longueur: u64, drapeaux: u64, adresse: u64, longueur_adresse: u64) -> i64 {
    let longueur = longueur.min(0x7fff_f000);
    if !crate::copie_utilisateur::dans_les_bornes(tampon, longueur) {
        return -EFAULT;
    }
    en_i64((|| {
        let o = tenir(fd)?;
        let r = recevoir(&o, &[(tampon, longueur)], drapeaux as u32 as u64)?;
        if adresse != 0 {
            let source = socket::sockaddr_in(r.recu.source, r.recu.port);
            let a = match &r.nom_unix {
                Some(n) => n.octets(),
                None if r.recu.vide => &[],
                None => &source,
            };
            rendre_adresse(a, adresse, longueur_adresse)?;
        }
        Ok(r.recu.longueur as i64)
    })())
}

/// Un `struct msghdr` lu du programme (`copy_msghdr_from_user`).
struct Message {
    nom: u64,
    longueur_nom: usize,
    morceaux: Vec<(u64, u64)>,
    controle: u64,
    longueur_controle: u64,
}

/// Lit le `msghdr` à `adresse` : une copie (EFAULT) ; sans nom, sa
/// longueur est 0 ; négative : EINVAL ; plus de 128 : 128 ; plus de 1024
/// morceaux : EMSGSIZE ; puis les morceaux (EINVAL, EFAULT).
fn lire_message(adresse: u64) -> Result<Message, i64> {
    let mut o = [0u8; 56];
    copier_depuis_utilisateur(&mut o, adresse).map_err(|_| -EFAULT)?;
    let mot = |i: usize| u64::from_le_bytes(o[i..i + 8].try_into().unwrap_or([0; 8]));
    let nom = mot(0);
    let mut longueur_nom = i32::from_le_bytes(o[8..12].try_into().unwrap_or([0; 4]));
    if nom == 0 {
        longueur_nom = 0;
    }
    if longueur_nom < 0 {
        return Err(-EINVAL);
    }
    let longueur_nom = (longueur_nom as usize).min(ADRESSE_MAX);
    let (iov, nombre) = (mot(16), mot(24));
    if nombre > 1024 {
        return Err(-EMSGSIZE);
    }
    let morceaux = appels_fichiers::morceaux(iov, nombre)?;
    Ok(Message { nom, longueur_nom, morceaux, controle: mot(32), longueur_controle: mot(40) })
}

/// L'en-tête d'un message de contrôle (`struct cmsghdr`) : sa longueur,
/// son niveau, sa sorte ; 16 octets.
const CMSG_ENTETE: usize = 16;

fn aligner(n: usize) -> usize {
    (n + 7) & !7
}

/// La première passe d'un envoi UDP, celle d'`udp_cmsg_send` : la forme de chaque message
/// (`CMSG_OK`), puis chaque message de SOL_UDP (UDP_SEGMENT, un `u16`; tout autre : EINVAL), avant
/// que `ip_cmsg_send` ne lise ceux de SOL_IP et de SOL_SOCKET : un message de SOL_UDP faux
/// donne EINVAL même derrière un SO_MARK ou un SO_PRIORITY sans droits (EPERM, que la seconde
/// passe aurait rendu la première).
fn controle_de_udp(c: &[u8]) -> Result<(), i64> {
    let mut i = 0;
    while c.len() >= i + CMSG_ENTETE {
        let longueur = u64::from_le_bytes(c[i..i + 8].try_into().unwrap_or([0; 8])) as usize;
        if longueur < CMSG_ENTETE || longueur > c.len() - i {
            return Err(-EINVAL);
        }
        let niveau = i32::from_le_bytes(c[i + 8..i + 12].try_into().unwrap_or([0; 4]));
        let sorte = i32::from_le_bytes(c[i + 12..i + 16].try_into().unwrap_or([0; 4]));
        if niveau == SOL_UDP && !(sorte == UDP_SEGMENT && longueur - CMSG_ENTETE == 2) {
            return Err(-EINVAL);
        }
        i += aligner(longueur);
    }
    Ok(())
}

/// Les messages de contrôle d'un envoi (`ip_cmsg_send`, et
/// `__sock_cmsg_send` pour SOL_SOCKET), déjà copiés : chacun doit tenir
/// (`CMSG_OK` : EINVAL) ; SOL_IP : IP_RETOPTS (les options de cet envoi :
/// ses 40 premiers octets, vérifiées comme IP_OPTIONS, `root` : avec
/// CAP_NET_RAW ; fausses : EINVAL ; le dernier compte), IP_PKTINFO (sa
/// source), IP_TTL (1 à 255), IP_TOS (un entier ou un octet, 0 à 255),
/// IP_PROTOCOL (un entier, 1 à 255 : sans effet pour UDP et ping, il ne
/// sert qu'aux sockets brutes), un autre : EINVAL ;
/// SOL_SOCKET : SCM_RIGHTS et SCM_CREDENTIALS ignorés (ceux d'AF_UNIX),
/// SCM_TXTIME (un `u64` exactement ; seulement si SO_TXTIME est posé,
/// `txtime`, sinon EINVAL : l'heure de départ voulue, que rien ne lit chez
/// nous, voir socket.rs), SO_MARK (la marque de cet envoi : CAP_NET_RAW ou
/// CAP_NET_ADMIN, EPERM, avant la longueur, un `u32`, EINVAL), SO_PRIORITY
/// (sa priorité : un `u32`, EINVAL, puis 0 à 6 sans droits, EPERM), et
/// IP_TOS donne aussi sa priorité (`rt_tos2priority`) : de ces deux-là, le
/// dernier compte, dans l'ordre des messages (mesuré : IP_TOS 0x10, la
/// priorité 6), SO_TIMESTAMPING (_OLD ou _NEW : un `u32` de drapeaux
/// d'émission seulement, TX_RECORD_MASK, sinon EINVAL ; ils remplacent ceux
/// de la socket pour cet envoi, le dernier compte), SCM_TS_OPT_ID (la clé de
/// cet envoi : pas pour TCP, et seulement si la socket a OPT_ID dans
/// `tsflags`, ses drapeaux à cet instant ; un `u32` ; EINVAL) ; un autre :
/// EINVAL ; SOL_UDP : UDP_SEGMENT, un `u16`, sinon EINVAL ; un autre
/// niveau est ignoré. Selon qui lit (`protocole`), comme chez Linux : UDP
/// lit SOL_UDP (`udp_cmsg_send`), puis SOL_IP et SOL_SOCKET
/// (`ip_cmsg_send`) ; ping, seulement ces deux-là (SOL_UDP est sauté) ; TCP,
/// seulement SOL_SOCKET (`sock_cmsg_send`, dans `tcp_sendmsg_locked`) : un
/// message d'un autre niveau, même faux, ne compte pas (mesuré).
fn lire_controle(c: &[u8], root: bool, protocole: Protocole, txtime: bool, tsflags: u32) -> Result<Controle, i64> {
    let mut r = Controle::default();
    if protocole == Protocole::Udp {
        controle_de_udp(c)?;
    }
    let mut i = 0;
    while c.len() >= i + CMSG_ENTETE {
        let longueur = u64::from_le_bytes(c[i..i + 8].try_into().unwrap_or([0; 8])) as usize;
        if longueur < CMSG_ENTETE || longueur > c.len() - i {
            return Err(-EINVAL);
        }
        let niveau = i32::from_le_bytes(c[i + 8..i + 12].try_into().unwrap_or([0; 4]));
        let sorte = i32::from_le_bytes(c[i + 12..i + 16].try_into().unwrap_or([0; 4]));
        r.ip |= niveau != SOL_UDP;
        let lu = match protocole {
            Protocole::Tcp => niveau == SOL_SOCKET,
            Protocole::Ping => niveau != SOL_UDP,
            _ => true,
        };
        if !lu {
            i += aligner(longueur);
            continue;
        }
        let d = &c[i + CMSG_ENTETE..i + longueur];
        let entier = || -> Result<i32, i64> {
            if d.len() != 4 {
                return Err(-EINVAL);
            }
            Ok(i32::from_le_bytes([d[0], d[1], d[2], d[3]]))
        };
        match (niveau, sorte) {
            (SOL_IP, IP_RETOPTS) => {
                let n = d.len().min(format_ipv4::OPTIONS_MAX);
                let o = format_ipv4::options_a_envoyer(&d[..n], root, &ipv4::unicast);
                r.options = Some(o.map_err(|_| -EINVAL)?);
            }
            (SOL_IP, IP_PROTOCOL) => {
                if !(1..=255).contains(&entier()?) {
                    return Err(-EINVAL);
                }
            }
            (SOL_IP, IP_PKTINFO) => {
                if d.len() != 12 {
                    return Err(-EINVAL);
                }
                // (L'interface 0 n'en demande aucune, et n'efface pas celle d'un message d'avant.)
                let interface = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
                if interface != 0 {
                    r.interface = Some(interface);
                }
                r.source = Some([d[4], d[5], d[6], d[7]]);
            }
            (SOL_IP, IP_TTL) => match entier()? {
                v @ 1..=255 => r.ttl = Some(v as u8),
                _ => return Err(-EINVAL),
            },
            (SOL_IP, IP_TOS) => {
                let v = if d.len() == 1 { d[0] as i32 } else { entier()? };
                if !(0..=255).contains(&v) {
                    return Err(-EINVAL);
                }
                r.tos = Some(v as u8);
                r.priorite = Some(priorite_du_tos(v as u8));
            }
            // UDP_SEGMENT : un `u16` (`__udp_cmsg_send` : `cmsg_len` de CMSG_LEN(2)) ; il remplace
            // l'option de la socket pour cet envoi, 0 compris. Tout autre message de SOL_UDP : EINVAL.
            (SOL_UDP, UDP_SEGMENT) if d.len() == 2 => r.gso = Some(u16::from_le_bytes([d[0], d[1]])),
            (SOL_IP, _) | (SOL_UDP, _) => return Err(-EINVAL),
            (SOL_SOCKET, SCM_RIGHTS | SCM_CREDENTIALS) => r.droits = true,
            (SOL_SOCKET, SCM_TXTIME) if txtime && d.len() == 8 => {}
            (SOL_SOCKET, SO_MARK) => {
                if !root {
                    return Err(-EPERM);
                }
                r.marque = Some(entier()? as u32);
            }
            (SOL_SOCKET, SO_PRIORITY) => {
                let v = entier()?;
                if !(0..=6).contains(&v) && !root {
                    return Err(-EPERM);
                }
                r.priorite = Some(v as u32);
            }
            (SOL_SOCKET, SO_TIMESTAMPING_OLD | SO_TIMESTAMPING_NEW) => {
                let v = entier()? as u32;
                if v & !socket::SOF_TX_RECORD_MASK != 0 {
                    return Err(-EINVAL);
                }
                r.horodatage = Some(v);
            }
            (SOL_SOCKET, SCM_TS_OPT_ID) => {
                if protocole == Protocole::Tcp || tsflags & socket::SOF_OPT_ID == 0 {
                    return Err(-EINVAL);
                }
                r.ts_opt_id = Some(entier()? as u32);
            }
            (SOL_SOCKET, _) => return Err(-EINVAL),
            _ => {}
        }
        i += aligner(longueur);
    }
    Ok(r)
}

/// Les messages de contrôle d'un envoi par AF_UNIX (`__scm_send`) : sur SOL_SOCKET seulement,
/// SCM_RIGHTS, en les tenant (au plus 253 en tout, EINVAL ; un qui n'est pas ouvert, EBADF ; ceux
/// d'O_PATH aussi : `fget_raw`) ; SCM_CREDENTIALS, ses droits, ou ceux qu'il a le droit de donner
/// (`scm_check_creds`) : EINVAL pour -1, EPERM pour un autre pid, ou une identité qui n'est pas la
/// sienne (nos programmes n'ont aucune capacité) ; un autre genre : EINVAL.
fn lire_controle_unix(c: &[u8]) -> Result<unix::Scm, i64> {
    let mut scm = unix::Scm::default();
    let mut i = 0;
    while c.len() >= i + CMSG_ENTETE {
        let longueur = u64::from_le_bytes(c[i..i + 8].try_into().unwrap_or([0; 8])) as usize;
        if longueur < CMSG_ENTETE || longueur > c.len() - i {
            return Err(-EINVAL);
        }
        let niveau = i32::from_le_bytes(c[i + 8..i + 12].try_into().unwrap_or([0; 4]));
        let sorte = i32::from_le_bytes(c[i + 12..i + 16].try_into().unwrap_or([0; 4]));
        let d = &c[i + CMSG_ENTETE..i + longueur];
        match (niveau, sorte) {
            (SOL_SOCKET, SCM_RIGHTS) => {
                if d.len() / 4 > unix::SCM_MAX_FD || scm.fichiers.len() + d.len() / 4 > unix::SCM_MAX_FD {
                    return Err(-EINVAL);
                }
                scm.fichiers.try_reserve(d.len() / 4).map_err(|_| -ENOMEM)?;
                for fd in d.chunks_exact(4) {
                    let fd = i32::from_le_bytes([fd[0], fd[1], fd[2], fd[3]]);
                    if fd < 0 {
                        return Err(-EBADF);
                    }
                    scm.fichiers.ajouter_dans_la_place(appels_fichiers::tenir(fd as u64)?);
                }
            }
            (SOL_SOCKET, SCM_CREDENTIALS) => {
                let [p0, p1, p2, p3, u0, u1, u2, u3, g0, g1, g2, g3] = *d else { return Err(-EINVAL) };
                let (pid, uid, gid) = (u32::from_le_bytes([p0, p1, p2, p3]), u32::from_le_bytes([u0, u1, u2, u3]), u32::from_le_bytes([g0, g1, g2, g3]));
                if uid == u32::MAX || gid == u32::MAX {
                    return Err(-EINVAL);
                }
                let permis = processus::avec(|p| pid == p.pid && uid == p.identite.uid && gid == p.identite.gid);
                if !permis {
                    return Err(-EPERM);
                }
                // Les siens, donc : son processus, que SCM_PIDFD désignera (`find_get_pid`).
                scm.droits = Some(unix::droits_courants());
            }
            (SOL_SOCKET, _) => return Err(-EINVAL),
            _ => {}
        }
        i += aligner(longueur);
    }
    Ok(scm)
}

/// Envoie un `msghdr` déjà lu (`____sys_sendmsg`) : ses messages de
/// contrôle copiés (plus de 36 octets, la place que Linux a sur sa pile,
/// passent par `sock_kmalloc` : avec la mémoire des options de la socket,
/// ils doivent rester sous `optmem_max`, strictement, sinon ENOBUFS, avant
/// d'allouer quoi que ce soit ; plus qu'INT_MAX aussi ; EFAULT), puis
/// l'envoi.
fn envoyer_message(o: &FichierTenu, m: &Message, drapeaux: u64) -> i64 {
    let nom = if m.longueur_nom > 0 {
        match copier_adresse(m.nom, m.longueur_nom as u64) {
            Ok(a) => Some(a),
            Err(e) => return e,
        }
    } else {
        None
    };
    let mut scm = unix::Scm::default();
    let controle = if m.longueur_controle > 0 {
        const SUR_LA_PILE: u64 = 36;
        let options = o.socket().memoire_des_options() as u64;
        if m.longueur_controle > i32::MAX as u64
            || (m.longueur_controle > SUR_LA_PILE && options + m.longueur_controle >= socket::OPTMEM_MAX as u64)
        {
            return -ENOBUFS;
        }
        let Ok(mut c) = faillible::remplie(m.longueur_controle as usize, 0) else { return -ENOMEM };
        if copier_depuis_utilisateur(&mut c, m.controle).is_err() {
            return -EFAULT;
        }
        if o.socket().protocole == Protocole::Unix {
            match lire_controle_unix(&c) {
                Ok(s) => scm = s,
                Err(e) => return e,
            }
            Ok(Controle::default())
        } else {
            let s = o.socket();
            let txtime = s.appels.verrouiller().options.txtime;
            lire_controle(&c, socket::appelant_privilegie(), s.protocole, txtime, s.tsflags.load(Ordering::Relaxed))
        }
    } else {
        Ok(Controle::default())
    };
    envoyer(o, nom.as_ref().map(Adresse::octets), &m.morceaux, drapeaux, controle, scm)
}

/// sendmsg(fd, message, drapeaux) : MSG_CMSG_COMPAT (EINVAL), le
/// descripteur, puis le `msghdr`.
pub fn sendmsg(fd: u64, message: u64, drapeaux: u64) -> i64 {
    let drapeaux = drapeaux as u32 as u64;
    if drapeaux & MSG_CMSG_COMPAT != 0 {
        return -EINVAL;
    }
    en_i64((|| {
        let o = tenir(fd)?;
        let m = lire_message(message)?;
        Ok(envoyer_message(&o, &m, drapeaux))
    })())
}

/// sendmmsg(fd, messages, nombre, drapeaux) (`__sys_sendmmsg`) :
/// MSG_CMSG_COMPAT (EINVAL), le descripteur ; au plus 1024 messages ;
/// chacun envoyé, sa longueur écrite dans son `msg_len` ; arrêté à la
/// première erreur, ou après un message parti en partie seulement (un flux, TCP ou
/// AF_UNIX, dont le tampon se remplit, ou dont la copie faute en route :
/// `msg_data_left`) : le suivant se collerait derrière un message tronqué, et
/// l'autre bout lirait un flux faux sans aucune erreur ; rend le nombre envoyé,
/// ou l'erreur si aucun ne l'a été.
pub fn sendmmsg(fd: u64, messages: u64, nombre: u64, drapeaux: u64) -> i64 {
    let drapeaux = drapeaux as u32 as u64;
    if drapeaux & MSG_CMSG_COMPAT != 0 {
        return -EINVAL;
    }
    let o = match tenir(fd) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let nombre = (nombre as u32).min(1024) as u64;
    let mut faits = 0;
    let mut erreur = 0;
    for k in 0..nombre {
        let entree = messages + k * 64;
        let (r, demande) = match lire_message(entree) {
            Ok(m) => (envoyer_message(&o, &m, drapeaux), total(&m.morceaux)),
            Err(e) => (e, 0),
        };
        if r < 0 {
            erreur = r;
            break;
        }
        if copier_vers_utilisateur(entree + 56, &(r as u32).to_le_bytes()).is_err() {
            erreur = -EFAULT;
            break;
        }
        faits += 1;
        if (r as usize) < demande {
            break;
        }
    }
    if faits > 0 { faits } else { erreur }
}

/// Les messages de contrôle d'une réception, écrits à la suite dans la
/// place du programme (`put_cmsg`) : un qui ne tient pas est coupé (ou
/// omis s'il n'y a pas même la place de son en-tête), et MSG_CTRUNC le dit.
struct ControleSortant {
    adresse: u64,
    place: u64,
    utilise: u64,
}

impl ControleSortant {
    /// Les descripteurs arrivés (`scm_detach_fds`) : autant que la place en laisse : chacun a
    /// son numéro ; ce qui reste est lâché, et MSG_CTRUNC le dit, comme un numéro qui
    /// manque (EMFILE, qui n'est pas une erreur ici : les octets sont lus).
    fn ecrire_descripteurs(&mut self, fichiers: &[FichierTenu], fermer_a_l_exec: bool, drapeaux: &mut u32) {
        let reste = self.place - self.utilise;
        let fdmax = if reste <= CMSG_ENTETE as u64 { 0 } else { ((reste - CMSG_ENTETE as u64) / 4).min(fichiers.len() as u64) };
        let donnees = self.adresse + self.utilise + CMSG_ENTETE as u64;
        let mut i = 0;
        while i < fdmax {
            let ecrit = appels_fichiers::recevoir_fichier(&fichiers[i as usize], fermer_a_l_exec, |fd| {
                copier_vers_utilisateur(donnees + i * 4, &(fd as i32).to_le_bytes()).is_ok()
            });
            if ecrit.is_err() {
                break;
            }
            i += 1;
        }
        if i > 0 {
            let longueur = CMSG_ENTETE as u64 + i * 4;
            let mut o = [0u8; CMSG_ENTETE];
            o[..8].copy_from_slice(&longueur.to_le_bytes());
            o[8..12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
            o[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
            if copier_vers_utilisateur(self.adresse + self.utilise, &o).is_ok() {
                self.utilise += (aligner(longueur as usize) as u64).min(reste);
            }
        }
        if i < fichiers.len() as u64 {
            *drapeaux |= MSG_CTRUNC;
        }
    }

    /// SCM_PIDFD (`scm_pidfd_recv`) : le pidfd du processus de l'émetteur, s'il y en a un
    /// (un message sans droits : rien), installé avec FD_CLOEXEC, MSG_CMSG_CLOEXEC ou
    /// non (`pidfd_prepare`). Moins de place que son message entier (20 octets) : rien,
    /// et MSG_CTRUNC, même sans processus ; jamais coupé, donc. Un pidfd impossible
    /// (EMFILE, ENOMEM) n'est pas une erreur de l'appel : son numéro d'erreur, négatif,
    /// tient la place du descripteur (mesuré : -24). Une faute en écrivant le message :
    /// le pidfd défait.
    fn ecrire_pidfd(&mut self, d: unix::Droits, drapeaux: &mut u32) {
        if self.place - self.utilise < (CMSG_ENTETE + 4) as u64 {
            *drapeaux |= MSG_CTRUNC;
            return;
        }
        let Some(e) = d.processus else { return };
        match crate::pidfd::preparer_pour(e) {
            Ok(p) => {
                if self.ecrire(SOL_SOCKET, SCM_PIDFD, &(p.numero() as i32).to_le_bytes(), drapeaux) {
                    p.installer(true);
                }
            }
            Err(errno) => {
                self.ecrire(SOL_SOCKET, SCM_PIDFD, &(errno as i32).to_le_bytes(), drapeaux);
            }
        }
    }

    /// Une faute en l'écrivant ne fait rien : il n'est pas compté (Linux
    /// ignore ce que rend `put_cmsg` sur ce chemin ; l'appel réussit, la
    /// place prise ne bouge pas), mais l'appelant le sait (false), pour
    /// défaire ce que le message donnait (SCM_PIDFD). Rend true sinon, même
    /// omis faute de place (MSG_CTRUNC) : qui doit défaire ce que le message
    /// donne vérifie la place d'abord (`ecrire_pidfd`, comme `scm_pidfd_recv`).
    fn ecrire(&mut self, niveau: i32, sorte: i32, donnees: &[u8], drapeaux: &mut u32) -> bool {
        let reste = self.place - self.utilise;
        if self.adresse == 0 || reste < CMSG_ENTETE as u64 {
            *drapeaux |= MSG_CTRUNC;
            return true;
        }
        let mut longueur = (CMSG_ENTETE + donnees.len()) as u64;
        if reste < longueur {
            *drapeaux |= MSG_CTRUNC;
            longueur = reste;
        }
        // L'en-tête, puis les données, coupées à la place qui reste (sans copie
        // intermédiaire : SCM_TIMESTAMPING a 48 octets, et rien ne borne ce que
        // dira un message à venir).
        let mut o = [0u8; CMSG_ENTETE];
        o[..8].copy_from_slice(&longueur.to_le_bytes());
        o[8..12].copy_from_slice(&niveau.to_le_bytes());
        o[12..16].copy_from_slice(&sorte.to_le_bytes());
        let corps = &donnees[..longueur as usize - CMSG_ENTETE];
        if copier_vers_utilisateur(self.adresse + self.utilise, &o).is_err()
            || copier_vers_utilisateur(self.adresse + self.utilise + CMSG_ENTETE as u64, corps).is_err()
        {
            return false;
        }
        self.utilise += (aligner(CMSG_ENTETE + donnees.len()) as u64).min(reste);
        true
    }
}

/// Les messages de contrôle IP d'une réception après IP_PKTINFO, dans l'ordre
/// d'`ip_cmsg_recv_offset`, chacun si la socket le demande (`options`) : IP_TTL (un
/// int), IP_TOS (un octet), IP_RECVOPTS (les options telles que reçues, si le paquet
/// en a), IP_RETOPTS (leur écho défait : ce qu'on renverrait ; un écho impossible :
/// MSG_CTRUNC, rien d'écrit), IP_PASSSEC (rien : pas de module de sécurité, comme un
/// Linux sans LSM), IP_ORIGDSTADDR (la destination, et les octets 2 et 3 du transport),
/// IP_CHECKSUM (la somme complète), IP_RECVFRAGSIZE (un paquet recollé).
/// `destination` : celle du paquet.
fn controle_ip(c: &mut ControleSortant, options: &socket::Options, ip: &socket::ControleIp, destination: [u8; 4], drapeaux: &mut u32) {
    let e = &ip.entete;
    if options.recvttl {
        c.ecrire(SOL_IP, IP_TTL, &(e.ttl as i32).to_le_bytes(), drapeaux);
    }
    if options.recvtos {
        c.ecrire(SOL_IP, IP_TOS, &[e.tos], drapeaux);
    }
    if options.recvopts && e.longueur_options != 0 {
        c.ecrire(SOL_IP, IP_RECVOPTS, e.options(), drapeaux);
    }
    if options.retopts && e.longueur_options != 0 {
        match format_ipv4::options_echo(e.options(), &e.compilees, ip.source, &ipv4::unicast) {
            Ok(mut d) => {
                d.defaire();
                c.ecrire(SOL_IP, IP_RETOPTS, d.octets(), drapeaux);
            }
            Err(()) => *drapeaux |= MSG_CTRUNC,
        }
    }
    if options.origdstaddr
        && let Some(port) = ip.port
    {
        c.ecrire(SOL_IP, IP_ORIGDSTADDR, &socket::sockaddr_in(destination, port), drapeaux);
    }
    if options.checksum
        && let Some(somme) = ip.somme
    {
        c.ecrire(SOL_IP, IP_CHECKSUM, &somme.to_le_bytes(), drapeaux);
    }
    if options.recvfragsize && e.fragment_max != 0 {
        c.ecrire(SOL_IP, IP_RECVFRAGSIZE, &(e.fragment_max as i32).to_le_bytes(), drapeaux);
    }
}

/// Reçoit dans un `msghdr` déjà lu, à `adresse` (`____sys_recvmsg`) :
/// l'émetteur (si le message a un nom), IP_PKTINFO si la socket le
/// demande, puis `msg_flags` et la place prise par les messages de
/// contrôle. Rend la longueur reçue, et `msg_flags`.
fn recevoir_message(o: &FichierTenu, adresse: u64, m: &Message, drapeaux: u64) -> Result<(i64, u32), i64> {
    let mut r = recevoir(o, &m.morceaux, drapeaux)?;
    if m.nom != 0 {
        let source = socket::sockaddr_in(r.recu.source, r.recu.port);
        let a = match &r.nom_unix {
            Some(n) => n.octets(),
            None if r.recu.vide => &[],
            None => &source,
        };
        rendre_adresse(a, m.nom, adresse + 8)?;
    }
    // MSG_CMSG_CLOEXEC demandé revient dans msg_flags (`____sys_recvmsg`).
    r.drapeaux |= (drapeaux & MSG_CMSG_CLOEXEC) as u32;
    let mut c = ControleSortant { adresse: m.controle, place: m.longueur_controle, utilise: 0 };
    // Ceux de SOL_SOCKET d'abord (`sock_recv_cmsgs`, avant les adresses et IP ;
    // l'heure d'AF_UNIX avant ses droits), dans l'ordre de `__sock_recv_cmsgs`.
    if let Some((sorte, o)) = &r.socket.horodatage {
        c.ecrire(SOL_SOCKET, *sorte, o, &mut r.drapeaux);
    }
    if let Some((sorte, o)) = &r.socket.horodatages {
        c.ecrire(SOL_SOCKET, *sorte, o, &mut r.drapeaux);
    }
    if r.socket.stats
        && let Some(e) = &r.erreur
    {
        c.ecrire(SOL_SOCKET, SCM_TIMESTAMPING_OPT_STATS, e.donnees.donnees(), &mut r.drapeaux);
    }
    for (sorte, v) in [(SO_RXQ_OVFL, r.socket.pertes), (SO_MARK, r.socket.marque), (SO_PRIORITY, r.socket.priorite)] {
        if let Some(v) = v {
            c.ecrire(SOL_SOCKET, sorte, &v.to_le_bytes(), &mut r.drapeaux);
        }
    }
    // UDP_GRO : la taille des segments d'un datagramme que lo a gardé entier, si la socket
    // l'a encore à la lecture (`udp_cmsg_recv`, `udp_recvmsg`, après ceux de SOL_SOCKET).
    if r.recu.gso != 0 && o.socket().gro.load(Ordering::Relaxed) {
        c.ecrire(SOL_UDP, UDP_GRO, &i32::from(r.recu.gso).to_le_bytes(), &mut r.drapeaux);
    }
    // Les messages de contrôle IP (`ip_cmsg_recv_offset`), dans l'ordre de
    // Linux : pour un datagramme ; pour une entrée de la file d'erreurs, si
    // `ipv4_datagram_support_cmsg` le permet (une erreur d'ICMP ; un
    // horodatage d'émission avec OPT_CMSG et une interface), ceux de son paquet.
    let options = o.socket().appels.verrouiller().options;
    if r.recu.ip.is_some() && options.pktinfo {
        // in_pktinfo : l'interface d'arrivée, l'adresse locale à laquelle
        // répondre, la destination. Les deux premières telles que les a
        // préparées l'arrivée d'un datagramme UDP (`ipv4_pktinfo_prepare`,
        // udp.rs : rien si la socket n'avait pas encore IP_PKTINFO). Pour une
        // erreur, `ip_recv_error` rend le contrôle du message ICMP, que rien
        // n'a préparé, et une réponse de ping de même (`ping_rcv` ne le
        // prépare pas, mesuré) : l'interface d'arrivée telle quelle, et
        // 0.0.0.0 (le `faddr` de ses options IP) ; pour un horodatage
        // d'émission, l'interface de départ et la source du paquet
        // (`ipv4_datagram_support_cmsg` les pose).
        let (interface, locale) = r.recu.pktinfo;
        let mut info = [0u8; 12];
        info[..4].copy_from_slice(&(interface as i32).to_le_bytes());
        info[4..8].copy_from_slice(&locale);
        info[8..12].copy_from_slice(&r.recu.destination);
        c.ecrire(SOL_IP, IP_PKTINFO, &info, &mut r.drapeaux);
    }
    if let Some(ip) = r.recu.ip {
        controle_ip(&mut c, &options, &ip, r.recu.destination, &mut r.drapeaux);
    }
    // L'erreur elle-même (IP_RECVERR) : sa `sock_extended_err` (errno,
    // origine, genre, code, un octet nul, info, data : les extensions du
    // message, RFC 4884, ou la clé d'un horodatage), puis SO_EE_OFFENDER,
    // l'adresse de qui l'a dite quand elle a des messages de contrôle IP
    // (`ipv4_datagram_support_cmsg` : une erreur ICMP, l'émetteur du message ;
    // un horodatage avec OPT_CMSG, la source du paquet) ; sinon nulle.
    if let Some(e) = &r.erreur {
        let mut o = [0u8; 32];
        o[..4].copy_from_slice(&e.errno.to_le_bytes());
        o[4] = e.origine;
        o[5] = e.genre;
        o[6] = e.code;
        o[8..12].copy_from_slice(&e.info.to_le_bytes());
        o[12..16].copy_from_slice(&e.ee_data.to_le_bytes());
        if r.recu.ip.is_some() {
            o[16..32].copy_from_slice(&socket::sockaddr_in(e.emetteur, 0));
        }
        c.ecrire(SOL_IP, IP_RECVERR, &o, &mut r.drapeaux);
    }
    // Les droits, les descripteurs et le pidfd de l'émetteur (`scm_recv_unix`) : sans place du
    // tout, seulement MSG_CTRUNC.
    if let Some(d) = r.droits.take() {
        let (passcred, passpidfd) = (unix::passcred(o.socket()), unix::passpidfd(o.socket()));
        if m.controle == 0 {
            if passcred || passpidfd || !r.fichiers.is_empty() {
                r.drapeaux |= MSG_CTRUNC;
            }
        } else {
            if passcred {
                let mut u = [0u8; 12];
                u[..4].copy_from_slice(&d.pid().to_le_bytes());
                u[4..8].copy_from_slice(&d.uid.to_le_bytes());
                u[8..12].copy_from_slice(&d.gid.to_le_bytes());
                c.ecrire(SOL_SOCKET, SCM_CREDENTIALS, &u, &mut r.drapeaux);
            }
            if !r.fichiers.is_empty() {
                c.ecrire_descripteurs(&r.fichiers, drapeaux & MSG_CMSG_CLOEXEC != 0, &mut r.drapeaux);
            }
            if passpidfd {
                c.ecrire_pidfd(d, &mut r.drapeaux);
            }
        }
    }
    // SO_INQ d'AF_UNIX en flux : ce qui reste à lire, après les droits.
    if let Some(n) = r.socket.inq {
        c.ecrire(SOL_SOCKET, SCM_INQ, &n.to_le_bytes(), &mut r.drapeaux);
    }
    if copier_vers_utilisateur(adresse + 48, &r.drapeaux.to_le_bytes()).is_err()
        || copier_vers_utilisateur(adresse + 40, &c.utilise.to_le_bytes()).is_err() {
        return Err(-EFAULT);
    }
    Ok((r.recu.longueur as i64, r.drapeaux))
}

/// recvmsg(fd, message, drapeaux).
pub fn recvmsg(fd: u64, message: u64, drapeaux: u64) -> i64 {
    let drapeaux = drapeaux as u32 as u64;
    if drapeaux & MSG_CMSG_COMPAT != 0 {
        return -EINVAL;
    }
    en_i64((|| {
        let o = tenir(fd)?;
        let m = lire_message(message)?;
        recevoir_message(&o, message, &m, drapeaux).map(|(n, _)| n)
    })())
}

/// L'erreur en attente de `s`, prise (`sock_error`) : chaque sorte la garde avec ce qui la pose
/// (TCP avec sa connexion, AF_UNIX avec son état).
fn prendre_erreur(s: &Socket) -> i32 {
    match s.protocole {
        Protocole::Tcp => tcp::prendre_erreur_seule(s),
        Protocole::Unix => unix::prendre_erreur(s),
        Protocole::Udp | Protocole::Ping => s.prendre_erreur(),
    }
}

/// Repose l'erreur `erreur` de `s` : l'appel suivant la rendra.
fn poser_erreur(s: &Socket, erreur: i32) {
    match s.protocole {
        Protocole::Tcp => tcp::poser_erreur(s, erreur),
        Protocole::Unix => unix::poser_erreur(s, erreur),
        Protocole::Udp | Protocole::Ping => s.reception.verrouiller().erreur = erreur,
    }
}

/// recvmmsg(fd, messages, nombre, drapeaux, délai) (`do_recvmmsg`) :
/// MSG_CMSG_COMPAT (EINVAL), le délai lu (EFAULT, EINVAL), le
/// descripteur ; l'erreur en attente rendue d'abord (sauf MSG_ERRQUEUE) ; puis chaque
/// message reçu, sa longueur dans son `msg_len` ; MSG_WAITFORONE : sans
/// attendre après le premier ; le délai n'est regardé qu'entre deux
/// messages (une bizarrerie de Linux, que dit sa page de manuel), et ce
/// qu'il en reste est réécrit ; un octet urgent (MSG_OOB dans `msg_flags`) :
/// rien après lui. Une erreur après des messages est gardée
/// pour l'appel suivant (`sk_err`), sauf EAGAIN : une connexion coupée après des
/// octets se dirait finie sinon (0). Pas la reprise d'un appel qu'un signal a
/// interrompu non plus (ERESTARTSYS) : Linux la garde, et l'appel suivant rend au
/// programme un errno 512 qui n'existe pas (mesuré sous 6.18.33), un accident
/// qu'aucun programme ne peut attendre.
pub fn recvmmsg(fd: u64, messages: u64, nombre: u64, drapeaux: u64, delai: u64) -> i64 {
    let mut drapeaux = drapeaux as u32 as u64;
    if drapeaux & MSG_CMSG_COMPAT != 0 {
        return -EINVAL;
    }
    let echeance = if delai != 0 {
        let mut t = [0u8; 16];
        if copier_depuis_utilisateur(&mut t, delai).is_err() {
            return -EFAULT;
        }
        let (s, ns) = (i64::from_le_bytes(t[..8].try_into().unwrap_or([0; 8])), i64::from_le_bytes(t[8..].try_into().unwrap_or([0; 8])));
        if s < 0 || !(0..1_000_000_000).contains(&ns) {
            return -EINVAL;
        }
        Some(temps::ns_monotone().saturating_add((s as u64).saturating_mul(1_000_000_000)).saturating_add(ns as u64))
    } else {
        None
    };
    let o = match tenir(fd) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let s = o.socket();
    let mut faits: i64 = 0;
    let mut erreur = 0;
    if drapeaux & MSG_ERRQUEUE == 0 {
        let e = prendre_erreur(s);
        if e != 0 {
            return -(e as i64);
        }
    }
    let mut reste = None;
    while (faits as u64) < nombre as u32 as u64 {
        let entree = messages + faits as u64 * 64;
        let recu = lire_message(entree).and_then(|m| recevoir_message(&o, entree, &m, drapeaux & !MSG_WAITFORONE));
        let (r, dits) = match recu {
            Ok(x) => x,
            Err(e) => {
                erreur = e;
                break;
            }
        };
        if copier_vers_utilisateur(entree + 56, &(r as u32).to_le_bytes()).is_err() {
            erreur = -EFAULT;
            break;
        }
        faits += 1;
        if drapeaux & MSG_WAITFORONE != 0 {
            drapeaux |= MSG_DONTWAIT;
        }
        if let Some(e) = echeance {
            let maintenant = temps::ns_monotone();
            let r = e.saturating_sub(maintenant);
            reste = Some(r);
            if r == 0 {
                break;
            }
        }
        // « Out of band data, return right away ».
        if dits & MSG_OOB as u32 != 0 {
            break;
        }
    }
    if let Some(r) = reste {
        let mut t = [0u8; 16];
        t[..8].copy_from_slice(&((r / 1_000_000_000) as i64).to_le_bytes());
        t[8..].copy_from_slice(&((r % 1_000_000_000) as i64).to_le_bytes());
        if faits > 0 && copier_vers_utilisateur(delai, &t).is_err() {
            return -EFAULT;
        }
    }
    if erreur == 0 {
        return faits;
    }
    if faits == 0 {
        return erreur;
    }
    if erreur != -EAGAIN && erreur != -crate::reprise::ERESTARTSYS {
        poser_erreur(s, -erreur as i32);
    }
    faits
}

/// shutdown(fd, comment) (`inet_shutdown`) : 0, 1, 2 (SHUT_RD, SHUT_WR,
/// SHUT_RDWR), un autre : EINVAL ; une socket non connectée rend ENOTCONN,
/// MAIS ses drapeaux sont posés quand même (« pour réveiller ceux qui
/// attendent », dit Linux) : un `recv` bloqué rend 0, un `send` EPIPE. Tous
/// ceux qui attendent sont réveillés.
pub fn shutdown(fd: u64, comment: u64) -> i64 {
    let o = match tenir(fd) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let comment = (comment as i32).wrapping_add(1);
    if comment & !3 != 0 || comment == 0 {
        return -EINVAL;
    }
    let s = o.socket();
    let mut arret = 0;
    if comment & 1 != 0 {
        arret |= ARRET_LECTURE;
    }
    if comment & 2 != 0 {
        arret |= ARRET_ECRITURE;
    }
    if s.protocole == Protocole::Tcp {
        return en_i64(tcp::arreter(s, arret).map(|()| 0));
    }
    // AF_UNIX (`unix_shutdown`) : 0, connectée ou non.
    if s.protocole == Protocole::Unix {
        unix::arreter(s, arret);
        return 0;
    }
    let connecte = s.appels.verrouiller().connecte;
    s.arreter(arret);
    if connecte { 0 } else { -ENOTCONN }
}

/// Lit l'entier d'une option (au moins 4 octets : EINVAL ; EFAULT).
fn entier(valeur: u64, longueur: i32) -> Result<i32, i64> {
    if longueur < 4 {
        return Err(-EINVAL);
    }
    let mut o = [0u8; 4];
    copier_depuis_utilisateur(&mut o, valeur).map_err(|_| -EFAULT)?;
    Ok(i32::from_le_bytes(o))
}

/// Lit un délai (SO_RCVTIMEO, SO_SNDTIMEO : une `timeval` de 16 octets, au
/// moins : EINVAL), comme `sock_set_timeout` : des microsecondes hors de
/// [0, 10⁶[ : EDOM ; des secondes négatives : 0 (ne pas attendre) ; 0 :
/// sans délai ; sinon arrondi au tic supérieur.
fn delai(valeur: u64, longueur: i32) -> Result<Option<u64>, i64> {
    if longueur < 16 {
        return Err(-EINVAL);
    }
    let mut o = [0u8; 16];
    copier_depuis_utilisateur(&mut o, valeur).map_err(|_| -EFAULT)?;
    let s = i64::from_le_bytes(o[..8].try_into().unwrap_or([0; 8]));
    let us = i64::from_le_bytes(o[8..].try_into().unwrap_or([0; 8]));
    if !(0..1_000_000).contains(&us) {
        return Err(-EDOM);
    }
    if s < 0 {
        return Ok(Some(0));
    }
    if s == 0 && us == 0 {
        return Ok(None);
    }
    let tics = (s as u64).saturating_mul(1000).saturating_add((us as u64).div_ceil(1000));
    Ok(Some(tics.saturating_mul(TIC)))
}

/// La priorité qu'implique un TOS (le `rt_tos2priority` de Linux, sa
/// table `ip_tos2prio`) : IP_TOS change aussi SO_PRIORITY.
fn priorite_du_tos(tos: u8) -> u32 {
    const TABLE: [u32; 16] = [0, 0, 0, 0, 2, 2, 2, 2, 6, 6, 6, 6, 4, 4, 4, 4];
    TABLE[((tos & 0x1e) >> 1) as usize]
}

/// setsockopt(fd, niveau, option, valeur, longueur) (`do_sock_setsockopt`) :
/// une longueur négative : EINVAL ; SOL_SOCKET (`sk_setsockopt`) ; SOL_UDP
/// (`udp_lib_setsockopt` : moins de 4 octets, EINVAL ; UDP_CORK, le
/// bouchon d'udp.rs ; UDP_SEGMENT, la taille des segments d'un envoi ;
/// UDP_GRO ; ENOPROTOOPT pour les autres) ; SOL_IP (`do_ip_setsockopt`) ; un autre
/// niveau : ENOPROTOOPT. Une socket AF_UNIX n'a que SOL_SOCKET.
pub fn setsockopt(fd: u64, niveau: u64, option: u64, valeur: u64, longueur: u64) -> i64 {
    let (niveau, option, longueur) = (niveau as i32, option as i32, longueur as i32);
    en_i64((|| {
        let o = tenir(fd)?;
        if longueur < 0 {
            return Err(-EINVAL);
        }
        let s = o.socket();
        // AF_UNIX n'a que SOL_SOCKET : ses opérations n'ont pas de
        // `setsockopt` (`do_sock_setsockopt` : EOPNOTSUPP, pour tout autre
        // niveau, même inconnu).
        if s.protocole == Protocole::Unix && niveau != SOL_SOCKET {
            return Err(-EOPNOTSUPP);
        }
        let r = match niveau {
            SOL_SOCKET => options_socket(s, option, valeur, longueur),
            // SOL_UDP n'est pas un niveau d'une socket de ping (elle va
            // droit à IP : ENOPROTOOPT sans rien lire).
            SOL_UDP if s.protocole == Protocole::Udp => match (option, entier(valeur, longueur)?) {
                (UDP_CORK, v) => {
                    udp::boucher(s, v != 0);
                    Ok(())
                }
                // `udp_lib_setsockopt` : une valeur entre 0 et 65 535 (la valeur reste après
                // un refus) ; UDP_GRO, toute valeur non nulle (le drapeau est lu par la tâche
                // du réseau à l'arrivée d'un datagramme que lo garde entier, udp.rs).
                (UDP_SEGMENT, v) => {
                    if !(0..=0xFFFF).contains(&v) {
                        return Err(-EINVAL);
                    }
                    s.appels.verrouiller().options.gso_size = v as u16;
                    Ok(())
                }
                (UDP_GRO, v) => {
                    s.gro.store(v != 0, Ordering::Relaxed);
                    Ok(())
                }
                _ => Err(-ENOPROTOOPT),
            },
            SOL_IP => options_ip(s, option, valeur, longueur),
            SOL_TCP if s.protocole == Protocole::Tcp => options_tcp(s, option, valeur, longueur),
            _ => Err(-ENOPROTOOPT),
        };
        // Le miroir d'une écoute (ce que ses filles copient à leur naissance) suit ses
        // options, même après un échec : certaines ont pu changer avant lui.
        if s.protocole == Protocole::Tcp && matches!(niveau, SOL_SOCKET | SOL_IP) {
            tcp::options_changees(s);
        }
        r.map(|()| 0)
    })())
}

/// Pose le programme `f` sur le groupe SO_REUSEPORT de `s`, selon son
/// protocole (inet::groupes) ; rend l'ancien. Sous le `Mutex` des appels
/// (`inet`). AF_UNIX n'a ni SO_REUSEPORT ni groupe : EINVAL.
fn attacher_au_groupe(s: &Socket, inet: &socket::Inet, f: Arc<filtre::Filtre>) -> Result<Option<Arc<filtre::Filtre>>, i64> {
    match s.protocole {
        Protocole::Tcp => tcp::attacher_programme(s, inet, f),
        Protocole::Udp | Protocole::Ping => datagramme::table::attacher_programme(s, inet, f),
        Protocole::Unix => Err(inet::groupes::Refus::Invalide),
    }
    .map_err(errno_de_groupe)
}

/// L'errno d'un refus d'un groupe SO_REUSEPORT.
fn errno_de_groupe(r: inet::groupes::Refus) -> i64 {
    use inet::groupes::Refus;
    match r {
        Refus::Memoire => -ENOMEM,
        Refus::Occupe => -EBUSY,
        Refus::Invalide => -EINVAL,
        Refus::Absent => -ENOENT,
    }
}

/// SO_TIMESTAMPING (`sock_set_timestamping`), dans l'ordre de Linux : un drapeau
/// inconnu (EINVAL) ; OPT_ID_TCP sans OPT_ID (EINVAL) ; OPT_ID nouveau pour une
/// socket TCP fermée ou qui écoute (EINVAL : son compteur partirait d'un numéro
/// de séquence qu'elle n'a pas encore) ; OPT_STATS sans OPT_TSONLY (EINVAL) ;
/// BIND_PHC (une horloge PTP de la carte liée : EOPNOTSUPP sans carte liée,
/// EINVAL sinon, aucune des nôtres n'en a). Puis les drapeaux, la forme des
/// messages (SOCK_TSTAMP_NEW, partagé avec SO_TIMESTAMP : la dernière posée
/// décide pour les deux), et la clé des horodatages (RX_SOFTWARE).
/// OPT_ID qui se pose remet le compteur des clés à zéro (`sk_tskey`), pour TCP
/// à SND.UNA, ou au numéro qui suit ce qui est écrit avec OPT_ID_TCP
/// (`tcp::cle_opt_id`), avant les deux derniers refus, comme Linux (sans
/// effet visible : sans OPT_ID, le compteur ne sert pas, et il repartira
/// quand OPT_ID se posera) ; reposé, il le garde.
/// Les drapeaux du matériel (TX_HARDWARE, RX_HARDWARE, RAW_HARDWARE,
/// SYS_HARDWARE, OPT_PKTINFO, OPT_TX_SWHW) et TX_COMPLETION se gardent sans
/// effet visible : aucune de nos cartes ne donne d'heure, et seul Bluetooth
/// dit la fin d'un envoi.
fn horodatages(s: &Socket, option: i32, d: u32) -> Result<(), i64> {
    let avant = s.tsflags.load(Ordering::Relaxed);
    if d & !SOF_MASK != 0 || (d & SOF_OPT_ID_TCP != 0 && d & socket::SOF_OPT_ID == 0) {
        return Err(-EINVAL);
    }
    if d & socket::SOF_OPT_ID != 0 && avant & socket::SOF_OPT_ID == 0 {
        let cle = if s.protocole == Protocole::Tcp { tcp::cle_opt_id(s, d & SOF_OPT_ID_TCP != 0).ok_or(-EINVAL)? } else { 0 };
        s.cle_emission.store(cle, Ordering::Relaxed);
    }
    if d & socket::SOF_OPT_STATS != 0 && d & socket::SOF_OPT_TSONLY == 0 {
        return Err(-EINVAL);
    }
    if d & SOF_BIND_PHC != 0 {
        return Err(if s.appels.verrouiller().options.interface == 0 { -EOPNOTSUPP } else { -EINVAL });
    }
    s.tsflags.store(d, Ordering::Relaxed);
    s.poser_drapeau(socket::TSTAMP_NEW, option == SO_TIMESTAMPING_NEW);
    s.revoir_cle();
    Ok(())
}

/// Les options de SOL_SOCKET, dans l'ordre de `sk_setsockopt` : SO_BINDTODEVICE
/// (un nom, avant tout entier) ; puis une valeur d'au moins 4 octets (EINVAL),
/// lue (EFAULT), et l'option.
fn options_socket(s: &Socket, option: i32, valeur: u64, longueur: i32) -> Result<(), i64> {
    if option == SO_BINDTODEVICE {
        return lier_a_une_interface(s, interface_nommee(valeur, longueur)?);
    }
    // SO_INQ, la seule option qu'AF_UNIX en flux prend à part (`unix_setsockopt`,
    // SOCK_CUSTOM_SOCKOPT) : exactement un entier (EINVAL), 0 ou 1. Les autres
    // sortes ne la connaissent pas (ENOPROTOOPT, après la longueur), et
    // personne ne la relit (`unix_getsockopt` n'existe pas : ENOPROTOOPT).
    if option == SO_INQ && s.protocole == Protocole::Unix && s.sorte == unix::SOCK_STREAM {
        if longueur != 4 {
            return Err(-EINVAL);
        }
        let v = entier(valeur, longueur)?;
        if !(0..=1).contains(&v) {
            return Err(-EINVAL);
        }
        s.poser_drapeau(socket::INQ, v == 1);
        return Ok(());
    }
    let v = entier(valeur, longueur)?;
    let oui = v != 0;
    // SO_PRIORITY et SO_RCVLOWAT, sans le verrou de la socket (Linux non
    // plus).
    match option {
        // Un index, sans vérifier qu'il existe (mesuré : 9999 accepté, et relu).
        SO_BINDTOIFINDEX => return lier_a_une_interface(s, v),
        // L'horodatage des réceptions (socket.rs, RCVTSTAMP) : chaque forme pose
        // les trois drapeaux ensemble, et la retirer, quelle qu'elle soit, retire
        // l'horodatage (TSTAMP_NEW reste : il ne compte que posé avec lui) ;
        // posée, elle allume aussi SOCK_TIMESTAMP, pour toujours
        // (`__sock_set_timestamps`, `sock_enable_timestamp`).
        SO_TIMESTAMP_OLD | SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_OLD | SO_TIMESTAMPNS_NEW => {
            let ns = matches!(option, SO_TIMESTAMPNS_OLD | SO_TIMESTAMPNS_NEW);
            s.poser_drapeau(socket::RCVTSTAMP, oui);
            s.poser_drapeau(socket::RCVTSTAMPNS, oui && ns);
            if oui {
                s.poser_drapeau(socket::TSTAMP_NEW, matches!(option, SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_NEW));
                s.poser_drapeau(socket::TIMESTAMP, true);
                s.revoir_cle();
            }
            return Ok(());
        }
        // Un entier, ou la `so_timestamping` entière (exactement 8 octets : les
        // drapeaux, puis `bind_phc`, qui ne sert qu'avec BIND_PHC).
        SO_TIMESTAMPING_OLD | SO_TIMESTAMPING_NEW => {
            let drapeaux = if longueur == 8 {
                let mut st = [0u8; 8];
                copier_depuis_utilisateur(&mut st, valeur).map_err(|_| -EFAULT)?;
                u32::from_le_bytes([st[0], st[1], st[2], st[3]])
            } else {
                v as u32
            };
            return horodatages(s, option, drapeaux);
        }
        // Des drapeaux, pour toutes les sortes : seule la lecture d'UDP se sert
        // des trois premiers (`sock_recv_cmsgs` : ping, AF_UNIX et TCP
        // n'appellent que l'horodatage, ou rien ; mesuré), et seul poll des
        // datagrammes et des paquets du dernier (TCP et un flux AF_UNIX le
        // gardent sans effet : `Socket::erreur_prioritaire`).
        SO_RXQ_OVFL | SO_RCVMARK | SO_RCVPRIORITY | SO_SELECT_ERR_QUEUE => {
            let d = match option {
                SO_RXQ_OVFL => socket::RXQ_OVFL,
                SO_RCVMARK => socket::RCVMARK,
                SO_RCVPRIORITY => socket::RCVPRIORITY,
                _ => socket::SELECT_ERR_QUEUE,
            };
            s.poser_drapeau(d, oui);
            return Ok(());
        }
        // Toute valeur, relue telle quelle (mesuré : -5, 100000) ; la
        // réception suivante la remplace (socket.rs, `processeur`). Le
        // groupe SO_REUSEPORT compte celles qui en disent un : changée sous
        // le verrou de la table de son protocole (ping ne fait pas de groupe).
        SO_INCOMING_CPU => {
            match s.protocole {
                Protocole::Udp => udp::processeur_change(s, v),
                Protocole::Tcp => tcp::processeur_change(s, v),
                Protocole::Ping | Protocole::Unix => s.processeur.store(v, Ordering::Relaxed),
            }
            return Ok(());
        }
        // CAP_NET_RAW ou CAP_NET_ADMIN de qui appelle (EPERM, même pour 0) :
        // la marque des paquets qu'elle envoie (paquet::Contexte). Linux
        // oublie aussi la route gardée (`sk_dst_reset`) : la sienne peut
        // dépendre de la marque (`ip rule fwmark`), la nôtre jamais.
        SO_MARK => {
            if !socket::appelant_privilegie() {
                return Err(-EPERM);
            }
            s.appels.verrouiller().options.mark = v as u32;
            return Ok(());
        }
        // 0 à 6 pour tous ; au-delà, CAP_NET_RAW ou CAP_NET_ADMIN de qui
        // appelle (`sk_set_prio_allowed`).
        SO_PRIORITY => {
            if !(0..=6).contains(&v) && !socket::appelant_privilegie() {
                return Err(-EPERM);
            }
            s.appels.verrouiller().options.priority = v as u32;
            return Ok(());
        }
        // Toute valeur, relue telle quelle ; négative : sans effet sur MSG_PEEK. Pas pour ping
        // (`inet_sockraw_ops` n'a pas de `set_peek_off`), ni pendant une lecture d'AF_UNIX
        // (`unix_set_peek_off` : l'iolock).
        SO_PEEK_OFF => {
            if s.protocole == Protocole::Ping {
                return Err(-EOPNOTSUPP);
            }
            if s.protocole == Protocole::Unix {
                unix::poser_peek_off(s, v);
            } else {
                s.peek_off.store(v, Ordering::Relaxed);
            }
            return Ok(());
        }
        // Un programme de BPF classique (`sock_fprog` : sa longueur, en u16, puis
        // l'adresse de ses instructions, 16 octets exactement, EINVAL ; EFAULT),
        // dans l'ordre de `sk_attach_filter` : verrouillé, EPERM ; pas d'adresse,
        // 0 instruction ou plus de 4096, EINVAL ; elles, lues (EFAULT) ; refusé
        // par la vérification, EINVAL ; puis la mémoire des options (ENOMEM,
        // filtre.rs). Sous le `Mutex` des appels (le `lock_sock` de Linux), comme
        // les suivantes.
        //
        // Le même programme pour le groupe SO_REUSEPORT de la socket
        // (`sk_reuseport_attach_filter`) : plus grand qu'OPTMEM_MAX, ENOMEM, mais il
        // ne compte pas dans la mémoire des options ; puis le groupe
        // (`reuseport_attach_prog`, inet::groupes : EINVAL sans SO_REUSEPORT ou
        // sans groupe). L'ancien est rendu hors du verrou.
        SO_ATTACH_FILTER | SO_ATTACH_REUSEPORT_CBPF => {
            if longueur != 16 {
                return Err(-EINVAL);
            }
            let mut o = [0u8; 16];
            copier_depuis_utilisateur(&mut o, valeur).map_err(|_| -EFAULT)?;
            let n = u16::from_le_bytes([o[0], o[1]]) as usize;
            let adresse = u64::from_le_bytes([o[8], o[9], o[10], o[11], o[12], o[13], o[14], o[15]]);
            let appels = s.appels.verrouiller();
            if s.drapeau(socket::FILTRE_VERROUILLE) {
                return Err(-EPERM);
            }
            if adresse == 0 || n == 0 || n > inet::filtre::MAX_INSTRUCTIONS {
                return Err(-EINVAL);
            }
            let taille = n * inet::filtre::Instruction::TAILLE;
            let mut octets: Vec<u8> = faillible::remplie(taille, 0).map_err(|_| -ENOMEM)?;
            copier_depuis_utilisateur(&mut octets, adresse).map_err(|_| -EFAULT)?;
            let f = filtre::faire(&octets)?;
            drop(octets);
            if option == SO_ATTACH_FILTER {
                return filtre::attacher(s, f);
            }
            if f.taille() > socket::OPTMEM_MAX {
                return Err(-ENOMEM);
            }
            let ancien = attacher_au_groupe(s, &appels, f)?;
            drop(appels);
            drop(ancien);
            return Ok(());
        }
        SO_DETACH_REUSEPORT_BPF => {
            let appels = s.appels.verrouiller();
            let ancien = match s.protocole {
                Protocole::Tcp => tcp::detacher_programme(s, &appels),
                Protocole::Udp | Protocole::Ping => datagramme::table::detacher_programme(s, &appels),
                // Sans SO_REUSEPORT (AF_UNIX ne le prend pas) ni groupe.
                Protocole::Unix => Err(inet::groupes::Refus::Invalide),
            };
            drop(appels);
            return ancien.map(drop).map_err(errno_de_groupe);
        }
        SO_DETACH_FILTER => {
            let _appels = s.appels.verrouiller();
            return filtre::detacher(s);
        }
        // Le verrou ne s'ouvre plus (EPERM), mais se repose.
        SO_LOCK_FILTER => {
            let _appels = s.appels.verrouiller();
            if s.drapeau(socket::FILTRE_VERROUILLE) && !oui {
                return Err(-EPERM);
            }
            s.poser_drapeau(socket::FILTRE_VERROUILLE, oui);
            return Ok(());
        }
        // Un programme d'eBPF, par le descripteur que rend l'appel `bpf` : un
        // u32 exactement (EINVAL), puis (`sk_attach_bpf`) verrouillé, EPERM ; un
        // descripteur fermé, EBADF ; sinon ce n'est pas un programme
        // (`bpf_prog_get_type`) : EINVAL, toujours ici, sans appel `bpf`. De même
        // pour le groupe SO_REUSEPORT (`sk_reuseport_attach_bpf`).
        SO_ATTACH_BPF | SO_ATTACH_REUSEPORT_EBPF => {
            if longueur != 4 {
                return Err(-EINVAL);
            }
            let _appels = s.appels.verrouiller();
            if s.drapeau(socket::FILTRE_VERROUILLE) {
                return Err(-EPERM);
            }
            tenir_fichier(v as u32 as u64)?;
            return Err(-EINVAL);
        }
        // L'attente active (socket.rs, `Options::busy_poll`) : un délai
        // négatif, EINVAL ; la préférer demande CAP_NET_ADMIN ; un budget
        // plus grand que l'actuel aussi (EPERM avant EINVAL), au plus 65535.
        SO_BUSY_POLL => {
            if v < 0 {
                return Err(-EINVAL);
            }
            s.appels.verrouiller().options.busy_poll = v as u32;
            return Ok(());
        }
        SO_PREFER_BUSY_POLL => {
            if oui && !socket::appelant_privilegie() {
                return Err(-EPERM);
            }
            s.appels.verrouiller().options.prefer_busy_poll = oui;
            return Ok(());
        }
        SO_BUSY_POLL_BUDGET => {
            let mut inet = s.appels.verrouiller();
            if v > inet.options.busy_poll_budget as i32 && !socket::appelant_privilegie() {
                return Err(-EPERM);
            }
            if !(0..=u16::MAX as i32).contains(&v) {
                return Err(-EINVAL);
            }
            inet.options.busy_poll_budget = v as u16;
            return Ok(());
        }
        // TCP et UDP seulement (EOPNOTSUPP, même pour 0 : ping, AF_UNIX), 0 ou
        // 1 (EINVAL) ; ce qu'il fait : zerocopie.rs.
        SO_ZEROCOPY => {
            if !matches!(s.protocole, Protocole::Tcp | Protocole::Udp) {
                return Err(-EOPNOTSUPP);
            }
            if !(0..=1).contains(&v) {
                return Err(-EINVAL);
            }
            s.poser_drapeau(socket::ZEROCOPIE, oui);
            return Ok(());
        }
        // Le plafond du débit de l'envoi (`sk_max_pacing_rate`), pour toutes les sortes :
        // l'entier déjà lu (-1, ~0U : l'infini ; un autre négatif, pris sans signe), ou
        // 8 octets s'il y en a au moins autant (EFAULT) ; 6 octets lisent l'entier seul
        // (mesuré). TCP s'y rythme (`tcp::plafonner_le_rythme`).
        SO_MAX_PACING_RATE => {
            let mut max = if v == -1 { u64::MAX } else { v as u32 as u64 };
            if longueur >= 8 {
                let mut o = [0u8; 8];
                copier_depuis_utilisateur(&mut o, valeur).map_err(|_| -EFAULT)?;
                max = u64::from_le_bytes(o);
            }
            s.rythme_max.store(max, Ordering::Relaxed);
            if s.protocole == Protocole::Tcp {
                tcp::plafonner_le_rythme(s, max);
            }
            return Ok(());
        }
        // TCP seulement ; -1 : la valeur du système (net.core.txrehash, 1).
        SO_TXREHASH => {
            if s.protocole != Protocole::Tcp {
                return Err(-EOPNOTSUPP);
            }
            if !(-1..=1).contains(&v) {
                return Err(-EINVAL);
            }
            s.appels.verrouiller().options.txrehash = (v != 0) as u8;
            tcp::txrehash_change(s);
            return Ok(());
        }
        // Rendre au pilote les pages de la mémoire d'un périphérique que des
        // lectures TCP ont prêtées (`sock_devmem_dontneed`, devmem TCP) :
        // TCP seulement (EBADF), des jetons de 8 octets (`dmabuf_token`), 128
        // au plus (EINVAL), lus (EFAULT). Aucune carte ne nous en prête :
        // aucun jeton ne désigne une page, et l'appel en rend 0.
        SO_DEVMEM_DONTNEED => {
            if s.protocole != Protocole::Tcp {
                return Err(-EBADF);
            }
            if longueur % 8 != 0 || longueur > 8 * 128 {
                return Err(-EINVAL);
            }
            let mut morceau = [0u8; 64];
            let mut lu = 0;
            while lu < longueur as u64 {
                let n = (longueur as u64 - lu).min(morceau.len() as u64) as usize;
                copier_depuis_utilisateur(&mut morceau[..n], valeur + lu).map_err(|_| -EFAULT)?;
                lu += n as u64;
            }
            return Ok(());
        }
        // Négatif : le plus grand ; 0 se relit 1.
        SO_RCVLOWAT => {
            let v = if v < 0 { i32::MAX as u32 } else { v as u32 };
            // TCP le borne, et fait grandir SO_RCVBUF pour le tenir ; les autres : tel quel, au moins 1.
            let v = if s.protocole == Protocole::Tcp { tcp::poser_rcvlowat(s, v) } else { v.max(1) };
            s.appels.verrouiller().options.rcvlowat = v;
            return Ok(());
        }
        _ => {}
    }
    let mut inet = s.appels.verrouiller();
    let op = &mut inet.options;
    match option {
        // CAP_NET_ADMIN de qui appelle.
        SO_DEBUG if oui && !socket::appelant_privilegie() => return Err(-EACCES),
        SO_DEBUG => op.debug = oui,
        // La route gardée oubliée, posé ou retiré (`sk_dst_reset`) : IP_MTU
        // dit ENOTCONN ; une connexion UDP n'en garde plus tant qu'il est
        // posé (`preparer`), TCP en retrouve une au segment suivant.
        SO_DONTROUTE => op.dontroute = oui,
        SO_OOBINLINE => op.oobinline = oui,
        SO_NO_CHECK => op.no_check = oui,
        SO_BSDCOMPAT => {}
        // SO_REUSEPORT : pour les sockets d'Internet seulement (`sk_is_inet`) ;
        // le retirer reste permis.
        SO_REUSEPORT if oui && s.protocole == Protocole::Unix => return Err(-EOPNOTSUPP),
        SO_REUSEADDR | SO_REUSEPORT => {
            if option == SO_REUSEADDR {
                op.reuseaddr = oui;
            } else {
                op.reuseport = oui;
            }
            datagramme::table::reutilisation_changee(s, &inet);
        }
        SO_BROADCAST => op.broadcast = oui,
        SO_KEEPALIVE => op.keepalive = oui,
        // Bornés par `wmem_max` et `rmem_max` (comparés sans signe : un
        // négatif devient le plafond), puis doublés (la place des
        // structures du noyau, dit Linux), au moins les minimums.
        // FORCE : CAP_NET_ADMIN, sans le plafond, un négatif devient 0.
        SO_SNDBUFFORCE | SO_RCVBUFFORCE if !socket::appelant_privilegie() => return Err(-EPERM),
        SO_SNDBUF | SO_SNDBUFFORCE => {
            let v = if option == SO_SNDBUF { (v as u32).min(TAMPON_MAX) } else { v.max(0) as u32 };
            let v = v.min(i32::MAX as u32 / 2);
            op.verrous_tampons |= socket::VERROU_SNDBUF;
            s.sndbuf.store((v * 2).max(SNDBUF_MIN), Ordering::Relaxed);
            // La copie que lit la place rendue (paquet.rs), et qui attendait
            // la place réveillé s'il y en a maintenant (« Wake up sending
            // tasks if we upped the value », `sk_setsockopt`).
            if let Some(e) = &s.envois {
                e.poser_limite((v * 2).max(SNDBUF_MIN) as usize);
                crate::reseau::datagramme::reveiller_les_ecrivains(s);
            }
        }
        SO_RCVBUF | SO_RCVBUFFORCE => {
            let v = if option == SO_RCVBUF { (v as u32).min(TAMPON_MAX) } else { v.max(0) as u32 };
            let v = v.min(i32::MAX as u32 / 2);
            op.verrous_tampons |= socket::VERROU_RCVBUF;
            s.rcvbuf.store((v * 2).max(RCVBUF_MIN), Ordering::Relaxed);
        }
        // Les deux verrous à la fois, posés ou retirés (un autre bit :
        // EINVAL) ; les tailles ne changent pas.
        SO_BUF_LOCK => {
            if v & !((socket::VERROU_SNDBUF | socket::VERROU_RCVBUF) as i32) != 0 {
                return Err(-EINVAL);
            }
            op.verrous_tampons = v as u8;
        }
        // De la mémoire prise d'avance pour la socket, par pages, à son groupe
        // de contrôle de la mémoire (`sock_reserve_memory`) : sans groupe
        // (`mem_cgroup_sk_enabled` faux, le groupe racine, ou des noyaux sans
        // memcg), EOPNOTSUPP, même pour 0, et rien n'est réservé (relu 0). Nous
        // n'avons pas de groupes de contrôle : la réserve n'aurait personne à
        // qui être prise, et rien qu'elle protège. Une valeur négative :
        // EINVAL d'abord.
        SO_RESERVE_MEM => {
            return Err(if v < 0 { -EINVAL } else { -EOPNOTSUPP });
        }
        SO_LINGER => {
            if longueur < 8 {
                return Err(-EINVAL);
            }
            let mut l = [0u8; 8];
            copier_depuis_utilisateur(&mut l, valeur).map_err(|_| -EFAULT)?;
            // Retiré : le délai reste (il se relit). Posé : en tics ; un
            // délai négatif, étendu en `unsigned long`, est énorme, et
            // comme tout ce qui dépasse, il ne finit pas.
            if i32::from_le_bytes([l[0], l[1], l[2], l[3]]) == 0 {
                op.linger.0 = false;
            } else {
                let secondes = i32::from_le_bytes([l[4], l[5], l[6], l[7]]) as i64 as u64;
                op.linger = (true, if secondes >= socket::LINGER_INFINI / socket::HZ { socket::LINGER_INFINI } else { secondes * socket::HZ });
            }
        }
        SO_WIFI_STATUS => op.wifi_status = oui,
        SO_NOFCS => op.nofcs = oui,
        // Un conseil : 1, la connexion va mal (`dst_negative_advice`), tout
        // autre nombre, rien. Plus bas, une fois le Mutex rendu.
        SO_CNX_ADVICE => {}
        // `struct sock_txtime`, 8 octets exactement : l'horloge, puis les
        // drapeaux (d'autres : EINVAL) ; une autre horloge que
        // CLOCK_MONOTONIC demande CAP_NET_ADMIN (EPERM), puis d'être
        // REALTIME, MONOTONIC ou TAI (EINVAL).
        SO_TXTIME => {
            if longueur != 8 {
                return Err(-EINVAL);
            }
            let mut b = [0u8; 8];
            copier_depuis_utilisateur(&mut b, valeur).map_err(|_| -EFAULT)?;
            let horloge = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let drapeaux = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
            if drapeaux & !SOF_TXTIME_FLAGS_MASK != 0 {
                return Err(-EINVAL);
            }
            if horloge != CLOCK_MONOTONIC && !socket::appelant_privilegie() {
                return Err(-EPERM);
            }
            if !matches!(horloge, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_TAI) {
                return Err(-EINVAL);
            }
            op.txtime = true;
            op.txtime_horloge = horloge as u8;
            op.txtime_drapeaux = drapeaux as u8;
        }
        SO_RCVTIMEO | SO_RCVTIMEO_NEW => op.rcvtimeo = delai(valeur, longueur)?,
        SO_SNDTIMEO | SO_SNDTIMEO_NEW => op.sndtimeo = delai(valeur, longueur)?,
        // Seulement pour AF_UNIX (`sk_may_scm_recv`).
        SO_PASSCRED | SO_PASSRIGHTS | SO_PASSPIDFD | SO_PASSSEC if s.protocole != Protocole::Unix => return Err(-EOPNOTSUPP),
        SO_PASSCRED | SO_PASSRIGHTS | SO_PASSPIDFD | SO_PASSSEC => {}
        _ => return Err(-ENOPROTOOPT),
    }
    if option == SO_DONTROUTE {
        inet.route_gardee = None;
    }
    drop(inet);
    if s.protocole == Protocole::Tcp && matches!(option, SO_RCVBUF | SO_SNDBUF | SO_RCVBUFFORCE | SO_SNDBUFFORCE | SO_BUF_LOCK) {
        tcp::tampons_changes(s, matches!(option, SO_SNDBUF | SO_SNDBUFFORCE), matches!(option, SO_RCVBUF | SO_RCVBUFFORCE));
    }
    if option == SO_CNX_ADVICE && v == 1 {
        conseil_negatif(s);
    }
    if s.protocole == Protocole::Tcp && matches!(option, SO_KEEPALIVE | SO_OOBINLINE | SO_DONTROUTE) {
        tcp::options_socket_changees(s, option == SO_DONTROUTE);
    }
    if s.protocole == Protocole::Unix && option == SO_PASSCRED {
        unix::changer_passcred(s, oui);
    }
    if s.protocole == Protocole::Unix && option == SO_PASSRIGHTS {
        unix::changer_passrights(s, oui);
    }
    if s.protocole == Protocole::Unix && option == SO_PASSPIDFD {
        unix::changer_passpidfd(s, oui);
    }
    if s.protocole == Protocole::Unix && option == SO_PASSSEC {
        unix::changer_passsec(s, oui);
    }
    Ok(())
}

/// SO_CNX_ADVICE 1 (`dst_negative_advice`) : le programme dit que sa
/// connexion va mal. Linux change alors le hachage du flux, s'il en a un
/// (`sk_rethink_txhash` : pas sans SO_TXREHASH pour TCP ; UDP et ping ont
/// toujours `net.core.txrehash`, 1), sans le compter ; nous aussi (mesuré :
/// une socket UDP jamais connectée garde 0). Puis il oublie la route gardée
/// si elle n'est pas sûre (`ipv4_negative_advice` : une route périmée,
/// redirigée, ou qui expire, celle qui porte une MTU apprise) ; une route
/// ordinaire reste. Nous n'avons pas de redirection : la route est oubliée
/// quand une MTU apprise mène vers le pair. Pour UDP et ping, IP_MTU dit
/// ENOTCONN jusqu'au prochain envoi sur la connexion ; TCP en cherche une au
/// segment suivant.
fn conseil_negatif(s: &Socket) {
    match s.protocole {
        Protocole::Tcp => tcp::conseil_negatif(s),
        Protocole::Udp | Protocole::Ping => {
            // Sous le verrou de la socket, comme `connect` qui le tire (`sk_set_txhash`).
            let mut inet = s.appels.verrouiller();
            if s.hachage.load(Ordering::Relaxed) != 0 {
                s.hachage.store(crate::aleatoire::u32().max(1), Ordering::Relaxed);
            }
            if inet.route_gardee.is_some() && ipv4::mtu_apprise(inet.distante) {
                inet.route_gardee = None;
            }
        }
        Protocole::Unix => {}
    }
}

/// Le nom d'interface de SO_BINDTODEVICE (`sock_setbindtodevice`) : au plus
/// 15 octets lus (IFNAMSIZ moins le nul final ; au-delà, coupé sans erreur),
/// EFAULT ; un nom C, qui s'arrête au premier nul (`"lo\0zzz"` : lo). Vide
/// (ou une longueur nulle) : 0, délier ; inconnu : ENODEV. Rend l'index.
fn interface_nommee(valeur: u64, longueur: i32) -> Result<i32, i64> {
    const IFNAMSIZ: usize = 16;
    const ENODEV: i64 = 19;
    let n = (longueur as usize).min(IFNAMSIZ - 1);
    let mut nom = [0u8; IFNAMSIZ];
    copier_depuis_utilisateur(&mut nom[..n], valeur).map_err(|_| -EFAULT)?;
    let n = nom.iter().position(|&o| o == 0).unwrap_or(n);
    if n == 0 {
        return Ok(0);
    }
    crate::reseau::interface::par_nom(&nom[..n]).map(|i| i.index as i32).ok_or(-ENODEV)
}

/// Lie la socket à l'interface d'index `index` (0 : la délie), toute socket,
/// AF_UNIX comprise (`sock_bindtoindex_locked`) : changer une liaison déjà
/// faite (même pour la même, même pour délier) demande CAP_NET_RAW, un droit de
/// qui pose l'option (EPERM) ; la première est libre ; un index négatif :
/// EINVAL. Puis les tables de ports l'apprennent (le `rehash` d'UDP ; TCP lit
/// la liaison à chaque recherche), et la route gardée est oubliée
/// (`sk_dst_reset`) : IP_MTU dit ENOTCONN jusqu'au prochain envoi sur la
/// connexion (mesuré), qui en cherche une par la nouvelle interface.
fn lier_a_une_interface(s: &Socket, index: i32) -> Result<(), i64> {
    let root = socket::appelant_privilegie();
    let poser = |inet: &mut socket::Inet| -> Result<u32, i64> {
        if inet.options.interface != 0 && !root {
            return Err(-EPERM);
        }
        if index < 0 {
            return Err(-EINVAL);
        }
        inet.options.interface = index as u32;
        inet.route_gardee = None;
        datagramme::table::interface_changee(s, inet);
        Ok(index as u32)
    };
    match s.protocole {
        // Sous sa possession d'abord, puis le `Mutex` (l'ordre de TCP).
        Protocole::Tcp => tcp::lier_a_une_interface(s, poser),
        _ => poser(&mut s.appels.verrouiller()).map(|_| ()),
    }
}

/// Les options de SOL_TCP (`do_tcp_setsockopt`), sous la possession de la
/// socket : TCP_CONGESTION, une chaîne (ENOENT : un contrôle que le noyau n'a
/// pas ; sans longueur, EINVAL) ; les autres, un entier d'au moins 4 octets
/// (EINVAL), avec les bornes de Linux (mesurées) ; une inconnue : ENOPROTOOPT.
fn options_tcp(s: &Arc<Socket>, option: i32, valeur: u64, longueur: i32) -> Result<(), i64> {
    const ENOENT: i64 = 2;
    if option == TCP_CONGESTION {
        if longueur < 1 {
            return Err(-EINVAL);
        }
        let mut nom = [0u8; 16];
        // (`strncpy_from_sockptr` : jusqu'au premier zéro, 15 octets au plus.)
        let n = (longueur as usize).min(15);
        copier_depuis_utilisateur(&mut nom[..n], valeur).map_err(|_| -EFAULT)?;
        let fin = nom[..n].iter().position(|&o| o == 0).unwrap_or(n);
        let controle = inet::tcp::Controle::par_nom(&nom[..fin]).ok_or(-ENOENT)?;
        tcp::avec_options(s, |op, tcb| {
            op.controle = controle;
            if let Some(t) = tcb {
                t.choisir_controle(controle, crate::temps::ns_monotone());
            }
        });
        return Ok(());
    }
    let v = entier(valeur, longueur)?;
    let ecoute = tcp::ecoute(s);
    tcp::avec_options(s, |op, mut tcb| {
        match option {
            TCP_NODELAY => op.nodelay = v != 0,
            TCP_CORK => op.cork = v != 0,
            TCP_MAXSEG => {
                if v != 0 && !(88..=32767).contains(&v) {
                    return Err(-EINVAL);
                }
                op.maxseg = v as u16;
                if let Some(t) = tcb.as_deref_mut() {
                    t.mss_utilisateur = v as u16;
                }
            }
            TCP_KEEPIDLE | TCP_KEEPINTVL => {
                if !(1..=32767).contains(&v) {
                    return Err(-EINVAL);
                }
                if option == TCP_KEEPIDLE { op.keepidle = v as u32 } else { op.keepintvl = v as u32 }
            }
            TCP_KEEPCNT | TCP_SYNCNT => {
                if !(1..=127).contains(&v) {
                    return Err(-EINVAL);
                }
                if option == TCP_KEEPCNT { op.keepcnt = v as u32 } else { op.syncnt = v as u32 }
            }
            // Négatif : pas d'attente en FIN_WAIT_2 (RST) ; au plus 120 s
            // (TCP_FIN_TIMEOUT_MAX) ; 0 : celui du système (60 s).
            TCP_LINGER2 => op.linger2 = if v < 0 { -1 } else { v.min(120) },
            // Gardé en retransmissions de SYN-ACK, comme Linux
            // (`secs_to_retrans`) : il se relit arrondi au délai qu'elles
            // couvrent (5 s → 7 s).
            TCP_DEFER_ACCEPT => op.defer_accept = secondes_en_essais(v),
            // `tcp_set_window_clamp` : 0 ne vaut que pour une socket fermée ; au moins
            // la moitié de SOCK_MIN_RCVBUF (un négatif aussi : mesuré).
            TCP_WINDOW_CLAMP => {
                if v == 0 {
                    if ecoute || tcb.as_deref().is_some_and(|t| t.etat() != inet::tcp::Etat::Fermee) {
                        return Err(-EINVAL);
                    }
                    op.window_clamp = 0;
                } else {
                    op.window_clamp = v.max(1152) as u32;
                    if let Some(t) = tcb.as_deref_mut() {
                        t.poser_fenetre_max(op.window_clamp);
                    }
                }
            }
            TCP_QUICKACK => {
                op.quickack = v != 0;
                if let Some(t) = tcb.as_deref_mut() {
                    t.quickack_valeur(v, crate::temps::ns_monotone());
                }
            }
            TCP_USER_TIMEOUT => {
                if v < 0 {
                    return Err(-EINVAL);
                }
                op.user_timeout = v as u32;
            }
            _ => return Err(-ENOPROTOOPT),
        }
        // Ce que la connexion en retient (TCP_SYNCNT, TCP_USER_TIMEOUT,
        // TCP_NODELAY, TCP_CORK, le keepalive), et ce que cela change.
        if let Some(t) = tcb {
            t.regler(op.reglages(t.reglages.orpheline), crate::temps::ns_monotone());
        }
        Ok(())
    })
}

/// La taille de la `struct tcp_info` de Linux 6.18.
const TAILLE_INFO: usize = 280;

/// La valeur d'une option de SOL_TCP (`do_tcp_getsockopt`), et sa
/// longueur : un entier ; TCP_CONGESTION, son nom ; TCP_INFO, la
/// `struct tcp_info` (voir `ecrire_info`).
fn lire_option_tcp(s: &Arc<Socket>, option: i32) -> Result<([u8; TAILLE_INFO], usize), i64> {
    let mut o = [0u8; TAILLE_INFO];
    let ecoute = tcp::ecoute(s).then(|| tcp::file_d_ecoute(s));
    let rythme_max = s.rythme_max.load(Ordering::Relaxed);
    let n = tcp::avec_options(s, |op, tcb| {
        let v = match option {
            TCP_NODELAY => op.nodelay as i32,
            TCP_CORK => op.cork as i32,
            // Sans connexion (TCP_CLOSE, TCP_LISTEN) : TCP_MAXSEG lui-même s'il est posé.
            TCP_MAXSEG => tcb.map_or(if op.maxseg != 0 { op.maxseg } else { op.hors_connexion.mss }, |t| t.mss()) as i32,
            TCP_KEEPIDLE => op.keepidle as i32,
            TCP_KEEPINTVL => op.keepintvl as i32,
            TCP_KEEPCNT => op.keepcnt as i32,
            // 0 : celui du système, `tcp_syn_retries`.
            TCP_SYNCNT => if op.syncnt == 0 { inet::tcp::SYN_ESSAIS as i32 } else { op.syncnt as i32 },
            TCP_LINGER2 => if op.linger2 == 0 { 60 } else { op.linger2 },
            TCP_DEFER_ACCEPT => essais_en_secondes(op.defer_accept),
            TCP_WINDOW_CLAMP => tcb.map_or(op.window_clamp, |t| t.window_clamp) as i32,
            // L'état vivant (`inet_csk_in_pingpong_mode`) : une conversation y entre d'elle-même.
            TCP_QUICKACK => tcb.map_or(op.quickack, |t| t.hors_du_ping_pong()) as i32,
            TCP_USER_TIMEOUT => op.user_timeout as i32,
            TCP_CONGESTION => {
                // Le nom, complété de zéros (`TCP_CA_NAME_MAX`, mesuré).
                let nom = op.controle.nom();
                o[..nom.len()].copy_from_slice(nom);
                return Ok(16);
            }
            TCP_INFO => {
                match tcb {
                    Some(t) => {
                        let mut i = t.info(crate::temps::ns_monotone());
                        // TIME_WAIT est, vu de la socket, TCP_CLOSE (la
                        // connexion est passée à sa petite structure).
                        if t.etat() == inet::tcp::Etat::TempsAttente {
                            i.etat = 7;
                        }
                        ecrire_info(&mut o, &i, rythme_max)
                    }
                    None => match ecoute {
                        Some((pretes, file)) => ecrire_info(&mut o, &inet::tcp::Info::ecoute(pretes, file, &op.hors_connexion), rythme_max),
                        None => ecrire_info(&mut o, &inet::tcp::Info::sans_connexion(&op.hors_connexion, crate::temps::ns_monotone()), rythme_max),
                    },
                }
                return Ok(TAILLE_INFO);
            }
            _ => return Err(-ENOPROTOOPT),
        };
        o[..4].copy_from_slice(&v.to_le_bytes());
        Ok(4)
    })?;
    Ok((o, n))
}

/// TCP_DEFER_ACCEPT en retransmissions de SYN-ACK (`secs_to_retrans` : la
/// première après 1 s, chacune doublant, au plus 120 s).
fn secondes_en_essais(secondes: i32) -> u32 {
    let (mut essais, mut delai, mut periode) = (0u32, 1i32, 1i32);
    if secondes > 0 {
        essais = 1;
        while secondes > periode && essais < 255 {
            essais += 1;
            delai = (delai * 2).min(120);
            periode += delai;
        }
    }
    essais
}

/// Et en secondes (`retrans_to_secs`).
fn essais_en_secondes(essais: u32) -> i32 {
    let (mut periode, mut delai) = (0i32, 1i32);
    if essais > 0 {
        periode = 1;
        for _ in 1..essais {
            delai = (delai * 2).min(120);
            periode += delai;
        }
    }
    periode
}

/// La `struct tcp_info` de Linux 6.18 (280 octets) : les champs que nous tenons,
/// zéro ailleurs (dont `tcpi_fackets` et `tcpi_last_ack_sent`, que Linux laisse
/// aussi à 0).
fn ecrire_info(o: &mut [u8; TAILLE_INFO], i: &inet::tcp::Info, rythme_max: u64) {
    o[..8].copy_from_slice(&[i.etat, i.phase, i.retransmissions, i.sondes, i.recul, i.options, i.echelle_envoi | i.echelle_reception << 4, u8::from(i.debit_limite)]);
    let mots = [
        (8, i.rto), (12, i.ato), (16, i.snd_mss), (20, i.rcv_mss), (24, i.non_acquittes), (28, i.sackes), (32, i.perdus), (36, i.retransmis),
        (44, i.dernier_envoi), (52, i.dernier_recu), (56, i.dernier_ack), (60, i.pmtu), (68, i.rtt), (72, i.rttvar),
        (76, i.ssthresh), (80, i.cwnd), (84, i.advmss), (88, i.reordonnancement), (92, i.rcv_rtt), (96, i.rcv_space), (100, i.total_retrans), (64, i.rcv_ssthresh),
        (136, i.segs_out), (140, i.segs_in), (144, i.non_envoyes), (148, i.min_rtt), (152, i.data_segs_in), (156, i.data_segs_out),
        (192, i.livres), (224, i.hors_ordre), (244, i.rto_temps), (216, i.dsack_doublons), (220, i.reord_seen), (228, i.snd_wnd), (232, i.rcv_wnd),
        (236, i.rehash),
    ];
    for (decalage, v) in mots {
        o[decalage..decalage + 4].copy_from_slice(&v.to_le_bytes());
    }
    o[104..112].copy_from_slice(&i.pacing.to_le_bytes());
    // SO_MAX_PACING_RATE, celui de la socket (`tcpi_max_pacing_rate`).
    o[112..120].copy_from_slice(&rythme_max.to_le_bytes());
    let longs = [
        (120, i.octets_acquittes), (128, i.octets_recus), (160, i.debit), (168, i.occupe), (176, i.fenetre_limitee), (184, i.tampon_limite),
        (200, i.octets_envoyes), (208, i.octets_renvoyes),
    ];
    for (decalage, v) in longs {
        o[decalage..decalage + 8].copy_from_slice(&v.to_le_bytes());
    }
    o[240..242].copy_from_slice(&(i.total_rto.min(u16::MAX as u32) as u16).to_le_bytes());
    o[242..244].copy_from_slice(&(i.rto_reprises.min(u16::MAX as u32) as u16).to_le_bytes());
    // Le reste (`tcpi_received_ce` et ceux d'ECN précis) : 0, nous n'avons pas ECN.
}

/// Les options de SOL_IP (`do_ip_setsockopt`), dans son ordre : la valeur
/// des options qui en ont une simple lue en entier (4 octets ou plus), ou
/// en octet (1 à 3), ou 0 (longueur nulle) ; IP_ROUTER_ALERT : EINVAL
/// (`ip_ra_control` : une socket brute seulement), même de longueur nulle ;
/// le routage de la multidiffusion (MRT_*) : EOPNOTSUPP, sans rien lire ;
/// puis l'option. Les drapeaux de la réception se posent ici, leurs
/// messages de contrôle sont à la réception. IP_HDRINCL et IP_NODEFRAG
/// sont d'une socket brute (ENOPROTOOPT) ; IP_IPSEC_POLICY et
/// IP_XFRM_POLICY : EPERM sans root, puis ENOPROTOOPT (le `xfrm_user_policy`
/// d'un noyau sans IPsec, CONFIG_XFRM). Celles de la multidiffusion faites
/// de structures : `options_multidiffusion`.
/// IP_OPTIONS : 40 octets au plus (EINVAL), copiés (EFAULT) avant de prendre
/// le `Mutex`, vérifiés pour l'envoi (`ip_options_get` : EINVAL), aucun
/// octet : aucune option ; TCP leur laisse leur place dans son MSS.
fn options_ip(s: &Socket, option: i32, valeur: u64, longueur: i32) -> Result<(), i64> {
    let simple = matches!(option, IP_PKTINFO | IP_RECVTTL | IP_RECVOPTS | IP_RECVTOS | IP_RETOPTS | IP_TOS | IP_TTL
        | IP_HDRINCL | IP_MTU_DISCOVER | IP_RECVERR | IP_ROUTER_ALERT | IP_FREEBIND | IP_PASSSEC | IP_TRANSPARENT
        | IP_MINTTL | IP_NODEFRAG | IP_BIND_ADDRESS_NO_PORT | IP_UNICAST_IF | IP_MULTICAST_TTL | IP_MULTICAST_ALL
        | IP_MULTICAST_LOOP | IP_RECVORIGDSTADDR | IP_CHECKSUM | IP_RECVFRAGSIZE | IP_RECVERR_RFC4884
        | IP_LOCAL_PORT_RANGE);
    let v = if !simple || longueur == 0 {
        0
    } else if longueur >= 4 {
        entier(valeur, longueur)?
    } else {
        let mut o = [0u8; 1];
        copier_depuis_utilisateur(&mut o, valeur).map_err(|_| -EFAULT)?;
        o[0] as i32
    };
    if option == IP_ROUTER_ALERT {
        return Err(-EINVAL);
    }
    if MRT.contains(&option) {
        return Err(-EOPNOTSUPP);
    }
    if let Some(r) = options_multidiffusion(s, option, valeur, longueur) {
        return r;
    }
    // CAP_NET_RAW (ou CAP_NET_ADMIN) : un droit de qui pose l'option
    // (`ns_capable`), pas de qui a créé la socket.
    let root = socket::appelant_privilegie();
    let ip_options = if option == IP_OPTIONS {
        if longueur as usize > format_ipv4::OPTIONS_MAX {
            return Err(-EINVAL);
        }
        let mut o = [0u8; format_ipv4::OPTIONS_MAX];
        let o = &mut o[..longueur as usize];
        copier_depuis_utilisateur(o, valeur).map_err(|_| -EFAULT)?;
        Some(format_ipv4::options_a_envoyer(o, root, &ipv4::unicast).map_err(|_| -EINVAL)?)
    } else {
        None
    };
    let mut inet = s.appels.verrouiller();
    let mut route_oubliee = false;
    let op = &mut inet.options;
    let oui = v != 0;
    match option {
        // Sa copie atomique, pour la tâche du réseau : l'arrivée d'un
        // datagramme le prépare (udp.rs).
        IP_PKTINFO => {
            op.pktinfo = oui;
            s.pktinfo.store(oui, Ordering::Relaxed);
        }
        IP_RECVTTL => op.recvttl = oui,
        IP_RECVTOS => op.recvtos = oui,
        IP_RECVOPTS => op.recvopts = oui,
        IP_RETOPTS => op.retopts = oui,
        IP_PASSSEC => op.passsec = oui,
        IP_RECVORIGDSTADDR => op.origdstaddr = oui,
        IP_CHECKSUM => op.checksum = oui,
        // Des datagrammes seulement (SOCK_DGRAM ou SOCK_RAW) : un flux n'a
        // pas de fragments à dire.
        IP_RECVFRAGSIZE if s.protocole == Protocole::Tcp => return Err(-EINVAL),
        IP_RECVFRAGSIZE => op.recvfragsize = oui,
        // Retiré, il vide la file d'erreurs (`skb_errqueue_purge`). Sa copie
        // atomique, pour la tâche du réseau.
        IP_RECVERR => {
            op.recverr = oui;
            s.recverr.store(oui, Ordering::Relaxed);
            if !oui {
                s.vider_erreurs();
            }
        }
        IP_RECVERR_RFC4884 if !(0..=1).contains(&v) => return Err(-EINVAL),
        // Sa copie atomique, pour la tâche du réseau (elle le lit en
        // mettant une erreur en file).
        IP_RECVERR_RFC4884 => {
            op.rfc4884 = oui;
            s.rfc4884.store(oui, Ordering::Relaxed);
        }
        IP_FREEBIND if longueur < 1 => return Err(-EINVAL),
        IP_FREEBIND => op.freebind = oui,
        IP_HDRINCL | IP_NODEFRAG => return Err(-ENOPROTOOPT),
        // Le droit d'abord (CAP_NET_RAW ou CAP_NET_ADMIN), puis la longueur.
        IP_TRANSPARENT if oui && !root => return Err(-EPERM),
        IP_TRANSPARENT if longueur < 1 => return Err(-EINVAL),
        IP_TRANSPARENT => op.transparent = oui,
        IP_BIND_ADDRESS_NO_PORT => op.bind_no_port = oui,
        // L'index d'une interface qui existe, dans l'ordre du réseau
        // (`ntohl`), d'une longueur de 4 seulement (même 0 : EINVAL) ; 0
        // l'efface. Toute socket d'IPv4 (TCP le garde sans s'en servir).
        IP_UNICAST_IF if longueur != 4 => return Err(-EINVAL),
        // Une socket liée à une interface (SO_BINDTODEVICE) ne peut pas en
        // demander une : EINVAL, même la sienne (le `midx` de Linux, l'interface
        // maîtresse d'un VRF, vaut 0 sans VRF) ; l'inverse est permis.
        IP_UNICAST_IF => {
            const EADDRNOTAVAIL: i64 = 99;
            let k = u32::from_be(v as u32);
            if k != 0 && crate::reseau::interface::par_index(k).is_none() {
                return Err(-EADDRNOTAVAIL);
            }
            if k != 0 && op.interface != 0 {
                return Err(-EINVAL);
            }
            op.unicast_if = k;
        }
        IP_TTL => {
            if longueur < 1 || (v != -1 && !(1..=255).contains(&v)) {
                return Err(-EINVAL);
            }
            op.ttl = if v == -1 { None } else { Some(v as u8) };
        }
        IP_MINTTL => {
            if longueur < 1 || !(0..=255).contains(&v) {
                return Err(-EINVAL);
            }
            op.minttl = v as u8;
        }
        // Un flux n'envoie pas de multidiffusion ; -1 : le défaut, 1.
        IP_MULTICAST_TTL => {
            let v = if v == -1 { 1 } else { v };
            if s.protocole == Protocole::Tcp || longueur < 1 || !(0..=255).contains(&v) {
                return Err(-EINVAL);
            }
            op.mc_ttl = v as u8;
        }
        // Toute valeur non nulle vaut 1 ; TCP accepté (mesuré).
        IP_MULTICAST_LOOP if longueur < 1 => return Err(-EINVAL),
        IP_MULTICAST_LOOP => op.mc_loop = oui,
        // 0 ou 1 seulement. Atomique : la livraison le lit (multidiffusion.rs).
        IP_MULTICAST_ALL if longueur < 1 || !(0..=1).contains(&v) => return Err(-EINVAL),
        IP_MULTICAST_ALL => s.mc_all.store(oui, Ordering::Relaxed),
        IP_MTU_DISCOVER => {
            if !(0..=IP_PMTUDISC_OMIT).contains(&v) {
                return Err(-EINVAL);
            }
            op.pmtudisc = v as u8;
            s.pmtudisc.store(v as u8, Ordering::Relaxed);
        }
        // La priorité ne suit que si le TOS change (`__ip_sock_set_tos`), qui
        // compare la valeur ENTIÈRE à l'ancien octet : 256 en diffère
        // toujours, même si l'octet ne change pas. Sur un flux, les deux bits
        // d'ECN sont à TCP : le programme ne les touche pas. Un TOS qui change
        // fait oublier la route gardée (`sk_dst_reset`, mesuré : IP_MTU dit
        // ENOTCONN, jusqu'au prochain envoi sur la connexion).
        IP_TOS => {
            let val = if s.protocole == Protocole::Tcp { (v & !(ipv4::ECN as i32)) | (op.tos & ipv4::ECN) as i32 } else { v };
            if op.tos as i32 != val {
                op.tos = val as u8;
                op.priority = priorite_du_tos(val as u8);
                route_oubliee = true;
            }
        }
        // Le bas dans les 16 bits bas, le haut dans les hauts : gardés tels
        // quels (relus tels quels), une borne nulle ne compte pas.
        IP_LOCAL_PORT_RANGE => {
            let (bas, haut) = (v as u32 & 0xFFFF, v as u32 >> 16);
            if longueur != 4 || (bas != 0 && haut != 0 && bas > haut) {
                return Err(-EINVAL);
            }
            op.local_port_range = v as u32;
        }
        IP_IPSEC_POLICY | IP_XFRM_POLICY if !root => return Err(-EPERM),
        IP_OPTIONS if let Some(o) = ip_options => op.ip_options = o,
        _ => return Err(-ENOPROTOOPT),
    }
    if route_oubliee {
        inet.route_gardee = None;
    }
    drop(inet);
    if s.protocole == Protocole::Tcp && matches!(option, IP_TTL | IP_TOS | IP_MTU_DISCOVER | IP_MINTTL | IP_OPTIONS | IP_TRANSPARENT) {
        // TCP émet ses segments et reçoit sans le Mutex : ses copies d'IP_TTL,
        // d'IP_TOS, d'IP_MTU_DISCOVER, d'IP_MINTTL, d'IP_OPTIONS et
        // d'IP_TRANSPARENT, relues sous sa possession avec le miroir d'une
        // écoute (`copies_changees`) ; un IP_TOS qui change y oublie aussi la
        // route gardée de la connexion.
        tcp::copies_changees(s, route_oubliee, |i, o, tcb| {
            o.ttl = i.ttl.unwrap_or(ipv4::TTL_DEFAUT);
            o.tos = i.tos;
            o.pmtudisc = i.pmtudisc;
            o.minttl = i.minttl;
            o.transparent = i.transparent;
            if option == IP_OPTIONS {
                // Leur place dans chaque segment : le MSS est recalculé tout de
                // suite (`icsk_ext_hdr_len`, `tcp_sync_mss`), même sans connexion.
                o.ip_options = i.ip_options;
                match tcb {
                    Some(t) => t.poser_options_ip(i.ip_options.longueur),
                    None => o.hors_connexion.synchroniser(),
                }
            }
        });
    }
    Ok(())
}

/// Une adresse IPv4 de 4 octets lus.
fn adresse_de(o: &[u8]) -> [u8; 4] {
    [o[0], o[1], o[2], o[3]]
}

fn u32_de(o: &[u8]) -> u32 {
    u32::from_le_bytes([o[0], o[1], o[2], o[3]])
}

/// Les `longueur` octets à `valeur` se lisent-ils tous (le `memdup_sockptr`
/// de Linux, qui copie tout avant de rien regarder) ? EFAULT sinon. Lus par
/// morceaux, sans rien garder : nous ne lisons ensuite que ce qui sert.
fn lisible(valeur: u64, longueur: usize) -> Result<(), i64> {
    let mut morceau = [0u8; 512];
    let mut fait = 0;
    while fait < longueur {
        let n = (longueur - fait).min(morceau.len());
        copier_depuis_utilisateur(&mut morceau[..n], valeur + fait as u64).map_err(|_| -EFAULT)?;
        fait += n;
    }
    Ok(())
}

/// Les options de la multidiffusion faites de structures
/// (`do_ip_setsockopt`, sous le `rtnl_lock` ; mesurées sous Linux 6.18.33,
/// une sonde) ; None : pas l'une d'elles. Les règles et leurs refus sont
/// dans inet::multidiffusion (et la colle, reseau/multidiffusion.rs) ; ici,
/// la forme de chaque structure, dans l'ordre de ses refus :
///   - IP_MULTICAST_IF (`multicast_if`) ;
///   - IP_ADD_MEMBERSHIP, IP_DROP_MEMBERSHIP : TCP (une socket « à
///     connexions », IS_ICSK) : EPROTO, avant la longueur ; moins de 8
///     octets : EINVAL ; de 8 à 11, une `ip_mreq` (sans index), au-delà une
///     `ip_mreqn` ;
///   - IP_BLOCK_SOURCE et IP_UNBLOCK_SOURCE (EXCLUDE), IP_ADD_SOURCE_MEMBERSHIP
///     et IP_DROP_SOURCE_MEMBERSHIP (INCLUDE) : une `ip_mreq_source` (le
///     groupe, l'adresse d'une interface, la source), 12 octets exactement
///     (EINVAL) ; IP_ADD_SOURCE_MEMBERSHIP adhère d'abord en INCLUDE (déjà
///     membre : rien), et toute autre erreur de l'adhésion est la sienne ;
///   - IP_MSFILTER : une `ip_msfilter` (le groupe, l'adresse d'une
///     interface, le mode, le nombre de sources, puis elles) : moins de 16
///     octets : EINVAL ; plus qu'`optmem_max` : ENOBUFS ; tout est lu
///     (EFAULT) ; plus de 10 sources : ENOBUFS ; plus de sources que de
///     place : EINVAL ;
///   - MCAST_JOIN_GROUP, MCAST_LEAVE_GROUP : une `group_req` (l'index, puis
///     le groupe dans une `sockaddr_storage`), 136 octets au moins (EINVAL ;
///     au-delà, rien n'est lu), une autre famille qu'AF_INET : EINVAL ; TCP
///     peut adhérer ainsi (mesuré) ;
///   - MCAST_BLOCK_SOURCE, MCAST_UNBLOCK_SOURCE, MCAST_JOIN_SOURCE_GROUP,
///     MCAST_LEAVE_SOURCE_GROUP : une `group_source_req` (l'index, le
///     groupe, la source), 264 octets exactement (EINVAL) ; une autre
///     famille qu'AF_INET pour l'un des deux : EADDRNOTAVAIL ;
///     MCAST_JOIN_SOURCE_GROUP adhère d'abord en INCLUDE par l'index (0 : la
///     route), puis la source va à l'interface trouvée ;
///   - MCAST_MSFILTER : une `group_filter` (l'index, le groupe, le mode, le
///     nombre de sources, puis des `sockaddr_storage`) : moins de 144
///     octets : EINVAL ; plus qu'`optmem_max` : ENOBUFS ; tout est lu ; plus
///     de 10 sources : ENOBUFS ; pas la place : EINVAL ; une autre famille
///     qu'AF_INET (le groupe, puis chaque source) : EADDRNOTAVAIL.
fn options_multidiffusion(s: &Socket, option: i32, valeur: u64, longueur: i32) -> Option<Result<(), i64>> {
    use crate::reseau::multidiffusion as mc;
    use inet::multidiffusion::{Demande, MAX_SOURCES, Mode};
    let lire = |o: &mut [u8], decalage: usize| copier_depuis_utilisateur(o, valeur + decalage as u64).map_err(|_| -EFAULT);
    let n = longueur.max(0) as usize;
    let famille = |o: &[u8]| u16::from_le_bytes([o[0], o[1]]);
    let modes = |option: i32| match option {
        IP_BLOCK_SOURCE | MCAST_BLOCK_SOURCE => (Mode::Exclure, true),
        IP_UNBLOCK_SOURCE | MCAST_UNBLOCK_SOURCE => (Mode::Exclure, false),
        _ => (Mode::Inclure, false),
    };
    let r = (|| match option {
        IP_MULTICAST_IF => multicast_if(s, valeur, longueur),
        IP_ADD_MEMBERSHIP | IP_DROP_MEMBERSHIP => {
            if s.protocole == Protocole::Tcp {
                return Err(-EPROTO);
            }
            if n < 8 {
                return Err(-EINVAL);
            }
            let mut m = [0u8; 12];
            lire(&mut m[..if n >= 12 { 12 } else { 8 }], 0)?;
            let d = Demande { groupe: adresse_de(&m[..4]), adresse: adresse_de(&m[4..8]), index: u32_de(&m[8..]) };
            if option == IP_ADD_MEMBERSHIP { mc::joindre(s, d, Mode::Exclure).map(|_| ()) } else { mc::quitter(s, d) }
        }
        IP_BLOCK_SOURCE | IP_UNBLOCK_SOURCE | IP_ADD_SOURCE_MEMBERSHIP | IP_DROP_SOURCE_MEMBERSHIP => {
            if n != MREQ_SOURCE {
                return Err(-EINVAL);
            }
            let mut m = [0u8; MREQ_SOURCE];
            lire(&mut m, 0)?;
            let d = Demande { groupe: adresse_de(&m[..4]), adresse: adresse_de(&m[4..8]), index: 0 };
            if option == IP_ADD_SOURCE_MEMBERSHIP {
                // Adhérer en INCLUDE, puis ajouter la source, d'un seul tenant.
                return mc::joindre_avec_source(s, d, adresse_de(&m[8..]));
            }
            let (mode, ajout) = modes(option);
            mc::source(s, ajout, mode, d, adresse_de(&m[8..]))
        }
        IP_MSFILTER | MCAST_MSFILTER => {
            let entete = if option == IP_MSFILTER { MSFILTER } else { GROUP_FILTER };
            let taille = if option == IP_MSFILTER { 4 } else { STOCKAGE };
            if n < entete {
                return Err(-EINVAL);
            }
            if n > socket::OPTMEM_MAX {
                return Err(-ENOBUFS);
            }
            lisible(valeur, n)?;
            let mut h = [0u8; GROUP_FILTER];
            lire(&mut h[..entete], 0)?;
            let (fmode, numsrc) = (u32_de(&h[entete - 8..]), u32_de(&h[entete - 4..]) as usize);
            if numsrc > MAX_SOURCES {
                return Err(-ENOBUFS);
            }
            if entete + taille * numsrc > n {
                return Err(-EINVAL);
            }
            let mut sources = [[0u8; 4]; MAX_SOURCES];
            let d = if option == IP_MSFILTER {
                for (k, x) in sources[..numsrc].iter_mut().enumerate() {
                    lire(x, entete + 4 * k)?;
                }
                Demande { groupe: adresse_de(&h[..4]), adresse: adresse_de(&h[4..8]), index: 0 }
            } else {
                if famille(&h[8..]) != AF_INET {
                    return Err(-EADDRNOTAVAIL);
                }
                for (k, x) in sources[..numsrc].iter_mut().enumerate() {
                    let mut o = [0u8; 8];
                    lire(&mut o, entete + STOCKAGE * k)?;
                    if famille(&o) != AF_INET {
                        return Err(-EADDRNOTAVAIL);
                    }
                    *x = adresse_de(&o[4..]);
                }
                Demande { groupe: adresse_de(&h[12..16]), adresse: format_ipv4::AUCUNE, index: u32_de(&h[..4]) }
            };
            mc::filtrer(s, d, fmode, &sources[..numsrc])
        }
        MCAST_JOIN_GROUP | MCAST_LEAVE_GROUP => {
            if n < GROUP_REQ {
                return Err(-EINVAL);
            }
            let mut g = [0u8; GROUP_REQ];
            lire(&mut g, 0)?;
            if famille(&g[8..]) != AF_INET {
                return Err(-EINVAL);
            }
            let d = Demande { groupe: adresse_de(&g[12..16]), adresse: format_ipv4::AUCUNE, index: u32_de(&g[..4]) };
            if option == MCAST_JOIN_GROUP { mc::joindre(s, d, Mode::Exclure).map(|_| ()) } else { mc::quitter(s, d) }
        }
        MCAST_BLOCK_SOURCE | MCAST_UNBLOCK_SOURCE | MCAST_JOIN_SOURCE_GROUP | MCAST_LEAVE_SOURCE_GROUP => {
            if n != GROUP_SOURCE_REQ {
                return Err(-EINVAL);
            }
            let mut g = [0u8; GROUP_SOURCE_REQ];
            lire(&mut g, 0)?;
            if famille(&g[8..]) != AF_INET || famille(&g[8 + STOCKAGE..]) != AF_INET {
                return Err(-EADDRNOTAVAIL);
            }
            let d = Demande { groupe: adresse_de(&g[12..16]), adresse: format_ipv4::AUCUNE, index: u32_de(&g[..4]) };
            let source = adresse_de(&g[12 + STOCKAGE..16 + STOCKAGE]);
            if option == MCAST_JOIN_SOURCE_GROUP {
                return mc::joindre_avec_source(s, d, source);
            }
            let (mode, ajout) = modes(option);
            mc::source(s, ajout, mode, d, source)
        }
        _ => Err(0),
    })();
    if r == Err(0) { None } else { Some(r) }
}

/// IP_MULTICAST_IF (`do_ip_setsockopt`) : l'interface et l'adresse des envois
/// vers un groupe. TCP (un flux) : EINVAL ; moins de 4 octets : EINVAL ; de 4
/// à 7, une adresse ; de 8 à 11, une `ip_mreq`, dont le second champ devient
/// l'adresse ; au-delà, une `ip_mreqn`. Sans index : l'adresse 0.0.0.0 remet
/// tout à zéro ; sinon l'interface qui la porte (`ip_dev_find`). L'index
/// d'une interface qui n'existe pas, ou une adresse qui n'est pas à nous :
/// EADDRNOTAVAIL (rien ne change). Une socket liée à une interface
/// (SO_BINDTODEVICE) n'en demande pas une autre : EINVAL. L'index et
/// l'adresse sont gardés (`mc_index`, `mc_addr` : l'adresse telle quelle,
/// même d'ailleurs avec un index, mesuré).
fn multicast_if(s: &Socket, valeur: u64, longueur: i32) -> Result<(), i64> {
    if s.protocole == Protocole::Tcp || longueur < 4 {
        return Err(-EINVAL);
    }
    let mut m = [0u8; 12];
    match longueur {
        12.. => copier_depuis_utilisateur(&mut m, valeur),
        8..12 => copier_depuis_utilisateur(&mut m[..8], valeur),
        _ => copier_depuis_utilisateur(&mut m[4..8], valeur),
    }.map_err(|_| -EFAULT)?;
    let (adresse, mut index) = (adresse_de(&m[4..8]), u32_de(&m[8..]));
    let mut inet = s.appels.verrouiller();
    let op = &mut inet.options;
    if index == 0 {
        if adresse == format_ipv4::AUCUNE {
            op.mc_index = 0;
            op.mc_addr = adresse;
            return Ok(());
        }
        index = ipv4::avec_table(|t| t.interface_locale(adresse)).flatten().ok_or(-EADDRNOTAVAIL)?;
    } else if crate::reseau::interface::par_index(index).is_none() {
        return Err(-EADDRNOTAVAIL);
    }
    if op.interface != 0 && index != op.interface {
        return Err(-EINVAL);
    }
    op.mc_index = index;
    op.mc_addr = adresse;
    Ok(())
}

/// IP_MSFILTER lu (`ip_mc_msfget`) : une place de moins de 16 octets :
/// EINVAL ; la demande lue (EFAULT) ; ses refus (inet::multidiffusion) ;
/// puis la longueur (16, plus 4 par source rendue : autant qu'il y en a, au
/// plus le nombre demandé), l'en-tête (le nombre de sources devient le vrai),
/// et les sources, même au-delà de la place donnée (mesuré : Linux écrit
/// au-delà).
fn lire_msfilter(s: &Socket, valeur: u64, longueur: u64, place: usize) -> Result<(), i64> {
    use inet::multidiffusion::Demande;
    if place < MSFILTER {
        return Err(-EINVAL);
    }
    let mut h = [0u8; MSFILTER];
    copier_depuis_utilisateur(&mut h, valeur).map_err(|_| -EFAULT)?;
    let d = Demande { groupe: adresse_de(&h[..4]), adresse: adresse_de(&h[4..8]), index: 0 };
    let f = crate::reseau::multidiffusion::filtre(s, d)?;
    let n = f.n.min(u32_de(&h[12..]) as usize);
    h[8..12].copy_from_slice(&f.mode.numero().to_le_bytes());
    h[12..].copy_from_slice(&(f.n as u32).to_le_bytes());
    copier_vers_utilisateur(longueur, &((MSFILTER + 4 * n) as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
    copier_vers_utilisateur(valeur, &h).map_err(|_| -EFAULT)?;
    for (k, x) in f.sources[..n].iter().enumerate() {
        copier_vers_utilisateur(valeur + (MSFILTER + 4 * k) as u64, x).map_err(|_| -EFAULT)?;
    }
    Ok(())
}

/// MCAST_MSFILTER lu (`ip_get_mcast_msfilter`, `ip_mc_gsfget`) : une place
/// de moins de 144 octets : EINVAL ; l'en-tête lu (EFAULT) ; une autre
/// famille qu'AF_INET, ou pas un groupe : EINVAL ; l'adhésion par l'index
/// donné, sans rien chercher (0 n'en est aucune) : EADDRNOTAVAIL ; puis
/// chaque source rendue (autant qu'il y en a, au plus le nombre demandé),
/// dans une `sockaddr_storage` mise à zéro, même au-delà de la place ; la
/// longueur (144, plus 128 par source rendue), et l'en-tête.
fn lire_group_filter(s: &Socket, valeur: u64, longueur: u64, place: usize) -> Result<(), i64> {
    if place < GROUP_FILTER {
        return Err(-EINVAL);
    }
    let mut h = [0u8; GROUP_FILTER];
    copier_depuis_utilisateur(&mut h, valeur).map_err(|_| -EFAULT)?;
    if u16::from_le_bytes([h[8], h[9]]) != AF_INET {
        return Err(-EINVAL);
    }
    let f = crate::reseau::multidiffusion::filtre_par_index(s, adresse_de(&h[12..16]), u32_de(&h[..4]))?;
    let n = f.n.min(u32_de(&h[140..]) as usize);
    for (k, x) in f.sources[..n].iter().enumerate() {
        let mut o = [0u8; STOCKAGE];
        o[..2].copy_from_slice(&AF_INET.to_le_bytes());
        o[4..8].copy_from_slice(x);
        copier_vers_utilisateur(valeur + (GROUP_FILTER + STOCKAGE * k) as u64, &o).map_err(|_| -EFAULT)?;
    }
    h[136..140].copy_from_slice(&f.mode.numero().to_le_bytes());
    h[140..].copy_from_slice(&(f.n as u32).to_le_bytes());
    copier_vers_utilisateur(longueur, &((GROUP_FILTER + STOCKAGE * n) as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
    copier_vers_utilisateur(valeur, &h).map_err(|_| -EFAULT)
}

/// getsockopt(fd, niveau, option, valeur, longueur) (`do_sock_getsockopt`) :
/// SOL_SOCKET (`sk_getsockopt`) ; SOL_UDP (`udp_lib_getsockopt`) : la
/// longueur lue (EFAULT, EINVAL), UDP_CORK (au plus 4 octets, la longueur
/// écrite avant la valeur), ENOPROTOOPT pour les autres (un écart) ; un
/// autre niveau va à IP
/// (`do_ip_getsockopt`), qui rend EOPNOTSUPP pour ce qui n'est pas SOL_IP.
/// Une socket AF_UNIX n'a que SOL_SOCKET.
pub fn getsockopt(fd: u64, niveau: u64, option: u64, valeur: u64, longueur: u64) -> i64 {
    let (niveau, option) = (niveau as i32, option as i32);
    en_i64((|| {
        let o = tenir(fd)?;
        let s = o.socket();
        // AF_UNIX : pas de `getsockopt` hors de SOL_SOCKET, comme à
        // l'écriture, avant de lire la longueur (`do_sock_getsockopt`).
        if s.protocole == Protocole::Unix && niveau != SOL_SOCKET {
            return Err(-EOPNOTSUPP);
        }
        let mut l = [0u8; 4];
        let lire_longueur = |l: &mut [u8; 4]| -> Result<i32, i64> {
            copier_depuis_utilisateur(l, longueur).map_err(|_| -EFAULT)?;
            let n = i32::from_le_bytes(*l);
            if n < 0 { Err(-EINVAL) } else { Ok(n) }
        };
        match niveau {
            // Le nom de l'interface liée (`sock_getbindtodevice`) : non liée, une
            // longueur nulle, quelle que soit la place ; sinon une place de moins
            // de 16 octets (IFNAMSIZ) : EINVAL ; un index qui n'existe pas (posé
            // par SO_BINDTOIFINDEX) : ENODEV ; le nom et son nul.
            SOL_SOCKET if option == SO_BINDTODEVICE => {
                const ENODEV: i64 = 19;
                let place = lire_longueur(&mut l)?;
                let index = s.appels.verrouiller().options.interface;
                let n = if index == 0 {
                    0
                } else {
                    if place < 16 {
                        return Err(-EINVAL);
                    }
                    // (Nos noms ont moins de 16 octets : `lo`, `eth0`.)
                    let nom = crate::reseau::interface::par_index(index).ok_or(-ENODEV)?.nom.as_bytes();
                    let mut o = [0u8; 16];
                    let n = nom.len().min(15);
                    o[..n].copy_from_slice(&nom[..n]);
                    copier_vers_utilisateur(valeur, &o[..n + 1]).map_err(|_| -EFAULT)?;
                    n + 1
                };
                copier_vers_utilisateur(longueur, &(n as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                Ok(0)
            }
            // Un pidfd du processus du pair (`SO_PEERPIDFD`), celui des droits de SO_PEERCRED
            // (une socket d'Internet n'en a pas : ENODATA), même recueilli (PIDFD_STALE, AF_UNIX
            // seule l'a). Toujours FD_CLOEXEC. Le pidfd fait d'abord (EMFILE, ENOMEM), puis son
            // numéro écrit dans la place, coupé à elle, même vide (mesuré : la place 2, deux
            // octets du numéro ; 0, rien : le descripteur est installé dans les deux cas), et
            // la longueur, 4 au plus ; une faute défait le pidfd.
            SOL_SOCKET if option == SO_PEERPIDFD => {
                let place = (lire_longueur(&mut l)? as usize).min(4);
                let droits = if s.protocole == Protocole::Unix { unix::droits_du_pair(s) } else { None };
                let e = droits.and_then(|d| d.processus).ok_or(-ENODATA)?;
                let p = crate::pidfd::preparer_pour(e)?;
                let numero = (p.numero() as i32).to_le_bytes();
                copier_vers_utilisateur(valeur, &numero[..place]).map_err(|_| -EFAULT)?;
                copier_vers_utilisateur(longueur, &(place as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                p.installer(true);
                Ok(0)
            }
            // Le programme du filtre, tel que posé (`sk_get_filter`), et sa
            // longueur EN INSTRUCTIONS à la place de la longueur : sans filtre, 0 ;
            // une place nulle, la longueur seule ; une place plus petite que le
            // nombre d'instructions (comparée à lui, pas aux octets qu'il faut :
            // Linux compare ainsi), EINVAL ; sinon tout est écrit, 8 octets par
            // instruction, même au-delà de la place dite (mesuré : une place de 10
            // pour 3 instructions, 24 octets écrits).
            SOL_SOCKET if option == SO_GET_FILTER => {
                let place = lire_longueur(&mut l)? as usize;
                let n = match filtre::de(s) {
                    None => 0,
                    Some(f) if place == 0 => f.programme().len(),
                    Some(f) if place < f.programme().len() => return Err(-EINVAL),
                    Some(f) => {
                        for (k, i) in f.programme().iter().enumerate() {
                            copier_vers_utilisateur(valeur + (k * inet::filtre::Instruction::TAILLE) as u64, &i.octets())
                                .map_err(|_| -EFAULT)?;
                        }
                        f.programme().len()
                    }
                };
                copier_vers_utilisateur(longueur, &(n as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                Ok(0)
            }
            // L'adresse du pair, comme getpeername mais sans regarder l'état de
            // TCP (`getname(..., 2)`) : pas de pair, ENOTCONN ; une place plus
            // grande que l'adresse, EINVAL (pas coupée à sa taille, comme
            // getpeername le ferait : mesuré) ; sinon les `place` premiers
            // octets, et `place` pour longueur.
            SOL_SOCKET if option == SO_PEERNAME => {
                let place = lire_longueur(&mut l)? as usize;
                let inet;
                let nom_unix;
                let a: &[u8] = match s.protocole {
                    Protocole::Unix => {
                        nom_unix = unix::pair(s)?;
                        nom_unix.octets()
                    }
                    p => {
                        let (adresse, port) =
                            if p == Protocole::Tcp { tcp::pair_garde(s) } else { datagramme::pair(s) }.ok_or(-ENOTCONN)?;
                        inet = socket::sockaddr_in(adresse, port);
                        &inet
                    }
                };
                if a.len() < place {
                    return Err(-EINVAL);
                }
                copier_vers_utilisateur(valeur, &a[..place]).map_err(|_| -EFAULT)?;
                copier_vers_utilisateur(longueur, &(place as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                Ok(0)
            }
            // Les groupes supplémentaires des droits du pair (AF_UNIX seule en
            // garde : `sk_peer_cred`) : sans eux, ENODATA, la longueur intacte ;
            // une place trop petite, ERANGE, et la longueur qu'il faut écrite.
            // Nos droits n'ont pas de groupes (`Identite::groupes`) : la liste
            // est vide, et la longueur 0 quelle que soit la place.
            SOL_SOCKET if option == SO_PEERGROUPS => {
                let place = lire_longueur(&mut l)? as usize;
                let droits = if s.protocole == Protocole::Unix { unix::droits_du_pair(s) } else { None };
                let groupes = droits.ok_or(-ENODATA)?.groupes();
                let n = groupes.len() * 4;
                let ecrire_longueur = || copier_vers_utilisateur(longueur, &(n as i32).to_le_bytes()).map_err(|_| -EFAULT);
                if place < n {
                    ecrire_longueur()?;
                    return Err(-ERANGE);
                }
                for (i, g) in groupes.iter().enumerate() {
                    copier_vers_utilisateur(valeur + 4 * i as u64, &g.to_le_bytes()).map_err(|_| -EFAULT)?;
                }
                ecrire_longueur()?;
                Ok(0)
            }
            // Les neuf compteurs de la mémoire de la socket (`sk_get_meminfo`),
            // autant qu'il y a de place (`SK_MEMINFO_VARS` u32 au plus).
            SOL_SOCKET if option == SO_MEMINFO => {
                let place = lire_longueur(&mut l)? as usize;
                let mut o = [0u8; 36];
                for (i, v) in memoire_de_la_socket(s).iter().enumerate() {
                    // (Des `u32` ; l'avance, un `int`, peut être négative.)
                    o[4 * i..4 * i + 4].copy_from_slice(&(*v as u32).to_le_bytes());
                }
                let n = place.min(o.len());
                copier_vers_utilisateur(valeur, &o[..n]).map_err(|_| -EFAULT)?;
                copier_vers_utilisateur(longueur, &(n as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                Ok(0)
            }
            SOL_SOCKET => {
                let place = lire_longueur(&mut l)?;
                let v = lire_option_socket(s, option, place as usize)?;
                let n = (place as usize).min(v.1);
                copier_vers_utilisateur(valeur, &v.0[..n]).map_err(|_| -EFAULT)?;
                copier_vers_utilisateur(longueur, &(n as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                Ok(0)
            }
            SOL_UDP if s.protocole == Protocole::Udp => {
                let place = lire_longueur(&mut l)?;
                let v = match option {
                    UDP_CORK => s.appels.verrouiller().options.udp_cork as i32,
                    UDP_SEGMENT => i32::from(s.appels.verrouiller().options.gso_size),
                    UDP_GRO => s.gro.load(Ordering::Relaxed) as i32,
                    _ => return Err(-ENOPROTOOPT),
                };
                let n = (place as usize).min(4);
                copier_vers_utilisateur(longueur, &(n as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                copier_vers_utilisateur(valeur, &v.to_le_bytes()[..n]).map_err(|_| -EFAULT)?;
                Ok(0)
            }
            // Le routage de la multidiffusion avant la longueur (`ip_mroute_getsockopt`).
            SOL_IP if MRT.contains(&option) => Err(-EOPNOTSUPP),
            // L'adresse d'IP_MULTICAST_IF (`mc_addr`), en `in_addr` : au plus 4
            // octets, la longueur écrite d'abord.
            SOL_IP if option == IP_MULTICAST_IF => {
                let n = (lire_longueur(&mut l)? as usize).min(4);
                let a = s.appels.verrouiller().options.mc_addr;
                copier_vers_utilisateur(longueur, &(n as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                copier_vers_utilisateur(valeur, &a[..n]).map_err(|_| -EFAULT)?;
                Ok(0)
            }
            SOL_IP if option == IP_MSFILTER => {
                let place = lire_longueur(&mut l)? as usize;
                lire_msfilter(s, valeur, longueur, place).map(|_| 0)
            }
            SOL_IP if option == MCAST_MSFILTER => {
                let place = lire_longueur(&mut l)? as usize;
                lire_group_filter(s, valeur, longueur, place).map(|_| 0)
            }
            // Les options défaites (`ip_options_undo`), autant qu'il y a de
            // place ; aucune : une longueur nulle.
            SOL_IP if option == IP_OPTIONS => {
                let place = lire_longueur(&mut l)?;
                let mut o = s.appels.verrouiller().options.ip_options;
                o.defaire();
                let n = (place as usize).min(o.longueur as usize);
                copier_vers_utilisateur(longueur, &(n as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                copier_vers_utilisateur(valeur, &o.octets()[..n]).map_err(|_| -EFAULT)?;
                Ok(0)
            }
            SOL_TCP if s.protocole == Protocole::Tcp => {
                let place = lire_longueur(&mut l)?;
                let (v, n) = lire_option_tcp(s, option)?;
                let n = (place as usize).min(n);
                copier_vers_utilisateur(valeur, &v[..n]).map_err(|_| -EFAULT)?;
                copier_vers_utilisateur(longueur, &(n as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                Ok(0)
            }
            SOL_IP if option == IP_PKTOPTIONS => {
                let place = lire_longueur(&mut l)?;
                if s.protocole != Protocole::Tcp {
                    return Err(-ENOPROTOOPT);
                }
                let n = pktoptions(s, valeur, place as usize)?;
                copier_vers_utilisateur(longueur, &(n as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                Ok(0)
            }
            SOL_IP => {
                let place = lire_longueur(&mut l)?;
                let v = lire_option_ip(s, option)?;
                // Une place de 1 à 3 octets, et une valeur qui tient dans un
                // octet : un octet (`copyval`).
                if place > 0 && place < 4 && (0..=255).contains(&v) {
                    copier_vers_utilisateur(longueur, &1i32.to_le_bytes()).map_err(|_| -EFAULT)?;
                    copier_vers_utilisateur(valeur, &[v as u8]).map_err(|_| -EFAULT)?;
                } else {
                    let n = (place as usize).min(4);
                    copier_vers_utilisateur(longueur, &(n as i32).to_le_bytes()).map_err(|_| -EFAULT)?;
                    copier_vers_utilisateur(valeur, &v.to_le_bytes()[..n]).map_err(|_| -EFAULT)?;
                }
                Ok(0)
            }
            _ => Err(-EOPNOTSUPP),
        }
    })())
}

/// SO_MEMINFO (`sk_get_meminfo`), dans l'ordre de `SK_MEMINFO_*` :
///   - RMEM_ALLOC : ce que garde la réception, en taille vraie, la file
///     d'erreurs comprise ;
///   - RCVBUF, SNDBUF : comme SO_RCVBUF et SO_SNDBUF ;
///   - WMEM_ALLOC : ce qui est envoyé et pas encore rendu (par la carte ; pour
///     AF_UNIX, par la lecture du pair) ;
///   - FWD_ALLOC : l'avance de la réserve de la socket (`sk_forward_alloc`,
///     `inet::reserve`) : ce qui reste des pages prises pour TCP et UDP ; 0
///     ailleurs (AF_UNIX, ping et les sockets brutes ne comptent pas leur
///     mémoire par pages chez Linux : pas de `memory_allocated` à leur
///     protocole) ;
///   - WMEM_QUEUED : la file d'envoi de TCP (0 ailleurs) ;
///   - OPTMEM : la mémoire des options (`sk_omem_alloc`) : les adhésions à des
///     groupes et leurs listes de sources, les avis de MSG_ZEROCOPY ;
///   - BACKLOG : la file `backlog` de TCP ;
///   - DROPS : ce qui a été jeté en arrivant pour elle (`Socket::pertes`).
fn memoire_de_la_socket(s: &Socket) -> [i64; 9] {
    let (reception, envoyes, file_envoi, backlog, avance) = match s.protocole {
        Protocole::Tcp => {
            // La réception du flux, et la file d'erreurs : un seul `sk_rmem_alloc`.
            let ([r, e, f, b], avance) = tcp::memoire(s);
            (r + s.reception.verrouiller().octets, e, f, b, avance)
        }
        Protocole::Unix => (0, unix::envoyes(s), 0, 0, 0),
        // (L'avance d'UDP : sa réserve, udp.rs ; celle de ping reste à 0.)
        _ => {
            let r = s.reception.verrouiller();
            (r.octets, s.envois.as_ref().map_or(0, |e| e.octets()), 0, 0, r.reserve.avance())
        }
    };
    let (rcvbuf, sndbuf) = match s.protocole {
        Protocole::Tcp => (tcp::rcvbuf(s), tcp::sndbuf(s)),
        _ => (s.rcvbuf.load(Ordering::Relaxed), s.sndbuf.load(Ordering::Relaxed)),
    };
    let options = s.memoire_des_options();
    let mut m = [reception, rcvbuf as usize, envoyes, sndbuf as usize, 0, file_envoi, options, backlog, s.pertes.load(Ordering::Relaxed) as usize].map(|v| v as i64);
    m[4] = avance;
    m
}

/// La valeur d'une option de SOL_SOCKET, et sa longueur (un entier, sauf
/// SO_LINGER, les délais, les cookies et SO_TXTIME), pour une place de
/// `place` octets ; une inconnue : ENOPROTOOPT.
fn lire_option_socket(s: &Socket, option: i32, place: usize) -> Result<([u8; 16], usize), i64> {
    let mut o = [0u8; 16];
    let entier = |o: &mut [u8; 16], v: i32| {
        o[..4].copy_from_slice(&v.to_le_bytes());
        4
    };
    let timeval = |o: &mut [u8; 16], d: Option<u64>| {
        let tics = d.map_or(0, |ns| ns / TIC);
        o[..8].copy_from_slice(&((tics / 1000) as i64).to_le_bytes());
        o[8..].copy_from_slice(&((tics % 1000 * 1000) as i64).to_le_bytes());
        16
    };
    let op = s.appels.verrouiller().options;
    let n = match option {
        SO_DEBUG => entier(&mut o, op.debug as i32),
        SO_DONTROUTE => entier(&mut o, op.dontroute as i32),
        SO_OOBINLINE => entier(&mut o, op.oobinline as i32),
        SO_NO_CHECK => entier(&mut o, op.no_check as i32),
        SO_ACCEPTCONN if s.protocole == Protocole::Unix => entier(&mut o, unix::ecoute(s) as i32),
        SO_ACCEPTCONN => entier(&mut o, (s.protocole == Protocole::Tcp && tcp::ecoute(s)) as i32),
        SO_BSDCOMPAT => entier(&mut o, 0),
        SO_BROADCAST => entier(&mut o, op.broadcast as i32),
        // Celui d'une connexion TCP grandit de lui-même.
        SO_SNDBUF if s.protocole == Protocole::Tcp => entier(&mut o, tcp::sndbuf(s) as i32),
        SO_SNDBUF => entier(&mut o, s.sndbuf.load(Ordering::Relaxed) as i32),
        SO_RCVBUF if s.protocole == Protocole::Tcp => entier(&mut o, tcp::rcvbuf(s) as i32),
        SO_RCVBUF => entier(&mut o, s.rcvbuf.load(Ordering::Relaxed) as i32),
        SO_REUSEADDR => entier(&mut o, op.reuseaddr as i32),
        SO_REUSEPORT => entier(&mut o, op.reuseport as i32),
        SO_KEEPALIVE => entier(&mut o, op.keepalive as i32),
        SO_TYPE => entier(&mut o, s.sorte as i32),
        SO_PROTOCOL => entier(&mut o, s.proto as i32),
        SO_DOMAIN if s.protocole == Protocole::Unix => entier(&mut o, unix::AF_UNIX as i32),
        SO_DOMAIN => entier(&mut o, AF_INET as i32),
        SO_BINDTOIFINDEX => entier(&mut o, op.interface as i32),
        // Lue et effacée (`sock_error`).
        SO_ERROR if s.protocole == Protocole::Tcp => entier(&mut o, tcp::prendre_erreur(s)),
        SO_ERROR if s.protocole == Protocole::Unix => entier(&mut o, unix::prendre_erreur(s)),
        SO_PASSCRED | SO_PASSRIGHTS | SO_PASSPIDFD if s.protocole != Protocole::Unix => return Err(-EOPNOTSUPP),
        SO_PASSCRED => entier(&mut o, unix::passcred(s) as i32),
        SO_PASSPIDFD => entier(&mut o, unix::passpidfd(s) as i32),
        SO_PASSRIGHTS => entier(&mut o, unix::passrights(s) as i32),
        // La `struct ucred` du pair : AF_UNIX seule en a un.
        SO_PEERCRED => {
            let d = if s.protocole == Protocole::Unix { unix::droits_du_pair(s) } else { None }.unwrap_or(unix::PAS_DE_PAIR);
            o[..4].copy_from_slice(&d.pid().to_le_bytes());
            o[4..8].copy_from_slice(&d.uid.to_le_bytes());
            o[8..12].copy_from_slice(&d.gid.to_le_bytes());
            12
        }
        SO_ERROR => entier(&mut o, s.prendre_erreur()),
        SO_PRIORITY => entier(&mut o, op.priority as i32),
        // Le délai en secondes, même retiré ; tronqué à 32 bits (`int
        // l_linger`) : un infini se relit LINGER_INFINI / HZ ainsi coupé.
        SO_LINGER => {
            o[..4].copy_from_slice(&(op.linger.0 as i32).to_le_bytes());
            o[4..8].copy_from_slice(&((op.linger.1 / socket::HZ) as i32).to_le_bytes());
            8
        }
        SO_BUF_LOCK => entier(&mut o, op.verrous_tampons as i32),
        // Rien n'est jamais réservé (voir setsockopt).
        SO_RESERVE_MEM => entier(&mut o, 0),
        SO_BUSY_POLL => entier(&mut o, op.busy_poll as i32),
        SO_PREFER_BUSY_POLL => entier(&mut o, op.prefer_busy_poll as i32),
        // Le numéro de la file NAPI de la carte qui a livré le dernier
        // paquet : sans NAPI, 0 (ce que Linux rend pour un numéro qui
        // n'en est pas un, `napi_id_valid`).
        SO_INCOMING_NAPI_ID => entier(&mut o, 0),
        SO_WIFI_STATUS => entier(&mut o, op.wifi_status as i32),
        SO_NOFCS => entier(&mut o, op.nofcs as i32),
        SO_PASSSEC if s.protocole != Protocole::Unix => return Err(-EOPNOTSUPP),
        SO_PASSSEC => entier(&mut o, unix::passsec(s) as i32),
        // 8 octets, au moins (sinon EINVAL), jamais coupés.
        SO_COOKIE => {
            if place < 8 {
                return Err(-EINVAL);
            }
            o[..8].copy_from_slice(&s.cookie().to_le_bytes());
            8
        }
        // 8 octets exactement.
        SO_NETNS_COOKIE => {
            if place != 8 {
                return Err(-EINVAL);
            }
            o[..8].copy_from_slice(&NETNS_COOKIE.to_le_bytes());
            8
        }
        // L'horloge et les drapeaux, posés ou non (0 et 0 au départ).
        SO_TXTIME => {
            o[..4].copy_from_slice(&(op.txtime_horloge as i32).to_le_bytes());
            o[4..8].copy_from_slice(&(op.txtime_drapeaux as u32).to_le_bytes());
            8
        }
        SO_TXREHASH if s.protocole != Protocole::Tcp => return Err(-EOPNOTSUPP),
        SO_TXREHASH => entier(&mut o, op.txrehash as i32),
        SO_RCVTIMEO | SO_RCVTIMEO_NEW => timeval(&mut o, op.rcvtimeo),
        SO_SNDTIMEO | SO_SNDTIMEO_NEW => timeval(&mut o, op.sndtimeo),
        SO_RCVLOWAT => entier(&mut o, op.rcvlowat as i32),
        SO_SNDLOWAT => entier(&mut o, 1),
        SO_PEEK_OFF if s.protocole == Protocole::Ping => return Err(-EOPNOTSUPP),
        SO_PEEK_OFF => entier(&mut o, s.peek_off.load(Ordering::Relaxed)),
        // `sk_getsockopt` : chaque forme se relit 1 seulement si c'est elle qui
        // est posée (RCVTSTAMP, et ses deux autres bits).
        SO_TIMESTAMP_OLD | SO_TIMESTAMPNS_OLD | SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_NEW => {
            let (ts, ns, new) = (s.drapeau(socket::RCVTSTAMP), s.drapeau(socket::RCVTSTAMPNS), s.drapeau(socket::TSTAMP_NEW));
            let oui = match option {
                SO_TIMESTAMP_OLD => ts && !new && !ns,
                SO_TIMESTAMPNS_OLD => ns && !new,
                SO_TIMESTAMP_NEW => ts && new,
                _ => ns && new,
            };
            entier(&mut o, oui as i32)
        }
        SO_RXQ_OVFL => entier(&mut o, s.drapeau(socket::RXQ_OVFL) as i32),
        SO_RCVMARK => entier(&mut o, s.drapeau(socket::RCVMARK) as i32),
        SO_RCVPRIORITY => entier(&mut o, s.drapeau(socket::RCVPRIORITY) as i32),
        SO_SELECT_ERR_QUEUE => entier(&mut o, s.drapeau(socket::SELECT_ERR_QUEUE) as i32),
        SO_ZEROCOPY => entier(&mut o, s.drapeau(socket::ZEROCOPIE) as i32),
        // 8 octets s'il y a leur place ; sinon un entier, au plus ~0U (`sk_getsockopt`), dont
        // une place plus petite prend les premiers octets (mesuré).
        SO_MAX_PACING_RATE => {
            let max = s.rythme_max.load(Ordering::Relaxed);
            if place >= 8 {
                o[..8].copy_from_slice(&max.to_le_bytes());
                8
            } else {
                entier(&mut o, max.min(u32::MAX as u64) as u32 as i32)
            }
        }
        // Les drapeaux, puis `bind_phc` (0 : BIND_PHC ne passe jamais) ; la forme
        // _NEW ne les dit que si la dernière forme posée était une _NEW (sinon des
        // zéros, sans erreur).
        SO_TIMESTAMPING_OLD | SO_TIMESTAMPING_NEW => {
            if option == SO_TIMESTAMPING_OLD || s.drapeau(socket::TSTAMP_NEW) {
                o[..4].copy_from_slice(&s.tsflags.load(Ordering::Relaxed).to_le_bytes());
            }
            8
        }
        SO_INCOMING_CPU => entier(&mut o, s.processeur.load(Ordering::Relaxed)),
        SO_MARK => entier(&mut o, op.mark as i32),
        SO_LOCK_FILTER => entier(&mut o, s.drapeau(socket::FILTRE_VERROUILLE) as i32),
        // Les extensions que connaissent les filtres (`bpf_tell_extensions` :
        // SKF_AD_MAX, inet::filtre).
        SO_BPF_EXTENSIONS => entier(&mut o, inet::filtre::EXTENSIONS as i32),
        _ => return Err(-ENOPROTOOPT),
    };
    Ok((o, n))
}

/// La valeur d'une option de SOL_IP ; une inconnue : ENOPROTOOPT ; IP_MTU
/// d'une socket non connectée : ENOTCONN. IP_PROTOCOL : le port local
/// (`inet_num`, 0 sans port) ; IP_HDRINCL, IP_NODEFRAG et IP_ROUTER_ALERT,
/// qu'une socket brute seule pose : 0.
fn lire_option_ip(s: &Socket, option: i32) -> Result<i32, i64> {
    if option == IP_MTU {
        let m = if s.protocole == Protocole::Tcp { tcp::mtu_du_chemin(s) } else { datagramme::mtu(s) };
        return m.map(|m| m as i32).ok_or(-ENOTCONN);
    }
    if option == IP_PROTOCOL {
        let (_, port) = if s.protocole == Protocole::Tcp { tcp::nom_lie(s) } else { datagramme::nom(s) };
        return Ok(port as i32);
    }
    let op = s.appels.verrouiller().options;
    Ok(match option {
        IP_PKTINFO => op.pktinfo as i32,
        IP_RECVTTL => op.recvttl as i32,
        IP_RECVTOS => op.recvtos as i32,
        IP_RECVOPTS => op.recvopts as i32,
        IP_RETOPTS => op.retopts as i32,
        IP_PASSSEC => op.passsec as i32,
        IP_RECVORIGDSTADDR => op.origdstaddr as i32,
        IP_CHECKSUM => op.checksum as i32,
        IP_RECVFRAGSIZE => op.recvfragsize as i32,
        IP_RECVERR => op.recverr as i32,
        IP_RECVERR_RFC4884 => op.rfc4884 as i32,
        IP_FREEBIND => op.freebind as i32,
        IP_TRANSPARENT => op.transparent as i32,
        IP_BIND_ADDRESS_NO_PORT => op.bind_no_port as i32,
        // Dans l'ordre du réseau, comme posé (`htonl`).
        IP_UNICAST_IF => op.unicast_if.to_be() as i32,
        IP_HDRINCL | IP_NODEFRAG | IP_ROUTER_ALERT => 0,
        IP_TOS => op.tos as i32,
        IP_TTL => op.ttl.unwrap_or(ipv4::TTL_DEFAUT) as i32,
        IP_MINTTL => op.minttl as i32,
        IP_MULTICAST_TTL => op.mc_ttl as i32,
        IP_MULTICAST_LOOP => op.mc_loop as i32,
        IP_MULTICAST_ALL => s.mc_all.load(Ordering::Relaxed) as i32,
        IP_MTU_DISCOVER => op.pmtudisc as i32,
        IP_LOCAL_PORT_RANGE => op.local_port_range as i32,
        _ => return Err(-ENOPROTOOPT),
    })
}

/// IP_PKTOPTIONS d'une socket TCP (`do_ip_getsockopt`) : les messages de
/// contrôle qu'aurait un segment reçu, écrits à `valeur` (`place` octets)
/// comme par `put_cmsg` (`ControleSortant` : un message coupé, ou omis
/// sans la place de son en-tête ; une faute ignorée) : IP_PKTINFO
/// (l'interface `mc_index`, et l'adresse locale `inet_rcv_saddr` pour les
/// deux adresses), IP_TTL (`mc_ttl`) et IP_TOS (`rcv_tos`, un entier ici,
/// pas l'octet d'une réception), selon IP_PKTINFO, IP_RECVTTL et
/// IP_RECVTOS. Rend la place prise.
fn pktoptions(s: &Socket, valeur: u64, place: usize) -> Result<usize, i64> {
    let op = s.appels.verrouiller().options;
    let (locale, _) = tcp::nom_lie(s);
    let mut c = ControleSortant { adresse: valeur, place: place as u64, utilise: 0 };
    let mut drapeaux = 0;
    if op.pktinfo {
        let mut info = [0u8; 12];
        info[..4].copy_from_slice(&op.mc_index.to_le_bytes());
        info[4..8].copy_from_slice(&locale);
        info[8..].copy_from_slice(&locale);
        c.ecrire(SOL_IP, IP_PKTINFO, &info, &mut drapeaux);
    }
    if op.recvttl {
        c.ecrire(SOL_IP, IP_TTL, &(op.mc_ttl as i32).to_le_bytes(), &mut drapeaux);
    }
    if op.recvtos {
        c.ecrire(SOL_IP, IP_TOS, &(op.rcv_tos as i32).to_le_bytes(), &mut drapeaux);
    }
    Ok(c.utilise as usize)
}

/// read et readv d'une socket (`sock_read_iter`) : rien à lire demandé :
/// 0, sans attendre ; sinon une réception, l'émetteur oublié. `sans_attente`
/// : RWF_NOWAIT de preadv2 (IOCB_NOWAIT), un MSG_DONTWAIT.
pub fn lire(o: &FichierTenu, morceaux: &[(u64, u64)], sans_attente: bool) -> i64 {
    if total(morceaux) == 0 {
        return 0;
    }
    match recevoir(o, morceaux, if sans_attente { MSG_DONTWAIT } else { 0 }) {
        Ok(r) => r.recu.longueur as i64,
        Err(e) => e,
    }
}

/// write et writev d'une socket (`sock_write_iter`) : un envoi sans
/// destination (celle de la connexion ; pas connectée : EDESTADDRREQ, même
/// pour 0 octet). RWF_NOWAIT et RWF_NOSIGNAL de pwritev2 (`sans_attente`,
/// `sans_signal`) : MSG_DONTWAIT et MSG_NOSIGNAL.
pub fn ecrire(o: &FichierTenu, morceaux: &[(u64, u64)], sans_attente: bool, sans_signal: bool) -> i64 {
    let drapeaux = if sans_attente { MSG_DONTWAIT } else { 0 } | if sans_signal { MSG_NOSIGNAL } else { 0 };
    envoyer(o, None, morceaux, drapeaux, Ok(Controle::default()), unix::Scm::default())
}

/// SIOCGSTAMP (`sock_gettstamp`, avant l'ioctl du protocole) : l'heure du
/// dernier datagramme lu (`Socket::horodatage`), en `timeval`, ou en
/// `timespec` (`ns`). AF_UNIX ne l'a pas (pas de `gettstamp` : ENOTTY).
/// L'appel pose SOCK_TIMESTAMP : les lectures suivantes gardent l'heure de
/// leur datagramme. Rien de lu encore : ENOENT ; une lecture sans heure
/// gardée (0, et Linux regarde les secondes seules) : celle de l'appel, qui
/// reste. TCP n'en garde jamais : toujours ENOENT (mesuré) ; ping et UDP
/// lus avec SO_TIMESTAMP non plus (l'heure part dans le message de contrôle).
fn heure_du_dernier(s: &Socket, ns: bool, argument: u64) -> i64 {
    if s.protocole == Protocole::Unix {
        return -ENOTTY;
    }
    s.poser_drapeau(socket::TIMESTAMP, true);
    s.revoir_cle();
    let mut t = s.horodatage.load(Ordering::Relaxed);
    if t == socket::HORODATAGE_AUCUN {
        return -ENOENT;
    }
    if (0..1_000_000_000).contains(&t) {
        t = crate::temps::ns_calendrier() as i64;
        s.horodatage.store(t, Ordering::Relaxed);
    }
    let reste = t % 1_000_000_000;
    let mut o = [0u8; 16];
    o[..8].copy_from_slice(&(t / 1_000_000_000).to_le_bytes());
    o[8..].copy_from_slice(&(if ns { reste } else { reste / 1000 }).to_le_bytes());
    match copier_vers_utilisateur(argument, &o) {
        Ok(()) => 0,
        Err(_) => -EFAULT,
    }
}

/// Un envoi d'octets du noyau sur une socket, une ronde de sendfile (6i :
/// un `sock_sendmsg` de `splice_to_socket`), avec MSG_MORE s'il en vient
/// d'autres (`plus_a_venir` : TCP attend alors pour remplir ses segments ;
/// AF_UNIX n'en fait rien ; UDP bouche, voir `udp::envoyer`) : rend ce qui
/// est parti, ou l'erreur.
pub fn ecrire_noyau(o: &FichierTenu, octets: &[u8], plus_a_venir: bool) -> i64 {
    const MSG_MORE: u64 = 0x8000;
    let remplir = |decalage: usize, d: &mut [u8]| {
        d.copy_from_slice(&octets[decalage..decalage + d.len()]);
        Ok(())
    };
    let drapeaux = if plus_a_venir { MSG_MORE } else { 0 };
    envoyer_avec(o, None, octets.len(), None, remplir, drapeaux, Ok(Controle::default()), unix::Scm::default())
}

/// La fin d'un sendfile vers la socket `o` (`sock_splice_eof`, que
/// `splice_direct_to_actor` appelle quand l'entrée s'épuise avant la
/// longueur demandée, après au moins un octet) : ce que MSG_MORE a retenu
/// part (`udp_splice_eof`, `tcp_splice_eof`) ; AF_UNIX n'a rien retenu.
pub fn fin_d_episse(o: &FichierTenu) {
    match o.socket().protocole {
        Protocole::Udp => udp::fin_d_episse(o.socket()),
        Protocole::Tcp => tcp::fin_d_episse(o.socket()),
        Protocole::Unix | Protocole::Ping => {}
    }
}

/// La socket `o` a-t-elle un `splice_read` à elle (sendfile vers un tube,
/// 6i) : un flux, AF_UNIX (`unix_stream_splice_read`) ou TCP
/// (`tcp_splice_read`) ? Les autres (UDP, ping, AF_UNIX en datagrammes ou
/// en paquets) passent par `copy_splice_read` : une réception ordinaire,
/// `lire_noyau`.
pub fn s_episse(o: &FichierTenu) -> bool {
    const SOCK_STREAM: u16 = 1;
    let s = o.socket();
    s.protocole == Protocole::Tcp || (s.protocole == Protocole::Unix && s.sorte == SOCK_STREAM)
}

/// sendfile d'un flux (`s_episse`) vers un tube : au plus `longueur`
/// octets, donnés à `poser` morceau par morceau (décalage, octets), qui
/// rend ce qu'il en a pris (moins : le tube est plein, le reste attend
/// dans la socket). Comme une lecture, sauf :
///   - AF_UNIX (`unix_stream_splice_read`) : non bloquant si la socket
///     l'est, ou le tube (SPLICE_F_NONBLOCK) ; les descripteurs qui
///     arrivent sont lâchés (pas de message pour les recevoir) ;
///   - TCP (`tcp_splice_read`) : non bloquant si la socket l'est (le tube
///     n'y compte pas) ; rend dès qu'il a quelque chose, SO_RCVLOWAT n'y
///     comptant pas (`tcp::MSG_EPISSER`).
pub fn episser(o: &FichierTenu, longueur: usize, tube_non_bloquant: bool,
               poser: impl FnMut(usize, &[u8]) -> Result<usize, i64>) -> Result<usize, i64> {
    const MSG_DONTWAIT: u64 = 0x40;
    if o.socket().protocole == Protocole::Tcp {
        return tcp::recevoir_programme(o.socket(), longueur, tcp::MSG_EPISSER, non_bloquant(o), poser);
    }
    let drapeaux = if tube_non_bloquant { MSG_DONTWAIT } else { 0 };
    // Les descripteurs reçus (`unix_detach_fds`, puis `scm_destroy`) sont
    // lâchés avec le reçu.
    unix::recevoir(o.socket(), longueur, drapeaux, non_bloquant(o), poser).map(|u| u.longueur)
}

/// read d'une socket dans `tampon`, du noyau (`sock_read_iter`, par le
/// `copy_splice_read` de sendfile vers un tube, 6i) : une réception sans
/// drapeau, non bloquante si la socket l'est ; un datagramme plus long
/// que le tampon y est coupé, le reste jeté.
pub fn lire_noyau(o: &FichierTenu, tampon: &mut [u8]) -> Result<usize, i64> {
    if tampon.is_empty() {
        return Ok(0);
    }
    let longueur = tampon.len();
    let s = o.socket();
    match s.protocole {
        Protocole::Unix => unix::recevoir(s, longueur, 0, non_bloquant(o), |decalage, octets| {
            tampon[decalage..decalage + octets.len()].copy_from_slice(octets);
            Ok(octets.len())
        })
        .map(|u| u.longueur),
        Protocole::Tcp => tcp::recevoir_programme(s, longueur, 0, non_bloquant(o), |decalage, octets| {
            tampon[decalage..decalage + octets.len()].copy_from_slice(octets);
            Ok(octets.len())
        }),
        Protocole::Udp | Protocole::Ping => socket::prendre(s, longueur, 0, non_bloquant(o), |octets| {
            tampon[..octets.len()].copy_from_slice(octets);
            Ok(octets.len())
        })
        .map(|r| r.longueur),
    }
}

/// ioctl d'une socket, une fois passées celles de tous les fichiers
/// (`sock_ioctl` puis `udp_ioctl`) : FIONREAD (SIOCINQ) : la longueur du
/// PREMIER datagramme en file (pas le total) ; SIOCOUTQ : ce que la socket
/// tient encore (`sk_wmem_alloc_get`) : son bouchon, et ses datagrammes que
/// la carte ou le voisin n'ont pas fini ; SIOCGSTAMP et SIOCGSTAMPNS (voir
/// `heure_du_dernier`) ; une autre (les requêtes des terminaux comprises) :
/// ENOTTY.
pub fn ioctl(o: &FichierTenu, requete: u64, argument: u64) -> i64 {
    // _OLD et _NEW (`_IOR(0x89, 6, long long[2])`) : les mêmes 16 octets sur x86_64.
    const SIOCGSTAMP_OLD: u64 = 0x8906;
    const SIOCGSTAMPNS_OLD: u64 = 0x8907;
    const SIOCGSTAMP_NEW: u64 = 0x8010_8906;
    const SIOCGSTAMPNS_NEW: u64 = 0x8010_8907;
    if matches!(requete, SIOCGSTAMP_OLD | SIOCGSTAMPNS_OLD | SIOCGSTAMP_NEW | SIOCGSTAMPNS_NEW) {
        return heure_du_dernier(o.socket(), matches!(requete, SIOCGSTAMPNS_OLD | SIOCGSTAMPNS_NEW), argument);
    }
    const SIOCINQ: u64 = 0x541b;
    const SIOCOUTQ: u64 = 0x5411;
    const SIOCOUTQNSD: u64 = 0x894b;
    const SIOCATMARK: u64 = 0x8905;
    const FIOSETOWN: u64 = 0x8901;
    const SIOCSPGRP: u64 = 0x8902;
    const FIOGETOWN: u64 = 0x8903;
    const SIOCGPGRP: u64 = 0x8904;
    // Le propriétaire de son fichier, pour toutes les sockets (`sock_ioctl`).
    if matches!(requete, FIOSETOWN | SIOCSPGRP) {
        let mut v = [0u8; 4];
        if copier_depuis_utilisateur(&mut v, argument).is_err() {
            return -EFAULT;
        }
        return crate::asynchrone::f_setown(o.fichier_ouvert(), i32::from_le_bytes(v));
    }
    if matches!(requete, FIOGETOWN | SIOCGPGRP) {
        let v = crate::asynchrone::f_getown(o.fichier_ouvert()) as i32;
        return match copier_vers_utilisateur(argument, &v.to_le_bytes()) {
            Ok(()) => 0,
            Err(_) => -EFAULT,
        };
    }
    if o.socket().protocole == Protocole::Unix {
        // `unix_ioctl` : ce qui est à lire, ce qui n'a pas encore été lu
        // par le pair.
        let v = match requete {
            SIOCINQ => match unix::a_lire(o.socket()) {
                Ok(n) => n,
                Err(e) => return e,
            },
            SIOCOUTQ => unix::en_route(o.socket()),
            SIOCATMARK => match unix::a_la_marque(o.socket()) {
                Ok(m) => m as usize,
                Err(e) => return e,
            },
            _ => return -ENOTTY,
        } as i32;
        return match copier_vers_utilisateur(argument, &v.to_le_bytes()) {
            Ok(()) => 0,
            Err(_) => -EFAULT,
        };
    }
    if o.socket().protocole == Protocole::Tcp {
        // `tcp_ioctl` : ce qui est à lire, pas encore acquitté, pas encore
        // envoyé, la lecture à la marque urgente ; une écoute : EINVAL.
        let (lisibles, non_acquittes, non_envoyes, marque) = match tcp::files(o.socket()) {
            Ok(x) => x,
            Err(e) => return e,
        };
        let v = match requete {
            SIOCINQ => lisibles,
            SIOCOUTQ => non_acquittes,
            SIOCOUTQNSD => non_envoyes,
            SIOCATMARK => marque as usize,
            _ => return -ENOTTY,
        } as i32;
        return match copier_vers_utilisateur(argument, &v.to_le_bytes()) {
            Ok(()) => 0,
            Err(_) => -EFAULT,
        };
    }
    // Une socket de ping n'en a aucune (`ping_prot` n'a pas d'ioctl).
    if o.socket().protocole == Protocole::Ping {
        return -ENOTTY;
    }
    let v: i32 = match requete {
        SIOCINQ => o.socket().premier() as i32,
        SIOCOUTQ => o.socket().envois.as_ref().map_or(0, |r| r.octets()) as i32,
        _ => return -ENOTTY,
    };
    match copier_vers_utilisateur(argument, &v.to_le_bytes()) {
        Ok(()) => 0,
        Err(_) => -EFAULT,
    }
}
