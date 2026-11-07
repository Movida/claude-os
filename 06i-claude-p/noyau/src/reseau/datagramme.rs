//! Ce qu'ont en commun les sockets de datagrammes d'IPv4 (af_inet.c et
//! datagram.c de Linux) : bind, connect, sa fin (AF_UNSPEC), le port
//! éphémère d'un envoi, getsockname et getpeername. Chaque appel dans
//! l'ordre de vérification de Linux ; la table où une socket prend son
//! port est celle de son protocole (`table`). Ce que fait chaque protocole
//! d'un envoi et d'une arrivée est dans le sien (udp.rs, ping.rs).
//! Deux compteurs d'IP (/proc/net/snmp) sont communs à leurs envois : pas de
//! route (OutNoRoutes, `router` : l'ENETUNREACH d'`udp_sendmsg`, de
//! `ping_v4_sendmsg` et d'`__ip4_datagram_connect`), et un paquet qu'on ne
//! peut pas faire (OutDiscards, `jete` : le `error:` d'`__ip_append_data`).

use super::ipv4;
use super::paquet::{Contexte, Paquet};
use inet::assemblage::{self, Assemblage};
use inet::tcp::PagesDuProgramme;
use super::snmp::MIB;
use super::socket::{self, AF_INET, AF_UNSPEC, Inet, Protocole, Socket};
use crate::attente::{self, Sommeil};
use crate::sondage::{POLLOUT, POLLWRBAND, POLLWRNORM};
use crate::{cpu, tache, temps};
use crate::partage::Arc;
use core::sync::atomic::Ordering;
use formats::reseau::ipv4 as format_ipv4;
use inet::ports;
use inet::routes::{Chemin, Portee};
use inet::snmp::Ip;

const EAGAIN: i64 = 11;
const EACCES: i64 = 13;
const EINVAL: i64 = 22;
const EAFNOSUPPORT: i64 = 97;
const EADDRNOTAVAIL: i64 = 99;

/// La table du protocole de la socket : y inscrire une socket à un port (0
/// : éphémère), récrire son lien, l'en retirer, lui dire que SO_REUSEADDR
/// ou SO_REUSEPORT a changé, poser le programme de son groupe SO_REUSEPORT.
/// Sous le `Mutex` de la socket.
pub mod table {
    use super::super::filtre::Filtre;
    use super::super::socket::{Inet, Protocole, Socket};
    use super::super::{ping, udp};
    use crate::partage::Arc;
    use inet::groupes::Refus;

    pub fn inscrire(s: &Arc<Socket>, inet: &mut Inet, port: u16) -> Result<(), i64> {
        match s.protocole {
            Protocole::Udp => udp::inscrire(s, inet, port),
            Protocole::Ping => ping::inscrire(s, inet, port),
            // TCP a sa propre table (tcp.rs) ; AF_UNIX, ses noms (unix.rs).
            Protocole::Tcp | Protocole::Unix => Ok(()),
        }
    }

    /// `connect` : la destination, et l'adresse locale qu'elle a pu donner.
    pub fn connecter(s: &Socket, inet: &Inet) {
        match s.protocole {
            Protocole::Udp => udp::connecter(s, inet),
            Protocole::Ping => ping::changer(s, inet),
            Protocole::Tcp | Protocole::Unix => {}
        }
    }

    /// La fin de la connexion, le port gardé, sans interface ;
    /// `oublier_adresse` : l'adresse locale n'était pas de `bind` (UDP la
    /// ré-hache : `udp_lib_rehash`).
    pub fn deconnecter(s: &Socket, inet: &Inet, oublier_adresse: bool) {
        match s.protocole {
            Protocole::Udp => udp::deconnecter(s, oublier_adresse),
            Protocole::Ping => {
                ping::changer(s, inet);
                ping::interface_changee(s, inet.options.interface);
            }
            Protocole::Tcp | Protocole::Unix => {}
        }
    }

    pub fn retirer(s: &Socket) {
        match s.protocole {
            Protocole::Udp => udp::liberer(s),
            Protocole::Ping => ping::liberer(s),
            Protocole::Tcp | Protocole::Unix => {}
        }
    }

    /// SO_ATTACH_REUSEPORT_CBPF (inet::groupes) : rend l'ancien programme.
    pub fn attacher_programme(s: &Socket, inet: &Inet, f: Arc<Filtre>) -> Result<Option<Arc<Filtre>>, Refus> {
        match s.protocole {
            Protocole::Udp => udp::attacher_programme(s, inet, f),
            Protocole::Ping => ping::attacher_programme(s, inet, f),
            Protocole::Tcp | Protocole::Unix => Err(Refus::Invalide),
        }
    }

    /// SO_DETACH_REUSEPORT_BPF (inet::groupes).
    pub fn detacher_programme(s: &Socket, inet: &Inet) -> Result<Arc<Filtre>, Refus> {
        match s.protocole {
            Protocole::Udp => udp::detacher_programme(s, inet),
            Protocole::Ping => ping::detacher_programme(s, inet),
            Protocole::Tcp | Protocole::Unix => Err(Refus::Invalide),
        }
    }

    pub fn reutilisation_changee(s: &Socket, inet: &Inet) {
        match s.protocole {
            Protocole::Udp => udp::reutilisation_changee(s, inet),
            Protocole::Ping => ping::reutilisation_changee(s, inet),
            Protocole::Tcp => super::super::tcp::reutilisation_changee(s, inet),
            Protocole::Unix => {}
        }
    }

    /// La liaison à une interface (SO_BINDTODEVICE) a changé : la table de la
    /// socket la saura à sa prochaine recherche. (TCP la change lui-même,
    /// avec sa copie, sous sa possession : tcp::lier_a_une_interface.)
    pub fn interface_changee(s: &Socket, inet: &Inet) {
        let k = inet.options.interface;
        match s.protocole {
            Protocole::Udp => udp::interface_changee(s, k),
            Protocole::Ping => ping::interface_changee(s, k),
            Protocole::Tcp | Protocole::Unix => {}
        }
    }
}

/// L'adresse `a` est-elle une diffusion ou une multidiffusion (le
/// RTN_BROADCAST et le RTN_MULTICAST d'`inet_addr_type` : la limitée,
/// celle d'un réseau d'une interface, une de multidiffusion) ?
pub fn diffusion(a: [u8; 4]) -> bool {
    a == format_ipv4::DIFFUSION
        || format_ipv4::multidiffusion(a)
        || ipv4::avec_table(|t| matches!(t.chercher(a, 0, Portee::Univers), Some(Chemin::Diffusion { .. }))).unwrap_or(false)
}

/// L'adresse `a` peut-elle être celle d'un `bind` (`inet_addr_valid_or_nonlocal`) :
/// 0.0.0.0, une adresse à nous, une diffusion ou une multidiffusion, ou
/// toute adresse avec IP_FREEBIND ou IP_TRANSPARENT (`nonlocale`) ? Une
/// socket de ping (`ping_check_bind_addr`) refuse les diffusions et les
/// multidiffusions, même avec IP_FREEBIND. Partagée avec TCP, qui suit
/// `__inet_bind` comme UDP.
pub fn adresse_de_bind(a: [u8; 4], nonlocale: bool, ping: bool) -> bool {
    if a == format_ipv4::AUCUNE {
        return true;
    }
    let locale = ipv4::avec_table(|t| t.est_a_nous(a)).unwrap_or(false);
    if ping {
        return !diffusion(a) && (locale || nonlocale);
    }
    locale || nonlocale || diffusion(a)
}

/// bind(adresse) : la `sockaddr_in` copiée du programme, dans l'ordre
/// d'`inet_bind` et d'`__inet_bind` : moins de 16 octets : EINVAL ; une
/// autre famille qu'AF_INET : EAFNOSUPPORT (AF_UNSPEC accepté avec
/// 0.0.0.0, une compatibilité de Linux) ; une adresse qui ne peut pas
/// l'être (`adresse_de_bind`) : EADDRNOTAVAIL ; un port de moins de 1024
/// sans être root : EACCES (pour UDP) ; déjà liée : EINVAL ; le port pris :
/// EADDRINUSE. Une socket de ping suit le même ordre
/// (`ping_check_bind_addr`, puis `ping_bind`), son port étant
/// l'identifiant de ses échos. Avec IP_BIND_ADDRESS_NO_PORT, le port 0
/// n'en prend pas (UDP seulement : `ping_bind` l'ignore) : la socket garde
/// son adresse, sans port, et peut être liée de nouveau (le refus de Linux
/// regarde `inet_num`) ; son port viendra au premier envoi ou au `connect`
/// (`lier_au_besoin`), avec cette adresse.
pub fn lier(s: &Arc<Socket>, o: &[u8]) -> Result<(), i64> {
    let Some(a) = socket::lire_adresse(o) else { return Err(-EINVAL) };
    if a.famille != AF_INET && !(a.famille == AF_UNSPEC && a.adresse == format_ipv4::AUCUNE) {
        return Err(-EAFNOSUPPORT);
    }
    let op = s.appels.verrouiller().options;
    if !adresse_de_bind(a.adresse, op.freebind || op.transparent, s.protocole == Protocole::Ping) {
        return Err(-EADDRNOTAVAIL);
    }
    // Un port privilégié pour UDP ; une socket de ping n'a que des
    // identifiants (`ping_bind` ne regarde pas).
    if s.protocole == Protocole::Udp && a.port != 0 && a.port < ports::PRIVILEGIE && !socket::appelant_privilegie() {
        return Err(-EACCES);
    }
    let mut inet = s.appels.verrouiller();
    if inet.lie {
        return Err(-EINVAL);
    }
    inet.adresse = a.adresse;
    let sans_port = a.port == 0 && s.protocole == Protocole::Udp && inet.options.bind_no_port;
    if !sans_port && let Err(e) = table::inscrire(s, &mut inet, a.port) {
        inet.adresse = format_ipv4::AUCUNE;
        return Err(e);
    }
    inet.port_choisi = a.port != 0;
    inet.adresse_choisie = a.adresse != format_ipv4::AUCUNE;
    Ok(())
}

/// Un port éphémère si la socket n'en a pas (l'`inet_autobind` : EAGAIN
/// s'il n'y en a plus). Sous le `Mutex`.
pub fn lier_au_besoin(s: &Arc<Socket>, inet: &mut Inet) -> Result<(), i64> {
    if inet.lie {
        return Ok(());
    }
    table::inscrire(s, inet, 0).map_err(|_| -EAGAIN)
}

/// L'adresse source d'un envoi : celle de `bind` si elle en est une à
/// nous (pas une diffusion ni une multidiffusion : Linux laisse alors la
/// route choisir, `inet_saddr` à 0), sinon celle de la route.
pub fn source_liee(inet: &Inet) -> Option<[u8; 4]> {
    let a = inet.adresse;
    (a != format_ipv4::AUCUNE && a != format_ipv4::DIFFUSION && !format_ipv4::multidiffusion(a)).then_some(a)
}

/// connect(adresse), dans l'ordre d'`inet_dgram_connect` puis
/// d'`__ip4_datagram_connect` : moins de 2 octets : EINVAL ; AF_UNSPEC :
/// la fin de la connexion (`deconnecter`) ; un port éphémère s'il le faut
/// (AVANT de regarder le reste de l'adresse : EAGAIN) ; moins de 16
/// octets : EINVAL ; une autre famille : EAFNOSUPPORT ; la route
/// (`router` : ENETUNREACH, EINVAL, EACCES, ENODEV). Puis l'adresse source
/// de la route devient l'adresse locale si `bind` n'en avait pas choisi ; la
/// route est gardée (`sk_dst_set`, voir `Inet::route_gardee`) ; le hachage
/// de son flux est tiré (`sk_set_txhash`, socket.rs : `Socket::hachage`), puis
/// l'identifiant IP de la socket (l'`inet_id`, `get_random_u16`).
pub fn connecter(s: &Arc<Socket>, o: &[u8]) -> Result<(), i64> {
    let Some(famille) = socket::famille(o) else { return Err(-EINVAL) };
    if famille == AF_UNSPEC {
        deconnecter(s);
        return Ok(());
    }
    let mut inet = s.appels.verrouiller();
    lier_au_besoin(s, &mut inet)?;
    let Some(a) = socket::lire_adresse(o) else { return Err(-EINVAL) };
    if a.famille != AF_INET {
        return Err(-EAFNOSUPPORT);
    }
    let Trajet { destination: adresse, source, oif, .. } = router(&inet, a.adresse, &Controle::default(), 0, false, None)?;
    if !inet.adresse_choisie {
        inet.adresse = source;
    }
    inet.source = source;
    inet.route_gardee = Some(oif);
    inet.distante = adresse;
    inet.port_distant = a.port;
    inet.connecte = true;
    s.connectee.store(true, Ordering::Relaxed);
    // Jamais 0 (`net_tx_rndhash`), qui dirait « pas de hachage ».
    s.hachage.store(crate::aleatoire::u32().max(1), Ordering::Relaxed);
    inet.identifiant = crate::aleatoire::u32() as u16;
    table::connecter(s, &inet);
    Ok(())
}

/// La fin de la connexion (connect AF_UNSPEC, `__udp_disconnect`) : plus
/// de destination, ni d'interface (SO_BINDTODEVICE oublié, mesuré : UDP et
/// ping, que Linux déconnecte de la même façon) ; l'adresse locale
/// oubliée si `bind` ne l'avait pas choisie, et le port rendu s'il était
/// éphémère (mesuré : getsockname rend ensuite 0.0.0.0:0). Même sans
/// connexion : une socket UDP liée à 0.0.0.0 quitte ainsi son groupe
/// SO_REUSEPORT (inet::ports, mesuré).
pub fn deconnecter(s: &Arc<Socket>) {
    let mut inet = s.appels.verrouiller();
    inet.connecte = false;
    s.connectee.store(false, Ordering::Relaxed);
    inet.distante = format_ipv4::AUCUNE;
    inet.port_distant = 0;
    inet.source = format_ipv4::AUCUNE;
    inet.route_gardee = None;
    inet.options.interface = 0;
    if !inet.adresse_choisie {
        inet.adresse = format_ipv4::AUCUNE;
    }
    if !inet.port_choisi && inet.lie {
        table::retirer(s);
        inet.lie = false;
        inet.port = 0;
    } else {
        table::deconnecter(s, &inet, !inet.adresse_choisie);
    }
}

/// L'adresse locale et le port (getsockname : `inet_getname`).
pub fn nom(s: &Socket) -> ([u8; 4], u16) {
    let inet = s.appels.verrouiller();
    (inet.adresse, inet.port)
}

/// L'adresse distante (getpeername, SO_PEERNAME) ; None (ENOTCONN) : pas
/// connectée, ou connectée au port 0 (`inet_getname` ne regarde que
/// `inet_dport` : mesuré, UDP comme ping, dont le « port » est celui de
/// `connect`, pas l'identifiant ICMP).
pub fn pair(s: &Socket) -> Option<([u8; 4], u16)> {
    let inet = s.appels.verrouiller();
    (inet.connecte && inet.port_distant != 0).then_some((inet.distante, inet.port_distant))
}

/// La MTU de la route gardée d'une socket connectée (IP_MTU : `sk_dst_get`) ;
/// None : pas de route gardée (ENOTCONN). Une route gardée est de portée
/// « univers » : SO_DONTROUTE n'en garde pas (`preparer`).
pub fn mtu(s: &Socket) -> Option<u32> {
    let inet = s.appels.verrouiller();
    let oif = inet.route_gardee.filter(|_| inet.connecte)?;
    ipv4::router(inet.distante, oif, Portee::Univers).ok().map(|(c, d)| ipv4::mtu_vers(&c, d))
}

/// Ce que précisent les messages de contrôle d'un envoi (`ip_cmsg_send`) :
/// IP_TTL, IP_TOS, et l'adresse source et l'interface d'IP_PKTINFO.
#[derive(Clone, Copy, Default)]
pub struct Controle {
    /// Un message de contrôle d'un autre niveau que SOL_UDP : une socket UDP
    /// connectée cherche alors une route neuve (`udp_cmsg_send`, puis
    /// `connected = 0` dans `udp_sendmsg`).
    pub ip: bool,
    pub ttl: Option<u8>,
    pub tos: Option<u8>,
    pub source: Option<[u8; 4]>,
    pub interface: Option<u32>,
    /// SCM_RIGHTS ou SCM_CREDENTIALS (qu'UDP ignore, et qu'AF_UNIX refuse
    /// jusqu'à 6l).
    pub droits: bool,
    /// IP_RETOPTS : les options de cet envoi, à la place de celles de la
    /// socket (IP_OPTIONS), même vides (l'`ipc.opt` de Linux, alors posé).
    pub options: Option<format_ipv4::OptionsSortantes>,
    /// SO_MARK et SO_PRIORITY de cet envoi (le `sockc` de son `ipcm_cookie`),
    /// à la place de ceux de la socket ; IP_TOS donne aussi la priorité.
    pub marque: Option<u32>,
    pub priorite: Option<u32>,
    /// SO_TIMESTAMPING de cet envoi : ses drapeaux d'émission, à la place de
    /// ceux de la socket (le `sockc.tsflags` de son `ipcm_cookie`) ; et
    /// SCM_TS_OPT_ID, sa clé (horodatage.rs).
    pub horodatage: Option<u32>,
    pub ts_opt_id: Option<u32>,
    /// UDP_SEGMENT de cet envoi (`udp_cmsg_send`, un `u16`), à la place de celui de la
    /// socket, 0 compris (« pas de segmentation »).
    pub gso: Option<u16>,
}

/// Ce que donne la route d'un envoi ou d'une connexion.
pub struct Trajet {
    pub chemin: Chemin,
    /// La destination de l'en-tête (0.0.0.0 remplacée), et la source.
    pub destination: [u8; 4],
    pub source: [u8; 4],
    /// L'interface demandée pour la route (0 : aucune), ce que garde `connect`.
    pub oif: u32,
}

/// L'interface que demande un envoi (l'`oif` d'`udp_sendmsg`, de
/// `ping_v4_sendmsg` et d'`__ip4_datagram_connect`) : celle d'IP_PKTINFO si
/// elle n'est pas nulle ; sinon celle de la liaison (SO_BINDTODEVICE,
/// `ipcm_init_sk`) ; sinon, vers une multidiffusion, IP_MULTICAST_IF
/// (`mc_index`), vers le reste, IP_UNICAST_IF (`uc_index`) ; 0 : aucune.
/// (Mesuré : IP_PKTINFO, puis la liaison, puis IP_UNICAST_IF.)
fn interface_demandee(inet: &Inet, destination: [u8; 4], c: &Controle) -> u32 {
    match c.interface {
        Some(k) if k != 0 => k,
        _ if inet.options.interface != 0 => inet.options.interface,
        _ if format_ipv4::multidiffusion(destination) => inet.options.mc_index,
        _ => inet.options.unicast_if,
    }
}

/// La route d'un envoi ou d'une connexion vers `destination`, par
/// l'interface demandée (`interface_demandee`, ou celle de la route gardée
/// `gardee`), dans l'ordre d'`ip_route_output_flow` : une source demandée
/// (IP_PKTINFO, sinon celle de `bind` ; vers un groupe, à défaut des deux,
/// l'adresse donnée à IP_MULTICAST_IF, `mc_addr` : `udp_sendmsg`,
/// `ping_v4_sendmsg`, `__ip4_datagram_connect`) passe par
/// `ipv4::router_depuis` : de multidiffusion ou de diffusion limitée,
/// EINVAL ; sans interface demandée, vers une multidiffusion ou la
/// diffusion limitée, l'interface de cette source, qui doit être à nous (le
/// « hack de vic/vat » de Linux : une socket liée à 127.0.0.1 diffuse par
/// lo) : ENETUNREACH sinon ; vers le reste, une source qui n'est pas à nous
/// (liée par IP_FREEBIND, ou d'IP_PKTINFO) : ENETUNREACH
/// (`ip_route_output_key_hash_rcu`, mesuré : 0.1.2.3 aussi,
/// `ipv4_is_zeronet` ne regarde plus que 0.0.0.0), sauf avec
/// IP_TRANSPARENT (FLOWI_FLAG_ANYSRC) ; l'interface demandée qui n'existe
/// pas : ENODEV ; 0.0.0.0, la source demandée, celle que propose
/// l'interface, ou 127.0.0.1 (`ipv4::router`) ; pas de route : ENETUNREACH. Avec
/// SO_DONTROUTE ou MSG_DONTROUTE, ou une route source stricte (`stricte`,
/// SSRR : sa première étape doit être une voisine, `is_strictroute`), la
/// route est de portée « lien » (`ip_sendmsg_scope`) : pas de route par une
/// passerelle (ENETUNREACH), mais par une interface demandée, une machine
/// d'ailleurs est sur son lien (mesuré) ; une
/// source de la boucle (127.0.0.0/8) qui sortirait par une carte : EINVAL
/// (`__mkroute_output` : l'autre bout la jetterait comme un martien) ; une
/// diffusion sans SO_BROADCAST : EACCES.
pub fn router(inet: &Inet, destination: [u8; 4], c: &Controle, drapeaux: u64, stricte: bool, gardee: Option<u32>)
              -> Result<Trajet, i64> {
    const MSG_DONTROUTE: u64 = 4;
    const ENETUNREACH: i64 = 101;
    let mc_addr = Some(inet.options.mc_addr).filter(|&a| a != format_ipv4::AUCUNE && format_ipv4::multidiffusion(destination));
    // IP_PKTINFO remplace l'adresse liée, même par 0.0.0.0 : la route choisit
    // alors (`ip_cmsg_send` : `ipc->addr`, mesuré).
    let demandee = c.source.or_else(|| source_liee(inet)).filter(|&a| a != format_ipv4::AUCUNE).or(mc_addr);
    let oif = gardee.unwrap_or_else(|| interface_demandee(inet, destination, c));
    let portee = if inet.options.dontroute || drapeaux & MSG_DONTROUTE != 0 || stricte { Portee::Lien } else { Portee::Univers };
    let (chemin, destination, oif) = match demandee {
        Some(a) => ipv4::router_depuis(destination, a, oif, inet.options.transparent, portee),
        None => ipv4::router(destination, oif, portee).map(|(c, d)| (c, d, oif)),
    }
    .map_err(|e| if e == -ENETUNREACH { sans_route() } else { e })?;
    let source = demandee.unwrap_or_else(|| chemin.source());
    if matches!(chemin, Chemin::Diffusion { .. }) && !inet.options.broadcast {
        return Err(-EACCES);
    }
    Ok(Trajet { chemin, destination, source, oif })
}

/// Ce que fixe un envoi quand il commence (le `flowi4` et l'`inet_cork` de
/// Linux, `ip_setup_cork`) : la route, les adresses, la MTU où le découper
/// (`cork->fragsize`), le TOS (`cork->tos` : celui de ses messages de
/// contrôle, sinon celui de la socket d'alors, `ipcm_init_sk`), le TTL de
/// ses messages de contrôle (`cork->ttl` : sinon, celui de la socket quand
/// il part), et ses options (`cork->opt`, `cork->addr`). Le bouchon
/// d'UDP le garde d'un envoi à l'autre.
#[derive(Clone, Copy)]
pub struct Depart {
    pub chemin: Chemin,
    pub source: [u8; 4],
    pub destination: [u8; 4],
    pub mtu: u32,
    ttl: Option<u8>,
    tos: u8,
    /// MSG_CONFIRM, au premier envoi : la machine voisine est là (arp.rs).
    confirmer: bool,
    /// Les options IP (celles d'IP_RETOPTS, sinon d'IP_OPTIONS au premier
    /// envoi), et la vraie destination, que reçoit une route source
    /// (`destination` est alors sa première étape).
    options: format_ipv4::OptionsSortantes,
    destination_finale: [u8; 4],
    /// La marque et la priorité de ses paquets (`ipcm_init_sk`, puis ses
    /// messages de contrôle) : celles du premier envoi d'un bouchon
    /// (`ip_setup_cork`), qui garde son `Depart`.
    marque: u32,
    priorite: u32,
    /// Les drapeaux d'émission de SO_TIMESTAMPING (ceux de la socket, ou de
    /// son message de contrôle) et la clé de SCM_TS_OPT_ID : ceux du premier
    /// envoi d'un bouchon aussi (`ip_setup_cork`, `sock_tx_timestamp`).
    horodatage: u32,
    ts_opt_id: Option<u32>,
    /// UDP_SEGMENT (`cork->gso_size`) : celui du premier envoi d'un bouchon, qui le garde
    /// d'un envoi à l'autre (mesuré : un changement de l'option entre deux envois bouchés ne
    /// compte pas). 0 : aucun ; toujours 0 pour ping.
    pub gso: u16,
}

impl Depart {
    /// La taille de l'en-tête IPv4 des paquets de cet envoi, options comprises
    /// (le `fragheaderlen` d'`__ip_append_data`).
    pub fn entete(&self) -> usize {
        format_ipv4::ENTETE + self.options.longueur as usize
    }

    /// Le paquet de `charge` octets (après l'en-tête IPv4) part-il avec DF
    /// (`__ip_make_skb`) ? Avec IP_PMTUDISC_DO et PROBE, et WANT s'il n'a
    /// pas à être découpé.
    pub fn ne_pas_fragmenter(&self, pmtudisc: u8, charge: usize) -> bool {
        matches!(pmtudisc, 2 | 3)
            || (charge + self.entete() <= ipv4::mtu_vers(&self.chemin, self.destination) as usize
                && ipv4::ne_pas_fragmenter(pmtudisc, self.destination))
    }

    /// L'en-tête IPv4 d'un paquet de `charge` octets, au moment où il part
    /// (`__ip_make_skb`, sous le `Mutex`) : DF (`ne_pas_fragmenter`, avec
    /// IP_MTU_DISCOVER d'alors) ; l'identifiant comme
    /// `ip_select_ident_segs` : celui de la socket si elle est connectée
    /// (même pour un autre destinataire), qui avance d'un paquet fait (pas
    /// d'un envoi refusé avant lui, mais de celui qu'UDP_SEGMENT refuse
    /// après, `udp_send_skb`) ; 0 avec DO et PROBE (un paquet que rien
    /// ne fragmentera, pas même nous : `ignore_df` faux) ; sinon
    /// `ipv4::identifiant`. Un seul identifiant même pour un `sk_buff` GSO
    /// (`__ip_make_skb` passe par `ip_select_ident`, d'un seul ; avancer du
    /// nombre de segments est pour TCP, `__ip_queue_xmit`) : ses segments
    /// prennent les suivants (`inet_gso_segment`), que reprendront les
    /// datagrammes d'après (mesuré sous 6.18.33). Le TTL : celui des messages
    /// de contrôle du premier envoi, sinon celui de la socket quand il part
    /// (le TOS, lui, est celui du premier envoi : `Depart`) ; vers un groupe, son
    /// TTL est IP_MULTICAST_TTL (`mc_ttl` ; IP_TTL ne compte pas :
    /// `__ip_make_skb`), et IP_MULTICAST_LOOP dit si une copie revient à la
    /// machine (`sk_mc_loop`).
    pub fn envoi(&self, inet: &mut Inet, charge: usize, protocole: u8) -> ipv4::Envoi {
        let pmtudisc = inet.options.pmtudisc;
        let identifiant = if inet.connecte {
            inet.identifiant = inet.identifiant.wrapping_add(1);
            inet.identifiant
        } else if matches!(pmtudisc, 2 | 3) {
            0
        } else {
            ipv4::identifiant(self.destination, self.source, protocole)
        };
        ipv4::Envoi {
            source: self.source, destination: self.destination, protocole,
            ttl: self.ttl.or(if matches!(self.chemin, Chemin::Multidiffusion { .. }) { Some(inet.options.mc_ttl) } else { inet.options.ttl })
                .unwrap_or(ipv4::TTL_DEFAUT),
            tos: self.tos,
            identifiant, ne_pas_fragmenter: self.ne_pas_fragmenter(pmtudisc, charge), mtu: self.mtu, confirmer: self.confirmer,
            options: self.options, destination_finale: self.destination_finale, boucle_mc: inet.options.mc_loop, suite_gso: false,
        }
    }

    /// Ce qu'on a le droit d'envoyer, l'en-tête IPv4 compris : 65 535
    /// octets si la fragmentation est permise (IP_PMTUDISC_DONT, WANT,
    /// OMIT : `ip_sk_ignore_df`), sinon la MTU (celle du chemin pour DO ;
    /// celle de la carte pour PROBE et INTERFACE, qui ne veulent pas de la
    /// découverte) : le `maxnonfragsize` d'`__ip_append_data`. Avec UDP_SEGMENT,
    /// la MTU d'`__ip_append_data` est celle d'IPv4 (`IP_MAX_MTU`) : 65 535 octets,
    /// quel que soit IP_MTU_DISCOVER ; la MTU du chemin ne compte qu'à l'envoi, par
    /// segment (udp.rs, `verifier_les_segments`).
    pub fn permis(&self, pmtudisc: u8) -> usize {
        if self.gso != 0 || pmtudisc < 2 || pmtudisc == 5 { 0xFFFF } else { self.mtu as usize }
    }
}

/// Trop gros pour `d` (`permis`) : EMSGSIZE, et avec IP_RECVERR une erreur
/// « locale » en file (`ip_local_error` : la destination, le port de la
/// connexion, la MTU moins la place des options). Avec UDP_SEGMENT, la MTU
/// que dit l'erreur est IP_MAX_MTU, 65 535 (`__ip_append_data` :
/// `mtu = cork->gso_size ? IP_MAX_MTU : cork->fragsize`), pas celle du
/// chemin (mesuré sous 6.18.33 par la route par défaut : 65 535 avec
/// UDP_SEGMENT, 1500 sans).
pub fn trop_gros(s: &Socket, inet: &Inet, d: &Depart) -> i64 {
    const EMSGSIZE: i64 = 90;
    let info = if d.gso != 0 { 0xFFFF } else { d.mtu } - d.options.longueur as u32;
    if inet.options.recverr
        && let Some(e) = socket::ErreurEnFile::locale(EMSGSIZE as i32, info, d.destination, inet.port_distant)
    {
        s.mettre_en_file(e);
    }
    -EMSGSIZE
}

/// MSG_PROBE : chercher la route, sans rien envoyer (tracepath s'en sert
/// pour sonder la MTU d'un chemin).
pub const MSG_PROBE: u64 = 0x10;

/// Le début d'un envoi, une fois sa destination connue (`ip_make_skb`,
/// `__ip_append_data`, `sock_alloc_send_pskb`), commun à UDP et ping, sous
/// le `Mutex` : les options (celles d'IP_RETOPTS, sinon de la socket) ;
/// avec une route source, une vraie destination (EINVAL pour 0.0.0.0, que
/// `ipv4::router` remplacerait), et la route va à sa première étape ; la
/// route et ses refus (`router`) ; `charge` octets (l'en-tête du protocole
/// compris) plus l'en-tête IPv4, options comprises, au-delà de ce qu'on a
/// le droit d'envoyer (`Depart::permis`) : `trop_gros`. L'erreur en attente
/// et l'écriture arrêtée viennent ensuite, de l'attente de la place
/// (`faire_paquet`, `attendre_place`), après l'avis de MSG_ZEROCOPY, comme
/// chez Linux (`sock_alloc_send_skb`, dans `__ip_append_data`). Avec
/// MSG_PROBE, rien après la route : Linux ne fait aucun paquet
/// (`ip_make_skb` rend NULL, `ip_append_data` 0, avant `__ip_append_data`),
/// donc ni la taille, ni l'erreur en attente, ni l'arrêt ne comptent ;
/// l'envoi rend sa longueur sans rien envoyer ; et avec MSG_CONFIRM, la
/// machine voisine est dite là (`dst_confirm_neigh`), ce que dit un envoi
/// en partant. Rend
/// ce que l'envoi fixe (`Depart`) : l'en-tête IPv4 se décide quand le
/// paquet part (`Depart::envoi`).
///
/// Vers un groupe, la route dit, une fois la source connue, si l'interface
/// a le groupe et laisse entrer cette source pour `protocole` (RTCF_LOCAL,
/// `__mkroute_output` : `ip_check_mc_rcu`, multidiffusion.rs).
///
/// `connectee` : un envoi d'UDP sans adresse, sur la connexion. Il reprend
/// la route qu'a gardée `connect` (`udp_sendmsg` : `sk_dst_check`), sauf
/// avec un message de contrôle (autre que de SOL_UDP), une route source, la
/// portée du lien (SO_DONTROUTE, MSG_DONTROUTE), ou vers une
/// multidiffusion : IP_UNICAST_IF posé après le connect ne compte que pour
/// un envoi avec une adresse (mesuré). Une socket de ping cherche toujours
/// une route neuve (`ping_v4_sendmsg`).
#[allow(clippy::too_many_arguments)]
pub fn preparer(s: &Socket, inet: &mut Inet, destination: [u8; 4], charge: usize, drapeaux: u64, c: &Controle, connectee: bool,
                protocole: u8) -> Result<Depart, i64> {
    const MSG_CONFIRM: u64 = 0x800;
    const MSG_DONTROUTE: u64 = 4;
    let options = c.options.unwrap_or(inet.options.ip_options);
    let p = options.places;
    if p.route_source != 0 && destination == format_ipv4::AUCUNE {
        return Err(-EINVAL);
    }
    let vers = if p.route_source != 0 { options.premier_saut } else { destination };
    let garde = connectee && !c.ip && p.route_source == 0 && !inet.options.dontroute && drapeaux & MSG_DONTROUTE == 0
        && !format_ipv4::multidiffusion(destination);
    let gardee = if garde { inet.route_gardee } else { None };
    let Trajet { mut chemin, destination: premiere, source, oif } = router(inet, vers, c, drapeaux, p.stricte, gardee)?;
    if let Chemin::Multidiffusion { interface, ref mut locale, .. } = chemin {
        *locale = super::multidiffusion::verifier(interface, premiere, source, protocole);
    }
    // Une connexion sans route gardée (oubliée par SO_BINDTODEVICE,
    // `sk_dst_reset`) garde celle-ci (`sk_dst_set` d'`udp_sendmsg`, quand
    // `connected` : mesuré, IP_MTU la voit de nouveau après un `send`, pas
    // après un `sendto` qui nomme la destination). Pas ping : `ping_v4_sendmsg`
    // ne garde aucune route (`connectee` faux).
    if garde && inet.route_gardee.is_none() {
        inet.route_gardee = Some(oif);
    }
    let pmtudisc = inet.options.pmtudisc;
    let d = Depart {
        chemin, source, destination: premiere, mtu: ipv4::mtu_d_envoi(pmtudisc, &chemin, premiere),
        ttl: c.ttl, tos: c.tos.unwrap_or(inet.options.tos), confirmer: drapeaux & MSG_CONFIRM != 0, options,
        destination_finale: if p.route_source != 0 { destination } else { premiere },
        marque: c.marque.unwrap_or(inet.options.mark), priorite: c.priorite.unwrap_or(inet.options.priority),
        horodatage: c.horodatage.unwrap_or(s.tsflags.load(Ordering::Relaxed)) & socket::SOF_TX_RECORD_MASK, ts_opt_id: c.ts_opt_id,
        gso: c.gso.unwrap_or(inet.options.gso_size),
    };
    if drapeaux & MSG_PROBE != 0 {
        if d.confirmer
            && let Chemin::Unicast { interface, prochain, .. } = d.chemin
        {
            super::arp::confirmer(interface, prochain);
        }
        return Ok(d);
    }
    if charge + d.entete() > d.permis(pmtudisc) {
        return Err(trop_gros(s, inet, &d));
    }
    Ok(d)
}

/// Le MSG_ZEROCOPY d'un envoi : de quoi l'avis (`avis`), et où sont les octets chez le
/// programme (`pages`) pour ce que Linux fait de ses pages vers une carte qui sait les
/// lire (`epingle_les_pages`).
#[derive(Clone, Copy)]
pub struct Zerocopie<'a> {
    /// Ce que compte l'avis (la `length` d'`__ip_append_data` : l'en-tête du transport
    /// compris, même pour 0 octet) ; 0 : l'envoi n'a pas le drapeau.
    pub avis: usize,
    /// Où est chaque octet de l'envoi chez le programme ; None : ses octets ne viennent
    /// pas d'un programme (un `sendfile`), ou rien ne les épingle (ping).
    pub pages: Option<PagesDuProgramme<'a>>,
}

impl Zerocopie<'_> {
    /// Un envoi sans MSG_ZEROCOPY.
    pub const AUCUN: Zerocopie<'static> = Zerocopie { avis: 0, pages: None };
}

/// L'en-tête d'UDP et d'ICMP : 8 octets (`transhdrlen`).
const TRANSPORT: usize = 8;

/// Le premier envoi d'un datagramme épingle-t-il les pages du programme (`zc` d'`__ip_append_data`,
/// MSG_ZEROCOPY et SO_ZEROCOPY posés) ? Seulement quand lo sait la somme et les fragments de
/// pages (`sg`) ; que `csummode` est CHECKSUM_PARTIAL, donc que le datagramme n'est pas bouché
/// (MSG_MORE, UDP_CORK : un seul envoi, sauf avec UDP_SEGMENT) et tient dans un seul `sk_buff`
/// (`length + fragheaderlen <= mtu`, avec UDP_SEGMENT la MTU d'IPv4). Sinon Linux copie, et
/// l'avis le dit (zerocopie.rs).
fn epingle_les_pages(d: &Depart, bouche: bool, charge: usize, sg: bool) -> bool {
    let mtu = if d.gso != 0 { assemblage::MTU_MAX } else { d.mtu as usize };
    sg && (!bouche || d.gso != 0) && charge + d.entete() <= mtu
}

/// Le paquet d'un envoi de `charge` octets vers `d` (sans l'en-tête IPv4 ;
/// `remplir` y copie ceux du programme), commun à UDP et ping : la place
/// dans SO_SNDBUF (`attendre_place`), ses `sk_buff` (`Assemblage`, la taille
/// vraie qu'il aura chez Linux, et la limite du double de SO_SNDBUF pour
/// chacun après le premier : ENOBUFS), le paquet (ENOBUFS) attaché à la
/// socket, la copie (EFAULT), puis ce qu'il demande d'horodater, et sa clé.
/// Chaque refus jette le paquet (OutDiscards). Rend aussi l'assemblage, que
/// les envois suivants d'un datagramme bouché prolongent (udp.rs).
///
/// MSG_ZEROCOPY (`zerocopie`) : nous copions toujours (zerocopie.rs), mais le `sk_buff`
/// d'un envoi dont Linux épingle les pages (`epingle_les_pages`) a leur taille vraie, qui
/// compte des pages entières morceau par morceau d'iovec (`inet::assemblage::epingler`), et
/// le refus d'un envoi qui ne tiendrait pas dans 17 fragments (EMSGSIZE, après une copie
/// juste : la faute d'un morceau d'avant (EFAULT) passe devant).
pub fn faire_paquet(s: &Arc<Socket>, d: &Depart, bouche: bool, charge: usize, non_bloquant: bool, delai: Option<u64>,
                    zerocopie: Zerocopie, remplir: impl FnOnce(&mut [u8]) -> Result<(), i64>) -> Result<(Paquet, Assemblage), i64> {
    // L'avis de MSG_ZEROCOPY d'abord (`__ip_append_data`) : son ENOBUFS n'est
    // pas un paquet jeté ; une erreur ensuite le rend, et son numéro.
    let avis = super::zerocopie::preparer(s, zerocopie.avis)?;
    let pages = zerocopie.pages.filter(|_| avis.is_some());
    let r = faire_le_paquet(s, d, bouche, charge, non_bloquant, delai, pages, remplir);
    match (r, avis) {
        (Ok((mut p, a)), Some(avis)) => {
            p.poser_avis(avis);
            Ok((p, a))
        }
        (Err(e), Some(a)) => {
            super::zerocopie::annuler(s, a);
            Err(e)
        }
        (r, None) => r,
    }
}

/// Le paquet de `faire_paquet`, sans son avis. `pages` : où sont les octets du programme,
/// pour un envoi MSG_ZEROCOPY dont l'avis est fait.
#[allow(clippy::too_many_arguments)]
fn faire_le_paquet(s: &Arc<Socket>, d: &Depart, bouche: bool, charge: usize, non_bloquant: bool, delai: Option<u64>,
                   pages: Option<PagesDuProgramme>, remplir: impl FnOnce(&mut [u8]) -> Result<(), i64>) -> Result<(Paquet, Assemblage), i64> {
    const ENOBUFS: i64 = 105;
    const EMSGSIZE: i64 = 90;
    attendre_place(s, non_bloquant, delai)?;
    // Les `sk_buff` de Linux pour ce datagramme : le premier passe (`sock_alloc_send_skb`
    // a attendu la place), chacun des suivants seulement si la socket, avec ce que
    // l'envoi a déjà pris, reste sous le double de SO_SNDBUF. (L'en-tête du transport :
    // UDP et ICMP en ont un de 8 octets.)
    // Avec UDP_SEGMENT, le datagramme est « paginé » (`paged`) : sa tête ne garde que les
    // en-têtes, tout le reste est en fragments de pages, quelle que soit sa taille.
    // La carte du chemin sait-elle les fragments de pages ? lo, oui ; notre virtio-net, non (mesuré :
    // `ethtool` de la virtio-net de Linux sur le réseau utilisateur de QEMU n'annonce ni somme, ni SG,
    // ni GSO : QEMU les retire quand son réseau n'a pas d'en-tête virtio-net). Bouché (MSG_MORE ou
    // UDP_CORK : `bouche`), chaque `sk_buff` prend alors une tête de la MTU (inet::assemblage).
    let sg = ipv4::par_lo(&d.chemin);
    let epingle = pages.filter(|_| epingle_les_pages(d, bouche, charge, sg)).map(|p| assemblage::epingler(charge - TRANSPORT, p));
    let a = match epingle {
        // MSG_ZEROCOPY par lo : un seul `sk_buff` paginé dont les pages sont celles du programme.
        Some(e) => Assemblage::zerocopie(d.entete(), TRANSPORT, e),
        None => {
            let mut a = if d.gso != 0 { Assemblage::paginee(d.entete(), sg) } else { Assemblage::new(d.mtu as usize, d.entete(), sg) };
            let permis = |x: usize| s.envois.as_ref().is_none_or(|r| r.morceau_permis(x));
            a.ajouter(charge, TRANSPORT, bouche, permis).map_err(|()| jete(-ENOBUFS))?;
            a
        }
    };
    let Some(mut p) = Paquet::vide(charge) else { return Err(jete(-ENOBUFS)) };
    p.poser_contexte(Contexte { marque: d.marque, priorite: d.priorite, hachage: s.hachage.load(Ordering::Relaxed), ..Contexte::default() });
    p.poser_assemblage(&a);
    attacher(s, &mut p);
    let Some(segment) = p.ajouter_fin(charge) else { return Err(jete(-ENOBUFS)) };
    match epingle {
        // Les morceaux que Linux a pu épingler d'abord : une faute (EFAULT) y passe devant
        // le refus du morceau de trop (EMSGSIZE, qui vide l'envoi de la même façon : `error:`).
        Some(e) => {
            remplir(&mut segment[..TRANSPORT + e.octets]).map_err(jete)?;
            if e.octets < charge - TRANSPORT {
                return Err(jete(-EMSGSIZE));
            }
        }
        None => remplir(segment).map_err(jete)?,
    }
    super::horodatage::demander_datagramme(s, &mut p, d.horodatage, d.ts_opt_id);
    Ok((p, a))
}

/// Attend qu'un envoi de la socket `s` ait de la place dans SO_SNDBUF
/// (paquet.rs, `Retenue`), dans l'ordre de `sock_alloc_send_pskb`, revu à
/// chaque réveil : une erreur en attente (lue et effacée) ; l'écriture
/// arrêtée : EPIPE ; moins que SO_SNDBUF en route : la place ; MSG_DONTWAIT
/// (ou O_NONBLOCK, `non_bloquant`) : EAGAIN ; sinon attendre, au plus
/// `delai` (SO_SNDTIMEO, en nanosecondes : puis EAGAIN) ; un signal :
/// ERESTARTSYS sans délai, EINTR avec (`sock_intr_errno`).
///
/// Sans le `Mutex` de la socket (Linux ne prend pas son verrou pour un
/// envoi sans bouchon) : un autre fil peut s'en servir pendant l'attente.
/// L'attente n'est pas exclusive (`sock_wait_for_wmem`) : la place rendue
/// réveille tous ceux qui l'attendent, et chacun revoit s'il en reste.
/// Chaque tour se fait interruptions coupées, de ce qu'on voit jusqu'au
/// sommeil, comme `Socket::attendre_lecture`.
/// UNIPROCESSEUR : la place ne peut pas être rendue entre les deux sans
/// réveiller ; avec plusieurs, l'état du sommeil posé avant de revoir la
/// place (le `prepare_to_wait` de Linux), que le réveil défait.
/// Chaque erreur jette le paquet (OutDiscards).
pub fn attendre_place(s: &Socket, non_bloquant: bool, delai: Option<u64>) -> Result<(), i64> {
    attendre_la_place(s, non_bloquant, delai).map_err(jete)
}

fn attendre_la_place(s: &Socket, non_bloquant: bool, delai: Option<u64>) -> Result<(), i64> {
    const EINTR: i64 = 4;
    const EPIPE: i64 = 32;
    let Some(r) = &s.envois else { return Ok(()) };
    let echeance = delai.map(|d| temps::ns_monotone().saturating_add(d));
    let interruptions = cpu::couper_interruptions();
    let t = tache::courante();
    let r = loop {
        let erreur = s.prendre_erreur();
        if erreur != 0 {
            break Err(-(erreur as i64));
        }
        if s.reception.verrouiller().arret & socket::ARRET_ECRITURE != 0 {
            break Err(-EPIPE);
        }
        if r.place() {
            break Ok(());
        }
        // SOCKWQ_ASYNC_NOSPACE et SOCK_NOSPACE : la place rendue le dira par
        // SIGIO (asynchrone.rs) et rappellera la socket (paquet.rs), revue
        // derrière chaque drapeau ; et SOCK_NOSPACE tel que le lit
        // `udp_sendmsg`, qui ne s'efface pas (`place_manquee`).
        s.asynchrone.marquer_sans_place(|| !r.place());
        r.marquer_sans_place(|| !r.place());
        s.place_manquee.store(true, Ordering::Relaxed);
        if non_bloquant {
            break Err(-EAGAIN);
        }
        if tache::signal_en_attente() {
            break Err(if delai.is_some() { -EINTR } else { -crate::reprise::ERESTARTSYS });
        }
        if echeance.is_some_and(|e| e <= temps::ns_monotone()) {
            break Err(-EAGAIN);
        }
        // Qui attend dans l'appel n'a pas de SIGIO à la place rendue :
        // SOCKWQ_ASYNC_NOSPACE effacé avant d'attendre (`sock_wait_for_wmem`).
        s.asynchrone.oublier_sans_place();
        s.attente.inscrire();
        attente::dormir(echeance, Sommeil::Interruptible);
        s.attente.retirer(t);
    };
    if interruptions {
        cpu::activer_interruptions();
    }
    r
}

/// Le paquet `p` d'une socket de datagrammes compte dans son SO_SNDBUF
/// jusqu'à ce que la carte l'ait fini (`skb_set_owner_w`).
pub fn attacher(s: &Socket, p: &mut Paquet) {
    if let Some(r) = &s.envois {
        p.attacher(r, 0);
    }
}

/// La place rendue d'une socket de datagrammes, dans la tâche du réseau
/// (rappelée par `Proprietaire::rendre`, paquet.rs, qui a réveillé qui
/// attendait ; la socket de numéro `n`, si elle est encore liée) : SIGIO pour
/// qui a vu la place manquer (`signaler_la_place`). Vrai si c'était une
/// socket de datagrammes.
pub fn place_rendue(n: u64) -> bool {
    let Some(s) = super::udp::par_numero(n).or_else(|| super::ping::par_numero(n)) else { return false };
    signaler_la_place(&s);
    true
}

/// `sk_write_space` quand SO_SNDBUF grandit (setsockopt) : qui attend la
/// place est réveillé, puis SIGIO, s'il y a de quoi progresser.
pub fn reveiller_les_ecrivains(s: &Socket) {
    if s.envois.as_ref().is_some_and(|r| r.ecriture_possible()) {
        s.attente.reveiller(POLLOUT | POLLWRNORM | POLLWRBAND, 0);
        signaler_la_place(s);
    }
}

/// SIGIO pour qui a vu la place de `s` manquer (le `sk_wake_async` de
/// `sock_def_write_space`), si moins de la moitié de SO_SNDBUF est en route.
/// Sinon (d'autres envois l'ont reprise depuis le rappel) le drapeau de la
/// `Retenue` reste, comme SOCKWQ_ASYNC_NOSPACE chez Linux : la prochaine
/// place rendue rappellera la socket.
fn signaler_la_place(s: &Socket) {
    if let Some(r) = s.envois.as_ref().filter(|r| r.ecriture_possible()) {
        r.rappelee();
        s.asynchrone.place();
    }
}

/// Pas de route : ENETUNREACH, compté (OutNoRoutes).
pub(super) fn sans_route() -> i64 {
    const ENETUNREACH: i64 = 101;
    MIB.ip(Ip::OutNoRoutes);
    -ENETUNREACH
}

/// Le paquet d'un envoi ne peut pas être fait (la place, la mémoire, la copie : le
/// `error:` d'`__ip_append_data`) : l'erreur `e`, et un paquet jeté (OutDiscards).
pub fn jete(e: i64) -> i64 {
    MIB.ip(Ip::OutDiscards);
    e
}
