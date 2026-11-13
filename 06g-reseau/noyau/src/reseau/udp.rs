//! UDP (RFC 768 ; net/ipv4/udp.c) : des datagrammes, sans connexion ni
//! garantie, chacun avec ses ports.
//!
//! Les règles des ports (qui peut prendre lequel, à qui va un datagramme)
//! sont dans inet::ports, testées sur l'hôte ; la table vit ici, sous un
//! `Verrou`, faite au démarrage. Chaque appel suit l'ordre de vérification
//! de Linux (mesuré, ou lu dans udp.c) ; ce qui est commun aux sockets de
//! datagrammes (bind, connect, le port éphémère) est dans datagramme.rs, et
//! à toutes les sockets (recevoir, attendre, l'erreur en attente, l'arrêt)
//! dans socket.rs.
//!
//! Ce qui manque, écrit : la fragmentation (un datagramme plus grand que la
//! MTU du chemin rend EMSGSIZE, comme Linux avec IP_PMTUDISC_DO ; avec
//! IP_PMTUDISC_WANT, le réglage par défaut, Linux le fragmenterait) ;
//! MSG_MORE et UDP_CORK ; la multidiffusion.
//!
//! LES COMPTEURS d'UDP (/proc/net/snmp, snmp.rs), aux places de Linux : à
//! l'arrivée, un datagramme faux (InErrors, et InCsumErrors pour sa somme),
//! sans socket (NoPorts), une diffusion que personne n'écoute
//! (IgnoredMulti), une file pleine (RcvbufErrors) ou sans mémoire
//! (MemErrors), ces deux-là avec InErrors ; à la lecture, un datagramme lu
//! (InDatagrams, socket.rs) ; à l'envoi, un datagramme parti (OutDatagrams)
//! ou qui manque de place (SndbufErrors).

use super::datagramme::{self, Controle};
use super::ipv4;
use super::paquet::Paquet;
use super::icmp::ErreurRecue;
use super::snmp::MIB;
use super::socket::{self, Admission, AF_INET, AF_UNSPEC, Datagramme, ErreurEnFile, Inet, Rejet, Socket};
use crate::aleatoire;
use crate::attente::GardeMutex;
use crate::verrou::Verrou;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use formats::reseau::{Erreur, ipv4 as format_ipv4, udp};
use inet::ports::{Lien, Refus, Table};
use inet::snmp::Udp as Compteur;

const EINVAL: i64 = 22;
const EDESTADDRREQ: i64 = 89;
const EMSGSIZE: i64 = 90;
const EOPNOTSUPP: i64 = 95;
const EADDRINUSE: i64 = 98;
const EAFNOSUPPORT: i64 = 97;
const ENOBUFS: i64 = 105;

/// La table des ports ; faite au démarrage.
static PORTS: Verrou<Option<Table<Arc<Socket>>>> = Verrou::new(None);

pub fn initialiser() {
    *PORTS.verrouiller() = Table::new();
}

fn hasard() -> u32 {
    let mut h = [0u8; 4];
    aleatoire::remplir(&mut h);
    u32::from_le_bytes(h)
}

/// Retire la socket `s` de la table des ports (son dernier close).
pub fn liberer(s: &Socket) {
    if let Some(t) = PORTS.verrouiller().as_mut() {
        t.retirer(s.numero);
    }
}

/// Le lien de `inet` pour la table des ports.
fn lien(s: &Socket, inet: &Inet, port: u16) -> Lien {
    Lien {
        adresse: inet.adresse, port, distante: inet.distante, port_distant: inet.port_distant,
        reuseaddr: inet.options.reuseaddr, reuseport: inet.options.reuseport, uid: s.uid,
    }
}

/// Inscrit `s` dans la table, au port `port` (0 : éphémère). Sous le `Mutex`.
pub fn inscrire(s: &Arc<Socket>, inet: &mut Inet, port: u16) -> Result<(), i64> {
    let mut g = PORTS.verrouiller();
    let Some(t) = g.as_mut() else { return Err(-ENOBUFS) };
    let l = lien(s, inet, port);
    match t.lier(s.numero, l, s.clone(), hasard()) {
        Ok(p) => {
            inet.port = p;
            inet.lie = true;
            Ok(())
        }
        Err(Refus::Pris) => Err(-EADDRINUSE),
        Err(Refus::Plein) => Err(-ENOBUFS),
    }
}

/// Récrit le lien de `s` dans la table (connect, ou sa fin).
pub fn changer(s: &Socket, inet: &Inet) {
    if let Some(t) = PORTS.verrouiller().as_mut() {
        t.changer(s.numero, inet.distante, inet.port_distant, inet.adresse);
    }
}

/// SO_REUSEADDR ou SO_REUSEPORT a changé : la table le saura au prochain
/// conflit. Sous le `Mutex`.
pub fn reutilisation_changee(s: &Socket, inet: &Inet) {
    if let Some(t) = PORTS.verrouiller().as_mut() {
        t.reutiliser(s.numero, inet.options.reuseaddr, inet.options.reuseport);
    }
}

/// Envoie `longueur` octets, que `remplir` copie du programme dans le
/// paquet, à la destination `nom` (la `sockaddr` de sendto ou de sendmsg ;
/// None : celle de la connexion), dans l'ordre d'`inet_sendmsg` et
/// d'`udp_sendmsg` :
///   - un port éphémère s'il le faut, avant tout (EAGAIN) ;
///   - plus de 65 535 octets : EMSGSIZE ; MSG_OOB : EOPNOTSUPP ; MSG_MORE
///     (le « bouchon » d'UDP, qui réunit plusieurs envois en un
///     datagramme) : EOPNOTSUPP, un écart : plutôt que d'envoyer en deux
///     datagrammes ce qui n'en fait qu'un ;
///   - la destination : moins de 16 octets, ou le port 0 : EINVAL ; une
///     autre famille qu'AF_INET ou AF_UNSPEC : EAFNOSUPPORT ; aucune, et
///     pas connectée : EDESTADDRREQ ;
///   - les messages de contrôle (`controle`, lus par l'appel : leur erreur
///     sort ici, EINVAL) ;
///   - ce que fait toute socket de datagrammes (`datagramme::preparer`) :
///     la route, l'adresse source, la MTU, l'erreur en attente, l'arrêt ;
///   - la place dans SO_SNDBUF (`datagramme::attendre_place` : EAGAIN, ou
///     l'attente) ;
///   - le paquet (ENOBUFS), compté dans SO_SNDBUF, la copie (EFAULT), et
///     il part.
///
/// Rend la longueur envoyée. Une erreur après les messages de contrôle (le
/// `out:` d'`udp_sendmsg`) compte un SndbufErrors si c'est ENOBUFS, ou si la
/// socket a déjà manqué de place (`place_manquee`, SOCK_NOSPACE) : Linux n'a
/// pas d'autre compteur pour dire « la place a manqué » (son commentaire),
/// même au prix d'en compter trop.
pub fn envoyer(s: &Arc<Socket>, nom: Option<&[u8]>, longueur: usize, drapeaux: u64, controle: Result<Controle, i64>,
               remplir: impl FnMut(usize, &mut [u8]) -> Result<(), i64>) -> Result<usize, i64> {
    const MSG_OOB: u64 = 1;
    const MSG_MORE: u64 = 0x8000;
    let mut inet = s.appels.verrouiller();
    datagramme::lier_au_besoin(s, &mut inet)?;
    if longueur > 0xFFFF {
        return Err(-EMSGSIZE);
    }
    if drapeaux & (MSG_OOB | MSG_MORE) != 0 {
        return Err(-EOPNOTSUPP);
    }
    let (adresse, port) = match nom {
        Some(o) => {
            let Some(a) = socket::lire_adresse(o) else { return Err(-EINVAL) };
            if a.famille != AF_INET && a.famille != AF_UNSPEC {
                return Err(-EAFNOSUPPORT);
            }
            if a.port == 0 {
                return Err(-EINVAL);
            }
            (a.adresse, a.port)
        }
        None if inet.connecte => (inet.distante, inet.port_distant),
        None => return Err(-EDESTADDRREQ),
    };
    let c = controle?;
    let envoye = envoyer_vers(s, inet, adresse, port, longueur, drapeaux, &c, remplir);
    if let Err(e) = envoye
        && (e == -ENOBUFS || s.place_manquee.load(Ordering::Relaxed))
    {
        MIB.udp(Compteur::SndbufErrors);
    }
    envoye
}

/// La suite d'`envoyer`, vers `adresse`:`port`.
#[allow(clippy::too_many_arguments)]
fn envoyer_vers(s: &Arc<Socket>, mut inet: GardeMutex<'_, Inet>, adresse: [u8; 4], port: u16, longueur: usize, drapeaux: u64,
                c: &Controle, mut remplir: impl FnMut(usize, &mut [u8]) -> Result<(), i64>) -> Result<usize, i64> {
    const MSG_DONTWAIT: u64 = 0x40;
    let d = datagramme::preparer(s, &mut inet, adresse, udp::ENTETE + longueur, drapeaux, c)?;
    let delai = inet.options.sndtimeo;
    drop(inet);
    datagramme::attendre_place(s, drapeaux & MSG_DONTWAIT != 0, delai)?;
    let Some(mut p) = Paquet::vide(udp::ENTETE + longueur) else { return Err(datagramme::jete(-ENOBUFS)) };
    p.attacher(&s.envois);
    let Some(segment) = p.ajouter_fin(udp::ENTETE + longueur) else { return Err(datagramme::jete(-ENOBUFS)) };
    remplir(0, &mut segment[udp::ENTETE..]).map_err(datagramme::jete)?;
    // L'en-tête IPv4 d'alors (`Depart::envoi`), et le port de la socket.
    let mut inet = s.appels.verrouiller();
    let envoi = d.envoi(&mut inet, format_ipv4::UDP);
    let u = udp::Udp { source: inet.port, destination: port };
    drop(inet);
    // Par lo, la somme partielle seulement : lo « sait » la finir, et
    // personne ne la vérifie à l'arrivée (CHECKSUM_PARTIAL, `udp4_hwcsum`).
    if ipv4::par_lo(&d.chemin) {
        udp::ecrire_partielle(segment, &u, envoi.source, envoi.destination);
    } else {
        udp::ecrire(segment, &u, envoi.source, envoi.destination);
    }
    ipv4::emettre(d.chemin, &envoi, p);
    MIB.udp(Compteur::OutDatagrams);
    Ok(longueur)
}

/// Un datagramme UDP (`p` : le segment, en-tête compris, sans l'en-tête
/// d'IPv4) reçu par l'interface `interface`, pour `destination`, de
/// `source`, dans la tâche du réseau : `__udp4_lib_rcv`, la somme
/// vérifiée si elle reste à vérifier (`a_verifier` : venu par une carte ;
/// par lo, la partielle de l'envoi, que Linux dit déjà juste ; fausse :
/// jeté, sans rien dire, compté), puis la socket qui le reçoit ; une
/// diffusion à chacune de celles du port. Sans socket, le segment est
/// rendu, son en-tête remis, pour l'erreur ICMP « port injoignable » (que
/// l'appelant envoie : il a l'en-tête d'IPv4).
pub fn recevoir(interface: u32, source: [u8; 4], destination: [u8; 4], diffusion: bool, a_verifier: bool, mut p: Paquet)
                -> Result<(), Paquet> {
    // Choix de conception : la somme vérifiée à l'arrivée, pour tout datagramme.
    // Linux ne la vérifie, pour un datagramme qui a une socket, qu'à sa lecture
    // (`udp_recvmsg`, `csum_copy_err`) : elle se calcule alors pendant la copie
    // vers le programme, une seule passe sur les données. Notre copie vers le
    // programme (`copier`, qui peut fauter et dormir) ne calcule rien : la somme
    // coûte une passe de plus à l'arrivée comme à la lecture. À l'arrivée, un
    // datagramme faux ne prend pas la place de la file, et `poll` ne l'annonce
    // pas : chez Linux, il dit « lisible », puis `recv` le jette et attend (le
    // piège connu de select avec une socket bloquante). Les compteurs sont les
    // mêmes, comptés plus tôt (et même si personne ne lit) : pour un datagramme
    // pour nous seuls, ou de 76 octets au plus (CHECKSUM_BREAK : Linux le
    // vérifie tout de suite, `udp4_csum_init`), InCsumErrors et InErrors ;
    // une diffusion plus longue, Linux la donne sans la vérifier à chaque
    // socket qui la prend (`__udp4_lib_mcast_deliver`), et chacune la jette à
    // sa lecture : autant de fois InCsumErrors et InErrors ; à aucune :
    // IgnoredMulti, comme une diffusion juste que personne n'écoute.
    let (u, charge) = match udp::lire(p.donnees(), source, destination, a_verifier) {
        Ok(x) => x,
        // (La longueur d'UDP : `udp::lire` l'a vérifiée avant la somme.)
        Err(Erreur::Somme) if diffusion && u16::from_be_bytes([p.donnees()[4], p.donnees()[5]]) > 76 => {
            let o = p.donnees();
            let ports = (u16::from_be_bytes([o[0], o[1]]), u16::from_be_bytes([o[2], o[3]]));
            let mut sockets = 0;
            if let Some(t) = PORTS.verrouiller().as_ref() {
                t.pour_chaque_diffusion(source, ports.0, destination, ports.1, |_| sockets += 1);
            }
            if sockets == 0 {
                MIB.udp(Compteur::IgnoredMulti);
            }
            for _ in 0..sockets {
                MIB.udp(Compteur::InCsumErrors);
                MIB.udp(Compteur::InErrors);
            }
            return Ok(());
        }
        Err(e) => {
            if e == Erreur::Somme {
                MIB.udp(Compteur::InCsumErrors);
            }
            MIB.udp(Compteur::InErrors);
            return Ok(());
        }
    };
    let longueur = charge.len();
    let _ = p.retirer_entete(udp::ENTETE);
    p.couper(longueur);
    if diffusion {
        // Une copie pour chacune, déposée sous le verrou de la table (son
        // ordre permet de prendre ensuite celui de la file d'une socket) ;
        // une copie ratée (le `skb_clone` d'`__udp4_lib_mcast_deliver`) est
        // comptée comme une file pleine. Aucune socket : IgnoredMulti.
        let mut sockets = 0;
        if let Some(t) = PORTS.verrouiller().as_ref() {
            t.pour_chaque_diffusion(source, u.source, destination, u.destination, |s| {
                sockets += 1;
                match Paquet::copie(p.donnees()) {
                    Some(copie) => deposer(s, copie, source, u.source, destination, interface),
                    None => {
                        MIB.udp(Compteur::RcvbufErrors);
                        MIB.udp(Compteur::InErrors);
                    }
                }
            });
        }
        if sockets == 0 {
            MIB.udp(Compteur::IgnoredMulti);
        }
        return Ok(());
    }
    let s = PORTS.verrouiller().as_ref().and_then(|t| t.trouver(source, u.source, destination, u.destination));
    match s {
        Some(s) => {
            deposer(&s, p, source, u.source, destination, interface);
            Ok(())
        }
        None => {
            MIB.udp(Compteur::NoPorts);
            let _ = p.ajouter_entete(udp::ENTETE);
            Err(p)
        }
    }
}

fn deposer(s: &Socket, p: Paquet, source: [u8; 4], port: u16, destination: [u8; 4], interface: u32) {
    let taille = p.taille_vraie();
    let d = Datagramme { paquet: p, source, port, destination, interface, taille };
    // `__udp_queue_rcv_skb`.
    if let Err(r) = s.deposer(d, Admission::Udp) {
        MIB.udp(if r == Rejet::Pleine { Compteur::RcvbufErrors } else { Compteur::MemErrors });
        MIB.udp(Compteur::InErrors);
    }
}

/// Ce que veut dire une erreur ICMP pour une socket (l'`icmp_err_convert`
/// de Linux, pour ICMP_DEST_UNREACH) : son errno, et si elle est « fatale »
/// (une socket connectée sans IP_RECVERR ne voit que celles-là : l'hôte
/// injoignable, qui peut n'être que passager, ne lui est pas dit).
pub fn convertir(genre: u8, code: u8, pmtudisc: bool) -> Option<(i32, bool)> {
    const ENOPROTOOPT: i32 = 92;
    const ECONNREFUSED: i32 = 111;
    const ENETUNREACH: i32 = 101;
    const EHOSTUNREACH: i32 = 113;
    const EMSGSIZE: i32 = 90;
    const EOPNOTSUPP: i32 = 95;
    const EHOSTDOWN: i32 = 112;
    const ENONET: i32 = 64;
    const EPROTO: i32 = 71;
    use formats::reseau::icmp;
    const TABLE: [(i32, bool); 16] = [
        (ENETUNREACH, false), (EHOSTUNREACH, false), (ENOPROTOOPT, true), (ECONNREFUSED, true), (EMSGSIZE, false),
        (EOPNOTSUPP, false), (ENETUNREACH, true), (EHOSTDOWN, true), (ENONET, true), (ENETUNREACH, true),
        (EHOSTUNREACH, true), (ENETUNREACH, false), (EHOSTUNREACH, false), (EHOSTUNREACH, true), (EHOSTUNREACH, true),
        (EHOSTUNREACH, true),
    ];
    match genre {
        // La fragmentation nécessaire : la découverte de la MTU du chemin
        // (Linux la retient pour la route : pas encore, un écart) ; une
        // erreur fatale, sauf avec IP_PMTUDISC_DONT.
        icmp::INJOIGNABLE if code == icmp::FRAGMENTATION => pmtudisc.then_some((EMSGSIZE, true)),
        icmp::INJOIGNABLE => Some(TABLE.get(code as usize).copied().unwrap_or((EHOSTUNREACH, false))),
        icmp::PARAMETRE => Some((EPROTO, true)),
        // Une redirection (Linux la retient pour la route, pas nous) et
        // l'étouffement ne sont pas des erreurs pour la socket.
        icmp::REDIRECTION | icmp::ETOUFFEMENT => None,
        _ => Some((EHOSTUNREACH, false)),
    }
}

/// Une erreur ICMP pour un datagramme UDP que nous avons envoyé, dans la
/// tâche du réseau (`__udp4_lib_err`) : la socket qui l'a envoyé, retrouvée
/// par les adresses et les ports de sa copie (comme on trouve celle d'un
/// datagramme reçu, les deux bouts inversés) ; sans IP_RECVERR, seule une
/// socket connectée voit une erreur fatale (`sk_err`, le prochain appel la
/// rend) ; avec, toute erreur va aussi dans sa file d'erreurs, avec ce que
/// le message portait de la charge d'origine. Sans socket, l'erreur est
/// refusée (ICMP InErrors, comme chez Linux).
pub fn erreur(e: &ErreurRecue) {
    let Some((port_source, port_destination)) = formats::reseau::icmp::ports(e.origine, &e.interne) else { return };
    let i = &e.interne;
    let Some(s) = PORTS.verrouiller().as_ref().and_then(|t| t.trouver(i.destination, port_destination, i.source, port_source)) else {
        return MIB.icmp(inet::snmp::Icmp::InErrors);
    };
    let Some((errno, fatale)) = convertir(e.genre, e.code, fragmentation_dite(&s)) else { return };
    signaler(&s, e, errno, fatale, port_destination, udp::ENTETE);
}

/// Faut-il dire à la socket `s` qu'un paquet devait être fragmenté (ICMP
/// « fragmentation nécessaire ») ? Oui, sauf avec IP_PMTUDISC_DONT (0), lu
/// par sa copie atomique : la tâche du réseau ne prend pas le `Mutex`.
pub fn fragmentation_dite(s: &Socket) -> bool {
    s.pmtudisc.load(Ordering::Relaxed) != 0
}

/// Ce que fait une erreur ICMP à la socket `s` (la fin d'`__udp4_lib_err`
/// et de `ping_err`) : voir `erreur`. `port` : celui de la destination
/// d'origine (0 pour ping) ; `debut` : où commence, après l'en-tête IPv4
/// de la copie, ce que lira le programme.
pub fn signaler(s: &Socket, e: &ErreurRecue, errno: i32, fatale: bool, port: u16, debut: usize) {
    if !s.recverr.load(Ordering::Relaxed) {
        if !fatale || !s.connectee.load(Ordering::Relaxed) {
            return;
        }
    } else {
        let charge = e.origine.get(e.interne.longueur_entete + debut..).unwrap_or(&[]);
        if let Some(donnees) = Paquet::copie(charge) {
            if s.mettre_en_file(ErreurEnFile {
                errno, origine: socket::ORIGINE_ICMP, genre: e.genre, code: e.code, info: e.info,
                adresse: e.interne.destination, port, emetteur: e.emetteur, interface: e.interface,
                arrivee: e.destination, donnees, taille: e.taille,
            }) {
                // En file, elle a aussi posé sk_err, sous le même verrou
                // (`mettre_en_file` dit pourquoi) : reste le second
                // `sk_error_report` de Linux, sans reposer sk_err. Jetée, ou
                // sans copie : sk_err, plus bas.
                s.rapporter_erreur();
                return;
            }
        }
    }
    s.signaler_erreur(errno);
}

/// Le nombre de sockets dont quelqu'un attend une lecture (le détecteur
/// d'interblocage : attente.rs).
pub fn attentes() -> usize {
    let mut n = 0;
    if let Some(t) = PORTS.verrouiller().as_ref() {
        t.pour_chaque(|s| n += s.attente.active() as usize);
    }
    n
}
