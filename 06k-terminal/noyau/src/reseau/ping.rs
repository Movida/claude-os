//! Les sockets de ping (net/ipv4/ping.c) : SOCK_DGRAM et IPPROTO_ICMP, de
//! quoi envoyer des échos ICMP et lire leurs réponses sans être root (une
//! socket RAW demanderait CAP_NET_RAW).
//!
//! Linux ne les permet qu'aux groupes de `ping_group_range` (« 1 0 » par
//! défaut : personne) ; les distributions l'ouvrent à tous (systemd :
//! « 0 2147483647 »), ce que nous faisons : tout programme peut en créer
//! une. Seuls l'écho (genre 8, code 0) et l'écho étendu de la RFC 8335 (42,
//! code 0) s'envoient (`ping_supported`) ; leur identifiant est
//! remplacé par le « port » de la socket, qu'elle prend comme un port
//! d'UDP mais dans sa propre table (inet::idents : des identifiants qui se
//! suivent, sans regarder l'adresse) ; une réponse revient à la socket de
//! son identifiant, et se lit sans en-tête IPv4, de l'adresse qui répond,
//! port 0. Elle se lie à 0.0.0.0 ou à l'une de nos adresses, jamais à une
//! diffusion ni à une multidiffusion (`ping_check_bind_addr`) ; MSG_OOB
//! est refusé, à l'envoi comme à la lecture (EOPNOTSUPP). Ce qui est
//! commun aux sockets de datagrammes (bind, connect, recevoir) est dans
//! datagramme.rs et socket.rs.

use super::datagramme::{self, Controle, Zerocopie};
use super::filtre::{self, Filtre, Verdict};
use super::interface::Interface;
use super::icmp::ErreurRecue;
use super::ipv4;
use super::paquet::Paquet;
use super::snmp::MIB;
use super::socket::{self, Admission, AF_INET, Datagramme, Inet, Socket};
use crate::partage::Arc;
use crate::verrou::Verrou;
use core::sync::atomic::{AtomicU64, Ordering};
use formats::reseau::icmp::{self, Icmp};
use formats::reseau::ipv4 as format_ipv4;
use inet::groupes::Refus as RefusDeGroupe;
use inet::idents::{Refus, Table};

const EINVAL: i64 = 22;
const EDESTADDRREQ: i64 = 89;
const EMSGSIZE: i64 = 90;
const EOPNOTSUPP: i64 = 95;
const EAFNOSUPPORT: i64 = 97;
const EADDRINUSE: i64 = 98;
const ENOBUFS: i64 = 105;

/// La table des identifiants ; faite au démarrage.
static IDENTS: Verrou<Option<Table<Arc<Socket>, Arc<Filtre>>>> = Verrou::new(None);

/// Les réponses jetées : sans socket, ou la file pleine (pas des compteurs
/// de /proc/net/snmp, chez Linux non plus : pas montrés).
static SANS_SOCKET: AtomicU64 = AtomicU64::new(0);
static FILE_PLEINE: AtomicU64 = AtomicU64::new(0);

pub fn initialiser() {
    *IDENTS.verrouiller() = Table::new();
}

/// Inscrit `s` dans la table, à l'identifiant `ident` (0 : le suivant
/// libre). Sous le `Mutex`.
pub fn inscrire(s: &Arc<Socket>, inet: &mut Inet, ident: u16) -> Result<(), i64> {
    let mut g = IDENTS.verrouiller();
    let Some(t) = g.as_mut() else { return Err(-ENOBUFS) };
    match t.lier(s.numero, ident, inet.adresse, inet.options.reuseaddr, inet.options.interface, s.clone()) {
        Ok(i) => {
            inet.port = i;
            inet.lie = true;
            Ok(())
        }
        Err(Refus::Pris) => Err(-EADDRINUSE),
        Err(Refus::Plein) => Err(-ENOBUFS),
    }
}

/// L'adresse locale de `s` a changé (connect, ou sa fin).
pub fn changer(s: &Socket, inet: &Inet) {
    if let Some(t) = IDENTS.verrouiller().as_mut() {
        t.changer(s.numero, inet.adresse);
    }
}

/// Retire `s` de la table (la fin d'une connexion qui rend son identifiant).
pub fn liberer(s: &Socket) {
    if let Some(t) = IDENTS.verrouiller().as_mut() {
        t.retirer(s.numero);
    }
}

/// Le dernier close : `s` quitte la table, et son groupe SO_REUSEPORT
/// (`sk_destruct`, inet::idents).
pub fn fermer(s: &Socket) {
    if let Some(t) = IDENTS.verrouiller().as_mut() {
        t.oublier(s.numero);
    }
}

/// SO_ATTACH_REUSEPORT_CBPF (inet::idents) : rend l'ancien programme, à rendre
/// hors du verrou.
pub fn attacher_programme(s: &Socket, inet: &Inet, f: Arc<Filtre>) -> Result<Option<Arc<Filtre>>, RefusDeGroupe> {
    match IDENTS.verrouiller().as_mut() {
        Some(t) => t.attacher_programme(s.numero, f, inet.options.reuseport, s.processeur.load(Ordering::Relaxed)),
        None => Err(RefusDeGroupe::Invalide),
    }
}

/// SO_DETACH_REUSEPORT_BPF (inet::idents).
pub fn detacher_programme(s: &Socket, inet: &Inet) -> Result<Arc<Filtre>, RefusDeGroupe> {
    match IDENTS.verrouiller().as_mut() {
        Some(t) => t.detacher_programme(s.numero, inet.options.reuseport),
        None => Err(RefusDeGroupe::Invalide),
    }
}

/// La liaison à une interface a changé (SO_BINDTODEVICE).
pub fn interface_changee(s: &Socket, interface: u32) {
    if let Some(t) = IDENTS.verrouiller().as_mut() {
        t.changer_interface(s.numero, interface);
    }
}

/// SO_REUSEADDR a changé.
pub fn reutilisation_changee(s: &Socket, inet: &Inet) {
    if let Some(t) = IDENTS.verrouiller().as_mut() {
        t.reutiliser(s.numero, inet.options.reuseaddr);
    }
}

/// Ce qu'une socket de ping sait envoyer (`ping_supported`).
fn permis(genre: u8, code: u8) -> bool {
    matches!(genre, icmp::ECHO | icmp::ECHO_ETENDU) && code == 0
}

/// Envoie un écho de `longueur` octets (son en-tête ICMP compris), que
/// `remplir` copie du programme, à `nom` (None : la destination de la
/// connexion), dans l'ordre d'`inet_sendmsg` et de `ping_v4_sendmsg` :
///   - un identifiant s'il le faut, avant tout (EAGAIN) ;
///   - plus de 65 535 octets : EMSGSIZE ; moins que l'en-tête ICMP :
///     EINVAL ; MSG_OOB : EOPNOTSUPP ; l'en-tête copié (EFAULT) : autre
///     chose qu'un écho, étendu ou non, de code 0 : EINVAL ;
///   - la destination : moins de 16 octets : EINVAL ; une autre famille
///     qu'AF_INET : EAFNOSUPPORT (AF_UNSPEC aussi, au contraire d'UDP) ;
///     aucune, et pas connectée : EDESTADDRREQ ;
///   - les messages de contrôle, puis ce que fait toute socket de
///     datagrammes (`datagramme::preparer`) ; avec MSG_PROBE, rien de plus :
///     la longueur, sans rien envoyer ;
///   - le paquet (`datagramme::faire_paquet`, comme UDP : `ping_v4_sendmsg`
///     passe par `ip_append_data`) : la place dans SO_SNDBUF, les morceaux
///     au-delà de son double (ENOBUFS), le paquet (ENOBUFS), le reste copié
///     (EFAULT) ; l'identifiant de la socket mis à
///     la place de celui du programme, la somme, et il part.
pub fn envoyer(s: &Arc<Socket>, nom: Option<&[u8]>, longueur: usize, drapeaux: u64, controle: Result<Controle, i64>,
               mut remplir: impl FnMut(usize, &mut [u8]) -> Result<(), i64>) -> Result<usize, i64> {
    const MSG_OOB: u64 = 1;
    const MSG_DONTWAIT: u64 = 0x40;
    let mut inet = s.appels.verrouiller();
    datagramme::lier_au_besoin(s, &mut inet)?;
    if longueur > 0xFFFF {
        return Err(-EMSGSIZE);
    }
    if longueur < icmp::ENTETE {
        return Err(-EINVAL);
    }
    if drapeaux & MSG_OOB != 0 {
        return Err(-EOPNOTSUPP);
    }
    let mut entete = [0u8; icmp::ENTETE];
    remplir(0, &mut entete)?;
    let genre = entete[0];
    if !permis(genre, entete[1]) {
        return Err(-EINVAL);
    }
    let adresse = match nom {
        Some(o) => {
            let Some(a) = socket::lire_adresse(o) else { return Err(-EINVAL) };
            if a.famille != AF_INET {
                return Err(-EAFNOSUPPORT);
            }
            a.adresse
        }
        None if inet.connecte => inet.distante,
        None => return Err(-EDESTADDRREQ),
    };
    let c = controle?;
    let d = datagramme::preparer(s, &mut inet, adresse, longueur, drapeaux, &c, false, format_ipv4::ICMP)?;
    // MSG_PROBE : la route seulement (`preparer`) ; rien à pousser.
    if drapeaux & datagramme::MSG_PROBE != 0 {
        return Ok(longueur);
    }
    let ident = inet.port;
    let delai = inet.options.sndtimeo;
    drop(inet);
    // MSG_MORE n'y change rien : ping pousse aussitôt ce qu'il a ajouté
    // (`ping_v4_push_pending_frames`).
    let numero = u16::from_be_bytes([entete[6], entete[7]]);
    let (p, _) = datagramme::faire_paquet(s, &d, false, longueur, drapeaux & MSG_DONTWAIT != 0, delai, Zerocopie::AUCUN, |m| {
        remplir(icmp::ENTETE, &mut m[icmp::ENTETE..])?;
        icmp::ecrire(m, &Icmp { genre, code: 0, reste: icmp::reste_echo(ident, numero) });
        Ok(())
    })?;
    let envoi = d.envoi(&mut s.appels.verrouiller(), longueur, format_ipv4::ICMP);
    // Un message ICMP qui part (`icmp_out_count`, dans `__ip_make_skb`).
    MIB.icmp_sortie(genre);
    ipv4::emettre(d.chemin, &envoi, p);
    Ok(longueur)
}

/// Une réponse à l'écho (`p` : le message ICMP entier, dont la réception a
/// gardé l'en-tête IP `entete`) reçue par l'interface `interface`, de
/// `source`, pour `destination`, dans la tâche du réseau (`ping_rcv`) : à
/// la socket de son identifiant, telle quelle (l'en-tête ICMP compris),
/// avec la règle ordinaire des files. Sa somme est toujours complète
/// (`icmp_rcv` la vérifie sur tout le message : CHECKSUM_COMPLETE), et ses
/// « ports » d'IP_ORIGDSTADDR sont les octets 2 et 3 de l'en-tête ICMP :
/// la somme du message (mesuré). Le filtre de la socket passe d'abord
/// (`sock_queue_rcv_skb_reason`, filtre.rs : au moins un octet, la charge
/// après les 8 de l'en-tête) : ce qu'il jette ne compte nulle part (mesuré),
/// et sa coupe ne change pas la somme, calculée avant lui.
pub fn recevoir(i: &Interface, iif: u32, source: [u8; 4], destination: [u8; 4], entete: &ipv4::EnteteRecu, mut p: Paquet) {
    let interface = i.index;
    let Ok((m, _)) = icmp::lire(p.donnees()) else { return };
    let (ident, _) = m.echo();
    let Some(s) = IDENTS.verrouiller().as_ref().and_then(|t| t.trouver(ident, destination, iif)) else {
        SANS_SOCKET.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let taille = p.taille_vraie();
    let port_destination = p.donnees().get(2..4).map_or(0, |o| u16::from_be_bytes([o[0], o[1]]));
    let somme = formats::reseau::somme_linux(p.donnees());
    if let Some(f) = filtre::de(&s) {
        match filtre::passer_ip(&f, &p, 0, 1, filtre::carte(i), icmp::ENTETE as u32) {
            Verdict::Jeter => return,
            Verdict::Garder(n) => p.couper(n),
        }
    }
    let d = Datagramme {
        regarde: false, paquet: p, source, port: 0, destination, pktinfo: (interface, [0; 4]), entete: *entete, port_destination,
        somme: socket::Somme::Calculee(somme), taille, condensee: taille, gso: 0, pertes: 0,
    };
    if s.deposer(d, Admission::Ordinaire).is_err() {
        FILE_PLEINE.fetch_add(1, Ordering::Relaxed);
    }
}

/// Une erreur ICMP pour un écho que nous avons envoyé (`ping_err`) : la
/// copie doit être celle d'un message que ping envoie (`permis`) ; la socket, celle de son
/// identifiant ; l'errno comme pour UDP, sauf l'étouffement et la
/// redirection, que ping veut voir (EREMOTEIO, sans être fatales). Ce que
/// lira le programme : l'écho d'origine, son en-tête ICMP compris.
pub fn erreur(e: &ErreurRecue) {
    const EREMOTEIO: i32 = 121;
    let debut = e.interne.longueur_entete;
    let (Some(&genre), Some(&code)) = (e.origine.get(debut), e.origine.get(debut + 1)) else { return };
    if !permis(genre, code) {
        return;
    }
    let Some(ident) = e.origine.get(debut + 4..debut + 6).map(|o| u16::from_be_bytes([o[0], o[1]])) else { return };
    let Some(s) = IDENTS.verrouiller().as_ref().and_then(|t| t.trouver(ident, e.destination, e.iif)) else { return };
    super::udp::apprendre_si_mtu(e);
    let (errno, fatale) = match e.genre {
        icmp::ETOUFFEMENT | icmp::REDIRECTION => (EREMOTEIO, false),
        _ => match super::udp::convertir(e.genre, e.code, super::udp::fragmentation_dite(&s)) {
            Some(x) => x,
            None => return,
        },
    };
    super::udp::signaler(&s, e, errno, fatale, 0, 0);
}

/// La socket de ping de numéro `n`, si elle est liée (datagramme::place_rendue).
pub fn par_numero(n: u64) -> Option<Arc<Socket>> {
    let mut trouvee = None;
    if let Some(t) = IDENTS.verrouiller().as_ref() {
        t.pour_chaque(|s| {
            if s.numero == n {
                trouvee = Some(s.clone());
            }
        });
    }
    trouvee
}

/// Le nombre de sockets de ping dont quelqu'un attend une lecture.
pub fn attentes() -> usize {
    let mut n = 0;
    if let Some(t) = IDENTS.verrouiller().as_ref() {
        t.pour_chaque(|s| n += s.attente.active() as usize);
    }
    n
}
