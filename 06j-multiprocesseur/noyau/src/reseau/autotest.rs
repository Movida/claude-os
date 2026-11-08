//! L'auto-test du démarrage de la MTU du chemin : aucun lien de nos machines de test ne
//! dit « fragmentation nécessaire » (slirp n'en envoie pas, et nos programmes n'ont pas de
//! socket brute pour la forger). Plutôt qu'une interface de test, que seul un test
//! connaîtrait, le noyau s'envoie le message à lui-même, par le chemin entier d'un ICMP reçu
//! (`icmp::recevoir`), pour des connexions de `lo` vers des adresses à lui, comme
//! `linux/pmtu.c` le fait sur l'hôte avec une socket brute. Les valeurs attendues sont
//! celles qu'y donne Linux. Ce qu'on a appris est oublié à la fin.
//!
//! Les options IP d'un paquet reçu, de même : le noyau s'envoie par `lo` des datagrammes à
//! options, comme si une de ses sockets les avait écrits, et la réception les lit comme tout
//! paquet qui arrive. Trois cas de formats/tests/reseau/options-ip.txt (que
//! `linux/options-ip.c` vérifie sur Linux) : une option fausse (son « problème de paramètre »
//! revient à la socket, qui le voit dans sa file d'erreurs avec l'octet fautif), une route
//! source (jetée sans un mot), une route notée (livrée).
//!
//! La somme d'un segment TCP de plus de 76 octets (CHECKSUM_BREAK), de même : Linux ne
//! l'achève qu'une fois sa socket trouvée, et une connexion ESTABLISHED compte alors une perte
//! (`sk_drops`, SO_MEMINFO). `lo` ne vérifie aucune somme, et nos programmes ne peuvent pas
//! forger de segment : le noyau donne à TCP des segments à la somme fausse comme reçus par la
//! carte (`tcp::recevoir`, après IPv4 : des adresses de `lo` ne passeraient pas sa vérification
//! des sources), pour une connexion de `lo`.
//!
//! Les SYN cookies, de même (`syn_cookies`) : `linux/syncookies.c` fait naître des cookies de vrais
//! clients, qui ont toujours des options ; ce qu'il faut forger, c'est un SYN sans option, ou sans
//! horodatage, un faux cookie, un ACK sans cookie. Le noyau donne à TCP les segments d'un client
//! (`tcp::recevoir`), et lit ce que sa réponse allait envoyer par `lo` (`boucle`) au lieu de le
//! livrer : le SYN-ACK du cookie, sa fenêtre et ses options, ou le RST. Les valeurs attendues sont
//! celles que Linux 6.18.33 donne à une socket brute.

use super::boucle;
use super::contexte;
use super::interface::Interface;
use super::paquet::Paquet;
use super::socket::{Protocole, Socket};
use super::snmp::MIB;
use super::{datagramme, icmp, tcp};
use crate::partage::{Arc, ArcVide};
use formats::reseau::icmp as ficmp;
use formats::reseau::ipv4 as fipv4;
use formats::reseau::tcp as ftcp;
use inet::snmp::{Tcp as CompteurTcp, Udp as CompteurUdp};

const SOCK_STREAM: u16 = 1;
const SOCK_DGRAM: u16 = 2;
const EMSGSIZE: i32 = 90;

/// Reçoit, comme de 127.0.0.1, l'ICMP « fragmentation nécessaire, `mtu` » pour un paquet
/// de `source`:`port_source` vers `destination`:`port_destination`, de ce protocole, au
/// numéro de séquence `seq`.
#[allow(clippy::too_many_arguments)]
fn fragmentation(source: [u8; 4], destination: [u8; 4], protocole: u8, port_source: u16, port_destination: u16, seq: u32, mtu: u16) -> Option<()> {
    let lo = boucle::interface()?;
    let mut p = Paquet::vide(ficmp::ENTETE + fipv4::ENTETE + 8)?;
    let o = p.ajouter_fin(ficmp::ENTETE + fipv4::ENTETE + 8)?;
    {
        let interne: &mut [u8; fipv4::ENTETE] = (&mut o[ficmp::ENTETE..ficmp::ENTETE + fipv4::ENTETE]).try_into().ok()?;
        fipv4::ecrire(interne, &fipv4::Ipv4 {
            tos: 0, longueur: mtu + 100, identifiant: 1, ne_pas_fragmenter: true, fragments_suivants: false, decalage: 0, ttl: 64,
            protocole, source, destination, longueur_entete: fipv4::ENTETE,
        });
    }
    let suite = &mut o[ficmp::ENTETE + fipv4::ENTETE..];
    suite[..2].copy_from_slice(&port_source.to_be_bytes());
    suite[2..4].copy_from_slice(&port_destination.to_be_bytes());
    suite[4..8].copy_from_slice(&seq.to_be_bytes());
    let mut reste = [0u8; 4];
    reste[2..4].copy_from_slice(&mtu.to_be_bytes());
    ficmp::ecrire(o, &ficmp::Icmp { genre: ficmp::INJOIGNABLE, code: ficmp::FRAGMENTATION, reste });
    let h = fipv4::Ipv4 {
        tos: 0, longueur: (fipv4::ENTETE + p.longueur()) as u16, identifiant: 2, ne_pas_fragmenter: false, fragments_suivants: false, decalage: 0, ttl: 64,
        protocole: fipv4::ICMP, source: boucle::ADRESSE, destination: boucle::ADRESSE, longueur_entete: fipv4::ENTETE,
    };
    let entete = super::ipv4::EnteteRecu::de(&h, &[], fipv4::Options::AUCUNES, 0);
    icmp::recevoir(lo, lo.index, &h, &entete, false, p);
    Some(())
}

fn creer(protocole: Protocole, sorte: u16, proto: u16) -> Option<Arc<Socket>> {
    let s = Socket::new(protocole, sorte, proto, 0)?;
    let s = if protocole == Protocole::Tcp { s.tcp()? } else { s };
    Some(ArcVide::new().ok()?.remplir(s))
}

/// Une adresse AF_INET.
fn adresse(a: [u8; 4], port: u16) -> [u8; 16] {
    let mut o = [0u8; 16];
    o[0] = 2;
    o[2..4].copy_from_slice(&port.to_be_bytes());
    o[4..8].copy_from_slice(&a);
    o
}

/// UDP : une socket connectée voit EMSGSIZE, et une autre vers la même destination voit la
/// MTU ; sous le plancher : 552, plus rien ne la change.
fn udp() -> Result<(), &'static str> {
    const D: [u8; 4] = [127, 0, 0, 77];
    const ETAPE: &str = "UDP : la mise en place";
    let s = creer(Protocole::Udp, SOCK_DGRAM, 17).ok_or(ETAPE)?;
    let autre = creer(Protocole::Udp, SOCK_DGRAM, 17).ok_or(ETAPE)?;
    datagramme::connecter(&s, &adresse(D, 9)).map_err(|_| ETAPE)?;
    datagramme::connecter(&autre, &adresse(D, 10)).map_err(|_| ETAPE)?;
    if datagramme::mtu(&s) != Some(65_535) {
        return Err("UDP : la MTU de lo au depart");
    }
    let (source, port) = {
        let i = s.appels.verrouiller();
        (i.source, i.port)
    };
    fragmentation(source, D, fipv4::UDP, port, 9, 0, 1200).ok_or(ETAPE)?;
    let e = s.prendre_erreur();
    if e != EMSGSIZE || datagramme::mtu(&s) != Some(1200) || datagramme::mtu(&autre) != Some(1200) {
        return Err("UDP : FRAG 1200 : EMSGSIZE, et la MTU de la route");
    }
    fragmentation(source, D, fipv4::UDP, port, 9, 0, 400).ok_or(ETAPE)?;
    s.prendre_erreur();
    if datagramme::mtu(&s) != Some(552) {
        return Err("UDP : FRAG 400 : 552");
    }
    fragmentation(source, D, fipv4::UDP, port, 9, 0, 1000).ok_or(ETAPE)?;
    s.prendre_erreur();
    if datagramme::mtu(&s) != Some(552) {
        return Err("UDP : verrouillee a 552");
    }
    super::ipv4::oublier_mtu(D);
    super::socket::fermer(&s);
    super::socket::fermer(&autre);
    Ok(())
}

/// TCP : un numéro hors du vol : rien ; dans le vol : le MSS baisse, sans erreur, et une
/// connexion neuve annonce d'après la MTU apprise.
fn tcp_mtu() -> Result<(), &'static str> {
    const D: [u8; 4] = [127, 0, 0, 78];
    const ETAPE: &str = "TCP : la mise en place";
    let l = creer(Protocole::Tcp, SOCK_STREAM, 6).ok_or(ETAPE)?;
    tcp::lier(&l, &adresse(D, 40078)).map_err(|_| ETAPE)?;
    tcp::ecouter(&l, 2).map_err(|_| ETAPE)?;
    // Un `accept` qui attend, borné : la livraison par `lo` se fait d'ordinaire dans `connect`, mais
    // si la tâche du réseau vide déjà sa file, c'est elle qui livrera.
    l.appels.verrouiller().options.rcvtimeo = Some(5_000_000_000);
    let c = creer(Protocole::Tcp, SOCK_STREAM, 6).ok_or(ETAPE)?;
    let _ = tcp::connecter(&c, &adresse(D, 40078), true);
    let (a, _, _) = tcp::accepter(&l, false).map_err(|_| "TCP : la connexion sur lo")?;
    let (source, port, _, nxt) = tcp::numeros_de(&c).ok_or(ETAPE)?;
    let hors = nxt.wrapping_add(100_000);
    fragmentation(source, D, fipv4::TCP, port, 40078, hors, 1000).ok_or(ETAPE)?;
    if tcp::mtu_du_chemin(&c) != Some(65_535) {
        return Err("TCP : FRAG hors du vol : rien, pas meme la route");
    }
    tcp::envoyer(&c, 1000, 0, Ok(0), None, |_, o| {
        o.fill(0);
        Ok(())
    }).map_err(|_| "TCP : l'envoi")?;
    let (_, _, _, nxt) = tcp::numeros_de(&c).ok_or(ETAPE)?;
    fragmentation(source, D, fipv4::TCP, port, 40078, nxt, 1000).ok_or(ETAPE)?;
    let (mss, pmtu) = tcp::mss_et_pmtu(&c).ok_or(ETAPE)?;
    if mss != 948 || pmtu != 1000 || tcp::mtu_du_chemin(&c) != Some(1000) {
        return Err("TCP : FRAG 1000 : MSS 948, pmtu 1000");
    }
    if c.prendre_erreur() != 0 {
        return Err("TCP : FRAG 1000 : aucune erreur");
    }
    let neuve = creer(Protocole::Tcp, SOCK_STREAM, 6).ok_or(ETAPE)?;
    let _ = tcp::connecter(&neuve, &adresse(D, 40078), true);
    let (b, _, _) = tcp::accepter(&l, false).map_err(|_| "TCP : la deuxieme connexion")?;
    if tcp::advmss_de(&neuve) != Some(948) {
        return Err("TCP : une connexion neuve : advmss 948");
    }
    // `a` a des données non lues : `fermer` coupe par un RST. `b` ferme la première de sa paire :
    // elle finira en TIME_WAIT, le temps de son minuteur, sans rien retenir d'autre.
    for s in [&a, &b, &c, &neuve, &l] {
        tcp::fermer(s);
    }
    super::ipv4::oublier_mtu(D);
    Ok(())
}

/// Envoie par `lo`, comme s'il venait de `source`:`port_source`, un datagramme UDP d'un
/// octet vers `destination`:`port_destination`, aux options `options` (un multiple de 4
/// octets) : la réception le lit avant que l'envoi ne rende la main (boucle.rs).
fn datagramme_a_options(source: [u8; 4], port_source: u16, destination: [u8; 4], port_destination: u16, options: &[u8]) -> Option<()> {
    let lo = boucle::interface()?;
    let entete = fipv4::ENTETE + options.len();
    let mut p = Paquet::vide(entete + 9)?;
    let o = p.ajouter_fin(entete + 9)?;
    {
        let e: &mut [u8; fipv4::ENTETE] = (&mut o[..fipv4::ENTETE]).try_into().ok()?;
        fipv4::ecrire(e, &fipv4::Ipv4 {
            tos: 0, longueur: (entete + 9) as u16, identifiant: 3, ne_pas_fragmenter: false, fragments_suivants: false, decalage: 0, ttl: 64,
            protocole: fipv4::UDP, source, destination, longueur_entete: entete,
        });
    }
    // `ecrire` n'écrit pas d'options : la longueur de l'en-tête et sa somme, refaites.
    o[0] = 0x40 | (entete / 4) as u8;
    o[fipv4::ENTETE..entete].copy_from_slice(options);
    o[10..12].fill(0);
    let somme = formats::reseau::plier(formats::reseau::somme(&o[..entete], 0));
    o[10..12].copy_from_slice(&somme.to_be_bytes());
    let u = &mut o[entete..];
    u[..2].copy_from_slice(&port_source.to_be_bytes());
    u[2..4].copy_from_slice(&port_destination.to_be_bytes());
    u[4..6].copy_from_slice(&9u16.to_be_bytes());
    u[8] = b'x';
    super::ethernet::emettre(lo, [0; 6], formats::reseau::ethernet::IPV4, p);
    Some(())
}

/// Les options IP d'un paquet reçu : une fausse, une route source, une route notée (voir
/// l'en-tête du module).
fn options() -> Result<(), &'static str> {
    const D: [u8; 4] = [127, 0, 0, 79];
    const ETAPE: &str = "options : la mise en place";
    const EPROTO: i32 = 71;
    let s = creer(Protocole::Udp, SOCK_DGRAM, 17).ok_or(ETAPE)?;
    let r = creer(Protocole::Udp, SOCK_DGRAM, 17).ok_or(ETAPE)?;
    datagramme::connecter(&s, &adresse(D, 9)).map_err(|_| ETAPE)?;
    datagramme::lier(&r, &adresse(D, 40079)).map_err(|_| ETAPE)?;
    s.recverr.store(true, core::sync::atomic::Ordering::Relaxed);
    let (source, port) = {
        let i = s.appels.verrouiller();
        (i.source, i.port)
    };
    // « route-courte » : une route notée de 2 octets ; l'octet 21 (sa longueur) est fautif.
    // La socket connectée voit EPROTO (SO_ERROR, qui laisse la file), puis la file dit
    // l'octet (la lire efface SO_ERROR, comme `sock_dequeue_err_skb`).
    datagramme_a_options(source, port, D, 9, &[7, 2, 0, 0]).ok_or(ETAPE)?;
    if s.prendre_erreur() != EPROTO {
        return Err("une option fausse : EPROTO pour la socket connectee");
    }
    match s.prendre_en_file() {
        Some(e) if e.errno == EPROTO && e.genre == ficmp::PARAMETRE && e.code == 0 && e.info == 21 => {}
        _ => return Err("une option fausse : le probleme de parametre, octet 21"),
    }
    // « route-source-lache » : jetée, sans un mot.
    datagramme_a_options(source, port, D, 9, &[0x83, 7, 4, 10, 0, 0, 2, 0]).ok_or(ETAPE)?;
    if s.prendre_en_file().is_some() || s.prendre_erreur() != 0 {
        return Err("une route source : jetee sans rien dire");
    }
    // « route-notee » : livrée.
    datagramme_a_options(source, port, D, 40079, &[7, 7, 4, 0, 0, 0, 0, 0]).ok_or(ETAPE)?;
    if r.reception.verrouiller().file.len() != 1 {
        return Err("une route notee : livree");
    }
    super::socket::fermer(&s);
    super::socket::fermer(&r);
    Ok(())
}

/// La mémoire d'UDP de la machine refuse un datagramme (voir l'en-tête du module) : une socket
/// qui garde déjà `udp_rmem_min` (4096 octets) reçoit un datagramme alors que les seuils de
/// `udp_mem` sont à zéro. Linux 6.18 le jette dans les pertes de la socket, sans MemErrors ni
/// InErrors (`__udp_enqueue_schedule_skb` : « TODO: update SNMP values », puis 0) ; aucune
/// machine de test n'a assez de mémoire à épuiser pour que la limite se montre sans cela
/// (un huitième des pages libres, d'un seul bloc).
fn udp_mem() -> Result<(), &'static str> {
    const D: [u8; 4] = [127, 0, 0, 80];
    const ETAPE: &str = "udp_mem : la mise en place";
    let s = creer(Protocole::Udp, SOCK_DGRAM, 17).ok_or(ETAPE)?;
    let r = creer(Protocole::Udp, SOCK_DGRAM, 17).ok_or(ETAPE)?;
    datagramme::connecter(&s, &adresse(D, 9)).map_err(|_| ETAPE)?;
    datagramme::lier(&r, &adresse(D, 40080)).map_err(|_| ETAPE)?;
    let (source, port) = {
        let i = s.appels.verrouiller();
        (i.source, i.port)
    };
    // Des datagrammes d'un octet jusqu'à garder `udp_rmem_min`, sous les seuils de la machine.
    for _ in 0..32 {
        if r.reception.verrouiller().octets >= super::udp::RMEM_MIN {
            break;
        }
        datagramme_a_options(source, port, D, 40080, &[]).ok_or(ETAPE)?;
    }
    let (en_file, pertes) = (r.reception.verrouiller().file.len(), r.pertes.load(core::sync::atomic::Ordering::Relaxed));
    if r.reception.verrouiller().octets < super::udp::RMEM_MIN {
        return Err("udp_mem : la socket ne garde pas udp_rmem_min");
    }
    let avant = (MIB.valeur_udp(CompteurUdp::MemErrors), MIB.valeur_udp(CompteurUdp::InErrors), MIB.valeur_udp(CompteurUdp::RcvbufErrors));
    // Sous des seuils à zéro, ce que la réserve de la socket couvre encore passe sans rien
    // demander (`udp_rmem_schedule` : `size <= sk_forward_alloc`) ; le premier datagramme qu'elle
    // ne couvre plus est refusé.
    let anciens = super::udp::poser_seuils([0; 3]);
    let mut acceptes = 0;
    let mut envoi = Some(());
    while acceptes < 8 && envoi.is_some() && r.pertes.load(core::sync::atomic::Ordering::Relaxed) == pertes {
        envoi = datagramme_a_options(source, port, D, 40080, &[]);
        acceptes += 1;
    }
    super::udp::poser_seuils(anciens);
    envoi.ok_or(ETAPE)?;
    if r.pertes.load(core::sync::atomic::Ordering::Relaxed) != pertes + 1 {
        return Err("udp_mem : une perte de la socket, comptee");
    }
    if r.reception.verrouiller().file.len() != en_file + acceptes - 1 {
        return Err("udp_mem : le datagramme refuse est entre en file");
    }
    let apres = (MIB.valeur_udp(CompteurUdp::MemErrors), MIB.valeur_udp(CompteurUdp::InErrors), MIB.valeur_udp(CompteurUdp::RcvbufErrors));
    if apres != avant {
        return Err("udp_mem : ni MemErrors, ni InErrors, ni RcvbufErrors (6.18)");
    }
    super::socket::fermer(&s);
    super::socket::fermer(&r);
    Ok(())
}

/// Donne à TCP, comme reçu par la carte `carte`, un segment de `de` vers `vers` (adresse,
/// port), ACK de `ack` (et SYN si `syn`), de numéro `seq`, à `n` octets de charge, la somme
/// fausse.
fn segment_faux(carte: &super::interface::Interface, de: ([u8; 4], u16), vers: ([u8; 4], u16), seq: u32, ack: u32, syn: bool, n: usize) -> Option<()> {
    let mut p = Paquet::vide(ftcp::ENTETE + n)?;
    let o = p.ajouter_fin(ftcp::ENTETE + n)?;
    let drapeaux = ftcp::ACK | if syn { ftcp::SYN } else { 0 };
    let t = ftcp::Tcp { source: de.1, destination: vers.1, seq, ack, drapeaux, fenetre: 65535, ..ftcp::Tcp::default() };
    ftcp::ecrire(o, &t, de.0, vers.0, true);
    o[16] ^= 0xff;
    let h = fipv4::Ipv4 {
        tos: 0, longueur: (fipv4::ENTETE + ftcp::ENTETE + n) as u16, identifiant: 4, ne_pas_fragmenter: true, fragments_suivants: false,
        decalage: 0, ttl: 64, protocole: fipv4::TCP, source: de.0, destination: vers.0, longueur_entete: fipv4::ENTETE,
    };
    let recu = super::ipv4::EnteteRecu::de(&h, &[], fipv4::Options::AUCUNES, 0);
    tcp::recevoir(&h, &recu, carte, carte.index, false, p);
    Some(())
}

/// La somme fausse d'un segment TCP (voir l'en-tête du module) : de plus de 76 octets, une
/// erreur et une perte pour une connexion ESTABLISHED ; une erreur seule pour une écoute, ou
/// sans socket (et pas de RST) ; jusqu'à 76 octets, une erreur seule, vue à l'arrivée.
fn somme_tcp() -> Result<(), &'static str> {
    const D: [u8; 4] = [127, 0, 0, 79];
    const ETAPE: &str = "la mise en place";
    // Sans carte (une machine sans réseau), rien à recevoir par elle.
    let Some(carte) = super::interface::premiere_carte() else { return Ok(()) };
    let l = creer(Protocole::Tcp, SOCK_STREAM, 6).ok_or(ETAPE)?;
    tcp::lier(&l, &adresse(D, 40079)).map_err(|_| ETAPE)?;
    tcp::ecouter(&l, 2).map_err(|_| ETAPE)?;
    l.appels.verrouiller().options.rcvtimeo = Some(5_000_000_000);
    let c = creer(Protocole::Tcp, SOCK_STREAM, 6).ok_or(ETAPE)?;
    let _ = tcp::connecter(&c, &adresse(D, 40079), true);
    let (a, _, _) = tcp::accepter(&l, false).map_err(|_| "la connexion sur lo")?;
    let (source, port, _, seq) = tcp::numeros_de(&c).ok_or(ETAPE)?;
    let (_, _, _, ack) = tcp::numeros_de(&a).ok_or(ETAPE)?;
    let compte = || (MIB.valeur_tcp(CompteurTcp::InCsumErrors), MIB.valeur_tcp(CompteurTcp::OutRsts), a.pertes.load(core::sync::atomic::Ordering::Relaxed), l.pertes.load(core::sync::atomic::Ordering::Relaxed));
    // (Le SYN pour l'écoute vient d'un autre port : celui de `c` désigne `a`.)
    let essai = |de: u16, vers: u16, syn: bool, n: usize, attendu: (u64, u64, u32, u32), message| {
        let (e, r, pa, pl) = compte();
        segment_faux(carte, (source, de), (D, vers), seq, ack, syn, n).ok_or(ETAPE)?;
        let (e2, r2, pa2, pl2) = compte();
        if (e2 - e, r2 - r, pa2 - pa, pl2 - pl) != attendu {
            return Err(message);
        }
        Ok(())
    };
    let autre = port.wrapping_add(1);
    let r = essai(port, 40079, false, 100, (1, 0, 1, 0), "ESTABLISHED, 120 octets : une erreur, une perte")
        .and_then(|()| essai(port, 40079, false, 56, (1, 0, 0, 0), "ESTABLISHED, 76 octets : une erreur, sans perte"))
        .and_then(|()| essai(autre, 40079, true, 100, (1, 0, 0, 0), "l'ecoute, un SYN de 120 octets : une erreur, sans perte"))
        .and_then(|()| essai(port, 40080, false, 100, (1, 0, 0, 0), "sans socket, 120 octets : une erreur, sans RST"));
    for s in [&a, &c, &l] {
        tcp::fermer(s);
    }
    r
}

/// Donne à TCP, comme reçu par la carte `carte`, un segment de `de` vers `vers` (adresse, port) :
/// `drapeaux`, de numéros `seq` et `ack`, aux options `options`, de `charge` octets nuls, d'une somme juste.
#[allow(clippy::too_many_arguments)]
fn segment(carte: &Interface, de: ([u8; 4], u16), vers: ([u8; 4], u16), seq: u32, ack: u32, drapeaux: u8, options: ftcp::Options, charge: usize)
           -> Option<()> {
    let entete = ftcp::longueur_entete(&options);
    let n = entete + charge;
    let mut p = Paquet::vide(n)?;
    let o = p.ajouter_fin(n)?;
    let t = ftcp::Tcp { source: de.1, destination: vers.1, seq, ack, drapeaux, fenetre: 65535, options, ..ftcp::Tcp::default() };
    o[entete..].fill(0);
    ftcp::ecrire(o, &t, de.0, vers.0, true);
    let h = fipv4::Ipv4 {
        tos: 0, longueur: (fipv4::ENTETE + n) as u16, identifiant: 5, ne_pas_fragmenter: true, fragments_suivants: false,
        decalage: 0, ttl: 64, protocole: fipv4::TCP, source: de.0, destination: vers.0, longueur_entete: fipv4::ENTETE,
    };
    let recu = super::ipv4::EnteteRecu::de(&h, &[], fipv4::Options::AUCUNES, 0);
    // Comme une trame arrivée par `lo` : dans le softirq, sur la pile d'interruption (`vider_ici`,
    // boucle.rs), et pas sur celle de la tâche du démarrage, que le chemin de réception le plus profond de
    // TCP (la fille d'un cookie) ferait passer pour la mesure d'une pile de tâche.
    let mut p = Some(p);
    crate::interruptions::comme_un_softirq(crate::statistiques::Softirq::NetRx, &mut || {
        if let Some(p) = p.take() {
            tcp::recevoir(&h, &recu, carte, carte.index, false, p);
        }
    });
    Some(())
}

/// Le segment TCP que la machine allait envoyer par `lo` (il n'est pas livré), s'il y en a un.
fn sortie_de_lo() -> Option<ftcp::Tcp> {
    let p = boucle::retirer_la_prochaine_trame()?;
    let (_, ip) = formats::reseau::ethernet::lire(p.donnees()).ok()?;
    let (h, segment) = fipv4::lire(ip).ok()?;
    ftcp::lire(segment, h.source, h.destination, false).ok().map(|(t, _)| t)
}

/// Jette ce que la machine allait envoyer par `lo` : un SYN-ACK que personne ne lira.
fn vider_lo() {
    while boucle::retirer_la_prochaine_trame().is_some() {}
}

/// `f` (donner à TCP les segments d'un client, lire ce que `lo` allait livrer) dans le contexte réseau, où
/// l'émission ne fait que déposer, et sans préemption, comme un vidage de `lo` (boucle.rs) : la file de `lo`
/// est celle de toute la machine, et la tâche du réseau, si elle passait entre un segment et la lecture de sa
/// réponse, la viderait (le SYN-ACK livré à un client forgé, que rien n'écoute : son RST ferait disparaître
/// la demande).
fn en_contexte<R>(f: impl FnOnce() -> R) -> R {
    crate::ordonnanceur::sans_preemption(|| {
        let _contexte = contexte::entrer();
        f()
    })
}

/// Les options d'un SYN complet, d'un client ordinaire (Linux sur `lo`) : son MSS, SACK, ses
/// horodatages, une échelle.
fn options_completes() -> ftcp::Options {
    ftcp::Options { mss: Some(65_483), echelle: Some(7), horodatage: Some((500, 0)), sack_permis: true, ..ftcp::Options::default() }
}

const CLIENT: [u8; 4] = [127, 0, 0, 1];
const SERVEUR: [u8; 4] = [127, 0, 0, 80];

/// Une écoute de `SERVEUR`:`port`, de backlog 0, dont la file des demandes est déjà pleine : un SYN
/// forgé du port 50000, resté une demande. Le prochain SYN reçoit donc un cookie.
fn ecoute_a_file_pleine(carte: &Interface, port: u16) -> Result<Arc<Socket>, &'static str> {
    const ETAPE: &str = "la mise en place";
    let l = creer(Protocole::Tcp, SOCK_STREAM, 6).ok_or(ETAPE)?;
    tcp::lier(&l, &adresse(SERVEUR, port)).map_err(|_| ETAPE)?;
    tcp::ecouter(&l, 0).map_err(|_| ETAPE)?;
    en_contexte(|| {
        segment(carte, (CLIENT, 50_000), (SERVEUR, port), 999, 0, ftcp::SYN, options_completes(), 0)?;
        vider_lo();
        Some(())
    })
    .ok_or(ETAPE)?;
    Ok(l)
}

/// Un SYN du port `port_client` vers l'écoute (une file pleine : un cookie) : son SYN-ACK. Le segment
/// qu'il a fait envoyer, ou rien (jeté).
fn syn_de(carte: &Interface, port_client: u16, port: u16, seq: u32, options: ftcp::Options) -> Option<ftcp::Tcp> {
    en_contexte(|| {
        segment(carte, (CLIENT, port_client), (SERVEUR, port), seq, 0, ftcp::SYN, options, 0)?;
        let r = sortie_de_lo();
        vider_lo();
        r
    })
}

/// L'ACK du port `port_client` qui rend `ack`, avec `charge` octets : le segment que la machine répond, s'il
/// y en a un.
fn ack_avec(carte: &Interface, port_client: u16, port: u16, seq: u32, ack: u32, charge: usize) -> Option<ftcp::Tcp> {
    en_contexte(|| {
        segment(carte, (CLIENT, port_client), (SERVEUR, port), seq, ack, ftcp::ACK, ftcp::Options::default(), charge)?;
        let r = sortie_de_lo();
        vider_lo();
        r
    })
}

fn ack_de(carte: &Interface, port_client: u16, port: u16, seq: u32, ack: u32) -> Option<ftcp::Tcp> {
    ack_avec(carte, port_client, port, seq, ack, 0)
}

/// Ce que dit d'elle une fille que rend `accept` : TCP_MAXSEG, les options en service
/// (TCPI_OPT_*), et `tcpi_rcv_space`. (Pas l'`Info` entière, 500 octets : le cadre de l'auto-test, sur la
/// pile d'`init`, passerait pour une mesure de la pile de TCP.)
struct Vue {
    mss: u16,
    options: u8,
    rcv_space: u32,
    octets_recus: u64,
}

/// La fille que rend `accept`, et ce qu'elle dit d'elle.
#[inline(never)]
fn fille_de(l: &Arc<Socket>) -> Option<(Arc<Socket>, Vue)> {
    let (c, _, _) = tcp::accepter(l, true).ok()?;
    let (mss, info) = tcp::mss_et_info(&c)?;
    Some((c, Vue { mss, options: info.options, rcv_space: info.rcv_space, octets_recus: info.octets_recus }))
}

/// Ferme l'écoute `l` et sa fille `c` (s'il y en a une).
fn fermer(l: &Arc<Socket>, c: Option<&Arc<Socket>>) {
    if let Some(c) = c {
        tcp::fermer(c);
    }
    tcp::fermer(l);
}

/// Cas B : un SYN sans option. Le cookie dit 536 (le MSS sans option, la première entrée de la table) ; son
/// SYN-ACK n'a que notre MSS, sans échelle ni SACK ni horodatage, et sa fenêtre est un MSS plein (65 495) ;
/// la fille : MSS 536, aucune option, une fenêtre de 122 x 536 = 65 392.
#[inline(never)]
fn cookie_sans_option(carte: &Interface) -> Result<(), &'static str> {
    let sans_option = ftcp::Options::default();
    let l = ecoute_a_file_pleine(carte, 40_081)?;
    let r = syn_de(carte, 50_001, 40_081, 2000, sans_option).ok_or("B : le SYN-ACK du cookie")?;
    if r.drapeaux != ftcp::SYN | ftcp::ACK || r.fenetre != 65_495 || r.options != (ftcp::Options { mss: Some(65_495), ..sans_option }) {
        return Err("B : le SYN-ACK : MSS seul, fenetre de 65495");
    }
    // Rien n'est gardé : la seule demande de la file est celle du SYN forgé qui l'a remplie.
    if tcp::demandes_de(&l) != Some(1) {
        return Err("B : le SYN-ACK d'un cookie ne garde rien : une seule demande dans la file");
    }
    if ack_de(carte, 50_001, 40_081, 2001, r.seq.wrapping_add(1)).is_some() {
        return Err("B : l'ACK du cookie ne doit rien faire repondre");
    }
    let (c, v) = fille_de(&l).ok_or("B : la fille du cookie")?;
    fermer(&l, Some(&c));
    if v.mss != 536 || v.options != 0 || v.rcv_space != 65_392 {
        return Err("B : la fille : MSS 536, aucune option, fenetre de 65392");
    }
    Ok(())
}

/// Cas C : un SYN de MSS 1300, avec SACK et échelle, sans horodatage. Le cookie n'a pas où cacher l'échelle
/// et SACK, le SYN-ACK ne les offre pas, et la fille les ignore ; elle garde le MSS.
#[inline(never)]
fn cookie_sans_horodatage(carte: &Interface) -> Result<(), &'static str> {
    let sans_option = ftcp::Options::default();
    let l = ecoute_a_file_pleine(carte, 40_082)?;
    let sans_ts = ftcp::Options { mss: Some(1300), echelle: Some(7), sack_permis: true, ..sans_option };
    let r = syn_de(carte, 50_002, 40_082, 3000, sans_ts).ok_or("C : le SYN-ACK du cookie")?;
    if r.fenetre != 65_495 || r.options != (ftcp::Options { mss: Some(65_495), ..sans_option }) {
        return Err("C : le SYN-ACK : MSS seul, sans echelle ni SACK");
    }
    ack_de(carte, 50_002, 40_082, 3001, r.seq.wrapping_add(1));
    let (c, v) = fille_de(&l).ok_or("C : la fille du cookie")?;
    fermer(&l, Some(&c));
    if v.mss != 1300 || v.options != 0 || v.rcv_space != 65_000 {
        return Err("C : la fille : MSS 1300, aucune option, fenetre de 65000");
    }
    Ok(())
}

/// Cas D : un ACK qui ne rend pas notre cookie : RST de fenêtre 0, et pas de fille. (Pas « le cookie plus
/// un » : le cookie ne porte que deux bits d'indice du MSS, et le suivant dans la table est valable, chez
/// Linux comme chez nous ; on change le temps qu'il porte, ses 8 bits hauts : cinq minutes de trop.)
#[inline(never)]
fn faux_cookie(carte: &Interface) -> Result<(), &'static str> {
    let l = ecoute_a_file_pleine(carte, 40_083)?;
    let r = syn_de(carte, 50_003, 40_083, 4000, ftcp::Options::default()).ok_or("D : le SYN-ACK du cookie")?;
    let faux = ack_de(carte, 50_003, 40_083, 4001, r.seq.wrapping_add(1).wrapping_add(5 << 24)).ok_or("D : un faux cookie : un RST")?;
    let sans_fille = tcp::accepter(&l, true).is_err();
    fermer(&l, None);
    if faux.drapeaux & ftcp::RST == 0 || faux.fenetre != 0 || !sans_fille {
        return Err("D : un faux cookie : RST de fenetre 0, pas de fille");
    }
    Ok(())
}

/// Cas E : un ACK pour une écoute qui n'a jamais envoyé de cookie (aucun débordement) : RST.
#[inline(never)]
fn ack_sans_cookie(carte: &Interface) -> Result<(), &'static str> {
    const ETAPE: &str = "E : la mise en place";
    let l = creer(Protocole::Tcp, SOCK_STREAM, 6).ok_or(ETAPE)?;
    tcp::lier(&l, &adresse(SERVEUR, 40_084)).map_err(|_| ETAPE)?;
    tcp::ecouter(&l, 5).map_err(|_| ETAPE)?;
    let sans = ack_de(carte, 50_004, 40_084, 5001, 123_457).ok_or("E : sans debordement : un RST")?;
    let sans_fille = tcp::accepter(&l, true).is_err();
    fermer(&l, None);
    if sans.drapeaux & ftcp::RST == 0 || sans.fenetre != 0 || !sans_fille {
        return Err("E : un ACK sans cookie envoye : RST de fenetre 0, pas de fille");
    }
    Ok(())
}

/// Cas F : la file d'acceptation pleine. Deux cookies envoyés d'une file de demandes pleine ; le premier ACK
/// fait naître sa fille (une fille prête, c'est plus que le backlog de 0) ; le second est jeté sans un mot
/// (`ListenOverflows`, pas de RST), et un nouveau SYN aussi : même quand un cookie était voulu.
#[inline(never)]
fn file_d_acceptation_pleine(carte: &Interface) -> Result<(), &'static str> {
    let sans_option = ftcp::Options::default();
    let l = ecoute_a_file_pleine(carte, 40_085)?;
    let r1 = syn_de(carte, 50_005, 40_085, 6000, sans_option).ok_or("F : le premier cookie")?;
    let r2 = syn_de(carte, 50_006, 40_085, 7000, sans_option).ok_or("F : le second cookie")?;
    ack_de(carte, 50_005, 40_085, 6001, r1.seq.wrapping_add(1));
    if ack_de(carte, 50_006, 40_085, 7001, r2.seq.wrapping_add(1)).is_some() {
        return Err("F : la file d'acceptation pleine : l'ACK du second cookie est jete sans RST");
    }
    if syn_de(carte, 50_007, 40_085, 8000, sans_option).is_some() {
        return Err("F : la file d'acceptation pleine : un SYN de plus est jete");
    }
    let (c, _) = fille_de(&l).ok_or("F : la fille du premier cookie")?;
    let une_seule = tcp::accepter(&l, true).is_err();
    fermer(&l, Some(&c));
    if !une_seule {
        return Err("F : une seule fille : celle du premier cookie");
    }
    Ok(())
}

/// Cas G : l'ACK d'un cookie qui porte déjà des données (un client qui écrit tout de suite) : la fille naît
/// de lui, et les reçoit. Les octets comptent (`tcpi_bytes_received`).
#[inline(never)]
fn cookie_avec_donnees(carte: &Interface) -> Result<(), &'static str> {
    let l = ecoute_a_file_pleine(carte, 40_086)?;
    let r = syn_de(carte, 50_008, 40_086, 9000, ftcp::Options::default()).ok_or("G : le cookie")?;
    ack_avec(carte, 50_008, 40_086, 9001, r.seq.wrapping_add(1), 100);
    let nee = fille_de(&l);
    fermer(&l, nee.as_ref().map(|(c, _)| c));
    match nee {
        Some((_, v)) if v.octets_recus == 100 => Ok(()),
        Some(_) => Err("G : l'ACK du cookie porte 100 octets : la fille les a recus"),
        None => Err("G : l'ACK du cookie porte des donnees : la fille naitrait de lui"),
    }
}

/// Cas H : l'ACK du cookie et le premier segment de données du client, arrivés tous deux pendant qu'un
/// appel tient l'écoute (`accept`) : ils attendent ensemble dans sa file `backlog`, et portent tous deux
/// le cookie. Une seule fille, qui a reçu les octets ; pas deux, l'une muette, l'autre sans son début. De
/// même un SYN dupliqué en route : une seule demande. (Une écoute de Linux n'a pas de file `backlog` : le
/// second segment y trouve toujours la fille du premier.)
#[inline(never)]
fn deux_segments_dans_le_backlog(carte: &Interface) -> Result<(), &'static str> {
    let l = ecoute_a_file_pleine(carte, 40_087)?;
    let r = syn_de(carte, 50_009, 40_087, 9500, options_completes()).ok_or("H : le cookie")?;
    // De la place : qu'une seconde fille ne soit pas jetée faute de file.
    tcp::ecouter(&l, 8).map_err(|_| "H : la file agrandie")?;
    let demandes = tcp::demandes_de(&l);
    // Deux segments d'horodatages différents : égaux, la file les fondrait en un seul (`tcp_add_backlog`).
    let en_attente = |port_client: u16, seq: u32, ack: u32, drapeaux: u8, ecr: u32, charges: [(u32, usize); 2]| {
        let _contexte = contexte::entrer();
        tcp::avec_options(&l, |_, _| {
            for (ts, charge) in charges {
                let options = ftcp::Options { horodatage: Some((ts, ecr)), ..ftcp::Options::default() };
                segment(carte, (CLIENT, port_client), (SERVEUR, 40_087), seq, ack, drapeaux, options, charge);
            }
        });
        vider_lo();
    };
    let ecr = r.options.horodatage.map_or(0, |(val, _)| val);
    en_attente(50_009, 9501, r.seq.wrapping_add(1), ftcp::ACK, ecr, [(501, 0), (502, 100)]);
    en_attente(50_010, 9600, 0, ftcp::SYN, 0, [(501, 0), (502, 0)]);
    let une_demande = tcp::demandes_de(&l) == demandes.map(|n| n + 1);
    let nee = fille_de(&l);
    let seconde = tcp::accepter(&l, true).ok();
    if let Some((c, _, _)) = &seconde {
        tcp::fermer(c);
    }
    fermer(&l, nee.as_ref().map(|(c, _)| c));
    match nee {
        Some((_, v)) if seconde.is_none() && v.octets_recus == 100 => {}
        _ => return Err("H : l'ACK du cookie et les donnees qui le suivent, dans la file de l'ecoute : une seule fille, qui les a"),
    }
    if !une_demande {
        return Err("H : un SYN recu deux fois dans la file de l'ecoute : une seule demande");
    }
    Ok(())
}

/// Les SYN cookies (voir l'en-tête du module) : sans option, sans horodatage, un faux cookie, un ACK sans
/// cookie, la file d'acceptation pleine, un ACK qui porte des données, deux segments dans la file `backlog`.
fn syn_cookies() -> Result<(), &'static str> {
    // Sans carte (une machine sans réseau), rien à recevoir par elle.
    let Some(carte) = super::interface::premiere_carte() else { return Ok(()) };
    cookie_sans_option(carte)?;
    cookie_sans_horodatage(carte)?;
    faux_cookie(carte)?;
    ack_sans_cookie(carte)?;
    file_d_acceptation_pleine(carte)?;
    cookie_avec_donnees(carte)?;
    deux_segments_dans_le_backlog(carte)
}

/// Tout, avant les programmes.
pub fn lancer() {
    match udp().and_then(|()| tcp_mtu()) {
        Ok(()) => afficherln!("[reseau] la MTU du chemin, par un ICMP recu : ok."),
        Err(e) => afficherln!("[reseau] la MTU du chemin : {} : ECHEC", e),
    }
    match options() {
        Ok(()) => afficherln!("[reseau] les options IP d'un paquet recu, comme Linux : ok."),
        Err(e) => afficherln!("[reseau] les options IP : {} : ECHEC", e),
    }
    match udp_mem() {
        Ok(()) => afficherln!("[reseau] la memoire d'UDP de la machine refuse un datagramme, comme Linux 6.18 : une perte, aucune erreur : ok."),
        Err(e) => afficherln!("[reseau] la memoire d'UDP de la machine : {} : ECHEC", e),
    }
    match somme_tcp() {
        Ok(()) => afficherln!("[reseau] la somme TCP d'un long segment, vue par sa socket : ok."),
        Err(e) => afficherln!("[reseau] la somme TCP d'un long segment : {} : ECHEC", e),
    }
    match syn_cookies() {
        Ok(()) => afficherln!("[reseau] les SYN cookies : sans option, sans horodatage, un faux cookie, la file pleine : ok."),
        Err(e) => afficherln!("[reseau] les SYN cookies : {} : ECHEC", e),
    }
}
