//! IPv4 : les adresses des interfaces, la table de routage, et l'entrée
//! des paquets (net/ipv4/ip_input.c, et les refus de `ip_route_input_slow`).
//!
//! Les règles (quelle route, quelles adresses sont à nous) sont dans la
//! bibliothèque inet (inet::routes), testée sur l'hôte ; la table vit ici,
//! sous un verrou, faite au démarrage à sa taille définitive.
//!
//! L'ENTRÉE, dans l'ordre de Linux : l'en-tête vérifié (formats, l'ordre
//! d'`ip_rcv_core`) ; puis les « martiens », jetés et comptés sans rien
//! dire (Linux les dit seulement avec `log_martians`) : une source de
//! multidiffusion ou de diffusion, une source 0.0.0.0 (sauf vers la
//! diffusion limitée : c'est ainsi que parle un client DHCP), une
//! destination 0.0.0.0 (sauf de 0.0.0.0 : Linux reçoit ce paquet comme une
//! diffusion), une adresse de boucle (127.0.0.0/8) venue d'une
//! carte, une source qui est une de NOS adresses venue d'une carte. slirp
//! en envoie : l'ICMP d'un port fermé de 10.0.2.2 porte la source 127.0.0.1
//! (ce que dit l'hôte), et Linux le jette. Puis la destination : une de nos
//! adresses, ou une diffusion de l'interface ; sinon, le paquet n'est pas
//! pour nous (pas de routage entre interfaces : nous ne sommes pas un
//! routeur, `ip_forward` = 0). Les options, entre les deux comme chez
//! Linux (`ip_rcv_options`, après la route d'entrée, que Linux fait aussi
//! pour un paquet qui n'est pas pour lui) : vérifiées une à une et notées
//! sur place (`compiler_options`, l'`ip_options_compile` de Linux) ; un
//! paquet dont une option est fausse est jeté ; un paquet à route source
//! (LSRR, SSRR) est jeté sans rien dire, comme Linux par défaut
//! (`accept_source_route` à 0). Un fragment est jeté (pas de réassemblage :
//! « Reste à faire »). Avant la configuration, les réponses au client DHCP
//! (port 68) lui sont passées quelle que soit leur destination (le
//! `ic_bootp_recv` de Linux, branché avant ce tri, qui ne prend qu'un paquet
//! entier, sans options).

use super::interface::Interface;
use super::paquet::Paquet;
use crate::verrou::Verrou;
use core::sync::atomic::{AtomicU64, Ordering};
use formats::reseau::{dhcp as format_dhcp, ipv4, udp};
use inet::routes::{Chemin, Table};

/// Les adresses et les routes ; faites au démarrage.
static TABLE: Verrou<Option<Table>> = Verrou::new(None);

/// Les paquets jetés à l'entrée, pas encore montrés : en-tête faux, pas
/// pour nous, fragments, options fausses (les compteurs
/// d'`/proc/net/snmp` de Linux), martiens, routes sources.
static ENTETES_FAUX: AtomicU64 = AtomicU64::new(0);
static MARTIENS: AtomicU64 = AtomicU64::new(0);
static PAS_POUR_NOUS: AtomicU64 = AtomicU64::new(0);
static FRAGMENTS: AtomicU64 = AtomicU64::new(0);
static OPTIONS: AtomicU64 = AtomicU64::new(0);
static ROUTES_SOURCES: AtomicU64 = AtomicU64::new(0);

/// Fait la table (vide). Au démarrage.
pub fn initialiser() {
    *TABLE.verrouiller() = Table::new(inet::routes::MAX);
}

/// Fait `f` sur la table (sous son verrou : `f` ne dort pas). None : pas de
/// table (plus de mémoire au démarrage).
pub fn avec_table<R>(f: impl FnOnce(&mut Table) -> R) -> Option<R> {
    TABLE.verrouiller().as_mut().map(f)
}

fn compter(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// Le paquet `h` est-il de 0.0.0.0 pour 0.0.0.0 (une diffusion, pour
/// `ip_route_input_slow`) ?
fn de_rien_a_rien(h: &ipv4::Ipv4) -> bool {
    h.source == ipv4::AUCUNE && h.destination == ipv4::AUCUNE
}

/// Un martien (voir plus haut) ?
fn martien(i: &Interface, h: &ipv4::Ipv4, table: &Table) -> bool {
    let carte = !i.boucle();
    if de_rien_a_rien(h) {
        return false;
    }
    ipv4::multidiffusion(h.source)
        || h.source == ipv4::DIFFUSION
        || (h.source == ipv4::AUCUNE && h.destination != ipv4::DIFFUSION)
        || h.destination == ipv4::AUCUNE
        || (carte && (ipv4::boucle(h.source) || ipv4::boucle(h.destination)))
        || (carte && table.est_a_nous(h.source))
}

/// Les options du paquet reçu `p` par `i` (son en-tête : `h`), vérifiées
/// et notées sur place (`ip_options_compile`), sous le verrou de la table :
/// ce qu'elles notent de nous est l'adresse par laquelle l'émetteur nous
/// joint (`fib_compute_spec_dst`) : la destination si elle est à nous (pas
/// une diffusion), sinon la source de la route vers l'émetteur, sinon une
/// adresse de l'interface (de son réseau d'abord : `inet_select_addr`).
/// None : pas de table.
fn lire_options(i: &Interface, h: &ipv4::Ipv4, p: &mut Paquet) -> Option<Result<ipv4::Options, u8>> {
    let garde = TABLE.verrouiller();
    let t = garde.as_ref()?;
    let de_l_interface = || {
        t.adresses_de(i.index)
            .find(|x| ipv4::dans(h.source, x.reseau(), x.prefixe))
            .or_else(|| t.adresses_de(i.index).next())
            .map_or(ipv4::AUCUNE, |x| x.adresse)
    };
    let adresse = if t.est_a_nous(h.destination) {
        h.destination
    } else if h.source[0] != 0 {
        t.chercher(h.source).map_or_else(de_l_interface, |c| match c {
            Chemin::Locale { source } | Chemin::Diffusion { source, .. } | Chemin::Unicast { source, .. } => source,
        })
    } else {
        de_l_interface()
    };
    let ici = ipv4::Ici { adresse, heure: horodatage(), unicast: &|a| t.est_unicast(a) };
    let entete = p.donnees_mut().get_mut(..h.longueur_entete)?;
    Some(ipv4::compiler_options(entete, &ici))
}

/// Les millisecondes depuis minuit, temps universel (`inet_current_timestamp`) :
/// l'option d'horodatage.
fn horodatage() -> u32 {
    let t = crate::temps::maintenant();
    ((t.secondes.rem_euclid(86_400) as u64) * 1000 + t.nanosecondes as u64 / 1_000_000) as u32
}

/// Un paquet IPv4 (sans son en-tête Ethernet) reçu par `i`, dans la tâche
/// du réseau.
pub fn recevoir(i: &'static Interface, p: Paquet) {
    let Ok((h, charge)) = ipv4::lire(p.donnees()) else { return compter(&ENTETES_FAUX) };
    // Le client DHCP d'abord, avant le tri des destinations : l'interface
    // n'a pas encore d'adresse.
    if h.protocole == ipv4::UDP && !h.est_un_fragment() && h.longueur_entete == ipv4::ENTETE && super::dhcp::en_cours(i.index) {
        if let Ok((u, message)) = udp::lire(charge, h.source, h.destination) {
            if u.source == format_dhcp::PORT_SERVEUR && u.destination == format_dhcp::PORT_CLIENT {
                return super::dhcp::recu(i, message);
            }
        }
    }
    // Le tri de la route d'entrée : un martien, ou pour nous (à une de nos
    // adresses, ou en diffusion), ou pas.
    let tri = TABLE.verrouiller().as_ref().map(|t| {
        if martien(i, &h, t) {
            None
        } else {
            Some(t.est_a_nous(h.destination) || t.est_diffusion(i.index, h.destination) || de_rien_a_rien(&h))
        }
    });
    let pour_nous = match tri {
        Some(Some(x)) => x,
        Some(None) => return compter(&MARTIENS),
        None => return,
    };
    let mut p = p;
    if h.longueur_entete > ipv4::ENTETE {
        match lire_options(i, &h, &mut p) {
            None => return,
            Some(Err(_)) => return compter(&OPTIONS),
            Some(Ok(o)) if o.route_source != 0 => return compter(&ROUTES_SOURCES),
            Some(Ok(_)) => {}
        }
    }
    if h.est_un_fragment() {
        return compter(&FRAGMENTS);
    }
    if !pour_nous {
        return compter(&PAS_POUR_NOUS);
    }
    // Aucun protocole au-dessus d'IPv4 pour l'instant : le paquet s'arrête
    // ici.
}

/// Émet par `i` le paquet `p` (sa charge en place) en diffusion limitée
/// (255.255.255.255), de la source `source` (0.0.0.0 avant d'avoir une
/// adresse), pour le protocole `protocole` : le client DHCP. TTL 64 (le
/// `ip_default_ttl` de Linux), DF (comme `ipconfig.c`), identifiant 0 (DF :
/// le paquet ne sera jamais fragmenté).
pub fn emettre_en_diffusion(i: &'static Interface, source: [u8; 4], protocole: u8, mut p: Paquet) {
    let longueur = (p.longueur() + ipv4::ENTETE) as u16;
    let Some(entete) = p.ajouter_entete(ipv4::ENTETE) else { return };
    let entete: &mut [u8; ipv4::ENTETE] = entete.try_into().expect("20 octets");
    ipv4::ecrire(entete, &ipv4::Ipv4 {
        tos: 0,
        longueur,
        identifiant: 0,
        ne_pas_fragmenter: true,
        fragments_suivants: false,
        decalage: 0,
        ttl: 64,
        protocole,
        source,
        destination: ipv4::DIFFUSION,
        longueur_entete: ipv4::ENTETE,
    });
    super::ethernet::emettre(i, formats::reseau::ethernet::DIFFUSION, formats::reseau::ethernet::IPV4, p);
}
