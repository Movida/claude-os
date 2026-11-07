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
//! Rien ne manque, écrit : SO_SNDBUF fait attendre
//! (datagramme::attendre_place), MSG_MORE et UDP_CORK bouchent la socket
//! (`Bouchon`), MSG_PROBE ne fait que chercher la route
//! (datagramme::preparer), et un datagramme pour un groupe va à chaque
//! socket que ses adhésions laissent le prendre (`recevoir`, et
//! multidiffusion.rs).
//!
//! LES COMPTEURS d'UDP (/proc/net/snmp, snmp.rs), aux places de Linux : à
//! l'arrivée, un datagramme faux (InErrors, et InCsumErrors pour sa somme),
//! sans socket (NoPorts), une diffusion que personne n'écoute
//! (IgnoredMulti), une file pleine (RcvbufErrors) ou sans mémoire pour
//! elle (MemErrors : la nôtre, un échec d'allocation), ces deux-là avec
//! InErrors ; à la lecture, un datagramme lu (InDatagrams, socket.rs) ; à
//! l'envoi, un datagramme parti (OutDatagrams) ou qui manque de place
//! (SndbufErrors).
//!
//! LA MÉMOIRE DE LA RÉCEPTION (`__udp_enqueue_schedule_skb`,
//! `udp_rmem_release`, `__skb_recv_udp`, `first_packet_length`). Linux
//! compte la mémoire d'UDP de la machine par pages (`udp_memory_allocated`,
//! contre `udp_mem`), prises d'avance par chaque socket (sa réserve,
//! `sk_forward_alloc` : inet::reserve) : un datagramme que l'avance ne
//! couvre pas demande les pages qui manquent, accordées sous le premier
//! seuil, ou sous le dernier à une socket qui garde moins de
//! `udp_rmem_min` (4096 octets) ; sinon il est jeté, compté dans les pertes
//! de la socket et nulle part ailleurs (`to_drop` d'`__udp_enqueue_schedule_skb`,
//! 6.18 : « TODO: update SNMP values » : ni MemErrors ni InErrors). UDP n'a
//! pas de pression, ni de juste part. Pour toucher moins souvent ce compte
//! et la file de la réception (que remplit l'arrivée), la lecture prend
//! dans une file à elle, celle du lecteur, qu'elle remplit d'un coup de
//! toute la file de la réception quand elle est vide ; et ce qu'elle lit
//! n'est rendu (à SO_RCVBUF et à la machine) que par lots : au quart de
//! SO_RCVBUF (`forward_threshold`), ou quand la file du lecteur se vide ;
//! une page reste alors à la réserve. FIONREAD et `poll` d'un fichier
//! bloquant remplissent aussi la file du lecteur s'il le faut. D'où, mesuré
//! sous le Linux de référence : trois datagrammes de 100 octets reçus, un
//! lu (rendu : FIONREAD avait rempli la file du lecteur, que cette lecture
//! vide), puis un autre (gardé : la file du lecteur en a encore un), le
//! dernier rend les deux. Chez nous, une seule file (la `file` de la
//! socket), dont les `lecteur` premiers datagrammes sont la file du
//! lecteur : le même ordre, les mêmes moments.

use super::datagramme::{self, Controle, Depart, Zerocopie, trop_gros};
use super::filtre::{self, Filtre, Verdict};
use super::ipv4;
use super::paquet::{Contexte, Paquet};
use super::icmp::ErreurRecue;
use super::snmp::MIB;
use super::zerocopie::{AuBouchon, MSG_ZEROCOPY};
use super::socket::{self, Admission, AF_INET, AF_UNSPEC, Datagramme, ErreurEnFile, Inet, Rejet, Socket, Somme};
use crate::aleatoire;
use crate::attente::GardeMutex;
use crate::faillible::{self, VecFaillible};
use crate::partage::Arc;
use crate::verrou::Verrou;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use formats::reseau::{Erreur, ethernet, ipv4 as format_ipv4, ipv4::Ipv4, somme_linux, somme_linux_moins, udp};
use inet::assemblage::{self, Assemblage};
use inet::groupes::{Choix, Refus as RefusDeGroupe};
use inet::ports::{Lien, Refus, Table};
use inet::snmp::Udp as Compteur;
use inet::tcp::PagesDuProgramme;

const EINVAL: i64 = 22;
const EDESTADDRREQ: i64 = 89;
const EMSGSIZE: i64 = 90;
const EOPNOTSUPP: i64 = 95;
const EADDRINUSE: i64 = 98;
const EAFNOSUPPORT: i64 = 97;
const ENOBUFS: i64 = 105;

/// La table des ports ; faite au démarrage. Ses groupes SO_REUSEPORT
/// (inet::groupes) gardent leur programme (filtre.rs).
static PORTS: Verrou<Option<Table<Arc<Socket>, Arc<Filtre>>>> = Verrou::new(None);

/// La clé secrète du hachage des flux qui choisit dans un groupe SO_REUSEPORT
/// (`udp_ehash_secret`) : un tiers qui la connaîtrait choisirait la socket
/// qui reçoit ses datagrammes.
static CLE_GROUPES: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// La mémoire d'UDP de toute la machine (`udp_memory_allocated`), en octets :
/// les pages que les sockets d'UDP ont prises dans leur réserve pour ce
/// qu'elles reçoivent. Exacte, comme celle de TCP (inet::reserve dit pourquoi).
static MEMOIRE: AtomicUsize = AtomicUsize::new(0);
/// Ses seuils (`udp_mem`), en octets, posés au démarrage.
static SEUILS: [AtomicUsize; 3] = [AtomicUsize::new(usize::MAX), AtomicUsize::new(usize::MAX), AtomicUsize::new(usize::MAX)];
/// Ce qu'une socket peut toujours garder sous le dernier seuil (`udp_rmem_min`).
pub const RMEM_MIN: usize = 4096;

pub fn initialiser() {
    *PORTS.verrouiller() = Table::new().map(|t| t.avec_processeur(processeur_de));
    for k in &CLE_GROUPES {
        k.store(aleatoire::u64(), Ordering::Relaxed);
    }
    // `udp_init` : un huitième des pages libres à cet instant (au moins 128) ; les
    // trois quarts de cela, cela, puis le double du premier.
    let limite = (crate::pages::libres() / 8).max(128);
    SEUILS[0].store(limite / 4 * 3 * 4096, Ordering::Relaxed);
    SEUILS[1].store(limite * 4096, Ordering::Relaxed);
    SEUILS[2].store(limite / 4 * 3 * 2 * 4096, Ordering::Relaxed);
}

/// Pose les seuils d'`udp_mem` (en octets) et rend les anciens : l'auto-test du démarrage
/// (autotest.rs) les baisse un instant, pour que la machine refuse un datagramme, ce que seule
/// une machine à court de mémoire fait.
pub fn poser_seuils(neufs: [usize; 3]) -> [usize; 3] {
    let anciens = seuils_memoire();
    for (s, v) in SEUILS.iter().zip(neufs) {
        s.store(v, Ordering::Relaxed);
    }
    anciens
}

/// `udp_mem`, en octets.
pub fn seuils_memoire() -> [usize; 3] {
    [SEUILS[0].load(Ordering::Relaxed), SEUILS[1].load(Ordering::Relaxed), SEUILS[2].load(Ordering::Relaxed)]
}

/// `udp_rmem_schedule` : `n` octets reçus vont être chargés dans la réserve de
/// la file `r` ; ce que l'avance ne couvre pas est demandé en pages à la
/// machine (`__sk_mem_raise_allocated`, pour UDP : sous le premier seuil,
/// accordé ; sous le dernier, seulement à une socket qui garde moins de
/// `RMEM_MIN` ; au-delà, rien). Faux : refusé, rien n'est pris.
pub fn prevoir(r: &mut socket::Reception, n: usize) -> bool {
    let manque = r.reserve.manque(n);
    if manque == 0 {
        return true;
    }
    let apres = MEMOIRE.fetch_add(manque, Ordering::Relaxed) + manque;
    if inet::reserve::accordee_a_udp(apres, seuils_memoire(), r.octets, RMEM_MIN) {
        r.reserve.prendre(manque);
        return true;
    }
    MEMOIRE.fetch_sub(manque, Ordering::Relaxed);
    false
}

/// `udp_rmem_release` : une lecture a pris `n` octets de la file `r` (de
/// SO_RCVBUF `rcvbuf`). `garder` (les lectures, `partial`) : ils s'ajoutent à
/// ce qui attend d'être rendu, et rien ne part tant que cela reste sous le
/// quart de SO_RCVBUF et que la file du lecteur n'est pas vide ; puis tout,
/// d'un coup, moins une page pour la réserve. Ce qui est rendu quitte SO_RCVBUF
/// et la machine, et la file de la réception passe dans celle du lecteur.
pub fn rendre_lu(r: &mut socket::Reception, n: usize, rcvbuf: usize, garder: bool) {
    r.deficit += n;
    if garder && r.deficit < rcvbuf >> 2 && r.lecteur > 0 {
        return;
    }
    let n = core::mem::take(&mut r.deficit);
    let avant = r.reserve.prises();
    r.reserve.rendre_par_lot(n, garder);
    MEMOIRE.fetch_sub(avant - r.reserve.prises(), Ordering::Relaxed);
    r.octets = r.octets.saturating_sub(n);
    r.lecteur = r.file.len();
}

/// Une socket disparaît : les pages de sa réserve reviennent à la machine.
pub fn oublier_reserve(pages: usize) {
    MEMOIRE.fetch_sub(pages, Ordering::Relaxed);
}

/// Le hachage du flux de `distante`:`port_distant` vers `locale`:`port`
/// (`udp_ehashfn`) : SipHash sous la clé secrète. Linux prend jhash, plus
/// rapide et assez sûr avec sa clé ; SipHash est celui que nous avons déjà
/// (ipv4.rs, les identifiants).
fn hachage_du_flux(locale: [u8; 4], port: u16, distante: [u8; 4], port_distant: u16) -> u32 {
    let cle = [CLE_GROUPES[0].load(Ordering::Relaxed), CLE_GROUPES[1].load(Ordering::Relaxed)];
    let ports = (port as u32) << 16 | port_distant as u32;
    crypto::siphash::siphash_3u32(u32::from_ne_bytes(locale), u32::from_ne_bytes(distante), ports, &cle) as u32
}

/// Le processeur que dit une socket (SO_INCOMING_CPU).
fn processeur_de(s: &Arc<Socket>) -> i32 {
    s.processeur.load(Ordering::Relaxed)
}

fn hasard() -> u32 {
    aleatoire::u32()
}

/// Retire la socket `s` de la table des ports, et de son groupe SO_REUSEPORT
/// (`udp_lib_unhash`) : la fin d'une connexion qui rend son port éphémère. (Le
/// dernier close : `fermer`.)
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
        plage: inet.options.local_port_range, interface: inet.options.interface,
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

/// `s` s'est connectée (`connect`) : sa destination, et son adresse locale,
/// dans la table ; elle quitte son groupe SO_REUSEPORT (inet::ports).
pub fn connecter(s: &Socket, inet: &Inet) {
    if let Some(t) = PORTS.verrouiller().as_mut() {
        t.connecter(s.numero, inet.distante, inet.port_distant, inet.adresse);
    }
}

/// La fin de la connexion de `s`, son port gardé ; `oublier_adresse` : son
/// adresse locale n'était pas de `bind` (inet::ports, `deconnecter`).
pub fn deconnecter(s: &Socket, oublier_adresse: bool) {
    if let Some(t) = PORTS.verrouiller().as_mut() {
        t.deconnecter(s.numero, oublier_adresse);
    }
}

/// SO_INCOMING_CPU (`reuseport_update_incoming_cpu`) : le processeur que dit
/// la socket `s` devient `v`, sous le verrou de la table, que prend aussi
/// chaque entrée dans un groupe ou sortie : son groupe compte celles qui en
/// disent un (inet::groupes).
pub fn processeur_change(s: &Socket, v: i32) {
    let mut t = PORTS.verrouiller();
    let ancien = s.processeur.swap(v, Ordering::Relaxed);
    if let Some(t) = t.as_mut() {
        t.processeur_change(s.numero, ancien, v);
    }
}

/// SO_ATTACH_REUSEPORT_CBPF : le programme `f` pour le groupe de `s`
/// (inet::groupes, `attacher_programme` : EINVAL, ENOMEM), et rend l'ancien,
/// à rendre hors du verrou. Sous le `Mutex` de la socket.
pub fn attacher_programme(s: &Socket, inet: &Inet, f: Arc<Filtre>) -> Result<Option<Arc<Filtre>>, RefusDeGroupe> {
    match PORTS.verrouiller().as_mut() {
        Some(t) => t.attacher_programme(s.numero, f, inet.options.reuseport, s.processeur.load(Ordering::Relaxed)),
        None => Err(RefusDeGroupe::Invalide),
    }
}

/// SO_DETACH_REUSEPORT_BPF (inet::groupes, `detacher_programme`).
pub fn detacher_programme(s: &Socket, inet: &Inet) -> Result<Arc<Filtre>, RefusDeGroupe> {
    match PORTS.verrouiller().as_mut() {
        Some(t) => t.detacher_programme(s.numero, inet.options.reuseport),
        None => Err(RefusDeGroupe::Invalide),
    }
}

/// SO_REUSEADDR ou SO_REUSEPORT a changé : la table le saura au prochain
/// conflit. Sous le `Mutex`.
pub fn reutilisation_changee(s: &Socket, inet: &Inet) {
    if let Some(t) = PORTS.verrouiller().as_mut() {
        t.reutiliser(s.numero, inet.options.reuseaddr, inet.options.reuseport);
    }
}

/// La liaison à une interface a changé (SO_BINDTODEVICE, le `rehash` d'UDP).
pub fn interface_changee(s: &Socket, interface: u32) {
    if let Some(t) = PORTS.verrouiller().as_mut() {
        t.changer_interface(s.numero, interface);
    }
}

/// Le « bouchon » d'UDP (MSG_MORE, UDP_CORK) : un datagramme qui
/// s'assemble envoi après envoi, et ne part qu'avec le dernier (le `pending`
/// d'`udp_sock`, l'`inet_cork` et la `sk_write_queue` de Linux). Dans
/// `Inet`, sous le `Mutex` : le `lock_sock` que Linux prend pour tout envoi
/// bouché, attente de la place et copie comprises (un autre fil qui envoie
/// attend son tour, et ajoute derrière). Son paquet compte dans SO_SNDBUF
/// (mesuré : SIOCOUTQ le voit grandir de chaque ajout, POLLOUT aussi).
///
/// Un écart voulu, avec une route source (IP_OPTIONS) : bouché, Linux
/// adresse le datagramme à sa destination finale (le `flowi4` du bouchon
/// garde `daddr`, pas la première étape : l'en-tête, la somme d'UDP et
/// l'erreur locale la prennent ; mesuré), quand le même envoi sans bouchon
/// part vers la première étape, comme le veut la route source. Un accident
/// de `udp_sendmsg` (le chemin bouché remplit un autre `flowi4`), qu'aucun
/// programme ne peut attendre : le nôtre part toujours vers la première
/// étape.
pub struct Bouchon {
    /// Le segment : la place de l'en-tête UDP, puis les données ; et ses
    /// `sk_buff` chez Linux (leur taille vraie, la longueur du dernier).
    paquet: Paquet,
    assemblage: Assemblage,
    /// Ce que le premier envoi a fixé (la route, les adresses, la MTU, le
    /// TTL et le TOS de ses messages de contrôle), et le port de
    /// destination (`fl4_dport`). Le port source est celui de la socket
    /// quand il part (mesuré : 0 si une déconnexion l'a rendu entre-temps).
    depart: Depart,
    port: u16,
}

/// Envoie `longueur` octets, que `remplir` copie du programme dans le
/// paquet, à la destination `nom` (la `sockaddr` de sendto ou de sendmsg ;
/// None : celle de la connexion), dans l'ordre d'`inet_sendmsg` et
/// d'`udp_sendmsg` :
///   - un port éphémère s'il le faut, avant tout (EAGAIN) ;
///   - plus de 65 535 octets : EMSGSIZE ; MSG_OOB : EOPNOTSUPP ;
///   - un bouchon déjà posé (`Bouchon`) : les octets s'y ajoutent
///     (`ajouter`), sans regarder la destination ni les messages de
///     contrôle (mesuré : une adresse de port 0, un IP_TTL de 300 passent,
///     et tout part vers la destination du premier envoi) ;
///   - la destination : moins de 16 octets, ou le port 0 : EINVAL ; une
///     autre famille qu'AF_INET ou AF_UNSPEC : EAFNOSUPPORT ; aucune, et
///     pas connectée : EDESTADDRREQ ;
///   - les messages de contrôle (`controle`, lus par l'appel : leur erreur
///     sort ici, EINVAL) ;
///   - ce que fait toute socket de datagrammes (`datagramme::preparer`) :
///     la route, l'adresse source, la MTU, l'erreur en attente, l'arrêt ;
///   - le paquet (`datagramme::faire_paquet`) : la place dans SO_SNDBUF
///     (EAGAIN, ou l'attente), les morceaux au-delà de son double
///     (ENOBUFS), le paquet (ENOBUFS), compté dans SO_SNDBUF, la copie
///     (EFAULT) ; avec MSG_ZEROCOPY par lo, les pages du programme (`pages`)
///     que Linux épingle et dont il compte la taille vraie, et son refus
///     au-delà de 17 fragments (EMSGSIZE) ;
///   - avec MSG_MORE ou UDP_CORK (`corkreq`), le bouchon se pose : le
///     paquet attend ; sinon, il part.
///
/// Rend la longueur envoyée (ou ajoutée). Une erreur après les messages de
/// contrôle (le `out:` d'`udp_sendmsg`) compte un SndbufErrors si c'est
/// ENOBUFS, ou si la socket a déjà manqué de place (`place_manquee`,
/// SOCK_NOSPACE) : Linux n'a pas d'autre compteur pour dire « la place a
/// manqué » (son commentaire), même au prix d'en compter trop.
pub fn envoyer(s: &Arc<Socket>, nom: Option<&[u8]>, longueur: usize, drapeaux: u64, controle: Result<Controle, i64>,
               pages: Option<PagesDuProgramme>, remplir: impl FnMut(usize, &mut [u8]) -> Result<(), i64>) -> Result<usize, i64> {
    const MSG_OOB: u64 = 1;
    const MSG_MORE: u64 = 0x8000;
    let mut inet = s.appels.verrouiller();
    datagramme::lier_au_besoin(s, &mut inet)?;
    if longueur > 0xFFFF {
        return Err(-EMSGSIZE);
    }
    if drapeaux & MSG_OOB != 0 {
        return Err(-EOPNOTSUPP);
    }
    let bouche = inet.options.udp_cork || drapeaux & MSG_MORE != 0;
    let envoye = if inet.bouchon.is_some() {
        ajouter(s, &mut inet, longueur, bouche, drapeaux & datagramme::MSG_PROBE != 0, drapeaux & MSG_ZEROCOPY != 0, remplir)
    } else {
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
        envoyer_vers(s, inet, (adresse, port, nom.is_none()), longueur, drapeaux, bouche, &c, pages, remplir)
    };
    if let Err(e) = envoye
        && (e == -ENOBUFS || s.place_manquee.load(Ordering::Relaxed))
    {
        MIB.udp(Compteur::SndbufErrors);
    }
    envoye
}

/// La suite d'`envoyer`, vers `adresse`:`port` (`connectee` : ceux de la
/// connexion, sans adresse donnée), sans bouchon posé. Sans MSG_MORE ni
/// UDP_CORK, le `Mutex` est lâché pendant l'attente de la place et la copie
/// (le chemin « sans verrou » d'`udp_sendmsg`), et repris pour l'en-tête ;
/// avec, il est tenu jusqu'à la pose du bouchon (`lock_sock`).
#[allow(clippy::too_many_arguments)]
fn envoyer_vers(s: &Arc<Socket>, mut inet: GardeMutex<'_, Inet>, (adresse, port, connectee): ([u8; 4], u16, bool), longueur: usize,
                drapeaux: u64, bouche: bool, c: &Controle, pages: Option<PagesDuProgramme>,
                mut remplir: impl FnMut(usize, &mut [u8]) -> Result<(), i64>) -> Result<usize, i64> {
    const MSG_DONTWAIT: u64 = 0x40;
    let d = datagramme::preparer(s, &mut inet, adresse, udp::ENTETE + longueur, drapeaux, c, connectee, format_ipv4::UDP)?;
    // MSG_PROBE : la route seulement (`preparer`) ; pas de bouchon non plus
    // (la file de Linux reste vide : `pending` revient à 0).
    if drapeaux & datagramme::MSG_PROBE != 0 {
        return Ok(longueur);
    }
    let delai = inet.options.sndtimeo;
    let non_bloquant = drapeaux & MSG_DONTWAIT != 0;
    let copier = |segment: &mut [u8]| remplir(0, &mut segment[udp::ENTETE..]);
    // L'avis compte l'en-tête UDP d'un datagramme neuf (la `length`
    // d'`__ip_append_data` : mesuré, un envoi de 0 octet prend un numéro,
    // et RLIMIT_MEMLOCK compte ses 8 octets).
    let zerocopie = if drapeaux & MSG_ZEROCOPY != 0 { Zerocopie { avis: udp::ENTETE + longueur, pages } } else { Zerocopie::AUCUN };
    if bouche {
        let (paquet, assemblage) = datagramme::faire_paquet(s, &d, true, udp::ENTETE + longueur, non_bloquant, delai, zerocopie, copier)?;
        inet.bouchon = Some(Bouchon { paquet, assemblage, depart: d, port });
        return Ok(longueur);
    }
    drop(inet);
    let (p, _) = datagramme::faire_paquet(s, &d, false, udp::ENTETE + longueur, non_bloquant, delai, zerocopie, copier)?;
    emettre(&mut s.appels.verrouiller(), &d, port, p, false)?;
    Ok(longueur)
}

/// Ajoute `longueur` octets au bouchon de la socket (`ip_append_data` sur
/// une file qui n'est pas vide), sous le `Mutex` : au-delà de ce qu'on a le
/// droit d'envoyer en tout (`Depart::permis`, avec IP_MTU_DISCOVER d'alors
/// et la MTU du premier envoi) : `trop_gros` ; un `sk_buff` de plus à
/// faire (le datagramme passe une MTU de plus : les `sk_buff` que Linux
/// enchaîne pendant qu'il bouche ont la géométrie de ses fragments, et
/// chacun coûte un `alloc_skb` et sa place dans SO_SNDBUF) quand ce que
/// tient la socket, avec ce que l'ajout a déjà pris, irait au-delà du
/// double de SO_SNDBUF : ENOBUFS ; plus de mémoire : ENOBUFS pour un
/// `sk_buff` de plus, ENOMEM sinon (les `alloc_skb` et
/// `sk_page_frag_refill` de Linux) ; la copie : EFAULT. Chaque ajout
/// compte dans SO_SNDBUF ce qu'il ajoute à la taille vraie des `sk_buff`
/// de Linux (inet::assemblage, `wmem_alloc_delta` : par lo, des fragments
/// de pages, à l'octet ; par une carte sans SG, rien tant qu'il tient dans
/// la tête de la MTU qu'a prise son dernier `sk_buff`), pas la place que le
/// tampon a prise en grandissant.
/// Ni l'attente de la place, ni l'erreur en attente, ni l'arrêt ne
/// comptent ici (mesuré : un shutdown(SHUT_WR) n'empêche ni l'ajout, ni le
/// départ ; seul le premier envoi passe par `sock_alloc_send_skb`). Une
/// erreur vide le bouchon (`udp_flush_pending_frames`) : tout ce qui
/// attendait est perdu. Sans MSG_MORE ni UDP_CORK, le datagramme part.
/// Avec MSG_PROBE (`sonde`), rien n'est ajouté ni vérifié (`ip_append_data`
/// rend 0 aussitôt), mais sans MSG_MORE ni UDP_CORK le bouchon part quand
/// même, sans ces octets-là (mesuré).
fn ajouter(s: &Arc<Socket>, inet: &mut Inet, longueur: usize, bouche: bool, sonde: bool, zerocopie: bool,
           mut remplir: impl FnMut(usize, &mut [u8]) -> Result<(), i64>) -> Result<usize, i64> {
    const ENOMEM: i64 = 12;
    let pmtudisc = inet.options.pmtudisc;
    if sonde {
        if !bouche {
            pousser(inet)?;
        }
        return Ok(longueur);
    }
    let Some(b) = inet.bouchon.as_mut() else { return Ok(0) };
    let avant = b.paquet.longueur();
    let apres = avant + longueur;
    let r = if apres + b.depart.entete() > b.depart.permis(pmtudisc) {
        let d = b.depart;
        Err(trop_gros(s, inet, &d))
    } else {
        // L'avis de MSG_ZEROCOPY, après la taille, avant la place et la copie
        // (`__ip_append_data`) ; son ENOBUFS vide le bouchon comme les autres
        // erreurs (`udp_flush_pending_frames`).
        let z = if zerocopie { super::zerocopie::au_bouchon(s, &mut b.paquet, longueur) } else { Ok(AuBouchon::Rien) };
        match z {
            Err(e) => Err(e),
            Ok(z) => {
                let r = (|| {
                    let mut a = b.assemblage;
                    let avant = a.nombre();
                    let permis = |x: usize| s.envois.as_ref().is_none_or(|r| r.morceau_permis(x));
                    let Ok(vraie) = a.ajouter(longueur, 0, bouche, permis) else { return Err(datagramme::jete(-ENOBUFS)) };
                    let nouveaux = a.nombre() > avant;
                    match b.paquet.agrandir(longueur) {
                        None => Err(datagramme::jete(if nouveaux { -ENOBUFS } else { -ENOMEM })),
                        Some(o) => match remplir(0, o) {
                            Err(e) => Err(datagramme::jete(e)),
                            Ok(()) => {
                                b.paquet.retenir_en_plus(vraie);
                                b.paquet.poser_assemblage(&a);
                                b.assemblage = a;
                                Ok(longueur)
                            }
                        },
                    }
                })();
                super::zerocopie::apres_le_bouchon(s, &mut b.paquet, z, r.is_ok());
                r
            }
        }
    };
    if r.is_err() {
        inet.bouchon = None;
    } else if !bouche {
        // Ce que le départ refuse (`udp_send_skb`) sort de l'envoi qui pousse.
        pousser(inet)?;
    }
    r
}

/// Le bouchon de la socket part, s'il y en a un (`udp_push_pending_frames`) :
/// la fin d'un envoi sans MSG_MORE ni UDP_CORK, UDP_CORK retiré, la fin
/// d'un sendfile (`fin_d_episse`). Sous le `Mutex`. Rend ce que refuse son
/// départ (`emettre`) ; UDP_CORK retiré et la fin d'un sendfile ne le disent à
/// personne.
fn pousser(inet: &mut Inet) -> Result<(), i64> {
    match inet.bouchon.take() {
        Some(b) => emettre(inet, &b.depart, b.port, b.paquet, true),
        None => Ok(()),
    }
}

/// Le segment `p` (la place de l'en-tête UDP, puis les données) part vers
/// `d`, au port `port` (`udp_send_skb`), sous le `Mutex` : l'en-tête IPv4
/// d'alors (`Depart::envoi`), l'en-tête UDP (le port de la socket d'alors)
/// et sa somme, sur tout le segment ; avec SO_NO_CHECK d'alors, aucune
/// (`sk_no_check_tx` : 0, CHECKSUM_NONE ; mesuré, une socket brute). Par lo,
/// un datagramme qui n'a pas été bouché (`bouche` : MSG_MORE ou UDP_CORK)
/// n'a que la somme partielle : lo « sait » la finir, et personne ne la
/// vérifie à l'arrivée (CHECKSUM_PARTIAL, `udp4_hwcsum`). Un bouché a la
/// sienne entière, même par lo (mesuré), que l'arrivée vérifie et que rend
/// IP_CHECKSUM (`Contexte::somme_faite`) : `__ip_append_data` ne laisse la
/// somme à la carte que pour un datagramme fait d'un seul envoi sans
/// MSG_MORE, qui tient dans la MTU (celle de lo, 65 536, laisse passer tout
/// paquet IPv4, et ne change pas ici).
///
/// UDP_SEGMENT (`d.gso`, `cork->gso_size` ; mesuré sous 6.18.33 par lo, et sur le fil
/// par une socket AF_PACKET). Le datagramme est un seul `sk_buff` « paginé » (inet::assemblage),
/// que le noyau découpe plus loin en segments de `gso` octets, le dernier ce qui reste.
/// `udp_send_skb` vérifie avant tout, dans cet ordre, et sans rien compter (aucun
/// OutDiscards, `kfree_skb`), pour tout datagramme avec UDP_SEGMENT, même s'il tient en un
/// segment : un segment trop gros pour la MTU du chemin : EMSGSIZE ; plus de
/// `UDP_MAX_SEGMENTS` (128) segments : EINVAL ; SO_NO_CHECK : EINVAL. L'identifiant de
/// l'en-tête IP est pris avant (`__ip_make_skb` précède `udp_send_skb`), même pour ce
/// qui est refusé. Plus d'un segment : la somme laissée est celle de CHECKSUM_PARTIAL, du
/// seul pseudo-en-tête de la longueur TOTALE (`udp4_hwcsum`), par lo comme par une carte
/// (la découpe de l'interface refait celle de chaque segment, `Interface::emettre`) ; un seul : celle de tout
/// datagramme, sauf que par lo même un datagramme bouché garde la partielle
/// (`__ip_append_data` : `!(flags & MSG_MORE) || cork->gso_size`). Le contexte du paquet
/// dit ses segments et leur taille, pour l'interface qui le découpe ou le garde entier (lo) et pour la réception.
fn emettre(inet: &mut Inet, d: &Depart, port: u16, mut p: Paquet, bouche: bool) -> Result<(), i64> {
    let envoi = d.envoi(inet, p.longueur(), format_ipv4::UDP);
    let donnees = p.longueur() - udp::ENTETE;
    let gso = usize::from(d.gso);
    if gso != 0 {
        verifier_les_segments(d, donnees, gso, inet.options.no_check)?;
    }
    let segments = if gso != 0 && donnees > gso { donnees.div_ceil(gso) } else { 1 };
    let u = udp::Udp { source: inet.port, destination: port };
    if inet.options.no_check {
        udp::ecrire_sans_somme(p.donnees_mut(), &u);
    } else if segments > 1 || (ipv4::par_lo(&d.chemin) && (!bouche || gso != 0)) {
        udp::ecrire_partielle(p.donnees_mut(), &u, envoi.source, envoi.destination);
    } else {
        udp::ecrire(p.donnees_mut(), &u, envoi.source, envoi.destination);
        p.poser_contexte(Contexte { somme_faite: true, ..p.contexte() });
    }
    if segments > 1 {
        p.poser_contexte(Contexte { segments: segments as u16, taille_segments: d.gso, ..p.contexte() });
    }
    ipv4::emettre(d.chemin, &envoi, p);
    MIB.udp(Compteur::OutDatagrams);
    Ok(())
}

/// Ce que vérifie `udp_send_skb` d'un datagramme de `donnees` octets d'UDP envoyé avec
/// UDP_SEGMENT de `gso` octets (`emettre`) : un segment, avec les en-têtes IP et UDP, qui ne
/// passe pas la MTU du chemin (`cork->fragsize`) : EMSGSIZE, sans l'erreur locale en file
/// de IP_RECVERR (Linux ne la pose que pour une taille refusée à l'assemblage) ; plus de
/// 128 segments : EINVAL ; SO_NO_CHECK (`no_check`) : EINVAL, même pour un seul segment.
fn verifier_les_segments(d: &Depart, donnees: usize, gso: usize, no_check: bool) -> Result<(), i64> {
    if d.entete() + udp::ENTETE + donnees.min(gso) > d.mtu as usize {
        return Err(-EMSGSIZE);
    }
    if donnees > gso * MAX_SEGMENTS || no_check {
        return Err(-EINVAL);
    }
    Ok(())
}

/// `UDP_MAX_SEGMENTS` (linux/udp.h) : le plus de segments d'un seul envoi.
const MAX_SEGMENTS: usize = 128;

/// UDP_CORK (`udp_lib_setsockopt`) : posé, tout envoi bouche ; retiré, le
/// bouchon part, s'il y en a un (son erreur n'est pas rendue).
pub fn boucher(s: &Socket, oui: bool) {
    let mut inet = s.appels.verrouiller();
    inet.options.udp_cork = oui;
    if !oui {
        // (Son erreur n'est rendue à personne : `udp_lib_setsockopt`.)
        let _ = pousser(&mut inet);
    }
}

/// La fin d'un sendfile vers la socket (`udp_splice_eof`) : sans UDP_CORK,
/// le bouchon des rondes envoyées avec MSG_MORE part.
pub fn fin_d_episse(s: &Socket) {
    let mut inet = s.appels.verrouiller();
    if !inet.options.udp_cork {
        let _ = pousser(&mut inet);
    }
}

/// Le dernier close (`udp_destroy_sock`) : le bouchon est perdu, et la
/// socket quitte la table des ports, et son groupe SO_REUSEPORT même sans
/// port (`sk_destruct`).
pub fn fermer(s: &Socket) {
    let bouchon = s.appels.verrouiller().bouchon.take();
    drop(bouchon);
    if let Some(t) = PORTS.verrouiller().as_mut() {
        t.oublier(s.numero);
    }
}

/// Un datagramme UDP (`p` : le segment, en-tête compris, sans l'en-tête
/// d'IPv4, dont la réception a gardé `entete`) arrivé là où dit `lieu`
/// (ce que préparera IP_PKTINFO), pour `destination`, de `source`, dans la
/// tâche du réseau :
/// `__udp4_lib_rcv`, la somme vérifiée (fausse : jeté, sans rien dire,
/// compté), puis la socket qui le reçoit ; une diffusion à chacune de
/// celles du port. Sans socket, le segment est rendu, son en-tête remis,
/// pour l'erreur ICMP « port injoignable » (que l'appelant envoie : il a
/// l'en-tête d'IPv4).
///
/// La somme que rendra IP_CHECKSUM (la `__wsum` de Linux) : un datagramme
/// dont la somme reste à vérifier (`a_verifier` : venu par une carte, ou par
/// lo d'un envoi bouché, voir ipv4.rs, `Arrivee`) et n'est pas nulle (une somme nulle n'est pas
/// vérifiée : `skb_checksum_init_zero_check`) l'a, calculée tout de suite
/// pour un segment de 76 octets au plus (CHECKSUM_BREAK : Linux juge moins
/// cher de vérifier un petit datagramme tout de suite), sur le segment
/// entier puis réduite de celle de l'en-tête quand il est ôté
/// (`udp_csum_pull_header`, `skb_pull_rcsum`) ; plus long, sur les données
/// seules, par la lecture qui le coupe (socket.rs, `Somme`). Les deux calculs ne donnent pas toujours la
/// même valeur pour les mêmes données (des données nulles : 0xFFFFFFFF,
/// puis 0) : comme chez Linux.
///
/// Jamais dans le cadre de qui l'appelle (`ipv4::livrer`) : il grossirait de ses
/// variables, et un segment TCP, qui passe par lui, les porterait sous toute sa
/// suite (les piles du noyau : 96 octets, mesuré).
#[inline(never)]
pub fn recevoir(lieu: ipv4::Lieu, source: [u8; 4], destination: [u8; 4], entete: &ipv4::EnteteRecu, diffusion: bool, a_verifier: bool,
                mut p: Paquet) -> Result<(), Paquet> {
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
        // Plus long, et pour une socket, Linux le jette à la lecture, qui compte une perte pour
        // elle (`__sk_queue_drop_skb`) : nous, à l'arrivée, comme les compteurs.
        Err(Erreur::Somme) if diffusion && u16::from_be_bytes([p.donnees()[4], p.donnees()[5]]) > 76 => {
            let o = p.donnees();
            let ports = (u16::from_be_bytes([o[0], o[1]]), u16::from_be_bytes([o[2], o[3]]));
            let mut sockets = 0;
            if let Some(t) = PORTS.verrouiller().as_ref() {
                t.pour_chaque_diffusion(source, ports.0, destination, ports.1, lieu.interface, |s| {
                    if super::multidiffusion::permet(s, destination, source, lieu.interface) {
                        sockets += 1;
                        s.pertes.fetch_add(1, Ordering::Relaxed);
                    }
                });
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
                let o = p.donnees();
                let longueur = u16::from_be_bytes([o[4], o[5]]) as usize;
                if longueur > 76 {
                    let ports = (u16::from_be_bytes([o[0], o[1]]), u16::from_be_bytes([o[2], o[3]]));
                    // La recherche de Linux, avec le paquet : le programme d'un groupe
                    // le voit sans son en-tête, coupé à la longueur d'UDP comme le
                    // chemin ordinaire (`pskb_trim_rcsum`, avant la somme) : sans les
                    // octets que le paquet IP porte après lui. (`udp::lire` a vérifié
                    // la longueur avant la somme : au moins l'en-tête, au plus le paquet.)
                    let _ = p.retirer_entete(udp::ENTETE);
                    p.couper(longueur - udp::ENTETE);
                    let s = trouver(&p, source, ports.0, destination, ports.1, lieu);
                    if let Some(s) = s {
                        s.pertes.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            MIB.udp(Compteur::InErrors);
            return Ok(());
        }
    };
    let longueur = charge.len();
    let segment = &p.donnees()[..udp::ENTETE + longueur];
    // Un datagramme que lo a gardé entier (UDP_SEGMENT, `Contexte::segments`) n'a que la
    // somme partielle de l'émetteur (chaque socket le découpe : `deposer_gso`).
    let gso = p.contexte().segments > 1;
    let somme = if gso || !a_verifier || segment[6..8] == [0, 0] {
        Somme::Aucune
    } else if segment.len() <= 76 {
        Somme::Calculee(somme_linux_moins(somme_linux(segment), somme_linux(&segment[..udp::ENTETE])))
    } else {
        Somme::ALaLecture
    };
    let _ = p.retirer_entete(udp::ENTETE);
    p.couper(longueur);
    // Ce que portait le `sk_buff`, de l'en-tête IP au bout (`skb_condense`).
    let longueur_ip = format_ipv4::ENTETE + entete.longueur_options as usize + udp::ENTETE + longueur;
    let arrivee = Arrivee { source, port: u.source, destination, port_destination: u.destination, lieu, entete: *entete, somme, longueur_ip, seul: true };
    if diffusion {
        // Une copie pour chacune, déposée sous le verrou de la table (son
        // ordre permet de prendre ensuite celui de la file d'une socket) ;
        // une copie ratée (le `skb_clone` d'`__udp4_lib_mcast_deliver`) est
        // comptée comme une file pleine. Pour un groupe, seulement celles
        // que leurs adhésions laissent le prendre, de cette source, arrivé
        // par cette interface (`__udp_is_mcast_sock` : `ip_mc_sf_allow`).
        // Aucune socket : IgnoredMulti. Pour plus d'une, Linux leur donne des clones du
        // `sk_buff`, partagés : aucun ne se condense (`skb_cloned`).
        let mut sockets = 0;
        if let Some(t) = PORTS.verrouiller().as_ref() {
            let mut prenantes = 0;
            t.pour_chaque_diffusion(source, u.source, destination, u.destination, lieu.interface, |s| {
                if super::multidiffusion::permet(s, destination, source, lieu.interface) {
                    prenantes += 1;
                }
            });
            let arrivee = Arrivee { seul: prenantes == 1, ..arrivee };
            t.pour_chaque_diffusion(source, u.source, destination, u.destination, lieu.interface, |s| {
                if !super::multidiffusion::permet(s, destination, source, lieu.interface) {
                    return;
                }
                sockets += 1;
                if gso {
                    return deposer_gso(s, &p, &arrivee, lieu.carte);
                }
                // La copie d'abord, puis le filtre de la socket, sur l'original :
                // la copie n'a que la charge, sans les en-têtes qu'il peut lire.
                match Paquet::copie(p.donnees()) {
                    Some(mut copie) => match filtrer(s, &p, lieu.carte, arrivee.somme) {
                        Some((n, somme)) => {
                            copie.poser_contexte(p.contexte());
                            copie.couper(n);
                            deposer(s, copie, &Arrivee { somme, ..arrivee }, 0)
                        }
                        None => jete_par_le_filtre(s),
                    },
                    None => {
                        s.pertes.fetch_add(1, Ordering::Relaxed);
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
    let s = trouver(&p, source, u.source, destination, u.destination, lieu);
    match s {
        Some(s) if gso => {
            deposer_gso(&s, &p, &arrivee, lieu.carte);
            Ok(())
        }
        Some(s) => {
            match filtrer(&s, &p, lieu.carte, arrivee.somme) {
                Some((n, somme)) => {
                    p.couper(n);
                    deposer(&s, p, &Arrivee { somme, ..arrivee }, 0);
                }
                None => jete_par_le_filtre(&s),
            }
            Ok(())
        }
        None => {
            MIB.udp(Compteur::NoPorts);
            let _ = p.ajouter_entete(udp::ENTETE);
            Err(p)
        }
    }
}

/// La socket qui reçoit le datagramme `p` (sa charge, son en-tête retiré) de
/// `source`:`port_source` pour `destination`:`port`, arrivé là où dit `lieu`
/// (`__udp4_lib_lookup_skb`, inet::ports) : le programme d'un groupe
/// SO_REUSEPORT le voit (filtre.rs, `index_ip`), et le hachage du flux ne
/// se calcule que s'il sert.
fn trouver(p: &Paquet, source: [u8; 4], port_source: u16, destination: [u8; 4], port: u16, lieu: ipv4::Lieu)
           -> Option<Arc<Socket>> {
    let hachage = || hachage_du_flux(destination, port, source, port_source);
    let programme = |f: &Arc<Filtre>| filtre::index_ip(f, p, udp::ENTETE, false, lieu.carte);
    // UNIPROCESSEUR : le processeur qui cherche, le seul qui tourne : le 0.
    let c = Choix { ici: 0, processeur: &processeur_de, hachage: &hachage, programme: Some(&programme) };
    PORTS.verrouiller().as_ref().and_then(|t| t.trouver(source, port_source, destination, port, lieu.interface, &c))
}

/// Le filtre de la socket `s` (filtre.rs), s'il en a un, sur le datagramme `p`
/// (sa charge, son en-tête juste devant) arrivé par la carte `carte`
/// (`udp_queue_rcv_one_skb`, `sk_filter_trim_cap` : au moins l'en-tête, 8 octets ;
/// la charge commence après lui) : None, jeté ; sinon les octets de charge
/// gardés, et sa somme (voir `recevoir`). Avec un filtre, Linux l'achève avant lui
/// (`udp_lib_checksum_complete`), sur le segment entier, et la coupe ne la change
/// pas (`pskb_trim` ne touche pas à `skb->csum`) : celle d'un datagramme qui
/// l'aurait eue à la lecture (`Somme::ALaLecture`) est calculée ici, comme celle
/// d'un petit datagramme. Avant de le déposer, donc avant que la socket ne note le
/// processeur qui l'a reçu (`__udp_queue_rcv_skb`, après le filtre). À part, comme
/// celui de TCP (tcp.rs, `filtrer`) : son cadre de pile, et celui de l'interprète,
/// ne pèsent pas sur la réception d'une socket sans filtre.
#[inline(never)]
fn filtrer(s: &Socket, p: &Paquet, carte: inet::filtre::Carte, somme: Somme) -> Option<(usize, Somme)> {
    let Some(f) = filtre::de(s) else { return Some((p.longueur(), somme)) };
    let somme = match somme {
        Somme::ALaLecture => {
            let (o, d, ..) = p.pour_filtre(udp::ENTETE)?;
            let segment = &o[d..];
            Somme::Calculee(somme_linux_moins(somme_linux(segment), somme_linux(&segment[..udp::ENTETE])))
        }
        autre => autre,
    };
    match filtre::passer_ip(&f, p, udp::ENTETE, udp::ENTETE, carte, udp::ENTETE as u32) {
        Verdict::Jeter => None,
        Verdict::Garder(n) => Some((n - udp::ENTETE, somme)),
    }
}

/// Un datagramme que le filtre de `s` a jeté : une perte pour elle, une erreur
/// d'UDP (mesuré).
fn jete_par_le_filtre(s: &Socket) {
    s.pertes.fetch_add(1, Ordering::Relaxed);
    MIB.udp(Compteur::InErrors);
}

/// D'où vient un datagramme reçu, et ce qu'en garde la file avec lui.
#[derive(Clone, Copy)]
struct Arrivee {
    source: [u8; 4],
    port: u16,
    destination: [u8; 4],
    port_destination: u16,
    lieu: ipv4::Lieu,
    entete: ipv4::EnteteRecu,
    somme: Somme,
    /// Ce que portait le `sk_buff` arrivé, de l'en-tête IP au bout, et s'il va
    /// à une seule socket (sinon, partagé, il ne se condense pas).
    longueur_ip: usize,
    seul: bool,
}

/// Le datagramme `p` dans la file de la socket `s`, IP_PKTINFO préparé si
/// elle l'a à cet instant (`udp_queue_rcv_one_skb`, `ipv4_pktinfo_prepare` :
/// posé plus tard, la lecture dira l'interface 0 et l'adresse 0.0.0.0). Une
/// socket connectée note le processeur qui l'a reçu, même si sa file le
/// refuse (`__udp_queue_rcv_skb` : SO_INCOMING_CPU) ; une qui ne l'est pas
/// reçoit de tout le monde, et Linux ne le note pas (mesuré : -1). `gso` : la taille des
/// segments d'un datagramme que lo a gardé entier pour une socket qui a UDP_GRO (0 : un
/// datagramme ordinaire, ou un segment seul).
fn deposer(s: &Socket, p: Paquet, a: &Arrivee, gso: u16) {
    if s.connectee.load(Ordering::Relaxed) {
        s.arrivee_ici();
    }
    let taille = p.taille_vraie();
    // S'il se condense (socket.rs, `deposer`) : ce qu'il garde après le filtre de la
    // socket, de l'en-tête IP au bout. Coupé par ce filtre, il l'a déjà fait, même dans une
    // file vide (`___pskb_trim` finit par `skb_condense` ; partagé, il a d'abord été
    // recopié, `pskb_expand_head`).
    let gardee = format_ipv4::ENTETE + a.entete.longueur_options as usize + udp::ENTETE + p.longueur();
    let condensee = assemblage::condensee(taille, p.contexte().tete, a.longueur_ip, gardee);
    let (taille, condensee) = if gardee < a.longueur_ip {
        (condensee, condensee)
    } else if a.seul {
        (taille, condensee)
    } else {
        (taille, taille)
    };
    let pktinfo = if s.pktinfo.load(Ordering::Relaxed) { (a.lieu.interface, a.lieu.reponse) } else { (0, format_ipv4::AUCUNE) };
    let d = Datagramme {
        regarde: false, paquet: p, source: a.source, port: a.port, destination: a.destination, pktinfo,
        entete: a.entete, port_destination: a.port_destination, somme: a.somme, taille, condensee, gso, pertes: 0,
    };
    // `__udp_queue_rcv_skb` : la file pleine (RcvbufErrors) ou notre manque de mémoire
    // (MemErrors), avec InErrors ; la mémoire de la machine qui refuse n'en compte aucun
    // (`Rejet::Reserve` : la perte de la socket, déjà comptée, est tout ce que 6.18 en dit).
    if let Err(r) = s.deposer(d, Admission::Udp) {
        match r {
            Rejet::Pleine => MIB.udp(Compteur::RcvbufErrors),
            Rejet::Memoire => MIB.udp(Compteur::MemErrors),
            Rejet::Reserve => return,
        }
        MIB.udp(Compteur::InErrors);
    }
}

/// Un `sk_buff` GSO d'UDP (UDP_SEGMENT : lo l'a gardé entier, `p` ; sa charge visible, ses
/// en-têtes IP et UDP derrière, sa taille de segment dans son contexte) arrive à la socket `s`
/// (`udp_queue_rcv_skb`). La somme et la recherche de la socket se sont faites une fois, sur
/// le tout (`__udp4_lib_rcv`) ; le reste est par socket :
///   - sans UDP_GRO (`udp_unexpected_gso`), `udp_rcv_segment` le découpe : un datagramme
///     par segment (le dernier ce qui reste), chacun un `sk_buff` neuf (`skb_segment` : une
///     tête de 960 octets avec ses en-têtes, `inet::assemblage::segment_gso`, ses octets en
///     pages) à l'en-tête IP de sa longueur et d'un identifiant de plus, qui passe le filtre
///     de la socket, la file de la réception, et compte ses InDatagrams à sa lecture ;
///   - avec UDP_GRO, il reste entier : un seul datagramme, de tous ses octets, que lit un
///     seul `recvmsg`, avec la taille des segments en message de contrôle
///     (`Datagramme::gso`) ; son filtre ne passe qu'une fois, sur le tout.
/// La mémoire manque pour une copie. Découpé (`udp_rcv_segment`), Linux fait tous les
/// segments d'un coup (`__skb_gso_segment`) : s'il n'y arrive pas, il jette le `sk_buff`
/// entier et compte autant de pertes de la socket et d'InErrors qu'il avait de segments
/// (`gso_segs`), sans RcvbufErrors (la file n'est pas pleine) ; nous de même, toutes les
/// copies d'abord, aucun segment déposé tant que la dernière n'est pas faite. Gardé
/// entier (UDP_GRO), Linux n'a rien à copier : la copie qui manque de place est notre
/// manque de mémoire à nous, et se compte comme celui de `deposer` (MemErrors, InErrors).
/// (Rien dans nos essais ne fait manquer la mémoire à cet endroit : comme pour la coupe d'une
/// tranche de TCP, il y faudrait une injection de panne d'allocation.)
fn deposer_gso(s: &Socket, p: &Paquet, a: &Arrivee, carte: inet::filtre::Carte) {
    let c = p.contexte();
    let gso = usize::from(c.taille_segments).max(1);
    let charge = p.longueur();
    if s.gro.load(Ordering::Relaxed) {
        let Some(mut entier) = copie_avec_en_tetes(p, 0, charge, 0) else {
            s.pertes.fetch_add(1, Ordering::Relaxed);
            MIB.udp(Compteur::MemErrors);
            MIB.udp(Compteur::InErrors);
            return;
        };
        // La taille vraie de l'émetteur (960 et tous les octets, `inet::assemblage`), la classe de
        // sa tête, et ses segments : ce que garde le `sk_buff` que lo a livré.
        entier.poser_contexte(c);
        match filtrer(s, &entier, carte, Somme::Aucune) {
            Some((n, somme)) => {
                entier.couper(n);
                deposer(s, entier, &Arrivee { somme, ..*a }, gso as u16);
            }
            None => jete_par_le_filtre(s),
        }
        return;
    }
    // La taille de l'en-tête IP, options comprises : de l'en-tête de réseau noté à celui d'UDP.
    let ip = p.pour_filtre(udp::ENTETE).map_or(0, |(_, d, r, _)| d - r);
    let n = charge.div_ceil(gso);
    // Toutes les copies d'abord (la place du tableau, puis chaque segment) : un échec rend
    // les segments déjà faits avec le tableau, et le `sk_buff` est perdu en entier.
    let perdus = |s: &Socket| {
        s.pertes.fetch_add(n as u32, Ordering::Relaxed);
        MIB.udp_de(Compteur::InErrors, n as u64);
    };
    let Ok(mut segments) = faillible::avec_capacite::<Paquet>(n) else { return perdus(s) };
    for k in 0..n {
        let debut = k * gso;
        let Some(mut segment) = copie_avec_en_tetes(p, debut, (debut + gso).min(charge), k as u16) else { return perdus(s) };
        segment.poser_contexte(Contexte { segments: 0, taille_segments: 0, tete: 1, ..c });
        segment.poser_taille_vraie(assemblage::segment_gso(ip, segment.longueur()));
        segments.ajouter_dans_la_place(segment);
    }
    for mut segment in segments {
        let ici = Arrivee { longueur_ip: ip + udp::ENTETE + segment.longueur(), seul: true, ..*a };
        match filtrer(s, &segment, carte, Somme::Aucune) {
            Some((n, somme)) => {
                segment.couper(n);
                deposer(s, segment, &Arrivee { somme, ..ici }, 0);
            }
            None => jete_par_le_filtre(s),
        }
    }
}

/// Une copie du datagramme `p` (sa charge visible, ses en-têtes IP et UDP derrière, comme
/// `recevoir` les laisse) réduite aux octets [`debut`, `fin`) de sa charge : un `sk_buff` neuf,
/// ses en-têtes IP et UDP devant, notés (un filtre les voit, `Paquet::pour_filtre`), sa charge
/// seule visible. L'en-tête IP a la longueur de la copie, l'identifiant de l'original plus `k`
/// (le `id++` d'`inet_gso_segment`), et sa somme ; celui d'UDP, la longueur de la copie. None :
/// plus de mémoire.
fn copie_avec_en_tetes(p: &Paquet, debut: usize, fin: usize, k: u16) -> Option<Paquet> {
    let (o, d, r, _) = p.pour_filtre(udp::ENTETE)?;
    let ip = o.get(r..d)?;
    let udp_entete = o.get(d..d + udp::ENTETE)?;
    let charge = p.donnees().get(debut..fin)?;
    let total = ip.len() + udp::ENTETE + charge.len();
    let mut s = Paquet::vide(total)?;
    let t = s.ajouter_fin(total)?;
    let (t_ip, reste) = t.split_at_mut(ip.len());
    t_ip.copy_from_slice(ip);
    reste[..udp::ENTETE].copy_from_slice(udp_entete);
    reste[udp::ENTETE..].copy_from_slice(charge);
    reste[4..6].copy_from_slice(&((udp::ENTETE + charge.len()) as u16).to_be_bytes());
    let mut h = format_ipv4::lire_cite(t_ip).ok()?;
    h.longueur = total as u16;
    h.identifiant = h.identifiant.wrapping_add(k);
    format_ipv4::ecrire(t_ip, &h);
    s.noter_reseau();
    s.retirer_entete(ip.len())?;
    s.retirer_entete(udp::ENTETE)?;
    Some(s)
}

/// Le `sk_buff` GSO d'UDP `p` (UDP_SEGMENT : une TRAME, l'en-tête de liaison, l'en-tête IP, celui
/// d'UDP, puis ses octets, avec `Contexte::segments` et `taille_segments`) découpé en une trame par
/// segment, comme `validate_xmit_skb` le fait au départ d'une interface qui ne le prend pas entier
/// (`skb_gso_segment`, `__udp_gso_segment`, `skb_segment`). Chaque segment garde les en-têtes de `p` :
/// la liaison telle quelle, IP à la longueur du segment avec un identifiant de plus que le précédent
/// (`inet_gso_segment` sans `fixedid` ; la somme de l'en-tête refaite), UDP à la longueur du segment
/// avec sa somme, la partielle de CHECKSUM_PARTIAL par lo (que personne ne vérifie : `gso_reset_checksum`)
/// ou l'entière, refaite sur ses seuls octets, par une carte qui n'en sait pas faire
/// (`gso_make_checksum`) ; puis ses octets (le dernier segment porte ce qui reste). `par_lo` dit aussi
/// la forme de leur taille vraie : lo sait les fragments de pages (960 et les octets), une carte non
/// (une tête pour tout : `assemblage::segment_sans_sg`).
///
/// Ce que `p` portait à part ses octets : la demande d'horodatage va au premier segment (SND :
/// `skb_shinfo(seg)->tskey` recopié par `__udp_gso_segment`), la retenue de SO_SNDBUF à chacun (la
/// somme de leurs tailles vraies, `sum_truesize` ; celle du paquet entier est rendue avec lui,
/// `p` est consommé), l'avis de MSG_ZEROCOPY au dernier (il vient quand le dernier est fini).
/// Comme Linux (la liste est faite avant que le pilote en prenne un), tout ou rien : None, plus de
/// mémoire pour un segment, le paquet est perdu.
pub fn decouper_gso(mut p: Paquet, par_lo: bool) -> Option<Vec<Paquet>> {
    let c = p.contexte();
    let gso = usize::from(c.taille_segments).max(1);
    let o = p.donnees();
    let h = format_ipv4::lire_cite(o.get(ethernet::ENTETE..)?).ok()?;
    let udp_debut = ethernet::ENTETE + h.longueur_entete;
    let debut_charge = udp_debut + udp::ENTETE;
    let charge = o.get(debut_charge..)?;
    let u = udp::Udp { source: u16::from_be_bytes([o[udp_debut], o[udp_debut + 1]]), destination: u16::from_be_bytes([o[udp_debut + 2], o[udp_debut + 3]]) };
    let n = charge.len().div_ceil(gso);
    let mut segments: Vec<Paquet> = faillible::avec_capacite(n).ok()?;
    for k in 0..n {
        let morceau = &charge[k * gso..];
        let morceau = &morceau[..morceau.len().min(gso)];
        let total = debut_charge + morceau.len();
        let mut s = Paquet::vide(total)?;
        let t = s.ajouter_fin(total)?;
        t[..debut_charge].copy_from_slice(&o[..debut_charge]);
        t[debut_charge..].copy_from_slice(morceau);
        let (avant, udp_segment) = t.split_at_mut(udp_debut);
        if par_lo {
            udp::ecrire_partielle(udp_segment, &u, h.source, h.destination);
        } else {
            udp::ecrire(udp_segment, &u, h.source, h.destination);
        }
        let ip = Ipv4 { longueur: (h.longueur_entete + udp::ENTETE + morceau.len()) as u16, identifiant: h.identifiant.wrapping_add(k as u16), ..h };
        format_ipv4::ecrire(&mut avant[ethernet::ENTETE..], &ip);
        s.poser_contexte(Contexte { segments: 0, taille_segments: 0, ..c });
        s.poser_taille_vraie(if par_lo {
            assemblage::segment_gso(h.longueur_entete, morceau.len())
        } else {
            assemblage::segment_sans_sg(h.longueur_entete, morceau.len())
        });
        segments.ajouter_dans_la_place(s);
    }
    let mut demande = p.prendre_demande();
    let retenue = p.retenue().cloned();
    let avis = p.prendre_avis();
    for (k, s) in segments.iter_mut().enumerate() {
        if let Some(r) = &retenue {
            s.attacher(r, 0);
        }
        if let Some(d) = demande.take().filter(|_| k == 0) {
            s.poser_demande(d);
        }
    }
    if let (Some(a), Some(dernier)) = (avis, segments.last_mut()) {
        dernier.poser_avis(a);
    }
    Some(segments)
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
        // La fragmentation nécessaire : retenue pour la route par `apprendre_si_mtu` ;
        // une erreur fatale, sauf avec IP_PMTUDISC_DONT.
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
    // La socket d'une erreur : cherchée par l'interface qui l'a reçue (le
    // `skb->dev` d'`__udp4_lib_err`), pas par celle de sa route (TCP et ping
    // prennent celle-là).
    // Sans le paquet (`__udp4_lib_err` : `skb` nul) : le programme d'un groupe
    // n'est pas passé, le hachage choisit.
    let (locale, distante) = (i.source, i.destination);
    let hachage = || hachage_du_flux(locale, port_source, distante, port_destination);
    // UNIPROCESSEUR : le processeur qui cherche, le seul qui tourne : le 0.
    let c = Choix { ici: 0, processeur: &processeur_de, hachage: &hachage, programme: None };
    let Some(s) = PORTS.verrouiller().as_ref()
        .and_then(|t| t.trouver(i.destination, port_destination, i.source, port_source, e.interface, &c)) else {
        return MIB.icmp(inet::snmp::Icmp::InErrors);
    };
    apprendre_si_mtu(e);
    let Some((errno, fatale)) = convertir(e.genre, e.code, fragmentation_dite(&s)) else { return };
    signaler(&s, e, errno, fatale, port_destination, udp::ENTETE);
}

/// « Fragmentation nécessaire », pour un paquet d'une socket qu'on a retrouvée :
/// sa route retient la MTU (`ipv4_sk_update_pmtu`).
pub fn apprendre_si_mtu(e: &ErreurRecue) {
    use formats::reseau::icmp;
    if e.genre == icmp::INJOIGNABLE && e.code == icmp::FRAGMENTATION {
        ipv4::apprendre_mtu(e.interne.destination, e.info);
    }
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
/// de la copie, ce que lira le programme. Avec IP_RECVERR_RFC4884, l'erreur
/// en file dit aussi où y commencent les extensions du message (RFC 4884,
/// `ip_icmp_error`), comptées dans ce que lit le programme.
pub fn signaler(s: &Socket, e: &ErreurRecue, errno: i32, fatale: bool, port: u16, debut: usize) {
    if !s.recverr.load(Ordering::Relaxed) {
        if !fatale || !s.connectee.load(Ordering::Relaxed) {
            return;
        }
    } else {
        let entetes = e.interne.longueur_entete + debut;
        let charge = e.origine.get(entetes..).unwrap_or(&[]);
        let ee_data = if s.rfc4884.load(Ordering::Relaxed) {
            formats::reseau::icmp::extensions_rfc4884(e.message, entetes).map_or(0, |x| x.ee_data())
        } else {
            0
        };
        if let Some(donnees) = Paquet::copie(charge) {
            if s.mettre_en_file(ErreurEnFile {
                errno, origine: socket::ORIGINE_ICMP, genre: e.genre, code: e.code, info: e.info, ee_data,
                adresse: e.interne.destination, port, emetteur: e.emetteur, interface: e.interface,
                arrivee: e.destination, entete: *e.entete, somme: somme_linux(e.message), horodatage: e.horodatage, donnees, taille: e.taille,
                stats: false,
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

/// La socket UDP de numéro `n`, si elle est liée (pour lui rendre sa place :
/// datagramme::place_rendue).
pub fn par_numero(n: u64) -> Option<Arc<Socket>> {
    let mut trouvee = None;
    if let Some(t) = PORTS.verrouiller().as_ref() {
        t.pour_chaque(|s| {
            if s.numero == n {
                trouvee = Some(s.clone());
            }
        });
    }
    trouvee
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
