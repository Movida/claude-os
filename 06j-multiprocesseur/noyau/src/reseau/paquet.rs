//! Les paquets : une trame et ses en-têtes, dans un tampon du noyau (le
//! `sk_buff` de Linux).
//!
//! Un paquet traverse les étages de la pile sans être recopié : à
//! l'émission, chaque étage AJOUTE son en-tête devant (UDP, puis IP, puis
//! Ethernet), dans une MARGE laissée libre en tête du tampon (le
//! `skb_reserve` de Linux) ; à la réception, chaque étage RETIRE le sien
//! (le `skb_pull`) et passe le reste au suivant. Le tampon, et ses bornes
//! (début et fin des données).
//!
//! Tout ce qui le fabrique peut échouer sans paniquer : une trame reçue du
//! dehors, une rafale qui épuise la mémoire, ne doivent jamais arrêter le
//! noyau (`try_reserve`). Les bornes sont vérifiées à chaque ajout et à
//! chaque retrait : un en-tête plus long que ce qui reste est une erreur,
//! jamais une lecture hors du tampon.
//!
//! Les octets de tous les paquets vivants sont comptés (`vivants`) : le
//! lanceur les montre quand « memoire rendue » échoue, pour qu'un écart
//! dise tout de suite s'il vient d'une file du réseau.

use super::horodatage::Demande;
use super::zerocopie::Avis;
use crate::attente::FileAttente;
use crate::faillible;
use crate::partage::Arc;
use crate::sondage::{POLLOUT, POLLWRBAND, POLLWRNORM};
use inet::tcp as itcp;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// Les octets des tampons de tous les paquets vivants.
static VIVANTS: AtomicUsize = AtomicUsize::new(0);

/// Les octets des tampons de tous les paquets vivants.
pub fn vivants() -> usize {
    VIVANTS.load(Ordering::Relaxed)
}

/// La marge laissée devant les données d'un paquet à émettre : de quoi
/// ajouter les en-têtes d'UDP (8 octets), d'IPv4 (20 à 60) et d'Ethernet
/// (14) sans recopier.
pub const MARGE: usize = 96;

/// Ce que Linux ajoute à la taille des données pour la « taille vraie »
/// d'un paquet, celle que comptent ses files (celle des voisins, celles des
/// sockets) : son `sk_buff` (256 octets) et sa `skb_shared_info` (320).
pub const SURCOUT: usize = 576;

/// La taille vraie d'un `sk_buff` de Linux sans données (`alloc_skb(0)`) :
/// sa tête vient du petit cache `skb_small_head_cache` (dont la taille,
/// `SKB_SMALL_HEAD_CACHE_SIZE`, dépend de la configuration : 704 octets,
/// `skb_shared_info` comprise, dans le noyau de référence), plus le `sk_buff`
/// (256) : 960, mesuré (SO_MEMINFO). Pas `SURCOUT` : Linux ne fait jamais de
/// tête plus petite que ce cache. C'est ce que compte une entrée d'horodatage
/// sans octets (OPT_TSONLY, horodatage.rs), un avis de MSG_ZEROCOPY
/// (zerocopie.rs), et la tête de tout `sk_buff` de TCP, dont les octets sont
/// dans des pages à part.
pub const TAILLE_VIDE: usize = 960;

/// Ce qu'une socket a encore en route, dans les files d'en bas (la file de la
/// carte, celle des voisins) : le `sk_wmem_alloc` de Linux. Chaque paquet
/// qu'elle envoie y compte, à sa taille vraie, depuis sa création jusqu'à ce
/// qu'il soit libéré (`skb_set_owner_w`, puis son destructeur) : quand la
/// carte a fini de l'émettre (sa case reprise), quand lo l'orpheline
/// (`skb_orphan`), quand il est jeté (la file du voisin pleine, la
/// résolution échouée, la petite file de la carte pleine). Deux usages :
///   - une socket de datagrammes (UDP, ping : `pour_datagrammes`) y est
///     bornée par SO_SNDBUF (`sock_alloc_send_pskb`) : ce qui attend un
///     voisin muet compte jusqu'à l'échec de la résolution, et c'est là
///     qu'un programme doit attendre, plutôt que remplir la file sans fin ;
///   - TCP (`new`) y lit ce que la carte a encore de lui, avec ses
///     TSQ_THROTTLED (inet::tcp::carte dit à quoi ils servent) : la fin
///     d'émission rappelle une socket étranglée.
///
/// Choix de conception :
///   - un `Arc` à part, partagé par la socket et ses paquets, plutôt que le
///     paquet qui tiendrait la socket elle-même comme chez Linux : notre
///     partie d'une socket TCP (la `Possession`) ne connaît pas son
///     `Arc<Socket>`, et un paquet encore dans la file d'un voisin ou dans
///     la carte ne doit pas faire durer une socket fermée (son port, sa file
///     de réception), seulement ce petit compte. Il garde ce qu'il faut pour
///     rendre la place sans elle : son numéro, et pour une socket de
///     datagrammes une copie de SO_SNDBUF et sa file d'attente ;
///   - le paquet compte jusqu'à la fin d'émission, comme dans le virtio_net
///     de Linux, qui donne à la carte le tampon du `sk_buff` lui-même et le
///     libère quand elle a fini : notre carte recopie la trame dans une case,
///     mais le lien du paquet passe à la case jusque-là (`Proprietaire`). Ce
///     que la carte n'a pas fini est ce que TSQ veut borner ; et SO_SNDBUF
///     borne ainsi, comme chez Linux, tout ce qu'une socket de datagrammes
///     tient encore, carte comprise ;
///   - la place rendue réveille tout de suite qui attend celle d'une socket
///     de datagrammes (un envoi, poll, epoll), dans le contexte qui libère le
///     paquet, comme le `sock_wfree` de Linux : la tâche du réseau (la fin
///     d'émission, la résolution échouée, la petite file de la carte), ou le
///     programme qui envoie (les cases reprises avant la sienne, un paquet
///     jeté). Le réveil d'une file d'attente se fait sous n'importe quel
///     `Verrou` (celui de la carte, celui des voisins), comme depuis une
///     interruption. SIGIO à qui l'a vue manquer (O_ASYNC) prend, lui, les
///     verrous des processus (asynchrone.rs) : il part de la tâche du réseau
///     (datagramme::place_rendue), rappelée par une échéance tout de suite
///     comme une socket TCP (`rappeler`, le `tcp_wfree` de Linux), dont la
///     connexion ne se travaille que sous sa possession. Écarté : lui confier
///     aussi le réveil. Elle retrouve la socket par la table des ports, qu'une
///     socket déconnectée (AF_UNSPEC) d'un port automatique a quittée : un
///     envoi qui attendait dans un autre fil n'aurait jamais été réveillé.
pub struct Retenue {
    octets: AtomicUsize,
    etranglee: AtomicBool,
    /// La fin d'émission est venue pour une socket étranglée : à pousser.
    a_pousser: AtomicBool,
    /// Le plus grand numéro d'envoi que la carte ait fini.
    rendu: AtomicU64,
    /// Le numéro de la socket, pour la rappeler.
    socket: u64,
    /// Pour une socket de datagrammes (UDP, ping), sa file d'attente : une place
    /// rendue y réveille qui attend (`sock_wfree` et `sk_write_space`, voir
    /// `Proprietaire::rendre`) ; et sa limite, SO_SNDBUF (le `sk_sndbuf`, une copie
    /// de celui de la socket, que la fin d'émission lit sans elle).
    attente: Option<Arc<FileAttente>>,
    limite: AtomicUsize,
    /// La place a manqué à un envoi, ou à `poll` (SOCKWQ_ASYNC_NOSPACE) : la place
    /// rendue le dira aussi par SIGIO (O_ASYNC).
    sans_place: AtomicBool,
}

impl Retenue {
    /// Celle de la socket TCP de numéro `socket`.
    pub const fn new(socket: u64) -> Retenue {
        Retenue {
            octets: AtomicUsize::new(0), etranglee: AtomicBool::new(false), a_pousser: AtomicBool::new(false), rendu: AtomicU64::new(0),
            socket, attente: None, limite: AtomicUsize::new(0), sans_place: AtomicBool::new(false),
        }
    }

    /// Celle d'une socket de datagrammes de numéro `socket`, de file `attente`, et de
    /// SO_SNDBUF `limite`.
    pub fn pour_datagrammes(socket: u64, limite: usize, attente: Arc<FileAttente>) -> Retenue {
        Retenue { attente: Some(attente), limite: AtomicUsize::new(limite), ..Retenue::new(socket) }
    }

    /// SO_SNDBUF.
    pub fn limite(&self) -> usize {
        self.limite.load(Ordering::Relaxed)
    }

    /// SO_SNDBUF a changé (sa copie).
    pub fn poser_limite(&self, limite: usize) {
        self.limite.store(limite, Ordering::Relaxed);
    }

    /// Ce que la socket tient encore : ses paquets que la carte ou le
    /// voisin n'ont pas libérés, et le bouchon d'UDP (le `sk_wmem_alloc_get`
    /// de Linux : SIOCOUTQ).
    pub fn octets(&self) -> usize {
        self.octets.load(Ordering::Relaxed)
    }

    /// Un envoi a de la place : moins que SO_SNDBUF en route
    /// (`sock_alloc_send_pskb` ; un seul paquet peut donc le dépasser).
    pub fn place(&self) -> bool {
        self.octets.load(Ordering::SeqCst) < self.limite.load(Ordering::Relaxed)
    }

    /// `poll` dit POLLOUT : moins que la moitié de SO_SNDBUF en route
    /// (`sock_writeable`), à un octet près : `sk_wmem_alloc` naît à 1
    /// (`sk_alloc`), et c'est lui, tel quel, que Linux compare ici, quand
    /// `place` en retire cet octet (`sk_wmem_alloc_get`).
    pub fn ecriture_possible(&self) -> bool {
        self.octets.load(Ordering::SeqCst) + 1 < self.limite.load(Ordering::Relaxed) / 2
    }

    /// Un `sk_buff` de plus dans le même datagramme, qui en a déjà pris `pris`
    /// octets : au plus le double de SO_SNDBUF en route (`__ip_append_data`,
    /// qui compare aussi `sk_wmem_alloc` tel quel).
    pub fn morceau_permis(&self, pris: usize) -> bool {
        self.octets() + 1 + pris <= 2 * self.limite()
    }

    /// La place a manqué (SOCKWQ_ASYNC_NOSPACE) : la place rendue rappellera la
    /// socket même si personne n'attend dans sa file (pour SIGIO). `encore_sans_place`
    /// le revérifie après le drapeau, comme `etrangler` : le motif de Dekker avec
    /// `Proprietaire::rendre`, SeqCst des deux côtés (`place` et `ecriture_possible`
    /// lisent `octets` en SeqCst pour cela) ; la place rendue entre les deux ne
    /// voyait pas encore le drapeau, on se rappelle soi-même.
    pub fn marquer_sans_place(&self, encore_sans_place: impl FnOnce() -> bool) {
        self.sans_place.store(true, Ordering::SeqCst);
        if !encore_sans_place() && self.sans_place.swap(false, Ordering::SeqCst) {
            super::tache::armer_precis(self.socket, 0);
        }
    }

    /// Le rappel d'une socket de datagrammes est venu (la tâche du réseau) : le drapeau
    /// « sans place » effacé (asynchrone.rs garde le sien, pour SIGIO).
    pub fn rappelee(&self) {
        self.sans_place.store(false, Ordering::Relaxed);
    }

    pub fn rendu(&self) -> u64 {
        self.rendu.load(Ordering::Relaxed)
    }

    /// Le paquet de cet envoi ne partira jamais (pas de route, plus de mémoire).
    pub fn envoi_perdu(&self, numero: u64) {
        self.rendu.fetch_max(numero, Ordering::Relaxed);
    }

    /// TSQ_THROTTLED : rappeler la socket à la prochaine fin d'émission. Tout a pu
    /// être rendu avant ce drapeau : personne ne le verrait, on se rappelle soi-même.
    /// Le motif de Dekker (processeur.rs) avec `Proprietaire::rendre` : ici « je pose
    /// `etranglee`, puis je lis `octets` », là « je rends mes `octets`, puis je lis
    /// `etranglee` » ; sans SeqCst des deux côtés (un `xchg` pour l'écriture), x86
    /// laisse la lecture d'`octets` passer devant l'écriture encore dans le tampon :
    /// la socket voit encore des octets en vol, la fin d'émission ne voit pas le
    /// drapeau, personne ne rappelle la socket, et TCP attend un minuteur. C'est le
    /// `smp_mb__after_atomic()` de `tcp_small_queue_check` (« It is possible TX
    /// completion already happened before we set TSQ_THROTTLED »). Sur un seul
    /// processeur, invisible.
    pub fn etrangler(&self) {
        self.etranglee.store(true, Ordering::SeqCst);
        if self.octets.load(Ordering::SeqCst) == 0 && self.etranglee.swap(false, Ordering::SeqCst) {
            self.rappeler();
        }
    }

    /// La socket a-t-elle été rappelée ? Le drapeau reste : voir `pousse`.
    pub fn a_pousser(&self) -> bool {
        self.a_pousser.load(Ordering::Relaxed)
    }

    /// Le rappel a eu lieu : rend s'il y en avait un.
    pub fn pousse(&self) -> bool {
        self.a_pousser.swap(false, Ordering::Relaxed)
    }

    /// `tcp_wfree`, jusqu'à la file : une échéance tout de suite pour cette socket (la
    /// tâche du réseau la fera travailler, comme un minuteur).
    fn rappeler(&self) {
        self.a_pousser.store(true, Ordering::Relaxed);
        super::tache::armer_precis(self.socket, 0);
    }
}

/// Le lien d'un paquet à sa socket, jusqu'à ce que la carte l'ait fini (le `skb->sk`
/// et son destructeur) : sa taille vraie, comptée dans la `Retenue`, le numéro de
/// son envoi (TCP), et l'avis de MSG_ZEROCOPY de l'envoi dont il est le
/// datagramme (ou son dernier morceau), fini avec lui (zerocopie.rs : les
/// pages que Linux lâche quand la carte a fini, le `ubuf_info` du
/// `skb_shared_info`), ou quand le paquet est jeté (`Drop`).
pub struct Proprietaire {
    retenue: Arc<Retenue>,
    taille: usize,
    numero: u64,
    avis: Option<Box<Avis>>,
}

impl Drop for Proprietaire {
    fn drop(&mut self) {
        if let Some(a) = self.avis.take() {
            super::zerocopie::finir(a);
        }
    }
}

impl Proprietaire {
    /// La carte a fini (`tcp_wfree`, `sock_wfree`) ; ou le paquet n'attend pas
    /// (`skb_orphan`), ou il est jeté : sa place rendue, sa socket TCP rappelée
    /// si elle était étranglée ; qui attend la place d'une socket de
    /// datagrammes réveillé, et la socket rappelée si on l'a vue manquer.
    pub fn rendre(self) {
        // Son avis, après (le destructeur du `sk_buff`, puis ses pages : `Drop`).
        let r = &self.retenue;
        // SeqCst : la paire d'`etrangler` (voir là), et de `marquer_sans_place`.
        let reste = r.octets.fetch_sub(self.taille, Ordering::SeqCst) - self.taille;
        r.rendu.fetch_max(self.numero, Ordering::Relaxed);
        if r.etranglee.swap(false, Ordering::SeqCst) {
            r.rappeler();
        }
        // Une socket de datagrammes (`sock_wfree`, puis `sock_def_write_space`), quand elle a
        // assez de place pour un progrès « significatif » (moins de la moitié de SO_SNDBUF en
        // route, à l'octet près de `ecriture_possible` : « Should agree with poll ») : qui attend dans sa file est réveillé ici même ; pour SIGIO, si quelqu'un a
        // vu la place manquer, elle est rappelée dans la tâche du réseau (voir `Retenue`).
        if let Some(a) = &r.attente
            && reste + 1 < r.limite.load(Ordering::Relaxed) / 2
        {
            if a.active() {
                a.reveiller(POLLOUT | POLLWRNORM | POLLWRBAND, 0);
            }
            if r.sans_place.load(Ordering::SeqCst) {
                super::tache::armer_precis(r.socket, 0);
            }
        }
    }
}

/// La route de sortie que garde un paquet envoyé par lo (le `skb_dst` que
/// `loopback_xmit` ne lâche pas, et que relit son arrivée, ipv4.rs) :
/// l'interface par laquelle on le verra arrivé (le `rt_iif` de sa route, que
/// lit `inet_iif`), s'il est une diffusion (RTCF_BROADCAST, ou
/// RTCF_MULTICAST : à toutes les sockets de son port), et s'il est livré ici
/// (RTCF_LOCAL : faux pour un groupe que lo n'a pas, que sa route jette à
/// l'arrivée, `dst_discard`).
#[derive(Clone, Copy)]
pub struct Sortie {
    pub interface: u32,
    pub diffusion: bool,
    pub livre: bool,
}


pub struct Paquet {
    /// Son tampon, à sa taille : sa longueur est sa capacité (une `Box`, 16
    /// octets, plutôt qu'un `Vec`, 24 : voir la taille, plus bas).
    tampon: Box<[u8]>,
    /// Les bornes des données dans `tampon`. En u32 : un paquet tient dans
    /// 64 Kio et sa marge, et la place gagnée paie `liaison` et `reseau` (voir
    /// la taille, plus bas).
    debut: u32,
    fin: u32,
    /// Où commencent dans `tampon` ses en-têtes de liaison (Ethernet) et de
    /// réseau (IPv4), notés à la réception (le `mac_header` et le
    /// `network_header` du `sk_buff`), que les étages suivants ont retirés des
    /// données : ce que lit le filtre de sa socket (SKF_LL_OFF, SKF_NET_OFF,
    /// filtre.rs). AUCUN : pas noté (un paquet à émettre, une copie de la
    /// charge seule).
    liaison: u16,
    reseau: u16,
    proprietaire: Option<Proprietaire>,
    sortie: Option<Sortie>,
    /// Son contexte (`Contexte`), que gardent ses copies et ses morceaux.
    contexte: Contexte,
    /// Ce qu'un paquet de TCP venu par lo tient du `sk_buff` de l'émetteur (inet,
    /// tcp/tranches.rs, `Partage`) : son partage s'il en est le clone (`skb_cloned`), et
    /// la page des copies de ses fragments, jusqu'à sa fin.
    partage: Option<itcp::Livre>,
    /// Ce qu'il demande d'horodater en partant (SO_TIMESTAMPING,
    /// horodatage.rs) : ni ses copies, ni ses morceaux après le premier.
    /// Dans le tas : peu de paquets en ont une, et chaque `Paquet` du réseau,
    /// jusque dans les cadres de son chemin le plus profond, n'en paie ainsi
    /// qu'un pointeur.
    demande: Option<Box<Demande>>,
}

/// Ce qu'un paquet porte avec lui, hors de ses octets (onze champs du
/// `sk_buff`) :
///   - `horodatage` : l'heure de son arrivée (`tstamp`), en nanosecondes de
///     la date (CLOCK_REALTIME), posée à l'entrée de la pile (`recevoir`,
///     reseau/mod.rs : le `net_timestamp_check` de `netif_receive_skb`, et
///     de `netif_rx` pour lo) si une socket de la machine veut des heures
///     (la clé des horodatages, socket.rs, `heure_d_arrivee`) ; 0 : sans
///     heure. Un paquet que lo renvoie n'en garde aucune de son départ
///     (`loopback_xmit` : `skb_clear_tstamp`) : celle de SO_TXTIME ne
///     passe pas ;
///   - `marque` (`mark`, SO_MARK) et `priorite` (`priority`, SO_PRIORITY) :
///     ceux de l'envoi, que lo garde jusqu'au datagramme reçu (SO_RCVMARK,
///     SO_RCVPRIORITY : mesuré). Rien d'autre ne les lit chez nous : la
///     marque choisirait une route par des règles (`ip rule`), la priorité
///     une file de la carte (`pfifo_fast`), et nous n'avons ni l'une ni
///     l'autre ; reçu du dehors, un paquet n'en a pas (0) ;
///   - `hachage` : le hachage de son flux (`hash`), celui que pose la socket
///     qui l'envoie (`skb_set_hash_from_sk` : son `sk_txhash`, une connexion
///     TCP, un datagramme d'une socket connectée un jour, socket.rs), que lo
///     garde jusqu'à l'arrivée ; 0 sinon, et pour tout ce que livre une carte
///     (virtio-net ne nous le calcule pas). Seul un filtre le lit
///     (SKF_AD_RXHASH) ;
///   - `genre` : à qui allait la trame (`pkt_type`), posé à son arrivée par
///     Ethernet (`eth_type_trans`) : à nous (HOTE), à toutes les machines
///     (DIFFUSEE), à un groupe (GROUPE), ou la copie d'une diffusion que nous
///     avons envoyée (BOUCLE, `dev_loopback_xmit`). Un filtre le lit
///     (SKF_AD_PKTTYPE), et l'erreur d'un réassemblage échu, que rien ne
///     renvoie à une diffusion (ipv4.rs, `fragments_echus`) : IP et UDP trient
///     par l'adresse, pas par la trame ;
///   - `segments`, `taille_segments` : les segments qu'il porte et leur taille
///     (`gso_segs`, `gso_size`), pour un `sk_buff` de plusieurs segments que TCP
///     fait passer entier par lo (tcp.rs, `Morceau`), ou un datagramme d'UDP de
///     plusieurs segments (UDP_SEGMENT, udp.rs) qui passe entier par IP, et par
///     lo tant qu'il y tient ; 0 sinon (un seul) ;
///   - `taille_vraie` : sa taille vraie à l'émetteur (`truesize`), que lo garde
///     jusqu'à la socket qui le reçoit (le même `sk_buff`), pour les données de
///     TCP et un FIN seul, et pour un datagramme d'UDP, un écho de ping, une
///     réponse ou une erreur d'ICMP (les `sk_buff` de `__ip_append_data`,
///     inet::assemblage) ; 0 : celle de son tampon (`Paquet::taille_vraie`) ;
///   - `fragments` : les fragments de pages où sont ses octets (`nr_frags`), pour
///     les données de TCP par lo (que la fusion à l'arrivée compte, inet,
///     tcp/recus.rs) ; leurs octets sont alors hors de sa tête ;
///   - `tete` : la classe de la tête du `sk_buff` d'un datagramme assemblé
///     (`Assemblage::classe`), que lit `skb_condense` à son arrivée dans une
///     file d'UDP par lo (udp.rs) ; 0 : inconnue (rien ne se condense) ;
///   - `somme_faite` : son émetteur a calculé sa somme en entier (`ip_summed`
///     à CHECKSUM_NONE), au lieu de la laisser à lo ou à la carte
///     (CHECKSUM_PARTIAL) : un datagramme d'UDP bouché. Par lo, c'est le seul
///     dont l'arrivée vérifie la somme, et que rende IP_CHECKSUM (udp.rs,
///     `recevoir`).
#[derive(Clone, Copy, Default)]
pub struct Contexte {
    pub horodatage: u64,
    pub marque: u32,
    pub priorite: u32,
    pub hachage: u32,
    pub genre: u8,
    pub segments: u16,
    pub taille_segments: u16,
    pub taille_vraie: u32,
    pub fragments: u8,
    pub tete: u8,
    pub somme_faite: bool,
}

/// Les genres de trame (`Contexte::genre`, PACKET_* de linux/if_packet.h).
pub const HOTE: u8 = 0;
pub const DIFFUSEE: u8 = 1;
pub const GROUPE: u8 = 2;
pub const BOUCLE: u8 = 5;

/// Un en-tête pas noté (`Paquet::liaison`, `Paquet::reseau`).
const AUCUN: u16 = u16::MAX;

/// La taille d'un `Paquet`, que tout chemin du réseau garde dans ses cadres de
/// pile (lo reçoit sur la pile de qui émet : le plus profond va jusqu'à TCP,
/// sous 12 Kio) : 120 octets, au plus (son `Contexte` en prend 32 : ce que lo
/// garde d'un `sk_buff` d'UDP ou de TCP, ses segments, sa taille vraie, ses
/// fragments et la classe de sa tête, huit octets qu'aucun champ ne pouvait
/// céder ; les mettre dans le tas, comme la `Demande`, coûterait une allocation
/// à chaque paquet par lo ; le partage, huit de plus, que paie le tampon en
/// `Box`).
const _: () = assert!(core::mem::size_of::<Paquet>() <= 120);

impl Paquet {
    /// Un paquet sans octets ni place, qui n'alloue rien (les données d'un
    /// avis de MSG_ZEROCOPY, socket.rs).
    pub fn rien() -> Paquet {
        // (Vide, la conversion n'alloue rien, et ne peut pas échouer.)
        Paquet::de(faillible::en_boite(Vec::new()).unwrap_or_default(), 0, 0)
    }

    /// Un paquet vide, avec la marge pour ses en-têtes et la place pour
    /// `longueur` octets de données. None : plus de mémoire.
    pub fn vide(longueur: usize) -> Option<Paquet> {
        let tampon = faillible::en_boite(faillible::remplie(MARGE + longueur, 0).ok()?).ok()?;
        VIVANTS.fetch_add(tampon.len(), Ordering::Relaxed);
        Some(Paquet::de(tampon, MARGE, MARGE))
    }

    /// Une copie de la trame `octets` (reçue), sans marge.
    pub fn copie(octets: &[u8]) -> Option<Paquet> {
        let tampon = faillible::boite_de_tranche(octets).ok()?;
        VIVANTS.fetch_add(tampon.len(), Ordering::Relaxed);
        Some(Paquet::de(tampon, 0, octets.len()))
    }

    /// Un paquet de ce tampon, ses données entre `debut` et `fin` (qui tiennent
    /// en 32 bits : le tampon vient d'être fait, au plus 64 Kio et la marge).
    fn de(tampon: Box<[u8]>, debut: usize, fin: usize) -> Paquet {
        Paquet {
            tampon, debut: debut as u32, fin: fin as u32, liaison: AUCUN, reseau: AUCUN, proprietaire: None, sortie: None,
            contexte: Contexte::default(), partage: None, demande: None,
        }
    }

    fn debut(&self) -> usize {
        self.debut as usize
    }

    fn fin(&self) -> usize {
        self.fin as usize
    }

    /// Les données.
    pub fn donnees(&self) -> &[u8] {
        &self.tampon[self.debut()..self.fin()]
    }

    pub fn donnees_mut(&mut self) -> &mut [u8] {
        let (d, f) = (self.debut(), self.fin());
        &mut self.tampon[d..f]
    }

    pub fn longueur(&self) -> usize {
        (self.fin - self.debut) as usize
    }

    /// Ajoute `n` octets à la fin des données (le `skb_put`) : la place
    /// réservée à la création. None : il n'y en a plus.
    pub fn ajouter_fin(&mut self, n: usize) -> Option<&mut [u8]> {
        let fin = self.fin().checked_add(n).filter(|&f| f <= self.tampon.len())?;
        let debut = core::mem::replace(&mut self.fin, fin as u32) as usize;
        Some(&mut self.tampon[debut..fin])
    }

    /// Ajoute `n` octets à la fin des données, le tampon agrandi s'il le
    /// faut : le datagramme du bouchon d'UDP (udp.rs), qui s'assemble envoi
    /// après envoi. None : plus de mémoire. Le tampon grandit comme un `Vec`
    /// (`try_reserve` double sa place) : un ajout coûte en moyenne sa
    /// longueur, quel que soit le nombre d'ajouts. (Linux ajoute des pages à
    /// la liste de son `sk_buff`, sans rien recopier ; un tampon d'un seul
    /// tenant garde notre émission, et le découpage d'ipv4.rs, tels quels,
    /// pour au plus 64 Kio recopiés de temps en temps.)
    pub fn agrandir(&mut self, n: usize) -> Option<&mut [u8]> {
        let fin = self.fin().checked_add(n).filter(|&f| f <= u32::MAX as usize)?;
        if fin > self.tampon.len() {
            // Le double, ou ce qu'il faut (la croissance d'un `Vec`, `grow_amortized`).
            let mut neuf = faillible::remplie(fin.max(2 * self.tampon.len()), 0).ok()?;
            neuf[..self.tampon.len()].copy_from_slice(&self.tampon);
            let neuf = faillible::en_boite(neuf).ok()?;
            VIVANTS.fetch_add(neuf.len() - self.tampon.len(), Ordering::Relaxed);
            self.tampon = neuf;
        }
        self.ajouter_fin(n)
    }

    /// Ajoute un en-tête de `n` octets devant les données (le `skb_push`),
    /// dans la marge. None : la marge est épuisée.
    pub fn ajouter_entete(&mut self, n: usize) -> Option<&mut [u8]> {
        let debut = self.debut().checked_sub(n)?;
        self.debut = debut as u32;
        Some(&mut self.tampon[debut..debut + n])
    }

    /// La taille vraie du paquet (le `truesize` de Linux) : son tampon, plus
    /// ce que coûtent ses structures chez Linux, pour que les limites des
    /// files comptent à peu près comme les siennes ; celle qu'avait à son
    /// émetteur un `sk_buff` de TCP venu par lo, ou un datagramme que la machine a
    /// assemblé (`Contexte::taille_vraie`).
    pub fn taille_vraie(&self) -> usize {
        match self.contexte.taille_vraie {
            0 => self.tampon.len() + SURCOUT,
            v => v as usize,
        }
    }

    /// La place libre au bout des données (`skb_tailroom` : la fin du tampon, que
    /// `ajouter_fin` peut prendre). Nos tampons sont à la taille de la trame reçue :
    /// il n'y en a guère (le bourrage d'une trame Ethernet trop courte, ce qu'un filtre
    /// a coupé), là où une carte de Linux reçoit dans des tampons plus grands.
    pub fn place_au_bout(&self) -> usize {
        self.tampon.len().saturating_sub(self.fin())
    }

    /// Les `n` octets juste avant les données : l'en-tête que le dernier étage a
    /// retiré (`retirer_entete` ne les efface pas). None : hors du tampon.
    pub fn entete_retiree(&self, n: usize) -> Option<&[u8]> {
        let d = self.debut();
        self.tampon.get(d.checked_sub(n)?..d)
    }

    /// Ce que ce paquet de TCP tient du `sk_buff` de l'émetteur (`partage`), que lo lui
    /// donne ; s'il en est encore le clone partagé (`skb_cloned` : l'émetteur tient
    /// l'original, et sa tête n'a pas été rendue) ; sa tête rendue à une fusion, il ne
    /// l'est plus, mais tient toujours la page de ses fragments.
    pub fn poser_partage(&mut self, p: Option<itcp::Livre>) {
        self.partage = p;
    }

    pub fn partage(&self) -> bool {
        self.partage.as_ref().is_some_and(itcp::Livre::clonee)
    }

    pub fn rendre_tete(&self) {
        if let Some(l) = &self.partage {
            l.rendre_tete();
        }
    }

    /// Retire les `n` premiers octets des données (le `skb_pull`), et les
    /// rend. None : il y en a moins.
    pub fn retirer_entete(&mut self, n: usize) -> Option<&[u8]> {
        if n > self.longueur() {
            return None;
        }
        let debut = self.debut();
        self.debut += n as u32;
        Some(&self.tampon[debut..debut + n])
    }

    /// Garde les `n` premiers octets des données (le `skb_trim`) : la
    /// longueur que dit un en-tête, quand la trame en portait plus
    /// (le bourrage d'une trame Ethernet trop courte). Plus que la
    /// longueur : rien ne change.
    pub fn couper(&mut self, n: usize) {
        self.fin = self.fin().min(self.debut() + n) as u32;
    }

    /// Le début des données est celui de l'en-tête de liaison (`skb_reset_mac_header`,
    /// à l'arrivée d'une trame), ou de réseau (`skb_reset_network_header`, à celle
    /// d'un paquet IPv4).
    pub fn noter_liaison(&mut self) {
        self.liaison = u16::try_from(self.debut).unwrap_or(AUCUN);
    }

    pub fn noter_reseau(&mut self) {
        self.reseau = u16::try_from(self.debut).unwrap_or(AUCUN);
    }

    /// Son en-tête de liaison, tel qu'arrivé : de son début à celui de l'en-tête
    /// de réseau (vide pour la copie d'une diffusion, qui n'en a pas : elle
    /// commence à son en-tête IPv4).
    pub fn entete_de_liaison(&self) -> &[u8] {
        match (self.liaison, self.reseau) {
            (AUCUN, _) | (_, AUCUN) => &[],
            (l, r) => self.tampon.get(l as usize..r as usize).unwrap_or(&[]),
        }
    }

    /// Met `entete` (un en-tête de liaison, `entete_de_liaison`) devant les
    /// données, dans la marge, et note les deux en-têtes : celui de réseau au
    /// début des données (le paquet recollé de ses morceaux, ipv4.rs, qui garde
    /// la tête du premier, en-tête Ethernet compris : `ip_frag_reasm`). Sans la
    /// place : rien de noté.
    pub fn poser_liaison(&mut self, entete: &[u8]) {
        self.noter_reseau();
        if let Some(o) = self.ajouter_entete(entete.len()) {
            o.copy_from_slice(entete);
            self.noter_liaison();
            self.debut += entete.len() as u32;
        }
    }

    /// Ce que voit un filtre (filtre.rs) : les octets du premier en-tête noté
    /// (de liaison, ou de réseau) à la fin des données, et où y commencent les
    /// données, reculées des `recul` octets déjà retirés (l'en-tête de
    /// transport, d'où compte un filtre), l'en-tête de réseau et celui de
    /// liaison. None : les en-têtes ne sont pas notés (jamais pour un paquet
    /// arrivé par IPv4), ou le recul sort du tampon.
    pub fn pour_filtre(&self, recul: usize) -> Option<(&[u8], usize, usize, Option<usize>)> {
        let donnees = self.debut().checked_sub(recul)?;
        let reseau = (self.reseau != AUCUN).then_some(self.reseau as usize).filter(|&r| r <= donnees)?;
        let liaison = (self.liaison != AUCUN).then_some(self.liaison as usize).filter(|&l| l <= reseau);
        let premier = liaison.unwrap_or(reseau);
        let octets = self.tampon.get(premier..self.fin())?;
        Some((octets, donnees - premier, reseau - premier, liaison.map(|l| l - premier)))
    }

    /// Son contexte : l'heure de son arrivée, sa marque, sa priorité, son
    /// hachage, son genre, sa taille vraie.
    pub fn contexte(&self) -> Contexte {
        self.contexte
    }

    /// Prend le contexte `c` : celui d'un envoi (sa marque, sa priorité, le
    /// hachage de sa socket), du paquet dont il est la copie ou le morceau
    /// (`skb_clone`, `ip_copy_metadata`), ou de son arrivée (son genre).
    pub fn poser_contexte(&mut self, c: Contexte) {
        self.contexte = c;
    }

    /// Sa taille vraie chez Linux, quand ce n'est pas celle de son tampon (voir
    /// `Contexte`) : à poser avant de l'attacher à sa socket.
    pub fn poser_taille_vraie(&mut self, v: usize) {
        self.contexte.taille_vraie = v.min(u32::MAX as usize) as u32;
    }

    /// Ce qu'un datagramme assemblé (inet::assemblage) garde de ses `sk_buff` :
    /// leur taille vraie, et la classe de la tête du premier.
    pub fn poser_assemblage(&mut self, a: &inet::assemblage::Assemblage) {
        self.poser_taille_vraie(a.vraie());
        self.contexte.tete = a.classe();
    }

    /// Il part par lo, et garde sa route (ipv4::emettre).
    pub fn marquer(&mut self, s: Sortie) {
        self.sortie = Some(s);
    }

    /// La route qu'il a gardée, s'il est parti par lo.
    pub fn sortie(&self) -> Option<Sortie> {
        self.sortie
    }

    /// Il arrive dans la pile, à l'heure `ns` de la date (0 : sans heure).
    pub fn horodater(&mut self, ns: u64) {
        self.contexte.horodatage = ns;
    }
}

impl Paquet {
    /// Ce paquet tient sa socket jusqu'à ce que la carte l'ait fini (`skb_set_owner_w`,
    /// `tcp_wfree`) ; `numero`, celui de cet envoi.
    pub fn attacher(&mut self, retenue: &Arc<Retenue>, numero: u64) {
        let taille = self.taille_vraie();
        retenue.octets.fetch_add(taille, Ordering::Relaxed);
        self.proprietaire = Some(Proprietaire { retenue: retenue.clone(), taille, numero, avis: None });
    }

    /// Ce paquet, attaché, compte `n` octets de plus dans ce que tient sa
    /// socket (le `wmem_alloc_delta` d'`__ip_append_data`, pour le bouchon
    /// d'UDP), rendus avec le reste.
    pub fn retenir_en_plus(&mut self, n: usize) {
        if let Some(p) = &mut self.proprietaire {
            p.retenue.octets.fetch_add(n, Ordering::Relaxed);
            p.taille += n;
        }
    }

    /// `skb_orphan` : il n'attendra pas (`lo`) ; sans socket, il n'a plus
    /// d'horodatage à demander (`__skb_tstamp_tx` ne fait rien sans `sk`).
    pub fn orpheliner(&mut self) {
        self.demande = None;
        if let Some(p) = self.proprietaire.take() {
            p.rendre();
        }
    }

    /// L'avis de MSG_ZEROCOPY de son envoi (zerocopie.rs) : avec son lien à
    /// sa socket ; un paquet qui n'en a pas (rien ne le tient) le finit tout
    /// de suite.
    pub fn poser_avis(&mut self, a: Box<Avis>) {
        match &mut self.proprietaire {
            Some(p) => p.avis = Some(a),
            None => super::zerocopie::finir(a),
        }
    }

    /// Son avis de MSG_ZEROCOPY, pris : pour le dernier morceau
    /// (ipv4::fragmenter), ou déposé par `lo` avant la trame (boucle.rs).
    pub fn prendre_avis(&mut self) -> Option<Box<Avis>> {
        self.proprietaire.as_mut()?.avis.take()
    }

    /// Son avis, à allonger (le bouchon d'UDP).
    pub fn avis_mut(&mut self) -> Option<&mut Avis> {
        self.proprietaire.as_mut()?.avis.as_deref_mut()
    }

    /// Il demande à être horodaté en partant (horodatage.rs).
    pub fn poser_demande(&mut self, d: Box<Demande>) {
        self.demande = Some(d);
    }

    pub fn demande(&self) -> Option<&Demande> {
        self.demande.as_deref()
    }

    /// Sa demande passe au premier morceau (ipv4::fragmenter).
    pub fn prendre_demande(&mut self) -> Option<Box<Demande>> {
        self.demande.take()
    }

    /// Le lien passe à ce qui garde la trame (une case de la carte).
    pub fn prendre_proprietaire(&mut self) -> Option<Proprietaire> {
        self.proprietaire.take()
    }

    /// La socket qu'il tient, s'il en tient une (pour les segments d'un datagramme
    /// d'UDP_SEGMENT, udp::decouper_gso, et pour ses morceaux, ipv4::fragmenter).
    pub fn retenue(&self) -> Option<&Arc<Retenue>> {
        self.proprietaire.as_ref().map(|p| &p.retenue)
    }
}

impl Drop for Paquet {
    fn drop(&mut self) {
        VIVANTS.fetch_sub(self.tampon.len(), Ordering::Relaxed);
        self.orpheliner();
    }
}
