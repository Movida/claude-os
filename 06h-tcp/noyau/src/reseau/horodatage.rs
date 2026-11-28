//! Les horodatages d'émission (SO_TIMESTAMPING) : une socket demande l'heure
//! à laquelle ses paquets passent certains points de la pile, et la lit dans
//! sa file d'erreurs (MSG_ERRQUEUE), une entrée d'origine
//! SO_EE_ORIGIN_TIMESTAMPING par point passé (`__skb_tstamp_tx`,
//! net/core/skbuff.c).
//!
//! LES POINTS, ceux de Linux : SCHED à l'entrée de l'émission par une
//! interface, avant toute file (`__dev_queue_xmit` : interface.rs) ; SND quand
//! le pilote prend la trame (`skb_tx_timestamp` : lo juste avant de la
//! renvoyer, boucle.rs ; virtio-net quand il la pose dans l'anneau) ; ACK
//! quand l'autre côté a acquitté le dernier octet d'un envoi de TCP. Ce que
//! dit l'entrée : le point (ee_info : SND 0, SCHED 1, ACK 2), la clé de
//! l'envoi avec OPT_ID (ee_data), l'heure (SCM_TIMESTAMPING, à la lecture), et
//! la trame entière telle qu'elle part, en-tête Ethernet compris (le
//! `skb_clone` de Linux, ici une copie), ou rien avec OPT_TSONLY.
//!
//! LA DEMANDE voyage avec le paquet (`Demande`, le `tx_flags` et le `tskey` du
//! `skb_shared_info`), avec un lien FAIBLE vers sa socket : un paquet encore
//! dans la carte ne fait pas durer une socket fermée (la `Retenue` de
//! paquet.rs a la même raison), et l'entrée d'une socket partie n'a nulle part
//! où aller (Linux la range dans la file d'une socket morte, qui la jette avec
//! elle : personne ne la lit). Seul le premier morceau d'un datagramme
//! fragmenté la porte (`__ip_append_data`) ; la copie d'une diffusion rendue
//! à la machine n'en a pas (le `skb_clone` d'`ip_mc_output` n'a pas de
//! socket).
//!
//! TCP (`tcp_tx_timestamp`) : un envoi demande pour son DERNIER octet, sa
//! clé, et la demande va au `sk_buff` qui le porte, une par `sk_buff` (inet,
//! tranches.rs, `Horodatage` : une demande neuve sur le même remplace
//! l'ancienne, une coupe ou une fusion la déplace comme chez Linux). Le
//! morceau qui part de ce `sk_buff` la donne à son premier segment, dont
//! SCHED voit le morceau entier. Par lo, le morceau part en un paquet (sa
//! TSO, tcp.rs) : SCHED et le pilote le voient tel quel. Par une carte, nos
//! segments partent un à un (ce que ferait GSO), et le premier porte la
//! suite du morceau pour SCHED (`Demande::suite`) ; le pilote, qui ne
//! découpe pas, ne voit que le segment de la clé (`tcp_gso_tstamp`). Mesuré,
//! MSS de 1000 par lo : 3000 octets font une entrée SCHED et une SND de 3066
//! octets. L'ACK qui
//! rend le `sk_buff` (ou le rogne : plusieurs segments) et passe la clé fait
//! l'entrée ACK (`acquitte`), une seule fois, avec ses octets. Avec
//! OPT_TSONLY et OPT_STATS, l'entrée porte à la place des octets les
//! statistiques de la connexion à ce point (`StatsTcp`).
//!
//! LA MÉMOIRE : une entrée compte dans la réception de sa socket (SO_RCVBUF,
//! SO_MEMINFO) la taille vraie de son `sk_buff` chez Linux : la copie d'un
//! datagramme, celle du paquet (`Paquet::taille_vraie`, son `skb_clone`) ;
//! une entrée sans octets (OPT_TSONLY), un `sk_buff` vide
//! (`paquet::TAILLE_VIDE`), avec OPT_STATS aussi (ses attributs, moins de
//! 300 octets, tiennent dans la petite tête : mesuré, la même mémoire) ; celle d'un segment de TCP, la tête vide et ses
//! octets de données (les `sk_buff` de TCP gardent leurs octets dans des
//! pages ; mesuré : 960 + n pour SCHED, SND et ACK). Pour TCP, la file
//! d'erreurs compte avec ce que la connexion a reçu, sous le même SO_RCVBUF
//! (`tcp::CompteReception`).
//!
//! L'ENTRÉE est faite au point même : l'heure, la copie, et ce que disent à
//! cet instant les drapeaux de la socket (OPT_TSONLY, OPT_ID), comme Linux.
//! Mais elle n'entre dans la file d'erreurs que plus tard : SCHED et SND
//! arrivent sous le verrou des voisins (arp.rs) ou sous celui de la carte,
//! où l'on ne prend aucun verrou de socket, et une entrée en file réveille
//! ceux qui attendent, puis SIGIO, qui prend les verrous des processus
//! (asynchrone.rs). Elle passe donc par la file de `lo` (boucle.rs), vidée
//! à la sortie du contexte réseau (contexte.rs, le `local_bh_enable`) :
//! l'interface et les voisins y entrent avant leurs verrous, et en sortent
//! après. L'entrée est ainsi en file avant que l'envoi ne rende la main,
//! comme chez Linux, où un `recvmsg(MSG_ERRQUEUE)` juste après un `send` par
//! lo trouve déjà SCHED et SND ; sauf quand une tâche préemptée tient à cet
//! instant le vidage de la file : elle l'y livre en reprenant, comme une
//! trame de `lo`. Écartés : la mettre en file au point même (sous ces
//! verrous) ; la confier à la tâche du réseau (elle arriverait quand
//! l'ordonnanceur la choisit : un programme qui lit tout de suite ne la
//! trouverait pas).

use super::ipv4::EnteteRecu;
use super::paquet::{Paquet, TAILLE_VIDE};
use alloc::boxed::Box;
use inet::tcp as itcp;
use super::socket::{self, ErreurEnFile, Protocole, Socket};
use crate::partage::{Arc, Weak};
use core::sync::atomic::Ordering;
use formats::reseau::{ethernet, ipv4 as fipv4, tcp as ftcp};

/// Les points où une demande veut une entrée (`Demande::points`) : SCHED
/// (SKBTX_SCHED_TSTAMP), et le passage au pilote (SKBTX_SW_TSTAMP).
pub const SCHED: u8 = 1;
pub const PILOTE: u8 = 2;

/// Ce que dit ee_info (`enum scm_tstamp`, include/uapi/linux/errqueue.h).
pub const SCM_TSTAMP_SND: u32 = 0;
pub const SCM_TSTAMP_SCHED: u32 = 1;
pub const SCM_TSTAMP_ACK: u32 = 2;

/// L'errno d'une entrée d'horodatage (ENOMSG : ce n'est pas une erreur).
const ENOMSG: i32 = 42;

/// Ce qu'un paquet demande d'horodater (le `tx_flags` et le `tskey` de son
/// `skb_shared_info`) : à quels points (`SCHED`, `PILOTE`), pour quelle
/// socket, et sa clé : celle d'OPT_ID pour un datagramme, et pour TCP le
/// numéro de séquence de son dernier octet, que l'entrée rend relatif.
pub struct Demande {
    socket: Weak<Socket>,
    points: u8,
    cle: u32,
    /// Les statistiques d'OPT_STATS au passage du segment de TCP qui la porte
    /// (`StatsTcp`), faites quand il part, si sa socket les voulait alors.
    stats: Option<Box<StatsTcp>>,
    /// Pour le premier segment d'un morceau de TCP de plusieurs segments, la
    /// suite du morceau (`SuiteDuMorceau`).
    suite: Option<SuiteDuMorceau>,
}

/// Le reste d'un morceau de TCP (un `sk_buff` de plusieurs segments, que GSO
/// découpe pour la carte ; tcp.rs, `demande_du_timbre`) que son premier
/// segment ajoute à sa trame pour en faire celle du `sk_buff` que voit SCHED
/// (`trame_du_morceau`) : les octets des segments qui suivent, et les drapeaux
/// de son dernier (PSH, FIN).
struct SuiteDuMorceau {
    octets: Paquet,
    drapeaux: u8,
}

impl Demande {
    /// Sa socket veut-elle les statistiques de TCP (OPT_TSONLY et OPT_STATS,
    /// TCP : `__skb_tstamp_tx`) ?
    pub fn veut_stats(&self) -> bool {
        self.socket.upgrade().is_some_and(|s| veut_stats(&s))
    }

    /// La même, avec les statistiques `stats` (None : plus de mémoire).
    pub fn avec_stats(mut self: Box<Self>, stats: Option<Box<StatsTcp>>) -> Box<Demande> {
        self.stats = stats;
        self
    }

    /// La même, pour le premier segment d'un morceau de TCP qui part par une
    /// carte : la suite du morceau, ses `octets` et les `drapeaux` de son
    /// dernier segment, que voit SCHED.
    pub fn avec_suite(mut self: Box<Self>, octets: Paquet, drapeaux: u8) -> Box<Demande> {
        self.suite = Some(SuiteDuMorceau { octets, drapeaux });
        self
    }
}

/// La socket `s` veut-elle les statistiques de TCP à la place des octets ?
pub fn veut_stats(s: &Socket) -> bool {
    let ts = s.tsflags.load(Ordering::Relaxed);
    s.protocole == Protocole::Tcp && ts & socket::SOF_OPT_TSONLY != 0 && ts & socket::SOF_OPT_STATS != 0
}

/// Ce que dit OPT_STATS d'une connexion de TCP à un point
/// (`tcp_get_timestamping_opt_stats`, net/ipv4/tcp.c) : ce que rend TCP_INFO
/// (`info`), ce qui attend son ACK (`write_seq - snd_una`), l'heure de départ
/// du segment (`skb_mstamp_ns`, en temps monotone) et, pour ACK, le TTL du
/// segment qui acquitte. Ses champs viennent de ceux de TCP_INFO : les
/// mêmes écarts (le temps occupé, en µs chez nous, que Linux compte en
/// tics : 0 sur lo, mesuré), et DELIVERED_CE toujours 0 (pas d'ECN chez
/// nous), PLB jamais (REHASH : les seuls RTO).
pub struct StatsTcp {
    pub info: itcp::Info,
    pub en_file: u32,
    pub depart: u64,
    pub ttl: Option<u8>,
}

impl StatsTcp {
    /// Ses attributs de netlink, dans l'ordre où Linux les écrit (chacun : sa
    /// longueur et son numéro, `TCP_NLA_*` d'include/uapi/linux/tcp.h, sur
    /// deux octets, puis sa valeur, complétée à 4 octets ; les 64 bits sans
    /// attribut de bourrage sur x86_64, qui lit sans aligner) : 248 octets, 256
    /// avec le TTL (mesuré). None : plus de mémoire. À part (son tampon n'a
    /// pas à peser sur le cadre de qui l'appelle, au fond du réseau).
    #[inline(never)]
    pub fn attributs(&self) -> Option<Paquet> {
        let i = &self.info;
        let mut o = [0u8; 256];
        let mut n = 0;
        let mut mettre = |sorte: u16, v: &[u8]| {
            o[n..n + 2].copy_from_slice(&(4 + v.len() as u16).to_le_bytes());
            o[n + 2..n + 4].copy_from_slice(&sorte.to_le_bytes());
            o[n + 4..n + 4 + v.len()].copy_from_slice(v);
            n += (4 + v.len()).next_multiple_of(4);
        };
        for (sorte, v) in [(1, i.occupe), (2, i.fenetre_limitee), (3, i.tampon_limite), (4, i.data_segs_out as u64), (5, i.total_retrans as u64),
                           (6, i.pacing), (7, i.debit)] {
            mettre(sorte, &v.to_le_bytes());
        }
        for (sorte, v) in [(8, i.cwnd), (9, i.reordonnancement), (10, i.min_rtt)] {
            mettre(sorte, &v.to_le_bytes());
        }
        mettre(11, &[i.retransmissions]);
        mettre(12, &[u8::from(i.debit_limite)]);
        for (sorte, v) in [(15, i.ssthresh), (16, i.livres), (17, 0), (13, self.en_file.min(i32::MAX as u32))] {
            mettre(sorte, &v.to_le_bytes());
        }
        mettre(14, &[i.phase]);
        mettre(18, &i.octets_envoyes.to_le_bytes());
        mettre(19, &i.octets_renvoyes.to_le_bytes());
        for (sorte, v) in [(20, i.dsack_doublons), (21, i.reord_seen), (22, i.rtt)] {
            mettre(sorte, &v.to_le_bytes());
        }
        mettre(23, &(i.rehash as u16).to_le_bytes());
        mettre(24, &i.non_envoyes.min(i32::MAX as u32).to_le_bytes());
        mettre(25, &self.depart.to_le_bytes());
        if let Some(ttl) = self.ttl {
            mettre(26, &[ttl]);
        }
        mettre(27, &i.rehash.to_le_bytes());
        Paquet::copie(&o[..n])
    }
}

/// Une entrée faite, pour la file d'erreurs de sa socket : ce qu'attend la
/// file de `lo` (boucle.rs, `Trame`), dans une boîte (elle est grande, et la
/// file a la place de mille trames d'avance).
pub struct Entree {
    socket: Arc<Socket>,
    erreur: ErreurEnFile,
}

/// Le paquet `p` d'un datagramme (UDP, ping) de la socket `s`, qui vient
/// d'être fait (`__ip_append_data`) : `tx`, les drapeaux d'émission de cet
/// envoi (ceux de la socket, ou ceux du message de contrôle SO_TIMESTAMPING :
/// `datagramme::Depart`), `ts_opt_id`, la clé de SCM_TS_OPT_ID. Toute
/// demande d'émission (TX_SOFTWARE, TX_SCHED, et aussi TX_HARDWARE et
/// TX_COMPLETION, que rien ne dit chez nous : aucune carte ne donne d'heure,
/// et seuls quelques pilotes de Linux disent la fin d'un envoi), avec OPT_ID
/// posé à cet instant, prend une clé : celle du message de contrôle, sinon
/// la suivante du compteur de la socket (`sk_tskey`), qui avance d'un envoi
/// fait (Linux la prend avant de faire le paquet, et la rend s'il échoue :
/// la même suite). TX_ACK ne vaut que pour TCP.
pub fn demander_datagramme(s: &Arc<Socket>, p: &mut Paquet, tx: u32, ts_opt_id: Option<u32>) {
    if tx & (socket::SOF_TX_HARDWARE | socket::SOF_TX_SOFTWARE | socket::SOF_TX_SCHED | socket::SOF_TX_COMPLETION) == 0 {
        return;
    }
    let cle = if s.tsflags.load(Ordering::Relaxed) & socket::SOF_OPT_ID != 0 {
        ts_opt_id.unwrap_or_else(|| s.cle_emission.fetch_add(1, Ordering::Relaxed))
    } else {
        0
    };
    demander(s, p, tx, cle);
}

/// Pose sur `p` la demande des drapeaux d'émission `tx` pour la socket `s`,
/// de clé `cle`, s'il y a un point à dire (`__sock_tx_timestamp`).
pub fn demander(s: &Arc<Socket>, p: &mut Paquet, tx: u32, cle: u32) {
    if let Some(d) = demande(&Arc::downgrade(s), tx, cle) {
        p.poser_demande(d);
    }
}

/// La demande des drapeaux d'émission `tx` pour la socket `socket`, de clé
/// `cle`, dans le tas (voir `Paquet`) ; None : aucun point à dire (TX_ACK
/// seul ne regarde que l'ACK, que TCP fait lui-même ; TX_HARDWARE et
/// TX_COMPLETION, rien chez nous), ou plus de mémoire (rien ne sera dit de
/// ce paquet).
pub fn demande(socket: &Weak<Socket>, tx: u32, cle: u32) -> Option<Box<Demande>> {
    demande_aux(socket, tx, cle, SCHED | PILOTE)
}

/// La même, aux seuls points de `permis` (un segment de TCP que l'un d'eux
/// ne voit pas : tcp.rs, `demande_du_timbre`).
pub fn demande_aux(socket: &Weak<Socket>, tx: u32, cle: u32, permis: u8) -> Option<Box<Demande>> {
    let points = if tx & socket::SOF_TX_SCHED != 0 { SCHED } else { 0 } | if tx & socket::SOF_TX_SOFTWARE != 0 { PILOTE } else { 0 };
    let points = points & permis;
    if points == 0 {
        return None;
    }
    crate::faillible::boite(Demande { socket: socket.clone(), points, cle, stats: None, suite: None }).ok()
}

/// Le paquet `p` passe le point `point` (`SCHED` ou `PILOTE`) de l'interface
/// d'index `interface` : s'il le demandait, son entrée est faite (`entree`) et
/// déposée dans la file de `lo`. Dans le contexte réseau (voir l'en-tête) :
/// la file sera vidée en le quittant.
pub fn passer(p: &Paquet, point: u8, interface: u32) {
    let Some(d) = p.demande() else { return };
    if d.points & point == 0 {
        return;
    }
    let Some(s) = d.socket.upgrade() else { return };
    let info = if point == SCHED { SCM_TSTAMP_SCHED } else { SCM_TSTAMP_SND };
    let erreur = match d.suite.as_ref().filter(|_| point == SCHED) {
        None => entree(&s, p.donnees(), p.taille_vraie(), info, d.cle, interface, d.stats.as_deref()),
        Some(x) => trame_du_morceau(p.donnees(), x).and_then(|t| entree(&s, t.donnees(), t.taille_vraie(), info, d.cle, interface, d.stats.as_deref())),
    };
    if let Some(erreur) = erreur {
        deposer(s, erreur);
    }
}

/// La trame du `sk_buff` de TCP dont `trame` est celle du premier segment
/// et `suite` le reste : ses octets ajoutés, la longueur d'IPv4 et sa somme
/// refaites, les drapeaux de TCP du dernier segment (PSH, FIN) ajoutés, la
/// somme de TCP partielle (celle que porte un `sk_buff` que la carte ou GSO
/// découpera : mesuré par lo, Linux 6.18). Au-delà de 65 535 octets d'IP (un
/// `sk_buff` de deux segments de plus de 32 Kio, que GSO découpe avant lo :
/// `tcp_grow_skb` l'a fait grandir au-delà de `sk_gso_max_size`), la
/// longueur de l'en-tête est 0 (`iph_set_totlen`) et la somme de TCP garde
/// la longueur entière : SCHED, dans `__dev_queue_xmit`, voit le `sk_buff`
/// entier, avant `validate_xmit_skb` (mesuré sous 6.18.33 : une entrée de
/// 95 298 octets pour 95 232 de données, longueur d'IP 0, somme 0x722A).
/// None : plus de mémoire (rien ne sera dit de ce passage, comme le
/// `skb_clone` qui échoue).
#[inline(never)]
fn trame_du_morceau(trame: &[u8], suite: &SuiteDuMorceau) -> Option<Paquet> {
    let ajout = suite.octets.donnees();
    let mut p = Paquet::vide(trame.len() + ajout.len())?;
    let o = p.ajouter_fin(trame.len() + ajout.len())?;
    o[..trame.len()].copy_from_slice(trame);
    o[trame.len()..].copy_from_slice(ajout);
    let ip = o.get_mut(ethernet::ENTETE..)?;
    let ihl = usize::from(ip.first()? & 0xf) * 4;
    if ihl < 20 || ip.len() < ihl + 20 {
        return None;
    }
    // `iph_set_totlen` : 0 quand la longueur dépasse ce que 16 bits disent.
    let total = u16::try_from(ip.len()).unwrap_or(0);
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[10..12].fill(0);
    let somme = formats::reseau::plier(formats::reseau::somme(&ip[..ihl], 0));
    ip[10..12].copy_from_slice(&somme.to_be_bytes());
    ip[ihl + 13] |= suite.drapeaux;
    somme_partielle(o);
    Some(p)
}

/// Dépose l'entrée `erreur` de la socket `s` dans la file de `lo`, vidée à
/// la sortie du contexte réseau (voir l'en-tête) ; plus de mémoire : elle
/// est perdue (le `skb_clone` qui échoue). À part, comme `entree`.
#[inline(never)]
fn deposer(s: Arc<Socket>, erreur: ErreurEnFile) {
    if let Ok(e) = crate::faillible::boite(Entree { socket: s, erreur }) {
        super::boucle::deposer_entree(e);
    }
}

/// L'ACK de TCP a passé l'octet `cle` (son numéro de séquence) d'une demande
/// TX_ACK de la socket `s` (`tcp_ack_tstamp`) : son entrée SCM_TSTAMP_ACK,
/// déposée comme les autres (voir l'en-tête ; TCP est dans le contexte
/// réseau quand il reçoit). Ce qu'elle porte, `octets` : les DONNÉES du
/// segment acquitté, sans en-tête, tout le segment (Linux copie le `sk_buff`
/// de sa file de retransmission, que n'a jamais touché IP : mesuré, 10 octets
/// pour un envoi de 10, et 6 pour un envoi de 4 avec la demande et un de 2
/// sans, dans le même segment), copiées avant que l'ACK ne les retire (tcp.rs) ; None avec
/// OPT_TSONLY, ou quand la copie a manqué de mémoire (rien alors, comme le
/// `skb_clone` qui échoue). Aucune interface : ce `sk_buff` n'est jamais
/// passé par une carte (`skb->dev` nul), d'où ni IP_PKTINFO ni
/// SO_EE_OFFENDER avec OPT_CMSG (`ipv4_datagram_support_cmsg`). Avec
/// OPT_STATS, les attributs des statistiques que fait `stats`, à la place.
pub fn acquitte(s: Arc<Socket>, octets: Option<Paquet>, cle: u32, stats: impl FnOnce() -> Option<Paquet>) {
    let tsonly = s.tsflags.load(Ordering::Relaxed) & socket::SOF_OPT_TSONLY != 0;
    let avec_stats = veut_stats(&s);
    let (donnees, taille) = match (tsonly, octets) {
        _ if avec_stats => (stats(), TAILLE_VIDE),
        (true, _) => (Paquet::copie(&[]), TAILLE_VIDE),
        (false, o) => {
            let n = o.as_ref().map_or(0, Paquet::longueur);
            (o, TAILLE_VIDE + n)
        }
    };
    if let Some(donnees) = donnees {
        let erreur = faire(&s, donnees, &[], taille, SCM_TSTAMP_ACK, cle, 0, avec_stats);
        deposer(s, erreur);
    }
}

/// L'entrée du point `info` pour la socket `s` (`__skb_tstamp_tx`, puis
/// `__skb_complete_tx_timestamp`), avec les drapeaux qu'elle a maintenant :
/// avec OPT_TSONLY, aucun octet et aucune interface (le paquet vide
/// d'`alloc_skb(0)`, sans `dev`) ; sinon une copie de `trame` (le paquet tel
/// qu'il part, en-tête Ethernet devant), qui compte dans SO_RCVBUF la taille
/// vraie du paquet, `taille` (celle d'un `skb_clone` : la même ; pour TCP,
/// la tête vide et ses octets de données : voir l'en-tête), et
/// l'interface `interface` (son `dev`). Avec OPT_ID, la clé (relative au compteur de la socket pour TCP :
/// le numéro de son octet depuis qu'elle a posé OPT_ID). L'heure : celle de
/// la date, maintenant (`__net_timestamp`). Ce que diront, avec OPT_CMSG, ses
/// messages de contrôle IP (`ipv4_datagram_support_cmsg`) : l'en-tête du
/// paquet (son TTL, son TOS ; jamais d'options : Linux efface le `cb` du
/// paquet, où elles étaient notées), sa source (SO_EE_OFFENDER, et
/// l'adresse locale d'IP_PKTINFO) et sa destination. Avec OPT_TSONLY et
/// OPT_STATS, pour TCP, les statistiques `stats` à la place des octets,
/// faites quand le segment est parti (tcp.rs, `emettre_tcb`) ; sans elles
/// (plus de mémoire alors, ou OPT_STATS posé depuis), rien, comme
/// l'`alloc_skb` qui échoue. None : plus de mémoire (le `skb_clone` qui
/// échoue : rien). À part de `passer`, que traverse chaque paquet émis, au
/// fond du réseau : son cadre n'a pas à garder la place de ce travail quand
/// le paquet ne demande rien.
#[inline(never)]
pub fn entree(s: &Socket, trame: &[u8], taille: usize, info: u32, cle: u32, interface: u32, stats: Option<&StatsTcp>) -> Option<ErreurEnFile> {
    let tsonly = s.tsflags.load(Ordering::Relaxed) & socket::SOF_OPT_TSONLY != 0;
    let avec_stats = veut_stats(s);
    let mut donnees = match () {
        _ if avec_stats => stats?.attributs()?,
        _ if tsonly => Paquet::copie(&[])?,
        _ => Paquet::copie(trame)?,
    };
    // SCHED voit un segment de TCP dont la somme n'est pas encore finie : Linux
    // la laisse partielle (CHECKSUM_PARTIAL) jusqu'au pilote, ou jusqu'à
    // `validate_xmit_skb` qui l'achève pour une carte qui ne sait pas le faire,
    // après SCHED. La nôtre est déjà entière quand le segment part par une carte.
    if info == SCM_TSTAMP_SCHED && s.protocole == Protocole::Tcp && !tsonly && !avec_stats {
        somme_partielle(donnees.donnees_mut());
    }
    let ip = if tsonly { &[][..] } else { trame.get(ethernet::ENTETE..).unwrap_or(&[]) };
    let taille = match () {
        _ if tsonly => TAILLE_VIDE,
        _ if s.protocole == Protocole::Tcp => TAILLE_VIDE + charge_tcp(ip),
        _ => taille,
    };
    Some(faire(s, donnees, ip, taille, info, cle, if tsonly { 0 } else { interface }, avec_stats))
}

/// Dans la `trame` d'un segment de TCP (l'en-tête Ethernet devant), la somme
/// de TCP devient la partielle (formats, `somme_partielle`) : celle du
/// pseudo-en-tête, de la longueur que dit l'en-tête d'IPv4 (0 : plus de
/// 65 535 octets, la longueur de la trame) et de la VRAIE destination, pas
/// celle de l'en-tête quand une route source y met sa première étape
/// (`__tcp_v4_send_check` : `inet_daddr`, formats, `destination_vraie` ;
/// mesuré sous 6.18.33).
fn somme_partielle(trame: &mut [u8]) {
    let Some(ip) = trame.get_mut(ethernet::ENTETE..) else { return };
    let ihl = ip.first().map_or(0, |o| usize::from(o & 0xf) * 4);
    let total = match ip.get(2..4).map_or(0, |o| usize::from(u16::from_be_bytes([o[0], o[1]]))) {
        0 => ip.len(),
        t => t,
    };
    if ihl < 20 || total < ihl + 20 || ip.len() < ihl + 18 {
        return;
    }
    let source = [ip[12], ip[13], ip[14], ip[15]];
    let somme = ftcp::somme_partielle(source, fipv4::destination_vraie(ip), (total - ihl) as u32);
    ip[ihl + 16..ihl + 18].copy_from_slice(&somme.to_be_bytes());
}

/// Les octets de données du segment de TCP dont `ip` est le paquet IPv4
/// (son en-tête et celui de TCP ôtés).
fn charge_tcp(ip: &[u8]) -> usize {
    let ihl = ip.first().map_or(0, |o| usize::from(o & 0xf) * 4);
    let doff = ip.get(ihl + 12).map_or(0, |o| usize::from(o >> 4) * 4);
    ip.len().saturating_sub(ihl + doff)
}

/// L'entrée elle-même : ses octets `donnees`, qui comptent `taille` dans
/// SO_RCVBUF ; `ip`, l'en-tête IPv4 du paquet (vide : il n'en a pas) ;
/// l'interface `interface` (0 : aucune) ; `stats` : ses octets sont des
/// statistiques (`StatsTcp`).
fn faire(s: &Socket, donnees: Paquet, ip: &[u8], taille: usize, info: u32, cle: u32, interface: u32, stats: bool) -> ErreurEnFile {
    let ts = s.tsflags.load(Ordering::Relaxed);
    let adresse = |i: usize| ip.get(i..i + 4).map_or([0; 4], |o| [o[0], o[1], o[2], o[3]]);
    let entete = EnteteRecu { tos: ip.get(1).copied().unwrap_or(0), ttl: ip.get(8).copied().unwrap_or(0), ..EnteteRecu::AUCUN };
    let ee_data = match ts & socket::SOF_OPT_ID {
        0 => 0,
        _ if s.protocole == Protocole::Tcp => cle.wrapping_sub(s.cle_emission.load(Ordering::Relaxed)),
        _ => cle,
    };
    ErreurEnFile {
        errno: ENOMSG, origine: socket::ORIGINE_HORODATAGE, genre: 0, code: 0, info, ee_data, adresse: [0; 4], port: 0,
        emetteur: adresse(12), interface, arrivee: adresse(16), entete, somme: 0, horodatage: crate::temps::ns_calendrier(), taille,
        donnees, stats,
    }
}

/// Met l'entrée `e` dans la file d'erreurs de sa socket (`sock_queue_err_skb` :
/// sous SO_RCVBUF, sinon jetée), à la sortie du contexte réseau (boucle.rs).
pub fn livrer(e: alloc::boxed::Box<Entree>) {
    let Entree { socket, erreur } = *e;
    socket.mettre_en_file(erreur);
}
