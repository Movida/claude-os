//! La file d'envoi en `sk_buff` : comment
//! Linux découpe ce qu'un programme écrit, et ce que chaque morceau coûte à
//! SO_SNDBUF (`tcp_sendmsg_locked`, net/ipv4/tcp.c ; `tcp_write_xmit`,
//! `tso_fragment`, `tcp_grow_skb`, `tcp_fragment`, `tcp_trim_head`,
//! `tcp_send_fin`, net/ipv4/tcp_output.c).
//!
//! CE QUE LINUX FAIT. Les octets écrits vont dans des `sk_buff` : une tête
//! (960 octets de mémoire comptée, mesurés : la structure, la place des
//! en-têtes, `skb_shared_info`) et jusqu'à 17 fragments de pages. Le dernier,
//! tant qu'il n'est pas parti, grandit jusqu'à sa taille visée (`size_goal` :
//! autant de MSS que la segmentation logicielle en porte, au plus la moitié de
//! la plus grande fenêtre de l'autre) SANS regarder SO_SNDBUF ; un `sk_buff`
//! neuf, lui, n'est fait que si la file (`sk_wmem_queued` : têtes et
//! données) est sous SO_SNDBUF, sauf le premier d'une connexion dont les deux
//! files sont vides (`sk_forced_mem_schedule`). D'où, mesuré : SO_SNDBUF à
//! 4096 (8192 doublé), un `send` non bloquant de 1 Mio écrit 32 741 octets
//! sur lo (la moitié de la fenêtre de 65 483) ; six envois bouchés de 3000
//! octets sous un SO_SNDBUF minimal tiennent dans le même `sk_buff`. MSG_EOR
//! finit un `sk_buff` ; MSG_OOB en fait d'un MSS. À l'émission, le premier
//! `sk_buff` à partir absorbe les suivants jusqu'à ce que la cwnd permet
//! (`tcp_grow_skb`), ou est coupé là où la cwnd, la fenêtre de l'autre ou le
//! débit l'arrêtent (`tso_fragment` : une tête de plus) ; puis la carte (ou
//! GSO) le découpe en segments d'un MSS. Acquitté, il est rendu ; acquitté en
//! partie, ses octets acquittés le sont s'il fait plusieurs segments
//! (`tcp_trim_head`), rien sinon. MSG_ZEROCOPY épingle les pages du
//! programme : chaque appel à `iov_iter_get_pages2` compte ses pages entières
//! (PAGE_ALIGN de la longueur et du décalage dans la première), même déjà
//! épinglées par l'envoi d'avant (mesuré : 100 octets, 960 + 4096).
//!
//! CE QUE NOUS FAISONS. Nos octets restent dans le tampon d'émission du Tcb
//! (des blocs de 64 Kio, tcp.rs) ; à côté, une file de `Tranche`, une par
//! `sk_buff` de Linux, de la plus ancienne non acquittée à la dernière écrite,
//! avec ce qui compte : ses numéros, sa taille vraie, ses drapeaux (PSH, EOR,
//! FIN, MSG_ZEROCOPY) et ses fragments (la page et où il s'arrête dans la
//! page : ce qui décide si l'octet suivant s'y fond, ou en fait un neuf).
//! Chaque chemin de Linux qui change un `sk_buff` de la file d'envoi a son
//! pendant ici, avec la même règle : l'écriture (`ecrire`), la coupe et la
//! croissance à l'émission (tcp.rs, `xmit`), la sonde de fenêtre, la sonde de
//! fin de rafale, le FIN, l'ACK, la purge. Nos segments en vol (retrans.rs)
//! restent un par MSS : une tranche partie en couvre un ou plusieurs (le
//! `tcp_skb_pcount` de Linux), jamais un segment deux tranches.
//!
//! Choix de conception : des tranches qui ne portent pas les octets, plutôt
//! que des blocs de stockage qui seraient les `sk_buff`. Une coupe de Linux ne
//! copie rien (deux têtes se partagent la page) ; chez nous, couper un bloc
//! demanderait d'allouer et de recopier sa fin, au milieu de l'émission. Les
//! tranches coûtent ce que coûtent les têtes de Linux : quelques centaines
//! d'octets par `sk_buff`. Écartés, parce qu'aucun programme n'en verrait la
//! différence ailleurs que dans un compte de quelques têtes de 960 octets
//! pendant une reprise, et qu'ils demanderaient une file de retransmission en
//! `sk_buff` à plusieurs segments (la nôtre en a un par entrée, 6h) : les
//! coupes et les fusions que Linux fait dans la file de retransmission sur un
//! SACK (`tcp_match_skb_to_sack`, `tcp_shift_skb_data`) ; sauf quand une de
//! nos entrées est une tranche entière (un `sk_buff` d'un segment) : son
//! renvoi la coupe ou la fond comme Linux (`tcp_fragment`,
//! `tcp_retrans_try_collapse`). Et la page de la tâche (`current->task_frag`,
//! que partagent toutes les sockets d'un fil) : chaque connexion a la sienne
//! (`sk->sk_frag`, ce que Linux prend pour les sockets du noyau) ; la
//! différence ne se voit que dans le nombre de fragments d'un `sk_buff` quand
//! un fil écrit de petits morceaux à plusieurs sockets tour à tour.

use super::*;
// L'`Arc` d'`alloc`, dont la création panique sur un tas plein (le partage, le jeton de la
// page des copies) : inet n'a pas d'`Arc` à lui (celui du noyau, partage.rs, ne se partage
// pas avec une bibliothèque).
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

/// La taille vraie d'une tête de `sk_buff` de la file d'envoi (mesuré, Linux
/// 6.18 : 960 octets, sous WSL comme sous le Linux de référence ;
/// `SKB_TRUESIZE` de la petite tête de `tcp_stream_alloc_skb`).
pub const TETE: usize = 960;
/// Les fragments d'un `sk_buff` (MAX_SKB_FRAGS, `sysctl_max_skb_frags`).
pub(super) const FRAGMENTS_MAX: usize = 17;
/// La page où vont les copies (`SKB_FRAG_PAGE_ORDER` : 32 Kio), et ce qu'il
/// doit y rester pour qu'elle serve encore (`sk_page_frag_refill` : 32 octets).
const PAGE_DES_COPIES: u32 = 32_768;
const RESTE_UTILE: u32 = 32;
/// Une page du programme (MSG_ZEROCOPY).
const PAGE: u64 = 4096;
/// Le bit qui distingue, dans `Fragment::page`, une page de copies de la
/// connexion (son numéro) d'une page du programme (son adresse divisée par
/// 4096, bien sous 2^52).
const PAGE_DE_COPIES: u64 = 1 << 63;

/// Les bits de `nonagle` de Linux : TCP_NODELAY, TCP_CORK (ou MSG_MORE), et la
/// poussée qui passe outre Nagle (TCP_NAGLE_PUSH).
pub(super) const NAGLE_OFF: u8 = 1;
pub(super) const NAGLE_CORK: u8 = 2;
pub(super) const NAGLE_PUSH: u8 = 4;

/// Un fragment d'un `sk_buff` : le numéro qui suit son dernier octet, sa page,
/// et où il s'arrête dans la page (ce qui dit si l'octet suivant le prolonge :
/// `skb_can_coalesce`).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Fragment {
    pub(super) fin: u32,
    page: u64,
    bout: u32,
}

/// Ce qu'un `sk_buff` de la file d'envoi partage avec le paquet que lo en livre : sa
/// `skb_shared_info`, son `dataref` (que `skb_cloned` regarde des deux côtés) et les
/// pages que tiennent ses fragments (`page_ref_count`). Le récepteur ne fond rien à un
/// `sk_buff` encore partagé (`skb_try_coalesce`, tcp/recus.rs) ; l'émetteur ne renvoie
/// pas un `sk_buff` partagé par un clone, mais par une copie (`pskb_copy`) ; et la page
/// des copies ne resservira pas depuis son début tant qu'un paquet reçu la tient
/// (`sk_page_frag_refill`), même quand l'émetteur a rendu ses `sk_buff`. Chaque côté a
/// sa poignée (`Original`, la tranche ; `Livre`, le paquet du noyau), qui dit en partant
/// ce qu'elle lâche ; ils ne sont pas sous le même verrou (deux sockets) : des atomiques.
///
/// Un partage ne sert qu'à un clone : un `sk_buff` renvoyé après la fin de son clone
/// en reçoit un neuf (chez Linux, la même `skb_shared_info` : rien ne les distingue
/// que leur adresse). Un paquet qui n'est pas un clone (un segment de GSO, une copie
/// `pskb_copy`) a le sien, sans original : il ne tient que la page.
///
/// Choix de conception : deux drapeaux plutôt que le compte des références (le
/// `dataref` de Linux, notre `Arc::strong_count`, la forme d'avant) : le paquet doit
/// garder la page après avoir rendu sa tête à une fusion (Linux recopie alors ses
/// fragments dans le `sk_buff` qui l'absorbe, `__skb_frag_ref`, et rend le clone), ce
/// que le compte ne sait pas dire. Écarté : une référence par page dans chaque fragment
/// de la tranche (dix-sept `Arc` par `sk_buff`) ; seule la page courante peut resservir,
/// la seule qui compte : les fragments de l'émetteur y restent comptés
/// (`PageDesCopies::fragments`), le partage n'en tient qu'un jeton.
pub struct Partage {
    /// L'émetteur tient l'original : le clone est partagé. Il le lâche quand Linux
    /// décroche le clone (`skb_unclone` : `tcp_trim_head`, `tcp_fragment`,
    /// `skb_shift`) ou rend le `sk_buff`.
    emetteur: AtomicBool,
    /// Le clone tient sa tête : l'original est partagé. Il la rend à une fusion
    /// (`kfree_skb_partial`), ou en partant.
    clone: AtomicBool,
    /// La page des copies courante de la connexion (son jeton, `PageDesCopies`), si ses
    /// fragments y sont : tenue, jamais lue (tant qu'il vit, le jeton compte).
    _page: Option<Arc<()>>,
}

/// La poignée de la tranche sur son partage (voir `Partage`). Une copie de la tranche
/// (pour la lire) n'est pas le `sk_buff` : elle ne partage rien.
#[derive(Default)]
pub(super) struct Original(Option<Arc<Partage>>);

impl Original {
    /// L'original est partagé (`skb_cloned`) : son clone tient encore sa tête.
    fn clonee(&self) -> bool {
        self.0.as_ref().is_some_and(|p| p.clone.load(Ordering::Acquire))
    }
}

impl Drop for Original {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            p.emetteur.store(false, Ordering::Release);
        }
    }
}

impl Clone for Original {
    fn clone(&self) -> Original {
        Original(None)
    }
}

impl core::fmt::Debug for Original {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Original({})", self.clonee())
    }
}

/// Ce que tient le paquet que lo livre d'une tranche (noyau, paquet.rs), jusqu'à sa fin :
/// son partage avec l'original s'il en est le clone, et la page des copies de ses
/// fragments (voir `Partage`).
pub struct Livre(Arc<Partage>);

impl Livre {
    /// Il est le clone d'un original que l'émetteur tient encore (`skb_cloned`).
    pub fn clonee(&self) -> bool {
        self.0.clone.load(Ordering::Acquire) && self.0.emetteur.load(Ordering::Acquire)
    }

    /// Une fusion a pris sa tête (`skb_try_coalesce`) : l'original n'est plus partagé ;
    /// ses fragments, passés au `sk_buff` qui l'absorbe, tiennent toujours la page.
    pub fn rendre_tete(&self) {
        self.0.clone.store(false, Ordering::Release);
    }
}

impl Drop for Livre {
    fn drop(&mut self) {
        self.0.clone.store(false, Ordering::Release);
    }
}

/// Un `sk_buff` de la file d'envoi (voir le haut du module).
#[derive(Debug, Clone)]
pub(super) struct Tranche {
    /// Le numéro de son premier octet, et celui qui suit son dernier octet de
    /// données (son FIN à part).
    pub(super) debut: u32,
    pub(super) fin: u32,
    /// Il porte le SYN de la connexion (`tcp_connect`), ou son FIN.
    pub(super) syn: bool,
    pub(super) fin_tcp: bool,
    /// Sa taille vraie (`truesize`), et la part de pages épinglées par
    /// MSG_ZEROCOPY qu'aucune copie n'a encore mêlée (SKBFL_PURE_ZEROCOPY : elle
    /// n'est pas comptée dans la mémoire de TCP, `sk_mem_charge`).
    pub(super) taille_vraie: usize,
    pub(super) pure: bool,
    /// L'avis de MSG_ZEROCOPY dont il tient des pages (`skb_zcopy` : un seul
    /// par `sk_buff`), par son identité (le premier de ses numéros,
    /// `EnvoiZerocopie`) : ni `skb_shift` ni `tcp_grow_skb` ne le touchent, et
    /// l'avis ne vient que quand plus aucune tranche ne le tient.
    pub(super) avis: Option<u32>,
    /// La demande d'horodatage d'émission qu'il porte (`Horodatage`).
    pub(super) horodatage: Option<Horodatage>,
    /// PSH (`tcp_mark_push`), et MSG_EOR (rien ne s'y ajoute plus).
    pub(super) psh: bool,
    pub(super) eor: bool,
    /// Ses segments, et le MSS qui les a comptés, à son dernier envoi
    /// (`tcp_skb_pcount`, `tcp_skb_mss`).
    pub(super) segments: u32,
    pub(super) mss: u32,
    nb_fragments: u8,
    fragments: [Fragment; FRAGMENTS_MAX],
    /// Son partage avec le clone que lo a livré (`Partage`).
    partage: Original,
}

impl Tranche {
    fn neuve(seq: u32) -> Tranche {
        Tranche {
            debut: seq, fin: seq, syn: false, fin_tcp: false, taille_vraie: TETE, pure: false, avis: None, horodatage: None, psh: false, eor: false,
            segments: 0, mss: 0, nb_fragments: 0, fragments: [Fragment::default(); FRAGMENTS_MAX], partage: Original(None),
        }
    }

    /// Ses octets de données.
    pub(super) fn longueur(&self) -> u32 {
        self.fin.wrapping_sub(self.debut)
    }

    /// Le numéro qui suit tout ce qu'il porte (`end_seq`), SYN et FIN compris.
    pub(super) fn fin_seq(&self) -> u32 {
        self.fin.wrapping_add(u32::from(self.fin_tcp)).wrapping_add(u32::from(self.syn))
    }

    /// `tcp_set_skb_tso_segs` : un segment par MSS, un au moins.
    pub(super) fn segments_pour(&self, mss: u32) -> u32 {
        self.longueur().div_ceil(mss).max(1)
    }

    fn fragments(&self) -> &[Fragment] {
        &self.fragments[..self.nb_fragments as usize]
    }

    /// Le dernier fragment, s'il s'arrête à `bout` dans la page `page` : la
    /// suite s'y fond (`skb_can_coalesce`).
    fn se_prolonge(&self, page: u64, bout: u32) -> bool {
        self.fragments().last().is_some_and(|f| f.page == page && f.bout == bout)
    }

    /// Elle absorbe la tranche `s` (`tcp_skb_collapse_tstamp`) : la demande
    /// d'horodatage de `s`, s'il en a une, devient la sienne (sa clé, son heure),
    /// avec les drapeaux des deux.
    fn absorber_horodatage(&mut self, s: &Tranche) {
        if let Some(h) = s.horodatage {
            self.horodatage = Some(Horodatage { tx: h.tx | self.horodatage.map_or(0, |a| a.tx), ..h });
        }
    }

    /// Ajoute `n` octets dans la page `page`, à partir de `debut` dans la page :
    /// au dernier fragment s'il s'y prolonge, sinon un neuf (faux s'il n'y a
    /// plus de place : à l'appelant de l'avoir vu).
    fn ajouter(&mut self, page: u64, debut: u32, n: u32) -> bool {
        let fin = self.fin.wrapping_add(n);
        if self.se_prolonge(page, debut) {
            let f = &mut self.fragments[self.nb_fragments as usize - 1];
            f.fin = fin;
            f.bout = debut + n;
        } else if (self.nb_fragments as usize) < FRAGMENTS_MAX {
            self.fragments[self.nb_fragments as usize] = Fragment { fin, page, bout: debut + n };
            self.nb_fragments += 1;
        } else {
            return false;
        }
        self.fin = fin;
        true
    }
}

impl Timbre {
    /// Ce que porte de la demande `h` le segment [seq, seq + n) d'un morceau qui
    /// part de `debut` : le premier segment, et celui de la clé (le premier dont
    /// la fin passe la clé, `tcp_gso_tstamp` : le premier aussi, pour une clé
    /// d'avant le morceau, que `tcp_grow_skb` a passée à la tranche d'avant sans
    /// sa demande). None pour les autres.
    pub(super) fn du_segment(h: Horodatage, seq: u32, n: u32, debut: u32) -> Option<Timbre> {
        let premier = seq == debut;
        let cle = avant(h.cle, seq.wrapping_add(n)) && (premier || !avant(h.cle, seq));
        (premier || cle).then_some(Timbre { horodatage: h, premier, cle })
    }
}

/// La page des copies de la connexion (`sk->sk_frag`) : son numéro, où en est
/// l'écriture, combien de fragments de la file y pointent, et son jeton, que tient
/// aussi chaque paquet reçu dont les fragments y sont (`Partage`) : sans fragment ni
/// paquet, seule la connexion la tient (`page_ref_count` 1), et elle resservira depuis
/// son début. Sans mémoire pour le jeton, les fragments de la file décident seuls.
#[derive(Default)]
pub(super) struct PageDesCopies {
    numero: u32,
    decalage: u32,
    fragments: u32,
    jeton: Option<Arc<()>>,
}

impl core::fmt::Debug for PageDesCopies {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let tenue = self.jeton.as_ref().map_or(0, Arc::strong_count);
        write!(f, "PageDesCopies({}, {}, {} fragments, tenue {tenue})", self.numero, self.decalage, self.fragments)
    }
}

/// Ce qu'un `send` demande à son écriture (`tcp_sendmsg_locked`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Drapeaux {
    /// MSG_EOR : le dernier `sk_buff` écrit est fini, rien ne s'y ajoutera.
    pub eor: bool,
    /// MSG_OOB : des `sk_buff` d'un MSS (`tcp_send_mss` : `large_allowed` faux).
    pub oob: bool,
    /// MSG_MORE : la fin de l'envoi ne marque pas PSH (`tcp_push`).
    pub plus: bool,
}

/// Ce qu'a fait `ecrire` : les octets pris, et s'il a manqué de place (le
/// `wait_for_space` de `tcp_sendmsg_locked` : SOCK_NOSPACE, le programme
/// attendra, ou EAGAIN).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ecrit {
    pub octets: usize,
    pub attendre: bool,
}

/// Où sont les octets d'un envoi MSG_ZEROCOPY : à `decalage` octets du début de
/// l'envoi, l'adresse dans le programme, et combien d'octets suivent dans le
/// même morceau de son iovec (`iov_iter_get_pages2` n'en franchit pas la fin).
pub type PagesDuProgramme<'a> = &'a dyn Fn(usize) -> (u64, usize);

/// Un envoi MSG_ZEROCOPY (`ecrire`) : l'avis qui dira quand ses pages sont
/// lâchées, par son identité (le premier de ses numéros, que le noyau donne :
/// zerocopie.rs), et où sont ses octets chez le programme. Un `sk_buff` ne
/// tient qu'un avis (`skb_zerocopy_iter_stream` : -EEXIST pour un autre).
#[derive(Clone, Copy)]
pub struct EnvoiZerocopie<'a> {
    pub avis: u32,
    pub pages: PagesDuProgramme<'a>,
}

/// La demande d'horodatage d'émission que porte un `sk_buff` (SO_TIMESTAMPING :
/// le `tskey` et le `tx_flags` de son `skb_shared_info`, le `txstamp_ack` de
/// son `tcp_skb_cb`) : sa clé, le numéro du dernier octet de l'envoi qui l'a
/// posée (`tcp_tx_timestamp`) ; les drapeaux TX_* des envois qui l'ont posée,
/// en OU (inet ne les lit pas) ; l'heure où le segment de sa clé est parti
/// pour la dernière fois (le `skb_mstamp_ns` de son `sk_buff`, que dit
/// OPT_STATS ; 0 avant). Un `sk_buff` n'en a qu'une : une demande neuve sur le
/// même remplace l'ancienne, une coupe la donne au morceau de sa clé
/// (`tcp_fragment_tstamp`), une fusion à celui qui absorbe, si l'absorbé en
/// avait une (`tcp_skb_collapse_tstamp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Horodatage {
    pub cle: u32,
    pub tx: u32,
    pub depart: u64,
}

/// Ce qu'un segment qui part porte de la demande d'horodatage de sa tranche :
/// la demande, et pourquoi lui. `premier` : il est le premier du morceau qui
/// part (le `sk_buff` que reçoit la carte, d'un ou plusieurs segments : une
/// tranche neuve, ou un renvoi ; son `Sortant::morceau` dit où il finit) ;
/// SCHED voit ce morceau entier, et le pilote de lo, qui le reçoit entier (sa
/// TSO). `cle` : il porte la clé, le seul segment que timbre la découpe en
/// logiciel (GSO, `tcp_gso_tstamp`) : le pilote d'une carte qui ne sait pas
/// découper ne voit que lui. (Le noyau sait par où part le segment.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timbre {
    pub horodatage: Horodatage,
    pub premier: bool,
    pub cle: bool,
}

impl<P: Charge> Tcb<P> {
    // --- Ce que compte la file ---

    /// La file d'envoi en taille vraie (`sk_wmem_queued`, SO_MEMINFO).
    pub fn memoire_envoi(&self) -> usize {
        self.file_envoi
    }

    /// La part de la file comptée dans la mémoire de TCP (`sk_mem_charge`) : sans
    /// les pages d'un `sk_buff` de pur MSG_ZEROCOPY.
    pub(super) fn memoire_envoi_chargee(&self) -> usize {
        self.file_envoi - self.pages_pures
    }

    /// `__sk_stream_is_writeable(sk, 1)` : de quoi réveiller qui écrit, et
    /// POLLOUT : SO_SNDBUF moins la file au moins la moitié de la file, et la
    /// file sous SO_SNDBUF.
    pub fn ecrivable(&self) -> bool {
        self.file_envoi < self.sndbuf && self.sndbuf - self.file_envoi >= self.file_envoi / 2
    }

    /// `sk_stream_memory_free` : un `sk_buff` neuf est permis.
    fn memoire_libre(&self) -> bool {
        self.file_envoi < self.sndbuf
    }

    /// `tcp_wmem_schedule` : ce que la réserve laisse copier de `n` octets
    /// (`Tcb::prevoir`). Refusée, la file prend de force ce qui reste sous
    /// `tcp_wmem[0]`, pour que la connexion avance quand même
    /// (`sk_forced_mem_schedule`), et la copie s'arrête à l'avance. (Une avance
    /// négative, que Linux rendrait telle quelle, ne copie rien : il attendra.)
    fn copie_prevue(&mut self, n: usize) -> usize {
        if self.prevoir(n, true) {
            return n;
        }
        if WMEM0 > self.file_envoi {
            self.reserve.forcer(n.min(WMEM0 - self.file_envoi));
        }
        n.min(self.reserve.avance().max(0) as usize)
    }

    /// L'avis de MSG_ZEROCOPY que tient la tranche en queue, si rien n'en est
    /// parti (`skb_zcopy(tcp_write_queue_tail(sk))`, que regarde
    /// `msg_zerocopy_realloc` : un envoi qui suit peut allonger cet avis).
    pub fn avis_de_la_queue(&self) -> Option<u32> {
        self.queue_non_partie().and_then(|i| self.tranches[i].avis)
    }

    /// Une tranche tient-elle encore des pages de l'avis `avis` ? (Son
    /// dernier `sk_buff` rendu ou jeté, Linux le lâche.)
    pub fn tient_avis(&self, avis: u32) -> bool {
        self.tranches.iter().any(|t| t.avis == Some(avis))
    }

    /// `tcp_tx_timestamp` : un envoi qui a écrit demande l'horodatage
    /// d'émission de son dernier octet (`tx`, ses drapeaux TX_*). La demande va
    /// à la dernière tranche : la queue de la file d'émission
    /// (`tcp_write_queue_tail`), ou, quand tout est parti, le dernier `sk_buff`
    /// de la file de renvoi (`skb_rb_last`, un repli que la série 6.18 stable a
    /// reçu après v6.18 : notre Linux de référence, 6.18.33, l'a ; le dernier
    /// octet écrit y est). Sa clé ce dernier octet ; elle remplace celle que la
    /// tranche avait (les drapeaux des deux). L'heure de départ de sa clé :
    /// celle du dernier segment en vol si la tranche est partie, à venir sinon.
    /// Faux sans tranche où la poser (tout est acquitté, ou les files jetées :
    /// rien ne viendra).
    pub fn horodater(&mut self, tx: u32) -> bool {
        let cle = self.fin_des_donnees().wrapping_sub(1);
        let Some(i) = self.tranches.len().checked_sub(1) else { return false };
        let partie = !self.non_partie(i);
        let envoi = self.file.back().map_or(0, |e| e.envoi);
        let t = &mut self.tranches[i];
        if t.syn || avant(cle, t.debut) || !avant(cle, t.fin) {
            return false;
        }
        let ancienne = t.horodatage;
        let depart = if partie { envoi } else { 0 };
        t.horodatage = Some(Horodatage { cle, tx: tx | ancienne.map_or(0, |h| h.tx), depart });
        true
    }

    /// Les demandes d'horodatage qu'un ACK jusqu'à `ack` fera venir
    /// (`tcp_ack_tstamp`, dans `tcp_clean_rtx_queue`), chacune avec les octets
    /// que tiendra alors sa tranche, [debut, fin) (`__skb_tstamp_tx` copie le
    /// `sk_buff`) : celle d'une tranche rendue, ou rognée (de plusieurs
    /// segments, dont l'ACK en passe au moins un : `tcp_tso_acked`), dont la
    /// clé est dans ce que l'ACK acquitte de neuf. Une tranche d'un segment
    /// acquittée en partie ne fait rien venir (Linux s'arrête avant elle), ni
    /// plus tard (sa clé sera déjà passée). Rien pour un ACK que la connexion
    /// ne prendra pas (pas au-delà de SND.UNA, ou au-delà de SND.NXT).
    pub fn horodatages_a_l_ack(&self, ack: u32, mut f: impl FnMut(Horodatage, u32, u32)) {
        if !apres(ack, self.snd_una) || apres(ack, self.snd_nxt) {
            return;
        }
        let neuve = |h: Option<Horodatage>| h.filter(|h| !avant(h.cle, self.snd_una) && avant(h.cle, ack));
        for t in self.tranches.iter() {
            if !apres(t.fin_seq(), ack) {
                if let Some(h) = neuve(t.horodatage) {
                    f(h, t.debut, t.fin);
                }
                continue;
            }
            if t.segments > 1 && t.mss > 0 && apres(ack, t.debut) && avant(ack, t.fin)
                && t.fin.wrapping_sub(ack).div_ceil(t.mss) < t.segments
                && let Some(h) = neuve(t.horodatage)
            {
                f(h, ack, t.fin);
            }
            break;
        }
    }

    /// Le renvoi du segment [seq, seq + n), un morceau à lui seul (nous renvoyons
    /// segment par segment) : il porte la demande d'horodatage de sa tranche s'il
    /// en porte la clé (Linux coupe le `sk_buff` qu'il renvoie, et la demande va
    /// au morceau de sa clé : `tcp_fragment_tstamp`), et l'heure de départ de la
    /// clé devient la sienne.
    pub(super) fn timbre_du_renvoi(&mut self, seq: u32, n: u32, maintenant: u64) -> Option<Timbre> {
        let j = self.tranche_de(seq)?;
        let t = &mut self.tranches[j];
        let (debut, fin) = (t.debut, seq.wrapping_add(n));
        let h = t.horodatage.as_mut()?;
        if !avant(h.cle, fin) || (avant(h.cle, seq) && seq != debut) {
            return None;
        }
        h.depart = maintenant;
        Some(Timbre { horodatage: *h, premier: true, cle: true })
    }

    /// Ce que lo livre des octets [seq, seq + n) de leur tranche, et ses fragments :
    /// le clone du `sk_buff` (`loopback_xmit`, `__tcp_transmit_skb`), qui partage la
    /// tranche (`Partage`) et tient la page des copies de ses fragments. Pas un clone pour
    /// une tranche déjà partagée avec un clone encore vivant (une tête neuve, `pskb_copy` : un
    /// renvoi ne s'y trouve plus, qui décroche d'abord l'original, `decrocher_clone`), ni
    /// pour un envoi qui ne la commence pas (un renvoi d'une partie :
    /// `tcp_fragment` en ferait un `sk_buff` neuf), ni pour un segment de GSO (`gso` :
    /// `skb_segment`, un `sk_buff` neuf) ; ceux-là tiennent la page de leurs fragments,
    /// et seulement elle. Rien pour MSG_ZEROCOPY : la réception recopie ses pages dans des
    /// pages neuves, et décroche le clone (`skb_orphan_frags_rx`, `skb_copy_ubufs`) ; ses
    /// fragments sont alors ces pages. Sans mémoire pour le partage : rien (pas de clone,
    /// la page des copies n'en sait rien).
    pub fn pour_lo(&mut self, seq: u32, n: u32, gso: bool) -> (Option<Livre>, u8) {
        let fragments = self.fragments_de(seq, n);
        let page = self.page_tenue(seq, n);
        let Some(j) = self.tranche_de(seq) else { return (None, fragments) };
        let t = &mut self.tranches[j];
        if t.avis.is_some() {
            return (None, fragments);
        }
        let clone = !gso && t.debut == seq && !t.partage.clonee();
        if !clone && page.is_none() {
            return (None, fragments);
        }
        let p = Arc::new(Partage { emetteur: AtomicBool::new(clone), clone: AtomicBool::new(clone), _page: page });
        if clone {
            t.partage = Original(Some(p.clone()));
        }
        (Some(Livre(p)), fragments)
    }

    /// Le jeton de la page des copies courante, si les octets [seq, seq + n) de leur
    /// tranche ont un fragment dedans : ce que tiendra le paquet qui les porte.
    fn page_tenue(&self, seq: u32, n: u32) -> Option<Arc<()>> {
        let p = self.page_copies.as_ref()?;
        let jeton = p.jeton.as_ref()?;
        let page = PAGE_DE_COPIES | p.numero as u64;
        let t = &self.tranches[self.tranche_de(seq)?];
        let fin = seq.wrapping_add(n);
        let mut debut_f = t.debut;
        for f in t.fragments() {
            if f.page == page && avant(debut_f, fin) && apres(f.fin, seq) {
                return Some(jeton.clone());
            }
            debut_f = f.fin;
        }
        None
    }

    /// Les fragments que tiennent les octets [seq, seq + n) de leur tranche, quand lo
    /// les reçoit (un clone, ou un segment de GSO : `skb_segment`, `__skb_frag_ref`) :
    /// ceux de ses pages qu'ils touchent ; pour MSG_ZEROCOPY, les pages neuves où la
    /// réception les recopie (`skb_copy_ubufs` : une par page pleine).
    fn fragments_de(&self, seq: u32, n: u32) -> u8 {
        let Some(j) = self.tranche_de(seq) else { return 0 };
        let t = &self.tranches[j];
        if t.avis.is_some() {
            return n.div_ceil(PAGE as u32).min(FRAGMENTS_MAX as u32) as u8;
        }
        let fin = seq.wrapping_add(n);
        let mut debut_f = t.debut;
        let mut fragments = 0;
        for f in t.fragments() {
            if avant(debut_f, fin) && apres(f.fin, seq) {
                fragments += 1;
            }
            debut_f = f.fin;
        }
        fragments
    }

    /// La taille vraie du renvoi du segment [seq, seq + n) (son `Morceau`) : celle
    /// de sa tranche s'il en est une à lui seul ; le début d'une tranche plus
    /// longue, ce qu'en garde la première part de `tcp_fragment` (la tête, et
    /// tout ce que la suite n'emporte pas) ; ailleurs, une tête et ses octets
    /// (la suite d'une coupe).
    pub(super) fn taille_vraie_du_renvoi(&self, seq: u32, n: u32) -> u32 {
        let vraie = match self.tranche_de(seq).map(|j| &self.tranches[j]) {
            Some(t) if t.debut == seq => t.taille_vraie.saturating_sub(t.longueur().saturating_sub(n) as usize),
            _ => TETE + n as usize,
        };
        vraie as u32
    }

    /// La tranche qui attend en queue de la file d'émission
    /// (`tcp_write_queue_tail`), si rien n'en est parti.
    pub(super) fn queue_non_partie(&self) -> Option<usize> {
        let i = self.tranches.len().checked_sub(1)?;
        self.non_partie(i).then_some(i)
    }

    /// La première tranche qui attend de partir (`tcp_send_head`).
    pub(super) fn tete_non_partie(&self) -> Option<usize> {
        let i = self.tranches.partition_point(|t| t.syn || apres(self.snd_nxt, t.debut));
        (i < self.tranches.len() && self.non_partie(i)).then_some(i)
    }

    fn non_partie(&self, i: usize) -> bool {
        let t = &self.tranches[i];
        !t.syn && !apres(self.snd_nxt, t.debut)
    }

    /// Le `size_goal` de `tcp_xmit_size_goal`, avec le nombre de segments
    /// retenu (`gso_segs`) : il ne change que si la mesure sort de [goal,
    /// goal + MSS) ; MSG_OOB : le MSS.
    pub(super) fn taille_visee(&mut self, mss: u32, oob: bool) -> usize {
        if oob {
            return mss as usize;
        }
        let neuve = self.moitie_de_fenetre(carte::GSO_MAX);
        let mut but = self.gso_segs * mss;
        if neuve < but || neuve >= but + mss {
            self.gso_segs = (neuve / mss).min(carte::SEGMENTS_GSO_MAX);
            but = self.gso_segs * mss;
        }
        but.max(mss) as usize
    }

    /// `tcp_bound_to_half_wnd` : `n`, sauf au-delà de la moitié de la plus grande
    /// fenêtre de l'autre (toute, si elle ne passe pas 536 octets), sans
    /// descendre sous 68 octets d'IP moins nos en-têtes.
    pub(super) fn moitie_de_fenetre(&self, n: u32) -> u32 {
        let coupure = if self.max_fenetre > MSS_DEFAUT as u32 { self.max_fenetre / 2 } else { self.max_fenetre };
        let plancher = 48 - if self.ts.is_some() { TS_ALIGNE as u32 } else { 0 };
        if coupure > 0 && n > coupure { coupure.max(plancher) } else { n }
    }

    // --- L'écriture ---

    /// `tcp_skb_entail` : une tranche neuve en queue (sa place déjà prise), sa
    /// tête comptée et chargée ; la poussée une fois faite ne vaut plus
    /// (TCP_NAGLE_PUSH), et une connexion muette depuis plus d'un RTO repart de
    /// sa fenêtre de départ (`tcp_slow_start_after_idle_check`).
    fn ajouter_tranche(&mut self, maintenant: u64) {
        self.tranches.push_back(Tranche::neuve(self.fin_des_donnees()));
        self.file_envoi += TETE;
        self.reserve.charger(TETE);
        self.pousser = false;
        if self.file.is_empty() {
            let silence = maintenant.saturating_sub(self.dernier_envoi);
            if silence > self.rto {
                self.cc.redemarrer(silence, self.rto, maintenant);
            }
        }
    }

    /// `tcp_remove_empty_skb` : la tranche neuve en queue où rien n'a été écrit
    /// (`tcp_wmem_free_skb` : sa tête rendue à la réserve).
    fn retirer_tranche_vide(&mut self) {
        if let Some(i) = self.queue_non_partie()
            && self.tranches[i].longueur() == 0
            && !self.tranches[i].fin_tcp
        {
            // Toute sa taille vraie : sa tête, et les pages que des morceaux d'un envoi
            // MSG_ZEROCOPY fautif y ont laissées (`tcp_wmem_free_skb` : `skb->truesize`).
            let (taille_vraie, pure) = self.tranches.pop_back().map_or((TETE, false), |t| (t.taille_vraie, t.pure));
            self.file_envoi -= taille_vraie;
            if pure {
                self.pages_pures -= taille_vraie - TETE;
                self.reserve.decharger(TETE);
            } else {
                self.reserve.decharger(taille_vraie);
            }
        }
    }

    /// `tcp_mark_push` : PSH sur la tranche `i`, et ce qu'on a poussé jusqu'ici.
    fn marquer_poussee(&mut self, i: usize) {
        self.tranches[i].psh = true;
        self.pushed_seq = self.fin_des_donnees();
    }

    /// `forced_push` : plus d'une demi-fenêtre écrite depuis la dernière poussée.
    fn poussee_forcee(&self) -> bool {
        apres(self.fin_des_donnees(), self.pushed_seq.wrapping_add(self.max_fenetre / 2))
    }

    /// `sk_page_frag_refill` : une page de copies où il reste de quoi écrire, son
    /// numéro et où en est l'écriture. Plus rien ne la tient, ni fragment de la file
    /// ni paquet reçu : elle resservira depuis son début ; il en reste moins de 32
    /// octets : une neuve.
    fn page_des_copies(&mut self) -> (u32, u32) {
        match &mut self.page_copies {
            Some(p) if p.fragments == 0 && p.jeton.as_ref().is_none_or(|j| Arc::strong_count(j) == 1) => p.decalage = 0,
            Some(p) if p.decalage + RESTE_UTILE <= PAGE_DES_COPIES => {}
            _ => {
                self.pages_faites = self.pages_faites.wrapping_add(1);
                self.page_copies = Some(PageDesCopies { numero: self.pages_faites, decalage: 0, fragments: 0, jeton: Some(Arc::new(())) });
            }
        }
        self.page_copies.as_ref().map_or((0, 0), |p| (p.numero, p.decalage))
    }

    /// Un fragment de la tranche ne pointe plus sur `page` (rendu, ou retiré) :
    /// la page des copies en compte un de moins.
    fn lacher_fragment(&mut self, page: u64) {
        if let Some(p) = &mut self.page_copies
            && page == PAGE_DE_COPIES | p.numero as u64
        {
            p.fragments = p.fragments.saturating_sub(1);
        }
    }

    /// Un fragment de plus pointe sur `page` (une coupe le partage entre deux
    /// tranches : `skb_split` prend une référence de plus).
    fn tenir_fragment(&mut self, page: u64) {
        if let Some(p) = &mut self.page_copies
            && page == PAGE_DE_COPIES | p.numero as u64
        {
            p.fragments += 1;
        }
    }

    /// Ajoute jusqu'à `n` octets à la file d'envoi, comme `tcp_sendmsg_locked` :
    /// remplis par `remplir` (qui copie depuis le programme), découpés en
    /// tranches ; `zerocopie` : un envoi MSG_ZEROCOPY (son avis, et où sont ses
    /// octets chez le programme). Les tranches pleines partent en route (`tcp_push_one`, et une
    /// poussée de tout ce qui attend après une demi-fenêtre : `forced_push`), par
    /// `sortir`, comme dans `emettre` ; la fin de l'envoi (`tcp_push`) est à
    /// l'appelant (`emettre`), qui la fait après. Rend ce qui a été pris, et s'il
    /// a manqué de place ; une copie qui échoue : son erreur si rien n'a été pris
    /// (sinon ce qui l'a été, comme Linux).
    #[allow(clippy::too_many_arguments)]
    pub fn ecrire<E>(&mut self, n: usize, d: Drapeaux, zerocopie: Option<EnvoiZerocopie>, mut remplir: impl FnMut(&mut [u8]) -> Result<(), E>,
                     maintenant: u64, route: bool, mut sortir: impl FnMut(Sortant)) -> Result<Ecrit, E> {
        self.heure = maintenant;
        let mss = self.mss_courant();
        let but = self.taille_visee(mss, d.oob);
        self.but_ecrit = but;
        let mut fait = 0;
        let mut attendre = false;
        // Après une erreur de copie : ce qui a été pris, ou l'erreur.
        let mut erreur = None;
        // `goto new_segment` : la queue ne peut plus rien prendre (17 fragments).
        let mut neuve = false;
        while fait < n {
            let mut copie = 0;
            let queue = self.queue_non_partie();
            if let Some(i) = queue {
                copie = but as isize - self.tranches[i].longueur() as isize;
            }
            if neuve || copie <= 0 || queue.is_none_or(|i| self.tranches[i].eor) {
                neuve = false;
                if !self.memoire_libre() {
                    attendre = true;
                    break;
                }
                // Sa tête est demandée à la réserve (`tcp_stream_alloc_skb`), sauf pour
                // le premier `sk_buff` d'une connexion dont rien n'attend son ACK, qui
                // passe toujours (`tcp_rtx_and_write_queues_empty`,
                // `sk_forced_mem_schedule`).
                if self.tranches.try_reserve(1).is_err() {
                    attendre = true;
                    break;
                }
                if self.tranches.is_empty() {
                    self.reserve.forcer(TETE);
                } else if !self.prevoir(TETE, true) {
                    attendre = true;
                    break;
                }
                self.ajouter_tranche(maintenant);
                copie = but as isize;
            }
            let i = self.tranches.len() - 1;
            let copie = (copie as usize).min(n - fait);
            let r = match zerocopie {
                None => self.ecrire_une_copie(i, copie, &mut remplir),
                Some(z) => self.ecrire_des_pages(i, copie, fait, z, &mut remplir),
            };
            let pris = match r {
                Ok(Some(pris)) => pris,
                // Plus de fragment libre dans cette tranche, ou elle tient un autre avis :
                // PSH, et une neuve.
                Ok(None) => {
                    self.marquer_poussee(i);
                    neuve = true;
                    continue;
                }
                Err(Ok(())) => {
                    attendre = true;
                    break;
                }
                Err(Err(e)) => {
                    erreur = Some(e);
                    break;
                }
            };
            // Un envoi qui commence dans un `sk_buff` déjà écrit lui ôte son PSH.
            if fait == 0 {
                self.tranches[i].psh = false;
            }
            fait += pris;
            self.ecrit = true;
            if fait == n {
                if d.eor {
                    self.tranches[i].eor = true;
                }
                break;
            }
            if (self.tranches[i].longueur() as usize) < but || d.oob {
                continue;
            }
            // Une tranche pleine part tout de suite (`tcp_push_one`), ou tout ce qui
            // attend, après une demi-fenêtre sans PSH (`forced_push`).
            self.sans_route = !route;
            if self.poussee_forcee() {
                self.marquer_poussee(i);
                self.xmit(maintenant, NAGLE_PUSH, 0, &mut sortir);
                self.armer_sonde_si_bloque(maintenant);
            } else if self.tete_non_partie() == Some(i) {
                self.xmit(maintenant, NAGLE_PUSH, 1, &mut sortir);
            }
            self.sans_route = false;
        }
        self.retirer_tranche_vide();
        if attendre {
            // `wait_for_space` : SOCK_NOSPACE ; ce qui est écrit part sans attendre
            // la suite, malgré Nagle (`tcp_push` avec TCP_NAGLE_PUSH, sans MSG_MORE).
            self.sans_place = true;
            if fait > 0 {
                self.pousser = true;
                if let Some(i) = self.queue_non_partie() {
                    self.marquer_poussee(i);
                }
            }
        } else if fait > 0
            && let Some(i) = self.queue_non_partie()
            && (!d.plus || self.poussee_forcee())
        {
            // La fin de l'envoi (`tcp_push`) : PSH sur la queue, sauf MSG_MORE.
            self.marquer_poussee(i);
        }
        match erreur {
            Some(e) if fait == 0 => Err(e),
            _ => Ok(Ecrit { octets: fait, attendre }),
        }
    }

    /// Le chemin des copies de `tcp_sendmsg_locked` : au plus `copie` octets dans
    /// la tranche `i`, jusqu'au bout de la page des copies. Ok(None) : la tranche
    /// a ses 17 fragments ; Err(Ok) : la mémoire de TCP refuse ; Err(Err) : la
    /// copie a échoué.
    fn ecrire_une_copie<E>(&mut self, i: usize, copie: usize, remplir: &mut impl FnMut(&mut [u8]) -> Result<(), E>)
                           -> Result<Option<usize>, Result<(), E>> {
        let (numero, decalage) = self.page_des_copies();
        let page = PAGE_DE_COPIES | numero as u64;
        let fond = self.tranches[i].se_prolonge(page, decalage);
        if !fond && self.tranches[i].nb_fragments as usize >= FRAGMENTS_MAX {
            return Ok(None);
        }
        let copie = copie.min((PAGE_DES_COPIES - decalage) as usize);
        // Un `sk_buff` de pur MSG_ZEROCOPY qui reçoit une copie : ses pages
        // comptent désormais dans la mémoire de TCP, prévues puis chargées
        // (`tcp_downgrade_zcopy_pure`).
        if self.tranches[i].pure {
            if !self.prevoir(self.tranches[i].taille_vraie - TETE, true) {
                return Err(Ok(()));
            }
            self.rendre_pure(i);
        }
        let copie = self.copie_prevue(copie);
        if copie == 0 {
            return Err(Ok(()));
        }
        self.stocker(copie, remplir).map_err(|e| e.map_or(Ok(()), Err))?;
        let t = &mut self.tranches[i];
        t.ajouter(page, decalage, copie as u32);
        t.taille_vraie += copie;
        self.file_envoi += copie;
        self.reserve.charger(copie);
        if let Some(pc) = &mut self.page_copies {
            pc.decalage += copie as u32;
            if !fond {
                pc.fragments += 1;
            }
        }
        Ok(Some(copie))
    }

    /// Le chemin de MSG_ZEROCOPY (`skb_zerocopy_iter_stream`,
    /// `zerocopy_fill_skb_from_iter`) : au plus `copie` octets dans la tranche
    /// `i`, comptés en pages épinglées ; nous copions quand même (zerocopie.rs,
    /// dans le noyau). Une tranche vide qui commence ainsi est « pure ». La
    /// tranche tient l'avis d'un autre envoi (-EEXIST : un `sk_buff` n'en tient
    /// qu'un), ou plus de fragment libre, avant tout octet pris : Ok(None).
    fn ecrire_des_pages<E>(&mut self, i: usize, copie: usize, fait: usize, z: EnvoiZerocopie,
                           remplir: &mut impl FnMut(&mut [u8]) -> Result<(), E>) -> Result<Option<usize>, Result<(), E>> {
        if self.tranches[i].longueur() == 0 && self.tranches[i].avis.is_none() {
            self.tranches[i].pure = true;
        }
        let copie = if self.tranches[i].pure { copie } else { self.copie_prevue(copie) };
        if copie == 0 {
            return Err(Ok(()));
        }
        if self.tranches[i].avis.is_some_and(|a| a != z.avis) {
            return Ok(None);
        }
        let mut pris = 0;
        let avis_avant = self.tranches[i].avis;
        while pris < copie {
            if self.tranches[i].nb_fragments as usize == FRAGMENTS_MAX {
                break;
            }
            // Un appel à `iov_iter_get_pages2` : dans un seul morceau de l'iovec, au plus
            // les pages qu'il reste de fragments.
            let (adresse, dans_le_morceau) = (z.pages)(fait + pris);
            let debut_page = (adresse % PAGE) as u32;
            let libres = (FRAGMENTS_MAX - self.tranches[i].nb_fragments as usize) as u64;
            let n = ((copie - pris) as u64).min(dans_le_morceau as u64).min(libres * PAGE - debut_page as u64) as usize;
            if n == 0 {
                break;
            }
            let epinglees = (n as u64 + debut_page as u64).div_ceil(PAGE) * PAGE;
            // Les fragments de ces pages (`skb_fill_page_desc_noacc`, fondus quand ils se suivent).
            let mut a = adresse;
            let mut reste = n as u64;
            let mut place = true;
            while reste > 0 {
                let dans_la_page = (PAGE - a % PAGE).min(reste);
                if !self.tranches[i].ajouter(a / PAGE, (a % PAGE) as u32, dans_la_page as u32) {
                    place = false;
                    break;
                }
                a += dans_la_page;
                reste -= dans_la_page;
            }
            debug_assert!(place, "les pages épinglées tiennent dans les fragments libres");
            // Les octets eux-mêmes : copiés dans notre tampon. Une faute (EFAULT) défait TOUT cet
            // appel, les morceaux d'avant comme celui-ci (`skb_zerocopy_iter_stream` :
            // `iov_iter_revert`, puis `___pskb_trim`) : l'envoi rend ce qui précède l'appel, ou
            // l'erreur ; mesuré sous le Linux de référence (-EFAULT, rien d'envoyé, aucun avis,
            // quel que soit le morceau qui fautif). L'avis n'est pas posé (`skb_zcopy_set` vient
            // après). La taille vraie des morceaux d'avant reste chargée : `__zerocopy_sg_from_iter`
            // la charge avant de rendre l'erreur, et `___pskb_trim` ne la rend pas ; elle part avec
            // la tranche, ôtée si elle est vide (`tcp_remove_empty_skb`), ou à son acquittement.
            if let Err(e) = self.stocker(n, remplir) {
                self.defaire_des_pages(i, pris + n);
                self.reprendre_du_bout(pris);
                self.tranches[i].avis = avis_avant;
                return match e {
                    None => Err(Ok(())),
                    Some(e) => Err(Err(e)),
                };
            }
            let t = &mut self.tranches[i];
            t.taille_vraie += epinglees as usize;
            t.avis = Some(z.avis);
            self.file_envoi += epinglees as usize;
            // Les pages d'un `sk_buff` qui n'est pas pur sont chargées telles quelles,
            // sans prévision au-delà de la copie (`__zerocopy_sg_from_iter`) : l'avance
            // peut devenir négative (mesuré : -1060).
            if t.pure {
                self.pages_pures += epinglees as usize;
            } else {
                self.reserve.charger(epinglees as usize);
            }
            pris += n;
        }
        if pris == 0 {
            return Ok(None);
        }
        Ok(Some(pris))
    }

    /// Défait les `n` derniers octets ajoutés en fragments à la tranche `i`
    /// (une copie d'un envoi MSG_ZEROCOPY qui faute : `___pskb_trim`).
    fn defaire_des_pages(&mut self, i: usize, n: usize) {
        let t = &mut self.tranches[i];
        let fin = t.fin.wrapping_sub(n as u32);
        while let Some(f) = t.fragments().last().copied() {
            let debut = if t.nb_fragments >= 2 { t.fragments[t.nb_fragments as usize - 2].fin } else { t.debut };
            if !apres(f.fin, fin) {
                break;
            }
            if apres(debut, fin) || debut == fin {
                t.nb_fragments -= 1;
            } else {
                let f = &mut t.fragments[t.nb_fragments as usize - 1];
                f.bout -= f.fin.wrapping_sub(fin);
                f.fin = fin;
            }
        }
        t.fin = fin;
    }

    /// Les pages d'une tranche de pur MSG_ZEROCOPY passent dans la mémoire de TCP
    /// (chargées : l'appelant les a prévues).
    fn rendre_pure(&mut self, i: usize) {
        let t = &mut self.tranches[i];
        if t.pure {
            t.pure = false;
            self.pages_pures -= t.taille_vraie - TETE;
            self.reserve.charger(t.taille_vraie - TETE);
        }
    }

    // --- Les coupes et les fusions ---

    /// Coupe la tranche `i` après `n` octets (`tso_fragment` dans la file
    /// d'émission, `tcp_fragment` ailleurs) : la seconde est une tranche neuve, sa
    /// tête comptée et chargée (toujours permise : `tcp_stream_alloc_skb(..., true)`,
    /// `sk_forced_mem_schedule`), et
    /// emporte ce qui suit : ses octets, leur taille vraie, PSH, FIN et EOR (la
    /// première les perd) ; un fragment coupé en deux est tenu par les deux.
    /// Faux si la mémoire manque.
    pub(super) fn couper_tranche(&mut self, i: usize, n: u32) -> bool {
        if self.tranches.try_reserve(1).is_err() {
            return false;
        }
        let t = &mut self.tranches[i];
        // `tcp_fragment` décroche le clone (`skb_unclone_keeptruesize`).
        t.partage = Original(None);
        let coupe = t.debut.wrapping_add(n);
        let mut suite = Tranche::neuve(coupe);
        suite.fin = t.fin;
        suite.fin_tcp = t.fin_tcp;
        suite.psh = t.psh;
        suite.eor = t.eor;
        suite.avis = t.avis;
        suite.pure = t.pure;
        suite.mss = t.mss;
        // La demande d'horodatage va au morceau de sa clé (`tcp_fragment_tstamp`).
        if t.horodatage.is_some_and(|h| !avant(h.cle, coupe)) {
            suite.horodatage = t.horodatage.take();
        }
        let octets = t.fin.wrapping_sub(coupe) as usize;
        // Les fragments : ceux d'après la coupe passent à la suite ; celui qui
        // l'enjambe est aux deux, raccourci dans la première.
        let mut garde = 0;
        let mut partage = None;
        for (k, f) in t.fragments().iter().enumerate() {
            if !apres(f.fin, coupe) {
                garde = k + 1;
                continue;
            }
            let debut_f = if k == 0 { t.debut } else { t.fragments[k - 1].fin };
            if avant(debut_f, coupe) {
                partage = Some(f.page);
                garde = k + 1;
            }
            break;
        }
        let premier_suite = if partage.is_some() { garde - 1 } else { garde };
        for k in premier_suite..t.nb_fragments as usize {
            suite.fragments[k - premier_suite] = t.fragments[k];
        }
        suite.nb_fragments = (t.nb_fragments as usize - premier_suite) as u8;
        if partage.is_some() {
            let f = &mut t.fragments[garde - 1];
            f.bout -= f.fin.wrapping_sub(coupe);
            f.fin = coupe;
        }
        t.nb_fragments = garde as u8;
        t.fin = coupe;
        t.fin_tcp = false;
        t.psh = false;
        t.eor = false;
        // La taille vraie : la suite emporte ses octets (ses pages épinglées, Linux
        // les compte à l'octet : `buff->truesize += nlen`).
        suite.taille_vraie = TETE + octets;
        t.taille_vraie -= octets;
        if let Some(page) = partage {
            self.tenir_fragment(page);
        }
        self.file_envoi += TETE;
        self.reserve.forcer(TETE);
        self.reserve.charger(TETE);
        self.tranches.insert(i + 1, suite);
        true
    }

    /// `tcp_grow_skb` : la tranche `i` absorbe jusqu'à `n` octets de la suivante,
    /// si elle peut s'y fondre (`tcp_skb_can_collapse`, puis `skb_shift` : ni
    /// l'une ni l'autre de MSG_ZEROCOPY, et les fragments tiennent) ; vidée, la
    /// suivante disparaît, sa tête rendue, ses drapeaux et sa demande
    /// d'horodatage à la première (`tcp_eat_one_skb`). Une demande reste à sa
    /// tranche quand une partie seulement des octets passe, même celui de sa
    /// clé : Linux la garde au `sk_buff`.
    pub(super) fn grandir_tranche(&mut self, i: usize, n: u32) {
        if i + 1 >= self.tranches.len() {
            return;
        }
        let (t, s) = (&self.tranches[i], &self.tranches[i + 1]);
        if t.eor || t.avis.is_some() || s.avis.is_some() || t.pure != s.pure {
            return;
        }
        let n = n.min(s.longueur());
        if n == 0 {
            return;
        }
        if !self.deplacer_octets(i, n) {
            return;
        }
        if self.tranches[i + 1].longueur() == 0 {
            let s = self.tranches.remove(i + 1).expect("la suivante");
            let t = &mut self.tranches[i];
            t.psh |= s.psh;
            t.fin_tcp |= s.fin_tcp;
            t.eor = s.eor;
            t.absorber_horodatage(&s);
            self.file_envoi -= s.taille_vraie;
            self.reserve.decharger(s.taille_vraie);
        }
    }

    /// `skb_shift` : `n` octets du début de la tranche `i + 1` à la fin de la
    /// tranche `i`, avec leurs fragments (le premier se fond au dernier de `i`
    /// s'il le prolonge). Faux, rien de fait, si les fragments ne tiennent pas.
    /// Les références des pages de copies suivent `skb_shift` : un fragment
    /// entier fondu en lâche une, un fragment coupé non fondu en prend une.
    fn deplacer_octets(&mut self, i: usize, n: u32) -> bool {
        let s = self.tranches[i + 1].clone();
        let coupe = s.debut.wrapping_add(n);
        // D'abord, compter : tout ou rien.
        let mut nb = self.tranches[i].nb_fragments as usize;
        let mut d = s.debut;
        for (k, f) in s.fragments().iter().enumerate() {
            if !avant(d, coupe) {
                break;
            }
            if k > 0 || !self.tranches[i].se_prolonge(f.page, f.bout - f.fin.wrapping_sub(d)) {
                nb += 1;
            }
            d = f.fin;
        }
        if nb > FRAGMENTS_MAX {
            return false;
        }
        let mut entiers = 0;
        let mut d = s.debut;
        for f in s.fragments() {
            if !avant(d, coupe) {
                break;
            }
            let entier = !apres(f.fin, coupe);
            let fin = if entier { f.fin } else { coupe };
            let debut_page = f.bout - f.fin.wrapping_sub(d);
            let fond = self.tranches[i].se_prolonge(f.page, debut_page);
            let ajoute = self.tranches[i].ajouter(f.page, debut_page, fin.wrapping_sub(d));
            debug_assert!(ajoute, "les fragments ont été comptés");
            if entier {
                entiers += 1;
                if fond {
                    self.lacher_fragment(f.page);
                }
            } else if !fond {
                self.tenir_fragment(f.page);
            }
            d = f.fin;
        }
        // `skb_prepare_for_shift` décroche les clones des deux.
        let t = &mut self.tranches[i];
        t.taille_vraie += n as usize;
        t.partage = Original(None);
        let s = &mut self.tranches[i + 1];
        s.partage = Original(None);
        s.fragments.copy_within(entiers..s.nb_fragments as usize, 0);
        s.nb_fragments -= entiers as u8;
        s.debut = coupe;
        s.taille_vraie -= n as usize;
        true
    }
}

impl<P: Charge> Tcb<P> {
    // --- Le SYN, le FIN, l'ACK, la purge ---

    /// Le SYN d'une connexion qui s'ouvre est un `sk_buff` de la file de
    /// retransmission jusqu'à son ACK (`tcp_connect_queue_skb`) : sa tête compte.
    pub(super) fn tranche_du_syn(&mut self) {
        let mut t = Tranche::neuve(self.iss);
        t.syn = true;
        t.segments = 1;
        if self.tranches.try_reserve(1).is_ok() {
            self.tranches.push_back(t);
            self.file_envoi += TETE;
            self.reserve.forcer(TETE);
            self.reserve.charger(TETE);
        }
    }

    /// `tcp_send_fin` : le FIN sur la queue qui n'est pas encore partie ; sous la
    /// pression de la mémoire de TCP, sur le dernier `sk_buff` déjà parti (il
    /// partira avec son renvoi : SND.NXT avance comme s'il y était déjà, et notre
    /// dernier segment en vol le porte) ; sinon une tranche à lui, sa tête comptée
    /// quoi qu'il arrive (`sk_forced_mem_schedule`). Faux : le FIN est déjà parti
    /// avec le dernier `sk_buff`.
    pub(super) fn fin_dans_les_tranches(&mut self) -> bool {
        if let Some(i) = self.queue_non_partie() {
            self.tranches[i].fin_tcp = true;
            return true;
        }
        let pression = matches!(self.memoire, Memoire::Pression | Memoire::Excedent | Memoire::Limite);
        if pression
            && self.tranches.back().is_some_and(|t| !t.syn)
            && !self.file.is_empty()
            && let Some(t) = self.tranches.back_mut()
        {
            t.fin_tcp = true;
            self.fin_au_dernier_en_vol();
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            return false;
        }
        let mut t = Tranche::neuve(self.fin_des_donnees());
        t.fin_tcp = true;
        if self.tranches.try_reserve(1).is_ok() {
            self.tranches.push_back(t);
            self.file_envoi += TETE;
            self.reserve.forcer(TETE);
            self.reserve.charger(TETE);
        }
        true
    }

    /// SND.UNA a avancé (`tcp_clean_rtx_queue`) : les tranches acquittées sont
    /// rendues ; celle qu'il coupe perd ses octets acquittés si elle a fait
    /// plusieurs segments (`tcp_tso_acked`, `tcp_trim_head`), rien sinon.
    pub(super) fn liberer_tranches(&mut self) {
        while let Some(t) = self.tranches.front() {
            if !apres(t.fin_seq(), self.snd_una) {
                let t = self.tranches.pop_front().expect("la tête");
                self.rendre_tranche(&t);
                continue;
            }
            if t.segments > 1 && apres(self.snd_una, t.debut) {
                self.rogner_tranche(0);
            }
            break;
        }
    }

    /// Ce qu'une tranche rendue tenait : sa taille vraie, ses pages ; ce qui en
    /// était chargé revient à la réserve (`tcp_wmem_free_skb` : la tête seule, pour
    /// un `sk_buff` de pur MSG_ZEROCOPY).
    fn rendre_tranche(&mut self, t: &Tranche) {
        self.file_envoi -= t.taille_vraie;
        if t.pure {
            self.pages_pures -= t.taille_vraie - TETE;
            self.reserve.decharger(TETE);
        } else {
            self.reserve.decharger(t.taille_vraie);
        }
        for f in t.fragments() {
            self.lacher_fragment(f.page);
        }
    }

    /// `tcp_trim_head` : la tranche `j` perd ce qui est déjà acquitté, octet par
    /// octet ; ses fragments mangés sont lâchés ; ses segments recomptés au MSS de
    /// son envoi.
    pub(super) fn rogner_tranche(&mut self, j: usize) {
        let t = &self.tranches[j];
        if !apres(self.snd_una, t.debut) {
            return;
        }
        let jusqu_a = if apres(self.snd_una, t.fin) { t.fin } else { self.snd_una };
        let n = jusqu_a.wrapping_sub(t.debut) as usize;
        let manges = t.fragments().iter().take_while(|f| !apres(f.fin, jusqu_a)).count();
        let mut lachees = [0u64; FRAGMENTS_MAX];
        for (k, f) in t.fragments()[..manges].iter().enumerate() {
            lachees[k] = f.page;
        }
        for &page in &lachees[..manges] {
            self.lacher_fragment(page);
        }
        let t = &mut self.tranches[j];
        // `tcp_trim_head` décroche le clone (`skb_unclone`).
        t.partage = Original(None);
        t.fragments.copy_within(manges..t.nb_fragments as usize, 0);
        t.nb_fragments -= manges as u8;
        t.debut = jusqu_a;
        t.taille_vraie -= n;
        if t.segments > 1 && t.mss > 0 {
            t.segments = t.segments_pour(t.mss);
        }
        let pure = t.pure;
        self.file_envoi -= n;
        if pure {
            self.pages_pures -= n;
        } else {
            self.reserve.decharger(n);
        }
    }

    /// Les files jetées (`tcp_write_queue_purge`) : plus rien n'est compté, et ce
    /// qui était chargé revient à la réserve.
    pub(super) fn jeter_les_tranches(&mut self) {
        self.reserve.decharger(self.memoire_envoi_chargee());
        self.tranches.clear();
        self.file_envoi = 0;
        self.pages_pures = 0;
        if let Some(p) = &mut self.page_copies {
            p.fragments = 0;
        }
    }

    // --- L'émission (`tcp_write_xmit`, tcp.rs) ---

    /// La tranche qui porte le numéro `seq`.
    pub(super) fn tranche_de(&self, seq: u32) -> Option<usize> {
        let i = self.tranches.partition_point(|t| !apres(t.fin_seq(), seq));
        (i < self.tranches.len() && !avant(seq, self.tranches[i].debut)).then_some(i)
    }

    /// La tranche qui est exactement [seq, fin_seq) : un `sk_buff` d'un seul de
    /// nos segments en vol, que son renvoi peut couper ou fondre comme Linux.
    pub(super) fn tranche_entiere(&self, seq: u32, fin_seq: u32) -> Option<usize> {
        let j = self.tranche_de(seq)?;
        let t = &self.tranches[j];
        (t.debut == seq && t.fin_seq() == fin_seq).then_some(j)
    }

    /// `skb_unclone_keeptruesize` de la tranche qui contient `seq` : son original ne
    /// partage plus sa tête avec le clone que lo a livré (la copie se fait en place : ses
    /// octets, déjà comptés, ne changent pas, d'où « keeptruesize »).
    pub(super) fn decrocher_clone(&mut self, seq: u32) {
        if let Some(j) = self.tranche_de(seq) {
            self.tranches[j].partage = Original(None);
        }
    }

    /// La tranche `k` est-elle partagée avec un clone que le récepteur tient encore
    /// (`skb_cloned`) ? `tcp_can_collapse` refuse d'en fondre une : le clone garde sa
    /// tête, et la fondre lui arracherait ce qu'il lit.
    pub(super) fn tranche_clonee(&self, k: usize) -> bool {
        self.tranches[k].partage.clonee()
    }

    /// `tcp_retrans_try_collapse` sur des tranches entières : la tranche `j`
    /// absorbe la suivante (`tcp_collapse_retrans` : `skb_shift`, puis
    /// `tcp_eat_one_skb`). Faux si elles ne le peuvent pas (MSG_EOR, MSG_ZEROCOPY,
    /// les fragments).
    pub(super) fn fondre_tranches(&mut self, j: usize) -> bool {
        if j + 1 >= self.tranches.len() {
            return false;
        }
        let (t, s) = (&self.tranches[j], &self.tranches[j + 1]);
        if t.eor || t.avis.is_some() || s.avis.is_some() || t.fin_tcp {
            return false;
        }
        let n = s.longueur();
        if n > 0 && !self.deplacer_octets(j, n) {
            return false;
        }
        let s = self.tranches.remove(j + 1).expect("la suivante");
        let t = &mut self.tranches[j];
        t.psh |= s.psh;
        t.fin_tcp |= s.fin_tcp;
        t.eor = s.eor;
        t.absorber_horodatage(&s);
        t.segments = 1;
        self.file_envoi -= s.taille_vraie;
        self.reserve.decharger(s.taille_vraie);
        true
    }

    /// `tcp_cwnd_test` : combien de segments peuvent partir, au plus la moitié de
    /// la cwnd par `sk_buff` (« au moins deux paquets GSO en vol »).
    pub(super) fn quota_cwnd(&self) -> u32 {
        let (en_vol, cwnd) = (self.paquets_en_vol(), self.cc.cwnd);
        if en_vol >= cwnd { 0 } else { (cwnd / 2).max(1).min(cwnd - en_vol) }
    }

    /// `tcp_tso_segs` (`tcp_tso_autosize`) : les segments d'un `sk_buff` qui part,
    /// d'après le débit (une milliseconde, `sk_pacing_shift`) et la proximité de
    /// l'autre (plus il est près, plus gros : `tcp_tso_rtt_log`, 9) ; deux au moins
    /// (`tcp_min_tso_segs`).
    pub(super) fn segments_tso(&self, mss: u32) -> u32 {
        let mut octets = (self.cc.pacing >> carte::PACING_DECALAGE).min(u64::from(carte::GSO_MAX));
        let min_rtt = self.min_rtt.valeur();
        let r = if min_rtt == u64::MAX { u64::MAX } else { (min_rtt / 1000) >> 9 };
        if r < 32 {
            octets += u64::from(carte::GSO_MAX >> r);
        }
        let octets = octets.min(u64::from(carte::GSO_MAX)) as u32;
        (octets / mss).max(2).min(carte::SEGMENTS_GSO_MAX)
    }

    /// `tcp_snd_wnd_test` : le premier segment de la tranche `i` tient-il dans la
    /// fenêtre de l'autre ?
    pub(super) fn premier_segment_passe(&self, i: usize, mss: u32) -> bool {
        let t = &self.tranches[i];
        let fin = if t.longueur() > mss { t.debut.wrapping_add(mss) } else { t.fin_seq() };
        !apres(fin, self.snd_una.wrapping_add(self.snd_wnd))
    }

    /// `tcp_nagle_check` : un dernier segment incomplet attend-il ? TCP_CORK ou
    /// MSG_MORE toujours ; Nagle (ni TCP_NODELAY ni poussée), tant qu'un petit
    /// segment déjà parti n'est pas acquitté (la règle de Minshall).
    pub(super) fn nagle_retient(&self, partiel: bool, nonagle: u8) -> bool {
        let petit_en_vol = apres(self.snd_sml, self.snd_una) && !apres(self.snd_sml, self.snd_nxt);
        partiel && (nonagle & NAGLE_CORK != 0 || (nonagle == 0 && !self.file.is_empty() && petit_en_vol))
    }

    /// `tcp_nagle_test` : la tranche `i`, d'un segment, peut-elle partir ? Toujours
    /// poussée (une tranche qui n'est pas la dernière ne recevra plus rien), en
    /// mode urgent, ou avec son FIN.
    pub(super) fn nagle_laisse(&self, i: usize, mss: u32, nonagle: u8) -> bool {
        let t = &self.tranches[i];
        nonagle & NAGLE_PUSH != 0 || self.mode_urgent() || t.fin_tcp || !self.nagle_retient(t.longueur() < mss, nonagle)
    }

    /// `tcp_mss_split_point` : ce que la tranche `i` peut envoyer tout de suite,
    /// au plus `quota` segments : jusqu'au bord de la fenêtre de l'autre, au
    /// dernier MSS entier si Nagle retiendrait le reste.
    pub(super) fn point_de_coupe(&self, i: usize, mss: u32, quota: u32, nonagle: u8) -> u32 {
        let t = &self.tranches[i];
        let fenetre = self.snd_una.wrapping_add(self.snd_wnd).wrapping_sub(t.debut);
        let max = mss * quota;
        if max <= fenetre && i + 1 < self.tranches.len() {
            return max;
        }
        let voulu = t.longueur().min(fenetre);
        if max <= voulu {
            return max;
        }
        let partiel = voulu % mss;
        if self.nagle_retient(partiel != 0, nonagle) { voulu - partiel } else { voulu }
    }

    /// `tcp_tso_should_defer` : attendre plutôt que de couper la tranche `i`, si un
    /// ACK doit bientôt ouvrir de quoi l'envoyer entière (ni en reprise, ni après
    /// plus d'une milliseconde sans rien écrire ; moins qu'un tiers de fenêtre de
    /// libre ; l'ACK de la tête attendu dans moins d'une demi-SRTT, et 1 ms) ; dit
    /// aussi ce qui limitait.
    pub(super) fn reporter(&self, i: usize, max_segs: u32, cwnd_limitee: &mut bool, rwnd_limitee: &mut bool) -> bool {
        if matches!(self.cc.phase, Phase::Reprise | Phase::Perte) {
            return false;
        }
        if self.heure as i64 - self.depart as i64 - 1_000_000 > 0 {
            return false;
        }
        let t = &self.tranches[i];
        let mss = self.mss_borne();
        let en_vol = self.paquets_en_vol();
        let fenetre = self.snd_una.wrapping_add(self.snd_wnd).wrapping_sub(t.debut);
        let cwnd = self.cc.cwnd.saturating_sub(en_vol).saturating_mul(mss);
        let limite = fenetre.min(cwnd);
        if limite >= max_segs.saturating_mul(mss) {
            return false;
        }
        if i + 1 < self.tranches.len() && limite >= t.longueur() {
            return false;
        }
        let morceau = self.snd_wnd.min(self.cc.cwnd.saturating_mul(mss)) / 3;
        if limite >= morceau {
            return false;
        }
        let Some(tete) = self.file.front() else { return false };
        let srtt = self.rtt.srtt();
        let attendu = tete.envoi.wrapping_add(srtt);
        let dans = attendu as i64 - self.heure as i64;
        let seuil = (srtt / 2).min(1_000_000) as i64;
        if dans - seuil > 0 {
            return false;
        }
        if cwnd < fenetre {
            if cwnd <= t.longueur() {
                *cwnd_limitee = true;
                return true;
            }
        } else if fenetre <= t.longueur() {
            *rwnd_limitee = true;
            return true;
        }
        !(t.fin_tcp || t.eor)
    }
}

#[cfg(test)]
mod essais {
    use super::super::essais::{etablie, octets, C, HEURE, ISS};
    use super::*;
    use alloc::{vec, vec::Vec};

    fn ecrire(c: &mut C, n: usize) {
        assert_eq!(c.ecrire_simple::<()>(n, |d| {
            d.fill(1);
            Ok(())
        }, |_| {}), Ok(n));
        c.emettre(HEURE, |_| {});
    }

    fn acquitter(c: &mut C, ack: u32) {
        let a = Tcp { source: 40000, destination: 80, seq: 1001, ack, drapeaux: tcp::ACK, fenetre: 65535, ..Tcp::default() };
        c.recevoir(&a, octets(0, 0), HEURE);
    }

    /// Où s'arrête, dans sa page, le dernier fragment de la dernière tranche.
    fn bout(c: &C) -> u32 {
        c.tranches.back().and_then(|t| t.fragments().last()).map_or(0, |f| f.bout)
    }

    /// La page des copies ne resservit depuis son début que quand plus rien ne la tient,
    /// ni fragment de la file d'envoi, ni paquet que lo a livré (`sk_page_frag_refill` :
    /// `page_ref_count` 1), même après que l'émetteur a rendu ses `sk_buff`.
    #[test]
    fn la_page_des_copies_tenue_par_ce_que_lo_a_livre() {
        let mut c = etablie(true);
        c.reglages.nodelay = true;
        let debut = ISS + 1;
        ecrire(&mut c, 1000);
        // Lo livre le clone du `sk_buff` : partagé, il tient la page.
        let (livre, fragments) = c.pour_lo(debut, 1000, false);
        assert!(livre.as_ref().is_some_and(Livre::clonee) && fragments == 1);
        assert!(c.tranches[0].partage.clonee());
        acquitter(&mut c, debut + 1000);
        assert!(livre.as_ref().is_some_and(|l| !l.clonee()), "l'émetteur a rendu l'original");
        ecrire(&mut c, 1000);
        assert_eq!(bout(&c), 2000, "la page continue : le clone la tient");
        // Un segment de GSO : pas un clone, mais il tient la page.
        let (segment, _) = c.pour_lo(debut + 1000, 1000, true);
        assert!(segment.as_ref().is_some_and(|l| !l.clonee()) && !c.tranches[0].partage.clonee());
        drop(livre);
        acquitter(&mut c, debut + 2000);
        ecrire(&mut c, 1000);
        assert_eq!(bout(&c), 3000, "le segment la tient encore");
        drop(segment);
        acquitter(&mut c, debut + 3000);
        ecrire(&mut c, 1000);
        assert_eq!(bout(&c), 1000, "plus rien ne la tient : elle resservit depuis son début");
    }

    /// La demande d'horodatage va à la queue de la file d'émission (`tcp_tx_timestamp`), ou, quand
    /// tout est déjà parti, au dernier `sk_buff` de la file de renvoi (`skb_rb_last`, en 6.18.33),
    /// avec l'heure de départ de son dernier segment.
    #[test]
    fn l_horodatage_se_pose_sur_la_queue_ou_le_dernier_parti() {
        let mut c = etablie(true);
        c.reglages.nodelay = true;
        ecrire(&mut c, 1000);
        let depart = c.file.back().map(|e| e.envoi);
        assert!(c.horodater(1), "tout est parti : le dernier sk_buff de la file de renvoi la porte");
        assert!(c.tranches[0].horodatage.is_some_and(|h| h.cle == ISS + 1000 && Some(h.depart) == depart));
        assert_eq!(c.ecrire_simple::<()>(500, |d| {
            d.fill(1);
            Ok(())
        }, |_| {}), Ok(500));
        assert!(c.horodater(1), "la queue de la file d'émission attend de partir");
        assert!(c.tranches[1].horodatage.is_some_and(|h| h.cle == ISS + 1 + 1500 - 1 && h.depart == 0));
    }

    /// Un renvoi décroche l'original (`skb_unclone_keeptruesize`, `__tcp_retransmit_skb`) : le
    /// clone que le récepteur tient n'est plus partagé, il peut recevoir de nouveau des fusions ;
    /// et le renvoi part en clone du nouvel original.
    #[test]
    fn un_renvoi_decroche_le_clone_de_lo() {
        let mut c = etablie(true);
        c.reglages.nodelay = true;
        let debut = ISS + 1;
        ecrire(&mut c, 1000);
        let livre = c.pour_lo(debut, 1000, false).0.unwrap();
        assert!(livre.clonee() && c.tranches[0].partage.clonee());
        assert!(c.envoyer_entree(0, HEURE, &mut |_| {}));
        assert!(!livre.clonee(), "le clone du récepteur n'est plus partagé");
        assert!(!c.tranches[0].partage.clonee(), "l'original est décroché");
        let renvoye = c.pour_lo(debut, 1000, false).0.unwrap();
        assert!(renvoye.clonee(), "le renvoi part en clone du nouvel original");
    }

    /// Un renvoi n'accole pas la tranche suivante quand lo en a livré un clone que le récepteur
    /// tient encore (`tcp_can_collapse` : `skb_cloned`) ; sans ce clone, il l'accole.
    #[test]
    fn un_renvoi_n_accole_pas_une_tranche_clonee() {
        let mut c = etablie(true);
        c.reglages.nodelay = true;
        let debut = ISS + 1;
        ecrire(&mut c, 100);
        ecrire(&mut c, 100);
        assert_eq!(c.tranches.len(), 2);
        let livre = c.pour_lo(debut + 100, 100, false).0.unwrap();
        assert!(livre.clonee());
        assert!(c.envoyer_entree(0, HEURE, &mut |_| {}));
        assert_eq!((c.file[0].fin_seq.wrapping_sub(c.file[0].seq), c.file.len()), (100, 2), "la suivante, clonée, reste à part");
        drop(livre);
        assert!(c.envoyer_entree(0, HEURE, &mut |_| {}));
        assert_eq!((c.file[0].fin_seq.wrapping_sub(c.file[0].seq), c.file.len()), (200, 1), "sans clone, elle s'accole");
    }

    /// Une fusion prend la tête du clone (`rendre_tete`) : l'original n'est plus partagé
    /// (un renvoi le clone de nouveau, un partage neuf), mais la page reste tenue.
    #[test]
    fn la_tete_rendue_garde_la_page() {
        let mut c = etablie(true);
        c.reglages.nodelay = true;
        let debut = ISS + 1;
        ecrire(&mut c, 1000);
        let (livre, _) = c.pour_lo(debut, 1000, false);
        let livre = livre.unwrap();
        // Encore partagé (pas décroché par un renvoi) : une tête neuve (`pskb_copy`), pas un clone.
        assert!(c.pour_lo(debut, 1000, false).0.is_some_and(|l| !l.clonee()));
        livre.rendre_tete();
        assert!(!livre.clonee() && !c.tranches[0].partage.clonee());
        let (encore, _) = c.pour_lo(debut, 1000, false);
        assert!(encore.as_ref().is_some_and(Livre::clonee) && c.tranches[0].partage.clonee());
        drop(encore);
        acquitter(&mut c, debut + 1000);
        ecrire(&mut c, 1000);
        assert_eq!(bout(&c), 2000, "la tête rendue tient la page");
    }

    /// Un envoi MSG_ZEROCOPY dont le deuxième morceau de l'iovec faute : rien n'est écrit, le
    /// premier morceau non plus (`iov_iter_revert`), et ce qui s'écrit ensuite part intact.
    #[test]
    fn un_envoi_zerocopie_qui_faute_ne_laisse_rien() {
        let mut c = etablie(true);
        c.reglages.nodelay = true;
        c.reglages.cork = true;
        let avant_ = c.write_seq();
        assert_eq!(c.ecrire_simple::<()>(10, |d| {
            d.fill(1);
            Ok(())
        }, |_| {}), Ok(10));
        // Deux morceaux de 1000 octets, à deux adresses.
        let pages = |k: usize| if k < 1000 { (0x10_0000 + k as u64, 1000 - k) } else { (0x20_0000 + (k - 1000) as u64, 2000 - k) };
        for perdu in [Some(14), None] {
            let mut appels = 0;
            let r = c.ecrire(2000, Drapeaux::default(), Some(EnvoiZerocopie { avis: 3, pages: &pages }), |d| {
                appels += 1;
                d.fill(9);
                if appels == 2 { Err(perdu) } else { Ok(()) }
            }, HEURE, true, |_| {});
            assert!(matches!(r, Err(e) if e == perdu));
            assert_eq!(appels, 2);
            assert_eq!(c.write_seq(), avant_.wrapping_add(10), "le premier morceau n'est pas écrit non plus");
        }
        assert_eq!(c.ecrire_simple::<()>(10, |d| {
            d.fill(2);
            Ok(())
        }, |_| {}), Ok(10));
        c.reglages.cork = false;
        let mut parti = Vec::new();
        let mut debuts = Vec::new();
        c.emettre(HEURE, |s| debuts.push((s.debut, s.longueur)));
        for (debut, longueur) in debuts {
            let mut o = vec![0; longueur];
            c.copier_envoi(debut, &mut o);
            parti.extend_from_slice(&o);
        }
        assert_eq!(parti, [[1u8; 10], [2; 10]].concat());
    }
}
