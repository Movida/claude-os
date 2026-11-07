//! Les `sk_buff` d'un datagramme que fait la machine (`__ip_append_data`,
//! net/ipv4/ip_output.c), et leur taille vraie : ce que compte SO_SNDBUF de
//! la socket qui l'envoie (`sk_wmem_alloc`), et, s'il passe par lo, SO_RCVBUF
//! de celle qui le reçoit (`sk_rmem_alloc` : lo livre le même `sk_buff`).
//!
//! CE QUE LINUX FAIT. Un envoi d'UDP ou de ping (et une réponse ou une erreur
//! d'ICMP) assemble le datagramme en `sk_buff` de la taille de ses fragments
//! à venir. Le premier a une tête allouée pour l'en-tête IP, celui du
//! transport, les données et la place des en-têtes de liaison
//! (`LL_RESERVED_SPACE`, 16 octets pour Ethernet comme pour lo, plus 15) :
//! `kmalloc_reserve` la prend dans le petit cache des têtes (704 octets,
//! `skb_shared_info` comprise) ou l'arrondit à une taille de `kmalloc` (des
//! puissances de deux, au-delà de 8 Kio des pages) ; sa taille vraie est
//! celle de l'objet, plus le `sk_buff` (256). Au-delà de `SKB_MAX_ALLOC`
//! (16 064 octets), la tête ne garde que les en-têtes, et les données vont
//! dans des fragments de pages, comptés à l'octet. Un datagramme plus grand
//! que la MTU en fait plusieurs, chacun de la taille d'un fragment IP. Un
//! envoi qui s'ajoute à un datagramme bouché (MSG_MORE, UDP_CORK) remplit le
//! dernier `sk_buff` jusqu'à la MTU par des fragments de pages (comptés à
//! l'octet) si la carte les sait (lo), sinon (notre virtio-net : voir plus bas) par la queue de sa
//! tête, qui a alors la MTU entière dès son premier envoi, puis en fait un neuf ; chacun de ces `sk_buff` de plus ne se
//! fait que si la socket, avec ce que cet envoi a déjà pris, reste sous le
//! double de SO_SNDBUF. Un envoi avec UDP_SEGMENT (`cork->gso_size`) est
//! « paginé » : sa MTU est celle de n'importe quel paquet IPv4 (IP_MAX_MTU, il
//! n'est jamais fragmenté : GSO le découpe en datagrammes de la taille du
//! segment, après IP), et son seul `sk_buff` ne garde dans sa tête que les
//! en-têtes, tout le reste en fragments de pages, quelle que soit sa taille
//! (`paged`). Mesuré (sous 6.18.33, par lo) :
//! 0 à 325 octets d'UDP, 960 ; 326 à 645, 1280 ; puis 2304, 4352, 8448,
//! 16 640 ; 16 005 octets, 16 965 (960 et les données) ; 100 octets bouchés,
//! puis 1 et 100 : 1061 ; un écho de ping de 1000 octets, 2304 ; avec UDP_SEGMENT,
//! 960 et les données, de 0 à 65 507 octets (960, 961, 1960...,
//! 66 467), et chaque segment qu'en fait GSO, 960 et ses octets.
//!
//! CE QUE NOUS FAISONS. Le même assemblage, compté sans les octets : la
//! longueur du dernier `sk_buff` et la taille vraie de tous. Nos paquets
//! eux-mêmes restent d'un seul tenant (un tampon par datagramme, découpé en
//! fragments IP à l'émission, ipv4.rs) : seule la taille vraie suit Linux.
//!
//! LA CARTE. Deux sortes d'interfaces, deux modèles (`sg`) : lo sait la somme et les fragments
//! de pages (NETIF_F_HW_CSUM et NETIF_F_SG, GSO), notre virtio-net ni l'un ni l'autre : le
//! pilote de Linux ne les pose (`virtnet_probe`) que sous VIRTIO_NET_F_CSUM, et QEMU retire
//! CSUM et GSO de ce qu'il offre quand son réseau n'a pas d'en-tête virtio-net, ce qu'est le
//! réseau « utilisateur » de nos machines (mesuré dans le Linux de référence : `ethtool` n'y
//! annonce ni tx-checksum, ni scatter-gather, ni TSO ; le seul modèle vrai de CETTE carte). Sans SG,
//! un `sk_buff` bouché (MSG_MORE) a une tête de la MTU entière (`alloclen = mtu`), les envois
//! suivants s'y recopient (rien de plus à la taille vraie) tant qu'ils y tiennent : 100, 100, 1400
//! et 1400 octets bouchés pèsent 2304, 2304, 4608, 6912, contre 960, 1060, 2460, 3860 par lo.
//!
//! MSG_ZEROCOPY PAR LO (`zc` d'`__ip_append_data`). Un premier envoi qui n'est pas bouché (ou l'est
//! avec UDP_SEGMENT), d'un seul `sk_buff`, vers une carte qui sait la somme ET les fragments de
//! pages (lo), est « paginé » comme avec UDP_SEGMENT (la tête ne garde que les en-têtes), et
//! ses octets ne sont pas copiés : `zerocopy_fill_skb_from_iter` épingle les pages du programme,
//! un appel à `iov_iter_get_pages2` par morceau de l'iovec (jamais deux morceaux d'un coup, même
//! contigus), et compte à chacun `PAGE_ALIGN(décalage dans la page + longueur)` octets de taille
//! vraie, même pour 100 octets, même pour une page que le morceau d'avant a déjà épinglée.
//! Mesuré (6.18.33, par lo, rmem du récepteur) : 100 et 1000 octets, 5056 (960 + 4096) ;
//! 5000, 9152 ; 100 à cheval sur deux pages, 9152 ; trois morceaux de 100, dans trois pages ou
//! dans une seule, 13 248 ; 65 507 octets, 66 496 (alignés) ou 70 592 (17 pages). Un `sk_buff`
//! n'a que 17 fragments (`MAX_SKB_FRAGS`) : un morceau ne prend que les pages qu'il en reste, et
//! l'appel suivant, quand les 17 sont posés, refuse tout l'envoi (EMSGSIZE, rien de reçu : 18
//! morceaux de 100 octets dans 18 pages) ; mais un morceau qui prolonge le dernier fragment, dans
//! la même page, s'y fond sans en prendre un (`skb_frag_size_add`) : 20 morceaux contigus
//! passent. Bouché sans UDP_SEGMENT, un envoi copie (960, 1060 : la somme est refusée à la
//! carte) ; avec, le premier est zc et les suivants s'ajoutent à l'octet. Reçu par lo, le `sk_buff`
//! garde sa taille vraie (`skb_orphan_frags_rx` ne la change pas), sauf dans une file d'UDP à
//! plus de moitié pleine, où `skb_condense` rend la tête seule (960) si ses octets tiennent au
//! bout de la tête (100 octets : 960 ; 1000 : 5056) : la même règle que pour tout `sk_buff`
//! paginé, que ses pages soient comptées à l'octet ou entières (`condensee`).

/// `SKB_SMALL_HEAD_CACHE_SIZE` : le petit cache des têtes (sa taille dépend de
/// la configuration ; 704 dans le noyau de référence, mesuré).
const PETITE_TETE: usize = 704;
/// `SKB_DATA_ALIGN(sizeof(struct sk_buff))`.
const SK_BUFF: usize = 256;
/// `SKB_DATA_ALIGN(sizeof(struct skb_shared_info))`.
const PARTAGE: usize = 320;
/// `SKB_MAX_ALLOC` (`SKB_MAX_ORDER(0, 2)`) : la plus grande tête qu'une
/// carte qui sait les fragments de pages (NETIF_F_SG : lo) reçoit d'un envoi ; sans SG, la tête
/// a toujours tout, quelle que soit sa taille.
const MAX_ALLOC: usize = 16_384 - PARTAGE;
/// La place des en-têtes de liaison (`LL_RESERVED_SPACE` d'Ethernet et de
/// lo : 14, arrondi à 16).
pub const LIAISON: usize = 16;
/// Ce qui s'ajoute à chaque tête d'un datagramme assemblé : cette place, et 15.
const EXTRA: usize = LIAISON + 15;

/// La taille vraie d'un `sk_buff` dont la tête est allouée pour `n` octets
/// (`__alloc_skb`, `kmalloc_reserve`, `SKB_TRUESIZE`).
pub fn tete(n: usize) -> usize {
    objet(n) + SK_BUFF
}

/// L'objet que `kmalloc_reserve` prend pour une tête de `n` octets : le petit
/// cache, ou (`kmalloc_size_roundup`) un cache de `kmalloc` au-delà de 512,
/// puis des pages entières, par puissances de deux.
fn objet(n: usize) -> usize {
    let o = n.next_multiple_of(64) + PARTAGE;
    if o <= PETITE_TETE { PETITE_TETE } else { o.next_power_of_two() }
}

/// `skb_condense`, à l'arrivée dans une file d'UDP plus qu'à moitié pleine :
/// un `sk_buff` qui n'est pas partagé et dont les fragments de pages tiennent
/// dans la place libre au bout de sa tête les y recopie, et sa taille vraie
/// redevient celle de sa tête seule. `vraie` : sa taille vraie ; `classe` :
/// celle de sa tête (`Assemblage::classe`) ; `longueur` : ce qu'il portait,
/// de l'en-tête IP au bout ; `gardee` : ce qu'il en reste (un filtre de
/// socket qui le coupe, `pskb_trim` : il perd ses fragments d'abord). Rend
/// sa taille vraie après (la même s'il ne se condense pas).
///
/// Ses octets en pages se lisent dans sa taille vraie, au-delà de sa tête, sauf pour un
/// `sk_buff` de MSG_ZEROCOPY (la taille vraie y compte des pages entières : plus que ses
/// octets). Cela ne change pas la réponse : `skb_condense` demande que les octets en pages
/// tiennent dans la place libre au bout de la tête, après les en-têtes (`data_len <=
/// end - tail`), soit que ce qu'il garde en tout, en-têtes et pages ensemble, y tienne, et
/// seule `gardee` le dit. (Compter trop de pages ne fait perdre que la part des en-têtes,
/// que la comparaison reprend.)
pub fn condensee(vraie: usize, classe: u8, longueur: usize, gardee: usize) -> usize {
    let objet = match classe {
        0 => return vraie,
        1 => PETITE_TETE,
        k => 1usize << k,
    };
    let tete_seule = objet + SK_BUFF;
    let en_pages = vraie.saturating_sub(tete_seule);
    let lineaire = longueur.saturating_sub(en_pages);
    let (lineaire, en_pages) = if gardee <= lineaire { (gardee, 0) } else { (lineaire, gardee - lineaire) };
    // Le bout des données dans la tête : la place de la liaison, puis la partie linéaire.
    let libre = (objet - PARTAGE).saturating_sub(LIAISON + lineaire);
    if en_pages <= libre { tete_seule } else { vraie }
}

/// Une page du programme (`PAGE_SIZE`), que MSG_ZEROCOPY épingle et compte entière.
const PAGE: usize = 4096;
/// Les fragments de pages d'un `sk_buff` (`MAX_SKB_FRAGS`, mesuré : 17 sous 6.18.33).
const FRAGMENTS_MAX: usize = 17;

/// `IP_MAX_MTU` : la plus grande longueur que dit un en-tête IPv4, la MTU d'un
/// datagramme paginé (`__ip_append_data` : `cork->gso_size ? IP_MAX_MTU : fragsize`).
pub const MTU_MAX: usize = 0xFFFF;

/// La taille vraie d'un segment que GSO fait d'un datagramme paginé
/// (`skb_segment` : un `sk_buff` neuf dont la tête, assez grande pour les en-têtes
/// IP et UDP et la place de la liaison, est celle du petit cache, et les `donnees`
/// octets du segment, en fragments de pages, comptés à l'octet). Mesuré : 960
/// et les octets, avec ou sans options IP (jusqu'à 40 octets : la même tête).
pub fn segment_gso(entete: usize, donnees: usize) -> usize {
    tete(entete + 8 + EXTRA) + donnees
}

/// La taille vraie d'un segment que GSO fait pour une carte SANS fragments de pages
/// (`skb_segment` sans NETIF_F_SG, comme notre virtio-net : voir `Assemblage::new`) :
/// la tête du segment est allouée pour tout, sa place de liaison (`doffset` : l'en-tête de
/// liaison poussé par le voisin, plus ce qui reste de la place de départ : 16 octets en
/// tout), les en-têtes IP (`entete`) et UDP, et ses `donnees` octets (`hsize = len` sans
/// SG). 1000 octets : 2304, au lieu de 960 et 1000 par lo (lu dans `skb_segment` de 6.18 :
/// la tête de `segment_gso` ne vaut que pour une carte qui sait les fragments de pages).
pub fn segment_sans_sg(entete: usize, donnees: usize) -> usize {
    tete(LIAISON + entete + 8 + donnees)
}

/// Ce que `__zerocopy_sg_from_iter` a épinglé d'un envoi MSG_ZEROCOPY (`epingler`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Epingle {
    /// Les octets pris, du début de l'envoi. Moins que ce qu'il fallait : l'appel qui aurait
    /// pris la suite n'a plus de fragment libre, et Linux refuse tout l'envoi (EMSGSIZE) ;
    /// ce que la faute éventuelle d'un de ces octets (EFAULT) passe avant, comme chez lui.
    pub octets: usize,
    /// Leur taille vraie : `PAGE_ALIGN(décalage + longueur)` de chaque appel.
    pub vraie: usize,
}

/// Épingle `octets` octets d'un envoi MSG_ZEROCOPY (`zerocopy_fill_skb_from_iter`). `ou(d)` dit où
/// est l'octet `d` de l'envoi chez le programme : son adresse, et combien d'octets suivent
/// dans le même morceau de l'iovec (`iov_iter_get_pages2` n'en franchit pas la fin) ; il rend
/// un morceau non vide tant qu'il reste des octets. Chaque tour prend, d'un morceau, au plus
/// les pages qu'il reste de fragments (`MAX_SKB_FRAGS` moins ceux déjà posés), compte
/// `PAGE_ALIGN(décalage + octets pris)` octets de taille vraie, et pose un fragment par
/// page, sauf que la première s'ajoute au dernier fragment quand elle le prolonge (la même
/// page, juste après son dernier octet : `skb_frag_size_add`). Quand 17 fragments sont posés
/// et qu'il reste des octets, il s'arrête sans rien prendre, même si le morceau suivant se
/// serait fondu (`if (frag == MAX_SKB_FRAGS) return -EMSGSIZE;` vient d'abord) : l'envoi
/// entier est alors refusé. (Les pages composées, qui fondent des pages voisines, n'existent
/// pas chez nous : un système sans THP, comme un tampon d'un programme de test chez Linux.)
pub fn epingler(octets: usize, ou: impl Fn(usize) -> (u64, usize)) -> Epingle {
    let (mut pris, mut vraie, mut fragments) = (0, 0, 0);
    let mut fin_precedente = None;
    while pris < octets && fragments < FRAGMENTS_MAX {
        let (adresse, morceau) = ou(pris);
        let debut = (adresse % PAGE as u64) as usize;
        // Les pages qu'il reste de fragments en comptent les octets, moins ceux avant le début.
        let n = (octets - pris).min(morceau).min((FRAGMENTS_MAX - fragments) * PAGE - debut);
        if n == 0 {
            break;
        }
        let pages = (debut + n).div_ceil(PAGE);
        vraie += pages * PAGE;
        let fondu = fin_precedente == Some(adresse) && debut != 0;
        fragments += pages - usize::from(fondu);
        fin_precedente = Some(adresse + n as u64);
        pris += n;
    }
    Epingle { octets: pris, vraie }
}

/// Un datagramme en cours d'assemblage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assemblage {
    /// La MTU de son envoi (`cork->fragsize`), et l'en-tête IP de chaque
    /// fragment, options comprises (`fragheaderlen`).
    mtu: usize,
    entete: usize,
    /// La longueur du dernier `sk_buff` (`skb->len`, son en-tête IP compris) ;
    /// 0 : aucun encore.
    dernier: usize,
    /// La taille vraie de tous, et leur nombre ; l'objet de la tête du premier.
    vraie: usize,
    nombre: u32,
    objet: usize,
    /// UDP_SEGMENT (`paged`) : la tête ne garde que les en-têtes.
    paginee: bool,
    /// La carte du chemin sait les fragments de pages (NETIF_F_SG : lo ; PAS notre virtio-net, que
    /// QEMU prive de CSUM et donc de SG quand son réseau est « utilisateur » : mesuré, la virtio-net
    /// de Linux n'y a aucune des trois).
    sg: bool,
    /// La place de la tête du dernier `sk_buff` (le tampon de `kmalloc` sans `skb_shared_info`) :
    /// une carte sans SG y recopie les envois qui suivent, tant qu'ils y tiennent (`skb_tailroom`).
    utile: usize,
}

impl Assemblage {
    /// Un datagramme vide, pour une MTU et un en-tête IP de `entete` octets, vers une carte qui
    /// sait (`sg`) les fragments de pages ou non.
    pub fn new(mtu: usize, entete: usize, sg: bool) -> Assemblage {
        Assemblage { mtu, entete, dernier: 0, vraie: 0, nombre: 0, objet: 0, paginee: false, sg, utile: 0 }
    }

    /// Un datagramme vide d'un envoi avec UDP_SEGMENT : paginé, sans autre MTU que celle
    /// d'IPv4 (`MTU_MAX`). La MTU du chemin n'y est regardée qu'à l'envoi, segment par
    /// segment (`udp_send_skb`).
    pub fn paginee(entete: usize, sg: bool) -> Assemblage {
        Assemblage { paginee: true, ..Assemblage::new(MTU_MAX, entete, sg) }
    }

    /// Le datagramme d'un premier envoi MSG_ZEROCOPY par lo (`zc`, voir plus haut), dont `e`
    /// (`epingler`) a épinglé les octets : un seul `sk_buff` paginé, la tête des en-têtes
    /// (IP, de `entete` octets, et du transport) et ses pages à ce que `e` en compte. L'envoi
    /// d'UDP_SEGMENT qui suit un bouchon s'y ajoute à l'octet (`ajouter`).
    pub fn zerocopie(entete: usize, transport: usize, e: Epingle) -> Assemblage {
        let alloue = entete + transport + EXTRA;
        Assemblage {
            dernier: entete + transport + e.octets,
            vraie: tete(alloue) + e.vraie,
            nombre: 1,
            objet: objet(alloue),
            utile: objet(alloue) - PARTAGE,
            ..Assemblage::paginee(entete, true)
        }
    }

    /// La taille vraie de ses `sk_buff`.
    pub fn vraie(&self) -> usize {
        self.vraie
    }

    /// Le nombre de ses `sk_buff`.
    pub fn nombre(&self) -> u32 {
        self.nombre
    }

    /// La classe de la tête de son premier `sk_buff`, sur un octet (ce qu'en
    /// garde son paquet, pour `condensee`) : 1 pour le petit cache, k pour un
    /// objet de 2^k octets ; 0 : aucun encore.
    pub fn classe(&self) -> u8 {
        match self.objet {
            0 => 0,
            PETITE_TETE => 1,
            o => o.trailing_zeros() as u8,
        }
    }

    /// `maxfraglen` : la plus grande longueur d'un `sk_buff` qui n'est pas le
    /// dernier (un fragment IP, ses données en multiple de 8).
    fn max_fragment(&self) -> usize {
        ((self.mtu - self.entete) & !7) + self.entete
    }

    /// `__ip_append_data` : `n` octets de plus, dont les `transport` premiers
    /// sont l'en-tête du transport (8 pour UDP et ICMP ; seulement au premier
    /// envoi). `permis(x)`, avant chaque `sk_buff` qui n'est pas le premier du
    /// datagramme : la socket peut-elle tenir `x` octets de plus (la taille
    /// vraie que cet envoi a déjà prise, le premier `sk_buff` compris) ? Rend
    /// la taille vraie que cet envoi ajoute ; Err : refusé (ENOBUFS), et le
    /// datagramme est perdu (Linux vide la file de l'envoi). `plus` : MSG_MORE (un
    /// envoi bouché : UDP_CORK ou MSG_MORE, `corkreq`) : vers une carte sans SG, chaque
    /// `sk_buff` a alors une tête de la MTU entière (`alloclen = mtu`), et les envois qui
    /// suivent s'y recopient tant qu'il leur reste de la place (`skb_tailroom`), sans rien
    /// ajouter à la taille vraie ; mesuré sous 6.18.33 par la carte de QEMU, 100, 100,
    /// 1400 et 1400 octets bouchés : 2304, 2304, 4608, 6912 (par lo, avec SG : 960, 1060,
    /// 2460, 3860).
    pub fn ajouter(&mut self, mut n: usize, mut transport: usize, plus: bool, mut permis: impl FnMut(usize) -> bool) -> Result<usize, ()> {
        let avant = self.vraie;
        let mtu = self.mtu;
        let max = self.max_fragment();
        let mut neuf = self.dernier == 0;
        while n > 0 || neuf {
            let mut copie = mtu as isize - self.dernier as isize;
            if copie < n as isize {
                copie = max as isize - self.dernier as isize;
            }
            if neuf || copie <= 0 {
                // `alloc_new_skb` : ce qui dépasse du précédent passe dans le neuf
                // (`fraggap`).
                let deborde = if self.dernier == 0 { 0 } else { self.dernier - max };
                let mut donnees = n + deborde;
                if donnees > mtu - self.entete {
                    donnees = max - self.entete;
                }
                let longueur = donnees + self.entete;
                // `alloclen` de `__ip_append_data`, dans l'ordre de ses tests : bouché sans SG, la MTU ;
                // sinon, hors UDP_SEGMENT, tout en tête quand elle tient (ou sans SG, quelle que soit sa
                // taille) ; sinon la tête ne garde que les en-têtes et le reste est en pages.
                let (alloue, en_pages) = if plus && !self.sg {
                    (mtu, 0)
                } else if !self.paginee && (!self.sg || longueur + EXTRA < MAX_ALLOC) {
                    (longueur, 0)
                } else {
                    (self.entete + transport, donnees - transport)
                };
                if self.dernier != 0 && !permis(self.vraie - avant) {
                    return Err(());
                }
                self.vraie += tete(alloue + EXTRA);
                self.utile = objet(alloue + EXTRA) - PARTAGE;
                if self.nombre == 0 {
                    self.objet = objet(alloue + EXTRA);
                }
                self.nombre += 1;
                self.dernier = longueur - en_pages;
                // `length -= copy + transhdrlen`, avec `copy = datalen - transhdrlen - fraggap -
                // pagedlen`. Un `sk_buff` paginé qui n'est pas le premier (il faut une MTU d'au
                // moins 16 033 : `fraglen + hh_len < SKB_MAX_ALLOC` n'y tient plus) et qui reprend un
                // `fraggap` a `copy = -fraggap` : l'« [!] NOTE » de `__ip_append_data`, `length` y
                // GAGNE `fraggap`. Signée, la soustraction fait de même (en `usize`, elle débordait) ;
                // aucun pilote d'ici n'a une telle MTU (lo : 65 536, mais jamais un second `sk_buff`).
                let pris = donnees as isize - deborde as isize - en_pages as isize;
                n = (n as isize - pris) as usize;
                transport = 0;
                neuf = false;
                continue;
            }
            // Sans SG, dans la queue de la tête du dernier `sk_buff` s'il y a la place (sa taille
            // vraie ne change pas) ; sinon, les fragments de pages, à l'octet.
            let copie = (copie as usize).min(n);
            if self.sg || self.utile < LIAISON + self.dernier + copie {
                self.vraie += copie;
            }
            self.dernier += copie;
            n -= copie;
        }
        Ok(self.vraie - avant)
    }

    /// La taille vraie d'un datagramme de `n` octets (en-tête du transport
    /// compris, `transport`) fait d'un seul envoi.
    pub fn d_un_coup(mtu: usize, entete: usize, n: usize, transport: usize, sg: bool) -> usize {
        let mut a = Assemblage::new(mtu, entete, sg);
        a.ajouter(n, transport, false, |_| true).map_or(0, |_| a.vraie)
    }

    /// La taille vraie du fragment IP de `n` octets de données (sans
    /// l'en-tête IP) d'un datagramme fait d'un seul envoi : `transport`, au
    /// premier ; 0 aux suivants (leur `sk_buff`, `alloc_skb`).
    pub fn d_un_fragment(entete: usize, n: usize, transport: usize, sg: bool) -> usize {
        let longueur = n + entete;
        if !sg || longueur + EXTRA < MAX_ALLOC { tete(longueur + EXTRA) } else { tete(entete + transport + EXTRA) + n - transport }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Par lo (MTU 65 536, en-tête de 20), mesuré sous Linux 6.18.33.
    #[test]
    fn par_lo_comme_linux() {
        for (n, vraie) in [(0, 960), (1, 960), (100, 960), (325, 960), (326, 1280), (645, 1280), (646, 2304), (1000, 2304), (1669, 2304),
                           (1670, 4352), (3717, 4352), (3718, 8448), (7813, 8448), (7814, 16_640), (15_900, 16_640), (16_004, 16_640),
                           (16_005, 16_965), (16_006, 16_966), (16_100, 17_060), (30_000, 30_960), (65_000, 65_960), (65_507, 66_467)] {
            assert_eq!(Assemblage::d_un_coup(65_536, 20, 8 + n, 8, true), vraie, "{n} octets d'UDP");
        }
    }

    /// Bouché : la tête du premier envoi, puis les envois suivants en fragments de
    /// pages, à l'octet (mesuré de même).
    #[test]
    fn bouche_comme_linux() {
        for (suite, vraie) in [(1, 1061), (100, 1160), (1000, 2060), (4000, 5060), (20_000, 21_060)] {
            let mut a = Assemblage::new(65_536, 20, true);
            a.ajouter(108, 8, false, |_| true).unwrap();
            a.ajouter(suite, 0, true, |_| true).unwrap();
            a.ajouter(100, 0, true, |_| true).unwrap();
            assert_eq!(a.vraie(), vraie, "100 + {suite} + 100");
        }
        let mut a = Assemblage::new(65_536, 20, true);
        a.ajouter(1008, 8, false, |_| true).unwrap();
        assert_eq!(a.ajouter(100, 0, true, |_| true), Ok(100));
        assert_eq!(a.vraie(), 2404);
    }

    /// `skb_condense` : un datagramme bouché (sa tête, et 100 octets en pages) se
    /// condense s'ils tiennent au bout de sa tête ; pas un gros (tout en pages), ni
    /// un d'un seul envoi (rien en pages : la même taille).
    #[test]
    fn condenser() {
        let mut a = Assemblage::new(65_536, 20, true);
        a.ajouter(108, 8, false, |_| true).unwrap();
        a.ajouter(100, 0, true, |_| true).unwrap();
        assert_eq!((a.vraie(), a.classe()), (1060, 1));
        assert_eq!(condensee(a.vraie(), a.classe(), 236, 236), 960);
        // 300 octets en pages ne tiennent pas dans les 384 - 16 - 136 de la tête.
        let mut b = Assemblage::new(65_536, 20, true);
        b.ajouter(108, 8, false, |_| true).unwrap();
        b.ajouter(300, 0, true, |_| true).unwrap();
        assert_eq!(condensee(b.vraie(), b.classe(), 436, 436), 1260);
        // Coupé par un filtre aux 136 premiers octets : plus rien en pages.
        assert_eq!(condensee(b.vraie(), b.classe(), 436, 136), 960);
        let g = Assemblage::d_un_coup(65_536, 20, 30_008, 8, true);
        assert_eq!(condensee(g, 1, 30_028, 30_028), g);
        let mut c = Assemblage::new(65_536, 20, true);
        c.ajouter(1008, 8, false, |_| true).unwrap();
        assert_eq!((c.classe(), condensee(c.vraie(), c.classe(), 1028, 1028)), (11, 2304));
        assert_eq!(condensee(5000, 0, 100, 100), 5000);
    }

    /// Par une carte (MTU 1500) : un `sk_buff` par fragment, chacun de la taille de
    /// sa tête ; un d'un seul envoi a la somme de ses fragments.
    #[test]
    fn par_une_carte() {
        // 4000 octets d'UDP : 1480, 1480, 1048 octets de données IP.
        let un_coup = Assemblage::d_un_coup(1500, 20, 4008, 8, false);
        let morceaux = Assemblage::d_un_fragment(20, 1480, 8, false) + Assemblage::d_un_fragment(20, 1480, 0, false) + Assemblage::d_un_fragment(20, 1048, 0, false);
        assert_eq!(un_coup, morceaux);
        assert_eq!(un_coup, 2304 + 2304 + 2304);
        // Le double de SO_SNDBUF est regardé avant chaque `sk_buff` après le premier,
        // avec ce que l'envoi a déjà pris.
        let mut vus = [0; 4];
        let mut k = 0;
        let mut a = Assemblage::new(1500, 20, false);
        a.ajouter(4008, 8, false, |x| {
            vus[k] = x;
            k += 1;
            true
        }).unwrap();
        assert_eq!(&vus[..k], &[2304, 4608]);
        let mut a = Assemblage::new(1500, 20, false);
        assert_eq!(a.ajouter(4008, 8, false, |x| x < 4608), Err(()));
    }

    /// Bouché, par la carte de QEMU (sans SG : mesuré sous 6.18.33, 100, 100, 1400 puis 1400
    /// octets) : une tête de la MTU par `sk_buff` (2304), où les envois suivants se recopient tant
    /// qu'ils y tiennent. Par lo (avec SG, MTU 65 536), les mêmes envois : 960, 1060, 2460, 3860.
    #[test]
    fn bouche_par_une_carte_sans_sg() {
        let mut a = Assemblage::new(1500, 20, false);
        let mut vraies = [0; 4];
        for (k, (n, transport)) in [(108, 8), (100, 0), (1400, 0), (1400, 0)].into_iter().enumerate() {
            a.ajouter(n, transport, true, |_| true).unwrap();
            vraies[k] = a.vraie();
        }
        assert_eq!(vraies, [2304, 2304, 4608, 6912]);
        let mut a = Assemblage::new(65_536, 20, true);
        let mut vraies = [0; 4];
        for (k, (n, transport)) in [(108, 8), (100, 0), (1400, 0), (1400, 0)].into_iter().enumerate() {
            a.ajouter(n, transport, true, |_| true).unwrap();
            vraies[k] = a.vraie();
        }
        assert_eq!(vraies, [960, 1060, 2460, 3860]);
    }

    /// Un `sk_buff` paginé qui n'est pas le premier et reprend un `fraggap` (une MTU d'au
    /// moins 16 033, dont `MTU - 20` n'est pas un multiple de 8) : `length` y gagne `fraggap`
    /// (l'« [!] NOTE » de `__ip_append_data`), sans déborder, et l'assemblage finit.
    #[test]
    fn un_second_sk_buff_pagine_avec_un_fraggap() {
        for mtu in 16_033..16_100 {
            for premier in [mtu - 28, mtu - 27, mtu - 21] {
                let mut a = Assemblage::new(mtu, 20, true);
                a.ajouter(premier, 8, false, |_| true).unwrap();
                let avant = a.vraie();
                assert!(a.ajouter(100_000, 0, true, |_| true).is_ok(), "MTU {mtu}, premier de {premier}");
                assert!(a.vraie() >= avant + 100_000, "MTU {mtu} : les octets sont comptes");
            }
        }
    }

    /// Avec UDP_SEGMENT : la tête ne garde que les en-têtes, tout le reste est en pages, à
    /// l'octet, jusqu'à la plus grande taille d'IPv4 ; chaque segment de GSO, 960 et
    /// ses octets.
    #[test]
    fn paginee_comme_linux() {
        for (n, vraie) in [(0, 960), (1, 961), (999, 1959), (1000, 1960), (2500, 3460), (16_000, 16_960), (65_507, 66_467)] {
            let mut a = Assemblage::paginee(20, true);
            assert_eq!(a.ajouter(8 + n, 8, false, |_| true), Ok(vraie), "{n} octets d'UDP");
            assert_eq!((a.vraie(), a.nombre()), (vraie, 1));
        }
        // Rien de plus qu'IPv4 n'en dit : 65 508 octets ne tiennent pas dans un seul `sk_buff`
        // (l'appelant les refuse avant, EMSGSIZE) et la MTU n'y compte pas.
        assert_eq!(segment_gso(20, 1000), 1960);
        assert_eq!(segment_gso(60, 500), 1460);
        // Par une carte sans fragments de pages : une tête assez grande pour tout.
        assert_eq!(segment_sans_sg(20, 1000), 2304);
        assert_eq!(segment_sans_sg(20, 0), 960);
        // Bouché : les envois suivants s'ajoutent aux fragments de pages, à l'octet.
        let mut a = Assemblage::paginee(20, true);
        a.ajouter(1508, 8, false, |_| true).unwrap();
        a.ajouter(1500, 0, true, |_| true).unwrap();
        a.ajouter(200, 0, true, |_| true).unwrap();
        assert_eq!((a.vraie(), a.nombre()), (960 + 3200, 1));
    }

    /// Les morceaux d'un iovec : `(décalage depuis le début d'un tampon aligné sur une page, longueur)`,
    /// l'octet `d` de l'envoi est dans le morceau qui le contient (ce que dit `appels_reseau::envoyer`).
    fn iovec(morceaux: &[(u64, usize)]) -> impl Fn(usize) -> (u64, usize) + '_ {
        move |mut d| {
            for &(adresse, longueur) in morceaux {
                if d < longueur {
                    return (0x7000_0000 + adresse + d as u64, longueur - d);
                }
                d -= longueur;
            }
            (0, 0)
        }
    }

    /// La taille vraie d'un datagramme de ces morceaux, par lo, et les octets qu'`epingler` a pris.
    fn zc(morceaux: &[(u64, usize)]) -> (usize, usize) {
        let total = morceaux.iter().map(|m| m.1).sum();
        let e = epingler(total, iovec(morceaux));
        (Assemblage::zerocopie(20, 8, e).vraie(), e.octets)
    }

    /// MSG_ZEROCOPY par lo : ce que compte Linux 6.18.33 (mesuré : rmem du récepteur).
    #[test]
    fn zerocopie_comme_linux() {
        // 100, 1000 octets : 960 et une page ; 5000 : deux ; 100 à cheval sur deux pages : deux.
        assert_eq!(zc(&[(0, 100)]), (5056, 100));
        assert_eq!(zc(&[(0, 1000)]), (5056, 1000));
        assert_eq!(zc(&[(0, 5000)]), (9152, 5000));
        assert_eq!(zc(&[(4000, 100)]), (9152, 100));
        // Un appel par morceau : trois morceaux de 100 octets, de trois pages ou d'une seule, trois pages.
        assert_eq!(zc(&[(0, 100), (4096, 100), (8192, 100)]), (13_248, 300));
        assert_eq!(zc(&[(0, 100), (100, 100), (200, 100)]), (13_248, 300));
        assert_eq!(zc(&[(4000, 100), (8000, 100)]), (13_248, 200));
        // 65 507 octets : 16 pages alignés ou décalés de 1, 17 décalés de 4000 ou de 4095.
        assert_eq!(zc(&[(0, 65_507)]), (66_496, 65_507));
        assert_eq!(zc(&[(1, 65_507)]), (66_496, 65_507));
        assert_eq!(zc(&[(4000, 65_507)]), (70_592, 65_507));
        assert_eq!(zc(&[(4095, 65_507)]), (70_592, 65_507));
        assert_eq!(zc(&[(0, 32_000), (32_000, 32_000)]), (70_592, 64_000));
        // Rien : 960, la tête seule.
        assert_eq!(zc(&[]), (960, 0));
    }

    /// 17 fragments au plus : 17 morceaux de pages distinctes passent, un 18e est refusé (les octets
    /// pris s'arrêtent avant lui) ; des morceaux contigus se fondent et passent (20 morceaux de 100
    /// octets dans une page : 20 pages comptées, un seul fragment) ; mais quand 17 sont posés, le
    /// morceau suivant est refusé même s'il se serait fondu ; un gros morceau ne prend que les
    /// pages qu'il reste.
    #[test]
    fn dix_sept_fragments_au_plus() {
        let pages = |n: u64| (0..n).map(|k| (k * 4096, 100)).collect::<alloc::vec::Vec<_>>();
        assert_eq!(zc(&pages(17)), (960 + 17 * 4096, 1700));
        assert_eq!(zc(&pages(18)).1, 1700);
        assert_eq!(zc(&pages(20)).1, 1700);
        let contigus = (0..20).map(|k| (k * 100, 100)).collect::<alloc::vec::Vec<_>>();
        assert_eq!(zc(&contigus), (960 + 20 * 4096, 2000));
        // Le 18e prolongerait le 17e (même page, juste après) : refusé quand même.
        let mut p = pages(17);
        p.push((16 * 4096 + 100, 100));
        assert_eq!(zc(&p).1, 1700);
        // 16 morceaux, puis un de trois pages, décalé de 100 : une seule page de ce qu'il reste.
        let mut p = pages(16);
        p.push((16 * 4096 + 100, 10_000));
        assert_eq!(zc(&p), (960 + 17 * 4096, 1600 + 4096 - 100));
        // Un morceau qui prolonge le dernier fragment s'y fond sans en prendre un : 16 morceaux, un
        // 17e dans la page du 16e, juste après lui (toujours 16 fragments), puis un 18e dans une
        // page neuve (le 17e fragment) passent tous, et chaque appel compte sa page entière.
        let mut p = pages(16);
        p.push((15 * 4096 + 100, 100));
        p.push((16 * 4096, 100));
        assert_eq!(zc(&p), (960 + 18 * 4096, 1800));
    }

    /// `skb_condense` d'un `sk_buff` de MSG_ZEROCOPY (mesuré, file à demi pleine) : 100 octets
    /// rendent la tête seule (960), 1000 et 5000 restent aux pages comptées entières. Sa taille
    /// vraie compte plus que ses octets, ce que la règle n'a pas besoin de savoir (`condensee`).
    #[test]
    fn condenser_un_zerocopie() {
        for (n, avant, apres) in [(100, 5056, 960), (340, 5056, 960), (341, 5056, 5056), (1000, 5056, 5056), (5000, 9152, 9152)] {
            let e = epingler(n, iovec(&[(0, n)]));
            let a = Assemblage::zerocopie(20, 8, e);
            assert_eq!((a.vraie(), a.classe()), (avant, 1), "{n} octets");
            assert_eq!(condensee(a.vraie(), a.classe(), 28 + n, 28 + n), apres, "{n} octets");
        }
        // Un filtre qui le coupe à ses en-têtes : plus rien en pages.
        assert_eq!(condensee(9152, 1, 5028, 28), 960);
    }

    /// UDP_SEGMENT bouché : le premier envoi est zc, les suivants s'ajoutent à l'octet.
    #[test]
    fn zerocopie_bouche_avec_udp_segment() {
        let e = epingler(1500, iovec(&[(0, 1500)]));
        let mut a = Assemblage::zerocopie(20, 8, e);
        assert_eq!((a.vraie(), a.nombre()), (960 + 4096, 1));
        a.ajouter(200, 0, true, |_| true).unwrap();
        assert_eq!((a.vraie(), a.nombre()), (960 + 4096 + 200, 1));
        // Un envoi de 0 octet : 960, puis les octets ajoutés, à l'octet.
        let mut a = Assemblage::zerocopie(20, 8, epingler(0, iovec(&[])));
        a.ajouter(200, 0, true, |_| true).unwrap();
        assert_eq!(a.vraie(), 1160);
    }
}
