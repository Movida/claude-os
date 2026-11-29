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

use crate::attente::FileAttente;
use crate::sondage::{POLLOUT, POLLWRBAND, POLLWRNORM};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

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

/// Ce qu'une socket de datagrammes (UDP, ping) a encore en route : le
/// `sk_wmem_alloc` de Linux, que SO_SNDBUF borne. Chaque paquet qu'elle
/// envoie y compte, à sa taille vraie, depuis sa création jusqu'à ce qu'il
/// soit libéré (`skb_set_owner_w`, puis le destructeur `sock_wfree`) : quand
/// la carte l'a recopié dans une de ses cases, quand lo l'orpheline
/// (`skb_orphan`), quand il est jeté (la file du voisin pleine, la
/// résolution échouée, la petite file de la carte pleine). Ce qui attend un
/// voisin muet compte donc jusqu'à l'échec de la résolution : c'est là
/// qu'un programme doit attendre, plutôt que remplir la file sans fin.
///
/// Choix de conception :
///   - un `Arc` à part, partagé par la socket et ses paquets, plutôt que le
///     paquet qui tiendrait la socket elle-même : un paquet encore dans la
///     file d'un voisin ne fait pas durer une socket fermée (son port, sa
///     file de réception), seulement ce petit compte. Il garde une copie de
///     SO_SNDBUF (`limite`, le `sk_sndbuf`) et la file d'attente de la
///     socket : ce qu'il faut pour rendre la place sans elle ;
///   - le paquet compte jusqu'à sa libération, et notre carte le libère
///     dès qu'elle l'a recopié dans sa case : SO_SNDBUF borne la mémoire
///     que les paquets d'une socket tiennent dans le noyau, et la case est
///     à la carte. Écarté : le garder jusqu'à la fin d'émission, comme le
///     virtio_net de Linux, qui donne à la carte le tampon du `sk_buff`
///     lui-même (et le libère à la fin d'émission, d'où son compte) ; chez
///     nous, rien de la socket n'y reste ;
///   - la place rendue réveille tout de suite qui attend (un envoi, poll,
///     epoll), dans le contexte qui libère le paquet, comme le `sock_wfree`
///     de Linux à la fin d'émission : la tâche du réseau (la résolution
///     échouée, la petite file de la carte), ou le programme qui envoie
///     (la carte qui recopie, un paquet jeté). Le réveil d'une file
///     d'attente se fait sous n'importe quel `Verrou` (celui de la carte,
///     celui des voisins), comme depuis une interruption.
pub struct Retenue {
    octets: AtomicUsize,
    limite: AtomicUsize,
    attente: Arc<FileAttente>,
}

impl Retenue {
    /// Celle d'une socket de file d'attente `attente` et de SO_SNDBUF
    /// `limite`.
    pub fn new(limite: usize, attente: Arc<FileAttente>) -> Retenue {
        Retenue { octets: AtomicUsize::new(0), limite: AtomicUsize::new(limite), attente }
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
        self.octets.load(Ordering::Relaxed) < self.limite.load(Ordering::Relaxed)
    }

    /// `poll` dit POLLOUT : moins que la moitié de SO_SNDBUF en route
    /// (`sock_writeable`), à un octet près : `sk_wmem_alloc` naît à 1
    /// (`sk_alloc`), et c'est lui, tel quel, que Linux compare ici, quand
    /// `place` en retire cet octet (`sk_wmem_alloc_get`).
    pub fn ecriture_possible(&self) -> bool {
        self.octets.load(Ordering::Relaxed) + 1 < self.limite.load(Ordering::Relaxed) / 2
    }

    /// `sk_write_space` (le `sock_def_write_space` de Linux) : s'il y a de
    /// quoi progresser vraiment (« Do not wake up a writer until he can make
    /// "significant" progress », moins de la moitié de SO_SNDBUF en route),
    /// et que quelqu'un attend (`skwq_has_sleeper`), le réveiller.
    pub fn reveiller_les_ecrivains(&self) {
        if self.ecriture_possible() && self.attente.active() {
            self.attente.reveiller(POLLOUT | POLLWRNORM | POLLWRBAND, 0);
        }
    }
}

/// Le lien d'un paquet à sa socket, jusqu'à sa libération (le `skb->sk` et
/// son destructeur) : sa taille vraie, comptée dans la `Retenue`.
pub struct Proprietaire {
    retenue: Arc<Retenue>,
    taille: usize,
}

impl Proprietaire {
    /// Le paquet est libéré (`sock_wfree`) : sa place rendue, et qui
    /// l'attend réveillé. Sur un seul processeur, sans perte : qui attend la
    /// place la revoit interruptions coupées avant de s'inscrire et de
    /// dormir (datagramme::attendre_place), et la file d'attente est lue ici
    /// sous son verrou, après la place rendue.
    pub fn rendre(self) {
        self.retenue.octets.fetch_sub(self.taille, Ordering::Relaxed);
        self.retenue.reveiller_les_ecrivains();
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
    tampon: Vec<u8>,
    debut: usize,
    fin: usize,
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
    /// Son contexte (`Contexte`), que gardent ses copies.
    contexte: Contexte,
}

/// Ce qu'un paquet porte avec lui, hors de ses octets (sept champs du
/// `sk_buff`) :
///   - `hachage` : le hachage de son flux (`hash`), celui que pose la socket
///     qui l'envoie (`skb_set_hash_from_sk` : son `sk_txhash`, celui d'une
///     socket connectée un jour, socket.rs), que lo garde jusqu'à l'arrivée ;
///     0 sinon, et pour tout ce que livre une carte (virtio-net ne nous le
///     calcule pas). Seul un filtre le lit (SKF_AD_RXHASH) ;
///   - `genre` : à qui allait la trame (`pkt_type`), posé à son arrivée par
///     Ethernet (`eth_type_trans`) : à nous (HOTE), à toutes les machines
///     (DIFFUSEE), à un groupe (GROUPE), ou la copie d'une diffusion que nous
///     avons envoyée (BOUCLE, `dev_loopback_xmit`). Seul un filtre le lit
///     (SKF_AD_PKTTYPE) : IP et UDP trient par l'adresse, pas par la trame ;
///   - `segments`, `taille_segments` : les segments qu'il porte et leur taille
///     (`gso_segs`, `gso_size`), pour un datagramme d'UDP de plusieurs segments
///     (UDP_SEGMENT, udp.rs) qui passe entier par IP, et par lo tant qu'il y
///     tient ; 0 sinon (un seul) ;
///   - `taille_vraie` : sa taille vraie à l'émetteur (`truesize`), que lo garde
///     jusqu'à la socket qui le reçoit (le même `sk_buff`), pour un datagramme
///     d'UDP, un écho de ping, une réponse ou une erreur d'ICMP (les `sk_buff`
///     de `__ip_append_data`, inet::assemblage) ; 0 : celle de son tampon
///     (`Paquet::taille_vraie`) ;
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
    pub hachage: u32,
    pub genre: u8,
    pub segments: u16,
    pub taille_segments: u16,
    pub taille_vraie: u32,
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

impl Paquet {
    /// Un paquet vide, avec la marge pour ses en-têtes et la place pour
    /// `longueur` octets de données. None : plus de mémoire.
    pub fn vide(longueur: usize) -> Option<Paquet> {
        let mut tampon = Vec::new();
        tampon.try_reserve_exact(MARGE + longueur).ok()?;
        tampon.resize(MARGE + longueur, 0);
        VIVANTS.fetch_add(tampon.capacity(), Ordering::Relaxed);
        Some(Paquet::de(tampon, MARGE, MARGE))
    }

    /// Une copie de la trame `octets` (reçue), sans marge.
    pub fn copie(octets: &[u8]) -> Option<Paquet> {
        let mut tampon = Vec::new();
        tampon.try_reserve_exact(octets.len()).ok()?;
        tampon.extend_from_slice(octets);
        VIVANTS.fetch_add(tampon.capacity(), Ordering::Relaxed);
        Some(Paquet::de(tampon, 0, octets.len()))
    }

    /// Un paquet de ce tampon, ses données entre `debut` et `fin`.
    fn de(tampon: Vec<u8>, debut: usize, fin: usize) -> Paquet {
        Paquet { tampon, debut, fin, liaison: AUCUN, reseau: AUCUN, proprietaire: None, sortie: None, contexte: Contexte::default() }
    }

    /// Les données.
    pub fn donnees(&self) -> &[u8] {
        &self.tampon[self.debut..self.fin]
    }

    pub fn donnees_mut(&mut self) -> &mut [u8] {
        &mut self.tampon[self.debut..self.fin]
    }

    pub fn longueur(&self) -> usize {
        self.fin - self.debut
    }

    /// Ajoute `n` octets à la fin des données (le `skb_put`) : la place
    /// réservée à la création. None : il n'y en a plus.
    pub fn ajouter_fin(&mut self, n: usize) -> Option<&mut [u8]> {
        let fin = self.fin.checked_add(n).filter(|&f| f <= self.tampon.len())?;
        let debut = core::mem::replace(&mut self.fin, fin);
        Some(&mut self.tampon[debut..fin])
    }

    /// Ajoute `n` octets à la fin des données, le tampon agrandi s'il le
    /// faut : le datagramme du bouchon d'UDP (udp.rs), qui s'assemble envoi
    /// après envoi. None : plus de mémoire. Le tampon grandit comme un `Vec`
    /// (`try_reserve` double sa place) : un ajout coûte en moyenne sa
    /// longueur, quel que soit le nombre d'ajouts. (Linux ajoute des pages à
    /// la liste de son `sk_buff`, sans rien recopier ; un tampon d'un seul
    /// tenant garde notre émission telle quelle, pour au plus 64 Kio
    /// recopiés de temps en temps.)
    pub fn agrandir(&mut self, n: usize) -> Option<&mut [u8]> {
        let fin = self.fin.checked_add(n)?;
        if fin > self.tampon.len() {
            let avant = self.tampon.capacity();
            self.tampon.try_reserve(fin - self.tampon.len()).ok()?;
            self.tampon.resize(fin, 0);
            VIVANTS.fetch_add(self.tampon.capacity() - avant, Ordering::Relaxed);
        }
        self.ajouter_fin(n)
    }

    /// Ajoute un en-tête de `n` octets devant les données (le `skb_push`),
    /// dans la marge. None : la marge est épuisée.
    pub fn ajouter_entete(&mut self, n: usize) -> Option<&mut [u8]> {
        self.debut = self.debut.checked_sub(n)?;
        Some(&mut self.tampon[self.debut..self.debut + n])
    }

    /// La taille vraie du paquet (le `truesize` de Linux) : son tampon, plus
    /// ce que coûtent ses structures chez Linux, pour que les limites des
    /// files comptent à peu près comme les siennes ; celle qu'avait à son
    /// émetteur un datagramme que la machine a assemblé (`Contexte::taille_vraie`).
    pub fn taille_vraie(&self) -> usize {
        match self.contexte.taille_vraie {
            0 => self.tampon.capacity() + SURCOUT,
            v => v as usize,
        }
    }

    /// Retire les `n` premiers octets des données (le `skb_pull`), et les
    /// rend. None : il y en a moins.
    pub fn retirer_entete(&mut self, n: usize) -> Option<&[u8]> {
        if n > self.longueur() {
            return None;
        }
        let debut = self.debut;
        self.debut += n;
        Some(&self.tampon[debut..debut + n])
    }

    /// Garde les `n` premiers octets des données (le `skb_trim`) : la
    /// longueur que dit un en-tête, quand la trame en portait plus
    /// (le bourrage d'une trame Ethernet trop courte). Plus que la
    /// longueur : rien ne change.
    pub fn couper(&mut self, n: usize) {
        self.fin = self.fin.min(self.debut + n);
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

    /// Ce que voit un filtre (filtre.rs) : les octets du premier en-tête noté
    /// (de liaison, ou de réseau) à la fin des données, et où y commencent les
    /// données, reculées des `recul` octets déjà retirés (l'en-tête de
    /// transport, d'où compte un filtre), l'en-tête de réseau et celui de
    /// liaison. None : les en-têtes ne sont pas notés (jamais pour un paquet
    /// arrivé par IPv4), ou le recul sort du tampon.
    pub fn pour_filtre(&self, recul: usize) -> Option<(&[u8], usize, usize, Option<usize>)> {
        let donnees = self.debut.checked_sub(recul)?;
        let reseau = (self.reseau != AUCUN).then_some(self.reseau as usize).filter(|&r| r <= donnees)?;
        let liaison = (self.liaison != AUCUN).then_some(self.liaison as usize).filter(|&l| l <= reseau);
        let premier = liaison.unwrap_or(reseau);
        let octets = self.tampon.get(premier..self.fin)?;
        Some((octets, donnees - premier, reseau - premier, liaison.map(|l| l - premier)))
    }

    /// Son contexte : son hachage, son genre, sa taille vraie.
    pub fn contexte(&self) -> Contexte {
        self.contexte
    }

    /// Prend le contexte `c` : celui d'un envoi (le hachage de sa socket),
    /// d'une copie, ou de son arrivée (son genre).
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

    /// Le paquet compte dans la `Retenue` de sa socket jusqu'à sa
    /// libération (`skb_set_owner_w`).
    pub fn attacher(&mut self, retenue: &Arc<Retenue>) {
        let taille = self.taille_vraie();
        retenue.octets.fetch_add(taille, Ordering::Relaxed);
        self.proprietaire = Some(Proprietaire { retenue: retenue.clone(), taille });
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

    /// La socket qu'il tient, s'il en tient une (pour les segments d'un datagramme
    /// d'UDP_SEGMENT, udp::decouper_gso).
    pub fn retenue(&self) -> Option<&Arc<Retenue>> {
        self.proprietaire.as_ref().map(|p| &p.retenue)
    }

    /// `skb_orphan` : sa place rendue dès maintenant (lo).
    pub fn orpheliner(&mut self) {
        if let Some(p) = self.proprietaire.take() {
            p.rendre();
        }
    }

    /// Il part par lo, et garde sa route (ipv4::emettre).
    pub fn marquer(&mut self, s: Sortie) {
        self.sortie = Some(s);
    }

    /// La route qu'il a gardée, s'il est parti par lo.
    pub fn sortie(&self) -> Option<Sortie> {
        self.sortie
    }
}

impl Drop for Paquet {
    fn drop(&mut self) {
        VIVANTS.fetch_sub(self.tampon.capacity(), Ordering::Relaxed);
        self.orpheliner();
    }
}
