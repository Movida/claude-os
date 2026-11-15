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
    proprietaire: Option<Proprietaire>,
    sortie: Option<Sortie>,
    /// Son émetteur a calculé sa somme en entier (`ip_summed` à CHECKSUM_NONE), au
    /// lieu de la laisser à lo ou à la carte (CHECKSUM_PARTIAL) : un datagramme d'UDP
    /// bouché. Par lo, c'est le seul dont l'arrivée vérifie la somme, et que rende
    /// IP_CHECKSUM (udp.rs, `recevoir`).
    pub somme_faite: bool,
}

impl Paquet {
    /// Un paquet vide, avec la marge pour ses en-têtes et la place pour
    /// `longueur` octets de données. None : plus de mémoire.
    pub fn vide(longueur: usize) -> Option<Paquet> {
        let mut tampon = Vec::new();
        tampon.try_reserve_exact(MARGE + longueur).ok()?;
        tampon.resize(MARGE + longueur, 0);
        VIVANTS.fetch_add(tampon.capacity(), Ordering::Relaxed);
        Some(Paquet { tampon, debut: MARGE, fin: MARGE, proprietaire: None, sortie: None, somme_faite: false })
    }

    /// Une copie de la trame `octets` (reçue), sans marge.
    pub fn copie(octets: &[u8]) -> Option<Paquet> {
        let mut tampon = Vec::new();
        tampon.try_reserve_exact(octets.len()).ok()?;
        tampon.extend_from_slice(octets);
        VIVANTS.fetch_add(tampon.capacity(), Ordering::Relaxed);
        Some(Paquet { tampon, debut: 0, fin: octets.len(), proprietaire: None, sortie: None, somme_faite: false })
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
    /// files comptent à peu près comme les siennes.
    pub fn taille_vraie(&self) -> usize {
        self.tampon.capacity() + SURCOUT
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
