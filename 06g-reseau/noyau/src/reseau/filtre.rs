//! Le filtre d'une socket (SO_ATTACH_FILTER) : un programme de BPF classique
//! (inet::filtre : sa vérification, sa mémoire, son interprète), posé sur la
//! socket, et passé sur chaque paquet qu'elle reçoit (`sk_filter_trim_cap`).
//!
//! Ce qu'il rend, `k` : 0 jette le paquet ; sinon, le paquet est coupé à
//! max(`cap`, k) octets, comptés depuis le début de ses données (`skb->data`),
//! `cap` étant ce qui ne se coupe jamais. Chaque protocole le passe à sa
//! place, sur ses données, et compte à sa façon ce qu'il jette (mesuré) :
//!   - UDP (udp.rs) : les données commencent à l'en-tête UDP, `cap` est sa
//!     longueur (8), la charge commence après lui ; un datagramme jeté compte
//!     une erreur d'UDP (InErrors) ;
//!   - ping (ping.rs) : à l'en-tête ICMP, `cap` 1, la charge à 8 ; jeté sans
//!     rien compter.
//!
//! Le filtre voit aussi, par des décalages négatifs, les en-têtes de réseau et
//! de liaison d'un paquet arrivé par IPv4 (paquet.rs, `pour_filtre`), et ce que
//! dit de lui le noyau, par les extensions : sa carte, son genre, son hachage
//! (inet::filtre, `Vue`).

use super::interface::Interface;
use super::paquet::{self, Paquet};
use super::socket::{self, Socket};
use alloc::sync::Arc;
use alloc::vec::Vec;
use inet::filtre::{self as cbpf, Carte, Instruction, Refus, Vue};

const ENOENT: i64 = 2;
const ENOMEM: i64 = 12;
const EINVAL: i64 = 22;

/// Le protocole d'une trame IPv4 (`skb->protocol` : ETH_P_IP).
const ETH_P_IP: u16 = 0x0800;
/// Le type d'une carte (`dev->type`, SKF_AD_HATYPE) : Ethernet, et lo.
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;

/// Un filtre posé : son programme, vérifié, et ce qu'il compte dans la mémoire
/// des options de sa socket (inet::filtre, `taille`).
pub struct Filtre {
    programme: Vec<Instruction>,
    taille: usize,
}

impl Filtre {
    /// Le programme, tel que posé (SO_GET_FILTER le relit : Linux en garde
    /// la copie d'origine, `bpf_prog_store_orig_filter`, à côté de sa
    /// traduction).
    pub fn programme(&self) -> &[Instruction] {
        &self.programme
    }
}

/// Le filtre du programme `octets` (ses instructions telles que copiées du
/// programme, 8 octets chacune), dans l'ordre de `bpf_prepare_filter` : sa
/// vérification (EINVAL), puis sa traduction, dont un saut trop long pour elle
/// (EINVAL) ; plus de mémoire : ENOMEM.
pub fn faire(octets: &[u8]) -> Result<Arc<Filtre>, i64> {
    let refus = |r| match r {
        Refus::Invalide => -EINVAL,
        Refus::Memoire => -ENOMEM,
    };
    let programme = cbpf::decoder(octets).map_err(refus)?;
    cbpf::verifier(&programme).map_err(refus)?;
    let taille = cbpf::taille(cbpf::longueur_convertie(&programme).map_err(refus)?);
    Ok(Arc::new(Filtre { programme, taille }))
}

/// `taille` octets de plus peuvent-ils entrer dans la mémoire des options d'une
/// socket qui en compte déjà `omem` (`sock_kmalloc`, `__sk_filter_charge`) ?
/// Strictement sous OPTMEM_MAX.
fn peut_compter(omem: usize, taille: usize) -> bool {
    taille <= socket::OPTMEM_MAX && omem + taille < socket::OPTMEM_MAX
}

/// Pose le filtre `f` sur la socket `s` (`__sk_attach_prog`), à la place de
/// l'ancien : compté dans la mémoire des options AVANT que l'ancien n'en sorte
/// (mesuré : remplacer un filtre de 130976 octets par un de 264 : ENOMEM,
/// l'ancien encore compté), sinon ENOMEM. Cette mémoire est ici celle du filtre
/// seul : nos adhésions à des groupes (multidiffusion.rs) ne s'y comptent pas.
/// Le verrou (SO_LOCK_FILTER) est vu avant, par l'appelant (`__get_filter` :
/// EPERM avant tout le reste). Sous le `Mutex` des appels de `s` (le
/// `lock_sock` de Linux), comme `detacher`.
pub fn attacher(s: &Socket, f: Arc<Filtre>) -> Result<(), i64> {
    let mut pose = s.filtre.verrouiller();
    if !peut_compter(pose.as_ref().map_or(0, |a| a.taille), f.taille) {
        return Err(-ENOMEM);
    }
    let ancien = pose.replace(f);
    drop(pose);
    // L'ancien est rendu hors du verrou.
    drop(ancien);
    Ok(())
}

/// SO_DETACH_FILTER (`sk_detach_filter`) : sans filtre, ENOENT (le verrou,
/// EPERM, est vu avant, par l'appelant). Sous le `Mutex` des appels, comme
/// `attacher`.
pub fn detacher(s: &Socket) -> Result<(), i64> {
    let ancien = s.filtre.verrouiller().take();
    if ancien.is_none() {
        return Err(-ENOENT);
    }
    Ok(())
}

/// Le filtre de `s`, s'il en a un : une référence, prise sous son verrou.
pub fn de(s: &Socket) -> Option<Arc<Filtre>> {
    s.filtre.verrouiller().clone()
}

/// Ce que fait un filtre d'un paquet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Jeter,
    /// Garder les n premiers octets des données (au moins `cap` ; plus que la
    /// longueur : rien n'est coupé).
    Garder(usize),
}

/// Passe le filtre `f` sur le paquet vu par `v` (`sk_filter_trim_cap`), `cap`
/// octets ne se coupant pas.
fn passer(f: &Filtre, v: &Vue, cap: usize) -> Verdict {
    match cbpf::executer(&f.programme, v, &mut crate::aleatoire::u32) {
        0 => Verdict::Jeter,
        k => Verdict::Garder(cap.max(k as usize)),
    }
}

/// La carte `i` telle que la voit un filtre : son index, son type.
pub fn carte(i: &Interface) -> Carte {
    Carte { index: i.index, genre: if i.boucle() { ARPHRD_LOOPBACK } else { ARPHRD_ETHER } }
}

/// Passe le filtre `f` sur le paquet `p` arrivé par IPv4 par la carte `carte`,
/// l'en-tête de transport (`recul` octets) déjà retiré de ses données : ses
/// données commencent à cet en-tête, et sa charge `charge` octets plus loin
/// (`skb_get_poff`, SKF_AD_PAY_OFFSET). Ce que disent ses extensions : ETH_P_IP ;
/// son genre et son hachage (paquet.rs, `Contexte`) ; sa marque, 0 (nous n'en
/// posons pas : SO_MARK) ; la file 1 d'une carte (`skb_record_rx_queue` de
/// virtio_net : le numéro de la file, plus un), 0 par lo et pour la copie d'une
/// diffusion que nous avons envoyée (`netif_rx` ne la note pas) ; le processeur
/// qui le fait passer, 0 (le seul que nous faisons tourner).
pub fn passer_ip(f: &Filtre, p: &Paquet, recul: usize, cap: usize, carte: Carte, charge: u32) -> Verdict {
    // Un paquet arrivé par IPv4 a toujours ses en-têtes notés, et son en-tête de
    // transport juste avant ses données (ipv4.rs) : sans eux, ce serait une
    // faute du noyau, et un filtre ne laisse pas passer ce qu'il n'a pas vu.
    let Some((octets, donnees, reseau, liaison)) = p.pour_filtre(recul) else { return Verdict::Jeter };
    let c = p.contexte();
    let v = Vue {
        octets, donnees, reseau, liaison, protocole: ETH_P_IP, genre: c.genre, carte: Some(carte), marque: 0,
        file: (carte.genre == ARPHRD_ETHER && c.genre != paquet::BOUCLE) as u16, hachage: c.hachage,
        processeur: 0, charge,
    };
    passer(f, &v, cap)
}
