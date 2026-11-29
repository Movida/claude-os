//! L'interface de boucle, `lo` (drivers/net/loopback.c) : ce que la
//! machine s'envoie à elle-même, à 127.0.0.1 comme à 10.0.2.15 (une de nos
//! adresses : la route locale passe par `lo`, comme chez Linux).
//!
//! Émettre par `lo`, c'est recevoir. Comme Linux : la trame va dans une
//! file (le `netif_rx`, et sa file `backlog`), que vide aussitôt, dans le
//! contexte de qui l'a envoyée, avant que son appel ne rende la main, ce
//! que Linux fait par le softirq qu'exécute la fin de `__dev_queue_xmit` :
//! un datagramme envoyé à soi-même est livré quand `sendto` revient, et
//! l'erreur ICMP qu'il provoque aussi. Un seul vidage à la fois
//! (`VIDAGE`) : une réception qui émet à son tour par `lo` (une réponse à
//! l'écho, un ICMP d'erreur) ne fait que déposer, et le vidage en cours,
//! plus haut sur la même pile, la prend au tour suivant ; pas de
//! récursion. Le vidage ne se préempte pas (`sans_preemption`,
//! ordonnanceur.rs), pas plus que le softirq de Linux : une tâche préemptée
//! en plein vidage garderait `VIDAGE`, et l'envoi d'une autre, trouvant le
//! vidage pris, rendrait la main son datagramme pas encore livré (un `recv`
//! sans attendre, juste après, ne le trouverait pas). Au plus `MAX` trames
//! par vidage : ce qu'il laisse (des réponses déposées pendant qu'il
//! vidait), la tâche du réseau le finit, comme `ksoftirqd` ce qu'un softirq
//! n'a pas pu finir (`wakeup_softirqd`). Options écartées : livrer la trame
//! sans file, dans l'appel même (une réception en provoquerait une autre,
//! sans borne, sur la pile du noyau) ; ne la faire recevoir que par la
//! tâche du réseau (elle arriverait quand l'ordonnanceur la choisit : un
//! `recv` sans attendre ne la trouverait pas encore, mesuré) ; garder le
//! vidage préemptible, l'envoi cédant le processeur tant qu'il est pris
//! (son datagramme attendrait que l'ordonnanceur rende la main à la tâche
//! préemptée). La file a la borne de Linux (`netdev_max_backlog`,
//! 1000 trames) : au-delà, la trame est jetée, et l'envoi n'en sait rien
//! (comme un datagramme perdu sur un câble). Sa place est réservée au
//! démarrage : déposer une trame n'alloue rien.
//!
//! Les trames de `lo` ont un en-tête Ethernet, d'adresses nulles (Linux
//! aussi : `eth_header`), et jamais de voisin à résoudre (IFF_NOARP). Ses
//! compteurs, comme `loopback_xmit` : une trame déposée compte à la fois
//! reçue et émise (son `dev_lstats_add` sert aux deux sens), sans son
//! en-tête Ethernet (que `eth_type_trans` a déjà retiré) ; jetée, elle ne
//! compte que dans « drop » de la réception (`enqueue_to_backlog`).
//!
//! La même file porte la copie d'une diffusion que la machine envoie par
//! une carte (ipv4.rs) : Linux la rend aux sockets de la machine par le
//! même chemin (`ip_mc_output`, `dev_loopback_xmit`, puis `netif_rx` : le
//! `backlog`), livrée comme arrivée par la carte, sans compter ni pour la
//! carte ni pour `lo`.

use super::interface::{self, Compteurs, Interface, Materiel};
use super::paquet::{Contexte, Paquet};
use crate::verrou::Verrou;
use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicBool, Ordering};
use formats::reseau::ethernet;
use inet::routes::Adresse;

/// La borne de la file (`netdev_max_backlog`).
const MAX: usize = 1000;
/// La MTU de `lo` (celle de Linux depuis 3.7).
pub const MTU: u32 = 65_536;
/// La plus grande trame d'IPv4 que `lo` prend d'un coup, en-tête Ethernet compris (son
/// `gso_ipv4_max_size`, `GSO_LEGACY_MAX_SIZE` : celle de toute interface que rien ne
/// règle ; `loopback_setup` ne relève que `tso_max_size`) : un datagramme d'UDP de
/// plusieurs segments, à partir de là, part en ses segments (interface.rs, `emettre`).
pub const GSO_MAX: usize = 65_536;
/// Son adresse et son réseau.
pub const ADRESSE: [u8; 4] = [127, 0, 0, 1];
const PREFIXE: u8 = 8;

/// Ce qu'attend la file : une trame émise par `lo` (avec son en-tête
/// Ethernet), ou la copie d'un paquet IPv4 diffusé par la carte `copie_de`.
struct Trame {
    paquet: Paquet,
    copie_de: Option<&'static Interface>,
}

/// Les trames émises, pas encore reçues.
static FILE: Verrou<VecDeque<Trame>> = Verrou::new(VecDeque::new());

/// Quelqu'un vide la file en ce moment.
static VIDAGE: AtomicBool = AtomicBool::new(false);

/// L'interface, une fois faite.
static LO: Verrou<Option<&'static Interface>> = Verrou::new(None);

/// Fait l'interface `lo` (la première : son numéro est 1, comme chez
/// Linux), son adresse 127.0.0.1/8 et sa file. Au démarrage.
pub fn ajouter() {
    if FILE.verrouiller().try_reserve_exact(MAX).is_err() {
        return afficherln!("[reseau] lo : plus de memoire pour sa file.");
    }
    let Some(i) = interface::ajouter("lo", [0; 6], MTU, true, Materiel::Boucle) else { return };
    *LO.verrouiller() = Some(i);
    super::ipv4::avec_table(|t| {
        let _ = t.ajouter_adresse(Adresse { interface: i.index, adresse: ADRESSE, prefixe: PREFIXE, boucle: true });
    });
    afficherln!("[reseau] lo : boucle locale, 127.0.0.1/8, mtu {}.", MTU);
}

/// L'interface `lo`.
pub fn interface() -> Option<&'static Interface> {
    *LO.verrouiller()
}

/// Émet la trame `p` par `lo` : dans la file (comptée, voir l'en-tête),
/// puis la file vidée tout de suite, dans le contexte de qui l'envoie. Sans
/// aucun verrou tenu : la réception en prendra.
pub fn emettre(i: &Interface, mut p: Paquet) {
    // Rien n'attend ici : la place de sa socket rendue tout de suite
    // (`loopback_xmit` : `skb_orphan`).
    p.orpheliner();
    let longueur = p.longueur().saturating_sub(ethernet::ENTETE) as u64;
    if !deposer(Trame { paquet: p, copie_de: None }) {
        return Compteurs::compter(&i.compteurs.jetes_reception, 1);
    }
    for (paquets, octets) in [(&i.compteurs.recus, &i.compteurs.octets_recus), (&i.compteurs.emis, &i.compteurs.octets_emis)] {
        Compteurs::compter(paquets, 1);
        Compteurs::compter(octets, longueur);
    }
    livrer_tout_de_suite();
}

/// Rend aux sockets de la machine la copie `p` (un paquet IPv4 entier,
/// son en-tête devant) d'une diffusion envoyée par la carte `i`
/// (`dev_loopback_xmit`) : par la file, livrée comme arrivée par `i`.
/// Jetée si la file est pleine, et comptée parmi les trames que la carte
/// a jetées en réception (`netif_rx`, `enqueue_to_backlog` :
/// `dev_core_stats_rx_dropped_inc` de la carte de la copie).
pub fn rendre_la_diffusion(i: &'static Interface, mut p: Paquet) {
    // PACKET_LOOPBACK : ce que dit d'elle SKF_AD_PKTTYPE (paquet.rs, `Contexte`).
    p.poser_contexte(Contexte { genre: super::paquet::BOUCLE, ..p.contexte() });
    if deposer(Trame { paquet: p, copie_de: Some(i) }) {
        livrer_tout_de_suite();
    } else {
        Compteurs::compter(&i.compteurs.jetes_reception, 1);
    }
}

/// Dépose `t` dans la file (sa place est réservée : rien à allouer) ;
/// false : la file est pleine, `t` est jetée.
fn deposer(t: Trame) -> bool {
    let mut f = FILE.verrouiller();
    if f.len() >= MAX {
        return false;
    }
    f.push_back(t);
    true
}

/// Vide la file tout de suite, dans le contexte de qui a déposé, `MAX`
/// trames au plus ; s'il en reste, la tâche du réseau finira (voir
/// l'en-tête). Le vidage déjà pris, il l'est plus haut sur la même pile
/// (une réception qui émet à son tour) : il prendra la trame avant de
/// rendre la main.
fn livrer_tout_de_suite() {
    if let Some(lo) = interface() {
        if vider(lo, MAX) {
            super::tache::signaler_interface(lo.index);
        }
    }
}

/// Reçoit les trames de la file, `budget` au plus, sans préemption (voir
/// l'en-tête), si personne d'autre ne le fait : rend vrai s'il en reste. Le
/// vidage rendu, la file est revue : une trame déposée pendant qu'on la
/// vidait, par qui a vu le vidage pris, n'est pas oubliée.
fn vider(i: &'static Interface, budget: usize) -> bool {
    crate::ordonnanceur::sans_preemption(|| vider_sans_preemption(i, budget))
}

/// Le vidage lui-même (`vider`), préemption coupée.
fn vider_sans_preemption(i: &'static Interface, budget: usize) -> bool {
    let mut n = 0;
    loop {
        if VIDAGE.swap(true, Ordering::Acquire) {
            return false;
        }
        while n < budget {
            // Prise sous le verrou, reçue sans lui : la réception peut
            // émettre à son tour par `lo` (une réponse).
            let Some(t) = FILE.verrouiller().pop_front() else { break };
            match t.copie_de {
                None => super::recevoir(i, t.paquet),
                Some(carte) => super::ipv4::recevoir_la_diffusion(carte, t.paquet),
            }
            n += 1;
        }
        VIDAGE.store(false, Ordering::Release);
        if FILE.verrouiller().is_empty() {
            return false;
        }
        if n >= budget {
            return true;
        }
    }
}

/// Le travail de `lo`, dans la tâche du réseau : ce qu'un vidage a laissé
/// au-delà de sa borne (voir l'en-tête), `budget` trames au plus. Rend
/// vrai s'il en reste.
pub fn travailler(i: &'static Interface, budget: usize) -> bool {
    vider(i, budget)
}

/// La file est-elle vide, et personne ne la vide-t-il ?
pub fn au_repos() -> bool {
    FILE.verrouiller().is_empty() && !VIDAGE.load(Ordering::Acquire)
}
