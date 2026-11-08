//! L'interface de boucle, `lo` (drivers/net/loopback.c) : ce que la
//! machine s'envoie à elle-même, à 127.0.0.1 comme à 10.0.2.15 (une de nos
//! adresses : la route locale passe par `lo`, comme chez Linux).
//!
//! Émettre par `lo`, c'est recevoir. Comme Linux : la trame va dans une
//! file (le `netif_rx`, et sa file `backlog`), que vide aussitôt, dans le
//! contexte de qui l'a envoyée, avant que son appel ne rende la main, ce
//! que Linux fait par le softirq qu'exécute la fin de `__dev_queue_xmit` :
//! un datagramme envoyé à soi-même est livré quand `sendto` revient, et
//! l'erreur ICMP qu'il provoque aussi. Dans le CONTEXTE RÉSEAU (contexte.rs,
//! 6h : une réception, la tâche du réseau, un verrou court de TCP), l'envoi
//! ne fait que déposer, et la file est vidée quand le contexte finit :
//! jamais de livraison à une socket sous le verrou d'une autre, ni de la
//! même. Le vidage s'y fait lui-même : une réception qui émet à son tour
//! par `lo` (une réponse à l'écho, un ICMP d'erreur) ne fait que déposer,
//! et le vidage en cours, plus haut sur la même pile, la prend au tour
//! suivant ; pas de récursion. Il ne se préempte pas (`sans_preemption`,
//! ordonnanceur.rs), pas plus que le softirq de Linux : une tâche préemptée
//! en plein vidage garderait la trame qu'elle reçoit, et le vidage d'une
//! autre livrerait avant elle celles qui la suivent (deux datagrammes
//! d'une socket dans le désordre, ce que `lo` ne fait jamais). Au plus
//! `MAX` trames par vidage : ce qu'il laisse (des réponses déposées pendant
//! qu'il vidait), la tâche du réseau le finit, comme `ksoftirqd` ce qu'un
//! softirq n'a pas pu finir (`wakeup_softirqd`). Options écartées : livrer
//! la trame sans file, dans l'appel même (une réception en provoquerait
//! une autre, sans borne, sur la pile du noyau) ; ne la faire recevoir que
//! par la tâche du réseau (elle arriverait quand l'ordonnanceur la choisit :
//! un `recv` sans attendre ne la trouverait pas encore, mesuré) ; garder le
//! vidage préemptible (l'ordre des trames, ci-dessus) ; un drapeau « un
//! seul vidage à la fois » (celui de 6g) : le contexte, où se fait le
//! vidage, empêche déjà d'en commencer un second, comme chez Linux un même
//! compte dit « softirqs coupés » et « softirq en cours » (`in_interrupt`,
//! que regarde `do_softirq`). La file a la borne de Linux
//! (`netdev_max_backlog`, 1000 trames) : au-delà, la trame est jetée, et
//! l'envoi n'en sait rien (comme un datagramme perdu sur un câble). Sa
//! place est réservée au démarrage : déposer une trame n'alloue rien.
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
//!
//! Elle porte aussi les entrées des horodatages d'émission (SO_TIMESTAMPING,
//! horodatage.rs), faites sous le verrou de la carte ou des voisins et mises
//! dans la file d'erreurs de leur socket au vidage, hors de tout verrou :
//! c'est le travail qu'un softirq de Linux ferait au `local_bh_enable`. Elles
//! ne comptent pour aucune interface.

use super::horodatage::{self, Entree};
use super::interface::{self, Compteurs, Interface, Materiel};
use super::paquet::{Contexte, Paquet};
use super::zerocopie::Avis;
use crate::faillible::FileFaillible;
use crate::verrou::Verrou;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use formats::reseau::ethernet;
use inet::routes::Adresse;

/// La borne de la file (`netdev_max_backlog`).
const MAX: usize = 1000;
/// La MTU de `lo` (celle de Linux depuis 3.7).
pub const MTU: u32 = 65_536;
/// La plus grande trame d'IPv4 que `lo` prend d'un coup, en-tête Ethernet compris (son
/// `gso_ipv4_max_size`, `GSO_LEGACY_MAX_SIZE` : celle de toute interface que rien ne
/// règle ; `loopback_setup` ne relève que `tso_max_size`) : un datagramme d'UDP ou un
/// paquet de TCP de plusieurs segments, à partir de là, part en ses segments (interface.rs,
/// `emettre` ; tcp.rs, `tient_dans_lo`).
pub const GSO_MAX: usize = 65_536;
/// Son adresse et son réseau.
pub const ADRESSE: [u8; 4] = [127, 0, 0, 1];
const PREFIXE: u8 = 8;

/// Ce qu'attend la file.
enum Trame {
    /// Une trame émise par `lo`, avec son en-tête Ethernet.
    Emise(Paquet),
    /// La copie d'un paquet IPv4 diffusé par la carte qui l'accompagne.
    Copie(Paquet, &'static Interface),
    /// L'entrée d'un horodatage d'émission (horodatage.rs).
    Horodatage(Box<Entree>),
    /// Un avis de MSG_ZEROCOPY fini (zerocopie.rs).
    Avis(Box<Avis>),
}

/// Les trames émises, pas encore reçues.
static FILE: Verrou<VecDeque<Trame>> = Verrou::new(VecDeque::new());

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
    // Le pilote prend la trame (`loopback_xmit` : `skb_tx_timestamp`
    // d'abord), puis la lâche : rien n'attend ici, la place de sa socket
    // rendue tout de suite (`skb_orphan`), et le paquet reçu ne demande
    // plus rien.
    horodatage::passer(&p, horodatage::PILOTE, i.index);
    // L'avis de MSG_ZEROCOPY de son envoi : Linux copie les pages à l'entrée
    // de la réception (`skb_orphan_frags_rx`), avant d'y chercher une socket,
    // donc après SND et avant tout ce que fera la trame (zerocopie.rs).
    if let Some(a) = p.prendre_avis() {
        deposer_avis(a).unwrap_or_else(super::zerocopie::plus_tard);
    }
    p.orpheliner();
    let longueur = p.longueur().saturating_sub(ethernet::ENTETE) as u64;
    if deposer(Trame::Emise(p)).is_err() {
        return Compteurs::compter(&i.compteurs.jetes_reception, 1);
    }
    for (paquets, octets) in [(&i.compteurs.recus, &i.compteurs.octets_recus), (&i.compteurs.emis, &i.compteurs.octets_emis)] {
        Compteurs::compter(paquets, 1);
        Compteurs::compter(octets, longueur);
    }
    livrer_bientot();
}

/// Rend aux sockets de la machine la copie `p` (un paquet IPv4 entier,
/// son en-tête devant) d'une diffusion envoyée par la carte `i`
/// (`dev_loopback_xmit`) : par la file, livrée comme arrivée par `i`.
/// Jetée si la file est pleine, et comptée parmi les trames que la carte
/// a jetées en réception (`netif_rx`, `enqueue_to_backlog` :
/// `dev_core_stats_rx_dropped_inc` de la carte de la copie).
pub fn rendre_la_diffusion(i: &'static Interface, mut p: Paquet) {
    p.orpheliner();
    // PACKET_LOOPBACK : ce que dit d'elle SKF_AD_PKTTYPE (paquet.rs, `Contexte`).
    p.poser_contexte(Contexte { genre: super::paquet::BOUCLE, ..p.contexte() });
    if deposer(Trame::Copie(p, i)).is_ok() {
        livrer_bientot();
    } else {
        Compteurs::compter(&i.compteurs.jetes_reception, 1);
    }
}

/// Dépose l'entrée d'horodatage `e` dans la file, où elle attend la fin du
/// contexte réseau (horodatage.rs) ; la file pleine : perdue, comme quand
/// Linux ne peut pas copier le paquet (`skb_clone` en GFP_ATOMIC).
pub fn deposer_entree(e: Box<Entree>) {
    let _ = deposer(Trame::Horodatage(e));
}

/// Dépose l'avis de MSG_ZEROCOPY `a` dans la file (zerocopie.rs) ; la file
/// pleine, ou sans sa place (`deposer`) : il est rendu (un avis ne se perd
/// pas).
pub fn deposer_avis(a: Box<Avis>) -> Result<(), Box<Avis>> {
    if let Err(Trame::Avis(a)) = deposer(Trame::Avis(a)) {
        return Err(a);
    }
    Ok(())
}

/// Dépose `t` dans la file (sa place est réservée : rien à allouer) ;
/// rendue si elle n'y entre pas : la file est pleine, ou n'a pas eu sa
/// place (plus de mémoire au démarrage : `ajouter` ne fait alors pas `lo`,
/// mais une carte y dépose encore ses copies de diffusion et ses entrées
/// d'horodatage).
fn deposer(t: Trame) -> Result<(), Trame> {
    let mut f = FILE.verrouiller();
    if f.len() >= MAX.min(f.capacity()) {
        return Err(t);
    }
    f.ajouter_derriere_dans_la_place(t);
    Ok(())
}

/// Dans le contexte réseau (une réception, un verrou court de TCP) :
/// seulement déposée, livrée quand le contexte finit (contexte.rs) ;
/// sinon, tout de suite.
fn livrer_bientot() {
    if !super::contexte::actif() {
        vider_en_attente();
    }
}

/// Pour l'auto-test (autotest.rs) : la prochaine trame que `lo` allait
/// livrer, retirée de la file sans être reçue : ce que la machine s'envoie
/// à elle-même, lu au lieu d'être livré. Dans le contexte réseau, où
/// l'émission ne fait que déposer (`livrer_bientot`) : sinon la file est
/// déjà vidée quand l'appel qui émet rend la main. Les copies de diffusion,
/// les entrées d'horodatage et les avis qui la précèdent sont jetés avec
/// elle.
pub fn retirer_la_prochaine_trame() -> Option<Paquet> {
    loop {
        // Prise sous le verrou, jetée sans lui (comme `vider_sans_preemption`).
        let t = FILE.verrouiller().pop_front()?;
        if let Trame::Emise(p) = t {
            return Some(p);
        }
    }
}

/// Livre ce qui attend dans la file de `lo`, s'il y a quelque chose (à la
/// fin du contexte réseau, ou d'un envoi hors de lui), `MAX` trames au
/// plus ; s'il en reste, la tâche du réseau finira (voir l'en-tête).
pub fn vider_en_attente() {
    // Rien à livrer : pas de passage sur la pile d'interruption.
    if FILE.verrouiller().is_empty() {
        return;
    }
    // Sur la pile d'interruption du processeur, comme le softirq de Linux
    // (`do_softirq_own_stack`), jamais sur celle de la tâche qui a émis : la
    // réception d'une trame, et ce que la socket qui la reçoit émet à son
    // tour (un ACK, des données), s'y empilaient sur l'envoi lui-même. Sans
    // préemption pendant le vidage (au plus `MAX` trames, la borne de la
    // file) : Linux non plus ne préempte pas un softirq.
    crate::interruptions::comme_un_softirq(crate::statistiques::Softirq::NetRx, &mut vider_ici);
}

/// Le vidage lui-même (`vider_en_attente`), sur la pile d'interruption.
fn vider_ici() {
    match interface() {
        Some(lo) => {
            if vider(Some(lo), MAX) {
                super::tache::signaler_interface(lo.index);
            }
        }
        // Sans `lo` (voir `vider`), pas de tâche du réseau pour le reste : tout
        // ici, par lots de `MAX`, la préemption rendue entre deux.
        None => while vider(None, MAX) {},
    }
}

/// Reçoit les trames de la file, `budget` au plus, sans préemption et dans
/// le contexte réseau (voir l'en-tête) : rend vrai s'il en reste. `lo` :
/// l'interface ; aucune si elle n'a pas pu être faite au démarrage
/// (`ajouter`) alors que la file l'a été : une carte y dépose encore ses
/// copies de diffusion et ses entrées d'horodatage, et le contexte réseau
/// ses avis de MSG_ZEROCOPY, livrés de même.
fn vider(lo: Option<&'static Interface>, budget: usize) -> bool {
    crate::ordonnanceur::sans_preemption(|| super::contexte::pendant(|| vider_sans_preemption(lo, budget)))
}

/// Le vidage lui-même (`vider`), préemption coupée, dans le contexte
/// réseau : une réception qui émet à son tour par `lo` (une réponse) ne
/// fait que déposer, et cette boucle la prend.
fn vider_sans_preemption(lo: Option<&'static Interface>, budget: usize) -> bool {
    for _ in 0..budget {
        // Prise sous le verrou, reçue sans lui.
        let Some(t) = FILE.verrouiller().pop_front() else { return false };
        match t {
            Trame::Emise(p) => {
                if let Some(lo) = lo {
                    super::recevoir(lo, p);
                }
            }
            Trame::Copie(mut p, carte) => {
                // La copie d'une diffusion arrive à son tour (`netif_rx`).
                p.horodater(super::socket::heure_d_arrivee());
                super::ipv4::recevoir_la_diffusion(carte, p)
            }
            Trame::Horodatage(e) => horodatage::livrer(e),
            Trame::Avis(a) => super::zerocopie::livrer(a),
        }
    }
    !FILE.verrouiller().is_empty()
}

/// Le travail de `lo`, dans la tâche du réseau : ce qu'un vidage a laissé
/// au-delà de sa borne (voir l'en-tête), `budget` trames au plus. Rend
/// vrai s'il en reste.
pub fn travailler(i: &'static Interface, budget: usize) -> bool {
    vider(Some(i), budget)
}

/// La file est-elle vide ? Un vidage en cours ne se voit pas d'une autre
/// tâche : il ne se préempte pas (voir l'en-tête).
pub fn au_repos() -> bool {
    FILE.verrouiller().is_empty()
}
