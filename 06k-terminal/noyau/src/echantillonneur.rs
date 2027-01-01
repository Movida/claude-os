//! L'échantillonneur : ce que fait chaque processeur, des centaines de fois
//! par seconde, et la suite des appels qui l'y a mené : de quoi faire un
//! profil, et le flamegraph qui le dessine.
//!
//! POURQUOI PAS LE TIC, qui interrompt déjà chaque processeur mille fois par
//! seconde ? Parce qu'il est masquable. S'il arrive pendant que les
//! interruptions sont coupées, il attend, et tombe sur l'instruction qui les
//! rétablit : tout ce que le noyau fait sous un verrou serait mis au compte
//! du rendu de ce verrou. Ce profil-là n'est pas flou, il est net, et faux ;
//! `make tests-qemu` mesure une charge connue des deux façons
//! (essai_profil.rs).
//!
//! Il faut donc une interruption NON MASQUABLE. Linux la demande aux
//! compteurs de performance du processeur, que notre QEMU n'imite pas. Mais
//! le PIT est libre, depuis que le timer de l'APIC donne le tic, et une
//! entrée de l'IO-APIC sait livrer sa ligne en NMI, à tous les processeurs
//! d'un coup. Le `nmi_watchdog=1` de Linux 2.6 prenait la même source pour
//! trouver les processeurs figés interruptions coupées, par un autre chemin :
//! le 8259 et l'entrée LINT0 de chaque APIC local (`setup_nmi`). Sur un vrai
//! PC, un compteur de performance pourra remplacer le PIT : seule la source
//! changera.
//!
//! Sous KVM, ce n'est pas essayé (ici, QEMU imite le processeur). D'après son
//! source (`pit_do_work`, arch/x86/kvm/i8254.c), son PIT attend pour battre
//! qu'on ait acquitté le coup d'avant, et un NMI ne s'acquitte pas : il n'y en
//! aurait qu'un. `-global kvm-pit.lost_tick_policy=discard`, du côté de QEMU,
//! lève cette attente. Sans elle, `trace-hote` dit les piles qui manquent.
//!
//! Un nombre premier de fois par seconde, 499 ou 997, pas 500 ou 1000 : au
//! rythme du tic, on tomberait toujours au même endroit de ce qu'il fait.
//!
//! CE QU'IL COÛTE. Prendre une pile du noyau demande 9 microsecondes sous
//! QEMU ; une autre, 1,5. Mais c'est QEMU qui coûte : un processeur occupé fait
//! 12 % de travail en moins à 499 par seconde, 18 % à 997, et 7 % s'il est le
//! seul à recevoir le NMI (mesuré en coupant et en rallumant le PIT dans le
//! même démarrage). Sans doute parce que ses processeurs, réveillés tous
//! ensemble, se disputent son verrou. Les parts n'en sont pas faussées
//! (l'épreuve de la charge connue le montre, à 997) ; les durées, si.
//!
//! LES RÈGLES D'UN NMI. Il a pu couper n'importe quoi, un verrou à moitié
//! pris comme une bascule au milieu :
//!   - aucun verrou, aucune allocation, aucun point de trace : ses piles
//!     vont dans un anneau à part, où lui seul écrit ;
//!   - JAMAIS DE FAUTE, même de page, même bénigne : l'`iretq` qui en revient
//!     rouvre la porte aux NMI, et le suivant écraserait la pile du premier.
//!     D'où le lecteur de derouler.rs, qui demande avant de lire ;
//!   - rien de la sortie ordinaire d'une interruption (`gerer_nmi`) : il est
//!     sur sa pile de l'IST, et n'a pas le droit de céder le processeur.
//!
//! D'un programme, on ne note que le fait qu'il s'exécutait : lire sa pile
//! pourrait fauter, et regarderait chez lui.
//!
//! À QUI EST CE NMI ? Rien ne le dit : il n'a ni numéro ni accusé de
//! réception. Échantillonneur allumé, tous sont donc pris pour les siens,
//! comme dans le chien de garde de Linux 2.6, à deux exceptions près :
//! l'arrêt que demande une panique (`gerer_nmi` le regarde d'abord), et une
//! panne que signale la carte mère (`tsc::panne_signalee`). Éteint, un NMI
//! reste ce qu'il était : une panne, qui arrête tout.

use crate::derouler::{self, Lecteur};
use crate::interruptions::Cadre;
use crate::{cpu, horloge, ioapic, processeur, smp, tache, traceur, tsc};
use core::sync::atomic::{AtomicBool, Ordering};
use trace::derouleur::{Derouleur, Registres};
use trace::pile::Pile;

/// Les fréquences qu'on accepte. Le bas est celui du PIT : son diviseur
/// tient sur seize bits. Le haut est un choix : sous QEMU, prendre une pile
/// coûte des microsecondes, et à dix mille par seconde l'instrument
/// prendrait déjà sa part du temps qu'il mesure.
const HZ_MIN: u32 = horloge::FREQUENCE_PIT / u16::MAX as u32 + 1;
const HZ_MAX: u32 = 10_000;

/// Les NMI sont à nous. Ne redevient jamais faux : après l'arrêt du PIT, un
/// dernier peut être en route.
static ALLUME: AtomicBool = AtomicBool::new(false);

/// Un échantillonneur possible, pas encore allumé.
pub struct Pret {
    diviseur: u16,
}

/// Cette machine peut-elle prendre des piles, `hz` fois par seconde ? Rend la
/// raison du refus : mieux vaut pas de piles que de fausses, ou qu'une
/// machine qui redémarre.
pub fn preparer(hz: u32) -> Result<Pret, &'static str> {
    if !(HZ_MIN..=HZ_MAX).contains(&hz) {
        const { assert!(HZ_MIN == 19 && HZ_MAX == 10_000) };
        return Err("les piles se prennent de 19 a 10000 fois par seconde");
    }
    if !horloge::pit_libre() {
        return Err("les piles demandent le PIT, qui donne deja le tic");
    }
    if ioapic::gsi(horloge::IRQ).is_none() {
        return Err("les piles demandent le PIT, qui n'arrive sur aucun IO-APIC");
    }
    // Un processeur qu'on a renoncé à démarrer s'est arrêté en route, et un
    // NMI l'en sortirait. Dans le trampoline, il n'a pas encore de table des
    // interruptions : une triple faute, et toute la machine redémarre. Plus
    // loin, il prendrait des piles, pour un anneau qu'il n'a pas : elles
    // s'écriraient à partir de l'adresse 0.
    if !smp::tous_en_service() {
        return Err("les piles reveilleraient un processeur qui n'est pas en service");
    }
    if derouler::table().is_err() {
        return Err("la table des piles est illisible");
    }
    // Elle reste signalée jusqu'à ce qu'on l'acquitte : le premier NMI la
    // prendrait pour neuve, et arrêterait une machine qui marche.
    if tsc::panne_signalee() {
        return Err("la carte mere signale deja une panne (port 0x61)");
    }
    Ok(Pret { diviseur: ((horloge::FREQUENCE_PIT + hz / 2) / hz) as u16 })
}

impl Pret {
    /// Allume. Les anneaux sont pris, et la trace allumée : le premier NMI
    /// peut tomber avant que cette fonction ne revienne.
    pub fn allumer(self) {
        ALLUME.store(true, Ordering::SeqCst);
        horloge::battre(self.diviseur);
        // `preparer` a vu que la ligne y arrive.
        ioapic::livrer_en_nmi(horloge::IRQ);
    }
}

/// Arrête la source, au début d'une panique : sans verrou.
pub fn eteindre() {
    if ALLUME.load(Ordering::Relaxed) {
        horloge::arreter_pit();
    }
}

/// Un NMI, qui a coupé `cadre`. Faux : il n'est pas à nous.
pub fn nmi(cadre: &Cadre) -> bool {
    if !ALLUME.load(Ordering::Relaxed) {
        return false;
    }
    // Le processeur 0 seul, pour tous : lire un port prend une microseconde,
    // et la panne reste signalée jusqu'à ce qu'on l'acquitte. Il la voit donc
    // au plus tard à sa pile suivante, quel que soit le processeur frappé.
    if processeur::numero() == 0 && tsc::panne_signalee() {
        return false;
    }
    // La charge connue, pesée par le tic : le même chemin, une autre source.
    #[cfg(feature = "test-profil")]
    if crate::essai_profil::par_le_tic() {
        return true;
    }
    prendre(cadre);
    true
}

/// Prend la pile que `cadre` a coupée.
pub fn prendre(cadre: &Cadre) {
    let (tsc, tache) = (tsc::lire_sans_barriere(), tache::courante().numero_de_trace());
    let pile = if cadre.cs & 3 != 0 {
        Pile::programme(tsc, tache)
    } else if cpu::dans_hlt(cadre.rip) {
        Pile::repos(tsc, tache)
    } else if let Ok(table) = derouler::table() {
        let (registres, mut lecteur) = (Registres { rip: cadre.rip, rsp: cadre.rsp, rbp: cadre.rbp }, Lecteur::new());
        Derouleur::coupe(table, registres).echantillon(tsc, tache, |a| lecteur.lire(a))
    } else {
        Pile::noyau(tsc, tache, cadre.rip as u32)
    };
    traceur::noter_pile(&pile);
}
