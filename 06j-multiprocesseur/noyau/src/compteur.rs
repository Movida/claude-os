//! Les compteurs d'horloge de la carte mère : le HPET et le PM timer, qui
//! donnent l'heure à la nanoseconde quand le TSC ne le peut pas.
//!
//! LE PROBLÈME. Le TSC (tsc.rs) est la meilleure horloge du PC, mais le
//! processeur doit dire qu'il bat à fréquence constante : sous QEMU sans KVM,
//! ni EPYC ni `max` ne le disent (`qemu64` non plus), et certains vrais
//! processeurs ne le disent pas. Sans lui, l'heure de ns_monotone n'avancerait
//! qu'au tic, d'une milliseconde : de quoi faire échouer ce qui mesure une
//! durée plus courte (le RTT d'un segment de TCP, le temps restant d'un
//! minuteur, le débit d'un envoi). Linux, lui, prend alors un autre compteur
//! (une `clocksource`), par ordre de préférence : TSC (cote 300), HPET (250),
//! PM timer de l'ACPI (200), et le tic en dernier recours. C'est le même
//! ordre ici.
//!
//! LES DEUX COMPTEURS.
//!   - Le HPET (High Precision Event Timer, 2004) : un compteur à 64 bits
//!     (ou 32) qui bat à 10 MHz au moins (sa période, en femtosecondes, est
//!     dans son registre d'identité), derrière des registres en MMIO dont
//!     l'adresse est dans la table ACPI « HPET » (acpi.rs). Il faut l'allumer
//!     (le bit ENABLE_CNF du registre de configuration) si le BIOS ne l'a pas
//!     fait. Lecture : un accès de 32 bits, comme Linux (`read_hpet`), même si
//!     le compteur en a 64 : tous les HPET permettent l'accès de 32 bits, et
//!     on ne gagne rien aux 64, puisque le compteur est étendu à chaque tic
//!     (voir plus bas ; 2^32 cycles à 10 MHz, c'est 429 s).
//!   - Le PM timer de l'ACPI : un compteur de 24 bits (Linux n'en garde que
//!     24 même quand la FADT le dit de 32) à 3 579 545 Hz, derrière un port
//!     (la FADT, acpi.rs) : plus lent à lire (une sortie vers le chipset), il
//!     fait le tour en 4,7 s. La lecture est vérifiée (`lire_pm` : trois
//!     lectures, la deuxième entre ses voisines) : Linux ne la prend que pour
//!     les chipsets qui en ont besoin (PIIX4, ICH4), qu'il reconnaît à leur
//!     identifiant PCI ; nous ne les reconnaissons pas, et payons trois
//!     lectures partout (ce compteur n'est que le deuxième choix, après le
//!     HPET qu'a toute machine de QEMU).
//!
//! LE PRINCIPE (la `clocksource` et le `timekeeper` de Linux). Un compteur
//! matériel n'a que 24 ou 32 bits : on l'ÉTEND à 64. À chaque tic du
//! processeur 0 (`tic`, horloge.rs), on lit le compteur et on ajoute au total
//! `cycles` ce dont il a avancé depuis la dernière fois, modulo sa taille
//! (`ecart`) ; on garde aussi la valeur lue (`dernier`). L'heure est alors,
//! à tout instant, `origine + (cycles + ecart(lecture, dernier)) × mult >> 32` :
//! les cycles comptés jusqu'au dernier tic, plus ce que le compteur a avancé
//! depuis. Une lecture est donc exacte, pas arrondie au tic, mais le noyau
//! doit avoir un tic au moins à chaque demi-tour du compteur (2,3 s pour le
//! PM timer) : le `max_idle_ns` de Linux, que son mode sans tic respecte en
//! réveillant un processeur à temps. Le nôtre bat toujours (horloge.rs, 1 kHz),
//! et un écart de plus de 7/8 de tour est tenu pour un recul du compteur (un
//! accroc de lecture) et compté pour zéro : le `max_raw_delta` de Linux 6.13 et
//! après (`clocksource_delta`), qui a remplacé le demi-tour de
//! `CONFIG_CLOCKSOURCE_VALIDATE_LAST_CYCLE` : à l'étroit au demi-tour, le tic
//! d'un processeur en retard de plus de 2,3 s (PM timer) aurait fait reculer
//! l'heure ; la marge de 7/8 laisse passer un retard jusqu'à 4,1 s. Comme la
//! fréquence du TSC, `mult` convertit sans division : ns = cycles × mult >> 32,
//! sur 128 bits.
//!
//! LES LECTEURS ET L'ÉCRIVAIN. Les trois mots qui changent (`cycles`,
//! `dernier`, `origine`) sont publiés par un SEQLOCK (le `tk_core.seq` de
//! Linux), comme les paramètres du TSC : l'écrivain, le tic du processeur 0
//! (interruptions coupées : un seul à la fois), rend le compteur impair,
//! écrit, le rend pair ; un lecteur, d'un processeur quelconque, lit le
//! compteur du seqlock, les trois mots, le compteur MATÉRIEL, puis le
//! compteur du seqlock encore, et recommence s'il a changé. Le compteur
//! matériel est lu DANS la fenêtre : sinon un lecteur retardé (une
//! interruption entre sa lecture et son calcul) mêlerait une lecture d'avant
//! le tic à des mots d'après, et verrait le compteur reculer de presque un
//! tour. Écarté : couper les interruptions le temps d'une lecture, qui
//! suffisait avec un seul processeur, pas avec plusieurs ; et un verrou pour
//! les lecteurs, pour une lecture qui sert partout (TCP, minuteurs...) sur
//! tous les processeurs.
//!
//! LA CONTINUITÉ. À l'initialisation, l'origine est l'heure du moment
//! (celle du TSC, ou des tics si le TSC ne sert pas : 0 au démarrage) : l'heure
//! ne saute pas quand on passe d'une horloge à l'autre. Si le TSC est
//! déclassé en marche (tsc.rs, un secondaire dont le TSC n'est pas accordé),
//! `raccorder_a` replace l'origine pour que cette horloge reprenne l'heure du
//! TSC à cet instant : elle suit le TSC qui s'arrête, sans saut.
//!
//! LA VÉRIFICATION. Un compteur menteur (un HPET dont la période est fausse,
//! un PM timer qui ne bat pas à sa fréquence : des chipsets l'ont fait) fausse
//! l'heure sans rien dire. Comme `verify_pmtmr_rate` de Linux, on le mesure
//! contre le canal 2 du PIT, dont le quartz est connu : 10 ms, à 5 % près ;
//! l'essai est refait cinq fois au plus (un retard au bord de la mesure, qui
//! ne peut que rallonger la durée vue, fait sortir un essai de la fenêtre, pas
//! tomber dedans). Un compteur qui échoue passe au suivant ; si aucun ne
//! passe, ou si le PIT ne répond pas, l'heure reste celle du tic.
//!
//! LE TÉMOIN. À la fin du démarrage, `verifier_en_fin` regarde si le compteur
//! a compté tout le temps passé, par trois contrôles :
//!   - chaque CYCLE : la somme de ce que les tics ont ajouté vaut, modulo un
//!     tour, ce dont le compteur matériel a avancé depuis l'initialisation
//!     (`DEPART`), au cycle près ;
//!   - chaque TOUR, que ce modulo cache : un tic en retard de plus d'un tour
//!     le laisse passer sans le compter. Quand le TSC sert (une horloge qui ne
//!     doit rien au tic), `surveiller` compare à chaque tic ce dont le compteur
//!     et le TSC ont avancé depuis le tic d'avant : leur écart, arrondi au tour,
//!     est le nombre de tours manqués (`tours_manques`) ;
//!   - sa FRÉQUENCE, contre un TÉMOIN, l'autre compteur de la carte mère (le PM
//!     timer quand le HPET sert, que le TSC serve ou non), étendu lui aussi,
//!     mais tous les 500 tics (une demi-seconde, l'intervalle de la
//!     surveillance des horloges de Linux, `clocksource_watchdog` ; ses 24 bits
//!     font le tour en 4,7 s). Sans témoin (le PM timer seul), le PIT l'a
//!     vérifiée à l'initialisation.
//! Écarté : comparer, à la fin, l'heure du compteur à celle du TSC, à deux
//! centièmes près. Ce serait comparer deux vitesses, qui n'ont pas à
//! s'accorder : sous QEMU sans KVM, le TSC est celui de l'hôte, alors que le
//! HPET, le PM timer et le PIT suivent son horloge monotone, dont NTP règle la
//! vitesse. Mesuré sous WSL, où deux programmes la règlent : toutes les 30 s,
//! elle passe d'un coup de 1,7 % trop lente à 2,7 % trop rapide, puis revient
//! en vingt secondes. Un TSC étalonné à cet instant-là met le compteur en
//! retard de 26 millièmes au bout de 100 s, sans qu'il lui manque un cycle ; un
//! tour de PM timer manqué l'y met de 47 au bout de 100 s, mais de 20 seulement
//! au bout de quatre minutes : aucune tolérance ne sépare les deux cas. D'un
//! tic au suivant, si : les deux vitesses peuvent différer d'un quart sans que
//! leur écart approche du demi-tour.
//!
//! Sans TSC ni témoin, il reste les tics, à qui comparer le temps compté. Ils
//! ne suffisent pas quand il y a mieux : un tic perdu (l'hôte qui arrête QEMU ;
//! le timer de l'APIC ne rattrape pas ceux qu'il a manqués) l'est pour de bon,
//! et sous une machine chargée le HPET a paru EN AVANCE de 32 % sur eux (mesuré
//! sous WSL) : de quoi cacher un tour de HPET manqué (39 % d'un démarrage de
//! 110 s), qui le met EN RETARD. Le témoin ne doit
//! aux tics que de ne pas manquer son propre tour (4,1 s sans tic) ; le HPET
//! et le PM timer de QEMU suivent la même horloge, celle de QEMU, et ceux
//! d'une carte mère battent en général du même quartz : ils s'accordent à un
//! millième près, dans les deux sens. Contre les tics, seul le RETARD est une
//! faute (un tic ne peut que manquer). Le témoin s'arrête après la
//! vérification : il ne sert qu'à elle.
//!
//! Pas de TSC-deadline, pas d'événements : ce module ne FAIT PAS tirer de
//! minuteur, il ne donne que l'heure (les minuteurs restent ceux du tic).

use crate::{horloge, tsc, vmalloc};
use core::arch::asm;
use core::sync::atomic::{compiler_fence, fence, AtomicI64, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};

/// Quel compteur sert (0 : aucun). Écrit en dernier à l'initialisation :
/// qui le voit non nul voit aussi `ADRESSE`, `MASQUE` et `MULT`.
static GENRE: AtomicU8 = AtomicU8::new(AUCUN);
const AUCUN: u8 = 0;
const HPET: u8 = 1;
const PM: u8 = 2;

/// Ce qui ne change plus après l'initialisation : l'adresse virtuelle des
/// registres du HPET, ou le port du PM timer ; les bits du compteur (24 ou
/// 32) en masque ; les nanosecondes d'un cycle, fois 2^32.
static ADRESSE: AtomicU64 = AtomicU64::new(0);
static MASQUE: AtomicU64 = AtomicU64::new(0);
static MULT: AtomicU64 = AtomicU64::new(0);

/// Ce que publie le seqlock : le total des cycles jusqu'au dernier tic, la
/// valeur du compteur à ce tic, et l'heure du cycle 0 (signée : elle peut
/// être avant 0, si le compteur compte plus de temps que l'horloge qu'il
/// remplace).
static SEQUENCE: AtomicU32 = AtomicU32::new(0);
static CYCLES: AtomicU64 = AtomicU64::new(0);
static DERNIER: AtomicU64 = AtomicU64::new(0);
static ORIGINE: AtomicI64 = AtomicI64::new(0);

/// Pour la vérification de la fin du démarrage (voir l'en-tête) : la valeur du
/// compteur matériel à l'initialisation ; la durée de son tour, en
/// nanosecondes (0 : pas de surveillance, faute de TSC, ou finie) ; l'heure du
/// TSC au dernier tic ; et les tours manqués. Un seul écrivain, le tic, une
/// fois l'initialisation passée.
static DEPART: AtomicU64 = AtomicU64::new(0);
static TOUR: AtomicU64 = AtomicU64::new(0);
static TSC_AU_TIC: AtomicU64 = AtomicU64::new(0);
static TOURS_MANQUES: AtomicU64 = AtomicU64::new(0);

/// Le témoin (voir l'en-tête) : le port du PM timer (0 : pas de témoin) ;
/// sous son propre seqlock (le même schéma que celui du compteur), les cycles
/// qu'il a comptés depuis l'initialisation et sa dernière valeur lue. Un seul
/// écrivain : le tic du processeur 0 (`tic`), tous les `TEMOIN_TICS`.
static TEMOIN: AtomicU16 = AtomicU16::new(0);
static TEMOIN_SEQUENCE: AtomicU32 = AtomicU32::new(0);
static TEMOIN_CYCLES: AtomicU64 = AtomicU64::new(0);
static TEMOIN_DERNIER: AtomicU64 = AtomicU64::new(0);
const TEMOIN_TICS: u64 = 500;

/// La fréquence du PM timer et ses 24 bits (tsc.rs s'en sert aussi, pour
/// affiner la fréquence du TSC), et les nanosecondes d'un de ses cycles,
/// fois 2^32.
pub const PM_HZ: u64 = 3_579_545;
pub const PM_MASQUE: u32 = 0xFF_FFFF;
pub const PM_MULT: u64 = ((1_000_000_000u128 << 32) / PM_HZ as u128) as u64;

/// Les registres du HPET (la spécification d'Intel, 1.0a, § 2.3) : le
/// registre d'identité (la moitié basse : sa révision, le nombre de comparateurs
/// moins un aux bits 8 à 12, COUNT_SIZE_CAP au bit 13 si le compteur a 64 bits ;
/// la moitié haute, à l'octet 4 : la période du compteur en femtosecondes), la
/// configuration (le bit 0 allume le compteur, le bit 1 remplace les IRQ 0 et 8
/// par les comparateurs 0 et 1 : LEG_RT_CNF), le compteur lui-même, et la
/// configuration de chaque comparateur (de 0x100, tous les 0x20 octets).
const HPET_IDENTITE: u64 = 0x00;
const HPET_PERIODE: u64 = 0x04;
const HPET_CONFIG: u64 = 0x10;
const HPET_COMPTEUR: u64 = 0xF0;
const HPET_COMPARATEUR: u64 = 0x100;
const HPET_ENABLE: u32 = 1;
const HPET_LEGACY: u32 = 2;
const HPET_COMPTEUR_64_BITS: u32 = 1 << 13;
/// Les bits de la configuration d'un comparateur que Linux (`hpet_enable`)
/// efface : Tn_INT_TYPE_CNF (niveau), Tn_INT_ENB_CNF (interruption), et
/// Tn_FSB_EN_CNF (livraison par message).
const HPET_COMPARATEUR_ARME: u32 = (1 << 1) | (1 << 2) | (1 << 14);
/// La plus longue période que permet la spécification : 100 ns (10 MHz).
/// Une période nulle, ou plus longue, n'est pas un HPET (un registre qui
/// répond tout à 1 : rien à cette adresse).
const HPET_PERIODE_MAX: u32 = 100_000_000;
/// Une fenêtre des registres : une page de 4 Kio, qui en couvre l'essentiel
/// (le HPET n'en a que 1 Kio).
const HPET_TAILLE: u64 = 4096;

/// Lit un registre de 32 bits du HPET, à l'adresse virtuelle `base`.
fn hpet_lire(base: u64, registre: u64) -> u32 {
    // SAFETY: `base` est la projection sans cache des registres du HPET
    // (`initialiser`), gardée pour toujours ; un accès de 32 bits aligné, ce
    // que permet toute version du HPET.
    unsafe { ((base + registre) as *const u32).read_volatile() }
}

fn hpet_ecrire(base: u64, registre: u64, valeur: u32) {
    // SAFETY: comme `hpet_lire`.
    unsafe { ((base + registre) as *mut u32).write_volatile(valeur) }
}

/// Lit le port 32 bits `port`, sans `nomem` : le compilateur ne peut pas
/// déplacer ce qui lit ou écrit la mémoire de part et d'autre (le seqlock,
/// plus haut ; `port::lire32`, lui, le permet).
fn lire_port32(port: u16) -> u32 {
    let valeur: u32;
    // SAFETY: lire un port du PM timer ne change rien (acpi.rs en donne le
    // numéro, et `initialiser` l'a vérifié en le mesurant).
    unsafe { asm!("in eax, dx", in("dx") port, out("eax") valeur, options(nostack, preserves_flags)) };
    valeur
}

/// Lit le PM timer comme `acpi_pm_read_verified` : trois lectures de suite,
/// recommencées tant que la deuxième n'est pas entre ses voisines (des
/// chipsets, ICH4 et PIIX4, ne figent pas le compteur pendant sa lecture,
/// et une lecture peut être fausse), et rend la deuxième.
pub fn lire_pm(port: u16) -> u32 {
    loop {
        let (a, b, c) = (lire_port32(port) & PM_MASQUE, lire_port32(port) & PM_MASQUE, lire_port32(port) & PM_MASQUE);
        if !((a > b && a < c) || (b > c && b < a) || (c > a && c < b)) {
            return b;
        }
    }
}

/// La valeur du compteur matériel `genre`, `adresse` désignant ses registres
/// ou son port.
fn lire_brut(genre: u8, adresse: u64) -> u64 {
    if genre == HPET {
        hpet_lire(adresse, HPET_COMPTEUR) as u64
    } else {
        lire_pm(adresse as u16) as u64
    }
}

/// De combien un compteur de masque `masque` a avancé de `dernier` à `lu`,
/// en cycles : modulo sa taille (il a pu faire le tour) ; mais un écart de
/// plus de 7/8 de tour est un recul, pas un long moment (un accroc de lecture,
/// ou un tic qui a manqué presque un tour : on ne saurait pas distinguer), et
/// compte pour zéro. C'est le `clocksource_delta` de Linux 6.18 avec son
/// `max_raw_delta` (`mask/2 + mask/4 + mask/8`, 0,875 du tour : « pour que
/// les sommeils trop longs, qui dépassent un peu mask/2, ne passent pas pour
/// un recul »). Écarté : le demi-tour (la règle de Linux jusqu'à 6.12) : sans
/// aucune marge sur le `max_idle_ns` que le tic doit tenir.
pub fn ecart(lu: u64, dernier: u64, masque: u64) -> u64 {
    let d = lu.wrapping_sub(dernier) & masque;
    if d > (masque >> 1) + (masque >> 2) + (masque >> 3) { 0 } else { d }
}

/// Des cycles en nanosecondes, par le facteur `mult` (voir l'en-tête).
pub fn en_nanosecondes(cycles: u64, mult: u64) -> u64 {
    ((cycles as u128 * mult as u128) >> 32) as u64
}

/// Publie de nouvelles valeurs (voir le seqlock, dans l'en-tête). Un seul
/// écrivain à la fois : le tic du processeur 0, ou `raccorder_a` (même
/// processeur, interruptions coupées), ou l'initialisation (avant les
/// interruptions).
fn publier(cycles: u64, dernier: u64, origine: i64) {
    let s = SEQUENCE.load(Ordering::Relaxed);
    SEQUENCE.store(s.wrapping_add(1), Ordering::Relaxed);
    // Une barrière complète de part et d'autre : voir tsc.rs, `publier`.
    fence(Ordering::SeqCst);
    CYCLES.store(cycles, Ordering::Relaxed);
    DERNIER.store(dernier, Ordering::Relaxed);
    ORIGINE.store(origine, Ordering::Relaxed);
    fence(Ordering::SeqCst);
    SEQUENCE.store(s.wrapping_add(2), Ordering::Release);
}

/// L'état lu d'un seul tenant : (cycles, dernier, origine, valeur du
/// compteur lue DANS la fenêtre du seqlock).
fn lire_etat(genre: u8) -> (u64, u64, i64, u64) {
    let adresse = ADRESSE.load(Ordering::Relaxed);
    loop {
        // Acquire : les lectures qui suivent viennent après celle du compteur.
        let s1 = SEQUENCE.load(Ordering::Acquire);
        if s1 & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let (cycles, dernier, origine) = (CYCLES.load(Ordering::Relaxed), DERNIER.load(Ordering::Relaxed), ORIGINE.load(Ordering::Relaxed));
        // Le compteur matériel se lit après les trois mots (sinon, une
        // lecture d'avant un tic irait avec des mots d'après : un recul d'un
        // tour), et avant la relecture du compteur du seqlock.
        fence(Ordering::Acquire);
        compiler_fence(Ordering::SeqCst);
        let lu = lire_brut(genre, adresse);
        fence(Ordering::Acquire);
        if SEQUENCE.load(Ordering::Relaxed) == s1 {
            return (cycles, dernier, origine, lu);
        }
    }
}

/// Ce que le compteur `genre` a compté depuis son initialisation, en
/// nanosecondes (sans son origine).
fn duree_comptee(genre: u8) -> u64 {
    let (cycles, dernier, _, lu) = lire_etat(genre);
    en_nanosecondes(cycles + ecart(lu, dernier, MASQUE.load(Ordering::Relaxed)), MULT.load(Ordering::Relaxed))
}

/// Publie l'état du témoin, comme `publier` celui du compteur.
fn publier_temoin(cycles: u64, dernier: u64) {
    let s = TEMOIN_SEQUENCE.load(Ordering::Relaxed);
    TEMOIN_SEQUENCE.store(s.wrapping_add(1), Ordering::Relaxed);
    fence(Ordering::SeqCst);
    TEMOIN_CYCLES.store(cycles, Ordering::Relaxed);
    TEMOIN_DERNIER.store(dernier, Ordering::Relaxed);
    fence(Ordering::SeqCst);
    TEMOIN_SEQUENCE.store(s.wrapping_add(2), Ordering::Release);
}

/// Ce que le témoin (le PM timer du port `port`) a compté depuis
/// l'initialisation, en nanosecondes : lu comme `lire_etat`, le compteur
/// matériel dans la fenêtre du seqlock.
fn duree_du_temoin(port: u16) -> u64 {
    loop {
        let s1 = TEMOIN_SEQUENCE.load(Ordering::Acquire);
        if s1 & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let (cycles, dernier) = (TEMOIN_CYCLES.load(Ordering::Relaxed), TEMOIN_DERNIER.load(Ordering::Relaxed));
        fence(Ordering::Acquire);
        compiler_fence(Ordering::SeqCst);
        let lu = lire_pm(port) as u64;
        fence(Ordering::Acquire);
        if TEMOIN_SEQUENCE.load(Ordering::Relaxed) == s1 {
            return en_nanosecondes(cycles + ecart(lu, dernier, PM_MASQUE as u64), PM_MULT);
        }
    }
}

/// L'heure du compteur, en nanosecondes depuis le démarrage ; rien s'il n'y
/// en a pas (aucun compteur ne sert : l'heure est celle du TSC ou du tic).
pub fn nanosecondes() -> Option<u64> {
    let genre = GENRE.load(Ordering::Acquire);
    if genre == AUCUN {
        return None;
    }
    let (cycles, dernier, origine, lu) = lire_etat(genre);
    let cycles = cycles + ecart(lu, dernier, MASQUE.load(Ordering::Relaxed));
    Some(origine.saturating_add_unsigned(en_nanosecondes(cycles, MULT.load(Ordering::Relaxed))).max(0) as u64)
}

/// Un compteur sert-il d'horloge ?
pub fn en_service() -> bool {
    GENRE.load(Ordering::Relaxed) != AUCUN
}

/// Le nom du compteur qui sert, pour l'afficher.
pub fn nom() -> Option<&'static str> {
    match GENRE.load(Ordering::Relaxed) {
        HPET => Some("HPET"),
        PM => Some("PM timer"),
        _ => None,
    }
}

/// Compte les tours que le compteur a faits entre deux tics sans qu'on les
/// voie : il a avancé de `avance` cycles depuis le tic d'avant, le TSC dit
/// combien de temps a passé. Un TSC qui ne sert plus ne surveille plus.
fn surveiller(avance: u64, tour: u64) {
    let Some(maintenant) = tsc::nanosecondes() else { return };
    let passe = maintenant.saturating_sub(TSC_AU_TIC.swap(maintenant, Ordering::Relaxed));
    let manques = tours_manques(passe, en_nanosecondes(avance, MULT.load(Ordering::Relaxed)), tour);
    if manques != 0 {
        TOURS_MANQUES.fetch_add(manques, Ordering::Relaxed);
    }
}

/// Les tours de `tour` nanosecondes qui manquent à un compteur qui en a
/// compté `compte` pendant que le TSC en comptait `passe` : leur écart,
/// arrondi au tour le plus proche. Juste tant que les deux horloges battent à
/// un quart près l'une de l'autre (sous WSL, l'hôte a fait varier leur rapport
/// de 18 % : le tic de son horloge, réglé de 9167 à 10833 µs). Sans tour
/// manqué, le tic a au plus 7/8 de tour de retard (`ecart`), et un quart de
/// cela fait moins d'un demi-tour ; un tour manqué laisse plus d'un demi-tour
/// d'écart, même si le TSC bat d'un quart trop lentement.
pub fn tours_manques(passe: u64, compte: u64, tour: u64) -> u64 {
    (passe.saturating_sub(compte) + tour / 2) / tour
}

/// Appelée à chaque tic du processeur 0, interruptions coupées (horloge.rs) :
/// ajoute au total ce dont le compteur a avancé depuis le tic d'avant ; et,
/// tous les `TEMOIN_TICS`, ce dont le témoin a avancé, s'il y en a un. Le TSC,
/// s'il sert, surveille chaque avance du compteur (`surveiller`).
pub fn tic() {
    let genre = GENRE.load(Ordering::Relaxed);
    if genre == AUCUN {
        return;
    }
    let lu = lire_brut(genre, ADRESSE.load(Ordering::Relaxed));
    let avance = ecart(lu, DERNIER.load(Ordering::Relaxed), MASQUE.load(Ordering::Relaxed));
    publier(CYCLES.load(Ordering::Relaxed) + avance, lu, ORIGINE.load(Ordering::Relaxed));
    let tour = TOUR.load(Ordering::Relaxed);
    if tour != 0 {
        surveiller(avance, tour);
    }
    let port = TEMOIN.load(Ordering::Relaxed);
    if port != 0 && horloge::tics() % TEMOIN_TICS == 0 {
        let lu = lire_pm(port) as u64;
        publier_temoin(TEMOIN_CYCLES.load(Ordering::Relaxed) + ecart(lu, TEMOIN_DERNIER.load(Ordering::Relaxed), PM_MASQUE as u64), lu);
    }
}

/// Replace l'origine pour que l'heure du compteur soit celle que rend `heure`
/// à cet instant : quand le TSC est déclassé (tsc.rs), le compteur reprend
/// son heure, sans saut. `heure` est toujours appelée, compteur ou non, et
/// rend l'heure à retenir ; le compteur est lu AVANT elle : si elle prend du
/// temps (la lecture du TSC, plus loin dans le code), l'heure du compteur
/// saute en avant de ce temps, jamais en arrière. Sur le processeur 0,
/// interruptions coupées (l'écrivain unique du seqlock).
pub fn raccorder_a(heure: impl FnOnce() -> u64) -> u64 {
    let genre = GENRE.load(Ordering::Relaxed);
    if genre == AUCUN {
        return heure();
    }
    let lu = lire_brut(genre, ADRESSE.load(Ordering::Relaxed));
    let ns = heure();
    let cycles = CYCLES.load(Ordering::Relaxed) + ecart(lu, DERNIER.load(Ordering::Relaxed), MASQUE.load(Ordering::Relaxed));
    let ecoule = en_nanosecondes(cycles, MULT.load(Ordering::Relaxed)) as i64;
    publier(cycles, lu, (ns as i64).saturating_sub(ecoule));
    ns
}

/// Ce que l'initialisation a trouvé, pour l'afficher.
pub enum Bilan {
    /// Le HPET : sa fréquence en kHz, la taille de son compteur en bits (que
    /// nous lisons toujours sur 32), et l'écart mesuré avec le PIT, en
    /// millionièmes.
    Hpet { khz: u64, bits: u32, ppm: i64 },
    /// Le PM timer, et l'écart mesuré avec le PIT.
    PmTimer { ppm: i64 },
    /// Aucun : pourquoi (pour chaque compteur que les tables annonçaient).
    Aucun { hpet: &'static str, pm: &'static str },
}

/// Mesure le compteur `genre` contre le canal 2 du PIT, sur 10 ms (voir
/// l'en-tête) : l'écart avec la durée du PIT, en millionièmes, s'il tient
/// dans 5 % ; il est mesuré cinq fois au plus, le premier essai dans la
/// fenêtre gagne. Une erreur dit pourquoi.
fn verifier(genre: u8, adresse: u64, masque: u64, mult: u64) -> Result<i64, &'static str> {
    const MS: u64 = 10;
    let attendu = (horloge::FREQUENCE_PIT as u64 * MS / 1000) * 1_000_000_000 / horloge::FREQUENCE_PIT as u64;
    let mut vu_le_pit = false;
    for _ in 0..5 {
        let debut = lire_brut(genre, adresse);
        let repond = tsc::attendre_canal2(MS);
        let fin = lire_brut(genre, adresse);
        if !repond {
            continue;
        }
        vu_le_pit = true;
        let mesure = en_nanosecondes(ecart(fin, debut, masque), mult);
        if mesure.abs_diff(attendu) * 20 <= attendu {
            return Ok((mesure as i64 - attendu as i64) * 1_000_000 / attendu as i64);
        }
    }
    Err(if vu_le_pit { "ne bat pas a sa frequence (a plus de 5 % du PIT)" } else { "le PIT ne repond pas, impossible de le verifier" })
}

/// Le HPET : projette ses registres, le vérifie, l'allume au besoin, et
/// rend (adresse virtuelle, masque, mult, kHz, bits, écart en ppm).
fn essayer_hpet() -> Result<(u64, u64, u64, u64, u32, i64), &'static str> {
    let physique = crate::acpi::adresse_du_hpet().ok_or("pas de table HPET")?;
    let projection = vmalloc::ioremap(physique, HPET_TAILLE).ok_or("registres non projetables")?;
    let base = projection.adresse();
    let periode = hpet_lire(base, HPET_PERIODE);
    if periode == 0 || periode > HPET_PERIODE_MAX {
        return Err("periode du compteur absurde (rien a cette adresse ?)");
    }
    // Comme `hpet_enable` de Linux : le compteur s'arrête, et ce que le
    // micrologiciel a pu laisser s'efface (le remplacement des IRQ 0 et 8, qui
    // ôterait le tic au PIT quand le compteur tourne ; les comparateurs armés,
    // dont les interruptions n'iraient nulle part), puis le compteur repart.
    // Nous ne nous servons que du compteur.
    let identite = hpet_lire(base, HPET_IDENTITE);
    let config = hpet_lire(base, HPET_CONFIG);
    hpet_ecrire(base, HPET_CONFIG, config & !(HPET_ENABLE | HPET_LEGACY));
    for n in 0..=((identite >> 8) & 0x1F) as u64 {
        let registre = HPET_COMPARATEUR + 0x20 * n;
        hpet_ecrire(base, registre, hpet_lire(base, registre) & !HPET_COMPARATEUR_ARME);
    }
    hpet_ecrire(base, HPET_CONFIG, (config & !HPET_LEGACY) | HPET_ENABLE);
    // Les nanosecondes d'un cycle : la période en femtosecondes / 10^6.
    let mult = (((periode as u128) << 32) / 1_000_000) as u64;
    let masque = u32::MAX as u64;
    let ppm = verifier(HPET, base, masque, mult)?;
    // Projeté pour toujours : l'heure se lit jusqu'à l'arrêt de la machine.
    core::mem::forget(projection);
    // La fréquence en kHz : 10^15 fs par seconde / la période, / 1000. Le
    // compteur a 32 ou 64 bits (celui de QEMU : 64) ; nous le lisons sur 32,
    // comme `read_hpet` de Linux (`HPET_MASK`), et l'étendons à chaque tic.
    let bits = if identite & HPET_COMPTEUR_64_BITS != 0 { 64 } else { 32 };
    Ok((base, masque, mult, 1_000_000_000_000 / periode as u64, bits, ppm))
}

/// Le PM timer : le vérifie, et rend (port, masque, mult, écart en ppm).
fn essayer_pm() -> Result<(u64, u64, u64, i64), &'static str> {
    let port = crate::acpi::port_du_timer_pm().ok_or("pas de port dans la FADT")?;
    let ppm = verifier(PM, port as u64, PM_MASQUE as u64, PM_MULT)?;
    Ok((port as u64, PM_MASQUE as u64, PM_MULT, ppm))
}

/// Choisit le compteur qui servira d'horloge : le HPET, sinon le PM timer, sinon
/// aucun. Une fois, au démarrage, après `acpi::initialiser` et
/// `tsc::etalonner` (l'origine est l'heure du moment : celle du TSC si elle
/// sert), avant que les interruptions ne soient actives.
pub fn initialiser() -> Bilan {
    let interruptions = crate::cpu::couper_interruptions();
    let bilan = initialiser_sans_interruptions();
    if interruptions {
        crate::cpu::activer_interruptions();
    }
    bilan
}

fn initialiser_sans_interruptions() -> Bilan {
    let hpet = essayer_hpet();
    let (genre, adresse, masque, mult, bilan) = match hpet {
        Ok((adresse, masque, mult, khz, bits, ppm)) => (HPET, adresse, masque, mult, Bilan::Hpet { khz, bits, ppm }),
        Err(raison_hpet) => match essayer_pm() {
            Ok((port, masque, mult, ppm)) => (PM, port, masque, mult, Bilan::PmTimer { ppm }),
            Err(raison_pm) => return Bilan::Aucun { hpet: raison_hpet, pm: raison_pm },
        },
    };
    // Le témoin de `verifier_en_fin` (voir l'en-tête) : le PM timer, quand le
    // HPET sert et que le PM timer passe sa propre mesure contre le PIT ;
    // mesuré avant, pour partir du même instant que le compteur.
    let temoin = if genre == HPET { essayer_pm().ok().map(|(port, ..)| port as u16) } else { None };
    ADRESSE.store(adresse, Ordering::Relaxed);
    MASQUE.store(masque, Ordering::Relaxed);
    MULT.store(mult, Ordering::Relaxed);
    // L'heure du moment : le compteur la reprend, sans saut.
    let depart = lire_brut(genre, adresse);
    publier(0, depart, crate::temps::ns_monotone() as i64);
    DEPART.store(depart, Ordering::Relaxed);
    if let Some(maintenant) = tsc::nanosecondes() {
        TSC_AU_TIC.store(maintenant, Ordering::Relaxed);
        TOUR.store(en_nanosecondes(masque + 1, mult), Ordering::Relaxed);
    }
    if let Some(port) = temoin {
        publier_temoin(0, lire_pm(port) as u64);
        TEMOIN.store(port, Ordering::Relaxed);
    }
    GENRE.store(genre, Ordering::Release);
    bilan
}

/// Vérifie, à la toute fin du démarrage (programmes.rs, avant les piles), que
/// le compteur a bien compté tout ce temps (voir LE TÉMOIN, dans l'en-tête).
/// Le PM timer fait le tour de ses 24 bits en 4,7 s et le
/// HPET de QEMU (100 MHz) de ses 32 en 43 s : un tour que le tic aurait
/// laissé passer sans le compter ferait manquer ces 4,7 ou 43 secondes à
/// l'heure (4 % d'un démarrage de 110 s pour le PM timer, 39 % pour le HPET),
/// et se verrait ici : aucun cycle perdu, aucun tour manqué quand le TSC les a
/// comptés ; et contre le témoin, ce qu'ils ont compté depuis
/// l'initialisation, à un millième près. Sans témoin, l'écart avec le TSC est
/// affiché, pas jugé : il ne dit que la vitesse des deux horloges. Sans TSC non
/// plus, le compteur n'est pas en retard de plus d'un septième (14 %) sur les
/// tics (de quoi voir un tour de HPET manquant, pas un de PM timer, que seuls
/// le TSC et le témoin mesurent). La surveillance et le témoin s'arrêtent ici.
pub fn verifier_en_fin() {
    let Some(nom) = nom() else { return };
    let genre = GENRE.load(Ordering::Relaxed);
    let surveille = TOUR.swap(0, Ordering::Relaxed) != 0;
    let temoin = TEMOIN.swap(0, Ordering::Relaxed);
    let (cycles, dernier, _, _) = lire_etat(genre);
    let complet = (cycles ^ dernier.wrapping_sub(DEPART.load(Ordering::Relaxed))) & MASQUE.load(Ordering::Relaxed) == 0;
    let manques = TOURS_MANQUES.load(Ordering::Relaxed);
    // Un TSC qui a cessé de servir a cessé de surveiller : il ne dit plus rien.
    let tsc = tsc::nanosecondes().filter(|_| surveille);
    let heure = nanosecondes().unwrap_or(0);
    let (c, reference, avec, accord) = if temoin != 0 {
        let (c, t) = (duree_comptee(genre), duree_du_temoin(temoin));
        (c, t, "PM timer", accord(c, t, 1000, false))
    } else if let Some(t) = tsc {
        (heure, t, "TSC", true)
    } else {
        let t = horloge::nanosecondes(horloge::tics());
        (heure, t, "tics", accord(heure, t, 7, true))
    };
    let compte = if !complet {
        ", des cycles perdus"
    } else if manques != 0 {
        ", des tours manques"
    } else if tsc.is_some() {
        ", aucun tour manque"
    } else {
        ""
    };
    afficherln!("[noyau] Compteur d'horloge : {} et {}, {} s apres le demarrage, different de {} ppm{} : {}.",
                nom, avec, heure / 1_000_000_000, (c as i64 - reference as i64) * 1_000_000 / reference.max(1) as i64, compte,
                if accord && complet && manques == 0 { "ok" } else { "ECHEC" });
}

/// Le jugement de `verifier_en_fin` : le compteur a compté `c` nanosecondes
/// quand la référence en a compté `r` ; faux s'il s'en écarte de plus de
/// 1/`tolerance` de `r`, ou, avec `retard_seulement` (contre les tics, qui ne
/// peuvent que manquer), s'il est en retard d'autant.
pub fn accord(c: u64, r: u64, tolerance: u64, retard_seulement: bool) -> bool {
    (retard_seulement && c >= r) || c.abs_diff(r) * tolerance <= r
}
