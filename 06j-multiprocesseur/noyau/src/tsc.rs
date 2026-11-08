//! Le TSC (Time Stamp Counter) : le compteur de cycles du processeur,
//! l'horloge fine du noyau.
//!
//! RDTSC rend en une instruction un compteur de 64 bits qui avance depuis
//! la mise sous tension. Sur les processeurs récents, il avance à une
//! fréquence CONSTANTE, quelle que soit la vitesse du cœur (les économies
//! d'énergie la changent sans cesse) : c'est alors la meilleure horloge du
//! PC, à la nanoseconde près, et c'est celle de Linux. Il faut deux
//! choses avant de s'en servir :
//!   - savoir s'il est constant. Le processeur le dit (CPUID 0x80000007,
//!     bit 8 d'EDX, « invariant TSC ») ; certains processeurs Intel l'ont
//!     constant sans le dire, et Linux les reconnaît à leur modèle
//!     (cpu/intel.c, 6.18) : le Core de Yonah à Ivy Bridge (famille 6,
//!     modèles 0x0E à 0x3A, Nehalem compris) et le Pentium 4 de Prescott à
//!     Cedar Mill (famille 15, modèles 3 à 6). Chez AMD, le bit seul.
//!     Sinon, l'heure vient d'un compteur de la carte mère (HPET, PM timer :
//!     compteur.rs), ou à défaut du tic, comme aux étapes 3 à 6d.
//!     (Sous QEMU sans KVM, aucun processeur n'a le bit : Nehalem passe
//!     par son modèle, qemu64 et max, des AMD, n'ont pas de TSC fiable :
//!     les deux chemins sont donc vérifiés.)
//!   - connaître sa fréquence : on la MESURE contre le canal 2 du PIT, dont
//!     le quartz est connu (1 193 182 Hz), comme `pit_calibrate_tsc` de
//!     Linux : on arme le canal pour 10 ms, on lit le TSC au départ et
//!     quand le canal a fini. Une série de cinq essais. Un essai est rejeté
//!     si le PIT a été lu moins de 1000 fois pendant ces 10 ms (un PIT qui
//!     ne répond pas, ou une machine trop lente pour la mesure). On prend la
//!     MÉDIANE de la série, et il en faut au moins trois à 0,5 % d'elle : un
//!     vol de temps (une interruption de gestion du système, l'hôte qui fait
//!     tourner QEMU) au bord d'un essai le fausse, et l'écarte. Sinon la
//!     série est refaite, trois fois au plus, avant que le TSC ne soit pas
//!     utilisé, comme Linux refait sa mesure trois fois
//!     (`pit_hpet_ptimer_calibrate_cpu`). Mesuré sous QEMU sans KVM, sous
//!     WSL, sur 80 séries par démarrage : au calme ou pendant une
//!     compilation, aucune série ratée ; les douze cœurs de l'hôte occupés,
//!     une sur neuf, et deux ratées de suite pas plus souvent que le hasard
//!     ne le veut : trois séries ratent alors une fois sur mille environ.
//!     Écarté : renoncer dès la première série ratée (une fois sur neuf sous
//!     une machine très chargée, un démarrage sans TSC : l'heure et les
//!     vérifications du démarrage ne seraient plus les mêmes) ; plus
//!     d'essais par série (sept, dont quatre d'accord), qui allongeraient
//!     chaque démarrage pour un cas rare.
//!     Deux écarts avec Linux, mesurés sous QEMU sans KVM : Linux rejette
//!     aussi un essai dont un tour de boucle a duré plus de 10 fois le plus
//!     court ; sous QEMU, c'est le cas de TOUS les essais (le plus long
//!     tour dure de 200 à 6000 fois le plus court : l'émulateur s'arrête à
//!     chaque accès au port, et l'hôte l'interrompt), qui s'accordent
//!     pourtant à 0,3 % près. Et Linux garde le plus petit essai ; mais un
//!     retard au bord d'un essai (juste après l'armement du canal, ou juste
//!     avant de voir sa fin) le raccourcit : le plus petit serait celui-là.
//! Puis, comme Linux, la fréquence est AFFINÉE sur une seconde au moins
//! (`tsc_refine_calibration_work`), sans retarder le démarrage : un
//! échantillon dès que le TSC est étalonné, un second avant le premier
//! programme (`commencer_affinage`, `finir_affinage`) ; sauf si plus de
//! quatre secondes les séparent (le PM timer de 24 bits fait le tour en
//! 4,7 s) : la seconde de mesure est alors reprise, et le démarrage attend
//! une seconde de plus (Linux, lui, mesure dans un travail différé, à une
//! seconde) : nos dix millisecondes, sur un PIT lu à la microseconde, la
//! donnent à un dix-millième près (jusqu'à 9 secondes par jour) ; une
//! seconde du PM timer de l'ACPI (3,58 MHz, son port dans la FADT), à
//! quelques millionièmes. Linux prend le HPET quand il a son pilote, le PM
//! timer sinon ; nous gardons le second pour cette mesure (le HPET, que lit
//! compteur.rs, ne la rendrait pas plus juste : une seconde de l'un ou de
//! l'autre donne quelques millionièmes).
//! Une fréquence affinée à plus de 1 % de la première est rejetée (une
//! mesure dérangée), comme chez Linux. Sous QEMU sans KVM, cela arrive sans
//! dérangement : le TSC y est celui de l'hôte, et le PM timer comme le PIT
//! suivent son horloge monotone, dont l'hôte règle la vitesse (sous WSL, la
//! longueur du tic, par adjtimex : leur rapport y va de 3690 à 3931 MHz
//! d'un démarrage à l'autre) ; s'il la change entre la première mesure et
//! l'affinage, garder la première est la bonne issue. Le temps ne saute
//! pas : la nouvelle fréquence part de l'heure de l'ancienne à l'instant
//! du changement (le DÉCALAGE).
//!
//! La conversion en nanosecondes ne fait pas de division à chaque lecture :
//! ns = (cycles × mult) >> 32, avec mult = 10^6 × 2^32 / fréquence en kHz
//! (le `mult` et le `shift` des clocksources de Linux) ; le produit est
//! calculé sur 128 bits, il ne déborde jamais.

use crate::port;
use core::arch::asm;
use crate::verrou::Verrou;
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// La fréquence mesurée, en kHz ; 0 : pas de TSC fiable. Écrite en
/// dernier par l'étalonnage, après MULT et ORIGINE, puis une fois par
/// l'affinage (voir ORIGINE) : des paramètres du démarrage, que tous les
/// processeurs lisent (Relaxed ; les secondaires les reçoivent par la
/// poignée de main de leur départ, 6j). S'ils devaient changer pendant que
/// d'autres processeurs lisent l'heure (l'affinage après le départ des
/// secondaires, un TSC déclassé en marche parce qu'un secondaire n'a pas
/// le même), il faudrait un « seqlock » (le `tk_core.seq` de Linux), ou un
/// seul mot publié qui désigne une structure immuable.
static KHZ: AtomicU64 = AtomicU64::new(0);
/// Le facteur de conversion en nanosecondes (voir l'en-tête).
static MULT: AtomicU64 = AtomicU64::new(0);
/// Le TSC à l'instant pris pour origine, et l'heure du noyau à cette
/// origine : le DÉCALAGE, 0 à l'étalonnage, l'heure de l'instant où la
/// fréquence a été affinée ensuite. Publiés ensemble par l'affinage, une
/// seule fois, interruptions coupées.
/// UNIPROCESSEUR : personne d'autre ne lit l'heure à ce moment du
/// démarrage (avant le premier programme) ; avec plusieurs processeurs,
/// les publier sous un seqlock (le `tk_core.seq` de Linux).
static ORIGINE: AtomicU64 = AtomicU64::new(0);
static DECALAGE: AtomicI64 = AtomicI64::new(0);

/// Lit le TSC. LFENCE avant RDTSC : sinon le processeur peut exécuter la
/// lecture en avance, avant les instructions qui la précèdent, et deux
/// lectures de suite pourraient sembler reculer (le `rdtsc_ordered` de
/// Linux, qui choisit LFENCE sur Intel comme sur AMD).
pub fn lire() -> u64 {
    let (bas, haut): (u32, u32);
    // SAFETY: LFENCE et RDTSC ne font que lire ; RDTSC est permis en
    // anneau 0 quel que soit CR4.TSD.
    unsafe { asm!("lfence", "rdtsc", out("eax") bas, out("edx") haut, options(nomem, nostack, preserves_flags)) };
    (haut as u64) << 32 | bas as u64
}

/// Le TSC est-il constant, d'après le processeur (voir l'en-tête) ?
fn constant() -> bool {
    use core::arch::x86_64::__cpuid;
    if __cpuid(0x8000_0000).eax >= 0x8000_0007 && __cpuid(0x8000_0007).edx & 1 << 8 != 0 {
        return true;
    }
    let f = __cpuid(0);
    if (f.ebx, f.edx, f.ecx) != (0x756e_6547, 0x4965_6e69, 0x6c65_746e) {
        return false; // pas « GenuineIntel »
    }
    let s = __cpuid(1).eax;
    let famille = (s >> 8 & 0xF) + if s >> 8 & 0xF == 0xF { s >> 20 & 0xFF } else { 0 };
    let modele = (s >> 4 & 0xF) | if matches!(s >> 8 & 0xF, 6 | 0xF) { (s >> 16 & 0xF) << 4 } else { 0 };
    (famille == 6 && (0x0E..=0x3A).contains(&modele)) || (famille == 15 && (3..=6).contains(&modele))
}

/// Les ports du PIT et de sa porte (le port 0x61 du PC/AT : bit 0, la
/// porte du canal 2 ; bit 1, le haut-parleur ; bit 5, la sortie du canal 2).
const PIT_CANAL2: u16 = 0x42;
const PIT_COMMANDE: u16 = 0x43;
const PORTE: u16 = 0x61;

/// Prépare le canal 2 du PIT pour compter `ms` millisecondes (54 au plus :
/// un décompte de 16 bits à 1,19 MHz) : la porte ouverte sans le
/// haut-parleur, le mode 0 (« compte à rebours, puis la sortie monte »),
/// comptage binaire, décompte en deux octets, dont le premier est écrit ;
/// le canal compte dès l'écriture du second (`lancer_canal2`), rendu ici.
/// Le canal 2 ne sert qu'aux mesures : celle du TSC, et celle des
/// compteurs de la carte mère (compteur.rs).
fn preparer_canal2(ms: u64) -> u8 {
    let decompte = (crate::horloge::FREQUENCE_PIT as u64 * ms / 1000) as u16;
    // SAFETY: registres documentés du PIT et de sa porte.
    unsafe {
        port::ecrire(PORTE, (port::lire(PORTE) & !0x02) | 0x01);
        port::ecrire(PIT_COMMANDE, 0xB0);
        port::ecrire(PIT_CANAL2, decompte as u8);
    }
    (decompte >> 8) as u8
}

/// Écrit le second octet du décompte : le canal 2 compte.
fn lancer_canal2(haut: u8) {
    // SAFETY: le canal 2, préparé par `preparer_canal2`.
    unsafe { port::ecrire(PIT_CANAL2, haut) };
}

/// La sortie du canal 2 est-elle montée (le compte est fini) ?
fn canal2_fini() -> bool {
    // SAFETY: lire la porte ne change rien.
    let porte = unsafe { port::lire(PORTE) };
    porte & 0x20 != 0
}

/// Fait compter le canal 2 du PIT pendant `ms` millisecondes et attend sa
/// fin ; faux si sa porte a été lue moins de 1000 fois pendant ce temps
/// (un PIT qui ne répond pas, ou une machine trop lente pour la mesure).
/// Pour vérifier un compteur de la carte mère contre le PIT (compteur.rs).
pub fn attendre_canal2(ms: u64) -> bool {
    let haut = preparer_canal2(ms);
    lancer_canal2(haut);
    let mut lectures = 0u32;
    while !canal2_fini() {
        lectures += 1;
    }
    lectures >= 1000
}

/// Un essai de mesure : le nombre de cycles du TSC pendant `ms`
/// millisecondes du canal 2 du PIT, ou None si l'essai est rejeté.
fn essai(ms: u64) -> Option<u64> {
    let haut = preparer_canal2(ms);
    // Le canal compte dès que le second octet du décompte est écrit :
    // l'instant du départ est pris au milieu de deux lectures du TSC qui
    // encadrent cette écriture, et celui de la fin, entre la dernière
    // lecture qui précède la sortie montée et celle qui la suit.
    let avant = lire();
    lancer_canal2(haut);
    let apres = lire();
    let mut fin = apres;
    let mut lectures = 0u32;
    while !canal2_fini() {
        fin = lire();
        lectures += 1;
    }
    let vue = lire();
    if lectures < 1000 {
        return None;
    }
    Some((fin / 2 + vue / 2) - (avant / 2 + apres / 2))
}

/// Ce que l'étalonnage a donné, pour l'afficher.
pub enum Bilan {
    /// La fréquence, en kHz ; le nombre d'essais à 0,5 % de la médiane, dans
    /// la série retenue, et celui des essais faits (cinq par série : 5, 10
    /// ou 15).
    Fiable { khz: u64, essais: u32, faits: u32 },
    /// Le processeur ne dit pas son TSC constant.
    NonConstant,
    /// Les essais de chaque série ont été rejetés, ou ne s'accordent pas.
    Mesure,
}

/// Les séries de cinq essais faites au plus (voir l'en-tête).
const SERIES: u32 = 3;

/// La fréquence du processeur mesurée au démarrage, en kHz : le `cpu_khz`
/// de Linux, que montre /proc/cpuinfo (« cpu MHz », « bogomips »,
/// identification.rs), mesuré même quand le TSC ne sert pas d'horloge (un
/// TSC que le processeur ne dit pas constant bat à la fréquence du moment,
/// celle du démarrage ; Linux l'étalonne de même). La médiane de la
/// dernière série, même si ses essais ne s'accordent pas assez pour
/// l'horloge ; 0 si tous ont été rejetés. L'affinage ne la change pas (Linux ne refait que `tsc_khz`).
static KHZ_DU_PROCESSEUR: AtomicU64 = AtomicU64::new(0);

/// Cette fréquence (0 si inconnue).
pub fn khz_du_processeur() -> u64 {
    KHZ_DU_PROCESSEUR.load(Ordering::Relaxed)
}

/// Mesure la fréquence du TSC contre le canal 2 du PIT, interruptions
/// coupées (les essais ne doivent pas être interrompus) : la fréquence en kHz,
/// le nombre d'essais qui s'accordent avec elle, et celui des séries faites.
fn mesurer() -> (u64, usize, u32) {
    let interruptions = crate::cpu::couper_interruptions();
    // Un premier essai pour rien : le premier passage dans ce code est
    // plus lent (sous QEMU, l'émulateur le traduit alors), et fausserait
    // son départ (mesuré : un essai sur deux trop court de 0,5 %).
    let _ = essai(1);
    // Une série, refaite tant que moins de trois de ses essais s'accordent
    // avec sa médiane, SERIES fois au plus (voir l'en-tête).
    let mut faites = 0;
    let (khz, proches) = loop {
        let (khz, proches) = serie();
        faites += 1;
        if (khz != 0 && proches >= 3) || faites == SERIES {
            break (khz, proches);
        }
    };
    if interruptions {
        crate::cpu::activer_interruptions();
    }
    (khz, proches, faites)
}

/// La fréquence du TSC, mesurée de nouveau, en kHz ; rien si ses essais ne
/// s'accordent pas. Elle ne change pas l'horloge : pour qui la vérifie
/// (`tester_compteur`). 50 ms, interruptions coupées.
pub fn remesurer() -> Option<u64> {
    let (khz, proches, _) = mesurer();
    (khz != 0 && proches >= 3).then_some(khz)
}

/// Mesure la fréquence du TSC, et le prend pour horloge s'il est constant.
/// Avant que le PIT serve d'horloge.
pub fn etalonner() -> Bilan {
    let (khz, proches, faites) = mesurer();
    KHZ_DU_PROCESSEUR.store(khz, Ordering::Relaxed);
    if !constant() {
        return Bilan::NonConstant;
    }
    if khz == 0 || proches < 3 {
        return Bilan::Mesure;
    }
    MULT.store(((1_000_000u128 << 32) / khz as u128) as u64, Ordering::Relaxed);
    ORIGINE.store(lire(), Ordering::Relaxed);
    KHZ.store(khz, Ordering::Relaxed);
    Bilan::Fiable { khz, essais: proches as u32, faits: 5 * faites }
}

/// Une série de cinq essais de 10 ms : la médiane des essais retenus, en
/// kHz (0 si tous ont été rejetés), et le nombre de ceux qui sont à 0,5 %
/// d'elle.
fn serie() -> (u64, usize) {
    let (mut retenus, mut n) = ([0u64; 5], 0);
    for _ in 0..5 {
        if let Some(cycles) = essai(10) {
            // Des cycles en 10 ms aux kHz : / 10.
            retenus[n] = cycles / 10;
            n += 1;
        }
    }
    let retenus = &mut retenus[..n];
    retenus.sort_unstable();
    let khz = retenus.get(n / 2).copied().unwrap_or(0);
    (khz, retenus.iter().filter(|&&k| k.abs_diff(khz) * 200 <= khz).count())
}

/// La fréquence du TSC en kHz, s'il sert d'horloge.
pub fn khz() -> Option<u64> {
    Some(KHZ.load(Ordering::Relaxed)).filter(|&k| k != 0)
}

/// Des cycles du TSC en nanosecondes. Le facteur ne change qu'une fois
/// après l'étalonnage, de moins de 1 % (l'affinage).
pub fn en_nanosecondes(cycles: u64) -> u64 {
    ((cycles as u128 * MULT.load(Ordering::Relaxed) as u128) >> 32) as u64
}

/// Les nanosecondes depuis l'étalonnage, si le TSC sert d'horloge :
/// l'heure à l'origine (le décalage), plus le temps depuis.
pub fn nanosecondes() -> Option<u64> {
    khz()?;
    Some(heure(MULT.load(Ordering::Relaxed), ORIGINE.load(Ordering::Relaxed), DECALAGE.load(Ordering::Relaxed), lire()))
}

/// L'heure du TSC `tsc` selon les paramètres donnés (voir `nanosecondes`).
fn heure(mult: u64, origine: u64, decalage: i64, tsc: u64) -> u64 {
    (decalage as u64).wrapping_add(((tsc.wrapping_sub(origine) as u128 * mult as u128) >> 32) as u64)
}

/// Le TSC et le PM timer lus au même instant (`tsc_read_refs`) : le PM timer
/// entre deux lectures du TSC distantes de moins de 1/32 de milliseconde
/// (`tsc_khz >> 5` cycles) ; plus, une interruption les a séparées, et
/// l'échantillon est refait, cinq fois au plus.
fn references(port: u16, khz: u64) -> Option<(u64, u32)> {
    for _ in 0..5 {
        let t1 = lire();
        let pm = crate::compteur::lire_pm(port);
        let t2 = lire();
        if t2.wrapping_sub(t1) < khz >> 5 {
            return Some((t2, pm));
        }
    }
    None
}

/// Le premier échantillon de l'affinage : le port du PM timer, le TSC et le
/// PM timer lus ensemble (`commencer_affinage`).
static DEPART: Verrou<Option<(u16, u64, u32)>> = Verrou::new(None);

/// La seconde que dure au moins l'affinage (le HZ de Linux), et la plus
/// longue fenêtre permise : le PM timer fait le tour de ses 24 bits en 4,7 s,
/// au-delà le compte serait ambigu.
const AFFINAGE_MIN_MS: u64 = 1000;
const AFFINAGE_MAX_MS: u64 = 4000;

/// Ce que l'affinage a donné, pour l'afficher.
pub enum Affinage {
    /// La nouvelle fréquence, en kHz, et l'ancienne.
    Fait { khz: u64, avant: u64 },
    /// À plus de 1 % de la première : gardée la première.
    Rejete { khz: u64, avant: u64 },
    /// Le PM timer ne bouge pas, ou ses échantillons sont toujours
    /// dérangés : rien.
    Abandonne,
}

/// Le premier échantillon de l'affinage, contre le PM timer du port
/// `port`, si le TSC sert (le premier passage de `tsc_refine_calibration_work`
/// de Linux) ; un échantillon dérangé (`references`) : aucun, et
/// `finir_affinage` en reprendra un.
pub fn commencer_affinage(port: u16) {
    if let Some(khz) = khz() {
        let (tsc, pm) = references(port, khz).unwrap_or((0, 0));
        *DEPART.verrouiller() = Some((port, tsc, pm));
    }
}

/// Un sommeil de `ns` nanosecondes, sans file : la tâche dort jusqu'à
/// l'échéance (`attente::dormir`), au lieu de s'arrêter (hlt) entre deux
/// tics sans que personne d'autre ne puisse prendre le processeur. Dans une
/// tâche qui peut dormir (init), jamais la tâche inactive.
fn dormir(ns: u64) {
    use crate::attente::{self, Sommeil};
    let interruptions = crate::cpu::couper_interruptions();
    crate::tache::courante().preparer_sommeil(Sommeil::Ininterruptible);
    attente::dormir(Some(crate::temps::ns_monotone() + ns), Sommeil::Ininterruptible);
    crate::tache::courante().reveille();
    if interruptions {
        crate::cpu::activer_interruptions();
    }
}

/// Le second échantillon, au moins une seconde après le premier (le sommeil
/// qui manque, s'il en manque ; interruptions actives), et la fréquence
/// qu'ils donnent : les cycles du TSC sur les nanosecondes du PM timer
/// (`calc_pmtimer_ref`, le PM timer pouvant avoir fait un tour de ses 24
/// bits) ; publiée si elle est à 1 % de la première, avec pour origine
/// l'instant du changement et pour décalage l'heure qu'y donnait l'ancienne :
/// le temps continue sans sauter. Un échantillon dérangé, ou une fenêtre
/// trop longue pour le PM timer, fait recommencer la seconde (le `goto
/// restart` de Linux). None : pas d'affinage commencé (pas de TSC, ou pas
/// de PM timer).
pub fn finir_affinage() -> Option<Affinage> {
    let (port, mut tsc1, mut pm1) = DEPART.verrouiller().take()?;
    // Un échantillon dérangé se reprend, trois fois au plus, 10 ms plus
    // tard : sur une machine où chaque lecture du port sort vers
    // l'hyperviseur (KVM imbriqué), il pourrait l'être toujours, et le
    // démarrage ne doit jamais attendre l'affinage pour toujours (Linux le
    // reprend dans un travail différé, qui ne bloque rien).
    let mut essais = 0;
    let mut encore = || {
        essais += 1;
        dormir(10_000_000);
        essais <= 3
    };
    loop {
        let avant = khz()?;
        let ecoule = lire().wrapping_sub(tsc1) / avant;
        if tsc1 == 0 || ecoule > AFFINAGE_MAX_MS {
            let Some(r) = references(port, avant) else {
                if encore() {
                    continue;
                }
                return Some(Affinage::Abandonne);
            };
            (tsc1, pm1) = r;
            dormir(AFFINAGE_MIN_MS * 1_000_000);
        } else if ecoule < AFFINAGE_MIN_MS {
            dormir((AFFINAGE_MIN_MS - ecoule) * 1_000_000);
        }
        let Some((tsc2, pm2)) = references(port, avant) else {
            if !encore() {
                return Some(Affinage::Abandonne);
            }
            tsc1 = 0;
            continue;
        };
        if pm1 == pm2 {
            return Some(Affinage::Abandonne);
        }
        let ticks = (pm2.wrapping_sub(pm1) & crate::compteur::PM_MASQUE) as u64;
        let ns = ticks * 1_000_000_000 / crate::compteur::PM_HZ;
        let khz = (tsc2.wrapping_sub(tsc1) as u128 * 1_000_000 / ns as u128) as u64;
        if khz.abs_diff(avant) > avant / 100 {
            return Some(Affinage::Rejete { khz, avant });
        }
        // Les quatre mots d'un coup, interruptions coupées (voir ORIGINE).
        let interruptions = crate::cpu::couper_interruptions();
        let maintenant = lire();
        let base = heure(MULT.load(Ordering::Relaxed), ORIGINE.load(Ordering::Relaxed), DECALAGE.load(Ordering::Relaxed), maintenant);
        DECALAGE.store(base as i64, Ordering::Relaxed);
        ORIGINE.store(maintenant, Ordering::Relaxed);
        MULT.store(((1_000_000u128 << 32) / khz as u128) as u64, Ordering::Relaxed);
        KHZ.store(khz, Ordering::Relaxed);
        if interruptions {
            crate::cpu::activer_interruptions();
        }
        return Some(Affinage::Fait { khz, avant });
    }
}
