//! L'heure : la date et l'heure du jour (pour les horodatages des
//! fichiers, et l'horloge CLOCK_REALTIME des programmes), et les horloges
//! de Linux (clock_gettime).
//!
//! La date vient de l'horloge CMOS, le MC146818 du PC d'IBM (1984) : une
//! petite horloge à pile, qui compte même machine éteinte, derrière les
//! ports 0x70 (le numéro du registre) et 0x71 (sa valeur). On la lit une
//! seule fois, au démarrage, comme Linux (`read_persistent_clock64`, puis
//! `mc146818_get_time`) ; ensuite, l'heure avance avec les tics de
//! l'horloge du noyau (horloge.rs). L'horloge CMOS ne donne que des
//! secondes, et sa lecture est lente (plusieurs microsecondes par
//! registre) : on ne la relit pas.
//!
//! Les pièges de sa lecture, que Linux connaît tous :
//!   - pendant qu'elle avance d'une seconde (environ 2 ms par seconde, le
//!     bit UIP du registre A le dit), ses registres sont incohérents : on
//!     lit quand UIP est à 0, et on le relit après (voir `lire_date`) ;
//!   - elle peut manquer (une machine sans horloge compatible, un port qui
//!     ne répond rien : UIP paraît toujours levé), ou dire n'importe quoi
//!     (une pile vide) : on attend au plus 10 ms, on vérifie la date lue,
//!     et sinon on démarre au 1er janvier 1970, comme Linux quand il n'a
//!     pas d'horloge ;
//!   - les valeurs sont en décimal codé binaire (0x59 pour 59) ou en
//!     binaire, et l'heure sur 12 heures (bit 7 : l'après-midi) ou 24,
//!     selon le registre B ;
//!   - l'année n'a que deux chiffres. Le siècle est dans un registre que
//!     désigne la table ACPI FADT (acpi.rs), quand elle est de révision 3
//!     au moins : on le lit avec le reste, et l'année est celle de Linux
//!     (`mc146818_get_time`) : les deux chiffres, plus (siècle - 19) × 100
//!     si le siècle dépasse 19, puis, si l'on n'arrive qu'à 69 ou moins
//!     après 1900, cent ans de plus (une année avant 70 est dans les
//!     années 2000). La machine `pc` de QEMU n'a qu'une FADT de révision
//!     1 : la règle seule ;
//!   - le bit 7 du port 0x70 coupe les interruptions non masquables (NMI)
//!     : on le laisse à 0 ;
//!   - le choix d'un registre puis sa lecture forment une paire qu'il ne
//!     faut pas couper : sous un verrou (le `rtc_lock` de Linux).
//! L'horloge CMOS donne l'heure UTC, comme le veut Linux (QEMU fait de
//! même par défaut) ; le fuseau horaire est l'affaire des programmes
//! (/etc/localtime).
//!
//! Les horloges des programmes, comptées depuis le démarrage, à la
//! nanoseconde (le TSC) ou au tic (voir plus bas) :
//!   - CLOCK_REALTIME : la date, celle de l'horloge CMOS plus le temps
//!     écoulé depuis ;
//!   - CLOCK_MONOTONIC et CLOCK_BOOTTIME : le temps depuis le démarrage (pas
//!     de mise en veille, elles sont donc égales) ; MONOTONIC_RAW aussi ;
//!   - CLOCK_TAI : le temps atomique, égal à REALTIME tant que personne ne
//!     règle l'écart (comme Linux, où il vaut 0 au démarrage) ;
//!   - leurs versions _COARSE, « grossières » mais plus rapides sous Linux :
//!     l'heure du dernier tic (ici, la fine arrondie au tic : jamais en
//!     avance sur elle), de la finesse d'un tic ;
//!   - CLOCK_PROCESS_CPUTIME_ID et CLOCK_THREAD_CPUTIME_ID : le temps de
//!     calcul du processus (tous ses fils : celui de sa limite RLIMIT_CPU,
//!     tache.rs) et celui du fil, comptés quand il s'exécute (en anneau 3
//!     ou dans le noyau pour lui : utime + stime, comme Linux). Pour un
//!     programme d'un seul fil, les deux sont égaux.
//! Le temps vient du TSC, étalonné (tsc.rs), à la nanoseconde, quand il
//! est fiable : clock_getres rend alors 1 ns pour les horloges fines,
//! comme Linux. Sinon, d'un compteur de la carte mère (HPET, puis PM timer :
//! compteur.rs), aussi à la nanoseconde ; sinon, il est compté en tics, avec
//! la durée exacte d'un tic (horloge.rs, le `tick_nsec` de Linux) : un tic du
//! PIT ne dure pas exactement une milliseconde (1 193 182 Hz divisés par
//! 1193, soit 999 847,6 ns), et le compter pour une milliseconde ferait
//! dériver l'heure de 13 secondes par jour. Le temps de calcul des tâches
//! n'utilise pas le compteur de la carte mère (`ns_de_calcul`).

use crate::copie_utilisateur::copier_vers_utilisateur;
use crate::verrou::Verrou;
use crate::{horloge, port, tache};
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use fichiers::Temps;

const CMOS_INDEX: u16 = 0x70;
const CMOS_DONNEE: u16 = 0x71;

// Les registres de l'horloge CMOS.
const SECONDES: u8 = 0x00;
const MINUTES: u8 = 0x02;
const HEURES: u8 = 0x04;
const JOUR: u8 = 0x07;
const MOIS: u8 = 0x08;
const ANNEE: u8 = 0x09;
const ETAT_A: u8 = 0x0a;
const ETAT_B: u8 = 0x0b;
/// Registre A : une mise à jour est en cours.
const UIP: u8 = 0x80;
/// Registre B : les valeurs sont en binaire (sinon en BCD).
const BINAIRE: u8 = 0x04;
/// Registre B : l'heure est sur 24 heures (sinon 12, et le bit 7 dit PM).
const H24: u8 = 0x02;

/// Le couple index et donnée ne se coupe pas.
static CMOS: Verrou<()> = Verrou::new(());

/// La date au démarrage (secondes depuis 1970, UTC), et l'instant où on
/// l'a lue (en nanosecondes du temps monotone).
static DATE_LUE: AtomicI64 = AtomicI64::new(0);
static INSTANT_DE_LECTURE: AtomicU64 = AtomicU64::new(0);

/// Le temps depuis le démarrage, en nanosecondes : le TSC s'il est fiable,
/// sinon un compteur de la carte mère (HPET, ou PM timer : compteur.rs),
/// sinon les tics. L'ordre de préférence de Linux (cote de ses `clocksource`
/// : TSC 300, HPET 250, PM timer 200, `jiffies` 1). Pour toute heure qui se
/// compare à une autre date (les échéances, le temps d'un aller-retour, les
/// horodatages) : le temps de CALCUL de l'ordonnanceur a le sien, voir
/// `ns_de_calcul`.
pub fn ns_monotone() -> u64 {
    crate::tsc::nanosecondes().or_else(crate::compteur::nanosecondes).unwrap_or_else(ns_au_tic)
}

/// Le temps des tics, plus, si le TSC a été déclassé en marche (tsc.rs, un
/// secondaire dont le TSC n'est pas accordé), le décalage qui fait que
/// l'heure ne saute pas (nul sinon).
fn ns_au_tic() -> u64 {
    horloge::nanosecondes(horloge::tics()).saturating_add_signed(crate::tsc::decalage())
}

/// L'heure avec laquelle l'ordonnanceur compte le temps de calcul des
/// tâches (`update_curr` : à chaque tic et à chaque changement de tâche,
/// ordonnanceur.rs) : le TSC s'il est fiable, les tics sinon, JAMAIS un
/// compteur de la carte mère. Lire un compteur sort vers le chipset (une
/// lecture de 1 µs ou plus, trois accès au port pour le PM timer) : c'est trop
/// pour un chemin qui passe à chaque changement de tâche. Linux a, lui aussi,
/// deux horloges : `sched_clock` pour l'ordonnanceur (le TSC, même quand il
/// n'est pas constant : l'instabilité n'y fait que passer par `sched_clock_cpu`,
/// recalé à chaque tic sur `ktime_get` ; les `jiffies` seulement sans TSC du
/// tout) et `ktime_get` (la `clocksource` choisie) pour tout le reste. Nous
/// n'avons pas ce recalage par tic : un TSC qui ne se dit pas constant ne sert
/// pas, et le temps de calcul a alors la finesse d'un tic. Le prix : un
/// programme y voit son temps de calcul avancer par pas d'un tic, alors que
/// `clock_getres` dit 1 ns, comme Linux (`resolution`).
pub fn ns_de_calcul() -> u64 {
    crate::tsc::nanosecondes().unwrap_or_else(ns_au_tic)
}

/// Une heure plus fine que le tic existe-t-elle (le TSC, ou un compteur de la
/// carte mère) ? Faux : l'heure ne bouge qu'au tic.
pub fn fine() -> bool {
    crate::tsc::khz().is_some() || crate::compteur::en_service()
}

/// La durée d'un tic, arrondie à la nanoseconde au-dessus.
fn duree_tic() -> u64 {
    horloge::nanosecondes(1_000_000).div_ceil(1_000_000)
}

/// La finesse de l'horloge `horloge` (clock_getres) : 1 ns pour les horloges
/// fines quand le TSC ou un compteur de la carte mère sert (`fine`) ; 1 ns
/// toujours pour le temps de calcul (`posix_cpu_clock_getres` rend 1 ns pour
/// les horloges SCHED, que `sched_clock` soit un compteur ou non : « sa vraie
/// finesse n'est pas exportée, mais bien plus fine que 1/HZ ») ; et pour les
/// _COARSE, un tic.
pub fn resolution(h: u64) -> Temps {
    let ns = match h {
        CLOCK_REALTIME_COARSE | CLOCK_MONOTONIC_COARSE => duree_tic(),
        CLOCK_PROCESS_CPUTIME_ID | CLOCK_THREAD_CPUTIME_ID => 1,
        _ if !fine() => duree_tic(),
        _ => 1,
    };
    Temps { secondes: 0, nanosecondes: ns as u32 }
}

fn lire_registre(r: u8) -> u8 {
    // SAFETY: les ports de l'horloge CMOS ; le bit 7 de l'index à 0 laisse
    // les NMI actifs. Sous le verrou CMOS, que tient l'appelant.
    unsafe {
        port::ecrire(CMOS_INDEX, r);
        port::lire(CMOS_DONNEE)
    }
}

/// Les six registres de la date et le registre B, lus hors d'une mise à
/// jour, comme `mc146818_avoid_UIP` de Linux : UIP passe à 1 au moins
/// 244 µs avant que la mise à jour ne commence, donc une lecture faite
/// juste après l'avoir vu à 0 est cohérente ; UIP est relu après, et si une
/// mise à jour a commencé quand même, on recommence. Tant qu'UIP est levé,
/// on réessaie, le verrou rendu entre deux essais (les interruptions
/// passent : l'horloge du noyau compte, et rien n'est perdu), pendant 10 ms
/// au plus ; une vraie horloge ne garde UIP qu'environ 2 ms. Rien après
/// 10 ms : pas d'horloge, ou une horloge en panne. (Appelée interruptions
/// actives, une fois l'horloge du noyau en marche ; un plafond d'essais
/// arrête aussi la boucle si elle ne comptait pas.)
fn lire_date(siecle: Option<u8>) -> Option<([u8; 6], u8, Option<u8>)> {
    let limite = horloge::tics() + 10 * horloge::HZ as u64 / 1000;
    for _ in 0..1_000_000 {
        {
            let _cmos = CMOS.verrouiller();
            if lire_registre(ETAT_A) & UIP == 0 {
                let date = [SECONDES, MINUTES, HEURES, JOUR, MOIS, ANNEE].map(lire_registre);
                let s = siecle.map(lire_registre);
                let b = lire_registre(ETAT_B);
                if lire_registre(ETAT_A) & UIP == 0 {
                    return Some((date, b, s));
                }
            }
        }
        if horloge::tics() > limite {
            break;
        }
        core::hint::spin_loop();
    }
    None
}

/// Le nombre de jours du 1er janvier 1970 au jour donné (le calendrier
/// grégorien, l'algorithme de `mktime64` dans Linux, dit « de Gauss » : on
/// fait commencer l'année en mars pour que février, le mois irrégulier,
/// vienne en dernier).
fn jours_depuis_1970(annee: i64, mois: i64, jour: i64) -> i64 {
    let (a, m) = if mois <= 2 { (annee - 1, mois + 9) } else { (annee, mois - 3) };
    a * 365 + a / 4 - a / 100 + a / 400 + (m * 306 + 5) / 10 + jour - 1 - 719_468
}

/// Lit l'horloge CMOS : la date au démarrage. Rend (année, mois, jour,
/// heure, minute, seconde) pour l'afficher ; rien si elle ne répond pas,
/// ou donne une date impossible : la date part alors de 1970 (0).
pub fn initialiser() -> Option<(i64, i64, i64, i64, i64, i64)> {
    // Un registre du siècle au-delà des 128 de l'horloge CMOS : une table
    // fausse, on s'en passe (le bit 7 de l'index coupe les NMI).
    let lue = lire_date(crate::acpi::registre_du_siecle().filter(|&r| r < 0x80));
    INSTANT_DE_LECTURE.store(ns_monotone(), Ordering::Relaxed);
    let (brut, b, siecle) = lue?;
    let valeur = |v: u8| if b & BINAIRE != 0 { v as i64 } else { (v >> 4) as i64 * 10 + (v & 0x0f) as i64 };
    let [s, mi, h, j, mo, a] = brut;
    let heure = if b & H24 != 0 {
        valeur(h)
    } else {
        // Sur 12 heures : 12 h est minuit (AM) ou midi (PM).
        valeur(h & 0x7f) % 12 + if h & 0x80 != 0 { 12 } else { 0 }
    };
    let mut depuis_1900 = valeur(a);
    if let Some(s) = siecle.map(valeur).filter(|&s| s > 19) {
        depuis_1900 += (s - 19) * 100;
    }
    if depuis_1900 <= 69 {
        depuis_1900 += 100;
    }
    let annee = 1900 + depuis_1900;
    let (mois, jour, minute, seconde) = (valeur(mo), valeur(j), valeur(mi), valeur(s));
    if !(1..=12).contains(&mois) || !(1..=31).contains(&jour) || heure >= 24 || minute >= 60 || seconde >= 60 {
        return None;
    }
    let date = jours_depuis_1970(annee, mois, jour) * 86_400 + heure * 3600 + minute * 60 + seconde;
    DATE_LUE.store(date, Ordering::Relaxed);
    Some((annee, mois, jour, heure, minute, seconde))
}

pub fn depuis_nanosecondes(ns: u64) -> Temps {
    Temps { secondes: (ns / 1_000_000_000) as i64, nanosecondes: (ns % 1_000_000_000) as u32 }
}

/// Le temps depuis le démarrage (CLOCK_MONOTONIC).
pub fn monotone() -> Temps {
    depuis_nanosecondes(ns_monotone())
}

/// La date et l'heure (CLOCK_REALTIME), en temps UTC.
pub fn maintenant() -> Temps {
    date(ns_monotone())
}

/// La date en nanosecondes depuis 1970 (`ktime_get_real_ns`).
pub fn ns_calendrier() -> u64 {
    let t = maintenant();
    t.secondes as u64 * 1_000_000_000 + t.nanosecondes as u64
}

/// L'écart fixe entre la date (CLOCK_REALTIME, CLOCK_TAI) et le temps
/// monotone, en nanosecondes : la date vaut le temps monotone plus lui. Il
/// ne change pas tant que la date ne se règle pas (pas de clock_settime).
/// Pour les minuteurs d'une horloge de la date (minuteurs.rs), comptés en
/// temps monotone : ce que Linux garde dans la base REALTIME d'un hrtimer.
pub fn decalage_de_la_date() -> i64 {
    DATE_LUE.load(Ordering::Relaxed).saturating_mul(1_000_000_000).saturating_sub(INSTANT_DE_LECTURE.load(Ordering::Relaxed) as i64)
}

/// La date à l'instant `ns` du temps monotone.
fn date(ns: u64) -> Temps {
    let ecoule = depuis_nanosecondes(ns.saturating_sub(INSTANT_DE_LECTURE.load(Ordering::Relaxed)));
    Temps { secondes: DATE_LUE.load(Ordering::Relaxed) + ecoule.secondes, ..ecoule }
}

/// L'instant `ns`, arrondi au tic en dessous (les horloges _COARSE).
fn grossier(ns: u64) -> u64 {
    ns - ns % duree_tic()
}

/// Le temps de calcul du processus en cours, tous ses fils (pour un
/// programme WebAssembly, celui de sa tâche).
pub fn temps_du_programme() -> Temps {
    depuis_nanosecondes(tache::temps_du_processus())
}

/// Celui du fil en cours.
pub fn temps_du_fil() -> Temps {
    depuis_nanosecondes(tache::temps_de_calcul())
}

/// La plus grande durée de Linux (KTIME_MAX : un s64 en nanosecondes, 292
/// ans) : une durée plus grande y est ramenée (`timespec64_to_ktime`), et
/// une échéance relative aussi (`ktime_add_safe`).
pub const KTIME_MAX: u64 = i64::MAX as u64;

const EFAULT: i64 = 14;

/// Un `struct timespec` (secondes, nanosecondes) en nanosecondes : None s'il
/// est invalide (`timespec64_valid` : secondes négatives, nanosecondes hors
/// de [0, 10^9[) ; au-delà de KTIME_MAX, KTIME_MAX (`timespec64_to_ktime`).
pub fn duree(secondes: i64, nanosecondes: i64) -> Option<u64> {
    if secondes < 0 || !(0..1_000_000_000).contains(&nanosecondes) {
        return None;
    }
    let secondes = secondes as u64;
    Some(if secondes >= KTIME_MAX / 1_000_000_000 { KTIME_MAX } else { secondes * 1_000_000_000 + nanosecondes as u64 })
}

/// Un `struct itimerspec` (timerfd_settime, timer_settime) : la période,
/// puis la valeur, chacune en `timespec`, en nanosecondes (`duree`). None :
/// l'une est invalide (`itimerspec64_valid`).
pub fn lire_itimerspec(o: &[u8; 32]) -> Option<(u64, u64)> {
    let mot = |i: usize| i64::from_le_bytes(o[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
    Some((duree(mot(0), mot(1))?, duree(mot(2), mot(3))?))
}

/// Écrit un `struct itimerspec` (la période, puis le temps restant).
pub fn ecrire_itimerspec(adresse: u64, intervalle: u64, valeur: u64) -> Result<(), i64> {
    let mut o = [0u8; 32];
    for (i, v) in [intervalle / 1_000_000_000, intervalle % 1_000_000_000, valeur / 1_000_000_000, valeur % 1_000_000_000]
        .into_iter()
        .enumerate()
    {
        o[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    copier_vers_utilisateur(adresse, &o).map_err(|_| -EFAULT)
}

// Les horloges de Linux (include/uapi/linux/time.h).
pub const CLOCK_REALTIME: u64 = 0;
pub const CLOCK_MONOTONIC: u64 = 1;
pub const CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
pub const CLOCK_THREAD_CPUTIME_ID: u64 = 3;
pub const CLOCK_MONOTONIC_RAW: u64 = 4;
pub const CLOCK_REALTIME_COARSE: u64 = 5;
pub const CLOCK_MONOTONIC_COARSE: u64 = 6;
pub const CLOCK_BOOTTIME: u64 = 7;
pub const CLOCK_TAI: u64 = 11;

/// L'horloge `horloge` de Linux, si on la connaît. Les horloges des alarmes
/// (CLOCK_*_ALARM, qui réveillent une machine en veille) : non ; les
/// numéros négatifs non plus (les horloges de calcul encodées : `genre`).
pub fn horloge(horloge: u64) -> Option<Temps> {
    match horloge {
        CLOCK_REALTIME | CLOCK_TAI => Some(maintenant()),
        CLOCK_REALTIME_COARSE => Some(date(grossier(ns_monotone()))),
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_BOOTTIME => Some(monotone()),
        CLOCK_MONOTONIC_COARSE => Some(depuis_nanosecondes(grossier(ns_monotone()))),
        CLOCK_PROCESS_CPUTIME_ID => Some(temps_du_programme()),
        CLOCK_THREAD_CPUTIME_ID => Some(temps_du_fil()),
        _ => None,
    }
}

/// Ce que compte une horloge de calcul (le CPUCLOCK_WHICH de Linux : les
/// deux bits du bas de son numéro).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mesure {
    /// CPUCLOCK_PROF : le temps en anneau 3 et dans le noyau, compté au tic
    /// (utime + stime : celui d'ITIMER_PROF).
    Prof,
    /// CPUCLOCK_VIRT : le temps en anneau 3, au tic (utime : celui
    /// d'ITIMER_VIRTUAL).
    Virt,
    /// CPUCLOCK_SCHED : le temps de calcul exact (le `sum_exec_runtime` :
    /// celui de CLOCK_PROCESS_CPUTIME_ID et de CLOCK_THREAD_CPUTIME_ID).
    Sched,
}

/// Le temps que lit une horloge de mesure `mesure`, d'après le temps de
/// calcul exact et les tics (en anneau 3, dans le noyau). Un tic compte
/// TIC_NS, comme sous Linux avec CONFIG_TICK_CPU_ACCOUNTING
/// (`account_process_tick`, qui ajoute TICK_NSEC à utime ou à stime).
pub fn mesurer(mesure: Mesure, exact: u64, (programme, noyau): (u64, u64)) -> u64 {
    match mesure {
        Mesure::Sched => exact,
        Mesure::Prof => programme.saturating_add(noyau).saturating_mul(TIC_NS),
        Mesure::Virt => programme.saturating_mul(TIC_NS),
    }
}

/// La durée d'un tic du temps compté au tic (le TICK_NSEC de Linux,
/// `(NSEC_PER_SEC + HZ / 2) / HZ`) : un HZ de 1000 en donne une
/// milliseconde juste, quand le tic du PIT dure un peu moins (`duree_tic`).
pub const TIC_NS: u64 = (1_000_000_000 + horloge::HZ as u64 / 2) / horloge::HZ as u64;

/// Une horloge de calcul (le posix-cpu-timers.c de Linux). Son numéro,
/// négatif, porte le pid ou le tid visé (complémenté, décalé de trois
/// bits : le CPUCLOCK_PID ; 0, le processus ou le fil courant), s'il vise
/// un fil (le bit 2) et la mesure (les bits 0 et 1). C'est ce que rendent
/// clock_getcpuclockid et pthread_getcpuclockid, et ce que la glibc passe
/// à clock_nanosleep et à timer_create pour CLOCK_PROCESS_CPUTIME_ID et
/// CLOCK_THREAD_CPUTIME_ID (-6 et -2 : le pid 0, SCHED ; mesuré par strace
/// avec la glibc 2.39) ; à clock_gettime et clock_getres, elle passe 2 et
/// 3, deux abréviations des mêmes (`posix_clocks`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeCalcul {
    pub pid: u32,
    pub fil: bool,
    pub mesure: Mesure,
}

impl DeCalcul {
    /// CLOCK_PROCESS_CPUTIME_ID.
    pub const PROCESSUS: DeCalcul = DeCalcul { pid: 0, fil: false, mesure: Mesure::Sched };
}

/// Ce qu'est un numéro d'horloge, trié comme le fait `clockid_to_kclock`.
pub enum Genre {
    /// Positif : une horloge nommée (CLOCK_*, `horloge`), connue ou non.
    Nommee(u64),
    /// Négatif : une horloge de calcul ; None pour une mesure inconnue (3,
    /// avec le bit du fil), que `pid_for_clock` refuse (EINVAL).
    Calcul(Option<DeCalcul>),
    /// Négatif, les trois bits du bas à 3 (CLOCKFD) : l'horloge d'un
    /// descripteur ouvert, une horloge PTP (/dev/ptp*). Nous n'en avons pas
    /// (aucun descripteur n'est une horloge : `get_clock_desc` rend EINVAL).
    Descripteur,
}

/// Le genre du numéro d'horloge `h` (un clockid_t : un int).
pub fn genre(h: u64) -> Genre {
    let h = h as u32 as i32;
    if h >= 0 {
        return Genre::Nommee(h as u64);
    }
    if h & 7 == 3 {
        return Genre::Descripteur;
    }
    let mesure = match h & 3 {
        0 => Mesure::Prof,
        1 => Mesure::Virt,
        2 => Mesure::Sched,
        _ => return Genre::Calcul(None),
    };
    // Le décalage d'un nombre négatif est arithmétique : son complément va
    // de 0 à 2^28 - 1.
    Genre::Calcul(Some(DeCalcul { pid: !(h >> 3) as u32, fil: h & 4 != 0, mesure }))
}

/// La finesse d'une horloge de calcul (`posix_cpu_clock_getres`) : 1 ns pour
/// SCHED (`resolution`), un tic pour PROF et VIRT (Linux :
/// `(NSEC_PER_SEC + HZ - 1) / HZ`, une milliseconde juste,
/// quand le tic du PIT dure un peu moins).
pub fn resolution_du_calcul(mesure: Mesure) -> Temps {
    match mesure {
        Mesure::Sched => resolution(CLOCK_PROCESS_CPUTIME_ID),
        _ => Temps { secondes: 0, nanosecondes: 1_000_000_000u32.div_ceil(horloge::HZ) },
    }
}
