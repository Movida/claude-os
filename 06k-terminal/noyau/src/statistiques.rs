//! Ce que le noyau compte de son propre travail, pour /proc/stat et
//! /proc/uptime (procfs.rs) : le `kernel_stat` de Linux
//! (include/linux/kernel_stat.h, kernel/sched/cputime.c, fs/proc/stat.c,
//! fs/proc/uptime.c, relus dans 6.18.33).
//!
//! Le temps de chaque processeur, en parts (la `kernel_cpustat` de Linux) :
//!   - en anneau 3 (user), dans le noyau (system), dans une interruption
//!     (irq), dans un softirq : comptées AU TIC, comme le
//!     TICK_CPU_ACCOUNTING de Linux (`account_process_tick`) : chaque tic
//!     compte sa période entière (1 ms) à la part où il trouve le
//!     processeur. C'est déjà ainsi que se comptent les temps de chaque
//!     tâche pour getrusage (rusage.rs) : les deux restent d'accord. nice
//!     (l'anneau 3 d'une tâche de priorité abaissée) attend setpriority, que
//!     nous n'avons pas (ordonnanceur.rs) : toujours 0, comme iowait (aucune
//!     tâche n'attend un disque avant virtio-blk, 6m), steal (le temps que
//!     l'hyperviseur prend : son horloge paravirtuelle n'est pas lue) et les
//!     deux parts d'un invité (nous ne faisons tourner aucune machine) ;
//!   - le repos (idle) : MESURÉ, comme NO_HZ_IDLE (`tick_nohz_start_idle`,
//!     `tick_nohz_stop_idle`, kernel/time/tick-sched.c), de l'entrée de la
//!     tâche inactive dans `hlt` à l'interruption qui l'en sort. Un tic qui
//!     trouve la tâche inactive ne compte rien : Linux le range dans une
//!     part que /proc/stat ignore quand le repos est mesuré
//!     (`get_idle_time`).
//!
//! Options écartées : compter aussi le repos au tic (le Linux sans NO_HZ,
//! `account_idle_time`), plus simple tant que nos tics ne s'arrêtent pas
//! pendant le repos, mais faux le jour où ils s'arrêteront (un processeur
//! au repos n'a rien à faire d'un tic toutes les millisecondes : le
//! « tickless » de Linux), et grossier à la milliseconde pour /proc/uptime ;
//! mesurer AUSSI le temps des programmes et du noyau à chaque entrée et
//! sortie du noyau (VIRT_CPU_ACCOUNTING_GEN), précis mais deux lectures du
//! TSC à chaque appel système, que Linux ne paie que sur les processeurs
//! « nohz_full » (où plus aucun tic ne compte).
//!
//! Les compteurs :
//!   - chaque IRQ d'un périphérique, sous le numéro que lui donnerait Linux
//!     (irq.rs) : les IRQ ISA à leur numéro, les MSI-X à partir du premier
//!     numéro après les broches des IO-APIC ;
//!   - par processeur, les interruptions propres à x86 (`irq_stats`,
//!     arch/x86/kernel/irq.c, que /proc/interrupts détaille) : le timer de
//!     l'APIC (LOC), les NMI, les fantômes de l'APIC (SPU), les IPI de
//!     reprogrammation (RES) et d'appel de fonction (CAL, dans la zone du
//!     processeur depuis 6j) ; et pour la machine, les erreurs (ERR : celles
//!     de l'APIC, les fantômes du 8259) ;
//!   - par processeur, ses softirqs, par sorte (les dix de Linux) ; pour la
//!     machine, les tâches créées (`total_forks`) ; les bascules d'une tâche
//!     à une autre se comptent dans ordonnanceur.rs (`bascules`).
//!
//! Tout est atomique et sans verrou : compté interruptions coupées par le
//! processeur concerné, lu par n'importe qui. Les compteurs d'un processeur
//! sont dans un tableau à part, pas dans sa zone (processeur.rs) : celle-ci
//! est lue par l'assembleur et grandirait de 200 octets pour rien.
use crate::processeur::{self, MAX};
use core::fmt::{self, Write};
use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

/// Les parts du temps comptées au tic, dans l'ordre de /proc/stat (les
/// index de `ParProcesseur::tics`).
const USER: usize = 0;
const SYSTEM: usize = 1;
const IRQ: usize = 2;
const SOFTIRQ: usize = 3;

/// La durée d'un tic, en nanosecondes (le TICK_NSEC de Linux).
const NS_PAR_TIC: u64 = 1_000_000_000 / crate::horloge::HZ as u64;

/// L'unité des temps de /proc/stat : le centième de seconde (USER_HZ,
/// fixé pour les programmes, quel que soit le HZ du noyau).
const NS_PAR_USER_HZ: u64 = 10_000_000;

/// Les sortes de softirqs, dans l'ordre de Linux (include/linux/interrupt.h,
/// `NR_SOFTIRQS`) : celui des colonnes de la ligne « softirq ». Chez nous,
/// deux travaux seulement tiennent la place d'un softirq :
///   - NET_RX : ce qu'une émission vers la boucle locale reçoit aussitôt,
///     sur la pile d'interruption (reseau/boucle.rs, `comme_un_softirq` :
///     ce que Linux fait par le NET_RX qu'exécute le `local_bh_enable` de
///     `__dev_queue_xmit`) ; la réception de la carte se fait dans la tâche
///     du réseau, comme le NAPI « threaded » de Linux, qui ne passe pas non
///     plus par un softirq ;
///   - SCHED : l'équilibrage des files des processeurs, au tic
///     (ordonnanceur.rs, le `run_rebalance_domains` que Linux exécute dans
///     ce softirq).
/// Les autres restent à 0, sans travail qui leur corresponde : nos
/// minuteurs (les échéances, la roue de TCP) tournent dans le tic ou dans
/// la tâche du réseau, pas dans un TIMER ; le clavier dans son
/// interruption ; ni tasklets, ni RCU, ni disque.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub enum Softirq {
    Hi = 0,
    Timer,
    NetTx,
    NetRx,
    Block,
    IrqPoll,
    Tasklet,
    Sched,
    Hrtimer,
    Rcu,
}
const SORTES: usize = 10;

/// Ce qu'un processeur compte d'un événement à lui (`compter`).
#[derive(Clone, Copy)]
pub enum Evenement {
    /// Une interruption du timer de son APIC (LOC).
    Timer,
    /// Un NMI.
    Nmi,
    /// Un fantôme de son APIC (SPU, `irq_spurious_count`).
    Fantome,
    /// Une IPI de reprogrammation (RES).
    Reprogrammation,
}

/// Le repos d'un processeur (les `idle_sleeptime`, `idle_entrytime`,
/// `idle_active` du `tick_sched` de Linux), écrit par ce processeur seul,
/// interruptions coupées (jamais deux écritures imbriquées), lu par tous :
/// une séquence (le `idle_sleeptime_seq` de Linux, un seqcount), impaire
/// pendant une écriture, pour lire le cumul et le début ensemble sans
/// verrou. Option écartée : un verrou, que l'interruption qui sort du repos
/// devrait prendre, et attendrait si un lecteur de /proc/stat le tenait.
struct Repos {
    sequence: AtomicU32,
    /// Les nanosecondes de repos finies.
    cumul: AtomicU64,
    /// Le temps monotone de l'entrée dans le repos en cours ; 0 hors du
    /// repos.
    debut: AtomicU64,
}

impl Repos {
    const fn new() -> Repos {
        Repos { sequence: AtomicU32::new(0), cumul: AtomicU64::new(0), debut: AtomicU64::new(0) }
    }

    /// Écrit (`f`) entre les deux pas de la séquence. Le motif du seqcount
    /// dans le modèle mémoire de C++ et de Rust (H.-J. Boehm, « Can seqlocks
    /// get along with programming language memory models? », 2012) : la
    /// séquence impaire, une barrière Release, les données, la séquence
    /// paire en Release.
    fn ecrire(&self, f: impl FnOnce()) {
        let s = self.sequence.load(Ordering::Relaxed);
        self.sequence.store(s.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        f();
        self.sequence.store(s.wrapping_add(2), Ordering::Release);
    }

    /// Le repos jusqu'à maintenant, en nanosecondes, le repos en cours
    /// compris (comme `get_cpu_idle_time_us`). L'heure se lit AVANT la boucle,
    /// comme Linux (`now = ktime_get()` avant son `read_seqcount_begin`) : lue
    /// après la validation, un lecteur retardé (interrompu, préempté) pourrait
    /// compter, pour un repos que le processeur vient de finir, un temps
    /// d'après sa fin : plus que le repos réel, et la lecture suivante, qui
    /// aurait reculé. Une heure en retard ne peut que sous-compter.
    fn lire(&self) -> u64 {
        let maintenant = crate::temps::ns_monotone();
        loop {
            let s = self.sequence.load(Ordering::Acquire);
            let cumul = self.cumul.load(Ordering::Relaxed);
            let debut = self.debut.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            if s % 2 == 0 && self.sequence.load(Ordering::Relaxed) == s {
                let en_cours = if debut != 0 { maintenant.saturating_sub(debut) } else { 0 };
                return cumul + en_cours;
            }
            core::hint::spin_loop();
        }
    }
}

/// Les compteurs d'un processeur.
struct ParProcesseur {
    /// Les tics comptés à chaque part (USER, SYSTEM, IRQ, SOFTIRQ).
    tics: [AtomicU64; 4],
    repos: Repos,
    /// Le nombre de softirqs en cours sur ce processeur (la part SOFTIRQ du
    /// `preempt_count` de Linux) : pour qu'un tic sache qu'il en interrompt
    /// un. Ils comptent aussi dans `dans_une_interruption` (processeur.rs).
    softirqs_en_cours: AtomicU32,
    softirqs: [AtomicU64; SORTES],
    /// Les événements, dans l'ordre de `Evenement`.
    evenements: [AtomicU64; 4],
}

impl ParProcesseur {
    const fn new() -> ParProcesseur {
        ParProcesseur {
            tics: [const { AtomicU64::new(0) }; 4],
            repos: Repos::new(),
            softirqs_en_cours: AtomicU32::new(0),
            softirqs: [const { AtomicU64::new(0) }; SORTES],
            evenements: [const { AtomicU64::new(0) }; 4],
        }
    }
}

static PROCESSEURS: [ParProcesseur; MAX] = [const { ParProcesseur::new() }; MAX];

/// Les IRQ ISA, par numéro ; les vecteurs donnés à la demande (irq.rs), par
/// vecteur : leur numéro de Linux se lit dans irq.rs, et le compte d'un
/// vecteur repart de 0 quand il est redonné (`remettre_vecteur` : chez
/// Linux, le compte vit dans le descripteur de l'IRQ, rendu avec elle).
/// Pour toute la machine, et pas par processeur comme les `kstat_irqs` de
/// Linux : toutes les IRQ des périphériques vont au processeur 0 (irq.rs,
/// décision de 6j).
static ISA: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static VECTEURS: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
/// Les erreurs d'interruption (ERR, `irq_err_count`).
static ERREURS: AtomicU64 = AtomicU64::new(0);
/// Les tâches créées depuis le démarrage (`total_forks`).
static CREATIONS: AtomicU64 = AtomicU64::new(0);

fn ici() -> &'static ParProcesseur {
    &PROCESSEURS[processeur::courant().numero as usize]
}

/// Le tic de ce processeur, interruptions coupées : sa période compte à la
/// part où il a trouvé le processeur (`account_process_tick` sans
/// IRQ_TIME_ACCOUNTING). `programme` : il l'a trouvé en anneau 3 ;
/// `inactive` : sur sa tâche inactive. Les interruptions en cours, ce tic
/// compris (`dans_une_interruption`), disent s'il en interrompt une autre
/// (aucune aujourd'hui : nos gestionnaires gardent les interruptions
/// coupées) ou un softirq (la réception de la boucle locale les rétablit).
pub fn tic(programme: bool, inactive: bool) {
    let zone = processeur::courant();
    let p = &PROCESSEURS[zone.numero as usize];
    let softirqs = p.softirqs_en_cours.load(Ordering::Relaxed);
    let interruptions = zone.dans_une_interruption.load(Ordering::Relaxed);
    let part = if programme {
        USER
    } else if interruptions > 1 + softirqs {
        IRQ
    } else if softirqs > 0 {
        SOFTIRQ
    } else if !inactive {
        SYSTEM
    } else {
        // Le repos : mesuré (`entrer_au_repos`).
        return;
    };
    p.tics[part].fetch_add(1, Ordering::Relaxed);
}

/// La tâche inactive de ce processeur va l'arrêter par `hlt`
/// (ordonnanceur.rs), interruptions coupées : le repos commence.
pub fn entrer_au_repos() {
    let r = &ici().repos;
    // 0 dit « hors du repos » : un début à 0 (impossible après le
    // démarrage) deviendrait 1.
    let maintenant = crate::temps::ns_monotone().max(1);
    r.ecrire(|| r.debut.store(maintenant, Ordering::Relaxed));
}

/// Le repos de ce processeur finit, s'il y était : à l'entrée de
/// l'interruption qui le sort de `hlt` (interruptions.rs ; le
/// `tick_nohz_irq_enter` de Linux), ou au retour de `hlt` (un NMI l'en
/// sort sans passer par là). Interruptions coupées.
pub fn sortir_du_repos() {
    let r = &ici().repos;
    let debut = r.debut.load(Ordering::Relaxed);
    if debut == 0 {
        return;
    }
    let duree = crate::temps::ns_monotone().saturating_sub(debut);
    r.ecrire(|| {
        r.cumul.fetch_add(duree, Ordering::Relaxed);
        r.debut.store(0, Ordering::Relaxed);
    });
}

/// Un softirq de la sorte `sorte` commence sur ce processeur, interruptions
/// coupées (interruptions.rs, `comme_un_softirq`).
pub fn debut_de_softirq(sorte: Softirq) {
    compter_softirq(sorte);
    ici().softirqs_en_cours.fetch_add(1, Ordering::Relaxed);
}

/// Compte un softirq de la sorte `sorte` fait dans une interruption, sans
/// rétablir les interruptions (aucun tic ne peut le trouver en cours),
/// interruptions coupées.
pub fn compter_softirq(sorte: Softirq) {
    ici().softirqs[sorte as usize].fetch_add(1, Ordering::Relaxed);
}

/// Le softirq commencé par `debut_de_softirq` finit, interruptions coupées.
pub fn fin_de_softirq() {
    ici().softirqs_en_cours.fetch_sub(1, Ordering::Relaxed);
}

/// Compte `e` pour ce processeur, interruptions ou préemption coupées.
pub fn compter(e: Evenement) {
    ici().evenements[e as usize].fetch_add(1, Ordering::Relaxed);
}

/// L'IRQ ISA `irq` est arrivée.
pub fn compter_isa(irq: u8) {
    if let Some(c) = ISA.get(irq as usize) {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

/// Une interruption du vecteur à la demande `v` est arrivée.
pub fn compter_vecteur(v: u8) {
    VECTEURS[v as usize].fetch_add(1, Ordering::Relaxed);
}

/// Le vecteur `v` est donné à une nouvelle IRQ (irq.rs) : son compte
/// repart de 0.
pub fn remettre_vecteur(v: u8) {
    VECTEURS[v as usize].store(0, Ordering::Relaxed);
}

/// Une erreur d'interruption (ERR).
pub fn compter_erreur() {
    ERREURS.fetch_add(1, Ordering::Relaxed);
}

/// Une tâche est créée (tache.rs : elle prend sa place dans la table, le
/// moment où Linux compte un `total_forks` dans `copy_process` ; et
/// l'inactive de chaque secondaire, que Linux crée par `fork_idle`).
pub fn compter_creation() {
    CREATIONS.fetch_add(1, Ordering::Relaxed);
}

/// Les temps d'un processeur, en nanosecondes, dans l'ordre des colonnes
/// de /proc/stat (user, nice, system, idle, iowait, irq, softirq, steal,
/// guest, guest_nice). Le repos à la microseconde, comme Linux
/// (`get_cpu_idle_time_us`).
fn temps(n: usize) -> [u64; 10] {
    let p = &PROCESSEURS[n];
    let tics = |part: usize| p.tics[part].load(Ordering::Relaxed) * NS_PAR_TIC;
    let repos = p.repos.lire() / 1000 * 1000;
    [tics(USER), 0, tics(SYSTEM), repos, 0, tics(IRQ), tics(SOFTIRQ), 0, 0, 0]
}

/// Les processeurs du masque `masque`, par numéro.
fn chacun(masque: u64) -> impl Iterator<Item = usize> {
    (0..MAX).filter(move |&n| masque & 1 << n != 0)
}

/// Le nombre de numéros d'IRQ de Linux (`nr_irqs`, que la ligne « intr »
/// montre tous) : `arch_probe_nr_irqs` (arch/x86/kernel/apic/vector.c), avec
/// `gsi_top` le premier GSI après les broches des IO-APIC, 16 IRQ ISA (le
/// 8259 est là) et `nr_cpu_ids` le plus haut processeur possible plus un ;
/// au plus 256 par processeur ; et assez pour la plus haute donnée (l'IRQ
/// « clairsemée » de Linux grandit à la demande). 456 sous QEMU avec 24
/// broches et 4 processeurs (mesuré sous le Linux de référence) ; 256 avec
/// un seul processeur.
fn nombre_d_irq(gsi_top: u64, processeurs: u64, plus_haute: u64) -> u64 {
    let mut nr = gsi_top + 16 + 8 * processeurs;
    nr += if gsi_top <= 16 { 8 * processeurs } else { gsi_top * 16 };
    nr.min(256 * processeurs).max(16).max(plus_haute + 1)
}

/// Écrit /proc/stat (`show_stat`, fs/proc/stat.c), d'une traite : Linux
/// l'écrit en entier à la première lecture (`single_open_size`).
pub fn ecrire_stat(t: &mut impl Write) -> fmt::Result {
    let possibles = processeur::masque_possible();
    let en_service = processeur::masque_en_service();
    let centiemes = |ns: u64| ns / NS_PAR_USER_HZ;
    // La machine : la somme de tous les processeurs possibles (un
    // secondaire qui n'a pas démarré a tout à 0), convertie après.
    let mut total = [0u64; 10];
    let mut softirqs = [0u64; SORTES];
    let mut interruptions = ERREURS.load(Ordering::Relaxed);
    for n in chacun(possibles) {
        for (s, v) in total.iter_mut().zip(temps(n)) {
            *s += v;
        }
        let p = &PROCESSEURS[n];
        for (s, c) in softirqs.iter_mut().zip(&p.softirqs) {
            *s += c.load(Ordering::Relaxed);
        }
        // `arch_irq_stat_cpu` : LOC, NMI, SPU, RES, CAL.
        interruptions += p.evenements.iter().map(|e| e.load(Ordering::Relaxed)).sum::<u64>();
        interruptions += processeur::zone(n).appels_recus.load(Ordering::Relaxed) as u64;
    }
    t.write_str("cpu ")?;
    for v in total {
        write!(t, " {}", centiemes(v))?;
    }
    t.write_str("\n")?;
    for n in chacun(en_service) {
        write!(t, "cpu{}", n)?;
        for v in temps(n) {
            write!(t, " {}", centiemes(v))?;
        }
        t.write_str("\n")?;
    }
    // Les IRQ, par numéro de Linux : les ISA, puis celles des vecteurs
    // donnés à la demande (irq.rs dit leur numéro).
    let mut par_numero = [(0u64, 0u64); crate::irq::NB_DYNAMIQUES];
    let mut donnees = 0;
    crate::irq::pour_chaque_numero(|numero, v| {
        if donnees < par_numero.len() {
            par_numero[donnees] = (numero as u64, VECTEURS[v as usize].load(Ordering::Relaxed));
            donnees += 1;
        }
    });
    let par_numero = &mut par_numero[..donnees];
    par_numero.sort_unstable();
    let isa: [u64; 16] = core::array::from_fn(|i| ISA[i].load(Ordering::Relaxed));
    interruptions += isa.iter().sum::<u64>() + par_numero.iter().map(|&(_, c)| c).sum::<u64>();
    let plus_haute = par_numero.last().map_or(0, |&(n, _)| n);
    let nombre = nombre_d_irq(crate::ioapic::fin_des_gsi() as u64, 64 - possibles.leading_zeros() as u64, plus_haute);
    write!(t, "intr {}", interruptions)?;
    let mut suivante = par_numero.iter().peekable();
    for numero in 0..nombre {
        let c = if numero < 16 {
            isa[numero as usize]
        } else if suivante.peek().is_some_and(|&&(n, _)| n == numero) {
            suivante.next().map_or(0, |&(_, c)| c)
        } else {
            0
        };
        write!(t, " {}", c)?;
    }
    // btime : la date du démarrage, en secondes (`getboottime64` : la date
    // moins le temps depuis le démarrage, qui ne change qu'avec elle).
    let demarrage = crate::temps::decalage_de_la_date().div_euclid(1_000_000_000);
    write!(t, "\nctxt {}\nbtime {}\nprocesses {}\nprocs_running {}\nprocs_blocked 0\n",
           crate::ordonnanceur::bascules(), demarrage, CREATIONS.load(Ordering::Relaxed), crate::ordonnanceur::en_cours(en_service))?;
    write!(t, "softirq {}", softirqs.iter().sum::<u64>())?;
    for s in softirqs {
        write!(t, " {}", s)?;
    }
    t.write_str("\n")
}

/// Écrit /proc/uptime (`uptime_proc_show`) : le temps depuis le démarrage
/// (CLOCK_BOOTTIME : le temps monotone, sans mise en veille chez nous) et
/// la somme du repos de tous les processeurs possibles, en secondes et
/// centièmes, tronqués.
pub fn ecrire_uptime(t: &mut impl Write) -> fmt::Result {
    let repos: u64 = chacun(processeur::masque_possible()).map(|n| PROCESSEURS[n].repos.lire() / 1000 * 1000).sum();
    let depuis = crate::temps::ns_monotone();
    let s = |ns: u64| (ns / 1_000_000_000, ns % 1_000_000_000 / 10_000_000);
    let ((a, b), (c, d)) = (s(depuis), s(repos));
    writeln!(t, "{}.{:02} {}.{:02}", a, b, c, d)
}
