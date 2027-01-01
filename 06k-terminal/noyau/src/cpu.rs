//! Les instructions du processeur qui gouvernent les interruptions.
//!
//! Le bit IF (Interrupt Flag, n° 9 du registre RFLAGS) dit si le CPU
//! accepte les interruptions matérielles : `sti` le met à 1, `cli` à 0.
//! Les exceptions (division par zéro, faute de page...) ne dépendent pas de
//! lui : elles arrivent toujours.
//!
//! Aucune de ces fonctions ne porte l'option `nomem` : sans elle, le
//! compilateur suppose que l'instruction lit et écrit la mémoire, et n'a
//! pas le droit de déplacer un accès mémoire de part et d'autre. Elles
//! servent ainsi de « barrière », comme le "memory" des macros de Linux
//! (local_irq_save...) : un accès à une donnée protégée ne doit pas glisser
//! hors de la zone où les interruptions sont coupées.

use core::arch::{asm, global_asm};

/// Coupe les interruptions et dit si elles étaient actives, pour pouvoir
/// rétablir exactement l'état d'avant (local_irq_save de Linux). On ne lit
/// RFLAGS qu'en l'empilant (pushfq).
pub fn couper_interruptions() -> bool {
    let rflags: u64;
    // SAFETY: pushfq/pop lisent RFLAGS ; cli ne fait que masquer les
    // interruptions.
    unsafe { asm!("pushfq", "pop {}", "cli", out(reg) rflags) };
    rflags & (1 << 9) != 0
}

/// Les interruptions sont-elles actives (IF) ?
pub fn interruptions_actives() -> bool {
    let rflags: u64;
    // SAFETY: pushfq/pop ne font que lire RFLAGS.
    unsafe { asm!("pushfq", "pop {}", out(reg) rflags) };
    rflags & (1 << 9) != 0
}

pub fn activer_interruptions() {
    // SAFETY: l'IDT est en place (interruptions::initialiser) avant tout
    // appel ; une interruption trouvera son gestionnaire.
    unsafe { asm!("sti", options(nostack)) };
}

/// Active les interruptions et endort le CPU jusqu'à la prochaine.
///
/// `sti` et `hlt` sont collés exprès : `sti` ne prend effet qu'APRÈS
/// l'instruction qui le suit. Une interruption ne peut donc pas tomber
/// entre les deux. Sans cette garantie, ce code serait faux :
///     cli ; if rien_a_faire { sti ; <IRQ ici, qui crée du travail> ; hlt }
/// le CPU dormirait alors avec du travail en attente. L'appelant coupe les
/// interruptions, vérifie s'il a quelque chose à faire, et sinon appelle
/// cette fonction : c'est la boucle d'attente de Linux (safe_halt).
///
/// Un NMI, lui, peut tomber là (echantillonneur.rs), et son `iretq` laisse
/// alors passer une interruption avant `hlt`. C'est sans danger pour les deux
/// appelants : celle qui rend une tâche prête cède le processeur en
/// sortant, avant `hlt` (`ordonnanceur::preempter`), et `attendre_ms` ne perd
/// qu'un tic. Une attente qui n'aurait ni l'un ni l'autre serait fausse.
pub fn attendre_interruption() {
    unsafe extern "C" {
        fn sti_hlt();
    }
    // SAFETY: comme activer_interruptions ; hlt ne fait qu'attendre.
    unsafe { sti_hlt() };
}

// Une fonction à elle, et non un `asm!` que le compilateur déplierait où il
// veut : l'adresse qui suit `hlt` est alors unique, et dit qu'un processeur
// attendait (`dans_hlt`).
global_asm!(
    r#"
    .section .text
    .global sti_hlt
sti_hlt:
    .cfi_startproc
    sti
    hlt
    .global apres_hlt
apres_hlt:
    ret
    .cfi_endproc
    "#
);

/// L'interruption qui a coupé `rip` a-t-elle tiré le processeur du `hlt`
/// d'`attendre_interruption` ? Elle trouve RIP sur l'instruction d'après.
pub fn dans_hlt(rip: u64) -> bool {
    unsafe extern "C" {
        static apres_hlt: u8;
    }
    rip == &raw const apres_hlt as u64
}

/// Arrête le processeur pour de bon : interruptions coupées, puis `hlt`.
/// La boucle reprend l'arrêt si une interruption non masquable (NMI) le
/// réveille.
pub fn arreter() -> ! {
    loop {
        // SAFETY: cli et hlt n'ont pas d'autre effet que d'arrêter le
        // processeur, ce qu'on veut ici.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

/// Les registres de contrôle CR0 et CR4, pour les comparer d'un processeur
/// à l'autre (smp.rs) et les donner aux secondaires (trampoline.rs).
pub fn lire_cr0() -> u64 {
    let v: u64;
    // SAFETY: lecture d'un registre de contrôle, sans effet.
    unsafe { asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

pub fn lire_cr4() -> u64 {
    let v: u64;
    // SAFETY: comme `lire_cr0`.
    unsafe { asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// Lit un registre spécifique du modèle (MSR).
///
/// # Safety
/// `msr` doit exister sur ce processeur (sinon, faute de protection
/// générale).
pub unsafe fn lire_msr(msr: u32) -> u64 {
    let (bas, haut): (u32, u32);
    // SAFETY: garanti par l'appelant.
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") bas, out("edx") haut, options(nomem, nostack, preserves_flags)) };
    (haut as u64) << 32 | bas as u64
}

/// Écrit un registre spécifique du modèle (MSR).
///
/// # Safety
/// `msr` doit exister, et `valeur` y avoir un sens.
pub unsafe fn ecrire_msr(msr: u32, valeur: u64) {
    // SAFETY: garanti par l'appelant.
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") valeur as u32, in("edx") (valeur >> 32) as u32,
             options(nostack, preserves_flags));
    }
}

/// Le MSR EFER (Extended Feature Enable Register) : le mode long (LME,
/// LMA), le bit NX (NXE), `syscall` (SCE).
pub const EFER: u32 = 0xC000_0080;

pub fn lire_efer() -> u64 {
    // SAFETY: EFER existe sur tout processeur 64 bits.
    unsafe { lire_msr(EFER) }
}

/// Le MSR de la base du segment FS : en 64 bits, le seul usage qui reste
/// de FS est d'y ranger une adresse de base, que le programme fixe par
/// arch_prctl. La glibc y met son bloc de « variables propres au fil
/// d'exécution » (TLS : errno, entre autres), lu par `mov rax, fs:[...]`.
const FS_BASE: u32 = 0xC000_0100;

/// Le processeur a-t-il le défaut de SYSRET des AMD (et des Hygon, leurs
/// cousins) : `sysretq` y charge le sélecteur de SS sans en refaire les
/// attributs (le `X86_BUG_SYSRET_SS_ATTRS` de Linux, posé d'après le
/// fabricant, `init_amd`). En mode long, une interruption venue de l'anneau 3
/// laisse un SS nul ; si la tâche qui revient ensuite au programme par
/// `sysretq` hérite de ce SS (une bascule entre les deux), le programme
/// repart avec un SS inutilisable. Lu une fois (CPUID 0, le nom du
/// fabricant), puis gardé.
pub fn bogue_sysret_ss() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering::Relaxed};
    static CONNU: AtomicU8 = AtomicU8::new(0);
    match CONNU.load(Relaxed) {
        1 => false,
        2 => true,
        _ => {
            let c = core::arch::x86_64::__cpuid(0);
            let mut nom = [0u8; 12];
            nom[..4].copy_from_slice(&c.ebx.to_le_bytes());
            nom[4..8].copy_from_slice(&c.edx.to_le_bytes());
            nom[8..].copy_from_slice(&c.ecx.to_le_bytes());
            let amd = &nom == b"AuthenticAMD" || &nom == b"HygonGenuine";
            CONNU.store(if amd { 2 } else { 1 }, Relaxed);
            amd
        }
    }
}

/// Le contournement de Linux pour ce défaut (`__switch_to`) : à chaque
/// bascule, si SS n'est pas celui des données du noyau, le recharger ; la
/// tâche qui reviendra au programme par `sysretq` part alors d'un SS valide.
pub fn ss_du_noyau() {
    let ss: u16;
    // SAFETY: lire SS n'a aucun effet ; y charger le sélecteur des données
    // du noyau (présent, écrivable, DPL 0, dans la GDT du processeur) est ce
    // que fait toute entrée dans le noyau, et ne change rien à la pile.
    unsafe {
        asm!("mov {0:x}, ss", out(reg) ss, options(nomem, nostack, preserves_flags));
        if ss != crate::gdt::DONNEES_NOYAU {
            asm!("mov ss, {0:x}", in(reg) crate::gdt::DONNEES_NOYAU, options(nostack, preserves_flags));
        }
    }
    if ss != crate::gdt::DONNEES_NOYAU {
        SS_RECHARGES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Les bascules où SS n'était pas celui du noyau (le plus souvent nul,
/// après une interruption venue de l'anneau 3), et a été rechargé : la
/// preuve que le contournement sert (make tests-qemu, sous -cpu EPYC).
static SS_RECHARGES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Le nombre de ces rechargements.
pub fn ss_recharges() -> u64 {
    SS_RECHARGES.load(core::sync::atomic::Ordering::Relaxed)
}

/// Le nombre de bits d'une adresse physique (MAXPHYADDR) : CPUID
/// 0x80000008, comme `get_cpu_address_sizes` de Linux ; 36 si le
/// processeur n'a pas cette feuille (la valeur de Linux pour x86_64).
pub fn bits_physiques() -> u32 {
    if core::arch::x86_64::__cpuid(0x8000_0000).eax < 0x8000_0008 {
        return 36;
    }
    core::arch::x86_64::__cpuid(0x8000_0008).eax & 0xFF
}

/// Fixe la base de FS du programme en cours.
pub fn ecrire_base_fs(base: u64) {
    // SAFETY: le MSR existe sur tout processeur 64 bits ; le noyau ne se
    // sert pas de FS. L'appelant vérifie que `base` est une adresse
    // canonique (sinon wrmsr fait une faute de protection générale).
    unsafe {
        asm!("wrmsr", in("ecx") FS_BASE, in("eax") base as u32, in("edx") (base >> 32) as u32,
             options(nostack, preserves_flags));
    }
}

// Lire ou écrire un MSR qui peut manquer (les `rdmsrq_safe` et
// `wrmsrq_safe` de Linux) : un MSR que le processeur ne connaît pas (ou
// qu'un hyperviseur n'imite pas) fait une faute de protection générale,
// reprise par la table d'exceptions (copie_utilisateur.rs) à l'étiquette
// qui rend 1. L'identification du processeur en lit beaucoup qui ne
// valent que pour certains modèles (identification.rs).
core::arch::global_asm!(
    r#"
    .section .text
    /* rdmsr_protege(msr (edi), valeur (rsi)) -> 0, ou 1 si refusé */
    .global rdmsr_protege
rdmsr_protege:
    .cfi_startproc
    mov ecx, edi
1:  rdmsr
    shl rdx, 32
    or rax, rdx
    mov [rsi], rax
    xor eax, eax
    ret
2:  mov eax, 1
    ret
    .cfi_endproc
    .pushsection __ex_table, "a"
    .balign 8
    .quad 1b, 2b
    .popsection

    /* wrmsr_protege(msr (edi), valeur (rsi)) -> 0, ou 1 si refusé */
    .global wrmsr_protege
wrmsr_protege:
    .cfi_startproc
    mov ecx, edi
    mov eax, esi
    mov rdx, rsi
    shr rdx, 32
3:  wrmsr
    xor eax, eax
    ret
4:  mov eax, 1
    ret
    .cfi_endproc
    .pushsection __ex_table, "a"
    .balign 8
    .quad 3b, 4b
    .popsection
    "#
);

unsafe extern "C" {
    fn rdmsr_protege(msr: u32, valeur: *mut u64) -> u32;
    fn wrmsr_protege(msr: u32, valeur: u64) -> u32;
}

/// Lit le MSR `msr`, s'il existe. Sûr : une lecture de MSR n'a pas d'effet
/// (hors de rares compteurs qui se remettent à zéro en se lisant, qu'aucun
/// appelant ne touche) ; l'écriture, elle, n'a que des fonctions dédiées,
/// sans paramètre libre (voir `ecrire_msr_protege`).
pub fn lire_msr_protege(msr: u32) -> Option<u64> {
    let mut valeur = 0;
    // SAFETY: rdmsr ne fait que lire ; s'il est refusé, la table
    // d'exceptions reprend à l'étiquette 2 sans rien écrire. `valeur` est à
    // nous.
    (unsafe { rdmsr_protege(msr, &mut valeur) } == 0).then_some(valeur)
}

/// Écrit `valeur` dans le MSR `msr`, s'il existe et l'accepte : vrai si
/// l'écriture a eu lieu.
///
/// # Safety
/// `valeur` doit avoir un sens pour `msr` sur ce processeur : la table
/// d'exceptions ne rattrape que l'INEXISTENCE du MSR, pas une valeur qui
/// ferait du mal (EFER sans LME, LSTAR, GS_BASE...). Privée à ce module : les
/// écritures qu'il en tire ont chacune leur fonction sûre, à valeur fixe
/// (Option écartée : une fonction sûre `ecrire_msr_protege(msr, valeur)` que
/// tout module sans `unsafe` aurait pu appeler pour n'importe quel MSR).
unsafe fn ecrire_msr_protege(msr: u32, valeur: u64) -> bool {
    // SAFETY: la garantie est celle de l'appelant ; un refus (MSR absent) est
    // repris à l'étiquette 4 de `wrmsr_protege`.
    unsafe { wrmsr_protege(msr, valeur) == 0 }
}

/// `intel_unlock_cpuid_leafs` : ôte la limite de CPUID à la feuille 2 que le
/// micrologiciel a pu poser (le bit 22 de IA32_MISC_ENABLE). Vrai si elle y
/// était et que l'écriture a eu lieu : les feuilles se relisent alors.
pub fn ouvrir_les_feuilles_de_cpuid() -> bool {
    const MISC_ENABLE: u32 = 0x1A0;
    const LIMITE_CPUID: u64 = 1 << 22;
    let Some(m) = lire_msr_protege(MISC_ENABLE) else { return false };
    // SAFETY: la valeur lue, avec le seul bit de la limite effacé : Linux fait
    // de même au même endroit, sur un Intel qui a ce registre (l'appelant le
    // vérifie par son modèle, et un refus est repris).
    m & LIMITE_CPUID != 0 && unsafe { ecrire_msr_protege(MISC_ENABLE, m & !LIMITE_CPUID) }
}

/// `init_ia32_feat_ctl` : verrouille IA32_FEAT_CTL (le bit 0) sans rien
/// d'autre : ni VMX ni SGX ne servent dans le noyau, et un verrouillé ne se
/// change plus jusqu'à la remise à zéro (VMX, SGX et le reste sont alors
/// ôtés des capacités). Un refus (le MSR n'existe pas) est repris.
pub fn verrouiller_le_controle_des_fonctions() {
    const FEAT_CTL: u32 = 0x3A;
    const VERROUILLE: u64 = 1;
    // SAFETY: 1 seul bit, « verrouillé », sans activer aucune fonction : la
    // valeur que Linux écrit quand ni KVM ni SGX ne servent.
    unsafe { ecrire_msr_protege(FEAT_CTL, VERROUILLE) };
}

/// Lit le MSR `msr`, y pose les bits `poser`, en efface `effacer`, et le
/// réécrit : vrai si le MSR existe et a accepté.
///
/// # Safety
/// Comme `ecrire_msr_protege` : ces bits doivent avoir un sens pour ce MSR sur
/// ce processeur.
unsafe fn modifier_msr_protege(msr: u32, poser: u64, effacer: u64) -> bool {
    let Some(m) = lire_msr_protege(msr) else { return false };
    // SAFETY: garantie de l'appelant.
    unsafe { ecrire_msr_protege(msr, (m | poser) & !effacer) }
}

/// `tsx_disable` : toute transaction avorte aussitôt (RTM_DISABLE, le bit 0
/// d'IA32_TSX_CTRL) et CPUID cesse d'annoncer TSX (CPUID_CLEAR, le bit 1).
/// Vrai si le registre l'a accepté. Pour un processeur dont
/// IA32_ARCH_CAPABILITIES dit qu'il a ce registre (l'appelant le vérifie).
pub fn couper_tsx() -> bool {
    const TSX_CTRL: u32 = 0x122;
    // SAFETY: les deux bits qu'écrit `tsx_disable` de Linux, sur un registre
    // que le processeur dit avoir ; un refus est repris.
    unsafe { modifier_msr_protege(TSX_CTRL, 0b11, 0) }
}

/// `tsx_clear_cpuid` : CPUID cesse d'annoncer TSX sans toucher au reste, par
/// MSR_TSX_FORCE_ABORT (`par_force_abort` : CPUID dit RTM_ALWAYS_ABORT et
/// TSX_FORCE_ABORT) ou par IA32_TSX_CTRL (CPUID_CLEAR, le bit 1 des deux).
pub fn cacher_tsx_a_cpuid(par_force_abort: bool) -> bool {
    const TSX_FORCE_ABORT: u32 = 0x10F;
    const TSX_CTRL: u32 = 0x122;
    let msr = if par_force_abort { TSX_FORCE_ABORT } else { TSX_CTRL };
    // SAFETY: le seul bit CPUID_CLEAR de l'un ou l'autre registre, présent
    // d'après ce que CPUID et IA32_ARCH_CAPABILITIES disent (l'appelant) ;
    // un refus est repris.
    unsafe { modifier_msr_protege(msr, 1 << 1, 0) }
}

/// `tsx_dev_mode_disable` : le mode de développement de TSX qu'un microcode de
/// février 2022 laisse aux développeurs (RTM_ALLOW, le bit 1 d'IA32_MCU_OPT_CTRL)
/// s'éteint ; vrai s'il était allumé : TSX est alors « toujours avorté ».
pub fn fermer_le_mode_de_developpement_de_tsx() -> bool {
    const MCU_OPT_CTRL: u32 = 0x123;
    const RTM_ALLOW: u64 = 1 << 1;
    let Some(m) = lire_msr_protege(MCU_OPT_CTRL) else { return false };
    // SAFETY: le seul bit RTM_ALLOW, que l'appelant ne touche que si le
    // processeur a IA32_TSX_CTRL et SRBDS_CTRL (l'écriture de Linux) ; un
    // refus est repris.
    m & RTM_ALLOW != 0 && unsafe { ecrire_msr_protege(MCU_OPT_CTRL, m & !RTM_ALLOW) }
}

/// RDSEED n'est pas fiable sur ce processeur (un AMD Cyan Skillfish, ou un
/// Zen 5 au microcode trop ancien) : Linux l'ôte de CPUID aussi
/// (`msr_clear_bit(MSR_AMD64_CPUID_FN_7, 18)`), pour qu'aucun programme ne
/// s'en serve non plus.
pub fn cacher_rdseed_a_cpuid() {
    const CPUID_FN_7: u32 = 0xC001_1002;
    // SAFETY: le seul bit 18, celui de RDSEED dans CPUID 7 : ce que Linux
    // efface au même endroit ; un refus (MSR absent d'un hyperviseur) est
    // repris.
    unsafe { modifier_msr_protege(CPUID_FN_7, 0, 1 << 18) };
}

/// La barrière de prédiction « SBPB » : écrit PRED_CMD (le bit 7), que les
/// AMD de la famille 0x19 et après acceptent sans que CPUID le dise. Vrai si
/// le processeur l'a acceptée.
pub fn barriere_sbpb() -> bool {
    const PRED_CMD: u32 = 0x49;
    const SBPB: u64 = 1 << 7;
    // SAFETY: PRED_CMD est un registre de commande, en écriture seule : écrire
    // un seul bit connu (une barrière) ne laisse aucun état ; un refus est
    // repris.
    unsafe { ecrire_msr_protege(PRED_CMD, SBPB) }
}

/// La révision du microcode d'un Intel (`intel_get_microcode_revision`) :
/// on écrit 0 dans IA32_UCODE_REV, CPUID la met à jour (le manuel d'Intel
/// le demande), on la lit dans la moitié haute.
pub fn revision_du_microcode_intel() -> u32 {
    const UCODE_REV: u32 = 0x8B;
    // SAFETY: remettre à zéro IA32_UCODE_REV est ce que demande le manuel
    // d'Intel avant de relire la révision ; un refus est repris.
    if !unsafe { ecrire_msr_protege(UCODE_REV, 0) } {
        return 0;
    }
    core::arch::x86_64::__cpuid(1);
    lire_msr_protege(UCODE_REV).map_or(0, |v| (v >> 32) as u32)
}

/// Charger le sélecteur nul dans FS efface-t-il sa base
/// (`detect_null_seg_behavior`) ? Les Zen 1 et 2 (familles 0x17 et 0x18)
/// le font sans le dire dans CPUID. On pose une base de 1, on charge le
/// sélecteur nul, on relit la base, puis on remet celle d'avant ; les
/// interruptions coupées, que rien ne voie FS entre-temps.
pub fn selecteur_nul_efface_la_base() -> bool {
    let interruptions = couper_interruptions();
    // SAFETY: FS_BASE existe sur tout processeur 64 bits ; le noyau ne se
    // sert pas de FS, et la base d'avant est remise avant de rétablir les
    // interruptions. Le sélecteur nul se charge toujours dans FS.
    let apres = unsafe {
        let avant = lire_msr(FS_BASE);
        ecrire_msr(FS_BASE, 1);
        asm!("mov fs, {0:e}", in(reg) 0u32, options(nostack, preserves_flags));
        let apres = lire_msr(FS_BASE);
        ecrire_msr(FS_BASE, avant);
        apres
    };
    if interruptions {
        activer_interruptions();
    }
    apres == 0
}

/// arch_prctl(ARCH_SET_FS) : le sélecteur FS du programme à zéro, puis sa
/// base (le `loadseg(FS, 0)` de Linux, « for symmetry with %gs » : sans
/// lui, un sélecteur chargé avant par le programme resterait, et `mov %fs`
/// le lui rendrait). Même condition sur `base` que pour `ecrire_base_fs`.
/// Une bascule entre les deux garde le sélecteur nul (tache.rs le sauve) ;
/// la base écrite ensuite l'est sur le processeur où l'on est alors.
pub fn definir_fs(base: u64) {
    // SAFETY: le sélecteur nul se charge toujours dans FS en mode 64 bits,
    // sans faute ; le noyau ne se sert pas de FS.
    unsafe { asm!("mov fs, {0:x}", in(reg) 0u16, options(nostack, preserves_flags)) };
    ecrire_base_fs(base);
}

/// La base de FS du programme en cours.
pub fn lire_base_fs() -> u64 {
    let (bas, haut): (u32, u32);
    // SAFETY: lecture d'un MSR qui existe, sans effet.
    unsafe { asm!("rdmsr", in("ecx") FS_BASE, out("eax") bas, out("edx") haut, options(nomem, nostack, preserves_flags)) };
    (haut as u64) << 32 | bas as u64
}
