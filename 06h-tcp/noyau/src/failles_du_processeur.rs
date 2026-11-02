//! Les failles connues du processeur (le `cpu_set_bug_bits` de Linux,
//! arch/x86/kernel/cpu/common.c) : la ligne « bugs » de /proc/cpuinfo.
//!
//! Depuis Meltdown et Spectre (2018), Linux tient la liste des processeurs
//! touchés par chaque attaque de l'exécution spéculative : une liste
//! blanche (les familles et modèles épargnés) et une liste noire (ceux qui
//! sont touchés par les failles plus étroites), corrigées par ce que le
//! processeur dit de lui-même dans IA32_ARCH_CAPABILITIES (les bits
//! « *_NO » : « pas touché par... ») et par CPUID. Un défaut ne dit pas
//! qu'une parade est en place : il dit que le processeur en a besoin. Les
//! parades (KPTI pour cpu_meltdown, les barrières...) viendront avec 6n, et
//! liront ces défauts, comme celles de Linux (bugs.c).
//!
//! Les tables sont celles de Linux 6.18.33, dans le même ordre (la première
//! entrée qui convient l'emporte, `x86_match_cpu`).

use crate::drapeaux_du_processeur::{self as d, intel};
use crate::identification::{Contexte, Fabricant, Fiche};

// La liste blanche : ce dont un processeur est épargné.
const NO_SPECULATION: u16 = 1 << 0;
const NO_MELTDOWN: u16 = 1 << 1;
const NO_SSB: u16 = 1 << 2;
const NO_L1TF: u16 = 1 << 3;
const NO_MDS: u16 = 1 << 4;
const MSBDS_ONLY: u16 = 1 << 5;
const NO_SWAPGS: u16 = 1 << 6;
const NO_ITLB_MULTIHIT: u16 = 1 << 7;
const NO_SPECTRE_V2: u16 = 1 << 8;
const NO_MMIO: u16 = 1 << 9;
const NO_EIBRS_PBRSB: u16 = 1 << 10;
const NO_BHI: u16 = 1 << 11;

// La liste noire : ce qui le touche.
const SRBDS: u16 = 1 << 0;
const MMIO: u16 = 1 << 1;
const MMIO_SBDS: u16 = 1 << 2;
const RETBLEED: u16 = 1 << 3;
const SMT_RSB: u16 = 1 << 4;
const SRSO: u16 = 1 << 5;
const GDS: u16 = 1 << 6;
const RFDS: u16 = 1 << 7;
const ITS: u16 = 1 << 8;
const ITS_NATIVE_ONLY: u16 = 1 << 9;
const TSA: u16 = 1 << 10;
const VMSCAPE: u16 = 1 << 11;

// Les bits d'IA32_ARCH_CAPABILITIES (msr-index.h).
const RDCL_NO: u64 = 1 << 0;
const IBRS_ALL: u64 = 1 << 1;
const RSBA: u64 = 1 << 2;
const SSB_NO: u64 = 1 << 4;
const MDS_NO: u64 = 1 << 5;
const PSCHANGE_MC_NO: u64 = 1 << 6;
const TSX_CTRL_MSR: u64 = 1 << 7;
const TAA_NO: u64 = 1 << 8;
const SBDR_SSDP_NO: u64 = 1 << 13;
const FBSDP_NO: u64 = 1 << 14;
const PSDP_NO: u64 = 1 << 15;
const PBRSB_NO: u64 = 1 << 24;
const GDS_NO: u64 = 1 << 26;
const RFDS_NO: u64 = 1 << 27;
const RFDS_CLEAR: u64 = 1 << 28;
const ITS_NO: u64 = 1 << 62;

/// Une entrée de table (`struct x86_cpu_id`) : `None` vaut « n'importe
/// lequel ». Les pas, en masque de bits ; le type d'un cœur hybride d'Intel
/// (0 : n'importe lequel).
struct Entree {
    fabricant: Option<Fabricant>,
    famille: Option<u8>,
    modele: Option<u8>,
    pas: u16,
    type_intel: u8,
    drapeaux: u16,
}

const fn tous(famille: u8, drapeaux: u16) -> Entree {
    Entree { fabricant: None, famille: Some(famille), modele: None, pas: 0xFFFF, type_intel: 0, drapeaux }
}

const fn fabricant(f: Fabricant, famille: Option<u8>, drapeaux: u16) -> Entree {
    Entree { fabricant: Some(f), famille, modele: None, pas: 0xFFFF, type_intel: 0, drapeaux }
}

/// Un modèle d'Intel, ses pas jusqu'à `pas_max` (`X86_MATCH_VFM_STEPS`).
const fn modele(vfm: u16, pas_max: u8, drapeaux: u16) -> Entree {
    Entree {
        fabricant: Some(Fabricant::Intel),
        famille: Some((vfm >> 8) as u8),
        modele: Some(vfm as u8),
        pas: ((1u32 << (pas_max + 1)) - 1) as u16,
        type_intel: 0,
        drapeaux,
    }
}

/// Un modèle d'Intel, tous ses pas.
const fn tout_le_modele(vfm: u16, drapeaux: u16) -> Entree {
    modele(vfm, 15, drapeaux)
}

/// Les cœurs « Atom » d'un modèle hybride (`VULNBL_INTEL_TYPE`).
const fn atomes(vfm: u16, drapeaux: u16) -> Entree {
    Entree { type_intel: 0x20, ..tout_le_modele(vfm, drapeaux) }
}

const BLANCHE: &[Entree] = &[
    tous(4, NO_SPECULATION),
    fabricant(Fabricant::Centaur, Some(5), NO_SPECULATION),
    fabricant(Fabricant::Intel, Some(5), NO_SPECULATION),
    // NSC (5) et Vortex (5, 6) : des processeurs de 32 bits, que nous ne
    // distinguons pas.
    tout_le_modele(intel::TIGERLAKE, NO_MMIO),
    tout_le_modele(intel::TIGERLAKE_L, NO_MMIO),
    tout_le_modele(intel::ALDERLAKE, NO_MMIO),
    tout_le_modele(intel::ALDERLAKE_L, NO_MMIO),
    tout_le_modele(intel::ATOM_SALTWELL, NO_SPECULATION | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::ATOM_SALTWELL_TABLET, NO_SPECULATION | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::ATOM_SALTWELL_MID, NO_SPECULATION | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::ATOM_BONNELL, NO_SPECULATION | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::ATOM_BONNELL_MID, NO_SPECULATION | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::ATOM_SILVERMONT, NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::ATOM_SILVERMONT_D, NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::ATOM_SILVERMONT_MID, NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::ATOM_AIRMONT, NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::XEON_PHI_KNL, NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::XEON_PHI_KNM, NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::CORE_YONAH, NO_SSB),
    tout_le_modele(intel::ATOM_SILVERMONT_MID2, NO_SSB | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT | MSBDS_ONLY),
    tout_le_modele(intel::ATOM_AIRMONT_NP, NO_SSB | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT),
    tout_le_modele(intel::ATOM_GOLDMONT, NO_MDS | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO),
    tout_le_modele(intel::ATOM_GOLDMONT_D, NO_MDS | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO),
    tout_le_modele(intel::ATOM_GOLDMONT_PLUS, NO_MDS | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO | NO_EIBRS_PBRSB),
    tout_le_modele(intel::ATOM_TREMONT, NO_EIBRS_PBRSB),
    tout_le_modele(intel::ATOM_TREMONT_L, NO_EIBRS_PBRSB),
    tout_le_modele(intel::ATOM_TREMONT_D, NO_ITLB_MULTIHIT | NO_EIBRS_PBRSB),
    fabricant(Fabricant::Amd, Some(0x0F), NO_MELTDOWN | NO_SSB | NO_L1TF | NO_MDS | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO | NO_BHI),
    fabricant(Fabricant::Amd, Some(0x10), NO_MELTDOWN | NO_SSB | NO_L1TF | NO_MDS | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO | NO_BHI),
    fabricant(Fabricant::Amd, Some(0x11), NO_MELTDOWN | NO_SSB | NO_L1TF | NO_MDS | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO | NO_BHI),
    fabricant(Fabricant::Amd, Some(0x12), NO_MELTDOWN | NO_SSB | NO_L1TF | NO_MDS | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO | NO_BHI),
    // Toute autre famille d'AMD : après les familles 0x0F à 0x12.
    fabricant(Fabricant::Amd, None, NO_MELTDOWN | NO_L1TF | NO_MDS | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO | NO_EIBRS_PBRSB | NO_BHI),
    fabricant(Fabricant::Hygon, None, NO_MELTDOWN | NO_L1TF | NO_MDS | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO | NO_EIBRS_PBRSB | NO_BHI),
    fabricant(Fabricant::Centaur, Some(7), NO_SPECTRE_V2 | NO_SWAPGS | NO_MMIO | NO_BHI),
    fabricant(Fabricant::Zhaoxin, Some(7), NO_SPECTRE_V2 | NO_SWAPGS | NO_MMIO | NO_BHI),
];

const NOIRE: &[Entree] = &[
    tout_le_modele(intel::SANDYBRIDGE_X, VMSCAPE),
    tout_le_modele(intel::SANDYBRIDGE, VMSCAPE),
    tout_le_modele(intel::IVYBRIDGE_X, VMSCAPE),
    tout_le_modele(intel::IVYBRIDGE, SRBDS | VMSCAPE),
    tout_le_modele(intel::HASWELL, SRBDS | VMSCAPE),
    tout_le_modele(intel::HASWELL_L, SRBDS | VMSCAPE),
    tout_le_modele(intel::HASWELL_G, SRBDS | VMSCAPE),
    tout_le_modele(intel::HASWELL_X, MMIO | VMSCAPE),
    tout_le_modele(intel::BROADWELL_D, MMIO | VMSCAPE),
    tout_le_modele(intel::BROADWELL_X, MMIO | VMSCAPE),
    tout_le_modele(intel::BROADWELL_G, SRBDS | VMSCAPE),
    tout_le_modele(intel::BROADWELL, SRBDS | VMSCAPE),
    modele(intel::SKYLAKE_X, 0x5, MMIO | RETBLEED | GDS | VMSCAPE),
    tout_le_modele(intel::SKYLAKE_X, MMIO | RETBLEED | GDS | ITS | VMSCAPE),
    tout_le_modele(intel::SKYLAKE_L, MMIO | RETBLEED | GDS | SRBDS | VMSCAPE),
    tout_le_modele(intel::SKYLAKE, MMIO | RETBLEED | GDS | SRBDS | VMSCAPE),
    modele(intel::KABYLAKE_L, 0xB, MMIO | RETBLEED | GDS | SRBDS | VMSCAPE),
    tout_le_modele(intel::KABYLAKE_L, MMIO | RETBLEED | GDS | SRBDS | ITS | VMSCAPE),
    modele(intel::KABYLAKE, 0xC, MMIO | RETBLEED | GDS | SRBDS | VMSCAPE),
    tout_le_modele(intel::KABYLAKE, MMIO | RETBLEED | GDS | SRBDS | ITS | VMSCAPE),
    tout_le_modele(intel::CANNONLAKE_L, RETBLEED | VMSCAPE),
    tout_le_modele(intel::ICELAKE_L, MMIO | MMIO_SBDS | RETBLEED | GDS | ITS | ITS_NATIVE_ONLY),
    tout_le_modele(intel::ICELAKE_D, MMIO | GDS | ITS | ITS_NATIVE_ONLY),
    tout_le_modele(intel::ICELAKE_X, MMIO | GDS | ITS | ITS_NATIVE_ONLY),
    tout_le_modele(intel::COMETLAKE, MMIO | MMIO_SBDS | RETBLEED | GDS | ITS | VMSCAPE),
    modele(intel::COMETLAKE_L, 0x0, MMIO | RETBLEED | ITS | VMSCAPE),
    tout_le_modele(intel::COMETLAKE_L, MMIO | MMIO_SBDS | RETBLEED | GDS | ITS | VMSCAPE),
    tout_le_modele(intel::TIGERLAKE_L, GDS | ITS | ITS_NATIVE_ONLY),
    tout_le_modele(intel::TIGERLAKE, GDS | ITS | ITS_NATIVE_ONLY),
    tout_le_modele(intel::LAKEFIELD, MMIO | MMIO_SBDS | RETBLEED),
    tout_le_modele(intel::ROCKETLAKE, MMIO | RETBLEED | GDS | ITS | ITS_NATIVE_ONLY),
    atomes(intel::ALDERLAKE, RFDS | VMSCAPE),
    tout_le_modele(intel::ALDERLAKE, VMSCAPE),
    tout_le_modele(intel::ALDERLAKE_L, RFDS | VMSCAPE),
    atomes(intel::RAPTORLAKE, RFDS | VMSCAPE),
    tout_le_modele(intel::RAPTORLAKE, VMSCAPE),
    tout_le_modele(intel::RAPTORLAKE_P, RFDS | VMSCAPE),
    tout_le_modele(intel::RAPTORLAKE_S, RFDS | VMSCAPE),
    tout_le_modele(intel::METEORLAKE_L, VMSCAPE),
    tout_le_modele(intel::ARROWLAKE_H, VMSCAPE),
    tout_le_modele(intel::ARROWLAKE, VMSCAPE),
    tout_le_modele(intel::ARROWLAKE_U, VMSCAPE),
    tout_le_modele(intel::LUNARLAKE_M, VMSCAPE),
    tout_le_modele(intel::SAPPHIRERAPIDS_X, VMSCAPE),
    tout_le_modele(intel::GRANITERAPIDS_X, VMSCAPE),
    tout_le_modele(intel::EMERALDRAPIDS_X, VMSCAPE),
    tout_le_modele(intel::ATOM_GRACEMONT, RFDS | VMSCAPE),
    tout_le_modele(intel::ATOM_TREMONT, MMIO | MMIO_SBDS | RFDS),
    tout_le_modele(intel::ATOM_TREMONT_D, MMIO | RFDS),
    tout_le_modele(intel::ATOM_TREMONT_L, MMIO | MMIO_SBDS | RFDS),
    tout_le_modele(intel::ATOM_GOLDMONT, RFDS),
    tout_le_modele(intel::ATOM_GOLDMONT_D, RFDS),
    tout_le_modele(intel::ATOM_GOLDMONT_PLUS, RFDS),
    tout_le_modele(intel::ATOM_CRESTMONT_X, VMSCAPE),
    fabricant(Fabricant::Amd, Some(0x15), RETBLEED),
    fabricant(Fabricant::Amd, Some(0x16), RETBLEED),
    fabricant(Fabricant::Amd, Some(0x17), RETBLEED | SMT_RSB | SRSO | VMSCAPE),
    fabricant(Fabricant::Hygon, Some(0x18), RETBLEED | SMT_RSB | SRSO | VMSCAPE),
    fabricant(Fabricant::Amd, Some(0x19), SRSO | TSA | VMSCAPE),
    fabricant(Fabricant::Amd, Some(0x1A), SRSO | VMSCAPE),
];

/// La première entrée de `table` qui convient au processeur
/// (`x86_match_cpu`).
fn trouver<'a>(table: &'a [Entree], f: &Fiche) -> Option<&'a Entree> {
    table.iter().find(|e| {
        e.fabricant.is_none_or(|v| v == f.fabricant)
            && e.famille.is_none_or(|v| v == f.famille)
            && e.modele.is_none_or(|v| v == f.modele)
            && e.pas & 1 << f.pas != 0
            && (e.type_intel == 0 || e.type_intel == f.type_intel)
    })
}

/// `cpu_matches` : l'entrée trouvée a-t-elle l'un des `drapeaux` ?
fn dans(table: &[Entree], f: &Fiche, drapeaux: u16) -> bool {
    trouver(table, f).is_some_and(|e| e.drapeaux & drapeaux != 0)
}

/// `cpu_has_old_microcode` : un Intel dont le microcode est plus ancien que
/// le dernier publié (un hyperviseur ment sur la révision : pas sous lui).
fn microcode_perime(f: &Fiche) -> bool {
    let Some(&(_, _, _, revision)) = d::MICROCODE_INTEL
        .iter()
        .find(|&&(fa, m, pas, _)| f.fabricant == Fabricant::Intel && (fa, m) == (f.famille, f.modele) && pas & 1 << f.pas != 0)
    else {
        return false;
    };
    !f.a(d::HYPERVISOR) && (f.microcode & 1 << 31 != 0 || f.microcode < revision)
}

/// Les défauts du premier processeur, pour tous (`cpu_set_bug_bits`).
pub fn poser_les_defauts(c: &mut Contexte) {
    let f = c.f;
    let arch = if f.a(d::ARCH_CAPABILITIES) { crate::cpu::lire_msr_protege(0x10A).unwrap_or(0) } else { 0 };
    let blanche = |drapeaux| dans(BLANCHE, &f, drapeaux);
    let noire = |drapeaux| dans(NOIRE, &f, drapeaux);
    if microcode_perime(&f) {
        c.forcer(d::BUG_OLD_MICROCODE);
    }
    if !blanche(NO_ITLB_MULTIHIT) && arch & PSCHANGE_MC_NO == 0 {
        c.forcer(d::BUG_ITLB_MULTIHIT);
    }
    if blanche(NO_SPECULATION) {
        return;
    }
    c.forcer(d::BUG_SPECTRE_V1);
    if !blanche(NO_SPECTRE_V2) {
        c.forcer(d::BUG_SPECTRE_V2);
        c.forcer(d::BUG_SPECTRE_V2_USER);
    }
    if !blanche(NO_SSB) && arch & SSB_NO == 0 && !f.a(d::AMD_SSB_NO) {
        c.forcer(d::BUG_SPEC_STORE_BYPASS);
    }
    // L'AutoIBRS d'AMD vaut l'eIBRS d'Intel (pas avec SEV-SNP).
    if arch & IBRS_ALL != 0 || (f.a(d::AUTOIBRS) && !f.a(d::SEV_SNP)) {
        c.forcer(d::IBRS_ENHANCED);
        if !blanche(NO_EIBRS_PBRSB) && arch & PBRSB_NO == 0 {
            c.forcer(d::BUG_EIBRS_PBRSB);
        }
    }
    if !blanche(NO_MDS) && arch & MDS_NO == 0 {
        c.forcer(d::BUG_MDS);
        if blanche(MSBDS_ONLY) {
            c.forcer(d::BUG_MSBDS_ONLY);
        }
    }
    if !blanche(NO_SWAPGS) {
        c.forcer(d::BUG_SWAPGS);
    }
    if arch & TAA_NO == 0 && (f.a(d::RTM) || arch & TSX_CTRL_MSR != 0) {
        c.forcer(d::BUG_TAA);
    }
    if (f.a(d::RDRAND) || f.a(d::RDSEED)) && noire(SRBDS | MMIO_SBDS) {
        c.forcer(d::BUG_SRBDS);
    }
    let immunise_mmio = arch & FBSDP_NO != 0 && arch & PSDP_NO != 0 && arch & SBDR_SSDP_NO != 0;
    if !immunise_mmio && noire(MMIO) {
        c.forcer(d::BUG_MMIO_STALE_DATA);
    }
    if !f.a(d::BTC_NO) && (noire(RETBLEED) || arch & RSBA != 0) {
        c.forcer(d::BUG_RETBLEED);
    }
    if noire(SMT_RSB) {
        c.forcer(d::BUG_SMT_RSB);
    }
    if !f.a(d::SRSO_NO) && noire(SRSO) {
        c.forcer(d::BUG_SRSO);
    }
    // Sous un hyperviseur, GDS ne vaut qu'avec AVX (le seul moyen d'en
    // couper l'instruction est d'ôter AVX de XCR0).
    if noire(GDS) && arch & GDS_NO == 0 && f.a(d::AVX) {
        c.forcer(d::BUG_GDS);
    }
    // `vulnerable_to_rfds` : l'immunité d'abord, puis ce qu'un hyperviseur
    // annonce, puis la liste.
    if arch & RFDS_NO == 0 && (arch & RFDS_CLEAR != 0 || noire(RFDS)) {
        c.forcer(d::BUG_RFDS);
    }
    // Les Intel à eIBRS sont touchés par BHI ; sous un hyperviseur, l'eIBRS
    // peut être caché : touché par prudence.
    if !blanche(NO_BHI) && (c.f.a(d::IBRS_ENHANCED) || f.a(d::HYPERVISOR)) {
        c.forcer(d::BUG_BHI);
    }
    if f.a(d::AMD_IBPB) && !f.a(d::AMD_IBPB_RET) {
        c.forcer(d::BUG_IBPB_NO_RET);
    }
    // `vulnerable_to_its` : un Intel sans BHI_CTRL ; sous un hyperviseur qui
    // ne dit pas ITS_NO, l'invité peut tourner sur un processeur touché.
    let its = arch & ITS_NO == 0
        && f.fabricant == Fabricant::Intel
        && !f.a(d::BHI_CTRL)
        && (f.a(d::HYPERVISOR) || noire(ITS));
    if its {
        c.forcer(d::BUG_ITS);
        if noire(ITS_NATIVE_ONLY) {
            c.forcer(d::BUG_ITS_NATIVE_ONLY);
        }
    }
    if f.fabricant == Fabricant::Amd
        && (!c.f.a(d::TSA_SQ_NO) || !c.f.a(d::TSA_L1_NO))
        && (noire(TSA) || (f.a(d::HYPERVISOR) && c.f.a(d::ZEN)))
    {
        c.forcer(d::BUG_TSA);
    }
    // Seulement hors d'un hyperviseur : un hyperviseur imbriqué se protège
    // lui-même de ses invités.
    if noire(VMSCAPE) && !f.a(d::HYPERVISOR) {
        c.forcer(d::BUG_VMSCAPE);
    }
    if blanche(NO_MELTDOWN) || arch & RDCL_NO != 0 {
        return;
    }
    c.forcer(d::BUG_CPU_MELTDOWN);
    if blanche(NO_L1TF) {
        return;
    }
    c.forcer(d::BUG_L1TF);
}
