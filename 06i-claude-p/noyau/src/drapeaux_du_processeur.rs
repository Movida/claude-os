//! Les tables du processeur, tirées des en-têtes de Linux 6.18.33 par
//! `outils/tables-du-processeur.py` (le mkcapflags.sh de Linux) : NE PAS
//! MODIFIER À LA MAIN, refaire le fichier.
//!
//! - les capacités (`X86_FEATURE_*` de cpufeatures.h) : un numéro de bit,
//!   `mot * 32 + bit`, dans les mots de capacités de Linux (chacun est un
//!   registre d'une feuille de CPUID, ou un mot « défini par Linux ») ;
//! - les défauts (`X86_BUG_*`), numérotés après les capacités ;
//! - les noms que montre /proc/cpuinfo (ceux entre guillemets) ;
//! - les dépendances (cpuid-deps.c), les capacités éparses (scattered.c),
//!   les capacités de VMX (vmxfeatures.h), les modèles d'Intel
//!   (intel-family.h) et leur dernier microcode (intel-ucode-defs.h).
//!
//! La table entière, comme l'en-tête : une constante pour chaque bit, même
//! ceux qu'aucun code n'interroge (d'où `allow(dead_code)`).
#![allow(dead_code)]

/// Le nombre de mots de capacités (NCAPINTS) et de défauts (NBUGINTS).
pub const MOTS_CAPACITES: usize = 22;
pub const MOTS_DEFAUTS: usize = 2;
/// Le nombre de mots des capacités de VMX (NVMXINTS).
pub const MOTS_VMX: usize = 5;

// Les capacités.
pub const FPU: u16 = 0 * 32 + 0;
pub const VME: u16 = 0 * 32 + 1;
pub const DE: u16 = 0 * 32 + 2;
pub const PSE: u16 = 0 * 32 + 3;
pub const TSC: u16 = 0 * 32 + 4;
pub const MSR: u16 = 0 * 32 + 5;
pub const PAE: u16 = 0 * 32 + 6;
pub const MCE: u16 = 0 * 32 + 7;
pub const CX8: u16 = 0 * 32 + 8;
pub const APIC: u16 = 0 * 32 + 9;
pub const SEP: u16 = 0 * 32 + 11;
pub const MTRR: u16 = 0 * 32 + 12;
pub const PGE: u16 = 0 * 32 + 13;
pub const MCA: u16 = 0 * 32 + 14;
pub const CMOV: u16 = 0 * 32 + 15;
pub const PAT: u16 = 0 * 32 + 16;
pub const PSE36: u16 = 0 * 32 + 17;
pub const PN: u16 = 0 * 32 + 18;
pub const CLFLUSH: u16 = 0 * 32 + 19;
pub const DS: u16 = 0 * 32 + 21;
pub const ACPI: u16 = 0 * 32 + 22;
pub const MMX: u16 = 0 * 32 + 23;
pub const FXSR: u16 = 0 * 32 + 24;
pub const XMM: u16 = 0 * 32 + 25;
pub const XMM2: u16 = 0 * 32 + 26;
pub const SELFSNOOP: u16 = 0 * 32 + 27;
pub const HT: u16 = 0 * 32 + 28;
pub const ACC: u16 = 0 * 32 + 29;
pub const IA64: u16 = 0 * 32 + 30;
pub const PBE: u16 = 0 * 32 + 31;
pub const SYSCALL: u16 = 1 * 32 + 11;
pub const MP: u16 = 1 * 32 + 19;
pub const NX: u16 = 1 * 32 + 20;
pub const MMXEXT: u16 = 1 * 32 + 22;
pub const FXSR_OPT: u16 = 1 * 32 + 25;
pub const GBPAGES: u16 = 1 * 32 + 26;
pub const RDTSCP: u16 = 1 * 32 + 27;
pub const LM: u16 = 1 * 32 + 29;
pub const _3DNOWEXT: u16 = 1 * 32 + 30;
pub const _3DNOW: u16 = 1 * 32 + 31;
pub const RECOVERY: u16 = 2 * 32 + 0;
pub const LONGRUN: u16 = 2 * 32 + 1;
pub const LRTI: u16 = 2 * 32 + 3;
pub const CXMMX: u16 = 3 * 32 + 0;
pub const K6_MTRR: u16 = 3 * 32 + 1;
pub const CYRIX_ARR: u16 = 3 * 32 + 2;
pub const CENTAUR_MCR: u16 = 3 * 32 + 3;
pub const K8: u16 = 3 * 32 + 4;
pub const ZEN5: u16 = 3 * 32 + 5;
pub const ZEN6: u16 = 3 * 32 + 6;
pub const CONSTANT_TSC: u16 = 3 * 32 + 8;
pub const UP: u16 = 3 * 32 + 9;
pub const ART: u16 = 3 * 32 + 10;
pub const ARCH_PERFMON: u16 = 3 * 32 + 11;
pub const PEBS: u16 = 3 * 32 + 12;
pub const BTS: u16 = 3 * 32 + 13;
pub const SYSCALL32: u16 = 3 * 32 + 14;
pub const SYSENTER32: u16 = 3 * 32 + 15;
pub const REP_GOOD: u16 = 3 * 32 + 16;
pub const AMD_LBR_V2: u16 = 3 * 32 + 17;
pub const CLEAR_CPU_BUF: u16 = 3 * 32 + 18;
pub const ACC_POWER: u16 = 3 * 32 + 19;
pub const NOPL: u16 = 3 * 32 + 20;
pub const ALWAYS: u16 = 3 * 32 + 21;
pub const XTOPOLOGY: u16 = 3 * 32 + 22;
pub const TSC_RELIABLE: u16 = 3 * 32 + 23;
pub const NONSTOP_TSC: u16 = 3 * 32 + 24;
pub const CPUID: u16 = 3 * 32 + 25;
pub const EXTD_APICID: u16 = 3 * 32 + 26;
pub const AMD_DCM: u16 = 3 * 32 + 27;
pub const APERFMPERF: u16 = 3 * 32 + 28;
pub const RAPL: u16 = 3 * 32 + 29;
pub const NONSTOP_TSC_S3: u16 = 3 * 32 + 30;
pub const TSC_KNOWN_FREQ: u16 = 3 * 32 + 31;
pub const XMM3: u16 = 4 * 32 + 0;
pub const PCLMULQDQ: u16 = 4 * 32 + 1;
pub const DTES64: u16 = 4 * 32 + 2;
pub const MWAIT: u16 = 4 * 32 + 3;
pub const DSCPL: u16 = 4 * 32 + 4;
pub const VMX: u16 = 4 * 32 + 5;
pub const SMX: u16 = 4 * 32 + 6;
pub const EST: u16 = 4 * 32 + 7;
pub const TM2: u16 = 4 * 32 + 8;
pub const SSSE3: u16 = 4 * 32 + 9;
pub const CID: u16 = 4 * 32 + 10;
pub const SDBG: u16 = 4 * 32 + 11;
pub const FMA: u16 = 4 * 32 + 12;
pub const CX16: u16 = 4 * 32 + 13;
pub const XTPR: u16 = 4 * 32 + 14;
pub const PDCM: u16 = 4 * 32 + 15;
pub const PCID: u16 = 4 * 32 + 17;
pub const DCA: u16 = 4 * 32 + 18;
pub const XMM4_1: u16 = 4 * 32 + 19;
pub const XMM4_2: u16 = 4 * 32 + 20;
pub const X2APIC: u16 = 4 * 32 + 21;
pub const MOVBE: u16 = 4 * 32 + 22;
pub const POPCNT: u16 = 4 * 32 + 23;
pub const TSC_DEADLINE_TIMER: u16 = 4 * 32 + 24;
pub const AES: u16 = 4 * 32 + 25;
pub const XSAVE: u16 = 4 * 32 + 26;
pub const OSXSAVE: u16 = 4 * 32 + 27;
pub const AVX: u16 = 4 * 32 + 28;
pub const F16C: u16 = 4 * 32 + 29;
pub const RDRAND: u16 = 4 * 32 + 30;
pub const HYPERVISOR: u16 = 4 * 32 + 31;
pub const XSTORE: u16 = 5 * 32 + 2;
pub const XSTORE_EN: u16 = 5 * 32 + 3;
pub const XCRYPT: u16 = 5 * 32 + 6;
pub const XCRYPT_EN: u16 = 5 * 32 + 7;
pub const ACE2: u16 = 5 * 32 + 8;
pub const ACE2_EN: u16 = 5 * 32 + 9;
pub const PHE: u16 = 5 * 32 + 10;
pub const PHE_EN: u16 = 5 * 32 + 11;
pub const PMM: u16 = 5 * 32 + 12;
pub const PMM_EN: u16 = 5 * 32 + 13;
pub const LAHF_LM: u16 = 6 * 32 + 0;
pub const CMP_LEGACY: u16 = 6 * 32 + 1;
pub const SVM: u16 = 6 * 32 + 2;
pub const EXTAPIC: u16 = 6 * 32 + 3;
pub const CR8_LEGACY: u16 = 6 * 32 + 4;
pub const ABM: u16 = 6 * 32 + 5;
pub const SSE4A: u16 = 6 * 32 + 6;
pub const MISALIGNSSE: u16 = 6 * 32 + 7;
pub const _3DNOWPREFETCH: u16 = 6 * 32 + 8;
pub const OSVW: u16 = 6 * 32 + 9;
pub const IBS: u16 = 6 * 32 + 10;
pub const XOP: u16 = 6 * 32 + 11;
pub const SKINIT: u16 = 6 * 32 + 12;
pub const WDT: u16 = 6 * 32 + 13;
pub const LWP: u16 = 6 * 32 + 15;
pub const FMA4: u16 = 6 * 32 + 16;
pub const TCE: u16 = 6 * 32 + 17;
pub const NODEID_MSR: u16 = 6 * 32 + 19;
pub const TBM: u16 = 6 * 32 + 21;
pub const TOPOEXT: u16 = 6 * 32 + 22;
pub const PERFCTR_CORE: u16 = 6 * 32 + 23;
pub const PERFCTR_NB: u16 = 6 * 32 + 24;
pub const BPEXT: u16 = 6 * 32 + 26;
pub const PTSC: u16 = 6 * 32 + 27;
pub const PERFCTR_LLC: u16 = 6 * 32 + 28;
pub const MWAITX: u16 = 6 * 32 + 29;
pub const RING3MWAIT: u16 = 7 * 32 + 0;
pub const CPUID_FAULT: u16 = 7 * 32 + 1;
pub const CPB: u16 = 7 * 32 + 2;
pub const EPB: u16 = 7 * 32 + 3;
pub const CAT_L3: u16 = 7 * 32 + 4;
pub const CAT_L2: u16 = 7 * 32 + 5;
pub const CDP_L3: u16 = 7 * 32 + 6;
pub const TDX_HOST_PLATFORM: u16 = 7 * 32 + 7;
pub const HW_PSTATE: u16 = 7 * 32 + 8;
pub const PROC_FEEDBACK: u16 = 7 * 32 + 9;
pub const XCOMPACTED: u16 = 7 * 32 + 10;
pub const PTI: u16 = 7 * 32 + 11;
pub const KERNEL_IBRS: u16 = 7 * 32 + 12;
pub const RSB_VMEXIT: u16 = 7 * 32 + 13;
pub const INTEL_PPIN: u16 = 7 * 32 + 14;
pub const CDP_L2: u16 = 7 * 32 + 15;
pub const MSR_SPEC_CTRL: u16 = 7 * 32 + 16;
pub const SSBD: u16 = 7 * 32 + 17;
pub const MBA: u16 = 7 * 32 + 18;
pub const RSB_CTXSW: u16 = 7 * 32 + 19;
pub const PERFMON_V2: u16 = 7 * 32 + 20;
pub const USE_IBRS_FW: u16 = 7 * 32 + 22;
pub const SPEC_STORE_BYPASS_DISABLE: u16 = 7 * 32 + 23;
pub const LS_CFG_SSBD: u16 = 7 * 32 + 24;
pub const IBRS: u16 = 7 * 32 + 25;
pub const IBPB: u16 = 7 * 32 + 26;
pub const STIBP: u16 = 7 * 32 + 27;
pub const ZEN: u16 = 7 * 32 + 28;
pub const L1TF_PTEINV: u16 = 7 * 32 + 29;
pub const IBRS_ENHANCED: u16 = 7 * 32 + 30;
pub const MSR_IA32_FEAT_CTL: u16 = 7 * 32 + 31;
pub const TPR_SHADOW: u16 = 8 * 32 + 0;
pub const FLEXPRIORITY: u16 = 8 * 32 + 1;
pub const EPT: u16 = 8 * 32 + 2;
pub const VPID: u16 = 8 * 32 + 3;
pub const COHERENCY_SFW_NO: u16 = 8 * 32 + 4;
pub const VMMCALL: u16 = 8 * 32 + 15;
pub const XENPV: u16 = 8 * 32 + 16;
pub const EPT_AD: u16 = 8 * 32 + 17;
pub const VMCALL: u16 = 8 * 32 + 18;
pub const VMW_VMMCALL: u16 = 8 * 32 + 19;
pub const PVUNLOCK: u16 = 8 * 32 + 20;
pub const VCPUPREEMPT: u16 = 8 * 32 + 21;
pub const TDX_GUEST: u16 = 8 * 32 + 22;
pub const FSGSBASE: u16 = 9 * 32 + 0;
pub const TSC_ADJUST: u16 = 9 * 32 + 1;
pub const SGX: u16 = 9 * 32 + 2;
pub const BMI1: u16 = 9 * 32 + 3;
pub const HLE: u16 = 9 * 32 + 4;
pub const AVX2: u16 = 9 * 32 + 5;
pub const FDP_EXCPTN_ONLY: u16 = 9 * 32 + 6;
pub const SMEP: u16 = 9 * 32 + 7;
pub const BMI2: u16 = 9 * 32 + 8;
pub const ERMS: u16 = 9 * 32 + 9;
pub const INVPCID: u16 = 9 * 32 + 10;
pub const RTM: u16 = 9 * 32 + 11;
pub const CQM: u16 = 9 * 32 + 12;
pub const ZERO_FCS_FDS: u16 = 9 * 32 + 13;
pub const MPX: u16 = 9 * 32 + 14;
pub const RDT_A: u16 = 9 * 32 + 15;
pub const AVX512F: u16 = 9 * 32 + 16;
pub const AVX512DQ: u16 = 9 * 32 + 17;
pub const RDSEED: u16 = 9 * 32 + 18;
pub const ADX: u16 = 9 * 32 + 19;
pub const SMAP: u16 = 9 * 32 + 20;
pub const AVX512IFMA: u16 = 9 * 32 + 21;
pub const CLFLUSHOPT: u16 = 9 * 32 + 23;
pub const CLWB: u16 = 9 * 32 + 24;
pub const INTEL_PT: u16 = 9 * 32 + 25;
pub const AVX512PF: u16 = 9 * 32 + 26;
pub const AVX512ER: u16 = 9 * 32 + 27;
pub const AVX512CD: u16 = 9 * 32 + 28;
pub const SHA_NI: u16 = 9 * 32 + 29;
pub const AVX512BW: u16 = 9 * 32 + 30;
pub const AVX512VL: u16 = 9 * 32 + 31;
pub const XSAVEOPT: u16 = 10 * 32 + 0;
pub const XSAVEC: u16 = 10 * 32 + 1;
pub const XGETBV1: u16 = 10 * 32 + 2;
pub const XSAVES: u16 = 10 * 32 + 3;
pub const XFD: u16 = 10 * 32 + 4;
pub const CQM_LLC: u16 = 11 * 32 + 0;
pub const CQM_OCCUP_LLC: u16 = 11 * 32 + 1;
pub const CQM_MBM_TOTAL: u16 = 11 * 32 + 2;
pub const CQM_MBM_LOCAL: u16 = 11 * 32 + 3;
pub const FENCE_SWAPGS_USER: u16 = 11 * 32 + 4;
pub const FENCE_SWAPGS_KERNEL: u16 = 11 * 32 + 5;
pub const SPLIT_LOCK_DETECT: u16 = 11 * 32 + 6;
pub const PER_THREAD_MBA: u16 = 11 * 32 + 7;
pub const SGX1: u16 = 11 * 32 + 8;
pub const SGX2: u16 = 11 * 32 + 9;
pub const ENTRY_IBPB: u16 = 11 * 32 + 10;
pub const RRSBA_CTRL: u16 = 11 * 32 + 11;
pub const RETPOLINE: u16 = 11 * 32 + 12;
pub const RETPOLINE_LFENCE: u16 = 11 * 32 + 13;
pub const RETHUNK: u16 = 11 * 32 + 14;
pub const UNRET: u16 = 11 * 32 + 15;
pub const USE_IBPB_FW: u16 = 11 * 32 + 16;
pub const RSB_VMEXIT_LITE: u16 = 11 * 32 + 17;
pub const SGX_EDECCSSA: u16 = 11 * 32 + 18;
pub const CALL_DEPTH: u16 = 11 * 32 + 19;
pub const MSR_TSX_CTRL: u16 = 11 * 32 + 20;
pub const SMBA: u16 = 11 * 32 + 21;
pub const BMEC: u16 = 11 * 32 + 22;
pub const USER_SHSTK: u16 = 11 * 32 + 23;
pub const SRSO: u16 = 11 * 32 + 24;
pub const SRSO_ALIAS: u16 = 11 * 32 + 25;
pub const IBPB_ON_VMEXIT: u16 = 11 * 32 + 26;
pub const APIC_MSRS_FENCE: u16 = 11 * 32 + 27;
pub const ZEN2: u16 = 11 * 32 + 28;
pub const ZEN3: u16 = 11 * 32 + 29;
pub const ZEN4: u16 = 11 * 32 + 30;
pub const ZEN1: u16 = 11 * 32 + 31;
pub const SHA512: u16 = 12 * 32 + 0;
pub const SM3: u16 = 12 * 32 + 1;
pub const SM4: u16 = 12 * 32 + 2;
pub const AVX_VNNI: u16 = 12 * 32 + 4;
pub const AVX512_BF16: u16 = 12 * 32 + 5;
pub const CMPCCXADD: u16 = 12 * 32 + 7;
pub const ARCH_PERFMON_EXT: u16 = 12 * 32 + 8;
pub const FZRM: u16 = 12 * 32 + 10;
pub const FSRS: u16 = 12 * 32 + 11;
pub const FSRC: u16 = 12 * 32 + 12;
pub const FRED: u16 = 12 * 32 + 17;
pub const LKGS: u16 = 12 * 32 + 18;
pub const WRMSRNS: u16 = 12 * 32 + 19;
pub const AMX_FP16: u16 = 12 * 32 + 21;
pub const AVX_IFMA: u16 = 12 * 32 + 23;
pub const LAM: u16 = 12 * 32 + 26;
pub const CLZERO: u16 = 13 * 32 + 0;
pub const IRPERF: u16 = 13 * 32 + 1;
pub const XSAVEERPTR: u16 = 13 * 32 + 2;
pub const INVLPGB: u16 = 13 * 32 + 3;
pub const RDPRU: u16 = 13 * 32 + 4;
pub const WBNOINVD: u16 = 13 * 32 + 9;
pub const AMD_IBPB: u16 = 13 * 32 + 12;
pub const AMD_IBRS: u16 = 13 * 32 + 14;
pub const AMD_STIBP: u16 = 13 * 32 + 15;
pub const AMD_STIBP_ALWAYS_ON: u16 = 13 * 32 + 17;
pub const AMD_IBRS_SAME_MODE: u16 = 13 * 32 + 19;
pub const AMD_PPIN: u16 = 13 * 32 + 23;
pub const AMD_SSBD: u16 = 13 * 32 + 24;
pub const VIRT_SSBD: u16 = 13 * 32 + 25;
pub const AMD_SSB_NO: u16 = 13 * 32 + 26;
pub const CPPC: u16 = 13 * 32 + 27;
pub const AMD_PSFD: u16 = 13 * 32 + 28;
pub const BTC_NO: u16 = 13 * 32 + 29;
pub const AMD_IBPB_RET: u16 = 13 * 32 + 30;
pub const BRS: u16 = 13 * 32 + 31;
pub const DTHERM: u16 = 14 * 32 + 0;
pub const IDA: u16 = 14 * 32 + 1;
pub const ARAT: u16 = 14 * 32 + 2;
pub const PLN: u16 = 14 * 32 + 4;
pub const PTS: u16 = 14 * 32 + 6;
pub const HWP: u16 = 14 * 32 + 7;
pub const HWP_NOTIFY: u16 = 14 * 32 + 8;
pub const HWP_ACT_WINDOW: u16 = 14 * 32 + 9;
pub const HWP_EPP: u16 = 14 * 32 + 10;
pub const HWP_PKG_REQ: u16 = 14 * 32 + 11;
pub const HWP_HIGHEST_PERF_CHANGE: u16 = 14 * 32 + 15;
pub const HFI: u16 = 14 * 32 + 19;
pub const NPT: u16 = 15 * 32 + 0;
pub const LBRV: u16 = 15 * 32 + 1;
pub const SVML: u16 = 15 * 32 + 2;
pub const NRIPS: u16 = 15 * 32 + 3;
pub const TSCRATEMSR: u16 = 15 * 32 + 4;
pub const VMCBCLEAN: u16 = 15 * 32 + 5;
pub const FLUSHBYASID: u16 = 15 * 32 + 6;
pub const DECODEASSISTS: u16 = 15 * 32 + 7;
pub const PAUSEFILTER: u16 = 15 * 32 + 10;
pub const PFTHRESHOLD: u16 = 15 * 32 + 12;
pub const AVIC: u16 = 15 * 32 + 13;
pub const V_VMSAVE_VMLOAD: u16 = 15 * 32 + 15;
pub const VGIF: u16 = 15 * 32 + 16;
pub const X2AVIC: u16 = 15 * 32 + 18;
pub const V_SPEC_CTRL: u16 = 15 * 32 + 20;
pub const VNMI: u16 = 15 * 32 + 25;
pub const SVME_ADDR_CHK: u16 = 15 * 32 + 28;
pub const BUS_LOCK_THRESHOLD: u16 = 15 * 32 + 29;
pub const IDLE_HLT: u16 = 15 * 32 + 30;
pub const AVX512VBMI: u16 = 16 * 32 + 1;
pub const UMIP: u16 = 16 * 32 + 2;
pub const PKU: u16 = 16 * 32 + 3;
pub const OSPKE: u16 = 16 * 32 + 4;
pub const WAITPKG: u16 = 16 * 32 + 5;
pub const AVX512_VBMI2: u16 = 16 * 32 + 6;
pub const SHSTK: u16 = 16 * 32 + 7;
pub const GFNI: u16 = 16 * 32 + 8;
pub const VAES: u16 = 16 * 32 + 9;
pub const VPCLMULQDQ: u16 = 16 * 32 + 10;
pub const AVX512_VNNI: u16 = 16 * 32 + 11;
pub const AVX512_BITALG: u16 = 16 * 32 + 12;
pub const TME: u16 = 16 * 32 + 13;
pub const AVX512_VPOPCNTDQ: u16 = 16 * 32 + 14;
pub const LA57: u16 = 16 * 32 + 16;
pub const RDPID: u16 = 16 * 32 + 22;
pub const BUS_LOCK_DETECT: u16 = 16 * 32 + 24;
pub const CLDEMOTE: u16 = 16 * 32 + 25;
pub const MOVDIRI: u16 = 16 * 32 + 27;
pub const MOVDIR64B: u16 = 16 * 32 + 28;
pub const ENQCMD: u16 = 16 * 32 + 29;
pub const SGX_LC: u16 = 16 * 32 + 30;
pub const OVERFLOW_RECOV: u16 = 17 * 32 + 0;
pub const SUCCOR: u16 = 17 * 32 + 1;
pub const SMCA: u16 = 17 * 32 + 3;
pub const AVX512_4VNNIW: u16 = 18 * 32 + 2;
pub const AVX512_4FMAPS: u16 = 18 * 32 + 3;
pub const FSRM: u16 = 18 * 32 + 4;
pub const AVX512_VP2INTERSECT: u16 = 18 * 32 + 8;
pub const SRBDS_CTRL: u16 = 18 * 32 + 9;
pub const MD_CLEAR: u16 = 18 * 32 + 10;
pub const RTM_ALWAYS_ABORT: u16 = 18 * 32 + 11;
pub const TSX_FORCE_ABORT: u16 = 18 * 32 + 13;
pub const SERIALIZE: u16 = 18 * 32 + 14;
pub const HYBRID_CPU: u16 = 18 * 32 + 15;
pub const TSXLDTRK: u16 = 18 * 32 + 16;
pub const PCONFIG: u16 = 18 * 32 + 18;
pub const ARCH_LBR: u16 = 18 * 32 + 19;
pub const IBT: u16 = 18 * 32 + 20;
pub const AMX_BF16: u16 = 18 * 32 + 22;
pub const AVX512_FP16: u16 = 18 * 32 + 23;
pub const AMX_TILE: u16 = 18 * 32 + 24;
pub const AMX_INT8: u16 = 18 * 32 + 25;
pub const SPEC_CTRL: u16 = 18 * 32 + 26;
pub const INTEL_STIBP: u16 = 18 * 32 + 27;
pub const FLUSH_L1D: u16 = 18 * 32 + 28;
pub const ARCH_CAPABILITIES: u16 = 18 * 32 + 29;
pub const CORE_CAPABILITIES: u16 = 18 * 32 + 30;
pub const SPEC_CTRL_SSBD: u16 = 18 * 32 + 31;
pub const SME: u16 = 19 * 32 + 0;
pub const SEV: u16 = 19 * 32 + 1;
pub const VM_PAGE_FLUSH: u16 = 19 * 32 + 2;
pub const SEV_ES: u16 = 19 * 32 + 3;
pub const SEV_SNP: u16 = 19 * 32 + 4;
pub const SNP_SECURE_TSC: u16 = 19 * 32 + 8;
pub const V_TSC_AUX: u16 = 19 * 32 + 9;
pub const SME_COHERENT: u16 = 19 * 32 + 10;
pub const DEBUG_SWAP: u16 = 19 * 32 + 14;
pub const RMPREAD: u16 = 19 * 32 + 21;
pub const SEGMENTED_RMP: u16 = 19 * 32 + 23;
pub const ALLOWED_SEV_FEATURES: u16 = 19 * 32 + 27;
pub const SVSM: u16 = 19 * 32 + 28;
pub const HV_INUSE_WR_ALLOWED: u16 = 19 * 32 + 30;
pub const NO_NESTED_DATA_BP: u16 = 20 * 32 + 0;
pub const WRMSR_XX_BASE_NS: u16 = 20 * 32 + 1;
pub const LFENCE_RDTSC: u16 = 20 * 32 + 2;
pub const VERW_CLEAR: u16 = 20 * 32 + 5;
pub const NULL_SEL_CLR_BASE: u16 = 20 * 32 + 6;
pub const AUTOIBRS: u16 = 20 * 32 + 8;
pub const NO_SMM_CTL_MSR: u16 = 20 * 32 + 9;
pub const GP_ON_USER_CPUID: u16 = 20 * 32 + 17;
pub const PREFETCHI: u16 = 20 * 32 + 20;
pub const SBPB: u16 = 20 * 32 + 27;
pub const IBPB_BRTYPE: u16 = 20 * 32 + 28;
pub const SRSO_NO: u16 = 20 * 32 + 29;
pub const SRSO_USER_KERNEL_NO: u16 = 20 * 32 + 30;
pub const SRSO_BP_SPEC_REDUCE: u16 = 20 * 32 + 31;
pub const AMD_LBR_PMC_FREEZE: u16 = 21 * 32 + 0;
pub const CLEAR_BHB_LOOP: u16 = 21 * 32 + 1;
pub const BHI_CTRL: u16 = 21 * 32 + 2;
pub const CLEAR_BHB_HW: u16 = 21 * 32 + 3;
pub const CLEAR_BHB_VMEXIT: u16 = 21 * 32 + 4;
pub const AMD_FAST_CPPC: u16 = 21 * 32 + 5;
pub const AMD_HTR_CORES: u16 = 21 * 32 + 6;
pub const AMD_WORKLOAD_CLASS: u16 = 21 * 32 + 7;
pub const PREFER_YMM: u16 = 21 * 32 + 8;
pub const APX: u16 = 21 * 32 + 9;
pub const INDIRECT_THUNK_ITS: u16 = 21 * 32 + 10;
pub const TSA_SQ_NO: u16 = 21 * 32 + 11;
pub const TSA_L1_NO: u16 = 21 * 32 + 12;
pub const CLEAR_CPU_BUF_VM: u16 = 21 * 32 + 13;
pub const IBPB_EXIT_TO_USER: u16 = 21 * 32 + 14;
pub const ABMC: u16 = 21 * 32 + 15;
pub const MSR_IMM: u16 = 21 * 32 + 16;

// Les défauts, après les capacités (`X86_BUG(n)` : NCAPINTS * 32 + n).
pub const BUG_F00F: u16 = (22 + 0) * 32 + 0;
pub const BUG_FDIV: u16 = (22 + 0) * 32 + 1;
pub const BUG_COMA: u16 = (22 + 0) * 32 + 2;
pub const BUG_AMD_TLB_MMATCH: u16 = (22 + 0) * 32 + 3;
pub const BUG_AMD_APIC_C1E: u16 = (22 + 0) * 32 + 4;
pub const BUG_11AP: u16 = (22 + 0) * 32 + 5;
pub const BUG_FXSAVE_LEAK: u16 = (22 + 0) * 32 + 6;
pub const BUG_CLFLUSH_MONITOR: u16 = (22 + 0) * 32 + 7;
pub const BUG_SYSRET_SS_ATTRS: u16 = (22 + 0) * 32 + 8;
pub const BUG_ESPFIX: u16 = (22 + 0) * 32 + 9;
pub const BUG_NULL_SEG: u16 = (22 + 0) * 32 + 10;
pub const BUG_SWAPGS_FENCE: u16 = (22 + 0) * 32 + 11;
pub const BUG_MONITOR: u16 = (22 + 0) * 32 + 12;
pub const BUG_AMD_E400: u16 = (22 + 0) * 32 + 13;
pub const BUG_CPU_MELTDOWN: u16 = (22 + 0) * 32 + 14;
pub const BUG_SPECTRE_V1: u16 = (22 + 0) * 32 + 15;
pub const BUG_SPECTRE_V2: u16 = (22 + 0) * 32 + 16;
pub const BUG_SPEC_STORE_BYPASS: u16 = (22 + 0) * 32 + 17;
pub const BUG_L1TF: u16 = (22 + 0) * 32 + 18;
pub const BUG_MDS: u16 = (22 + 0) * 32 + 19;
pub const BUG_MSBDS_ONLY: u16 = (22 + 0) * 32 + 20;
pub const BUG_SWAPGS: u16 = (22 + 0) * 32 + 21;
pub const BUG_TAA: u16 = (22 + 0) * 32 + 22;
pub const BUG_ITLB_MULTIHIT: u16 = (22 + 0) * 32 + 23;
pub const BUG_SRBDS: u16 = (22 + 0) * 32 + 24;
pub const BUG_MMIO_STALE_DATA: u16 = (22 + 0) * 32 + 25;
pub const BUG_RETBLEED: u16 = (22 + 0) * 32 + 27;
pub const BUG_EIBRS_PBRSB: u16 = (22 + 0) * 32 + 28;
pub const BUG_SMT_RSB: u16 = (22 + 0) * 32 + 29;
pub const BUG_GDS: u16 = (22 + 0) * 32 + 30;
pub const BUG_TDX_PW_MCE: u16 = (22 + 0) * 32 + 31;
pub const BUG_SRSO: u16 = (22 + 1) * 32 + 0;
pub const BUG_DIV0: u16 = (22 + 1) * 32 + 1;
pub const BUG_RFDS: u16 = (22 + 1) * 32 + 2;
pub const BUG_BHI: u16 = (22 + 1) * 32 + 3;
pub const BUG_IBPB_NO_RET: u16 = (22 + 1) * 32 + 4;
pub const BUG_SPECTRE_V2_USER: u16 = (22 + 1) * 32 + 5;
pub const BUG_OLD_MICROCODE: u16 = (22 + 1) * 32 + 6;
pub const BUG_ITS: u16 = (22 + 1) * 32 + 7;
pub const BUG_ITS_NATIVE_ONLY: u16 = (22 + 1) * 32 + 8;
pub const BUG_TSA: u16 = (22 + 1) * 32 + 9;
pub const BUG_VMSCAPE: u16 = (22 + 1) * 32 + 10;

/// Les noms des capacités dans /proc/cpuinfo, dans l'ordre des bits.
pub const NOMS: &[(u16, &str)] = &[
    (FPU, "fpu"),
    (VME, "vme"),
    (DE, "de"),
    (PSE, "pse"),
    (TSC, "tsc"),
    (MSR, "msr"),
    (PAE, "pae"),
    (MCE, "mce"),
    (CX8, "cx8"),
    (APIC, "apic"),
    (SEP, "sep"),
    (MTRR, "mtrr"),
    (PGE, "pge"),
    (MCA, "mca"),
    (CMOV, "cmov"),
    (PAT, "pat"),
    (PSE36, "pse36"),
    (PN, "pn"),
    (CLFLUSH, "clflush"),
    (DS, "dts"),
    (ACPI, "acpi"),
    (MMX, "mmx"),
    (FXSR, "fxsr"),
    (XMM, "sse"),
    (XMM2, "sse2"),
    (SELFSNOOP, "ss"),
    (HT, "ht"),
    (ACC, "tm"),
    (IA64, "ia64"),
    (PBE, "pbe"),
    (SYSCALL, "syscall"),
    (MP, "mp"),
    (NX, "nx"),
    (MMXEXT, "mmxext"),
    (FXSR_OPT, "fxsr_opt"),
    (GBPAGES, "pdpe1gb"),
    (RDTSCP, "rdtscp"),
    (LM, "lm"),
    (_3DNOWEXT, "3dnowext"),
    (_3DNOW, "3dnow"),
    (RECOVERY, "recovery"),
    (LONGRUN, "longrun"),
    (LRTI, "lrti"),
    (CXMMX, "cxmmx"),
    (K6_MTRR, "k6_mtrr"),
    (CYRIX_ARR, "cyrix_arr"),
    (CENTAUR_MCR, "centaur_mcr"),
    (CONSTANT_TSC, "constant_tsc"),
    (UP, "up"),
    (ART, "art"),
    (ARCH_PERFMON, "arch_perfmon"),
    (PEBS, "pebs"),
    (BTS, "bts"),
    (REP_GOOD, "rep_good"),
    (AMD_LBR_V2, "amd_lbr_v2"),
    (ACC_POWER, "acc_power"),
    (NOPL, "nopl"),
    (XTOPOLOGY, "xtopology"),
    (TSC_RELIABLE, "tsc_reliable"),
    (NONSTOP_TSC, "nonstop_tsc"),
    (CPUID, "cpuid"),
    (EXTD_APICID, "extd_apicid"),
    (AMD_DCM, "amd_dcm"),
    (APERFMPERF, "aperfmperf"),
    (RAPL, "rapl"),
    (NONSTOP_TSC_S3, "nonstop_tsc_s3"),
    (TSC_KNOWN_FREQ, "tsc_known_freq"),
    (XMM3, "pni"),
    (PCLMULQDQ, "pclmulqdq"),
    (DTES64, "dtes64"),
    (MWAIT, "monitor"),
    (DSCPL, "ds_cpl"),
    (VMX, "vmx"),
    (SMX, "smx"),
    (EST, "est"),
    (TM2, "tm2"),
    (SSSE3, "ssse3"),
    (CID, "cid"),
    (SDBG, "sdbg"),
    (FMA, "fma"),
    (CX16, "cx16"),
    (XTPR, "xtpr"),
    (PDCM, "pdcm"),
    (PCID, "pcid"),
    (DCA, "dca"),
    (XMM4_1, "sse4_1"),
    (XMM4_2, "sse4_2"),
    (X2APIC, "x2apic"),
    (MOVBE, "movbe"),
    (POPCNT, "popcnt"),
    (TSC_DEADLINE_TIMER, "tsc_deadline_timer"),
    (AES, "aes"),
    (XSAVE, "xsave"),
    (AVX, "avx"),
    (F16C, "f16c"),
    (RDRAND, "rdrand"),
    (HYPERVISOR, "hypervisor"),
    (XSTORE, "rng"),
    (XSTORE_EN, "rng_en"),
    (XCRYPT, "ace"),
    (XCRYPT_EN, "ace_en"),
    (ACE2, "ace2"),
    (ACE2_EN, "ace2_en"),
    (PHE, "phe"),
    (PHE_EN, "phe_en"),
    (PMM, "pmm"),
    (PMM_EN, "pmm_en"),
    (LAHF_LM, "lahf_lm"),
    (CMP_LEGACY, "cmp_legacy"),
    (SVM, "svm"),
    (EXTAPIC, "extapic"),
    (CR8_LEGACY, "cr8_legacy"),
    (ABM, "abm"),
    (SSE4A, "sse4a"),
    (MISALIGNSSE, "misalignsse"),
    (_3DNOWPREFETCH, "3dnowprefetch"),
    (OSVW, "osvw"),
    (IBS, "ibs"),
    (XOP, "xop"),
    (SKINIT, "skinit"),
    (WDT, "wdt"),
    (LWP, "lwp"),
    (FMA4, "fma4"),
    (TCE, "tce"),
    (NODEID_MSR, "nodeid_msr"),
    (TBM, "tbm"),
    (TOPOEXT, "topoext"),
    (PERFCTR_CORE, "perfctr_core"),
    (PERFCTR_NB, "perfctr_nb"),
    (BPEXT, "bpext"),
    (PTSC, "ptsc"),
    (PERFCTR_LLC, "perfctr_llc"),
    (MWAITX, "mwaitx"),
    (RING3MWAIT, "ring3mwait"),
    (CPUID_FAULT, "cpuid_fault"),
    (CPB, "cpb"),
    (EPB, "epb"),
    (CAT_L3, "cat_l3"),
    (CAT_L2, "cat_l2"),
    (CDP_L3, "cdp_l3"),
    (TDX_HOST_PLATFORM, "tdx_host_platform"),
    (HW_PSTATE, "hw_pstate"),
    (PROC_FEEDBACK, "proc_feedback"),
    (PTI, "pti"),
    (INTEL_PPIN, "intel_ppin"),
    (CDP_L2, "cdp_l2"),
    (SSBD, "ssbd"),
    (MBA, "mba"),
    (PERFMON_V2, "perfmon_v2"),
    (IBRS, "ibrs"),
    (IBPB, "ibpb"),
    (STIBP, "stibp"),
    (IBRS_ENHANCED, "ibrs_enhanced"),
    (TPR_SHADOW, "tpr_shadow"),
    (FLEXPRIORITY, "flexpriority"),
    (EPT, "ept"),
    (VPID, "vpid"),
    (VMMCALL, "vmmcall"),
    (EPT_AD, "ept_ad"),
    (TDX_GUEST, "tdx_guest"),
    (FSGSBASE, "fsgsbase"),
    (TSC_ADJUST, "tsc_adjust"),
    (SGX, "sgx"),
    (BMI1, "bmi1"),
    (HLE, "hle"),
    (AVX2, "avx2"),
    (SMEP, "smep"),
    (BMI2, "bmi2"),
    (ERMS, "erms"),
    (INVPCID, "invpcid"),
    (RTM, "rtm"),
    (CQM, "cqm"),
    (MPX, "mpx"),
    (RDT_A, "rdt_a"),
    (AVX512F, "avx512f"),
    (AVX512DQ, "avx512dq"),
    (RDSEED, "rdseed"),
    (ADX, "adx"),
    (SMAP, "smap"),
    (AVX512IFMA, "avx512ifma"),
    (CLFLUSHOPT, "clflushopt"),
    (CLWB, "clwb"),
    (INTEL_PT, "intel_pt"),
    (AVX512PF, "avx512pf"),
    (AVX512ER, "avx512er"),
    (AVX512CD, "avx512cd"),
    (SHA_NI, "sha_ni"),
    (AVX512BW, "avx512bw"),
    (AVX512VL, "avx512vl"),
    (XSAVEOPT, "xsaveopt"),
    (XSAVEC, "xsavec"),
    (XGETBV1, "xgetbv1"),
    (XSAVES, "xsaves"),
    (CQM_LLC, "cqm_llc"),
    (CQM_OCCUP_LLC, "cqm_occup_llc"),
    (CQM_MBM_TOTAL, "cqm_mbm_total"),
    (CQM_MBM_LOCAL, "cqm_mbm_local"),
    (SPLIT_LOCK_DETECT, "split_lock_detect"),
    (USER_SHSTK, "user_shstk"),
    (AVX_VNNI, "avx_vnni"),
    (AVX512_BF16, "avx512_bf16"),
    (FRED, "fred"),
    (LAM, "lam"),
    (CLZERO, "clzero"),
    (IRPERF, "irperf"),
    (XSAVEERPTR, "xsaveerptr"),
    (RDPRU, "rdpru"),
    (WBNOINVD, "wbnoinvd"),
    (AMD_PPIN, "amd_ppin"),
    (VIRT_SSBD, "virt_ssbd"),
    (CPPC, "cppc"),
    (BRS, "brs"),
    (DTHERM, "dtherm"),
    (IDA, "ida"),
    (ARAT, "arat"),
    (PLN, "pln"),
    (PTS, "pts"),
    (HWP, "hwp"),
    (HWP_NOTIFY, "hwp_notify"),
    (HWP_ACT_WINDOW, "hwp_act_window"),
    (HWP_EPP, "hwp_epp"),
    (HWP_PKG_REQ, "hwp_pkg_req"),
    (HFI, "hfi"),
    (NPT, "npt"),
    (LBRV, "lbrv"),
    (SVML, "svm_lock"),
    (NRIPS, "nrip_save"),
    (TSCRATEMSR, "tsc_scale"),
    (VMCBCLEAN, "vmcb_clean"),
    (FLUSHBYASID, "flushbyasid"),
    (DECODEASSISTS, "decodeassists"),
    (PAUSEFILTER, "pausefilter"),
    (PFTHRESHOLD, "pfthreshold"),
    (AVIC, "avic"),
    (V_VMSAVE_VMLOAD, "v_vmsave_vmload"),
    (VGIF, "vgif"),
    (X2AVIC, "x2avic"),
    (V_SPEC_CTRL, "v_spec_ctrl"),
    (VNMI, "vnmi"),
    (AVX512VBMI, "avx512vbmi"),
    (UMIP, "umip"),
    (PKU, "pku"),
    (OSPKE, "ospke"),
    (WAITPKG, "waitpkg"),
    (AVX512_VBMI2, "avx512_vbmi2"),
    (GFNI, "gfni"),
    (VAES, "vaes"),
    (VPCLMULQDQ, "vpclmulqdq"),
    (AVX512_VNNI, "avx512_vnni"),
    (AVX512_BITALG, "avx512_bitalg"),
    (TME, "tme"),
    (AVX512_VPOPCNTDQ, "avx512_vpopcntdq"),
    (LA57, "la57"),
    (RDPID, "rdpid"),
    (BUS_LOCK_DETECT, "bus_lock_detect"),
    (CLDEMOTE, "cldemote"),
    (MOVDIRI, "movdiri"),
    (MOVDIR64B, "movdir64b"),
    (ENQCMD, "enqcmd"),
    (SGX_LC, "sgx_lc"),
    (OVERFLOW_RECOV, "overflow_recov"),
    (SUCCOR, "succor"),
    (SMCA, "smca"),
    (AVX512_4VNNIW, "avx512_4vnniw"),
    (AVX512_4FMAPS, "avx512_4fmaps"),
    (FSRM, "fsrm"),
    (AVX512_VP2INTERSECT, "avx512_vp2intersect"),
    (MD_CLEAR, "md_clear"),
    (SERIALIZE, "serialize"),
    (TSXLDTRK, "tsxldtrk"),
    (PCONFIG, "pconfig"),
    (ARCH_LBR, "arch_lbr"),
    (IBT, "ibt"),
    (AMX_BF16, "amx_bf16"),
    (AVX512_FP16, "avx512_fp16"),
    (AMX_TILE, "amx_tile"),
    (AMX_INT8, "amx_int8"),
    (FLUSH_L1D, "flush_l1d"),
    (ARCH_CAPABILITIES, "arch_capabilities"),
    (SME, "sme"),
    (SEV, "sev"),
    (SEV_ES, "sev_es"),
    (SEV_SNP, "sev_snp"),
    (DEBUG_SWAP, "debug_swap"),
    (SVSM, "svsm"),
    (AMD_LBR_PMC_FREEZE, "amd_lbr_pmc_freeze"),
];

/// Les noms des défauts dans /proc/cpuinfo, dans l'ordre des bits.
pub const NOMS_DES_DEFAUTS: &[(u16, &str)] = &[
    (BUG_F00F, "f00f"),
    (BUG_FDIV, "fdiv"),
    (BUG_COMA, "coma"),
    (BUG_AMD_TLB_MMATCH, "tlb_mmatch"),
    (BUG_AMD_APIC_C1E, "apic_c1e"),
    (BUG_11AP, "11ap"),
    (BUG_FXSAVE_LEAK, "fxsave_leak"),
    (BUG_CLFLUSH_MONITOR, "clflush_monitor"),
    (BUG_SYSRET_SS_ATTRS, "sysret_ss_attrs"),
    (BUG_NULL_SEG, "null_seg"),
    (BUG_SWAPGS_FENCE, "swapgs_fence"),
    (BUG_MONITOR, "monitor"),
    (BUG_AMD_E400, "amd_e400"),
    (BUG_CPU_MELTDOWN, "cpu_meltdown"),
    (BUG_SPECTRE_V1, "spectre_v1"),
    (BUG_SPECTRE_V2, "spectre_v2"),
    (BUG_SPEC_STORE_BYPASS, "spec_store_bypass"),
    (BUG_L1TF, "l1tf"),
    (BUG_MDS, "mds"),
    (BUG_MSBDS_ONLY, "msbds_only"),
    (BUG_SWAPGS, "swapgs"),
    (BUG_TAA, "taa"),
    (BUG_ITLB_MULTIHIT, "itlb_multihit"),
    (BUG_SRBDS, "srbds"),
    (BUG_MMIO_STALE_DATA, "mmio_stale_data"),
    (BUG_RETBLEED, "retbleed"),
    (BUG_EIBRS_PBRSB, "eibrs_pbrsb"),
    (BUG_SMT_RSB, "smt_rsb"),
    (BUG_GDS, "gds"),
    (BUG_TDX_PW_MCE, "tdx_pw_mce"),
    (BUG_SRSO, "srso"),
    (BUG_DIV0, "div0"),
    (BUG_RFDS, "rfds"),
    (BUG_BHI, "bhi"),
    (BUG_IBPB_NO_RET, "ibpb_no_ret"),
    (BUG_SPECTRE_V2_USER, "spectre_v2_user"),
    (BUG_OLD_MICROCODE, "old_microcode"),
    (BUG_ITS, "its"),
    (BUG_ITS_NATIVE_ONLY, "its_native_only"),
    (BUG_TSA, "tsa"),
    (BUG_VMSCAPE, "vmscape"),
];

/// Les capacités de VMX (`VMX_FEATURE_*`, leur numéro dans les mots de VMX).
pub mod vmx {
    pub const INTR_EXITING: u16 = 0 * 32 + 0;
    pub const NMI_EXITING: u16 = 0 * 32 + 3;
    pub const VIRTUAL_NMIS: u16 = 0 * 32 + 5;
    pub const PREEMPTION_TIMER: u16 = 0 * 32 + 6;
    pub const POSTED_INTR: u16 = 0 * 32 + 7;
    pub const INVVPID: u16 = 0 * 32 + 16;
    pub const EPT_EXECUTE_ONLY: u16 = 0 * 32 + 17;
    pub const EPT_AD: u16 = 0 * 32 + 18;
    pub const EPT_1GB: u16 = 0 * 32 + 19;
    pub const EPT_5LEVEL: u16 = 0 * 32 + 20;
    pub const FLEXPRIORITY: u16 = 0 * 32 + 24;
    pub const APICV: u16 = 0 * 32 + 25;
    pub const EPTP_SWITCHING: u16 = 0 * 32 + 28;
    pub const INTR_WINDOW_EXITING: u16 = 1 * 32 + 2;
    pub const USE_TSC_OFFSETTING: u16 = 1 * 32 + 3;
    pub const HLT_EXITING: u16 = 1 * 32 + 7;
    pub const INVLPG_EXITING: u16 = 1 * 32 + 9;
    pub const MWAIT_EXITING: u16 = 1 * 32 + 10;
    pub const RDPMC_EXITING: u16 = 1 * 32 + 11;
    pub const RDTSC_EXITING: u16 = 1 * 32 + 12;
    pub const CR3_LOAD_EXITING: u16 = 1 * 32 + 15;
    pub const CR3_STORE_EXITING: u16 = 1 * 32 + 16;
    pub const TERTIARY_CONTROLS: u16 = 1 * 32 + 17;
    pub const CR8_LOAD_EXITING: u16 = 1 * 32 + 19;
    pub const CR8_STORE_EXITING: u16 = 1 * 32 + 20;
    pub const VIRTUAL_TPR: u16 = 1 * 32 + 21;
    pub const NMI_WINDOW_EXITING: u16 = 1 * 32 + 22;
    pub const MOV_DR_EXITING: u16 = 1 * 32 + 23;
    pub const UNCOND_IO_EXITING: u16 = 1 * 32 + 24;
    pub const USE_IO_BITMAPS: u16 = 1 * 32 + 25;
    pub const MONITOR_TRAP_FLAG: u16 = 1 * 32 + 27;
    pub const USE_MSR_BITMAPS: u16 = 1 * 32 + 28;
    pub const MONITOR_EXITING: u16 = 1 * 32 + 29;
    pub const PAUSE_EXITING: u16 = 1 * 32 + 30;
    pub const SEC_CONTROLS: u16 = 1 * 32 + 31;
    pub const VIRT_APIC_ACCESSES: u16 = 2 * 32 + 0;
    pub const EPT: u16 = 2 * 32 + 1;
    pub const DESC_EXITING: u16 = 2 * 32 + 2;
    pub const RDTSCP: u16 = 2 * 32 + 3;
    pub const VIRTUAL_X2APIC: u16 = 2 * 32 + 4;
    pub const VPID: u16 = 2 * 32 + 5;
    pub const WBINVD_EXITING: u16 = 2 * 32 + 6;
    pub const UNRESTRICTED_GUEST: u16 = 2 * 32 + 7;
    pub const APIC_REGISTER_VIRT: u16 = 2 * 32 + 8;
    pub const VIRT_INTR_DELIVERY: u16 = 2 * 32 + 9;
    pub const PAUSE_LOOP_EXITING: u16 = 2 * 32 + 10;
    pub const RDRAND_EXITING: u16 = 2 * 32 + 11;
    pub const INVPCID: u16 = 2 * 32 + 12;
    pub const VMFUNC: u16 = 2 * 32 + 13;
    pub const SHADOW_VMCS: u16 = 2 * 32 + 14;
    pub const ENCLS_EXITING: u16 = 2 * 32 + 15;
    pub const RDSEED_EXITING: u16 = 2 * 32 + 16;
    pub const PAGE_MOD_LOGGING: u16 = 2 * 32 + 17;
    pub const EPT_VIOLATION_VE: u16 = 2 * 32 + 18;
    pub const PT_CONCEAL_VMX: u16 = 2 * 32 + 19;
    pub const XSAVES: u16 = 2 * 32 + 20;
    pub const MODE_BASED_EPT_EXEC: u16 = 2 * 32 + 22;
    pub const PT_USE_GPA: u16 = 2 * 32 + 24;
    pub const TSC_SCALING: u16 = 2 * 32 + 25;
    pub const USR_WAIT_PAUSE: u16 = 2 * 32 + 26;
    pub const ENCLV_EXITING: u16 = 2 * 32 + 28;
    pub const BUS_LOCK_DETECTION: u16 = 2 * 32 + 30;
    pub const NOTIFY_VM_EXITING: u16 = 2 * 32 + 31;
    pub const IPI_VIRT: u16 = 3 * 32 + 4;
}

/// Leurs noms dans la ligne « vmx flags » de /proc/cpuinfo.
pub const NOMS_VMX: &[(u16, &str)] = &[
    (vmx::VIRTUAL_NMIS, "vnmi"),
    (vmx::PREEMPTION_TIMER, "preemption_timer"),
    (vmx::POSTED_INTR, "posted_intr"),
    (vmx::INVVPID, "invvpid"),
    (vmx::EPT_EXECUTE_ONLY, "ept_x_only"),
    (vmx::EPT_AD, "ept_ad"),
    (vmx::EPT_1GB, "ept_1gb"),
    (vmx::EPT_5LEVEL, "ept_5level"),
    (vmx::FLEXPRIORITY, "flexpriority"),
    (vmx::APICV, "apicv"),
    (vmx::EPTP_SWITCHING, "eptp_switching"),
    (vmx::USE_TSC_OFFSETTING, "tsc_offset"),
    (vmx::VIRTUAL_TPR, "vtpr"),
    (vmx::MONITOR_TRAP_FLAG, "mtf"),
    (vmx::VIRT_APIC_ACCESSES, "vapic"),
    (vmx::EPT, "ept"),
    (vmx::VPID, "vpid"),
    (vmx::UNRESTRICTED_GUEST, "unrestricted_guest"),
    (vmx::APIC_REGISTER_VIRT, "vapic_reg"),
    (vmx::VIRT_INTR_DELIVERY, "vid"),
    (vmx::PAUSE_LOOP_EXITING, "ple"),
    (vmx::SHADOW_VMCS, "shadow_vmcs"),
    (vmx::PAGE_MOD_LOGGING, "pml"),
    (vmx::EPT_VIOLATION_VE, "ept_violation_ve"),
    (vmx::MODE_BASED_EPT_EXEC, "ept_mode_based_exec"),
    (vmx::TSC_SCALING, "tsc_scaling"),
    (vmx::USR_WAIT_PAUSE, "usr_wait_pause"),
    (vmx::NOTIFY_VM_EXITING, "notify_vm_exiting"),
    (vmx::IPI_VIRT, "ipi_virt"),
];

/// Les dépendances : (capacité, celle dont elle dépend). Effacer la seconde
/// efface la première (`do_clear_cpu_cap`).
pub const DEPENDANCES: &[(u16, u16)] = &[
    (FXSR, FPU),
    (XSAVEOPT, XSAVE),
    (XSAVEC, XSAVE),
    (XSAVES, XSAVE),
    (AVX, XSAVE),
    (PKU, XSAVE),
    (MPX, XSAVE),
    (XGETBV1, XSAVE),
    (APX, XSAVE),
    (CMOV, FXSR),
    (MMX, FXSR),
    (MMXEXT, MMX),
    (FXSR_OPT, FXSR),
    (XSAVE, FXSR),
    (XMM, FXSR),
    (XMM2, XMM),
    (XMM3, XMM2),
    (XMM4_1, XMM2),
    (XMM4_2, XMM2),
    (XMM3, XMM2),
    (PCLMULQDQ, XMM2),
    (SSSE3, XMM2),
    (F16C, XMM2),
    (AES, XMM2),
    (SHA_NI, XMM2),
    (GFNI, XMM2),
    (AVX_VNNI, AVX),
    (FMA, AVX),
    (VAES, AVX),
    (VPCLMULQDQ, AVX),
    (AVX2, AVX),
    (AVX512F, AVX),
    (AVX512IFMA, AVX512F),
    (AVX512PF, AVX512F),
    (AVX512ER, AVX512F),
    (AVX512CD, AVX512F),
    (AVX512DQ, AVX512F),
    (AVX512BW, AVX512F),
    (AVX512VL, AVX512F),
    (AVX512VBMI, AVX512F),
    (AVX512_VBMI2, AVX512VL),
    (AVX512_VNNI, AVX512VL),
    (AVX512_BITALG, AVX512VL),
    (AVX512_4VNNIW, AVX512F),
    (AVX512_4FMAPS, AVX512F),
    (AVX512_VPOPCNTDQ, AVX512F),
    (AVX512_VP2INTERSECT, AVX512VL),
    (CQM_OCCUP_LLC, CQM_LLC),
    (CQM_MBM_TOTAL, CQM_LLC),
    (CQM_MBM_LOCAL, CQM_LLC),
    (BMEC, CQM_MBM_TOTAL),
    (BMEC, CQM_MBM_LOCAL),
    (AVX512_BF16, AVX512VL),
    (AVX512_FP16, AVX512BW),
    (ENQCMD, XSAVES),
    (PER_THREAD_MBA, MBA),
    (SGX_LC, SGX),
    (SGX1, SGX),
    (SGX2, SGX1),
    (SGX_EDECCSSA, SGX1),
    (XFD, XSAVES),
    (XFD, XGETBV1),
    (AMX_TILE, XFD),
    (AMX_FP16, AMX_TILE),
    (AMX_BF16, AMX_TILE),
    (AMX_INT8, AMX_TILE),
    (SHSTK, XSAVES),
    (FRED, LKGS),
    (SPEC_CTRL_SSBD, SPEC_CTRL),
];

/// Les capacités éparses (`cpuid_bits` de scattered.c) : la capacité, le
/// registre (0 = EAX, 1 = EBX, 2 = ECX, 3 = EDX), le bit, la feuille et la
/// sous-feuille de CPUID.
pub const EPARSES: &[(u16, u8, u8, u32, u32)] = &[
    (APERFMPERF, 2, 0, 0x00000006, 0),
    (EPB, 2, 3, 0x00000006, 0),
    (INTEL_PPIN, 1, 0, 0x00000007, 1),
    (MSR_IMM, 2, 5, 0x00000007, 1),
    (APX, 3, 21, 0x00000007, 1),
    (RRSBA_CTRL, 3, 2, 0x00000007, 2),
    (BHI_CTRL, 3, 4, 0x00000007, 2),
    (CQM_LLC, 3, 1, 0x0000000f, 0),
    (CQM_OCCUP_LLC, 3, 0, 0x0000000f, 1),
    (CQM_MBM_TOTAL, 3, 1, 0x0000000f, 1),
    (CQM_MBM_LOCAL, 3, 2, 0x0000000f, 1),
    (CAT_L3, 1, 1, 0x00000010, 0),
    (CAT_L2, 1, 2, 0x00000010, 0),
    (CDP_L3, 2, 2, 0x00000010, 1),
    (CDP_L2, 2, 2, 0x00000010, 2),
    (MBA, 1, 3, 0x00000010, 0),
    (PER_THREAD_MBA, 2, 0, 0x00000010, 3),
    (SGX1, 0, 0, 0x00000012, 0),
    (SGX2, 0, 1, 0x00000012, 0),
    (SGX_EDECCSSA, 0, 11, 0x00000012, 0),
    (HW_PSTATE, 3, 7, 0x80000007, 0),
    (CPB, 3, 9, 0x80000007, 0),
    (PROC_FEEDBACK, 3, 11, 0x80000007, 0),
    (AMD_FAST_CPPC, 3, 15, 0x80000007, 0),
    (MBA, 1, 6, 0x80000008, 0),
    (COHERENCY_SFW_NO, 1, 31, 0x8000001f, 0),
    (SMBA, 1, 2, 0x80000020, 0),
    (BMEC, 1, 3, 0x80000020, 0),
    (ABMC, 1, 5, 0x80000020, 0),
    (TSA_SQ_NO, 2, 1, 0x80000021, 0),
    (TSA_L1_NO, 2, 2, 0x80000021, 0),
    (AMD_WORKLOAD_CLASS, 0, 22, 0x80000021, 0),
    (PERFMON_V2, 0, 0, 0x80000022, 0),
    (AMD_LBR_V2, 0, 1, 0x80000022, 0),
    (AMD_LBR_PMC_FREEZE, 0, 2, 0x80000022, 0),
    (AMD_HTR_CORES, 0, 30, 0x80000026, 0),
];

/// Les modèles d'Intel (`INTEL_*`) : famille << 8 | modèle (le `x86_vfm`
/// de Linux, sans le fabricant).
pub mod intel {
    pub const FAM5_START: u16 = 5 << 8 | 0x00;
    pub const PENTIUM_75: u16 = 5 << 8 | 0x02;
    pub const PENTIUM_MMX: u16 = 5 << 8 | 0x04;
    pub const QUARK_X1000: u16 = 5 << 8 | 0x09;
    pub const PENTIUM_PRO: u16 = 6 << 8 | 0x01;
    pub const PENTIUM_II_KLAMATH: u16 = 6 << 8 | 0x03;
    pub const PENTIUM_III_DESCHUTES: u16 = 6 << 8 | 0x05;
    pub const PENTIUM_III_TUALATIN: u16 = 6 << 8 | 0x0b;
    pub const PENTIUM_M_DOTHAN: u16 = 6 << 8 | 0x0d;
    pub const CORE_YONAH: u16 = 6 << 8 | 0x0e;
    pub const CORE2_MEROM: u16 = 6 << 8 | 0x0f;
    pub const CORE2_MEROM_L: u16 = 6 << 8 | 0x16;
    pub const CORE2_PENRYN: u16 = 6 << 8 | 0x17;
    pub const CORE2_DUNNINGTON: u16 = 6 << 8 | 0x1d;
    pub const NEHALEM: u16 = 6 << 8 | 0x1e;
    pub const NEHALEM_G: u16 = 6 << 8 | 0x1f;
    pub const NEHALEM_EP: u16 = 6 << 8 | 0x1a;
    pub const NEHALEM_EX: u16 = 6 << 8 | 0x2e;
    pub const WESTMERE: u16 = 6 << 8 | 0x25;
    pub const WESTMERE_EP: u16 = 6 << 8 | 0x2c;
    pub const WESTMERE_EX: u16 = 6 << 8 | 0x2f;
    pub const SANDYBRIDGE: u16 = 6 << 8 | 0x2a;
    pub const SANDYBRIDGE_X: u16 = 6 << 8 | 0x2d;
    pub const IVYBRIDGE: u16 = 6 << 8 | 0x3a;
    pub const IVYBRIDGE_X: u16 = 6 << 8 | 0x3e;
    pub const HASWELL: u16 = 6 << 8 | 0x3c;
    pub const HASWELL_X: u16 = 6 << 8 | 0x3f;
    pub const HASWELL_L: u16 = 6 << 8 | 0x45;
    pub const HASWELL_G: u16 = 6 << 8 | 0x46;
    pub const BROADWELL: u16 = 6 << 8 | 0x3d;
    pub const BROADWELL_G: u16 = 6 << 8 | 0x47;
    pub const BROADWELL_X: u16 = 6 << 8 | 0x4f;
    pub const BROADWELL_D: u16 = 6 << 8 | 0x56;
    pub const SKYLAKE_L: u16 = 6 << 8 | 0x4e;
    pub const SKYLAKE: u16 = 6 << 8 | 0x5e;
    pub const SKYLAKE_X: u16 = 6 << 8 | 0x55;
    pub const KABYLAKE_L: u16 = 6 << 8 | 0x8e;
    pub const KABYLAKE: u16 = 6 << 8 | 0x9e;
    pub const COMETLAKE: u16 = 6 << 8 | 0xa5;
    pub const COMETLAKE_L: u16 = 6 << 8 | 0xa6;
    pub const CANNONLAKE_L: u16 = 6 << 8 | 0x66;
    pub const ICELAKE_X: u16 = 6 << 8 | 0x6a;
    pub const ICELAKE_D: u16 = 6 << 8 | 0x6c;
    pub const ICELAKE: u16 = 6 << 8 | 0x7d;
    pub const ICELAKE_L: u16 = 6 << 8 | 0x7e;
    pub const ICELAKE_NNPI: u16 = 6 << 8 | 0x9d;
    pub const ROCKETLAKE: u16 = 6 << 8 | 0xa7;
    pub const TIGERLAKE_L: u16 = 6 << 8 | 0x8c;
    pub const TIGERLAKE: u16 = 6 << 8 | 0x8d;
    pub const SAPPHIRERAPIDS_X: u16 = 6 << 8 | 0x8f;
    pub const EMERALDRAPIDS_X: u16 = 6 << 8 | 0xcf;
    pub const GRANITERAPIDS_X: u16 = 6 << 8 | 0xad;
    pub const GRANITERAPIDS_D: u16 = 6 << 8 | 0xae;
    pub const DIAMONDRAPIDS_X: u16 = 19 << 8 | 0x01;
    pub const BARTLETTLAKE: u16 = 6 << 8 | 0xd7;
    pub const LAKEFIELD: u16 = 6 << 8 | 0x8a;
    pub const ALDERLAKE: u16 = 6 << 8 | 0x97;
    pub const ALDERLAKE_L: u16 = 6 << 8 | 0x9a;
    pub const RAPTORLAKE: u16 = 6 << 8 | 0xb7;
    pub const RAPTORLAKE_P: u16 = 6 << 8 | 0xba;
    pub const RAPTORLAKE_S: u16 = 6 << 8 | 0xbf;
    pub const METEORLAKE: u16 = 6 << 8 | 0xac;
    pub const METEORLAKE_L: u16 = 6 << 8 | 0xaa;
    pub const ARROWLAKE_H: u16 = 6 << 8 | 0xc5;
    pub const ARROWLAKE: u16 = 6 << 8 | 0xc6;
    pub const ARROWLAKE_U: u16 = 6 << 8 | 0xb5;
    pub const LUNARLAKE_M: u16 = 6 << 8 | 0xbd;
    pub const PANTHERLAKE_L: u16 = 6 << 8 | 0xcc;
    pub const WILDCATLAKE_L: u16 = 6 << 8 | 0xd5;
    pub const NOVALAKE: u16 = 18 << 8 | 0x01;
    pub const NOVALAKE_L: u16 = 18 << 8 | 0x03;
    pub const ATOM_BONNELL: u16 = 6 << 8 | 0x1c;
    pub const ATOM_BONNELL_MID: u16 = 6 << 8 | 0x26;
    pub const ATOM_SALTWELL: u16 = 6 << 8 | 0x36;
    pub const ATOM_SALTWELL_MID: u16 = 6 << 8 | 0x27;
    pub const ATOM_SALTWELL_TABLET: u16 = 6 << 8 | 0x35;
    pub const ATOM_SILVERMONT: u16 = 6 << 8 | 0x37;
    pub const ATOM_SILVERMONT_D: u16 = 6 << 8 | 0x4d;
    pub const ATOM_SILVERMONT_MID: u16 = 6 << 8 | 0x4a;
    pub const ATOM_SILVERMONT_MID2: u16 = 6 << 8 | 0x5a;
    pub const ATOM_AIRMONT: u16 = 6 << 8 | 0x4c;
    pub const ATOM_AIRMONT_NP: u16 = 6 << 8 | 0x75;
    pub const ATOM_GOLDMONT: u16 = 6 << 8 | 0x5c;
    pub const ATOM_GOLDMONT_D: u16 = 6 << 8 | 0x5f;
    pub const ATOM_GOLDMONT_PLUS: u16 = 6 << 8 | 0x7a;
    pub const ATOM_TREMONT_D: u16 = 6 << 8 | 0x86;
    pub const ATOM_TREMONT: u16 = 6 << 8 | 0x96;
    pub const ATOM_TREMONT_L: u16 = 6 << 8 | 0x9c;
    pub const ATOM_GRACEMONT: u16 = 6 << 8 | 0xbe;
    pub const ATOM_CRESTMONT_X: u16 = 6 << 8 | 0xaf;
    pub const ATOM_CRESTMONT: u16 = 6 << 8 | 0xb6;
    pub const ATOM_DARKMONT_X: u16 = 6 << 8 | 0xdd;
    pub const XEON_PHI_KNL: u16 = 6 << 8 | 0x57;
    pub const XEON_PHI_KNM: u16 = 6 << 8 | 0x85;
    pub const FAM6_LAST: u16 = 6 << 8 | 0xff;
    pub const P4_WILLAMETTE: u16 = 15 << 8 | 0x01;
    pub const P4_PRESCOTT: u16 = 15 << 8 | 0x03;
    pub const P4_PRESCOTT_2M: u16 = 15 << 8 | 0x04;
    pub const P4_CEDARMILL: u16 = 15 << 8 | 0x06;
}

/// Le dernier microcode publié par Intel pour chaque modèle (famille,
/// modèle, les pas concernés en masque de bits, révision) : plus ancien,
/// Linux le dit (`old_microcode`).
pub const MICROCODE_INTEL: &[(u8, u8, u16, u32)] = &[
    (0x6, 0x03, 0x0004, 0x2),
    (0x6, 0x05, 0x0001, 0x45),
    (0x6, 0x05, 0x0002, 0x40),
    (0x6, 0x05, 0x0004, 0x2c),
    (0x6, 0x05, 0x0008, 0x10),
    (0x6, 0x06, 0x0001, 0xa),
    (0x6, 0x06, 0x0020, 0x3),
    (0x6, 0x06, 0x0400, 0xd),
    (0x6, 0x06, 0x2000, 0x7),
    (0x6, 0x07, 0x0002, 0x14),
    (0x6, 0x07, 0x0004, 0x38),
    (0x6, 0x07, 0x0008, 0x2e),
    (0x6, 0x08, 0x0002, 0x11),
    (0x6, 0x08, 0x0008, 0x8),
    (0x6, 0x08, 0x0040, 0xc),
    (0x6, 0x08, 0x0400, 0x5),
    (0x6, 0x09, 0x0020, 0x47),
    (0x6, 0x0a, 0x0001, 0x3),
    (0x6, 0x0a, 0x0002, 0x1),
    (0x6, 0x0b, 0x0002, 0x1d),
    (0x6, 0x0b, 0x0010, 0x2),
    (0x6, 0x0d, 0x0040, 0x18),
    (0x6, 0x0e, 0x0100, 0x39),
    (0x6, 0x0e, 0x1000, 0x59),
    (0x6, 0x0f, 0x0004, 0x5d),
    (0x6, 0x0f, 0x0040, 0xd2),
    (0x6, 0x0f, 0x0080, 0x6b),
    (0x6, 0x0f, 0x0400, 0x95),
    (0x6, 0x0f, 0x0800, 0xbc),
    (0x6, 0x0f, 0x2000, 0xa4),
    (0x6, 0x16, 0x0002, 0x44),
    (0x6, 0x17, 0x0040, 0x60f),
    (0x6, 0x17, 0x0080, 0x70a),
    (0x6, 0x17, 0x0400, 0xa0b),
    (0x6, 0x1a, 0x0010, 0x12),
    (0x6, 0x1a, 0x0020, 0x1d),
    (0x6, 0x1c, 0x0004, 0x219),
    (0x6, 0x1c, 0x0400, 0x107),
    (0x6, 0x1d, 0x0002, 0x29),
    (0x6, 0x1e, 0x0020, 0xa),
    (0x6, 0x25, 0x0004, 0x11),
    (0x6, 0x25, 0x0020, 0x7),
    (0x6, 0x26, 0x0002, 0x105),
    (0x6, 0x2a, 0x0080, 0x2f),
    (0x6, 0x2c, 0x0004, 0x1f),
    (0x6, 0x2d, 0x0040, 0x621),
    (0x6, 0x2d, 0x0080, 0x71a),
    (0x6, 0x2e, 0x0040, 0xd),
    (0x6, 0x2f, 0x0004, 0x3b),
    (0x6, 0x37, 0x0100, 0x838),
    (0x6, 0x37, 0x0200, 0x90d),
    (0x6, 0x3a, 0x0200, 0x21),
    (0x6, 0x3c, 0x0008, 0x28),
    (0x6, 0x3d, 0x0010, 0x2f),
    (0x6, 0x3e, 0x0010, 0x42e),
    (0x6, 0x3e, 0x0040, 0x600),
    (0x6, 0x3e, 0x0080, 0x715),
    (0x6, 0x3f, 0x0004, 0x49),
    (0x6, 0x3f, 0x0010, 0x1a),
    (0x6, 0x45, 0x0002, 0x26),
    (0x6, 0x46, 0x0002, 0x1c),
    (0x6, 0x47, 0x0002, 0x22),
    (0x6, 0x4c, 0x0008, 0x368),
    (0x6, 0x4c, 0x0010, 0x411),
    (0x6, 0x4d, 0x0100, 0x12d),
    (0x6, 0x4e, 0x0008, 0xf0),
    (0x6, 0x55, 0x0008, 0x1000191),
    (0x6, 0x55, 0x0010, 0x2007006),
    (0x6, 0x55, 0x0020, 0x3000010),
    (0x6, 0x55, 0x0080, 0x5003901),
    (0x6, 0x55, 0x0800, 0x7002b01),
    (0x6, 0x56, 0x0004, 0x1c),
    (0x6, 0x56, 0x0008, 0x700001c),
    (0x6, 0x56, 0x0010, 0xf00001a),
    (0x6, 0x56, 0x0020, 0xe000015),
    (0x6, 0x5c, 0x0004, 0x14),
    (0x6, 0x5c, 0x0200, 0x48),
    (0x6, 0x5c, 0x0400, 0x28),
    (0x6, 0x5e, 0x0008, 0xf0),
    (0x6, 0x5f, 0x0002, 0x3e),
    (0x6, 0x66, 0x0008, 0x2a),
    (0x6, 0x6a, 0x0020, 0xc0002f0),
    (0x6, 0x6a, 0x0040, 0xd000404),
    (0x6, 0x6c, 0x0002, 0x10002d0),
    (0x6, 0x7a, 0x0002, 0x42),
    (0x6, 0x7a, 0x0100, 0x26),
    (0x6, 0x7e, 0x0020, 0xca),
    (0x6, 0x8a, 0x0002, 0x33),
    (0x6, 0x8c, 0x0002, 0xbc),
    (0x6, 0x8c, 0x0004, 0x3c),
    (0x6, 0x8d, 0x0002, 0x56),
    (0x6, 0x8e, 0x0200, 0xf6),
    (0x6, 0x8e, 0x0400, 0xf6),
    (0x6, 0x8e, 0x0800, 0xf6),
    (0x6, 0x8e, 0x1000, 0x100),
    (0x6, 0x8f, 0x0010, 0x2c0003f7),
    (0x6, 0x8f, 0x0020, 0x2c0003f7),
    (0x6, 0x8f, 0x0040, 0x2c0003f7),
    (0x6, 0x8f, 0x0080, 0x2b000639),
    (0x6, 0x8f, 0x0100, 0x2c0003f7),
    (0x6, 0x96, 0x0002, 0x1a),
    (0x6, 0x97, 0x0004, 0x3a),
    (0x6, 0x97, 0x0020, 0x3a),
    (0x6, 0x9a, 0x0008, 0x437),
    (0x6, 0x9a, 0x0010, 0x437),
    (0x6, 0x9c, 0x0001, 0x24000026),
    (0x6, 0x9e, 0x0200, 0xf8),
    (0x6, 0x9e, 0x0400, 0xfa),
    (0x6, 0x9e, 0x0800, 0xf6),
    (0x6, 0x9e, 0x1000, 0xf8),
    (0x6, 0x9e, 0x2000, 0x104),
    (0x6, 0xa5, 0x0004, 0x100),
    (0x6, 0xa5, 0x0008, 0x100),
    (0x6, 0xa5, 0x0020, 0x100),
    (0x6, 0xa6, 0x0001, 0x102),
    (0x6, 0xa6, 0x0002, 0x100),
    (0x6, 0xa7, 0x0002, 0x64),
    (0x6, 0xaa, 0x0010, 0x24),
    (0x6, 0xad, 0x0002, 0xa0000d1),
    (0x6, 0xaf, 0x0008, 0x3000341),
    (0x6, 0xb5, 0x0001, 0xa),
    (0x6, 0xb7, 0x0002, 0x12f),
    (0x6, 0xb7, 0x0010, 0x12f),
    (0x6, 0xba, 0x0004, 0x4128),
    (0x6, 0xba, 0x0008, 0x4128),
    (0x6, 0xba, 0x0100, 0x4128),
    (0x6, 0xbd, 0x0002, 0x11f),
    (0x6, 0xbe, 0x0001, 0x1d),
    (0x6, 0xbf, 0x0004, 0x3a),
    (0x6, 0xbf, 0x0020, 0x3a),
    (0x6, 0xbf, 0x0040, 0x3a),
    (0x6, 0xbf, 0x0080, 0x3a),
    (0x6, 0xc5, 0x0004, 0x118),
    (0x6, 0xc6, 0x0004, 0x118),
    (0x6, 0xc6, 0x0010, 0x118),
    (0x6, 0xca, 0x0004, 0x118),
    (0x6, 0xcf, 0x0002, 0x210002a9),
    (0x6, 0xcf, 0x0004, 0x210002a9),
    (0xf, 0x00, 0x0080, 0x12),
    (0xf, 0x00, 0x0400, 0x15),
    (0xf, 0x01, 0x0004, 0x2e),
    (0xf, 0x02, 0x0010, 0x21),
    (0xf, 0x02, 0x0020, 0x2c),
    (0xf, 0x02, 0x0040, 0x10),
    (0xf, 0x02, 0x0080, 0x39),
    (0xf, 0x02, 0x0200, 0x2f),
    (0xf, 0x03, 0x0004, 0xa),
    (0xf, 0x03, 0x0008, 0xc),
    (0xf, 0x03, 0x0010, 0x17),
    (0xf, 0x04, 0x0002, 0x17),
    (0xf, 0x04, 0x0008, 0x5),
    (0xf, 0x04, 0x0010, 0x6),
    (0xf, 0x04, 0x0080, 0x3),
    (0xf, 0x04, 0x0100, 0xe),
    (0xf, 0x04, 0x0200, 0x3),
    (0xf, 0x04, 0x0400, 0x4),
    (0xf, 0x06, 0x0004, 0xf),
    (0xf, 0x06, 0x0010, 0x4),
    (0xf, 0x06, 0x0020, 0x8),
    (0xf, 0x06, 0x0100, 0x9),
];
