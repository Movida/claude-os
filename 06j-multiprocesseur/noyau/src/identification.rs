//! L'identification du processeur : sa fiche (le `struct cpuinfo_x86` de
//! Linux), faite par chaque processeur sur lui-même au démarrage
//! (`identify_cpu`), et /proc/cpuinfo qui la montre (`show_cpuinfo`,
//! arch/x86/kernel/cpu/proc.c).
//!
//! La fiche dit qui est le processeur (fabricant, famille, modèle, pas,
//! nom, microcode), ce qu'il sait faire (ses capacités, dans les mots de
//! Linux : un mot par registre d'une feuille de CPUID, plus des mots
//! « définis par Linux » pour ce qu'il déduit lui-même), ses défauts connus
//! (les failles de l'exécution spéculative, les erreurs de conception :
//! failles_du_processeur.rs), sa place (paquet, cœur, numéro d'APIC), ses
//! caches. Les tables (les noms, les dépendances, les modèles d'Intel)
//! viennent des en-têtes de Linux : drapeaux_du_processeur.rs.
//!
//! Choix de conception :
//!
//! - L'ordre et les règles de Linux 6.18.33, pas à pas : `early_identify_cpu`
//!   (le premier processeur, tôt : les règles qui valent pour tous, les
//!   défauts), puis `identify_cpu` sur chaque processeur. Les capacités
//!   forcées ou effacées « pour tous » (`setup_force_cpu_cap`,
//!   `setup_clear_cpu_cap`) sont gardées à part (`Communs`) et reposées sur
//!   chaque fiche (`apply_forced_caps`), aux mêmes moments que Linux : une
//!   règle qui en lit une autre la voit dans le même état que chez lui.
//!   Écarté : lire CPUID au moment d'écrire /proc/cpuinfo (ce que le noyau
//!   fait par endroits, aleatoire.rs, tsc.rs) : sans les règles de
//!   Linux, les capacités qu'il déduit (constant_tsc, rep_good, nopl...) et
//!   les défauts manqueraient, et chaque lecture recommencerait le travail.
//! - Les fabricants qui ont leur code chez Linux et que vise la feuille de
//!   route (les PC d'aujourd'hui) : Intel, AMD, et Hygon (des Zen d'AMD sous
//!   licence, que Linux traite à part mais presque pareil). Les autres
//!   (Centaur, Zhaoxin...) prennent le chemin générique de Linux, celui
//!   d'un fabricant qu'il ne connaît pas (`default_init`).
//! - « flags » montre ce que le processeur sait faire, déduit par les règles
//!   de Linux, comme Linux le montre ; les drapeaux qui disent ce que fait
//!   le noyau seulement quand c'est vrai chez nous : pas de pti (la
//!   séparation des tables du noyau, 6n), ni user_shstk (les piles
//!   fantômes des programmes), ni split_lock_detect, ni tsc_known_freq (le
//!   TSC est mesuré contre le PIT, pas lu dans CPUID ni donné par un
//!   hyperviseur), ni ring3mwait (Linux le met en service sur les Xeon Phi :
//!   pas nous), ni intel_ppin si le micrologiciel ne l'a pas déjà mis en
//!   service (Linux le fait, pour ses rapports d'erreurs machine), ni les
//!   drapeaux de TDX, ni topoext sur les AMD de la famille 0x15 qui le
//!   cachent (Linux l'y allume par un MSR). Les autres MSR qu'écrit Linux
//!   en identifiant (les contournements d'erreurs des Zen, Zenbleed
//!   compris) ne changent aucun drapeau : ce sont des parades, qui iront
//!   avec celles de 6n (le durcissement), lisant les défauts d'ici. Quand
//!   Linux efface une capacité parce que lui ne s'en sert pas, la même
//!   règle avec notre état : la57 (quatre niveaux de tables), VMX
//!   verrouillé hors service comme le fait un Linux sans KVM ; et, à part, les capacités dont XCR0 ne sauve pas l'état (AVX-512, AMX,
//!   APX, MPX : sse.rs n'en prend que x87, SSE et AVX) : un programme qui
//!   les croirait là ferait une faute, Linux les sauve (sauf MPX, qu'il
//!   montre sans plus le gérer depuis 5.6 : pas nous).
//! - « cpu MHz » : la fréquence mesurée au démarrage (le `cpu_khz` de Linux,
//!   tsc.rs), ce que Linux montre faute d'échantillon d'APERF et MPERF
//!   (`arch_freq_get_on_cpu`, un processeur au repos). L'échantillonnage à
//!   chaque tic irait avec un pilote de fréquence (cpufreq) ; QEMU n'offre
//!   pas ces compteurs. « bogomips » : la boucle d'attente de Linux sur le
//!   TSC (`lpj = tsc_khz * 1000 / HZ`), d'où khz / 500, quel que soit HZ.

use crate::drapeaux_du_processeur::{self as d, intel, vmx};
use crate::processeur;
use crate::verrou::Verrou;
use core::arch::x86_64::{CpuidResult, __cpuid, __cpuid_count};
use core::fmt::{self, Write};

/// Les mots de la fiche : les capacités, puis les défauts.
pub const MOTS: usize = d::MOTS_CAPACITES + d::MOTS_DEFAUTS;

/// Les mots de capacités qui sont des registres de CPUID (`enum
/// cpuid_leafs`) ; les autres (3, 7, 8, 11, 21) sont définis par Linux, et
/// 2 et 5 (Transmeta, Centaur) lus par leur code, que nous n'avons pas.
const CPUID_1_EDX: usize = 0;
const CPUID_8000_0001_EDX: usize = 1;
const CPUID_1_ECX: usize = 4;
const CPUID_8000_0001_ECX: usize = 6;
const CPUID_7_0_EBX: usize = 9;
const CPUID_D_1_EAX: usize = 10;
const CPUID_7_1_EAX: usize = 12;
const CPUID_8000_0008_EBX: usize = 13;
const CPUID_6_EAX: usize = 14;
const CPUID_8000_000A_EDX: usize = 15;
const CPUID_7_ECX: usize = 16;
const CPUID_8000_0007_EBX: usize = 17;
const CPUID_7_EDX: usize = 18;
const CPUID_8000_001F_EAX: usize = 19;
const CPUID_8000_0021_EAX: usize = 20;

/// Les fabricants que distinguent les règles.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fabricant {
    Intel,
    Amd,
    Hygon,
    Centaur,
    Zhaoxin,
    Autre,
}

/// La fiche d'un processeur (le `cpuinfo_x86`).
#[derive(Clone, Copy)]
pub struct Fiche {
    /// Son numéro (le `cpu_index`).
    numero: u32,
    pub fabricant: Fabricant,
    /// La chaîne de CPUID 0 (« GenuineIntel »...), vide si inconnue.
    nom_du_fabricant: [u8; 12],
    /// La plus grande feuille de CPUID, et la plus grande des feuilles
    /// étendues (0x8000_00xx ; 0 si le processeur n'en a pas).
    pub niveau: u32,
    pub niveau_etendu: u32,
    pub famille: u8,
    pub modele: u8,
    pub pas: u8,
    /// Le type d'un cœur d'Intel hybride (CPUID 0x1A : Atom 0x20, Core 0x40).
    pub type_intel: u8,
    pub microcode: u32,
    /// Le nom du modèle (CPUID 0x8000_0002 à 4), sans les blancs autour.
    nom: [u8; 48],
    longueur_du_nom: usize,
    /// La taille de son cache le plus grand qu'il dit (en Kio), et celle de
    /// ses TLB (AMD : les entrées de 4 Kio de L1 et L2).
    cache: u32,
    tlb: u32,
    clflush: u32,
    alignement: u32,
    bits_physiques: u32,
    bits_virtuels: u32,
    /// CPUID 0x8000_0007 EDX (la gestion de l'énergie, `x86_power`).
    pub puissance: u32,
    capacites: [u32; MOTS],
    /// Les capacités de VMX (lues dans ses MSR, feat_ctl.c).
    vmx: [u32; d::MOTS_VMX],
    /// Le numéro de son APIC local (lu dans l'APIC), celui que dit CPUID, et
    /// sa place : son paquet, son cœur dans le paquet.
    apic: u32,
    apic_initial: u32,
    paquet: u32,
    coeur: u32,
}

impl Fiche {
    const fn vide() -> Fiche {
        Fiche {
            numero: 0,
            fabricant: Fabricant::Autre,
            nom_du_fabricant: [0; 12],
            niveau: 0,
            niveau_etendu: 0,
            famille: 0,
            modele: 0,
            pas: 0,
            type_intel: 0,
            microcode: 0,
            nom: [0; 48],
            longueur_du_nom: 0,
            cache: 0,
            tlb: 0,
            clflush: 64,
            alignement: 64,
            bits_physiques: 36,
            bits_virtuels: 48,
            puissance: 0,
            capacites: [0; MOTS],
            vmx: [0; d::MOTS_VMX],
            apic: 0,
            apic_initial: 0,
            paquet: 0,
            coeur: 0,
        }
    }

    /// A-t-il la capacité (ou le défaut) `bit` (`cpu_has`) ?
    pub fn a(&self, bit: u16) -> bool {
        self.capacites[bit as usize / 32] & 1 << (bit % 32) != 0
    }

    fn poser(&mut self, bit: u16) {
        self.capacites[bit as usize / 32] |= 1 << (bit % 32);
    }

    /// Efface `bit` et ce qui en dépend (`clear_cpu_cap` : do_clear_cpu_cap).
    fn effacer(&mut self, bit: u16) {
        let masque = dependants(bit);
        for (m, e) in self.capacites.iter_mut().zip(masque.iter()) {
            *m &= !e;
        }
    }

    /// Famille et modèle d'un Intel, pour les tables (`x86_vfm`).
    pub fn vfm_intel(&self) -> Option<u16> {
        (self.fabricant == Fabricant::Intel).then_some((self.famille as u16) << 8 | self.modele as u16)
    }
}

/// `bit` et tout ce qui en dépend, de proche en proche (cpuid-deps.c).
fn dependants(bit: u16) -> [u32; MOTS] {
    let mut masque = [0u32; MOTS];
    masque[bit as usize / 32] |= 1 << (bit % 32);
    let dedans = |m: &[u32; MOTS], b: u16| m[b as usize / 32] & 1 << (b % 32) != 0;
    loop {
        let mut change = false;
        for &(f, depend) in d::DEPENDANCES {
            if dedans(&masque, depend) && !dedans(&masque, f) {
                masque[f as usize / 32] |= 1 << (f % 32);
                change = true;
            }
        }
        if !change {
            return masque;
        }
    }
}

/// Les domaines de la topologie (`enum x86_topology_domains`), du fil
/// matériel au paquet.
const SMT: usize = 0;
const COEUR: usize = 1;
const MODULE: usize = 2;
const TUILE: usize = 3;
const PUCE: usize = 4;
const GROUPE: usize = 5;
const PAQUET: usize = 6;
const DOMAINES: usize = 7;

/// Ce que l'identification change hors de la fiche : les capacités forcées
/// et effacées pour tous (`cpu_caps_set`, `cpu_caps_cleared`), et les
/// décalages de la topologie du système (`x86_topo_system`), mesurés sur le
/// premier processeur.
struct Communs {
    forcees: [u32; MOTS],
    effacees: [u32; MOTS],
    decalages: [u32; DOMAINES],
    /// Ce que `tsx_init` a décidé pour TSX (`tsx_ctrl_state`), que chaque
    /// secondaire reprend (`tsx_ap_init`).
    tsx: EtatTsx,
}

/// `enum tsx_ctrl_states`, sans « allumé » : le choix par défaut de Linux
/// (CONFIG_X86_INTEL_TSX_MODE_OFF, celui d'Ubuntu et de WSL) est « off », et
/// nous n'avons pas de ligne de commande pour `tsx=on`.
#[derive(Clone, Copy, PartialEq)]
enum EtatTsx {
    /// Pas de registre pour le couper (le défaut).
    PasPrisEnCharge,
    /// Coupé par IA32_TSX_CTRL.
    Coupe,
    /// Le processeur l'avorte toujours (RTM_ALWAYS_ABORT) : seul CPUID s'en tait.
    ToujoursAvorte,
}

static COMMUNS: Verrou<Communs> = Verrou::new(Communs {
    forcees: [0; MOTS],
    effacees: [0; MOTS],
    decalages: [0; DOMAINES],
    tsx: EtatTsx::PasPrisEnCharge,
});

/// Les fiches, une par processeur en service.
static FICHES: Verrou<[Option<Fiche>; processeur::MAX]> = Verrou::new([const { None }; processeur::MAX]);

/// L'identification en cours : la fiche, les règles communes, et si c'est
/// la fiche du premier processeur (le `boot_cpu_data` de Linux, où les
/// règles pour tous s'écrivent aussi tout de suite).
pub struct Contexte<'a> {
    pub f: Fiche,
    communs: &'a mut Communs,
    premier: bool,
    /// La fiche du premier processeur, pour les règles d'un secondaire qui
    /// la lisent (`boot_cpu_has`) ; la sienne pour le premier.
    reference: Fiche,
}

impl Contexte<'_> {
    pub fn a(&self, bit: u16) -> bool {
        self.f.a(bit)
    }

    /// `boot_cpu_has` : ce que dit la fiche du premier processeur.
    pub fn premier_a(&self, bit: u16) -> bool {
        if self.premier { self.f.a(bit) } else { self.reference.a(bit) }
    }

    pub fn poser(&mut self, bit: u16) {
        self.f.poser(bit);
    }

    pub fn effacer(&mut self, bit: u16) {
        self.f.effacer(bit);
    }

    /// Pour tous les processeurs (`setup_force_cpu_cap`, et pour un défaut
    /// `setup_force_cpu_bug`).
    pub fn forcer(&mut self, bit: u16) {
        self.communs.forcees[bit as usize / 32] |= 1 << (bit % 32);
        if self.premier {
            self.f.poser(bit);
        }
    }

    /// Effacée pour tous, avec ce qui en dépend (`setup_clear_cpu_cap`).
    pub fn effacer_partout(&mut self, bit: u16) {
        let masque = dependants(bit);
        for (e, m) in self.communs.effacees.iter_mut().zip(masque.iter()) {
            *e |= m;
        }
        if self.premier {
            self.f.effacer(bit);
        }
    }

    /// `apply_forced_caps`.
    fn appliquer(&mut self) {
        for i in 0..MOTS {
            self.f.capacites[i] &= !self.communs.effacees[i];
            self.f.capacites[i] |= self.communs.forcees[i];
        }
    }
}

/// `get_count_order` : le plus petit `n` tel que `nombre <= 1 << n`.
fn ordre(nombre: u32) -> u32 {
    if nombre <= 1 { 0 } else { 32 - (nombre - 1).leading_zeros() }
}

fn cpuid(feuille: u32) -> CpuidResult {
    __cpuid(feuille)
}

fn cpuid_sous(feuille: u32, sous: u32) -> CpuidResult {
    __cpuid_count(feuille, sous)
}

/// `cpu_detect` : le fabricant, la plus grande feuille, famille, modèle et
/// pas (avec les familles et modèles étendus : `x86_family`, `x86_model`),
/// la taille d'une ligne de cache vue par CLFLUSH.
fn detecter(f: &mut Fiche) {
    let c = cpuid(0);
    f.niveau = c.eax;
    f.nom_du_fabricant[..4].copy_from_slice(&c.ebx.to_le_bytes());
    f.nom_du_fabricant[4..8].copy_from_slice(&c.edx.to_le_bytes());
    f.nom_du_fabricant[8..].copy_from_slice(&c.ecx.to_le_bytes());
    f.famille = 4;
    if f.niveau >= 1 {
        let c = cpuid(1);
        let base = c.eax >> 8 & 0xF;
        f.famille = (base + if base == 0xF { c.eax >> 20 & 0xFF } else { 0 }) as u8;
        f.modele = ((c.eax >> 4 & 0xF) + if f.famille >= 6 { (c.eax >> 16 & 0xF) << 4 } else { 0 }) as u8;
        f.pas = (c.eax & 0xF) as u8;
        if c.edx & 1 << 19 != 0 {
            f.clflush = (c.ebx >> 8 & 0xFF) * 8;
            f.alignement = f.clflush;
        }
    }
}

/// `get_cpu_vendor`.
fn trouver_le_fabricant(f: &mut Fiche) {
    f.fabricant = match &f.nom_du_fabricant {
        b"GenuineIntel" => Fabricant::Intel,
        b"AuthenticAMD" | b"AMD ISBETTER" => Fabricant::Amd,
        b"HygonGenuine" => Fabricant::Hygon,
        b"CentaurHauls" => Fabricant::Centaur,
        b"  Shanghai  " => Fabricant::Zhaoxin,
        _ => Fabricant::Autre,
    };
}

/// `intel_unlock_cpuid_leafs` : un BIOS peut limiter CPUID à la feuille 2
/// (le bit 22 de MISC_ENABLE), ce qui cache les capacités : Linux l'ôte.
fn deverrouiller_les_feuilles(f: &mut Fiche, premier_fabricant: Fabricant) {
    if premier_fabricant != Fabricant::Intel || f.vfm_intel().is_none_or(|v| v < intel::PENTIUM_M_DOTHAN) {
        return;
    }
    if crate::cpu::ouvrir_les_feuilles_de_cpuid() {
        f.niveau = cpuid(0).eax;
    }
}

const MISC_ENABLE: u32 = 0x1A0;

/// `get_cpu_cap` : les mots qui sont des registres de CPUID, la gestion de
/// l'énergie, les capacités éparses, celles qu'on déduit des contrôles de la
/// spéculation ; puis les règles pour tous.
fn lire_les_capacites(c: &mut Contexte) {
    let f = &mut c.f;
    if f.niveau >= 1 {
        let r = cpuid(1);
        f.capacites[CPUID_1_ECX] = r.ecx;
        f.capacites[CPUID_1_EDX] = r.edx;
    }
    if f.niveau >= 6 {
        f.capacites[CPUID_6_EAX] = cpuid(6).eax;
    }
    if f.niveau >= 7 {
        let r = cpuid_sous(7, 0);
        f.capacites[CPUID_7_0_EBX] = r.ebx;
        f.capacites[CPUID_7_ECX] = r.ecx;
        f.capacites[CPUID_7_EDX] = r.edx;
        if r.eax >= 1 {
            f.capacites[CPUID_7_1_EAX] = cpuid_sous(7, 1).eax;
        }
    }
    if f.niveau >= 0xD {
        f.capacites[CPUID_D_1_EAX] = cpuid_sous(0xD, 1).eax;
    }
    let max = cpuid(0x8000_0000).eax;
    f.niveau_etendu = if max & 0xFFFF_0000 == 0x8000_0000 { max } else { 0 };
    if f.niveau_etendu >= 0x8000_0001 {
        let r = cpuid(0x8000_0001);
        f.capacites[CPUID_8000_0001_ECX] = r.ecx;
        f.capacites[CPUID_8000_0001_EDX] = r.edx;
    }
    if f.niveau_etendu >= 0x8000_0007 {
        let r = cpuid(0x8000_0007);
        f.capacites[CPUID_8000_0007_EBX] = r.ebx;
        f.puissance = r.edx;
    }
    if f.niveau_etendu >= 0x8000_0008 {
        f.capacites[CPUID_8000_0008_EBX] = cpuid(0x8000_0008).ebx;
    }
    if f.niveau_etendu >= 0x8000_000A {
        f.capacites[CPUID_8000_000A_EDX] = cpuid(0x8000_000A).edx;
    }
    if f.niveau_etendu >= 0x8000_001F {
        f.capacites[CPUID_8000_001F_EAX] = cpuid(0x8000_001F).eax;
    }
    if f.niveau_etendu >= 0x8000_0021 {
        f.capacites[CPUID_8000_0021_EAX] = cpuid(0x8000_0021).eax;
    }
    // Les capacités éparses (scattered.c) : un bit pris dans une feuille
    // qui n'a pas de mot à elle, si la feuille existe.
    for &(bit, registre, rang, feuille, sous) in d::EPARSES {
        let max = cpuid(feuille & 0xFFFF_0000).eax;
        if max < feuille || max > (feuille | 0xFFFF) {
            continue;
        }
        let r = cpuid_sous(feuille, sous);
        let valeur = [r.eax, r.ebx, r.ecx, r.edx][registre as usize];
        if valeur & 1 << rang != 0 {
            f.poser(bit);
        }
    }
    controles_de_la_speculation(f);
    c.appliquer();
}

/// `init_speculation_control` : les noms communs (ibrs, ibpb, stibp, ssbd)
/// des contrôles que chaque fabricant annonce à sa façon.
fn controles_de_la_speculation(f: &mut Fiche) {
    if f.a(d::SPEC_CTRL) {
        f.poser(d::IBRS);
        f.poser(d::IBPB);
        f.poser(d::MSR_SPEC_CTRL);
    }
    if f.a(d::INTEL_STIBP) {
        f.poser(d::STIBP);
    }
    if f.a(d::SPEC_CTRL_SSBD) || f.a(d::VIRT_SSBD) {
        f.poser(d::SSBD);
    }
    if f.a(d::AMD_IBRS) {
        f.poser(d::IBRS);
        f.poser(d::MSR_SPEC_CTRL);
    }
    if f.a(d::AMD_IBPB) {
        f.poser(d::IBPB);
    }
    if f.a(d::AMD_STIBP) {
        f.poser(d::STIBP);
        f.poser(d::MSR_SPEC_CTRL);
    }
    if f.a(d::AMD_SSBD) {
        f.poser(d::SSBD);
        f.poser(d::MSR_SPEC_CTRL);
        f.effacer(d::VIRT_SSBD);
    }
}

/// `get_cpu_address_sizes`.
fn tailles_des_adresses(f: &mut Fiche) {
    if !f.a(d::CPUID) || f.niveau_etendu < 0x8000_0008 {
        f.clflush = 64;
        f.bits_physiques = 36;
        f.bits_virtuels = 48;
    } else {
        let a = cpuid(0x8000_0008).eax;
        f.bits_virtuels = a >> 8 & 0xFF;
        f.bits_physiques = a & 0xFF;
        if f.clflush == 0 {
            f.clflush = 32;
        }
    }
    f.alignement = f.clflush;
}

/// `get_model_name` : les 48 octets de CPUID 0x8000_0002 à 4, sans les
/// blancs du début et de la fin.
fn nom_du_modele(f: &mut Fiche) {
    if f.niveau_etendu < 0x8000_0004 {
        return;
    }
    let mut brut = [0u8; 48];
    for (i, feuille) in (0x8000_0002..=0x8000_0004).enumerate() {
        let r = cpuid(feuille);
        for (j, v) in [r.eax, r.ebx, r.ecx, r.edx].into_iter().enumerate() {
            brut[i * 16 + j * 4..][..4].copy_from_slice(&v.to_le_bytes());
        }
    }
    let fin = brut.iter().position(|&o| o == 0).unwrap_or(48);
    let texte = &brut[..fin];
    let debut = texte.iter().position(|&o| o != b' ').unwrap_or(texte.len());
    let texte = &texte[debut..];
    let longueur = texte.iter().rposition(|o| !o.is_ascii_whitespace()).map_or(0, |p| p + 1);
    f.nom = [0; 48];
    f.nom[..longueur].copy_from_slice(&texte[..longueur]);
    f.longueur_du_nom = longueur;
}

/// `filter_cpuid_features` : une capacité dont la feuille manque est ôtée.
fn filtrer(f: &mut Fiche) {
    for (bit, feuille) in [(d::MWAIT, 5u32), (d::DCA, 9), (d::XSAVE, 0xD)] {
        if f.a(bit) && feuille > f.niveau {
            f.effacer(bit);
        }
    }
}

// La topologie (topology_common.c, topology_ext.c, topology_amd.c).

/// Un balayage de la topologie (`struct topo_scan`) : pour chaque domaine,
/// de combien décaler le numéro d'APIC pour trouver celui du domaine du
/// dessus, et combien de processeurs logiques il compte.
struct Balayage {
    decalages: [u32; DOMAINES],
    nombres: [u32; DOMAINES],
    decalage_ebx1: u32,
    noeuds_par_paquet: u32,
    noeud: u32,
}

impl Balayage {
    /// `topology_update_dom`.
    fn mettre(&mut self, domaine: usize, decalage: u32, nombre: u32) {
        self.decalages[domaine] = decalage;
        self.nombres[domaine] = nombre;
    }

    /// `topology_set_dom` : ce domaine, et ceux du dessus pareils.
    fn poser(&mut self, domaine: usize, decalage: u32, nombre: u32) {
        for d in domaine..DOMAINES {
            self.mettre(d, decalage, nombre);
        }
    }
}

/// `parse_topology` : le numéro d'APIC initial (CPUID 1), le sien (lu dans
/// l'APIC, ou le même tôt), les décalages par fabricant.
fn balayer(c: &mut Contexte, apic: Option<u32>) -> Balayage {
    let mut b = Balayage { decalages: [0; DOMAINES], nombres: [0; DOMAINES], decalage_ebx1: 0, noeuds_par_paquet: 1, noeud: 0 };
    b.poser(SMT, 0, 1);
    b.poser(COEUR, 0, 1);
    if c.f.niveau < 1 {
        return b;
    }
    let ebx = cpuid(1).ebx;
    c.f.apic_initial = ebx >> 24;
    c.f.apic = apic.unwrap_or(c.f.apic_initial);
    b.decalage_ebx1 = ordre(ebx >> 16 & 0xFF);
    match c.f.fabricant {
        Fabricant::Amd | Fabricant::Hygon => topologie_amd(c, &mut b),
        Fabricant::Centaur | Fabricant::Zhaoxin => topologie_ancienne(c, &mut b),
        Fabricant::Intel => {
            if !topologie_etendue(c, &mut b) {
                topologie_ancienne(c, &mut b);
            }
            if c.f.niveau >= 0x1A {
                c.f.type_intel = (cpuid(0x1A).eax >> 24) as u8;
            }
        }
        Fabricant::Autre => {}
    }
    b
}

/// `parse_legacy` : les cœurs de CPUID 4, les fils matériels de CPUID 1.
fn topologie_ancienne(c: &Contexte, b: &mut Balayage) {
    let mut coeurs = 1;
    if c.f.niveau >= 4 {
        let a = cpuid_sous(4, 0).eax;
        if a & 0x1F != 0 {
            coeurs = (a >> 26) + 1;
        }
    }
    let mut decalage_coeur = ordre(coeurs);
    let mut decalage_smt = 0;
    if c.a(d::HT) {
        if b.decalage_ebx1 >= decalage_coeur {
            decalage_smt = b.decalage_ebx1 - decalage_coeur;
        }
        decalage_coeur += decalage_smt;
        coeurs <<= decalage_smt;
    }
    b.poser(SMT, decalage_smt, 1 << decalage_smt);
    b.poser(COEUR, decalage_coeur, coeurs);
}

/// `cpu_parse_topology_ext` : les feuilles 0x1F, 0x8000_0026 ou 0xB, une
/// sous-feuille par niveau ; réussie, elle pose xtopology.
fn topologie_etendue(c: &mut Contexte, b: &mut Balayage) -> bool {
    (c.f.niveau >= 0x1F && feuille_de_topologie(c, b, 0x1F))
        || (c.f.niveau_etendu >= 0x8000_0026 && feuille_de_topologie(c, b, 0x8000_0026))
        || (c.f.niveau >= 0xB && feuille_de_topologie(c, b, 0xB))
}

/// `parse_topology_leaf` et `topo_subleaf`.
fn feuille_de_topologie(c: &mut Contexte, b: &mut Balayage, feuille: u32) -> bool {
    // Le domaine de chaque type de niveau (0 : invalide).
    let (types, carte): (u32, &[usize]) = match feuille {
        0xB => (3, &[0, SMT, COEUR]),
        0x1F => (7, &[0, SMT, COEUR, MODULE, TUILE, PUCE, GROUPE]),
        _ => (5, &[0, SMT, COEUR, TUILE, PUCE]),
    };
    let mut sous = 0;
    loop {
        let r = cpuid_sous(feuille, sous);
        let (decalage, nombre, sorte, x2apic) = (r.eax & 0x1F, r.ebx & 0xFFFF, r.ecx >> 8 & 0xFF, r.edx);
        if nombre == 0 || sorte == 0 {
            break;
        }
        // Un type inconnu : le domaine après le dernier (Linux ne retient
        // jamais ce dernier : toujours 0, d'où le cœur).
        let domaine = if sorte >= types { COEUR } else { carte[sorte as usize] };
        if domaine == SMT {
            c.f.apic_initial = x2apic;
        }
        b.poser(domaine, decalage, nombre);
        sous += 1;
    }
    if sous == 0 {
        return false;
    }
    if b.decalages[SMT] == 0 && b.nombres[SMT] > 1 {
        let n = b.nombres[SMT];
        b.mettre(SMT, ordre(n), n);
    }
    c.poser(d::XTOPOLOGY);
    true
}

/// `cpu_parse_topology_amd`.
fn topologie_amd(c: &mut Contexte, b: &mut Balayage) {
    b.noeuds_par_paquet = 1;
    let suite = topologie_etendue(c, b) || {
        // `parse_8000_0008` : les bits du cœur dans le numéro d'APIC.
        c.f.niveau_etendu >= 0x8000_0008 && {
            let r = cpuid(0x8000_0008).ecx;
            let fils = (r & 0xFF) + 1;
            let mut decalage = r >> 12 & 0xF;
            if decalage == 0 {
                decalage = ordre(fils);
            }
            b.mettre(SMT, 0, 1);
            b.poser(COEUR, decalage, fils);
            true
        }
    };
    if suite && !feuille_8000_001e(c, b) && c.premier_a(d::NODEID_MSR) {
        // `parse_fam10h_node_id`.
        if let Some(m) = crate::cpu::lire_msr_protege(0xC001_100C) {
            b.noeuds_par_paquet = (m >> 3 & 7) as u32 + 1;
            b.noeud = (m & 7) as u32;
        }
    }
    if b.noeuds_par_paquet > 1 {
        c.poser(d::AMD_DCM);
    }
}

/// `parse_8000_001e` : le numéro d'APIC étendu, les fils par cœur, le nœud.
fn feuille_8000_001e(c: &mut Contexte, b: &mut Balayage) -> bool {
    if !c.premier_a(d::TOPOEXT) {
        return false;
    }
    let r = cpuid(0x8000_001E);
    if !c.a(d::XTOPOLOGY) {
        c.f.apic_initial = r.eax;
        if c.f.famille >= 0x17 {
            let fils = (r.ebx >> 8 & 0xFF) + 1;
            b.mettre(SMT, ordre(fils), fils);
        }
    }
    b.noeuds_par_paquet = (r.ecx >> 8 & 7) + 1;
    b.noeud = r.ecx & 0xFF;
    if c.f.fabricant == Fabricant::Hygon && !c.premier_a(d::HYPERVISOR) && c.f.modele <= 3 {
        let n = b.nombres[COEUR];
        b.poser(COEUR, 6, n);
    }
    true
}

/// `topo_set_ids` : le paquet et le cœur, d'après les décalages du système.
fn placer(c: &mut Contexte, b: &Balayage) {
    let decalages = c.communs.decalages;
    let apic = c.f.apic;
    c.f.paquet = apic >> decalages[GROUPE];
    c.f.coeur = (apic & ((1u64 << decalages[PAQUET]) - 1) as u32) >> decalages[SMT];
    if c.f.fabricant == Fabricant::Amd && c.f.famille < 0x17 && b.noeuds_par_paquet > 1 {
        c.f.coeur %= (b.nombres[COEUR] / b.noeuds_par_paquet).max(1);
    }
}

// Les caches (cacheinfo.c, common.c).

/// `cpu_detect_cache_sizes` : les feuilles 0x8000_0005 et 6 (AMD, et le
/// repli des autres).
fn caches_etendus(f: &mut Fiche) {
    if f.niveau_etendu >= 0x8000_0005 {
        let r = cpuid(0x8000_0005);
        f.cache = (r.ecx >> 24) + (r.edx >> 24);
        f.tlb = 0;
    }
    if f.niveau_etendu < 0x8000_0006 {
        return;
    }
    let r = cpuid(0x8000_0006);
    f.tlb += (r.ebx >> 16 & 0xFFF) + (r.ebx & 0xFFF);
    f.cache = r.ecx >> 16;
}

/// `init_intel_cacheinfo` : les caches de CPUID 4, le plus grand retenu.
/// Sans la feuille 4, Linux lit les descripteurs de la feuille 2 (une
/// table d'une centaine d'octets codés) : tout Intel de 64 bits a la
/// feuille 4 (depuis les Pentium 4 « Nocona », niveau 5), une fois
/// `deverrouiller_les_feuilles` passée ; restent les feuilles étendues.
fn caches_intel(f: &mut Fiche) {
    let (mut l1d, mut l1i, mut l2, mut l3) = (0, 0, 0, 0);
    if f.niveau < 4 {
        caches_etendus(f);
        return;
    }
    for i in 0.. {
        let r = cpuid_sous(4, i);
        let sorte = r.eax & 0x1F;
        if sorte == 0 {
            break;
        }
        let taille = (r.ecx + 1) * ((r.ebx & 0xFFF) + 1) * ((r.ebx >> 12 & 0x3FF) + 1) * ((r.ebx >> 22) + 1) / 1024;
        match (r.eax >> 5 & 7, sorte) {
            (1, 1) => l1d = taille,
            (1, 2) => l1i = taille,
            (2, _) => l2 = taille,
            (3, _) => l3 = taille,
            _ => {}
        }
    }
    f.cache = if l3 != 0 { l3 } else if l2 != 0 { l2 } else { l1i + l1d };
    if l2 == 0 {
        caches_etendus(f);
    }
}

// Intel (intel.c).

/// `early_init_intel`.
fn debut_intel(c: &mut Contexte) {
    let vfm = c.f.vfm_intel().unwrap_or(0);
    if c.f.famille >= 6 {
        c.f.microcode = crate::cpu::revision_du_microcode_intel();
    }
    let controles = [d::SPEC_CTRL, d::INTEL_STIBP, d::IBRS, d::IBPB, d::STIBP];
    if controles.iter().any(|&b| c.a(b)) && mauvais_microcode_spectre(&c.f) {
        for b in [d::IBRS, d::IBPB, d::STIBP, d::SPEC_CTRL, d::MSR_SPEC_CTRL, d::INTEL_STIBP, d::SSBD, d::SPEC_CTRL_SSBD] {
            c.effacer_partout(b);
        }
    }
    if vfm == intel::ATOM_BONNELL && c.f.pas <= 2 && c.f.microcode < 0x20E {
        c.effacer(d::PSE);
    }
    c.poser(d::SYSENTER32);
    if vfm == intel::P4_PRESCOTT && (c.f.pas == 3 || c.f.pas == 4) {
        c.f.bits_physiques = 36;
    }
    if c.f.puissance & 1 << 8 != 0 {
        c.poser(d::CONSTANT_TSC);
        c.poser(d::NONSTOP_TSC);
    } else if (intel::P4_PRESCOTT..=intel::P4_CEDARMILL).contains(&vfm)
        || (intel::CORE_YONAH..=intel::IVYBRIDGE).contains(&vfm)
    {
        c.poser(d::CONSTANT_TSC);
    }
    if [intel::ATOM_SALTWELL_MID, intel::ATOM_SALTWELL_TABLET, intel::ATOM_SILVERMONT_MID, intel::ATOM_AIRMONT_NP].contains(&vfm) {
        c.poser(d::NONSTOP_TSC_S3);
    }
    // PAT cassé jusqu'aux Yonah (de 32 bits) ; Quark (32 bits) sans PGE :
    // aucun processeur de 64 bits.
    if vfm >= intel::PENTIUM_M_DOTHAN {
        const CHAINES_RAPIDES: u64 = 1;
        if crate::cpu::lire_msr_protege(MISC_ENABLE).is_some_and(|m| m & CHAINES_RAPIDES != 0) {
            c.poser(d::REP_GOOD);
        } else {
            c.effacer_partout(d::REP_GOOD);
            c.effacer_partout(d::ERMS);
        }
    }
    // `check_memory_type_self_snoop_errata`.
    if [
        intel::CORE_YONAH, intel::CORE2_MEROM, intel::CORE2_MEROM_L, intel::CORE2_PENRYN, intel::CORE2_DUNNINGTON,
        intel::NEHALEM, intel::NEHALEM_G, intel::NEHALEM_EP, intel::NEHALEM_EX, intel::WESTMERE, intel::WESTMERE_EP,
        intel::SANDYBRIDGE,
    ]
    .contains(&vfm)
    {
        c.effacer_partout(d::SELFSNOOP);
    }
    // `detect_tme_early` : le chiffrement de la mémoire prend des bits de
    // l'adresse physique.
    if c.a(d::TME) {
        let activation = crate::cpu::lire_msr_protege(0x982).unwrap_or(0);
        if activation & 3 != 3 {
            c.effacer(d::TME);
        } else {
            c.f.bits_physiques -= (activation >> 32 & 0xF) as u32;
        }
    }
}

/// `bad_spectre_microcode` : les microcodes d'Intel dont les contrôles de la
/// spéculation étaient défectueux (début 2018) ; un hyperviseur ment sur sa
/// révision, Linux le croit alors à jour.
fn mauvais_microcode_spectre(f: &Fiche) -> bool {
    const MAUVAIS: &[(u16, u8, u32)] = &[
        (intel::KABYLAKE, 0x0B, 0x80),
        (intel::KABYLAKE, 0x0A, 0x80),
        (intel::KABYLAKE, 0x09, 0x80),
        (intel::KABYLAKE_L, 0x0A, 0x80),
        (intel::KABYLAKE_L, 0x09, 0x80),
        (intel::SKYLAKE_X, 0x03, 0x0100013E),
        (intel::SKYLAKE_X, 0x04, 0x0200003C),
        (intel::BROADWELL, 0x04, 0x28),
        (intel::BROADWELL_G, 0x01, 0x1B),
        (intel::BROADWELL_D, 0x02, 0x14),
        (intel::BROADWELL_D, 0x03, 0x07000011),
        (intel::BROADWELL_X, 0x01, 0x0B000025),
        (intel::HASWELL_L, 0x01, 0x21),
        (intel::HASWELL_G, 0x01, 0x18),
        (intel::HASWELL, 0x03, 0x23),
        (intel::HASWELL_X, 0x02, 0x3B),
        (intel::HASWELL_X, 0x04, 0x10),
        (intel::IVYBRIDGE_X, 0x04, 0x42A),
        (intel::SANDYBRIDGE_X, 0x06, 0x61B),
        (intel::SANDYBRIDGE_X, 0x07, 0x712),
    ];
    if f.a(d::HYPERVISOR) {
        return false;
    }
    let vfm = f.vfm_intel();
    MAUVAIS.iter().find(|&&(m, pas, _)| Some(m) == vfm && pas == f.pas).is_some_and(|&(_, _, r)| f.microcode <= r)
}

/// `init_intel`.
fn init_intel(c: &mut Contexte) {
    debut_intel(c);
    caches_intel(&mut c.f);
    if c.f.niveau > 9 {
        let a = cpuid(10).eax;
        if a & 0xFF != 0 && (a >> 8 & 0xFF) > 1 {
            c.poser(d::ARCH_PERFMON);
        }
    }
    if c.a(d::XMM2) {
        c.poser(d::LFENCE_RDTSC);
    }
    if c.premier_a(d::DS) {
        let m = crate::cpu::lire_msr_protege(MISC_ENABLE).unwrap_or(u64::MAX);
        if m & 1 << 11 == 0 {
            c.poser(d::BTS);
        }
        if m & 1 << 12 == 0 {
            c.poser(d::PEBS);
        }
    }
    let vfm = c.f.vfm_intel().unwrap_or(0);
    if c.premier_a(d::CLFLUSH) && [intel::CORE2_DUNNINGTON, intel::NEHALEM_EX, intel::WESTMERE_EX].contains(&vfm) {
        c.poser(d::BUG_CLFLUSH_MONITOR);
    }
    if c.premier_a(d::MWAIT) && [intel::ATOM_GOLDMONT, intel::LUNARLAKE_M].contains(&vfm) {
        c.poser(d::BUG_MONITOR);
    }
    if c.f.famille == 15 {
        c.f.alignement = c.f.clflush * 2;
    }
    if [
        intel::SKYLAKE_X, intel::ICELAKE_X, intel::ICELAKE_D, intel::ICELAKE, intel::ICELAKE_L, intel::ICELAKE_NNPI,
        intel::TIGERLAKE_L, intel::TIGERLAKE,
    ]
    .contains(&vfm)
    {
        c.poser(d::PREFER_YMM);
    }
    controle_des_fonctions(c);
    // `init_intel_misc_features` : le CPUID qui fait faute en anneau 3
    // (une capacité, lue dans MSR_PLATFORM_INFO). Linux y met aussi en
    // service le MWAIT des programmes sur les Xeon Phi : pas nous.
    if crate::cpu::lire_msr_protege(0x140).is_some()
        && crate::cpu::lire_msr_protege(0xCE).is_some_and(|m| m & 1 << 31 != 0)
    {
        c.poser(d::CPUID_FAULT);
    }
}

/// `init_ia32_feat_ctl` : ce que le micrologiciel a permis (VMX, SGX), dans
/// IA32_FEAT_CTL. Non verrouillé, Linux le verrouille avec ce dont il se
/// sert : sans KVM ni pilote SGX, ni l'un ni l'autre ; pareil ici (un
/// programme ne pourra pas les mettre en service derrière le noyau).
fn controle_des_fonctions(c: &mut Contexte) {
    const FEAT_CTL: u32 = 0x3A;
    const VERROUILLE: u64 = 1;
    const VMX_HORS_SMX: u64 = 1 << 2;
    const SGX: u64 = 1 << 18;
    let Some(mut m) = crate::cpu::lire_msr_protege(FEAT_CTL) else {
        c.effacer(d::VMX);
        c.effacer(d::SGX);
        return;
    };
    if m & VERROUILLE == 0 {
        m = VERROUILLE;
        crate::cpu::verrouiller_le_controle_des_fonctions();
    }
    c.poser(d::MSR_IA32_FEAT_CTL);
    if c.a(d::VMX) {
        if m & VMX_HORS_SMX == 0 {
            c.effacer(d::VMX);
        } else {
            capacites_vmx(c);
        }
    }
    if m & SGX == 0 {
        c.effacer(d::SGX);
    }
}

/// `init_vmx_capabilities` : la ligne « vmx flags », et les drapeaux de
/// Linux qui la résument.
fn capacites_vmx(c: &mut Contexte) {
    let msr = |n: u32| crate::cpu::lire_msr_protege(n).unwrap_or(0);
    let haut = |v: u64| (v >> 32) as u32;
    let (primaires, secondaires, tertiaires) = (msr(0x482), msr(0x48B), msr(0x492));
    let (broches, fonctions, ept_vpid) = (msr(0x481), msr(0x491), msr(0x48C));
    let v = &mut c.f.vmx;
    v[1] = haut(primaires);
    v[2] = haut(secondaires);
    v[3] = tertiaires as u32;
    v[4] = haut(tertiaires);
    let (ept, vpid) = (ept_vpid as u32, haut(ept_vpid));
    v[0] = haut(broches) & 0xFFFF | (vpid & 1) << 16 | (haut(fonctions) & 0xF) << 28;
    let a = |v: &[u32; d::MOTS_VMX], b: u16| v[b as usize / 32] & 1 << (b % 32) != 0;
    let poser = |v: &mut [u32; d::MOTS_VMX], b: u16| v[b as usize / 32] |= 1 << (b % 32);
    for (bit_ept, capacite) in [(0, vmx::EPT_EXECUTE_ONLY), (21, vmx::EPT_AD), (17, vmx::EPT_1GB), (7, vmx::EPT_5LEVEL)] {
        if ept & 1 << bit_ept != 0 {
            poser(v, capacite);
        }
    }
    if a(v, vmx::VIRTUAL_TPR) && a(v, vmx::VIRT_APIC_ACCESSES) {
        poser(v, vmx::FLEXPRIORITY);
    }
    if a(v, vmx::VIRTUAL_TPR) && a(v, vmx::APIC_REGISTER_VIRT) && a(v, vmx::VIRT_INTR_DELIVERY) && a(v, vmx::POSTED_INTR) {
        poser(v, vmx::APICV);
    }
    let v = c.f.vmx;
    for (capacite, drapeau) in [
        (vmx::VIRTUAL_TPR, d::TPR_SHADOW),
        (vmx::FLEXPRIORITY, d::FLEXPRIORITY),
        (vmx::VIRTUAL_NMIS, d::VNMI),
        (vmx::EPT, d::EPT),
        (vmx::EPT_AD, d::EPT_AD),
        (vmx::VPID, d::VPID),
    ] {
        if a(&v, capacite) {
            c.poser(drapeau);
        }
    }
}

// AMD et Hygon (amd.c, hygon.c).

/// `early_init_amd` et `early_init_hygon`.
fn debut_amd(c: &mut Contexte) {
    let hygon = c.f.fabricant == Fabricant::Hygon;
    if c.f.famille >= 0xF || hygon {
        c.poser(d::K8);
    }
    c.f.microcode = crate::cpu::lire_msr_protege(0x8B).map_or(0, |m| m as u32);
    if c.f.puissance & 1 << 8 != 0 {
        c.poser(d::CONSTANT_TSC);
        c.poser(d::NONSTOP_TSC);
    }
    if c.f.puissance & 1 << 12 != 0 {
        c.poser(d::ACC_POWER);
    }
    if c.f.puissance & 1 << 14 != 0 {
        c.poser(d::RAPL);
    }
    c.poser(d::SYSCALL32);
    if c.premier_a(d::APIC) {
        if hygon || c.f.famille > 0x16 {
            c.poser(d::EXTD_APICID);
        } else if c.f.famille >= 0xF {
            // Le numéro d'APIC sur 8 bits, réglé dans le pont nord (bus 0,
            // périphérique 24, fonction 0, registre 0x68).
            let a = crate::pci::Adresse { bus: 0, periph: 24, fonction: 0 };
            if crate::pci::configuration().lire32(a, 0x68) >> 17 & 3 == 3 {
                c.poser(d::EXTD_APICID);
            }
        }
    }
    c.poser(d::VMMCALL);
    if hygon {
        return;
    }
    // `early_detect_mem_encrypt` : SME et SEV ne valent que si le
    // micrologiciel a permis le chiffrement de la mémoire ; SME, de plus,
    // seulement si le noyau s'en sert (pas nous, ni Linux sans
    // mem_encrypt=on).
    if c.a(d::SME) || c.a(d::SEV) {
        let syscfg = crate::cpu::lire_msr_protege(0xC001_0010).unwrap_or(0);
        if syscfg & 1 << 23 == 0 {
            for b in [d::SME, d::SEV, d::SEV_ES, d::SEV_SNP] {
                c.effacer_partout(b);
            }
        } else {
            c.f.bits_physiques -= cpuid(0x8000_001F).ebx >> 6 & 0x3F;
            c.effacer_partout(d::SME);
            let hwcr = crate::cpu::lire_msr_protege(0xC001_0015).unwrap_or(0);
            if hwcr & 1 << 0 == 0 {
                for b in [d::SEV, d::SEV_ES, d::SEV_SNP] {
                    c.effacer_partout(b);
                }
            }
        }
    }
    if !c.a(d::HYPERVISOR) && !c.a(d::IBPB_BRTYPE) {
        if c.f.famille == 0x17 && c.premier_a(d::AMD_IBPB) {
            c.forcer(d::IBPB_BRTYPE);
        } else if c.f.famille >= 0x19 && crate::cpu::barriere_sbpb() {
            // PRED_CMD_SBPB accepté : la barrière sans les retours.
            c.forcer(d::IBPB_BRTYPE);
            c.forcer(d::SBPB);
        }
    }
}

/// `bsp_init_amd` et `bsp_init_hygon` : le premier processeur seulement.
fn premier_amd(c: &mut Contexte) {
    let hygon = c.f.fabricant == Fabricant::Hygon;
    // SSBD par LS_CFG, un MSR propre à chaque famille, quand CPUID n'en dit
    // rien.
    if !c.a(d::AMD_SSBD) && !c.a(d::VIRT_SSBD) && (hygon || (0x15..=0x17).contains(&c.f.famille))
        && crate::cpu::lire_msr_protege(0xC001_1020).is_some()
    {
        c.forcer(d::LS_CFG_SSBD);
        c.forcer(d::SSBD);
    }
    if hygon {
        return;
    }
    let (famille, modele) = (c.f.famille, c.f.modele);
    let zen = match (famille, modele) {
        (0x17, 0x00..=0x2F | 0x50..=0x5F) => Some(d::ZEN1),
        (0x17, 0x30..=0x4F | 0x60..=0x7F | 0x90..=0x91 | 0xA0..=0xAF) => Some(d::ZEN2),
        (0x19, 0x00..=0x0F | 0x20..=0x5F) => Some(d::ZEN3),
        (0x19, 0x10..=0x1F | 0x60..=0xAF) => Some(d::ZEN4),
        (0x1A, 0x00..=0x2F | 0x40..=0x4F | 0x60..=0x7F) => Some(d::ZEN5),
        (0x1A, 0x50..=0x5F | 0x80..=0xAF | 0xC0..=0xCF) => Some(d::ZEN6),
        _ => None,
    };
    match zen {
        Some(z) => c.forcer(z),
        // `default: goto warn` de `bsp_init_amd` : un modèle que cette table ne
        // connaît pas, dans une famille de Zen, s'arrête là (Linux s'en plaint
        // d'un WARN_ONCE) : ni SNP, ni TSA, ni CPUID_FAULT, plutôt que les
        // règles d'un Zen que nous ne savons pas être.
        None if matches!(famille, 0x17 | 0x19 | 0x1A) => return,
        None => {}
    }
    // `bsp_determine_snp` : héberger des invités SEV-SNP demande la table
    // RMP, que nous ne préparons pas.
    if c.a(d::SEV_SNP) {
        c.effacer_partout(d::SEV_SNP);
    }
    // `tsa_init`.
    if !c.a(d::HYPERVISOR) {
        if c.a(d::ZEN3) || c.a(d::ZEN4) {
            if microcode_au_moins(&c.f, MICROCODE_TSA) {
                c.forcer(d::VERW_CLEAR);
            }
        } else {
            c.forcer(d::TSA_SQ_NO);
            c.forcer(d::TSA_L1_NO);
        }
    }
    if c.a(d::GP_ON_USER_CPUID) {
        c.forcer(d::CPUID_FAULT);
    }
}

/// Les microcodes d'AMD qui corrigent les Transient Scheduler Attacks
/// (famille, modèle, pas, révision).
const MICROCODE_TSA: &[(u8, u8, u8, u32)] = &[
    (0x19, 0x01, 0x1, 0x0a0011d7),
    (0x19, 0x01, 0x2, 0x0a00123b),
    (0x19, 0x08, 0x2, 0x0a00820d),
    (0x19, 0x11, 0x1, 0x0a10114c),
    (0x19, 0x11, 0x2, 0x0a10124c),
    (0x19, 0x18, 0x1, 0x0a108109),
    (0x19, 0x21, 0x0, 0x0a20102e),
    (0x19, 0x21, 0x2, 0x0a201211),
    (0x19, 0x44, 0x1, 0x0a404108),
    (0x19, 0x50, 0x0, 0x0a500012),
    (0x19, 0x61, 0x2, 0x0a60120a),
    (0x19, 0x74, 0x1, 0x0a704108),
    (0x19, 0x75, 0x2, 0x0a705208),
    (0x19, 0x78, 0x0, 0x0a708008),
    (0x19, 0x7c, 0x0, 0x0a70c008),
    (0x19, 0xa0, 0x2, 0x0aa00216),
];

/// `x86_match_min_microcode_rev` pour une table d'AMD : le processeur y
/// est (famille, modèle, pas), avec au moins la révision dite.
fn microcode_au_moins(f: &Fiche, table: &[(u8, u8, u8, u32)]) -> bool {
    f.fabricant == Fabricant::Amd
        && table.iter().any(|&(fa, m, p, r)| (fa, m, p) == (f.famille, f.modele, f.pas) && f.microcode >= r)
}

/// `init_amd` et `init_hygon`.
fn init_amd(c: &mut Contexte) {
    let hygon = c.f.fabricant == Fabricant::Hygon;
    debut_amd(c);
    // Le bit 31 de CPUID 1 EDX (PBE chez Intel) n'a pas de sens ici.
    c.effacer(31);
    if hygon || c.f.famille >= 0x10 {
        c.poser(d::REP_GOOD);
    }
    if !hygon {
        if c.a(d::FSRM) {
            c.poser(d::FSRS);
        }
        match c.f.famille {
            0xF => {
                // `init_amd_k8`.
                let signature = cpuid(1).eax;
                if (0x0F48..0x0F50).contains(&signature) || signature >= 0x0F58 {
                    c.poser(d::REP_GOOD);
                }
                if c.f.modele < 0x14 && c.a(d::LAHF_LM) && !c.a(d::HYPERVISOR) {
                    c.effacer(d::LAHF_LM);
                }
                if c.f.longueur_du_nom == 0 {
                    c.f.nom[..6].copy_from_slice(b"Hammer");
                    c.f.longueur_du_nom = 6;
                }
                c.poser(d::BUG_SWAPGS_FENCE);
                if c.f.modele > 0x41 || (c.f.modele == 0x41 && c.f.pas >= 2) {
                    c.forcer(d::BUG_AMD_E400);
                }
            }
            0x10 => {
                // `init_amd_gh`.
                c.poser(d::BUG_AMD_TLB_MMATCH);
                if c.f.modele > 2 || (c.f.modele == 2 && c.f.pas >= 1) {
                    c.forcer(d::BUG_AMD_E400);
                }
            }
            // Familles 0x15 et 0x16 : Linux cache RDRAND, cassé au retour
            // d'une mise en veille, que nous n'avons pas.
            _ => {}
        }
        if c.f.famille >= 0x17 {
            c.forcer(d::ZEN);
        }
        if c.premier_a(d::ZEN1) {
            // `init_amd_zen1`.
            if !microcode_au_moins(&c.f, &[(0x17, 0x01, 0x2, 0x0800126e), (0x17, 0x31, 0x0, 0x08301052)]) {
                c.effacer(d::XSAVES);
            }
            if !c.a(d::HYPERVISOR) && !c.a(d::CPB) {
                c.poser(d::CPB);
            }
            c.forcer(d::BUG_DIV0);
            if c.f.modele < 0x30 {
                c.effacer(d::IRPERF);
            }
        } else if c.premier_a(d::ZEN2) {
            if !microcode_au_moins(&c.f, &[(0x17, 0x01, 0x2, 0x0800126e), (0x17, 0x31, 0x0, 0x08301052)]) {
                c.effacer(d::XSAVES);
            }
            if c.f.modele == 0x47 && c.f.pas == 0 {
                c.effacer(d::RDSEED);
                crate::cpu::cacher_rdseed_a_cpuid();
            }
            c.effacer(d::INVLPGB);
        } else if c.premier_a(d::ZEN3) {
            if !c.a(d::HYPERVISOR) && !c.a(d::BTC_NO) {
                c.poser(d::BTC_NO);
            }
        } else if c.premier_a(d::ZEN4) {
            if matches!(c.f.modele, 0x18..=0x1F | 0x60..=0x7F) {
                c.effacer(d::V_VMSAVE_VMLOAD);
            }
        } else if c.premier_a(d::ZEN5) {
            const RDSEED_ZEN5: &[(u8, u8, u8, u32)] = &[
                (0x1a, 0x02, 0x1, 0x0b00215a),
                (0x1a, 0x08, 0x1, 0x0b008121),
                (0x1a, 0x11, 0x0, 0x0b101054),
                (0x1a, 0x24, 0x0, 0x0b204037),
                (0x1a, 0x44, 0x0, 0x0b404035),
                (0x1a, 0x44, 0x1, 0x0b404108),
                (0x1a, 0x60, 0x0, 0x0b600037),
                (0x1a, 0x68, 0x0, 0x0b608038),
                (0x1a, 0x70, 0x0, 0x0b700037),
            ];
            if !microcode_au_moins(&c.f, RDSEED_ZEN5) {
                c.effacer(d::RDSEED);
                crate::cpu::cacher_rdseed_a_cpuid();
            }
        }
        if c.f.famille >= 6 && !c.a(d::XSAVEERPTR) {
            c.poser(d::BUG_FXSAVE_LEAK);
        }
    } else {
        c.poser(d::ZEN);
        c.poser(d::CPB);
    }
    caches_etendus(&mut c.f);
    if c.a(d::SVM) && crate::cpu::lire_msr_protege(0xC001_0114).is_some_and(|m| m & 0x10 != 0) {
        c.effacer(d::SVM);
    }
    if hygon || (!c.a(d::LFENCE_RDTSC) && c.a(d::XMM2)) {
        if c.a(d::XMM2) {
            c.poser(d::LFENCE_RDTSC);
        }
    }
    if hygon || c.f.famille > 0x11 {
        c.poser(d::ARAT);
    }
    if !hygon && !c.a(d::_3DNOWPREFETCH) && (c.a(d::_3DNOW) || c.a(d::LM)) {
        c.poser(d::_3DNOWPREFETCH);
    }
    c.poser(d::BUG_SYSRET_SS_ATTRS);
    segment_nul(c);
    c.effacer(d::APIC_MSRS_FENCE);
}

/// `check_null_seg_clears_base` : charger le sélecteur nul dans FS en
/// efface-t-il la base ? Sinon, un défaut (null_seg) que le noyau contourne
/// en rechargeant la base.
fn segment_nul(c: &mut Contexte) {
    if c.a(d::NULL_SEL_CLR_BASE) {
        return;
    }
    if c.a(d::HYPERVISOR) {
        c.poser(d::BUG_NULL_SEG);
        return;
    }
    if (c.f.famille == 0x17 || c.f.famille == 0x18) && crate::cpu::selecteur_nul_efface_la_base() {
        return;
    }
    c.poser(d::BUG_NULL_SEG);
}

/// `ppin_init` : le numéro d'inventaire du processeur, lisible seulement si
/// le micrologiciel l'a mis en service (Linux le met en service lui-même,
/// pour ses rapports d'erreurs machine ; pas nous).
fn numero_d_inventaire(c: &mut Contexte) {
    const MODELES: &[u16] = &[
        intel::IVYBRIDGE_X, intel::HASWELL_X, intel::BROADWELL_D, intel::BROADWELL_X, intel::SKYLAKE_X,
        intel::ICELAKE_X, intel::ICELAKE_D, intel::SAPPHIRERAPIDS_X, intel::EMERALDRAPIDS_X, intel::XEON_PHI_KNL,
        intel::XEON_PHI_KNM,
    ];
    let (capacite, controle) = if c.a(d::AMD_PPIN) {
        (d::AMD_PPIN, 0xC001_02F0)
    } else if c.a(d::INTEL_PPIN) || c.f.vfm_intel().is_some_and(|v| MODELES.contains(&v)) {
        (d::INTEL_PPIN, 0x4E)
    } else {
        return;
    };
    match crate::cpu::lire_msr_protege(controle) {
        Some(v) if v & 2 != 0 => c.poser(capacite),
        _ => c.effacer_partout(capacite),
    }
}

/// Les capacités AVX-512, AMX, APX et MPX dont XCR0 ne sauve pas l'état
/// (sse.rs), pour tous (voir l'en-tête).
fn etats_non_sauves(c: &mut Contexte) {
    let composants = crate::sse::composants();
    // Les composants des programmes et la capacité qui les demande
    // (`xsave_cpuid_features`).
    for (composant, capacite) in [(3, d::MPX), (4, d::MPX), (5, d::AVX512F), (6, d::AVX512F), (7, d::AVX512F), (17, d::AMX_TILE), (18, d::AMX_TILE), (19, d::APX)] {
        if c.a(capacite) && composants & 1 << composant == 0 {
            c.effacer_partout(capacite);
        }
    }
}

/// `detect_art` (tsc.c) : l'horloge toujours en marche d'Intel, liée au TSC
/// par CPUID 0x15 ; pas sous un hyperviseur, ni sur les plateformes dont le
/// TSC se remet à zéro de lui-même (`tsc_async_resets`, aucun PC).
fn horloge_toujours_en_marche(c: &mut Contexte) {
    if c.f.niveau < 0x15 || c.a(d::HYPERVISOR) || !c.a(d::NONSTOP_TSC) || !c.a(d::TSC_ADJUST) {
        return;
    }
    // Le dénominateur du rapport TSC/horloge (`ART_MIN_DENOMINATOR`).
    if cpuid(0x15).eax >= 1 {
        c.forcer(d::ART);
    }
}

/// `apic_validate_deadline_timer` : le minuteur « échéance TSC » de l'APIC
/// est défectueux sur ces Intel avec un microcode plus ancien.
fn echeance_tsc(c: &mut Contexte) {
    const ERRATA: &[(u16, u16, u32)] = &[
        (intel::HASWELL_X, 1 << 2, 0x3a),
        (intel::HASWELL_X, 1 << 4, 0x0f),
        (intel::BROADWELL_X, 0xFFFF, 0x0b000020),
        (intel::BROADWELL_D, 1 << 2, 0x00000011),
        (intel::BROADWELL_D, 1 << 3, 0x0700000e),
        (intel::BROADWELL_D, 1 << 4, 0x0f00000c),
        (intel::BROADWELL_D, 1 << 5, 0x0e000003),
        (intel::SKYLAKE_X, 1 << 3, 0x01000136),
        (intel::SKYLAKE_X, 1 << 4, 0x02000014),
        (intel::SKYLAKE_X, 0xFFE0, 0),
        (intel::HASWELL, 0xFFFF, 0x22),
        (intel::HASWELL_L, 0xFFFF, 0x20),
        (intel::HASWELL_G, 0xFFFF, 0x17),
        (intel::BROADWELL, 0xFFFF, 0x25),
        (intel::BROADWELL_G, 0xFFFF, 0x17),
        (intel::SKYLAKE_L, 0xFFFF, 0xb2),
        (intel::SKYLAKE, 0xFFFF, 0xb2),
        (intel::KABYLAKE_L, 0xFFFF, 0x52),
        (intel::KABYLAKE, 0xFFFF, 0x52),
    ];
    if !c.a(d::TSC_DEADLINE_TIMER) || c.a(d::HYPERVISOR) {
        return;
    }
    let vfm = c.f.vfm_intel();
    if let Some(&(_, _, revision)) = ERRATA.iter().find(|&&(m, pas, _)| Some(m) == vfm && pas & 1 << c.f.pas != 0)
        && c.f.microcode < revision
    {
        c.effacer_partout(d::TSC_DEADLINE_TIMER);
    }
}

/// `identify_cpu` : la fiche d'un processeur, sur lui-même. Le premier est
/// passé avant par `early_identify_cpu` (`identifier_le_premier`).
fn identifier(c: &mut Contexte, apic: Option<u32>) {
    let numero = c.f.numero;
    c.f = Fiche::vide();
    c.f.numero = numero;
    // `generic_identify`.
    detecter(&mut c.f);
    trouver_le_fabricant(&mut c.f);
    let fabricant_du_premier = if c.premier { c.f.fabricant } else { c.reference.fabricant };
    deverrouiller_les_feuilles(&mut c.f, fabricant_du_premier);
    lire_les_capacites(c);
    tailles_des_adresses(&mut c.f);
    nom_du_modele(&mut c.f);
    // `cpu_parse_topology`.
    let b = balayer(c, apic);
    placer(c, &b);
    c.appliquer();
    c.poser(d::APIC_MSRS_FENCE);
    match c.f.fabricant {
        Fabricant::Intel => init_intel(c),
        Fabricant::Amd | Fabricant::Hygon => init_amd(c),
        _ => caches_etendus(&mut c.f),
    }
    filtrer(&mut c.f);
    if c.f.longueur_du_nom == 0 {
        let mut nom = Tampon { octets: [0; 48], longueur: 0 };
        let _ = write!(nom, "{:02x}/{:02x}", c.f.famille, c.f.modele);
        c.f.nom = nom.octets;
        c.f.longueur_du_nom = nom.longueur;
    }
    // `x86_init_rdrand` : un RDRAND qui rend toujours la même valeur (des
    // AMD après une mise en veille) est ôté, RDSEED avec.
    if c.a(d::RDRAND) && !crate::aleatoire::rdrand_fiable() {
        c.effacer(d::RDRAND);
        c.effacer(d::RDSEED);
    }
    c.appliquer();
    if !c.premier {
        // Les défauts du premier valent pour tous.
        for i in d::MOTS_CAPACITES..MOTS {
            c.f.capacites[i] |= c.reference.capacites[i];
        }
    }
    numero_d_inventaire(c);
}

/// `tsx_init` (tsx.c), le premier processeur, avec le réglage par défaut de
/// Linux (« off ») : un Intel dont CPUID dit RTM_ALWAYS_ABORT (TSX y avorte
/// toujours) n'annonce plus RTM ni HLE, et CPUID s'en tait ; un Intel dont
/// IA32_ARCH_CAPABILITIES dit qu'il a IA32_TSX_CTRL le coupe par lui, et
/// n'annonce plus RTM ni HLE non plus. Sans cela, « flags » montrerait hle et
/// rtm sur un Intel récent, que Linux cache et dont tout programme saurait
/// qu'ils ne servent à rien.
fn tsx_init(c: &mut Contexte) {
    const TSX_CTRL_MSR: u64 = 1 << 7;
    tsx_dev_mode_disable(c);
    if c.premier_a(d::RTM_ALWAYS_ABORT) {
        c.communs.tsx = EtatTsx::ToujoursAvorte;
        tsx_clear_cpuid(c);
        c.effacer_partout(d::RTM);
        c.effacer_partout(d::HLE);
        return;
    }
    let arch = if c.a(d::ARCH_CAPABILITIES) { crate::cpu::lire_msr_protege(0x10A).unwrap_or(0) } else { 0 };
    if arch & TSX_CTRL_MSR == 0 {
        c.communs.tsx = EtatTsx::PasPrisEnCharge;
        return;
    }
    c.forcer(d::MSR_TSX_CTRL);
    c.communs.tsx = EtatTsx::Coupe;
    crate::cpu::couper_tsx();
    c.effacer_partout(d::RTM);
    c.effacer_partout(d::HLE);
}

/// `tsx_ap_init` : un secondaire refait les écritures de `tsx_init` sur lui.
fn tsx_ap_init(c: &mut Contexte) {
    tsx_dev_mode_disable(c);
    match c.communs.tsx {
        EtatTsx::Coupe => {
            crate::cpu::couper_tsx();
        }
        EtatTsx::ToujoursAvorte => tsx_clear_cpuid(c),
        EtatTsx::PasPrisEnCharge => {}
    }
}

/// `tsx_dev_mode_disable` : seulement sur un processeur qui a le défaut TAA,
/// IA32_TSX_CTRL et SRBDS_CTRL.
fn tsx_dev_mode_disable(c: &mut Contexte) {
    if c.premier_a(d::BUG_TAA) && c.a(d::MSR_TSX_CTRL) && c.a(d::SRBDS_CTRL)
        && crate::cpu::fermer_le_mode_de_developpement_de_tsx()
    {
        c.forcer(d::RTM_ALWAYS_ABORT);
    }
}

/// `tsx_clear_cpuid`.
fn tsx_clear_cpuid(c: &Contexte) {
    if c.premier_a(d::RTM_ALWAYS_ABORT) && c.premier_a(d::TSX_FORCE_ABORT) {
        crate::cpu::cacher_tsx_a_cpuid(true);
    } else if c.a(d::MSR_TSX_CTRL) {
        crate::cpu::cacher_tsx_a_cpuid(false);
    }
}

/// Un petit tampon d'écriture sans allocation (le nom de repli).
struct Tampon {
    octets: [u8; 48],
    longueur: usize,
}

impl Write for Tampon {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let fin = self.longueur + s.len();
        self.octets.get_mut(self.longueur..fin).ok_or(fmt::Error)?.copy_from_slice(s.as_bytes());
        self.longueur = fin;
        Ok(())
    }
}

/// Le premier processeur : `early_identify_cpu` (les règles pour tous, la
/// topologie du système, les défauts), puis `identify_cpu`. Après sse.rs
/// (XCR0) et avant les secondaires. `apic` : le numéro de son APIC local,
/// s'il sert (sinon celui que dit CPUID).
pub fn identifier_le_premier(apic: Option<u32>) {
    let mut communs = COMMUNS.verrouiller();
    let mut c = Contexte { f: Fiche::vide(), communs: &mut communs, premier: true, reference: Fiche::vide() };
    detecter(&mut c.f);
    trouver_le_fabricant(&mut c.f);
    let fabricant = c.f.fabricant;
    deverrouiller_les_feuilles(&mut c.f, fabricant);
    lire_les_capacites(&mut c);
    c.forcer(d::CPUID);
    tailles_des_adresses(&mut c.f);
    // `cpu_init_topology` : les décalages du système.
    let b = balayer(&mut c, None);
    c.communs.decalages = b.decalages;
    match c.f.fabricant {
        Fabricant::Intel => debut_intel(&mut c),
        Fabricant::Amd | Fabricant::Hygon => debut_amd(&mut c),
        _ => {}
    }
    filtrer(&mut c.f);
    if matches!(c.f.fabricant, Fabricant::Amd | Fabricant::Hygon) {
        premier_amd(&mut c);
    }
    c.forcer(d::ALWAYS);
    crate::failles_du_processeur::poser_les_defauts(&mut c);
    // Quatre niveaux de tables des pages : pas de LA57 (`pgtable_l5_enabled`).
    c.effacer_partout(d::LA57);
    c.forcer(d::NOPL);
    etats_non_sauves(&mut c);
    // `identify_boot_cpu`.
    identifier(&mut c, apic);
    tsx_init(&mut c);
    horloge_toujours_en_marche(&mut c);
    echeance_tsc(&mut c);
    let fiche = c.f;
    drop(communs);
    FICHES.verrouiller()[0] = Some(fiche);
}

/// Un processeur secondaire, sur lui-même (`identify_secondary_cpu`), une
/// fois en service : sa fiche, avec les règles du premier.
pub fn identifier_ce_processeur(numero: u32, apic: u32) {
    let Some(reference) = FICHES.verrouiller()[0] else { return };
    let mut communs = COMMUNS.verrouiller();
    let mut f = Fiche::vide();
    f.numero = numero;
    let mut c = Contexte { f, communs: &mut communs, premier: false, reference };
    identifier(&mut c, Some(apic));
    tsx_ap_init(&mut c);
    let fiche = c.f;
    drop(communs);
    FICHES.verrouiller()[numero as usize] = Some(fiche);
}

/// Les noms de la ligne « power management » (`x86_power_flags`) : les
/// bits de CPUID 0x8000_0007 EDX ; le bit 8 (TSC invariant) est dit par
/// constant_tsc.
const PUISSANCE: [&str; 13] = [
    "ts", "fid", "vid", "ttp", "tm", "stc", "100mhzsteps", "hwpstate", "", "cpb", "eff_freq_ro", "proc_feedback",
    "acc_power",
];

/// Le bloc de /proc/cpuinfo du processeur `n` (`show_cpuinfo`), s'il est en
/// service et identifié.
pub fn ecrire_cpuinfo(t: &mut impl Write, n: usize) -> Option<fmt::Result> {
    let en_service = processeur::masque_en_service();
    // Les frères (les processeurs en service du même paquet) et les cœurs
    // du paquet (`booted_cores`), comptés sous le verrou : la table entière
    // ne tiendrait pas sur la pile.
    let (f, freres, coeurs) = {
        let fiches = FICHES.verrouiller();
        let f = fiches.get(n).copied().flatten().filter(|_| en_service & 1 << n != 0)?;
        let du_paquet = |i: usize, g: &Option<Fiche>| g.as_ref().filter(|g| en_service & 1 << i != 0 && g.paquet == f.paquet).map(|g| g.coeur);
        let (mut freres, mut coeurs) = (0, 0);
        for (i, g) in fiches.iter().enumerate() {
            let Some(coeur) = du_paquet(i, g) else { continue };
            freres += 1;
            if !fiches[..i].iter().enumerate().any(|(j, h)| du_paquet(j, h) == Some(coeur)) {
                coeurs += 1;
            }
        }
        (f, freres, coeurs)
    };
    Some(ecrire_le_bloc(t, &f, freres, coeurs))
}

fn texte(o: &[u8]) -> &str {
    core::str::from_utf8(o).unwrap_or("unknown")
}

fn ecrire_le_bloc(t: &mut impl Write, f: &Fiche, freres: usize, coeurs: usize) -> fmt::Result {
    let fabricant = if f.nom_du_fabricant[0] != 0 { texte(&f.nom_du_fabricant) } else { "unknown" };
    let nom = if f.longueur_du_nom != 0 { texte(&f.nom[..f.longueur_du_nom]) } else { "unknown" };
    write!(t, "processor\t: {}\nvendor_id\t: {}\ncpu family\t: {}\nmodel\t\t: {}\nmodel name\t: {}\n", f.numero, fabricant, f.famille, f.modele, nom)?;
    writeln!(t, "stepping\t: {}", f.pas)?;
    if f.microcode != 0 {
        writeln!(t, "microcode\t: {:#x}", f.microcode)?;
    }
    let khz = crate::tsc::khz_du_processeur();
    if f.a(d::TSC) {
        writeln!(t, "cpu MHz\t\t: {}.{:03}", khz / 1000, khz % 1000)?;
    }
    if f.cache != 0 {
        writeln!(t, "cache size\t: {} KB", f.cache)?;
    }
    write!(t, "physical id\t: {}\nsiblings\t: {}\ncore id\t\t: {}\ncpu cores\t: {}\n", f.paquet, freres, f.coeur, coeurs)?;
    write!(t, "apicid\t\t: {}\ninitial apicid\t: {}\n", f.apic, f.apic_initial)?;
    write!(t, "fpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: {}\nwp\t\t: yes\n", f.niveau)?;
    t.write_str("flags\t\t:")?;
    for &(bit, nom) in d::NOMS {
        if f.a(bit) {
            write!(t, " {}", nom)?;
        }
    }
    if f.a(d::VMX) && f.vmx[0] != 0 {
        t.write_str("\nvmx flags\t:")?;
        for &(bit, nom) in d::NOMS_VMX {
            if f.vmx[bit as usize / 32] & 1 << (bit % 32) != 0 {
                write!(t, " {}", nom)?;
            }
        }
    }
    t.write_str("\nbugs\t\t:")?;
    for &(bit, nom) in d::NOMS_DES_DEFAUTS {
        if f.a(bit) {
            write!(t, " {}", nom)?;
        }
    }
    // `loops_per_jiffy` de la boucle d'attente sur le TSC.
    write!(t, "\nbogomips\t: {}.{:02}\n", khz / 500, khz / 5 % 100)?;
    if f.tlb > 0 {
        writeln!(t, "TLB size\t: {} 4K pages", f.tlb)?;
    }
    write!(t, "clflush size\t: {}\ncache_alignment\t: {}\n", f.clflush, f.alignement)?;
    writeln!(t, "address sizes\t: {} bits physical, {} bits virtual", f.bits_physiques, f.bits_virtuels)?;
    t.write_str("power management:")?;
    for i in 0..32 {
        if f.puissance & 1 << i != 0 {
            match PUISSANCE.get(i) {
                Some(&"") => {}
                Some(nom) => write!(t, " {}", nom)?,
                None => write!(t, " [{}]", i)?,
            }
        }
    }
    t.write_str("\n\n")
}
