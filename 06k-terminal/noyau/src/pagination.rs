//! La pagination du noyau : ses tables de pages définitives.
//!
//! Les tables de démarrage (main.rs, _start) projettent le premier Gio en
//! pages de 2 Mio, toutes inscriptibles et exécutables, et trois fois. On
//! les remplace par un arbre construit page par page :
//!
//!   - l'image du noyau, en pages de 4 Kio, avec pour chaque sorte de
//!     contenu ses seuls droits nécessaires (« W^X » : jamais à la fois
//!     inscriptible et exécutable) :
//!         code (.text)            lecture, exécution
//!         constantes (.rodata)    lecture seule
//!         données, pile (.data, .bss)  lecture, écriture
//!     sauf les pages de garde, sous la pile du noyau (celle du démarrage,
//!     de la tâche inactive) et sous ses piles de secours (l'IST, gdt.rs),
//!     laissées sans projection : un débordement de la pile y fait faute
//!     de page. (Leurs cadres physiques, 4 Kio chacun, sont perdus ; les
//!     piles des tâches, elles, sont dans la région vmalloc, où les gardes
//!     ne coûtent que des adresses : vmalloc.rs.)
//!     Une erreur du noyau qui écrirait dans son code, ou un attaquant qui
//!     y glisserait des octets à exécuter, déclenche une faute de page au
//!     lieu de réussir en silence. Linux fait de même (CONFIG_STRICT_KERNEL_RWX).
//!   - la projection directe de toute la mémoire VIVE (espace.rs), jamais
//!     exécutable : les zones libres de la carte E820, et le premier Mio
//!     (mémoire vidéo, données du BIOS). Rien d'autre : les trous de la
//!     carte sont des registres de périphériques (APIC, mémoire flash du
//!     BIOS...), qu'une page « write-back » laisserait le processeur lire
//!     par anticipation et mettre en cache ; et une grande page qui
//!     couvrirait plusieurs types de mémoire (MTRR) aurait un comportement
//!     indéfini (manuel d'Intel, vol. 3A). Linux ne projette que la RAM
//!     depuis 2008 (commit 66520ebc2df3) ; les registres des périphériques
//!     sont projetés à la demande, sans cache (vmalloc.rs, ioremap). Des pages de
//!     2 Mio là où c'est possible, de 4 Kio aux bords des zones et sous
//!     2 Mio. Le code et les constantes du noyau y apparaissent une
//!     seconde fois : cet alias est en lecture seule, sinon on pourrait
//!     écrire du code par la projection directe puis l'exécuter par
//!     l'adresse du noyau (l'attaque « ret2dir »).
//!   - plus rien à l'identique : une adresse basse (un pointeur nul, par
//!     exemple) fait faute de page. La moitié basse est aux programmes :
//!     chacun y a ses propres tables (espace_utilisateur.rs), construites
//!     avec les mêmes fonctions.
//!
//! Un rappel du format (voir ../02-mode-long/boot.asm) : quatre niveaux de
//! tables de 512 entrées de 8 octets (PML4, PDPT, PD, PT), chacune un cadre
//! de 4 Kio. Les bits 47 à 39 de l'adresse choisissent l'entrée de la PML4,
//! et ainsi de suite ; une entrée de PD avec le bit « grande page » désigne
//! directement 2 Mio. Les droits se combinent à travers les niveaux (une
//! page n'est inscriptible que si TOUTES les entrées traversées le
//! permettent) : les entrées des tables intermédiaires donnent tout, et
//! seule l'entrée finale restreint.
//!
//! Le bit U/S (« utilisateur ») suit la même règle : un programme (anneau
//! 3) ne touche une page que si TOUTES les entrées traversées portent ce
//! bit. On le pose donc à tous les niveaux de la moitié basse, et jamais
//! dans la moitié haute : même une erreur dans une entrée finale du noyau
//! ne la rendrait pas visible aux programmes, puisque son entrée de PML4
//! ne le porte pas.

use crate::{cadres, carte_memoire, espace, pages};
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const PRESENTE: u64 = 1 << 0;
pub const ECRITURE: u64 = 1 << 1;
/// Accessible à l'anneau 3 (bit U/S).
pub const UTILISATEUR: u64 = 1 << 2;
/// PWT et PCD : écriture immédiate, et pas de cache. Avec la PAT que le
/// processeur a au démarrage (et que nous ne changeons pas), les deux
/// ensemble donnent le type UC, « pas de cache, dans l'ordre » : ce qu'il
/// faut aux registres d'un périphérique, que chaque lecture et chaque
/// écriture doivent atteindre vraiment (le _PAGE_CACHE_MODE_UC de Linux).
pub const SANS_CACHE: u64 = 1 << 3 | 1 << 4;
/// Dans une PD : l'entrée désigne une page de 2 Mio, pas une PT.
const GRANDE: u64 = 1 << 7;
/// Défense d'exécuter (bit NX). Le processeur ne le reconnaît qu'une fois
/// EFER.NXE activé ; avant, c'est un bit réservé. Les tout premiers
/// processeurs 64 bits d'Intel ne l'ont pas : voir `a_le_bit_nx`.
const NON_EXECUTABLE: u64 = 1 << 63;
/// Les bits d'une entrée qui donnent l'adresse physique du niveau suivant.
pub const ADRESSE: u64 = 0x000F_FFFF_FFFF_F000;

pub const PAGE: u64 = 4096;

/// La première adresse de la moitié haute : les entrées 256 à 511 de la
/// PML4. Tout ce qui est en dessous est aux programmes.
pub const MOITIE_HAUTE: u64 = 0xffff_8000_0000_0000;

/// L'adresse physique de la PML4 du noyau, une fois en place.
static PML4_NOYAU: AtomicU64 = AtomicU64::new(0);
/// Le bit NX est-il en service (EFER.NXE) ?
static NX: AtomicBool = AtomicBool::new(false);
const PAGE_2MIO: u64 = 2 << 20;

/// Une table de pages : 512 entrées, un cadre.
type Table = [u64; 512];

/// Les tables de démarrage ne projettent que le premier Gio : les nouvelles
/// tables doivent y être, pour qu'on puisse les écrire avant de s'en servir.
const LIMITE_DEMARRAGE: u64 = 1 << 30;

unsafe extern "C" {
    // Les bornes des sections du noyau (linker.ld), adresses virtuelles.
    static __texte_debut: u8;
    static __lecture_seule_debut: u8;
    static __donnees_debut: u8;
    static __garde: u8;
    static __garde_secours: u8;
    static __garde_nmi: u8;
    static __garde_debogage: u8;
    static __garde_mc: u8;
    static __bss_fin: u8;
}

/// Les pages de garde, et le nom de la pile que chacune protège (pour le
/// message d'un débordement).
fn gardes() -> [(u64, &'static str); 5] {
    [
        (&raw const __garde as u64, "la pile du noyau"),
        (&raw const __garde_secours as u64, "la pile de la double faute"),
        (&raw const __garde_nmi as u64, "la pile du NMI"),
        (&raw const __garde_debogage as u64, "la pile du debogage"),
        (&raw const __garde_mc as u64, "la pile de la verification machine"),
    ]
}

/// Si l'adresse est dans une page de garde : le nom de la pile qui a
/// débordé.
pub fn garde_touchee(adresse: u64) -> Option<Garde> {
    if let Some(p) = crate::vmalloc::garde_touchee(adresse) {
        return Some(Garde::Pile(p));
    }
    gardes().into_iter().find(|&(g, _)| (g..g + PAGE).contains(&adresse)).map(|(_, nom)| Garde::Statique(nom))
}

/// La page `page` est-elle celle d'une pile du noyau, et projetée : peut-on y
/// lire sans risquer une faute (derouler.rs) ? Ni verrou ni `&mut` : la
/// réponse peut être demandée pendant que celui qu'on a interrompu modifie
/// ces tables.
pub fn est_une_pile(page: u64) -> bool {
    // Les piles statiques, d'un bloc dans la .bss, toujours projetées.
    if (&raw const __garde as u64..&raw const __bss_fin as u64).contains(&page) {
        return garde_touchee(page).is_none();
    }
    // Celles des tâches : une case libre n'a pas de pages, une garde non plus.
    crate::vmalloc::dans_les_piles(page) && est_projetee(page)
}

/// La page de 4 Kio `virtuelle` est-elle projetée dans les tables du noyau ?
fn est_projetee(virtuelle: u64) -> bool {
    let mut t = pml4_noyau();
    if t == 0 {
        return false;
    }
    for niveau in (0..=3).rev() {
        // SAFETY: `t` est une de nos tables, projetée (la PML4, puis ce que
        // désignent des entrées présentes) : celles de la zone des piles,
        // faites au démarrage, ne sont jamais rendues (vmalloc.rs).
        // Volatile : lue peut-être pendant qu'un autre l'écrit, entière,
        // comme le fait le processeur lui-même.
        let e = unsafe { (espace::virtuelle(t) as *const u64).add(index(virtuelle, niveau)).read_volatile() };
        if e & PRESENTE == 0 {
            return false;
        }
        t = e & ADRESSE;
    }
    true
}

/// Ce qu'une page de garde touchée gardait : une pile de la zone de vmalloc
/// (une tâche, l'IST d'un processeur), ou une des piles statiques du noyau.
pub enum Garde {
    Pile(crate::vmalloc::GardePile),
    Statique(&'static str),
}

impl core::fmt::Display for Garde {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Garde::Pile(p) => write!(f, "{}", p),
            Garde::Statique(nom) => write!(f, "{}", nom),
        }
    }
}

/// La table de pages d'adresse physique `physique`, vue par la projection
/// directe.
///
/// # Safety
/// `physique` doit être une table de pages qui n'appartient qu'à nous, et
/// projetée.
unsafe fn table(physique: u64) -> &'static mut Table {
    // SAFETY: garanti par l'appelant.
    unsafe { &mut *(espace::virtuelle(physique) as *mut Table) }
}

/// Un cadre pour une nouvelle table, mis à zéro (512 entrées absentes), ou
/// None s'il n'y a plus de mémoire.
///
/// Avant que l'allocateur de pages existe, les tables viennent de
/// l'allocateur de démarrage ; ensuite, de l'allocateur de pages. Comme
/// alloc_low_pages dans Linux, qui passe de memblock au buddy une fois
/// celui-ci prêt (after_bootmem).
fn nouvelle_table() -> Option<u64> {
    let cadre = if cadres::est_cede() {
        pages::allouer(0)?
    } else {
        let cadre = cadres::allouer()?;
        // Tant que les tables de démarrage sont en place, seul le premier
        // Gio est projeté. L'allocateur donne d'abord les cadres les plus
        // bas, juste après le noyau : bien sous la limite. Si ce n'était pas
        // le cas, on ne pourrait pas l'écrire : mieux vaut le dire que
        // fauter plus loin.
        assert!(cadre < LIMITE_DEMARRAGE, "table de pages au-dela du 1er Gio : {cadre:#x}");
        cadre
    };
    // SAFETY: le cadre vient d'être alloué, et la projection directe le
    // couvre (voir plus haut).
    let t = unsafe { table(cadre) };
    t.fill(0);
    Some(cadre)
}

/// L'entrée `index` de la table `parent` désigne la table du niveau
/// suivant : on la crée si elle est absente (avec les droits `droits` en
/// plus de « présente, inscriptible »), et on rend son adresse. None : plus
/// de mémoire pour une nouvelle table.
fn suivante(parent: u64, index: usize, droits: u64) -> Option<u64> {
    // SAFETY: `parent` est une de nos tables, créée par nouvelle_table.
    let entree = &mut unsafe { table(parent) }[index];
    if *entree & PRESENTE == 0 {
        poser(entree, nouvelle_table()? | PRESENTE | ECRITURE | droits);
    }
    assert!(*entree & GRANDE == 0, "une grande page est deja projetee ici");
    Some(*entree & ADRESSE)
}

pub fn index(virtuelle: u64, niveau: u32) -> usize {
    (virtuelle >> (12 + 9 * niveau) & 511) as usize
}

/// L'entrée finale (dans une PT) de la page de 4 Kio `virtuelle`, en créant
/// les tables intermédiaires qui manquent. Dans la moitié basse, elles
/// reçoivent le bit UTILISATEUR. None : plus de mémoire pour une table.
fn entree(pml4: u64, virtuelle: u64) -> Option<&'static mut u64> {
    let u = if virtuelle < MOITIE_HAUTE { UTILISATEUR } else { 0 };
    let pdpt = suivante(pml4, index(virtuelle, 3), u)?;
    let pd = suivante(pdpt, index(virtuelle, 2), u)?;
    let pt = suivante(pd, index(virtuelle, 1), u)?;
    // SAFETY: `pt` est une de nos tables.
    Some(&mut unsafe { table(pt) }[index(virtuelle, 0)])
}

/// Projette la page de 4 Kio `virtuelle` sur le cadre `physique`. Dans la
/// moitié basse, la page reçoit aussi le bit UTILISATEUR.
pub fn projeter(pml4: u64, virtuelle: u64, physique: u64, droits: u64) -> Option<()> {
    let u = if virtuelle < MOITIE_HAUTE { UTILISATEUR } else { 0 };
    poser(entree(pml4, virtuelle)?, physique | PRESENTE | droits | u);
    Some(())
}

/// Crée, si elles manquent, les tables qui mènent à la page `virtuelle`,
/// sans rien y projeter (vmalloc.rs les prépare d'avance). None : plus de
/// mémoire pour une table.
pub fn preparer(pml4: u64, virtuelle: u64) -> Option<()> {
    entree(pml4, virtuelle).map(|_| ())
}

/// L'entrée finale de la page `virtuelle` si les tables qui y mènent
/// existent, sans en créer aucune (une grande page de 2 Mio n'en a pas :
/// None aussi).
fn entree_existante(pml4: u64, virtuelle: u64) -> Option<&'static mut u64> {
    let mut t = pml4;
    for niveau in (1..=3).rev() {
        // SAFETY: `t` est une de nos tables (la PML4, puis ce que ses
        // entrées présentes désignent).
        let e = unsafe { table(t) }[index(virtuelle, niveau)];
        if e & PRESENTE == 0 || e & GRANDE != 0 {
            return None;
        }
        t = e & ADRESSE;
    }
    // SAFETY: `t` est une PT présente.
    Some(&mut unsafe { table(t) }[index(virtuelle, 0)])
}

/// Retire la page de 4 Kio `virtuelle` de la moitié haute de `pml4`, et
/// rend le cadre qu'elle désignait (None : elle n'était pas projetée). Les
/// tables restent. À l'appelant d'invalider la traduction (`invalider`).
pub fn retirer(pml4: u64, virtuelle: u64) -> Option<u64> {
    let e = entree_existante(pml4, virtuelle)?;
    let ancienne = core::mem::replace(e, 0);
    (ancienne & PRESENTE != 0).then_some(ancienne & ADRESSE)
}

/// Le cadre sur lequel la page `virtuelle` est projetée dans `pml4`, s'il
/// y en a un (en pages de 4 Kio seulement).
pub fn traduire(pml4: u64, virtuelle: u64) -> Option<u64> {
    let e = *entree_existante(pml4, virtuelle)?;
    (e & PRESENTE != 0).then_some(e & ADRESSE)
}

/// Rend la page `virtuelle` ABSENTE en gardant l'adresse de son cadre dans
/// son entrée : le processeur ignore tous les autres bits d'une entrée
/// dont le bit « présente » est nul (manuel d'Intel, vol. 3A, 4.5), elle
/// peut donc servir de note. vmalloc.rs rend ainsi un grand bloc en deux
/// temps : ses pages absentes, un seul vidage des TLB de tous les
/// processeurs, puis ses cadres relus dans les entrées (`oublier_suspendue`)
/// et rendus ; sans tenir à part la liste de ses cadres (le
/// `vm_struct->pages` de Linux). Faux : la page n'était pas projetée. Les
/// tables restent.
pub fn suspendre(pml4: u64, virtuelle: u64) -> bool {
    let Some(e) = entree_existante(pml4, virtuelle) else { return false };
    if *e & PRESENTE == 0 {
        return false;
    }
    *e &= !PRESENTE;
    true
}

/// Remet à zéro l'entrée de la page `virtuelle` suspendue par `suspendre`,
/// et rend le cadre qu'elle notait (None : elle n'était pas suspendue).
pub fn oublier_suspendue(pml4: u64, virtuelle: u64) -> Option<u64> {
    let e = entree_existante(pml4, virtuelle)?;
    let ancienne = core::mem::replace(e, 0);
    (ancienne & PRESENTE == 0 && ancienne & ADRESSE != 0).then_some(ancienne & ADRESSE)
}

/// Le nombre de tables qui manquent pour projeter la page `virtuelle` : 0
/// à 3 (la PDPT, le PD, la PT). vmalloc.rs compte ainsi les tables qu'il
/// crée.
pub fn tables_manquantes(pml4: u64, virtuelle: u64) -> u32 {
    let mut t = pml4;
    for niveau in (1..=3).rev() {
        // SAFETY: `t` est une de nos tables (la PML4, puis ce que ses
        // entrées présentes désignent).
        let e = unsafe { table(t) }[index(virtuelle, niveau)];
        if e & PRESENTE == 0 {
            return niveau;
        }
        t = e & ADRESSE;
    }
    0
}

/// Écrit dans `entree` une entrée présente, `valeur`, après une barrière du
/// compilateur. La page ou la table que l'entrée désigne vient souvent
/// d'être remplie (mise à zéro, copiée : `nouvelle_table`, `cadre_neuf`, la
/// copie à l'écriture, la lecture d'un fichier), par des écritures à un
/// autre emplacement que l'entrée : sans elle, rien n'empêche le compilateur
/// de les différer après celle de l'entrée. Le processeur, lui, garde
/// l'ordre des écritures (x86-TSO), et la MMU d'un autre processeur qui lit
/// l'entrée puis la page verrait sinon une page à moitié remplie. C'est le
/// `smp_wmb` que Linux met dans `__pte_alloc` et avant ses `set_pte_at` :
/// sur x86, seulement cette barrière du compilateur. Pour toute entrée
/// présente, par uniformité : une barrière du compilateur ne coûte aucune
/// instruction.
pub fn poser(entree: &mut u64, valeur: u64) {
    core::sync::atomic::compiler_fence(Ordering::Release);
    *entree = valeur;
}

/// Les droits « non exécutable » : le bit NX s'il est en service, rien
/// sinon (sans lui, une page présente est toujours exécutable).
pub fn non_executable() -> u64 {
    if NX.load(Ordering::Relaxed) { NON_EXECUTABLE } else { 0 }
}

/// L'adresse physique de la PML4 du noyau.
pub fn pml4_noyau() -> u64 {
    PML4_NOYAU.load(Ordering::Relaxed)
}

/// La table de pages d'adresse physique `physique`, en lecture seule
/// (pour la parcourir sans la modifier).
///
/// # Safety
/// Comme `table` : une de nos tables, projetée.
pub unsafe fn lire_table(physique: u64) -> &'static Table {
    // SAFETY: garanti par l'appelant.
    unsafe { table(physique) }
}

/// La table de pages d'adresse physique `physique`, modifiable.
///
/// # Safety
/// Comme `table` : une de nos tables, projetée, que personne d'autre ne
/// modifie en même temps.
pub unsafe fn table_modifiable(physique: u64) -> &'static mut Table {
    // SAFETY: garanti par l'appelant.
    unsafe { table(physique) }
}

/// Retire du cache des traductions (TLB) celle de la page `adresse`, dans
/// l'espace courant, SUR CE PROCESSEUR : après qu'on a retiré la page ou
/// réduit ses droits. Les autres processeurs qui ont le même espace (les
/// fils d'un processus), ou toute adresse du noyau, l'oublient par une
/// interruption entre processeurs (smp::vider_tlb, le « TLB shootdown » de
/// Linux) : c'est le lot d'espace_utilisateur.rs qui l'appelle, jamais ceci
/// seul, sauf pour des droits ajoutés. De même pour `vider_tlb`.
pub fn invalider(adresse: u64) {
    // SAFETY: invlpg ne fait qu'oublier une traduction ; le processeur la
    // relira dans les tables.
    unsafe { asm!("invlpg [{}]", in(reg) adresse, options(nostack)) };
}

/// Vide tout le cache des traductions (TLB) de l'espace courant, en
/// rechargeant CR3 avec la même PML4 : plus rapide que des dizaines
/// d'invlpg (voir espace_utilisateur.rs, Lot).
pub fn vider_tlb() {
    // SAFETY: on recharge la PML4 déjà en service : rien ne change, sinon
    // que le processeur relira les tables.
    unsafe { asm!("mov {t}, cr3", "mov cr3, {t}", t = out(reg) _, options(nostack)) };
}

/// Fait de `pml4` l'espace d'adressage courant (CR3). Écrire CR3 vide
/// aussi le cache des traductions (TLB) de tout ce qui n'est pas global :
/// rien de l'espace précédent ne sert plus.
///
/// # Safety
/// `pml4` doit être une PML4 complète, dont la moitié haute est celle du
/// noyau (sinon, l'instruction suivante est introuvable).
pub unsafe fn activer(pml4: u64) {
    // SAFETY: garanti par l'appelant.
    unsafe { asm!("mov cr3, {}", in(reg) pml4, options(nostack)) };
}

/// La PML4 courante (CR3, sans ses bits de contrôle).
pub fn courante() -> u64 {
    let cr3: u64;
    // SAFETY: lecture d'un registre de contrôle, sans effet.
    unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack)) };
    cr3 & ADRESSE
}

/// Projette la page de 2 Mio `virtuelle` sur `physique` (tous deux alignés
/// sur 2 Mio), dans la moitié haute (le noyau seul s'en sert).
fn projeter_2mio(pml4: u64, virtuelle: u64, physique: u64, droits: u64) {
    let pdpt = suivante(pml4, index(virtuelle, 3), 0).expect(PLUS_DE_TABLES);
    let pd = suivante(pdpt, index(virtuelle, 2), 0).expect(PLUS_DE_TABLES);
    // SAFETY: `pd` est une de nos tables.
    let pd = unsafe { table(pd) };
    poser(&mut pd[index(virtuelle, 1)], physique | PRESENTE | GRANDE | droits);
}

/// Le processeur connaît-il le bit NX ? CPUID, feuille 0x80000001, bit 20
/// d'EDX (le chargeur a déjà lu cette feuille pour le mode long). Sans lui,
/// écrire EFER.NXE fait une faute de protection générale ; Linux se passe
/// alors de NX, et le dit (« NX (Execute Disable) protection: not
/// present »). On fait de même : les données restent exécutables, le reste
/// des protections tient.
///
/// Un BIOS peut pourtant le cacher sur un processeur Intel (l'option
/// « Execute Disable » du BIOS, le bit 34 du registre IA32_MISC_ENABLE) :
/// Linux efface ce bit et redemande (verify_cpu.S). On fait de même, et on
/// le note (XD_EFFACE) : les processeurs secondaires ont le même bit, et le
/// trampoline doit l'effacer avant d'écrire EFER.NXE (trampoline.rs ; Linux
/// repasse par verify_cpu pour chacun).
fn a_le_bit_nx() -> bool {
    // cpuid existe sur tout processeur 64 bits : Rust le tient pour sûr.
    let nx = || core::arch::x86_64::__cpuid(0x8000_0001).edx & (1 << 20) != 0;
    if nx() {
        return true;
    }
    // « GenuineIntel », dans ebx, edx, ecx de la feuille 0.
    let fabricant = core::arch::x86_64::__cpuid(0);
    if (fabricant.ebx, fabricant.edx, fabricant.ecx) != (0x756e_6547, 0x4965_6e69, 0x6c65_746e) {
        return false;
    }
    // SAFETY: IA32_MISC_ENABLE (0x1A0) existe sur tout processeur Intel 64
    // bits ; effacer le bit 34 ne fait que rendre NX visible.
    unsafe {
        asm!(
            "mov ecx, 0x1A0",
            "rdmsr",
            "and edx, ~(1 << 2)",
            "wrmsr",
            out("rax") _, out("rcx") _, out("rdx") _,
            options(nostack),
        );
    }
    XD_EFFACE.store(true, Ordering::Relaxed);
    nx()
}

/// Le premier processeur a dû effacer XD_DISABLE pour voir le bit NX (voir
/// `a_le_bit_nx`) : les secondaires devront le faire aussi.
static XD_EFFACE: AtomicBool = AtomicBool::new(false);

pub fn xd_efface() -> bool {
    XD_EFFACE.load(Ordering::Relaxed)
}

/// Ce que l'initialisation a fait, pour l'afficher.
pub struct Bilan {
    /// Le bit NX est-il en service ?
    pub nx: bool,
    pub pages_noyau: u64,
    pub projection_directe: u64,
}

/// Projette dans la projection directe les pages de [debut, fin[ (alignées
/// sur 4 Kio) : des pages de 2 Mio là où elles tiennent entières, de 4 Kio
/// ailleurs. `droits` : ceux de chaque page de 4 Kio.
fn projeter_etendue(pml4: u64, debut: u64, fin: u64, droits_2mio: u64, droits: impl Fn(u64) -> u64) -> u64 {
    let mut p = debut;
    while p < fin {
        if p >= PAGE_2MIO && p % PAGE_2MIO == 0 && p + PAGE_2MIO <= fin {
            projeter_2mio(pml4, espace::virtuelle(p), p, droits_2mio);
            p += PAGE_2MIO;
        } else {
            projeter(pml4, espace::virtuelle(p), p, droits(p)).expect(PLUS_DE_TABLES);
            p += PAGE;
        }
    }
    fin - debut
}

/// Au démarrage, sans mémoire pour les tables du noyau, rien ne peut
/// marcher : on s'arrête (les programmes, eux, reçoivent une erreur).
const PLUS_DE_TABLES: &str = "plus de memoire pour les tables de pages";

/// Construit les tables définitives et s'en sert.
pub fn initialiser() -> Bilan {
    // Les adresses des symboles, sans jamais lire ce qu'ils désignent.
    let texte = &raw const __texte_debut as u64;
    let lecture_seule = &raw const __lecture_seule_debut as u64;
    let donnees = &raw const __donnees_debut as u64;
    let fin = &raw const __bss_fin as u64;
    let fin = fin.next_multiple_of(PAGE);
    let pml4 = nouvelle_table().expect(PLUS_DE_TABLES);
    let nx = a_le_bit_nx();
    NX.store(nx, Ordering::Relaxed);
    let non_executable = if nx { NON_EXECUTABLE } else { 0 };

    // 1. L'image du noyau, sauf les pages de garde.
    let mut gardes = 0;
    for v in (texte..fin).step_by(PAGE as usize) {
        if garde_touchee(v).is_some() {
            gardes += 1;
            continue;
        }
        let droits = if v < lecture_seule {
            0 // code : ni écriture, ni NX
        } else if v < donnees {
            non_executable
        } else {
            ECRITURE | non_executable
        };
        projeter(pml4, v, espace::physique_du_noyau(v), droits).expect(PLUS_DE_TABLES);
    }

    // 2. La projection directe : le premier Mio, puis chaque étendue libre
    // (arrondie vers l'intérieur : un morceau de page n'est pas à nous).
    // L'alias du code et des constantes du noyau, sous 2 Mio, en pages de
    // 4 Kio en lecture seule.
    let (debut_lecture, fin_lecture) = (espace::physique_du_noyau(texte), espace::physique_du_noyau(donnees));
    let droits = |p: u64| {
        let ecriture = if (debut_lecture..fin_lecture).contains(&p) { 0 } else { ECRITURE };
        ecriture | non_executable
    };
    let premier_mio = 1 << 20;
    let mut projetes = projeter_etendue(pml4, 0, premier_mio, ECRITURE | non_executable, droits);
    carte_memoire::etendues_libres(|debut, fin| {
        let (debut, fin) = (debut.max(premier_mio).next_multiple_of(PAGE), fin / PAGE * PAGE);
        if debut < fin {
            projetes += projeter_etendue(pml4, debut, fin, ECRITURE | non_executable, droits);
        }
    });

    // 3. On active les protections, puis les nouvelles tables.
    //   - EFER.NXE (bit 11 du registre spécifique 0xC0000080), si le
    //     processeur a le bit NX : sans lui, ce bit de nos entrées serait un
    //     bit réservé, et chaque accès à une page qui le porte ferait faute.
    //   - CR0.WP (bit 16) : sans lui, le noyau (anneau 0) pourrait écrire
    //     même dans une page en lecture seule ; la protection ne vaudrait
    //     que pour les programmes.
    //   - CR0.AM (bit 18), comme Linux (CR0_STATE) : un programme qui met AC
    //     dans RFLAGS demande le contrôle de l'alignement (une faute #AC,
    //     SIGBUS BUS_ADRALN) ; sans AM, AC ne ferait rien. Il ne joue qu'en
    //     anneau 3 : dans le noyau, AC est la porte de SMAP
    //     (copie_utilisateur.rs).
    //   - CR3 : l'adresse physique de la nouvelle PML4. L'écrire vide aussi
    //     le cache des traductions (TLB) : plus rien de l'ancien arbre ne
    //     sert.
    // SAFETY: les nouvelles tables projettent tout ce dont le noyau se sert
    // (son image, la mémoire par la projection directe), aux mêmes adresses
    // virtuelles qu'avant ; l'exécution continue donc sans heurt.
    unsafe {
        if nx {
            asm!(
                "mov ecx, 0xC0000080",
                "rdmsr",
                "or eax, 1 << 11",
                "wrmsr",
                out("rax") _, out("rcx") _, out("rdx") _,
                options(nostack),
            );
        }
        asm!(
            "mov rax, cr0",
            "or rax, (1 << 16) | (1 << 18)",
            "mov cr0, rax",
            "mov cr3, {pml4}",
            pml4 = in(reg) pml4,
            out("rax") _,
            options(nostack),
        );
    }
    PML4_NOYAU.store(pml4, Ordering::Relaxed);
    Bilan { nx, pages_noyau: (fin - texte) / PAGE - gardes, projection_directe: projetes }
}
