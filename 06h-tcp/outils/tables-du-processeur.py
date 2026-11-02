#!/usr/bin/env python3
# Fabrique noyau/src/drapeaux_du_processeur.rs à partir des en-têtes de
# Linux, comme le fait mkcapflags.sh de Linux à chaque construction (ici une
# fois, le résultat est commité : le dépôt n'a pas les sources de Linux).
#
#   python3 -I outils/tables-du-processeur.py SOURCES > noyau/src/drapeaux_du_processeur.rs
#
# SOURCES : un dossier avec ces fichiers de Linux 6.18.33, nommés par leur
# chemin dont les « / » sont devenus des « _ » (git.kernel.org,
# plain/<chemin>?h=v6.18.33) :
#   arch/x86/include/asm/cpufeatures.h      les capacités et les défauts
#   arch/x86/include/asm/vmxfeatures.h      les capacités de VMX
#   arch/x86/kernel/cpu/cpuid-deps.c        qui dépend de qui
#   arch/x86/kernel/cpu/scattered.c         les capacités éparses
#   arch/x86/include/asm/intel-family.h     les modèles d'Intel
#   arch/x86/kernel/cpu/microcode/intel-ucode-defs.h
#                                           le dernier microcode de chacun
#
# Les noms suivent la règle de mkcapflags.sh : le commentaire qui commence
# par une chaîne entre guillemets la donne (en minuscules) ; « "" » ou pas
# de guillemets, le bit n'est pas montré dans /proc/cpuinfo.

import re
import sys

dossier = sys.argv[1]


def lire(chemin):
    with open(dossier + "/" + chemin.replace("/", "_"), encoding="utf-8") as f:
        return f.read()


def bits(texte, prefixe):
    """Les (NOM, mot, bit, nom affiché ou None) des #define PREFIXE..."""
    sortie = []
    for ligne in texte.splitlines():
        m = re.match(r"\s*#\s*define\s+" + prefixe + r"(\w+)\s+(.*)$", ligne)
        if not m:
            continue
        nom, reste = m.groups()
        m2 = re.match(r"\(\s*(\d+)\s*\*\s*32\s*\+\s*(\d+)\s*\)(.*)$", reste)
        if not m2:
            continue
        mot, bit, commentaire = int(m2.group(1)), int(m2.group(2)), m2.group(3)
        # Un identifiant de Rust ne commence pas par un chiffre (3DNOW).
        if nom[0].isdigit():
            nom = "_" + nom
        m3 = re.match(r"\s*/\*\s*(\"[^\"]*\")", commentaire)
        affiche = m3.group(1).strip('"').lower() if m3 else None
        sortie.append((nom, mot, bit, affiche or None))
    return sortie


cpufeatures = lire("arch/x86/include/asm/cpufeatures.h")
ncapints = int(re.search(r"#define NCAPINTS\s+(\d+)", cpufeatures).group(1))
nbugints = int(re.search(r"#define NBUGINTS\s+(\d+)", cpufeatures).group(1))
capacites = bits(cpufeatures, "X86_FEATURE_")
defauts = []
for ligne in cpufeatures.splitlines():
    m = re.match(r"\s*#\s*define\s+X86_BUG_(\w+)\s+X86_BUG\(\s*(?:(\d+)\s*\*\s*32\s*\+\s*)?(\d+)\s*\)(.*)$", ligne)
    if not m:
        continue
    nom, mot, bit, commentaire = m.group(1), int(m.group(2) or 0), int(m.group(3)), m.group(4)
    m3 = re.match(r"\s*/\*\s*(\"[^\"]*\")", commentaire)
    defauts.append((nom, mot, bit, m3.group(1).strip('"').lower() if m3 and m3.group(1) != '""' else None))
vmx = bits(lire("arch/x86/include/asm/vmxfeatures.h"), "VMX_FEATURE_")
nvmxints = int(re.search(r"#define NVMXINTS\s+(\d+)", lire("arch/x86/include/asm/vmxfeatures.h")).group(1))

deps = re.findall(r"\{\s*X86_FEATURE_(\w+),\s*X86_FEATURE_(\w+),?\s*\}",
                  lire("arch/x86/kernel/cpu/cpuid-deps.c"))
eparses = re.findall(r"\{\s*X86_FEATURE_(\w+),\s*CPUID_(E[ABCD]X),\s*(\d+),\s*(0x[0-9a-fA-F]+),\s*(\d+)\s*\}",
                     lire("arch/x86/kernel/cpu/scattered.c"))

familles = re.findall(r"#define\s+INTEL_(\w+)\s+IFM\(\s*(\d+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)\s*\)",
                      lire("arch/x86/include/asm/intel-family.h"))
microcodes = re.findall(r"\.family\s*=\s*(0x[0-9a-f]+),\s*\.model\s*=\s*(0x[0-9a-f]+),\s*"
                        r"\.steppings\s*=\s*(0x[0-9a-f]+),\s*\.driver_data\s*=\s*(0x[0-9a-f]+)",
                        lire("arch/x86/kernel/cpu/microcode/intel-ucode-defs.h"))

connus = {nom for nom, _, _, _ in capacites}
for f, d in deps:
    assert f in connus and d in connus, (f, d)

p = print
p("//! Les tables du processeur, tirées des en-têtes de Linux 6.18.33 par")
p("//! `outils/tables-du-processeur.py` (le mkcapflags.sh de Linux) : NE PAS")
p("//! MODIFIER À LA MAIN, refaire le fichier.")
p("//!")
p("//! - les capacités (`X86_FEATURE_*` de cpufeatures.h) : un numéro de bit,")
p("//!   `mot * 32 + bit`, dans les mots de capacités de Linux (chacun est un")
p("//!   registre d'une feuille de CPUID, ou un mot « défini par Linux ») ;")
p("//! - les défauts (`X86_BUG_*`), numérotés après les capacités ;")
p("//! - les noms que montre /proc/cpuinfo (ceux entre guillemets) ;")
p("//! - les dépendances (cpuid-deps.c), les capacités éparses (scattered.c),")
p("//!   les capacités de VMX (vmxfeatures.h), les modèles d'Intel")
p("//!   (intel-family.h) et leur dernier microcode (intel-ucode-defs.h).")
p("//!")
p("//! La table entière, comme l'en-tête : une constante pour chaque bit, même")
p("//! ceux qu'aucun code n'interroge (d'où `allow(dead_code)`).")
p("#![allow(dead_code)]")
p()
p("/// Le nombre de mots de capacités (NCAPINTS) et de défauts (NBUGINTS).")
p(f"pub const MOTS_CAPACITES: usize = {ncapints};")
p(f"pub const MOTS_DEFAUTS: usize = {nbugints};")
p("/// Le nombre de mots des capacités de VMX (NVMXINTS).")
p(f"pub const MOTS_VMX: usize = {nvmxints};")
p()
p("// Les capacités.")
for nom, mot, bit, _ in capacites:
    p(f"pub const {nom}: u16 = {mot} * 32 + {bit};")
p()
p("// Les défauts, après les capacités (`X86_BUG(n)` : NCAPINTS * 32 + n).")
for nom, mot, bit, _ in defauts:
    p(f"pub const BUG_{nom}: u16 = ({ncapints} + {mot}) * 32 + {bit};")
p()
p("/// Les noms des capacités dans /proc/cpuinfo, dans l'ordre des bits.")
p("pub const NOMS: &[(u16, &str)] = &[")
for nom, mot, bit, affiche in sorted(capacites, key=lambda c: c[1] * 32 + c[2]):
    if affiche:
        p(f"    ({nom}, \"{affiche}\"),")
p("];")
p()
p("/// Les noms des défauts dans /proc/cpuinfo, dans l'ordre des bits.")
p("pub const NOMS_DES_DEFAUTS: &[(u16, &str)] = &[")
for nom, mot, bit, affiche in sorted(defauts, key=lambda c: c[1] * 32 + c[2]):
    if affiche:
        p(f"    (BUG_{nom}, \"{affiche}\"),")
p("];")
p()
p("/// Les capacités de VMX (`VMX_FEATURE_*`, leur numéro dans les mots de VMX).")
p("pub mod vmx {")
for nom, mot, bit, _ in vmx:
    p(f"    pub const {nom}: u16 = {mot} * 32 + {bit};")
p("}")
p()
p("/// Leurs noms dans la ligne « vmx flags » de /proc/cpuinfo.")
p("pub const NOMS_VMX: &[(u16, &str)] = &[")
for nom, mot, bit, affiche in sorted(vmx, key=lambda c: c[1] * 32 + c[2]):
    if affiche:
        p(f"    (vmx::{nom}, \"{affiche}\"),")
p("];")
p()
p("/// Les dépendances : (capacité, celle dont elle dépend). Effacer la seconde")
p("/// efface la première (`do_clear_cpu_cap`).")
p("pub const DEPENDANCES: &[(u16, u16)] = &[")
for f, d in deps:
    p(f"    ({f}, {d}),")
p("];")
p()
p("/// Les capacités éparses (`cpuid_bits` de scattered.c) : la capacité, le")
p("/// registre (0 = EAX, 1 = EBX, 2 = ECX, 3 = EDX), le bit, la feuille et la")
p("/// sous-feuille de CPUID.")
p("pub const EPARSES: &[(u16, u8, u8, u32, u32)] = &[")
for nom, reg, bit, feuille, sous in eparses:
    p(f"    ({nom}, {'ABCD'.index(reg[1])}, {bit}, {feuille}, {sous}),")
p("];")
p()
p("/// Les modèles d'Intel (`INTEL_*`) : famille << 8 | modèle (le `x86_vfm`")
p("/// de Linux, sans le fabricant).")
p("pub mod intel {")
for nom, famille, modele in familles:
    p(f"    pub const {nom}: u16 = {int(famille)} << 8 | {int(modele, 0):#04x};")
p("}")
p()
p("/// Le dernier microcode publié par Intel pour chaque modèle (famille,")
p("/// modèle, les pas concernés en masque de bits, révision) : plus ancien,")
p("/// Linux le dit (`old_microcode`).")
p("pub const MICROCODE_INTEL: &[(u8, u8, u16, u32)] = &[")
for famille, modele, pas, rev in microcodes:
    p(f"    ({famille}, {modele}, {pas}, {rev}),")
p("];")
