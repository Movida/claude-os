//! Les instructions du noyau, une à une : leur longueur, ce qu'elles font à
//! RSP et à RBP, et où l'on va ensuite. Rien d'autre.
//!
//! Une instruction x86 n'annonce pas sa longueur : il faut la lire pour
//! savoir où commence la suivante.
//!
//! ```text
//! [préfixes] [REX] code [ModRM [SIB] [déplacement]] [valeur immédiate]
//! ```
//!
//! Le code dit s'il y a un octet ModRM et une valeur immédiate ; ModRM, s'il
//! y a un SIB et un déplacement. Linux a la même chose dans
//! `arch/x86/lib/insn.c`, engendrée d'une table de mille lignes
//! (`x86-opcode-map.txt`). Ici, seulement ce que `rustc` écrit pour un noyau
//! sans virgule flottante, plus les instructions privilégiées de notre
//! assembleur : pas de VEX (AVX). Ce qui n'est pas connu est refusé, et la
//! fonction qui le contient est dite illisible.
//!
//! Écarté : lire le texte d'`objdump`. Il aurait fallu un programme de plus,
//! figé à une version, et relire son dialecte (« movq », « rep movsl »,
//! « cs nopw »), que rien ne promet. `objdump` sert de juge, dans les tests :
//! les deux découpent tout le noyau au même endroit.

/// Ce qu'une instruction fait à la pile.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Effet {
    /// RSP et RBP restent ce qu'ils sont.
    Rien,
    /// RSP monte de tant d'octets (`add`, `pop`), ou descend (`sub`, `push`).
    Monte(i64),
    /// `push rbp`, le début de bien des fonctions.
    EmpileRbp,
    /// `pop rbp`.
    DepileRbp,
    /// RBP = RSP + n (`mov rbp, rsp`).
    RbpDepuisRsp(i64),
    /// RSP = RBP + n (`mov rsp, rbp`, `lea rsp, [rbp - 40]`).
    RspDepuisRbp(i64),
    /// `leave` : `mov rsp, rbp`, puis `pop rbp`.
    Leave,
    /// RSP change d'une façon qu'on ne suit pas (`and rsp, -64`,
    /// `mov rsp, [rsi]`).
    PerdRsp,
    /// RBP sert à autre chose.
    PerdRbp,
}

/// Où va le processeur ensuite.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Suite {
    Suivante,
    /// `call` : l'instruction suivante, si la fonction appelée revient. Son
    /// adresse, si l'instruction la dit.
    Appel(Option<u64>),
    /// Un saut, toujours pris.
    Saut(u64),
    /// Un saut, ou l'instruction suivante.
    Branche(u64),
    /// Un saut dont l'adresse est calculée : le `match` à beaucoup de cas,
    /// ou un appel en fin de fonction par un pointeur.
    SautCalcule,
    /// `ret`.
    Retour,
    /// `iretq`, `sysretq` : on ne continue pas ici.
    Fin,
    /// `ud2` : ce que le compilateur met là où l'on n'arrive jamais.
    Piege,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Instruction {
    pub adresse: u64,
    pub longueur: u64,
    pub effet: Effet,
    pub suite: Suite,
    /// `nop` ou `int3` : ce que l'éditeur de liens et le compilateur mettent
    /// dans les trous.
    pub remplissage: bool,
}

const RSP: u8 = 4;
const RBP: u8 = 5;

/// L'opérande que décrit ModRM : un registre, ou une case de la mémoire.
#[derive(Clone, Copy)]
enum Operande {
    Registre(u8),
    /// [base + déplacement], avec un index ou non. Pas de base : relative à
    /// RIP, ou une adresse absolue.
    Memoire { base: Option<u8>, index: bool, deplacement: i64 },
}

struct ModRm {
    /// Le champ `reg` : un registre, ou la suite du code.
    reg: u8,
    rm: Operande,
}

/// Les octets d'une instruction, qu'on consomme.
struct Octets<'a> {
    octets: &'a [u8],
    lus: usize,
}

impl Octets<'_> {
    fn un(&mut self) -> Option<u8> {
        // Le processeur n'en accepte pas plus de quinze.
        let o = *self.octets.get(self.lus).filter(|_| self.lus < 15)?;
        self.lus += 1;
        Some(o)
    }

    /// Un entier signé de `n` octets.
    fn entier(&mut self, n: usize) -> Option<i64> {
        let mut valeur = 0u64;
        for i in 0..n {
            valeur |= (self.un()? as u64) << (8 * i);
        }
        let vide = 64 - 8 * n as u32;
        Some(if n == 0 { 0 } else { (valeur << vide) as i64 >> vide })
    }

    fn modrm(&mut self, rex: u8) -> Option<ModRm> {
        let (r, x, b) = ((rex & 4) << 1, (rex & 2) << 2, (rex & 1) << 3);
        let octet = self.un()?;
        let (mode, reg, rm) = (octet >> 6, octet >> 3 & 7 | r, octet & 7);
        if mode == 3 {
            return Some(ModRm { reg, rm: Operande::Registre(rm | b) });
        }
        let (mut base, mut index) = (Some(rm | b), false);
        if rm == 4 {
            let sib = self.un()?;
            base = Some(sib & 7 | b);
            // L'index 4 (RSP) veut dire « pas d'index ».
            index = sib >> 3 & 7 | x != 4;
            if sib & 7 == 5 && mode == 0 {
                base = None;
            }
        } else if rm == 5 && mode == 0 {
            base = None;
        }
        let deplacement = match (mode, base) {
            (0, None) | (2, _) => self.entier(4)?,
            (1, _) => self.entier(1)?,
            _ => 0,
        };
        Some(ModRm { reg, rm: Operande::Memoire { base, index, deplacement } })
    }
}

/// Ce que suit le code d'une instruction.
struct Forme {
    modrm: bool,
    /// La taille de la valeur immédiate.
    immediate: usize,
}

/// Lit l'instruction qui commence à `octets[0]`, à l'adresse `adresse`.
/// `None` : un code que l'outil ne connaît pas, ou coupé.
pub fn lire(octets: &[u8], adresse: u64) -> Option<Instruction> {
    let mut o = Octets { octets, lus: 0 };
    let (mut court, mut adresse32) = (false, false);
    let mut code = loop {
        match o.un()? {
            0x66 => court = true,
            0x67 => adresse32 = true,
            // Les segments, `lock`, `rep`.
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0xf0 | 0xf2 | 0xf3 => {}
            autre => break autre as u32,
        }
    };
    // REX vient juste avant le code, s'il est là.
    let mut rex = 0;
    if code & 0xf0 == 0x40 {
        rex = code as u8;
        code = o.un()? as u32;
    }
    let large = rex & 8 != 0;
    if code == 0x0f {
        code = 0x0f00 | o.un()? as u32;
        if matches!(code, 0x0f38 | 0x0f3a) {
            code = code << 8 | o.un()? as u32;
        }
    }
    // La valeur immédiate « de la taille de l'opérande » : 4 octets au plus,
    // étendus au signe, même sur 64 bits.
    let z = if court { 2 } else { 4 };
    let mut forme = forme(code, z, large, adresse32)?;
    let modrm = if forme.modrm { Some(o.modrm(rex)?) } else { None };
    // F6 et F7 : `test` a une valeur immédiate, `not`, `neg`, `mul` non.
    if let (0xf6 | 0xf7, Some(m)) = (code, &modrm) {
        forme.immediate = match (m.reg & 7, code) {
            (0 | 1, 0xf6) => 1,
            (0 | 1, _) => z,
            _ => 0,
        };
    }
    let valeur = o.entier(forme.immediate)?;
    let longueur = o.lus as u64;
    let cible = adresse.wrapping_add(longueur).wrapping_add(valeur as u64);
    let suite = match (code, &modrm) {
        (0xe8, _) => Suite::Appel(Some(cible)),
        (0xff, Some(ModRm { reg, .. })) if matches!(reg & 7, 2 | 3) => Suite::Appel(None),
        (0xe9 | 0xeb, _) => Suite::Saut(cible),
        (0x70..=0x7f | 0xe0..=0xe3 | 0x0f80..=0x0f8f, _) => Suite::Branche(cible),
        (0xff, Some(ModRm { reg, .. })) if matches!(reg & 7, 4 | 5) => Suite::SautCalcule,
        (0xc2 | 0xc3, _) => Suite::Retour,
        // retf, iret, sysret, sysexit.
        (0xca | 0xcb | 0xcf | 0x0f07 | 0x0f35, _) => Suite::Fin,
        // ud2, ud1, ud0.
        (0x0f0b | 0x0fb9 | 0x0fff, _) => Suite::Piege,
        _ => Suite::Suivante,
    };
    let remplissage = matches!((code, rex & 1), (0x90, 0) | (0xcc, _) | (0x0f1f, _));
    let effet = effet(code, rex, court, modrm.as_ref(), valeur);
    Some(Instruction { adresse, longueur, effet, suite, remplissage })
}

/// Ce qui suit chaque code, en mode 64 bits (Intel, volume 2, annexe A).
fn forme(code: u32, z: usize, large: bool, adresse32: bool) -> Option<Forme> {
    let (modrm, immediate) = match code {
        // Les huit opérations (add, or, adc, sbb, and, sub, xor, cmp), six
        // formes chacune ; 6 et 7 n'existent plus en 64 bits.
        0x00..=0x3f => match code & 7 {
            0..=3 => (true, 0),
            4 => (false, 1),
            5 => (false, z),
            _ => return None,
        },
        0x50..=0x5f | 0x6c..=0x6f | 0x90..=0x99 | 0x9b..=0x9f | 0xa4..=0xa7 | 0xaa..=0xaf => (false, 0),
        0x63 | 0x84..=0x8f | 0xd0..=0xd3 | 0xd8..=0xdf | 0xf6 | 0xf7 | 0xfe | 0xff => (true, 0),
        0x68 | 0xa9 => (false, z),
        0x69 | 0x81 | 0xc7 => (true, z),
        0x6a | 0x70..=0x7f | 0xa8 | 0xb0..=0xb7 | 0xcd | 0xe0..=0xe7 | 0xeb => (false, 1),
        0x6b | 0x80 | 0x83 | 0xc0 | 0xc1 | 0xc6 => (true, 1),
        0xa0..=0xa3 => (false, if adresse32 { 4 } else { 8 }),
        // mov r64, imm64 : la seule valeur de 8 octets.
        0xb8..=0xbf => (false, if large { 8 } else { z }),
        0xc2 | 0xca => (false, 2),
        0xc3 | 0xc9 | 0xcb | 0xcc | 0xcf | 0xd7 | 0xec..=0xef | 0xf1 | 0xf4 | 0xf5 | 0xf8..=0xfd => (false, 0),
        // enter : une taille, puis un niveau.
        0xc8 => (false, 3),
        0xe8 | 0xe9 => (false, 4),
        0x0f80..=0x0f8f => (false, 4),
        0x0f05..=0x0f09 | 0x0f0b | 0x0f30..=0x0f35 | 0x0f77 | 0x0fa0..=0x0fa2 | 0x0fa8..=0x0faa | 0x0fc8..=0x0fcf => (false, 0),
        0x0f70..=0x0f73 | 0x0fa4 | 0x0fac | 0x0fba | 0x0fc2 | 0x0fc4..=0x0fc6 => (true, 1),
        0x0f00..=0x0f03 | 0x0f0d | 0x0f10..=0x0f23 | 0x0f28..=0x0f2f | 0x0f40..=0x0f6f | 0x0f74..=0x0f76
        | 0x0f78..=0x0f7f | 0x0f90..=0x0f9f | 0x0fa3 | 0x0fa5 | 0x0fab | 0x0fad..=0x0fb9 | 0x0fbb..=0x0fc1 | 0x0fc3
        | 0x0fc7 | 0x0fd0..=0x0fff => (true, 0),
        0x0f3800..=0x0f38ff => (true, 0),
        0x0f3a00..=0x0f3aff => (true, 1),
        _ => return None,
    };
    Some(Forme { modrm, immediate })
}

fn effet(code: u32, rex: u8, court: bool, modrm: Option<&ModRm>, valeur: i64) -> Effet {
    let large = rex & 8 != 0;
    let bas = (code & 7) as u8 | (rex & 1) << 3;
    // Empiler ou dépiler 2 octets au lieu de 8 : jamais vu, jamais suivi.
    let mot = |n: i64| if court { Effet::PerdRsp } else { Effet::Monte(n) };
    match (code, modrm) {
        (0x50..=0x57, _) if bas == RBP && !court => Effet::EmpileRbp,
        (0x58..=0x5f, _) if bas == RBP && !court => Effet::DepileRbp,
        (0x58..=0x5f, _) if bas == RSP => Effet::PerdRsp,
        (0x50..=0x57 | 0x68 | 0x6a | 0x9c | 0x0fa0 | 0x0fa8, _) => mot(-8),
        (0x58..=0x5f | 0x9d | 0x0fa1 | 0x0fa9, _) => mot(8),
        (0xff, Some(m)) if m.reg & 7 == 6 => mot(-8),
        (0x8f, Some(ModRm { rm: Operande::Memoire { .. }, .. })) => mot(8),
        (0xc9, _) if !court => Effet::Leave,
        (0xc8 | 0xc9, _) => Effet::PerdRsp,
        (0x81 | 0x83, Some(ModRm { reg, rm: Operande::Registre(RSP) })) if large && matches!(reg & 7, 0 | 5) => {
            Effet::Monte(if reg & 7 == 0 { valeur } else { -valeur })
        }
        (0x8d, Some(&ModRm { reg, rm: Operande::Memoire { base: Some(base), index: false, deplacement } })) if large => {
            match (reg, base) {
                (RSP, RSP) => Effet::Monte(deplacement),
                (RSP, RBP) => Effet::RspDepuisRbp(deplacement),
                (RBP, RSP) => Effet::RbpDepuisRsp(deplacement),
                (RSP, _) => Effet::PerdRsp,
                (RBP, _) => Effet::PerdRbp,
                _ => Effet::Rien,
            }
        }
        (0x89, Some(ModRm { reg: RSP, rm: Operande::Registre(RBP) })) if large => Effet::RbpDepuisRsp(0),
        (0x8b, Some(ModRm { reg: RBP, rm: Operande::Registre(RSP) })) if large => Effet::RbpDepuisRsp(0),
        (0x89, Some(ModRm { reg: RBP, rm: Operande::Registre(RSP) })) if large => Effet::RspDepuisRbp(0),
        (0x8b, Some(ModRm { reg: RSP, rm: Operande::Registre(RBP) })) if large => Effet::RspDepuisRbp(0),
        _ if ecrit(code, rex, bas, modrm, RSP) => Effet::PerdRsp,
        _ if ecrit(code, rex, bas, modrm, RBP) => Effet::PerdRbp,
        _ => Effet::Rien,
    }
}

/// L'instruction peut-elle écrire dans le registre `r` ? Pour un code qu'on
/// n'a pas rangé ici, oui, dès qu'elle le nomme : on perdra une règle, on
/// n'en inventera pas.
fn ecrit(code: u32, rex: u8, bas: u8, modrm: Option<&ModRm>, r: u8) -> bool {
    let Some(m) = modrm else {
        // Le registre est dans le code : `xchg rax, r`, `mov r, imm`, `bswap`.
        return bas == r
            && (matches!(code, 0x91..=0x97 | 0xb8..=0xbf | 0x0fc8..=0x0fcf) || rex != 0 && matches!(code, 0xb0..=0xb7));
    };
    let (reg, rm) = (m.reg == r, matches!(m.rm, Operande::Registre(n) if n == r));
    // Dans les groupes, le champ `reg` n'est pas un registre, mais la suite
    // du code : `bt r, 5` est « 0F BA /4 », et 4 n'y est pas RSP.
    let suite = m.reg & 7;
    match code {
        // Sur un octet et sans REX, les registres 4 et 5 sont AH et CH.
        0x00..=0x3f | 0x80 | 0x86 | 0x88 | 0x8a | 0xc0 | 0xc6 | 0xd0 | 0xd2 | 0xf6 | 0xfe
            if rex == 0 && code & 1 == 0 => false,
        0x0f90..=0x0f9f => rm && rex != 0,
        // Elles lisent, elles n'écrivent pas : cmp, test, bt.
        0x38..=0x3b | 0x84 | 0x85 | 0x0fa3 => false,
        0x80 | 0x81 | 0x83 => rm && suite != 7,
        0x0fba => rm && suite > 4,
        // not, neg ; inc, dec : le reste du groupe lit, ou écrit ailleurs.
        0xf6 | 0xf7 => rm && matches!(suite, 2 | 3),
        0xff => rm && suite <= 1,
        // La destination est ModRM.rm.
        0x00..=0x3f if code & 2 == 0 => rm,
        0x88 | 0x89 | 0x8c | 0x8f | 0xc0 | 0xc1 | 0xc6 | 0xc7 | 0xd0..=0xd3 | 0xfe | 0x0f00 | 0x0f01 | 0x0f20 | 0x0f21
        | 0x0f7e | 0x0fa4 | 0x0fa5 | 0x0fab..=0x0fae | 0x0fb0 | 0x0fb1 | 0x0fb3 | 0x0fbb | 0x0fc7 => rm,
        // C'est ModRM.reg.
        0x00..=0x3f | 0x63 | 0x69 | 0x6b | 0x8a | 0x8b | 0x8d | 0x0f02 | 0x0f03 | 0x0f2c | 0x0f2d | 0x0f40..=0x0f4f
        | 0x0f50 | 0x0faf | 0x0fb6..=0x0fb8 | 0x0fbc..=0x0fbf | 0x0fc5 | 0x0fd7 => reg,
        // Des segments, des registres de contrôle, x87, MMX et SSE : 4 et 5
        // y nomment autre chose.
        0x8e | 0xd8..=0xdf | 0x0f0d..=0x0f1f | 0x0f22..=0x0f2f | 0x0f51..=0x0f7f | 0x0fc2..=0x0fc6 | 0x0fd0..=0x0fff => false,
        _ => reg || rm,
    }
}
