//! Du code d'essai, traduit par le vrai assembleur, avec de vraies directives
//! `.cfi_...`, dans deux ELF :
//!   - cet exécutable lui-même, où il est à côté de toute la bibliothèque
//!     standard de Rust ;
//!   - un petit, à l'adresse d'un noyau, sans une faute.
//! Rien de tout cela ne s'exécute : l'outil le lit, dans le fichier.

#![allow(dead_code)]

use std::arch::global_asm;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;
use table_des_piles::elf::Elf;
use table_des_piles::fabrique::{Table, fabriquer};

global_asm!(
    include_str!("macros.s"),
    include_str!("privilegiees.s"),
    include_str!("justes.s"),
    include_str!("fausses.s"),
    ".text",
    options(raw)
);

/// Cet exécutable.
pub static OCTETS: LazyLock<Vec<u8>> = LazyLock::new(|| std::fs::read(std::env::current_exe().unwrap()).unwrap());

pub static ELF: LazyLock<Elf<'static>> = LazyLock::new(|| Elf::lire(&OCTETS).unwrap());

/// Sa table, et la même toute déduite.
pub static TABLE: LazyLock<Table> = LazyLock::new(|| fabriquer(&ELF, false).unwrap());
pub static DEDUITE: LazyLock<Table> = LazyLock::new(|| fabriquer(&ELF, true).unwrap());

/// Un dossier vide, à cet essai.
pub fn dossier(nom: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(nom);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Le petit ELF, `noyau` dans `dossier` : justes.s, et `ajout`.
pub fn petit_noyau(dossier: &Path, ajout: &str) {
    let source = [".intel_syntax noprefix\n", include_str!("macros.s"), include_str!("justes.s"), ajout].concat();
    std::fs::write(dossier.join("noyau.s"), source).unwrap();
    for commande in ["as noyau.s -o noyau.o", "ld -Ttext=0xffffffff80100000 -e e_decrite noyau.o -o noyau"] {
        let mut mots = commande.split(' ');
        let s = Command::new(mots.next().unwrap()).args(mots).current_dir(dossier).output().unwrap();
        assert!(s.status.success(), "{commande} : {}", String::from_utf8_lossy(&s.stderr));
    }
}

/// La place de la table, comme le noyau la réserve, de `octets` octets.
pub fn place(octets: usize) -> String {
    format!(".section .table_des_piles, \"a\", @progbits\n.zero {octets}\n")
}
