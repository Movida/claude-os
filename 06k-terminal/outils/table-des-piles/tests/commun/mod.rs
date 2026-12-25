//! Du code d'essai, traduit par le vrai assembleur, dans cet exécutable même,
//! à côté de toute la bibliothèque standard de Rust. Rien de tout cela ne
//! s'exécute : l'outil le lit, dans le fichier.

use std::arch::global_asm;
use std::sync::LazyLock;
use table_des_piles::elf::Elf;

global_asm!(include_str!("macros.s"), include_str!("privilegiees.s"), ".text", options(raw));

/// Cet exécutable.
pub static OCTETS: LazyLock<Vec<u8>> = LazyLock::new(|| std::fs::read(std::env::current_exe().unwrap()).unwrap());
pub static ELF: LazyLock<Elf<'static>> = LazyLock::new(|| Elf::lire(&OCTETS).unwrap());
