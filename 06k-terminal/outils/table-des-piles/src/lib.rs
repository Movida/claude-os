//! L'outil de l'hôte qui fabrique la table des piles du noyau : pour chaque
//! instruction, où est l'adresse de retour de la fonction en cours
//! (../../trace/src/table.rs dit le format, et pourquoi une table).
//!
//!   - `elf` : les sections et les symboles du noyau ;
//!   - `instructions` : ce que chaque instruction fait à la pile.

#![forbid(unsafe_code)]

pub mod elf;
pub mod instructions;
