//! L'outil de l'hôte qui fabrique la table des piles du noyau : pour chaque
//! instruction, où est l'adresse de retour de la fonction en cours
//! (../../trace/src/table.rs dit le format, et pourquoi une table).
//!
//!   - `elf` : les sections et les symboles du noyau ;
//!   - `cfi` : ce que `.eh_frame` dit de la pile ;
//!   - `instructions` : ce que chaque instruction lui fait ;
//!   - `deduction` : les deux confrontés, fonction par fonction ;
//!   - `fabrique` : la table du code entier.
//!
//! DEUX SOURCES, parce qu'aucune ne suffit. `.eh_frame`, que le compilateur
//! écrit et que notre assembleur remplit par ses directives `.cfi_...`, ne
//! couvre ni la bibliothèque `core`, ni l'intérieur d'un `asm!`. Les
//! instructions, elles, ne disent pas où est l'ancienne pile quand on en
//! change. Là où les deux parlent, elles doivent dire la même chose : c'est
//! le cas de presque tout le noyau, et chaque construction le vérifie.
//!
//! Linux a écarté cette voie pour ORC : les `.cfi_...` de son assembleur,
//! essayées, étaient souvent fausses ou incomplètes, et impossibles à tenir
//! à jour (`Documentation/arch/x86/orc-unwinder.rst`) ; `objtool` part des
//! seules instructions, avec des annotations à lui là où elles ne suffisent
//! pas. Mais rien ne vérifiait ces directives. Ici, une directive fausse ou
//! oubliée arrête la construction, et l'on garde une notation standard, que
//! gdb comprend aussi.
//!
//! IL SE TROMPE TOUT HAUT. Un désaccord, une instruction inconnue, du code
//! que rien ne décrit : l'outil le dit, s'arrête, et n'écrit pas de table.
//! Une règle fausse ferait un profil faux, que personne ne verrait.

#![forbid(unsafe_code)]

pub mod cfi;
pub mod deduction;
pub mod elf;
pub mod fabrique;
pub mod instructions;
