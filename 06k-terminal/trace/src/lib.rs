//! Le format de la trace du noyau (un petit ftrace) : ce que le noyau écrit
//! dans sa mémoire pendant qu'il tourne, et ce que l'hôte y relit.
//!
//! LE CHEMIN. Un point de trace écrit un événement dans l'anneau de son
//! processeur : quelques instructions, aucun verrou. Rien ne sort de la
//! machine à ce moment-là. Plus tard, l'hôte arrête QEMU (`stop`), copie les
//! anneaux par le moniteur (`pmemsave`) et les lit : le noyau n'a rien à
//! envoyer, donc ne se déforme pas, et une machine figée se lit comme une
//! machine qui marche.
//!
//! CE QUI EST ICI, et ce qui n'y est pas. Cette bibliothèque dit OÙ va
//! chaque mot et ce qu'il veut dire :
//!   - `evenement` : ce qu'on note (un appel système, une bascule...), en
//!     quatre mots ;
//!   - `pile` : la suite des appels, prise à intervalles réguliers ;
//!   - `anneau` : où va le n-ième événement, et comment le lecteur reconnaît
//!     une place inachevée ou recouverte ;
//!   - `noms` : la table des noms de tâches ;
//!   - `descripteur` : le point de départ du lecteur, qui dit où est tout
//!     le reste ;
//!   - `reglages` : ce qu'on allume, lu dans un fichier (`/etc/trace`).
//! Et, dans l'autre sens, ce que l'hôte prépare pour le noyau :
//!   - `table` : la table des piles, que fabrique outils/table-des-piles ;
//!   - `derouleur` : la suite des appels, déroulée par cette table ;
//!   - `suite` : la même, en texte, pour une panique.
//! Elle ne touche à aucune mémoire. L'écriture (réserver une place par
//! `xadd`, lire le TSC, l'`unsafe`) est dans le noyau, comme la lecture des
//! piles ; celle d'une copie, dans outils/trace-hote. Elle ne connaît ni
//! Linux, ni le nombre de processeurs de la machine, ni `claude` : un autre
//! noyau la reprend en copiant le dossier.
//!
//! TOUT EST EN MOTS DE 64 BITS, petit-boutistes. Le noyau garde ses anneaux
//! et son descripteur comme des tableaux d'`AtomicU64` : une écriture d'un
//! mot aligné ne se voit jamais à moitié, ni par un autre processeur, ni par
//! l'hôte qui arrête la machine entre deux instructions. Écarté : une
//! `struct` #[repr(C)] relue par l'hôte : il faudrait de l'`unsafe` pour
//! passer des octets à la structure, et rien n'y dirait dans quel ordre les
//! champs ont été écrits.
//!
//! CE QUI N'Y ENTRE JAMAIS : les arguments d'un appel, un chemin, un octet
//! de la mémoire d'un programme. La trace peut porter sur `claude`, qui a un
//! jeton en mémoire ; un numéro d'appel et une durée n'en portent pas. Seule
//! exception, le nom qu'un fil se donne (15 octets, `noms`).

#![no_std]
#![forbid(unsafe_code)]

pub mod anneau;
pub mod derouleur;
pub mod descripteur;
pub mod evenement;
pub mod noms;
pub mod pile;
pub mod reglages;
pub mod suite;
pub mod table;
