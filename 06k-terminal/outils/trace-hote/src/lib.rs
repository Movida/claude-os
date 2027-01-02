//! L'outil de l'hôte : ce que le noyau a écrit dans ses anneaux, relu sur la
//! machine de développement.
//!
//!   - `copie` : ce qu'il faut copier de la mémoire de la machine, et la
//!     relecture de cette copie ;
//!   - `temps` : le TSC en nanosecondes ;
//!   - `verifier` : la trace se tient-elle ? Des faits qui doivent être
//!     vrais dans tout noyau, quoi qu'il ait fait ;
//!   - `noms`, `symboles`, `elf` : des noms à la place des numéros et des
//!     adresses ;
//!   - `chronologie` : la trace en texte, les appels système un par un, puis
//!     en tableau ;
//!   - `perfetto` : la trace pour une visionneuse ;
//!   - `profil` : les piles regroupées, le format plié ;
//!   - `flamme` : le même profil, dessiné ;
//!   - `panique` : la suite des appels d'une panique, lue non dans une trace
//!     mais dans le journal du port série.
//!
//! Il lit des octets qui viennent d'une machine peut-être figée au pire
//! moment : rien n'est cru avant d'être vérifié, et une trace abîmée donne
//! un message, jamais une panique (les tests l'essaient sur des copies
//! abîmées au hasard).

#![forbid(unsafe_code)]

pub mod chronologie;
pub mod copie;
pub mod elf;
pub mod flamme;
pub mod noms;
pub mod panique;
pub mod perfetto;
pub mod profil;
pub mod symboles;
pub mod temps;
pub mod verifier;
