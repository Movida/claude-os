//! L'outil de l'hôte : ce que le noyau a écrit dans ses anneaux, relu sur la
//! machine de développement.
//!
//!   - `copie` : ce qu'il faut copier de la mémoire de la machine, et la
//!     relecture de cette copie ;
//!   - `temps` : le TSC en nanosecondes ;
//!   - `verifier` : la trace se tient-elle ? Des faits qui doivent être
//!     vrais dans tout noyau, quoi qu'il ait fait.
//!
//! Il lit des octets qui viennent d'une machine peut-être figée au pire
//! moment : rien n'est cru avant d'être vérifié, et une trace abîmée donne
//! un message, jamais une panique (les tests l'essaient sur des copies
//! abîmées au hasard).

#![forbid(unsafe_code)]

pub mod copie;
pub mod temps;
pub mod verifier;
