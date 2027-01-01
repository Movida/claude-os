//! La suite des appels en texte : ce que montre une panique.
//!
//! ```text
//! [appels] Noyau 3f2a90c1d4e5b678, du dernier appel au premier :
//! [appels]  801a3c52  801a3b10  80103f7e *8014830e  801481dd  80171ce6  801eb8a9
//! [appels]  80100210
//! [appels] Fin : 8 adresses, jusqu'a la racine.
//! ```
//!
//! DES ADRESSES, PAS DES NOMS. L'hôte les nomme (outils/trace-hote,
//! `panique`) : il a l'ELF, et le début de l'empreinte (le build-id) dit
//! lequel. Écarté : les noms dans le noyau, comme le kallsyms de Linux, que
//! l'on y lit sur des machines dont personne n'a le `vmlinux`. Ils
//! pèseraient près de 200 Kio, pour une panique que nous lisons toujours à
//! côté de l'ELF.
//!
//! SANS LEURS `ffffffff`. Tout le code du noyau est dans les deux derniers
//! Gio : la moitié haute d'une adresse est toujours la même (pile.rs). Huit
//! chiffres, et sept adresses tiennent sur une ligne de 80 colonnes ; un
//! écran de 25 lignes garde alors aussi le message de la panique. C'est lui
//! qu'on photographiera, sur une machine sans port série.
//!
//! `*` : cette instruction-là n'appelait personne, une exception ou une
//! interruption l'a coupée.
//!
//! AU FUR ET À MESURE. Chaque adresse s'écrit dès qu'elle est connue. Si la
//! pile est si abîmée que la dérouler fait une faute, ce qui précède est déjà
//! sorti.
//!
//! LE MILIEU SE PASSE. Une récursion qui a débordé de sa pile a mille appels :
//! les premiers disent où elle en était, les derniers d'où elle vient.

use crate::derouleur::{Derouleur, Pas, Perte};
use crate::descripteur::BuildId;
use crate::table::Erreur;
use core::fmt::{self, Arguments};

/// Ce qui commence chaque ligne : dans un journal, elles peuvent être mêlées
/// à d'autres.
pub const PREFIXE: &str = "[appels]";
/// Les adresses d'une ligne.
pub const PAR_LIGNE: u32 = 7;
/// D'une suite trop longue, combien de ses adresses se montrent : les plus
/// récentes, et les plus anciennes.
pub const RECENTES: u32 = 4 * PAR_LIGNE;
pub const ANCIENNES: u32 = PAR_LIGNE;
/// Combien d'octets de l'empreinte : autant de chiffres que l'on peut
/// comparer de tête, et seize suffisent à ne pas se tromper de noyau.
pub const EMPREINTE: usize = 8;

/// Écrit la suite des appels qui part de `d`. `lire` : comme pour
/// `Derouleur::remonter`. `sortie` : où écrire.
pub fn dire(noyau: Option<BuildId>, mut d: Derouleur, mut lire: impl FnMut(u64) -> Option<u64>, sortie: impl FnMut(Arguments)) {
    let mut texte = Texte { sortie, colonne: 0 };
    texte.phrase(format_args!("Noyau {}, du dernier appel au premier :", Empreinte(noyau)));
    // Après les récentes, on ne garde que les dernières vues : ce seront
    // peut-être les plus anciennes.
    let mut gardees = [(0, false); ANCIENNES as usize];
    let mut total = 0;
    let fin = loop {
        let ici = (d.adresse() as u32, d.adresse() == d.registres().rip);
        if total < RECENTES {
            texte.adresse(ici);
        } else {
            gardees[(total % ANCIENNES) as usize] = ici;
        }
        total += 1;
        match d.remonter(&mut lire) {
            Pas::Appelant => {}
            fin => break fin,
        }
    };
    let reprise = total.saturating_sub(ANCIENNES).max(RECENTES);
    if reprise > RECENTES {
        texte.phrase(format_args!(" ... {} autres ...", reprise - RECENTES));
    }
    for i in reprise..total {
        texte.adresse(gardees[(i % ANCIENNES) as usize]);
    }
    let adresses = Adresses(total);
    match fin {
        // `Appelant` ne sort pas de la boucle.
        Pas::Racine | Pas::Appelant => texte.phrase(format_args!("Fin : {adresses}, jusqu'a la racine.")),
        Pas::Programme => texte.phrase(format_args!("Fin : {adresses}, jusqu'au programme interrompu.")),
        Pas::Perdu(p) => {
            texte.phrase(format_args!("Fin : {adresses}, puis la suite est perdue : {p}"));
            // De quoi continuer à la main, avec gdb.
            let r = d.registres();
            texte.phrase(format_args!("a rip {:#x}, rsp {:#x}, rbp {:#x}.", r.rip, r.rsp, r.rbp));
        }
    }
}

/// Des lignes qui commencent toutes par `PREFIXE`.
struct Texte<S> {
    sortie: S,
    /// Combien d'adresses a déjà la ligne en cours.
    colonne: u32,
}

impl<S: FnMut(Arguments)> Texte<S> {
    fn adresse(&mut self, (bas, coupee): (u32, bool)) {
        if self.colonne == 0 {
            (self.sortie)(format_args!("{PREFIXE}"));
        }
        (self.sortie)(format_args!(" {}{bas:08x}", if coupee { '*' } else { ' ' }));
        self.colonne += 1;
        if self.colonne == PAR_LIGNE {
            self.finir();
        }
    }

    fn phrase(&mut self, quoi: Arguments) {
        self.finir();
        (self.sortie)(format_args!("{PREFIXE} {quoi}\n"));
    }

    /// Finit la ligne en cours, s'il y en a une.
    fn finir(&mut self) {
        if self.colonne > 0 {
            (self.sortie)(format_args!("\n"));
            self.colonne = 0;
        }
    }
}

/// À la place, quand la table est refusée.
pub fn dire_sans_table(e: Erreur, mut sortie: impl FnMut(Arguments)) {
    sortie(format_args!("{PREFIXE} Pas de suite des appels : {e}.\n"));
}

/// Le début d'une empreinte ; `?` : le noyau n'en a pas.
pub struct Empreinte(pub Option<BuildId>);

impl fmt::Display for Empreinte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(b) => b.octets().iter().take(EMPREINTE).try_for_each(|o| write!(f, "{o:02x}")),
            None => f.write_str("?"),
        }
    }
}

struct Adresses(u32);

impl fmt::Display for Adresses {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} adresse{}", self.0, if self.0 > 1 { "s" } else { "" })
    }
}

impl fmt::Display for Perte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Perte::SansRegle => "la table ne dit rien d'ici",
            Perte::HorsPile => "on sortait des piles",
            Perte::PasDuCode => "l'adresse de retour n'est pas du code",
            Perte::EnRond => "elle tourne en rond",
        })
    }
}
