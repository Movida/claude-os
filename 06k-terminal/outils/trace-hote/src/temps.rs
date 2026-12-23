//! Le TSC en nanosecondes, comptées depuis l'allumage de la trace.
//!
//! La conversion passe par les deux ancres du descripteur (le même instant
//! lu sur le TSC et sur l'horloge du noyau) quand la seconde existe : sur
//! plusieurs secondes, leur pente vaut mieux que la fréquence mesurée au
//! démarrage. Sinon, cette fréquence. Sinon rien : les durées sont en
//! cycles, et l'outil le dit.
//!
//! En entiers (128 bits), sans virgule flottante : deux machines donnent la
//! même trace au caractère près, et les tests comparent des textes.

use std::fmt;
use trace::descripteur::Entete;

pub struct Horloge {
    origine: u64,
    /// ns = cycles × ns_ / cycles_.
    ns: u128,
    cycles: u128,
    /// Ce qu'il faut savoir avant de croire une durée.
    pub reserves: Vec<String>,
}

impl Horloge {
    pub fn new(e: &Entete) -> Horloge {
        let mut reserves = vec![];
        if !e.tsc_constant {
            reserves.push("le TSC n'a pas une frequence constante : les durees sont approchees".into());
        }
        if !e.tsc_accordes {
            reserves.push("les TSC des processeurs ne sont pas accordes : l'ordre entre processeurs est approche".into());
        }
        let ecart = e.recente.and_then(|r| {
            let cycles = r.tsc.checked_sub(e.allumage.tsc).filter(|&c| c > 0)?;
            let ns = r.ns.checked_sub(e.allumage.ns).filter(|&n| n > 0)?;
            Some((ns as u128, cycles as u128))
        });
        if e.recente.is_some() && ecart.is_none() {
            reserves.push("l'ancre recente precede l'allumage : ignoree".into());
        }
        let mesuree = (e.tsc_khz > 0).then_some((1_000_000, e.tsc_khz as u128));
        if let (Some((ns, cycles)), Some((_, khz))) = (ecart, mesuree) {
            let reelle = cycles * 1_000_000 / ns;
            if reelle.abs_diff(khz) * 100 > khz {
                reserves.push(format!("frequence du TSC : {khz} kHz au demarrage, {reelle} kHz d'apres les ancres"));
            }
        }
        let (ns, cycles) = ecart.or(mesuree).unwrap_or_else(|| {
            reserves.push("frequence du TSC inconnue : une nanoseconde affichee vaut un cycle".into());
            (1, 1)
        });
        Horloge { origine: e.allumage.tsc, ns, cycles, reserves }
    }

    /// La durée de `cycles`.
    pub fn duree(&self, cycles: u64) -> u64 {
        u64::try_from(cycles as u128 * self.ns / self.cycles).unwrap_or(u64::MAX)
    }

    /// L'instant `tsc`, en nanosecondes depuis l'allumage. Négatif avant.
    pub fn instant(&self, tsc: u64) -> i64 {
        let ecart = |c| i64::try_from(self.duree(c)).unwrap_or(i64::MAX);
        match tsc.checked_sub(self.origine) {
            Some(c) => ecart(c),
            None => -ecart(self.origine - tsc),
        }
    }
}

/// Des nanosecondes, affichées en microsecondes avec trois décimales : ce
/// que mesurent nos événements tient entre la microseconde et la seconde.
pub struct Microsecondes(pub i64);

impl Microsecondes {
    /// Une durée. Au-delà de 292 ans (un TSC abîmé), elle s'arrête là.
    pub fn duree(ns: u64) -> Microsecondes {
        Microsecondes(i64::try_from(ns).unwrap_or(i64::MAX))
    }
}

impl fmt::Display for Microsecondes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.0.unsigned_abs();
        let texte = format!("{}{}.{:03}", if self.0 < 0 { "-" } else { "" }, n / 1000, n % 1000);
        f.pad(&texte)
    }
}
