//! La trace se tient-elle ?
//!
//! Un tampon sans verrou, écrit sous les interruptions, qu'on lit de
//! l'extérieur : si le noyau s'y prend mal, la trace a l'air juste et ment.
//! On vérifie donc des faits qui doivent être vrais quoi que le noyau ait
//! fait. Un seul démenti accuse l'écriture de la trace, un point mal placé,
//! ou le noyau lui-même.
//!
//! PAR PROCESSEUR, dans l'ordre du temps :
//!   - la tâche de chaque événement est celle qu'a mise en route la dernière
//!     bascule. En particulier, celle qui part à une bascule est celle qui
//!     était arrivée à la précédente ;
//!   - interruptions, softirqs et attentes de verrous s'emboîtent : le
//!     dernier commencé finit le premier ;
//!   - ni bascule, ni entrée ou sortie d'appel système pendant qu'une
//!     interruption, un softirq ou l'attente d'un verrou court.
//!
//! PAR TÂCHE, tous processeurs confondus (elle peut en changer en dormant) :
//! chaque sortie d'appel système répond à l'entrée du même numéro, et les
//! fautes de page s'emboîtent avec les appels. `exit` n'a pas besoin d'une
//! exception : la tâche n'entre plus dans aucun appel ensuite.
//!
//! PAR ÉVÉNEMENT : une famille demandée, un processeur qui existe, un instant
//! d'après l'allumage ; une bascule change de tâche ; une tâche inactive ne
//! dort, ne meurt ni ne se réveille.
//!
//! PAR ANNEAU : une place par événement réservé. Machine arrêtée, il peut en
//! rester d'inachevées, une par niveau d'écriture interrompu (`NIVEAUX`) ;
//! aucune d'illisible ; et rien au-delà de la tête, sinon l'anneau n'a pas
//! été mis à zéro, et la copie emporte la mémoire de quelqu'un.
//!
//! CE QU'ON NE SAIT PAS. L'allumage tombe au milieu de ce que faisait chaque
//! processeur, et un anneau plein perd des événements. Une fin sans début
//! n'est donc une faute que si l'on était sûr de l'état : on le devient au
//! premier événement qui ne peut arriver qu'au repos (une bascule, l'entrée
//! d'un appel). Pour les tâches, qui passent d'un processeur à l'autre, on
//! ne juge que l'intervalle où tous les anneaux sont complets.
//!
//! Chaque vérification dit combien d'événements elle a vus : « ok » sur zéro
//! événement ne prouve rien, et s'affiche autrement.

use crate::copie::Copie;
use crate::temps::{Horloge, Microsecondes};
use std::collections::HashMap;
use std::fmt;
use trace::anneau::Plein;
use trace::evenement::{Depart, Evenement, Fait, Famille};
use trace::noms::Genre;

/// Les niveaux qui peuvent s'interrompre l'un l'autre au milieu d'une
/// écriture : la tâche, un softirq, une interruption. Pas le NMI, qui a son
/// propre anneau.
pub const NIVEAUX: usize = 3;

/// Les démentis montrés en entier, par vérification ; les autres sont
/// comptés.
const MONTRES: usize = 5;

/// Une vérification : combien d'événements elle a vus, et ses démentis.
pub struct Controle {
    pub nom: &'static str,
    pub vus: usize,
    pub dementis: Vec<String>,
    /// Pourquoi elle n'a pas été faite, le cas échéant.
    pub ecarte: Option<&'static str>,
}

impl Controle {
    fn new(nom: &'static str) -> Controle {
        Controle { nom, vus: 0, dementis: vec![], ecarte: None }
    }
}

/// Ce qu'a donné la vérification d'une trace.
pub struct Bilan {
    /// Ce que contient la trace : à lire avant de la croire complète.
    pub etat: Vec<String>,
    pub controles: Vec<Controle>,
}

impl Bilan {
    pub fn ok(&self) -> bool {
        self.controles.iter().all(|c| c.dementis.is_empty())
    }

    /// Le contrôle `nom` (pour les tests).
    pub fn controle(&self, nom: &str) -> &Controle {
        self.controles.iter().find(|c| c.nom == nom).expect("un nom de controle")
    }
}

impl fmt::Display for Bilan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for l in &self.etat {
            writeln!(f, "{l}")?;
        }
        for c in &self.controles {
            match (c.ecarte, c.dementis.len(), c.vus) {
                (Some(pourquoi), ..) => writeln!(f, "{} : non verifie ({pourquoi})", c.nom)?,
                (None, 0, 0) => writeln!(f, "{} : rien a verifier", c.nom)?,
                (None, 0, vus) => writeln!(f, "{} : ok ({vus} verifies)", c.nom)?,
                (None, n, vus) => {
                    writeln!(f, "{} : ECHEC ({n} sur {vus} verifies)", c.nom)?;
                    for d in c.dementis.iter().take(MONTRES) {
                        writeln!(f, "    {d}")?;
                    }
                    if n > MONTRES {
                        writeln!(f, "    ... et {} autres", n - MONTRES)?;
                    }
                }
            }
        }
        writeln!(f, "la trace {}", if self.ok() { "se tient : ok" } else { "ne se tient pas : ECHEC" })
    }
}

/// Ce qui est commencé et pas encore fini.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ouvert {
    Interruption(u8),
    Softirq(u8),
    /// Le verrou, et l'endroit qui l'attend.
    Verrou(u64, u32),
    Appel(u32),
    /// L'adresse et la cause.
    Faute(u64, u32),
}

/// Une pile de débuts en attente de leur fin.
#[derive(Default)]
struct Pile {
    ouverts: Vec<Ouvert>,
    /// Vrai si l'on sait que rien d'autre n'est ouvert dessous.
    sure: bool,
}

impl Pile {
    /// Ferme `o`. Faux : ce n'est pas ce qui devait finir. On se recale
    /// alors sur le bon début s'il est plus bas, pour qu'une faute n'en
    /// fasse pas dire cent.
    fn fermer(&mut self, o: Ouvert) -> bool {
        match self.ouverts.iter().rposition(|&x| x == o) {
            Some(i) => {
                let juste = i + 1 == self.ouverts.len();
                self.ouverts.truncate(i);
                juste
            }
            None => self.ouverts.is_empty() && !self.sure,
        }
    }

    /// Un événement qui ne peut arriver que rien d'ouvert. Rend ce qui
    /// l'était.
    fn exiger_vide(&mut self) -> Option<Ouvert> {
        self.sure = true;
        std::mem::take(&mut self.ouverts).pop()
    }
}

pub fn verifier(copie: &Copie) -> Bilan {
    let horloge = Horloge::new(&copie.entete);
    let dire = |p: usize, e: &Evenement| {
        format!("processeur {p}, {} us, tache {} : ", Microsecondes(horloge.instant(e.tsc)), e.tache)
    };
    Bilan {
        etat: etat(copie, &horloge),
        controles: vec![
            anneaux(copie),
            valeurs(copie, &dire),
            tache_en_cours(copie, &dire),
            emboitement(copie, &dire),
            appels(copie, &dire),
        ],
    }
}

/// Ce que contient la trace, et ce qui y manque.
pub fn etat(copie: &Copie, horloge: &Horloge) -> Vec<String> {
    let e = &copie.entete;
    let familles: Vec<_> = Famille::TOUTES.iter().filter(|f| e.masque & f.bit() != 0).map(|f| f.nom()).collect();
    let mut l = vec![format!("noyau {}, familles notees : {}", e.build_id, familles.join(", "))];
    for (p, a) in copie.anneaux.iter().enumerate() {
        let mut ligne = format!("processeur {p} : {} evenements", a.evenements.len());
        if let (Some(d), Some(f)) = (a.evenements.first(), a.evenements.last()) {
            let us = |tsc| Microsecondes(horloge.instant(tsc));
            ligne += &format!(", de {} a {} us", us(d.tsc), us(f.tsc));
        }
        if a.perdus > 0 {
            let lesquels = if e.plein == Plein::Ecraser { "anciens" } else { "recents" };
            ligne += &format!(", {} PERDUS (les plus {lesquels})", a.perdus);
        }
        if a.inachevees > 0 {
            ligne += &format!(", {} inacheves a l'arret", a.inachevees);
        }
        l.push(ligne);
    }
    l.extend(horloge.reserves.iter().map(|r| format!("reserve : {r}")));
    l
}

fn anneaux(copie: &Copie) -> Controle {
    let mut c = Controle::new("places des anneaux");
    for (p, a) in copie.anneaux.iter().enumerate() {
        c.vus += a.evenements.len() + a.inachevees + a.illisibles.len();
        if a.inachevees > NIVEAUX {
            c.dementis.push(format!("processeur {p} : {} places inachevees, {NIVEAUX} au plus sont possibles", a.inachevees));
        }
        c.dementis.extend(a.illisibles.iter().map(|n| format!("processeur {p} : l'evenement {n} est illisible")));
        if a.sales > 0 {
            c.dementis.push(format!("processeur {p} : {} places jamais reservees ne sont pas nulles (l'anneau n'a pas ete mis a zero)", a.sales));
        }
    }
    c
}

/// Des événements bien formés, mais impossibles.
fn valeurs(copie: &Copie, dire: &dyn Fn(usize, &Evenement) -> String) -> Controle {
    let mut c = Controle::new("valeurs possibles");
    let entete = &copie.entete;
    let existe = |p: u32| (p as usize) < entete.processeurs;
    let inactive = |t: u32| copie.noms.get(&t).is_some_and(|i| i.genre == Genre::Inactive);
    for (p, e) in copie.anneaux.iter().enumerate().flat_map(|(p, a)| a.evenements.iter().map(move |e| (p, e))) {
        c.vus += 1;
        if entete.masque & e.fait.famille().bit() == 0 {
            c.dementis.push(dire(p, e) + "un evenement d'une famille qui n'est pas notee");
        }
        if e.tsc < entete.allumage.tsc && entete.tsc_accordes {
            c.dementis.push(dire(p, e) + "un evenement d'avant l'allumage");
        }
        let nomme = match e.fait {
            Fait::Reveil { processeur, .. } => Some(processeur),
            Fait::VerrouDebut(a) | Fait::VerrouFin(a) => a.detenteur,
            _ => None,
        };
        if let Some(q) = nomme.filter(|&q| !existe(q)) {
            c.dementis.push(dire(p, e) + &format!("le processeur {q} n'existe pas"));
        }
        // L'inactive n'est dans aucune file : qui déduit « elle dort » de « elle
        // n'est pas prête » se trompe pour elle seule.
        let impossible = match e.fait {
            Fait::Bascule { vers, .. } if vers == e.tache => "une bascule vers la tache en cours",
            Fait::Bascule { depart, .. } if depart != Depart::Prete && inactive(e.tache) => "une inactive ne dort ni ne meurt",
            Fait::Reveil { tache, .. } if inactive(tache) => "une inactive ne dort pas : rien ne la reveille",
            _ => continue,
        };
        c.dementis.push(dire(p, e) + impossible);
    }
    c
}

fn tache_en_cours(copie: &Copie, dire: &dyn Fn(usize, &Evenement) -> String) -> Controle {
    let mut c = Controle::new("tache en cours");
    if copie.entete.masque & Famille::Bascules.bit() == 0 {
        c.ecarte = Some("les bascules ne sont pas notees");
        return c;
    }
    for (p, a) in copie.anneaux.iter().enumerate() {
        let mut en_cours = None;
        for e in &a.evenements {
            if let Some(t) = en_cours {
                c.vus += 1;
                if t != e.tache {
                    c.dementis.push(dire(p, e) + &format!("la derniere bascule avait donne le processeur a la tache {t}"));
                }
            }
            en_cours = Some(match e.fait {
                Fait::Bascule { vers, .. } => vers,
                _ => e.tache,
            });
        }
    }
    c
}

fn emboitement(copie: &Copie, dire: &dyn Fn(usize, &Evenement) -> String) -> Controle {
    let mut c = Controle::new("interruptions et verrous emboites");
    for (p, a) in copie.anneaux.iter().enumerate() {
        let mut pile = Pile::default();
        for e in &a.evenements {
            let (debut, quoi) = match e.fait {
                Fait::InterruptionDebut { vecteur } => (true, Ouvert::Interruption(vecteur)),
                Fait::InterruptionFin { vecteur } => (false, Ouvert::Interruption(vecteur)),
                Fait::SoftirqDebut { sorte } => (true, Ouvert::Softirq(sorte)),
                Fait::SoftirqFin { sorte } => (false, Ouvert::Softirq(sorte)),
                Fait::VerrouDebut(v) => (true, Ouvert::Verrou(v.verrou, v.lieu)),
                Fait::VerrouFin(v) => (false, Ouvert::Verrou(v.verrou, v.lieu)),
                Fait::Bascule { .. } | Fait::AppelEntree { .. } | Fait::AppelSortie { .. } => {
                    if let Some(o) = pile.exiger_vide() {
                        c.dementis.push(dire(p, e) + &format!("{:?} pendant {o:?}", e.fait));
                    }
                    continue;
                }
                Fait::Reveil { .. } | Fait::FauteDebut { .. } | Fait::FauteFin { .. } => continue,
            };
            c.vus += 1;
            if debut {
                pile.ouverts.push(quoi);
            } else if !pile.fermer(quoi) {
                c.dementis.push(dire(p, e) + &format!("la fin de {quoi:?} ne repond pas au dernier debut"));
            }
        }
    }
    c
}

fn appels(copie: &Copie, dire: &dyn Fn(usize, &Evenement) -> String) -> Controle {
    let mut c = Controle::new("appels et fautes par tache");
    if !copie.entete.tsc_accordes {
        c.ecarte = Some("sans TSC accordes, l'ordre entre processeurs n'est pas sur");
        return c;
    }
    let (debut, fin) = intervalle_complet(copie);
    let mut piles: HashMap<u32, Pile> = HashMap::new();
    for (p, e) in copie.dans_l_ordre().into_iter().filter(|(_, e)| (debut..=fin).contains(&e.tsc)) {
        let pile = piles.entry(e.tache).or_default();
        let dementi = match e.fait {
            Fait::AppelEntree { numero } => {
                let reste = pile.exiger_vide();
                pile.ouverts.push(Ouvert::Appel(numero));
                reste.map(|o| format!("entre dans l'appel {numero} pendant {o:?}"))
            }
            Fait::AppelSortie { numero, .. } => {
                let juste = pile.fermer(Ouvert::Appel(numero));
                // Revenue au programme : plus rien n'est ouvert.
                pile.sure = true;
                (!juste).then(|| format!("sort de l'appel {numero} sans y etre entree"))
            }
            Fait::FauteDebut { adresse, cause } => {
                pile.ouverts.push(Ouvert::Faute(adresse, cause));
                None
            }
            Fait::FauteFin { adresse, cause } => (!pile.fermer(Ouvert::Faute(adresse, cause)))
                .then(|| format!("la fin d'une faute a {adresse:#x} qui n'avait pas commence")),
            _ => continue,
        };
        c.vus += 1;
        c.dementis.extend(dementi.map(|d| dire(p, e) + &d));
    }
    c
}

/// Les instants entre lesquels aucun anneau n'a perdu d'événement : après le
/// plus ancien qui reste dans chaque anneau qui a écrasé, avant le plus
/// récent de chaque anneau qui s'est arrêté.
fn intervalle_complet(copie: &Copie) -> (u64, u64) {
    let pleins = || copie.anneaux.iter().filter(|a| a.perdus > 0);
    match copie.entete.plein {
        Plein::Ecraser => (pleins().filter_map(|a| a.evenements.first()).map(|e| e.tsc).max().unwrap_or(0), u64::MAX),
        Plein::SArreter => (0, pleins().filter_map(|a| a.evenements.last()).map(|e| e.tsc).min().unwrap_or(u64::MAX)),
    }
}
