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
//! PAR PILE, si l'on en prenait : la tâche qu'elle dit interrompue est celle
//! que les événements disent en cours au même instant ; seule une inactive
//! se repose, seul un programme est dans l'anneau 3. Deux instruments qui ne
//! se parlent pas (un NMI, des points dans le code) et qui doivent raconter
//! la même histoire.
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

use crate::copie::{AnneauLu, Copie};
use crate::temps::{Horloge, Microsecondes};
use std::collections::HashMap;
use std::fmt;
use trace::anneau::Plein;
use trace::evenement::{Depart, Evenement, Fait, Famille};
use trace::noms::Genre;
use trace::pile::{Etat, Pile};

/// Les niveaux qui peuvent s'interrompre l'un l'autre au milieu d'une
/// écriture : la tâche, un softirq, une interruption. Pas le NMI, qui a son
/// propre anneau.
pub const NIVEAUX: usize = 3;
/// Un NMI n'en coupe pas un autre.
pub const NIVEAUX_DES_PILES: usize = 1;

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

/// Des débuts en attente de leur fin, le dernier au-dessus.
#[derive(Default)]
struct Ouverts {
    ouverts: Vec<Ouvert>,
    /// Vrai si l'on sait que rien d'autre n'est ouvert dessous.
    sure: bool,
}

impl Ouverts {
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
    let mut controles = vec![
        places(copie),
        valeurs(copie, &dire),
        tache_en_cours(copie, &dire),
        emboitement(copie, &dire),
        appels(copie, &dire),
    ];
    if copie.entete.piles.is_some() {
        controles.push(piles(copie, &horloge));
    }
    Bilan { etat: etat(copie, &horloge), controles }
}

/// Ce que contient la trace, et ce qui y manque.
pub fn etat(copie: &Copie, horloge: &Horloge) -> Vec<String> {
    let e = &copie.entete;
    let familles: Vec<_> = Famille::TOUTES.iter().filter(|f| e.masque & f.bit() != 0).map(|f| f.nom()).collect();
    let mut l = vec![format!("noyau {}, familles notees : {}", e.build_id, familles.join(", "))];
    let lesquels = |f, m| if e.plein == Plein::Ecraser { f } else { m };
    for (p, a) in copie.anneaux.iter().enumerate() {
        let mut ligne = format!("processeur {p} : {} evenements", a.lus.len());
        if let (Some(d), Some(f)) = (a.lus.first(), a.lus.last()) {
            let us = |tsc| Microsecondes(horloge.instant(tsc));
            ligne += &format!(", de {} a {} us", us(d.tsc), us(f.tsc));
        }
        if a.perdus > 0 {
            ligne += &format!(", {} PERDUS (les plus {})", a.perdus, lesquels("anciens", "recents"));
        }
        if a.inachevees > 0 {
            ligne += &format!(", {} inacheves a l'arret", a.inachevees);
        }
        if let Some(a) = copie.piles.get(p) {
            ligne += &format!(" ; {} piles", a.lus.len());
            if a.perdus > 0 {
                ligne += &format!(", {} PERDUES (les plus {})", a.perdus, lesquels("anciennes", "recentes"));
            }
        }
        l.push(ligne);
    }
    l.extend(etat_des_piles(copie, horloge));
    l.extend(horloge.reserves.iter().map(|r| format!("reserve : {r}")));
    l
}

/// Ce que valent les piles : combien sont entières, et si l'échantillonneur
/// a tenu son rythme.
pub fn etat_des_piles(copie: &Copie, horloge: &Horloge) -> Vec<String> {
    let Some(reglages) = copie.entete.piles else { return vec![] };
    let toutes = || copie.piles.iter().flat_map(|a| &a.lus);
    let combien = |e: Etat| toutes().filter(|p| p.etat() == e).count();
    let entieres = combien(Etat::Complete);
    let du_noyau = toutes().filter(|p| du_noyau(p)).count();
    let mut l = vec![format!(
        "piles : {} au repos, {} dans un programme, {du_noyau} dans le noyau, dont {} entieres, \
         {} incompletes, {} tronquees",
        combien(Etat::Repos),
        combien(Etat::Programme),
        Pourcent(entieres, du_noyau),
        combien(Etat::Incomplete),
        combien(Etat::Tronquee),
    )];
    // Une source qui perd des échantillons (un hyperviseur qui n'en livre
    // qu'un, une machine chargée) les perd rarement au hasard.
    let derniers = copie.anneaux.iter().filter_map(|a| a.lus.last()).map(|e| e.tsc);
    let fin = derniers.chain(copie.piles.iter().filter_map(|a| a.lus.last()).map(|p| p.tsc)).max().unwrap_or(0);
    let ns = horloge.duree(fin.saturating_sub(copie.entete.allumage.tsc));
    let attendues = ns as u128 * reglages.hz as u128 / 1_000_000_000;
    let prises = |a: &AnneauLu<Pile>| a.perdus as u128 + (a.lus.len() + a.inachevees + a.illisibles.len()) as u128;
    let peu = copie.piles.iter().map(prises).enumerate().filter(|(_, n)| attendues >= 10 && n * 10 < attendues * 9);
    // Une ligne en tout : la même horloge les prend presque toujours toutes,
    // et une ligne par processeur noierait le reste (et l'en-tête du dessin).
    if let Some((p, n)) = peu.clone().min_by_key(|(_, n)| *n) {
        l.push(format!(
            "reserve : moins de 90 % des piles attendues a {} par seconde sur {} des {} processeurs ; \
             au pire {n} sur {attendues} (processeur {p})",
            reglages.hz,
            peu.count(),
            copie.piles.len()
        ));
    }
    l
}

/// Le NMI a-t-il coupé le noyau en plein travail ?
fn du_noyau(pile: &Pile) -> bool {
    !matches!(pile.etat(), Etat::Repos | Etat::Programme)
}

/// `a` sur `b`, en pour cent, au dixième.
pub struct Pourcent(pub usize, pub usize);

impl fmt::Display for Pourcent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pour_mille = (self.0 as u128 * 1000).checked_div(self.1 as u128).unwrap_or(0);
        write!(f, "{}.{} %", pour_mille / 10, pour_mille % 10)
    }
}

fn places(copie: &Copie) -> Controle {
    fn un<T>(c: &mut Controle, p: usize, a: &AnneauLu<T>, niveaux: usize, quoi: &str) {
        c.vus += a.lus.len() + a.inachevees + a.illisibles.len();
        if a.inachevees > niveaux {
            c.dementis.push(format!("processeur {p}, {quoi} : {} places inachevees, {niveaux} au plus possible", a.inachevees));
        }
        c.dementis.extend(a.illisibles.iter().map(|n| format!("processeur {p}, {quoi} : la place {n} est illisible")));
        if a.sales > 0 {
            c.dementis.push(format!(
                "processeur {p}, {quoi} : {} places jamais reservees ne sont pas nulles (l'anneau n'a pas ete mis a zero)",
                a.sales
            ));
        }
    }
    let mut c = Controle::new("places des anneaux");
    for (p, a) in copie.anneaux.iter().enumerate() {
        un(&mut c, p, a, NIVEAUX, "evenements");
    }
    for (p, a) in copie.piles.iter().enumerate() {
        un(&mut c, p, a, NIVEAUX_DES_PILES, "piles");
    }
    c
}

/// Des événements bien formés, mais impossibles.
fn valeurs(copie: &Copie, dire: &dyn Fn(usize, &Evenement) -> String) -> Controle {
    let mut c = Controle::new("valeurs possibles");
    let entete = &copie.entete;
    let existe = |p: u32| (p as usize) < entete.processeurs;
    let inactive = |t: u32| copie.noms.get(&t).is_some_and(|i| i.genre == Genre::Inactive);
    for (p, e) in copie.anneaux.iter().enumerate().flat_map(|(p, a)| a.lus.iter().map(move |e| (p, e))) {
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
        for e in &a.lus {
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
        let mut pile = Ouverts::default();
        for e in &a.lus {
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
    let mut piles: HashMap<u32, Ouverts> = HashMap::new();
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

fn piles(copie: &Copie, horloge: &Horloge) -> Controle {
    let mut c = Controle::new("piles et taches");
    let bascules = copie.entete.masque & Famille::Bascules.bit() != 0;
    for (p, (piles, evenements)) in copie.piles.iter().zip(&copie.anneaux).enumerate() {
        for (i, pile) in piles.lus.iter().enumerate() {
            c.vus += 1;
            let mut dementir = |quoi: String| {
                let us = Microsecondes(horloge.instant(pile.tsc));
                c.dementis.push(format!("processeur {p}, {us} us, tache {} : {quoi}", pile.tache));
            };
            match (pile.etat(), copie.noms.get(&pile.tache).map(|i| i.genre)) {
                (Etat::Repos, Some(Genre::Programme | Genre::Noyau)) => dementir("au repos, et pas l'inactive".into()),
                (Etat::Programme, Some(Genre::Noyau | Genre::Inactive)) => dementir("dans l'anneau 3, et pas un programme".into()),
                _ => {}
            }
            if let Some(t) = bascules.then(|| en_cours(evenements, copie.entete.plein, &piles.lus, i)).flatten() {
                dementir(format!("d'apres les evenements, la tache {t} etait en cours"));
            }
        }
    }
    c
}

/// La tâche que les événements d'un processeur disent en cours quand la pile
/// `i` a été prise, si ce n'est pas la sienne.
///
/// Le noyau note une bascule, PUIS change de tâche (`ordonnancer`) : un NMI
/// tombé entre les deux voit encore celle qui part, et n'a pas tort. On
/// l'excuse s'il a coupé le noyau, sans un événement depuis la bascule, et si
/// aucune pile n'a déjà vu une autre tâche : on n'en change qu'une fois.
///
/// Écarté : n'excuser que la première pile après la bascule. Ces quelques
/// instructions durent une microseconde, mais une machine virtuelle peut y
/// perdre son processeur : deux NMI de suite y ont trouvé la même
/// instruction, 286 microsecondes plus tard.
fn en_cours(anneau: &AnneauLu<Evenement>, plein: Plein, piles: &[Pile], i: usize) -> Option<u32> {
    let pile = &piles[i];
    // À égalité, la pile est d'avant : elle ne peut pas voir la tâche qui
    // arrive, et voir celle qui part est alors juste.
    let n = anneau.lus.partition_point(|e| e.tsc < pile.tsc);
    let avant = anneau.lus[..n].last()?;
    if n == anneau.lus.len() && plein == Plein::SArreter && anneau.perdus > 0 {
        // L'anneau des événements s'est arrêté plus tôt : on ne sait plus.
        return None;
    }
    let Fait::Bascule { vers, .. } = avant.fait else { return (pile.tache != avant.tache).then_some(avant.tache) };
    let mut depuis = piles[..=i].iter().rev().take_while(|p| p.tsc > avant.tsc);
    let pas_encore = depuis.all(|p| p.tache == avant.tache) && du_noyau(pile);
    (pile.tache != vers && !pas_encore).then_some(vers)
}

/// Les instants entre lesquels aucun anneau n'a perdu d'événement : après le
/// plus ancien qui reste dans chaque anneau qui a écrasé, avant le plus
/// récent de chaque anneau qui s'est arrêté.
fn intervalle_complet(copie: &Copie) -> (u64, u64) {
    let pleins = || copie.anneaux.iter().filter(|a| a.perdus > 0);
    match copie.entete.plein {
        Plein::Ecraser => (pleins().filter_map(|a| a.lus.first()).map(|e| e.tsc).max().unwrap_or(0), u64::MAX),
        Plein::SArreter => (0, pleins().filter_map(|a| a.lus.last()).map(|e| e.tsc).min().unwrap_or(u64::MAX)),
    }
}
