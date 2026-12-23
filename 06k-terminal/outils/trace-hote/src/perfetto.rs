//! La trace pour Perfetto (`ui.perfetto.dev`), une visionneuse qui dessine
//! une ligne de temps par processeur et par tâche, et où l'on zoome de la
//! seconde à la microseconde. Elle traite le fichier dans le navigateur,
//! sans l'envoyer.
//!
//! Le format est le JSON de Chrome (« Trace Event Format ») : une liste
//! d'intervalles, chacun sur une piste désignée par (pid, tid). Écarté : le
//! format propre de Perfetto, en protobuf : plus compact, mais il faudrait
//! écrire l'encodeur, et le JSON se relit à l'œil.
//!
//! LES PISTES :
//!   - « Processeurs » : la tâche qui tourne sur chacun ; rien pendant le
//!     repos, pour que les trous se voient. Une seconde piste par processeur
//!     porte ses interruptions, softirqs et attentes de verrous ;
//!   - un groupe par processus, une piste par fil : ses appels système, les
//!     fautes de page dedans, ses réveils ;
//!   - « Noyau » : les tâches du noyau.
//!
//! Un début dont on n'a pas vu la fin est dessiné ouvert, jusqu'au bout ou
//! jusqu'à la mort de sa tâche. Une fin dont on n'a pas vu le début n'est pas
//! dessinée : on ne sait pas où la commencer.

use crate::copie::Copie;
use crate::noms::{Nommeur, lisible};
use crate::temps::{Horloge, Microsecondes};
use std::collections::{BTreeSet, HashMap};
use std::fmt::{self, Write as _};
use std::io::{self, Write};
use trace::evenement::{Depart, Dit, Fait, Famille, Noms};
use trace::noms::Genre;

/// Les groupes qui ne sont pas des processus : des numéros au-delà du plus
/// grand pid de Linux (2^22).
const PROCESSEURS: u32 = 5_000_001;
const NOYAU: u32 = 5_000_002;
const SANS_NOM: u32 = 5_000_003;

/// Au-delà des numéros de tâches.
const PISTES_DES_PROCESSEURS: u64 = 4_000_000_000;

/// Une piste : son groupe et son numéro. Perfetto prend le second pour un
/// tid, unique dans toute la machine. Pour une tâche, c'est son numéro dans
/// la trace, pas son tid : le noyau redonne à un nouveau fil le tid d'un
/// mort, et les deux partageraient leur piste.
type Piste = (u32, u64);

fn piste_du_processeur(p: usize) -> Piste {
    (PROCESSEURS, PISTES_DES_PROCESSEURS + 2 * p as u64)
}

fn piste_des_interruptions(p: usize) -> Piste {
    (PROCESSEURS, PISTES_DES_PROCESSEURS + 2 * p as u64 + 1)
}

fn piste_de_tache(noms: &Nommeur, tache: u32) -> Piste {
    let groupe = match noms.taches.get(&tache) {
        Some(i) if i.genre == Genre::Programme => i.pid,
        Some(_) => NOYAU,
        None => SANS_NOM,
    };
    (groupe, tache as u64)
}

/// Un texte entre guillemets, échappé pour JSON.
struct Json<T>(T);

impl<T: fmt::Display> fmt::Display for Json<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        for c in self.0.to_string().chars() {
            match c {
                '"' | '\\' => write!(f, "\\{c}")?,
                c if c.is_control() => write!(f, "\\u{:04x}", c as u32)?,
                c => f.write_char(c)?,
            }
        }
        f.write_char('"')
    }
}

/// La liste des événements JSON, en cours d'écriture.
struct Liste<'a> {
    sortie: &'a mut dyn Write,
    horloge: &'a Horloge,
    premier: bool,
}

impl Liste<'_> {
    /// Un événement : `reste` contient ce qui suit ses champs communs.
    fn ajouter(&mut self, genre: char, (groupe, piste): Piste, reste: fmt::Arguments) -> io::Result<()> {
        let avant = if std::mem::take(&mut self.premier) { "\n" } else { ",\n" };
        write!(self.sortie, "{avant}{{\"ph\":\"{genre}\",\"pid\":{groupe},\"tid\":{piste},{reste}}}")
    }

    /// Un intervalle, ouvert si `fin` manque.
    fn intervalle(&mut self, piste: Piste, nom: &dyn fmt::Display, debut: u64, fin: Option<u64>, detail: &str) -> io::Result<()> {
        let ts = Microsecondes(self.horloge.instant(debut));
        let args = if detail.is_empty() { String::new() } else { format!(",\"args\":{{\"detail\":{}}}", Json(detail)) };
        let nom = Json(nom);
        match fin {
            Some(fin) => {
                let dur = Microsecondes::duree(self.horloge.duree(fin.saturating_sub(debut)));
                self.ajouter('X', piste, format_args!("\"name\":{nom},\"ts\":{ts},\"dur\":{dur}{args}"))
            }
            None => self.ajouter('B', piste, format_args!("\"name\":{nom},\"ts\":{ts}{args}")),
        }
    }

    fn nommer(&mut self, quoi: &str, piste: Piste, nom: &str) -> io::Result<()> {
        self.ajouter('M', piste, format_args!("\"name\":\"{quoi}\",\"args\":{{\"name\":{}}}", Json(nom)))
    }
}

/// Un intervalle commencé, sur une piste donnée.
struct Ouvert {
    debut: u64,
    /// L'événement qui le ferme : le même, au résultat ou au détenteur près.
    cle: (u8, u64, u64),
    nom: String,
}

/// Ce qui apparie un début et sa fin, et s'il s'agit d'un début.
fn cle(fait: &Fait) -> Option<(bool, (u8, u64, u64))> {
    Some(match *fait {
        Fait::AppelEntree { numero } => (true, (0, numero as u64, 0)),
        Fait::AppelSortie { numero, .. } => (false, (0, numero as u64, 0)),
        Fait::FauteDebut { adresse, cause } => (true, (1, adresse, cause as u64)),
        Fait::FauteFin { adresse, cause } => (false, (1, adresse, cause as u64)),
        Fait::InterruptionDebut { vecteur } => (true, (2, vecteur as u64, 0)),
        Fait::InterruptionFin { vecteur } => (false, (2, vecteur as u64, 0)),
        Fait::SoftirqDebut { sorte } => (true, (3, sorte as u64, 0)),
        Fait::SoftirqFin { sorte } => (false, (3, sorte as u64, 0)),
        Fait::VerrouDebut(a) => (true, (4, a.verrou, a.lieu as u64)),
        Fait::VerrouFin(a) => (false, (4, a.verrou, a.lieu as u64)),
        Fait::Bascule { .. } | Fait::Reveil { .. } => return None,
    })
}

/// Le nom de l'intervalle qu'ouvre `fait`, et ce qu'on en dit en plus.
fn nommer(fait: &Fait, noms: &Nommeur) -> String {
    struct Verrou<'a>(&'a Nommeur<'a>, u64);
    impl fmt::Display for Verrou<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.verrou(self.1, f)
        }
    }
    match *fait {
        Fait::AppelEntree { numero } => noms.nom_d_appel(numero),
        Fait::FauteDebut { .. } => "faute de page".into(),
        Fait::InterruptionDebut { vecteur } => format!("interruption {vecteur:#x}"),
        Fait::SoftirqDebut { sorte } => format!("softirq {sorte}"),
        Fait::VerrouDebut(a) => format!("attend {}", Verrou(noms, a.verrou)),
        _ => Dit(fait, noms).to_string(),
    }
}

/// Écrit la trace entière au format de Perfetto.
pub fn perfetto(copie: &Copie, noms: &Nommeur, etat: &[String], sortie: &mut dyn Write) -> io::Result<()> {
    let horloge = Horloge::new(&copie.entete);
    let ordre = copie.dans_l_ordre();
    let fin = ordre.last().map_or(0, |(_, e)| e.tsc);
    // Ce qui manque à la trace voyage avec elle (« Info and stats »).
    writeln!(sortie, "{{\"displayTimeUnit\":\"ns\",\"otherData\":{{\"trace\":{}}},\"traceEvents\":[", Json(etat.join(" ; ")))?;
    let mut liste = Liste { sortie, horloge: &horloge, premier: true };

    // Les tâches sur les processeurs. Sans les bascules, on ne sait pas qui
    // tourne entre deux événements : pas de piste plutôt qu'une fausse.
    if copie.entete.masque & Famille::Bascules.bit() != 0 {
        for (p, a) in copie.anneaux.iter().enumerate() {
            let Some(premier) = a.evenements.first() else { continue };
            let (mut qui, mut depuis) = (premier.tache, premier.tsc);
            let tranche = |liste: &mut Liste, qui: u32, debut, fin, detail: &str| {
                if noms.genre(qui) == Some(Genre::Inactive) {
                    return Ok(());
                }
                liste.intervalle(piste_du_processeur(p), &noms.nom_de_tache(qui), debut, Some(fin), detail)
            };
            for e in &a.evenements {
                if let Fait::Bascule { vers, depart } = e.fait {
                    let detail = match depart {
                        Depart::Prete => "preemptee, reste prete",
                        Depart::Dort => "s'endort",
                        Depart::DortInterruptible => "s'endort (interruptible)",
                        Depart::Morte => "meurt",
                    };
                    tranche(&mut liste, qui, depuis, e.tsc, detail)?;
                    (qui, depuis) = (vers, e.tsc);
                }
            }
            tranche(&mut liste, qui, depuis, fin, "")?;
        }
    }

    // Les débuts et les fins, piste par piste.
    let mut ouverts: HashMap<Piste, Vec<Ouvert>> = HashMap::new();
    // Les pistes des tâches où il y a quelque chose : elles seules ont un nom.
    let mut pistes: BTreeSet<(Piste, u32)> = BTreeSet::new();
    for (p, e) in ordre {
        let piste = match e.fait.famille() {
            Famille::Appels | Famille::Fautes => {
                let piste = piste_de_tache(noms, e.tache);
                pistes.insert((piste, e.tache));
                piste
            }
            _ => piste_des_interruptions(p),
        };
        if let Fait::Reveil { tache, .. } = e.fait {
            // Un instant, sur la piste de la tâche réveillée.
            let piste = piste_de_tache(noms, tache);
            pistes.insert((piste, tache));
            let ts = Microsecondes(horloge.instant(e.tsc));
            let par = Json(format!("par {}, processeur {p}", noms.nom_de_tache(e.tache)));
            liste.ajouter('i', piste, format_args!("\"name\":\"reveil\",\"s\":\"t\",\"ts\":{ts},\"args\":{{\"detail\":{par}}}"))?;
        }
        if let Fait::Bascule { depart: Depart::Morte, .. } = e.fait {
            // Une tâche qui meurt ne revient pas de son dernier appel
            // (`exit`) : il finit avec elle.
            let piste = piste_de_tache(noms, e.tache);
            for o in ouverts.remove(&piste).unwrap_or_default() {
                liste.intervalle(piste, &o.nom, o.debut, Some(e.tsc), "la tache meurt")?;
            }
        }
        let Some((debut, cle)) = cle(&e.fait) else { continue };
        let pile = ouverts.entry(piste).or_default();
        if debut {
            pile.push(Ouvert { debut: e.tsc, cle, nom: nommer(&e.fait, noms) });
        } else if let Some(i) = pile.iter().rposition(|o| o.cle == cle) {
            // Ce qui était ouvert par-dessus n'a pas eu de fin : perdu.
            pile.truncate(i + 1);
            if let Some(o) = pile.pop() {
                let detail = match e.fait {
                    Fait::InterruptionFin { .. } | Fait::SoftirqFin { .. } => String::new(),
                    _ => Dit(&e.fait, noms).to_string(),
                };
                liste.intervalle(piste, &o.nom, o.debut, Some(e.tsc), &detail)?;
            }
        }
    }
    let mut restes: Vec<_> = ouverts.into_iter().filter(|(_, pile)| !pile.is_empty()).collect();
    restes.sort_unstable_by_key(|(piste, _)| *piste);
    for (piste, pile) in restes {
        for o in pile {
            liste.intervalle(piste, &o.nom, o.debut, None, "pas fini a la fin de la trace")?;
        }
    }

    // Les noms des pistes et des groupes.
    liste.nommer("process_name", piste_du_processeur(0), "Processeurs")?;
    for p in 0..copie.anneaux.len() {
        liste.nommer("thread_name", piste_du_processeur(p), &format!("processeur {p}"))?;
        liste.nommer("thread_name", piste_des_interruptions(p), &format!("processeur {p} : interruptions, verrous"))?;
    }
    // Un processus porte le nom de son fil principal, même si celui-ci n'a
    // rien fait pendant la trace.
    let principaux: HashMap<u32, String> =
        noms.taches.values().filter(|i| i.tid == i.pid).map(|i| (i.pid, lisible(i.octets_du_nom()))).collect();
    let mut groupes = BTreeSet::new();
    for (piste, tache) in pistes {
        if groupes.insert(piste.0) {
            let nom = match piste.0 {
                NOYAU => "Noyau",
                SANS_NOM => "Taches sans nom",
                pid => principaux.get(&pid).map_or("fil principal inconnu", String::as_str),
            };
            liste.nommer("process_name", piste, nom)?;
        }
        liste.nommer("thread_name", piste, &noms.nom_de_tache(tache))?;
    }
    writeln!(liste.sortie, "\n]}}")
}
