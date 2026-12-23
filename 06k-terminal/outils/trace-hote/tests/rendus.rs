//! Ce que l'outil montre : les textes, mot pour mot sur la trace courte, puis
//! les mêmes rendus sur des noyaux simulés et des traces abîmées.

mod commun;

use commun::json::Json;
use commun::{Fabrique, Hasard, courte, noyau_simule, relire};
use std::collections::HashMap;
use std::io::{self, Write};
use trace::anneau::Plein;
use trace::evenement::{Depart, Fait, Famille};
use trace::noms::Genre;
use trace_hote::chronologie::{appels, chronologie, liste_des_appels, tableau};
use trace_hote::copie::Copie;
use trace_hote::noms::{Nommeur, lire_appels};
use trace_hote::perfetto::perfetto;

type Rendu = fn(&Copie, &Nommeur, Option<&str>, &mut dyn Write) -> io::Result<()>;

fn nommeur(copie: &Copie) -> Nommeur<'_> {
    let mut noms = Nommeur::new(copie);
    noms.appels = lire_appels("0 read\n1 write\n60 exit\n202 futex").unwrap();
    noms
}

fn texte(rendu: Rendu, copie: &Copie, choix: Option<&str>) -> String {
    let mut sortie = vec![];
    rendu(copie, &nommeur(copie), choix, &mut sortie).unwrap();
    String::from_utf8(sortie).unwrap()
}

#[test]
fn la_chronologie() {
    let copie = courte().copie();
    assert_eq!(
        texte(chronologie, &copie, None),
        "\
#    temps (us) proc  tache                    evenement
          0.500    0  inactive#1               bascule vers claude/310 (reste prete)
          1.000    1  inactive#2               bascule vers sh/312 (reste prete)
          1.500    0  claude/310               appel read
          2.000    0  claude/310               faute de page a 0x7000 (code 0x2) : debut
          2.500    0  claude/310               faute de page a 0x7000 (code 0x2) : fin
          3.000    0  claude/310               bascule vers inactive#1 (dort, interruptible)
          3.500    1  sh/312                   interruption 0xec : debut
          4.000    1  sh/312                   softirq 3 : debut
          4.500    1  sh/312                   attend le verrou 0xffffffff80280000 a 0x80270000, tenu par le processeur 1
          5.000    1  sh/312                   obtient le verrou 0xffffffff80280000 a 0x80270000, qu'avait le processeur 1
          5.500    1  sh/312                   softirq 3 : fin
          6.000    1  sh/312                   reveille claude/310 sur le processeur 1
          6.500    1  sh/312                   interruption 0xec : fin
          7.000    1  sh/312                   appel exit
          7.500    1  sh/312                   bascule vers claude/310 (morte)
          8.000    1  claude/310               retour read = 5
"
    );
    // Une tâche : ce qu'elle fait, qui bascule vers elle, qui la réveille.
    assert_eq!(
        texte(chronologie, &copie, Some("claude")),
        "\
#    temps (us) proc  tache                    evenement
          0.500    0  inactive#1               bascule vers claude/310 (reste prete)
          1.500    0  claude/310               appel read
          2.000    0  claude/310               faute de page a 0x7000 (code 0x2) : debut
          2.500    0  claude/310               faute de page a 0x7000 (code 0x2) : fin
          3.000    0  claude/310               bascule vers inactive#1 (dort, interruptible)
          6.000    1  sh/312                   reveille claude/310 sur le processeur 1
          7.500    1  sh/312                   bascule vers claude/310 (morte)
          8.000    1  claude/310               retour read = 5
"
    );
}

/// Tous les cas d'un appel : rendu, en erreur, une adresse, un sommeil qui
/// n'en finit pas, un début ou une fin perdus.
fn des_appels() -> Copie {
    let mut f = Fabrique::new(1, 1, Plein::Ecraser);
    f.nommer(5, 40, 40, Genre::Programme, b"bun");
    f.nommer(6, 41, 40, Genre::Programme, b"HTTP Client");
    for (tache, fait) in [
        (5, Fait::AppelSortie { numero: 0, resultat: 12 }),
        (5, Fait::AppelEntree { numero: 0 }),
        (6, Fait::AppelEntree { numero: 202 }),
        (5, Fait::AppelSortie { numero: 0, resultat: -11 }),
        (5, Fait::AppelEntree { numero: 9 }),
        (5, Fait::AppelSortie { numero: 9, resultat: 0x7f00_1234_5000 }),
        // Entre les deux, la sortie de write et l'entrée de read : perdues.
        (5, Fait::AppelEntree { numero: 1 }),
        (5, Fait::AppelSortie { numero: 0, resultat: 0 }),
        (7, Fait::AppelEntree { numero: 60 }),
        (5, Fait::AppelEntree { numero: 0 }),
        (5, Fait::AppelSortie { numero: 0, resultat: 1 }),
    ] {
        f.noter(20_000, 0, tache, fait);
    }
    f.copie()
}

#[test]
fn les_appels() {
    let copie = des_appels();
    assert_eq!(
        texte(liste_des_appels, &copie, None),
        "\
#    temps (us)  tache                    appel = resultat <duree en us>
         10.000  bun/40                   read = 12 <debut inconnu>
         20.000  bun/40                   read = -11 <20.000>
         30.000  HTTP Client/41           futex = ? <pas revenu>
         50.000  bun/40                   appel 9 = 0x7f0012345000 <10.000>
         70.000  bun/40                   write = ? <pas revenu>
         80.000  bun/40                   read = 0 <debut inconnu>
         90.000  #7                       exit = ? <pas revenu>
        100.000  bun/40                   read = 1 <10.000>
"
    );
    assert_eq!(texte(liste_des_appels, &copie, Some("41")).lines().count(), 2);
    assert_eq!(
        texte(tableau, &copie, None),
        "\
# durees en us, sommeil compris
appel                       nombre           total       mediane   99e centile       maximum
read                             2          30.000        10.000        20.000        20.000
appel 9                          1          10.000        10.000        10.000        10.000
# appels sans leur debut ou leur fin dans la trace, non comptes : 5
"
    );
}

/// 200 appels de 1 à 200 us : la médiane est le 100e, le 99e centile le 198e.
#[test]
fn les_centiles_sont_des_durees_qui_ont_eu_lieu() {
    let mut f = Fabrique::new(1, 1, Plein::Ecraser);
    for i in 0..200 {
        // Dans le désordre : 73 et 200 n'ont pas de diviseur commun.
        let us = i * 73 % 200 + 1;
        f.noter(10, 0, 5, Fait::AppelEntree { numero: 0 });
        f.noter(us * 2000, 0, 5, Fait::AppelSortie { numero: 0, resultat: 0 });
    }
    let t = texte(tableau, &f.copie(), None);
    let ligne: Vec<_> = t.lines().nth(2).unwrap().split_whitespace().collect();
    assert_eq!(ligne, ["read", "200", "20100.000", "100.000", "198.000", "200.000"]);
    assert_eq!(t.lines().count(), 3, "tous complets : rien a en dire");
}

/// Un événement du JSON, sous une forme facile à comparer.
#[derive(Clone, PartialEq, Debug)]
struct Dessin {
    genre: String,
    piste: (u64, u64),
    nom: String,
    /// En nanosecondes.
    debut: i64,
    duree: Option<i64>,
    detail: String,
}

fn nanosecondes(j: &Json) -> i64 {
    let (us, ns) = j.texte().split_once('.').expect("trois decimales");
    assert_eq!(ns.len(), 3);
    format!("{us}{ns}").parse().unwrap()
}

/// Les dessins de Perfetto, et les noms des pistes et des groupes.
fn dessins(copie: &Copie) -> (Vec<Dessin>, HashMap<(String, u64), String>) {
    let mut sortie = vec![];
    perfetto(copie, &nommeur(copie), &["l'etat\n\"entier\"".into()], &mut sortie).unwrap();
    let texte = String::from_utf8(sortie).unwrap();
    let json = Json::lire(&texte).unwrap_or_else(|| panic!("pas du JSON : {}", &texte[..2000.min(texte.len())]));
    assert_eq!(json.champ("otherData").unwrap().champ("trace").unwrap().texte(), "l'etat\n\"entier\"");
    assert!(texte.contains(r#""l'etat\u000a\"entier\"""#), "seul ce qui doit l'etre est echappe");
    let Some(Json::Liste(evenements)) = json.champ("traceEvents") else { panic!("pas de traceEvents") };
    let (mut dessins, mut noms) = (vec![], HashMap::new());
    for e in evenements {
        let nombre = |champ| e.champ(champ).unwrap().texte().parse::<u64>().unwrap();
        let genre = e.champ("ph").unwrap().texte().to_string();
        let nom = e.champ("name").unwrap().texte().to_string();
        let args = |champ| e.champ("args").and_then(|a| a.champ(champ)).map_or("", Json::texte).to_string();
        let piste = (nombre("pid"), nombre("tid"));
        if genre == "M" {
            let numero = if nom == "process_name" { piste.0 } else { piste.1 };
            assert!(noms.insert((nom, numero), args("name")).is_none(), "deux noms pour {piste:?}");
            continue;
        }
        let debut = nanosecondes(e.champ("ts").unwrap());
        dessins.push(Dessin { genre, piste, nom, debut, duree: e.champ("dur").map(nanosecondes), detail: args("detail") });
    }
    (dessins, noms)
}

#[test]
fn perfetto_sur_la_trace_courte() {
    let (dessins, noms) = dessins(&courte().copie());
    // Les pistes, par leur nom : ce que voit celui qui ouvre la trace.
    let mut vus: Vec<_> = dessins
        .iter()
        .map(|d| {
            let groupe = &noms[&("process_name".to_string(), d.piste.0)];
            let piste = &noms[&("thread_name".to_string(), d.piste.1)];
            let duree = d.duree.map_or(String::new(), |n| format!("+{n}"));
            format!("{groupe} | {piste} | {}{duree} {} ({})", d.debut, d.nom, d.detail)
        })
        .collect();
    vus.sort();
    assert_eq!(
        vus,
        [
            "Processeurs | processeur 0 | 500+2500 claude/310 (s'endort (interruptible))",
            "Processeurs | processeur 1 : interruptions, verrous | 3500+3000 interruption 0xec ()",
            "Processeurs | processeur 1 : interruptions, verrous | 4000+1500 softirq 3 ()",
            "Processeurs | processeur 1 : interruptions, verrous | 4500+500 attend 0xffffffff80280000 \
             (obtient le verrou 0xffffffff80280000 a 0x80270000, qu'avait le processeur 1)",
            "Processeurs | processeur 1 | 1000+6500 sh/312 (meurt)",
            "Processeurs | processeur 1 | 7500+500 claude/310 ()",
            "claude | claude/310 | 1500+6500 read (retour read = 5)",
            "claude | claude/310 | 2000+500 faute de page (faute de page a 0x7000 (code 0x2) : fin)",
            "claude | claude/310 | 6000 reveil (par sh/312, processeur 1)",
            "sh | sh/312 | 7000+500 exit (la tache meurt)",
        ]
    );
}

/// Les tâches du noyau dans un groupe à elles ; celles dont la table n'a plus
/// le nom, dans un autre ; un processus sans son fil principal le dit.
#[test]
fn les_groupes_de_perfetto() {
    let mut f = Fabrique::new(1, 1, Plein::Ecraser);
    f.nommer(5, 0, 0, Genre::Noyau, b"reseau");
    f.nommer(6, 41, 40, Genre::Programme, b"HTTP Client");
    for tache in [5, 6, 7] {
        f.noter(100, 0, 1, Fait::Reveil { tache, processeur: 0 });
    }
    let (dessins, noms) = dessins(&f.copie());
    let pistes: Vec<_> = dessins
        .iter()
        .filter(|d| d.nom == "reveil")
        .map(|d| (noms[&("process_name".into(), d.piste.0)].as_str(), noms[&("thread_name".into(), d.piste.1)].as_str()))
        .collect();
    assert_eq!(pistes, [("Noyau", "reseau#5"), ("fil principal inconnu", "HTTP Client/41"), ("Taches sans nom", "#7")]);
}

/// Perfetto range les intervalles d'une piste les uns dans les autres : deux
/// qui se chevauchent sans s'emboîter, il en jette un.
#[test]
fn perfetto_sur_des_noyaux_simules() {
    let mut total = 0;
    for graine in 1..=30 {
        let mut h = Hasard(graine);
        let mut f = Fabrique::new(1 + graine as usize % 4, 1, Plein::Ecraser);
        noyau_simule(&mut f, &mut h, 5, 3000);
        let copie = f.copie();
        let (dessins, noms) = dessins(&copie);
        let mut par_piste: HashMap<_, Vec<_>> = HashMap::new();
        for d in &dessins {
            assert!(noms.contains_key(&("thread_name".into(), d.piste.1)), "{d:?} : piste sans nom");
            assert!(noms.contains_key(&("process_name".into(), d.piste.0)), "{d:?} : groupe sans nom");
            if d.genre != "i" {
                let fin = d.duree.map_or(i64::MAX, |n| d.debut + n);
                par_piste.entry(d.piste).or_default().push((d.debut, std::cmp::Reverse(fin), &d.nom));
            }
        }
        for (piste, mut intervalles) in par_piste {
            intervalles.sort();
            let mut pile: Vec<i64> = vec![];
            for (debut, std::cmp::Reverse(fin), nom) in intervalles {
                while pile.last().is_some_and(|&f| f <= debut) {
                    pile.pop();
                }
                assert!(pile.last().is_none_or(|&f| fin <= f), "graine {graine}, {piste:?} : {nom} a {debut} deborde");
                pile.push(fin);
            }
        }
        // Chaque appel dont on a l'entrée est dessiné, une fois.
        let attendus = appels(copie.dans_l_ordre().into_iter().map(|(_, e)| e));
        let entres = attendus.iter().filter(|a| a.entree.is_some()).count();
        let noms_d_appel = ["read", "write", "exit", "futex", "appel 9", "appel 232", "appel 257"];
        assert_eq!(dessins.iter().filter(|d| noms_d_appel.contains(&d.nom.as_str())).count(), entres, "graine {graine}");
        total += dessins.len();
    }
    assert!(total > 30_000, "{total} dessins : les noyaux simules ne font plus rien ?");
}

/// Sans la famille des bascules, on ne sait pas qui tourne : pas de piste.
#[test]
fn pas_de_piste_des_processeurs_sans_les_bascules() {
    let mut f = Fabrique::new(1, 1, Plein::Ecraser);
    f.entete.masque = Famille::Appels.bit();
    f.noter(100, 0, 5, Fait::AppelEntree { numero: 0 });
    f.noter(100, 0, 5, Fait::AppelSortie { numero: 0, resultat: 0 });
    let (dessins, _) = dessins(&f.copie());
    assert_eq!(dessins.len(), 1);
    assert_eq!(dessins[0].nom, "read");
}

/// Un nom choisi pour casser le JSON, ou le terminal.
#[test]
fn un_nom_hostile() {
    let mut f = Fabrique::new(1, 1, Plein::Ecraser);
    f.nommer(5, 40, 40, Genre::Programme, b"\"},\\\x1b[2J\n\xff");
    f.noter(100, 0, 1, Fait::Bascule { vers: 5, depart: Depart::Prete });
    f.noter(100, 0, 5, Fait::AppelEntree { numero: 0 });
    let copie = f.copie();
    let (_, noms) = dessins(&copie);
    assert_eq!(noms[&("process_name".into(), 40)], "\\\"},\\\\\\x1b[2J\\n\\xff");
    assert!(!texte(chronologie, &copie, None).contains('\x1b'));
}

/// Rien, ou n'importe quoi : un rendu, pas une panique, et toujours du JSON.
#[test]
fn des_traces_abimees() {
    dessins(&Fabrique::new(2, 1, Plein::Ecraser).copie());
    for graine in 1..=40 {
        let mut h = Hasard(graine);
        let mut f = Fabrique::new(2, 1, Plein::Ecraser);
        noyau_simule(&mut f, &mut h, 4, 500);
        // Des bits retournés dans les événements et les noms, puis des
        // horloges au hasard : des durées négatives, énormes, nulles.
        for _ in 0..200 {
            let p = h.sous(2);
            let mot = h.sous(f.tetes[p] as usize * 4);
            f.blocs[p][0][mot] ^= 1 << h.sous(64);
            let mot = h.sous(f.noms.len());
            f.noms[mot] ^= 1 << h.sous(64);
        }
        if graine % 2 == 0 {
            f.entete.tsc_khz = if graine % 4 == 0 { 0 } else { 1 };
            f.entete.allumage.tsc = h.suivant();
        }
        let copie = relire(&f.fichiers()).unwrap();
        dessins(&copie);
        for rendu in [chronologie as Rendu, liste_des_appels, tableau] {
            texte(rendu, &copie, None);
            texte(rendu, &copie, Some("essai-4"));
        }
    }
}
