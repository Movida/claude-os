//! Ce que l'outil montre : les textes, mot pour mot sur la trace courte, puis
//! les mêmes rendus sur des noyaux simulés et des traces abîmées.

mod commun;

use commun::{Fabrique, Hasard, courte, noyau_simule, relire};
use std::io::{self, Write};
use trace::anneau::Plein;
use trace::evenement::Fait;
use trace::noms::Genre;
use trace_hote::chronologie::{chronologie, liste_des_appels, tableau};
use trace_hote::copie::Copie;
use trace_hote::noms::{Nommeur, lire_appels};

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

/// Un nom choisi pour commander le terminal.
#[test]
fn un_nom_hostile() {
    let mut f = Fabrique::new(1, 1, Plein::Ecraser);
    f.nommer(5, 40, 40, Genre::Programme, b"\"},\\\x1b[2J\n\xff");
    f.noter(100, 0, 5, Fait::AppelEntree { numero: 0 });
    let copie = f.copie();
    assert!(texte(chronologie, &copie, None).ends_with(" \\\"},\\\\\\x1b[2J\\n\\xff/40   appel read\n"));
}

/// Rien, ou n'importe quoi : un rendu, pas une panique.
#[test]
fn des_traces_abimees() {
    texte(tableau, &Fabrique::new(2, 1, Plein::Ecraser).copie(), None);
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
        for rendu in [chronologie as Rendu, liste_des_appels, tableau] {
            texte(rendu, &copie, None);
            texte(rendu, &copie, Some("essai-4"));
        }
    }
}
