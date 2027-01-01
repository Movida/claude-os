//! La suite des appels d'une panique : ce qu'écrit vraiment le noyau
//! (trace/src/suite.rs), relu dans un journal, puis nommé.

use trace::derouleur::{Derouleur, Registres};
use trace::descripteur::BuildId;
use trace::suite::{ANCIENNES, RECENTES, dire};
use trace::table::{Base, Cadre, Regle, Table, coder_entete, coder_ligne};
use trace_hote::panique::{Ligne, Suite, lire, nommer};
use trace_hote::symboles::Symboles;

const CODE: u64 = 0xffff_ffff_8010_0000;
const PILE: u64 = 0xffff_c900_0000_1000;
const ID: [u8; 9] = [1, 2, 3, 4, 5, 6, 7, 8, 9];

const SYMBOLES: &str = "\
ffffffff80100000 0000000000000100 T _start
ffffffff80100100 0000000000000080 t <noyau::verrou::Verrou<u8>>::prendre
";

/// Ce qu'écrit le noyau après `appels` appels de `prendre` par elle-même, et
/// un dernier par `_start`.
fn ecrit(appels: u32) -> String {
    let prendre = Regle::Appel(Cadre { base: Base::Rsp, haut: 16, rbp: None });
    let mut mots = coder_entete(CODE, 3).to_vec();
    mots.extend([(0, Regle::Racine), (0x100, prendre), (0x180, Regle::Inconnue)].map(|(a, r)| coder_ligne(a, r).unwrap()));
    let pile: Vec<u64> = (1..=appels).flat_map(|i| [0, if i == appels { CODE + 0x21 } else { CODE + 0x111 }]).collect();
    let d = Derouleur::coupe(Table::lire(&mots).unwrap(), Registres { rip: CODE + 0x108, rsp: PILE, rbp: 0 });
    let mut texte = String::new();
    dire(BuildId::new(&ID), d, |a| pile.get(((a - PILE) / 8) as usize).copied(), |a| texte += &a.to_string());
    texte
}

fn nommee(s: &Suite) -> String {
    let mut sortie = Vec::new();
    nommer(s, &Symboles::lire(SYMBOLES), &mut sortie).unwrap();
    String::from_utf8(sortie).unwrap()
}

#[test]
fn de_ce_qu_ecrit_le_noyau_a_des_noms() {
    // Au milieu d'un journal, avec les fins de ligne d'un port série, et la
    // ligne d'un programme coupée par la panique.
    let journal = format!("[noyau] Bonjour\nun programme ecri{}[noyau] La suite\n", ecrit(2)).replace('\n', "\r\n");
    let suites = lire(&journal);
    assert_eq!(suites.len(), 1);
    assert_eq!(
        nommee(&suites[0]),
        "\
noyau 0102030405060708, du dernier appel au premier (* : coupe la) :
* 0xffffffff80100108  noyau::verrou::Verrou::prendre+0x8
  0xffffffff80100110  noyau::verrou::Verrou::prendre+0x10
  0xffffffff80100020  _start+0x20
fin : 3 adresses, jusqu'a la racine.
"
    );
}

#[test]
fn rien_ne_manque() {
    for appels in [1, 6, 7, 27, 28, 34, 35, 36, 900] {
        let s = lire(&ecrit(appels)).remove(0);
        let (mut vus, mut passes) = (0, 0);
        for l in &s.lignes {
            match l {
                Ligne::Appel { .. } => vus += 1,
                Ligne::Passes(n) => passes += n,
                Ligne::Illisible(mot) => panic!("{mot}"),
            }
        }
        assert_eq!(vus + passes, appels + 1);
        assert_eq!(vus, (appels + 1).min(RECENTES + ANCIENNES));
        assert!(s.fin.unwrap().starts_with(&format!("{} adresses", appels + 1)));
    }
}

#[test]
fn un_journal_abime() {
    assert_eq!(lire(""), []);
    assert_eq!(lire("[appels]  80100108\n[appels] Fin : rien avant\n"), [], "une fin sans debut");
    let journal = "\
[appels] Noyau 0102030405060708, du dernier appel au premier :
[appels]  8010010 *80100108  +0100108 quoi
[appels]  80100020
[appels] Noyau 99, du dernier appel au premier :
[appels]  8ff00000
[appels] Fin : 1 adresse, puis la suite est perdue : on sortait des piles
[appels] a rip 0x1, rsp 0x2, rbp 0x3.
";
    let suites = lire(journal);
    assert_eq!(
        suites.iter().map(nommee).collect::<String>(),
        "\
noyau 0102030405060708, du dernier appel au premier (* : coupe la) :
  illisible : \"8010010\"
* 0xffffffff80100108  noyau::verrou::Verrou::prendre+0x8
  illisible : \"+0100108\"
  illisible : \"quoi\"
  0xffffffff80100020  _start+0x20
fin : elle s'arrete la, sans dire pourquoi
noyau 99, du dernier appel au premier (* : coupe la) :
  0xffffffff8ff00000  ?
fin : 1 adresse, puis la suite est perdue : on sortait des piles a rip 0x1, rsp 0x2, rbp 0x3.
"
    );
}
