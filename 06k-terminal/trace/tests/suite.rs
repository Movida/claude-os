//! Le texte d'une panique : ligne par ligne, puis pour toutes les longueurs.

use trace::derouleur::{Derouleur, Registres};
use trace::descripteur::BuildId;
use trace::suite::{ANCIENNES, PAR_LIGNE, RECENTES, dire, dire_sans_table};
use trace::table::{Base, CADRE_IRET, Cadre, Erreur, Regle, Table, coder_entete, coder_ligne};

/// Trois fonctions : une racine, une ordinaire (un mot sous son adresse de
/// retour), l'entrée d'une interruption.
const CODE: u64 = 0xffff_ffff_8010_0000;
const ORDINAIRE: u64 = CODE + 0x100;
const INTERRUPTION: u64 = CODE + 0x200;
const FIN: u64 = CODE + 0x300;
const PILE: u64 = 0xffff_c900_0000_1000;

fn table() -> Vec<u64> {
    let ordinaire = Regle::Appel(Cadre { base: Base::Rsp, haut: 16, rbp: None });
    let interruption = Regle::Interruption(Cadre { base: Base::Rsp, haut: CADRE_IRET, rbp: None });
    let lignes = [(CODE, Regle::Racine), (ORDINAIRE, ordinaire), (INTERRUPTION, interruption), (FIN, Regle::Inconnue)];
    let mut mots = coder_entete(CODE, 4).to_vec();
    mots.extend(lignes.map(|(a, r)| coder_ligne((a - CODE) as u32, r).unwrap()));
    mots
}

/// Ce que dit une panique à `rip`, avec cette pile.
fn texte(rip: u64, pile: &[u64]) -> String {
    let mots = table();
    let d = Derouleur::ici(Table::lire(&mots).unwrap(), Registres { rip, rsp: PILE, rbp: 0 });
    let mut texte = String::new();
    let lire = |a: u64| pile.get((a.checked_sub(PILE)? / 8) as usize).copied();
    dire(BuildId::new(&[0x3f, 0x2a, 0x90, 0xc1, 0xd4, 0xe5, 0xb6, 0x78, 0x99, 0x99]), d, lire, |a| texte += &a.to_string());
    texte
}

#[test]
fn les_mots() {
    // Une ordinaire, coupée par une interruption, dont le corps a appelé
    // deux ordinaires de plus.
    let pile = [0, ORDINAIRE + 9, 0, INTERRUPTION + 5, ORDINAIRE + 0x20, 8, 0, PILE + 72, 0x10, 0, CODE + 0x31];
    assert_eq!(
        texte(ORDINAIRE + 0x41, &pile),
        "\
[appels] Noyau 3f2a90c1d4e5b678, du dernier appel au premier :
[appels]  80100140  80100108  80100204 *80100120  80100030
[appels] Fin : 5 adresses, jusqu'a la racine.
"
    );
    assert_eq!(
        texte(INTERRUPTION + 1, &[0x40_0000, 0x33, 0, 0x7fff_0000, 0x2b]),
        "\
[appels] Noyau 3f2a90c1d4e5b678, du dernier appel au premier :
[appels]  80100200
[appels] Fin : 1 adresse, jusqu'au programme interrompu.
"
    );
    assert_eq!(
        texte(ORDINAIRE + 1, &[0, ORDINAIRE + 2, 0, 0x1234]),
        "\
[appels] Noyau 3f2a90c1d4e5b678, du dernier appel au premier :
[appels]  80100100  80100101
[appels] Fin : 2 adresses, puis la suite est perdue : l'adresse de retour n'est pas du code
[appels] a rip 0xffffffff80100102, rsp 0xffffc90000001010, rbp 0x0.
"
    );
    let mut sans = String::new();
    dire_sans_table(Erreur::Absente, |a| sans += &a.to_string());
    assert_eq!(sans, "[appels] Pas de suite des appels : pas de table.\n");
}

/// Une récursion, de toutes les profondeurs autour des bornes : rien ne
/// manque sans être compté, rien n'est dit deux fois, et les lignes tiennent
/// sur un écran de 80 colonnes.
#[test]
fn toutes_les_longueurs() {
    for appels in (1..=3 * (RECENTES + ANCIENNES)).chain([1_000]) {
        // Chaque adresse dit son rang, sur un octet.
        let adresse = |rang: u32| if rang + 1 == appels { CODE + 1 } else { ORDINAIRE + 1 + (rang % 250) as u64 };
        let pile: Vec<u64> = (1..appels).flat_map(|r| [0, adresse(r)]).collect();
        let t = texte(adresse(0), &pile);
        let (mut vues, mut rang) = (0, 0);
        for l in t.lines() {
            assert!(l.len() < 80, "{l}");
            let l = l.strip_prefix("[appels] ").unwrap();
            if let Some(passees) = l.strip_prefix(" ... ") {
                rang += passees.strip_suffix(" autres ...").unwrap().parse::<u32>().unwrap();
                assert_eq!(vues % PAR_LIGNE, 0);
            } else if l.starts_with(' ') {
                for a in l.split_whitespace() {
                    let bas = u32::from_str_radix(a, 16).unwrap();
                    assert_eq!(bas, (adresse(rang) - 1) as u32, "{appels} appels, rang {rang}\n{t}");
                    (vues, rang) = (vues + 1, rang + 1);
                }
            }
        }
        assert_eq!((rang, vues), (appels, appels.min(RECENTES + ANCIENNES)), "{t}");
        assert!(t.ends_with(" jusqu'a la racine.\n"), "{t}");
    }
}
