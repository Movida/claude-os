//! La table de vrais octets, traduits par le vrai assembleur (commun/).

mod commun;

use commun::{DEDUITE, ELF, TABLE};
use table_des_piles::deduction::Probleme;
use table_des_piles::fabrique::Table;

/// La table de la fonction `nom`, une règle par ligne.
fn lignes(table: &Table, nom: &str) -> Vec<String> {
    let s = ELF.symboles.iter().find(|s| s.nom == nom).expect(nom);
    let mut lignes: Vec<String> = Vec::new();
    // La ligne d'avant peut couvrir l'entrée.
    let premiere = table.lignes.partition_point(|l| l.0 <= s.adresse) - 1;
    for (a, r) in table.lignes[premiere..].iter().take_while(|l| l.0 < s.adresse + s.taille) {
        lignes.push(format!("{} {r}", a.saturating_sub(s.adresse)));
    }
    lignes
}

/// Les problèmes de la fonction `nom` : où, et quoi.
fn problemes(nom: &str) -> Vec<String> {
    let lieu = |a| ELF.lieu(a);
    let des = TABLE.problemes.iter().map(|(a, p)| (lieu(*a), p));
    des.filter(|(l, _)| l.split('+').next() == Some(nom)).map(|(l, p)| format!("{} {p}", l.split_once('+').map_or("0", |l| l.1))).collect()
}

const RSP8: &str = "0 rsp + 8";

#[test]
fn decrite_ou_deduite_c_est_la_meme_table() {
    let attendu = [
        RSP8,
        "1 rsp + 16, rbp a -16",
        "2 rsp + 24, rbp a -16",
        "6 rsp + 64, rbp a -16",
        "15 rsp + 24, rbp a -16",
        "16 rsp + 16, rbp a -16",
        "17 rsp + 8",
    ];
    for nom in ["e_decrite", "e_deduite"] {
        for t in [&*TABLE, &*DEDUITE] {
            assert_eq!(lignes(t, nom), attendu, "{nom}");
        }
    }
}

#[test]
fn ce_que_la_description_tait() {
    assert_eq!(lignes(&TABLE, "e_trou"), [RSP8, "1 rsp + 16", "2 rsp + 8"]);
    let (un, deux) = ("rsp + 16, rbp a -16", "rsp + 24, rbp a -16");
    let attendu = [RSP8.into(), format!("1 {un}"), format!("2 {deux}"), format!("3 {un}"), format!("4 {deux}"), format!("5 {un}"), "6 rsp + 8".into()];
    assert_eq!(lignes(&TABLE, "e_trou_rbp"), attendu);
    assert_eq!(lignes(&TABLE, "e_en_retard"), [RSP8, "1 rsp + 16", "4 rsp + 8"]);
    assert_eq!(lignes(&TABLE, "e_feuille"), [RSP8, "4 rsp + 28", "11 rsp + 8"]);
}

#[test]
fn changer_de_pile() {
    let (entree, sortie) = ([RSP8, "1 rsp + 16, rbp a -16"], "13 rsp + 8");
    assert_eq!(lignes(&TABLE, "e_autre_pile"), [entree[0], entree[1], "4 rbp + 16, rbp a -16", sortie]);
    // Avec les seules instructions, RSP suffit tant qu'on n'en a pas changé.
    let retour = "12 rsp + 16, rbp a -16";
    assert_eq!(lignes(&DEDUITE, "e_autre_pile"), [entree[0], entree[1], "7 rbp + 16, rbp a -16", retour, sortie]);
    assert_eq!(lignes(&TABLE, "e_bascule"), [RSP8, "1 rsp + 16, rbp a -16", "8 rsp + 8"]);
}

#[test]
fn les_entrees_du_noyau() {
    let i = lignes(&TABLE, "e_interruption");
    assert_eq!(
        i,
        [
            "0 rsp + 40, interruption",
            "2 rsp + 48, interruption",
            "3 rsp + 56, rbp a -56, interruption",
            "4 rsp + 64, rbp a -56, interruption",
            "10 rsp + 56, rbp a -56, interruption",
            "11 rsp + 48, interruption",
            "15 rsp + 40, interruption",
        ]
    );
    assert_eq!(lignes(&TABLE, "e_racine"), ["0 racine"]);
    let refait = ["0 rsp + 40, interruption", "3 racine", "11 rsp + 40, interruption"];
    assert_eq!(lignes(&TABLE, "e_cadre_refait"), refait);
}

#[test]
fn les_blocs_qu_on_n_atteint_pas_tout_droit() {
    assert_eq!(lignes(&TABLE, "e_verifie"), [RSP8, "5 rsp + 16", "10 rsp + 8"]);
    let m = lignes(&TABLE, "e_match");
    assert_eq!(m, [RSP8, "1 rsp + 16", "18 rsp + 8", "19 rsp + 16", "20 rsp + 8"]);
}

#[test]
fn aucun_probleme_dans_ce_qui_est_juste() {
    let justes = |e: &&(u64, _)| ELF.lieu(e.0).starts_with("e_");
    assert_eq!(TABLE.problemes.iter().find(justes), None);
    assert_eq!(DEDUITE.problemes.iter().find(justes), None);
}

#[test]
fn chaque_mensonge_est_vu() {
    let attendus = [
        ("f_menteuse", "0x5 la description dit \"rsp + 40\", les instructions \"rsp + 32\""),
        ("f_mauvais_rbp", "0x2 la description dit \"rsp + 24, rbp a -16\", les instructions \"rsp + 24, rbp a -24\""),
        ("f_bascule", "0x4 RSP change de pile, et rien ne dit ou est le cadre (.cfi_def_cfa apres)"),
        ("f_ret_trop_tot", "0x1 ret, la pile a \"rsp + 16\""),
        ("f_deux_piles", "0x5 deux chemins, deux piles : \"rsp + 8\" et \"rsp + 16\""),
        ("f_saut_avec_un_cadre", "0x1 saut vers du code qui attend \"rsp + 8\", avec \"rsp + 16\""),
        ("f_milieu", "0 un saut tombe au milieu d'une instruction"),
        ("f_illisible", "0 instruction inconnue de l'outil"),
        ("f_expression", "0 une description .cfi que la table ne sait pas dire"),
        ("f_etiquette", "0 16 octets de code sans description (.cfi_startproc)"),
    ];
    for (nom, attendu) in attendus {
        assert_eq!(problemes(nom), [attendu], "{nom}");
    }
}

/// Le reste de cet exécutable : la bibliothèque standard, telle que
/// `rustc` l'a compilée, avec ses propres descriptions. Personne ne l'a
/// écrite pour cet outil.
#[test]
fn la_bibliotheque_standard() {
    let t = &TABLE;
    assert!(t.decrits > 1000 && t.instructions > 100_000, "{} morceaux, {} instructions", t.decrits, t.instructions);
    for (a, p) in &t.problemes {
        // Le démarrage d'un programme et l'éditeur de liens apportent un peu
        // d'assembleur sans description. Le reste se vérifie en entier.
        let oubli = matches!(p, Probleme::SansDescription(_));
        assert!(oubli || ELF.lieu(*a).starts_with("f_"), "{a:#x} {} : {p}", ELF.lieu(*a));
    }
}
