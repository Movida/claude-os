//! La ligne de commande : ce qu'elle écrit, et ses codes de sortie, dont se
//! servira le Makefile.

mod commun;

use commun::{dossier, petit_noyau, place};
use std::path::Path;
use std::process::{Command, Stdio};
use trace::table::{Regle, Table};

const OUTIL: &str = env!("CARGO_BIN_EXE_table-des-piles");

/// Lance l'outil dans `ou`. Rend le code, la sortie et l'erreur.
fn lancer(ou: &Path, arguments: &str) -> (i32, String, String) {
    let s = Command::new(OUTIL).current_dir(ou).args(arguments.split_whitespace()).output().unwrap();
    (s.status.code().unwrap(), String::from_utf8(s.stdout).unwrap(), String::from_utf8(s.stderr).unwrap())
}

#[test]
fn la_table_remplit_sa_place() {
    let d = dossier("commande");
    petit_noyau(&d, &place(4096));
    let (code, sortie, erreur) = lancer(&d, "noyau --sortie table.bin");
    assert_eq!((code, sortie.as_str()), (0, ""), "{erreur}");
    assert!(erreur.starts_with("table des piles : ") && erreur.lines().count() == 1, "{erreur}");
    // Exactement la place, et le noyau y relit ce que `--lignes` montre.
    let octets = std::fs::read(d.join("table.bin")).unwrap();
    assert_eq!(octets.len(), 4096);
    let mots: Vec<u64> = octets.chunks(8).map(|m| u64::from_le_bytes(m.try_into().unwrap())).collect();
    let table = Table::lire(&mots).unwrap();
    let (code, montrees, _) = lancer(&d, "noyau --lignes");
    assert_eq!((code, montrees.lines().count()), (0, table.lignes().len()));
    for ((adresse, regle), ligne) in table.lignes().zip(montrees.lines()) {
        assert!(ligne.starts_with(&format!("{adresse:#x} ")) && ligne.ends_with(&format!(" : {regle}")), "{ligne}");
    }
    assert_eq!(table.regle(0xffff_ffff_8010_0000).unwrap().to_string(), "rsp + 8");
    assert_eq!(table.lignes().last().unwrap().1, Regle::Inconnue);
    // `objcopy` la met à sa place sans rien déplacer d'autre.
    let copie = "--update-section .table_des_piles=table.bin --remove-section .eh_frame noyau fini";
    assert!(Command::new("objcopy").current_dir(&d).args(copie.split(' ')).status().unwrap().success());
    let (avant, apres) = (std::fs::read(d.join("noyau")).unwrap(), std::fs::read(d.join("fini")).unwrap());
    let (avant, apres) = (table_des_piles::elf::Elf::lire(&avant).unwrap(), table_des_piles::elf::Elf::lire(&apres).unwrap());
    let place = apres.section(".table_des_piles").unwrap();
    assert_eq!((place.adresse, place.octets), (avant.section(".table_des_piles").unwrap().adresse, &octets[..]));
    assert_eq!(apres.section(".text").unwrap().octets, avant.section(".text").unwrap().octets);
    assert!(apres.section(".eh_frame").is_none());
    // Sans sa description, il n'a plus de quoi en faire une.
    let (code, _, erreur) = lancer(&d, "fini");
    assert!(code == 2 && erreur.contains("pas de .eh_frame"), "{erreur}");
}

#[test]
fn un_refus_n_ecrit_rien() {
    let d = dossier("refus");
    let essai = |ajout: &str, arguments: &str| {
        petit_noyau(&d, ajout);
        let (code, _, erreur) = lancer(&d, arguments);
        assert!(!d.join("table.bin").exists(), "{erreur}");
        (code, erreur)
    };
    let (code, erreur) = essai(&place(80), "noyau --sortie table.bin");
    assert!(code == 2 && erreur.contains(".table_des_piles 80 : l'agrandir"), "{erreur}");
    let (code, erreur) = essai("", "noyau --sortie table.bin");
    assert!(code == 2 && erreur.contains("pas de section .table_des_piles"), "{erreur}");
    let (code, erreur) = essai(&place(4096), "noyau --sortie table.bin --place .ailleurs");
    assert!(code == 2 && erreur.contains("pas de section .ailleurs"), "{erreur}");
    // Une étiquette de plus, que rien ne décrit.
    let (code, erreur) = essai(&format!("oubliee: push rax\nret\n{}", place(4096)), "noyau --sortie table.bin");
    assert_eq!(code, 1);
    assert!(erreur.contains(" oubliee : 2 octets de code sans description"), "{erreur}");
    assert!(erreur.ends_with("table-des-piles : 1 probleme, pas de table\n"), "{erreur}");
    for faux in ["", "noyau --inconnue", "noyau --sortie", "--lignes", "absent", "noyau.s"] {
        let (code, sortie, erreur) = lancer(&d, faux);
        assert!(code == 2 && sortie.is_empty() && !erreur.is_empty(), "{faux} : {erreur}");
    }
}

/// `table-des-piles noyau --lignes | head -1`
#[test]
fn un_lecteur_qui_s_en_va() {
    let d = dossier("tuyau");
    petit_noyau(&d, "");
    let mut p = Command::new(OUTIL).current_dir(&d).args(["noyau", "--lignes"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    drop(p.stdout.take());
    assert_eq!(p.wait().unwrap().code(), Some(0));
}
