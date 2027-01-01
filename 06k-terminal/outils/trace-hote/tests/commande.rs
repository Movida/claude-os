//! La ligne de commande : ce qu'elle écrit, et ses codes de sortie, dont se
//! serviront le Makefile et la CI.

mod commun;

use commun::{courte, elf};
use std::path::{Path, PathBuf};
use std::process::Command;
use trace::evenement::Fait;
use trace::pile::Pile;

/// Un dossier à cet essai, où ranger `fichiers`.
fn dossier(nom: &str, fichiers: impl IntoIterator<Item = (String, Vec<u8>)>) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(nom);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    for (nom, octets) in fichiers {
        std::fs::write(d.join(nom), octets).unwrap();
    }
    d
}

/// Lance l'outil dans `ou`. Rend le code, la sortie et l'erreur.
fn lancer(ou: &Path, arguments: &[&str]) -> (i32, String, String) {
    let s = Command::new(env!("CARGO_BIN_EXE_trace-hote")).current_dir(ou).args(arguments).output().unwrap();
    (s.status.code().unwrap(), String::from_utf8(s.stdout).unwrap(), String::from_utf8(s.stderr).unwrap())
}

#[test]
fn regions() {
    let mut fichiers = courte().fichiers();
    // À ce moment-là, le descripteur est seul.
    fichiers.retain(|nom, _| nom == "descripteur.bin");
    let d = dossier("regions", fichiers);
    let (code, sortie, _) = lancer(&d, &["regions", "."]);
    assert_eq!(code, 0);
    assert_eq!(
        sortie,
        "\
pmemsave 0x400000 8192 \"./noms.bin\"
pmemsave 0x10000000 4194304 \"./anneau-0-0.bin\"
pmemsave 0x11000000 4194304 \"./anneau-1-0.bin\"
"
    );
    // Le reste manque : illisible (2), pas « ne se tient pas » (1).
    let (code, _, erreur) = lancer(&d, &["verifier", "."]);
    assert_eq!(code, 2);
    assert!(erreur.starts_with("trace-hote : noms.bin : "), "{erreur}");
}

#[test]
fn les_codes_de_sortie() {
    let mut f = courte();
    let juste = dossier("juste", f.fichiers());
    // La tâche 11, qui tourne sur le processeur 1, agit sur le 0.
    f.noter(100, 0, 11, Fait::AppelEntree { numero: 0 });
    let fausse = dossier("fausse", f.fichiers());
    let (code, sortie, _) = lancer(&juste, &["verifier", "."]);
    assert_eq!((code, sortie.contains("ECHEC")), (0, false), "{sortie}");
    let (code, sortie, _) = lancer(&fausse, &["verifier", "."]);
    assert_eq!((code, sortie.contains("ECHEC")), (1, true), "{sortie}");
    // Les fautes de frappe, et les options qu'une commande ignorerait.
    for arguments in [
        &[][..],
        &["verifier"],
        &["autre", "."],
        &["appels", ".", "--tache"],
        &["appels", ".", "--autre", "x"],
        &["verifier", ".", "--tache", "sh"],
        &["regions", ".", "--appels", "x"],
    ] {
        let (code, sortie, erreur) = lancer(&juste, arguments);
        assert_eq!((code, sortie.as_str()), (2, ""), "{arguments:?}");
        assert!(erreur.starts_with("trace-hote : usage : "), "{erreur}");
    }
}

#[test]
fn les_noms_en_option() {
    let d = dossier("noms", courte().fichiers());
    let appels = concat!(env!("CARGO_MANIFEST_DIR"), "/appels-linux-x86_64.txt");
    let (code, sortie, _) = lancer(&d, &["appels", ".", "--appels", appels, "--tache", "claude"]);
    assert_eq!(code, 0);
    let lignes: Vec<_> = sortie.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(lignes, ["          1.500  claude/310               read = 5 <6.500>"]);
    let (code, sortie, _) = lancer(&d, &["tableau", ".", "--appels", appels]);
    assert!(code == 0 && sortie.lines().any(|l| l.starts_with("read ")), "{sortie}");
    let (code, sortie, _) = lancer(&d, &["perfetto", "."]);
    assert!(code == 0 && sortie.starts_with('{') && sortie.contains("\"traceEvents\""), "{sortie:.200}");

    // Un ELF qui n'est pas le noyau de la trace donnerait des noms faux, avec
    // aplomb : refusé.
    let outil = env!("CARGO_BIN_EXE_trace-hote");
    std::fs::write(d.join("symboles"), "").unwrap();
    let (code, _, erreur) = lancer(&d, &["chronologie", ".", "--noyau", outil, "--symboles", "symboles"]);
    assert_eq!(code, 2);
    assert!(erreur.contains("build-id"), "{erreur}");
    let (code, _, erreur) = lancer(&d, &["chronologie", ".", "--noyau", "symboles", "--symboles", "symboles"]);
    assert_eq!((code, erreur.as_str()), (2, "trace-hote : symboles : pas un ELF x86_64\n"));
    let (code, _, erreur) = lancer(&d, &["chronologie", ".", "--noyau", outil]);
    assert_eq!((code, erreur.as_str()), (2, "trace-hote : --noyau et --symboles vont ensemble\n"));
}

/// D'une copie à un dessin, avec le noyau qui porte le bon build-id.
#[test]
fn le_profil() {
    let mut f = courte().avec_piles(997);
    let mut p = Pile::noyau(f.tsc, 11, 0x8010_0010);
    p.racine();
    f.empiler(0, p);
    let d = dossier("profil", f.fichiers());
    std::fs::write(d.join("noyau"), elf(f.entete.build_id.octets())).unwrap();
    std::fs::write(d.join("symboles"), "ffffffff80100000 0000000000000100 T entree_syscall\n").unwrap();
    let noms = ["--noyau", "noyau", "--symboles", "symboles"];
    let (code, sortie, erreur) = lancer(&d, &[&["plie", "."], &noms[..]].concat());
    assert_eq!((code, sortie.as_str()), (0, "claude;entree_syscall 1\n"), "{erreur}");
    assert!(erreur.starts_with("# noyau c1a0de05"), "l'etat de la trace, a part : {erreur}");
    let options = ["--titre", "Essai", "--marquer", "entrees=entree_", "--marquer", "rien=:: = ::"];
    let (code, sortie, _) = lancer(&d, &[&["flamme", "."], &noms[..], &options].concat());
    assert_eq!(code, 0);
    assert!(sortie.contains(">Essai<") && sortie.contains(">entrees : 100.0 %<") && sortie.contains(">rien : 0.0 %<"));

    // Des adresses sans noms ne font pas un profil ; et il faut des piles.
    let (code, _, erreur) = lancer(&d, &["plie", "."]);
    assert_eq!((code, erreur.contains("--noyau")), (2, true), "{erreur}");
    let sans = dossier("sans-piles", courte().fichiers());
    let (code, _, erreur) = lancer(&sans, &["flamme", "."]);
    assert_eq!((code, erreur.as_str()), (2, "trace-hote : cette trace n'a pas de piles\n"));
    for faute in [&["plie", ".", "--titre", "x"][..], &["plie", ".", "--marquer", "a=b"], &["flamme", ".", "--marquer", "x"], &["flamme", ".", "--marquer", "=x"]] {
        let (code, _, erreur) = lancer(&d, faute);
        assert_eq!((code, erreur.contains("usage : ")), (2, true), "{faute:?}");
    }
    let (code, ..) = lancer(&d, &[&["flamme", "."], &["--marquer", "a=b"].repeat(4)[..]].concat());
    assert_eq!(code, 2, "quatre marques");
}

/// D'un journal à des noms, avec le noyau qui a paniqué et aucun autre.
#[test]
fn une_panique() {
    let journal = "\
[noyau] PANIQUE : essai
[appels] Noyau c1a0de0504030201, du dernier appel au premier :
[appels]  80100010
[appels] Fin : 1 adresse, jusqu'a la racine.
";
    let id = [0xc1, 0xa0, 0xde, 5, 4, 3, 2, 1, 9, 9];
    let symboles = "ffffffff80100000 0000000000000100 T entree_syscall\n";
    let d = dossier("panique", [
        // \xff : un programme écrit ce qu'il veut.
        ("serial.log".into(), [b"\xff\n", journal.as_bytes()].concat()),
        ("vide.log".into(), b"[noyau] Bonjour\n".to_vec()),
        ("sans-noyau.log".into(), b"[appels] Noyau , du\n".to_vec()),
        ("noyau".into(), elf(&id)),
        ("autre".into(), elf(&[7; 10])),
        ("symboles".into(), symboles.into()),
    ]);
    let noms = ["--noyau", "noyau", "--symboles", "symboles"];
    let (code, sortie, erreur) = lancer(&d, &[&["panique", "serial.log"], &noms[..]].concat());
    assert_eq!((code, erreur.as_str()), (0, ""));
    assert!(sortie.contains("\n  0xffffffff80100010  entree_syscall+0x10\nfin : 1 adresse"), "{sortie}");

    let (code, _, erreur) = lancer(&d, &["panique", "serial.log", "--noyau", "autre", "--symboles", "symboles"]);
    assert_eq!((code, erreur.contains("n'est pas le noyau de cette panique")), (2, true), "{erreur}");
    let (code, _, erreur) = lancer(&d, &[&["panique", "sans-noyau.log"], &noms[..]].concat());
    assert_eq!((code, erreur.contains("n'est pas le noyau de cette panique")), (2, true), "{erreur}");
    let (code, _, erreur) = lancer(&d, &[&["panique", "vide.log"], &noms[..]].concat());
    assert_eq!((code, erreur.as_str()), (2, "trace-hote : vide.log : aucune suite d'appels\n"));
    let (code, _, erreur) = lancer(&d, &["panique", "serial.log"]);
    assert_eq!((code, erreur.as_str()), (2, "trace-hote : panique demande --noyau et --symboles\n"));
    let (code, _, erreur) = lancer(&d, &[&["panique", "serial.log", "--tache", "x"], &noms[..]].concat());
    assert_eq!((code, erreur.contains("usage : ")), (2, true), "{erreur}");
}

/// `trace-hote chronologie ... | head -1` : pas un message d'erreur.
#[test]
fn un_lecteur_qui_s_en_va() {
    use std::process::Stdio;
    let mut f = courte();
    for _ in 0..50_000 {
        f.noter(10, 0, 1, Fait::Reveil { tache: 11, processeur: 0 });
    }
    let d = dossier("tube", f.fichiers());
    let mut outil = Command::new(env!("CARGO_BIN_EXE_trace-hote"));
    let mut outil = outil.current_dir(&d).args(["chronologie", "."]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    drop(outil.stdout.take());
    let s = outil.wait_with_output().unwrap();
    assert_eq!((s.status.code(), s.stderr.as_slice()), (Some(0), &b""[..]));
}
