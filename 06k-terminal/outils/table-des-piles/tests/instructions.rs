//! Le lecteur d'instructions contre `objdump`, sur tout le code de cet
//! exécutable (commun/) : la même longueur, les mêmes sauts, et ce que chaque
//! instruction fait à RSP et à RBP, d'après son texte.

mod commun;

use commun::ELF;
use std::process::Command;
use table_des_piles::instructions::{Effet, Suite, lire};

/// Le registre 4 ou 5 (RSP, RBP), sous n'importe laquelle de ses tailles.
fn est(operande: &str, registre: char) -> bool {
    ["r?p", "e?p", "?p", "?pl"].iter().any(|n| n.replace('?', &registre.to_string()) == operande)
}

/// `0x28`, `-0x28`, ou rien.
fn nombre(texte: &str) -> i64 {
    let (signe, chiffres) = match texte.strip_prefix('-') {
        Some(reste) => (-1, reste),
        None => (1, texte.trim_start_matches('+')),
    };
    // Une valeur négative s'écrit parfois sur 64 bits entiers.
    chiffres.strip_prefix("0x").map_or(0, |h| signe * u64::from_str_radix(h, 16).unwrap() as i64)
}

/// Ce que fait l'instruction `texte` d'objdump, en syntaxe Intel, où la
/// destination vient en premier.
fn attendu(texte: &str) -> Effet {
    let mut mots = texte.split_whitespace();
    let nom = mots.by_ref().find(|m| !matches!(*m, "lock" | "rep" | "repz" | "repnz" | "data16" | "cs" | "ds" | "rex.W" | "notrack"));
    let nom = nom.unwrap_or("");
    let operandes = mots.collect::<Vec<_>>().join(" ");
    let (premier, second) = operandes.split_once(',').unwrap_or((&operandes, ""));
    let depuis = |base: &str| match (nom, second) {
        ("mov", s) if s == base => Some(0),
        ("lea", s) => s.strip_prefix(&format!("[{base}")).and_then(|s| s.strip_suffix(']')).filter(|s| !s.contains('*')).map(nombre),
        _ => None,
    };
    match (nom, premier) {
        ("push", "rbp") => Effet::EmpileRbp,
        ("pop", "rbp") => Effet::DepileRbp,
        ("pop", "rsp") => Effet::PerdRsp,
        ("push" | "pushf", _) => Effet::Monte(-8),
        ("pop" | "popf", _) => Effet::Monte(8),
        ("add", "rsp") => Effet::Monte(nombre(second)),
        ("sub", "rsp") => Effet::Monte(-nombre(second)),
        ("lea", "rsp") if depuis("rsp").is_some() => Effet::Monte(depuis("rsp").unwrap()),
        (_, "rsp") if depuis("rbp").is_some() => Effet::RspDepuisRbp(depuis("rbp").unwrap()),
        (_, "rbp") if depuis("rsp").is_some() => Effet::RbpDepuisRsp(depuis("rsp").unwrap()),
        ("leave", _) => Effet::Leave,
        ("enter", _) => Effet::PerdRsp,
        // Elles ne font que lire leur premier opérande.
        ("cmp" | "test" | "bt" | "call" | "jmp" | "out" | "mul" | "div" | "idiv", _) => Effet::Rien,
        ("xchg" | "xadd", _) if est(premier, 's') || est(second, 's') => Effet::PerdRsp,
        ("xchg" | "xadd", _) if est(premier, 'b') || est(second, 'b') => Effet::PerdRbp,
        _ if est(premier, 's') => Effet::PerdRsp,
        _ if est(premier, 'b') => Effet::PerdRbp,
        _ => Effet::Rien,
    }
}

#[test]
fn comme_objdump() {
    let chemin = std::env::current_exe().unwrap();
    let sortie = Command::new("objdump").args(["-d", "-w", "--no-show-raw-insn", "-Mintel"]).arg(chemin).output().unwrap();
    let texte = String::from_utf8(sortie.stdout).unwrap();
    let mut lignes = texte.lines().filter_map(|l| {
        let (a, reste) = l.trim_start().split_once(":\t")?;
        // Après « # » ou « < », un commentaire.
        Some((u64::from_str_radix(a, 16).ok()?, reste.split(['#', '<']).next()?.trim()))
    });
    let mut ligne = lignes.next();
    let (mut lues, mut pile, mut illisibles) = (0, 0, Vec::new());
    while let Some((a, texte)) = ligne {
        ligne = lignes.next();
        let s = ELF.sections.iter().find(|s| s.code && (s.adresse..s.adresse + s.octets.len() as u64).contains(&a)).unwrap();
        let octets = &s.octets[(a - s.adresse) as usize..];
        let Some(i) = lire(octets, a) else {
            illisibles.push(texte);
            continue;
        };
        // La suivante d'objdump, ou le bout de la section.
        let suivante = ligne.map_or(u64::MAX, |l| l.0).min(s.adresse + s.octets.len() as u64);
        assert_eq!(a + i.longueur, suivante, "{a:#x} {texte} : {i:?}");
        assert_eq!(i.effet, attendu(texte), "{a:#x} {texte}");
        let cible = texte.rsplit(' ').next().and_then(|c| u64::from_str_radix(c.trim_start_matches("0x"), 16).ok());
        match i.suite {
            Suite::Saut(c) | Suite::Branche(c) | Suite::Appel(Some(c)) => assert_eq!(cible, Some(c), "{a:#x} {texte}"),
            Suite::Appel(None) => assert!(texte.contains("call"), "{a:#x} {texte}"),
            Suite::SautCalcule => assert!(texte.contains("jmp"), "{a:#x} {texte}"),
            Suite::Retour => assert!(texte.contains("ret"), "{a:#x} {texte}"),
            Suite::Fin => assert!(texte.contains("ret"), "{a:#x} {texte}"),
            Suite::Piege => assert!(texte.starts_with("ud"), "{a:#x} {texte}"),
            Suite::Suivante => assert!(!texte.starts_with('j') && !texte.starts_with("call"), "{a:#x} {texte}"),
        }
        lues += 1;
        pile += (i.effet != Effet::Rien) as usize;
    }
    assert!(lues > 100_000 && pile > 10_000, "{lues} instructions, dont {pile} touchent a la pile");
    // De l'AVX : la fonction d'essai, et la bibliothèque standard s'il lui
    // prend d'en avoir.
    assert!(illisibles.len() < lues / 100 && illisibles.iter().all(|t| t.starts_with('v')), "{illisibles:?}");
}

/// Coupée à chaque octet : jamais lue à moitié, jamais au-delà.
#[test]
fn une_instruction_coupee_ne_se_lit_pas() {
    let f = ELF.symboles.iter().find(|s| s.nom == "f_privilegiees").unwrap();
    let s = ELF.section(".text").unwrap();
    let octets = &s.octets[(f.adresse - s.adresse) as usize..][..f.taille as usize];
    let mut o = 0;
    while o < octets.len() {
        let n = lire(&octets[o..], 0).unwrap().longueur as usize;
        for coupe in 0..n {
            assert_eq!(lire(&octets[o..o + coupe], 0), None);
        }
        assert_eq!(lire(&octets[o..o + n], 0), lire(&octets[o..], 0));
        o += n;
    }
}
