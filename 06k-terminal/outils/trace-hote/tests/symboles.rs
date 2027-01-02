//! Les noms : ceux de `nm`, ceux de l'ELF, ceux que se donnent les tâches.

mod commun;

use commun::courte;
use std::path::PathBuf;
use std::process::Command;
use std::sync::LazyLock;
use trace::evenement::Noms;
use trace_hote::elf::{Elf, Lieu};
use trace_hote::noms::{Nommeur, lire_appels, lisible};
use trace_hote::symboles::{Symboles, nom_court};

/// Un petit noyau, tests/commun/noyau_d_essai.rs : l'ELF et la sortie de
/// `nm`. Compilé une fois pour tous les tests : ils tournent en même temps,
/// et deux éditeurs de liens écriraient dans le même fichier.
static NOYAU_D_ESSAI: LazyLock<(Vec<u8>, String)> = LazyLock::new(compiler);

fn compiler() -> (Vec<u8>, String) {
    let elf = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("noyau_d_essai");
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/commun/noyau_d_essai.rs");
    // `rustc` tout court : rustup donne la version de rust-toolchain.toml, la
    // même que pour cet essai.
    let compile = Command::new("rustc")
        .args(["--edition", "2024", "--target", "x86_64-unknown-none", "-O", "-C", "relocation-model=static"])
        .args(["-C", "panic=abort", "-C", "link-arg=--image-base=0xffffffff80100000", "-C", "link-arg=--build-id=sha1"])
        .args(["-o".as_ref(), elf.as_os_str(), source.as_ref()])
        .status()
        .expect("rustc");
    assert!(compile.success());
    let nm = Command::new("nm").args(["-C", "-S"]).arg(&elf).output().expect("nm (binutils)");
    assert!(nm.status.success());
    (std::fs::read(&elf).unwrap(), String::from_utf8(nm.stdout).unwrap())
}

/// L'adresse d'un symbole, dans la sortie de `nm`.
fn adresse(nm: &str, nom: &str) -> u64 {
    let ligne = nm.lines().find(|l| l.ends_with(nom)).unwrap_or_else(|| panic!("pas de {nom} dans :\n{nm}"));
    u64::from_str_radix(&ligne[..16], 16).unwrap()
}

/// Ce que `rustc` et l'éditeur de liens écrivent vraiment, relu par l'outil :
/// le build-id, un `Location`, un verrou statique et une fonction générique.
#[test]
fn un_vrai_elf() {
    let (octets, nm) = &*NOYAU_D_ESSAI;
    let elf = Elf::lire(octets.clone()).unwrap();
    let id = elf.build_id().expect("un build-id");
    assert_eq!(id.octets().len(), 20);
    let position = octets.windows(20).position(|f| f == id.octets()).unwrap();
    assert_eq!(&octets[position - 4..position], b"GNU\0");

    let lieu = u64::from_le_bytes(elf.a(adresse(&nm, " LIEU"), 8).unwrap().try_into().unwrap());
    let source = include_str!("commun/noyau_d_essai.rs");
    let ligne = source.lines().position(|l| l.contains("Location::caller()")).unwrap() as u32 + 1;
    let Lieu { fichier, ligne: lue } = elf.lieu(lieu as u32).unwrap();
    assert!(fichier.ends_with("tests/commun/noyau_d_essai.rs"), "{fichier}");
    assert_eq!(lue, ligne);

    // Rien ne se lit à cheval sur la fin d'un segment.
    let debut = adresse(&nm, " LIEU");
    let fin = (debut..).find(|&a| elf.a(a, 1).is_none()).unwrap();
    assert!(fin >= debut + 8);
    assert_eq!([4, 5, u64::MAX].map(|n| elf.a(fin - 4, n).map(<[u8]>::len)), [Some(4), None, None]);

    let copie = courte().copie();
    let mut noms = Nommeur::new(&copie);
    noms.noyau = Some((elf, Symboles::lire(&nm)));
    let table = adresse(&nm, "::TABLE");
    let dire = |a| Dire(&noms, a).to_string();
    assert_eq!(dire(table), "noyau_d_essai::TABLE");
    assert_eq!(dire(table + 16), "noyau_d_essai::TABLE+0x10");
    assert_eq!(dire(table + 64), format!("{:#x}", table + 64), "juste apres la table");
    assert_eq!(dire(adresse(&nm, "::prendre")), "noyau_d_essai::Verrou::prendre");
    assert_eq!(dire(0xffff_8880_0012_3400), "0xffff888000123400", "un verrou du tas");
}

struct Dire<'a>(&'a Nommeur<'a>, u64);

impl std::fmt::Display for Dire<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.verrou(self.1, f)
    }
}

/// Le build-id n'est pas toujours la première note, ni dans le premier
/// segment de notes ; un nom ou une empreinte sont complétés à 4 octets.
#[test]
fn le_build_id_parmi_d_autres_notes() {
    let note = |nom: &[u8], sorte: u32, contenu: &[u8]| {
        let mut n: Vec<u8> = [nom.len() as u32, contenu.len() as u32, sorte].iter().flat_map(|m| m.to_le_bytes()).collect();
        for champ in [nom, contenu] {
            n.extend(champ);
            n.resize(n.len().next_multiple_of(4), 0);
        }
        n
    };
    // Un en-tête d'ELF, un en-tête de programme par segment, les segments.
    let elf = |segments: &[(u32, Vec<u8>)]| {
        let mut e = vec![0; 64 + 56 * segments.len()];
        e[..6].copy_from_slice(b"\x7fELF\x02\x01");
        (e[18], e[32], e[54], e[56]) = (62, 64, 56, segments.len() as u8);
        for (i, (sorte, contenu)) in segments.iter().enumerate() {
            let (p, debut) = (64 + 56 * i, e.len() as u64);
            e[p..p + 4].copy_from_slice(&sorte.to_le_bytes());
            e[p + 8..p + 16].copy_from_slice(&debut.to_le_bytes());
            e[p + 32..p + 40].copy_from_slice(&(contenu.len() as u64).to_le_bytes());
            e.extend(contenu);
        }
        Elf::lire(e).unwrap().build_id().map(|b| b.to_string())
    };
    let bonne = note(b"GNU\0", 3, &[0x5a; 20]);
    let attendu = Some("5a".repeat(20));
    let autres = [note(b"FreeBSD\0", 3, &[1; 5]), note(b"GNU\0", 1, &[2; 16]), note(b"abcde\0", 9, b"")].concat();
    assert_eq!(elf(&[(4, bonne.clone())]), attendu);
    assert_eq!(elf(&[(4, [autres.clone(), bonne.clone()].concat())]), attendu);
    assert_eq!(elf(&[(1, bonne.clone()), (4, autres.clone()), (4, bonne.clone())]), attendu);
    assert_eq!(elf(&[(4, autres), (1, bonne)]), None, "pas dans un segment de notes");
    assert_eq!(elf(&[]), None);
}

/// Un ELF tronqué ou abîmé : pas de nom, jamais une panique.
#[test]
fn un_elf_abime_ne_fait_pas_tomber_l_outil() {
    let (octets, nm) = &*NOYAU_D_ESSAI;
    let essayer = |octets: Vec<u8>| {
        if let Some(elf) = Elf::lire(octets) {
            let _ = elf.build_id();
            for l in nm.lines() {
                let a = u64::from_str_radix(&l[..16], 16).unwrap();
                let _ = (elf.lieu(a as u32), elf.a(a, u64::MAX));
            }
            let _ = (elf.lieu(0), elf.lieu(u32::MAX));
        }
    };
    for n in (0..octets.len()).step_by(7) {
        essayer(octets[..n].to_vec());
    }
    let mut h = commun::Hasard(5);
    for _ in 0..3000 {
        let mut o = octets.clone();
        // Les en-têtes et les notes, là où sont les tailles et les adresses.
        for _ in 0..1 + h.sous(8) {
            let i = h.sous(0x240);
            o[i] = if h.une_sur(2) { 0xff } else { h.suivant() as u8 };
        }
        essayer(o);
    }
    assert!(Elf::lire(b"\x7fELF\x01\x01".to_vec()).is_none());
}

/// Les formes que prennent les lignes de `nm` dans notre noyau.
#[test]
fn les_symboles_de_nm() {
    let s = Symboles::lire(
        "\
0000000000000100 a i
ffffffff80000000 A BASE_NOYAU
ffffffff80100000 T __texte_debut
ffffffff80100000 T _start
ffffffff801000a7 t haut
ffffffff80100200 00000000000000f9 t noyau::vga::defiler
ffffffff80100300 0000000000000010 t a_plat
ffffffff80100300 0000000000000010 t <noyau::a::B>::petite
ffffffff80100300 0000000000000010 t <noyau::a::C>::jumelle
ffffffff80247381 0000000000000012 r anon.61d34636a3948849.32.llvm.2112721366216152350
                 U ailleurs
n'importe quoi
",
    );
    let nom = |a| s.chercher(a).map(|(n, e)| (n.to_string(), e));
    let quelqu_un = |n: &str, e| Some((n.to_string(), e));
    assert_eq!(nom(0xffff_ffff_800f_ffff), None, "avant le premier");
    assert_eq!(nom(0xffff_ffff_8010_0000), quelqu_un("_start", 0), "pas la borne de l'editeur de liens");
    assert_eq!(nom(0xffff_ffff_8010_01ff), quelqu_un("haut", 0x158), "sans taille : jusqu'au suivant");
    assert_eq!(nom(0xffff_ffff_8010_02f8), quelqu_un("noyau::vga::defiler", 0xf8));
    assert_eq!(nom(0xffff_ffff_8010_02f9), None, "entre deux fonctions");
    assert_eq!(nom(0xffff_ffff_8010_0305).unwrap().0, "<noyau::a::B>::petite", "deux noms : le premier");
    assert_eq!(nom(0xffff_ffff_8024_7381), None, "une constante anonyme n'est pas un nom");
}

/// De vrais noms de notre noyau.
#[test]
fn les_noms_raccourcis() {
    for (long, court) in [
        ("entree_syscall", "entree_syscall"),
        ("noyau::linux::appel", "noyau::linux::appel"),
        ("<noyau::reseau::socket::Socket>::drop", "noyau::reseau::socket::Socket::drop"),
        ("noyau::irq::gerer::<noyau::interruptions::gerer_un_vecteur::{closure#0}>", "noyau::irq::gerer"),
        ("<core::option::Option<&noyau::reseau::tcp::Cible>>::cloned", "core::option::Option::cloned"),
        (
            "<noyau::reseau::ipv4::unicast as core::ops::function::FnOnce<([u8; 4],)>>::call_once::{shim:vtable#0}",
            "noyau::reseau::ipv4::unicast::call_once::{shim:vtable#0}",
        ),
        (
            "<[(u32, noyau::reseau::ipv4::Fragment)]>::partition_point::<inet::inserer<noyau::F>::{closure#1}>",
            "[(u32, noyau::reseau::ipv4::Fragment)]::partition_point",
        ),
        ("<fn(&u8) -> u64 as core::ops::Fn<(&u8,)>>::call", "fn(&u8) -> u64::call"),
        ("<(a::B as c::D) as e::F>::g", "(a::B as c::D)::g"),
        ("<a::B<u8> as c::D>::e", "a::B::e"),
        ("<&<a::B> as c::D>::e", "&a::B::e"),
        ("<sans_fin", "<sans_fin"),
        ("", ""),
    ] {
        assert_eq!(nom_court(long), court);
    }
}

/// Un programme se donne le nom qu'il veut : rien de ce qu'il y met n'agit
/// sur le terminal.
#[test]
fn un_nom_de_tache_ne_commande_pas_le_terminal() {
    assert_eq!(lisible(b"HTTP Client"), "HTTP Client");
    assert_eq!(lisible("réseau 2-b".as_bytes()), "réseau 2-b");
    assert_eq!(lisible(b"\x1b[2Jrouge"), "\\x1b[2Jrouge");
    assert_eq!(lisible(b"a\nb"), "a\\nb");
    assert_eq!(lisible(b"\xff\xfe"), "\\xff\\xfe");
    assert_eq!(lisible("\u{202e}gnp.exe".as_bytes()), "\\xe2\\x80\\xaegnp.exe", "un texte qui s'ecrit a l'envers");
}

#[test]
fn les_noms_des_appels() {
    let linux = lire_appels(include_str!("../appels-linux-x86_64.txt")).unwrap();
    for (n, nom) in [(0, "read"), (59, "execve"), (202, "futex"), (257, "openat"), (435, "clone3"), (462, "mseal")] {
        assert_eq!(linux[&n], nom);
    }
    assert!(linux.len() > 370 && linux.keys().all(|&n| n < 470));
    assert_eq!(lire_appels("# rien\n\n 7 poll # la suite\n").unwrap()[&7], "poll");
    assert_eq!(lire_appels("0 read\nwrite 1").unwrap_err(), "ligne 2 : « numero nom » attendu, pas \"write 1\"");
    assert_eq!(lire_appels("0 read\n0 write").unwrap_err(), "ligne 2 : le numero 0 est deja donne");
}

#[test]
fn designer_une_tache() {
    let copie = courte().copie();
    let noms = Nommeur::new(&copie);
    for (choix, tache, oui) in [
        ("claude", 11, true),
        ("310", 11, true),
        ("#11", 11, true),
        ("#310", 11, false),
        ("11", 11, false),
        ("claude", 12, false),
        ("inactive", 2, true),
        ("0", 2, false),
        ("#99", 99, true),
        ("claude", 99, false),
    ] {
        assert_eq!(noms.designe(choix, tache), oui, "{choix} et {tache}");
    }
}
