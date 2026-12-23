//! Le profil : les piles regroupées, pliées.

mod commun;

use commun::{ALLUMAGE, Fabrique, Hasard, elf, noyau_simule};
use trace::anneau::Plein;
use trace::noms::Genre;
use trace::pile::{Etat, Pile};
use trace_hote::copie::Copie;
use trace_hote::elf::Elf;
use trace_hote::noms::Nommeur;
use trace_hote::profil::{Noeud, Profil};
use trace_hote::symboles::Symboles;

const NM: &str = "\
ffffffff80100000 0000000000000100 T entree_syscall
ffffffff80100100 0000000000000100 t noyau::linux::appel
ffffffff80100200 0000000000000100 t noyau::vfs::lire
ffffffff80100300 0000000000000100 t <noyau::verrou::Verrou<[u64; 7]>>::prendre
ffffffff80100400 0000000000000100 t <[u64; 7]>::copier
";
/// Une adresse dans chacune.
const ENTREE: u32 = 0x8010_0010;
const APPEL: u32 = 0x8010_01ff;
const LIRE: u32 = 0x8010_0200;
const PRENDRE: u32 = 0x8010_0333;
const COPIER: u32 = 0x8010_0400;

fn nommeur(copie: &Copie) -> Nommeur<'_> {
    let mut noms = Nommeur::new(copie);
    noms.noyau = Some((Elf::lire(elf(&[1; 20])).unwrap(), Symboles::lire(NM)));
    noms
}

/// Une pile du noyau, de l'endroit coupé vers la racine.
fn pile(tache: u32, adresses: &[u32], racine: bool) -> Pile {
    let mut p = Pile::noyau(ALLUMAGE, tache, adresses[0]);
    adresses[1..].iter().for_each(|&a| assert!(p.appelant(a)));
    if racine {
        p.racine();
    }
    p
}

/// Deux fils du même nom, une tâche sans nom, chaque sorte de pile.
fn une_trace() -> Fabrique {
    let mut f = Fabrique::new(2, 1, Plein::Ecraser).avec_piles(997);
    f.nommer(1, 0, 0, Genre::Inactive, b"inactive");
    f.nommer(11, 310, 310, Genre::Programme, b"claude");
    f.nommer(12, 312, 310, Genre::Programme, b"claude");
    for (p, pile) in [
        (0, Pile::repos(ALLUMAGE, 1)),
        (0, pile(11, &[PRENDRE, LIRE, APPEL, ENTREE], true)),
        (1, pile(12, &[PRENDRE, LIRE, APPEL, ENTREE], true)),
        (0, pile(11, &[LIRE, APPEL, ENTREE], true)),
        (0, Pile::programme(ALLUMAGE, 11)),
        (1, Pile::repos(ALLUMAGE, 2)),
        (0, pile(11, &[COPIER, LIRE], false)),
        (0, Pile::noyau(ALLUMAGE, 12, 0x8020_0000)),
        (1, pile(7, &[APPEL; 28], false)),
    ] {
        f.empiler(p, pile);
    }
    let mut p = pile(7, &[APPEL; 28], false);
    p.appelant(APPEL);
    f.empiler(1, p);
    f
}

fn plie(p: &Profil) -> String {
    let mut s = vec![];
    p.plier(&mut s).unwrap();
    String::from_utf8(s).unwrap()
}

#[test]
fn les_piles_se_plient() {
    let copie = une_trace().copie();
    let noms = nommeur(&copie);
    let p = Profil::new(&copie, &noms, None);
    let vingt_huit = [";noyau::linux::appel"; 28].concat();
    assert_eq!(
        plie(&p),
        format!(
            "\
#7;[pile incomplete]{vingt_huit} 1
#7;[pile tronquee]{vingt_huit} 1
claude;[pile incomplete];0xffffffff80200000 1
claude;[pile incomplete];noyau::vfs::lire;[u64: 7]::copier 1
claude;entree_syscall;noyau::linux::appel;noyau::vfs::lire 1
claude;entree_syscall;noyau::linux::appel;noyau::vfs::lire;noyau::verrou::Verrou::prendre 2
claude;programme (anneau 3) 1
"
        )
    );
    assert_eq!((p.repos, p.racine.total, p.racine.soi), (2, 8, 0));
    // Une tâche : ses piles, et son repos à elle.
    let p = Profil::new(&copie, &noms, Some("312"));
    assert_eq!((p.repos, p.racine.total), (0, 2));
    let p = Profil::new(&copie, &noms, Some("inactive"));
    assert_eq!((p.repos, p.racine.total, plie(&p).as_str()), (1, 0, ""));
}

/// Aucun échantillon perdu ni compté deux fois.
#[test]
fn le_compte_y_est() {
    for graine in 1..=20 {
        let mut f = Fabrique::new(1 + graine as usize % 4, 1, Plein::Ecraser).avec_piles(300_000);
        noyau_simule(&mut f, &mut Hasard(graine), 5, 3000);
        let copie = f.copie();
        let p = Profil::new(&copie, &nommeur(&copie), None);
        let toutes = copie.piles.iter().map(|a| a.lus.len() as u64).sum::<u64>();
        assert!(toutes > 100, "{toutes}");
        assert_eq!(p.repos + p.racine.total, toutes);
        let repos = copie.piles.iter().flat_map(|a| &a.lus).filter(|p| p.etat() == Etat::Repos).count();
        assert_eq!(p.repos, repos as u64);
        fn juste(n: &Noeud) {
            assert_eq!(n.total, n.soi + n.enfants.values().map(|e| e.total).sum::<u64>());
            n.enfants.values().for_each(juste);
        }
        juste(&p.racine);
        // Relu par un autre : le même arbre, donc les mêmes lignes.
        let mut relu = Profil { racine: Noeud::default(), repos: 0 };
        for l in plie(&p).lines() {
            let (chemin, n) = l.rsplit_once(' ').unwrap();
            relu.racine.ajouter(chemin.split(';').map(String::from), n.parse().unwrap());
        }
        assert_eq!((plie(&relu), relu.racine.total), (plie(&p), p.racine.total), "graine {graine}");
    }
}
