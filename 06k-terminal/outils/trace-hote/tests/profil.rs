//! Le profil : les piles regroupées, pliées, dessinées.

mod commun;

use commun::{ALLUMAGE, Fabrique, Hasard, elf, noyau_simule};
use std::collections::HashMap;
use trace::anneau::Plein;
use trace::evenement::{Depart, Fait};
use trace::noms::Genre;
use trace::pile::{Etat, Pile};
use trace_hote::copie::Copie;
use trace_hote::elf::Elf;
use trace_hote::flamme::{Marque, flamme, sous_titres, tenir};
use trace_hote::noms::{Nommeur, separer};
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

/// Aucun échantillon perdu ni compté deux fois, dans l'arbre comme sur le
/// papier.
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

#[test]
fn un_nom_tient_dans_sa_place() {
    let nom = "noyau::reseau::tcp::Tcb::envoyer";
    for (place, attendu) in [
        (32, "noyau::reseau::tcp::Tcb::envoyer"),
        (31, "reseau::tcp::Tcb::envoyer"),
        (24, "tcp::Tcb::envoyer"),
        (12, "Tcb::envoyer"),
        (11, "envoyer"),
        (6, "envo.."),
        (5, "env.."),
        (4, ""),
        (0, ""),
    ] {
        assert_eq!(tenir(nom, place), attendu, "{place}");
    }
    assert_eq!(tenir("noyau::a::essai::{closure#0}", 17), "essai::{closure#0}"[..15].to_string() + "..");
    assert_eq!(tenir("noyau::a::essai::{closure#0}", 18), "essai::{closure#0}");
    assert_eq!(tenir("[(u32, a::B)]::iter", 6), "iter");
    assert_eq!(separer("(a::B as c::D)::g"), Some(("(a::B as c::D)", "g")));
    assert_eq!(separer("tâches"), None);
    assert_eq!(tenir("tâchesétrangères", 8), "tâches..", "des caracteres, pas des octets");
}

/// Un rectangle du dessin.
#[derive(Clone, Debug)]
struct Cadre {
    classe: String,
    titre: String,
    texte: String,
    x: f64,
    y: f64,
    largeur: f64,
}

/// Lit le SVG comme du XML, strictement : des balises qui se ferment dans
/// l'ordre, des attributs entre guillemets, pas un `<` ni un `&` de trop.
/// Rend les rectangles de l'arbre.
fn cadres(svg: &str) -> Vec<Cadre> {
    let texte = |t: &str| {
        assert!(!t.contains(['<', '>', '"']) && !t.chars().any(|c| c.is_control() && c != '\n'), "{t:?}");
        for e in t.split('&').skip(1) {
            assert!(["amp;", "lt;", "gt;", "quot;"].iter().any(|x| e.starts_with(x)), "{t:?}");
        }
        t.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&")
    };
    let (mut ouvertes, mut cadres): (Vec<String>, Vec<Cadre>) = (vec![], vec![]);
    let mut reste = svg.strip_prefix('<').expect("une balise d'abord");
    while !reste.is_empty() {
        let (balise, suite) = reste.split_once('>').expect("une balise se ferme");
        let (contenu, apres) = suite.split_once('<').unwrap_or((suite, ""));
        reste = apres;
        if let Some(nom) = balise.strip_prefix('/') {
            assert_eq!(ouvertes.pop().as_deref(), Some(nom));
            assert!(contenu.trim().is_empty());
            continue;
        }
        let seule = balise.strip_suffix('/');
        let (nom, attributs) = seule.unwrap_or(balise).split_once(' ').unwrap_or((seule.unwrap_or(balise), ""));
        let morceaux: Vec<_> = attributs.split('"').collect();
        assert_eq!(morceaux.len() % 2, 1, "{balise}");
        let a: HashMap<_, _> = morceaux
            .chunks_exact(2)
            .map(|m| (m[0].trim().strip_suffix('=').expect("attribut="), texte(m[1])))
            .collect();
        let dans_un_cadre = ouvertes.last().is_some_and(|b| b == "g");
        match nom {
            "g" => cadres.push(Cadre { classe: a["class"].clone(), titre: String::new(), texte: String::new(), x: 0.0, y: 0.0, largeur: 0.0 }),
            "title" => cadres.last_mut().unwrap().titre = texte(contenu),
            "text" if dans_un_cadre => cadres.last_mut().unwrap().texte = texte(contenu),
            "rect" if dans_un_cadre => {
                let c = cadres.last_mut().unwrap();
                [c.x, c.y, c.largeur] = ["x", "y", "width"].map(|n| a[n].parse().unwrap());
            }
            _ => {}
        }
        if seule.is_none() {
            ouvertes.push(nom.into());
        }
    }
    assert!(ouvertes.is_empty(), "{ouvertes:?}");
    cadres
}

/// Le dernier étage touche les deux lignes de `dessiner` : ni vide au-dessus,
/// ni étage qui monte dedans.
const SOMMET: f64 = 100.0;

fn sommet(c: &[Cadre]) -> f64 {
    c.iter().map(|c| c.y).fold(f64::INFINITY, f64::min)
}

fn dessiner(p: &Profil, marques: &[Marque]) -> String {
    let mut s = vec![];
    flamme(p, marques, "Un titre & un <autre>", &["une \"ligne\"".into(), "\x07 et \u{ffff}".into()], &mut s).unwrap();
    String::from_utf8(s).unwrap()
}

#[test]
fn la_flamme() {
    let copie = une_trace().copie();
    let p = Profil::new(&copie, &nommeur(&copie), None);
    let marque = |nom: &str, motif: &str| Marque { nom: nom.into(), motif: motif.into() };
    let svg = dessiner(&p, &[marque("les verrous", "::verrou::"), marque("les appels", "noyau::linux::")]);
    let c = cadres(&svg);
    let un = |debut: &str| c.iter().find(|c| c.titre.starts_with(debut)).unwrap_or_else(|| panic!("{debut}\n{svg}"));
    assert_eq!(un("tout").titre, "tout ce qui n'est pas le repos : 8 echantillons, 100.0 %");
    assert_eq!(un("programme").titre, "programme (anneau 3) : 1 echantillon, 12.5 %");
    assert_eq!((un("tout").x, un("tout").largeur), (14.0, 1271.0));
    let verrou = un("noyau::verrou");
    assert_eq!((verrou.classe.as_str(), verrou.titre.as_str()), ("m0", "noyau::verrou::Verrou::prendre : 2 echantillons, 25.0 %"));
    assert_eq!(verrou.texte, "noyau::verrou::Verrou::prendre");
    // Deux sur huit, moins le pixel qui sépare deux voisins.
    assert_eq!(verrou.largeur, 1272.0 / 4.0 - 1.0);
    let lire = c.iter().find(|c| c.titre == "noyau::vfs::lire : 3 echantillons, 37.5 %, dont 1 en propre").expect("lire");
    assert_eq!((lire.classe.as_str(), lire.x), ("noyau", verrou.x));
    assert_eq!(lire.y - verrou.y, 19.0, "l'appelee est posee sur l'appelante");
    for (nom, classe) in [("claude", "tache"), ("programme", "programme"), ("[pile inc", "manque"), ("[pile tr", "manque")] {
        assert_eq!(un(nom).classe, classe);
    }
    // Vingt-huit fois la même fonction l'une sur l'autre comptent une fois.
    assert!(svg.contains(">les verrous : 25.0 %<") && svg.contains(">les appels : 62.5 %<"), "{svg}");
    assert!(svg.contains(">Un titre &amp; un &lt;autre&gt;<") && svg.contains(">une &quot;ligne&quot;<"));
    assert!(svg.contains(">? et ?<"), "ce que XML interdit, meme echappe");
    // La légende : dans l'image, sous le dessin, chaque entrée après la
    // précédente et son nom.
    let nombre = |s: &str, avant: &str| -> f64 { s.split(avant).nth(1).unwrap().split('"').next().unwrap().parse().unwrap() };
    let mut bord = 0.0;
    let legende: Vec<_> = svg.split("<text class=\"legende\"").skip(1).map(|l| {
        let nom = l.split(['>', '<']).nth(1).unwrap();
        let (x, y) = (nombre(l, "x=\""), nombre(l, "y=\""));
        assert!(x > bord + 18.0 && y > un("tout").y + 19.0 + 12.0 && y < nombre(&svg, "height=\"") - 4.0, "{nom} en {x}, {y}");
        bord = x + nom.chars().count() as f64 * 6.2;
        nom.to_string()
    }).collect();
    assert!(bord < 1286.0);
    assert_eq!(nombre(&svg, "height=\""), un("tout").y + 19.0 + 40.0, "la legende, et rien dessous");
    assert_eq!(legende, ["code du noyau", "les verrous : 25.0 %", "les appels : 62.5 %", "code des programmes", "pile dont la racine manque"]);

    let titres = sous_titres(&copie, &p);
    assert_eq!(titres[0], "noyau c1a0de05 ; 2 processeurs, 997 piles par seconde chacun ; repos non dessine (2 echantillons)");
    assert!(titres[1].starts_with("piles : 2 au repos, 1 dans un programme, 7 dans le noyau, dont 42.8 % entieres"), "{}", titres[1]);
    assert_eq!(titres[2], "largeur : part des echantillons (moins de 0.2 % : pas dessine) ; de gauche a droite : l'alphabet, pas le temps");
    assert_eq!(titres.len(), 3);
    let mut copie = copie;
    copie.piles[1].perdus = 12;
    assert_eq!(sous_titres(&copie, &p)[1], "12 piles PERDUES, les anneaux etant pleins");
}

/// Chaque rectangle est posé sur un seul autre, sans en déborder ni toucher
/// son voisin ; son nom y tient.
#[test]
fn les_etages_s_empilent() {
    for graine in 1..=20 {
        let mut f = Fabrique::new(1 + graine as usize % 4, 1, Plein::Ecraser).avec_piles(300_000);
        noyau_simule(&mut f, &mut Hasard(graine), 5, 5000);
        let copie = f.copie();
        let p = Profil::new(&copie, &nommeur(&copie), None);
        let c = cadres(&dessiner(&p, &[]));
        assert!(c.len() > 30);
        assert_eq!(sommet(&c), SOMMET, "graine {graine}");
        for a in &c {
            assert!(a.x >= 14.0 && a.x + a.largeur <= 1286.0 && a.largeur >= 1.5 && a.y >= 0.0, "{a:?}");
            assert!(a.texte.is_empty() || a.texte.chars().count() as f64 * 6.6 + 4.0 <= a.largeur, "{a:?} : le nom deborde");
            let dessous = c.iter().filter(|b| b.y == a.y + 19.0 && b.x <= a.x + 0.11 && a.x + a.largeur <= b.x + b.largeur + 0.11);
            assert_eq!(dessous.count(), if a.titre.starts_with("tout") { 0 } else { 1 }, "graine {graine} : {a:?}");
            let voisins = c.iter().filter(|b| b.y == a.y && b.x < a.x + a.largeur + 0.8 && a.x < b.x + b.largeur + 0.8);
            assert_eq!(voisins.count(), 1, "graine {graine} : {a:?} touche son voisin");
        }
    }
}

/// Rien à dessiner, un rectangle trop fin, un nom qui se prend pour du SVG.
#[test]
fn des_dessins_limites() {
    let vide = Profil { racine: Noeud::default(), repos: 0 };
    assert!(cadres(&dessiner(&vide, &[])).len() <= 1);

    let mut racine = Noeud::default();
    racine.ajouter(["grande".to_string(), "f".to_string()], 9999);
    racine.ajouter(["petite", "g", "h", "i", "j"].map(String::from), 1);
    let c = cadres(&dessiner(&Profil { racine, repos: 0 }, &[]));
    assert_eq!(c.len(), 3, "un dix-millieme ne se voit pas : {c:?}");
    assert_eq!(sommet(&c), SOMMET, "et ne prend pas de place");

    let mut f = Fabrique::new(1, 1, Plein::Ecraser).avec_piles(997);
    f.nommer(5, 40, 40, Genre::Programme, b"</g><script>&\"");
    f.noter(100, 0, 1, Fait::Bascule { vers: 5, depart: Depart::Prete });
    f.empiler(0, Pile::programme(f.tsc + 1, 5));
    let copie = f.copie();
    let p = Profil::new(&copie, &nommeur(&copie), None);
    let script = Marque { nom: "marque".into(), motif: "script".into() };
    let svg = dessiner(&p, &[script]);
    let c = cadres(&svg);
    assert_eq!((c[1].texte.as_str(), c[1].classe.as_str()), ("</g><script>&\"", "tache"));
    assert!(!svg.contains("racine manque"), "rien ne manque : la legende n'en parle pas");
    assert!(svg.contains(">marque : 0.0 %<"), "le nom d'une tache n'est pas celui d'une fonction");
    assert!(sous_titres(&copie, &p)[0].contains(" ; 1 processeur, "));
}
