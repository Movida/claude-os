//! Les échantillons de piles : ce que l'échantillonneur écrit, l'hôte le
//! relit tel quel, et une pile ne se dit entière que si elle l'est.

use trace::anneau::{Geometrie, MOT_FINAL, Place, Plein};
use trace::pile::{ADRESSES_MAX, Etat, HAUT, MOTS, Pile};

/// Un échantillon du noyau à `n` adresses, toutes différentes.
fn pile(n: u32) -> Pile {
    let mut p = Pile::noyau(u64::MAX, u32::MAX, 0x8010_0000);
    for i in 1..n {
        assert!(p.appelant(0x8010_0000 + i));
    }
    p
}

#[test]
fn une_pile_se_relit_telle_qu_elle_a_ete_ecrite() {
    let mut toutes = vec![Pile::programme(5, 1), Pile::repos(6, 2)];
    for n in 1..=ADRESSES_MAX as u32 {
        let mut p = pile(n);
        toutes.push(p);
        p.racine();
        toutes.push(p);
    }
    let mut p = pile(ADRESSES_MAX as u32);
    assert!(!p.appelant(1));
    toutes.push(p);
    for p in &toutes {
        for tour in [1, 2, u16::MAX, 0] {
            let mots = p.coder(tour);
            assert_eq!(Pile::lire(mots, tour), Place::Ecrite(*p));
            assert_ne!(mots[MOT_FINAL] as u16, 0, "{p:?} : une place ecrite se distingue d'une vierge");
            assert_eq!(Pile::lire(mots, tour.wrapping_add(1)), Place::Inachevee, "le tour d'avant");
            assert_eq!(Pile::lire(mots, tour.wrapping_add(2)), Place::Illisible);
        }
    }
    assert_eq!(toutes.len(), 2 + 2 * 28 + 1);
    assert_eq!(Pile::lire([0; MOTS], 1), Place::Inachevee, "une place vierge");
}

/// Celle qu'on abandonne en route le dit d'elle-même ; aucune ne se fait
/// passer pour entière.
#[test]
fn une_pile_dit_ce_qu_elle_vaut() {
    let adresses = |p: &Pile| p.adresses().collect::<Vec<_>>();
    let mut p = Pile::noyau(1, 1, 0x8010_1234);
    assert_eq!((p.etat(), adresses(&p)), (Etat::Incomplete, vec![0xffff_ffff_8010_1234]));
    assert!(p.appelant(0x8010_5677));
    assert_eq!(p.etat(), Etat::Incomplete);
    p.racine();
    assert_eq!((p.etat(), adresses(&p)), (Etat::Complete, vec![HAUT | 0x8010_1234, HAUT | 0x8010_5677]));
    // Finie, elle ne bouge plus.
    assert!(!p.appelant(1));
    assert_eq!((p.etat(), p.adresses().len()), (Etat::Complete, 2));

    // 28 appels et la racine : entière. Un 29e : tronquée, pour de bon.
    let mut p = pile(ADRESSES_MAX as u32);
    p.racine();
    assert_eq!(p.etat(), Etat::Complete);
    let mut p = pile(ADRESSES_MAX as u32);
    assert!(!p.appelant(0x8011_0000));
    p.racine();
    assert_eq!((p.etat(), p.adresses().len()), (Etat::Tronquee, ADRESSES_MAX));
    assert!(p.adresses().all(|a| a != HAUT | 0x8011_0000));

    for mut p in [Pile::programme(1, 1), Pile::repos(1, 1)] {
        let avant = p;
        assert!(!p.appelant(0x8010_0001));
        p.racine();
        assert_eq!(p, avant);
    }
}

/// Ce que `lire` accepte, `coder` l'aurait écrit au bit près.
#[test]
fn des_mots_quelconques_ne_passent_pas_pour_une_pile() {
    let mut graine = 0x9e37_79b9_7f4a_7c15u64;
    let mut hasard = || {
        graine ^= graine << 13;
        graine ^= graine >> 7;
        graine ^= graine << 17;
        graine
    };
    let mut acceptees = 0;
    for _ in 0..300_000 {
        // Un état et un nombre souvent plausibles, des adresses sur les
        // premiers mots seulement.
        let nombre = hasard() % 32;
        let mut mots = [0; MOTS];
        mots[MOT_FINAL] = hasard() % 8 | nombre << 8 | 1 << 16 | hasard() << 32;
        let pleins = (nombre as usize / 2 + hasard() as usize % 2).min(MOTS - 2);
        mots[2..2 + pleins].fill_with(&mut hasard);
        match Pile::lire(mots, 1) {
            Place::Ecrite(p) => {
                assert_eq!(p.coder(1), mots);
                acceptees += 1;
            }
            Place::Illisible => {}
            Place::Inachevee => panic!("le tour est le bon"),
        }
    }
    assert!((5_000..295_000).contains(&acceptees), "{acceptees} acceptees : l'essai ne prouve rien");
}

/// Chaque état va avec un nombre d'adresses ; tout autre est refusé.
#[test]
fn un_nombre_impossible_est_refuse() {
    for (etat, permis) in [
        (Etat::Programme, 0..=0),
        (Etat::Repos, 0..=0),
        (Etat::Complete, 1..=ADRESSES_MAX),
        (Etat::Tronquee, ADRESSES_MAX..=ADRESSES_MAX),
        (Etat::Incomplete, 1..=ADRESSES_MAX),
    ] {
        for nombre in 0..=255 {
            let mut mots = [0; MOTS];
            mots[MOT_FINAL] = etat as u64 | (nombre as u64) << 8 | 1 << 16;
            let lue = Pile::lire(mots, 1);
            assert_eq!(matches!(lue, Place::Ecrite(_)), permis.contains(&nombre), "{etat:?}, {nombre} adresses : {lue:?}");
            assert_eq!(matches!(lue, Place::Illisible), !permis.contains(&nombre));
        }
    }
}

/// Une place reprise au tour suivant ne garde rien de l'ancienne ; tant que
/// le mot final n'est pas écrit, elle ne se lit pas.
#[test]
fn une_place_reprise_efface_l_ancienne() {
    let g = Geometrie::new(MOTS, 1, Plein::Ecraser).unwrap();
    assert_eq!(g.capacite(), 32_768);
    let (n, apres) = (5, 5 + g.capacite());
    let (avant, tour) = (g.place(n).unwrap(), g.place(apres).unwrap());
    assert_eq!((avant.bloc, avant.mot), (tour.bloc, tour.mot));
    let mut place = pile(28).coder(avant.tour);
    let neuve = pile(2);
    let mots = neuve.coder(tour.tour);
    for i in (0..MOTS).filter(|&i| i != MOT_FINAL) {
        place[i] = mots[i];
        assert_eq!(Pile::lire(place, tour.tour), Place::Inachevee);
    }
    place[MOT_FINAL] = mots[MOT_FINAL];
    assert_eq!(Pile::lire(place, tour.tour), Place::Ecrite(neuve));
}
