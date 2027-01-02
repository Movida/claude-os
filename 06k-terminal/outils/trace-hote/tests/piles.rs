//! Les piles : relues, comptées, et confrontées aux événements.

mod commun;

use commun::{ALLUMAGE, Fabrique, Hasard, KHZ, courte, noyau_simule};
use trace::anneau::{MOT_FINAL, Plein};
use trace::evenement::{Fait, Famille};
use trace::pile::{self, Etat, Pile};
use trace_hote::copie::{DESCRIPTEUR, regions};
use trace_hote::verifier::{Pourcent, verifier};

const PILES: &str = "piles et taches";
const PLACES: &str = "places des anneaux";

/// L'instant `t`, en microsecondes depuis l'allumage.
fn us(t: f64) -> u64 {
    ALLUMAGE + (t * KHZ as f64 / 1000.0) as u64
}

/// La trace courte, et quatre piles par processeur.
fn courte_avec_piles() -> Fabrique {
    let mut f = courte().avec_piles(1000);
    // Le processeur 0 : l'inactive jusqu'à 0,5 us, claude jusqu'à 3, puis
    // l'inactive. Le 1 : l'inactive jusqu'à 1 us, sh jusqu'à 7,5, claude.
    f.empiler(0, Pile::repos(us(0.2), 1));
    f.empiler(0, Pile::programme(us(1.2), 11));
    let mut p = Pile::noyau(us(2.2), 11, 0x8010_0100);
    p.appelant(0x8010_0200);
    p.racine();
    f.empiler(0, p);
    f.empiler(0, Pile::repos(us(3.2), 1));
    f.empiler(1, Pile::repos(us(0.2), 2));
    f.empiler(1, Pile::noyau(us(5.2), 12, 0x8010_0300));
    f.empiler(1, Pile::noyau(us(7.4), 12, 0x8010_0300));
    f.empiler(1, Pile::programme(us(8.2), 11));
    f
}

#[test]
fn des_piles_justes_se_tiennent() {
    let copie = courte_avec_piles().copie();
    assert_eq!(copie.piles[0].lus.iter().map(|p| p.adresses().len()).collect::<Vec<_>>(), [0, 0, 2, 0]);
    let b = verifier(&copie);
    assert!(b.ok(), "{b}");
    assert_eq!(b.etat[1], "processeur 0 : 5 evenements, de 0.500 a 3.000 us ; 4 piles");
    assert_eq!(
        b.etat[3],
        "piles : 3 au repos, 2 dans un programme, 3 dans le noyau, dont 33.3 % entieres, 2 incompletes, 0 tronquees"
    );
    assert_eq!((b.controle(PILES).vus, b.controle(PLACES).vus), (8, 24));
    assert!(b.to_string().contains("piles et taches : ok (8 verifies)\n"), "{b}");
}

/// Les noyaux simulés, échantillonnés 200 000 fois par seconde (ils ne
/// vivent que quelques millisecondes) : jamais accusés.
#[test]
fn le_verificateur_n_accuse_jamais_des_piles_justes() {
    let (mut vues, mut sur_une_bascule) = (0, 0);
    for graine in 1..=100 {
        let plein = if graine % 2 == 0 { Plein::Ecraser } else { Plein::SArreter };
        let mut f = Fabrique::new([1, 2, 4, 8][graine as usize % 4], 1, plein).avec_piles(200_000);
        noyau_simule(&mut f, &mut Hasard(graine * 0x9e37_79b9), 1 + graine as usize % 9, 3000);
        let copie = f.copie();
        let b = verifier(&copie);
        assert!(b.ok(), "graine {graine} :\n{b}");
        assert!(!b.etat.iter().any(|l| l.starts_with("reserve")), "graine {graine} :\n{b}");
        vues += b.controle(PILES).vus;
        for (piles, evenements) in copie.piles.iter().zip(&copie.anneaux) {
            let partante = |p: &Pile| evenements.lus.iter().any(|e| {
                e.tsc + 1 == p.tsc && matches!(e.fait, Fait::Bascule { vers, .. } if e.tache == p.tache && vers != p.tache)
            });
            sur_une_bascule += piles.lus.iter().filter(|p| partante(p)).count();
        }
    }
    assert!(vues > 50_000, "{vues} piles");
    assert!(sur_une_bascule > 1000, "{sur_une_bascule} piles prises au milieu d'une bascule");
}

/// Des anneaux d'événements pleins et arrêtés : ils ne disent plus rien des
/// piles d'après. Et des anneaux de piles pleins : on dit combien manquent.
#[test]
fn des_piles_perdues_sont_annoncees() {
    for (plein, lesquelles) in [(Plein::Ecraser, "anciennes"), (Plein::SArreter, "recentes")] {
        let mut f = Fabrique::new(2, 1, plein).avec_piles(200_000);
        noyau_simule(&mut f, &mut Hasard(3), 5, 500_000);
        let copie = f.copie();
        let b = verifier(&copie);
        assert!(b.ok(), "{b}");
        assert!(copie.piles[0].perdus > 1000 && copie.anneaux[0].perdus > 1000, "{b}");
        assert!(b.etat[1].ends_with(&format!(" PERDUES (les plus {lesquelles})")), "{b}");
    }
}

#[test]
fn chaque_mensonge_est_vu() {
    type Abimer = fn(&mut Fabrique);
    let essais: [(&str, Abimer, &str, &str); 8] = [
        ("un tour impossible", |f| f.blocs_des_piles[0][0][pile::MOTS + MOT_FINAL] ^= 7 << 16, PLACES, "piles : la place 1 est illisible"),
        ("une pile qui dit moins d'adresses", |f| f.blocs_des_piles[0][0][2 * pile::MOTS + MOT_FINAL] ^= 3 << 8, PLACES, "piles : la place 2 est illisible"),
        ("deux NMI l'un dans l'autre", |f| f.tetes_des_piles[1] += 2, PLACES, "2 places inachevees, 1 au plus"),
        ("un anneau pas mis a zero", |f| f.blocs_des_piles[1][0][1000] = 1, PLACES, "mis a zero"),
        ("une autre tache", |f| {
            f.empiler(1, Pile::noyau(f.tsc + 1000, 12, 1));
            f.empiler(1, Pile::noyau(f.tsc + 2000, 12, 1));
        }, PILES, "la tache 11 etait en cours"),
        ("un programme au repos", |f| f.empiler(1, Pile::repos(f.tsc + 1000, 11)), PILES, "au repos, et pas l'inactive"),
        ("l'inactive dans l'anneau 3", |f| f.empiler(0, Pile::programme(f.tsc + 1000, 1)), PILES, "et pas un programme"),
        ("une bascule pas vue", |f| f.empiler(0, Pile::noyau(f.tsc + 1000, 12, 1)), PILES, "la tache 1 etait en cours"),
    ];
    for (nom, abimer, controle, texte) in essais {
        let mut f = courte_avec_piles();
        abimer(&mut f);
        let b = verifier(&f.copie());
        assert!(b.controle(controle).dementis.iter().any(|d| d.contains(texte)), "{nom} :\n{b}");
        assert!(!b.ok());
    }
}

/// Un NMI entre la bascule notée et la bascule faite voit encore la tâche qui
/// part. Un second aussi, si la machine s'est figée là. Mais le noyau change
/// de tâche une seule fois, et toujours après l'avoir noté.
#[test]
fn une_pile_au_milieu_d_une_bascule_est_excusee() {
    // Sur le processeur 1, la bascule de sh (12) vers claude (11) est à
    // 7,5 us, entre deux événements à 7 et à 8.
    for (piles, ok) in [
        (&[(7.6, 12)][..], true),
        (&[(7.6, 12), (7.7, 12), (7.8, 11)], true),
        (&[(7.6, 11), (7.7, 12)], false),
        (&[(7.4, 11)], false),
        (&[(6.9, 11)], false),
        (&[(8.1, 12)], false),
        (&[(7.6, 2)], false),
    ] {
        let mut f = courte().avec_piles(1000);
        for &(t, tache) in piles {
            f.empiler(1, Pile::noyau(us(t), tache, 1));
        }
        let b = verifier(&f.copie());
        assert_eq!(b.controle(PILES).dementis.is_empty(), ok, "{piles:?} :\n{b}");
    }
    // Un programme ne s'exécute pas au milieu d'une bascule.
    let mut f = courte().avec_piles(1000);
    f.empiler(1, Pile::programme(us(7.6), 12));
    assert!(!verifier(&f.copie()).ok());
}

/// Sans la famille des bascules, le dernier événement ne dit pas qui tourne :
/// une autre tâche a pu prendre le processeur sans qu'on le sache.
#[test]
fn sans_les_bascules_une_pile_ne_se_dement_pas() {
    for (masque, ok) in [(Famille::Appels.bit(), true), (Famille::Appels.bit() | Famille::Bascules.bit(), false)] {
        let mut f = Fabrique::new(1, 1, Plein::Ecraser).avec_piles(1000);
        f.entete.masque = masque;
        f.noter(10, 0, 5, Fait::AppelEntree { numero: 0 });
        f.empiler(0, Pile::noyau(f.tsc + 10, 6, 1));
        f.empiler(0, Pile::noyau(f.tsc + 20, 6, 1));
        let b = verifier(&f.copie());
        assert_eq!(b.controle(PILES).dementis.is_empty(), ok, "{b}");
    }
}

/// Seul un anneau d'événements plein et arrêté excuse les piles d'après lui :
/// ni un anneau arrêté qui n'a rien perdu, ni un anneau qui écrase.
#[test]
fn une_pile_fausse_a_la_fin_de_la_trace_est_vue() {
    for (plein, evenements, vue) in
        [(Plein::SArreter, 10, true), (Plein::Ecraser, 10, true), (Plein::Ecraser, 200_000, true), (Plein::SArreter, 200_000, false)]
    {
        let mut f = Fabrique::new(1, 1, plein).avec_piles(1);
        for _ in 0..evenements {
            f.noter(1, 0, 5, Fait::Reveil { tache: 6, processeur: 0 });
        }
        f.empiler(0, Pile::noyau(f.tsc + 10, 7, 1));
        f.empiler(0, Pile::noyau(f.tsc + 20, 7, 1));
        let copie = f.copie();
        assert_eq!(copie.anneaux[0].perdus > 0, evenements > 10);
        let b = verifier(&copie);
        assert_eq!(b.controle(PILES).dementis.len(), if vue { 2 } else { 0 }, "{plein:?}, {evenements} evenements :\n{b}");
    }
}

/// Un hyperviseur qui ne livre qu'un NMI, puis plus rien : la trace se
/// tient, mais on le dit.
#[test]
fn un_echantillonneur_qui_s_arrete_se_voit() {
    let mut f = Fabrique::new(2, 1, Plein::Ecraser).avec_piles(997);
    f.avancer(KHZ * 1000);
    f.tetes_des_piles[1] = 1;
    f.blocs_des_piles[1][0][pile::MOTS..].fill(0);
    let b = verifier(&f.copie());
    assert!(b.ok(), "{b}");
    let reserves: Vec<_> = b.etat.iter().filter(|l| l.starts_with("reserve")).collect();
    assert_eq!(reserves, ["reserve : moins de 90 % des piles attendues a 997 par seconde sur 1 des 2 processeurs ; au pire 1 sur 996 (processeur 1)"]);
}

/// Le seuil de 90 % : une pile dont la place est inachevée ou illisible a bien
/// été prise.
#[test]
fn les_piles_attendues_et_prises() {
    for (hz, inachevees, illisibles, attendu) in [
        (1000, 0, 0, None),
        (1112, 0, 0, None),
        (1125, 0, 0, Some("au pire 90 sur 101 (processeur 0)")),
        (1000, 11, 0, None),
        (1000, 0, 11, None),
    ] {
        let mut f = Fabrique::new(1, 1, Plein::Ecraser).avec_piles(1000);
        f.avancer(KHZ * 90);
        let places = &mut f.blocs_des_piles[0][0];
        places[pile::MOTS..][..inachevees * pile::MOTS].fill(0);
        for n in 30..30 + illisibles {
            places[n * pile::MOTS + MOT_FINAL] ^= 7 << 16;
        }
        f.entete.piles = Some(trace::descripteur::Piles { blocs: 1, hz });
        let copie = f.copie();
        let lues = &copie.piles[0];
        assert_eq!((lues.lus.len(), lues.inachevees, lues.illisibles.len()), (90 - inachevees - illisibles, inachevees, illisibles));
        let b = verifier(&copie);
        assert_eq!(b.controle(PLACES).vus, 90);
        let reserve = b.etat.iter().find(|l| l.starts_with("reserve : "));
        assert_eq!(reserve.map(|l| l.split(" ; ").nth(1).unwrap()), attendu, "{hz} par seconde :\n{b}");
    }
}

#[test]
fn des_parts_en_pour_cent() {
    let parts = [(0, 0), (0, 7), (1, 3), (2, 3), (1, 1001), (7, 7)].map(|(a, b)| Pourcent(a, b).to_string());
    assert_eq!(parts, ["0.0 %", "0.0 %", "33.3 %", "66.6 %", "0.0 %", "100.0 %"]);
}

#[test]
fn les_regions_des_piles() {
    let mut f = courte_avec_piles();
    f.entete.piles = Some(trace::descripteur::Piles { blocs: 2, hz: 997 });
    f.blocs_des_piles.fill(vec![vec![0; trace::anneau::OCTETS_PAR_BLOC as usize / 8]; 2]);
    let r = regions(&f.fichiers()[DESCRIPTEUR]).unwrap();
    let noms: Vec<_> = r.iter().map(|r| r.fichier.as_str()).collect();
    assert_eq!(
        noms,
        ["noms.bin", "anneau-0-0.bin", "piles-0-0.bin", "piles-0-1.bin", "anneau-1-0.bin", "piles-1-0.bin", "piles-1-1.bin"]
    );
    assert_eq!((r[3].adresse, r[3].octets), (0x9040_0000, 4 << 20));
    assert_eq!(f.copie().piles[0].lus.iter().filter(|p| p.etat() == Etat::Repos).count(), 0);
}
