//! Le vérificateur : il accepte tout ce que fait un noyau juste, et voit
//! chaque façon qu'a une trace de mentir.

mod commun;

use commun::{ALLUMAGE, Fabrique, Hasard, courte, noyau_simule, relire};
use trace::anneau::{MOT_FINAL, Plein};
use trace::descripteur::{self, Ancre};
use trace::evenement::{Attente, Depart, Fait, Famille};
use trace_hote::copie::{DESCRIPTEUR, Erreur, regions};
use trace_hote::temps::Microsecondes;
use trace_hote::verifier::{Bilan, NIVEAUX, verifier};

const PLACES: &str = "places des anneaux";
const VALEURS: &str = "valeurs possibles";
const TACHE: &str = "tache en cours";
const EMBOITES: &str = "interruptions et verrous emboites";
const APPELS: &str = "appels et fautes par tache";
const TOUS: [&str; 5] = [PLACES, VALEURS, TACHE, EMBOITES, APPELS];

/// Les contrôles qui ont trouvé quelque chose.
fn echecs(b: &Bilan) -> Vec<&'static str> {
    TOUS.into_iter().filter(|n| !b.controle(n).dementis.is_empty()).collect()
}

#[test]
fn une_trace_juste_se_tient() {
    let b = verifier(&courte().copie());
    assert_eq!(echecs(&b), [""; 0], "{b}");
    let vus: Vec<_> = TOUS.iter().map(|n| b.controle(n).vus).collect();
    assert_eq!(vus, [16, 16, 14, 6, 5]);
    assert_eq!(
        b.to_string(),
        "\
noyau c1a0de0501020304, familles notees : appels, bascules, reveils, interruptions, softirqs, fautes, verrous
processeur 0 : 5 evenements, de 0.500 a 3.000 us
processeur 1 : 11 evenements, de 1.000 a 8.000 us
places des anneaux : ok (16 verifies)
valeurs possibles : ok (16 verifies)
tache en cours : ok (14 verifies)
interruptions et verrous emboites : ok (6 verifies)
appels et fautes par tache : ok (5 verifies)
la trace se tient : ok
"
    );
    // Un événement au cycle même de l'allumage n'est pas d'avant lui.
    let mut f = courte();
    f.place(0, 0).unwrap().0[0] = ALLUMAGE;
    assert!(verifier(&f.copie()).ok());
}

/// Deux cents noyaux au hasard, de un à huit processeurs : jamais un
/// démenti. Et l'essai couvre bien ce qu'il prétend.
#[test]
fn le_verificateur_n_accuse_jamais_un_noyau_juste() {
    let (mut vus, mut reclasses) = ([0; 5], 0);
    for graine in 1..=200 {
        let mut h = Hasard(graine * 0x9e37_79b9);
        let mut f = Fabrique::new([1, 2, 4, 8][graine as usize % 4], 1, Plein::Ecraser);
        noyau_simule(&mut f, &mut h, 1 + graine as usize % 9, 3000);
        let copie = f.copie();
        let b = verifier(&copie);
        assert!(b.ok(), "graine {graine} :\n{b}");
        reclasses += copie.anneaux.iter().map(|a| a.reclasses).sum::<usize>();
        for (v, n) in vus.iter_mut().zip(TOUS) {
            *v += b.controle(n).vus;
        }
    }
    assert!(vus.iter().all(|&v| v > 100_000), "{vus:?}");
    assert!(reclasses > 5_000, "{reclasses} interruptions entre une reservation et son ecriture");
}

/// Des anneaux qui débordent : le début (ou la fin) manque, à un instant
/// différent sur chaque processeur. Le vérificateur ne prend pas ce qui
/// manque pour une faute, et dit combien.
#[test]
fn les_evenements_perdus_sont_annonces_pas_accuses() {
    for (plein, lesquels) in [(Plein::Ecraser, "anciens"), (Plein::SArreter, "recents")] {
        for graine in 1..=4 {
            let mut f = Fabrique::new(3, 1, plein);
            noyau_simule(&mut f, &mut Hasard(graine), 7, 1_000_000);
            let copie = f.copie();
            let b = verifier(&copie);
            assert!(b.ok(), "graine {graine}, {plein:?} :\n{b}");
            assert!(b.controle(APPELS).vus > 1000, "{b}");
            for (p, a) in copie.anneaux.iter().enumerate() {
                assert!(a.perdus > 10_000, "l'essai devait deborder");
                assert_eq!(a.perdus + a.lus.len() as u64, f.tetes[p]);
                assert!(b.etat[p + 1].ends_with(&format!("{} PERDUS (les plus {lesquels})", a.perdus)), "{}", b.etat[p + 1]);
            }
        }
    }
}

/// Tant que rien n'est perdu, tout se vérifie : ce qu'un processeur a noté
/// avant le premier événement d'un autre, ou après son dernier, aussi.
#[test]
fn rien_de_perdu_tout_se_verifie() {
    for plein in [Plein::Ecraser, Plein::SArreter] {
        let mut f = Fabrique::new(2, 1, plein);
        for p in [0, 1, 0] {
            f.noter(10, p, 5 + p as u32, Fait::AppelEntree { numero: 0 });
            f.noter(10, p, 5 + p as u32, Fait::AppelSortie { numero: 0, resultat: 0 });
        }
        assert_eq!(verifier(&f.copie()).controle(APPELS).vus, 6, "{plein:?}");
    }
}

/// Chaque mensonge, un par un, et le contrôle qui doit le voir.
#[test]
fn chaque_mensonge_est_vu() {
    type Abimer = fn(&mut Fabrique);
    let essais: [(&str, Abimer, &[&str], &str); 21] = [
        ("un tour impossible", |f| f.place(0, 1).unwrap().0[MOT_FINAL] ^= 7 << 16, &[PLACES], "evenements : la place 1 est illisible"),
        ("une sorte inconnue", |f| f.place(1, 9).unwrap().0[MOT_FINAL] |= 0xff, &[PLACES], "evenements : la place 9 est illisible"),
        ("trop de places inachevees", |f| f.tetes[0] += NIVEAUX as u64 + 1, &[PLACES], "4 places inachevees"),
        ("un anneau pas mis a zero", |f| f.place(1, 100_000).unwrap().0[3] = u64::from_le_bytes(*b"sk-ant-x"), &[PLACES], "mis a zero"),
        ("une tete en retard", |f| f.tetes[1] -= 1, &[PLACES], "mis a zero"),
        ("une famille pas demandee", |f| f.entete.masque &= !Famille::Reveils.bit(), &[VALEURS], "n'est pas notee"),
        ("avant l'allumage", |f| f.place(0, 0).unwrap().0[0] = 12, &[VALEURS], "avant l'allumage"),
        ("un processeur de trop", |f| f.noter(9, 1, 11, Fait::Reveil { tache: 12, processeur: 2 }), &[VALEURS], "le processeur 2 n'existe pas"),
        ("un detenteur de trop", |f| f.noter(9, 0, 1, Fait::VerrouDebut(Attente { verrou: 64, lieu: 1, detenteur: Some(2) })), &[VALEURS], "le processeur 2 n'existe pas"),
        ("une bascule vers soi", |f| f.noter(9, 1, 11, Fait::Bascule { vers: 11, depart: Depart::Prete }), &[VALEURS], "vers la tache en cours"),
        ("une inactive qui dort", |f| f.noter(9, 0, 1, Fait::Bascule { vers: 12, depart: Depart::Dort }), &[VALEURS], "ne dort ni ne meurt"),
        ("une inactive reveillee", |f| f.noter(9, 1, 11, Fait::Reveil { tache: 1, processeur: 0 }), &[VALEURS], "rien ne la reveille"),
        ("la mauvaise tache", |f| f.noter(9, 0, 11, Fait::Reveil { tache: 12, processeur: 0 }), &[TACHE], "a la tache 1"),
        ("une bascule oubliee", |f| f.noter(9, 0, 12, Fait::Bascule { vers: 11, depart: Depart::Dort }), &[TACHE], "a la tache 1"),
        ("une fin sans debut", |f| f.noter(9, 1, 11, Fait::InterruptionFin { vecteur: 1 }), &[EMBOITES], "Interruption(1)"),
        ("des fins croisees", |f| {
            f.noter(9, 0, 1, Fait::InterruptionDebut { vecteur: 1 });
            f.noter(9, 0, 1, Fait::SoftirqDebut { sorte: 1 });
            f.noter(9, 0, 1, Fait::InterruptionFin { vecteur: 1 });
        }, &[EMBOITES], "la fin de Interruption(1)"),
        ("une bascule dans une interruption", |f| {
            f.noter(9, 0, 1, Fait::InterruptionDebut { vecteur: 1 });
            f.noter(9, 0, 1, Fait::Bascule { vers: 11, depart: Depart::Prete });
        }, &[EMBOITES], "pendant Interruption(1)"),
        ("un autre verrou obtenu", |f| {
            f.noter(9, 0, 1, Fait::VerrouDebut(Attente { verrou: 64, lieu: 1, detenteur: Some(0) }));
            f.noter(9, 0, 1, Fait::VerrouFin(Attente { verrou: 128, lieu: 1, detenteur: Some(0) }));
        }, &[EMBOITES], "la fin de Verrou(128, 1)"),
        ("le retour d'un autre appel", |f| {
            f.noter(9, 1, 11, Fait::AppelEntree { numero: 3 });
            f.noter(9, 1, 11, Fait::AppelSortie { numero: 4, resultat: 0 });
        }, &[APPELS], "sort de l'appel 4"),
        ("deux entrees de suite", |f| {
            f.noter(9, 1, 11, Fait::AppelEntree { numero: 3 });
            f.noter(9, 1, 11, Fait::AppelEntree { numero: 5 });
        }, &[APPELS], "entre dans l'appel 5 pendant Appel(3)"),
        ("la fin d'une autre faute", |f| {
            f.noter(9, 1, 11, Fait::FauteDebut { adresse: 0x1000, cause: 4 });
            f.noter(9, 1, 11, Fait::FauteFin { adresse: 0x2000, cause: 4 });
        }, &[APPELS], "0x2000"),
    ];
    for (nom, abimer, attendus, texte) in essais {
        let mut f = courte();
        abimer(&mut f);
        let b = verifier(&f.copie());
        // Une place perdue peut en faire démentir d'autres : le contrôle
        // attendu doit y être, avec sa raison.
        assert!(attendus.iter().all(|a| echecs(&b).contains(a)), "{nom} :\n{b}");
        assert!(b.controle(attendus[0]).dementis.iter().any(|d| d.contains(texte)), "{nom} :\n{b}");
        assert!(b.to_string().ends_with("la trace ne se tient pas : ECHEC\n"));
    }
}

/// Les cinq premiers démentis d'un contrôle en entier, les autres comptés :
/// une trace fausse l'est souvent mille fois de la même façon.
#[test]
fn au_dela_de_cinq_dementis_on_compte() {
    let lignes = |combien| {
        let mut f = courte();
        for _ in 0..combien {
            f.noter(9, 1, 11, Fait::Reveil { tache: 12, processeur: 7 });
        }
        let texte = verifier(&f.copie()).to_string();
        let debut = texte.find("valeurs possibles").unwrap();
        texte[debut..texte.find("tache en cours :").unwrap()].lines().map(str::to_string).collect::<Vec<_>>()
    };
    assert_eq!(lignes(5).len(), 1 + 5);
    let sept = lignes(7);
    assert_eq!(sept.len(), 1 + 5 + 1);
    assert_eq!(sept[0], "valeurs possibles : ECHEC (7 sur 23 verifies)");
    assert_eq!(sept[6], "    ... et 2 autres");
}

/// Le temps d'un arrêt ordinaire : la machine s'arrête pendant qu'une tâche,
/// un softirq et une interruption écrivent chacun leur événement. C'est
/// permis, et dit.
#[test]
fn une_machine_arretee_en_pleine_ecriture_se_tient() {
    let mut f = courte();
    for _ in 0..NIVEAUX {
        f.reserver(0);
    }
    let b = verifier(&f.copie());
    assert!(b.ok(), "{b}");
    assert!(b.etat[1].ends_with("3 inacheves a l'arret"), "{b}");
}

/// Une interruption tombée entre la réservation d'une place et la lecture du
/// TSC : l'événement rangé en premier est le plus récent. Deux événements à
/// la même heure gardent l'ordre de leurs places.
#[test]
fn les_evenements_se_rangent_a_leur_heure() {
    let reveil = |tache| Fait::Reveil { tache, processeur: 0 };
    let mut f = Fabrique::new(1, 1, Plein::Ecraser);
    f.noter(10, 0, 1, reveil(2));
    f.noter(0, 0, 1, reveil(3));
    let interrompu = f.reserver(0);
    f.noter(10, 0, 1, reveil(4));
    f.tsc += 10;
    f.remplir(0, interrompu, 1, reveil(5));
    f.noter(10, 0, 1, reveil(6));
    let copie = f.copie();
    let lus: Vec<_> = copie.dans_l_ordre().into_iter().map(|(_, e)| e.fait).collect();
    assert_eq!(lus, [2, 3, 4, 5, 6].map(reveil));
    assert_eq!(copie.anneaux[0].reclasses, 1);
}

/// Ce qui ne peut pas se vérifier n'est pas dit « ok ».
#[test]
fn ce_qui_n_est_pas_verifie_se_dit() {
    let mut f = courte();
    f.entete.tsc_accordes = false;
    f.entete.tsc_constant = false;
    let b = verifier(&f.copie());
    assert!(b.to_string().contains("appels et fautes par tache : non verifie (sans TSC accordes"), "{b}");
    assert_eq!(b.etat.iter().filter(|l| l.starts_with("reserve : ")).count(), 2);

    let mut f = Fabrique::new(1, 1, Plein::Ecraser);
    f.entete.masque = Famille::Reveils.bit();
    f.noter(10, 0, 1, Fait::Reveil { tache: 2, processeur: 0 });
    let b = verifier(&f.copie());
    assert!(b.ok());
    assert!(b.etat[0].ends_with("familles notees : reveils"), "{b}");
    assert!(b.to_string().contains("tache en cours : non verifie (les bascules ne sont pas notees)"), "{b}");
    assert!(b.to_string().contains("interruptions et verrous emboites : rien a verifier"), "{b}");
}

/// Un bit retourné au hasard dans le mot final d'un événement (qui, quoi,
/// quel tour) : vu à chaque fois. On épargne les derniers événements de
/// chaque processeur : au bout de la trace, il n'y a plus rien pour les
/// contredire.
#[test]
fn un_bit_retourne_est_vu() {
    let mut h = Hasard(77);
    let mut f = Fabrique::new(2, 1, Plein::Ecraser);
    noyau_simule(&mut f, &mut h, 5, 4000);
    assert!(verifier(&f.copie()).ok());
    for _ in 0..400 {
        let p = h.sous(2);
        let n = h.suivant() % (f.tetes[p] - 200);
        let bit = 1 << h.sous(64);
        f.place(p, n).unwrap().0[MOT_FINAL] ^= bit;
        let b = verifier(&f.copie());
        assert!(!b.ok(), "processeur {p}, evenement {n}, bit {bit:#x} :\n{b}");
        f.place(p, n).unwrap().0[MOT_FINAL] ^= bit;
    }
}

/// N'importe quels octets, n'importe où : un refus ou un ECHEC, jamais une
/// panique.
#[test]
fn des_octets_au_hasard_ne_font_pas_tomber_l_outil() {
    let mut h = Hasard(99);
    let mut f = Fabrique::new(2, 1, Plein::Ecraser);
    noyau_simule(&mut f, &mut h, 5, 4000);
    let bons = f.fichiers();
    let noms: Vec<_> = { let mut n: Vec<_> = bons.keys().cloned().collect(); n.sort(); n };
    let (mut refuses, mut lus) = (0, 0);
    for essai in 0..300 {
        let mut fichiers = bons.clone();
        // Une fois sur trois, le descripteur ; sinon un autre fichier.
        let nom = if essai % 3 == 0 { DESCRIPTEUR } else { &noms[h.sous(noms.len())] };
        let octets = fichiers.get_mut(nom).unwrap();
        let debut = if nom == DESCRIPTEUR { h.sous(60) * 8 } else { h.sous(4000) * 8 };
        for _ in 0..1 + h.sous(40) {
            let i = (debut + h.sous(64)) % octets.len();
            octets[i] = h.suivant() as u8;
        }
        match relire(&fichiers) {
            Ok(copie) => {
                let _ = verifier(&copie).to_string();
                lus += 1;
            }
            Err(e) => {
                assert!(!e.to_string().is_empty());
                refuses += 1;
            }
        }
    }
    assert!(refuses > 30 && lus > 100, "{refuses} refuses, {lus} lus");
}

#[test]
fn une_copie_incomplete_est_refusee() {
    let f = courte();
    let mut fichiers = f.fichiers();
    let court = fichiers["anneau-1-0.bin"][..4096].to_vec();
    fichiers.insert("anneau-1-0.bin".into(), court);
    let e = relire(&fichiers).err().unwrap();
    assert_eq!(e.to_string(), "anneau-1-0.bin : 4096 octets au lieu de 4194304 (copie interrompue ?)");
    fichiers.remove("anneau-1-0.bin");
    assert!(matches!(relire(&fichiers), Err(Erreur::Fichier(nom, _)) if nom == "anneau-1-0.bin"));
    fichiers.insert(DESCRIPTEUR.into(), vec![0; descripteur::MOTS * 8]);
    assert_eq!(relire(&fichiers).err().unwrap().to_string(), "la trace n'a pas ete allumee (descripteur vide)");
}

#[test]
fn les_regions_a_copier() {
    let f = Fabrique::new(2, 2, Plein::Ecraser);
    let r = regions(&f.fichiers()[DESCRIPTEUR]).unwrap();
    let vues: Vec<_> = r.iter().map(|r| (r.adresse, r.octets, r.fichier.as_str())).collect();
    assert_eq!(
        vues,
        [
            (0x40_0000, 256 * 32, "noms.bin"),
            (0x1000_0000, 4 << 20, "anneau-0-0.bin"),
            (0x1040_0000, 4 << 20, "anneau-0-1.bin"),
            (0x1100_0000, 4 << 20, "anneau-1-0.bin"),
            (0x1140_0000, 4 << 20, "anneau-1-1.bin"),
        ]
    );
}

/// Les ancres corrigent la fréquence du démarrage ; une ancre impossible est
/// ignorée, une fréquence inconnue est dite.
#[test]
fn le_tsc_devient_du_temps() {
    let mut f = courte();
    let horloge = |f: &Fabrique| trace_hote::temps::Horloge::new(&f.entete);
    let h = horloge(&f);
    assert_eq!((h.instant(ALLUMAGE + 2_000_001), h.instant(ALLUMAGE - 200), h.reserves.len()), (1_000_000, -100, 0));
    // 0,1 % de mieux que la mesure du démarrage : sans commentaire.
    f.entete.recente = Some(Ancre { tsc: ALLUMAGE + 20_020_000_000, ns: 5_000 + 10_000_000_000 });
    let h = horloge(&f);
    assert_eq!((h.instant(ALLUMAGE + 2_002_000_000), h.reserves.len()), (1_000_000_000, 0));
    // 10 % d'écart : dit.
    f.entete.recente = Some(Ancre { tsc: ALLUMAGE + 22_000_000_000, ns: 5_000 + 10_000_000_000 });
    assert_eq!(horloge(&f).reserves, ["frequence du TSC : 2000000 kHz au demarrage, 2200000 kHz d'apres les ancres"]);
    f.entete.recente = Some(Ancre { tsc: ALLUMAGE - 1, ns: 9_000 });
    let h = horloge(&f);
    assert_eq!((h.instant(ALLUMAGE + 2000), h.reserves.len()), (1000, 1));
    f.entete.recente = None;
    f.entete.tsc_khz = 0;
    let h = horloge(&f);
    assert_eq!((h.instant(ALLUMAGE + 7), h.reserves.len()), (7, 1));
    assert_eq!(h.instant(u64::MAX), i64::MAX);
    assert_eq!(Microsecondes(-1_234_567).to_string(), "-1234.567");
    assert_eq!(format!("{:>10}", Microsecondes(5)), "     0.005");
}
