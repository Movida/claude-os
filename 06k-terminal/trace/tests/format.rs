//! Le format de la trace, écrit puis relu sur l'hôte : ce que l'un code,
//! l'autre le décode ; et tout ce qui n'a pas été écrit en entier, ou par
//! nous, est reconnu comme tel.

use trace::anneau::{Geometrie, MOT_FINAL, OCTETS_PAR_BLOC, Place, Plein};
use trace::descripteur::{self, Ancre, Anneau, BuildId, Entete, Piles, Processeur, Refus};
use trace::evenement::{self, Attente, Depart, Dit, Evenement, Fait, Famille, Resultat, SansNoms};
use trace::noms::{self, Genre, Identite};

/// xorshift : des essais au hasard, mais les mêmes à chaque lancement.
struct Hasard(u64);

impl Hasard {
    fn suivant(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Chaque sorte d'événement, avec ses valeurs extrêmes.
fn tous_les_faits() -> Vec<Fait> {
    let attentes = [
        Attente { verrou: 0, lieu: 0, detenteur: None },
        Attente { verrou: u64::MAX, lieu: u32::MAX, detenteur: Some(0) },
        Attente { verrou: 0xffff_ffff_8028_7000, lieu: 0x8027_1234, detenteur: Some(63) },
    ];
    let mut f = vec![];
    for numero in [0, 1, 257, u32::MAX] {
        f.push(Fait::AppelEntree { numero });
        f.extend([0, -1, -4095, i64::MIN, i64::MAX].map(|resultat| Fait::AppelSortie { numero, resultat }));
        f.push(Fait::Reveil { tache: numero, processeur: 63 });
        f.push(Fait::FauteDebut { adresse: u64::MAX, cause: numero });
        f.push(Fait::FauteFin { adresse: 0x7fff_ffff_f000, cause: numero });
        for depart in [Depart::Prete, Depart::Dort, Depart::DortInterruptible, Depart::Morte] {
            f.push(Fait::Bascule { vers: numero, depart });
        }
    }
    for n in [0, 14, 0xec, 0xff] {
        f.extend([Fait::InterruptionDebut { vecteur: n }, Fait::InterruptionFin { vecteur: n }]);
        f.extend([Fait::SoftirqDebut { sorte: n }, Fait::SoftirqFin { sorte: n }]);
    }
    f.extend(attentes.map(Fait::VerrouDebut));
    f.extend(attentes.map(Fait::VerrouFin));
    f
}

#[test]
fn un_evenement_se_relit_tel_qu_il_a_ete_ecrit() {
    for fait in tous_les_faits() {
        for (tour, tache, tsc) in [(1, 0, 0), (2, 7, 123_456_789), (0, u32::MAX, u64::MAX), (u16::MAX, 1, 1)] {
            let e = Evenement { tsc, tache, fait };
            assert_eq!(Evenement::lire(e.coder(tour), tour), Place::Ecrite(e));
            assert_ne!(e.coder(tour)[MOT_FINAL], 0, "un mot final nul se lirait « jamais ecrit »");
        }
    }
    // Chaque famille a au moins un fait, et son bit à elle.
    let vues = tous_les_faits().iter().fold(0, |m, f| m | f.famille().bit());
    assert_eq!(vues, Famille::MASQUE);
    assert_eq!(Famille::TOUTES.iter().map(|f| f.bit()).sum::<u64>(), Famille::MASQUE);
}

/// `decoder` n'accepte que ce que `coder` écrit : des mots quelconques sont
/// refusés, ou redonnent exactement les mêmes mots.
#[test]
fn des_mots_quelconques_ne_passent_pas_pour_un_evenement() {
    let mut h = Hasard(0x1234_5678_9abc_def1);
    let mut acceptes = 0;
    for _ in 0..200_000 {
        let sorte = (h.suivant() % 16) as u16;
        // Des valeurs de toutes les largeurs, sinon rien ne tiendrait.
        let mut mot = || h.suivant() >> (h.suivant() % 64);
        let (a, b) = (mot(), mot());
        if let Some(f) = Fait::decoder(sorte, a, b) {
            assert_eq!(f.coder(), (sorte, a, b));
            acceptes += 1;
        }
    }
    assert!((10_000..190_000).contains(&acceptes), "{acceptes} acceptes : l'essai ne prouve rien");
    assert_eq!(Fait::decoder(0, 0, 0), None);
    assert_eq!(Fait::decoder(13, 0, 0), None);
    assert_eq!(Fait::decoder(3, 1, 4), None, "un depart inconnu");
    assert_eq!(Fait::decoder(5, 256, 0), None, "un vecteur de 9 bits");
    assert_eq!(Fait::decoder(5, 14, 1), None, "un argument de trop");
}

/// Un anneau comme celui du noyau : des blocs de mots, et une tête.
struct AnneauEcrit {
    geometrie: Geometrie,
    blocs: Vec<Vec<u64>>,
    tete: u64,
}

/// Où en est l'écrivain quand on l'interrompt : après avoir réservé, puis
/// après chacun de ses quatre mots.
const ETAPES: usize = evenement::MOTS + 1;

impl AnneauEcrit {
    fn new(blocs: usize, plein: Plein) -> AnneauEcrit {
        let geometrie = Geometrie::new(evenement::MOTS, blocs, plein).unwrap();
        AnneauEcrit { geometrie, blocs: vec![vec![0; OCTETS_PAR_BLOC as usize / 8]; blocs], tete: 0 }
    }

    /// Écrit `e` selon le protocole, et rend sa place. À chaque étape,
    /// `interruption` peut écrire à son tour (une interruption du même
    /// processeur) ; si elle rend faux, la machine s'arrête là.
    fn ecrire(&mut self, e: Evenement, interruption: &mut dyn FnMut(&mut Self, usize) -> bool) -> (u64, bool) {
        let numero = self.tete;
        self.tete += 1;
        if !interruption(self, 0) {
            return (numero, false);
        }
        let Some(p) = self.geometrie.place(numero) else { return (numero, true) };
        let mots = e.coder(p.tour);
        for (etape, i) in [0, 2, 3, MOT_FINAL].into_iter().enumerate() {
            self.blocs[p.bloc][p.mot + i] = mots[i];
            if !interruption(self, etape + 1) {
                return (numero, etape + 1 == ETAPES - 1);
            }
        }
        (numero, true)
    }

    fn lire(&self, numero: u64) -> Place<Evenement> {
        let p = self.geometrie.place(numero).unwrap();
        let mots = self.blocs[p.bloc][p.mot..p.mot + evenement::MOTS].try_into().unwrap();
        Evenement::lire(mots, p.tour)
    }
}

fn evenement(n: u64) -> Evenement {
    Evenement { tsc: n, tache: n as u32, fait: Fait::Reveil { tache: n as u32, processeur: 3 } }
}

/// L'écrivain interrompu à chaque étape par un autre, lui-même interrompu à
/// chaque étape, et la machine arrêtée à chaque étape du plus profond : ce
/// qui est fini se relit, le reste est « inachevé », jamais autre chose. Au
/// premier tour, puis sur un anneau déjà rempli.
#[test]
fn une_ecriture_dechiree_se_reconnait() {
    for deja in [0, 1 << 17] {
        let mut a = AnneauEcrit::new(1, Plein::Ecraser);
        for n in 0..deja {
            a.ecrire(evenement(n), &mut |_, _| true);
        }
        let depart = (a.blocs, a.tete);
        for premiere in 0..ETAPES {
            for seconde in 0..ETAPES {
                for arret in 0..ETAPES {
                    let mut a = AnneauEcrit { geometrie: a.geometrie, blocs: depart.0.clone(), tete: depart.1 };
                    let mut finis = vec![];
                    let externe = a.ecrire(evenement(1), &mut |a, etape| {
                        if etape != premiere {
                            return true;
                        }
                        let milieu = a.ecrire(evenement(2), &mut |a, etape| {
                            if etape != seconde {
                                return true;
                            }
                            finis.push(a.ecrire(evenement(3), &mut |_, etape| etape != arret));
                            false
                        });
                        finis.push(milieu);
                        false
                    });
                    finis.push(externe);
                    assert_eq!(finis.len(), 3);
                    for (qui, (numero, fini)) in [3, 2, 1].into_iter().zip(finis) {
                        let attendu = if fini { Place::Ecrite(evenement(qui)) } else { Place::Inachevee };
                        assert_eq!(a.lire(numero), attendu, "interrompu en {premiere} et {seconde}, arrete en {arret}");
                    }
                }
            }
        }
        a = AnneauEcrit { geometrie: a.geometrie, blocs: depart.0, tete: depart.1 };
        assert_eq!(a.lire(deja), Place::Inachevee, "la place suivante n'est pas encore ecrite");
    }
}

/// Trois tours d'un anneau de deux blocs : il garde les derniers, et sa tête
/// dit combien sont perdus.
#[test]
fn un_anneau_qui_a_fait_le_tour_garde_les_derniers() {
    let mut a = AnneauEcrit::new(2, Plein::Ecraser);
    let capacite = a.geometrie.capacite();
    assert_eq!(capacite, 2 * 131_072);
    let total = 3 * capacite + 1000;
    for n in 0..total {
        a.ecrire(evenement(n), &mut |_, _| true);
    }
    assert_eq!(a.geometrie.perdus(a.tete), 2 * capacite + 1000);
    let presents = a.geometrie.presents(a.tete);
    assert_eq!((presents.start, presents.end), (total - capacite, total));
    for n in presents {
        assert_eq!(a.lire(n), Place::Ecrite(evenement(n)));
    }
    // Une place d'un tour déjà recouvert ne passe pas pour la sienne.
    assert_eq!(a.lire(total - capacite - 1), Place::Illisible);
}

#[test]
fn un_anneau_qui_s_arrete_garde_les_premiers() {
    let mut a = AnneauEcrit::new(1, Plein::SArreter);
    let capacite = a.geometrie.capacite();
    for n in 0..capacite + 500 {
        a.ecrire(evenement(n), &mut |_, _| true);
        if n < capacite {
            assert_eq!((a.geometrie.perdus(a.tete), a.geometrie.presents(a.tete)), (0, 0..n + 1));
        }
    }
    assert_eq!(a.geometrie.perdus(a.tete), 500);
    assert_eq!(a.geometrie.presents(a.tete), 0..capacite);
    assert!((0..capacite).all(|n| a.lire(n) == Place::Ecrite(evenement(n))));
}

/// Chaque forme permise : les places d'un tour sont toutes différentes et
/// remplissent l'anneau ; le tour monte d'un à chaque passage, et son retour
/// à zéro (au 65 536e) ne se confond avec rien.
#[test]
fn chaque_place_a_la_sienne() {
    for (mots, blocs) in [(4, 1), (4, 2), (4, 4), (16, 1), (16, 4)] {
        let g = Geometrie::new(mots, blocs, Plein::Ecraser).unwrap();
        assert_eq!(g.capacite() * mots as u64 * 8, blocs as u64 * OCTETS_PAR_BLOC);
        let mut vues = vec![false; g.capacite() as usize];
        for n in 0..g.capacite() {
            let p = g.place(n).unwrap();
            assert_eq!((p.mot % mots, p.tour), (0, 1));
            let rang = p.bloc * (OCTETS_PAR_BLOC as usize / 8 / mots) + p.mot / mots;
            assert!(!std::mem::replace(&mut vues[rang], true));
            let q = g.place(n + 65_535 * g.capacite()).unwrap();
            assert_eq!((q.bloc, q.mot, q.tour), (p.bloc, p.mot, 0));
        }
        assert!(vues.into_iter().all(|v| v));
    }
    let e = evenement(5);
    assert_eq!(Evenement::lire(e.coder(u16::MAX), 0), Place::Inachevee);
    assert_eq!(Evenement::lire(e.coder(0), 1), Place::Inachevee);
    assert_eq!(Evenement::lire(e.coder(3), 5), Place::Illisible);
    for (mots, blocs) in [(4, 0), (4, 3), (4, 8), (0, 1), (3, 1), (1 << 20, 1)] {
        assert_eq!(Geometrie::new(mots, blocs, Plein::Ecraser), None);
    }
}

#[test]
fn un_nom_se_relit_ou_manque() {
    let i = Identite { tache: 4099, tid: 312, pid: 310, genre: Genre::Programme, nom: *b"HTTP Client\0\0\0\0\0" };
    assert_eq!(Identite::lire(i.coder()), Some(i));
    assert_eq!(i.octets_du_nom(), b"HTTP Client");
    // Chaque genre est rendu tel qu'il a été écrit.
    for genre in [Genre::Programme, Genre::Noyau, Genre::Inactive] {
        assert_eq!(Identite::lire(Identite { genre, ..i }.coder()).unwrap().genre, genre);
    }
    // Seize octets sans zéro : le noyau n'en écrit pas, mais rien ne déborde.
    let plein = Identite { nom: [b'x'; 16], ..i };
    assert_eq!(Identite::lire(plein.coder()).unwrap().octets_du_nom().len(), 16);
    // La place partagée : la plus récente l'a prise, et le dit.
    assert_eq!((noms::place(4099, 4096), noms::place(3, 4096), noms::place(4095, 4096)), (3, 3, 4095));
    // Renommée, machine arrêtée à chaque étape : l'ancien nom, rien, puis
    // le nouveau ; jamais un mélange.
    let nouveau = Identite { nom: *b"Bun Pool 3\0\0\0\0\0\0", ..i };
    let mut m = i.coder();
    let ecritures = [(0, 0), (1, nouveau.coder()[1]), (2, nouveau.coder()[2]), (3, nouveau.coder()[3]), (0, nouveau.coder()[0])];
    for (rang, (mot, valeur)) in ecritures.into_iter().enumerate() {
        m[mot] = valeur;
        assert_eq!(Identite::lire(m), (rang == 4).then_some(nouveau));
    }
    let mut abime = i.coder();
    abime[3] |= 9 << 32;
    assert_eq!(Identite::lire(abime), None, "un genre inconnu");
}

fn entete() -> Entete {
    Entete {
        // Vingt octets tous différents : un échange se verrait.
        build_id: BuildId::new(&core::array::from_fn::<u8, 20, _>(|i| 0xa0 + i as u8)).unwrap(),
        tsc_khz: 2_100_000,
        tsc_constant: true,
        tsc_accordes: true,
        plein: Plein::Ecraser,
        masque: Famille::MASQUE,
        processeurs: 4,
        blocs: 2,
        piles: Some(Piles { blocs: 1, hz: 997 }),
        noms: 0x20_0000,
        places_de_noms: 4096,
        allumage: Ancre { tsc: 1000, ns: 500 },
        recente: Some(Ancre { tsc: 2_100_001_000, ns: 1_000_000_500 }),
    }
}

/// Des adresses et des têtes toutes différentes.
fn anneaux_de(e: &Entete, p: usize) -> Processeur {
    let anneau = |rang: usize, combien: usize| {
        let mut blocs = [0; 4];
        (0..combien).for_each(|b| blocs[b] = ((p * 8 + rang * 4 + b + 1) as u64) << 22);
        Anneau { tete: (p * 1000 + rang) as u64, blocs }
    };
    Processeur { evenements: anneau(0, e.blocs), piles: e.piles.map_or(Anneau::default(), |x| anneau(1, x.blocs)) }
}

fn descripteur_de(e: &Entete) -> Vec<u64> {
    let mut m = vec![0; descripteur::MOTS];
    m[..descripteur::MOTS_ENTETE].copy_from_slice(&e.coder());
    for p in 0..e.processeurs {
        let d = descripteur::mot_de_tete(p);
        m[d..d + descripteur::MOTS_PROCESSEUR].copy_from_slice(&anneaux_de(e, p).coder());
    }
    m
}

#[test]
fn le_descripteur_se_relit() {
    for e in [
        entete(),
        Entete { piles: None, ..entete() },
        Entete { recente: None, tsc_khz: 0, tsc_constant: false, ..entete() },
        Entete { plein: Plein::SArreter, tsc_accordes: false, processeurs: 64, blocs: 4, piles: Some(Piles { blocs: 4, hz: 1 }), masque: 0, ..entete() },
        Entete { build_id: BuildId::new(&[1; 32]).unwrap(), processeurs: 1, blocs: 1, places_de_noms: 1, ..entete() },
        // Les plus grandes valeurs permises.
        Entete { places_de_noms: 1 << 20, piles: Some(Piles { blocs: 1, hz: 1_000_000 }), ..entete() },
    ] {
        let m = descripteur_de(&e);
        assert_eq!(Entete::lire(&m), Ok(e));
        for p in 0..e.processeurs {
            assert_eq!(Processeur::lire(&m, &e, p), Ok(anneaux_de(&e, p)));
            // Là où le noyau fera ses `xadd`, et lira ses adresses.
            assert_eq!(m[descripteur::mot_de_tete(p)], p as u64 * 1000);
            for b in 0..e.blocs {
                assert_eq!(m[descripteur::mot_de_bloc(p, b)], anneaux_de(&e, p).evenements.blocs[b]);
            }
            assert_eq!(m[descripteur::mot_de_tete_des_piles(p)], if e.piles.is_some() { p as u64 * 1000 + 1 } else { 0 });
            for b in 0..e.piles.map_or(0, |piles| piles.blocs) {
                assert_eq!(m[descripteur::mot_de_bloc_des_piles(p, b)], anneaux_de(&e, p).piles.blocs[b]);
            }
        }
    }
    assert_eq!(entete().build_id.to_string(), "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3");
    assert_eq!(BuildId::new(&[]), None);
    assert_eq!(BuildId::new(&[0; 33]), None);
}

/// Un descripteur abîmé est refusé, et la raison nomme le champ.
#[test]
fn un_descripteur_abime_dit_pourquoi() {
    let bon = descripteur_de(&entete());
    let avec = |mot: usize, v: u64| {
        let mut m = bon.clone();
        m[mot] = v;
        Entete::lire(&m)
    };
    assert_eq!(Entete::lire(&vec![0; descripteur::MOTS]), Err(Refus::Eteinte));
    assert_eq!(Entete::lire(&bon[..100]), Err(Refus::Tronque(100)));
    assert_eq!(avec(0, 42), Err(Refus::Magie(42)));
    assert_eq!(avec(1, 99), Err(Refus::Version(99)));
    for (mot, valeurs) in [
        (2, &[0, 33, u64::MAX][..]),
        (7, &[8, u64::MAX]),
        (10, &[0, 65, u64::MAX]),
        (11, &[0, 3, 8, u64::MAX]),
        (12, &[0, 0x20_0001, 1 << 52]),
        (13, &[0, 1000, 1 << 21]),
        (14, &[3, u64::MAX]),
        (22, &[3, 8, u64::MAX]),
        (23, &[0, 1_000_001, 1 << 32 | 997]),
    ] {
        for &v in valeurs {
            assert!(matches!(avec(mot, v), Err(Refus::Champ(_, lu)) if lu == v), "mot {mot} = {v:#x} : {:?}", avec(mot, v));
        }
    }
    let mut m = bon.clone();
    m[descripteur::mot_de_tete(2) + 9] = 0;
    assert_eq!(Processeur::lire(&m, &entete(), 2), Err(Refus::Champ("adresse d'un bloc", 0)));
    assert!(Processeur::lire(&m, &entete(), 1).is_ok());
    m[descripteur::mot_de_tete(1) + 12] = 1;
    assert_eq!(Processeur::lire(&m, &entete(), 1), Err(Refus::Champ("adresse d'un bloc", 1)));
    assert!(Processeur::lire(&m, &Entete { piles: None, ..entete() }, 1).is_ok(), "sans piles, on ne lit pas leurs adresses");
    assert!(matches!(Processeur::lire(&bon, &entete(), 64), Err(Refus::Tronque(_))));
    assert_eq!(
        Refus::Champ("blocs par anneau", 3).to_string(),
        "descripteur abime : blocs par anneau = 0x3"
    );
}

/// La machine arrêtée au milieu d'un rafraîchissement : l'ancre qu'on lit
/// est toujours un couple pris au même instant (ici, ns = tsc / 2).
#[test]
fn une_ancre_n_est_jamais_a_moitie_ecrite() {
    let mut m = descripteur_de(&Entete { recente: None, ..entete() });
    let mut derniere = None;
    for seconde in 1..6u64 {
        let nouvelle = Ancre { tsc: seconde << 40, ns: seconde << 39 };
        let (mot, valable) = descripteur::prochaine_ancre(m[descripteur::MOT_ANCRE_VALABLE]);
        for (ou, quoi) in [(mot, nouvelle.tsc), (mot + 1, nouvelle.ns)] {
            m[ou] = quoi;
            assert_eq!(Entete::lire(&m).unwrap().recente, derniere, "l'ancienne, tant que la nouvelle n'est pas entiere");
        }
        m[descripteur::MOT_ANCRE_VALABLE] = valable;
        derniere = Some(nouvelle);
        assert_eq!(Entete::lire(&m).unwrap().recente, derniere);
    }
    assert_eq!(Entete::lire(&m).unwrap().allumage, entete().allumage, "celle de l'allumage n'a pas bouge");
}

/// Ce que la panique affichera : des numéros, sans accents.
#[test]
fn un_fait_se_dit_sans_noms() {
    let a = Attente { verrou: 0xffff_ffff_8028_7000, lieu: 0x8027_1234, detenteur: Some(2) };
    for (fait, attendu) in [
        (Fait::AppelEntree { numero: 257 }, "appel 257"),
        (Fait::AppelSortie { numero: 257, resultat: -2 }, "retour 257 = -2"),
        (Fait::AppelSortie { numero: 9, resultat: 0x7f00_1234_5000 }, "retour 9 = 0x7f0012345000"),
        (Fait::Bascule { vers: 12, depart: Depart::DortInterruptible }, "bascule vers #12 (dort, interruptible)"),
        (Fait::Reveil { tache: 12, processeur: 3 }, "reveille #12 sur le processeur 3"),
        (Fait::InterruptionDebut { vecteur: 0xec }, "interruption 0xec : debut"),
        (Fait::SoftirqFin { sorte: 3 }, "softirq 3 : fin"),
        (Fait::FauteDebut { adresse: 0x7000, cause: 6 }, "faute de page a 0x7000 (code 0x6) : debut"),
        (Fait::VerrouDebut(a), "attend le verrou 0xffffffff80287000 a 0x80271234, tenu par le processeur 2"),
        (Fait::VerrouFin(a), "obtient le verrou 0xffffffff80287000 a 0x80271234, qu'avait le processeur 2"),
        (Fait::VerrouFin(Attente { detenteur: None, ..a }), "obtient le verrou 0xffffffff80287000 a 0x80271234"),
    ] {
        assert_eq!(Dit(&fait, &SansNoms).to_string(), attendu);
    }
    assert!(tous_les_faits().iter().all(|f| Dit(f, &SansNoms).to_string().is_ascii()));
    // Autour de la limite : en decimal jusqu'a 32 bits, en hexadecimal après.
    assert_eq!((Resultat(0xffff_ffff).to_string(), Resultat(1 << 32).to_string()), ("4294967295".into(), "0x100000000".into()));
    let noms = Famille::TOUTES.map(Famille::nom);
    assert_eq!(noms, ["appels", "bascules", "reveils", "interruptions", "softirqs", "fautes", "verrous"]);
}
