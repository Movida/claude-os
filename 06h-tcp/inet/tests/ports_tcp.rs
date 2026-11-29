//! La table des ports de TCP : les règles de `inet_bind_conflict`, les
//! ports éphémères de `bind` (impairs) et de `connect` (pairs), un
//! quadruplet jamais pris deux fois, la recherche d'un segment, les groupes
//! SO_REUSEPORT des écoutes (mesurés sous Linux).

use inet::groupes::{Choix, Refus as RefusDeGroupe};
use inet::ports_tcp::{Destinataire, Lien, Refus, Sorte, Table, EPHEMERE_MAX, EPHEMERE_MIN};

const LO: [u8; 4] = [127, 0, 0, 1];
const TOUT: [u8; 4] = [0; 4];

fn lien(adresse: [u8; 4], port: u16) -> Lien {
    Lien { sorte: Sorte::Liee, adresse, port, distante: TOUT, port_distant: 0, reuseaddr: false, reuseport: false, uid: 1000, par_connect: false, plage: 0, interface: 0 }
}

fn aucun_processeur(_: &u32) -> i32 {
    -1
}

fn hachage_nul() -> u32 {
    0
}

/// Une recherche sur le processeur 0, sans programme ni processeur dit, d'un
/// flux de hachage nul (le premier index d'un groupe).
const AUCUN: Choix<'static, u32, u32> = Choix { ici: 0, processeur: &aucun_processeur, hachage: &hachage_nul, programme: None };

/// Le programme « rend son propre nombre ».
fn programme(k: &u32) -> u32 {
    *k
}

const PROGRAMME: Choix<'static, u32, u32> = Choix { programme: Some(&programme), ..AUCUN };

fn table() -> Table<u32, u32> {
    let mut x = 7u32;
    Table::new(64, || {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
        x
    })
    .unwrap()
}

#[test]
fn bind_et_ses_conflits() {
    let mut t = table();
    assert_eq!(t.lier(1, lien(LO, 8080), 1, 0), Ok(8080));
    assert_eq!(t.lier(2, lien(LO, 8080), 2, 0), Err(Refus::Pris));
    assert_eq!(t.lier(2, lien(TOUT, 8080), 2, 0), Err(Refus::Pris));
    assert_eq!(t.lier(2, lien([10, 0, 2, 15], 8080), 2, 0), Ok(8080));
    // SO_REUSEADDR des deux côtés : permis, tant que l'autre n'écoute pas.
    let mut t = table();
    let r = Lien { reuseaddr: true, ..lien(TOUT, 9000) };
    assert_eq!(t.lier(1, r, 1, 0), Ok(9000));
    assert_eq!(t.lier(2, r, 2, 0), Ok(9000));
    // Une seule des deux peut écouter.
    assert_eq!(t.ecouter(1), Ok(()));
    assert_eq!(t.ecouter(2), Err(Refus::Pris));
    assert_eq!(t.lier(3, r, 3, 0), Err(Refus::Pris));
    // SO_REUSEPORT du même utilisateur : permis, même pour écouter.
    let mut t = table();
    let p = Lien { reuseport: true, ..lien(TOUT, 9001) };
    assert_eq!(t.lier(1, p, 1, 0), Ok(9001));
    assert_eq!(t.lier(2, p, 2, 0), Ok(9001));
    assert_eq!(t.ecouter(1), Ok(()));
    assert_eq!(t.ecouter(2), Ok(()));
    assert_eq!(t.lier(3, Lien { uid: 0, ..p }, 3, 0), Err(Refus::Pris));
}

/// Une fille par quadruplet (`inet_ehash_insert`) : le même SYN, traité deux fois avant que la table
/// ne connaisse la première, n'en fait pas une seconde ; ni pendant qu'un TIME_WAIT tient encore le
/// quadruplet. Par une autre interface, ou d'un autre port du client, si.
#[test]
fn une_fille_par_quadruplet() {
    let mut t = table();
    t.lier(1, lien(TOUT, 80), 10, 0).unwrap();
    t.ecouter(1).unwrap();
    let fille = Lien { adresse: LO, distante: [1, 2, 3, 4], port_distant: 999, ..lien(LO, 80) };
    assert_eq!(t.connexion([1, 2, 3, 4], 999, LO, 80, 1), None);
    assert_eq!(t.ajouter_fille(2, fille, 20), Ok(()));
    assert_eq!(t.connexion([1, 2, 3, 4], 999, LO, 80, 1), Some(2));
    assert_eq!(t.ajouter_fille(3, fille, 30), Err(Refus::Pris));
    assert_eq!(t.ajouter_fille(3, Lien { port_distant: 998, ..fille }, 30), Ok(()));
    t.temps_attente(2, 4);
    assert_eq!(t.connexion([1, 2, 3, 4], 999, LO, 80, 1), None);
    assert_eq!(t.ajouter_fille(5, fille, 50), Err(Refus::Pris));
    t.retirer(4);
    assert_eq!(t.ajouter_fille(5, fille, 50), Ok(()));
}

#[test]
fn ephemeres() {
    let mut t = table();
    // bind(0) : impair, dans la plage.
    for n in 1..=10u64 {
        let port = t.lier(n, lien(LO, 0), n as u32, (n * 7919) as u32).unwrap();
        assert!(port % 2 == 1 && (EPHEMERE_MIN..=EPHEMERE_MAX).contains(&port), "{}", port);
    }
    // connect : pair, et deux connexions vers le même pair ont des ports
    // différents.
    let mut t = table();
    let a = t.connecter(1, LO, LO, 80, lien(LO, 0), 1, 0x1234_5678_9abc, 3, |_, _| false).unwrap();
    let b = t.connecter(2, LO, LO, 80, lien(LO, 0), 2, 0x1234_5678_9abc, 5, |_, _| false).unwrap();
    assert!(a % 2 == 0 && b % 2 == 0 && a != b, "{} {}", a, b);
    // Vers un autre pair, le même port local peut resservir (un port de
    // connect se partage, le quadruplet diffère) : au moins, il est pair.
    let c = t.connecter(3, LO, [10, 0, 2, 2], 80, lien(LO, 0), 3, 0x1234_5678_9abc, 7, |_, _| false).unwrap();
    assert!(c % 2 == 0);
}

#[test]
fn connect_saute_les_ports_de_bind() {
    let mut t = table();
    // Tous les ports pairs pris par bind sauf un : connect le trouve.
    let mut n = 100;
    for port in (EPHEMERE_MIN..=EPHEMERE_MAX).step_by(2) {
        if port != 40000 && n < 162 {
            let _ = t.lier(n, lien(LO, port), 0, 0);
            n += 1;
        }
    }
    let p = t.connecter(1, LO, LO, 22, lien(LO, 0), 1, (40000u64 - EPHEMERE_MIN as u64 - 10) << 32, 0, |_, _| false).unwrap();
    assert!(p % 2 == 0);
    assert!(t.lien(1).is_some());
}

#[test]
fn quadruplet_et_temps_attente() {
    let mut t = table();
    assert_eq!(t.lier(1, lien(LO, 5000), 1, 0), Ok(5000));
    assert_eq!(t.connecter(1, LO, LO, 80, lien(LO, 0), 1, 0, 0, |_, _| false), Ok(5000));
    // Une autre socket liée au même port (SO_REUSEADDR) vers le même pair :
    // le quadruplet est pris.
    let r = Lien { reuseaddr: true, ..lien(LO, 5001) };
    assert_eq!(t.lier(2, r, 2, 0), Ok(5001));
    assert_eq!(t.lier(3, r, 3, 0), Ok(5001));
    assert_eq!(t.connecter(2, LO, LO, 80, r, 2, 0, 0, |_, _| false), Ok(5001));
    assert_eq!(t.connecter(3, LO, LO, 80, r, 3, 0, 0, |_, _| false), Err(Refus::Pris));
    // La connexion passe en TIME_WAIT, sous un numéro à elle : le
    // quadruplet reste pris, sans objet, et le numéro de la socket est libre.
    t.temps_attente(2, 20);
    assert_eq!(t.trouver(LO, 80, LO, 5001, 1, &AUCUN), Some(Destinataire::TempsAttente(20)));
    assert_eq!(t.connecter(3, LO, LO, 80, r, 3, 0, 0, |_, _| false), Err(Refus::Pris));
    assert_eq!((t.nombre_temps_attente(), t.objet(2), t.lien(2).is_none()), (1, None, true));
    t.retirer(20);
    assert_eq!(t.connecter(3, LO, LO, 80, r, 3, 0, 0, |_, _| false), Ok(5001));
}

#[test]
fn recherche_d_un_segment() {
    let mut t = table();
    t.lier(1, lien(TOUT, 80), 10, 0).unwrap();
    t.ecouter(1).unwrap();
    t.lier(2, lien(LO, 80), 20, 0).unwrap_err();
    assert_eq!(t.trouver([1, 2, 3, 4], 999, LO, 80, 1, &AUCUN), Some(Destinataire::Ecoute(10)));
    // Une fille de l'écoute : son quadruplet d'abord.
    t.ajouter_fille(3, Lien { adresse: LO, distante: [1, 2, 3, 4], port_distant: 999, ..lien(LO, 80) }, 30).unwrap();
    assert_eq!(t.trouver([1, 2, 3, 4], 999, LO, 80, 1, &AUCUN), Some(Destinataire::Connexion(30)));
    assert_eq!(t.trouver([1, 2, 3, 4], 998, LO, 80, 1, &AUCUN), Some(Destinataire::Ecoute(10)));
    t.changer_objet(3, 31);
    assert_eq!(t.trouver([1, 2, 3, 4], 999, LO, 80, 1, &AUCUN), Some(Destinataire::Connexion(31)));
    assert_eq!(t.trouver([1, 2, 3, 4], 999, LO, 81, 1, &AUCUN), None);
    // Une écoute liée à l'adresse exacte passe avant celle de 0.0.0.0.
    let mut t = table();
    t.lier(1, Lien { reuseport: true, ..lien(TOUT, 80) }, 10, 0).unwrap();
    t.ecouter(1).unwrap();
    t.lier(2, Lien { reuseport: true, ..lien(LO, 80) }, 20, 0).unwrap();
    t.ecouter(2).unwrap();
    assert_eq!(t.trouver([9, 9, 9, 9], 1, LO, 80, 1, &AUCUN), Some(Destinataire::Ecoute(20)));
    assert_eq!(t.trouver([9, 9, 9, 9], 1, [10, 0, 2, 15], 80, 1, &AUCUN), Some(Destinataire::Ecoute(10)));
}

/// Une lecture de /proc/net/tcp faite ligne par ligne (`suivante`), pendant
/// que d'autres connexions s'en vont : aucune des entrées qui restent n'est
/// sautée, aucune n'est montrée deux fois, et une socket liée sans plus
/// n'y est pas.
#[test]
fn lue_pendant_qu_elle_change() {
    let mut t = table();
    for n in 1..=9 {
        t.lier(n, lien(LO, 100 + n as u16), n as u32, 0).unwrap();
        if n != 5 {
            t.ecouter(n).unwrap();
        }
    }
    let mut lues = Vec::new();
    let mut rang = 0;
    while let Some((r, numero, l, objet)) = t.suivante(rang) {
        assert_eq!((numero as u16 + 100, objet), (l.port, Some(&(numero as u32))));
        lues.push(numero);
        rang = r + 1;
        match numero {
            // Deux entrées déjà lues s'en vont, puis une à lire.
            3 => {
                t.retirer(1);
                t.retirer(2);
            }
            6 => t.retirer(7),
            // Une nouvelle, vue à la fin.
            8 => t.lier(10, lien(LO, 110), 10, 0).and_then(|_| t.ecouter(10)).unwrap(),
            _ => {}
        }
    }
    assert_eq!(lues, [1, 2, 3, 4, 6, 8, 9, 10]);
    // Une connexion passe en TIME_WAIT une fois lue : son entrée garde son
    // rang, elle n'est pas montrée une deuxième fois.
    let mut t = table();
    let fille = |port| Lien { sorte: Sorte::Connectee, adresse: LO, distante: LO, port_distant: port, ..lien(LO, 80) };
    t.ajouter_fille(1, fille(5000), 1).unwrap();
    t.ajouter_fille(2, fille(5001), 2).unwrap();
    let (rang, numero, ..) = t.suivante(0).unwrap();
    assert_eq!(numero, 1);
    t.temps_attente(1, 100);
    assert_eq!(t.suivante(rang).map(|e| (e.0, e.1)), Some((rang, 100)));
    assert_eq!(t.suivante(rang + 1).map(|e| e.1), Some(2));
}

/// SO_BINDTODEVICE (mesuré sous Linux 6.18, `interface-suite.txt` des
/// sondes) : deux écoutes du même port liées à lo et à eth0 coexistent, une
/// troisième non liée est refusée ; chacune ne voit que les connexions qui
/// arrivent par son interface ; une écoute liée passe avant une non liée.
#[test]
fn liees_a_une_interface() {
    const IF_LO: u32 = 1;
    const IF_ETH0: u32 = 2;
    const ICI: [u8; 4] = [10, 0, 2, 15];
    let mut t = table();
    t.lier(1, Lien { interface: IF_LO, ..lien(TOUT, 80) }, 10, 0).unwrap();
    t.ecouter(1).unwrap();
    t.lier(2, Lien { interface: IF_ETH0, ..lien(TOUT, 80) }, 20, 0).unwrap();
    t.ecouter(2).unwrap();
    assert_eq!(t.lier(3, lien(TOUT, 80), 30, 0), Err(Refus::Pris));
    assert_eq!(t.trouver(LO, 4000, LO, 80, IF_LO, &AUCUN), Some(Destinataire::Ecoute(10)));
    assert_eq!(t.trouver(ICI, 4000, ICI, 80, IF_ETH0, &AUCUN), Some(Destinataire::Ecoute(20)));
    assert_eq!(t.trouver(ICI, 4000, ICI, 80, 3, &AUCUN), None, "aucune ecoute pour une troisieme interface");
    // Une écoute non liée et une liée sur un port partagé (SO_REUSEPORT), dans
    // deux groupes (un groupe n'a qu'une interface) : la liée d'abord, par son
    // interface ; la non liée pour les autres.
    let mut t = table();
    let p = Lien { reuseport: true, ..lien(TOUT, 81) };
    t.lier(1, p, 10, 0).unwrap();
    t.ecouter(1).unwrap();
    t.lier(2, Lien { interface: IF_LO, ..p }, 20, 0).unwrap();
    t.ecouter(2).unwrap();
    assert_eq!(t.ecoute(LO, 81, IF_LO, &AUCUN), Some(20));
    assert_eq!(t.ecoute(ICI, 81, IF_ETH0, &AUCUN), Some(10));
    // SO_INCOMING_CPU : la non liée qui dit ce processeur égale la liée (3
    // contre 3) : la plus récente ; sinon, la liée.
    let dix = |&o: &u32| if o == 10 { 0 } else { -1 };
    let de_10 = Choix { processeur: &dix, ..AUCUN };
    assert_eq!(t.ecoute(LO, 81, IF_LO, &de_10), Some(20), "a egalite, la plus recente");
    t.redevenir_liee(1, TOUT);
    t.ecouter(1).unwrap();
    assert_eq!(t.ecoute(LO, 81, IF_LO, &de_10), Some(10), "a egalite, la plus recente : listen la met en tete");
    // Et même moins bien notée : la plus récente, en tête avec un groupe, rend sa
    // membre sans voir la liée (mesuré).
    assert_eq!(t.ecoute(LO, 81, IF_LO, &AUCUN), Some(10));
    // L'adresse avant la liaison : une écoute de l'adresse exacte, non liée,
    // passe avant une de 0.0.0.0 liée.
    t.lier(3, Lien { adresse: LO, ..p }, 30, 0).unwrap();
    t.ecouter(3).unwrap();
    assert_eq!(t.ecoute(LO, 81, IF_LO, &AUCUN), Some(30));
    // La fille est liée comme son écoute : elle ne voit que son interface,
    // son TIME_WAIT aussi.
    let fille = Lien { sorte: Sorte::Connectee, adresse: LO, distante: LO, port_distant: 5000, interface: IF_LO, ..p };
    t.ajouter_fille(4, fille, 40).unwrap();
    assert_eq!(t.trouver(LO, 5000, LO, 81, IF_LO, &AUCUN), Some(Destinataire::Connexion(40)));
    assert_eq!(t.trouver(LO, 5000, LO, 81, IF_ETH0, &AUCUN), Some(Destinataire::Ecoute(30)), "par eth0 : pas la fille, l'ecoute non liee");
    t.temps_attente(4, 41);
    assert_eq!(t.trouver(LO, 5000, LO, 81, IF_LO, &AUCUN), Some(Destinataire::TempsAttente(41)));
    assert_eq!(t.trouver(LO, 5000, LO, 81, IF_ETH0, &AUCUN), Some(Destinataire::Ecoute(30)));
    // Le quadruplet d'un `connect` (`__inet_check_established`) : une entrée
    // liée ailleurs ne le prend pas ; une entrée non liée le prend toujours.
    let mut t = table();
    let c = Lien { interface: IF_LO, ..lien(TOUT, 0) };
    let port = t.connecter(1, LO, ICI, 80, c, 1, 0, 0, |_, _| false).unwrap();
    let liee = |n: u64, interface| {
        let mut l = lien(TOUT, port);
        l.interface = interface;
        (n, l)
    };
    let lier = |t: &mut Table<u32, u32>, (n, l): (u64, Lien)| {
        t.lier(n, Lien { reuseaddr: true, ..l }, n as u32, 0).unwrap();
        t.connecter(n, LO, ICI, 80, l, n as u32, 0, 0, |_, _| false)
    };
    t.reutiliser(1, true, false);
    assert_eq!(lier(&mut t, liee(2, IF_ETH0)), Ok(port), "liee ailleurs : quadruplet libre");
    assert_eq!(lier(&mut t, liee(3, 0)), Ok(port), "non liee : ne voit pas les liees");
    assert_eq!(lier(&mut t, liee(4, IF_ETH0)), Err(Refus::Pris), "la non liee (3) le prend");
}

/// Un `connect` reprend une entrée de TIME_WAIT du même quadruplet, si la
/// règle (`Attente::reprise`) le dit : elle sait si le port vient de `bind`.
#[test]
fn reprise_d_un_time_wait() {
    let mut t = Table::<u32>::new(10, || 1).unwrap();
    // Un port de `connect`.
    let p = t.connecter(1, LO, LO, 80, lien(LO, 0), 1, 0, 0, |_, _| false).unwrap();
    t.temps_attente(1, 100);
    // Refusée, le quadruplet reste pris : ce port-là est sauté.
    let q = t.connecter(2, LO, LO, 80, lien(LO, 0), 2, 0, 0, |n, lie| {
        assert_eq!((n, lie), (100, false));
        false
    }).unwrap();
    assert_ne!(p, q);
    t.retirer(2);
    // Acceptée : le même port, et l'entrée disparaît. (Le décalage ramène le
    // départ du balayage sur ce port : la perturbation a avancé deux fois de
    // 2, l'indice du port trouvé, 0, plus un pas.)
    let retour = ((EPHEMERE_MAX as u64 - EPHEMERE_MIN as u64 + 1) & !1) - 4;
    let r = t.connecter(3, LO, LO, 80, lien(LO, 0), 3, retour << 32, 0, |n, _| n == 100).unwrap();
    assert_eq!(r, p);
    assert_eq!(t.nombre_temps_attente(), 0);
    // Un port lié par `bind` : refusée, EADDRNOTAVAIL ; acceptée, le port reste.
    let mut t = Table::<u32>::new(10, || 1).unwrap();
    let mut l = lien(LO, 5000);
    l.reuseaddr = true;
    t.lier(1, l, 1, 0).unwrap();
    t.connecter(1, LO, LO, 80, l, 1, 0, 0, |_, _| false).unwrap();
    t.temps_attente(1, 100);
    t.lier(2, l, 2, 0).unwrap();
    assert_eq!(t.connecter(2, LO, LO, 80, l, 2, 0, 0, |n, lie| {
        assert_eq!((n, lie), (100, true));
        false
    }), Err(Refus::Pris));
    assert_eq!(t.connecter(2, LO, LO, 80, l, 2, 0, 0, |_, _| true), Ok(5000));
    assert_eq!(t.nombre_temps_attente(), 0);
}

/// Une connexion morte dont le port vient de `bind` : son quadruplet est libre, son port non ;
/// elle ne repasse pas par les conflits, même à côté de son écoute.
#[test]
fn une_morte_garde_son_port() {
    let mut t = table();
    let mut l = lien(LO, 8080);
    l.reuseaddr = false;
    assert_eq!(t.lier(1, l, 1, 0), Ok(8080));
    t.ecouter(1).unwrap();
    let fille = Lien { sorte: Sorte::Connectee, distante: [10, 0, 2, 2], port_distant: 40000, ..l };
    t.ajouter_fille(2, fille, 2).unwrap();
    assert_eq!(t.trouver([10, 0, 2, 2], 40000, LO, 8080, 1, &AUCUN), Some(Destinataire::Connexion(2)));
    t.redevenir_liee(2, LO);
    assert_eq!(t.lien(2).map(|x| (x.sorte, x.distante, x.port_distant)), Some((Sorte::Liee, TOUT, 0)));
    // Le segment suivant du même client va à l'écoute.
    assert_eq!(t.trouver([10, 0, 2, 2], 40000, LO, 8080, 1, &AUCUN), Some(Destinataire::Ecoute(1)));
    t.retirer(1);
    // L'écoute partie, le port reste pris par elle.
    assert_eq!(t.lier(3, lien(LO, 8080), 3, 0), Err(Refus::Pris));
    t.retirer(2);
    assert_eq!(t.lier(3, lien(LO, 8080), 3, 0), Ok(8080));
}

/// IP_LOCAL_PORT_RANGE : `bind(0)` y prend l'impair, puis le pair ;
/// `connect` y prend chaque port, de un en un, sans parité.
#[test]
fn plage_d_une_socket() {
    let plage = 40000 | 40001 << 16;
    let mut t = table();
    let l = Lien { plage, ..lien(TOUT, 0) };
    assert_eq!(t.lier(1, l, 1, 0x1234_5678), Ok(40001));
    assert_eq!(t.lier(2, l, 2, 0x8765_4321), Ok(40000));
    assert_eq!(t.lier(3, l, 3, 7), Err(Refus::Pris));
    let mut t = table();
    let a = t.connecter(1, LO, LO, 80, Lien { plage, ..lien(LO, 0) }, 1, 0x1234_5678_9abc, 3, |_, _| false).unwrap();
    let b = t.connecter(2, LO, LO, 80, Lien { plage, ..lien(LO, 0) }, 2, 0x1234_5678_9abc, 5, |_, _| false).unwrap();
    assert!(a != b && (40000..=40001).contains(&a) && (40000..=40001).contains(&b), "{} {}", a, b);
    assert_eq!(t.connecter(3, LO, LO, 80, Lien { plage, ..lien(LO, 0) }, 3, 0x1234_5678_9abc, 7, |_, _| false), Err(Refus::Pris));
}

/// SO_REUSEADDR : `bind(0)` cherche d'abord dans la moitié basse de la
/// plage (`attempt_half`), puis dans la haute ; quatre ports se coupent en
/// deux, trois non.
#[test]
fn bind_avec_reuseaddr() {
    let mut t = table();
    for n in 1..=10u64 {
        let port = t.lier(n, Lien { reuseaddr: true, ..lien(LO, 0) }, n as u32, (n * 7919) as u32).unwrap();
        assert!(port % 2 == 1 && (EPHEMERE_MIN..32768 + 14116).contains(&port), "{}", port);
    }
    let mut t = table();
    let l = Lien { reuseaddr: true, plage: 40000 | 40003 << 16, ..lien(LO, 0) };
    let ports: Vec<u16> = (1..=4u64).map(|n| t.lier(n, l, n as u32, 0xffff_ffff).unwrap()).collect();
    assert_eq!(ports, [40001, 40000, 40003, 40002]);
    assert_eq!(t.lier(5, l, 5, 0), Err(Refus::Pris));
    let mut t = table();
    let l = Lien { reuseaddr: true, plage: 40000 | 40002 << 16, ..lien(LO, 0) };
    assert_eq!(t.lier(1, l, 1, 0), Ok(40001));
    assert_eq!(t.lier(2, l, 2, 0), Ok(40000));
    assert_eq!(t.lier(3, l, 3, 0), Err(Refus::Pris), "le dernier d'une plage impaire n'est pas pris");
}

/// Un groupe d'écoutes : l'ordre de `listen`, le programme et son index, le
/// départ d'une écoute, les refus (mesurés).
#[test]
fn groupe_d_ecoutes() {
    let mut t = table();
    let p = Lien { reuseport: true, ..lien(LO, 90) };
    // Un programme posé sur une socket liée (pas encore dans la table de
    // Linux) : un groupe à elle, que `listen` garde.
    t.lier(1, p, 10, 0).unwrap();
    assert_eq!(t.attacher_programme(1, 2, false, -1), Err(RefusDeGroupe::Invalide), "sans SO_REUSEPORT");
    assert_eq!(t.attacher_programme(1, 2, true, -1), Ok(None));
    for k in 1..=3 {
        if k > 1 {
            t.lier(k, p, 10 * k as u32, 0).unwrap();
        }
        assert_eq!(t.ecouter(k), Ok(()));
    }
    assert_eq!(t.ecoute(LO, 90, 1, &PROGRAMME), Some(30));
    for k in 0..3 {
        t.attacher_programme(2, k, true, -1).unwrap();
        assert_eq!(t.ecoute(LO, 90, 1, &PROGRAMME), Some(10 * (k + 1)));
    }
    // Une 4e, liée au port du groupe : permis ; son groupe à elle (un programme),
    // puis `listen` : EADDRINUSE. Un groupe avant `bind` : EADDRINUSE au `bind`.
    t.lier(4, p, 40, 0).unwrap();
    t.attacher_programme(4, 0, true, -1).unwrap();
    assert_eq!(t.ecouter(4), Err(Refus::Pris));
    t.retirer(4);
    t.detruire(4);
    t.attacher_programme(5, 0, true, -1).unwrap();
    assert_eq!(t.lier(5, p, 50, 0), Err(Refus::Pris));
    t.detruire(5);
    // La 1 cesse d'écouter : la 3 prend sa place.
    t.redevenir_liee(1, LO);
    t.attacher_programme(2, 0, true, -1).unwrap();
    assert_eq!(t.ecoute(LO, 90, 1, &PROGRAMME), Some(30));
    assert_eq!(t.detacher_programme(1, true), Err(RefusDeGroupe::Absent), "hors du groupe");
    // SO_BINDTODEVICE ne fait pas quitter le groupe (pas de `rehash` pour TCP) :
    // l'index 1 du groupe [3, 2] rend la 2 ; sortie, la 3 l'emporterait seule
    // (la plus récente, et liée à l'interface d'arrivée).
    t.attacher_programme(2, 1, true, -1).unwrap();
    t.changer_interface(3, 1);
    assert_eq!(t.ecoute(LO, 90, 1, &PROGRAMME), Some(20));
    // Fermée : elle quitte son groupe (restée, elle en retirerait le programme).
    t.retirer(3);
    assert_eq!(t.detacher_programme(3, true), Err(RefusDeGroupe::Absent));
    assert_eq!(t.ecoute(LO, 90, 1, &PROGRAMME), Some(20));
    // Une écoute sans groupe (SO_REUSEPORT après `listen`) : EINVAL ; une autre
    // la rejoint, et un groupe est fait pour elle.
    let mut t = table();
    t.lier(1, lien(LO, 91), 10, 0).unwrap();
    t.ecouter(1).unwrap();
    t.reutiliser(1, false, true);
    assert_eq!(t.attacher_programme(1, 1, true, -1), Err(RefusDeGroupe::Invalide));
    t.lier(2, Lien { reuseport: true, ..lien(LO, 91) }, 20, 0).unwrap();
    t.ecouter(2).unwrap();
    assert_eq!(t.attacher_programme(1, 1, true, -1), Ok(None));
    assert_eq!(t.ecoute(LO, 91, 1, &PROGRAMME), Some(20));
    // Une connexion : dans la table, sans groupe ; avec le sien d'avant
    // `connect`, gardé jusqu'à sa destruction.
    let c = Lien { sorte: Sorte::Connectee, distante: LO, port_distant: 91, ..lien(LO, 92) };
    t.ajouter_fille(3, c, 30).unwrap();
    assert_eq!(t.attacher_programme(3, 0, true, -1), Err(RefusDeGroupe::Invalide));
    t.attacher_programme(4, 0, true, -1).unwrap();
    t.ajouter_fille(4, Lien { port: 93, ..c }, 40).unwrap();
    t.retirer(4);
    assert_eq!(t.detacher_programme(4, true), Ok(0));
    t.detruire(4);
    assert_eq!(t.attacher_programme(4, 0, true, -1), Ok(None), "detruite : un groupe neuf");
}

/// La note du dernier cookie envoyé (`synq_overflow_ts`) : celle du groupe, que toutes ses membres se
/// partagent (l'ACK d'un cookie peut tomber sur une autre que son SYN) ; sans groupe, celle de
/// l'écoute, que garde le noyau (faux ici : rien à noter).
#[test]
fn le_groupe_partage_sa_note_de_debordement() {
    const S: u64 = 1_000_000_000;
    let mut t = table();
    let p = Lien { reuseport: true, ..lien(LO, 95) };
    for k in 1..=2 {
        t.lier(k, p, 10 * k as u32, 0).unwrap();
        t.ecouter(k).unwrap();
    }
    assert_eq!((t.debordement(1), t.debordement(2)), (Some(None), Some(None)), "un groupe, sans cookie encore");
    assert!(t.noter_debordement(1, 5 * S));
    assert_eq!(t.debordement(2), Some(Some(5 * S)), "la 2 lit ce que la 1 a noté");
    // Une écoute sans SO_REUSEPORT n'a pas de groupe : la note est la sienne.
    t.lier(3, lien(LO, 96), 30, 0).unwrap();
    t.ecouter(3).unwrap();
    assert_eq!(t.debordement(3), None);
    assert!(!t.noter_debordement(3, 6 * S));
    // Une membre qui entre prend la note du groupe, une qui part la laisse.
    t.lier(4, p, 40, 0).unwrap();
    t.ecouter(4).unwrap();
    assert_eq!(t.debordement(4), Some(Some(5 * S)));
    t.retirer(1);
    assert_eq!(t.debordement(2), Some(Some(5 * S)));
}
