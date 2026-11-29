//! Les SYN cookies (cookies.rs) : le cookie qu'un ACK rend, son âge, sa table de MSS, les options
//! cachées dans l'horodatage, la règle de la file, la note du débordement. Les valeurs mesurées sous
//! Linux 6.18.33 : la table 536 / 1300 / 1440 / 1460, deux minutes de validité, 6 bits d'options
//! dans TSval.

use inet::cookies::*;

const CLES: [[u64; 2]; 2] = [[0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210], [0x1111_2222_3333_4444, 0x5555_6666_7777_8888]];

fn q() -> Quadruplet {
    Quadruplet { distante: [10, 0, 2, 15], locale: [10, 0, 2, 100], port_distant: 51234, port_local: 8080 }
}

#[test]
fn la_table_arrondit_vers_le_bas() {
    // Un MSS tombe sur la plus grande valeur de la table qui ne le dépasse pas, 536 au moins.
    for (mss, indice, arrondi) in [
        (0, 0, 536), (88, 0, 536), (535, 0, 536), (536, 0, 536), (1299, 0, 536), (1300, 1, 1300), (1439, 1, 1300),
        (1440, 2, 1440), (1459, 2, 1440), (1460, 3, 1460), (9000, 3, 1460), (65495, 3, 1460),
    ] {
        assert_eq!(arrondir_mss(mss), (indice, arrondi), "mss {mss}");
    }
}

#[test]
fn un_cookie_rend_son_mss() {
    let maintenant = 7 * MINUTE + 12_345;
    for (indice, mss) in TABLE_MSS.iter().enumerate() {
        let cookie = numero(&CLES, &q(), 0xdead_beef, indice as u32, maintenant);
        // L'ACK acquitte cookie + 1, et son numéro est celui du SYN + 1 : `verifier` reçoit les deux moins 1.
        assert_eq!(verifier(&CLES, &q(), cookie, 0xdead_beef, maintenant), Some(*mss));
    }
}

#[test]
fn un_cookie_vieillit_en_deux_minutes() {
    // Fait à la minute 10 : valable à la minute 10 et à la 11, plus à la 12 (`MAX_SYNCOOKIE_AGE` 2 :
    // `diff >= 2` est refusé).
    let debut = 10 * MINUTE + 59 * 1_000_000_000;
    let cookie = numero(&CLES, &q(), 1, 3, debut);
    assert_eq!(verifier(&CLES, &q(), cookie, 1, debut), Some(1460));
    assert_eq!(verifier(&CLES, &q(), cookie, 1, 11 * MINUTE + 1), Some(1460));
    assert_eq!(verifier(&CLES, &q(), cookie, 1, 12 * MINUTE), None);
    assert_eq!(verifier(&CLES, &q(), cookie, 1, 200 * MINUTE), None);
    // Un cookie du futur (l'horloge ne recule pas, mais un test le fait) : refusé aussi.
    assert_eq!(verifier(&CLES, &q(), cookie, 1, 9 * MINUTE), None);
}

#[test]
fn un_cookie_ne_va_qu_a_son_quadruplet() {
    let maintenant = 5 * MINUTE;
    let cookie = numero(&CLES, &q(), 77, 2, maintenant);
    assert_eq!(verifier(&CLES, &q(), cookie, 77, maintenant), Some(1440));
    // Un autre numéro de SYN, un autre port, une autre adresse, d'autres clés : rien. (Le numéro du client
    // s'ajoute au cookie sans être haché : un numéro décalé de 1 décale l'indice du MSS de 1, et tombe dans
    // la table, comme chez Linux ; le haché du quadruplet, lui, protège de tout le reste.)
    assert_eq!(verifier(&CLES, &q(), cookie, 78, maintenant), Some(1300));
    assert_eq!(verifier(&CLES, &q(), cookie, 77 + 1000, maintenant), None);
    for autre in [
        Quadruplet { port_distant: 51235, ..q() }, Quadruplet { port_local: 8081, ..q() },
        Quadruplet { distante: [10, 0, 2, 16], ..q() }, Quadruplet { locale: [10, 0, 2, 101], ..q() },
    ] {
        assert_eq!(verifier(&CLES, &autre, cookie, 77, maintenant), None, "{autre:?}");
    }
    assert_eq!(verifier(&[CLES[1], CLES[0]], &q(), cookie, 77, maintenant), None);
}

#[test]
fn un_faux_cookie_passe_rarement() {
    // Un cookie au hasard n'a qu'une chance sur 2^22 de tomber dans la table (4 indices sur 2^24) et d'avoir
    // un âge valable (2 sur 256) : sur 20 000 essais, aucun (déterministe : la suite est fixée).
    let maintenant = 33 * MINUTE;
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut passes = 0;
    for _ in 0..20_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if verifier(&CLES, &q(), x as u32, (x >> 32) as u32, maintenant).is_some() {
            passes += 1;
        }
    }
    assert_eq!(passes, 0);
}

#[test]
fn les_options_dans_l_horodatage() {
    let ms = 1_234_567;
    for echelle in [None, Some(0), Some(7), Some(14)] {
        for (sack, ecn) in [(false, false), (true, false), (false, true), (true, true)] {
            let o = OptionsCachees { echelle, sack, ecn };
            let t = tsval(o, ms);
            // Jamais au-delà de l'horloge, et à moins de 64 ms d'elle.
            assert!(t <= ms && ms - t < 64 + 64, "{t} pour {ms}");
            assert_eq!(options_cachees(t), o);
        }
    }
    // Les 6 bits bas de l'horloge sont remplacés : 63 devient les options.
    assert_eq!(tsval(OptionsCachees { echelle: Some(7), sack: true, ecn: false }, 64 * 100 + 63), 64 * 100 + 7 + 16);
    // Quand les options dépassent l'horloge, un pas de 64 de moins : 64 * 100 + 7 + 16 > 64 * 100 + 3.
    assert_eq!(tsval(OptionsCachees { echelle: Some(7), sack: true, ecn: false }, 64 * 100 + 3), 64 * 99 + 7 + 16);
    // Le tour des 32 bits ne change rien.
    let proche = tsval(OptionsCachees { echelle: Some(9), sack: false, ecn: false }, 5);
    assert_eq!(options_cachees(proche).echelle, Some(9));
}

#[test]
fn le_sort_d_un_syn() {
    // tcp_syncookies 0 : jamais ; 1 : file pleine ; 2 : toujours.
    assert_eq!(sort_du_syn(0, false), Sort::Demande);
    assert_eq!(sort_du_syn(0, true), Sort::Jeter);
    assert_eq!(sort_du_syn(1, false), Sort::Demande);
    assert_eq!(sort_du_syn(1, true), Sort::Cookie);
    assert_eq!(sort_du_syn(2, false), Sort::Cookie);
    assert_eq!(sort_du_syn(2, true), Sort::Cookie);
}

#[test]
fn la_note_du_debordement() {
    let mut d: Debordement = None;
    // Avant tout débordement, aucun ACK n'est un cookie (`tcp_synq_no_recent_overflow`).
    assert!(!debordement_recent(d, 5 * MINUTE));
    noter_debordement(&mut d, 5 * MINUTE);
    assert_eq!(d, Some(5 * MINUTE));
    // Une note par seconde au plus : la deuxième, dans la seconde, ne change rien.
    noter_debordement(&mut d, 5 * MINUTE + 999_999_999);
    assert_eq!(d, Some(5 * MINUTE));
    noter_debordement(&mut d, 5 * MINUTE + 1_000_000_001);
    assert_eq!(d, Some(5 * MINUTE + 1_000_000_001));
    // Deux minutes de validité après la note, une seconde de tolérance avant.
    let note = d.unwrap();
    assert!(debordement_recent(d, note));
    assert!(debordement_recent(d, note - 1_000_000_000));
    assert!(!debordement_recent(d, note - 1_000_000_001));
    assert!(debordement_recent(d, note + VALIDITE));
    assert!(!debordement_recent(d, note + VALIDITE + 1));
}
