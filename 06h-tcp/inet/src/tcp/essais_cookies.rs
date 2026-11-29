//! Les SYN cookies, côté connexion (`poser_cookie_syn`, `depuis_cookie`, `syn_ack_parti`) : le
//! SYN-ACK d'un cookie et la fille qui naît de l'ACK qui le rend, bout à bout, comme le noyau les
//! enchaîne. Les valeurs attendues sont celles que Linux 6.18.33 a données à la mesure, pas
//! celles de notre code.

use super::essais::*;
use super::*;
use crate::cookies::{self, OptionsCachees, Quadruplet};

const CLES: [crypto::siphash::Cle; 2] = [[0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210], [0x1111_2222_3333_4444, 0x5555_6666_7777_8888]];
/// Notre décalage d'horodatages pour ce quadruplet (`secure_tcp_seq_and_ts_off`).
const DECALAGE: u32 = 0x1234_5678;
const SYN_SEQ: u32 = 1000;
/// Le TSval du client dans son SYN, et dans son ACK.
const TSVAL_SYN: u32 = 500;
const TSVAL_ACK: u32 = 520;

fn quadruplet() -> Quadruplet {
    Quadruplet { distante: [10, 0, 2, 15], locale: [10, 0, 2, 100], port_distant: 40000, port_local: 80 }
}

/// Le SYN d'un client : son MSS, son échelle, SACK, ses horodatages.
fn syn(mss: u16, echelle: Option<u8>, sack: bool, ts: bool) -> Tcp {
    Tcp {
        source: 40000, destination: 80, seq: SYN_SEQ, drapeaux: tcp::SYN, fenetre: 65535,
        options: tcp::Options { mss: Some(mss), echelle, sack_permis: sack, horodatage: ts.then_some((TSVAL_SYN, 0)), ..tcp::Options::default() },
        ..Tcp::default()
    }
}

/// Ce que le noyau fait d'un SYN que la file ne peut pas garder : un SYN-ACK sans état, d'une `Tcb`
/// éphémère de numéro initial le cookie ; lui en fait la réponse.
fn syn_ack_du_cookie(s: &Tcp, heure: u64) -> Tcp {
    let (indice, _) = cookies::arrondir_mss(s.options.mss.unwrap_or(536));
    let cookie = cookies::numero(&CLES, &quadruplet(), s.seq, indice, heure);
    let mut c: C = Tcb::depuis_syn(&MIB, s, cookie, 65_483, 131_072, 1 << 22, 8);
    c.poser_cookie_syn();
    c.decalage_horodatages(DECALAGE);
    let mut sortis = Vec::new();
    c.emettre(heure, |s| sortis.push(s.entete));
    assert_eq!(sortis.len(), 1, "un seul SYN-ACK");
    sortis[0]
}

/// Le dernier ACK du client : il rend le numéro du cookie et, s'il a des horodatages, notre TSval
/// en TSecr.
fn ack_du_client(synack: &Tcp, ts: bool) -> Tcp {
    Tcp {
        source: 40000, destination: 80, seq: SYN_SEQ + 1, ack: synack.seq.wrapping_add(1), drapeaux: tcp::ACK, fenetre: 65535,
        options: tcp::Options { horodatage: ts.then(|| (TSVAL_ACK, synack.options.horodatage.map_or(0, |(v, _)| v))), ..tcp::Options::default() },
        ..Tcp::default()
    }
}

fn heritage() -> Heritage {
    Heritage {
        rcvbuf: 131_072, sndbuf: 1 << 22, rcvbuf_fixe: false, sndbuf_fixe: false, mss_utilisateur: 0, mss_route: 1460,
        reglages: Reglages::DEFAUT, controle: Controle::DEFAUT, txrehash: true, rcvlowat: 1, pacing_max: PACING_MAX,
        rythme_interne: false, ping_pong: false,
    }
}

/// Ce que le noyau fait d'un ACK : il le décode (`cookies::verifier`, TSecr moins notre décalage), fait
/// naître la fille (`depuis_cookie`, `syn_ack_parti`), et lui donne cet ACK. Rend la fille, et le MSS
/// du cookie.
fn fille_de_l_ack(ack: &Tcp, heure: u64) -> (C, u16) {
    let mss = cookies::verifier(&CLES, &quadruplet(), ack.ack.wrapping_sub(1), ack.seq.wrapping_sub(1), heure).expect("un cookie valide");
    let cachees = cookies::options_de_l_ack(ack.options.horodatage, DECALAGE);
    let mut f: C = Tcb::depuis_cookie(&MIB, ack, mss, cachees, 65_483, 131_072, 1 << 22, 8);
    f.decalage_horodatages(DECALAGE);
    f.syn_ack_parti();
    f.recevoir_fille(ack, octets(0, 0), heure, &heritage());
    (f, mss)
}

#[test]
fn le_tsval_d_un_cookie_cache_l_echelle_et_sack() {
    // Un client de 1460, échelle 7, SACK, horodatages : 7000 ms d'horloge, soit 6976 (109 x 64) et les
    // 6 bits d'options : 7 (échelle) + 16 (SACK) = 23 : 6999, qui ne dépasse pas l'horloge.
    let s = syn(1460, Some(7), true, true);
    let r = syn_ack_du_cookie(&s, HEURE);
    let (val, ecr) = r.options.horodatage.expect("des horodatages");
    assert_eq!(val.wrapping_sub(DECALAGE), 6999, "l'horloge, ses 6 bits bas remplacés par les options");
    assert_eq!(ecr, TSVAL_SYN, "l'écho du TSval du client");
    assert_eq!(cookies::options_cachees(val.wrapping_sub(DECALAGE)), OptionsCachees { echelle: Some(7), sack: true, ecn: false });
    // Le SYN-ACK offre tout ce que fait une demande ordinaire : notre MSS, SACK, notre échelle.
    assert_eq!((r.options.mss, r.options.sack_permis, r.options.echelle), (Some(65_483), true, Some(8)));
    // Le numéro de séquence est le cookie : l'ACK le rendra.
    assert_eq!(cookies::verifier(&CLES, &quadruplet(), r.seq, SYN_SEQ, HEURE), Some(1460));
    // Un TSval qui dépasse l'horloge recule de 64 : jamais au-delà (les suivants partent d'elle).
    // 7040 ms (= 110 x 64) : 7040 | 23 = 7063 > 7040 : 6999 ; 7100 ms : 7063 ne la dépasse pas.
    let r = syn_ack_du_cookie(&s, 7_040 * MS);
    assert_eq!(r.options.horodatage.unwrap().0.wrapping_sub(DECALAGE), 6999);
    let r = syn_ack_du_cookie(&s, 7_100 * MS);
    assert_eq!(r.options.horodatage.unwrap().0.wrapping_sub(DECALAGE), 7063);
}

#[test]
fn sans_horodatage_le_syn_ack_d_un_cookie_n_offre_que_le_mss() {
    // Mesuré : sans horodatages le cookie n'a où cacher ni l'échelle ni SACK, et le SYN-ACK ne
    // les offre pas ; le MSS du client reste : il est dans le cookie.
    let r = syn_ack_du_cookie(&syn(1300, Some(7), true, false), HEURE);
    assert_eq!((r.options.mss, r.options.sack_permis, r.options.echelle, r.options.horodatage), (Some(65_483), false, None, None));
    assert_eq!(cookies::verifier(&CLES, &quadruplet(), r.seq, SYN_SEQ, HEURE), Some(1300));
    // Sans échelle, la fenêtre du SYN-ACK est celle d'un MSS plein, pas de la place du tampon.
    assert!(r.fenetre as u32 >= 65_483 && r.fenetre as u32 <= 65_535);
}

#[test]
fn la_fille_d_un_cookie_s_etablit_avec_les_options_du_syn() {
    let s = syn(1460, Some(7), true, true);
    let r = syn_ack_du_cookie(&s, HEURE);
    let ack = ack_du_client(&r, true);
    let (f, mss) = fille_de_l_ack(&ack, HEURE + 20 * MS);
    assert_eq!(mss, 1460);
    assert_eq!(f.etat(), Etat::Etablie);
    // Les options que le TSecr a redites : échelle du client, SACK, horodatages ; TCP_MAXSEG de la
    // fille : 1460 de la table moins 12 d'horodatages (mesuré : 1448 ; une ordinaire, 32768 sur lo).
    assert_eq!((f.echelle_envoi, f.echelle_ok, f.sack_ok, f.ts.is_some()), (7, true, true, true));
    assert_eq!(f.mss(), 1448);
    // Les numéros : notre SYN-ACK (le cookie) est acquitté, le SYN du client l'est de notre côté.
    let (una, nxt, rcv) = f.numeros();
    assert_eq!((una, nxt, rcv), (r.seq.wrapping_add(1), r.seq.wrapping_add(1), SYN_SEQ + 1));
    // Mesuré : rcv_space 64240 (44 x 1460, arrondi sur le MSS du client) et pas sur notre MSS.
    assert_eq!(f.rcv_wnd % 1460, 0, "la fenêtre s'arrondit sur le MSS du cookie");
    assert!(f.rcv_wnd >= 1460 && f.rcv_wnd <= f.espace_plein() as u32);
    // La fenêtre que dit son ACK, avec l'échelle du client : 65535 << 7.
    assert_eq!(f.snd_wnd, 65_535 << 7);
    // Personne n'a chronométré le SYN-ACK : le RTT vient de TSecr (notre TSval arrondi à 64 ms par
    // le bas) : 6999 ms pour un ACK à 7020 : 21 ms (0 à 63 de trop, comme Linux).
    assert!(f.rtt.mesure());
    assert_eq!(f.rtt.srtt(), 21 * MS);
}

#[test]
fn la_fille_d_un_cookie_sans_horodatage_n_a_ni_echelle_ni_sack() {
    // Mesuré : MSS 1300, options 0, fenêtre de 50 x 1300 = 65000, SYN-ACK de MSS seul.
    let s = syn(1300, Some(7), true, false);
    let r = syn_ack_du_cookie(&s, HEURE);
    let ack = ack_du_client(&r, false);
    let (f, mss) = fille_de_l_ack(&ack, HEURE + 20 * MS);
    assert_eq!(mss, 1300);
    assert_eq!(f.etat(), Etat::Etablie);
    assert_eq!((f.echelle_envoi, f.echelle_ok, f.sack_ok, f.ts.is_some()), (0, false, false, false));
    assert_eq!(f.mss(), 1300);
    assert_eq!(f.rcv_wnd % 1300, 0);
    assert_eq!(f.snd_wnd, 65_535);
    // Pas d'horodatages : rien à mesurer (Linux : rtt 0).
    assert!(!f.rtt.mesure());
}

#[test]
fn un_syn_sans_option_donne_un_cookie_de_536() {
    // Mesuré : sans option, le MSS du cookie est la première entrée de la table, 536 ;
    // la fenêtre de la fille, 122 x 536 = 65392, plafond sans échelle.
    let s = Tcp { options: tcp::Options::default(), ..syn(0, None, false, false) };
    let r = syn_ack_du_cookie(&s, HEURE);
    let ack = ack_du_client(&r, false);
    let (f, mss) = fille_de_l_ack(&ack, HEURE + MS);
    assert_eq!(mss, 536);
    assert_eq!(f.etat(), Etat::Etablie);
    assert_eq!((f.rcv_wnd % 536, f.mss(), f.echelle_ok, f.sack_ok), (0, 536, false, false));
}

#[test]
fn la_fille_d_un_cookie_ne_garde_rien_d_un_syn_ack_qu_elle_n_a_pas_envoye() {
    let s = syn(1460, Some(7), true, true);
    let r = syn_ack_du_cookie(&s, HEURE);
    let ack = ack_du_client(&r, true);
    let mss = cookies::verifier(&CLES, &quadruplet(), ack.ack.wrapping_sub(1), ack.seq.wrapping_sub(1), HEURE).unwrap();
    let cachees = cookies::options_cachees(ack.options.horodatage.unwrap().1.wrapping_sub(DECALAGE));
    let mut f: C = Tcb::depuis_cookie(&MIB, &ack, mss, cachees, 65_483, 131_072, 1 << 22, 8);
    f.decalage_horodatages(DECALAGE);
    f.syn_ack_parti();
    // En SYN_RECEIVED, le SYN-ACK « parti » : rien à émettre, aucun minuteur (Linux : `reqsk_free`
    // après l'envoi), ni heure d'envoi à mesurer, ni TSval de SYN-ACK que le TSecr devrait redire.
    assert_eq!(f.etat(), Etat::SynRecu);
    assert!(!f.syn_du && f.t_xmit.is_none() && f.syn_envoi.is_none() && f.ts_synack.is_none());
    let mut sortis = 0;
    f.emettre(HEURE, |_| sortis += 1);
    assert_eq!(sortis, 0, "rien à émettre avant l'ACK");
    assert_eq!((f.numeros().0, f.numeros().1), (r.seq, r.seq.wrapping_add(1)));
    // L'ACK la fait naître, sans TCP_DEFER_ACCEPT (le noyau le laisse à 0 pour un cookie) : même un
    // ACK sans donnée.
    f.recevoir_fille(&ack, octets(0, 0), HEURE + MS, &heritage());
    assert_eq!(f.etat(), Etat::Etablie);
}

#[test]
fn le_tsecr_nul_d_un_ack_se_decode_sans_decalage() {
    // `cookie_v4_check` ne retire notre décalage que d'un TSecr non nul : un ACK à TSecr 0 est décodé
    // tel quel : aucun bit d'option, mais l'échelle 0 (et pas « absente »), et pas de SACK. Retirer le
    // décalage d'un zéro donnerait autre chose (`0 - DECALAGE`), que la règle écarte.
    let nul = cookies::options_de_l_ack(Some((5, 0)), DECALAGE);
    assert_eq!(nul, OptionsCachees { echelle: Some(0), sack: false, ecn: false });
    assert_ne!(nul, cookies::options_cachees(0u32.wrapping_sub(DECALAGE)), "le décalage n'est pas retiré d'un zéro");
    // Non nul : décalage retiré ; sans horodatage : rien ne se redit.
    let val = cookies::options_cachees(0x1234_5670 | 7); // échelle 7 dans ses bits bas
    assert_eq!(cookies::options_de_l_ack(Some((5, (0x1234_5670u32 | 7).wrapping_add(DECALAGE))), DECALAGE), val);
    assert_eq!(cookies::options_de_l_ack(None, DECALAGE), OptionsCachees::default());
}
