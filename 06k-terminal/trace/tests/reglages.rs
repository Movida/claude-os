//! `/etc/trace`, lu sur l'hôte : ce qui est accepté, et pourquoi le reste
//! ne l'est pas.

use trace::anneau::{Geometrie, Plein};
use trace::evenement::{self, Famille};
use trace::pile;
use trace::reglages::Reglages;

fn lire(texte: &str) -> Result<Reglages, String> {
    Reglages::lire(texte.as_bytes()).map_err(|f| f.to_string())
}

#[test]
fn un_fichier_sans_reglage_allume_tout() {
    // Tous les événements ; les piles, jamais sans les demander.
    let tout = Reglages { masque: Famille::MASQUE, blocs: 4, plein: Plein::Ecraser, piles: None };
    for texte in ["", "\n\n", "# rien\n", "   # rien non plus", "familles toutes\nblocs 4\nplein ecraser\n"] {
        assert_eq!(lire(texte), Ok(tout), "{texte:?}");
    }
}

#[test]
fn chaque_reglage_se_lit_dans_n_importe_quel_ordre() {
    let voulu = Reglages {
        masque: Famille::Appels.bit() | Famille::Verrous.bit(),
        blocs: 2,
        plein: Plein::SArreter,
        piles: Some(997),
    };
    for texte in [
        "familles appels verrous\nblocs 2\nplein s-arreter\npiles 997\n",
        "plein s-arreter # garder le début\n\tblocs\t2\n piles 0997\n\nfamilles verrous  appels verrous",
        "piles 997\r\nblocs 2\r\nfamilles appels verrous\r\nplein s-arreter\r\n",
    ] {
        assert_eq!(lire(texte), Ok(voulu), "{texte:?}");
    }
}

#[test]
fn ce_que_dit_le_noyau_se_relit() {
    // Sa ligne d'allumage redit les réglages avec les mots du fichier, des
    // virgules au lieu des retours à la ligne.
    for masque in 1..=Famille::MASQUE {
        for blocs in [1, 2, 4] {
            for plein in [Plein::Ecraser, Plein::SArreter] {
                for piles in [None, Some(1), Some(997), Some(1_000_000)] {
                    let r = Reglages { masque, blocs, plein, piles };
                    assert_eq!(lire(&r.to_string().replace(", ", "\n")), Ok(r), "{r}");
                }
                for mots in [evenement::MOTS, pile::MOTS] {
                    assert!(Geometrie::new(mots, blocs, plein).is_some(), "un anneau impossible");
                }
            }
        }
    }
    assert_eq!(Reglages { piles: Some(997), ..Reglages::default() }.to_string(), "familles toutes, blocs 4, plein ecraser, piles 997");
}

#[test]
fn une_faute_est_dite_avec_sa_ligne() {
    for (texte, attendu) in [
        ("blocs 1\nfamiles appels\n", "ligne 2 : reglage inconnu \"familes\" (il y a familles blocs plein piles)"),
        ("blocs 1\n# ...\nblocs 2\n", "ligne 3 : blocs deja regle plus haut"),
        ("blocs\n", "ligne 1 : blocs : sans valeur (1, 2 ou 4)"),
        ("blocs 3\n", "ligne 1 : blocs : \"3\" n'est pas attendu ici (1, 2 ou 4)"),
        ("blocs 1 2\n", "ligne 1 : blocs : \"2\" n'est pas attendu ici (1, 2 ou 4)"),
        ("plein déborder", "ligne 1 : plein : \"d\\u{e9}border\" n'est pas attendu ici (ecraser ou s-arreter)"),
        ("piles\n", "ligne 1 : piles : sans valeur (combien par seconde, de 1 a 1000000)"),
        ("piles 0", "ligne 1 : piles : \"0\" n'est pas attendu ici (combien par seconde, de 1 a 1000000)"),
        ("piles 1000001", "ligne 1 : piles : \"1000001\" n'est pas attendu ici (combien par seconde, de 1 a 1000000)"),
        ("piles +997", "ligne 1 : piles : \"+997\" n'est pas attendu ici (combien par seconde, de 1 a 1000000)"),
        ("piles 997 Hz", "ligne 1 : piles : \"Hz\" n'est pas attendu ici (combien par seconde, de 1 a 1000000)"),
        ("piles 99999999999", "ligne 1 : piles : \"99999999999\" n'est pas attendu ici (combien par seconde, de 1 a 1000000)"),
        ("piles 997\npiles 997\n", "ligne 2 : piles deja regle plus haut"),
        (
            "familles appels disques",
            "ligne 1 : familles : \"disques\" n'est pas attendu ici (toutes, ou une liste : \
             appels bascules reveils interruptions softirqs fautes verrous)",
        ),
    ] {
        assert_eq!(lire(texte), Err(attendu.into()), "{texte:?}");
    }
    // Une seule famille refusée, et la liste entière l'est.
    assert!(lire("familles toutes rien").is_err());
    let binaire = Reglages::lire(b"blocs 1\n\nplein \xff\n").unwrap_err();
    assert_eq!(binaire.to_string(), "ligne 3 : pas du texte (UTF-8)");
}
