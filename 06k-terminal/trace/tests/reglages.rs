//! `/etc/trace`, lu sur l'hôte : ce qui est accepté, et pourquoi le reste
//! ne l'est pas.

use trace::anneau::{Geometrie, Plein};
use trace::evenement::{self, Famille};
use trace::reglages::Reglages;

fn lire(texte: &str) -> Result<Reglages, String> {
    Reglages::lire(texte.as_bytes()).map_err(|f| f.to_string())
}

#[test]
fn un_fichier_sans_reglage_allume_tout() {
    let tout = Reglages { masque: Famille::MASQUE, blocs: 4, plein: Plein::Ecraser };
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
    };
    for texte in [
        "familles appels verrous\nblocs 2\nplein s-arreter\n",
        "plein s-arreter # garder le début\n\tblocs\t2\n\nfamilles verrous  appels verrous",
        "blocs 2\r\nfamilles appels verrous\r\nplein s-arreter\r\n",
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
                let r = Reglages { masque, blocs, plein };
                assert_eq!(lire(&r.to_string().replace(", ", "\n")), Ok(r), "{r}");
                assert!(Geometrie::new(evenement::MOTS, r.blocs, r.plein).is_some(), "un anneau impossible");
            }
        }
    }
}

#[test]
fn une_faute_est_dite_avec_sa_ligne() {
    for (texte, attendu) in [
        ("blocs 1\nfamiles appels\n", "ligne 2 : reglage inconnu \"familes\" (il y a familles blocs plein)"),
        ("blocs 1\n# ...\nblocs 2\n", "ligne 3 : blocs deja regle plus haut"),
        ("blocs\n", "ligne 1 : blocs : sans valeur (1, 2 ou 4)"),
        ("blocs 3\n", "ligne 1 : blocs : \"3\" n'est pas attendu ici (1, 2 ou 4)"),
        ("blocs 1 2\n", "ligne 1 : blocs : \"2\" n'est pas attendu ici (1, 2 ou 4)"),
        ("plein déborder", "ligne 1 : plein : \"d\\u{e9}border\" n'est pas attendu ici (ecraser ou s-arreter)"),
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
