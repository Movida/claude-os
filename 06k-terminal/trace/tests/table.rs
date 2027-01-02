//! La table des piles : ce qui est codé se relit, la recherche trouve la
//! bonne ligne, et une table abîmée est refusée au lieu d'être crue.

use trace::table::{Base, CADRE_IRET, Cadre, Erreur, MAGIE, MOTS_ENTETE, Regle, Table, VERSION, coder_entete, coder_ligne};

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

const BASE: u64 = 0xffff_ffff_8010_0000;

fn rsp(haut: u32, rbp: Option<u32>) -> Regle {
    Regle::Appel(Cadre { base: Base::Rsp, haut, rbp })
}

fn table(lignes: &[(u32, Regle)]) -> Vec<u64> {
    let mut mots = coder_entete(BASE, lignes.len() as u32).to_vec();
    mots.extend(lignes.iter().map(|&(a, r)| coder_ligne(a, r).expect("une regle codable")));
    mots
}

#[test]
fn une_regle_se_relit_telle_qu_elle_a_ete_codee() {
    let mut regles = vec![Regle::Inconnue, Regle::Racine];
    for base in [Base::Rsp, Base::Rbp] {
        for haut in [40, 41, 48, 60, 4096, (1 << 17) - 1] {
            for rbp in [None, Some(48), Some(4096), Some(4095 * 8)] {
                let cadre = Cadre { base, haut, rbp };
                // Rien n'est rangé sous RSP : ces cadres-là n'existent pas.
                if base == Base::Rbp || rbp.is_none_or(|n| n <= haut) {
                    regles.extend([Regle::Appel(cadre), Regle::Interruption(cadre)]);
                }
            }
        }
    }
    assert!(regles.len() > 50);
    for r in regles {
        assert_eq!(Regle::lire(r.coder().expect("codable")), Some(r), "{r}");
    }
}

/// Ce qui ne tient pas dans les 32 bits, ou ne veut rien dire, n'est pas
/// arrondi : il ne se code pas.
#[test]
fn un_cadre_impossible_ne_se_code_pas() {
    let non = [
        rsp(7, None),                    // pas la place d'une adresse de retour
        rsp(1 << 17, None),              // trop haut
        rsp(48, Some(8)),                // RBP à la place de l'adresse de retour
        rsp(48, Some(12)),               // pas un mot
        rsp(48, Some(56)),               // sous RSP
        rsp(1 << 16, Some(4096 * 8)),    // trop loin
        Regle::Interruption(Cadre { base: Base::Rsp, haut: CADRE_IRET - 8, rbp: None }),
        Regle::Interruption(Cadre { base: Base::Rsp, haut: 80, rbp: Some(CADRE_IRET) }),
    ];
    for r in non {
        assert_eq!(r.coder(), None, "{r}");
        assert_eq!(coder_ligne(0, r), None);
    }
}

/// Tous les motifs de bits ne sont pas des règles ; ceux qui en sont se
/// recodent au bit près. Sinon une table abîmée passerait pour une autre.
#[test]
fn des_bits_quelconques() {
    let mut h = Hasard(0x9e37_79b9_7f4a_7c15);
    let mut acceptes = 0;
    for _ in 0..500_000 {
        // Des valeurs de toutes les largeurs, sinon les petits cadres, les
        // seuls qui existent, ne sortiraient jamais.
        let bits = (h.suivant() as u32) >> (h.suivant() % 32);
        if let Some(r) = Regle::lire(bits) {
            assert_eq!(r.coder(), Some(bits), "{bits:#x} : {r}");
            acceptes += 1;
        }
    }
    assert!((50_000..450_000).contains(&acceptes), "{acceptes} acceptes : l'essai ne prouve rien");
}

#[test]
fn la_recherche_trouve_la_ligne_qui_couvre_l_adresse() {
    let mots = table(&[(0, rsp(8, None)), (1, rsp(16, Some(16))), (0x20, Regle::Racine), (0x40, Regle::Inconnue)]);
    let t = Table::lire(&mots).unwrap();
    let attendu = [
        (0, Some(rsp(8, None))),
        (1, Some(rsp(16, Some(16)))),
        (0x1f, Some(rsp(16, Some(16)))),
        (0x20, Some(Regle::Racine)),
        (0x3f, Some(Regle::Racine)),
        // La fin du code, et tout ce qui la suit.
        (0x40, None),
        (1 << 30, None),
    ];
    for (a, r) in attendu {
        assert_eq!(t.regle(BASE + a), r, "+{a:#x}");
    }
    for a in [0, BASE - 1, u64::MAX] {
        assert_eq!(t.regle(a), None, "{a:#x}");
    }
    assert_eq!(t.lignes().nth(1), Some((BASE + 1, rsp(16, Some(16)))));
    assert_eq!(t.lignes().len(), 4);
}

/// La même réponse qu'une recherche ligne à ligne, sur des tables au hasard.
#[test]
fn la_dichotomie_vaut_la_recherche_naive() {
    let mut h = Hasard(77);
    for _ in 0..200 {
        let mut adresse = 0;
        let mut lignes = vec![];
        for _ in 0..1 + h.suivant() % 200 {
            lignes.push((adresse, rsp(8 + (h.suivant() % 500) as u32, None)));
            adresse += 1 + (h.suivant() % 30) as u32;
        }
        lignes.push((adresse, Regle::Inconnue));
        let mots = table(&lignes);
        let t = Table::lire(&mots).unwrap();
        for a in 0..adresse {
            let naive = lignes.iter().rev().find(|l| l.0 <= a).unwrap().1;
            assert_eq!(t.regle(BASE + a as u64), Some(naive));
        }
        assert_eq!(t.regle(BASE + adresse as u64), None);
    }
}

#[test]
fn une_table_abimee_dit_pourquoi() {
    let bonne = table(&[(0, rsp(8, None)), (4, rsp(16, None)), (9, Regle::Inconnue)]);
    let avec = |change: fn(&mut Vec<u64>)| {
        let mut m = bonne.clone();
        change(&mut m);
        Table::lire(&m).map(|t| t.lignes().len())
    };
    assert_eq!(avec(|_| ()), Ok(3));
    // Une place plus grande que la table : la fin est à zéro, et ignorée.
    assert_eq!(avec(|m| m.extend([0; 100])), Ok(3));
    // La place que personne n'a remplie.
    assert_eq!(avec(|m| m.fill(0)), Err(Erreur::Absente));
    assert_eq!(avec(|m| m.clear()), Err(Erreur::Absente));
    assert_eq!(avec(|m| m[0] ^= 1), Err(Erreur::Absente));
    assert_eq!(avec(|m| m[1] += 1), Err(Erreur::Version(VERSION + 1)));
    assert_eq!(avec(|m| m[1] += 1 << 32), Err(Erreur::Coupee));
    assert_eq!(avec(|m| _ = m.pop()), Err(Erreur::Coupee));
    // Une ligne de moins : la dernière n'est plus la fin du code.
    assert_eq!(avec(|m| m[1] -= 1 << 32), Err(Erreur::Ligne(1)));
    assert_eq!(avec(|m| m[1] = VERSION as u64), Err(Erreur::Ligne(0)));
    assert_eq!(avec(|m| m[2] = u64::MAX - 8), Err(Erreur::Ligne(2)));
    assert_eq!(avec(|m| m[MOTS_ENTETE] |= 1 << 32), Err(Erreur::Ligne(0)));
    assert_eq!(avec(|m| m.swap(4, 5)), Err(Erreur::Ligne(2)));
    // « On ne sait pas », avec un cadre : aucune règle ne s'écrit ainsi.
    assert_eq!(avec(|m| m[4] &= !3), Err(Erreur::Ligne(1)));
    assert_eq!(Table::lire(&[MAGIE]).unwrap_err(), Erreur::Absente);
}
