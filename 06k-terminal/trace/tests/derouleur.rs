//! Le dérouleur, contre une machine simulée : elle appelle, empile, change de
//! pile, se fait interrompre, et garde la liste de ce qu'elle a fait. Le
//! dérouleur part de ses derniers registres et doit retrouver cette liste, à
//! l'envers. Puis les mêmes piles et les mêmes tables, abîmées.

use std::collections::HashMap;
use trace::derouleur::{CHANGEMENTS_MAX, Derouleur, Pas, Perte, Registres};
use trace::pile::{ADRESSES_MAX, Etat};
use trace::table::{Base, CADRE_IRET, Cadre, Regle, Table, coder_entete, coder_ligne};

/// xorshift : des essais au hasard, mais les mêmes à chaque lancement.
struct Hasard(u64);

impl Hasard {
    fn suivant(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// Un nombre plus petit que `n`.
    fn sous(&mut self, n: u64) -> u64 {
        self.suivant() % n
    }
}

/// Le code : des fonctions de 64 octets, l'une derrière l'autre.
///
/// ```text
/// +0    l'entrée : call vient d'empiler le retour
/// +8    le corps, une fois le cadre construit
/// +56   du remplissage, jusqu'à la suivante
/// ```
const CODE: u64 = 0xffff_ffff_8010_0000;
const PAR_FONCTION: u64 = 64;
const CORPS: u64 = 8;
const FIN: u64 = 56;

/// Les piles : quatre, de 16 Kio, avec un trou entre deux.
const PILES: u64 = 0xffff_8880_0100_0000;
const TAILLE: u64 = 16 << 10;
const NOMBRE: u64 = 4;

fn sommet(pile: u64) -> u64 {
    PILES + pile * 2 * TAILLE + TAILLE
}

fn dans_une_pile(a: u64) -> bool {
    (0..NOMBRE).any(|p| (sommet(p) - TAILLE..sommet(p)).contains(&a))
}

/// Le corps de chaque fonction, tiré au hasard. La première est une racine ;
/// ensuite, dans l'ordre : des ordinaires, des feuilles (RSP pas même aligné
/// sur un mot), celles qui comptent depuis RBP, des talons d'interruption.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Sorte {
    Racine,
    Ordinaire,
    Feuille,
    ParRbp,
    Interruption,
}

const SORTES: [Sorte; 4] = [Sorte::Ordinaire, Sorte::Feuille, Sorte::ParRbp, Sorte::Interruption];
const PAR_SORTE: u64 = 12;

fn sorte(fonction: u64) -> Sorte {
    if fonction == 0 { Sorte::Racine } else { SORTES[((fonction - 1) / PAR_SORTE) as usize] }
}

struct Machine {
    h: Hasard,
    corps: Vec<Regle>,
    memoire: HashMap<u64, u64>,
    r: Registres,
    /// Une pile par rang, dans l'ordre où une machine les empilerait : on
    /// n'en change que pour une qui ne sert pas.
    pile: u64,
    /// Ce que le dérouleur doit retrouver : l'adresse à chercher, et les
    /// registres.
    vecus: Vec<(u64, Registres)>,
}

impl Machine {
    fn new(graine: u64) -> Machine {
        let mut h = Hasard(graine);
        let mut corps = vec![Regle::Racine];
        for f in 1..=4 * PAR_SORTE {
            let mots = 1 + h.sous(20) as u32;
            // RBP rangé à l'une des places du cadre, ou intact.
            let mut place = |sous: u32| Some(sous + 8 * (1 + h.sous(mots as u64) as u32)).filter(|_| h.sous(3) != 0);
            corps.push(match sorte(f) {
                Sorte::Ordinaire => Regle::Appel(Cadre { base: Base::Rsp, haut: 8 + 8 * mots, rbp: place(8) }),
                Sorte::Feuille => Regle::Appel(Cadre { base: Base::Rsp, haut: 8 + 4 * mots, rbp: None }),
                Sorte::ParRbp => Regle::Appel(Cadre { base: Base::Rbp, haut: 16, rbp: Some(16) }),
                _ => Regle::Interruption(Cadre { base: Base::Rsp, haut: CADRE_IRET + 8 * mots, rbp: place(CADRE_IRET) }),
            });
        }
        let r = Registres { rip: CODE + CORPS, rsp: sommet(0) - 8 * h.sous(9), rbp: 0xb0b0 };
        Machine { h, corps, memoire: HashMap::new(), r, pile: 0, vecus: vec![(r.rip, r)] }
    }

    fn table(&self) -> Vec<u64> {
        let entree = |r: &Regle| match r {
            Regle::Interruption(_) => Regle::Interruption(Cadre { base: Base::Rsp, haut: CADRE_IRET, rbp: None }),
            Regle::Racine => Regle::Racine,
            _ => Regle::Appel(Cadre { base: Base::Rsp, haut: 8, rbp: None }),
        };
        let mut mots = coder_entete(CODE, self.corps.len() as u32 * 3).to_vec();
        for (i, r) in self.corps.iter().enumerate() {
            let a = i as u64 * PAR_FONCTION;
            for (ou, r) in [(0, entree(r)), (CORPS, *r), (FIN, Regle::Inconnue)] {
                mots.push(coder_ligne((a + ou) as u32, r).unwrap());
            }
        }
        mots
    }

    fn fonction(&self) -> u64 {
        // L'adresse vécue, pas RIP : après un `call`, RIP est l'instruction
        // d'après, qui peut être du remplissage.
        (self.vecus.last().unwrap().0 - CODE) / PAR_FONCTION
    }

    fn empiler(&mut self, mot: u64) {
        self.r.rsp -= 8;
        assert!(dans_une_pile(self.r.rsp), "la simulation deborde");
        self.memoire.insert(self.r.rsp, mot);
    }

    /// Une valeur sans rapport : souvent l'adresse d'une instruction, le
    /// piège où tomberait un dérouleur qui devine.
    fn n_importe_quoi(&mut self) -> u64 {
        match self.h.sous(3) {
            0 => CODE + self.h.sous(self.corps.len() as u64 * PAR_FONCTION),
            1 => sommet(self.h.sous(NOMBRE)) - 8 * self.h.sous(400),
            _ => self.h.suivant(),
        }
    }

    fn une(&mut self, voulue: Sorte) -> u64 {
        let rang = SORTES.iter().position(|&s| s == voulue).unwrap() as u64;
        1 + rang * PAR_SORTE + self.h.sous(PAR_SORTE)
    }

    /// Le prologue de la fonction en cours : de son entrée à son corps.
    fn entrer(&mut self) {
        let f = self.fonction();
        let (rsp, rbp) = (self.r.rsp, self.r.rbp);
        match self.corps[f as usize] {
            Regle::Appel(Cadre { base: Base::Rbp, .. }) => {
                self.empiler(rbp);
                self.r.rbp = self.r.rsp;
                // Elle aligne sa pile, ou en change.
                if self.h.sous(2) == 0 && self.pile + 1 < NOMBRE {
                    self.pile += 1;
                    self.r.rsp = sommet(self.pile);
                } else {
                    self.r.rsp = self.r.rsp - 8 * self.h.sous(8) & !63;
                }
            }
            Regle::Appel(c) | Regle::Interruption(c) => {
                let deja = if sorte(f) == Sorte::Interruption { CADRE_IRET } else { 8 };
                let haut = rsp + deja as u64;
                self.r.rsp = haut - c.haut as u64;
                for a in (self.r.rsp.next_multiple_of(8)..rsp).step_by(8) {
                    let mot = self.n_importe_quoi();
                    self.memoire.insert(a, mot);
                }
                if let Some(n) = c.rbp {
                    self.memoire.insert(haut - n as u64, rbp);
                    self.r.rbp = self.n_importe_quoi();
                }
            }
            _ => unreachable!(),
        }
        // L'endroit du corps où elle en est.
        self.r.rip = CODE + f * PAR_FONCTION + CORPS + self.h.sous(FIN - CORPS);
        *self.vecus.last_mut().unwrap() = (self.r.rip, self.r);
    }

    /// `call`. L'adresse de retour est celle de l'instruction d'après, au
    /// plus loin le premier octet du remplissage.
    fn appeler(&mut self, f: u64) {
        let retour = CODE + self.fonction() * PAR_FONCTION + CORPS + 5 + self.h.sous(FIN - CORPS - 4);
        *self.vecus.last_mut().unwrap() = (retour - 1, Registres { rip: retour, ..self.r });
        self.empiler(retour);
        self.r.rip = CODE + f * PAR_FONCTION;
        self.vecus.push((self.r.rip, self.r));
    }

    /// Une interruption, sur la pile en cours ou sur une autre.
    fn interrompre(&mut self, f: u64) {
        let coupes = self.r;
        *self.vecus.last_mut().unwrap() = (coupes.rip, coupes);
        if self.h.sous(2) == 0 && self.pile + 1 < NOMBRE {
            self.pile += 1;
            self.r.rsp = sommet(self.pile);
        }
        // Le processeur aligne la pile avant d'y mettre le cadre.
        self.r.rsp &= !15;
        for mot in [0x10, coupes.rsp, 0x202, 0x08, coupes.rip] {
            self.empiler(mot);
        }
        self.r.rip = CODE + f * PAR_FONCTION;
        self.vecus.push((self.r.rip, self.r));
    }

    fn vivre(&mut self, pas: u64) {
        for _ in 0..pas {
            let corps = (self.r.rip - CODE) % PAR_FONCTION >= CORPS;
            // Une fonction peut être coupée dès son entrée, et une feuille
            // n'appelle personne.
            if self.h.sous(5) == 0 || corps && sorte(self.fonction()) == Sorte::Feuille {
                let f = self.une(Sorte::Interruption);
                self.interrompre(f);
            } else if corps {
                let voulue = [Sorte::Ordinaire, Sorte::Ordinaire, Sorte::Feuille, Sorte::ParRbp][self.h.sous(4) as usize];
                let f = self.une(voulue);
                self.appeler(f);
            } else {
                self.entrer();
            }
        }
    }

    fn lire(&self, a: u64) -> Option<u64> {
        self.memoire.get(&a).copied()
    }
}

#[test]
fn toute_la_suite_des_appels_registres_compris() {
    let (mut pas, mut changements) = (0, 0);
    for graine in 1..=2_000 {
        let mut m = Machine::new(graine);
        let combien = m.h.sous(60);
        m.vivre(combien);
        let mots = m.table();
        let mut d = Derouleur::coupe(Table::lire(&mots).unwrap(), m.r);
        for (adresse, registres) in m.vecus.iter().rev() {
            assert_eq!((d.adresse(), d.registres()), (*adresse, *registres), "graine {graine}");
            let attendu = if *registres == m.vecus[0].1 { Pas::Racine } else { Pas::Appelant };
            assert_eq!(d.remonter(|a| m.lire(a)), attendu, "graine {graine}");
            pas += 1;
        }
        changements += m.pile;
        // Une fois arrêté, il y reste.
        let avant = d.registres();
        assert_eq!((d.remonter(|a| m.lire(a)), d.registres()), (Pas::Racine, avant));
    }
    assert!(pas > 30_000 && changements > 2_000, "{pas} pas, {changements} changements de pile");
}

/// L'échantillon dit la même suite, et ce qu'elle vaut.
#[test]
fn un_echantillon() {
    let mut vus = HashMap::new();
    for graine in 1..=500 {
        let mut m = Machine::new(graine);
        let combien = m.h.sous(90);
        m.vivre(combien);
        let mots = m.table();
        let pile = Derouleur::coupe(Table::lire(&mots).unwrap(), m.r).echantillon(7, 3, |a| m.lire(a));
        let attendues: Vec<u64> = m.vecus.iter().rev().map(|v| v.0).take(ADRESSES_MAX).collect();
        assert_eq!(pile.adresses().collect::<Vec<_>>(), attendues);
        assert_eq!((pile.tsc, pile.tache), (7, 3));
        let etat = if m.vecus.len() > ADRESSES_MAX { Etat::Tronquee } else { Etat::Complete };
        assert_eq!(pile.etat(), etat);
        *vus.entry(format!("{etat:?}")).or_insert(0) += 1;
    }
    assert!(vus.len() == 2 && vus.values().all(|&n| n > 50), "{vus:?}");
}

/// Trois mots de pile, et chaque façon de s'arrêter.
#[test]
fn chaque_facon_de_s_arreter() {
    let m = Machine::new(1);
    let mots = m.table();
    let table = Table::lire(&mots).unwrap();
    let ordinaire = CODE + PAR_FONCTION;
    let interruption = CODE + (1 + 3 * PAR_SORTE) * PAR_FONCTION;
    let essai = |rip, pile: &[u64]| {
        let rsp = sommet(0) - 8 * pile.len() as u64;
        let mut d = Derouleur::coupe(table, Registres { rip, rsp, rbp: 0 });
        let avant = d.registres();
        let pas = d.remonter(|a| pile.get((a.checked_sub(rsp)? / 8) as usize).copied());
        assert_eq!(pas == Pas::Appelant, d.registres() != avant, "un pas qui echoue ne bouge pas");
        pas
    };
    assert_eq!(essai(ordinaire, &[ordinaire + 20]), Pas::Appelant);
    assert_eq!(essai(CODE, &[]), Pas::Racine);
    assert_eq!(essai(ordinaire, &[]), Pas::Perdu(Perte::HorsPile));
    assert_eq!(essai(ordinaire + FIN, &[ordinaire]), Pas::Perdu(Perte::SansRegle));
    assert_eq!(essai(CODE - 1, &[ordinaire]), Pas::Perdu(Perte::SansRegle));
    for faux in [0, CODE, PILES, u64::MAX] {
        // CODE lui-même : l'adresse de retour y serait CODE - 1.
        assert_eq!(essai(ordinaire, &[faux]), Pas::Perdu(Perte::PasDuCode), "{faux:#x}");
    }
    // Une interruption : l'anneau de CS décide, et RIP n'est pas diminué.
    assert_eq!(essai(interruption, &[CODE, 0x08, 0, sommet(0), 0x10]), Pas::Appelant);
    assert_eq!(essai(interruption, &[0x40_0000, 0x33, 0, 0x7fff_0000, 0x2b]), Pas::Programme);
    assert_eq!(essai(interruption, &[CODE, 0x08]), Pas::Perdu(Perte::HorsPile));
    assert_eq!(essai(interruption, &[0x40_0000, 0x08, 0, 0, 0]), Pas::Perdu(Perte::PasDuCode));
    // Un `iret` qui rend le RSP où il est : sans compter les changements de
    // pile, on y resterait.
    let rsp = sommet(0) - 40;
    let cadre = [interruption, 0x08, 0, rsp, 0x10];
    let mut d = Derouleur::coupe(table, Registres { rip: interruption, rsp, rbp: 0 });
    for _ in 0..CHANGEMENTS_MAX {
        assert_eq!(d.remonter(|a| Some(cadre[((a - rsp) / 8) as usize])), Pas::Appelant);
    }
    assert_eq!(d.remonter(|a| Some(cadre[((a - rsp) / 8) as usize])), Pas::Perdu(Perte::EnRond));
}

/// `ici` : RIP suit un `call`, et c'est l'octet d'avant qu'on cherche.
#[test]
fn partir_d_un_endroit_du_code() {
    let m = Machine::new(1);
    let mots = m.table();
    let registres = Registres { rip: CODE + PAR_FONCTION + FIN, rsp: sommet(0) - 8, rbp: 0 };
    let table = Table::lire(&mots).unwrap();
    assert_eq!(Derouleur::ici(table, registres).adresse(), registres.rip - 1);
    assert_ne!(Derouleur::ici(table, registres).remonter(|_| None), Pas::Perdu(Perte::SansRegle));
    assert_eq!(Derouleur::coupe(table, registres).remonter(|_| None), Pas::Perdu(Perte::SansRegle));
}

/// Des tables et des piles abîmées. Il finit, il n'annonce que du code que la
/// table couvre, et rien ne panique.
#[test]
fn rien_de_tout_cela_ne_panique() {
    let (mut refusees, mut pas, mut le_plus_long) = (0, 0u64, 0);
    for graine in 1..=30_000 {
        let mut m = Machine::new(1 + graine % 50);
        m.h = Hasard(graine * 0x9e37_79b9 + 1);
        m.vivre(1 + graine % 40);
        let mut mots = m.table();
        // La table : quelques mots remplacés, ou quelques bits changés dans
        // les règles seules, pour qu'elle passe la vérification.
        for _ in 0..m.h.sous(4) {
            let i = m.h.sous(mots.len() as u64) as usize;
            match m.h.sous(4) {
                0 => mots[i] = m.h.suivant(),
                1 => mots.truncate(i + 1),
                _ if i >= 3 => mots[i] ^= m.h.suivant() >> (32 + m.h.sous(32)),
                _ => {}
            }
        }
        let Ok(table) = Table::lire(&mots) else {
            refusees += 1;
            continue;
        };
        // La pile : des mots changés, et des registres quelconques.
        let mut adresses: Vec<u64> = m.memoire.keys().copied().collect();
        adresses.sort();
        for _ in 0..m.h.sous(6) {
            let a = adresses[m.h.sous(adresses.len() as u64) as usize];
            let mot = m.n_importe_quoi();
            m.memoire.insert(a, mot);
        }
        if m.h.sous(4) == 0 {
            m.r = Registres { rip: m.n_importe_quoi(), rsp: m.n_importe_quoi(), rbp: m.n_importe_quoi() };
        }
        // Deux fois : la pile de la machine, puis une pile pleine d'adresses
        // plausibles, prise du fond, pour qu'il aille le plus loin possible.
        let fond = sommet(graine % NOMBRE) - TAILLE;
        let du_fond = Registres { rip: CODE + PAR_FONCTION + CORPS, rsp: fond, rbp: fond };
        for (r, pleine) in [(m.r, false), (du_fond, true)] {
            let mut d = Derouleur::coupe(table, r);
            let mut n = 0;
            while d.remonter(|a| if pleine { plausible(a, graine) } else { m.lire(a) }) == Pas::Appelant {
                assert!(table.regle(d.adresse()).is_some());
                n += 1;
                assert!(n <= NOMBRE * TAILLE / 8 * (CHANGEMENTS_MAX as u64 + 1), "sans fin, graine {graine}");
            }
            (pas, le_plus_long) = (pas + n, n.max(le_plus_long));
        }
    }
    assert!((5_000..25_000).contains(&refusees), "{refusees} tables refusees");
    assert!(pas > 200_000 && le_plus_long > 150, "{pas} pas, {le_plus_long} au plus");
}

/// Un mot à toute adresse d'une pile : presque toujours un retour dans une
/// fonction ordinaire, parfois une adresse de la pile ou n'importe quel code.
/// Toujours le même au même endroit.
fn plausible(a: u64, graine: u64) -> Option<u64> {
    let mut h = Hasard(a.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ graine | 1);
    h.suivant();
    dans_une_pile(a).then(|| match h.sous(512) {
        0 => sommet(h.sous(NOMBRE)) - 8 * h.sous(2048),
        1 => 0x08,
        2 => CODE + h.sous((1 + 4 * PAR_SORTE) * PAR_FONCTION),
        _ => CODE + (1 + h.sous(PAR_SORTE)) * PAR_FONCTION + CORPS + 1 + h.sous(FIN - CORPS),
    })
}
