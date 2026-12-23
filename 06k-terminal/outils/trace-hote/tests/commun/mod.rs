//! Des traces fabriquées : de quoi essayer l'outil sans noyau.
//!
//! `Fabrique` écrit dans des anneaux comme le fera le noyau, avec la même
//! bibliothèque (`trace`). `noyau_simule` s'en sert pour jouer un petit
//! noyau au hasard : des tâches qui appellent, dorment, changent de
//! processeur, des interruptions qui tombent n'importe où. Ce qu'il fait est
//! juste par construction : si l'outil y trouve à redire, c'est l'outil qui
//! a tort.
//!
//! La limite de tout ce dossier : une trace fabriquée ne montre que ce qu'on
//! a imaginé. Le vrai noyau aura le dernier mot.

#![allow(dead_code)]

pub mod json;

use std::collections::HashMap;
use std::io;
use trace::anneau::{Geometrie, OCTETS_PAR_BLOC, Plein};
use trace::descripteur::{self, Ancre, Anneau, BuildId, Entete, Piles, Processeur};
use trace::evenement::{self, Attente, Depart, Evenement, Fait, Famille};
use trace::noms::{self, Genre, Identite};
use trace::pile::{self, Pile};
use trace_hote::copie::{Copie, DESCRIPTEUR, Erreur};

/// xorshift : au hasard, mais pareil à chaque lancement.
pub struct Hasard(pub u64);

impl Hasard {
    pub fn suivant(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn sous(&mut self, n: usize) -> usize {
        (self.suivant() >> 11) as usize % n
    }

    /// Vrai une fois sur `n`.
    pub fn une_sur(&mut self, n: usize) -> bool {
        self.sous(n) == 0
    }
}

/// Le TSC à l'allumage, et sa fréquence : 2 cycles par nanoseconde.
pub const ALLUMAGE: u64 = 1_000_000;
pub const KHZ: u64 = 2_000_000;

pub struct Fabrique {
    pub entete: Entete,
    pub tetes: Vec<u64>,
    /// Les blocs de chaque processeur, en mots.
    pub blocs: Vec<Vec<Vec<u64>>>,
    /// De même pour les piles.
    pub tetes_des_piles: Vec<u64>,
    pub blocs_des_piles: Vec<Vec<Vec<u64>>>,
    pub noms: Vec<u64>,
    pub tsc: u64,
    /// La tâche que chaque processeur exécute, d'après ses bascules.
    pub en_cours: Vec<u32>,
    /// Quand le prochain échantillon sera pris (au plus tôt), et ce qu'il
    /// trouvera.
    prochain: u64,
    hasard_des_piles: Hasard,
}

impl Fabrique {
    pub fn new(processeurs: usize, blocs: usize, plein: Plein) -> Fabrique {
        let places_de_noms = 256;
        Fabrique {
            entete: Entete {
                build_id: BuildId::new(&[0xc1, 0xa0, 0xde, 0x05, 1, 2, 3, 4]).unwrap(),
                tsc_khz: KHZ,
                tsc_constant: true,
                tsc_accordes: true,
                plein,
                masque: Famille::MASQUE,
                processeurs,
                blocs,
                piles: None,
                noms: 0x40_0000,
                places_de_noms,
                allumage: Ancre { tsc: ALLUMAGE, ns: 5_000 },
                recente: None,
            },
            tetes: vec![0; processeurs],
            blocs: vec![vec![vec![0; OCTETS_PAR_BLOC as usize / 8]; blocs]; processeurs],
            tetes_des_piles: vec![0; processeurs],
            blocs_des_piles: vec![vec![]; processeurs],
            noms: vec![0; places_de_noms * noms::MOTS],
            tsc: ALLUMAGE,
            en_cours: (1..=processeurs as u32).collect(),
            prochain: u64::MAX,
            hasard_des_piles: Hasard(1),
        }
    }

    /// Allume l'échantillonneur : `hz` piles par seconde et par processeur.
    pub fn avec_piles(mut self, hz: u32) -> Fabrique {
        self.entete.piles = Some(Piles { blocs: 1, hz });
        self.blocs_des_piles.fill(vec![vec![0; OCTETS_PAR_BLOC as usize / 8]]);
        self.prochain = self.tsc + self.periode();
        self
    }

    /// Les cycles entre deux échantillons.
    fn periode(&self) -> u64 {
        KHZ * 1000 / self.entete.piles.unwrap().hz as u64
    }

    /// Fait passer le temps, et tomber les NMI de l'échantillonneur.
    pub fn avancer(&mut self, cycles: u64) {
        let arrivee = self.tsc + cycles;
        while self.prochain <= arrivee {
            self.tsc = self.prochain;
            self.prochain += self.periode();
            for p in 0..self.entete.processeurs {
                let pile = echantillon(&mut self.hasard_des_piles, self.tsc, self.en_cours[p], self.entete.processeurs);
                self.empiler(p, pile);
            }
        }
        self.tsc = arrivee;
    }

    /// Écrit une pile dans l'anneau de `p`.
    pub fn empiler(&mut self, p: usize, pile: Pile) {
        let g = Geometrie::new(pile::MOTS, self.blocs_des_piles[p].len(), self.entete.plein).unwrap();
        let e = g.place(self.tetes_des_piles[p]);
        self.tetes_des_piles[p] += 1;
        if let Some(e) = e {
            self.blocs_des_piles[p][e.bloc][e.mot..e.mot + pile::MOTS].copy_from_slice(&pile.coder(e.tour));
        }
    }

    pub fn geometrie(&self) -> Geometrie {
        Geometrie::new(evenement::MOTS, self.entete.blocs, self.entete.plein).unwrap()
    }

    /// Réserve une place sur l'anneau de `p`, sans l'écrire.
    pub fn reserver(&mut self, p: usize) -> u64 {
        self.tetes[p] += 1;
        self.tetes[p] - 1
    }

    /// Les mots de la place `n` de l'anneau de `p`.
    pub fn place(&mut self, p: usize, n: u64) -> Option<(&mut [u64], u16)> {
        let e = self.geometrie().place(n)?;
        Some((&mut self.blocs[p][e.bloc][e.mot..e.mot + evenement::MOTS], e.tour))
    }

    /// Écrit la place `n`, réservée plus tôt, à l'heure qu'il est.
    pub fn remplir(&mut self, p: usize, n: u64, tache: u32, fait: Fait) {
        if let Fait::Bascule { vers, .. } = fait {
            self.en_cours[p] = vers;
        }
        let e = Evenement { tsc: self.tsc, tache, fait };
        if let Some((place, tour)) = self.place(p, n) {
            place.copy_from_slice(&e.coder(tour));
        }
        // Un NMI juste après une bascule notée, avant que le noyau change de
        // tâche : il trouve encore l'ancienne.
        let precedent = || self.prochain - self.periode();
        let bascule = matches!(fait, Fait::Bascule { .. });
        if bascule && self.entete.piles.is_some() && precedent() < self.tsc && self.hasard_des_piles.une_sur(10) {
            self.tsc += 1;
            self.empiler(p, Pile::noyau(self.tsc, tache, 0x8010_0000));
        }
    }

    /// Un événement sur le processeur `p`, `cycles` après le précédent.
    pub fn noter(&mut self, cycles: u64, p: usize, tache: u32, fait: Fait) {
        self.avancer(cycles);
        let n = self.reserver(p);
        self.remplir(p, n, tache, fait);
    }

    pub fn nommer(&mut self, tache: u32, tid: u32, pid: u32, genre: Genre, nom: &[u8]) {
        let mut octets = [0; noms::TAILLE_NOM];
        octets[..nom.len()].copy_from_slice(nom);
        let place = noms::place(tache, self.entete.places_de_noms) * noms::MOTS;
        let mots = Identite { tache, tid, pid, genre, nom: octets }.coder();
        self.noms[place..place + noms::MOTS].copy_from_slice(&mots);
    }

    /// Le dossier de la copie, comme `pmemsave` le remplirait.
    pub fn fichiers(&self) -> HashMap<String, Vec<u8>> {
        let mut d = vec![0; descripteur::MOTS];
        d[..descripteur::MOTS_ENTETE].copy_from_slice(&self.entete.coder());
        let octets = |mots: &[u64]| mots.iter().flat_map(|m| m.to_le_bytes()).collect::<Vec<u8>>();
        let mut fichiers = HashMap::from([("noms.bin".to_string(), octets(&self.noms))]);
        let mut ranger = |sorte: &str, base: u64, p: usize, tete: u64, blocs: &[Vec<u64>]| {
            let mut a = Anneau { tete, ..Anneau::default() };
            for (b, bloc) in blocs.iter().enumerate() {
                a.blocs[b] = base + (((p * 4 + b) as u64) << 22);
                fichiers.insert(format!("{sorte}-{p}-{b}.bin"), octets(bloc));
            }
            a
        };
        for p in 0..self.entete.processeurs {
            let evenements = ranger("anneau", 0x1000_0000, p, self.tetes[p], &self.blocs[p]);
            let piles = ranger("piles", 0x9000_0000, p, self.tetes_des_piles[p], &self.blocs_des_piles[p]);
            let m = descripteur::mot_de_tete(p);
            d[m..m + descripteur::MOTS_PROCESSEUR].copy_from_slice(&Processeur { evenements, piles }.coder());
        }
        fichiers.insert(DESCRIPTEUR.into(), octets(&d));
        fichiers
    }

    pub fn copie(&self) -> Copie {
        relire(&self.fichiers()).unwrap_or_else(|e| panic!("copie illisible : {e}"))
    }
}

/// Ce que trouve l'échantillonneur sur un processeur qui exécute `tache`. Les
/// `processeurs` premières tâches sont les inactives.
fn echantillon(h: &mut Hasard, tsc: u64, tache: u32, processeurs: usize) -> Pile {
    let inactive = tache as usize <= processeurs;
    match h.sous(10) {
        0..6 if inactive => Pile::repos(tsc, tache),
        0..4 if !inactive => Pile::programme(tsc, tache),
        9 if h.une_sur(5) => Pile::noyau(tsc, tache, 0x8010_0000 + h.sous(4096) as u32),
        _ => {
            let mut p = Pile::noyau(tsc, tache, 0x8010_0000 + h.sous(4096) as u32);
            while h.sous(8) != 0 && p.appelant(0x8010_0000 + h.sous(4096) as u32) {}
            if !h.une_sur(20) {
                p.racine();
            }
            p
        }
    }
}

/// Le plus petit ELF x86_64 qui porte un build-id : de quoi être reconnu
/// comme le noyau d'une trace.
pub fn elf(build_id: &[u8]) -> Vec<u8> {
    let mut o = vec![0; 64 + 56];
    o[..6].copy_from_slice(b"\x7fELF\x02\x01");
    let mut mettre = |ou: usize, quoi: &[u8]| o[ou..ou + quoi.len()].copy_from_slice(quoi);
    let note = 16 + build_id.len() as u64;
    mettre(18, &[62]); // x86_64
    mettre(32, &[64]); // les segments suivent l'en-tete,
    mettre(54, &[56]); // 56 octets chacun,
    mettre(56, &[1]); // un seul :
    mettre(64, &[4]); // une note,
    mettre(64 + 8, &[120]); // juste apres.
    mettre(64 + 32, &note.to_le_bytes());
    for champ in [4, build_id.len() as u32, 3] {
        o.extend(champ.to_le_bytes());
    }
    o.extend(b"GNU\0");
    o.extend(build_id);
    o
}

pub fn relire(fichiers: &HashMap<String, Vec<u8>>) -> Result<Copie, Erreur> {
    Copie::lire(&mut |nom| fichiers.get(nom).cloned().ok_or(io::ErrorKind::NotFound.into()))
}

/// Deux programmes, 11 et 12, sur deux processeurs (inactives 1 et 2) : la
/// trace la plus courte qui fait de tout.
pub fn courte() -> Fabrique {
    let mut f = Fabrique::new(2, 1, Plein::Ecraser);
    f.nommer(1, 0, 0, Genre::Inactive, b"inactive");
    f.nommer(2, 0, 0, Genre::Inactive, b"inactive");
    f.nommer(11, 310, 310, Genre::Programme, b"claude");
    f.nommer(12, 312, 312, Genre::Programme, b"sh");
    let a = Attente { verrou: 0xffff_ffff_8028_0000, lieu: 0x8027_0000, detenteur: Some(1) };
    for (p, tache, fait) in [
        (0, 1, Fait::Bascule { vers: 11, depart: Depart::Prete }),
        (1, 2, Fait::Bascule { vers: 12, depart: Depart::Prete }),
        (0, 11, Fait::AppelEntree { numero: 0 }),
        (0, 11, Fait::FauteDebut { adresse: 0x7000, cause: 2 }),
        (0, 11, Fait::FauteFin { adresse: 0x7000, cause: 2 }),
        (0, 11, Fait::Bascule { vers: 1, depart: Depart::DortInterruptible }),
        (1, 12, Fait::InterruptionDebut { vecteur: 0xec }),
        (1, 12, Fait::SoftirqDebut { sorte: 3 }),
        (1, 12, Fait::VerrouDebut(a)),
        (1, 12, Fait::VerrouFin(a)),
        (1, 12, Fait::SoftirqFin { sorte: 3 }),
        (1, 12, Fait::Reveil { tache: 11, processeur: 1 }),
        (1, 12, Fait::InterruptionFin { vecteur: 0xec }),
        (1, 12, Fait::AppelEntree { numero: 60 }),
        (1, 12, Fait::Bascule { vers: 11, depart: Depart::Morte }),
        (1, 11, Fait::AppelSortie { numero: 0, resultat: 5 }),
    ] {
        f.noter(1000, p, tache, fait);
    }
    f
}

#[derive(Clone, Copy, PartialEq)]
enum Etat {
    Prete,
    EnCours,
    Dort,
    Morte,
}

struct Tache {
    etat: Etat,
    /// L'appel système où elle est.
    appel: Option<u32>,
}

/// Un petit noyau qui fait `pas` choses au hasard. Les tâches 1 à P sont les
/// inactives des P processeurs ; les suivantes, des programmes. Il en naît un
/// pour chaque mort.
pub fn noyau_simule(f: &mut Fabrique, h: &mut Hasard, programmes: usize, pas: usize) {
    let processeurs = f.entete.processeurs;
    let mut taches: Vec<Tache> = vec![];
    let naitre = |f: &mut Fabrique, taches: &mut Vec<Tache>| {
        let inactive = taches.len() < processeurs;
        taches.push(Tache { etat: if inactive { Etat::EnCours } else { Etat::Prete }, appel: None });
        let numero = taches.len() as u32;
        if inactive {
            f.nommer(numero, 0, 0, Genre::Inactive, b"inactive");
        } else {
            f.nommer(numero, 100 + numero, 100 + numero / 3 * 3, Genre::Programme, format!("essai-{numero}").as_bytes());
        }
    };
    for _ in 0..processeurs + programmes {
        naitre(f, &mut taches);
    }
    let mut en_cours: Vec<usize> = (0..processeurs).collect();
    for _ in 0..pas {
        let p = h.sous(processeurs);
        let t = en_cours[p];
        let numero = t as u32 + 1;
        let cycles = 20 + h.suivant() % 2000;
        // Parfois, une interruption tombe entre la réservation d'une place
        // et son écriture : l'événement, rangé avant elle, est daté d'après.
        let noter = |f: &mut Fabrique, h: &mut Hasard, fait| {
            f.avancer(cycles);
            let n = f.reserver(p);
            if h.une_sur(20) {
                interruption(f, h, p, numero);
                f.avancer(3);
            }
            f.remplir(p, n, numero, fait);
        };
        if h.une_sur(6) {
            f.avancer(cycles);
            interruption(f, h, p, numero);
            continue;
        }
        if h.une_sur(3) {
            let dormeuses: Vec<_> = (0..taches.len()).filter(|&i| taches[i].etat == Etat::Dort).collect();
            if !dormeuses.is_empty() {
                let i = dormeuses[h.sous(dormeuses.len())];
                taches[i].etat = Etat::Prete;
                let processeur = h.sous(processeurs) as u32;
                noter(f, h, Fait::Reveil { tache: i as u32 + 1, processeur });
                continue;
            }
        }
        let mut ceder = |f: &mut Fabrique, h: &mut Hasard, taches: &mut Vec<Tache>, depart| {
            let pretes: Vec<_> = (processeurs..taches.len()).filter(|&i| taches[i].etat == Etat::Prete).collect();
            let suivante = if pretes.is_empty() { p } else { pretes[h.sous(pretes.len())] };
            taches[t].etat = match depart {
                Depart::Prete => Etat::Prete,
                Depart::Dort | Depart::DortInterruptible => Etat::Dort,
                Depart::Morte => Etat::Morte,
            };
            if suivante != t {
                // Une bascule se note interruptions coupées.
                f.noter(cycles, p, numero, Fait::Bascule { vers: suivante as u32 + 1, depart });
            }
            taches[suivante].etat = Etat::EnCours;
            en_cours[p] = suivante;
        };
        if t < processeurs {
            ceder(f, h, &mut taches, Depart::Prete);
            continue;
        }
        let adresse = 0x7f00_0000_0000 + (h.suivant() % 10_000) * 4096;
        match (taches[t].appel, h.sous(10)) {
            (_, 0) => ceder(f, h, &mut taches, Depart::Prete),
            (_, 1 | 2) => {
                noter(f, h, Fait::FauteDebut { adresse, cause: 6 });
                noter(f, h, Fait::FauteFin { adresse, cause: 6 });
            }
            (None, 3) if h.une_sur(50) => {
                noter(f, h, Fait::AppelEntree { numero: 60 });
                ceder(f, h, &mut taches, Depart::Morte);
                naitre(f, &mut taches);
            }
            (None, _) => {
                let n = [0, 1, 9, 202, 232, 257][h.sous(6)];
                noter(f, h, Fait::AppelEntree { numero: n });
                taches[t].appel = Some(n);
            }
            (Some(_), 3) => ceder(f, h, &mut taches, Depart::DortInterruptible),
            (Some(_), 4) => ceder(f, h, &mut taches, Depart::Dort),
            (Some(_), 5) => attente(f, h, p, numero),
            (Some(n), _) => {
                let resultat = h.suivant() as i64 % 5000 - 100;
                noter(f, h, Fait::AppelSortie { numero: n, resultat });
                taches[t].appel = None;
            }
        }
    }
}

fn attente(f: &mut Fabrique, h: &mut Hasard, p: usize, tache: u32) {
    let a = Attente {
        verrou: 0xffff_ffff_8028_0000 + (h.suivant() % 8) * 64,
        lieu: 0x8027_0000 + (h.suivant() % 8) as u32 * 24,
        detenteur: if h.une_sur(5) { None } else { Some(h.sous(f.entete.processeurs) as u32) },
    };
    f.noter(50, p, tache, Fait::VerrouDebut(a));
    f.noter(h.suivant() % 5000, p, tache, Fait::VerrouFin(a));
}

/// Une interruption, qui peut attendre un verrou, et porter un softirq
/// qu'une autre interruption coupe.
fn interruption(f: &mut Fabrique, h: &mut Hasard, p: usize, tache: u32) {
    let vecteur = [0xec, 0x40, 0xfd][h.sous(3)];
    f.noter(30, p, tache, Fait::InterruptionDebut { vecteur });
    if h.une_sur(4) {
        attente(f, h, p, tache);
    }
    if h.une_sur(4) {
        f.noter(40, p, tache, Fait::SoftirqDebut { sorte: 3 });
        if h.une_sur(3) {
            interruption(f, h, p, tache);
        }
        f.noter(400, p, tache, Fait::SoftirqFin { sorte: 3 });
    }
    f.noter(100, p, tache, Fait::InterruptionFin { vecteur });
}
