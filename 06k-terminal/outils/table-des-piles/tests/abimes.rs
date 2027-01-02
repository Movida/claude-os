//! Des ELF abîmés : l'outil refuse, se plaint, ou fait une table, mais ne
//! panique jamais. Et ce qu'il écrit se relit toujours.

mod commun;

use commun::{dossier, petit_noyau, place};
use std::collections::HashSet;
use table_des_piles::deduction::{Code, analyser, peut_revenir};
use table_des_piles::elf::Elf;
use table_des_piles::fabrique::fabriquer;
use table_des_piles::instructions::lire;

/// xorshift : des essais au hasard, mais les mêmes à chaque lancement.
struct Hasard(u64);

impl Hasard {
    fn suivant(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn sous(&mut self, n: usize) -> usize {
        (self.suivant() % n as u64) as usize
    }
}

#[test]
fn un_elf_abime() {
    let d = dossier("abimes");
    petit_noyau(&d, &place(4096));
    let bon = std::fs::read(d.join("noyau")).unwrap();
    // Les morceaux qui comptent : presque tout le fichier est du vide.
    let elf = Elf::lire(&bon).unwrap();
    let depart = |octets: &[u8]| octets.as_ptr() as usize - bon.as_ptr() as usize;
    let mut cibles: Vec<_> = [".text", ".eh_frame", ".symtab", ".strtab", ".shstrtab"]
        .map(|nom| elf.section(nom).unwrap().octets)
        .map(|o| depart(o)..depart(o) + o.len())
        .into();
    let sections = u64::from_le_bytes(bon[40..48].try_into().unwrap()) as usize;
    cibles.extend([0..64, sections..bon.len()]);

    let mut h = Hasard(2026);
    let (mut refuses, mut plaintes, mut tables) = (0, 0, 0);
    for _ in 0..20_000 {
        let mut octets = bon.clone();
        for _ in 0..=h.sous(3) {
            let cible = cibles[h.sous(cibles.len())].clone();
            let i = cible.start + h.sous(cible.len());
            match h.sous(8) {
                0 => octets.truncate(i),
                // Les valeurs des bouts, où les calculs débordent.
                1 => octets[i..].iter_mut().take(8).for_each(|o| *o = 0xff),
                2 => octets[i..].iter_mut().take(4).for_each(|o| *o = 0),
                _ => octets[i] = h.suivant() as u8,
            }
            if octets.len() < bon.len() {
                break;
            }
        }
        let Some(elf) = Elf::lire(&octets) else {
            refuses += 1;
            continue;
        };
        for a in [0, elf.symboles.first().map_or(1, |s| s.adresse), u64::MAX] {
            elf.lieu(a);
        }
        for tout_deduire in [false, true] {
            let Ok(t) = fabriquer(&elf, tout_deduire) else {
                refuses += 1;
                break;
            };
            if !t.problemes.is_empty() {
                plaintes += 1;
            } else if let Ok(mots) = t.mots() {
                assert!(trace::table::Table::lire(&mots).is_ok());
                tables += 1;
            }
        }
    }
    assert!(refuses > 2_000 && plaintes > 2_000 && tables > 2_000, "{refuses} refuses, {plaintes} plaintes, {tables} tables");
}

/// Du code qui n'en est pas : des octets quelconques, puis de vraies
/// instructions dans le désordre.
#[test]
fn des_octets_quelconques() {
    let mut h = Hasard(7);
    let vraies: [&[u8]; 16] = [
        &[0x55],                         // push rbp
        &[0x5d],                         // pop rbp
        &[0x53],                         // push rbx
        &[0x48, 0x89, 0xe5],             // mov rbp, rsp
        &[0x48, 0x89, 0xec],             // mov rsp, rbp
        &[0x48, 0x8b, 0x26],             // mov rsp, [rsi]
        &[0x48, 0x83, 0xec, 0x7f],       // sub rsp, 127
        &[0x48, 0x81, 0xc4, 0, 0, 0, 0x80], // add rsp, -2 Gio
        &[0xc9],                         // leave
        &[0x74, 0x03],                   // je, un peu plus loin
        &[0x74, 0xf4],                   // je, un peu plus haut
        &[0xeb, 0xf0],                   // jmp
        &[0xff, 0xe0],                   // jmp rax
        &[0xe8, 0, 0, 0, 0],             // call
        &[0xc3],                         // ret
        &[0x90],                         // nop
    ];
    let mut lues = 0;
    for essai in 0..60_000 {
        let octets: Vec<u8> = if essai % 3 == 0 {
            (0..h.sous(40)).map(|_| h.suivant() as u8).collect()
        } else {
            (0..h.sous(40)).flat_map(|_| vraies[h.sous(16)]).copied().collect()
        };
        if let Some(i) = lire(&octets, h.suivant()) {
            assert!(i.longueur as usize <= octets.len().min(15));
            lues += 1;
        }
        let debut = [0x1000, 0xffff_ffff_8010_0000][essai % 2];
        let sans_retour = HashSet::from([debut]);
        peut_revenir(debut, &octets);
        let a = analyser(&Code { debut, octets: &octets, description: None, sans_retour: &sans_retour }, false);
        assert!(a.regles.is_sorted_by_key(|r| r.0));
    }
    assert!(lues > 40_000, "{lues} lues");
}
