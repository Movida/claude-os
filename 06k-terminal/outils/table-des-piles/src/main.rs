//! La ligne de commande de l'outil (voir lib.rs).

use std::io::{self, Write};
use std::process::ExitCode;
use table_des_piles::elf::Elf;
use table_des_piles::fabrique::{Table, fabriquer};

const USAGE: &str = "\
usage : table-des-piles NOYAU [OPTIONS]

Fabrique la table des piles de NOYAU, un ELF x86_64 qui a encore sa section
.eh_frame, et la confronte a ses instructions. Code 1, et rien d'ecrit, si
quelque chose dans le code n'est pas explique.

  --sortie FICHIER   ecrit la table, completee par des zeros jusqu'a la taille
                     de la place que le noyau lui garde
  --place SECTION    cette place (.table_des_piles)
  --lignes           montre la table, une ligne par changement de pile
  --tout-deduire     ne prend a .eh_frame que ce que les instructions ne
                     disent pas : pour comparer une table a une autre source
";

/// Les options, telles qu'écrites.
struct Options<'a> {
    noyau: &'a str,
    sortie: Option<&'a str>,
    place: &'a str,
    lignes: bool,
    tout_deduire: bool,
}

impl<'a> Options<'a> {
    fn lire(arguments: &'a [String]) -> Option<Options<'a>> {
        let (noyau, mut reste) = arguments.split_first()?;
        let mut o = Options { noyau, sortie: None, place: ".table_des_piles", lignes: false, tout_deduire: false };
        while let Some((nom, suite)) = reste.split_first() {
            reste = suite;
            let mut valeur = || {
                let (valeur, suite) = reste.split_first()?;
                reste = suite;
                Some(valeur.as_str())
            };
            match nom.as_str() {
                "--sortie" => o.sortie = Some(valeur()?),
                "--place" => o.place = valeur()?,
                "--lignes" => o.lignes = true,
                "--tout-deduire" => o.tout_deduire = true,
                _ => return None,
            }
        }
        (!noyau.starts_with('-')).then_some(o)
    }
}

/// Les octets à mettre dans la place réservée : la table, puis des zéros.
/// Exactement sa taille, pour qu'`objcopy` ne déplace rien.
fn remplir(table: &Table, elf: &Elf, place: &str) -> Result<Vec<u8>, String> {
    let section = elf.section(place).ok_or_else(|| format!("pas de section {place} : ou mettre la table ?"))?;
    let mut octets: Vec<u8> = table.mots()?.iter().flat_map(|m| m.to_le_bytes()).collect();
    if octets.len() > section.octets.len() {
        return Err(format!("la table fait {} octets, {place} {} : l'agrandir", octets.len(), section.octets.len()));
    }
    octets.resize(section.octets.len(), 0);
    Ok(octets)
}

/// Rend le nombre de problèmes.
fn lancer(o: &Options) -> Result<usize, String> {
    let octets = std::fs::read(o.noyau).map_err(|e| format!("{} : {e}", o.noyau))?;
    let elf = Elf::lire(&octets).ok_or_else(|| format!("{} : pas un ELF x86_64 entier", o.noyau))?;
    let t = fabriquer(&elf, o.tout_deduire).map_err(|e| format!("{} : {e}", o.noyau))?;
    if o.lignes {
        let mut sortie = io::BufWriter::new(io::stdout().lock());
        let ecrit = t.lignes.iter().try_for_each(|(a, r)| writeln!(sortie, "{a:#x} {} : {r}", elf.lieu(*a)));
        match ecrit.and_then(|()| sortie.flush()) {
            // `table-des-piles ... | head` : le lecteur a eu ce qu'il voulait.
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => return Err(e.to_string()),
            _ => {}
        }
    }
    for (a, p) in &t.problemes {
        eprintln!("{a:#x} {} : {p}", elf.lieu(*a));
    }
    eprintln!(
        "table des piles : {} lignes pour {} instructions ; {} morceaux decrits, {} deduits, {} trous combles",
        t.lignes.len(),
        t.instructions,
        t.decrits,
        t.deduits,
        t.trous,
    );
    if let Some(fichier) = o.sortie.filter(|_| t.problemes.is_empty()) {
        std::fs::write(fichier, remplir(&t, &elf, o.place)?).map_err(|e| format!("{fichier} : {e}"))?;
    }
    Ok(t.problemes.len())
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let Some(options) = Options::lire(&arguments) else {
        eprint!("{USAGE}");
        return 2.into();
    };
    match lancer(&options) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(n) => {
            eprintln!("table-des-piles : {n} probleme{}, pas de table", if n > 1 { "s" } else { "" });
            1.into()
        }
        Err(e) => {
            eprintln!("table-des-piles : {e}");
            2.into()
        }
    }
}
