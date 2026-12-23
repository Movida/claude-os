//! La ligne de commande de l'outil de l'hôte (voir lib.rs).

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use trace_hote::copie::{self, Copie, DESCRIPTEUR};
use trace_hote::verifier::verifier;

const USAGE: &str = "\
usage : trace-hote COMMANDE DOSSIER

DOSSIER est une copie de la trace, prise machine arretee (`stop`) par le
moniteur de QEMU. D'abord DOSSIER/descripteur.bin, puis ce que dit `regions`.

  regions     les commandes pmemsave a donner au moniteur pour copier le reste
  verifier    la trace se tient-elle ? (code 1 si non)
";

/// Pourquoi l'outil s'arrête : un message, et son code de sortie.
struct Arret(String, u8);

impl From<copie::Erreur> for Arret {
    fn from(e: copie::Erreur) -> Arret {
        Arret(e.to_string(), 2)
    }
}

impl From<io::Error> for Arret {
    fn from(e: io::Error) -> Arret {
        match e.kind() {
            // `trace-hote ... | head` : le lecteur a eu ce qu'il voulait.
            io::ErrorKind::BrokenPipe => Arret(String::new(), 0),
            _ => Arret(e.to_string(), 2),
        }
    }
}

fn lancer(arguments: &[String], sortie: &mut dyn Write) -> Result<u8, Arret> {
    let [commande, dossier] = arguments else {
        return Err(Arret(USAGE.into(), 2));
    };
    let chemin = Path::new(dossier);
    match commande.as_str() {
        "regions" => {
            let fichier = chemin.join(DESCRIPTEUR);
            let descripteur = std::fs::read(&fichier).map_err(|e| Arret(format!("{} : {e}", fichier.display()), 2))?;
            if dossier.contains(['"', '\\', '\n']) {
                return Err(Arret(format!("{dossier:?} : un nom que le moniteur de QEMU ne saurait pas lire"), 2));
            }
            for r in copie::regions(&descripteur)? {
                writeln!(sortie, "pmemsave {:#x} {} \"{dossier}/{}\"", r.adresse, r.octets, r.fichier)?;
            }
            Ok(0)
        }
        "verifier" => {
            let bilan = verifier(&Copie::charger(chemin)?);
            write!(sortie, "{bilan}")?;
            Ok(if bilan.ok() { 0 } else { 1 })
        }
        _ => Err(Arret(USAGE.into(), 2)),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut sortie = io::BufWriter::new(io::stdout().lock());
    let resultat = lancer(&arguments, &mut sortie).and_then(|code| Ok(sortie.flush().map(|()| code)?));
    match resultat {
        Ok(code) => code.into(),
        Err(Arret(message, code)) => {
            if !message.is_empty() {
                eprintln!("trace-hote : {}", message.trim_end());
            }
            code.into()
        }
    }
}
