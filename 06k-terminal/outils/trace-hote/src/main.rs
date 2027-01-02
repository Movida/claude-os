//! La ligne de commande de l'outil de l'hôte (voir lib.rs).

use std::fmt::Display;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use trace::descripteur::BuildId;
use trace_hote::chronologie::{chronologie, liste_des_appels, tableau};
use trace_hote::copie::{self, Copie, DESCRIPTEUR};
use trace_hote::elf::Elf;
use trace_hote::flamme::{MARQUES_MAX, Marque, flamme, sous_titres};
use trace_hote::noms::{self, Nommeur};
use trace_hote::panique;
use trace_hote::perfetto::perfetto;
use trace_hote::profil::Profil;
use trace_hote::symboles::Symboles;
use trace_hote::temps::Horloge;
use trace_hote::verifier::{etat, verifier};

const USAGE: &str = "\
usage : trace-hote COMMANDE DOSSIER [OPTIONS]
        trace-hote panique JOURNAL --noyau ELF --symboles FICHIER

DOSSIER est une copie de la trace, prise machine arretee (`stop`) par le
moniteur de QEMU. D'abord DOSSIER/descripteur.bin, puis ce que dit `regions`.

  regions      les commandes pmemsave a donner au moniteur pour copier le reste
  verifier     la trace se tient-elle ? (code 1 si non)
  chronologie  une ligne par evenement
  appels       une ligne par appel systeme : resultat et duree
  tableau      par appel systeme : nombre, total, mediane, 99e centile, maximum
  perfetto     du JSON pour ui.perfetto.dev
  plie         les piles, `tache;fonction;...;fonction nombre` : pour grep,
               diff, speedscope.app
  flamme       les piles en un dessin (SVG) ; plie et flamme demandent --noyau

JOURNAL est ce que la machine a ecrit sur son port serie.

  panique      la suite des appels de chaque panique, avec les noms

  --noyau ELF        le noyau de la trace (verifie par son build-id), et
  --symboles FICHIER ses symboles, la sortie de `nm -C -S ELF` : pour nommer
                     les verrous et les endroits du code
  --appels FICHIER   les noms des appels systeme, une ligne `numero nom` chacun
  --tache QUI        sauf perfetto : cette tache seulement, par son nom, son
                     tid, ou #n, son numero dans la trace
  --titre TEXTE      flamme : le titre du dessin
  --marquer NOM=MOTIF
                     flamme : une couleur pour les fonctions dont le nom
                     contient MOTIF, et leur part ; trois fois au plus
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

fn fichier(chemin: &Path) -> Result<Vec<u8>, Arret> {
    std::fs::read(chemin).map_err(|e| Arret(format!("{} : {e}", chemin.display()), 2))
}

fn texte(chemin: &str) -> Result<String, Arret> {
    String::from_utf8(fichier(Path::new(chemin))?).map_err(|_| Arret(format!("{chemin} : pas du texte"), 2))
}

/// Les options, telles qu'écrites.
#[derive(Default, PartialEq)]
struct Options<'a> {
    noyau: Option<&'a str>,
    symboles: Option<&'a str>,
    appels: Option<&'a str>,
    tache: Option<&'a str>,
    titre: Option<&'a str>,
    marques: Vec<(&'a str, &'a str)>,
}

impl<'a> Options<'a> {
    fn lire(mut arguments: &'a [String]) -> Option<Options<'a>> {
        let mut o = Options::default();
        while let [nom, valeur, reste @ ..] = arguments {
            arguments = reste;
            if nom == "--marquer" {
                o.marques.push(valeur.split_once('=').filter(|(nom, motif)| !nom.is_empty() && !motif.is_empty())?);
                continue;
            }
            let option = match nom.as_str() {
                "--noyau" => &mut o.noyau,
                "--symboles" => &mut o.symboles,
                "--appels" => &mut o.appels,
                "--tache" => &mut o.tache,
                "--titre" => &mut o.titre,
                _ => return None,
            };
            *option = Some(valeur);
        }
        (arguments.is_empty() && o.marques.len() <= MARQUES_MAX).then_some(o)
    }

    /// Les noms qu'elles donnent, une fois l'ELF reconnu comme celui de la
    /// trace.
    fn nommeur<'c>(&self, copie: &'c Copie) -> Result<Nommeur<'c>, Arret> {
        let mut noms = Nommeur::new(copie);
        if let Some(f) = self.appels {
            noms.appels = noms::lire_appels(&texte(f)?).map_err(|e| Arret(format!("{f}, {e}"), 2))?;
        }
        let attendu = copie.entete.build_id;
        noms.noyau = self.noyau(|b| *b == attendu, "cette trace", &attendu)?;
        Ok(noms)
    }

    /// L'ELF et ses symboles, s'ils sont donnés, et si `reconnu` retrouve
    /// son build-id. Sinon, l'erreur dit celui de `quoi`.
    fn noyau(&self, reconnu: impl Fn(&BuildId) -> bool, quoi: &str, attendu: &dyn Display) -> Result<Option<(Elf, Symboles)>, Arret> {
        let (elf, symboles) = match (self.noyau, self.symboles) {
            (None, None) => return Ok(None),
            (Some(elf), Some(symboles)) => (elf, symboles),
            _ => return Err(Arret("--noyau et --symboles vont ensemble".into(), 2)),
        };
        let lu = Elf::lire(fichier(Path::new(elf))?).ok_or(Arret(format!("{elf} : pas un ELF x86_64"), 2))?;
        match lu.build_id() {
            Some(b) if reconnu(&b) => Ok(Some((lu, Symboles::lire(&texte(symboles)?)))),
            Some(b) => Err(Arret(format!("{elf} n'est pas le noyau de {quoi} : build-id {b}, attendu {attendu}"), 2)),
            None => Err(Arret(format!("{elf} : pas de build-id (`--build-id` a l'edition de liens)"), 2)),
        }
    }

    /// Les suites d'appels d'un journal, avec les noms qu'elles donnent.
    fn paniques(&self, journal: &str, sortie: &mut dyn Write) -> Result<u8, Arret> {
        // Un programme écrit ce qu'il veut sur le port série.
        let suites = panique::lire(&String::from_utf8_lossy(&fichier(Path::new(journal))?));
        if suites.is_empty() {
            return Err(Arret(format!("{journal} : aucune suite d'appels"), 2));
        }
        for s in &suites {
            // Le noyau n'en dit que le début.
            let reconnu = |b: &BuildId| !s.noyau.is_empty() && b.to_string().starts_with(&s.noyau);
            let noyau = self.noyau(reconnu, "cette panique", &s.noyau)?;
            let Some((_, symboles)) = noyau else {
                return Err(Arret("panique demande --noyau et --symboles".into(), 2));
            };
            panique::nommer(s, &symboles, sortie)?;
        }
        Ok(0)
    }

    /// Le profil qu'elles demandent.
    fn profil(&self, copie: &Copie) -> Result<Profil, Arret> {
        if copie.entete.piles.is_none() {
            return Err(Arret("cette trace n'a pas de piles".into(), 2));
        }
        if self.noyau.is_none() {
            return Err(Arret("sans --noyau et --symboles, une pile n'est qu'une suite de nombres".into(), 2));
        }
        Ok(Profil::new(copie, &self.nommeur(copie)?, self.tache))
    }
}

fn lancer(arguments: &[String], sortie: &mut dyn Write) -> Result<u8, Arret> {
    let usage = || Arret(USAGE.into(), 2);
    let [commande, dossier, options @ ..] = arguments else {
        return Err(usage());
    };
    let options = Options::lire(options).ok_or_else(usage)?;
    // Une option que la commande ignorerait est une faute, pas un détail.
    let inutile = match commande.as_str() {
        "regions" | "verifier" => options != Options::default(),
        "flamme" => false,
        "panique" => options != Options { noyau: options.noyau, symboles: options.symboles, ..Options::default() },
        autre => options.titre.is_some() || !options.marques.is_empty() || autre == "perfetto" && options.tache.is_some(),
    };
    if inutile {
        return Err(usage());
    }
    if commande == "panique" {
        return options.paniques(dossier, sortie);
    }
    let chemin = Path::new(dossier);
    let commande = match commande.as_str() {
        "regions" => {
            let descripteur = fichier(&chemin.join(DESCRIPTEUR))?;
            if dossier.contains(['"', '\\', '\n']) {
                return Err(Arret(format!("{dossier:?} : un nom que le moniteur de QEMU ne saurait pas lire"), 2));
            }
            for r in copie::regions(&descripteur)? {
                writeln!(sortie, "pmemsave {:#x} {} \"{dossier}/{}\"", r.adresse, r.octets, r.fichier)?;
            }
            return Ok(0);
        }
        "verifier" => {
            let bilan = verifier(&Copie::charger(chemin)?);
            write!(sortie, "{bilan}")?;
            return Ok(if bilan.ok() { 0 } else { 1 });
        }
        "chronologie" => chronologie,
        "appels" => liste_des_appels,
        "tableau" => tableau,
        "perfetto" => {
            let copie = Copie::charger(chemin)?;
            let etat = etat(&copie, &Horloge::new(&copie.entete));
            perfetto(&copie, &options.nommeur(&copie)?, &etat, sortie)?;
            return Ok(0);
        }
        "plie" => {
            let copie = Copie::charger(chemin)?;
            let profil = options.profil(&copie)?;
            // À part : une ligne de plus, et le format n'est plus le même.
            etat(&copie, &Horloge::new(&copie.entete)).iter().for_each(|l| eprintln!("# {l}"));
            profil.plier(sortie)?;
            return Ok(0);
        }
        "flamme" => {
            let copie = Copie::charger(chemin)?;
            let profil = options.profil(&copie)?;
            let marques: Vec<_> =
                options.marques.iter().map(|(nom, motif)| Marque { nom: nom.to_string(), motif: motif.to_string() }).collect();
            let titre = options.titre.unwrap_or("Ou passe le temps du noyau");
            flamme(&profil, &marques, titre, &sous_titres(&copie, &profil), sortie)?;
            return Ok(0);
        }
        _ => return Err(usage()),
    };
    let copie = Copie::charger(chemin)?;
    let noms = options.nommeur(&copie)?;
    // En tête de chaque texte, ce que la trace contient et ce qui y manque.
    for l in etat(&copie, &Horloge::new(&copie.entete)) {
        writeln!(sortie, "# {l}")?;
    }
    commande(&copie, &noms, options.tache, sortie)?;
    Ok(0)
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
