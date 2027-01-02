//! Le flamegraph : l'arbre du profil, dessiné (l'idée est de Brendan Gregg,
//! 2011).
//!
//! COMMENT LE LIRE. En bas, tout ; au-dessus, les tâches ; puis chaque
//! fonction posée sur celle qui l'a appelée. La LARGEUR est la part du
//! temps. Ce qui compte, ce sont les plateaux : une fonction large sans rien
//! dessus travaille elle-même. L'ordre de gauche à droite ne dit rien (il est
//! alphabétique, pour que deux profils se comparent) : ce n'est pas une
//! ligne de temps, la chronologie est là pour ça.
//!
//! UN FICHIER SVG, écrit à la main : du texte, que tout navigateur affiche,
//! net à toute taille, et le nom entier de chaque fonction au survol. Écarté :
//! `flamegraph.pl`, l'original, un script Perl à installer, avec son
//! JavaScript pour zoomer. Notre dessin n'en a pas : pour zoomer, le format
//! plié s'ouvre dans speedscope.app (`profil`).
//!
//! LES COULEURS ne sont pas décoratives (l'original les tire au hasard dans
//! les rouges, d'où son nom). Une teinte pâle pour le code du noyau, du gris
//! pour ce qui n'en est pas, et trois teintes vives pour ce que demande la
//! ligne de commande (`Marque`), « où sont les verrous ? ». Trois au plus :
//! au-delà, un œil daltonien ne les distingue plus toutes.

use crate::copie::Copie;
use crate::noms::separer;
use crate::profil::{Noeud, PROGRAMME, Profil, est_un_manque};
use crate::temps::Horloge;
use crate::verifier::{Pourcent, etat_des_piles};
use std::fmt;
use std::io::{self, Write};

/// En pixels : la page, ses marges, un étage.
const LARGEUR: f64 = 1300.0;
const MARGE: f64 = 14.0;
const ETAGE: u32 = 19;
const TITRES: u32 = 68;
const LEGENDE: u32 = 40;

/// La chasse d'un caractère à 11 px : les polices à chasse fixe sont toutes
/// à 0,6 fois leur taille, ou un peu moins. C'est ce qui permet de savoir ici
/// quel nom tient dans son rectangle, sans connaître la police du lecteur.
const CHASSE: f64 = 6.65;

/// Sous cette largeur, un rectangle n'est plus qu'un trait : on ne le
/// dessine pas, et le sous-titre le dit.
const PLUS_PETIT: f64 = 2.5;

/// Des fonctions à faire ressortir : celles dont le nom contient `motif`.
/// Le noyau et ses modules ne sont connus que de la ligne de commande : cet
/// outil sert à d'autres.
pub struct Marque {
    pub nom: String,
    pub motif: String,
}

/// Le nombre de marques qui ont une couleur à elles.
pub const MARQUES_MAX: usize = 3;

/// Leurs couleurs, et celle du texte dessus. Vérifiées deux à deux pour les
/// daltonismes courants, sur fond blanc.
const TEINTES: [(&str, &str); MARQUES_MAX] = [("#f47230", "#191919"), ("#00b894", "#191919"), ("#6a4ce2", "#ffffff")];

/// Un texte dans du XML.
struct Xml<'a>(&'a str);

impl fmt::Display for Xml<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.chars().try_for_each(|c| match c {
            '&' => f.write_str("&amp;"),
            '<' => f.write_str("&lt;"),
            '>' => f.write_str("&gt;"),
            '"' => f.write_str("&quot;"),
            // Interdits en XML, même échappés.
            c if c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}') => f.write_str("?"),
            c => write!(f, "{c}"),
        })
    }
}

/// Le nom d'une fonction, en `place` caractères au plus. On enlève d'abord
/// les modules, de l'extérieur vers l'intérieur : la fin dit ce que fait la
/// fonction. Puis on coupe, si ce qui reste est encore reconnaissable.
pub fn tenir(nom: &str, place: usize) -> String {
    let taille = |s: &str| s.chars().count();
    let mut reste = nom;
    while taille(reste) > place {
        match separer(reste) {
            Some((_, suite)) => reste = suite,
            None if place >= 5 => return reste.chars().take(place - 2).collect::<String>() + "..",
            None => return String::new(),
        }
    }
    reste.into()
}

struct Dessin<'a> {
    sortie: &'a mut dyn Write,
    marques: &'a [Marque],
    /// Tout, en échantillons : la largeur entière.
    total: u64,
    /// L'ordonnée de l'étage du bas.
    bas: u32,
}

impl Dessin<'_> {
    fn classe(&self, nom: &str, etage: u32) -> String {
        match (etage, self.marques.iter().position(|m| nom.contains(&m.motif))) {
            // Le nom d'une tâche n'est pas celui d'une fonction.
            (0 | 1, _) => "tache".into(),
            (_, Some(i)) => format!("m{i}"),
            _ if nom == PROGRAMME => "programme".into(),
            _ if est_un_manque(nom) => "manque".into(),
            _ => "noyau".into(),
        }
    }

    /// Un nœud et ce qu'il porte, à partir de `avant` échantillons du bord
    /// gauche.
    fn noeud(&mut self, nom: &str, n: &Noeud, avant: u64, etage: u32) -> io::Result<()> {
        let largeur = pixels(n.total, self.total);
        if largeur < PLUS_PETIT {
            return Ok(());
        }
        let (x, y) = (MARGE + pixels(avant, self.total), self.bas - etage * ETAGE);
        let classe = self.classe(nom, etage);
        write!(self.sortie, "<g class=\"{classe}\"><title>{} : {}", Xml(nom), Part(n.total, self.total))?;
        if n.soi > 0 && n.soi < n.total {
            write!(self.sortie, ", dont {} en propre", n.soi)?;
        }
        // Un pixel entre deux voisins.
        write!(self.sortie, "</title><rect x=\"{x:.1}\" y=\"{y}\" width=\"{:.1}\" height=\"{}\" rx=\"2\"/>", largeur - 1.0, ETAGE - 1)?;
        let texte = tenir(nom, ((largeur - 9.0) / CHASSE).max(0.0) as usize);
        if !texte.is_empty() {
            write!(self.sortie, "<text x=\"{:.1}\" y=\"{}\">{}</text>", x + 4.0, y + 13, Xml(&texte))?;
        }
        writeln!(self.sortie, "</g>")?;
        let mut avant = avant;
        for (nom, enfant) in &n.enfants {
            self.noeud(nom, enfant, avant, etage + 1)?;
            avant += enfant.total;
        }
        Ok(())
    }
}

/// `2000 echantillons, 24.7 %`
struct Part(u64, u64);

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = if self.0 > 1 { "s" } else { "" };
        write!(f, "{} echantillon{s}, {}", self.0, Pourcent(self.0 as usize, self.1 as usize))
    }
}

/// La largeur que prennent `echantillons` sur `total`.
fn pixels(echantillons: u64, total: u64) -> f64 {
    echantillons as f64 / total as f64 * (LARGEUR - 2.0 * MARGE)
}

/// Les étages dessinés sous `n`, lui compris.
fn etages(n: &Noeud, total: u64) -> u32 {
    if pixels(n.total, total) < PLUS_PETIT {
        return 0;
    }
    1 + n.enfants.values().map(|e| etages(e, total)).max().unwrap_or(0)
}

/// Les échantillons qui passent par une fonction que `m` désigne, comptés une
/// fois même si plusieurs s'appellent l'une l'autre.
fn marques(n: &Noeud, m: &Marque, etage: u32) -> u64 {
    let dans = |(nom, e): (&String, &Noeud)| if etage > 0 && nom.contains(&m.motif) { e.total } else { marques(e, m, etage + 1) };
    n.enfants.iter().map(dans).sum()
}

/// Ce qu'il faut savoir avant de croire le dessin : d'où il vient, ce qu'il
/// montre, ce qui lui manque. Une image voyage sans le reste.
pub fn sous_titres(copie: &Copie, profil: &Profil) -> Vec<String> {
    let e = &copie.entete;
    let hz = e.piles.map_or(0, |p| p.hz);
    let mut l = vec![format!(
        "noyau {:.8} ; {} processeur{}, {hz} piles par seconde chacun ; repos non dessine ({} echantillons)",
        e.build_id.to_string(),
        e.processeurs,
        if e.processeurs > 1 { "s" } else { "" },
        profil.repos,
    )];
    let perdues: u64 = copie.piles.iter().map(|a| a.perdus).sum();
    if perdues > 0 {
        l.push(format!("{perdues} piles PERDUES, les anneaux etant pleins"));
    }
    l.extend(etat_des_piles(copie, &Horloge::new(e)));
    let moins = PLUS_PETIT / pixels(1, 1) * 100.0;
    l.push(format!("largeur : part des echantillons (moins de {moins:.1} % : pas dessine) ; de gauche a droite : l'alphabet, pas le temps"));
    l
}

/// Dessine `profil`. `lignes` vont sous le titre : ce que contient la trace,
/// et ce qui y manque.
pub fn flamme(profil: &Profil, marques_: &[Marque], titre: &str, lignes: &[String], sortie: &mut dyn Write) -> io::Result<()> {
    let total = profil.racine.total.max(1);
    let haut = TITRES + 16 * lignes.len() as u32;
    let bas = haut + ETAGE * (etages(&profil.racine, total).max(1) - 1);
    let hauteur = bas + ETAGE + LEGENDE;
    write!(
        sortie,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {LARGEUR} {hauteur}\" width=\"{LARGEUR}\" height=\"{hauteur}\">\n\
         <style>\n\
         text{{font:11px ui-monospace,SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono',monospace;fill:#191919}}\n\
         .titre{{font:600 18px system-ui,sans-serif}}\n\
         .dit,.legende{{font:12.5px system-ui,sans-serif;fill:#666}}\n\
         .noyau{{fill:#b6d5f8}}.tache{{fill:#e4e4e4}}.programme{{fill:#cfcfcf}}\n\
         .manque rect,rect.manque{{fill:#fff;stroke:#8a8a8a;stroke-dasharray:3 2}}\n"
    )?;
    for (i, (fond, texte)) in TEINTES.iter().enumerate().take(marques_.len()) {
        write!(sortie, ".m{i}{{fill:{fond}}}.m{i} text{{fill:{texte}}}")?;
    }
    writeln!(
        sortie,
        "\ng:hover rect{{stroke:#191919;stroke-dasharray:none}}\n</style>\n\
         <rect width=\"{LARGEUR}\" height=\"{hauteur}\" fill=\"#fff\"/>\n\
         <text class=\"titre\" x=\"{MARGE}\" y=\"28\">{}</text>",
        Xml(titre)
    )?;
    for (i, l) in lignes.iter().enumerate() {
        writeln!(sortie, "<text class=\"dit\" x=\"{MARGE}\" y=\"{}\">{}</text>", 50 + 16 * i, Xml(l))?;
    }
    let tout = "tout ce qui n'est pas le repos";
    Dessin { sortie, marques: marques_, total, bas }.noeud(tout, &profil.racine, 0, 0)?;

    // La légende : seulement ce qui est dans le dessin, avec la part de
    // chaque marque, que les morceaux éparpillés ne montrent pas.
    let mut entrees = vec![("noyau".to_string(), "code du noyau".to_string())];
    for (i, m) in marques_.iter().enumerate() {
        let n = marques(&profil.racine, m, 0);
        entrees.push((format!("m{i}"), format!("{} : {}", m.nom, Pourcent(n as usize, total as usize))));
    }
    entrees.push(("programme".into(), "code des programmes".into()));
    if a_un_manque(&profil.racine) {
        entrees.push(("manque".into(), "pile dont la racine manque".into()));
    }
    let mut x = MARGE;
    let y = bas + ETAGE + 14;
    for (classe, nom) in entrees {
        writeln!(
            sortie,
            "<rect class=\"{classe}\" x=\"{x}\" y=\"{y}\" width=\"12\" height=\"12\" rx=\"2\"/>\
             <text class=\"legende\" x=\"{}\" y=\"{}\">{}</text>",
            x + 18.0,
            y + 10,
            Xml(&nom)
        )?;
        x += 46.0 + 6.8 * nom.chars().count() as f64;
    }
    writeln!(sortie, "</svg>")
}

fn a_un_manque(n: &Noeud) -> bool {
    n.enfants.iter().any(|(nom, e)| est_un_manque(nom) || a_un_manque(e))
}
