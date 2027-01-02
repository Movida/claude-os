//! Les noms des adresses du noyau, d'après `nm -C -S`.
//!
//! `nm` plutôt que notre propre lecture de la table des symboles : lire la
//! table prendrait trente lignes, mais les noms y sont codés (le « mangling »
//! v0 de Rust, une grammaire entière), et `nm -C` les décode. Le Makefile
//! l'appelle et nous donne sa sortie : l'outil ne lance aucun programme.

/// Un symbole de `nm`.
struct Symbole {
    adresse: u64,
    /// Inconnue pour une étiquette de l'assembleur, qui n'en déclare pas.
    taille: Option<u64>,
    nom: String,
}

/// Les symboles du noyau, par adresse.
pub struct Symboles(Vec<Symbole>);

impl Symboles {
    /// Lit la sortie de `nm -C -S` : `adresse [taille] sorte nom`. Les lignes
    /// d'une autre forme (un symbole absolu, ou non défini) sont passées.
    pub fn lire(nm: &str) -> Symboles {
        let mut s: Vec<_> = nm.lines().filter_map(Symboles::ligne).collect();
        // Plusieurs noms pour une adresse (`__texte_debut` et `_start`) : le
        // plus parlant d'abord. Celui qui a une taille, puis un chemin de
        // Rust, puis ceux qui ne sont pas des bornes de l'éditeur de liens.
        s.sort_by_key(|s| (s.adresse, s.taille.is_none(), !s.nom.contains("::"), s.nom.starts_with("__")));
        s.dedup_by_key(|s| s.adresse);
        Symboles(s)
    }

    fn ligne(l: &str) -> Option<Symbole> {
        let (adresse, reste) = l.split_once(' ')?;
        let adresse = u64::from_str_radix(adresse, 16).ok()?;
        let (champ, suite) = reste.split_once(' ')?;
        let (taille, sorte, nom) = match champ.len() {
            1 => (None, champ, suite),
            _ => {
                let (sorte, nom) = suite.split_once(' ')?;
                (Some(u64::from_str_radix(champ, 16).ok()?), sorte, nom)
            }
        };
        // Ni les absolus (des constantes de l'éditeur de liens), ni les
        // constantes anonymes du compilateur.
        (!matches!(sorte, "a" | "A") && !nom.starts_with("anon.")).then(|| Symbole { adresse, taille, nom: nom.into() })
    }

    /// Le symbole où tombe `adresse`, et de combien elle le dépasse.
    pub fn chercher(&self, adresse: u64) -> Option<(&str, u64)> {
        let i = self.0.partition_point(|s| s.adresse <= adresse).checked_sub(1)?;
        let s = &self.0[i];
        let ecart = adresse - s.adresse;
        // Entre la fin d'un symbole et le début du suivant, il n'y a rien à
        // nommer. Sans taille, on va jusqu'au suivant.
        s.taille.is_none_or(|t| ecart < t).then_some((&s.nom, ecart))
    }
}

/// Un chemin de Rust sans ses paramètres :
///
/// ```text
/// <noyau::vga::Ecran>::effacer                      noyau::vga::Ecran::effacer
/// noyau::irq::gerer::<noyau::irq::essai::{closure}> noyau::irq::gerer
/// <noyau::a::F as core::ops::Fn<(u8,)>>::call       noyau::a::F::call
/// ```
///
/// Plus court à lire, et surtout : deux copies d'une même fonction générique
/// (`Verrou<A>::verrouiller` et `Verrou<B>::verrouiller`) n'en font plus
/// qu'une, ce qu'on veut dans un profil.
pub fn nom_court(nom: &str) -> String {
    let mut court = String::new();
    let mut reste = nom;
    while let Some(i) = reste.find('<') {
        let Some(fin) = fermante(&reste[i..]) else { return nom.into() };
        court += &reste[..i];
        // Après un nom, `<...>` ou `::<...>` sont ses paramètres ; ailleurs,
        // un chemin commence : `<T>` ou `<T as Trait>`, dont on garde T.
        if let Some(chemin) = court.strip_suffix("::") {
            court.truncate(chemin.len());
        } else if !court.ends_with(|c: char| c.is_alphanumeric() || c == '_') {
            court += &nom_court(avant_as(&reste[i + 1..i + fin]));
        }
        reste = &reste[i + fin + 1..];
    }
    court + reste
}

/// La place du `>` qui répond au `<` par lequel commence `s`. Celui de `->`
/// ne ferme rien.
fn fermante(s: &str) -> Option<usize> {
    let mut profondeur = 0;
    let mut avant = ' ';
    for (i, c) in s.char_indices() {
        match c {
            '<' => profondeur += 1,
            '>' if avant != '-' => profondeur -= 1,
            _ => {}
        }
        if profondeur == 0 {
            return Some(i);
        }
        avant = c;
    }
    None
}

/// `T as Trait` : T, le « as » n'étant pas dans une parenthèse de T.
fn avant_as(s: &str) -> &str {
    let mut profondeur = 0;
    let mut avant = ' ';
    for (i, c) in s.char_indices() {
        match c {
            '<' | '(' | '[' => profondeur += 1,
            '>' if avant == '-' => {}
            '>' | ')' | ']' => profondeur -= 1,
            ' ' if profondeur == 0 && s[i..].starts_with(" as ") => return &s[..i],
            _ => {}
        }
        avant = c;
    }
    s
}
