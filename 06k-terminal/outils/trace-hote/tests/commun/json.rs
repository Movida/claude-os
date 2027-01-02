//! Un lecteur de JSON, strict : ce qu'il refuse, Perfetto le refuserait
//! peut-être aussi.

use std::iter::Peekable;
use std::str::Chars;

#[derive(Clone, PartialEq, Debug)]
pub enum Json {
    Nombre(String),
    Texte(String),
    Liste(Vec<Json>),
    Objet(Vec<(String, Json)>),
}

impl Json {
    pub fn lire(texte: &str) -> Option<Json> {
        let mut c = texte.chars().peekable();
        let j = valeur(&mut c)?;
        blancs(&mut c);
        c.next().is_none().then_some(j)
    }

    /// Le champ `nom` d'un objet.
    pub fn champ(&self, nom: &str) -> Option<&Json> {
        let Json::Objet(champs) = self else { return None };
        champs.iter().find(|(n, _)| n == nom).map(|(_, v)| v)
    }

    pub fn texte(&self) -> &str {
        match self {
            Json::Texte(t) | Json::Nombre(t) => t,
            autre => panic!("{autre:?} : pas un texte"),
        }
    }
}

fn blancs(c: &mut Peekable<Chars>) {
    while c.next_if(|c| " \n\r\t".contains(*c)).is_some() {}
}

/// `un, un, ... fermant`
fn suite(c: &mut Peekable<Chars>, fermant: char, un: &mut dyn FnMut(&mut Peekable<Chars>) -> Option<()>) -> Option<()> {
    blancs(c);
    if c.next_if_eq(&fermant).is_some() {
        return Some(());
    }
    loop {
        un(c)?;
        blancs(c);
        match c.next()? {
            ',' => {}
            x if x == fermant => return Some(()),
            _ => return None,
        }
    }
}

fn valeur(c: &mut Peekable<Chars>) -> Option<Json> {
    blancs(c);
    match *c.peek()? {
        '"' => Some(Json::Texte(chaine(c)?)),
        '[' => {
            c.next();
            let mut l = vec![];
            suite(c, ']', &mut |c| Some(l.push(valeur(c)?)))?;
            Some(Json::Liste(l))
        }
        '{' => {
            c.next();
            let mut o: Vec<(String, Json)> = vec![];
            suite(c, '}', &mut |c| {
                blancs(c);
                let nom = chaine(c)?;
                blancs(c);
                c.next_if_eq(&':')?;
                // Un champ donné deux fois : chaque lecteur choisit le sien.
                let nouveau = o.iter().all(|(n, _)| *n != nom);
                o.push((nom, valeur(c)?));
                nouveau.then_some(())
            })?;
            Some(Json::Objet(o))
        }
        _ => {
            let mut n = String::new();
            while let Some(x) = c.next_if(|c| c.is_ascii_digit() || "-.".contains(*c)) {
                n.push(x);
            }
            let sans_signe = n.strip_prefix('-').unwrap_or(&n);
            let (entier, decimales) = sans_signe.split_once('.').unwrap_or((sans_signe, "0"));
            let chiffres = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            let juste = chiffres(entier) && chiffres(decimales) && (entier == "0" || !entier.starts_with('0'));
            juste.then_some(Json::Nombre(n))
        }
    }
}

fn chaine(c: &mut Peekable<Chars>) -> Option<String> {
    c.next_if_eq(&'"')?;
    let mut s = String::new();
    loop {
        s.push(match c.next()? {
            '"' => return Some(s),
            '\\' => match c.next()? {
                x @ ('"' | '\\' | '/') => x,
                'u' => {
                    let code: String = c.take(4).collect();
                    char::from_u32(u32::from_str_radix(&code, 16).ok()?)?
                }
                _ => return None,
            },
            x if x.is_control() => return None,
            x => x,
        });
    }
}
