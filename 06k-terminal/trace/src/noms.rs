//! Les noms des tâches, à part des événements.
//!
//! Un événement ne porte que le numéro de sa tâche. Son nom est ici, dans
//! une table que le noyau remplit à la création de la tâche et quand elle
//! change de nom : les `saved_cmdlines` de Linux. Le noyau range ce nom sous
//! un verrou, donc hors de portée d'une interruption ; ici, l'hôte le relit
//! machine arrêtée, sans verrou.
//!
//! La table a une taille fixe, une puissance de deux : la tâche n va à la
//! place n modulo la taille. Une tâche plus récente peut donc prendre la
//! place d'une ancienne ; le numéro écrit dans la place le dit, et la
//! chronologie garde alors le numéro seul. Mieux vaut un nom manquant qu'un
//! nom faux.
//!
//! ```text
//! mot 0 : la tâche (32) | le tid (32)
//! mots 1 et 2 : le nom, 16 octets, complété de zéros
//! mot 3 : le pid (32) | le genre (32)
//! ```
//!
//! L'écrivain met d'abord le mot 0 à zéro, écrit les trois autres, puis le
//! mot 0 : la machine arrêtée au milieu, la place se lit comme vide.
//!
//! C'est la seule chose qu'un programme choisit et que la trace garde
//! (`prctl(PR_SET_NAME)`, 15 octets) : n'importe quels octets, pas forcément
//! du texte. Qui les affiche les échappe.

/// Le nombre de mots d'une place de la table.
pub const MOTS: usize = 4;
/// Le nom : 15 octets et un zéro, le `TASK_COMM_LEN` de Linux.
pub const TAILLE_NOM: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Genre {
    /// Le fil d'un programme.
    Programme = 0,
    /// Une tâche du noyau.
    Noyau = 1,
    /// La tâche inactive d'un processeur : elle tourne quand il n'a rien à
    /// faire.
    Inactive = 2,
}

/// Ce que la table dit d'une tâche.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Identite {
    /// Son numéro dans la trace, à partir de 1 (0 : une place vide).
    pub tache: u32,
    pub tid: u32,
    /// Son processus ; 0 pour une tâche du noyau.
    pub pid: u32,
    pub genre: Genre,
    pub nom: [u8; TAILLE_NOM],
}

/// La place de la tâche `tache` dans une table de `taille` places, une
/// puissance de deux.
#[inline]
pub const fn place(tache: u32, taille: usize) -> usize {
    tache as usize & (taille - 1)
}

impl Identite {
    pub const fn coder(&self) -> [u64; MOTS] {
        let n = u128::from_le_bytes(self.nom);
        [self.tache as u64 | (self.tid as u64) << 32, n as u64, (n >> 64) as u64, self.pid as u64 | (self.genre as u64) << 32]
    }

    /// `None` : une place vide, inachevée ou abîmée.
    pub fn lire(mots: [u64; MOTS]) -> Option<Identite> {
        let genre = match mots[3] >> 32 {
            0 => Genre::Programme,
            1 => Genre::Noyau,
            2 => Genre::Inactive,
            _ => return None,
        };
        let nom = (mots[1] as u128 | (mots[2] as u128) << 64).to_le_bytes();
        let i = Identite { tache: mots[0] as u32, tid: (mots[0] >> 32) as u32, pid: mots[3] as u32, genre, nom };
        (i.tache != 0).then_some(i)
    }

    /// Les octets du nom, sans les zéros qui le complètent.
    pub fn octets_du_nom(&self) -> &[u8] {
        let fin = self.nom.iter().position(|&o| o == 0).unwrap_or(TAILLE_NOM);
        &self.nom[..fin]
    }
}
