//! Les inodes de /proc et de /sys (depuis 6f) : leurs dates, le
//! propriétaire qu'ils gardent, et ce qui les tient.
//!
//! Chez Linux, un inode de /proc ou de /sys n'existe pas d'avance : il est
//! fait à la première recherche de son nom (`proc_pid_make_inode`,
//! `proc_get_inode`, `proc_sys_make_inode`, `kernfs_get_inode`), ou par le
//! readdir de son dossier qui le remplit (`proc_fill_cache`,
//! `proc_sys_fill_cache`), daté de cet instant (`simple_inode_init_ts`), et
//! gardé en mémoire avec son dentry tant que rien ne le rend invalide : la
//! fin de sa tâche (`proc_flush_pid`), une recherche qui ne trouve plus son
//! descripteur (`tid_fd_revalidate`), ou, sous /proc/net, chaque recherche
//! (`proc_net_d_revalidate` rend 0 : un inode neuf à chaque fois). Chaque
//! recherche qui le trouve met à jour son propriétaire (`pid_update_inode`).
//! Un inode TENU (un fichier ouvert, un dossier courant, un appel en cours :
//! le `path_get`) reste même invalide, avec ses dates et le propriétaire de
//! sa dernière mise à jour, et un dentry tient son dossier parent. Sous la
//! pression de la mémoire, ceux que rien ne tient partent (le LRU du cache
//! des dentries), et la recherche suivante en fait un neuf, daté de nouveau
//! (mesuré sous Linux 6.18.33 ; pour ce qui est de /sys, sous le Linux
//! de référence).
//!
//! Ce module en est la table, pour /proc (procfs.rs) et /sys (vfs.rs) : une
//! INSTANCE par inode vivant, avec ses dates, son propriétaire et son mode
//! (ceux de sa dernière mise à jour), ce qui la tient, ses enfants (les
//! instances qui la nomment comme dossier parent), et si une recherche peut
//! encore la trouver (valide). Le numéro d'un objet de /proc dit l'entrée
//! (sa « base » : ce qu'elle est, procfs.rs) et l'instance (sa
//! « génération », dans des bits que la base laisse libres) : l'ancienne
//! instance d'une entrée, tenue et invalide, et la nouvelle sont deux
//! objets, comme deux inodes chez Linux. Une génération vient d'un compteur
//! de la table : une instance neuve a un numéro neuf (Linux donne à chacune
//! le sien, `get_next_ino` : fd/3 fermé puis rouvert change de numéro,
//! mesuré), jusqu'à ce que le compteur fasse le tour de ses bits.
//!
//! Options écartées :
//!   - des dates calculées à chaque appel, celles d'avant (6d à 6f) : le
//!     lancement du processus pour tout /proc/<pid>, le montage pour la
//!     partie fixe et /sys, et 1970 à root pour l'entrée d'un processus
//!     recueilli. Rien ne poussait l'heure d'accès, et un /proc/<pid>/fd
//!     tenu changeait de propriétaire au recueil (EACCES pour l'ancien) ;
//!   - les dates dans l'entrée du processus : elle part au recueil, alors
//!     qu'un inode tenu lui survit ; et les entrées de la partie fixe, de
//!     /proc/net et de /sys n'ont pas de processus ;
//!   - le numéro de l'entrée seule, sans génération : deux instances d'une
//!     entrée ne se distinguent plus, et fd/3 rouvert garderait son numéro
//!     d'inode.
//!
//! La table est bornée : au-delà de CAPACITE instances, la recherche qui en
//! fait une neuve évince la moins récemment cherchée de celles que rien ne
//! tient ni ne nomme comme parent (une feuille, comme le LRU des dentries de
//! Linux, qui ne rend un dentry qu'une fois ses enfants partis) ; si toutes
//! sont tenues, la table grandit, et sans mémoire pour cela, la recherche
//! échoue (ENOENT, ce que fait `proc_pid_make_inode` de Linux quand son inode
//! ne se fait pas) ; la lecture d'un dossier, qui n'a pas besoin de tenir
//! l'inode de ce qu'elle liste, met le numéro de la base dans `d_ino`.
//! Écarté : rendre la base comme numéro d'un objet sans instance (la première
//! conception) : la recherche suivante, qui a la place, fait une instance de
//! même numéro (celui d'une entrée sans génération, un nœud de /sys), et le
//! premier `lacher` retire une prise que l'instance n'a jamais eue (0, puis
//! u32::MAX). Une instance part aussi quand plus rien ne la tient ni ne la
//! nomme et qu'elle est invalide.
//!
//! Le dernier verrou de l'ordre : rien ne se prend sous lui. On l'appelle
//! sous le verrou des fichiers (vfs.rs), sous celui d'un processus (la fin
//! d'un fil, processus.rs), jamais sous un autre verrou du dernier niveau.

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

use crate::verrou::Verrou;
use fichiers::Temps;
use fichiers::montages::{Objet, Systeme};

/// Au-delà, une instance neuve en évince une (voir l'en-tête). 1024 : bien
/// plus que ce que touche un programme (`claude -p` en fait une trentaine),
/// et un `ps` qui parcourt /proc pour cent processus y tient. La place est
/// prise au montage de /proc (`reserver`, 120 Kio) et jamais rendue : les
/// instances de la partie fixe et de /sys restent après le programme qui
/// les a cherchées, comme le cache des dentries de Linux, sans que la
/// mémoire libre en change (chaque programme lancé doit rendre toute la
/// sienne, programmes.rs). Linux n'a pas de borne fixe : c'est la mémoire
/// qui manque qui rend ses dentries.
const CAPACITE: usize = 1024;

/// Ce qu'une instance garde de son inode : le propriétaire et le mode de sa
/// dernière mise à jour, ses trois dates.
#[derive(Clone, Copy)]
pub struct Inode {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub atime: Temps,
    pub mtime: Temps,
    pub ctime: Temps,
}

impl Inode {
    /// Un inode neuf, à `uid` et `gid`, de mode `mode`, daté de `maintenant`
    /// (`simple_inode_init_ts`).
    pub fn neuf(uid: u32, gid: u32, mode: u32, maintenant: Temps) -> Inode {
        Inode { uid, gid, mode, atime: maintenant, mtime: maintenant, ctime: maintenant }
    }
}

/// Une instance : l'inode vivant d'une entrée.
struct Instance {
    /// Son système (vfs.rs : PROC, SYS).
    systeme: u8,
    /// Ce que dit son numéro : l'entrée.
    base: u64,
    /// Son numéro : la base et sa génération.
    numero: u64,
    /// L'instance de son dossier, celle par laquelle on l'a trouvée (le
    /// `d_parent`) ; None pour une racine ou un dossier sans instance.
    parent: Option<u64>,
    /// Les fichiers ouverts, les dossiers courants et les appels en cours
    /// qui la tiennent ; un montage, pour celles qu'il épingle.
    tenu: u32,
    /// Les instances qui la nomment comme parent.
    enfants: u32,
    /// Une recherche peut-elle encore la trouver ?
    valide: bool,
    /// Ses dates ont été changées par utimensat dans /sys : kernfs les garde
    /// dans son nœud (`kn->iattr`), pas dans l'inode, et l'inode suivant
    /// les reprend ; l'instance n'est donc plus évincée.
    gardee: bool,
    /// Le rang de sa dernière recherche (le LRU).
    vue: u64,
    inode: Inode,
}

struct Table {
    liste: Vec<Instance>,
    /// Le rang de la dernière recherche.
    recherches: u64,
    /// La prochaine génération.
    generation: u64,
}

static TABLE: Verrou<Table> = Verrou::new(Table { liste: Vec::new(), recherches: 0, generation: 0 });

/// Où une entrée met la génération de ses instances : `bits` bits libres de
/// sa base, à partir du bit `decalage` (0 bit : une seule instance à la
/// fois, son numéro est la base).
#[derive(Clone, Copy)]
pub struct Generation {
    pub decalage: u32,
    pub bits: u32,
}

/// Une recherche (ou le readdir qui remplit un dossier) dans le système
/// `systeme`, de l'entrée `base`, dans le dossier `parent` ; `inode` : ce
/// qu'en dit le système à cet instant (propriétaire, mode) et l'heure.
pub struct Recherche {
    pub systeme: usize,
    pub base: u64,
    pub generation: Generation,
    pub parent: u64,
    pub inode: Inode,
    /// Une recherche met à jour le propriétaire et le mode de l'instance
    /// qu'elle trouve (`pid_update_inode`, `tid_fd_update_inode`) ; le
    /// readdir non (`proc_fill_cache` ne revalide pas le dentry qu'il
    /// trouve), ni /sys et la partie fixe (rien n'y change).
    pub mettre_a_jour: bool,
    /// Toujours une instance neuve, l'ancienne invalide (/proc/net).
    pub neuve: bool,
}

impl Table {
    fn trouver(&self, systeme: u8, numero: u64) -> Option<usize> {
        self.liste.iter().position(|i| i.systeme == systeme && i.numero == numero)
    }

    fn valide(&self, systeme: u8, base: u64) -> Option<usize> {
        self.liste.iter().position(|i| i.systeme == systeme && i.base == base && i.valide)
    }

    /// Retire l'instance `k`, que rien ne tient ni ne nomme ; son parent
    /// perd un enfant, et part à son tour s'il était invalide et libre.
    fn retirer(&mut self, mut k: usize) {
        loop {
            let partie = self.liste.swap_remove(k);
            let Some(j) = partie.parent.and_then(|p| self.trouver(partie.systeme, p)) else { break };
            let p = &mut self.liste[j];
            p.enfants -= 1;
            if p.valide || p.tenu > 0 || p.enfants > 0 {
                break;
            }
            k = j;
        }
    }

    /// Retire l'instance `k` si elle est invalide et que rien ne la tient
    /// ni ne la nomme.
    fn retirer_si_libre(&mut self, k: usize) {
        let i = &self.liste[k];
        if !i.valide && i.tenu == 0 && i.enfants == 0 {
            self.retirer(k);
        }
    }

    /// Rend invalide l'instance `k` (et la retire si elle est libre).
    fn invalider(&mut self, k: usize) {
        self.liste[k].valide = false;
        self.retirer_si_libre(k);
    }

    /// Fait de la place pour une instance neuve, à CAPACITE : la feuille
    /// libre la moins récemment cherchée part, sauf `dossier` (celui de la
    /// nouvelle, qui va la nommer). Faux si aucune ne peut.
    fn evincer(&mut self, systeme: u8, dossier: u64) -> bool {
        let libre = |i: &Instance| i.tenu == 0 && i.enfants == 0 && !i.gardee && !(i.systeme == systeme && i.numero == dossier);
        let Some(k) = self.liste.iter().enumerate().filter(|(_, i)| libre(i)).min_by_key(|(_, i)| i.vue).map(|(k, _)| k) else {
            return false;
        };
        self.retirer(k);
        true
    }
}

/// L'instance valide de l'entrée cherchée : trouvée, mise à jour (si la
/// recherche le demande) ; sinon faite, datée de l'heure de la recherche,
/// enfant de son dossier. Rend son numéro, ou None si la table ne peut ni
/// évincer ni grandir (voir l'en-tête) : le numéro d'une entrée sans instance
/// serait la base, que la recherche suivante donnerait à une instance faite
/// plus tard, et celui qui l'a eue la `lacher`ait sans l'avoir tenue.
pub fn chercher(r: Recherche) -> Option<u64> {
    let systeme = r.systeme as u8;
    let mut t = TABLE.verrouiller();
    t.recherches += 1;
    let vue = t.recherches;
    if let Some(k) = t.valide(systeme, r.base) {
        if !r.neuve {
            let i = &mut t.liste[k];
            i.vue = vue;
            if r.mettre_a_jour {
                (i.inode.uid, i.inode.gid, i.inode.mode) = (r.inode.uid, r.inode.gid, r.inode.mode);
            }
            return Some(i.numero);
        }
        t.invalider(k);
    }
    // Une génération libre : aucune autre instance de l'entrée (tenue,
    // invalide) n'a ce numéro. Au plus autant d'essais que d'instances ;
    // toutes les générations prises (1024 instances tenues d'une même
    // entrée), rien.
    let masque = (1u64 << r.generation.bits) - 1;
    let mut libre = None;
    for _ in 0..=masque.min(t.liste.len() as u64) {
        let g = t.generation & masque;
        t.generation = t.generation.wrapping_add(1);
        let numero = r.base | g << r.generation.decalage;
        if t.trouver(systeme, numero).is_none() {
            libre = Some(numero);
            break;
        }
    }
    let numero = libre?;
    if t.liste.len() >= CAPACITE {
        t.evincer(systeme, r.parent);
    }
    let parent = t.trouver(systeme, r.parent);
    let instance = Instance {
        systeme,
        base: r.base,
        numero,
        parent: parent.map(|_| r.parent),
        tenu: 0,
        enfants: 0,
        valide: true,
        gardee: false,
        vue,
        inode: r.inode,
    };
    t.liste.try_reserve(1).ok()?;
    t.liste.push(instance);
    if let Some(p) = parent {
        t.liste[p].enfants += 1;
    }
    Some(numero)
}

/// La place de la table, prise au montage de /proc (ENOMEM : il échoue).
pub fn reserver() -> Result<(), TryReserveError> {
    let mut t = TABLE.verrouiller();
    let manque = CAPACITE.saturating_sub(t.liste.capacity());
    t.liste.try_reserve_exact(manque)?;
    Ok(())
}

/// Une instance que le montage tient pour toujours : la racine de /proc ou
/// de /sys, /proc/self et /proc/thread-self, faits avec leur
/// superbloc (`proc_fill_super`, `proc_setup_self`), datés du montage. Son
/// numéro est la base. ENOMEM si la table ne peut pas grandir (au
/// démarrage).
pub fn epingler(systeme: usize, base: u64, inode: Inode) -> Result<(), TryReserveError> {
    let mut t = TABLE.verrouiller();
    let instance = Instance {
        systeme: systeme as u8,
        base,
        numero: base,
        parent: None,
        tenu: 1,
        enfants: 0,
        valide: true,
        gardee: false,
        vue: 0,
        inode,
    };
    t.liste.try_reserve(1)?;
    t.liste.push(instance);
    Ok(())
}

/// Une recherche de l'entrée `base` ne la trouve plus (un descripteur
/// fermé : `tid_fd_revalidate` rend 0) : son instance valide ne l'est plus.
pub fn invalider(systeme: usize, base: u64) {
    let mut t = TABLE.verrouiller();
    if let Some(k) = t.valide(systeme as u8, base) {
        t.invalider(k);
    }
}

/// Les instances des entrées que choisit `quoi` (par leur base) ne sont
/// plus valides : la fin d'une tâche (`proc_flush_pid`). Celles que rien
/// ne tient ni ne nomme partent ; les autres restent, avec leurs dates et
/// leur propriétaire.
pub fn oublier(systeme: usize, quoi: impl Fn(u64) -> bool) {
    let systeme = systeme as u8;
    let mut t = TABLE.verrouiller();
    for i in t.liste.iter_mut().filter(|i| i.systeme == systeme && quoi(i.base)) {
        i.valide = false;
    }
    // Les feuilles d'abord : un dossier part avec son dernier enfant
    // (`retirer`). Chaque tour en retire au moins une.
    while let Some(k) = t.liste.iter().position(|i| !i.valide && i.tenu == 0 && i.enfants == 0) {
        t.retirer(k);
    }
}

/// L'objet est tenu une fois de plus (un fichier ouvert, un dossier
/// courant, un appel en cours) : son instance, s'il en a une, reste. Rien
/// pour un objet qui n'est ni de /proc ni de /sys.
pub fn tenir(o: Objet) {
    let Objet::Monte(Systeme(s), numero) = o else { return };
    let mut t = TABLE.verrouiller();
    if let Some(k) = t.trouver(s, numero) {
        t.liste[k].tenu += 1;
    }
}

/// L'objet est tenu une fois de moins : invalide et libre, son instance
/// part.
pub fn lacher(o: Objet) {
    let Objet::Monte(Systeme(s), numero) = o else { return };
    let mut t = TABLE.verrouiller();
    if let Some(k) = t.trouver(s, numero) {
        t.liste[k].tenu -= 1;
        t.retirer_si_libre(k);
    }
}

/// L'inode de l'instance `numero`, s'il en a une.
pub fn inode(systeme: usize, numero: u64) -> Option<Inode> {
    let t = TABLE.verrouiller();
    t.trouver(systeme as u8, numero).map(|k| t.liste[k].inode)
}

/// Le dossier de l'instance `numero` : l'instance par laquelle on l'a
/// trouvée.
pub fn parent(systeme: usize, numero: u64) -> Option<u64> {
    let t = TABLE.verrouiller();
    t.trouver(systeme as u8, numero).and_then(|k| t.liste[k].parent)
}

/// L'heure d'accès de l'objet `o` (s'il a une instance) suit `maintenant`,
/// au réglage `relatime`, comme celle du tmpfs (`Tmpfs::acceder`).
pub fn acceder(o: Objet, maintenant: Temps) {
    let Objet::Monte(Systeme(s), numero) = o else { return };
    let mut t = TABLE.verrouiller();
    if let Some(k) = t.trouver(s, numero) {
        let i = &mut t.liste[k].inode;
        if i.atime <= i.mtime || i.atime <= i.ctime || maintenant.secondes - i.atime.secondes >= 24 * 3600 {
            i.atime = maintenant;
        }
    }
}

/// utimensat, permis (montages.rs, `refuser`) : les dates demandées (None :
/// gardée), et ctime à `maintenant` (`setattr_copy`). Gardées par l'inode
/// (`proc_setattr`), donc perdues avec lui, sauf sous /sys (`garder` :
/// `kernfs_setattr`, les dates dans le nœud).
pub fn changer_temps(o: Objet, atime: Option<Temps>, mtime: Option<Temps>, maintenant: Temps, garder: bool) {
    let Objet::Monte(Systeme(s), numero) = o else { return };
    let mut t = TABLE.verrouiller();
    if let Some(k) = t.trouver(s, numero) {
        let i = &mut t.liste[k];
        i.gardee |= garder;
        i.inode.atime = atime.unwrap_or(i.inode.atime);
        i.inode.mtime = mtime.unwrap_or(i.inode.mtime);
        i.inode.ctime = maintenant;
    }
}
