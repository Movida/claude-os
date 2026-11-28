//! Les `sk_buff` reçus, et comment Linux les fond à l'arrivée (`skb_try_coalesce`,
//! net/core/skbuff.c ; ses appelants : `tcp_try_coalesce` pour la file de lecture,
//! `tcp_ooo_try_coalesce` pour la file hors d'ordre, net/ipv4/tcp_input.c, et
//! `tcp_add_backlog` pour la file `backlog`, net/ipv4/tcp_ipv4.c).
//!
//! CE QUE LINUX FAIT. Un paquet qui arrive à la suite exacte du dernier d'une file
//! (son premier octet est celui qui suit) n'y entre pas comme un `sk_buff` de plus :
//! ses octets s'ajoutent au dernier, et sa tête est rendue. Deux façons, selon où
//! sont ses octets :
//!   - dans sa tête (un paquet « linéaire », ce que livre une carte) : s'ils
//!     tiennent dans la place libre au bout de la tête du dernier, ils y sont
//!     COPIÉS, et rien ne s'ajoute à la mémoire comptée ; sinon sa tête devient un
//!     fragment du dernier (elle est « volée »), et seule sa structure (`sk_buff`,
//!     256 octets) est rendue ;
//!   - dans des fragments de pages (ce que TCP envoie, et que lo livre tel quel) :
//!     ses fragments passent au dernier, et toute sa tête est rendue.
//! Pas de fusion si le dernier partage sa tête avec un autre (`skb_cloned` : par lo,
//! le `sk_buff` de l'émetteur, qu'il garde dans sa file de renvoi tant qu'il n'est
//! pas acquitté), ni au-delà de 17 fragments (MAX_SKB_FRAGS). Mesuré sous 6.18.33
//! (par lo) : huit envois de 1000 octets font 1960, puis 1000 de plus chacun (un
//! seul `sk_buff`) ; le 18e en fait un neuf (17 fragments) ; la mémoire d'un
//! `sk_buff` fondu n'est rendue qu'à sa dernière lecture ; un FIN seul se fond au
//! dernier (sans octets, il « tient » toujours dans la place libre).
//!
//! CE QUE NOUS FAISONS. Nos paquets ne se recopient pas les uns dans les autres :
//! un `Recu` est la suite des charges qu'un `sk_buff` de Linux aurait réunies (sa
//! première, puis celles qui s'y sont fondues), avec ce que Linux en compte : sa
//! taille vraie, ses fragments, ses segments. La mémoire est celle de Linux, pas celle
//! de nos tampons ; une charge lue en entier reste au `Recu` jusqu'à sa fin, comme les
//! fragments du `sk_buff` : par lo, elle tient la page des copies de l'émetteur
//! (tcp/tranches.rs, `Partage`), qui ne doit pas resservir avant. Seule la copie dans
//! la place libre est vraie : les octets vont dans le tampon du dernier.
//!
//! Choix de conception : une suite de charges plutôt qu'une charge qui grandit (en
//! recopiant chaque arrivée dans un tampon plus grand) : une copie par octet reçu, et
//! des tampons de plusieurs centaines de Kio à réallouer au milieu de la réception,
//! là où Linux ne recopie rien ; la suite coûte une petite allocation à la première
//! fusion d'un `sk_buff` (faute de mémoire, pas de fusion : le paquet entre seul,
//! comme Linux quand les fragments sont pleins).

use super::Charge;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// Les fragments d'un `sk_buff` (MAX_SKB_FRAGS).
pub(super) const FRAGMENTS_MAX: u32 = 17;
/// Ce que rend une tête volée : la structure `sk_buff` seule
/// (`SKB_DATA_ALIGN(sizeof(struct sk_buff))`, 256 sur x86_64), sa place de
/// données devenant un fragment.
pub(super) const STRUCTURE: usize = 256;

/// Un `sk_buff` reçu (voir le haut du module).
pub struct Recu<P> {
    tete: P,
    fondu: Option<Boite<P>>,
}

/// Le `Fondu` d'un `Recu`, dans le tas, alloué sans paniquer : `Box::new` arrêterait
/// la machine sur un tas plein, et une bibliothèque sans `unsafe` n'a pas d'allocation
/// de boîte qui rende une erreur (`Box::try_new` n'est pas stable). La place se prend
/// dans un `Vec` (`try_reserve_exact`), dont `into_boxed_slice` garde le tampon tel
/// quel quand sa capacité est sa longueur ; la tranche d'un élément devient un tableau
/// d'un élément, un seul pointeur, comme une `Box<Fondu>`. Écartés : un `Fondu` dans
/// le `Recu` lui-même (une cinquantaine d'octets de plus pour chaque paquet reçu, fondu
/// ou non) ; une `Box<[Fondu]>` (un pointeur et une longueur).
struct Boite<P>(Box<[Fondu<P>; 1]>);

impl<P> Boite<P> {
    /// None : plus de mémoire (`f` est lâché).
    fn new(f: Fondu<P>) -> Option<Boite<P>> {
        let mut v = Vec::new();
        v.try_reserve_exact(1).ok()?;
        // L'allocateur pourrait donner plus de place que demandé : la rendre serait une
        // réallocation, qui panique si elle échoue.
        if v.capacity() != 1 {
            return None;
        }
        v.push(f);
        Box::<[Fondu<P>; 1]>::try_from(v.into_boxed_slice()).ok().map(Boite)
    }

    /// Le `Fondu`, hors de sa boîte (rendue).
    fn dedans(self) -> Fondu<P> {
        let [f] = *self.0;
        f
    }
}

impl<P> core::ops::Deref for Boite<P> {
    type Target = Fondu<P>;
    fn deref(&self) -> &Fondu<P> {
        &self.0[0]
    }
}

impl<P> core::ops::DerefMut for Boite<P> {
    fn deref_mut(&mut self) -> &mut Fondu<P> {
        &mut self.0[0]
    }
}

/// Ce qu'un `sk_buff` est devenu après une première fusion.
struct Fondu<P> {
    /// Les charges qui s'y sont fondues, dans l'ordre (sans celles copiées dans
    /// la place libre de sa tête) ; les `lues` premières l'ont été en entier, et
    /// la première lue est sa tête d'avant (`avancer` les échange).
    suite: VecDeque<P>,
    lues: usize,
    /// Sa taille vraie (`truesize`), ses fragments (`nr_frags`), ses segments
    /// (`gso_segs`), ceux qui portaient des octets, et leur plus grande taille
    /// (`gso_size`).
    taille_vraie: usize,
    fragments: u32,
    segments: u32,
    segments_de_donnees: u32,
    taille_segments: u32,
}

impl<P: Charge> From<P> for Recu<P> {
    fn from(p: P) -> Recu<P> {
        Recu { tete: p, fondu: None }
    }
}

impl<P: Charge> Recu<P> {
    /// Sa première charge (sa tête).
    pub fn tete(&self) -> &P {
        &self.tete
    }

    pub fn tete_mut(&mut self) -> &mut P {
        &mut self.tete
    }

    /// Ses charges qui ont encore des octets à lire, dans l'ordre.
    pub fn charges(&self) -> impl Iterator<Item = &P> {
        core::iter::once(&self.tete).chain(self.fondu.iter().flat_map(|f| f.suite.range(f.lues..)))
    }

    /// Ses octets, morceau par morceau.
    pub fn morceaux(&self) -> impl Iterator<Item = &[u8]> {
        self.charges().map(|p| p.octets()).filter(|o| !o.is_empty())
    }

    /// Ses octets (`skb->len`).
    pub fn longueur(&self) -> usize {
        self.charges().map(|p| p.octets().len()).sum()
    }

    pub fn est_vide(&self) -> bool {
        self.morceaux().next().is_none()
    }

    /// La mémoire que Linux lui compte (`truesize`).
    pub fn taille_vraie(&self) -> usize {
        match &self.fondu {
            Some(f) => f.taille_vraie,
            None => self.tete.taille_vraie(),
        }
    }

    /// Ses fragments (`nr_frags`).
    fn fragments(&self) -> u32 {
        match &self.fondu {
            Some(f) => f.fragments,
            None => self.tete.fragments(),
        }
    }

    /// Les segments qu'il porte (`gso_segs`, un au moins) : plusieurs venu entier par lo
    /// (`Charge::segments`), ou après une fusion dans la file `backlog` ou la file hors
    /// d'ordre ; ce que compte chaque segment reçu (`tcp_segs_in`) et chaque perte
    /// (`sk_drops_skbadd`).
    pub fn segments(&self) -> u32 {
        match &self.fondu {
            Some(f) => f.segments,
            None => self.tete.segments().max(1),
        }
    }

    /// Ceux de ses segments qui portaient des octets (ce que compte `data_segs_in`).
    pub fn segments_de_donnees(&self) -> u32 {
        match &self.fondu {
            Some(f) => f.segments_de_donnees,
            None if self.tete.octets().is_empty() => 0,
            None => self.tete.segments().max(1),
        }
    }

    /// Son `i`e octet.
    pub fn octet(&self, mut i: usize) -> Option<u8> {
        for o in self.morceaux() {
            match o.get(i) {
                Some(&x) => return Some(x),
                None => i -= o.len(),
            }
        }
        None
    }

    /// La taille de ses segments, pour mesurer le MSS de l'autre (`tcp_measure_rcv_mss` :
    /// `gso_size`, ou sa longueur pour un seul segment).
    pub fn taille_des_segments(&self) -> u32 {
        match &self.fondu {
            Some(f) if f.segments > 1 => f.taille_segments,
            Some(_) => self.longueur() as u32,
            None => match self.tete.taille_des_segments() {
                0 => self.longueur() as u32,
                t => t,
            },
        }
    }

    /// Retire `n` octets du début (lus, ou déjà reçus) ; les charges vidées restent
    /// jusqu'à sa fin (les fragments du `sk_buff`, et leurs pages), comme sa taille
    /// vraie : la première charge qui a encore des octets devient sa tête.
    pub fn avancer(&mut self, mut n: usize) {
        while n > 0 {
            let m = n.min(self.tete.octets().len());
            self.tete.avancer(m);
            n -= m;
            if n == 0 && !self.tete.octets().is_empty() {
                break;
            }
            // `Fondu` lui-même (pas sa `Boite`) : ses champs s'empruntent chacun à part.
            let Some(f) = self.fondu.as_deref_mut() else { break };
            let Some(p) = f.suite.get_mut(f.lues) else { break };
            core::mem::swap(&mut self.tete, p);
            f.lues += 1;
        }
    }

    /// Les charges qu'il tient, lues comprises.
    #[cfg(test)]
    fn charges_tenues(&self) -> usize {
        1 + self.fondu.as_ref().map_or(0, |f| f.suite.len())
    }

    /// Sa place libre au bout de sa tête (`skb_tailroom` : nulle s'il a des fragments).
    fn place_au_bout(&self) -> usize {
        if self.fragments() > 0 || !self.tete.lineaire() {
            0
        } else {
            self.tete.place_au_bout()
        }
    }

    /// Fond `autre`, qui le suit exactement, à sa fin (`skb_try_coalesce`) ; rend ce que sa
    /// taille vraie a pris (`delta_truesize`), ou `autre` intact si c'est impossible : il
    /// partage sa tête (`skb_cloned`), les fragments seraient trop nombreux, ou la mémoire
    /// de la suite manque.
    pub fn fondre(&mut self, autre: Recu<P>) -> Result<usize, Recu<P>> {
        if self.tete.clonee() {
            return Err(autre);
        }
        // Copiée dans la place libre de la tête, rien ne s'ajoute à la mémoire ; sinon
        // ses fragments passent, et sa tête est rendue, ou volée (un fragment de plus).
        let copie = autre.longueur() <= self.place_au_bout();
        let (a, b) = (self.fragments(), autre.fragments());
        let (fragments, delta) = if copie {
            (a, 0)
        } else if autre.tete.lineaire() && !autre.tete.octets().is_empty() {
            // Une tête partagée ne se vole pas (`skb_head_is_locked`). Nos têtes sont
            // des fragments de page, comme celles des cartes de Linux (`head_frag`).
            if a + b >= FRAGMENTS_MAX || autre.tete.clonee() {
                return Err(autre);
            }
            (a + b + 1, autre.taille_vraie().saturating_sub(STRUCTURE))
        } else {
            if a + b > FRAGMENTS_MAX {
                return Err(autre);
            }
            (a + b, autre.taille_vraie().saturating_sub(autre.tete.tete()))
        };
        let (taille_vraie, segments) = (self.taille_vraie() + delta, self.segments().saturating_add(autre.segments()));
        let de_donnees = self.segments_de_donnees().saturating_add(autre.segments_de_donnees());
        let taille_segments = self.taille_des_segments().max(autre.taille_des_segments());
        if self.fondu.is_none() {
            // Ce qu'il est déjà : une suite refusée plus bas (la mémoire) ne doit rien changer.
            let neuf = Fondu {
                suite: VecDeque::new(), lues: 0, taille_vraie: self.taille_vraie(), fragments: a, segments: self.segments(),
                segments_de_donnees: self.segments_de_donnees(), taille_segments: self.taille_des_segments(),
            };
            let Some(f) = Boite::new(neuf) else { return Err(autre) };
            self.fondu = Some(f);
        }
        let Some(f) = self.fondu.as_mut() else { return Err(autre) };
        let a_ajouter = if copie { 0 } else { 1 + autre.fondu.as_ref().map_or(0, |g| g.suite.len()) };
        if f.suite.try_reserve(a_ajouter).is_err() {
            return Err(autre);
        }
        if copie {
            for o in autre.morceaux() {
                self.tete.completer(o);
            }
        } else {
            let Recu { mut tete, fondu } = autre;
            if !tete.lineaire() {
                tete.tete_rendue();
            }
            if !tete.octets().is_empty() {
                f.suite.push_back(tete);
            }
            // (Une arrivée n'a rien de lu : toutes ses charges ont des octets.)
            for p in fondu.into_iter().flat_map(|g| g.dedans().suite) {
                f.suite.push_back(p);
            }
        }
        (f.taille_vraie, f.fragments, f.segments, f.segments_de_donnees, f.taille_segments) = (taille_vraie, fragments, segments, de_donnees, taille_segments);
        Ok(delta)
    }
}

#[cfg(test)]
mod tests {
    use super::super::essais::{Octets, octets};
    use super::*;

    /// Une charge de lo (après la TSO, 960 de tête, `n` fragments), clonée ou pas.
    struct Lo(Octets, u32, bool);

    impl Charge for Lo {
        fn octets(&self) -> &[u8] {
            self.0.octets()
        }
        fn avancer(&mut self, n: usize) {
            self.0.avancer(n)
        }
        fn taille_vraie(&self) -> usize {
            self.0.taille_vraie()
        }
        fn neuve(_: usize) -> Option<Lo> {
            None
        }
        fn completer(&mut self, o: &[u8]) {
            self.0.completer(o)
        }
        fn clonee(&self) -> bool {
            self.2
        }
        fn lineaire(&self) -> bool {
            false
        }
        fn fragments(&self) -> u32 {
            self.1
        }
        fn tete(&self) -> usize {
            960
        }
    }

    fn lo(n: usize, fragments: u32, clonee: bool) -> Lo {
        Lo(octets(n, 960 + n), fragments, clonee)
    }

    #[test]
    fn des_charges_de_lo_se_fondent_jusqu_a_17_fragments() {
        let mut r = Recu::from(lo(1000, 1, false));
        for i in 0..16 {
            assert_eq!(r.fondre(Recu::from(lo(1000, 1, false))).ok(), Some(1000), "fusion {i}");
        }
        assert_eq!(r.taille_vraie(), 1960 + 16 * 1000);
        assert_eq!((r.fragments(), r.segments(), r.longueur()), (17, 17, 17_000));
        // La 18e : 18 fragments, refusée.
        assert!(r.fondre(Recu::from(lo(1000, 1, false))).is_err());
        assert_eq!(r.morceaux().count(), 17);
    }

    #[test]
    fn une_tete_clonee_ne_prend_rien() {
        let mut r = Recu::from(lo(1000, 1, true));
        let autre = r.fondre(Recu::from(lo(1000, 1, false)));
        assert!(autre.is_err_and(|a| a.longueur() == 1000));
        // L'arrivée clonée, elle, se fond (ses fragments passent).
        let mut r = Recu::from(lo(1000, 1, false));
        assert_eq!(r.fondre(Recu::from(lo(500, 1, true))).ok(), Some(500));
    }

    #[test]
    fn une_tete_lineaire_est_volee() {
        // Des charges de carte : la tête de l'arrivée devient un fragment, 256 rendus.
        let mut r = Recu::from(octets(1000, 2000));
        assert_eq!(r.fondre(Recu::from(octets(1000, 2000))).ok(), Some(2000 - STRUCTURE));
        assert_eq!((r.fragments(), r.taille_vraie()), (1, 2000 + 2000 - STRUCTURE));
        for _ in 0..16 {
            assert!(r.fondre(Recu::from(octets(10, 700))).is_ok());
        }
        // 17 fragments : il en faudrait un de plus.
        assert!(r.fondre(Recu::from(octets(10, 700))).is_err());
    }

    #[test]
    fn la_place_libre_prend_une_copie() {
        struct Place(Octets, usize);
        impl Charge for Place {
            fn octets(&self) -> &[u8] {
                self.0.octets()
            }
            fn avancer(&mut self, n: usize) {
                self.0.avancer(n)
            }
            fn taille_vraie(&self) -> usize {
                self.0.taille_vraie()
            }
            fn neuve(_: usize) -> Option<Place> {
                None
            }
            fn completer(&mut self, o: &[u8]) {
                self.0.completer(o);
                self.1 -= o.len();
            }
            fn place_au_bout(&self) -> usize {
                self.1
            }
        }
        let mut r = Recu::from(Place(octets(100, 1000), 64));
        assert_eq!(r.fondre(Recu::from(Place(octets(40, 1000), 0))).ok(), Some(0));
        assert_eq!((r.longueur(), r.taille_vraie(), r.morceaux().count()), (140, 1000, 1));
        // Plus assez de place : volée.
        assert_eq!(r.fondre(Recu::from(Place(octets(40, 1000), 0))).ok(), Some(1000 - STRUCTURE));
        // Sans octets (un FIN seul) : toujours, même sans place (un `sk_buff` à fragments).
        assert_eq!(r.fondre(Recu::from(Place(octets(0, 1000), 0))).ok(), Some(0));
        assert_eq!(r.morceaux().count(), 2);
    }

    #[test]
    fn avancer_garde_les_charges_lues_et_la_taille_vraie() {
        let mut r = Recu::from(lo(1000, 1, false));
        r.fondre(Recu::from(lo(1000, 1, false))).ok();
        r.fondre(Recu::from(lo(1000, 1, false))).ok();
        r.avancer(1500);
        assert_eq!((r.longueur(), r.morceaux().count(), r.taille_vraie(), r.charges_tenues()), (1500, 2, 3960, 3));
        r.avancer(1500);
        assert!(r.est_vide());
        assert_eq!((r.taille_vraie(), r.charges_tenues()), (3960, 3));
    }

    #[test]
    fn les_segments_et_leur_taille() {
        let mut r = Recu::from(octets(1000, 2000));
        assert_eq!((r.segments(), r.taille_des_segments()), (1, 1000));
        r.fondre(Recu::from(octets(1400, 2000))).ok();
        r.fondre(Recu::from(octets(200, 2000))).ok();
        assert_eq!((r.segments(), r.taille_des_segments()), (3, 1400));
    }
}
