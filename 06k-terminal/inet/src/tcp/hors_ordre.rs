//! La file hors d'ordre d'une connexion (le rbtree `out_of_order_queue`
//! de Linux, `tcp_data_queue_ofo` et `tcp_ofo_queue`, net/ipv4/tcp_input.c).
//!
//! Quand un segment se perd, ceux qui le suivent arrivent avant lui :
//! les jeter (ce que faisait le commit 5) forcerait l'émetteur à tout
//! renvoyer depuis le trou. On les garde ici, rangés par numéro de
//! séquence, sans recouvrement : ce qui est déjà là est retiré du début de
//! la charge qui arrive, ou du début des suivantes qu'elle recouvre (les
//! octets sont les mêmes : c'est le même flux). Quand le trou se comble,
//! la connexion reprend les charges qui se suivent, une à une.
//!
//! Une liste triée plutôt que l'arbre de Linux : elle ne dépasse guère une
//! fenêtre de segments (sa mémoire compte contre SO_RCVBUF), et l'arrivée
//! la plus fréquente (le segment qui suit le dernier rangé) se range à la
//! fin. Linux prend un arbre parce qu'une fenêtre de plusieurs Mio, avec
//! SACK, peut y mettre des milliers de segments.
//!
//! Ce qui est jeté est une perte de la socket (`sk_drops`, `jetees`) : une charge
//! toute contenue dans une autre, celles qu'une plus grande recouvre, celles qui
//! arrivent déjà reçues quand le trou se comble, celles qu'on élague faute de
//! mémoire. Comme chez Linux, un paquet qui suit exactement celui qui le précède s'y
//! fond (`tcp_ooo_try_coalesce`, tcp/recus.rs) : la file garde des `sk_buff`. Linux
//! ne jette qu'un paquet entier : un segment qui en recouvre une partie seulement n'y
//! jette rien (les octets en double restent), là où nous retirons la charge
//! recouverte. Le compte suit ce que chacun jette, chaque `sk_buff` pour ses
//! segments (`sk_drops_skbadd` : un `sk_buff` fondu en porte plusieurs).
//!
//! La mémoire suit Linux pas à pas (`r`, la réserve de la connexion, reserve.rs) :
//! un `sk_buff` rangé est chargé (`skb_set_owner_r`), après qu'ont été rendus ceux
//! qu'il recouvre ; une fusion charge ce qu'elle ajoute ; un `sk_buff` jeté est
//! déchargé (`tcp_drop_reason`, `sock_rfree`). Ce qui passe dans la file de lecture
//! reste chargé : la connexion le reprend (`suivante`).

use super::{Charge, Recu, apres, avant};
use crate::reserve::Reserve;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

pub struct HorsOrdre<P> {
    /// (numéro du premier octet, `sk_buff`), triées, sans recouvrement.
    file: VecDeque<(u32, Recu<P>)>,
    /// La taille vraie de ce qui est rangé (compte contre SO_RCVBUF).
    pub taille_vraie: usize,
    /// Les charges jetées depuis la dernière fois (`prendre_jetees`).
    jetees: u32,
}

fn fin<P: Charge>(e: &(u32, Recu<P>)) -> u32 {
    e.0.wrapping_add(e.1.longueur() as u32)
}

/// `tcp_dsack_extend` : le premier doublon, ou le bloc déjà dit, s'il le touche.
pub(super) fn etendre_doublon(d: &mut Option<(u32, u32)>, debut: u32, fin: u32) {
    match d {
        None => *d = Some((debut, fin)),
        Some(b) => {
            etendre_bloc(b, debut, fin);
        }
    }
}

/// `tcp_sack_extend` : `debut`..`fin` touche-t-il le bloc ? Alors il l'agrandit.
pub(super) fn etendre_bloc(b: &mut (u32, u32), debut: u32, fin: u32) -> bool {
    if !apres(debut, b.1) && !apres(b.0, fin) {
        if avant(debut, b.0) {
            b.0 = debut;
        }
        if apres(fin, b.1) {
            b.1 = fin;
        }
        return true;
    }
    false
}

impl<P: Charge> HorsOrdre<P> {
    pub const fn new() -> HorsOrdre<P> {
        HorsOrdre { file: VecDeque::new(), taille_vraie: 0, jetees: 0 }
    }

    /// Les charges jetées depuis la dernière fois, remises à zéro : des pertes.
    pub fn prendre_jetees(&mut self) -> u32 {
        core::mem::take(&mut self.jetees)
    }

    /// Le `sk_buff` `p` est jeté : ses segments (`sk_drops_skbadd`).
    fn jeter(&mut self, p: &Recu<P>) {
        self.jetees = self.jetees.wrapping_add(p.segments().max(1));
    }

    pub fn vide(&self) -> bool {
        self.file.is_empty()
    }

    /// Range `charge`, dont le premier octet porte le numéro `seq` ; rend le
    /// doublon qu'elle contenait, à dire par D-SACK (`tcp_data_queue_ofo`).
    /// Si la mémoire manque, la charge est jetée, et Err le dit : l'émetteur la renverra, pourvu
    /// qu'on ne la lui ait pas annoncée (la perte est alors à l'appelant).
    ///
    /// Elle se fond dans celle qui la précède si elle la suit exactement
    /// (`tcp_ooo_try_coalesce`, tcp/recus.rs : avec `ooo_last_skb`, ou celle que trouve
    /// la descente dans l'arbre), mais pas si nous en avons retiré un début déjà là :
    /// chez Linux, elle commencerait encore avant la fin de la précédente.
    pub fn ranger(&mut self, mut seq: u32, charge: impl Into<Recu<P>>, r: &mut Reserve) -> Result<Option<(u32, u32)>, ()> {
        let mut charge = charge.into();
        let debut = seq;
        let fin_charge = seq.wrapping_add(charge.longueur() as u32);
        let mut doublon = None;
        if charge.est_vide() {
            return Ok(None);
        }
        if self.file.try_reserve(1).is_err() {
            return Err(());
        }
        // La première charge rangée qui finit après le début de la nôtre.
        let mut i = self.file.iter().position(|e| apres(fin(e), seq)).unwrap_or(self.file.len());
        if let Some(e) = self.file.get(i)
            && !apres(e.0, seq)
        {
            // Elle couvre notre début : retiré ; et si elle nous couvre en
            // entier, rien de neuf : la nôtre est jetée (TCP_OFOMERGE). Au
            // même numéro, la nôtre, plus longue, la remplace (`rb_replace_node`) :
            // c'est elle qui est jetée, par la boucle qui suit.
            let f = fin(e);
            if !apres(fin_charge, f) {
                self.jeter(&charge);
                return Ok(Some((debut, fin_charge)));
            }
            if e.0 != seq {
                doublon = Some((debut, f));
                charge.avancer(f.wrapping_sub(seq) as usize);
                seq = f;
                i += 1;
            }
        }
        // Fondue dans celle qui la précède (`tcp_ooo_try_coalesce`) avant de regarder ce que nous
        // couvrons derrière : chez Linux la descente de l'arbre saute à `coalesce_done`, puis
        // `add_sack`, SANS passer par `merge_right` : celles que nous recouvrons restent là (et
        // `suivante` les jette comme déjà reçues), sans doublon à dire.
        if seq == debut
            && let Some(precedente) = i.checked_sub(1).and_then(|k| self.file.get_mut(k))
            && fin(precedente) == seq
        {
            match precedente.1.fondre(charge) {
                Ok(delta) => {
                    self.taille_vraie += delta;
                    r.charger(delta);
                    return Ok(doublon);
                }
                Err(c) => charge = c,
            }
        }
        // Celles que nous couvrons en entier disparaissent (des pertes) ;
        // celle que nous couvrons en partie perd son début.
        while let Some(e) = self.file.get(i) {
            if !apres(fin(e), fin_charge) {
                let (d, f) = (e.0, fin(e));
                etendre_doublon(&mut doublon, d, f);
                if let Some((_, p)) = self.file.remove(i) {
                    self.taille_vraie = self.taille_vraie.saturating_sub(p.taille_vraie());
                    r.decharger(p.taille_vraie());
                    self.jeter(&p);
                }
                continue;
            }
            if avant(e.0, fin_charge)
                && let Some(e) = self.file.get_mut(i)
            {
                etendre_doublon(&mut doublon, e.0, fin_charge);
                e.1.avancer(fin_charge.wrapping_sub(e.0) as usize);
                e.0 = fin_charge;
            }
            break;
        }
        self.taille_vraie += charge.taille_vraie();
        r.charger(charge.taille_vraie());
        // La place est prise plus haut.
        self.file.insert(i, (seq, charge));
        Ok(doublon)
    }

    /// Le prochain `sk_buff` qui commence au plus tard à `rcv_nxt` (le trou est
    /// comblé), sans ce qui précède `rcv_nxt`, et s'il en avait (alors il ne se fondra
    /// pas à la file de lecture : chez Linux, il commence avant sa fin) ; None : il
    /// reste un trou, ou la file est vide. Ce qu'il a de commun avec ce qui était déjà
    /// reçu, avant `dsack_haut`, va dans `doublon` (`tcp_ofo_queue`). Il reste chargé
    /// (à l'appelant d'en décharger ce que sa fusion rend) ; un `sk_buff` déjà reçu
    /// en entier, jeté, est déchargé.
    pub fn suivante(&mut self, rcv_nxt: u32, dsack_haut: u32, doublon: &mut Option<(u32, u32)>, r: &mut Reserve) -> Option<(Recu<P>, bool)> {
        loop {
            let e = self.file.front()?;
            if apres(e.0, rcv_nxt) {
                return None;
            }
            if avant(e.0, dsack_haut) {
                let f = if avant(fin(e), dsack_haut) { fin(e) } else { dsack_haut };
                etendre_doublon(doublon, e.0, f);
            }
            let (s, mut p) = self.file.pop_front()?;
            self.taille_vraie = self.taille_vraie.saturating_sub(p.taille_vraie());
            let deja = rcv_nxt.wrapping_sub(s) as usize;
            if deja >= p.longueur() {
                // Déjà reçue tout entière (par une retransmission plus
                // grande) : jetée (TCP_OFO_DROP).
                r.decharger(p.taille_vraie());
                self.jeter(&p);
                continue;
            }
            p.avancer(deja);
            return Some((p, deja > 0));
        }
    }

    /// Le numéro de la charge la plus lointaine, et celui qui la suit (`ooo_last_skb`).
    pub fn derniere_seq(&self) -> Option<u32> {
        self.file.back().map(|e| e.0)
    }

    pub fn derniere_fin(&self) -> Option<u32> {
        self.file.back().map(fin)
    }

    /// Jette la charge la plus lointaine, pour faire de la place à ce qui
    /// arrive dans l'ordre (`tcp_prune_ofo_queue`), déchargée ; rend sa taille
    /// vraie (0 : il n'y avait rien).
    pub fn jeter_la_derniere(&mut self, r: &mut Reserve) -> usize {
        match self.file.pop_back() {
            Some((_, p)) => {
                let v = p.taille_vraie();
                self.taille_vraie = self.taille_vraie.saturating_sub(v);
                r.decharger(v);
                self.jeter(&p);
                v
            }
            None => 0,
        }
    }

    /// `tcp_collapse_ofo_queue` : chaque suite sans trou recopiée en paquets denses
    /// de `taille` octets, à partir de son premier paquet de mauvais rendement (d'après
    /// `ratio`). Une suite d'un seul petit paquet n'y gagnerait rien, et s'il y en a
    /// beaucoup (plus de `limite` en taille vraie), la mémoire n'est pas là : on s'arrête.
    pub fn fondre(&mut self, taille: usize, limite: usize, ratio: u8, r: &mut Reserve) {
        let mut petits = 0;
        let mut i = 0;
        while i < self.file.len() {
            let debut = self.file[i].0;
            let mut bout = fin(&self.file[i]);
            let mut vraie = self.file[i].1.taille_vraie();
            let mut j = i + 1;
            while let Some(e) = self.file.get(j) {
                if apres(e.0, bout) {
                    break;
                }
                vraie += e.1.taille_vraie();
                // Une arrivée fondue dans la précédente a pu la recouvrir (`ranger`) :
                // elle finit alors peut-être avant.
                if apres(fin(e), bout) {
                    bout = fin(e);
                }
                j += 1;
            }
            if j > i + 1 || bout.wrapping_sub(debut) as usize >= taille {
                let avant_ = self.file.len();
                self.recopier(i, j, bout, taille, ratio, r);
                // Toute la suite occupe maintenant moins, ou autant, de places.
                i = (j + self.file.len()).saturating_sub(avant_);
            } else {
                petits += vraie;
                if petits > limite {
                    return;
                }
                i = j;
            }
        }
    }

    /// `tcp_collapse` : recopie les entrées `i..j`, une suite sans trou qui finit à
    /// `bout`, à partir de la première de mauvais rendement, ou qui en recouvre une
    /// autre. Par numéro de séquence, pas bout à bout : une arrivée fondue dans la
    /// précédente laisse en place celles qu'elle recouvre (`ranger`), et leurs octets
    /// déjà recopiés ne le sont pas une seconde fois, sinon le flux en porterait deux
    /// exemplaires. Une entrée sans rien de neuf est rendue (`tcp_collapse_one`, pas une
    /// perte), sauf après le dernier octet recopié : elle attend, `suivante` la jettera.
    ///
    /// La mémoire, dans l'ordre de `tcp_collapse` : chaque paquet neuf est chargé
    /// (`skb_set_owner_r`), puis les anciens qu'il a fini de recopier sont rendus.
    fn recopier(&mut self, i: usize, mut j: usize, bout: u32, taille: usize, ratio: u8, r: &mut Reserve) {
        let gaspille = |p: &Recu<P>| ((p.taille_vraie() as i64 * ratio as i64) >> 8) > p.longueur() as i64;
        // Le premier numéro à recopier, et l'entrée où il est.
        let mut debut = self.file[i].0;
        let mut premier = i;
        loop {
            if premier == j {
                return;
            }
            let e = &self.file[premier];
            let apres_elle = fin(e);
            if !avant(debut, apres_elle) {
                if let Some((_, p)) = self.file.remove(premier) {
                    self.taille_vraie = self.taille_vraie.saturating_sub(p.taille_vraie());
                    r.decharger(p.taille_vraie());
                }
                j -= 1;
                continue;
            }
            if gaspille(&e.1) || avant(e.0, debut) || (premier + 1 < j && self.file[premier + 1].0 != apres_elle) {
                break;
            }
            debut = apres_elle;
            premier += 1;
        }
        let places = (bout.wrapping_sub(debut) as usize).div_ceil(taille);
        let mut neuves: Vec<(u32, Recu<P>)> = Vec::new();
        if neuves.try_reserve(places).is_err() || self.file.try_reserve(places).is_err() {
            return;
        }
        // Le numéro du prochain octet à recopier, et la place qui reste dans la dernière neuve.
        let (mut vu, mut libre) = (debut, 0);
        for e in self.file.range(premier..j) {
            // Ce que les précédentes avaient déjà.
            let mut deja = vu.wrapping_sub(e.0) as usize;
            for o in e.1.morceaux() {
                let saute = deja.min(o.len());
                deja -= saute;
                let mut o = &o[saute..];
                while !o.is_empty() {
                    if libre == 0 {
                        libre = taille.min(bout.wrapping_sub(vu) as usize);
                        let Some(neuve) = P::neuve(libre) else { return };
                        neuves.push((vu, Recu::from(neuve)));
                    }
                    let m = o.len().min(libre);
                    if let Some((_, neuve)) = neuves.last_mut() {
                        neuve.tete_mut().completer(&o[..m]);
                    }
                    vu = vu.wrapping_add(m as u32);
                    libre -= m;
                    o = &o[m..];
                }
            }
        }
        // Un ancien est rendu quand la neuve qui recopie son dernier octet a été comptée.
        let mut vu = debut;
        for neuve in &neuves {
            let v = neuve.1.taille_vraie();
            self.taille_vraie += v;
            r.charger(v);
            while avant(vu, fin(neuve)) {
                let Some(e) = self.file.get(premier) else { break };
                let f = fin(e);
                if avant(vu, f) {
                    vu = if avant(fin(neuve), f) { fin(neuve) } else { f };
                }
                if !avant(vu, f)
                    && let Some((_, p)) = self.file.remove(premier)
                {
                    self.taille_vraie = self.taille_vraie.saturating_sub(p.taille_vraie());
                    r.decharger(p.taille_vraie());
                }
            }
        }
        // Chacune à la place de son numéro (`tcp_rbtree_insert`) ; la place est prise plus haut.
        for neuve in neuves {
            let k = premier + self.file.range(premier..).take_while(|e| !apres(e.0, neuve.0)).count();
            self.file.insert(k, neuve);
        }
    }

    /// Jette tout, déchargé (la connexion se ferme ; pas des pertes : `tcp_done`
    /// purge sans `sk_drops`).
    pub fn vider(&mut self, r: &mut Reserve) {
        r.decharger(self.taille_vraie);
        self.file.clear();
        self.taille_vraie = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::super::essais::{octets, Octets};
    use super::*;
    use crate::reserve::Reserve;
    use alloc::vec;

    fn charge(n: usize) -> Octets {
        Octets(vec![1; n], 0, 2 * n)
    }

    #[test]
    fn etendre_le_doublon() {
        let mut d = None;
        etendre_doublon(&mut d, 10, 20);
        assert_eq!(d, Some((10, 20)));
        etendre_doublon(&mut d, 20, 30);
        assert_eq!(d, Some((10, 30)));
    }

    /// `tcp_data_queue_ofo` : ce qui est déjà là, et ce qui le chevauche.
    #[test]
    fn ranger_() {
        let mut r = Reserve::new();
        let mut h: HorsOrdre<Octets> = HorsOrdre::new();
        assert_eq!(h.ranger(100, charge(10), &mut r), Ok(None));
        assert_eq!(h.taille_vraie, 20);
        // Entièrement couvert : le doublon, rien de plus.
        assert_eq!(h.ranger(102, charge(4), &mut r), Ok(Some((102, 106))));
        assert_eq!(h.ranger(100, charge(10), &mut r), Ok(Some((100, 110))));
        assert_eq!(h.file.len(), 1);
        // Son début est déjà là : retiré, et dit.
        assert_eq!(h.ranger(105, charge(10), &mut r), Ok(Some((105, 110))));
        assert_eq!(h.file.len(), 2);
        assert_eq!(h.file[1].0, 110);
        assert_eq!(h.file[1].1.longueur(), 5);
        // Il couvre tout un autre : celui-là disparaît, et sa taille avec lui.
        let mut r = Reserve::new();
        let mut h: HorsOrdre<Octets> = HorsOrdre::new();
        h.ranger(100, charge(5), &mut r).unwrap();
        assert_eq!(h.ranger(90, charge(30), &mut r), Ok(Some((100, 105))));
        assert_eq!(h.file.len(), 1);
        assert_eq!(h.taille_vraie, 60);
        // Vide : rien.
        assert_eq!(h.ranger(500, charge(0), &mut r), Ok(None));
        assert_eq!(h.file.len(), 1);
    }

    /// `tcp_ooo_try_coalesce` : ce qui suit exactement le précédent s'y fond (une tête
    /// volée : 256 rendus) ; pas ce qui le précède, ni ce dont un début était déjà là.
    #[test]
    fn fondre_a_l_arrivee() {
        let mut r = Reserve::new();
        let mut h: HorsOrdre<Octets> = HorsOrdre::new();
        h.ranger(100, octets(10, 1000), &mut r).unwrap();
        h.ranger(110, octets(10, 1000), &mut r).unwrap();
        assert_eq!((h.file.len(), h.taille_vraie), (1, 2000 - 256));
        assert_eq!((h.file[0].1.longueur(), h.file[0].1.segments()), (20, 2));
        // Devant : rangé à part.
        h.ranger(90, octets(10, 1000), &mut r).unwrap();
        assert_eq!(h.file.len(), 2);
        // Un début déjà là (120..125) : rogné, rangé à part.
        h.ranger(115, octets(10, 1000), &mut r).unwrap();
        assert_eq!((h.file.len(), h.taille_vraie), (3, 4000 - 256));
        // Jetée, une `sk_buff` fondue compte ses segments.
        assert_eq!(h.prendre_jetees(), 0);
        h.jeter_la_derniere(&mut r);
        h.jeter_la_derniere(&mut r);
        assert_eq!(h.prendre_jetees(), 3);
    }

    /// Fondue dans la précédente, une arrivée laisse en place les suivantes qu'elle recouvre et
    /// n'en dit aucun doublon (`coalesce_done` saute `merge_right`, `tcp_data_queue_ofo`).
    #[test]
    fn fondue_elle_ne_retire_pas_les_suivantes() {
        let mut r = Reserve::new();
        let mut h: HorsOrdre<Octets> = HorsOrdre::new();
        h.ranger(100, octets(10, 1000), &mut r).unwrap();
        h.ranger(130, octets(10, 1000), &mut r).unwrap();
        assert_eq!(h.ranger(110, octets(30, 1000), &mut r), Ok(None));
        assert_eq!((h.file.len(), h.file[0].0, h.file[0].1.longueur()), (2, 100, 40));
        assert_eq!((h.file[1].0, h.file[1].1.longueur()), (130, 10));
        // Non fondue (la précédente ne finit pas là), elle retire ce qu'elle couvre, et le dit.
        let mut r = Reserve::new();
        let mut h: HorsOrdre<Octets> = HorsOrdre::new();
        h.ranger(100, octets(10, 1000), &mut r).unwrap();
        h.ranger(130, octets(10, 1000), &mut r).unwrap();
        assert_eq!(h.ranger(120, octets(30, 1000), &mut r), Ok(Some((130, 140))));
        assert_eq!(h.file.len(), 2);
    }

    /// `tcp_collapse_ofo_queue` : une suite sans trou se recopie, si elle a des gaspilleurs.
    /// `n` octets du flux à partir du numéro `seq` : chacun dit le sien.
    fn du_flux(seq: u32, n: u32, vraie: usize) -> Octets {
        Octets((0..n).map(|k| (seq + k) as u8).collect(), 0, vraie)
    }

    /// Le flux que rend la file à partir de `rcv_nxt`, jusqu'au premier trou.
    fn relire(h: &mut HorsOrdre<Octets>, mut rcv_nxt: u32, r: &mut Reserve) -> Vec<u8> {
        let mut lu = Vec::new();
        while let Some((p, _)) = h.suivante(rcv_nxt, rcv_nxt, &mut None, r) {
            rcv_nxt += p.longueur() as u32;
            p.morceaux().for_each(|o| lu.extend_from_slice(o));
        }
        lu
    }

    /// Une arrivée fondue recouvre la suivante, restée là : la recopie (`tcp_collapse`) ne prend de
    /// chaque `sk_buff` que ce qui suit ce qu'elle a déjà recopié, et le flux reste le même.
    #[test]
    fn recopier_des_suivantes_recouvertes() {
        let flux = |debut: u32, fin: u32| (debut..fin).map(|k| k as u8).collect::<Vec<u8>>();
        // (la suivante, jusqu'où va le flux) : recouverte en entier, puis à moitié.
        for (suivante, fin) in [((130, 10), 140), ((130, 30), 160)] {
            for taille in [7, 25, 4096] {
                let mut r = Reserve::new();
                let mut h: HorsOrdre<Octets> = HorsOrdre::new();
                h.ranger(100, du_flux(100, 10, 1000), &mut r).unwrap();
                h.ranger(suivante.0, du_flux(suivante.0, suivante.1, 1000), &mut r).unwrap();
                h.ranger(110, du_flux(110, 30, 1000), &mut r).unwrap();
                assert_eq!(h.file.len(), 2, "la suivante reste");
                h.fondre(taille, 1 << 20, 128, &mut r);
                let vraie: usize = h.file.iter().map(|e| e.1.taille_vraie()).sum();
                assert_eq!(h.taille_vraie, vraie);
                assert_eq!(relire(&mut h, 100, &mut r), flux(100, fin), "recopie par {taille}, le flux jusqu'a {fin}");
            }
        }
    }

    #[test]
    fn fondre_une_suite() {
        let mut r = Reserve::new();
        let mut h: HorsOrdre<Octets> = HorsOrdre::new();
        // Deux suites : 100..300 (mauvais rendement), 500..600 (seule, petite).
        h.ranger(100, octets(100, 1000), &mut r).unwrap();
        h.ranger(200, octets(100, 1000), &mut r).unwrap();
        h.ranger(500, octets(100, 1000), &mut r).unwrap();
        h.fondre(150, 1 << 20, 128, &mut r);
        // 100..300, recopié par 150 ; le reste, tel quel.
        assert_eq!(h.file.len(), 3);
        assert_eq!((h.file[0].0, h.file[0].1.longueur()), (100, 150));
        assert_eq!((h.file[1].0, h.file[1].1.longueur()), (250, 50));
        assert_eq!((h.file[2].0, h.file[2].1.taille_vraie()), (500, 1000));
        let vraie: usize = h.file.iter().map(|e| e.1.taille_vraie()).sum();
        assert_eq!(h.taille_vraie, vraie);
        // Une seule entrée, assez grande pour la taille : recopiée aussi.
        let mut r = Reserve::new();
        let mut h: HorsOrdre<Octets> = HorsOrdre::new();
        h.ranger(100, octets(100, 1000), &mut r).unwrap();
        h.fondre(100, 1 << 20, 128, &mut r);
        assert_ne!(h.file[0].1.taille_vraie(), 1000);
        // Une de plus petite que la taille : non.
        let mut r = Reserve::new();
        let mut h: HorsOrdre<Octets> = HorsOrdre::new();
        h.ranger(100, octets(100, 1000), &mut r).unwrap();
        h.fondre(101, 1 << 20, 128, &mut r);
        assert_eq!(h.file[0].1.taille_vraie(), 1000);
    }

    /// `tcp_collapse_ofo_queue` : les petites suites gardées ne vont pas au-delà de la limite : la
    /// suite ne vaut plus la peine.
    #[test]
    fn fondre_s_arrete_a_la_limite() {
        let prete = || {
            let mut r = Reserve::new();
            let mut h: HorsOrdre<Octets> = HorsOrdre::new();
            h.ranger(100, octets(10, 1000), &mut r).unwrap();
            h.ranger(200, octets(10, 1000), &mut r).unwrap();
            // (Le second d'abord : rangé ensuite devant lui, le premier ne s'y fond pas.)
            h.ranger(310, octets(10, 1000), &mut r).unwrap();
            h.ranger(300, octets(10, 1000), &mut r).unwrap();
            (h, r)
        };
        // Au-delà de la limite : la dernière suite n'est pas vue.
        let (mut h, mut r) = prete();
        h.fondre(3000, 1999, 128, &mut r);
        assert_eq!(h.file.len(), 4);
        // Tout juste à la limite : on continue.
        let (mut h, mut r) = prete();
        h.fondre(3000, 2000, 128, &mut r);
        assert_eq!(h.file.len(), 3);
    }

    /// Seulement à partir du premier de mauvais rendement, et rien s'il n'y en a pas.
    #[test]
    fn recopier_le_mauvais_rendement() {
        // Rendement : (vraie × ratio) >> 8 > longueur.
        // (Le second d'abord, pour qu'ils ne se fondent pas à l'arrivée.)
        let mut r = Reserve::new();
        let mut h: HorsOrdre<Octets> = HorsOrdre::new();
        h.ranger(200, octets(100, 200), &mut r).unwrap();
        h.ranger(100, octets(100, 200), &mut r).unwrap();
        h.fondre(1000, 1 << 20, 128, &mut r);
        assert_eq!(h.file.len(), 2, "tout juste bon : (200 × 128) >> 8 = 100");
        let mut r = Reserve::new();
        let mut h: HorsOrdre<Octets> = HorsOrdre::new();
        h.ranger(200, octets(100, 202), &mut r).unwrap();
        h.ranger(100, octets(100, 200), &mut r).unwrap();
        h.fondre(1000, 1 << 20, 128, &mut r);
        assert_eq!(h.file.len(), 2, "le premier reste, le second recopié");
        assert_eq!(h.file[0].1.taille_vraie(), 200);
        assert_ne!(h.file[1].1.taille_vraie(), 202);
    }

    /// Ce que la file jette lui compte, élaguée comprise ; pas ce que vide la fin.
    #[test]
    fn les_jetees() {
        let mut r = Reserve::new();
        let mut h = HorsOrdre::new();
        h.ranger(1000, charge(100), &mut r).unwrap();
        h.ranger(2000, charge(100), &mut r).unwrap();
        assert_eq!(h.prendre_jetees(), 0);
        assert!(h.jeter_la_derniere(&mut r) > 0);
        assert_eq!(h.prendre_jetees(), 1);
        assert_eq!(h.prendre_jetees(), 0);
        h.vider(&mut r);
        assert_eq!(h.prendre_jetees(), 0);
    }

    /// La connexion se ferme : tout s'en va.
    #[test]
    fn vider_() {
        let mut r = Reserve::new();
        let mut h: HorsOrdre<Octets> = HorsOrdre::new();
        h.ranger(1000, octets(100, 200), &mut r).unwrap();
        h.vider(&mut r);
        assert!(h.vide());
        assert_eq!(h.taille_vraie, 0);
    }
}
