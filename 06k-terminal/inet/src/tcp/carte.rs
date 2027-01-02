//! Ce que la carte réseau a encore d'une connexion : TSQ et l'autocork
//! (`tcp_small_queue_check`, `tcp_should_autocork`, `skb_still_in_host_queue`,
//! net/ipv4/tcp_output.c et tcp.c).
//!
//! L'IDÉE. Un segment envoyé n'est pas parti : il attend son tour dans la file de
//! la carte. Linux compte ces octets par socket (`sk_wmem_alloc` : le paquet tient sa
//! socket tant que la carte ne l'a pas rendu, `tcp_wfree`). Il s'en sert trois fois :
//!   - TSQ (TCP Small Queues, Eric Dumazet, 2012) : pas plus d'une milliseconde de débit
//!     (`sk_pacing_rate` >> 10) dans les files d'en bas, ni plus de 4 Mio ; le reste
//!     attend la fin d'émission. Ces files plus courtes, c'est une latence plus
//!     courte pour tout le monde (le « bufferbloat ») ;
//!   - l'AUTOCORK (`tcp_autocorking`) : un petit `send` alors que la carte a encore
//!     de quoi s'occuper est retenu jusqu'à la fin d'émission : les petits envois
//!     suivants se réunissent en un seul segment, sans que le programme n'ait rien à
//!     demander (ni TCP_CORK, ni MSG_MORE) ;
//!   - la sonde de fin de rafale et le RTO ne renvoient pas un segment qui n'est pas
//!     encore parti (`skb_still_in_host_queue`).
//!
//! `inet` ne voit pas la carte : le noyau pose ce qu'elle garde avant d'émettre
//! (`poser_en_file`), et lit `prendre_etrangle` après : il attend alors la fin
//! d'émission, qui rappellera la connexion (noyau/src/reseau/paquet.rs, `Retenue`). Sur
//! `lo`, rien n'attend (`loopback_xmit` : `skb_orphan`) : `sans_file`.

use super::{Charge, Tcb, Rexmit};

/// Ce que coûte un segment de plus que ses données, en taille vraie : ses en-têtes et
/// ses structures, à peu près (la marge de `Paquet`, et son `SURCOUT`).
pub(super) const COUT_SEGMENT: usize = 96 + 32 + 576;
/// `tcp_limit_output_bytes`.
const TSQ_MAX: usize = 4 << 20;
/// `sk_pacing_shift` : une milliseconde de débit, à peu près.
pub(super) const PACING_DECALAGE: u32 = 10;
/// `sk_gso_max_size` (GSO_LEGACY_MAX_SIZE moins MAX_TCP_HEADER et un), pour la taille
/// des `sk_buff` (`tcp_xmit_size_goal`, `tcp_tso_autosize`), et `sk_gso_max_segs`.
pub(super) const GSO_MAX: u32 = 65_536 - 321;
pub(super) const SEGMENTS_GSO_MAX: u32 = 65_535;

impl<P: Charge> Tcb<P> {
    /// Ce que la carte garde de cette connexion, en taille vraie, et jusqu'à quel envoi
    /// elle a fini ; à poser avant `emettre`.
    pub fn poser_en_file(&mut self, octets: usize, rendu: u64) {
        self.en_file = octets;
        self.rendu = rendu;
    }

    /// Faut-il être rappelé à la fin d'émission (TSQ_THROTTLED) ?
    pub fn prendre_etrangle(&mut self) -> bool {
        core::mem::take(&mut self.etrangle)
    }

    /// Un segment part : son numéro, et il compte dans ce que garde la carte.
    pub(super) fn compter_envoi(&mut self, n: usize) -> u64 {
        self.envois += 1;
        if !self.sans_file {
            self.en_file += n + COUT_SEGMENT;
        }
        self.envois
    }

    /// `tcp_small_queue_check`, pour un segment de `n` octets : la carte en a déjà assez.
    /// `facteur`, 1 pour un renvoi : il a droit au double. Toujours un segment s'il n'y
    /// a rien d'autre en vol : la fin d'émission peut tarder, autant ne pas l'attendre.
    pub(super) fn carte_trop_pleine(&mut self, n: usize, facteur: u32) -> bool {
        if self.sans_file {
            return false;
        }
        let v = n + COUT_SEGMENT;
        let debit = (self.cc.pacing >> PACING_DECALAGE).min(TSQ_MAX as u64) as usize;
        let limite = (2 * v).max(debit).min(TSQ_MAX) << facteur;
        if self.en_file > limite && self.file.len() > 1 {
            self.etrangle = true;
            return true;
        }
        false
    }

    /// `skb_still_in_host_queue` : le dernier envoi de l'entrée `i` attend-il encore dans
    /// la carte ? Il n'a pas été perdu : inutile de le renvoyer.
    pub(super) fn encore_dans_la_carte(&mut self, i: usize) -> bool {
        if !self.sans_file && self.file[i].numero > self.rendu {
            self.etrangle = true;
            return true;
        }
        false
    }

    /// `tcp_small_queue_check` pour la tranche `i`, qui va partir : comme
    /// `carte_trop_pleine`, à la mesure de sa taille vraie, et toujours permise
    /// s'il n'y a pas plus d'un `sk_buff` en vol (`tcp_rtx_queue_empty_or_single_skb`).
    pub(super) fn tranche_trop_pleine_pour_la_carte(&mut self, i: usize) -> bool {
        if self.sans_file {
            return false;
        }
        let v = self.tranches[i].taille_vraie;
        let debit = (self.cc.pacing >> PACING_DECALAGE).min(TSQ_MAX as u64) as usize;
        let limite = (2 * v).max(debit).min(TSQ_MAX);
        if self.en_file > limite && i > 1 {
            self.etrangle = true;
            return true;
        }
        false
    }

    /// `tcp_should_autocork`, à la fin d'un `send` (`tcp_push`) : la queue de la file
    /// d'émission n'a pas sa taille visée, des segments sont en vol et la carte en
    /// garde plus que cette queue : rien n'est poussé, la fin d'émission le fera
    /// (TSQ_THROTTLED). Une seule fois par écriture.
    pub(super) fn autocork(&mut self) -> bool {
        if !core::mem::take(&mut self.ecrit) || self.sans_file || self.file.is_empty() {
            return false;
        }
        let Some(i) = self.queue_non_partie() else { return false };
        let t = &self.tranches[i];
        if (t.longueur() as usize) < self.but_ecrit && !t.eor && self.en_file > t.taille_vraie {
            self.etrangle = true;
            return true;
        }
        false
    }

    /// La fin d'émission est là (`tcp_tsq_write`) : ce qui est perdu, si la cwnd le permet,
    /// avant le neuf que fera partir le prochain `emettre`.
    pub fn fin_d_emission(&mut self) {
        if self.lost_out > self.retrans_out && self.cc.cwnd > self.paquets_en_vol() && self.etat.synchronise() {
            self.rexmit = Rexmit::Perdus;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::essais::*;
    use super::super::Etat;
    use super::*;

    #[test]
    fn la_carte_trop_pleine_aux_bornes() {
        let mut c = etablie(true);
        en_vol(&mut c, 2);
        c.sans_file = false;
        c.cc.pacing = 0;
        let n = 1000;
        let v = n + 96 + 32 + 576;
        // `tcp_small_queue_check` : max(2 * truesize, débit >> 10), au plus 4 Mio, << facteur.
        for (en_file, facteur, oui) in [(2 * v, 0, false), (2 * v + 1, 0, true), (4 * v, 1, false), (4 * v + 1, 1, true)] {
            c.en_file = en_file;
            c.etrangle = false;
            assert_eq!(c.carte_trop_pleine(n, facteur), oui, "{en_file} {facteur}");
            assert_eq!(c.etrangle, oui);
        }
        c.cc.pacing = 10_000 << 10;
        c.en_file = 10_000;
        assert!(!c.carte_trop_pleine(n, 0));
        c.en_file = 10_001;
        assert!(c.carte_trop_pleine(n, 0));
        c.cc.pacing = u64::MAX >> 1;
        c.en_file = 4 << 20;
        assert!(!c.carte_trop_pleine(n, 0));
        c.en_file = (4 << 20) + 1;
        assert!(c.carte_trop_pleine(n, 0));
        // Un très gros segment ne fait pas monter le plafond.
        c.cc.pacing = 0;
        assert!(c.carte_trop_pleine(5 << 20, 0));
        // Seul en vol : il part toujours. Sans file : jamais de limite.
        c.file.truncate(1);
        c.en_file = 1 << 30;
        c.etrangle = false;
        assert!(!c.carte_trop_pleine(n, 0));
        assert!(!c.etrangle);
        let mut d = etablie(true);
        en_vol(&mut d, 2);
        d.sans_file = true;
        d.en_file = 1 << 30;
        assert!(!d.carte_trop_pleine(n, 0));
    }

    #[test]
    fn compter_un_envoi() {
        let mut c = etablie(true);
        let a = c.compter_envoi(100);
        assert_eq!(c.compter_envoi(100), a + 1, "des numéros qui se suivent");
        assert_eq!(c.en_file, 0, "sans file, rien de compté");
        c.sans_file = false;
        c.compter_envoi(100);
        assert_eq!(c.en_file, 100 + 96 + 32 + 576);
    }

    /// `tcp_xmit_size_goal` : autant de MSS que la segmentation logicielle en porte, au plus la
    /// moitié de la plus grande fenêtre de l'autre (`tcp_bound_to_half_wnd`) ; le nombre de
    /// segments retenu (`gso_segs`) ne change que hors de [but, but + MSS) ; MSG_OOB : le MSS.
    #[test]
    fn la_taille_visee() {
        let mut c = etablie(true);
        c.mss = 100;
        for (fenetre, but) in [(536, 500), (537, 200), (0, 65_200), (10_000, 5_000), (130_430, 65_200), (130_600, 65_200), (50, 50)] {
            c.max_fenetre = fenetre;
            c.gso_segs = 0;
            let mss = c.mss_courant();
            assert_eq!(c.taille_visee(mss, false), but, "fenetre {fenetre}");
        }
        c.max_fenetre = 10_000;
        c.gso_segs = 0;
        assert_eq!(c.taille_visee(100, false), 5_000);
        c.max_fenetre = 10_190;
        assert_eq!(c.taille_visee(100, false), 5_000, "5 095 : dans [5 000, 5 100)");
        c.max_fenetre = 10_200;
        assert_eq!(c.taille_visee(100, false), 5_100);
        c.max_fenetre = 10_100;
        assert_eq!(c.taille_visee(100, false), 5_000, "sous le but : recompté");
        assert_eq!(c.taille_visee(100, true), 100);
        c.mss = 1;
        c.max_fenetre = 0;
        c.gso_segs = 0;
        assert_eq!(c.taille_visee(1, false), 65_215);
    }

    /// `tcp_should_autocork` : la queue de la file d'émission attend, si elle n'a pas sa taille
    /// visée, n'est pas finie (MSG_EOR), que des segments sont en vol et que la carte en garde
    /// plus qu'elle.
    #[test]
    fn l_autocork() {
        let mut c = etablie(true);
        en_vol(&mut c, 1);
        c.sans_file = false;
        assert_eq!(c.ecrire_simple::<()>(300, |d| {
            d.fill(1);
            Ok(())
        }, |_| {}), Ok(300));
        let vraie = c.tranches.back().unwrap().taille_vraie;
        assert_eq!(vraie, super::super::TETE + 300);
        c.en_file = vraie;
        c.ecrit = true;
        assert!(!c.autocork());
        assert!(!c.etrangle);
        assert!(!c.ecrit, "une seule fois par écriture");
        c.en_file = vraie + 1;
        c.ecrit = true;
        assert!(c.autocork());
        assert!(c.etrangle);
        assert!(!c.autocork(), "déjà pris");
        // À sa taille visée, ou finie : elle part.
        c.but_ecrit = 300;
        c.etrangle = false;
        c.ecrit = true;
        assert!(!c.autocork());
        c.but_ecrit = 32_000;
        c.tranches.back_mut().unwrap().eor = true;
        c.ecrit = true;
        assert!(!c.autocork());
        c.tranches.back_mut().unwrap().eor = false;
        // Rien en vol, ou pas de file : rien à attendre.
        c.ecrit = true;
        c.sans_file = true;
        assert!(!c.autocork());
        c.sans_file = false;
        c.ecrit = true;
        c.file.clear();
        assert!(!c.autocork());
    }

    /// `skb_still_in_host_queue` : son dernier envoi n'est pas encore rendu.
    #[test]
    fn encore_dans_la_carte_() {
        let mut c = etablie(true);
        en_vol(&mut c, 1);
        c.sans_file = false;
        c.file[0].numero = 10;
        c.poser_en_file(5000, 9);
        assert_eq!(c.en_file, 5000);
        assert!(c.encore_dans_la_carte(0));
        assert!(c.prendre_etrangle());
        assert!(!c.prendre_etrangle(), "lu une fois");
        c.poser_en_file(0, 10);
        assert!(!c.encore_dans_la_carte(0));
        assert!(!c.prendre_etrangle());
        c.poser_en_file(0, 11);
        assert!(!c.encore_dans_la_carte(0));
        c.sans_file = true;
        c.poser_en_file(0, 9);
        assert!(!c.encore_dans_la_carte(0));
    }

    #[test]
    fn la_fin_d_emission() {
        let mut c = etablie(true);
        en_vol(&mut c, 3);
        c.lost_out = 1;
        c.retrans_out = 0;
        c.cc.cwnd = c.paquets_en_vol() + 1;
        c.rexmit = Rexmit::Rien;
        c.fin_d_emission();
        assert_eq!(c.rexmit, Rexmit::Perdus);
        // Tout ce qui est perdu est déjà renvoyé.
        c.rexmit = Rexmit::Rien;
        c.retrans_out = 1;
        c.cc.cwnd = c.paquets_en_vol() + 1;
        c.fin_d_emission();
        assert_eq!(c.rexmit, Rexmit::Rien);
        // La cwnd pleine.
        c.retrans_out = 0;
        c.cc.cwnd = c.paquets_en_vol();
        c.fin_d_emission();
        assert_eq!(c.rexmit, Rexmit::Rien);
        // La connexion est finie.
        c.cc.cwnd = c.paquets_en_vol() + 1;
        c.etat = Etat::Fermee;
        c.fin_d_emission();
        assert_eq!(c.rexmit, Rexmit::Rien);
    }
}
