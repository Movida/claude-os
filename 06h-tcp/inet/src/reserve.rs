//! La réserve de mémoire d'une socket (`sk_forward_alloc`, include/net/sock.h
//! et net/core/sock.c), pour la réception d'UDP (dans le noyau).
//!
//! CE QUE LINUX FAIT. La mémoire d'un protocole se compte pour la machine
//! entière (`udp_memory_allocated`, en pages), contre ses seuils (`udp_mem`).
//! Toucher ce compte commun à chaque paquet coûterait trop : une socket prend
//! des PAGES d'avance (`__sk_mem_schedule`), puis y charge chaque `sk_buff` à
//! l'octet (`sk_mem_charge`) ; ce qui reste des pages prises est son avance
//! (`sk_forward_alloc`). Une charge que l'avance couvre ne demande rien à
//! personne ; sinon, les pages qui manquent sont demandées
//! (`__sk_mem_raise_allocated` : c'est là, et seulement là, que les seuils
//! décident). Ce que lit le programme revient à l'avance, et les pages
//! entières en trop repartent au compte commun : pour UDP, par lots
//! (`udp_rmem_release`, voir udp.rs dans le noyau). D'où l'invariant : ce qui
//! est chargé, plus l'avance, vaut les pages prises.
//!
//! CE QUE NOUS FAISONS. La même chose, aux mêmes endroits. La réserve est à la
//! socket, et c'est la règle de son protocole qui dit si les pages qui
//! manquent lui sont accordées (`__sk_mem_raise_allocated` : UDP n'a qu'une
//! limite, `accordee_a_udp`). Le compte de la machine est la somme des pages
//! que les sockets ont prises (`prises`), tenu par le noyau.
//!
//! Choix de conception : un compte de la machine exact, sans la réserve par
//! processeur de Linux (`sk_memory_allocated_add` : jusqu'à 1 Mio par
//! processeur, `sysctl_mem_pcpu_rsv`, avant de toucher le compte commun, pour
//! que des dizaines de processeurs ne se disputent pas la même ligne de
//! cache). Sur notre seul processeur, une addition atomique par page prise ne
//! coûte rien, et le compte exact borne la machine au plus juste ; seul
//! /proc/net/sockstat (que nous n'avons pas) verrait la différence.

/// Une page : l'unité du compte de la machine (`PAGE_SIZE`).
pub const PAGE: usize = 4096;

/// `__sk_mem_raise_allocated` pour la réception d'UDP, qui n'a ni pression ni
/// juste part : la machine aura `apres` octets de pages prises avec celles
/// qu'on demande ; sous le premier de ses seuils (`udp_mem`), accordé ; sous le
/// dernier, seulement à une socket qui garde moins que `minimum`
/// (`udp_rmem_min`) ; au-delà, refusé.
pub fn accordee_a_udp(apres: usize, seuils: [usize; 3], garde: usize, minimum: usize) -> bool {
    apres <= seuils[0] || (apres <= seuils[2] && garde < minimum)
}

/// La réserve d'une socket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reserve {
    /// `sk_forward_alloc` : ce qui reste des pages prises, en octets (jamais
    /// négatif pour UDP : ses charges sont toutes prévues).
    avance: i64,
    /// Les pages prises, en octets : la part de la socket dans le compte de la
    /// machine (`sk_memory_allocated`).
    prises: usize,
}

impl Reserve {
    pub const fn new() -> Reserve {
        Reserve { avance: 0, prises: 0 }
    }

    /// L'avance (`sk_forward_alloc`).
    pub fn avance(&self) -> i64 {
        self.avance
    }

    /// Les pages prises, en octets.
    pub fn prises(&self) -> usize {
        self.prises
    }

    /// Ce que l'avance ne couvre pas d'une charge de `n` octets (le `delta` de
    /// `sk_rmem_schedule`, que `__sk_mem_raise_allocated` reçoit comme
    /// taille) ; 0 : elle la couvre.
    pub fn ecart(&self, n: usize) -> usize {
        (n as i64 - self.avance).max(0) as usize
    }

    /// Les pages entières qu'il faut prendre pour charger `n` octets, en octets
    /// (`sk_mem_pages(delta)`) ; 0 : l'avance suffit.
    pub fn manque(&self, n: usize) -> usize {
        self.ecart(n).div_ceil(PAGE) * PAGE
    }

    /// Les pages accordées (`__sk_mem_schedule` qui réussit) : `octets` (des
    /// pages entières) passent à l'avance.
    pub fn prendre(&mut self, octets: usize) {
        debug_assert!(octets.is_multiple_of(PAGE), "des pages entières");
        self.avance += octets as i64;
        self.prises += octets;
    }

    /// `sk_mem_charge`.
    pub fn charger(&mut self, n: usize) {
        self.avance -= n as i64;
    }

    /// `udp_rmem_release` : `n` octets lus rendus d'un coup ; `garder` (le
    /// `partial` des lectures ordinaires) : une page reste prise si l'avance en
    /// a une, pour le prochain datagramme. (Linux calcule en `unsigned int` :
    /// l'avance d'UDP n'est jamais négative, ses charges sont toutes prévues.)
    pub fn rendre_par_lot(&mut self, n: usize, garder: bool) {
        let total = n as i64 + self.avance - i64::from(garder);
        let pages = if total > 0 { total as usize / PAGE * PAGE } else { 0 };
        self.avance += n as i64;
        self.rendre_pages(pages);
    }

    /// Tout ce qui reste rendu (la socket disparaît, ses files purgées :
    /// `sk_mem_reclaim_final`, `udp_destruct_common`) ; rend les pages rendues.
    pub fn tout_rendre(&mut self) -> usize {
        let p = self.prises;
        *self = Reserve::new();
        p
    }

    fn rendre_pages(&mut self, octets: usize) {
        debug_assert!(octets <= self.prises, "on ne rend que des pages prises");
        let octets = octets.min(self.prises);
        self.avance -= octets as i64;
        self.prises -= octets;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// La limite d'UDP : sous le premier seuil, tout ; entre le premier et le
    /// dernier, rien au-delà du minimum ; au-delà du dernier, rien.
    #[test]
    fn la_limite_d_udp() {
        let s = [1000, 2000, 3000];
        assert!(accordee_a_udp(1000, s, 1_000_000, 4096));
        assert!(!accordee_a_udp(1001, s, 4096, 4096));
        assert!(accordee_a_udp(2500, s, 4095, 4096));
        assert!(accordee_a_udp(3000, s, 0, 4096));
        assert!(!accordee_a_udp(3001, s, 0, 4096));
    }

    /// UDP, comme mesuré sous Linux : chaque datagramme prévu et chargé ; la lecture rendue par lot,
    /// une page gardée.
    #[test]
    fn udp_rend_par_lot() {
        let mut r = Reserve::new();
        for _ in 0..3 {
            r.prendre(r.manque(960));
            r.charger(960);
        }
        assert_eq!(r.avance(), 1216);
        r.rendre_par_lot(960, true);
        assert_eq!(r.avance(), 2176);
        r.rendre_par_lot(1920, true);
        assert_eq!((r.avance(), r.prises()), (4096, 4096));
        // Sans `partial` (la socket se ferme, une lecture qui échoue) : tout part.
        r.rendre_par_lot(0, false);
        assert_eq!((r.avance(), r.prises()), (0, 0));
    }
}
