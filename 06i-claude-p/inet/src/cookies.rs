//! Les SYN cookies : répondre à un SYN sans rien garder, quand la file des demandes d'une écoute
//! est pleine, et faire naître la connexion du dernier ACK seul (`net/ipv4/syncookies.c` de
//! Linux 6.18, mesuré sous 6.18.33).
//!
//! L'idée (D. J. Bernstein, Eric Schenk, 1996) : le numéro de séquence de notre SYN-ACK n'est
//! pas tiré au hasard, il EST la demande. Il porte trois choses, que le client nous rend en
//! acquittant `numéro + 1` : un haché secret du quadruplet et du numéro du client (que seul
//! quelqu'un qui a reçu notre SYN-ACK peut redire : l'authenticité), le temps en minutes (le
//! cookie vieillit : deux minutes), et l'indice d'un MSS dans une petite table (le seul état
//! de la demande qu'on ne peut pas reprendre de l'ACK). Les options que le SYN portait (échelle,
//! SACK) se cachent dans les 6 bits bas de notre horodatage, que le client nous renvoie :
//! sans horodatage, elles sont perdues, et la connexion les ignore, comme chez Linux.
//!
//! Ici, les RÈGLES, sans état ni horloge (l'heure est un argument, comme dans toute la crate) ;
//! la connexion qui naît est dans `tcp.rs` (`Tcb::depuis_cookie`), le tri des SYN dans le noyau.

use crypto::siphash::{Cle, siphash_4u32};

/// Les MSS que le cookie sait redire (`msstab`), triés. Choisis par Linux d'après une étude de 2011
/// (Alcock et Nelson) : 1460 est le plus fréquent (30 à 46 % des annonces) ; 1300 à 1349, 15 à 20 % ;
/// 1440 (PPPoE : 1440 et 1452) ; moins de 536, rare ; plus de 1460, très rare. Tout MSS tombe sur
/// la plus grande valeur qui ne le dépasse pas, au moins 536.
pub const TABLE_MSS: [u16; 4] = [536, 1300, 1440, 1460];

/// Les bits hauts du cookie qui portent le temps (`COOKIEBITS`) ; les 24 bas, le haché du MSS.
const BITS_DU_TEMPS: u32 = 24;
const MASQUE_BAS: u32 = (1 << BITS_DU_TEMPS) - 1;

/// Un cookie de plus de ce nombre de minutes ne vaut plus (`MAX_SYNCOOKIE_AGE`).
pub const AGE_MAX: u32 = 2;

/// Une minute en nanosecondes (`TCP_SYNCOOKIE_PERIOD`).
pub const MINUTE: u64 = 60_000_000_000;

/// Combien de temps après un débordement de la file on croit encore un cookie
/// (`TCP_SYNCOOKIE_VALID`) : deux minutes.
pub const VALIDITE: u64 = AGE_MAX as u64 * MINUTE;

/// Une seconde de tolérance en arrière (`tcp_synq_no_recent_overflow` : un autre processeur a pu
/// noter l'heure du débordement après qu'on a lu la nôtre), et le pas de la note
/// (`tcp_synq_overflow` ne la change qu'une fois par seconde).
const SECONDE: u64 = 1_000_000_000;

/// Le quadruplet d'une connexion, vu de notre côté : `distante` envoie le SYN à `locale`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quadruplet {
    pub distante: [u8; 4],
    pub locale: [u8; 4],
    pub port_distant: u16,
    pub port_local: u16,
}

/// Le temps du cookie : des minutes (`tcp_cookie_time`), de l'horloge monotone.
pub fn minutes(maintenant: u64) -> u32 {
    (maintenant / MINUTE) as u32
}

/// Le haché secret du quadruplet et du temps (`cookie_hash`), sous l'une des deux clés (`c`).
fn hache(cles: &[Cle; 2], q: &Quadruplet, temps: u32, c: usize) -> u32 {
    siphash_4u32(
        u32::from_ne_bytes(q.distante),
        u32::from_ne_bytes(q.locale),
        (q.port_distant as u32) << 16 | q.port_local as u32,
        temps,
        &cles[c],
    ) as u32
}

/// L'indice du MSS de la table que le cookie portera, et sa valeur (`__cookie_v4_init_sequence`) : la
/// plus grande qui ne dépasse pas `mss`, 536 au moins.
pub fn arrondir_mss(mss: u16) -> (u32, u16) {
    let mut indice = TABLE_MSS.len() - 1;
    while indice > 0 && mss < TABLE_MSS[indice] {
        indice -= 1;
    }
    (indice as u32, TABLE_MSS[indice])
}

/// Le numéro de séquence de notre SYN-ACK (`secure_tcp_syn_cookie`) :
/// `haché(clé 0, quadruplet) + numéro du client + (minutes << 24) + ((haché(clé 1, quadruplet, minutes) + indice) & 2^24 - 1)`.
/// `seq_client` : le numéro du SYN ; `indice` : celui du MSS dans `TABLE_MSS`.
pub fn numero(cles: &[Cle; 2], q: &Quadruplet, seq_client: u32, indice: u32, maintenant: u64) -> u32 {
    let temps = minutes(maintenant);
    hache(cles, q, 0, 0)
        .wrapping_add(seq_client)
        .wrapping_add(temps << BITS_DU_TEMPS)
        .wrapping_add(hache(cles, q, temps, 1).wrapping_add(indice) & MASQUE_BAS)
}

/// Un ACK rend-il un cookie valide (`check_tcp_syn_cookie`, `__cookie_v4_check`) ? `ack` est
/// celui de l'ACK moins 1 (notre numéro), `seq_client` le sien moins 1 (celui de son SYN). Rend
/// le MSS de la table (le haché dit l'indice : un faux cookie tombe presque toujours hors de la
/// table : 4 sur 2^24), ou rien : trop vieux (plus de `AGE_MAX` minutes), ou qui n'est pas le nôtre.
pub fn verifier(cles: &[Cle; 2], q: &Quadruplet, ack_moins_1: u32, seq_moins_1: u32, maintenant: u64) -> Option<u16> {
    let temps = minutes(maintenant);
    // On défait les couches : le haché de la clé 0 et le numéro du client...
    let reste = ack_moins_1.wrapping_sub(hache(cles, q, 0, 0).wrapping_add(seq_moins_1));
    // ... il reste `(minutes << 24) + (haché & masque)` : l'âge, d'après les 8 bits hauts (il fait le
    // tour en 256 minutes, comme le temps qu'ils portent)...
    let age = temps.wrapping_sub(reste >> BITS_DU_TEMPS) & (u32::MAX >> BITS_DU_TEMPS);
    if age >= AGE_MAX {
        return None;
    }
    // ... puis le haché de ce moment-là, qu'on ôte : l'indice du MSS.
    let indice = reste.wrapping_sub(hache(cles, q, temps.wrapping_sub(age), 1)) & MASQUE_BAS;
    TABLE_MSS.get(indice as usize).copied()
}

/// Les options du SYN que l'horodatage du cookie transporte (`TS_OPT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OptionsCachees {
    /// L'échelle du client (0 à 14) : `None` : il n'en proposait pas.
    pub echelle: Option<u8>,
    pub sack: bool,
    pub ecn: bool,
}

/// Les bits bas de TSval qui portent les options.
const BITS_TS: u32 = 6;
const ECHELLE_ABSENTE: u32 = 0xf;
const TS_SACK: u32 = 1 << 4;
const TS_ECN: u32 = 1 << 5;

/// Notre TSval pour le SYN-ACK d'un cookie, avant d'y ajouter le décalage des horodatages
/// (`cookie_init_timestamp`) : l'horloge en ms, ses 6 bits bas remplacés par les options ; jamais
/// au-delà de l'horloge (le TSval des segments suivants part de l'horloge : il ne doit pas
/// reculer), donc 64 de moins s'il la dépasse. `ms` : notre horloge des horodatages.
pub fn tsval(o: OptionsCachees, ms: u32) -> u32 {
    let mut bits = o.echelle.map_or(ECHELLE_ABSENTE, u32::from);
    if o.sack {
        bits |= TS_SACK;
    }
    if o.ecn {
        bits |= TS_ECN;
    }
    let ts = (ms >> BITS_TS << BITS_TS) | bits;
    if ts > ms { ts.wrapping_sub(1 << BITS_TS) } else { ts }
}

/// Ce que le TSecr de l'ACK (notre décalage déjà retiré) redit des options du SYN
/// (`cookie_timestamp_decode`, sans les réglages de la machine : l'appelant refuse ce qu'elle ne
/// permet pas).
pub fn options_cachees(tsecr: u32) -> OptionsCachees {
    let e = tsecr & ECHELLE_ABSENTE;
    OptionsCachees {
        echelle: (e != ECHELLE_ABSENTE).then_some(e as u8),
        sack: tsecr & TS_SACK != 0,
        ecn: tsecr & TS_ECN != 0,
    }
}

/// Les options que redit l'ACK d'un cookie, d'après son horodatage (TSval, TSecr), `decalage` étant le
/// décalage de nos horodatages (`tsoff`, propre à la paire d'adresses) : `cookie_v4_check` ne le retire que
/// d'un TSecr non nul (un ACK à TSecr 0 ne répond à aucun de nos horodatages : décodé tel quel, ni option
/// ni SACK, l'échelle 0 et pas « absente ») ; sans horodatage, rien ne se redit.
pub fn options_de_l_ack(horodatage: Option<(u32, u32)>, decalage: u32) -> OptionsCachees {
    match horodatage {
        Some((_, ecr)) if ecr != 0 => options_cachees(ecr.wrapping_sub(decalage)),
        Some(_) => options_cachees(0),
        None => OptionsCachees::default(),
    }
}

/// Ce que `tcp_syncookies` demande d'un SYN, d'après l'état de la file des demandes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    /// Une demande, gardée jusqu'au dernier ACK (le cas ordinaire).
    Demande,
    /// Un cookie : rien n'est gardé.
    Cookie,
    /// Jeté (`TCPReqQFullDrop`) : la file est pleine, et les cookies sont coupés.
    Jeter,
}

/// Le sort d'un SYN (`tcp_conn_request`) : `syncookies` est `net.ipv4.tcp_syncookies` (0 : jamais ;
/// 1 : quand la file est pleine ; 2 : toujours, pour essayer) ; `file_pleine`, `inet_csk_reqsk_queue_is_full`
/// (plus de demandes que le `backlog` de l'écoute : mesuré, `>` et pas `>=`).
pub fn sort_du_syn(syncookies: u8, file_pleine: bool) -> Sort {
    match (syncookies, file_pleine) {
        (2, _) | (1, true) => Sort::Cookie,
        (_, true) => Sort::Jeter,
        _ => Sort::Demande,
    }
}

/// La note du dernier débordement d'une écoute (`ts_recent_stamp`, ou `synq_overflow_ts` d'un
/// groupe SO_REUSEPORT) : en ns, `None` avant le premier.
pub type Debordement = Option<u64>;

/// Un cookie vient d'être envoyé : on le note, une fois par seconde au plus (`tcp_synq_overflow` :
/// « ne pas salir ce champ trop souvent »).
pub fn noter_debordement(dernier: &mut Debordement, maintenant: u64) {
    if !matches!(*dernier, Some(d) if (d..=d.saturating_add(SECONDE)).contains(&maintenant)) {
        *dernier = Some(maintenant);
    }
}

/// Un ACK sans demande peut-il être un cookie (`!tcp_synq_no_recent_overflow`) ? Seulement si
/// l'écoute a débordé depuis moins de deux minutes (et, par prudence, pas plus d'une seconde dans
/// le futur : une autre note qu'on n'a pas lue encore).
pub fn debordement_recent(dernier: Debordement, maintenant: u64) -> bool {
    dernier.is_some_and(|d| maintenant >= d.saturating_sub(SECONDE) && maintenant <= d.saturating_add(VALIDITE))
}
