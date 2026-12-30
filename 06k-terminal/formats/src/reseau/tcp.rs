//! L'en-tête de TCP (RFC 9293, 3.1) : les ports, le numéro de séquence et
//! celui qu'on acquitte, la longueur de l'en-tête (en mots de 32 bits),
//! les drapeaux, la fenêtre, la somme (avec le pseudo-en-tête d'IPv4, comme
//! UDP), le pointeur urgent, puis des options.
//!
//! Les options que nous lisons et écrivons : MSS (la plus grande charge que
//! l'autre veut recevoir, dans un SYN), l'échelle de fenêtre (RFC 7323, dans
//! un SYN : la fenêtre annoncée sera décalée d'autant de bits), et les
//! horodatages (RFC 7323, dans tout segment : notre heure, et la dernière
//! heure reçue de l'autre), SACK permis (RFC 2018, dans un SYN), et les blocs
//! SACK (ce qui est arrivé au-delà d'un trou). Les autres sont sautées, par
//! leur longueur. La
//! lecture suit `tcp_parse_options` de Linux : EOL arrête, NOP fait un octet,
//! une longueur de moins de 2 ou qui déborde arrête la lecture des options
//! SANS refuser le segment (Linux non plus) ; MSS et l'échelle ne valent que
//! dans un SYN, et toutes avec leur longueur exacte. L'écriture suit
//! `tcp_options_write` : chaque option alignée sur 32 bits par des NOP.

use super::{Erreur, mot16, mot32, plier, somme};

/// La taille de l'en-tête sans options.
pub const ENTETE: usize = 20;
/// La plus grande échelle de fenêtre (RFC 7323 : 14).
pub const ECHELLE_MAX: u8 = 14;

// Les drapeaux.
pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;
pub const URG: u8 = 0x20;
/// ECN (RFC 3168), que nous n'émettons pas, mais qu'on peut recevoir : ECE et CWR
/// (l'octet des drapeaux), AE (RFC 9768, le dernier bit de l'octet de la longueur).
pub const ECE: u8 = 0x40;
pub const CWR: u8 = 0x80;
pub const AE: u8 = 0x01;

// Les options.
const EOL: u8 = 0;
const NOP: u8 = 1;
const MSS: u8 = 2;
const ECHELLE: u8 = 3;
const SACK_PERMIS: u8 = 4;
const SACK: u8 = 5;
const HORODATAGE: u8 = 8;
/// Le plus de blocs SACK qu'un segment puisse porter (TCP_NUM_SACKS) : 40
/// octets d'options, 4 pour l'en-tête de l'option, 8 par bloc.
pub const BLOCS_MAX: usize = 4;

/// Les options qui nous intéressent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    pub mss: Option<u16>,
    pub echelle: Option<u8>,
    /// Les horodatages : (TSval, TSecr).
    pub horodatage: Option<(u32, u32)>,
    /// SACK permis, dans un SYN.
    pub sack_permis: bool,
    /// Les blocs SACK : (premier numéro, numéro qui suit le dernier).
    pub blocs: [(u32, u32); BLOCS_MAX],
    pub nb_blocs: u8,
}

/// Un en-tête TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tcp {
    pub source: u16,
    pub destination: u16,
    pub seq: u32,
    pub ack: u32,
    pub drapeaux: u8,
    pub fenetre: u16,
    pub urgent: u16,
    pub options: Options,
}

/// La somme du pseudo-en-tête d'IPv4. La longueur est sur 32 bits comme
/// celle de `tcp_v4_check` (`csum_tcpudp_nofold`) : un segment que GSO
/// découpera plus tard peut dépasser 65 535 octets, et sa somme partielle
/// compte alors ses deux mots (l'ajouter à `depart` : la RFC 1071, 2.A, la
/// somme des mots ne dépend pas de leur ordre).
fn pseudo(source: [u8; 4], destination: [u8; 4], longueur: u32) -> u32 {
    let mut p = [0u8; 12];
    p[..4].copy_from_slice(&source);
    p[4..8].copy_from_slice(&destination);
    p[9] = super::ipv4::TCP;
    p[10..].copy_from_slice(&(longueur as u16).to_be_bytes());
    somme(&p, longueur >> 16)
}

/// Lit les options de `o` (ce qui suit les 20 octets de l'en-tête).
fn options(mut o: &[u8], syn: bool) -> Options {
    let mut r = Options::default();
    while let Some(&genre) = o.first() {
        match genre {
            EOL => break,
            NOP => o = &o[1..],
            _ => {
                let Some(&longueur) = o.get(1) else { break };
                let longueur = longueur as usize;
                if longueur < 2 || longueur > o.len() {
                    break;
                }
                match (genre, longueur) {
                    (MSS, 4) if syn => r.mss = mot16(o, 2),
                    // Une échelle au-delà de 14 compte pour 14 (Linux le
                    // dit, et la borne).
                    (ECHELLE, 3) if syn => r.echelle = Some(o[2].min(ECHELLE_MAX)),
                    (HORODATAGE, 10) => r.horodatage = mot32(o, 2).zip(mot32(o, 6)),
                    (SACK_PERMIS, 2) if syn => r.sack_permis = true,
                    (SACK, l) if l >= 10 && (l - 2) % 8 == 0 => {
                        let n = ((l - 2) / 8).min(BLOCS_MAX);
                        for i in 0..n {
                            if let Some(b) = mot32(o, 2 + 8 * i).zip(mot32(o, 6 + 8 * i)) {
                                r.blocs[i] = b;
                                r.nb_blocs = (i + 1) as u8;
                            }
                        }
                    }
                    _ => {}
                }
                o = &o[longueur..];
            }
        }
    }
    r
}

/// La somme du segment `o` (en-tête compris), de `source` vers `destination`,
/// est-elle juste ? (Plus de 65 535 octets : jamais.)
pub fn somme_juste(o: &[u8], source: [u8; 4], destination: [u8; 4]) -> bool {
    o.len() <= u16::MAX as usize && plier(somme(o, pseudo(source, destination, o.len() as u32))) == 0
}

/// Lit le segment `o` (la charge d'un paquet IPv4 de `source` vers
/// `destination`) : son en-tête et sa charge. La longueur de l'en-tête au
/// moins 20 octets et dans le segment ; la somme vérifiée si `verifier`
/// (pas pour un paquet de `lo`, comme Linux : `loopback.c` dit sa somme
/// déjà bonne ; ni pour un segment dont Linux n'achève la somme qu'une fois
/// sa socket trouvée, `somme_juste` ensuite).
pub fn lire(o: &[u8], source: [u8; 4], destination: [u8; 4], verifier: bool) -> Result<(Tcp, &[u8]), Erreur> {
    let e = o.get(..ENTETE).ok_or(Erreur::Tronque)?;
    let longueur_entete = (e[12] >> 4) as usize * 4;
    if longueur_entete < ENTETE {
        return Err(Erreur::Invalide);
    }
    if longueur_entete > o.len() {
        return Err(Erreur::Tronque);
    }
    if verifier && !somme_juste(o, source, destination) {
        return Err(Erreur::Somme);
    }
    let drapeaux = e[13];
    let t = Tcp {
        source: mot16(e, 0).ok_or(Erreur::Tronque)?,
        destination: mot16(e, 2).ok_or(Erreur::Tronque)?,
        seq: mot32(e, 4).ok_or(Erreur::Tronque)?,
        ack: mot32(e, 8).ok_or(Erreur::Tronque)?,
        drapeaux,
        fenetre: mot16(e, 14).ok_or(Erreur::Tronque)?,
        urgent: mot16(e, 18).ok_or(Erreur::Tronque)?,
        options: options(&o[ENTETE..longueur_entete], drapeaux & SYN != 0),
    };
    Ok((t, &o[longueur_entete..]))
}

/// La longueur de l'en-tête qu'écrira `ecrire` pour ces options : 20, plus
/// 4 pour MSS, plus 12 pour les horodatages (SACK permis, ou deux NOP, puis
/// l'option de 10 octets), plus 4 pour SACK permis sans eux, plus 4 pour
/// l'échelle (NOP puis l'option de 3 octets), plus 4 et 8 par bloc SACK.
pub fn longueur_entete(o: &Options) -> usize {
    ENTETE
        + if o.mss.is_some() { 4 } else { 0 }
        + if o.horodatage.is_some() { 12 } else { 0 }
        + if o.sack_permis && o.horodatage.is_none() { 4 } else { 0 }
        + if o.echelle.is_some() { 4 } else { 0 }
        + if o.nb_blocs > 0 { 4 + 8 * o.nb_blocs as usize } else { 0 }
}

/// La somme qu'un segment de `longueur` octets (en-tête compris), de `source`
/// vers `destination`, porte tant qu'elle n'est pas finie : celle de son seul
/// pseudo-en-tête, pliée, sans complément (CHECKSUM_PARTIAL :
/// `__tcp_v4_send_check` y met `~tcp_v4_check(len, saddr, daddr, 0)`, que la
/// carte, ou GSO, achève en y ajoutant le segment). Mesuré par lo, Linux 6.18 :
/// 0xFE32 pour 42 octets de 127.0.0.1 à lui-même, 0x09E1 pour 3032, et 0x722A
/// pour 95 264 : un `sk_buff` de plus de 64 Kio, que GSO découpe avant lo,
/// garde la longueur entière dans sa somme (sur 32 bits : `pseudo`).
pub fn somme_partielle(source: [u8; 4], destination: [u8; 4], longueur: u32) -> u16 {
    !plier(pseudo(source, destination, longueur))
}

/// Écrit l'en-tête de `t` au début de `o` (la place de l'en-tête, puis la
/// charge déjà en place ; `o` fait au plus 65 535 octets), avec sa somme :
/// entière si `complete`, sinon la partielle (`somme_partielle`), celle que
/// Linux laisse à `lo`, qui ne la finit jamais (NETIF_F_HW_CSUM : personne ne
/// la vérifiera à l'arrivée).
pub fn ecrire(o: &mut [u8], t: &Tcp, source: [u8; 4], destination: [u8; 4], complete: bool) {
    let n = longueur_entete(&t.options);
    o[0..2].copy_from_slice(&t.source.to_be_bytes());
    o[2..4].copy_from_slice(&t.destination.to_be_bytes());
    o[4..8].copy_from_slice(&t.seq.to_be_bytes());
    o[8..12].copy_from_slice(&t.ack.to_be_bytes());
    o[12] = ((n / 4) as u8) << 4;
    o[13] = t.drapeaux;
    o[14..16].copy_from_slice(&t.fenetre.to_be_bytes());
    o[16..18].fill(0);
    o[18..20].copy_from_slice(&t.urgent.to_be_bytes());
    let mut i = ENTETE;
    if let Some(mss) = t.options.mss {
        o[i] = MSS;
        o[i + 1] = 4;
        o[i + 2..i + 4].copy_from_slice(&mss.to_be_bytes());
        i += 4;
    }
    if let Some((val, ecr)) = t.options.horodatage {
        let debut = if t.options.sack_permis { [SACK_PERMIS, 2] } else { [NOP, NOP] };
        o[i..i + 4].copy_from_slice(&[debut[0], debut[1], HORODATAGE, 10]);
        o[i + 4..i + 8].copy_from_slice(&val.to_be_bytes());
        o[i + 8..i + 12].copy_from_slice(&ecr.to_be_bytes());
        i += 12;
    } else if t.options.sack_permis {
        o[i..i + 4].copy_from_slice(&[NOP, NOP, SACK_PERMIS, 2]);
        i += 4;
    }
    if let Some(e) = t.options.echelle {
        o[i..i + 4].copy_from_slice(&[NOP, ECHELLE, 3, e]);
        i += 4;
    }
    if t.options.nb_blocs > 0 {
        let n = t.options.nb_blocs as usize;
        o[i..i + 4].copy_from_slice(&[NOP, NOP, SACK, (2 + 8 * n) as u8]);
        i += 4;
        for &(debut, fin) in &t.options.blocs[..n] {
            o[i..i + 4].copy_from_slice(&debut.to_be_bytes());
            o[i + 4..i + 8].copy_from_slice(&fin.to_be_bytes());
            i += 8;
        }
    }
    let s = if complete {
        plier(somme(o, pseudo(source, destination, o.len() as u32)))
    } else {
        somme_partielle(source, destination, o.len() as u32)
    };
    o[16..18].copy_from_slice(&s.to_be_bytes());
}
