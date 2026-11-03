# 6h, la suite : le plan détaillé (c11 à c20)

3 novembre 2026. Suite de `plan-suite.md`. Pour chaque commit : ce que fait Linux 6.18 (ses sources, et les réglages de l'hôte), notre conception, ce qui est écarté, les tests, les risques. Les règles du projet tiennent : la machine à états dans `inet` (sans `unsafe`, testée sur l'hôte), le noyau autour ; aucune allocation qui panique ; une sonde C (`linux/tcp.c`, `linux/unix.c`) lancée sur l'hôte puis dans notre noyau pour chaque comportement visible d'un programme.

État de départ : 6h relue, repliée, signée et poussée. Les connexions de `lo` sont les nôtres des deux côtés ; slirp ne propose ni horodatages ni SACK (vérifié en 6g : il n'envoie que l'option MSS) : avec lui, rien de ce qui suit ne change, comme pour un Linux face à slirp.

## c11 « TCP, les horodatages » (RFC 7323, sections 3 à 5)

**Linux.** `tcp_timestamps = 1` : l'option TS (10 octets, 12 alignés) dans le SYN ; acceptée si le SYN de l'autre la porte (`tcp_parse_options`, `rx_opt.tstamp_ok`). Puis dans chaque segment : TSval = l'horloge en ms (`tcp_clock_ts`, `usec_ts` faux sauf route marquée) plus un décalage par couple d'adresses (`secure_tcp_ts_off` : SipHash de (saddr, daddr) sous un secret, `tsoffset`), TSecr = `ts_recent`. `ts_recent` est pris d'un segment qui couvre `rcv_wup` (`tcp_replace_ts_recent`), avec son instant (`ts_recent_stamp`, en secondes). PAWS : un segment dont TSval est plus vieux que `ts_recent` est jeté, avec un ACK (`tcp_validate_incoming` → `tcp_paws_discard`, sauf un RST au-delà de `TCP_PAWS_MSL` 60 s, et un `ts_recent` vieux de plus de 24 jours, `TCP_PAWS_24DAYS`, ignoré). La mesure du RTT par TSecr quand aucun segment chronométré n'est acquitté (`tcp_rtt_tsopt_us`, ce qui rend Karn inutile pour un segment renvoyé). Le MSS courant diminue de 12 (`tcp_current_mss` : l'en-tête porte l'option). TIME_WAIT garde `ts_recent` et son instant ; un SYN pour lui passe PAWS (`tcp_timewait_state_process`) ; `connect` peut reprendre un quadruplet en TIME_WAIT (`tcp_twsk_unique`) si `tcp_tw_reuse` le permet (2 : seulement par `lo`, après `tcp_tw_reuse_delay` 1 s) et que l'entrée a vu des horodatages : la connexion neuve prend `tw_snd_nxt + 65535 + 2` et le `ts_recent` de l'entrée. `TCP_INFO` : `TCPI_OPT_TIMESTAMPS` (1).

**Chez nous.** `formats::reseau::tcp::Options` gagne `horodatage: Option<(u32, u32)>` (lecture et écriture, l'ordre des options de Linux : MSS, SACK permis, TS, NOP, échelle). `inet::tcp::Tcb` : `ts_ok`, `ts_decalage` (donné par le noyau, comme l'échelle), `ts_recent`, `ts_recent_instant` ; l'heure des segments en ms d'après `maintenant` ; PAWS dans l'étape 1 de `recevoir` ; la mesure du RTT par TSecr dans `traiter_ack` ; `mss_courant` moins 12. Le noyau : le secret des horodatages tiré au démarrage (`aleatoire`), le décalage par SipHash (déjà dans `crypto`), comme `numero_initial` ; TIME_WAIT garde `ts_recent` ; `connect` reprend un quadruplet de TIME_WAIT sur `lo` (`ports_tcp::Table::connecter` le dit au lieu de refuser).

**Écarté.** Les horodatages en µs (`usec_ts`, une option de route que rien ne pose). TCP_TIMESTAMP (setsockopt de réparation).

**Tests.** `inet` : la négociation (l'un sans, l'autre avec), l'écho, PAWS (un vieux segment rejeté et réacquitté ; un RST vieux de plus de 60 s accepté), le RTT d'un segment renvoyé mesuré par TSecr, le MSS courant. Le simulateur : les deux côtés avec horodatages. `tcp.c` : `TCP_INFO` dit TIMESTAMPS sur `lo` (hôte et nous) ; la reprise d'un quadruplet en TIME_WAIT par `connect` sur `lo` (`bind` au même port local avec SO_REUSEADDR, après 1 s). **Risque :** tous les tests d'`inet` qui comptent des octets par segment (1460) ; les créer sans horodatages par défaut, et un test à part avec.

## c12 « TCP, SACK et D-SACK » (RFC 2018, 2883)

**Linux.** `tcp_sack = 1`, `tcp_dsack = 1`. SACK permis dans le SYN. Le récepteur : jusqu'à 4 blocs (3 avec les horodatages, `TCP_NUM_SACKS`), le plus récent en tête (`tcp_sack_new_ofo_skb`, `tcp_sack_maybe_coalesce`), D-SACK pour un doublon (`tcp_dsack_set`, `tcp_dsack_extend`), un ACK immédiat quand des blocs existent. L'émetteur : la file de retransmission, segment par segment (`tcp_rtx_queue`, un arbre de `skb`), chacun marqué reçu (`TCPCB_SACKED_ACKED`), perdu (`TCPCB_LOST`), renvoyé (`TCPCB_SACKED_RETRANS`) ; `tcp_sacktag_write_queue` (les blocs vérifiés : au-dessus de SND.UNA, sous SND.NXT, `tcp_is_sackblock_valid`) ; `sacked_out`, `lost_out`, `retrans_out` ; ce qui est en vol, `tcp_packets_in_flight`. Le reneging (`tcp_check_sack_reneging`). La reprise retransmet les segments perdus, plus seulement la tête.

**Chez nous.** C'est le gros changement de structure : la file d'envoi, aujourd'hui un flot d'octets en blocs, gagne un **tableau des segments envoyés** (début, longueur, heure d'envoi, marques), le `rtx queue` de Linux, borné par la fenêtre de congestion et alloué faillible (au pire : on cesse d'envoyer, comme un `sk_wmem_schedule` qui échoue). NewReno reste pour un pair sans SACK (slirp). Les blocs reçus et envoyés dans `formats`.

**Tests.** `inet` : les blocs du récepteur (l'ordre, la fusion, D-SACK), le marquage chez l'émetteur, des blocs faux ignorés, le reneging ; le simulateur avec SACK (pertes multiples dans une fenêtre : moins de RTO qu'avec NewReno). `tcp.c` : `TCP_INFO` (`TCPI_OPT_SACK`, `tcpi_sacked`, `tcpi_lost` restent 0 sur `lo` sans perte).

## c13 « TCP, RACK-TLP » (RFC 8985)

**Linux.** `tcp_recovery = 1` (RACK), `tcp_early_retrans = 3` (TLP). RACK : un segment est perdu si un segment envoyé après lui a été acquitté (ou SACKé) et que le temps écoulé dépasse le RTT plus une fenêtre de réordonnancement (`reo_wnd` = min_rtt/4, multiplié par `reo_wnd_steps`, adaptée par D-SACK, `tcp_rack_update_reo_wnd`), plutôt que trois ACK dupliqués ; un minuteur de réordonnancement (`ICSK_TIME_REO_TIMEOUT`). TLP : à la fin d'une rafale, une sonde après 2 × SRTT (plus un délai d'ACK retardé si un seul segment est en vol), au plus tôt avant le RTO (`tcp_schedule_loss_probe`, `tcp_send_loss_probe` : un segment neuf, sinon le dernier renvoyé) ; la reprise qu'elle déclenche (`tlp_high_seq`). Sans SACK, RACK ne sert pas : NewReno (`tcp_newreno_mark_lost`).

**Chez nous.** Dans `inet::tcp`, sur le tableau de c12 : `min_rtt` (le filtre des minimums de Linux sur 5 min, `tcp_update_rtt_min`), RACK et son minuteur, TLP et le sien, dans la liste des échéances de la connexion.

**Tests.** `inet` : une perte détectée par RACK sans trois ACK dupliqués ; un réordonnancement court qui ne déclenche rien ; TLP qui sauve la perte du dernier segment sans RTO. Le simulateur : moins de RTO, et la fiabilité inchangée.

## c14 « TCP, F-RTO et l'annulation » (RFC 5682, RFC 3522)

**Linux.** `tcp_frto = 2` : après un RTO, deux segments NEUFS avant de tout renvoyer ; si leurs ACK montrent que l'original n'était que retardé, la reprise est annulée (`tcp_process_loss`). L'annulation (`tcp_try_undo_recovery`, `tcp_try_undo_loss`, `tcp_undo_cwnd_reduction`) : par les horodatages (`tcp_packet_delayed` : un ACK qui renvoie le TSval d'avant la retransmission) ou par D-SACK (`undo_retrans` revenu à 0). La cwnd et le seuil d'avant reviennent.

**Tests.** `inet` : un RTO pour un segment seulement retardé, défait (cwnd revenue) ; un vrai, gardé.

## c15 « TCP, CUBIC » (RFC 9438)

**Linux.** `tcp_congestion_control = cubic`. `tcp_cubic.c` : la fenêtre en fonction du temps depuis la dernière réduction, W(t) = C (t - K)³ + Wmax (C = 0,4, `beta` = 717/1024), la convergence rapide, le mode « TCP-friendly » (au moins ce que ferait Reno), HyStart (le train d'ACK et le délai, `hystart_detect = 3`), la réduction à `beta` × cwnd. TCP_CONGESTION (`reno`, `cubic` ; un nom inconnu : ENOENT), `tcp_congestion_control` et `tcp_available_congestion_control` dans /proc (c18).

**Chez nous.** `inet::tcp::congestion` devient une interface à deux contrôles (les `tcp_congestion_ops` de Linux : `ssthresh`, `cong_avoid`, `undo_cwnd`...), Reno et CUBIC ; la racine cubique entière de Linux (`cubic_root`, sa table et une itération de Newton).

**Tests.** `inet` : les valeurs de W(t) et de K contre une table calculée à part, HyStart qui sort du démarrage lent, la convergence rapide ; le simulateur avec CUBIC. `tcp.c` : TCP_CONGESTION lu (`cubic`), posé (`reno`), refusé (`vegas`, ENOENT ; Linux charge le module s'il le peut : sur l'hôte, à mesurer).

## c16 « TCP, la réception qui s'ajuste »

**Linux.** `tcp_moderate_rcvbuf = 1` : à chaque RTT, ce que le programme a lu (`tcp_rcv_space_adjust`) fait grandir SO_RCVBUF, jusqu'à `tcp_rmem[2]`, sauf s'il est fixé. La fenêtre annoncée grandit par paliers (`rcv_ssthresh`, `tcp_grow_window` : d'après la taille vraie des segments reçus, `tcp_win_from_space` et `scaling_ratio` mesuré), et se resserre sous la pression de la mémoire (`tcp_clamp_window`, `tcp_adjust_rcv_ssthresh`, la pression de `tcp_mem`). L'autocork (`tcp_autocorking = 1`) : un petit segment est retenu tant qu'un paquet de la socket attend encore dans la file de la carte (`tcp_should_autocork`, la comptabilité `sk_wmem_alloc` des paquets pas encore libérés).

**Chez nous.** `scaling_ratio` mesuré comme Linux (le rapport des octets à la taille vraie de ce qui arrive) au lieu des 50 % fixes ; `rcv_ssthresh` ; la croissance de SO_RCVBUF dans le noyau (les copies vers le programme comptées par RTT). L'autocork demande de savoir qu'un paquet de la socket est encore dans la file de virtio-net : un compte par socket des paquets émis pas encore rendus par la carte (le `sk_wmem_alloc` de Linux, que `lo` rend tout de suite).

**Tests.** `inet` : SO_RCVBUF qui grandit avec le débit, et pas s'il est fixé ; `rcv_ssthresh` qui monte par paliers ; la pression qui le resserre. `tcp.c` : SO_RCVBUF lu après un gros transfert (plus grand qu'au départ ; inchangé s'il est fixé), sur l'hôte et chez nous.

## c17 « La MTU du chemin »

**Linux.** `ip_no_pmtu_disc = 0` : une « fragmentation nécessaire » (type 3 code 4) pour un paquet DF met une exception sur la route de la destination (`ip_rt_update_pmtu`, `__ip_rt_update_pmtu` : au moins `ip_rt_min_pmtu` 552, gardée `ip_rt_mtu_expires` 600 s). TCP (`tcp_v4_mtu_reduced`) : le MSS baisse (`tcp_sync_mss`), ce qui est en vol et plus gros est renvoyé (`tcp_simple_retransmit`) ; IP_RECVERR rend EMSGSIZE. UDP et ping : la MTU de la route ; un envoi IP_PMTUDISC_DO plus gros : EMSGSIZE. IP_MTU (getsockopt d'une socket connectée). `tcp_mtu_probing = 0` (pas de PLPMTUD).

**Chez nous.** Une table des MTU par destination (bornée, ses entrées expirées), lue par `ipv4::router` ; `inet::tcp` : le MSS qui baisse et la retransmission des segments trop gros. La dette de 6g (« une fragmentation nécessaire n'est pas retenue pour la route ») est remboursée.

**Test** : rien chez nous ne fabrique cet ICMP (slirp n'en envoie pas, nos programmes n'ont pas de socket brute). Un test dans le noyau qui s'envoie l'erreur par `lo` (le chemin entier d'une erreur reçue), lancé par un programme de test au moyen d'une interface de test ? Non : une interface que seul un test connaît serait du code mort en production. Choix proposé : un auto-test du démarrage (comme ceux de la crypto), qui fabrique l'ICMP et le fait recevoir à une socket UDP du noyau, puis vérifie la MTU de la route ; et une sonde sur l'hôte avec une interface à MTU réduite (`ip link add ... type veth`, si le conteneur le permet : à mesurer).

## c18 « TCP_DEFER_ACCEPT et /proc/sys/net »

**Linux.** TCP_DEFER_ACCEPT : le dernier ACK de la poignée de main, sans données, est ignoré (`tcp_check_req` : `req->num_timeout < defer_accept`), la fille reste en SYN_RECEIVED et ses SYN-ACK repartent ; les premières données la font accepter ; au bout des essais, le prochain ACK l'établit. /proc/sys/net : `ipv4/tcp_{rmem,wmem,mem,timestamps,sack,dsack,window_scaling,congestion_control,available_congestion_control,fin_timeout,keepalive_*,syn_retries,synack_retries,retries2,orphan_retries,tw_reuse,...}`, `ipv4/ip_local_port_range`, `core/{somaxconn,rmem_max,wmem_max,...}` : lisibles par tous, écrits par root (EACCES pour nos programmes).

**Tests.** `tcp.c` : un client qui se connecte sans rien envoyer n'est pas accepté avant ses données (`poll` de l'écoute muet, puis prêt) ; les fichiers de /proc lus, leurs valeurs comparées (celles qui dépendent de la machine, en forme seulement).

## c19 « AF_UNIX : SCM_RIGHTS, SCM_CREDENTIALS, MSG_OOB »

**Linux.** SCM_RIGHTS : jusqu'à 253 descripteurs par message (`SCM_MAX_FD`), installés à la réception (`scm_detach_fds` : RLIMIT_NOFILE, MSG_CTRUNC si la place manque) ; MSG_CMSG_CLOEXEC. Les sockets AF_UNIX en vol (dans une file) sont comptées, et le ramasse-miettes (`unix_gc`, Linux 6.10 et suivants : les composantes fortement connexes du graphe des sockets en vol, Tarjan) libère les cycles injoignables. SCM_CREDENTIALS : envoyer ses droits (pid, uid, gid vérifiés : ceux de l'émetteur, sauf capacités), les recevoir avec SO_PASSCRED (déjà hérité). MSG_OOB d'un flux AF_UNIX (5.15) : un octet urgent, SIOCATMARK, `recv(MSG_OOB)`.

**Chez nous.** Les fichiers ouverts portés par les messages (le `Fichier` de la table, tenu une fois par message) ; le ramasse-miettes de Linux ; avec un seul processus aujourd'hui, l'usage entre fils et vers soi-même ; entre processus avec `fork` (6l).

**Tests.** `unix.c` : passer un descripteur (un tube) et s'en servir, MSG_CTRUNC, CLOEXEC, une socket passée dans elle-même puis fermée (le cycle ramassé : « memoire rendue »), SCM_CREDENTIALS, MSG_OOB et SIOCATMARK ; sur l'hôte et chez nous.

## c20 « La roue des échéances »

**Linux.** `kernel/time/timer.c` : 9 niveaux de 64 cases, la granularité de chaque niveau 8 fois celle du précédent (`LVL_CLK_SHIFT` 3), un minuteur rangé d'après son échéance (arrondie au-dessus à la granularité de son niveau : jusqu'à 12,5 % plus tard), armer et désarmer en temps constant, `__next_timer_interrupt` par les bits des cases occupées. TCP s'en sert pour la retransmission, l'ACK retardé, le keepalive (`sk_reset_timer`).

**Chez nous.** `inet::echeances` devient cette roue (en ms, la granularité de notre horloge du réseau), testée contre le modèle naïf (les mêmes objets échus, au plus 12,5 % plus tard) ; la capacité ne bouge plus avec le nombre de connexions. Les tests d'`inet` qui comptent des instants exacts de minuteurs : à revoir (les échéances arrondies comme chez Linux).

## Le plantage de `claude -p`

À part, en parallèle : un noyau instrumenté (jamais commité) note les registres de chaque faute d'un programme ; deux QEMU sur un même cœur avec une boucle de calcul, quarante tours.

## La relecture, la vérification

Ce plan relu par un relecteur indépendant avant de coder. À la fin, la relecture de fond des commits c11 à c20 (relecteurs indépendants, comme pour les dix premiers), le repli de leurs constats, la vérification de chaque commit, la documentation (le commit « Projet : etape 06h terminee »), la signature, le push, le tag.
