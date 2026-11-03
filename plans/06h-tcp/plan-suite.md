# 6h, la suite : tout ce qui restait

3 novembre 2026. David : « on corrige tout cela ; je veux qu'on soit le plus nickel possible ». Ce plan reprend chaque point laissé de côté à la fin de 6h, dit où il ira dans l'historique, et comment chacun sera vérifié face à Linux 6.18. Les réglages de Linux cités ici sont ceux du noyau de l'hôte (WSL, Linux 6.18), lus par `sysctl`, et ceux des sources (`net/ipv4/tcp_ipv4.c`, `tcp_init`).

## Ce qui se replie dans les commits existants

Ce sont des corrections : chacune va dans le commit qui a écrit le code, comme les 48 constats de la relecture.

1. **Quatre règles de TCP sans test** (« TCP, la fiabilité ») : les retransmissions remises à zéro par un ACK qui avance, l'envoi forcé de PRR, l'ACK retardé presque échu qui part tout de suite, l'évitement du syndrome de la fenêtre stupide chez le récepteur. Un test chacune, dans `inet/tests/tcp.rs`, et la preuve qu'il mord : la mutation qui survivait doit maintenant échouer.
2. **Un constat neuf : l'échelle de fenêtre** (« TCP, le débit et les options »). Nous proposons toujours 7, « de quoi annoncer `tcp_rmem[2]`, 6 Mio, comme Linux ». Linux 6.18 calcule `tcp_rmem[2]` au démarrage : la plus petite valeur entre 32 Mio et un 128e de la mémoire libre (`tcp_init`), soit environ 15 Mio sur la machine de l'étape (2 Gio), et donc une échelle de 8. Le 6 Mio vient d'un Linux plus ancien. Correction : calculer `tcp_rmem[2]` comme Linux, et l'échelle d'après lui ; une sonde le mesure sur l'hôte.
3. **Le plantage rare de `claude -p`** sous QEMU chargé (une faute de segmentation dans Bun, trois fois sur une quarantaine d'essais, déjà en 6g). D'abord le reproduire : deux QEMU et une charge sur l'hôte, et des dizaines d'essais, avec un noyau instrumenté qui garde les registres, la pile et les derniers appels système du fil qui faute. Ensuite le comprendre. La correction ira où est le défaut : dans 6h si c'est du code de 6h, sinon un commit « Reste de 6x » dans `06h-tcp/` (une correction tardive ne touche que l'étape courante). Je ne peux pas promettre de durée pour celui-là.

## Les commits neufs

Le plan détaillé (`plan-suite-detail.md`) a été relu (61 constats, `relecture-plan-suite.md`). Deux étaient graves, sur le découpage : dans Linux 6.18, avec SACK, détecter une perte c'est RACK, et rien d'autre ; et le modèle de retransmission de BSD qu'on avait devait disparaître, pour Reno aussi. D'où ce nouvel ordre, plus fin. Ce ne sont pas des défauts : ce sont des parties de Linux que nous n'avions pas encore. Chacun a ses tests sur l'hôte (`inet`, le simulateur de pertes), une sonde C lancée sur l'hôte puis dans notre noyau, et passe toute la vérification.

slirp, qui porte le trafic de `claude`, ne propose ni SACK ni horodatages : ceux-là ne changent rien pour lui. Mais il voit la file de retransmission, F-RTO, CUBIC, la réception qui s'ajuste et la roue : `make claude-p` et un long téléchargement après chacun.

| Commit | Contenu | État |
|---|---|---|
| Reste de 6g, et réglages | `rmem_max`, `wmem_max` 4 Mio ; `tcp_rmem`, `tcp_wmem` d'après la mémoire libre ; l'ISN sur le calendrier | fait |
| `tcp_sequence`, `tcp_check_req` | L'acceptation des segments comme Linux, RST après FIN, les règles de la fille | fait |
| TIME_WAIT dans `inet` | Testé sur l'hôte ; ses ACK à la bonne fenêtre | fait |
| La file de retransmission | Le modèle de Linux : SND.NXT ne recule plus ; RTT à chaque ACK ; un seul minuteur ; RFC 5961 5.2 | fait |
| Les horodatages | PAWS, TSecr, `rcv_rtt_est`, TIME_WAIT et sa reprise par `connect` | fait |
| SACK, D-SACK, RACK | Ensemble ; la compression des ACK dupliqués ; `min_rtt` | fait |
| TLP | La sonde de fin de rafale, avec CWR | fait |
| F-RTO et l'annulation | RTO pour rien ; annulation par TSecr et D-SACK | fait |
| CUBIC | RFC 9438, HyStart, le pacing calculé, TCP_CONGESTION | à faire |
| La réception qui s'ajuste | `tcp_select_window`, `rcv_ssthresh`, DRS, `tcp_mem` à trois seuils | à faire |
| TSQ et l'autocork | Le paquet tient sa socket, le rappel de fin d'émission | à faire |
| La MTU du chemin | Une exception par destination, 10 min ; TCP, UDP, ping ; IP_MTU | à faire |
| TCP_DEFER_ACCEPT et /proc/sys/net | `syn_ack_recalc`, les réglages lisibles | à faire |
| SCM_RIGHTS et le ramasse-miettes | Passer des descripteurs ; les composantes fortement connexes | à faire |
| SCM_CREDENTIALS et MSG_OOB | Les droits implicites, l'octet urgent d'AF_UNIX | à faire |
| La roue des échéances | Un service du noyau (`kernel/time/timer.c`), HZ 250 | à faire |

Le test de la MTU du chemin sur l'hôte demande root (une socket brute qui forge l'ICMP) : une cible à part, `make tests-hote-root` (`sudo -n`) ; dans notre noyau, un auto-test du démarrage.

## L'ordre

Comme pour les dix premiers : ces commits restent en local tant que tout n'est pas fini, puis relecture de fond par des relecteurs indépendants, repli de leurs constats, vérification de chaque commit, documentation, signature d'un coup, push et tag `etape-06h`. Le plantage de `claude -p` avance à part : une capture (1 échec sur 94 démarrages chargés).
