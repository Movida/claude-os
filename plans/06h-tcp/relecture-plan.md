# Relecture du plan de 6h (relecteur indépendant)

Relu le 2 novembre 2026 : `plan.md`, contre le code de `06g-reseau/` (socket.rs, boucle.rs, tache.rs de reseau, attente.rs, verrou.rs, tache.rs, descripteurs.rs, vfs.rs, programmes.rs, aleatoire.rs, wasi.rs, appels_reseau.rs, paquet.rs, virtio_net.rs, fichiers/src/tmpfs.rs, linux/reseau.c, Makefile), les sources de Linux 6.18 (dont kernel/irq/handle.c, arch/x86/kernel/apic/apic.c, net/ipv4/udp.c, net/ipv4/route.c, drivers/char/hw_random/core.c, drivers/net/loopback.c…), libslirp 4.7.0, et QEMU 8.2.2.

Mes sondes : `syn.c` et `synfile.c`, hors du dépôt (Linux 6.18.33.2 WSL2, dans le conteneur). Je n'ai pas lancé `claude` ; j'ai seulement lu ses chaînes (`grep -a`) pour le constat 29.

Gravités : **grave** (le plan tel qu'écrit mène à une panne ou à un interblocage dans ce noyau), **moyen** (faux par rapport à Linux 6.18 d'une façon qui se verra, ou trou de conception qui coûtera cher), **mineur** (précision, écart sans conséquence immédiate, test fragile).

---

## Graves

### 1. [grave] Émettre par `lo` sous le verrou court d'une socket : le vidage imbriqué reprend ce verrou, et le noyau panique

**Section** : 5 (« Les échéances, la possession… » : le minuteur « se traite comme un segment », `du_reseau` « traite tout de suite sous le verrou court ») ; 7 (« Par `lo`, tout revient dans l'appel »).

**Constat.** Dans 6g, `lo::emettre` vide la file de `lo` aussitôt, dans le contexte de l'émetteur, sauf si un vidage est déjà en cours (`VIDAGE`). Le plan fait traiter les minuteurs TCP par la tâche du réseau, sous le verrou court de la socket quand personne ne la possède. Pour une connexion sur `lo`, ce minuteur émet (ACK retardé, retransmission, sonde de fenêtre nulle, sonde de keepalive) **hors de tout vidage** : `emettre` lance donc un vidage imbriqué, toujours sous le verrou court de A. Ce vidage livre le segment à B (verrou court de B), B répond (l'ACK d'une sonde de keepalive, ou les données que l'ACK débloque), et cette réponse n'est que déposée puisque `VIDAGE` est pris. Le même vidage la reprend au tour suivant et l'apporte à A : `du_reseau(A)` veut le verrou court de A, que la même tâche tient déjà. `Verrou::verrouiller` panique alors : « verrou deja pris : interblocage ». Le cas est **certain** dans le test « keepalive court sur lo » du commit 6 (une sonde reçoit toujours sa réponse) et presque certain dans le transfert de 64 Mio (les ACK retardés).

**Preuve.** `06g-reseau/noyau/src/reseau/boucle.rs:78-97` (`emettre` appelle `vider(lo, usize::MAX)`), `:104-114` (`VIDAGE.swap`, puis `super::recevoir`) ; `verrou.rs:78` (la panique) ; plan, lignes 174-175. Linux ne connaît pas ce cas : `loopback_xmit` → `netif_rx` ne fait que mettre en file quand on est déjà en softirq (ou sous `local_bh_disable`), et la file n'est vidée qu'à la sortie du softirq ou au `local_bh_enable`.

**Correction.** Reprendre la règle du softirq de Linux : sous un verrou court de socket (et plus largement dans le « contexte réseau » : les minuteurs, `du_reseau`), `lo::emettre` dépose et ne vide jamais. Le vidage se fait au niveau le plus haut : à la fin du tour de la tâche du réseau, que `emettre` réveille déjà (`signaler_interface`), et, dans un appel système, quand le verrou court est rendu (un compteur du processeur, l'équivalent de `local_bh_disable`/`local_bh_enable`, que `emettre` consulte). Écrire cette règle dans les pièges (§7), avec son corollaire : jamais d'émission non plus sous le verrou d'une table TCP (voir 16).

### 2. [grave] Attendre en possédant une socket : l'ordre de Linux (`sk_wait_event`) perd le réveil dans ce noyau

**Section** : 5 (`Possession<T>`), et tous les appels qui attendent (`connect` bloquant, `accept4`, `recvmsg`, `sendmsg` qui attend de la place, SO_LINGER).

**Constat.** Le plan décrit `posseder()` et le vidage du `backlog` à la chute du garde, mais pas l'attente. Or toute attente TCP doit rendre la possession avant de dormir, sinon les segments qui la finiraient (le SYN-ACK, l'ACK qui libère de la place, les données) restent dans le `backlog`. La façon de Linux (`sk_wait_event`) est : s'inscrire dans la file d'attente, `release_sock` (qui traite le `backlog`, et peut donc réveiller la tâche elle-même), puis `wait_woken`. Linux ne perd pas ce réveil grâce à WQ_FLAG_WOKEN. Ce noyau, lui, le perd, de deux façons :
- `dormir` commence par `preparer_sommeil()`, qui remet le motif de réveil à 0. Un réveil arrivé entre l'inscription et `dormir` (pendant que le `release_sock` traite le `backlog`, interruptions permises) est effacé ;
- `FileAttente::reveiller` retire de la file la tâche qu'il réveille. La tâche s'endort donc ensuite hors de toute file, et rien ne la réveillera plus.

Le `connect` bloquant sur `lo` que le plan met en avant (« la poignée de main se fait entièrement pendant l'appel ») est exactement ce cas : le SYN-ACK atterrit dans le `backlog` de la socket possédée, et c'est le `release_sock` qui fait passer la socket à ESTABLISHED et réveille la tâche.

**Preuve.** `attente.rs:441-443` (`dormir` → `t.preparer_sommeil()`), `tache.rs:456-458` (`reveil.store(0)`), `tache.rs:627-633` (`reveiller` : compare_exchange depuis 0), `attente.rs:385-393` (la tâche réveillée est sortie de la file) ; la règle de 6g, en tête d'attente.rs : interruptions coupées « de 1 à 4 », sans rien exécuter entre l'inscription et le sommeil.

**Correction.** Définir dans `Possession` une primitive d'attente, et l'écrire comme choix de conception du commit 4 : (a) rendre la possession, ce qui vide le `backlog` et peut réveiller ; (b) interruptions coupées : prendre le verrou court, vérifier la condition (sur la partie lisible sans posséder, voir 3), s'inscrire, rendre le verrou court, `dormir` ; (c) au réveil, reprendre la possession et revérifier. Le vidage du `backlog` au `release_sock` doit boucler jusqu'à le trouver vide, puisque ce qu'il émet par `lo` peut y remettre un segment pour la même socket. Il faut un test qui le prouve : un `connect` bloquant sur `lo`, et `send` qui remplit SO_SNDBUF puis attend.

---

## Moyens

### 3. [moyen] `Possession<T>` ne laisse rien lire à `poll`, epoll, `/proc/net/tcp` ni au détecteur quand une autre tâche possède

**Section** : 4 (possession), 5 (`poll` comme `tcp_poll`, `/proc/net/tcp`).

**Constat.** Le plan met toute la socket TCP dans `Possession<T>` : « la donnée est à qui possède, ou à qui tient le verrou court quand personne ne possède ». Or `tcp_poll` (et donc chaque `poll`, chaque passage d'`epoll_wait` qui ressonde, le détecteur d'interblocage, la lecture de `/proc/net/tcp`) doit lire l'état, ce qui est en file, l'erreur et la place libre **même pendant qu'un autre fil possède la socket** : par exemple un `send` qui copie 43 Kio et faute dans une page. Linux lit ces champs sans verrou (`tcp_poll` ne prend pas `lock_sock`). Attendre la possession dans `poll` changerait le comportement, et la lire serait une lecture concurrente d'un `&mut` (le seul `unsafe` du plan deviendrait faux).

**Preuve.** 6g sépare justement deux étages : `Reception` sous un `Verrou` (ce que lisent `sonder` et la tâche du réseau) et `Inet` sous le `Mutex` (`socket.rs`, en-tête et `struct Socket`), plus des atomiques (`connectee`, `recverr`) « que la tâche du réseau doit savoir … sans prendre le Mutex ». Le plan abandonne cette séparation sans le dire.

**Correction.** Garder deux étages : sous le verrou court, toujours lisibles, l'état, les drapeaux d'arrêt, l'erreur, les octets lisibles, la marque urgente, la place libre d'émission, la file d'acceptation ; dans la partie possédée, le reste du `Tcb`. Chaque opération sur le `Tcb` (qu'elle vienne du possesseur ou du réseau) recopie ces champs avant de rendre le verrou court, puis réveille.

### 4. [moyen] Passer UDP et ping sur `Possession` et son `backlog` : faux pour Linux, et un risque de régression

**Section** : 4 (« UDP passe sur la même primitive (Linux aussi : `lock_sock` pour tous) »), 5, commit 4.

**Constat.** Dans Linux 6.18, la réception UDP n'utilise ni le propriétaire ni le `backlog` : `udp_queue_rcv_one_skb` → `__udp_queue_rcv_skb` → `__udp_enqueue_schedule_skb`, sous le seul verrou de la file de réception. Le `backlog` des sockets UDP a été retiré en 4.10. `udp_sendmsg` ne prend `lock_sock` que pour une socket bouchée (`up->pending`, MSG_MORE/UDP_CORK). Faire passer les datagrammes par un `backlog` borné par `rcvbuf + sndbuf` remplacerait les règles d'admission d'UDP, que 6g a mesurées (`Admission::Udp`, `Admission::Ordinaire`), par une autre limite dès qu'un fil est dans un appel. Le test du commit 4 (« une socket UDP possédée … le reçoit à la fin de l'appel ») vérifierait un comportement qui n'est pas celui de Linux.

**Preuve.** `linux/net_ipv4_udp.c:2331-2343` et `:2375-2472` (aucun `sock_owned_by_user`), `:1305-1310` (`lock_sock` seulement si `up->pending`) ; `06g-reseau/noyau/src/reseau/socket.rs` (`deposer`, `Admission`).

**Correction.** Laisser UDP et ping sur leur `Mutex` et leur `Verrou` de réception (6g), et réserver `Possession` à TCP. Le commit 4 garde alors la primitive, et la prouve par un test du noyau (deux tâches). Si rien ne s'en sert dans le noyau ordinaire, Rust avertira (`dead_code`) et le commit échouera à « sans avertissement » (`Makefile:1063-1084`, `! grep -q '^warning'`) : soit la primitive arrive avec TCP (commit 5), soit le commit 4 la branche déjà sur un usage réel.

### 5. [moyen] La socket fille naît sur le chemin de réception, et `Arc::new` ne peut pas échouer

**Section** : 5 (« l'ACK qui termine la poignée de main crée la socket fille »), 7 (« aucune allocation qui panique sur le chemin de réception »).

**Constat.** Le troisième segment de la poignée de main arrive dans la tâche du réseau (slirp), ou dans le vidage de `lo` d'un autre programme. La socket fille y est créée comme une `Socket` du noyau, c'est-à-dire par `Arc::new(Socket::new(…))`, comme dans 6g. Or `Arc::try_new` n'existe pas en Rust stable (il dépend d'`allocator_api`), et le compilateur est figé sur 1.99.1 stable : un manque de mémoire à cet endroit fait paniquer le noyau, sur un chemin qu'un client du dehors déclenche. C'est le contraire de la règle du §7.

**Preuve.** `06g-reseau/noyau/rust-toolchain.toml` (channel 1.99.1) ; `appels_reseau.rs:271` (`Arc::new(Socket::new(…))`) ; aucune aide faillible pour `Arc` ni `Box` dans le noyau (`grep try_new` : rien).

**Correction.** Dire le mécanisme. Par exemple : la fille vit, jusqu'à `accept`, dans une structure allouée de façon faillible (une case d'une table réservée par `listen`, ou un `Vec` dont on a fait `try_reserve`), que la table des connexions désigne ; l'`Arc<Socket>` n'est créé que dans `accept4`, dans l'appel système, où une allocation infaillible reste l'écart déjà noté dans « Reste à faire ». Autre solution : une réserve d'`Arc<Socket>` préparés par `listen`, bornée par `backlog + 1`, ce qui demande de borner cette réserve.

### 6. [moyen] Retransmettre et abandonner un SYN : Linux 6.18 n'est plus « 6 essais, 127 s »

**Section** : 5 (`minuteur` : « abandon après `tcp_retries2` = 15 … le SYN, `tcp_syn_retries` = 6, soit 127 s »), commit 6 (« TCP_SYNCNT 1 → ETIMEDOUT en 3 s (les SYN retransmis, vus dans une capture) »).

**Constat.** Deux règles de 6.18 manquent :
- **`tcp_syn_linear_timeouts` = 4** : en SYN_SENT, les quatre premières retransmissions du SYN se font toutes les secondes, sans doubler, et le nombre maximal de retransmissions devient `syn_retries + 4` ;
- **l'abandon se décide aussi au temps** (`retransmits_timed_out` → `tcp_model_timeout`) : le temps qu'auraient pris `boundary` retransmissions doublées depuis `rto_base` (1 s pour un SYN, TCP_RTO_MIN = 200 ms sinon), et pas seulement le compte. `tcp_retries2` = 15 est un budget d'environ 924,6 s, pas « 15 échecs ». Pour une orpheline, `tcp_orphan_retries` = 0 vaut 8 tant qu'elle « vit ».

Mesuré, avec ma sonde (un `connect` vers une écoute de `lo` dont la file d'acceptation est pleine, chaque SYN jeté étant compté par `TcpExtListenDrops`) : **TCP_SYNCNT 1 : 3 SYN, ETIMEDOUT en 3,06 s** ; **TCP_SYNCNT 2 : 6 SYN, en 7,13 s**. Sans les délais linéaires, on aurait 2 puis 3 SYN, aux mêmes instants d'abandon. La capture annoncée au commit 6 doit donc montrer 3 SYN (à 0, 1 et 2 s), pas 2.

**Preuve.** `linux/net_ipv4_tcp_timer.c:249-260` (`max_retransmits += sysctl_tcp_syn_linear_timeouts`), `:669-678` (pas de doublement tant que `total_rto ≤ 4`), `:186-198` (`tcp_model_timeout`), `:148-161` (`tcp_orphan_retries`) ; `net_ipv4_tcp_ipv4.c:3669` (valeur 4) ; ma sonde.

**Correction.** Écrire `tcp_write_timeout` tel quel dans `inet::tcp` (compte **et** temps modélisé, délais linéaires du SYN, orphelines), et le tester au simulateur avec les nombres mesurés ci-dessus.

### 7. [moyen] Reprendre un TIME_WAIT par `connect` est impossible chez Linux sans horodatages

**Section** : 5, `inet::ports_tcp` (« une entrée en TIME_WAIT reprise par `connect` seulement sur `lo` (`tcp_tw_reuse` = 2) »), et §4 (« ni horodatages ni SACK en 6h »).

**Constat.** `tcp_twsk_unique` ne permet de reprendre un TIME_WAIT que si `tw_ts_recent_stamp` est non nul, c'est-à-dire si les horodatages ont été négociés, et seulement après `tcp_tw_reuse_delay` (1 s en 6.18). Un TIME_WAIT dans le sous-état FIN_WAIT2 n'est jamais repris. Puisque le plan renonce aux horodatages, un Linux dans la même situation ne reprend jamais un TIME_WAIT : le port suivant est essayé.

**Preuve.** `linux/net_ipv4_tcp_ipv4.c:129-130` (FIN_WAIT2 → `reuse = 0`), `:169-173` (`if (ts_recent_stamp && (!twp || (reuse && …reuse_thresh)))`), `:3599-3600` (`tcp_tw_reuse` = 2, `tcp_tw_reuse_delay` = 1000 ms).

**Correction.** Sans horodatages, aucune reprise par `connect`. Noter la reprise avec les horodatages dans « Reste à faire ». Le cas « TIME_WAIT et un nouveau SYN » reçu par une écoute, lui, reste correct sans horodatages (`after(seq, tw_rcv_nxt)`).

### 8. [moyen] Les orphelines : Linux met une FIN_WAIT2 en TIME_WAIT ; « une seconde au plus » n'est pas tenable ; la file des TIME_WAIT n'est pas dans l'ordre d'arrivée

**Section** : 4 (« TIME_WAIT, et mémoire rendue », « TIME_WAIT : toujours 60 s, donc une simple file dans l'ordre d'arrivée ») ; 5 (« orpheline ») ; 7 (« le lanceur attend le repos du réseau, orphelines comprises »).

**Constat.**
1. Une socket fermée qui arrive en FIN_WAIT2 (fermée par `close`, ou orpheline dont le FIN vient d'être acquitté) devient chez Linux un TIME_WAIT de sous-état FIN_WAIT2 (`tcp_time_wait(sk, TCP_FIN_WAIT2, tmo)`). Elle passe dans la petite structure et rend la socket entière. Le plan garde l'orpheline entière jusqu'à TCP_LINGER2 (60 s) : la mémoire n'est pas rendue au lanceur, qui n'attend le repos que 4 s (`programmes.rs:354-366`).
2. « Une seconde au plus » ne tient pas : une orpheline en FIN_WAIT1, CLOSING ou LAST_ACK face à un pair qui ne répond plus retransmet jusqu'à `tcp_orphan_retries` (8, plus de 100 s). C'est le cas de `claude -p` si l'API tarde à fermer.
3. La file des TIME_WAIT n'est pas triée par arrivée : un FIN retransmis reçu en TIME_WAIT réarme 60 s (`inet_twsk_reschedule`), un RST reçu tue l'entrée (`tcp_rfc1337` = 0), et le délai d'un TIME_WAIT de sous-état FIN_WAIT2 est `tmo`, que TCP_LINGER2 rend différent de 60 s.

**Preuve.** `linux/net_ipv4_tcp.c:3242-3258` (`__tcp_close`), `net_ipv4_tcp_input.c:7093-7104`, `net_ipv4_tcp_minisocks.c:182, 214-222, 280, 378-381`, `net_ipv4_tcp_timer.c:148-161`.

**Correction.** Faire comme Linux : la FIN_WAIT2 orpheline va dans la table des TIME_WAIT (avec son sous-état et son délai). Les échéances de cette table passent par le tas des échéances, ou par une file où un réarmement envoie l'entrée en queue, et dont les entrées tuées sont sautées au passage ; dans ce dernier cas, il faut une file à part pour les FIN_WAIT2, dont les délais diffèrent. Pour le repos du réseau, ne pas promettre une durée : attendre qu'il n'y ait plus d'orpheline hors de la table des TIME_WAIT, au plus le délai du lanceur, et dire laquelle reste en cas d'ECHEC (comme les octets de paquets vivants en 6g).

### 9. [moyen] Il manque l'ACK qui annonce la fenêtre après une lecture (`tcp_cleanup_rbuf`) : sur `lo`, le débit s'effondre

**Section** : 4 (la fenêtre de réception à 50 %, sans ajustement automatique), 5 (`Tcb` : `recevoir`, `emettre`, `minuteur`), commit 6 (64 Mio entre deux fils).

**Constat.** L'interface du `Tcb` n'a aucun point d'entrée pour « le programme vient de lire n octets ». Linux envoie un ACK aussitôt quand une lecture double la fenêtre annonçable (`__tcp_cleanup_rbuf`). Sur `lo`, MTU 65 536, le MSS est de 65 496, et SO_RCVBUF de 131 072 × 50 % donne une fenêtre d'un seul segment. La règle anti-SWS du récepteur (rien sous un MSS) fait donc annoncer 0 dès que ce segment est en file. Sans l'ACK de `tcp_cleanup_rbuf`, l'émetteur n'apprend la réouverture que par la sonde de fenêtre nulle (au moins `tcp_probe0_base` = max(RTO, 200 ms)), ou par un ACK retardé : au mieux 1024 segments × 200 ms ≈ 205 s pour 64 Mio, bien au-delà de tout budget sous TCG.

**Preuve.** `linux/net_ipv4_tcp.c:1514-1558` ; `include_net_tcp.h:1520-1541` (`tcp_probe0_base`, `tcp_check_probe_timer`) ; `include_net_tcp.h:1634-1639` (`TCP_DEFAULT_SCALING_RATIO` = 50 %).

**Correction.** Ajouter `Tcb::lu(n, maintenant) -> Actions` (le `tcp_cleanup_rbuf`), que l'appelle `recvmsg` après sa copie, et le tester au simulateur (un lecteur lent). Deux points voisins : la limite du `backlog` de TCP est `2 × rcvbuf + sndbuf/2 + 64 Kio` (`net_ipv4_tcp_ipv4.c:2135-2145`), pas `rcvbuf + sndbuf` ; et sans le « collapse » de Linux (`tcp_prune_queue`), une rafale de petits segments épuise SO_RCVBUF bien avant la fenêtre annoncée (la taille vraie d'un paquet de 1 octet est d'environ 600 octets, `paquet.rs:39`). Il faut au moins le noter.

### 10. [moyen] L'horloge n'est pas une source d'aléa pour Linux

**Section** : 5, le générateur (« Les interruptions (`irq::gerer` et les gestionnaires fixes : **horloge**, clavier, série, MSI-X) appellent `ajouter_interruption` ») ; commit 2 et 3 (le scénario « prêt par la gigue »).

**Constat.** Sous Linux x86, l'interruption du minuteur de l'APIC local est un vecteur système (`sysvec_apic_timer_interrupt`) qui n'appelle pas `add_interrupt_randomness`. Seules les IRQ qui passent par `handle_irq_event_percpu` (le clavier, le port série, les MSI-X des cartes) nourrissent le petit réservoir. Notre tic à 1000 Hz, s'il comptait, apporterait 1024 interruptions par seconde, donc environ 16 bits crédités chaque seconde (`count/64`) : le générateur serait déclaré prêt au bout d'environ 16 s, sur la foi d'événements périodiques, dont l'hyperviseur décide l'instant. De plus, le scénario de `make tests-qemu` « Nehalem sans virtio-rng → prêt par la gigue » ne mesurerait plus la gigue si le premier `getrandom` bloquant arrive après ces 16 s.

**Preuve.** `linux/apic.c:1052-1062` (aucun appel ; `grep -c add_interrupt_randomness apic.c` = 0) ; `kernel_irq_handle.c:236-246` ; `linux/drivers_char_random.c:1109` (crédit `clamp(count/64, 1, …)`) ; `06g-reseau/noyau/src/horloge.rs:42` (HZ = 1000).

**Correction.** Ne pas appeler `ajouter_interruption` depuis l'horloge (ni depuis les IPI plus tard), comme Linux, et le dire en commentaire. Le versement hors de l'interruption par la tâche du réseau peut rester. Mais il couple le générateur au réseau : une tâche ou un travail différé à part (le `mix` de Linux est une minuterie) serait plus propre, et ne réveillerait pas la tâche du réseau chaque seconde, ce qui fait aussi clignoter son « repos ».

### 11. [moyen] AF_UNIX : la table inode → socket sans référence sur l'inode laisse un `connect` atteindre une autre socket

**Section** : 5, AF_UNIX (« une table inode → socket, retirée au dernier `close` ; le fichier reste »).

**Constat.** Le tmpfs réutilise les numéros d'inode : `nouvel_inode` prend la première case libre d'un bloc. Si le fichier d'une socket liée est effacé (`unlink`, ce que font les serveurs à leur démarrage, et ce que mesure le plan : « `connect` après `unlink` → ENOENT, la socket garde son nom »), son inode est rendu tant que rien ne le tient, et son numéro peut resservir à un autre fichier. Un `connect` vers ce nouveau fichier trouverait alors l'ancienne socket dans la table, au lieu d'ECONNREFUSED (fichier ordinaire) ou d'une autre socket. Linux n'a pas ce cas : la socket tient son chemin (`u->path`, le dentry et le montage), donc son inode.

**Preuve.** `06g-reseau/fichiers/src/tmpfs.rs:395-429` (`position(Option::is_none)`) ; plan, §2 (tableau AF_UNIX) et §5.

**Correction.** La socket liée tient son inode (`prendre` à `bind`, `lacher` à sa destruction), et la table est indexée par cet inode tenu. `open` d'un fichier S_IFSOCK doit rendre ENXIO dans la VFS (mesuré au §2, mais absent du §5). Les tests doivent effacer leurs fichiers de socket, sinon « memoire rendue » échoue (l'inode reste dans le tmpfs, comme les fichiers que `claude -p` laisse dans HOME).

### 12. [moyen] Des tests dépendent de l'hôte : la taille vraie de Linux, et ses réglages

**Section** : 2 (tableaux), 6 (« les mêmes lignes ok sur l'hôte et chez nous »), 7 (« pas de valeur qui dépend des options de Linux »).

**Constat.** Certaines valeurs des tableaux ne sont pas des règles de Linux mais des conséquences de sa configuration :
- **la taille vraie** (`sizeof(struct sk_buff)`, les tailles de `kmalloc`, `SKB_MAX_HEAD`) : « 93 envois de 1000 octets puis EAGAIN », « TIOCOUTQ 1536 pour 8 octets », « envois de 200000 : 236544 » (AF_UNIX). Ces nombres changent avec la version et la configuration du noyau. La CI tourne sur le noyau d'Ubuntu de GitHub, pas sur le 6.18 de WSL ;
- **les réglages de l'hôte** : ici `tcp_rmem` = 4096 131072 **33554432** et `rmem_max`/`wmem_max` = **4194304** (les valeurs par défaut de Linux sont 6291456 et 212992), et **`ip_unprivileged_port_start` = 0** dans le conteneur (Docker). Le plan de 6g le notait déjà (« trois filtres y faussent des réponses ») ; le plan de 6h l'oublie pour la règle « un port < 1024 : EACCES ». Comme `tcp_rmem` et `tcp_wmem` d'un nouvel espace de noms réseau sont copiés de ceux de l'hôte, Docker ne protège pas non plus SO_RCVBUF 131072 / SO_SNDBUF 16384.

**Preuve.** `cat /proc/sys/net/ipv4/tcp_rmem` etc. dans ce conteneur ; `linux/net_ipv4_tcp_ipv4.c:3637-3644` (copie depuis `init_net`) ; `linux/net_unix_af_unix.c:2446-2457` et `:3280-3283` (tailles et SIOCOUTQ par `sk_wmem_alloc`) ; `06g-reseau/linux/reseau.c:136-141` (6g lit déjà `ip_local_port_range`, avec un repli).

**Correction.** Dans `linux/tcp.c` et `linux/unix.c`, ne vérifier que la forme (« au moins un envoi, puis EAGAIN, `poll` 0 », « TIOCOUTQ > 0 puis 0 une fois lu »). Lire `tcp_rmem`, `tcp_wmem`, `rmem_max`, `wmem_max` et `ip_unprivileged_port_start` dans `/proc/sys`, et ajouter ces fichiers à notre `/proc/sys/net`, en lecture seule, avec les valeurs par défaut de Linux.

### 13. [moyen] Un minuteur mis dans la file `backlog` peut être jeté, et la connexion se fige

**Section** : 5 (« le minuteur … dans la file `backlog` si la socket est possédée » ; la file « bornée … au-delà, jeté et compté »).

**Constat.** Si le minuteur de retransmission ou de sonde est un élément de la file `backlog`, il peut être refusé quand la file est au-delà de sa borne (un fil qui possède longtemps la socket pendant qu'un pair inonde). La retransmission n'aura alors jamais lieu : la connexion reste figée jusqu'au prochain événement, qui peut ne jamais venir. Linux ne met pas les minuteurs dans le `backlog` : il pose un bit (`TCP_WRITE_TIMER_DEFERRED`, `TCP_DELACK_TIMER_DEFERRED`… dans `sk_tsq_flags`), que `tcp_release_cb` traite au `release_sock`, et qui ne se perd jamais.

**Preuve.** Plan, lignes 174-175 ; `linux/net_ipv4_tcp_timer.c:379` et `:741` (`test_and_set_bit(TCP_DELACK_TIMER_DEFERRED / TCP_WRITE_TIMER_DEFERRED, &sk->sk_tsq_flags)` quand la socket est possédée).

**Correction.** Des drapeaux « minuteur échu » dans la partie sous le verrou court, lus et effacés par la chute du garde, après le `backlog`.

### 14. [moyen] Le simulateur : « chaque graine doit tout livrer » est faux à 30 % de pertes

**Section** : 4 et 5 (le simulateur : pertes de 0 à 30 %, « chaque graine doit tout livrer dans l'ordre et fermer proprement, avant une échéance simulée »), 8 (« le simulateur doit être juste »).

**Constat.** À 30 % de pertes, une graine peut légitimement aboutir à un abandon : la poignée de main (chaque échange SYN/SYN-ACK réussit avec une probabilité de 0,7 × 0,7 ≈ 0,49, et le nombre d'essais est borné, voir 6), la fermeture (le dernier FIN, borné par `tcp_orphan_retries`), ou une suite de pertes des retransmissions d'un même segment. Un oracle qui exige la livraison complète signalera alors comme bogue un comportement conforme. Pire, on « réparera » TCP pour que le test passe. « Avant une échéance simulée » n'est pas défini, alors qu'avec un RTO qui double jusqu'à 120 s, une graine longue peut durer des heures simulées.

**Correction.** Écrire l'oracle comme un invariant : (a) ce qui est livré est toujours un préfixe de ce qui a été envoyé, sans doublon ni trou ; (b) une connexion finit soit proprement (les deux côtés ont tout lu, FIN dans les deux sens, TIME_WAIT d'un côté), soit par une erreur (ETIMEDOUT, ECONNRESET) que les deux côtés voient de façon cohérente ; (c) la livraison complète n'est exigée que pour les graines à pertes modérées (par exemple ≤ 10 %), ou pour une poignée de main et une fermeture sans pertes. L'échéance simulée se calcule (budget de `tcp_retries2` plus la taille du transfert à débit minimal).

### 15. [moyen] Les erreurs ICMP pour TCP (`tcp_v4_err`) manquent au plan

**Section** : 5 (TCP, le noyau) ; commit 6 (le test du SYN, voir 25).

**Constat.** Le plan ne dit rien de ce que TCP fait d'un ICMP reçu. 6g en produit pourtant, et en rend déjà à UDP : « port injoignable », et l'ICMP « hôte injoignable » que notre propre ARP s'envoie quand un voisin ne répond pas (`arp.rs:101-126`). slirp en envoie aussi un quand le `connect` qu'il fait sur l'hôte échoue tout de suite (pas de route). Linux :
- en SYN_SENT et SYN_RECV, toute erreur ICMP reconnue est **dure** : `tcp_done_with_error`, et le `connect` échoue aussitôt (ENETUNREACH, EHOSTUNREACH, ECONNREFUSED…), ou l'erreur est notée « soft » si la socket est possédée ;
- une fois établie, seulement une erreur « soft » (`sk_err_soft`), rendue à l'expiration à la place d'ETIMEDOUT, sauf avec IP_RECVERR (erreur dure) ; « fragmentation nécessaire » met à jour la MTU du chemin et le MSS ; NET/HOST_UNREACH permettent de revenir sur le doublement du RTO (RFC 6069, `tcp_ld_RTO_revert`).

Sans cela, un `connect` vers une machine du réseau local qui ne répond pas attend jusqu'à l'abandon (3 s pour TCP_SYNCNT 1, 127 s par défaut) au lieu d'EHOSTUNREACH après l'échec d'ARP, et un `connect` sans route (CI sans réseau, slirp en ICMP) fait de même.

**Preuve.** `linux/net_ipv4_tcp_ipv4.c:580-632` (le `switch (sk->sk_state) { case TCP_SYN_SENT: case TCP_SYN_RECV: … tcp_done_with_error(sk, err)`), `:634-656` (soft, ou dur avec RECVERR) ; `06g-reseau/noyau/src/reseau/arp.rs:101-126`, `udp.rs:218-241` (la table `icmp_err_convert` déjà écrite pour UDP) ; `slirp/tcp_input.c:646-670`.

**Correction.** Ajouter `Tcb::erreur_icmp(genre, code, seq)` dans `inet::tcp` (états, dur ou soft, RFC 6069), sa recherche de socket dans `reseau/tcp.rs` (la même que pour un segment, avec le numéro de séquence vérifié dans la fenêtre, comme Linux), et un test : `connect` vers une adresse du réseau local muette → EHOSTUNREACH après l'échec d'ARP.

---

## Mineurs

### 16. [mineur] L'ordre des verrous énoncé est l'inverse de celui de Linux, et le plan le contredit lui-même

**Section** : 7 (« fichiers → tables TCP → verrou court d'une socket ; une socket fille créée sous le verrou court de l'écoute »).

**Constat.** Créer la fille sous le verrou court de l'écoute, c'est l'insérer dans la table des connexions **sous** ce verrou, donc l'ordre socket → table, à l'opposé de l'ordre énoncé. Linux prend les verrous des seaux de hachage en dernier (socket puis `ehash`/`bhash`), et traite une écoute sans verrou de socket (`tcp_v4_rcv` : `if (sk->sk_state == TCP_LISTEN) { ret = tcp_v4_do_rcv(sk, skb); goto put_and_return; }`, avant `bh_lock_sock_nested`). Sur un seul processeur, un ordre ABBA ne peut pas s'interbloquer entre deux contextes (chaque `Verrou` coupe les interruptions). Le vrai danger y est la réentrance, voir 1.

**Preuve.** `linux/net_ipv4_tcp_ipv4.c:2363-2370`.

**Correction.** Énoncer l'ordre de Linux : possession, puis verrou court de la socket, puis tables (au plus profond). Ajouter la règle utile sur un seul processeur : jamais d'émission, donc jamais de vidage de `lo`, sous le verrou d'une table. Noter l'écart avec l'écoute sans verrou de Linux.

### 17. [mineur] Le tas des échéances : « au plus deux par socket » n'est pas démontré, et il doit être réservé d'avance

**Section** : 4 (minuteurs), 5 (`inet::echeances`).

**Constat.** Avec des entrées périmées laissées en place, chaque réarmement plus tôt ajoute une entrée (keepalive à +7200 s, puis RTO à +1 s, puis ACK retardé à +40 ms : trois entrées). Une entrée périmée qui tombe et « se remet » peut faire un doublon. La borne de deux n'est pas établie. Or un tas qui grandit pendant un programme garde sa capacité : « memoire rendue » échoue, et une allocation dans la tâche du réseau peut manquer.

**Correction.** Un tas **indexé** : chaque socket connaît sa place, une seule entrée par socket, réarmer dans les deux sens en O(log n). La capacité est réservée au démarrage pour le nombre maximal de sockets. Plus simple encore, vu nos dizaines de sockets : une liste triée réservée, comme `MINUTERIES` (`attente.rs`). Même règle pour toute structure qui peut grandir (table des demandes, table des noms abstraits d'AF_UNIX, table inode → socket) : réservée au démarrage, ou rendue à zéro quand elle se vide (le `self.cases = Vec::new()` de `descripteurs.rs`).

### 18. [mineur] Une file d'acceptation pleine fait jeter le SYN lui-même

**Section** : 5 (« la file de l'écoute, bornée par `backlog` »).

**Constat.** `tcp_conn_request` jette un SYN dès que la file d'**acceptation** est pleine (`sk_acceptq_is_full`, plus de `backlog` connexions établies non acceptées), pas seulement quand la file des demandes l'est. La file des demandes est bornée à `backlog + 1` (`reqsk_queue_len > max_ack_backlog`). Mesuré : `listen(0)`, une connexion établie non acceptée, puis un `connect` : chaque SYN est jeté (3 SYN comptés dans `ListenDrops`).

**Preuve.** `linux/net_ipv4_tcp_input.c:7408-7420` ; `include_net_inet_connection_sock.h:286-289` ; ma sonde.

### 19. [mineur] Le « challenge ACK » : en 6.18, la limite globale est désactivée, seule compte la limite par socket

**Section** : 5 (« borné comme `tcp_challenge_ack_limit` »).

**Preuve.** `linux/net_ipv4_tcp_ipv4.c:3628` (`sysctl_tcp_challenge_ack_limit = INT_MAX`), `net_ipv4_tcp_input.c:3828-3836` (d'abord `__tcp_oow_rate_limited` par socket, `tcp_invalid_ratelimit` = HZ/2, puis `if (ack_limit == INT_MAX) goto send_ack`).

**Correction.** Au plus un challenge ACK par socket toutes les 500 ms, sans compteur global.

### 20. [mineur] `connect` interrompu : EINTR avec SO_SNDTIMEO, et un `connect` bloquant repris attend encore

**Section** : 5 (« un signal → ERESTARTSYS puis EALREADY/EISCONN au retour »).

**Constat.** `sock_intr_errno(timeo)` rend ERESTARTSYS sans délai, mais EINTR si SO_SNDTIMEO est posé (comme `recv` en 6g). Un `connect` **bloquant** refait après SA_RESTART trouve SS_CONNECTING : `err = -EALREADY`, mais il attend de nouveau (`inet_wait_for_connect`) et rend 0 une fois la connexion établie. EALREADY n'est rendu qu'en non bloquant.

**Preuve.** `linux/net_ipv4_af_inet.c:661-667` et `:696-730`.

### 21. [mineur] random.c : plusieurs précisions

**Section** : 2 (le générateur), 5.

- `extract_entropy` complète un RDSEED/RDRAND absent par **le compteur de cycles** (`random_get_entropy()`), pas par 0 (`drivers_char_random.c:684-695`).
- Les lots de `get_random_u32/u64` font **96 octets** (1,5 bloc : les 32 de l'effacement de clé plus un bloc), et chaque valeur rendue est effacée du lot (`:499-545`). Le plan dit « un bloc de 64 octets ».
- `getrandom` ne rend jamais EINTR depuis sa copie : le signal n'est regardé qu'à une frontière de page déjà copiée, donc il rend ce qui est copié (`:466-480`). L'interruption vient de l'attente (`wait_for_random_bytes` → ERESTARTSYS, `:136-147`). Sans drapeau, l'attente relance la gigue puis attend au plus une seconde, en boucle.
- **`/dev/urandom` lance la gigue** quand le générateur n'est pas prêt (`urandom_read_iter`, `:1467`) : elle tourne jusqu'à « prêt » ou un signal, sauf si le compteur de cycles est trop grossier. « Ne bloque jamais » est donc inexact sur une machine sans RDRAND ni virtio-rng.
- `poll` de `/dev/random` : EPOLLIN prêt, sinon EPOLLOUT, et réveil à « prêt » (`random_poll`) ; RNDGETENTCNT doit rendre les bits crédités (`appels_fichiers.rs:1941` rend 256 ou 0 selon RDRAND). Les deux sont à brancher sur le nouveau générateur.
- hwrng lit `RNG_BUFFER_SIZE` = 64 octets sur x86 et crédite `rc × quality × 8 >> 10` avec `default_quality` = 1024 (`linux/drivers_char_hw_random_core.c:31, 46`). Le plan dit 32 octets, sans conséquence.
- `ip_idents` hache (daddr, **saddr, protocole**) par `siphash_3u32`, et le pas aléatoire est `get_random_u32_below(now - old)`, proportionnel aux tics écoulés depuis le dernier usage du compteur (`linux/net_ipv4_route.c:470-506`).

### 22. [mineur] Le générateur avant d'être prêt : à définir

**Section** : 5 (`obtenir`, les consommateurs).

**Constat.** Sans RDRAND ni virtio-rng (le scénario de `tests-qemu`, et le commit 2 entier), le DHCP (xid), AT_RANDOM, le port éphémère d'UDP et la clé des identifiants IP tirent au démarrage, avant « prêt ». Linux le permet (`crng_make_state` : en CRNG_EMPTY, `extract_entropy` dans la clé de base à chaque appel, puis effacement de la clé de base, `:352-364`). Le plan ne dit pas ce que fait `obtenir` dans cet état.

**Correction.** Reprendre ce chemin dans `crypto::alea`, et le tester sur l'hôte.

### 23. [mineur] Effacer les clés demande `unsafe`, que `crypto/` interdit

**Section** : 3 et 5 (`crypto/` « sans `unsafe` » ; piège : « effacés par une écriture volatile »).

**Constat.** `core::ptr::write_volatile` est `unsafe`. `core::hint::black_box` est sûr, mais sa documentation n'en garantit rien. De plus, les déplacements de Rust laissent des copies de l'état sur la pile, qu'aucun effacement n'atteint.

**Correction.** Mettre l'effacement dans le noyau (`aleatoire.rs`, un seul `unsafe` justifié), qui possède les tampons de pile ; garder les états dans des emplacements fixes (`&mut` plutôt que par valeur) ; et écrire la limite en commentaire.

### 24. [mineur] L'ordre des commits 2, 3 et 4

**Section** : 6.

- **Commit 2** : sur la machine de l'étape (Nehalem), sans RDRAND ni encore virtio-rng, `getrandom(GRND_NONBLOCK)` rendra EAGAIN tant que le générateur n'est pas prêt, ce que 6g ne faisait jamais. Or `claude` fait 15 appels non bloquants, et le commit doit passer `claude --version` et `make claude-p`. Ce que fait Bun d'un EAGAIN n'est pas mesuré (non vérifié). Si l'horloge cesse de compter comme source (constat 10), rien ne rendra le générateur prêt avant le premier appel bloquant. Le plus simple est de fusionner les commits 2 et 3, ou de mesurer `claude` sous un filtre qui rend EAGAIN aux appels GRND_NONBLOCK.
- **Commit 4** : voir le constat 4 (primitives sans utilisateur, donc des avertissements qui font échouer la construction).

### 25. [mineur] Le test « SYN vers 192.0.2.1 » dépend du réseau de l'hôte ; un trou noir déterministe existe sur `lo`

**Section** : commit 6 (« un `connect` vers 192.0.2.1 avec TCP_SYNCNT 1 → ETIMEDOUT en 3 s »).

**Constat.** slirp fait un `connect` sur l'hôte. S'il échoue vite (pas de route : ENETUNREACH ou EHOSTUNREACH), slirp renvoie un ICMP « injoignable ». S'il est refusé, il renvoie RST. Seul un hôte qui laisse le SYN sans réponse donne ETIMEDOUT. En SYN_SENT, Linux traite l'ICMP comme une erreur dure : le `connect` échoue aussitôt avec ENETUNREACH ou EHOSTUNREACH (voir 15). Sur ce poste, 192.0.2.1 reste muet (ma sonde : 3,06 s), mais rien ne le garantit pour la CI.

**Preuve.** `slirp/tcp_input.c:648-670` (RST, ou `icmp_send_error` ICMP_UNREACH_NET/HOST).

**Correction.** Utiliser le trou noir de ma sonde `synfile.c` : une écoute sur `lo` dont la file d'acceptation est pleine jette tous les SYN. Le test est le même sur l'hôte et chez nous, sans réseau : 3 SYN, ETIMEDOUT en 3 s pour TCP_SYNCNT 1, et 6 SYN en 7 s pour 2. Le même trou noir remplace la « machine muette » du cas SO_SNDTIMEO (EINPROGRESS en 305 ms, puis EALREADY).

### 26. [mineur] Le détecteur d'interblocage ignore les minuteries des tâches du noyau

**Section** : 4 (« un minuteur TCP armé donne une échéance à la tâche du réseau : personne n'est tué »).

**Constat.** `detecter_interblocage` ne regarde que les minuteries des programmes (`t.est_programme()`), précisément pour ne pas compter celles de la tâche du réseau. Un minuteur TCP armé n'épargne donc personne de lui-même. Seule la condition « une attente réseau et une carte qui a son lien » le fait. Sur `lo`, des minuteurs TCP peuvent réveiller un programme (ACK retardé, retransmission), contrairement à ce que dit le commentaire de 6g (« Par lo, non »).

**Preuve.** `attente.rs:569-575`.

**Correction.** Écrire le mécanisme : `reseau::minuteur_tcp_arme()` consulté par le détecteur, et le commentaire de 6g corrigé.

### 27. [mineur] WASI : des appels qui bloquent, la fermeture différée, l'option de wasmtime

**Section** : 5, WASI.

- `wasi.rs:42-48` pose une règle : « Seul `poll_oneoff` peut durer », chaque appel fait un travail borné (1024 octets), et rien ne peut interrompre un programme WebAssembly. `sock_accept` et `sock_recv` sur une écoute ou une socket bloquante attendent (`bonjour-tcp.wasm` en dépend). Il faut le dire, avec la borne de 1024 octets par appel, et le cas d'un client qui ne vient jamais (le `wait` du lanceur bloque jusqu'au `timeout`).
- La fermeture différée se vide « à la sortie de chaque appel système » : il faut aussi la vider à la fin de chaque appel WASI (un `fd_close` de socket), après la destruction de la table de descripteurs du programme WebAssembly, et dans le lanceur, qui crée l'écoute de `--tcplisten=`.
- De mémoire (non vérifié dans les sources de wasmtime) : depuis wasmtime 14, l'option s'écrit `-S tcplisten=ADRESSE`, et `--tcplisten` est l'ancienne forme. Mettre la socket **après** les dossiers est le bon choix pour wasi-libc, qui s'arrête au premier EBADF de `fd_prestat_get` en cherchant les dossiers pré-ouverts.

### 28. [mineur] `guestfwd=…-cmd:` : pas de shell, et stderr part dans la connexion

**Section** : 5, le jalon HTTP (`outils/serveur-http.sh`).

**Constat.** libslirp découpe la commande par `g_shell_parse_argv` et la lance directement (`G_SPAWN_SEARCH_PATH`, sans `sh -c`), avec **stdin, stdout et stderr** reliés à la connexion. Il faut donc un script exécutable, avec sa ligne `#!`, et rien sur stderr : un « head: write error » écrit quand le client ferme tôt, par exemple, partirait vers l'invité.

**Preuve.** `slirp/misc.c:218-227`.

### 29. [mineur, non vérifié] Les certificats de l'hôte étaient visibles pendant la mesure de `claude -p`

**Section** : 1.

**Constat.** La mesure a tourné sur le système de fichiers de l'hôte (`/etc/ssl/certs` présent). Notre racine n'a pas de `/etc/ssl`. Le binaire connaît `NODE_USE_SYSTEM_CA`, `--use-system-ca`, `SSL_CERT_FILE`, `/etc/ssl/certs/ca-certificates.crt` (lu par `grep -a`, sans le lancer). Bun utilise par défaut ses certificats intégrés, mais si `claude` 2.1.310 lit le magasin du système, TLS échouera chez nous avant « Invalid API key ».

**Correction.** Regarder dans les traces déjà prises (les noms seulement) si `claude` ouvre un fichier de `/etc/ssl` ou `/etc/pki`. Sinon, refaire une mesure dans une image sans `ca-certificates`.

### 30. [mineur] AF_UNIX : ce que le plan ne dit pas

**Section** : 5, AF_UNIX.

- **Les verrous** : Linux a `unix_state_lock` (l'état et le pair), le verrou de la file de réception, `u->iolock` (un mutex des lecteurs, pour MSG_PEEK et les lectures concurrentes de STREAM) et `bindlock`. Un `connect` DGRAM verrouille les deux bouts dans un ordre fixe (`unix_state_double_lock`). Le plan ne dit ni lesquels il prend ni dans quel ordre.
- **Les références fortes** entre pairs STREAM forment un cycle, qu'il faut casser au dernier `close` (`unix_release_sock` : `unix_peer(sk) = NULL`). Un paquet en file, compté contre SO_SNDBUF de l'émetteur, doit tenir de quoi rendre ce compte même si l'émetteur est fermé avant la lecture.
- La règle des tests (fichiers de socket à effacer) et ENXIO : voir 11.

### 31. [mineur] TCP : précisions sur l'écoute, SO_REUSEADDR et TCP_CORK

**Section** : 5.

- **Fermer une écoute** réinitialise ses filles non acceptées (`inet_csk_listen_stop` → `inet_child_forget` → `tcp_disconnect` : RST aux établies) et rend ses demandes. Le plan le dit pour AF_UNIX, pas pour TCP.
- **SO_REUSEADDR et TIME_WAIT** : un TIME_WAIT hérite du `sk_reuse` de sa socket. Un `bind` sur ce port est permis si les deux ont SO_REUSEADDR et qu'aucune écoute n'occupe le port. La ligne mesurée (« EADDRINUSE même avec SO_REUSEADDR ») est due à l'écoute restée ouverte, ce que le plan dit, mais il faut la règle exacte dans `inet::ports_tcp`. `listen` revérifie le conflit (deux sockets liées au même port avec SO_REUSEADDR : la seconde `listen` → EADDRINUSE).
- **TCP_CORK** : le « plafond de 200 ms » n'est pas une minuterie de 200 ms. C'est la sonde (`tcp_check_probe_timer`, `tcp_probe0_base` = max(RTO, 200 ms)) qui pousse ce qui attend (`include_net_tcp.h:1520-1541`). Le délai vaut donc le RTO : 1 s avant toute mesure.

### 32. [mineur] Les sommes de contrôle sur `lo`

**Section** : 6 (budget du transfert de 64 Mio sous TCG).

**Constat.** Linux ne calcule pas la somme TCP sur `lo` (`NETIF_F_HW_CSUM | NETIF_F_RXCSUM`). Sous TCG, deux passes de somme par segment de 64 Kio (à l'émission et à la réception), en plus des deux copies, pèsent sur 64 Mio.

**Preuve.** `linux/loopback.c:181-182`.

**Correction.** Marquer les paquets de `lo` « somme inutile », comme Linux, ou au moins mesurer ce coût au commit 6.

---

## Ce que j'ai vérifié et trouvé juste (pour ne pas le refaire)

- Les tableaux TCP et AF_UNIX du §2, lus contre les sources : socket neuve (EPIPE par `sk_stream_wait_connect`, POLLOUT|POLLHUP), `listen` sans `bind` (TCP : port éphémère ; AF_UNIX : EINVAL), `bind` après `listen` (EINVAL), les bornes des options, la parité des ports (`connect` : parité de `low`, `bind(0)` : l'autre, `inet_hashtables.c:1077-1081`, `inet_connection_sock.c:363-366`), la file d'acceptation `backlog + 1` (`sk_acceptq_is_full`), POLLOUT au tiers de SO_SNDBUF (`__sk_stream_is_writeable`), `tcp_sndbuf_expand`, EPIPE après un RST en CLOSE_WAIT, EMSGSIZE à `sndbuf - 32` et `max_dgram_qlen` (AF_UNIX).
- random.c : les états EMPTY/EARLY/READY à 128 et 256 bits, l'effacement de la clé et les blocs suivants du même état, l'intervalle de réensemencement (max(1 s, uptime/2) jusqu'à 120 s, puis 60 s), `random_init_early` (64 octets de RDSEED/RDRAND, crédités si `trust_cpu`), `fast_mix` par la permutation de SipHash, versé à 1024 interruptions ou chaque seconde, la gigue (8192 lectures, `MAX_SAMPLES_PER_BIT` = HZ/15), l'ordre des refus de `getrandom`.
- slirp : seule l'option MSS, 1460, 128 Kio par sens, SYN-ACK après le `connect` de l'hôte. QEMU : virtio-rng-pci est 1af4:1005, classe 0x00FF, avec **2 vecteurs MSI-X** (`info qtree`), donc il fonctionne avec le transport de 6g.
- Le choix « TCP dans `inet`, testé sur l'hôte avec un simulateur » est le bon pour ce projet. Reno/NewReno sans SACK est ce que ferait Linux lui-même face à slirp (sans SACK, Linux ne fait ni RACK ni TLP). Le générateur à la Linux, virtio-rng, `guestfwd` et SCM_RIGHTS en 6k me paraissent justes.

---

## Résumé

32 constats : **2 graves**, **13 moyens**, **17 mineurs**.

Les deux graves touchent les deux mécanismes neufs du noyau, et les deux viennent de ce que 6g fait autrement que Linux, sans que le plan en tienne compte :
1. le vidage de `lo` dans le contexte de l'émetteur, combiné aux minuteurs TCP traités sous le verrou court, fait reprendre ce verrou et paniquer le noyau (certain avec le keepalive sur `lo`) ;
2. la façon de Linux d'attendre en possédant une socket (`sk_wait_event`) perd le réveil ici, parce que `dormir` efface un réveil antérieur et que `reveiller` retire la tâche de la file.

Parmi les moyens, cinq points sont faux par rapport à Linux 6.18 : UDP n'utilise pas le `backlog` ; les SYN suivent des délais linéaires et l'abandon se juge au temps (mesuré : 3 SYN pour TCP_SYNCNT 1) ; pas de reprise d'un TIME_WAIT sans horodatages ; une orpheline en FIN_WAIT2 devient un TIME_WAIT ; le tic d'horloge n'est pas une source d'aléa. Il y a aussi de vrais trous de conception : ce que `poll` peut lire d'une socket possédée, l'allocation infaillible de la socket fille, l'ACK après lecture (sans lui, environ 200 ms par segment sur `lo`), les minuteurs jetables, la réutilisation des inodes pour AF_UNIX, les erreurs ICMP que TCP ignore, et des tests qui dépendent de la configuration de l'hôte et d'un oracle de simulateur trop strict.
