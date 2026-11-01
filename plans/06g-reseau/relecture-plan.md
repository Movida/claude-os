# Relecture du plan de 6g (contre le code de 06f et Linux 6.18)

Relecteur indépendant, 1/11/2026. Chaque constat a été vérifié : lecture du code de `06f-signaux/` (fichier:ligne), lecture des sources de Linux 6.18 et de libslirp 4.7.0 (la version du paquet `libslirp0` d'Ubuntu 24.04), sonde C sur l'hôte, ou essai dans QEMU 8.2.2 (le moniteur, sur une copie de `vide.bin`) ; sondes et sorties sont restées hors du dépôt. Format : numéro, gravité, ce que dit le plan, la preuve, la proposition.

**Résumé : 34 constats — 2 graves, 15 moyens, 17 mineurs.**
- Graves : (1) le détecteur d'interblocage de 6e tuera un programme qui attend une réponse du réseau (aucune minuterie armée) ; (12) les deux décisions d'EVENT_IDX demandent un vrai `mb` sur x86, pas un `compiler_fence` : sans lui, des notifications se perdent.
- Moyens, en tête : la maîtrise du bus jamais allumée (22, sans elle ni DMA ni MSI-X sous QEMU) ; les machines de `make tests-qemu` sans virtio-net (2) ; `claude -p` qui change dès le commit 7 (23) ; des valeurs du devcontainer qui viennent de Docker et de SELinux (6, 32) ; les erreurs ICMP et les voisins en échec (9, 10, 31) ; les verrous d'une socket et le dernier `close` (19, 33), qui pèseront en 6h.
- Une synthèse par famille est à la fin.

---

## Constats

### 1. grave : le détecteur d'interblocage tuera un programme qui attend une réponse du réseau

**Ce que dit le plan.** Rien : `attente::detecter_interblocage` n'est pas cité. La tâche `reseau` « dort jusqu'à la prochaine échéance ou un réveil » (section 5) ; `passerelle.c` pingue 10.0.2.2 et attend sa réponse (commit 8) ; `reseau.c` a « un `recv` bloqué réveillé par un datagramme » (commit 7).

**Preuve.** `attente.rs:552-571` : quand aucune tâche n'est prête (`main.rs:377`, la tâche inactive), si ni `MINUTERIES` ni `ATTENTES_CALCUL` n'ont d'entrée, chaque tâche de programme qui dort interruptible reçoit SIGKILL (« plus rien ne peut le reveiller (interblocage) »). La règle se justifie aujourd'hui parce que « le clavier ne réveille que sa tâche du noyau » (le commentaire, `attente.rs:543-546`). En 6g, une interruption de la carte réveille la tâche `reseau`, qui réveille la socket : un programme bloqué dans `recv` sans délai (ou `poll(-1)`, `epoll_wait(-1)`) sur une socket attend légitimement un périphérique. Dès que la tâche `reseau` dort sans échéance (aucun voisin REACHABLE ni INCOMPLETE, pas de DHCP en cours : un voisin STALE n'a pas de minuterie chez Linux), et que le programme attend la réponse de slirp (sous TCG, elle arrive après un passage par la boucle principale de QEMU, donc après que le processeur est passé par la tâche inactive), le programme est tué. Le résultat dépendra de l'état des voisins au moment du test : un échec intermittent, le pire pour la CI. Le même défaut attend TCP en 6h (un `accept`, un `read` sur une connexion établie et muette).

**Proposition.** Écrire la règle dans le plan, au commit 4 (la tâche `reseau` et son réveil par interruption) : une tâche qui dort dans la file d'attente d'une socket (directement, ou par `poll`/`epoll` sur un ensemble qui contient une socket) n'est pas « bloquée pour toujours » tant qu'une interface autre que `lo` est montée. Pas une exemption globale « dès qu'il y a une carte » : `tests-attendu.txt:128` et `:134` attendent que le détecteur tue `futex-sans-fin` et `eventfd-bloque`, et le noyau des tests aura une carte (constat 2) ; il faut donc un drapeau par attente (posé par l'attente d'une socket et par le sondage d'une socket, le pendant de `dort_interruptible`), que `detecter_interblocage` respecte. Ajouter à `passerelle.c` le cas qui mord : un `recv` sans délai sur une socket de ping vers 10.0.2.2, aucune autre minuterie armée (la tâche `reseau` sans échéance), qui doit recevoir sa réponse ; et garder les deux lignes de `tests-attendu.txt`.

### 2. moyen : les machines de `make tests-qemu` n'ont pas la carte virtio-net ; QEMU leur donne une e1000

**Ce que dit le plan.** Section 6 : « La machine de l'étape gagne `-netdev user,id=n0 -device virtio-net-pci,netdev=n0` (`make qemu-options`) ». Commit 2 : « Avec `acpi=off` : « pas d'APIC : pas de MSI-X » ». Section 6, « Les délais » : l'échec de 10.0.2.99 « seulement dans le noyau des tests, `test-programmes` ».

**Preuve.** `QEMU_OPTIONS` ne sert qu'à `verifier.sh` (boot.bin), `make run`, `make claude-p` et `make trace` (`Makefile:81-82`, `:701`, `:948`). Les scénarios de `tests-qemu` ont leurs propres lignes : `QEMU_TEST` (`:900`, test-garde, test-gros et le démarrage `acpi=off` sur vide.bin, `:910-913`) et `QEMU_PROGRAMMES` (`:906`, test-programmes, avec `-cpu qemu64` puis `max` et un disque IDE). Sans option de réseau, QEMU ajoute sa carte par défaut : mesuré (`info-defaut.txt`) sur vide.bin sans option, `00:03.0 8086:100e` (Intel e1000, BAR0 mémoire 0xfeb80000, BAR1 ports 0xc000), `info network` : `e1000.0 ... type=user`. Donc, tel qu'écrit : la vérification de 10.0.2.99 tournerait dans un noyau sans `eth0`, et le scénario `acpi=off` n'aurait pas de virtio-net à refuser.

**Proposition.** Dire au commit 1 que `QEMU_TEST` et `QEMU_PROGRAMMES` gagnent la même carte (une variable `QEMU_RESEAU` partagée), et que les scénarios qui veulent une autre machine (`vectors=0`, `pci-bridge`, `-netdev socket`, `-nic none`) la remplacent explicitement. Et que la liste PCI affichée au démarrage tolère la e1000 (ou toute fonction sans pilote) : « [pci] 00:03.0 8086:100e reseau (sans pilote) ».

### 3. mineur : slirp répond au DHCP en diffusion ; le « à mesurer » du commit 5 peut être tranché par la lecture

**Ce que dit le plan.** Section 2 : « À mesurer au commit 5 : si les réponses DHCP arrivent en diffusion ou à l'adresse offerte ».

**Preuve.** libslirp 4.7.0, `bootp.c:234` (`bootp_reply`) : `daddr.sin_addr.s_addr = 0xffffffffu;` juste avant `udp_output`, pour l'offre, l'accusé et le refus ; `arp_table.c` (`arp_table_search`) rend la MAC ff:ff:ff:ff:ff:ff pour 255.255.255.255. Les options données : 53, 54, 1, 3, 6, 51 (24 h), et 12/15 seulement si configurées ; jamais 26 (MTU).

**Proposition.** Écrire « en diffusion (bootp.c:234), IP et Ethernet » ; garder l'acceptation des deux formes (un vrai serveur peut répondre en unicast si le drapeau BROADCAST n'est pas posé, ce que fait `ipconfig.c`).

### 4. mineur : « trois essais, 2 + 3,5 + 6 s ≈ 12 s au pire » : c'est le meilleur cas ; le pire est 17,4 s

**Ce que dit le plan.** Section 5, DHCP : « Délais de Linux (2 s plus un hasard d'au plus 1 s, × 7/4), mais trois essais au plus (2 + 3,5 + 6 s ≈ 12 s au pire) » ; commit 5 : « « pas de reponse DHCP » au bout de 12 s ».

**Preuve.** `ipconfig.c:1252-1253` : le hasard est tiré une fois, AVANT la boucle (`timeout = CONF_BASE_TIMEOUT + (timeout % CONF_TIMEOUT_RANDOM)`), puis `timeout = timeout *7/4` à chaque essai (`:1297`). Avec 2 à 3 s au départ : 2..3 + 3,5..5,25 + 6,1..9,2 = 11,6 à 17,4 s.

**Proposition.** Écrire « 12 à 17 s » ; la limite du scénario reste `DUREE` (30 s), et la ligne attendue ne doit pas contenir la durée.

### 5. mineur : `ip_select_ident_segs` ne met l'identifiant à 0 que si `ignore_df` est faux, ce qui n'est pas le cas par défaut

**Ce que dit le plan.** Section 5, IPv4 en sortie : « l'identifiant comme `ip_select_ident_segs` (... ; 0 pour un datagramme DF d'une socket non connectée ; sinon un compteur ...) ».

**Preuve.** `include/net/ip.h:581` (téléchargé) : `if ((iph->frag_off & htons(IP_DF)) && !skb->ignore_df) iph->id = 0; else __ip_select_ident(...)`. Et `ip_output.c:1434` : `skb->ignore_df = ip_sk_ignore_df(sk)`, vrai pour `pmtudisc < IP_PMTUDISC_DO` (`ip.h:460-465`), donc pour le défaut IP_PMTUDISC_WANT (`af_inet.c:353`). Une socket UDP non connectée, par défaut, a DF posé ET `ignore_df` : son identifiant vient du hachage (`route.c:492-507`), pas 0. Le 0 n'est que pour IP_PMTUDISC_DO ou PROBE. Les réponses ICMP du noyau (la socket de contrôle d'ICMP, IP_PMTUDISC_DONT) n'ont pas DF et passent aussi par le hachage.

**Proposition.** « 0 seulement pour une socket en IP_PMTUDISC_DO/PROBE ; sinon le compteur tiré au démarrage ». Sans conséquence sur le réseau, mais la phrase cite Linux.

### 6. moyen : `ping_group_range` et `ip_unprivileged_port_start` du devcontainer viennent de Docker, pas de systemd : la CI aura d'autres valeurs

**Ce que dit le plan.** Section 2 : socket de ping « permise (`ping_group_range` = 0 2147483647 dans le devcontainer, réglage de systemd) » ; section 4 : « Celle des distributions (0 2147483647, que pose systemd) » ; commit 8 : `reseau.c` (« sur l'hôte et chez nous ») fait le « ping de 127.0.0.1, ses refus ». Section 5, UDP : « un port < 1024 : EACCES, comme Linux ... (`ip_unprivileged_port_start` = 1024) ».

**Preuve.** Mesuré dans le devcontainer : `ping_group_range` = `0 2147483647`, `ip_unprivileged_port_start` = **0**, et aucun fichier de sysctl n'en parle (`/usr/lib/sysctl.d/` n'a que `99-protect-links.conf`, `/etc/sysctl.d/` que les `10-*.conf` de procps) : ce sont les valeurs que Docker (moby, depuis 20.10) pose dans l'espace de noms réseau de chaque conteneur. Le paquet systemd d'Ubuntu 24.04 (`apt-get download systemd`, 255.4-1ubuntu8.18, `dpkg -c`) n'installe que `50-pid-max.conf` : pas le `50-default.conf` de systemd qui contient `ping_group_range`. La CI tourne directement sur la machine `ubuntu-24.04` de GitHub (`.github/workflows/qemu.yml`, pas de conteneur) : on peut s'y attendre à la valeur du noyau, `1 0` (personne), et à 1024 pour les ports. Alors `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)` y rend EACCES, et chaque ligne de ping de `reseau.c` diffère entre l'hôte et notre noyau : `make tests-hote` échoue en CI. Dans l'autre sens, un test « bind(80) → EACCES » échouerait dans le devcontainer (0 : permis).

**Proposition.** Garder le choix (`0 2147483647` : sans lui, aucun ping possible sans capacités de fichier, que nous n'avons pas), mais corriger sa justification (Docker, Fedora, Arch ; pas Debian ni Ubuntu, dont `ping` a la capacité `cap_net_raw`). Dans `reseau.c`, lire `/proc/sys/net/ipv4/ping_group_range` (et `ip_unprivileged_port_start`) et, si le groupe n'y est pas, vérifier EACCES puis écrire la même ligne « ping : ok (non permis ici) » … ou mieux, faire imprimer à `reseau.c` une ligne neutre identique dans les deux cas et ne comparer le détail du ping que dans QEMU. Ne jamais tester la limite des ports privilégiés sur l'hôte.

### 7. mineur : SO_RCVBUF et SO_SNDBUF ne sont pas « 212 992 au plus » ; le plafond est le double de `rmem_max`/`wmem_max`, qui varie d'un hôte à l'autre

**Ce que dit le plan.** Section 5 : « SO_RCVBUF et SO_SNDBUF (doublés, bornés comme Linux : 2304 et 4608 au moins, 212 992 au plus) ».

**Preuve.** `net/core/sock.c` : la valeur demandée est bornée par `sysctl_rmem_max` AVANT d'être doublée (`__sock_set_rcvbuf(sk, min_t(u32, val, READ_ONCE(sysctl_rmem_max)))`, puis `max_t(int, val * 2, SOCK_MIN_RCVBUF)`). Sonde `opts.c` dans le devcontainer : `SO_RCVBUF` 1 Mio → relu 2 097 152 ; -1 → 8 388 608 ; 1 → 2304 ; `SO_SNDBUF` 1 → 4608. Ici `rmem_max` = `wmem_max` = 4 194 304 ; sur une machine Ubuntu nue (la CI), 212 992 (le défaut du noyau), donc un plafond relu de 425 984. 212 992 est la valeur par défaut (`rmem_default`), pas le plafond.

**Proposition.** « La demande bornée par `rmem_max` (212 992, le défaut de Linux), puis doublée : 425 984 au plus ; 2304 et 4608 au moins ». Et dans `reseau.c`, n'imprimer que les minimums et la valeur par défaut, jamais le résultat d'une grande demande (il dépend de l'hôte).

### 8. mineur : `getsockopt` à un niveau inconnu rend EOPNOTSUPP, pas ENOPROTOOPT ; SO_RCVTIMEO s'arrondit au tic

**Ce que dit le plan.** Section 5 : « Une option inconnue : ENOPROTOOPT » ; « SO_RCVTIMEO et SO_SNDTIMEO (les deux formats) ».

**Preuve.** `ip_sockglue.c:1515-1516` : `do_ip_getsockopt` rend `-EOPNOTSUPP` si `level != SOL_IP`, alors que `ip_setsockopt` rend `-ENOPROTOOPT` (`:1414-1415`) ; `udp_getsockopt` n'appelle `udp_lib_getsockopt` que pour SOL_UDP (`udp.c:3175`). Sonde `opts.c` : `getsockopt(niveau 77)` → EOPNOTSUPP, `setsockopt(niveau 77)` → ENOPROTOOPT, une option inconnue de SOL_SOCKET ou SOL_IP → ENOPROTOOPT dans les deux sens. SOL_UDP existe aussi (UDP_CORK posé et relu : 1) : le plan n'en dit rien. SO_RCVTIMEO de 1 µs relu 0,004 000 (HZ = 250 sur ce noyau de WSL : `sock_set_timeout` arrondit au tic supérieur) ; `tv_usec` ≥ 10⁶ → EDOM ; `tv_sec` < 0 → accepté, délai 0 ; longueur 8 → EINVAL. Une longueur de `getsockopt` plus courte que l'entier tronque sans erreur (SO_TYPE en 2 octets : l = 2), 0 rend 0, négative EINVAL.

**Proposition.** Écrire les deux codes (EOPNOTSUPP en lecture à un niveau inconnu) ; SOL_UDP : UDP_CORK et UDP_SEGMENT refusés (ENOPROTOOPT, écart écrit) ou UDP_CORK accepté sans effet visible pour un seul `sendmsg` ; SO_RCVTIMEO gardé en tics de 1 ms (notre HZ), arrondi au-dessus comme `sock_set_timeout`. Dans `reseau.c`, n'utiliser que des délais multiples de 4 ms (100 ms), lus pareil sous HZ = 250 et 1000.

### 9. moyen : une erreur ICMP ne touche une socket connectée sans IP_RECVERR que si elle est « dure » ; « injoignable (hôte) » ne l'est pas

**Ce que dit le plan.** Section 5, ICMP : « `sk_err` d'après la table `icmp_err_convert` si la socket est connectée, ou si elle a IP_RECVERR » ; section 5, ARP : « FAILED (la file jetée ; chaque paquet jeté le dit à sa socket : EHOSTUNREACH, au commit 8) ».

**Preuve.** `udp.c:1013-1019` (`__udp4_lib_err`) : sans RECVERR, `if (!harderr || sk->sk_state != TCP_ESTABLISHED) goto out` ; `harderr = icmp_err_convert[code].fatal` (`:993`), et la table (`icmp.c:121-140`) a `fatal = 0` pour ICMP_NET_UNREACH, ICMP_HOST_UNREACH, ICMP_FRAG_NEEDED ; ICMP_TIME_EXCEEDED donne EHOSTUNREACH non fatal (`:972-973`), PARAMETERPROB est fatal (EPROTO). Avec RECVERR, toute erreur pose `sk_err`, fatale ou non. Mesuré (sonde `muet.c`, vers 172.17.0.99, une adresse libre du réseau du conteneur) : au bout de 3,1 s, la socket non connectée avec RECVERR et la socket de ping avec RECVERR ont POLLERR et une entrée (errno 113, origine ICMP, type 3, code 1, émetteur 172.17.0.2 : NOTRE adresse, voir le constat 10) ; la socket **connectée sans RECVERR ne voit rien** (revents 0, `recv` → EAGAIN), et son `send` suivant réussit (le voisin repasse INCOMPLETE).

**Proposition.** Écrire la règle exacte (« si la socket a IP_RECVERR, ou si elle est connectée et que l'erreur est fatale ») et ajouter à `reseau.c` (sur l'hôte : la sonde le permet dans le conteneur, mais l'adresse libre du sous-réseau n'est pas connue en CI ; dans QEMU : `passerelle.c` et 10.0.2.99) les trois sockets de la sonde, dont la connectée sans RECVERR qui ne doit RIEN voir.

### 10. moyen : un voisin en échec se dit par un ICMP « hôte injoignable » envoyé à soi-même, hors du verrou du voisin ; pas par un appel direct à la socket

**Ce que dit le plan.** Section 5, ARP : « FAILED (la file jetée ; chaque paquet jeté le dit à sa socket : EHOSTUNREACH) » ; section 7 : « L'ordre des verrous : la table des voisins, puis la file d'émission d'une carte ... ; une socket et la table des ports : la table d'abord ».

**Preuve.** `neighbour.c:1064-1087` (`neigh_invalidate`) : pour chaque paquet de la file, le verrou du voisin est RENDU avant `error_report` (« report_unreachable is very complicated routine. Particularly, it can hit the same neighbour entry! »). `arp.c:294-298` : `arp_error_report` → `dst_link_failure(skb)` → `ipv4_link_failure` (`route.c:1258-1267`) → `ipv4_send_dest_unreach` → `__icmp_send(ICMP_DEST_UNREACH, ICMP_HOST_UNREACH)` : un vrai message ICMP, de notre adresse vers notre adresse (l'émetteur 172.17.0.2 de la sonde du constat 9), qui passe par `lo` et la file d'entrée, puis par `icmp_unreach` → `udp_err` ou `ping_err` comme n'importe quelle erreur venue du réseau. Le paquet n'a donc pas besoin de garder sa socket (la socket est retrouvée par l'en-tête recopié), les règles du constat 9 s'appliquent toutes seules, la socket de ping est servie aussi, et aucun verrou de socket n'est pris sous celui des voisins. Fait « à la main » sous le verrou de la table, le plan crée l'ordre voisins → socket, alors que l'émission (dans le contexte de qui envoie) va socket → voisins : sur un seul processeur, un `Verrou` pris deux fois panique (`verrou.rs:76-78`). Le message ICMP est aussi soumis à la limite globale (type 3 : dans `icmp_ratemask`, constat 14).

**Proposition.** Écrire au commit 8 : FAILED → pour chaque paquet de la file, verrou du voisin rendu, un ICMP « hôte injoignable » à soi-même (le chemin ordinaire d'`icmp_send`, par `lo`), comme Linux. Au commit 6, la file est seulement jetée (comptée).

### 11. moyen : `shutdown` d'une socket non connectée rend ENOTCONN mais pose quand même les drapeaux ; c'est ainsi qu'on réveille un `recv` bloqué

**Ce que dit le plan.** Section 2 : « `shutdown` d'une socket non connectée | ENOTCONN ».

**Preuve.** `af_inet.c`, `inet_shutdown` : `case TCP_CLOSE: err = -ENOTCONN; /* Hack to wake up other listeners, who can poll for EPOLLHUP, even on eg. unconnected UDP sockets -- RR */ fallthrough; default: WRITE_ONCE(sk->sk_shutdown, sk->sk_shutdown | how); ...`. Mesuré (sonde `arret.c`) : après `shutdown(SHUT_RD)` → ENOTCONN, `poll` rend POLLIN|POLLOUT|POLLRDHUP (0x2005) ; un `recv` bloqué dans un autre fil est réveillé et rend **0** ; `shutdown(SHUT_WR)` → ENOTCONN puis `sendto` → **EPIPE** (sans SIGPIPE pour UDP : le processus continue) ; `how` = 7 → EINVAL. Et à l'inverse, `close` d'une socket pendant qu'un autre fil y attend dans `recv` ne le réveille pas (il attend toujours 200 ms après).

**Proposition.** Ces quatre lignes dans le tableau et dans `reseau.c` (la troisième est le réveil que pratiquent des bibliothèques pour arrêter un fil de réception) ; et le `close` qui ne réveille pas, déjà garanti par les descripteurs tenus le temps d'un appel (6e).

### 12. grave : sur x86, un `compiler_fence` ne suffit pas aux deux décisions d'EVENT_IDX ; le plan ne nomme que l'une des deux barrières complètes

**Ce que dit le plan.** Section 5, virtio : « les barrières entre l'écriture d'un descripteur et celle de l'index (sur x86, un `compiler_fence` suffit pour la mémoire ordinaire, et l'écriture de notification est une écriture MMIO non cachée, ordonnée) ». Section 7 : « EVENT_IDX : écrire `used_event` puis relire l'index (le `virtqueue_enable_cb_prepare` et son `mb`) ».

**Preuve.** x86 garde l'ordre écriture/écriture et lecture/lecture, mais une LECTURE peut passer avant une ÉCRITURE antérieure (le tampon d'écriture ; manuel d'Intel, vol. 3A, 8.2.3.4). Deux endroits de virtio écrivent puis lisent ce que la carte écrit de son côté :
- avant de décider de notifier : écrire `avail->idx`, puis lire `avail_event` (à la fin de l'anneau used). `virtio_ring.c:727-729` (`virtqueue_kick_prepare_split`) : « We need to expose available array entries before checking avail event » → `virtio_mb(vq->weak_barriers)` = `virt_mb()` (`include/linux/virtio_ring.h:26-32`), c'est-à-dire `lock addl $0,-4(%rsp)` sur x86 (un vrai `mb`, pas `barrier()`) ;
- en rallumant les interruptions : écrire `used_event`, puis relire `used->idx` (`virtio_store_mb`), celle que cite le plan.
Sans la première, la carte peut avoir écrit « préviens-moi à l'index N » entre-temps sans que nous le voyions : pas de notification, et les tampons restent dans l'anneau jusqu'au prochain envoi (une émission figée, ou un anneau de réception que la carte croit vide : plus rien ne rentre). Sous QEMU, la carte tourne dans un autre fil de l'hôte (la boucle principale) pendant que le processeur virtuel exécute le noyau : l'ordre de l'hôte s'applique, la fenêtre existe aussi sous TCG.

**Proposition.** Écrire les règles telles quelles dans `virtqueue.rs` : `compiler_fence(Release)` entre le descripteur et l'entrée avail, puis entre l'entrée et l'index (le `virtio_wmb`, barrière du compilateur sur x86) ; `compiler_fence(Acquire)` entre la lecture de `used->idx` et celle des entrées (`virtio_rmb`) ; et **`fence(SeqCst)`** (un `mfence` ou une instruction verrouillée) entre l'écriture de `avail->idx` et la lecture de `avail_event`, et entre l'écriture de `used_event` et la relecture de `used->idx`. Les deux dernières se nomment dans le plan avec leur fonction de Linux.

### 13. mineur : l'ordre de `msix_capability_init` : MSI-X est activé (fonction masquée) AVANT de toucher la table ; chaque entrée garde son propre masque

**Ce que dit le plan.** Section 5 : « la fonction masquée pendant la programmation, puis MSI-X activé, puis démasquée (l'ordre de `msix_capability_init`) ».

**Preuve.** `drivers/pci/msi/msi.c:718-724` : « Some devices require MSI-X to be enabled before the MSI-X registers can be accessed. Mask all the vectors to prevent interrupts coming in before they're fully set up. » → `pci_msix_clear_and_set_ctrl(dev, 0, PCI_MSIX_FLAGS_MASKALL | PCI_MSIX_FLAGS_ENABLE)` en UNE écriture ; puis la projection de la table et les entrées (`:732-738`), INTx coupé (`:743`), toutes les entrées masquées une à une (`msix_mask_all`, `:754`), et seulement alors MASKALL retiré (`:756`). Chaque vecteur est démasqué plus tard, par son bit de « Vector Control » (bit 0 du 4e mot de l'entrée), quand son gestionnaire est posé (`request_irq`).

**Proposition.** Écrire l'ordre de Linux : ENABLE|MASKALL ; adresses et données ; INTx coupé ; chaque entrée masquée ; MASKALL retiré ; puis chaque entrée démasquée quand sa table des gestionnaires est prête (et remasquée avant d'effacer le gestionnaire). Le masque par entrée sert aussi d'outil au pilote, au lieu de masquer toute la fonction.

### 14. mineur : la limite globale des ICMP s'applique aussi à `lo` ; seule la limite par destination l'épargne

**Ce que dit le plan.** Section 5, ICMP : « limités comme Linux (`icmp_global_allow` : 1000 par seconde, rafale de 50 ; jamais limités sur `lo`) ».

**Preuve.** `icmp.c:291-303` : `icmpv4_global_allow` consulte `icmp_global_allow` pour tout type du masque (`icmp_ratemask` : 3, 4, 11, 12, `:275-289`), sans regarder l'interface ; l'exemption de `lo` n'est que dans `icmpv4_xrlim_allow` (`:321-325`), qui est la limite PAR DESTINATION (`icmp_ratelimit` 1 s, par `inet_peer`), et même alors le crédit global est consommé (`:335-336`). Donc 50 « port injoignable » de suite vers 127.0.0.1, puis environ un par milliseconde. Les réponses à l'écho (type 0) ne sont jamais limitées.

**Proposition.** Appliquer la limite globale partout (lo compris) ; la limite par destination (une table d'`inet_peer`, de la mémoire par machine distante) : écart écrit, ou une table fixe comme celle des voisins. Dans `reseau.c`, pas plus de quelques erreurs provoquées de suite (sinon la ligne dépend de l'horloge).

### 15. mineur : `unres_qlen_bytes` vaut 212 992 (et compte la taille vraie du paquet), pas 64 Kio

**Ce que dit le plan.** Section 2 et section 5, ARP : « la file des paquets en attente (`unres_qlen_bytes` 64 Kio) ».

**Preuve.** `arp.c:173` : `[NEIGH_VAR_QUEUE_LEN_BYTES] = SK_WMEM_DEFAULT`, et `include/net/sock.h:3002-3004` : `SK_WMEM_DEFAULT = SKB_TRUESIZE(256) * 256` = 212 992. La file se compte en `skb->truesize` (les données plus les en-têtes du `sk_buff`), et un paquet de trop fait jeter les plus ANCIENS (`__neigh_event_send` : `while (... + skb->truesize > QUEUE_LEN_BYTES) __skb_dequeue`), sans rapport à la socket.

**Proposition.** 212 992, comptés avec la même « taille vraie » que les files des sockets (constat 16), les plus anciens jetés en premier.

### 16. moyen : la règle d'admission d'UDP et la « taille vraie » d'un paquet sont à fixer, sinon les lignes de SO_RCVBUF ne seront pas celles de Linux

**Ce que dit le plan.** Section 5, UDP : « le datagramme mis en file si SO_RCVBUF le permet (compté sinon : `RcvbufErrors`) » ; commit 7 : « SO_RCVBUF dépassé (des datagrammes jetés, aucun mélangé) ».

**Preuve.** `udp.c:1712-1730` (`__udp_enqueue_schedule_skb`) : `if (rmem + size > rcvbuf) { ...; /* Accept the packet if queue is empty. */ if (rmem) goto drop; }`, avec `size = skb->truesize`. Une file vide accepte donc un datagramme de n'importe quelle taille (un 65 507 octets avec SO_RCVBUF au minimum, 2304), et le nombre de datagrammes que tient une file dépend de la « taille vraie » (les données, plus `SKB_DATA_ALIGN(sizeof(struct sk_buff))` = 256 et la `skb_shared_info` = 320, arrondis à la puissance de deux de l'allocation), pas de la longueur utile. Le plan ne dit pas ce que notre noyau compte.

**Proposition.** Écrire la règle (dont « toujours un datagramme dans une file vide ») et notre taille vraie (la taille du bloc du tas qui tient le paquet, plus une en-tête fixe de 576 octets pour s'approcher de Linux) ; les lignes de `reseau.c` ne vérifient que ce qui ne dépend pas de la taille vraie : « une file vide accepte 65 507 octets avec SO_RCVBUF minimal », « avec SO_RCVBUF minimal, le deuxième datagramme de 1000 octets est jeté », « rien n'est mélangé ».

### 17. mineur : `recvmmsg` rend d'abord l'erreur en attente, et garde pour l'appel suivant une erreur venue après des datagrammes

**Ce que dit le plan.** Section 5 : « `sendmmsg` et `recvmmsg` comme Linux : le nombre fait, l'erreur seulement si aucun ; le délai de `recvmmsg` vérifié entre deux datagrammes ».

**Preuve.** `net/socket.c:2965-2969` : sauf MSG_ERRQUEUE, `recvmmsg` commence par `sock_error(sock->sk)` (l'ECONNREFUSED d'un ICMP reçu sort là, effacé) ; `:3034-3043` : une erreur autre qu'EAGAIN après au moins un datagramme est rangée dans `sk_err` (« to return on the next call or if the app asks about it using getsockopt(SO_ERROR) ») ; MSG_WAITFORONE passe en MSG_DONTWAIT après le premier (`:3001-3003`). `sendmmsg` : `vlen` borné à UIO_MAXIOV (1024, `:2742-2743`), arrêt au premier envoi court (`msg_data_left`, `:2785-2786`), l’erreur après un envoi réussi perdue (`:2790-2794`).

**Proposition.** Ces quatre règles dans `udp.rs`/`appels_reseau.rs` ; une ligne de `reseau.c` : un `recvmmsg` sur une socket qui a reçu un « port injoignable » rend ECONNREFUSED, puis EAGAIN.

### 18. mineur : la file d'entrée de `lo` doit être bornée (`netdev_max_backlog` = 1000), comme la petite file d'émission

**Ce que dit le plan.** Section 5 : « `lo` : ... émettre = mettre le paquet dans la file de la tâche `reseau` et la réveiller (le `netif_rx` de Linux) » ; la file d'émission de la carte est bornée à 1000 (`txqueuelen`), celle de `lo` ne l'est pas.

**Preuve.** `net/core/hotdata.c:19` : `.max_backlog = 1000` (avec `netdev_budget` 300 et les poids 64, `:14-21`) ; `enqueue_to_backlog` jette au-delà. Chez nous, la tâche `reseau` ne tourne qu'au retour vers l'anneau 3 ou au tic suivant (« Reste à faire » : pas de préemption au réveil dans le noyau) ; un programme qui envoie à 127.0.0.1 dans une boucle remplit sa file entre deux passages : sans borne, c'est le tas du noyau qu'il remplit (et le test « 10 000 datagrammes » du commit 7 n'aurait de pertes que par SO_RCVBUF, alors que la borne en ajouterait : le test doit être un aller-retour, ou tolérer les pertes).

**Proposition.** Borner la file de `lo` à 1000 paquets (jetés au-delà, comptés dans `/proc/net/dev` de `lo` en `drop`) ; écrire le test des 10 000 datagrammes en aller-retour (chaque fil attend la réponse), seul moyen d'être déterministe sur un processeur comme sur douze.

### 19. moyen : les verrous d'une socket ne sont pas décrits ; l'ordre « la table d'abord » n'est possible qu'avec un `Verrou`, et TCP (6h) demandera le couple de Linux

**Ce que dit le plan.** Section 5 : « la socket ... derrière un fichier ouvert de sorte `Socket` (`Prive::Socket`, l'objet avec son propre verrou, comme l'eventfd et le tube de 6f) » ; section 7 : « une socket et la table des ports : la table d'abord ; aucune copie depuis ou vers un programme sous un `Verrou` » ; section 5, UDP : `recvmsg` avec MSG_PEEK.

**Preuve.** Les objets de 6f n'ont pas le même verrou : l'eventfd a un `Verrou<u64>` (`evenements.rs:39-44`), le tube un `Mutex` pour l'anneau ET un `Verrou` pour l'état (`tube.rs:157-168`). Un `Mutex` ne se prend jamais sous un `Verrou` (`attente.rs:567-575`, le commentaire du `Mutex`) : « la table (un `Verrou`, section 5) d'abord, puis la socket » impose que l'état touché par la réception soit sous un `Verrou`. Or la copie vers le programme se fait hors de tout `Verrou` : avec MSG_PEEK, le datagramme reste en file pendant qu'on le copie, et un autre fil du même processus peut le retirer et le rendre au tas au même moment (Linux tient le paquet par un compteur, `skb_get` dans `__skb_try_recv_from_queue`). Linux a deux verrous : le spinlock de la file (`sk_receive_queue.lock`), seul pris par la réception, et `lock_sock` (un verrou qui dort, tenu par les appels du programme ; ce que la réception trouve pendant ce temps va dans le « backlog » de la socket, vidé à `release_sock`). UDP n'utilise presque que le premier ; TCP (6h) a besoin des deux : la machine à états d'une connexion ne peut ni tourner sous un `Verrou` pendant une copie, ni faire dormir la tâche `reseau` derrière un programme (toutes les sockets de la machine attendraient).

**Proposition.** Décrire dès 6g les deux étages : un `Verrou` pour les files (réception, erreurs) et les champs que la tâche `reseau` touche (`sk_err`, l'état de l'écoute, le port), pris APRÈS celui de la table ; un `Mutex` (le `lock_sock`) pour les appels du programme (bind, connect, sendmsg, recvmsg avec sa copie), que la tâche `reseau` ne prend jamais ; et des paquets à compteur de références (ou un `recvmsg` qui garde le `Mutex` pendant la copie, ce qui suffit à MSG_PEEK pour UDP). Prévoir, sans l'écrire, le backlog de 6h.

### 20. moyen : « memoire rendue » peut tomber pendant que la tâche `reseau` tient un paquet ; il faut attendre que le réseau soit au repos avant de mesurer

**Ce que dit le plan.** Section 7 : « tout ce qui dure est fait au démarrage ... ; une socket rend tout à son dernier `close` ... ; un paquet en attente d'un voisin peut survivre au programme quelques secondes : les tests attendent qu'il soit parti (ou en échec) avant de finir ».

**Preuve.** La mesure compare `pages::libres()` avant et après chaque programme (`programmes.rs:296-305`, `Rendue`, `:330-344`), dès que le zombie est recueilli. Le tas rend une page dès son dernier objet libéré (`tas.rs:16-26`) et en prend une pour le premier objet d'une classe : un paquet de 1,5 Kio (classe 2048) qui existe au moment de la mesure, c'est une page en moins. Des paquets existent hors de tout programme : la file d'entrée de `lo` (un datagramme envoyé juste avant `exit`, ou l'ICMP « port injoignable » qu'il provoque), la petite file d'émission, la copie d'une trame reçue que la tâche `reseau` traite quand le tic la préempte (le noyau est préemptible, `interruptions.rs:420-425`), les trames que personne n'a demandées (slirp envoie une annonce de routeur IPv6 en multidiffusion toutes les 200 à 600 s, `ip6_icmp.c:10-24` et `ip6_icmp.h:196-199` de libslirp ; la carte, sans VIRTIO_NET_F_CTRL_RX, livre tout). Rare, donc intermittent ; et `make tests-qemu` échoue sur tout ECHEC du journal (`Makefile:932`).

**Proposition.** Avant de mesurer, le lanceur attend que le réseau soit au repos : une fonction `reseau::au_repos()` (aucune file non vide, la tâche endormie), comme il attend déjà le zombie (`programmes.rs:290`), avec une limite (quelques secondes, puis la mesure telle quelle). Et compter la mémoire des paquets à part (un compteur d'octets des paquets vivants, affiché dans l'ECHEC), pour qu'un écart dise tout de suite s'il vient du réseau.

### 21. mineur : l'espace de configuration en accès de 32 bits seulement écrase les bits « écrire 1 pour effacer » de STATUS ; et rien ne doit s'afficher pendant la mesure des BAR

**Ce que dit le plan.** Section 5, PCI : « la lecture et l'écriture de l'espace par 0xCF8/0xCFC (32 bits, sous un `Verrou` ...) ; la mesure des BAR décodage coupé (le bit mémoire et E/S de COMMAND remis après) ».

**Preuve.** COMMAND (16 bits, décalage 4) et STATUS (16 bits, décalage 6) partagent un mot de 32 bits ; les bits d'erreur de STATUS (11 à 15) s'effacent en y écrivant 1 : une lecture-modification-écriture de 32 bits pour couper le décodage les effacerait au passage. Linux écrit COMMAND en 16 bits (`probe.c:362-367` : `pci_write_config_word(dev, PCI_COMMAND, ...)`) et le mécanisme 1 sait les accès de 1, 2 et 4 octets (`arch/x86/pci/direct.c`, `pci_conf1_read` : `inb`/`inw`/`inl` à 0xCFC + (reg & 3)). Et `probe.c:361` : « No printks while decoding is disabled! » : couper le décodage de la VGA (00:02.0) coupe aussi ses plages historiques (0xB8000, les ports 0x3D4/0x3D5, que QEMU branche selon COMMAND, `pci_update_vga`) ; un affichage pendant ce temps, sur l'écran, est perdu (le port série, ISA, n'est pas touché).

**Proposition.** Des accès de 8, 16 et 32 bits (comme `pci_conf1_*`) ; toute la mesure des BAR d'une fonction sous le même `Verrou` (rien ne peut s'afficher entre la coupure et la remise), et l'affichage de la liste après.

### 22. moyen : le plan n'allume jamais la maîtrise du bus (COMMAND, bit 2) ; sans elle, QEMU ne fait ni DMA ni MSI-X, et retire DRIVER_OK à chaque écriture de COMMAND

**Ce que dit le plan.** Section 5 : « la mesure des BAR décodage coupé (le bit mémoire et E/S de COMMAND remis après) » ; « Le bit INTx de COMMAND coupé » ; rien sur le bit « Bus Master ».

**Preuve.** Mesuré (`-trace pci_cfg_write`, `trace-pci.log`) : SeaBIOS écrit `@0x4 <- 0x103` pour `virtio-net-pci 00:03.0` (E/S, mémoire, SERR) : la maîtrise du bus n'est pas allumée (personne n'a démarré sur le réseau). QEMU 8.2.2 : un message MSI est une écriture du périphérique dans `bus_master_as` (`hw/pci/pci.c:362`, `pci_msi_trigger`), dont la région n'est active qu'avec PCI_COMMAND_MASTER (`:1611`, `:2846`) : sans le bit, les anneaux ne se lisent pas et les MSI-X se perdent. Et `hw/virtio/virtio-pci.c:757-764` (`virtio_write_config`) : toute écriture qui couvre COMMAND sans le bit désactive la carte et retire DRIVER_OK de son état. Linux appelle `pci_set_master` dans `virtio_pci_probe` avant tout le reste.

**Proposition.** Au commit 3 (ou dès le commit 2, puisque la table MSI-X y est programmée) : `pci::activer_maitrise` (le `pci_set_master` : bit 2 posé, en 16 bits), avant la poignée de main de virtio ; toute écriture ultérieure de COMMAND (INTx coupé) le garde. Le test du lien (`set_link`) prouve alors la chaîne entière, MSI-X compris.

### 23. moyen : le jalon de `claude -p` change dès le commit 7, pas au commit 10 : `make tests-qemu` échouerait aux commits 7, 8 et 9

**Ce que dit le plan.** Commit 10 : « `claude-p-attendu.txt` ; la ligne de 6f mise à jour » ; commit 9 : « le DNS, par la glibc ... (rien dans le noyau, sauf ce que la mesure aura montré) » ; section 6 : chaque commit vérifié par `make tests-qemu`.

**Preuve.** `make tests-qemu` dépend de `claude-p` (`Makefile:909`), qui exige chaque ligne de `claude-p-attendu.txt` (`:708-710`), dont aujourd’hui « API Error: Can't reach the API server ». `make claude-p` tourne avec `$(QEMU_OPTIONS)` (`:701`), qui gagne la carte au commit 1. Tout ce qu'appelle `getaddrinfo` (section 1 du plan, et `sondes/trace-gai.txt` : `socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK)`, `setsockopt(IP_RECVERR)`, `connect`, `poll`, `sendmmsg`, `ioctl(FIONREAD)`, `recvfrom`, puis `connect` + `getsockname` pour le tri) existe à la fin du commit 7 (sockets, UDP, options, `/etc/resolv.conf` du commit 5, ARP du commit 6). Dès ce commit, `claude -p` trouve l'API et dit « Connection refused » : la ligne de 6f manque, `make tests-qemu` échoue jusqu'au commit 10.

**Proposition.** Mettre à jour `claude-p-attendu.txt` (et mesurer sa durée sous TCG) dans le commit qui fait marcher le DNS : le 7 ; ou fondre les commits 9 et 10 dans le 7, en gardant au 9 seulement les lignes de `getaddrinfo` de `passerelle.c` si elles ont besoin d'un commit à part (elles passeraient elles aussi dès le 7). Vérifier chaque commit avec `make tests-qemu` complet, `claude-p` compris.

### 24. mineur : `/proc/net/route` ne montre que la table principale (pas les routes locales), en lignes de 127 colonnes

**Ce que dit le plan.** Section 5 : « La table de routage : les routes « locales » (nos adresses, 127.0.0.0/8 par `lo`), celle du sous-réseau, la route par défaut ... `/proc/net/route` la montre au format de Linux » ; commit 5 : `passerelle.c` compare `/proc/net/route` « à ce qu'écrirait Linux ».

**Preuve.** `net/ipv4/fib_trie.c:2871` : `fib_get_table(seq_file_net(seq), RT_TABLE_MAIN)` ; `:2962-2967` : les routes de diffusion et celles d'une autre table sont sautées ; l'en-tête et chaque ligne en `%-127s` / `seq_setwidth(seq, 127)` (`:2949`, `:2969`). Les routes locales (127.0.0.0/8, 10.0.2.15) sont dans la table `local` : jamais dans `/proc/net/route` (mesuré sur l'hôte : seulement `eth0 00000000 010011AC 0003 ...` et `eth0 000011AC 00000000 0001 ...`, rien pour `lo`). Le drapeau RTF_GATEWAY (2) pour la route par défaut, RTF_UP (1) partout.

**Proposition.** Écrire que la vue ne montre que les routes « principales » (défaut, sous-réseau), dans l'ordre du préfixe, et que `passerelle.c` compare les deux lignes octet pour octet (espaces de bourrage compris).

### 25. mineur : trois lignes de `socket()` du tableau ne peuvent pas être pareilles sur l'hôte et chez nous en 6g

**Ce que dit le plan.** Section 2 : « `socket` : RAW ; STREAM + IPPROTO_UDP ; DGRAM + IPPROTO_TCP ; SEQPACKET ; sorte 77 | EPERM ; EPROTONOSUPPORT ; EPROTONOSUPPORT ; ESOCKTNOSUPPORT ; EINVAL » ; commit 7 : `reseau.c` reprend « chaque ligne UDP de la section 2 » ; section 4 : `SOCK_STREAM` → ESOCKTNOSUPPORT.

**Preuve.** `af_inet.c:265-318` (`inet_create`) : protocole hors de 0..IPPROTO_MAX → EINVAL d'abord ; liste `inetsw[type]` vide → ESOCKTNOSUPPORT ; EPERM (CAP_NET_RAW) n'est rendu qu'APRÈS avoir trouvé une entrée dans `inetsw[SOCK_RAW]`. En 6g, sans TCP : `STREAM + IPPROTO_UDP` → ESOCKTNOSUPPORT chez nous (liste vide), EPROTONOSUPPORT sur l'hôte (TCP inscrit). `RAW` → EPERM seulement si une entrée RAW est inscrite (le plan n'en parle pas ; sans elle, ESOCKTNOSUPPORT). `socketpair(AF_INET, SOCK_STREAM)` : ESOCKTNOSUPPORT chez nous, EOPNOTSUPP sur l'hôte.

**Proposition.** Inscrire une entrée RAW qui ne sert qu'à rendre EPERM (aucun de nos programmes n'a CAP_NET_RAW : écrit en commentaire), comme `inet_create` ; garder hors de `reseau.c` jusqu'à 6h les lignes STREAM ; tester en plus les bornes du protocole (sonde `proto.c` : 256 et 262 → EPROTONOSUPPORT, 263 = IPPROTO_MAX, 300 et -1 → EINVAL ; un drapeau inconnu dans la sorte → EINVAL). Et une correction de la section 2 : `socket(AF_PACKET, ...)` → EPERM n'est pas un artefact de Docker : `packet_create` refuse sans CAP_NET_RAW (EPERM) sur tout Linux qui a AF_PACKET (la CI aussi) ; seul `socket(99)` (≥ NPROTO = 46 : EAFNOSUPPORT chez Linux) est faussé ici. Notre EAFNOSUPPORT pour AF_PACKET reste celui d'un noyau compilé sans lui, à écrire comme tel.

### 26. moyen : le chemin DNS de la glibc se teste sans Internet ni root, sur l'hôte comme chez nous : un serveur de test dans le programme, désigné par `_res`

**Ce que dit le plan.** Section 4 : « Les tests du DNS dépendent d'Internet ? Oui, pour le seul nom de l'API : ... aucun serveur DNS de test ne peut écouter sur le port 53 de l'hôte sans être root » ; commit 9 : `localhost` par `/etc/hosts`, un nom inexistant → EAI_NONAME, l'API ; tout cela dans `passerelle.c` (QEMU seulement).

**Preuve.** La glibc garde ses serveurs dans `_res.nsaddr_list`, des `sockaddr_in` AVEC leur port, que `getaddrinfo` utilise après un `res_init` du programme. Sonde `fauxdns.c` : un fil sert le DNS sur 127.0.0.1, port éphémère (une réponse A 192.0.2.7, aucune AAAA), `_res.nscount = 1; _res.nsaddr_list[0] = <son adresse>`, puis `getaddrinfo("essai.exemple")` → « 192.0.2.7 », sans root ni réseau, en 15 lignes. C'est tout le chemin mesuré en section 1 (`socket` NONBLOCK|CLOEXEC, IP_RECVERR, `connect`, `poll(POLLOUT, 0)`, `sendmmsg` des deux questions, `poll(POLLIN)`, FIONREAD, `recvfrom`, le tri par `connect` + `getsockname`), sur `lo`. (Dans le devcontainer, Docker permet même le port 53, `ip_unprivileged_port_start` = 0, constat 6 ; la CI non : `_res` est la seule voie commune.)

**Proposition.** Mettre ce cas dans `reseau.c` (même ligne sur l'hôte et chez nous, avec une réponse tronquée TC=1 et une réponse d'un mauvais identifiant en prime, que la glibc doit ignorer) ; garder dans `passerelle.c` les seuls cas qui ont besoin de slirp (le relais de 10.0.2.3 vers le résolveur de l'hôte, l'API). Le jalon ne dépend alors d'Internet que pour ce qu'il prouve vraiment. Pour le nom inexistant, éviter les domaines réservés de la RFC 6761 (`.invalid`, `.test`) : systemd-resolved, le résolveur de la CI (127.0.0.53), les traite à part (il ne les envoie pas en amont) ; un nom sous un domaine réel sans joker (mesuré ici : `nexistepas-claude-os.anthropic.com` → EAI_NONAME).

### 27. moyen : l'imitation seccomp laisse passer `setsockopt`, `getsockopt` et `ioctl` avec n'importe quel argument : elle ne prouve pas que `claude -p` se contente des options du plan

**Ce que dit le plan.** Section 1 : le filtre (`sondes/reseau6g.c`) n'autorise que les appels de 6f plus ceux des sockets, et filtre `socket` « comme le fera 6g » ; conclusion : « C'est le jalon de 6g ».

**Preuve.** `sondes/reseau6g.c` : 54 (setsockopt), 55 (getsockopt) et 16 (ioctl, dans `noyau6f.txt`) sont autorisés en bloc (`SI(nums[j], 0, 1); RET(SECCOMP_RET_ALLOW)`), sans regarder le niveau, l'option ni la commande ; c'est le vrai Linux qui répond. Si `claude` (Bun, la glibc, ou une bibliothèque) pose sur une socket une option que 6g refusera (SO_TIMESTAMP, IP_MTU, IP_BIND_ADDRESS_NO_PORT, SO_BINDTODEVICE, une option de SOL_UDP comme UDP_SEGMENT...), ou un ioctl de `dev_ioctl` (SIOCGIFCONF, SIOCGIFINDEX...), la mesure l'a caché. Le plan ne liste pas non plus les couples (niveau, option) et les commandes vus dans les traces (effacées).

**Proposition.** Refaire la mesure avec un filtre qui rend ENOPROTOOPT pour tout (niveau, option) hors de la liste de la section 5, et ENOTTY pour toute commande d'ioctl sur une socket hors de FIONREAD/SIOCINQ, SIOCOUTQ, FIONBIO (le filtre seccomp lit `args[1]` et `args[2]` ; la sorte de descripteur n'est pas visible, mais les numéros des options de socket ne servent à rien d'autre). Écrire dans le plan la liste, sans valeurs, des couples réellement demandés (`strace -e trace=setsockopt,getsockopt,ioctl -s 0`, les noms seulement, comme `make trace` : jamais de trace gardée de `claude`).

### 28. mineur : une socket vue comme fichier : ce que le plan ne dit pas, mesuré

**Ce que dit le plan.** Section 5 : « `/proc/self/fd/N` → « socket:[N] » ; `fstat`, `fcntl` (O_NONBLOCK), `close`, `dup`, `read`/`write`/`readv`/`writev` (= recvmsg et sendmsg sans adresse), `lseek`/`pread` → ESPIPE, `mmap` → ENODEV, `ioctl` FIONREAD/SIOCINQ, SIOCOUTQ, FIONBIO ».

**Preuve.** Sonde `sockfs.c` (sortie dans `sockfs.txt`) : `fstat` → mode 0140777, taille 0, `st_blksize` 4096, 1 lien ; `readlink` → `socket:[<numéro d'inode>]` ; **`open("/proc/self/fd/N", O_RDWR)` → ENXIO** (`sock_no_open`), mais O_PATH réussit ; `read(s, b, 0)` → 0 sans attendre (« Match SYS5 behaviour » de `sock_read_iter`), alors que `write(s, "", 0)` non connectée → EDESTADDRREQ ; F_GETFL → O_RDWR|O_NONBLOCK (0x802) ; `fchmod` permis (0140600 après) ; `ftruncate`, `fsync` → EINVAL ; un ioctl inconnu (TCGETS compris) → ENOTTY ; `getsockopt`/`send` sur un descripteur qui n'est pas une socket → ENOTSOCK.

**Proposition.** Ajouter ces lignes ; la plus importante est ENXIO : la machinerie des liens magiques de 6f rouvre un tube « du côté demandé » (`appels_fichiers.rs`), elle doit refuser une socket au lieu de la rouvrir.

### 29. mineur : comment capturer les espaces de configuration PCI de QEMU, et trois détails de leur lecture

**Ce que dit le plan.** Section 5 : « Testé sur l'hôte avec les espaces de configuration de QEMU capturés une fois (... `formats/tests/pci/`) » ; « la liste des capacités (suivie au plus 48 fois, ... alignée sur 4) ».

**Preuve.** Le moniteur n'a pas de commande pour l'espace de configuration, mais il a les ports : `o /w 0xcf8 0x80001800` puis `i /w 0xcfc` (`/w` = 32 bits ; `/l` est refusé). Capturé ainsi (`cfg-virtio-net.txt`, 64 mots de 00:03.0) : COMMAND 0x0103 (sans maîtrise du bus, constat 22), STATUS 0x0010, pointeur 0x98 ; chaîne MSI-X (0x98, table de 4 entrées, BIR 1 décalage 0, PBA BIR 1 décalage 0x800) → 0x84 (`VIRTIO_PCI_CAP_PCI_CFG`, type 5, à ignorer comme Linux) → 0x70 (notification, BAR 4, 0x3000, multiplicateur 4) → 0x60 (périphérique, 0x2000) → 0x50 (ISR, 0x1000) → 0x40 (commune, 0, suivant 0 : la fin). La ROM (0x30 : 0xfeb00000, bit 0 éteint) a son propre format (le bit 0 « active », le masque `PCI_ROM_ADDRESS_MASK` à la mesure, `probe.c:__pci_size_rom`). Et `__pci_find_next_cap_ttl` arrête aussi la liste sur un pointeur sous 0x40 (dans l'en-tête).

**Proposition.** Un `capturer.sh` comme celui des tables ACPI (`formats/tests/acpi/capturer.sh`), par `o`/`i` au moniteur ; le décodage traite la ROM à part et un pointeur < 0x40 comme une fin.

### 30. mineur : les lignes attendues et les scénarios : ce qui varie, ce qui collisionne

**Preuve et détail.**
- Commit 5 : « [reseau] eth0 : 10.0.2.15/24, ... (DHCP, N ms) » : la durée ne doit pas entrer dans la ligne attendue (on cherche les lignes telles quelles, `grep -F`, `verifier.sh`) ; couper avant « (DHCP ».
- Commit 1 : « [pci] 00:03.0 ... BAR1 0xfeb91000 ... BAR4 0xfe000000 » : vrai pour la machine de l'étape (mesuré, `info-virtio.txt`), mais SeaBIOS place autrement pour une autre liste de périphériques (derrière le pont : BAR1 0xfe880000, `info-pont.txt` ; test-programmes a un disque IDE et pas de virtio-blk) : ne mettre des adresses que dans `attendu.txt` de la machine de l'étape.
- Commit 5 : « `-netdev socket` sans pair » : avec `listen=:PORT` fixe, deux vérifications en même temps (le dossier de travail et un worktree, le cas que prévoit déjà `MON_TESTS`, `Makefile:901-905`) se disputeraient le port ; `-netdev hubport,id=n0,hubid=1` (mesuré : accepté, « hub 1 is not connected to host network ») n'a besoin d'aucun port.
- Section 6 : « l'échec en 3 s de 10.0.2.99 : celle-là seulement dans le noyau des tests, pour ne pas ralentir chaque démarrage » : mais `passerelle.c` (commit 8), dans l'archive ordinaire, pingue aussi 10.0.2.99 : 3 s de plus à chaque `verifier.sh`. Choisir un des deux endroits.
- Commit 8 : un datagramme vers 10.0.2.2:9 (le port 9, fermé, de la boucle de l'hôte) revient en « port injoignable »... envoyé par slirp avec la source 127.0.0.1 : voir le constat 31 (Linux le jette).

### 31. moyen : l'entrée d'IPv4 n'a pas les refus d'adresse source de Linux (les « martiens »), et slirp en envoie

**Ce que dit le plan.** Section 5 : « IPv4 en entrée, dans l'ordre d'`ip_rcv_core` : version 4, IHL ≥ 5, longueur totale cohérente, somme de contrôle, puis destination à nous (une de nos adresses, la diffusion, celle du sous-réseau) ».

**Preuve.** Après `ip_rcv_core`, Linux passe par `ip_route_input_slow` (`route.c:2295-2330`) : source multidiffusion ou 255.255.255.255 → jeté ; source 0.0.0.0 jeté sauf vers la diffusion limitée (`:2302-2311`, ce qui laisse passer le DHCP) ; destination 0.0.0.0 jetée ; **source ou destination 127.0.0.0/8 sur une autre interface que `lo` → jeté** (sans `route_localnet`, `:2319-2330`) ; puis `fib_validate_source` : une source qui est une de NOS adresses, venue de `eth0`, est refusée. Cas réel sous slirp : un datagramme vers 10.0.2.2:9 va au port 9 de la boucle de l'hôte (fermé) ; l'hôte répond par un ICMP dont l'émetteur est 127.0.0.1 (sonde `offender.c` : « offender 127.0.0.1 ») ; libslirp le fait suivre en mettant cet émetteur en source (`ip_icmp.c:423-424` : `ip->ip_src = *src`, appelé de `socket.c:540` avec `SO_EE_OFFENDER(ee)`). Un Linux invité le jette ; un noyau sans ces refus rendrait ECONNREFUSED à la socket connectée.

**Proposition.** Ajouter ces refus, dans cet ordre, à l'entrée d'IPv4 (comptés comme `InAddrErrors`/martiens, sans les afficher) ; et faire de ce cas un test de `passerelle.c` (commit 8) : socket connectée à 10.0.2.2:9, `send`, attendre 200 ms : aucune erreur (`recv` → EAGAIN, SO_ERROR 0), comme sous Linux.

### 32. moyen : « `bind` avec `sin_family` faux → EINVAL » vient de SELinux, compilé dans le noyau de WSL ; Linux rend EAFNOSUPPORT

**Ce que dit le plan.** Section 2 : « `bind` deux fois ; adresse qui n'est pas à nous ; port pris ; longueur 15 ; `sin_family` faux | EINVAL ; EADDRNOTAVAIL ; EADDRINUSE ; EINVAL ; EINVAL » (la sonde : `sin_family = AF_INET6`, longueur 16).

**Preuve.** `af_inet.c:484-491` (`__inet_bind`) : `if (addr->sin_family != AF_INET) { err = -EAFNOSUPPORT; if (addr->sin_family != AF_UNSPEC || addr->sin_addr.s_addr != htonl(INADDR_ANY)) goto out; }`. Sonde `famille.c` : AF_INET6 en 16 octets → EINVAL, mais AF_INET6 en 24, 28 ou 110 octets → EAFNOSUPPORT, et AF_UNIX, 99, AF_UNSPEC (adresse non nulle) → EAFNOSUPPORT à toutes les longueurs ; AF_UNSPEC avec 0.0.0.0 → accepté. Le noyau de WSL a `CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,selinux,apparmor,tomoyo"` et `CONFIG_DEFAULT_SECURITY_SELINUX=y` (`/proc/config.gz`) : `selinux_socket_bind` (security/selinux/hooks.c) refuse une adresse AF_INET6 de moins de `SIN6_LEN_RFC2133` (24) octets par EINVAL AVANT `inet_bind`. Le noyau de la CI (Ubuntu, AppArmor, sans SELinux) rendra EAFNOSUPPORT : la ligne de `reseau.c` différerait entre le devcontainer et la CI, et notre noyau doit suivre `__inet_bind`.

**Proposition.** Corriger la ligne : « `sin_family` faux → EAFNOSUPPORT (AF_UNSPEC accepté avec 0.0.0.0) » ; dans `reseau.c`, tester la famille fausse avec AF_UNIX ou 99 (pas AF_INET6 en 16 octets, faussé par SELinux sur WSL). Plus généralement, chaque ligne mesurée dans le devcontainer passe par trois filtres qui n'existent pas en CI (Docker : seccomp et sysctls ; WSL : SELinux) : le dire en tête de la section 2.

### 33. moyen : le dernier `close` se fait sous le `Verrou` des fichiers : la libération d'une socket ne peut ni dormir ni prendre un `Mutex` (et TCP voudra les deux)

**Ce que dit le plan.** Section 7 : « une socket rend tout à son dernier `close` (sa file, sa file d'erreurs, son port) » ; section 5 : l'opération `release` des `proto_ops`.

**Preuve.** Le dernier `close` passe par `vfs::avec_systeme(|s, cadres| s.lacher(...))` (`appels_fichiers.rs:229`, `:742`, `:825-832`...), qui tient `RACINE`, un `Verrou` (`vfs.rs:280-289`) ; `Systeme::lacher` (`vfs.rs:221-227`) laisse tomber le `FichierOuvert` rendu par `Ouverts::lacher` (`descripteurs.rs:284-302`) DANS la fermeture : le `Drop` du dernier `Arc` de l'objet (le `Prive`) s'exécute interruptions coupées, sous ce verrou. 6f en a déjà payé le prix (« le `Drop` d'un tube qui prenait un `Mutex` sous un `Verrou` », HISTORIQUE section 19, corrigé par `Mutex::seul`). Une socket UDP s'en accommode (retirer son port de la table, un `Verrou` pris après celui des fichiers ; rendre ses files). Mais avec le `Mutex` du constat 19, et en 6h une socket TCP dont le `close` envoie FIN et peut attendre (SO_LINGER), il faut le chemin de Linux : `fput` ne libère pas sur place, `__fput` est remis à la sortie de l'appel (`task_work`), hors de tout verrou, et c'est là que `sock_close` appelle `release`.

**Proposition.** Dès 6g, faire appeler `release` d'une socket hors du verrou des fichiers : `lacher` rend l'objet au lieu de le laisser tomber, et l'appelant le relâche après avoir rendu `RACINE` (une petite file « à libérer » de la tâche, vidée avant le retour vers l'anneau 3, si l'appelant ne peut pas). Écrire l'ordre des verrous qui en découle : fichiers → table des ports, jamais l'inverse.

### 34. mineur : petits comportements de Linux que le plan n'écrit pas (vérifiés)

- **EMSGSIZE avec IP_RECVERR met aussi une erreur « locale » en file** (sonde `local.c`) : `sendto` de 65 508 octets → EMSGSIZE, puis POLLERR, et `MSG_ERRQUEUE` rend errno 90, origine 1 (SO_EE_ORIGIN_LOCAL), `ee_info` = 65 535 (la MTU retenue) ; sans RECVERR, rien. C'est `ip_local_error` (`ip_output.c:990-991`), appelé avant le `return -EMSGSIZE` ; il ne pose pas `sk_err`, seule la file est remplie. Avec l'écart du plan (EMSGSIZE au-delà de 1500 sur `eth0`), `ee_info` vaudra 1500.
- **Le port éphémère** : « au hasard dans 32768..60999 puis le suivant libre » (section 5) n'est pas l'algorithme de Linux : `udp_lib_get_port` (`udp.c:247-285`) part d'un point au hasard et avance par un multiple IMPAIR et aléatoire de la taille de la table, dans la même chaîne de hachage, puis passe au seau suivant ; « le suivant libre » rend les ports prévisibles (ce que Linux évite exprès). Le reproduire coûte trois lignes.
- **L'écho vers une adresse de diffusion n'est pas répondu** (`icmp_echo_ignore_broadcasts` = 1 par défaut) : à écrire avec « jamais pour une diffusion » de la section 5, qui ne le dit que du « port injoignable ».
- **`/proc/net/dev` compte chaque trame reçue de l'anneau** (les annonces IPv6 de slirp comprises, et la colonne `multicast` pour les destinations de multidiffusion), avant le tri d'Ethernet : la comparaison de `passerelle.c` avec « ce qu'écrirait Linux » doit porter sur le format, pas sur les compteurs.
- **MSG_CONFIRM** (« accepté », section 5) confirme le voisin chez Linux (`dst_confirm_neigh` : le voisin reste REACHABLE sans requête) : l'accepter sans effet est un écart à écrire, ou deux lignes dans `voisins.rs`.
- **SO_PRIORITY** au-delà de 6 demande CAP_NET_ADMIN (EPERM) ; **SO_RCVLOWAT** 0 se relit 1 (sonde `opts.c`) ; **IP_TTL** 0 ou 256 → EINVAL, -1 rend le défaut 64 (même sonde).

---

## Synthèse

Le plan est solide, bien mesuré, et suit Linux de près ; une bonne part de ce qui a été vérifié est exact : la machine de QEMU (00:03.0 1af4:1000, BAR1 0xfeb91000 4 Kio, BAR4 64 bits 0xfe000000 16 Kio, 4 vecteurs ; `-nic` → `vectors = 0` ; le pont, bus 1 attribué par SeaBIOS), les capacités de virtio dans les 256 premiers octets, le format des messages MSI, les constantes d'`ipconfig` (CONF_*, options demandées, `/proc/net/pnp`), les délais des voisins (3 sondes, FAILED à 3 s, mesuré à 3,1 s), `inet_create` (ESOCKTNOSUPPORT pour une sorte vide), `sock_intr_errno`, la file d'erreurs et `sock_dequeue_err_skb`, l'ICMP renvoyé par slirp pour 10.0.2.2 et 10.0.2.3, presque tout le tableau UDP de la section 2 (rejoué : mêmes résultats). Ce qui ne va pas tient en cinq familles.

**1. Deux défauts graves.**
- **Le détecteur d'interblocage** (constat 1) tue tout programme qui dort interruptible quand aucune minuterie n'est armée : en 6g, une socket qui attend une réponse du réseau sera tuée dès que la tâche `reseau` dort sans échéance. Un drapeau par attente « réveillable par un périphérique », sans toucher aux deux tests qui comptent sur le détecteur.
- **Les barrières de virtio** (constat 12) : sur x86, une lecture peut doubler une écriture ; les deux décisions d'EVENT_IDX (notifier ou non après `avail->idx`, rallumer après `used_event`) demandent un vrai `mb`, que le plan dit inutile pour l'une d'elles. Aucun test ne le verrait : une notification perdue, de temps en temps.

**2. Ce que QEMU et la CI feront autrement que le plan ne le croit.** Les machines de `make tests-qemu` ont une e1000, pas virtio-net (2) ; SeaBIOS laisse la maîtrise du bus éteinte, sans laquelle QEMU ne fait ni DMA ni MSI-X, et une écriture de COMMAND sans elle retire DRIVER_OK (22) ; slirp envoie des ICMP de source 127.0.0.1 que Linux jette (31) ; les valeurs du devcontainer viennent de Docker (`ping_group_range`, ports privilégiés : 6) et de SELinux (`bind` AF_INET6 en 16 octets → EINVAL : 32), pas de Linux tel qu'il tourne en CI.

**3. Des règles de Linux mal dites.** Une erreur ICMP ne touche une socket connectée sans RECVERR que si elle est fatale (9) ; un voisin en échec se dit par un ICMP à soi-même, hors du verrou du voisin (10) ; `shutdown` pose ses drapeaux même en rendant ENOTCONN (11) ; l'ordre de `msix_capability_init` (13), la limite globale des ICMP sur `lo` (14), `unres_qlen_bytes` (15), la règle d'admission d'UDP (16), `recvmmsg` et `sk_err` (17), `ip_select_ident_segs` (5), SO_RCVBUF (7), EOPNOTSUPP de `getsockopt` (8), `/proc/net/route` (24), et des détails (28, 34).

**4. La conception qui coûterait en 6h.** Les verrous d'une socket (19 : un `Verrou` pour ce que touche la réception, un `Mutex` pour les appels du programme, MSG_PEEK) ; la libération au dernier `close`, aujourd'hui sous le `Verrou` des fichiers (33) ; la file de `lo` à borner (18).

**5. Les tests et l'ordre des commits.** `claude -p` change de résultat dès le commit 7 : `make tests-qemu` échouerait aux commits 7 à 9 (23) ; « memoire rendue » peut tomber pendant que le réseau tient un paquet (20) ; le DNS de la glibc se teste sans Internet par `_res` (26) ; l'imitation seccomp ne filtre ni les options ni les ioctl (27) ; trois lignes de `socket()` diffèrent forcément en 6g (25) ; les délais du DHCP (4), la capture des espaces PCI (29) et les lignes attendues (30).

**Décompte : 34 constats — 2 graves, 15 moyens, 17 mineurs.**

Sondes écrites pour cette relecture (sur l'hôte, Linux 6.18 de WSL, dans le devcontainer ; hors du dépôt) : `opts.c`, `arret.c`, `muet.c`, `famille.c`, `sockfs.c`, `local.c`, `offender.c`, `proto.c`, `fauxdns.c`. Sources lues en plus : Linux 6.18, libslirp 4.7.0, QEMU 8.2.2, la glibc 2.39, et les fichiers de sysctl des paquets systemd et procps d'Ubuntu 24.04.
