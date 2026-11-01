# Sous-étape 6g : le bus PCI, la carte réseau virtio-net, Ethernet, ARP, IPv4, ICMP, UDP et le DNS — plan détaillé

Écrit le 1er novembre 2026 contre le code de `06f-signaux/` (tag `etape-06f`), `CLAUDE.md`, `HISTORIQUE.md` (sections 19 à 22, dont « Reste à faire »), le découpage de l'étape 6 (`plans/06a-memoire/plan.md`, ligne 6g) et le plan de 6f ; puis relu par un relecteur indépendant (34 constats, dont 2 graves, tous intégrés : section 10). Ce qui est dit « mesuré » l'a été dans le devcontainer de David (Linux 6.18.33.2-microsoft-standard-WSL2, Ubuntu 24.04, glibc 2.39, QEMU 8.2.2), par des sondes C, ou dans QEMU par un noyau d'essai fait au brouillon (section 2) ; « lu » : les sources de Linux 6.18, de libslirp 4.7.0 (celle d'Ubuntu 24.04), de QEMU 8.2.2 et de la glibc 2.39.

**Attention aux mesures du devcontainer** : trois filtres y faussent des réponses qui n'existeront pas dans la CI (une machine Ubuntu nue) : le seccomp de Docker (`socket(99)` → EPERM), les réglages de Docker (`ping_group_range` = 0 2147483647, `ip_unprivileged_port_start` = 0) et SELinux, compilé dans le noyau de WSL (`bind` d'une adresse AF_INET6 de 16 octets → EINVAL avant Linux). Aucune ligne de test sur l'hôte n'en dépend.

**Le binaire `claude` 2.1.310** (accord écrit de David en 6d) a été lancé quatre fois, sans environnement (`env -i`), avec un HOME neuf et vide et une **fausse clé** (`ANTHROPIC_API_KEY=faux`), sous un filtre seccomp qui imite le noyau prévu à la fin de 6g (section 1). Il a fait de vraies requêtes DNS pour `api.anthropic.com` (le résolveur de Docker), et rien d'autre : la connexion TCP lui est refusée avant tout envoi. Les traces (`strace -s 0`, sans le contenu des tampons) sont restées dans le brouillon de la session, réduites aux noms des appels et des options, puis effacées.

---

## 1. Ce que demande `claude -p`, mesuré

### Le chemin du DNS, sous Linux

`getaddrinfo` de la glibc 2.39 (celui qu'appelle Bun, mesuré par `strace` d'un petit programme puis de `claude`) :

| | |
|---|---|
| nscd | `socket(AF_UNIX, SOCK_STREAM\|SOCK_CLOEXEC\|SOCK_NONBLOCK)` + `connect("/var/run/nscd/socket")` → ENOENT, deux fois. Sans AF_UNIX (6h), `socket` rend EAFNOSUPPORT : la glibc passe. |
| Fichiers | `/etc/nsswitch.conf`, `/etc/host.conf`, `/etc/resolv.conf`, `/etc/hosts`, puis `/etc/gai.conf` (tous facultatifs). |
| La requête | `socket(AF_INET, SOCK_DGRAM\|SOCK_CLOEXEC\|SOCK_NONBLOCK, 0)`, `setsockopt(SOL_IP, IP_RECVERR, 1)`, `connect(serveur:53)`, `poll(POLLOUT, 0)`, **`sendmmsg` de deux requêtes** (A et AAAA, `MSG_NOSIGNAL`), puis deux fois `poll(POLLIN, 5000)` → `ioctl(FIONREAD)` → `recvfrom(2048 puis 65536)`, `close`. |
| Le tri (RFC 3484) | `socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)` (le `__check_pf` : quelles familles a la machine) ; refusé, la glibc fait comme si IPv4 et IPv6 existaient. Puis, pour chaque adresse trouvée, `socket(SOCK_DGRAM)` + `connect(adresse:443)` + `getsockname` (quelle adresse source prendrait le noyau ?) ; `socket(AF_INET6)` refusé : l'adresse IPv6 est gardée, en dernier. |

### Notre noyau imité sur l'hôte

Comme en 6f, `claude -p bonjour` a tourné sous un filtre seccomp (`sondes/reseau6g.c`) qui ne laisse passer que les appels du noyau de 6f (`sondes/noyau6f.txt`, 122 numéros), plus ceux des sockets ; et `socket` filtré comme le fera 6g : `AF_INET` + `SOCK_DGRAM` passe, `AF_INET` + `SOCK_STREAM` rend **ESOCKTNOSUPPORT** (ce que rend `inet_create` de Linux pour une sorte sans protocole inscrit : un Linux sans TCP), toute autre famille EAFNOSUPPORT (AF_UNIX, AF_INET6, AF_NETLINK : des familles qu'un noyau n'a pas compilées).

Résultat : **« API Error: Connection refused — a firewall or proxy may be blocking it (ECONNREFUSED) »**, code 1, en 19 s (Bun refait ses tentatives, avec un délai qui grandit : 28 connexions refusées). Les fils de Bun font chacun leur `getaddrinfo` (trois en même temps), réussi : 160.79.104.10, puis la connexion TCP échoue. Un seul nom est demandé au DNS : `api.anthropic.com`. Avec `socketpair(AF_UNIX)` rendu EAFNOSUPPORT au lieu d'ENOSYS : même résultat.

Ce que le filtre laissait passer sans regarder (constat 27), relevé à part (les noms seulement) : `setsockopt` n'est appelé qu'avec **SOL_IP / IP_RECVERR** (24 fois), jamais `getsockopt`, `bind`, `sendto`, `sendmsg`, `recvmsg`, `recvmmsg` ni `shutdown` ; sur les sockets, un seul ioctl, **FIONREAD** (48 fois). Rien d'autre à fournir pour lui en 6g.

C'est le jalon de 6g : `claude -p` passe de « Can't reach the API server (EAI_AGAIN) » (6f : pas de réseau, le DNS échoue) à « Connection refused » (6g : l'adresse de l'API est trouvée, il ne manque que TCP, 6h).

---

## 2. Linux et QEMU, sondés

### La machine de QEMU (`-machine pc`, i440FX)

`info pci` et `info qtree` du moniteur, avec `-netdev user,id=n0 -device virtio-net-pci,netdev=n0` :

| Fonction | Identifiant | Ce que c'est |
|---|---|---|
| 00:00.0 | 8086:1237 | pont hôte i440FX |
| 00:01.0 / .1 / .3 | 8086:7000 / 7010 / 7113 | PIIX3 (ISA, multifonction), IDE, ACPI |
| 00:02.0 | 1234:1111 | VGA (BAR0 mémoire vidéo 16 Mio, BAR2 registres) |
| 00:03.0 | **1af4:1000** (sous-système 1af4:0001) | virtio-net **transitionnel** : BAR0 ports d'E/S (l'interface d'avant 1.0), **BAR1 la table MSI-X** (4 Kio), **BAR4 64 bits « prefetchable »** (16 Kio : les structures de virtio 1.x), ROM (iPXE). 4 vecteurs MSI-X. COMMAND = 0x0103 laissé par SeaBIOS : **sans la maîtrise du bus** (constat 22). |
| 00:04.0 | 1af4:1001 | virtio-blk : le disque de démarrage (lu par le BIOS ; notre noyau n'y touche pas avant 6l) |

Un seul bus (0), aucune adresse au-delà de 4 Gio, toutes les BAR déjà attribuées par SeaBIOS. **Pièges mesurés :** la forme courte `-nic user,model=virtio-net-pci` donne `vectors = 0` (aucune MSI-X, pas de BAR1) : il faut `-netdev` et `-device` ; et une machine sans option de réseau reçoit de QEMU une **e1000** (8086:100e) : chaque machine de l'étape, celles de `make tests-qemu` comprises, doit nommer sa carte. La ROM iPXE ne coûte rien au démarrage (0,11 à 0,17 s jusqu'au noyau, avec ou sans `romfile=`).

Les capacités de 00:03.0 (lues au moniteur par `o /w 0xcf8` puis `i /w 0xcfc`, et par le noyau d'essai) : MSI-X à 0x98 (4 entrées, table BAR1+0, PBA BAR1+0x800) → 0x84 (virtio, accès par l'espace de configuration, ignoré comme Linux) → 0x70 (notification, BAR4+0x3000, multiplicateur 4) → 0x60 (périphérique, BAR4+0x2000) → 0x50 (ISR, BAR4+0x1000) → 0x40 (commune, BAR4+0).

### Le noyau d'essai (au brouillon, hors dépôt)

Pour vérifier les points du plan qui ne dépendent d'aucun choix à valider, un noyau de 6f augmenté au brouillon (rien de commité) : il parcourt le bus (les 9 fonctions d'une machine avec un `pci-bridge`, la carte derrière le pont trouvée sur le bus 1), donne un vecteur à la demande (une IPI à soi-même arrive à son gestionnaire), programme la table MSI-X et la relit, met la carte virtio-net en service (fonctionnalités offertes 0x10130bf8024, négociées VERSION_1 \| EVENT_IDX \| STATUS \| MAC ; MAC 52:54:00:12:34:56 ; le lien), reçoit l'interruption de configuration quand on coupe puis rebranche le câble au moniteur (`set_link n0 off`, `on`), et échange des trames par deux files de 128 entrées :
- une sonde ARP (« qui a 10.0.2.2 ? », de 0.0.0.0) : réponse de **52:55:0a:00:02:02**, à notre MAC ;
- un DHCP DISCOVER fait comme celui d'`ipconfig.c` : **OFFER en diffusion** (IP et Ethernet, comme le dit `bootp.c:234` de libslirp), de 10.0.2.2:67, 10.0.2.15 offerte ; options 53, 54 (10.0.2.2), 1 (255.255.255.0), 3 (10.0.2.2), 6 (**10.0.2.3**), 51 (86 400 s) ; ni 26 (MTU) ni 15 ;
- EVENT_IDX : deux trames reçues, une interruption ; deux émises, une interruption.

### UDP et ping sous Linux (sur `lo`, `sondes/udp.c` et les sondes du relecteur)

| Cas | Linux 6.18 |
|---|---|
| `getsockname` avant `bind` | 0.0.0.0:0, longueur 16 |
| `bind` deux fois ; adresse qui n'est pas à nous ; port pris ; longueur 15 ; `sin_family` AF_UNIX ou 99 | EINVAL ; EADDRNOTAVAIL ; EADDRINUSE ; EINVAL ; **EAFNOSUPPORT** (AF_UNSPEC accepté avec 0.0.0.0 ; `__inet_bind`) |
| `send` sans destination ; `getpeername` non connecté | EDESTADDRREQ ; ENOTCONN |
| `sendto` d'une socket sans port | port éphémère dans `ip_local_port_range` (32768 à 60999), adresse locale laissée à 0.0.0.0 |
| `FIONREAD` | la taille du PREMIER datagramme en file (pas le total) |
| datagramme vide | permis ; `recv` rend 0 |
| `recv(..., 0, MSG_TRUNC)` | la vraie longueur, datagramme consommé |
| 65 508 octets ; 65 507 | EMSGSIZE (avec IP_RECVERR, une erreur « locale » en file aussi : errno 90, origine 1, `ee_info` = la MTU) ; envoyé (lo : MTU 65 536) |
| `sendto(255.255.255.255)` sans SO_BROADCAST | EACCES |
| connecté vers un port fermé | `send` réussit ; l'ICMP « port injoignable » revient ; `poll` → POLLOUT\|POLLERR ; le `recv` suivant → **ECONNREFUSED une fois**, puis EAGAIN ; un `send` → réussit, le suivant → ECONNREFUSED ; SO_ERROR = 111, puis effacé ; `recvmmsg` → ECONNREFUSED d'abord |
| connecté vers une machine muette (ARP sans réponse, 3,1 s) | sans IP_RECVERR : **rien** (« hôte injoignable » n'est pas une erreur fatale) ; avec IP_RECVERR (UDP non connecté, ping) : POLLERR et une entrée (errno 113, ICMP type 3 code 1, émetteur : NOTRE adresse) |
| `connect(AF_UNSPEC)` | déconnecte, et rend le port éphémère : `getsockname` → 0.0.0.0:0 |
| `shutdown` d'une socket non connectée | ENOTCONN, **mais les drapeaux sont posés** : SHUT_RD → `poll` POLLIN\|POLLOUT\|POLLRDHUP, un `recv` bloqué dans un autre fil rend 0 ; SHUT_WR → `sendto` EPIPE (sans SIGPIPE) ; `how` = 7 → EINVAL |
| `close` pendant qu'un autre fil attend dans `recv` | ne le réveille pas |
| non connecté, vers un port fermé | aucune erreur ; **avec IP_RECVERR** : POLLERR, `recvmsg(MSG_ERRQUEUE)` rend le datagramme d'origine, `msg_flags` = MSG_ERRQUEUE, un message SOL_IP/IP_RECVERR (`sock_extended_err` : errno 111, origine ICMP, type 3, code 3) ; un `recv` ordinaire → EAGAIN |
| `listen`, `accept` | EOPNOTSUPP |
| socket de ping (`SOCK_DGRAM`, `IPPROTO_ICMP`) | permise si le groupe est dans `ping_group_range` (sinon EACCES) ; l'identifiant de l'écho est remplacé par le « port » de la socket (`getsockname` le montre) ; la réponse se lit SANS en-tête IP, de 127.0.0.1:0 ; un type autre que l'écho, ou moins de 8 octets : EINVAL |
| `socket` : RAW ; DGRAM + IPPROTO_TCP ; SEQPACKET ; sorte 77 ; protocole 300 ou −1 ; 256 | EPERM (CAP_NET_RAW, après avoir trouvé l'entrée RAW) ; EPROTONOSUPPORT ; ESOCKTNOSUPPORT ; EINVAL ; EINVAL ; EPROTONOSUPPORT |
| `socketpair(AF_INET, SOCK_DGRAM)` | EOPNOTSUPP |
| SO_RCVBUF, SO_SNDBUF | 212 992 par défaut ; une demande bornée par `rmem_max`/`wmem_max` (212 992 sur une machine nue) puis doublée ; 2304 et 4608 au moins |
| `getsockopt` à un niveau inconnu ; `setsockopt` | EOPNOTSUPP ; ENOPROTOOPT |
| SO_RCVTIMEO | arrondi au tic supérieur ; `tv_usec` ≥ 10⁶ → EDOM ; longueur 8 → EINVAL |
| une socket vue comme fichier | `fstat` 0140777, taille 0, `st_blksize` 4096 ; `readlink` de fd/N → `socket:[N]` ; **`open` de /proc/self/fd/N → ENXIO** (O_PATH réussit) ; `read(s, b, 0)` → 0 sans attendre, `write(s, "", 0)` non connectée → EDESTADDRREQ ; F_GETFL O_RDWR\|O_NONBLOCK ; `fchmod` permis ; `ftruncate`, `fsync` → EINVAL ; un ioctl inconnu (TCGETS) → ENOTTY ; un appel de socket sur un autre fichier → ENOTSOCK |

### Linux lu

- `net/socket.c` (`__sys_socket`, `__sock_create`, `__sys_recvmmsg`, `__sys_sendmmsg`) : drapeaux autres que SOCK_CLOEXEC\|SOCK_NONBLOCK → EINVAL ; famille hors de 0..NPROTO → EAFNOSUPPORT ; sorte hors de 0..SOCK_MAX → EINVAL ; famille non inscrite → EAFNOSUPPORT ; `recvmmsg` rend d'abord l'erreur en attente et garde pour l'appel suivant une erreur venue après des datagrammes ; `sendmmsg` borné à 1024 messages, arrêté au premier envoi court.
- `net/ipv4/af_inet.c` (`inet_create`, `__inet_bind`, `inet_shutdown`) : protocole hors de 0..IPPROTO_MAX → EINVAL ; `inetsw[type]` vide → ESOCKTNOSUPPORT ; protocole qui ne correspond pas → EPROTONOSUPPORT ; l'entrée trouvée demande une capacité (RAW) → EPERM.
- `net/ipv4/ipconfig.c` : le client DHCP du noyau (`ip=dhcp`) : drapeaux à 0 (réponse en unicast permise), IP DF, TTL 64, 0.0.0.0 → 255.255.255.255 ; un hasard d'au plus 1 s tiré une fois, puis 2 s × 7/4 à chaque envoi jusqu'à 30 s ; options demandées 1, 3, 6, 12, 15, 17, 26, 40, 42 ; jusqu'à trois serveurs DNS ; **`/proc/net/pnp`** au format de `resolv.conf` (`#PROTO: DHCP`, `domain`, `nameserver`, `bootserver`), que la documentation de Linux propose de lier à `/etc/resolv.conf`. Pas de renouvellement du bail.
- `drivers/virtio/virtio_pci_modern_dev.c`, `virtio_ring.c`, `drivers/net/virtio_net.c`, `drivers/pci/msi/msi.c`, `drivers/pci/probe.c`, `arch/x86/pci/direct.c` : cités à leur commit.
- `net/core/neighbour.c`, `net/ipv4/arp.c` : les états des voisins, `mcast_probes` 3, `ucast_probes` 3, `retrans_time` 1 s, `base_reachable_time` 30 s (tiré entre la moitié et une fois et demie), `delay_first_probe_time` 5 s, `unres_qlen_bytes` 212 992 (en « taille vraie », les plus anciens jetés) ; un voisin en échec : pour chaque paquet de sa file, le verrou du voisin rendu, puis un **ICMP « hôte injoignable » envoyé à soi-même** (`neigh_invalidate` → `arp_error_report` → `ipv4_send_dest_unreach`).
- `net/ipv4/route.c` (`ip_route_input_slow`) : les « martiens » jetés à l'entrée (source multidiffusion ou diffusion ; source 0.0.0.0 sauf vers la diffusion limitée ; destination 0.0.0.0 ; 127.0.0.0/8 hors de `lo` ; une source qui est une de nos adresses, venue d'`eth0`). slirp en envoie : l'ICMP « port injoignable » de 10.0.2.2:9 porte la source 127.0.0.1 (libslirp, `ip_icmp.c:423`).
- `net/ipv4/udp.c`, `ping.c`, `icmp.c`, `ip_output.c`, `ip_input.c`, `ip_sockglue.c`, `net/core/sock.c`, `net/core/datagram.c`, `net/core/hotdata.c` : l'ordre des vérifications et leurs codes, la règle d'admission d'UDP (une file vide accepte toujours un datagramme), `icmp_err_convert` (fatal ou non), la limite globale des ICMP (lo compris) et celle par destination (lo exempté), `ip_select_ident_segs`, `netdev_max_backlog` 1000 ; cités au commit qui s'en sert.

---

## 3. En bref

À la fin de 6g :

- **Le bus PCI** est parcouru (le mécanisme 1, les ponts suivis comme `pci_scan_child_bus`), chaque fonction lue et ses BAR mesurées ; le décodage de l'espace de configuration est une bibliothèque testée sur l'hôte (`formats::pci`), avec les espaces capturés de QEMU.
- **Les vecteurs d'interruption se donnent à la demande** (la matrice de vecteurs de Linux), et **MSI-X** livre les interruptions d'un périphérique à l'APIC local, une par file.
- **virtio 1.x** (le transport PCI moderne, les files « split » avec EVENT_IDX) et **la carte virtio-net** : `eth0`, ses anneaux de réception et d'émission, le lien suivi par l'interruption de configuration. Le travail du réseau se fait dans **une tâche du noyau, `reseau`**, que réveillent les interruptions (le NAPI « threaded » de Linux).
- **Ethernet, IPv4 (et ses refus de Linux), la table de routage, l'interface de bouclage `lo`** ; **la configuration par DHCP au démarrage** (l'`ipconfig` de Linux) ; `/proc/net/pnp` (`/etc/resolv.conf` en est un lien), `/proc/net/route`, `/proc/net/dev`, `/proc/net/arp`.
- **ARP et la table des voisins**, avec les états de Linux.
- **Les sockets** : la couche commune (`struct socket`, les opérations d'une famille, l'inode de sockfs, les deux verrous de Linux), **UDP** comme Linux, et **ICMP** : réponses à l'écho, erreurs livrées aux sockets (ECONNREFUSED, IP_RECVERR et sa file d'erreurs), et les **sockets de ping** des utilisateurs.
- **Le DNS par la glibc**, vérifié sans Internet (un serveur DNS dans le programme de test) et avec (`api.anthropic.com` par slirp).
- Une nouvelle bibliothèque testée sur l'hôte, **`reseau/`**, comme `zones/` et `fichiers/` : les tables et les machines à états de la pile (routes, client DHCP, voisins, ports), sans matériel ; et les formats des en-têtes dans `formats::reseau`.

**Les jalons** : `/bin/passerelle` (nouveau) pingue la passerelle 10.0.2.2 et résout `api.anthropic.com` ; `linux/reseau.c` donne les mêmes lignes « ok » sur l'hôte et chez nous (UDP, ping et le DNS de la glibc, sur `lo`) ; et `claude -p bonjour` va jusqu'à la connexion TCP : « API Error: Connection refused … (ECONNREFUSED) ». `claude --version` passe toujours.

---

## 4. Les points à challenger : verdicts

| Point | Verdict |
|---|---|
| Machine `pc` (i440FX, PCI) ou `q35` (PCIe, ECAM) ? | **`pc`, comme jusqu'ici.** Changer de machine changerait les tables ACPI capturées (6e), le routage de l'IO-APIC, le disque. Le mécanisme 1 (0xCF8/0xCFC) est le seul qu'ait l'i440FX ; il suffit à virtio (ses capacités sont dans les 256 premiers octets). ECAM (la table MCFG, l'espace étendu de 4 Kio) viendra avec le vrai matériel : dans « Reste à faire ». |
| Parcourir les 256 bus à l'aveugle, ou suivre les ponts ? | **Suivre les ponts** (Linux, `pci_scan_child_bus` : tout un bus, puis chaque pont), en gardant les numéros de bus et les BAR que le micrologiciel a attribués (ce que fait Linux sur PC, sauf `pci=assign-busses`). Vérifié par un scénario : la carte derrière un `pci-bridge`. |
| MSI-X seulement, ou aussi INTx (le fil d'interruption partagé) ? | **MSI-X seulement.** Sur un vrai PC, trouver la ligne d'IRQ d'un INTx demande la table `_PRT` de l'ACPI, en AML : un interpréteur entier. MSI-X n'en a pas besoin, et virtio-pci donne une interruption par file. Sans MSI-X (le 8259 de repli, `vectors=0`), la carte reste éteinte et le noyau le dit ; le reste démarre. |
| Ports d'E/S de virtio 0.9 (« legacy »), ou le transport moderne ? | **Le moderne (virtio 1.x, capacités PCI).** L'interface d'avant 1.0 est dépréciée, sans négociation au-delà du bit 31 ni MSI-X propre. On accepte l'identifiant transitionnel (0x1000) et le moderne (0x1041), comme Linux. |
| Files « split » ou « packed » (virtio 1.1) ? | **Split**, avec **EVENT_IDX** (ce que négocie Linux : une rafale de paquets, une interruption ; mesuré). Packed n'est offert par QEMU que sur demande (`packed=on`) ; split est universel, et servira tel quel à virtio-blk (6l). |
| Faire le travail du réseau dans l'interruption, dans un « softirq », ou dans une tâche ? | **Une tâche du noyau, `reseau`** : le NAPI « threaded » de Linux (5.12). L'interruption ne fait que couper les suivantes de sa file et réveiller la tâche, qui vide l'anneau par lots de 64 (le budget de NAPI), livre aux sockets, remplit l'anneau, puis rallume l'interruption et revérifie (sans réveil perdu). Écartés : tout dans l'interruption (la pile entière interruptions coupées, chaque verrou en `Verrou`) ; un softirq (un mécanisme de plus, à la sortie des interruptions, avec son repli en tâche, ksoftirqd : la tâche seule suffit). |
| Recevoir sans copie, ou copier ? | **Copier** chaque trame dans un paquet du tas (le « copybreak » de nombreux pilotes de Linux), le tampon rendu aussitôt à l'anneau. Le zéro-copie demande un recyclage des pages tenues par les files des sockets (le `page_pool` de Linux) ; à 1500 octets, la copie ne se mesurera pas. Même chose à l'émission : le paquet est copié dans une case DMA de l'anneau, rendue à la fin de l'émission. |
| Les sommes de contrôle et la segmentation par la carte ? | **Non : tout en logiciel.** On ne négocie que VERSION_1, MAC, STATUS et EVENT_IDX ; jamais une offre GUEST_* (la carte nous donnerait des paquets de 64 Kio). |
| Configurer le réseau : en dur pour QEMU, par un client DHCP en espace utilisateur, ou par le noyau ? | **Par le noyau, au démarrage** (l'`ipconfig` de Linux, `ip=dhcp`) : un client DHCP de programme demande des sockets brutes et netlink pour poser l'adresse, que nous n'avons pas ; une configuration en dur ne marcherait que dans slirp. Le lanceur attend la fin du DHCP avant `/etc/demarrage`, comme Linux attend `ip_auto_config`. Le DNS reçu va dans `/proc/net/pnp`, et l'archive fait de `/etc/resolv.conf` un lien vers lui, comme le propose la documentation de Linux. |
| Où écrire la logique de la pile ? (choix de conception) | **Les formats des en-têtes dans `formats::reseau`** (sans `alloc`, comme le reste de `formats` : ce qui vient du dehors), **les tables et les machines à états dans une bibliothèque `reseau/`** (`no_std` + `alloc`, sans `unsafe`), testées sur l'hôte comme `zones/` et `fichiers/` : la table de routage, le client DHCP, la table des voisins, la table des ports (bind, ports éphémères, choix de la socket qui reçoit). Le temps et le hasard leur sont donnés en argument : un test rejoue en une milliseconde 45 s de la vie d'un voisin, ce que slirp, qui répond toujours tout de suite, ne montrera jamais. Le noyau garde ce qui touche le matériel, les verrous, les attentes et les copies vers les programmes. Écarté : tout dans le noyau, comme Linux (les règles des voisins et des ports ne se vérifieraient que par ce que QEMU veut bien provoquer). |
| Un cache ARP simple, ou les états des voisins de Linux ? | **Les états de Linux** (INCOMPLETE, REACHABLE, STALE, DELAY, PROBE, FAILED), avec leurs délais. Une table de taille fixe, faite au démarrage (le `gc_thresh3` de Linux ; ici 64) : « mémoire rendue » ne doit pas changer parce qu'un programme a parlé à une nouvelle machine. |
| Fragmenter et réassembler, dès 6g ? | **Non : un datagramme plus grand que la MTU du chemin rend EMSGSIZE** (ce que fait Linux avec IP_PMTUDISC_DO), et un fragment reçu est jeté, compté. Le DNS sans EDNS tient en 512 octets, TCP (6h) ne fragmente pas (DF et la découverte de la MTU). Le réassemblage (ses délais de 30 s, sa limite de mémoire) va dans « Reste à faire » : un écart écrit. Sur `lo` (MTU 65 536), rien ne change. |
| Quelle erreur pour `SOCK_STREAM` avant TCP ? | **ESOCKTNOSUPPORT**, celle de `inet_create` quand la sorte n'a pas de protocole : `claude -p` la prend pour une connexion refusée (mesuré, section 1). AF_UNIX, AF_INET6, AF_NETLINK, AF_PACKET : EAFNOSUPPORT, comme un Linux compilé sans eux (6h ajoute AF_UNIX et TCP). Une entrée RAW est inscrite pour rendre EPERM comme Linux (aucun de nos programmes n'a CAP_NET_RAW). |
| `ping_group_range` : la valeur de Linux (« 1 0 » : personne) ou « 0 2147483647 » ? | **0 2147483647** (celle de Fedora, d'Arch, de Docker et du `50-default.conf` de systemd ; Debian et Ubuntu donnent plutôt à `ping` la capacité CAP_NET_RAW) : nous n'avons pas de capacités de fichier, et sans elle aucun programme ne pourrait pinguer. Gardé dans `/proc/sys/net/ipv4/ping_group_range`, en lecture seule. Les tests sur l'hôte lisent la valeur de l'hôte et sautent le ping s'il n'y est pas permis (la CI : « 1 0 »). |
| Le détecteur d'interblocage de 6e (constat 1) ? | **Il épargne les attentes du réseau** : tant qu'une attente est inscrite dans la file d'une socket (directement, par `poll` ou par un élément d'epoll) et qu'une interface autre que `lo` a son lien, une trame peut encore réveiller quelqu'un : il ne tue personne. Sans attente sur une socket, il reste tel qu'en 6e (`futex-sans-fin` et `eventfd-bloque` sont toujours tués, même avec une carte). |
| Les tests du DNS dépendent d'Internet ? | **Seulement pour le relais de slirp et le nom de l'API.** Le chemin de la glibc se vérifie sans Internet ni root, sur l'hôte comme chez nous : `reseau.c` sert le DNS sur 127.0.0.1 (port éphémère) et y dirige la glibc par `_res` (une sonde du relecteur le prouve). `passerelle.c` garde ce qui demande slirp et le résolveur de l'hôte. |

---

## 5. Conception

### Le bus PCI (`formats::pci`, `noyau/src/pci.rs`)

- `formats::pci` décode, sans rien toucher : l'en-tête (identifiants, classe, type 0 ou 1, multifonction, les numéros de bus d'un pont), une BAR à partir de sa valeur et de sa mesure (E/S sur 16 bits comme `IO_SPACE_LIMIT`, mémoire 32 ou 64 bits, « prefetchable », taille), la liste des capacités (au plus 48 maillons, le `PCI_FIND_CAP_TTL` de Linux, pointeur arrondi à 4, fin sur un pointeur dans l'en-tête ou un numéro 0xFF), la capacité MSI-X, les capacités de virtio (longueur vérifiée pour leur type). Testé sur l'hôte avec les espaces de configuration de QEMU (le pont hôte, l'ISA, l'IDE, l'ACPI, la VGA, virtio-net, virtio-blk, un pci-bridge et la carte derrière lui), capturés par un `capturer.sh` qui passe par le moniteur (`o /w 0xcf8`, `i /w 0xcfc`), comme celui des tables ACPI ; plus des espaces abîmés à la main et 200 000 mutations. (Fait au brouillon : 6 tests passent.)
- `noyau/src/pci.rs` : les accès de 8, 16 et 32 bits par 0xCF8/0xCFC (`pci_conf1_read` : le port de donnée plus la position dans le mot ; jamais une lecture-modification-écriture de 32 bits de COMMAND, qui effacerait les bits « écrire 1 pour effacer » de STATUS), sous un `Verrou` ; le parcours depuis le bus 0, chaque bus en entier puis chaque pont ; les fonctions 1 à 7 seulement si la 0 se dit multifonction ; la mesure des BAR décodage coupé, **toute la mesure d'une fonction sous le même verrou** (« No printks while decoding is disabled! » de `probe.c` : couper la VGA coupe aussi son écran), la liste affichée après ; la table des fonctions trouvées (256 au plus, faite au démarrage). `activer_maitrise` (le `pci_set_master` de Linux), au commit 3.

### Les vecteurs à la demande, et MSI-X (`irq.rs`, `msix.rs`)

- Une **carte des vecteurs libres** de 0x40 à 0xEB (le `irq_matrix` de Linux, pour un seul processeur : le premier libre), et une **table des gestionnaires par vecteur** (le `vector_irq`) : une fonction et son argument, deux atomiques lus sans verrou dans l'interruption (la fonction écrite en dernier, effacée en premier). `irq::gerer` y cherche les vecteurs inconnus des contrôleurs, puis fait l'EOI de l'APIC.
- MSI-X dans l'ordre de `msix_capability_init` : ENABLE \| MASKALL en une écriture du contrôle ; la table projetée par `ioremap` ; INTx coupé ; chaque entrée masquée ; MASKALL retiré ; puis chaque entrée programmée (adresse 0xFEE0_0000 \| (APIC id << 12), mode physique, sans redirection ; donnée = le vecteur, livraison fixe, front), relue, et démarquée quand son gestionnaire est posé (et remasquée avant de l'effacer). Des mots de 32 bits seulement. Sans APIC (`acpi=off`) : pas de MSI-X.

### virtio (`virtio.rs`, `virtqueue.rs`)

- La maîtrise du bus allumée d'abord (sans elle, QEMU ne lit pas les files, n'envoie aucune MSI-X, et une écriture de COMMAND retire DRIVER_OK) ; les structures trouvées par les capacités (la première de chaque sorte dans une BAR de mémoire), projetées ; la poignée de main de la spécification 1.x (remise à zéro et attente de relire 0, ACKNOWLEDGE, DRIVER, les fonctionnalités par mots de 32 bits, FEATURES_OK relu, les files et leurs vecteurs relus, DRIVER_OK ; FAILED à la moindre erreur) ; la zone du périphérique lue d'une seule « génération ». (Fait au brouillon.)
- Une file « split » : descripteurs dans une page, les deux anneaux dans une autre, des pages du buddy (contiguës, pas d'IOMMU) ; une liste des libres ; un jeton par tête de chaîne ; EVENT_IDX. **Les barrières** : `compiler_fence` entre un descripteur, son entrée dans avail et l'index (le `virtio_wmb`, une barrière du compilateur sur x86), entre la lecture de l'index used et ses entrées (`virtio_rmb`) ; **un vrai `fence(SeqCst)`** (le `virtio_mb`) entre l'écriture de l'index avail et la lecture d'`avail_event` (`virtqueue_kick_prepare_split`), et entre l'écriture d'`used_event` et la relecture de l'index used (`virtqueue_enable_cb`) : sur x86, une lecture peut doubler une écriture plus ancienne. Une tête rendue impossible par le périphérique est ignorée et dite.

### Les interfaces et la tâche `reseau` (`reseau/interface.rs`, `reseau/tache.rs` du noyau)

- Une **interface** (la `net_device`) : nom (`lo`, `eth0`), index, MAC, MTU, drapeaux, lien, compteurs de `/proc/net/dev` (chaque trame de l'anneau, avant tout tri), ses opérations : émettre une trame, son `poll`. Deux au plus en 6g, dans une table fixe.
- La tâche `reseau` boucle : le `poll` de chaque interface signalée (64 trames au plus), la file d'entrée de `lo` (bornée à 1000 paquets, `netdev_max_backlog`, jetés et comptés au-delà), les échéances (voisins, DHCP) ; puis elle dort jusqu'à la prochaine échéance ou un réveil. Une interruption pendant le `poll` ne se perd pas (« à refaire » posé avant de rallumer, l'anneau revérifié après).
- **L'émission dans le contexte de qui envoie** (`dev_queue_xmit`) : la route, le voisin, la trame dans l'anneau sous le `Verrou` de la file d'émission ; anneau plein : la petite file (`txqueuelen` 1000), vidée par la tâche ; pleine : jetée, comptée.
- **Le repos du réseau** (`reseau::au_repos`) : aucune file non vide, la tâche endormie. Le lanceur l'attend (une seconde au plus) avant de mesurer « mémoire rendue » ; et un compteur des octets de paquets vivants est affiché dans un ECHEC, pour qu'un écart dise tout de suite s'il vient du réseau.

### Les paquets (`noyau/src/reseau/paquet.rs`)

Un paquet (le `sk_buff`) : un tampon du tas alloué faillible (`try_reserve` : un paquet venu du dehors ne doit jamais faire paniquer le noyau), une marge devant pour les en-têtes (64 octets), le début et la fin des données, l'interface d'arrivée, et ce qu'un étage laisse au suivant. Sa **taille vraie** (le `truesize` de Linux, que comptent les files des sockets et des voisins) : la taille du bloc du tas, plus 576 octets (le `sk_buff` et la `skb_shared_info` de Linux).

### Ethernet, IPv4, routes, `lo` (`formats::reseau`, `reseau::routes`, le noyau)

- `formats::reseau` : lire et écrire les en-têtes Ethernet, ARP, IPv4, UDP, ICMP et les options DHCP, et les sommes de contrôle ; chaque longueur bornée par ce qui a été reçu. Testé sur l'hôte avec les trames reçues de slirp (capturées par le noyau d'essai : la réponse ARP, l'offre DHCP, une réponse DNS) et des mutations.
- Ethernet : trames pour notre MAC ou la diffusion ; types 0x0800 et 0x0806 ; le reste compté et jeté.
- IPv4 en entrée, dans l'ordre d'`ip_rcv_core` puis d'`ip_route_input_slow` : version, IHL, longueur, somme ; puis **les martiens** (section 2), comptés sans les afficher ; destination à nous (nos adresses, la diffusion, celle du sous-réseau) ; un fragment jeté (compté) ; les options sautées. Puis ICMP ou UDP (sinon « protocole injoignable », au commit 8).
- IPv4 en sortie : la route (le plus long préfixe), l'adresse source, TTL 64 (ou celui de la socket), DF pour ce qui tient dans la MTU (IP_PMTUDISC_WANT ; au-delà EMSGSIZE, l'écart), l'identifiant (un compteur par socket connectée, tiré au `connect` ; 0 pour IP_PMTUDISC_DO ; sinon un compteur tiré au démarrage, là où Linux hache la destination : écart écrit), la somme.
- `reseau::routes` : les routes locales (nos adresses, 127.0.0.0/8 par `lo`), le sous-réseau, la route par défaut. `/proc/net/route` ne montre que la table principale (défaut et sous-réseau, pas les locales), en lignes de 127 colonnes comme `fib_trie.c`.
- `lo` : 127.0.0.1/8, MTU 65 536 ; émettre = la file d'entrée de la tâche `reseau` (le `netif_rx` de Linux : pas de récursion).

### DHCP au démarrage (`reseau::dhcp`, `/proc/net/pnp`)

- Une machine à états (INIT, SELECTING, REQUESTING, BOUND, échec) qui reçoit des trames et l'heure, et rend des trames à envoyer et la prochaine échéance ; DISCOVER, OFFER, REQUEST, ACK (RFC 2131) comme `ipconfig.c` ; les réponses acceptées en diffusion ou en unicast, sur le port 68, avant que l'interface ait une adresse (branché avant le tri des destinations d'IPv4, comme `ic_bootp_recv`). Testée sur l'hôte avec l'offre capturée de slirp.
- Délais de Linux, mais **trois essais au plus** : 11,6 à 17,4 s sans serveur (le hasard tiré une fois), puis « pas de reponse DHCP » : l'interface reste sans adresse et le démarrage continue. Sous slirp : quelques millisecondes.
- Résultat posé sur `eth0` (adresse, masque, routes, jusqu'à trois DNS), affiché sans la durée dans la partie attendue (« [reseau] eth0 : 10.0.2.15/24, passerelle 10.0.2.2, DNS 10.0.2.3 » puis « (DHCP, N ms) »). Pas de renouvellement du bail (« Reste à faire »).
- `/proc/net` est un lien vers `self/net` ; `/proc/<pid>/net/{pnp,route,dev,arp}` fabriqués à la lecture (la machinerie de 6f). L'archive porte `/etc/resolv.conf` → `/proc/net/pnp`, `/etc/hosts` (localhost) et `/etc/nsswitch.conf` (`hosts: files dns`, ce que livre une distribution ; sans lui, la glibc demanderait d'abord le DNS, même pour `localhost`).

### ARP (`reseau::voisins`, `arp.rs` du noyau)

- La table (64 entrées, faites au démarrage) : adresse, MAC, état, échéance, essais, la file des paquets en attente (212 992 octets de taille vraie, les plus anciens jetés).
- Les transitions de `neighbour.c`, dans `reseau::voisins` (testées sur l'hôte avec une horloge simulée, chaque délai de Linux) : INCOMPLETE et ses 3 requêtes en diffusion, une par seconde ; REACHABLE pour un temps tiré entre 15 et 45 s ; STALE ; DELAY (5 s) ; PROBE (3 requêtes unicast) ; FAILED. MSG_CONFIRM d'un envoi garde le voisin REACHABLE (`dst_confirm_neigh`). Une requête pour notre adresse est répondue et apprend l'émetteur (STALE). Table pleine : la plus ancienne entrée qui n'attend rien est reprise.
- FAILED : au commit 6, la file est jetée (comptée) ; au commit 8, pour chaque paquet, **verrou des voisins rendu**, un ICMP « hôte injoignable » de nous vers nous par `lo`, qui suit le chemin de toute erreur ICMP (aucun verrou de socket pris sous celui des voisins, et les règles d'`icmp_err_convert` s'appliquent d'elles-mêmes).
- `/proc/net/arp` au format de Linux.

### Les sockets (`noyau/src/reseau/socket.rs`, `appels_reseau.rs`) — choix de conception

- Deux étages, comme Linux : la **socket** (la `struct socket` : état, famille, sorte, drapeaux) derrière un fichier ouvert de sorte `Socket` (`Prive::Socket`) ; et ses **opérations**, par famille et sorte (les `proto_ops`), un `enum` des protocoles de 6g (UDP, ping, et RAW qui ne sert qu'à rendre EPERM) ; TCP et AF_UNIX y ajouteront une ligne (6h). Écartés : un objet par protocole sans couche commune (chaque appel refaisait les vérifications communes, et `read`/`write`/`poll` ne sauraient pas à qui parler) ; des traits `dyn` (une `Box<dyn>` ne s'alloue pas faillible, et un `enum` se lit mieux pour une poignée de protocoles).
- **Les deux verrous de Linux** : un `Verrou` pour ce que touche la tâche `reseau` (la file de réception, la file d'erreurs, `sk_err`, les drapeaux d'arrêt), pris APRÈS celui de la table des ports ; un `Mutex` (le `lock_sock`) pour les appels du programme (bind, connect, sendmsg, recvmsg, setsockopt), que la tâche `reseau` ne prend jamais. `recvmsg` attend sans aucun verrou (la file d'attente de la socket), puis prend le `Mutex` pour retirer le datagramme, ou le lire en le laissant (MSG_PEEK), et le copier : deux fils qui lisent la même socket ne se marchent pas dessus. TCP (6h) y ajoutera le « backlog » de Linux (ce que la réception trouve pendant que le `Mutex` est tenu).
- L'inode : dans le tmpfs, sans nom, S_IFSOCK 0777 ; le fichier comme le tableau de la section 2 (ENXIO pour une réouverture par `/proc/self/fd/N` : la machinerie des liens magiques de 6f refuse une socket au lieu de la rouvrir) ; `sonder` pour poll et epoll (POLLIN, POLLOUT, POLLERR, POLLHUP, POLLRDHUP).
- Le dernier `close` se fait sous le `Verrou` des fichiers (`vfs.rs`) : la libération d'une socket UDP n'y prend que le `Verrou` de la table des ports (l'ordre : fichiers → ports, jamais l'inverse), et ne dort pas. Pour TCP (6h), dont le `close` envoie FIN et peut attendre, la libération différée de Linux (`__fput` remis à la sortie de l'appel) : écrit pour 6h.
- Les appels, dans l'ordre de `net/socket.c` : socket (41), socketpair (53), bind (49), connect (42), listen (50) et accept/accept4 (43, 288 : EOPNOTSUPP), getsockname (51), getpeername (52), sendto (44), recvfrom (45), sendmsg (46), recvmsg (47), sendmmsg (307), recvmmsg (299), shutdown (48 ; les drapeaux posés même quand il rend ENOTCONN), setsockopt (54), getsockopt (55). Les adresses copiées comme `move_addr_to_kernel` / `move_addr_to_user` (128 octets au plus).
- Les options : SOL_SOCKET : SO_TYPE, SO_PROTOCOL, SO_DOMAIN, SO_ERROR (lu et effacé), SO_REUSEADDR, SO_REUSEPORT, SO_BROADCAST, SO_RCVBUF et SO_SNDBUF (bornés par les `rmem_max`/`wmem_max` de Linux, 212 992, puis doublés ; 2304 et 4608 au moins), SO_RCVTIMEO et SO_SNDTIMEO (les deux formats, arrondis au tic de 1 ms au-dessus, EDOM), SO_KEEPALIVE, SO_PRIORITY (au-delà de 6 : EPERM), SO_LINGER, SO_ACCEPTCONN (0), SO_RCVLOWAT (0 se relit 1) ; SOL_IP : IP_TOS, IP_TTL (0 et 256 : EINVAL, −1 : le défaut 64), IP_RECVERR, IP_MTU_DISCOVER, IP_PKTINFO. Une option inconnue : ENOPROTOOPT ; `getsockopt` à un niveau inconnu : EOPNOTSUPP ; SOL_UDP (UDP_CORK, UDP_SEGMENT…), la multidiffusion, IP_OPTIONS : ENOPROTOOPT, écart écrit. Une longueur de `getsockopt` courte tronque, négative EINVAL.
- Attendre : sommeil interruptible ; un signal → ERESTARTSYS, ou EINTR avec un délai SO_RCVTIMEO (`sock_intr_errno`) ; délai échu → EAGAIN.
- **Le détecteur d'interblocage** (attente.rs) : un compteur des attentes inscrites dans les files des sockets ; s'il n'est pas nul et qu'une interface autre que `lo` a son lien, le détecteur ne tue personne (section 4).

### UDP (`reseau::ports`, `noyau/src/reseau/udp.rs`)

- `reseau::ports` (testé sur l'hôte, des règles une par cas puis des opérations au hasard contre un modèle naïf) : la table par port local (256 seaux, faite au démarrage), les règles de `udp_lib_get_port` (EADDRINUSE sauf SO_REUSEADDR des deux côtés ou SO_REUSEPORT du même utilisateur ; un port < 1024 : EACCES, `ip_unprivileged_port_start` = 1024), le port éphémère comme Linux (un départ au hasard, puis un pas impair et aléatoire, multiple de la taille de la table : des ports imprévisibles), le choix de la socket qui reçoit (le `compute_score` de Linux : connectée, liée à l'adresse, liée à 0.0.0.0) ; les sockets de ping ont leur propre table d'identifiants.
- `bind` et `connect` dans l'ordre d'`__inet_bind` et d'`ip4_datagram_connect` ; AF_UNSPEC déconnecte et rend le port éphémère.
- L'envoi : `udp_sendmsg` (EDESTADDRREQ, EMSGSIZE au-delà de 65 507 ou de la MTU — avec IP_RECVERR, l'erreur locale en file —, EACCES pour une diffusion sans SO_BROADCAST, EPIPE après SHUT_WR, la somme, MSG_DONTWAIT, MSG_NOSIGNAL, MSG_CONFIRM).
- La réception : `udp_rcv` (somme vérifiée, 0 permis), la socket choisie par `reseau::ports`, la règle d'admission d'`__udp_enqueue_schedule_skb` (une file vide accepte toujours ; sinon la taille vraie contre SO_RCVBUF ; jeté et compté sinon), la file réveillée avec POLLIN. Une diffusion va à chaque socket du port.
- `recvmsg` (MSG_PEEK, MSG_TRUNC, MSG_DONTWAIT, MSG_ERRQUEUE, MSG_CMSG_CLOEXEC, `msg_name`, `msg_flags`, IP_PKTINFO) ; `sendmmsg` et `recvmmsg` avec les règles de `net/socket.c` (section 2).

### ICMP et les sockets de ping (`noyau/src/reseau/icmp.rs`, `ping.rs`)

- Réponse à l'écho (vers nous-mêmes par `lo` aussi ; jamais à un écho en diffusion, `icmp_echo_ignore_broadcasts`) ; « port injoignable » pour un datagramme UDP sans socket (jamais pour une diffusion), « protocole injoignable » ; la limite globale de Linux (1000 par seconde, rafale de 50) pour les types 3, 4, 11, 12, `lo` compris ; la limite par destination (une table d'`inet_peer`) : écart écrit.
- Une erreur ICMP reçue est rendue à la socket qui a envoyé le datagramme d'origine (trouvée par l'en-tête recopié) : `sk_err` si la socket a IP_RECVERR, ou si elle est connectée **et que l'erreur est fatale** (`icmp_err_convert` : « port injoignable » oui, « hôte injoignable » non) ; avec IP_RECVERR, aussi la **file d'erreurs** (le datagramme d'origine et son `sock_extended_err`, lus par MSG_ERRQUEUE, qui remet `sk_err` à l'erreur suivante). POLLERR tant que l'une ou l'autre n'est pas vide.
- Les sockets de ping (`net/ipv4/ping.c`) : `SOCK_DGRAM` + `IPPROTO_ICMP` si le groupe de l'appelant est dans `ping_group_range` (sinon EACCES) ; seul l'écho (type 8, code 0) s'envoie ; l'identifiant remplacé par celui de la socket ; la réponse rendue sans en-tête IP.

### Côté WebAssembly

Rien en 6g : WASI n'a de sockets que pré-ouvertes (`sock_recv`, `sock_send`), à venir avec TCP (6h), comme le prévoit le découpage.

---

## 6. Les commits

Dossier `06g-reseau/`, copie de `06f-signaux/` faite dans le commit 1. Chacun vérifié dans QEMU (`verifier.sh`, `make tests-hote`, `make tests-qemu` complet, `claude-p` compris), le noyau sans avertissement. **Chaque machine de l'étape a sa carte** : une variable `QEMU_RESEAU` (`-netdev user,id=n0 -device virtio-net-pci,netdev=n0`) ajoutée à `QEMU_OPTIONS`, `QEMU_TEST` et `QEMU_PROGRAMMES` ; un scénario qui veut une autre carte la remplace.

| # | Sujet | Contenu | Ce que montre QEMU |
|---|---|---|---|
| 0 | `Projet : /proc/<pid>/maps, la decision du 1er novembre` | HISTORIQUE.md : la question ouverte de 6f tranchée avec David (garder la vraie mémoire du processus tant qu'il vit : un écart voulu, déjà écrit dans « Reste à faire ») ; « Questions ouvertes » redevient « Aucune pour l'instant ». | (documentation) |
| 1 | `Etape 06g : le bus PCI` | Copie de 6f ; `formats::pci`, ses tests et `capturer.sh` ; `pci.rs` ; `QEMU_RESEAU` ; la liste au démarrage (une fonction sans pilote dite « sans pilote »). | « [pci] 00:03.0 1af4:1000 Ethernet, BAR0 ports 0xc080 (32), BAR1 0xfeb91000 (4 Kio), BAR4 0xfe000000 (16 Kio, 64 bits, prefetchable). » (les adresses seulement dans `attendu.txt` de la machine de l'étape) ; `make tests-qemu` : une carte derrière un `pci-bridge` trouvée sur le bus 1. |
| 2 | `Etape 06g : les vecteurs d'interruption a la demande, et MSI-X` (choix de conception) | La carte des vecteurs, la table des gestionnaires ; `msix.rs` ; l'IPI à soi-même de l'APIC. | Au démarrage : un vecteur donné, une IPI à soi-même arrive à son gestionnaire, le vecteur rendu : ok ; la table MSI-X de virtio-net programmée et relue : ok. `acpi=off` : « pas d'APIC local : pas de MSI-X ». |
| 3 | `Etape 06g : virtio, le transport PCI moderne` | `pci::activer_maitrise` ; `virtio.rs` ; virtio-net sondé (MAC, lien), son vecteur de configuration. | « [virtio] 00:03.0 : reseau, fonctionnalites VERSION_1 MAC STATUS EVENT_IDX » ; `make tests-qemu` : `set_link n0 off` puis `on` → « eth0 : lien coupe », « eth0 : lien actif » (toute la chaîne, MSI-X et maîtrise du bus comprises) ; `vectors=0` → la carte reste éteinte, et le dit. |
| 4 | `Etape 06g : les files de virtio, la carte reseau et la tache reseau` (choix de conception) | `virtqueue.rs`, les interfaces, la tâche `reseau` et le NAPI, virtio-net : anneaux, une MSI-X par file, la petite file d'émission. | Au démarrage : une sonde ARP faite à la main (« qui a 10.0.2.2 ? », de 0.0.0.0) part, la réponse de 52:55:0a:00:02:02 revient (interruption, réveil de la tâche) : ok. |
| 5 | `Etape 06g : Ethernet, IPv4, et la configuration par DHCP` (choix de conception : `ipconfig`, et la bibliothèque `reseau/`) | `formats::reseau` (Ethernet, IPv4, UDP, DHCP) ; la bibliothèque `reseau/` (routes, DHCP) et ses tests ; paquets, Ethernet, IPv4 et ses martiens, `lo` (adresse et routes ; l'émission au 7), `/proc/net` (pnp, route, dev) ; l'archive : `/etc/resolv.conf` → `/proc/net/pnp`, `/etc/hosts`, `/etc/nsswitch.conf`. | « [reseau] eth0 : 10.0.2.15/24, passerelle 10.0.2.2, DNS 10.0.2.3 » ; `linux/passerelle.c` (nouveau, QEMU seulement : il connaît les adresses de slirp) compare `/proc/net/route` octet pour octet à ce qu'écrirait Linux, et lit `/etc/resolv.conf` ; `make tests-qemu` : sans serveur DHCP (`-netdev hubport`, sans port à réserver) → « pas de reponse DHCP », le démarrage continue. |
| 6 | `Etape 06g : ARP, les voisins` | `formats::reseau` (ARP), `reseau::voisins` et ses tests (horloge simulée), `arp.rs`, `/proc/net/arp`. | Au démarrage : la passerelle résolue, 52:55:0a:00:02:02. Dans le noyau des tests seulement : une adresse muette (10.0.2.99) → FAILED en 3 s, son paquet jeté. |
| 7 | `Etape 06g : les sockets, et UDP` (choix de conception : la couche commune et ses deux verrous) | `socket.rs`, `appels_reseau.rs`, `udp.rs`, `reseau::ports` et ses tests, l'émission par `lo` et sa file bornée, sockfs, poll et epoll, le détecteur d'interblocage, `reseau::au_repos` ; `make trace` connaît les appels ; **`claude-p-attendu.txt` mis à jour** (le DNS marche dès ce commit). | `linux/reseau.c` (nouveau, sur l'hôte et chez nous) : chaque ligne UDP de la section 2 qui ne dépend ni d'ICMP ni de TCP ; deux fils qui s'échangent 10 000 datagrammes en aller-retour ; un `recv` bloqué réveillé par un datagramme d'un autre fil, par un `shutdown`, interrompu par un signal (EINTR, et repris avec SA_RESTART), SO_RCVTIMEO (100 ms) ; epoll sur une socket ; SO_RCVBUF minimal (une file vide accepte 65 507 octets, un deuxième datagramme est jeté, rien n'est mélangé) ; la socket vue comme fichier. `passerelle.c` : un datagramme vers 10.0.2.2:9 part (compteurs de `/proc/net/dev`), la passerelle dans `/proc/net/arp`. **`make claude-p`** : « API Error: Connection refused … (ECONNREFUSED) », sa durée mesurée sous TCG. |
| 8 | `Etape 06g : ICMP, ses erreurs, et les sockets de ping` | `icmp.rs`, `ping.rs`, la file d'erreurs et l'erreur locale, l'ICMP à soi-même des voisins en échec, l'entrée RAW. | `reseau.c` : les lignes ICMP de la section 2 (ECONNREFUSED, `recvmmsg`, IP_RECVERR et MSG_ERRQUEUE, EMSGSIZE local, ping de 127.0.0.1 et ses refus — sautés sur un hôte qui ne permet pas le ping). `passerelle.c` : **ping de 10.0.2.2** par un `recv` sans délai (le cas qui mordrait le détecteur d'interblocage : la tâche `reseau` sans échéance) ; 10.0.2.2:9 connecté → l'ICMP de source 127.0.0.1 de slirp jeté (aucune erreur, comme Linux). Noyau des tests : 10.0.2.99 → la socket connectée sans IP_RECVERR ne voit rien, les deux autres EHOSTUNREACH. |
| 9 | `Etape 06g : le DNS, par la glibc` | (rien dans le noyau, sauf ce que la mesure aura montré) ; les tests. | `reseau.c` : `getaddrinfo` par un serveur DNS du programme (`_res`, 127.0.0.1, port éphémère), y compris une réponse au mauvais identifiant (ignorée) et une réponse tronquée ; `passerelle.c` : « api.anthropic.com : adresse trouvee : ok » (sans l'afficher), `localhost` par `/etc/hosts`, `nexistepas-claude-os.anthropic.com` → EAI_NONAME (pas un domaine réservé de la RFC 6761, que le résolveur de la CI traite à part) ; `make tests-qemu` sans carte (`-nic none`) : EAI_AGAIN rendu vite (le 127.0.0.1 par défaut de la glibc, l'ICMP de `lo`). |

Puis `Outillage : les pieges de 6g` (le skill fin-d-etape) et `Projet : etape 06g terminee` (CLAUDE.md, HISTORIQUE.md), après la relecture de fin d'étape.

**Les délais** : le démarrage ordinaire gagne le DHCP (quelques millisecondes sous slirp) et la résolution de la passerelle ; l'adresse muette (3 s) seulement dans l'archive des tests. Chaque test nouveau a un budget court sous TCG, mesuré au commit qui l'ajoute.

---

## 7. Pièges notés pour l'implémentation

- **Tout ce qui vient du réseau est hostile** : chaque longueur lue dans un en-tête bornée par ce qui a été reçu, avant d'indexer (dans `formats::reseau`, sans `unsafe`) ; aucune allocation qui panique sur le chemin de réception ; une rafale de trames n'affame pas les programmes (le budget de 64, puis la tâche cède).
- **MMIO** : registres de virtio et table MSI-X par des accès volatils de la largeur du champ (8, 16, 32 bits), jamais par une copie de mémoire ; COMMAND en 16 bits.
- **Les barrières de virtio** : les deux `fence(SeqCst)` de la section 5, nommés en commentaire avec leur fonction de Linux.
- **Les interruptions et la tâche** : l'interruption coupe les suivantes de sa file et réveille ; la tâche rallume et revérifie. Jamais de travail sur les paquets dans l'interruption.
- **L'ordre des verrous** : fichiers → table des ports → verrou de réception d'une socket ; table des voisins → file d'émission d'une carte ; jamais un verrou de socket sous celui des voisins (FAILED passe par un ICMP à soi-même) ; aucune copie depuis ou vers un programme sous un `Verrou` ; le `Mutex` d'une socket jamais pris par la tâche `reseau`, ni tenu pendant un sommeil.
- **« Mémoire rendue »** : tout ce qui dure est fait au démarrage (anneaux et tampons, voisins, ports, PCI) ; une socket rend tout à son dernier `close` ; le lanceur attend le repos du réseau avant de mesurer.
- **Les tests sur l'hôte** : aucun port fixe, aucune adresse en dur autre que 127.0.0.1 ; rien qui dépende de Docker, de SELinux ou des `sysctl` de l'hôte (ping sauté s'il n'est pas permis, jamais la limite des ports privilégiés, jamais une grande demande de SO_RCVBUF relue) ; pas plus de quelques erreurs ICMP provoquées de suite (la limite globale) ; des délais multiples de 4 ms (HZ = 250 sur l'hôte) ; `timeout` pour tout ce qui attend.
- **Les adresses changent** (celle de l'API, les ports, les identifiants, les durées, les BAR d'une autre machine) : jamais dans une ligne attendue.

---

## 8. Risques

- **La taille des commits 4, 5 et 7** : s'ils deviennent trop gros à relire, ils se coupent (par exemple 7 en « la couche des sockets » puis « UDP comme Linux »), sans changer l'ordre.
- **Internet pour le relais de slirp et le nom de l'API** (section 4) : sans réseau sur l'hôte, ces deux lignes et le jalon de `claude -p` échouent ; tout le reste passe.
- **slirp n'est pas un vrai réseau** : pas de pertes, des réponses en microsecondes ; les états des voisins et les délais du DHCP se vérifient surtout sur l'hôte (horloge simulée), et dans QEMU par les scénarios provoqués.
- **Le temps de `claude -p`** : 19 s sur l'hôte, ses tentatives espacées par des délais ; sous QEMU, mesuré au commit 7 (la limite de `make claude-p` est 240 s).
- **QEMU sans accélération** ne livre les interruptions qu'entre deux blocs traduits : un test ne compte jamais sur l'instant d'arrivée d'une trame.

---

## 9. À décider par David

Rien de technique : le plan est à approuver (ou à changer) avant le premier commit. Deux choses à savoir :

- **Deux lignes de test et le jalon de `claude -p` demandent Internet** (dans le devcontainer et la CI, c'est le cas) : le relais DNS de slirp et le nom de l'API. Le DNS de la glibc lui-même est testé sans.
- Les exécutions de `claude` faites pour ce plan sont restées dans l'accord de 6d (2.1.310, une fausse clé, rien d'enregistré que les noms des appels et des options) ; elles ont fait de vraies requêtes DNS pour `api.anthropic.com`, et aucune connexion.

---

## 10. Ce que la relecture a changé

Le rapport complet est `relecture-plan.md` (34 constats : 2 graves, 15 moyens, 17 mineurs, chacun vérifié contre 06f, Linux 6.18, libslirp 4.7.0, QEMU 8.2.2, la glibc 2.39, une sonde ou un essai dans QEMU). Ce qu'ils changent :

**Les graves**
1. *Le détecteur d'interblocage* de 6e aurait tué un programme qui attend une réponse du réseau (aucune minuterie armée) : il épargne désormais les attentes inscrites sur une socket quand une carte a son lien (section 4) ; `futex-sans-fin` et `eventfd-bloque` restent tués ; `passerelle.c` a le cas qui mord (un ping attendu sans délai).
12. *Les barrières de virtio* : deux vrais `mb` sur x86 (après l'index avail, après `used_event`), pas un seul.

**Ce que QEMU et la CI font autrement** (2, 6, 22, 31, 32) : chaque machine de `tests-qemu` nomme sa carte (sinon une e1000) ; la maîtrise du bus, que SeaBIOS laisse éteinte ; les martiens de Linux, dont un ICMP de source 127.0.0.1 que slirp fait suivre ; `ping_group_range` et les ports privilégiés du devcontainer viennent de Docker ; `bind` AF_INET6 en 16 octets → EINVAL vient de SELinux (Linux : EAFNOSUPPORT).

**Des règles de Linux mieux dites** (3, 4, 5, 7, 8, 9, 10, 11, 13, 14, 15, 16, 17, 24, 25, 28, 34) : le DHCP de slirp en diffusion (aussi mesuré) ; 11,6 à 17,4 s sans serveur ; `ip_select_ident_segs` ; SO_RCVBUF borné puis doublé ; EOPNOTSUPP de `getsockopt` ; « hôte injoignable » n'est pas fatal ; un voisin en échec se dit par un ICMP à soi-même hors de son verrou ; `shutdown` pose ses drapeaux même en rendant ENOTCONN ; l'ordre de `msix_capability_init` ; la limite globale des ICMP sur `lo` ; `unres_qlen_bytes` ; la règle d'admission d'UDP et la taille vraie ; `recvmmsg` ; `/proc/net/route` sans les routes locales ; l'entrée RAW ; la socket vue comme fichier (ENXIO) ; l'erreur locale d'EMSGSIZE, le port éphémère de Linux, l'écho en diffusion, MSG_CONFIRM, SO_PRIORITY, SO_RCVLOWAT, IP_TTL.

**La conception qui pèsera en 6h** (18, 19, 33) : la file de `lo` bornée ; les deux verrous d'une socket ; la libération au dernier `close` (sous le verrou des fichiers en 6g, ce qui suffit à UDP ; différée comme `__fput` pour TCP).

**Les tests et l'ordre des commits** (20, 21, 23, 26, 27, 29, 30) : `claude -p` change dès le commit 7, et l'ancien commit 10 disparaît ; le repos du réseau avant « mémoire rendue » ; la mesure des BAR sans rien afficher ; le DNS de la glibc testé sans Internet par `_res` ; les options et ioctl de `claude -p` relevés (seulement IP_RECVERR et FIONREAD) ; la capture des espaces PCI par le moniteur ; rien de variable dans les lignes attendues, `-netdev hubport` sans port, l'adresse muette à un seul endroit.

**Ajouté par l'auteur en intégrant la relecture** : la bibliothèque `reseau/` et `formats::reseau`, testées sur l'hôte (section 4), pour que les règles des voisins, des ports et du DHCP se vérifient hors de slirp ; et le noyau d'essai du brouillon, qui a confirmé dans QEMU le transport virtio, MSI-X, EVENT_IDX, la réponse ARP et l'offre DHCP de slirp (section 2).
