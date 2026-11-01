# Relecture de la sous-étape 6g

1er novembre 2026. Trois relecteurs indépendants, chacun avec le code, le plan et les sources de Linux 6.18, et sans mes conclusions : la couche matérielle (c01 à c04), la pile sous les sockets (c05, c06, et ICMP de c08), les sockets (c07 à c09). Chaque constat a sa preuve : une ligne de Linux, une sonde C sur l'hôte et dans QEMU, ou une capture de trames.

## En bref

**50 constats : aucun grave, 7 moyens, 43 mineurs** (13 du matériel, 17 de la pile, 20 des sockets ; trois sont trouvés par deux relecteurs à la fois). Une vingtaine sont des commentaires faux ou des écarts à Linux qui n'étaient pas dits. Aucun ne casse ce que font nos programmes ni `claude -p` aujourd'hui ; plusieurs auraient mordu sur un vrai réseau ou en 6h (TCP).

Ma proposition : corriger tout ce qui se corrige en quelques lignes comme Linux, et écrire en écart ce qui demanderait une machinerie qui viendra plus tard (le hachage des identifiants IP avec le générateur ChaCha20 de 6h, l'AML de l'ACPI). Chaque correction est repliée dans le commit qui avait introduit le défaut, puis chaque commit est revérifié dans QEMU.

Ce que j'ai vérifié moi-même en plus : neuf mutations des bibliothèques testées sur l'hôte. Sept mordent ; les deux qui ne mordaient pas révèlent deux tests trop faibles (la table des ports, la table des identifiants de ping), renforcés.

## Les 7 constats moyens

1. **Une adresse de `lo` sortait par eth0** (c07). Une socket liée à 127.0.0.1, ou connectée d'abord à 127.0.0.1, ou un IP_PKTINFO de source 127.0.0.1, envoyait vers le dehors un paquet de source 127.0.0.1 et l'appel réussissait. Linux rend EINVAL (`__mkroute_output`). La capture de QEMU montre quatre trames 127.0.0.1 → 10.0.2.2 sorties par la carte. Correction : la même règle que Linux, pour l'envoi et pour connect.
2. **`msg_controllen` n'était pas borné** (c07). Le commentaire annonçait une limite de 4 Mio ; le code allouait jusqu'à 2 Gio dans le tas du noyau à chaque sendmsg. Linux refuse par ENOBUFS au-delà d'`optmem_max` (131 072 octets). Correction : la même borne, avant toute allocation.
3. **Une fausse alerte « memoire rendue »** (c07). Un programme qui écrit à une machine muette puis finit tout de suite voyait « ECHEC (-53 pages) » : son paquet attendait encore dans la file du voisin (3 s avant l'échec), que le repos du réseau ne regardait pas, et le lanceur n'attendait qu'une seconde. Correction : le repos regarde aussi les files des voisins et le paquet que la tâche du réseau a en main, et le lanceur attend jusqu'à 4 s (l'échec d'un voisin et sa marge).
4. **Ce qui part par `lo` arrivait trop tard** (c07). Chez Linux, un datagramme envoyé à soi-même est livré avant que `sendto` ne rende la main (le softirq exécuté à la sortie de `__dev_queue_xmit`), et l'erreur ICMP qu'il provoque aussi. Chez nous, il attendait le prochain passage de la tâche du réseau : 108 `recv(MSG_DONTWAIT)` sur 200 ne le trouvaient pas encore (0 sur l'hôte), et deux `send` de suite vers un port fermé réussissaient tous les deux. Correction, comme Linux : la file de `lo` est vidée dans le contexte de qui envoie, à la sortie de l'émission, un seul vidage à la fois (pas de récursion) ; la tâche du réseau reste le filet de sécurité.
5. **Le décodage du pont hôte était coupé pendant la mesure des BAR** (c01). Linux ne le fait jamais : un « quirk » pose `mmio_always_on` sur toute la classe, parce que c'est le pont hôte qui mène le processeur à la mémoire vive. Sans effet sous QEMU, risqué sur un vrai PC. Corrigé.
6. **Une requête ARP qui ne nous vise pas était ignorée** (c06). Linux met à jour l'entrée de son émetteur si elle existe, l'ARP gratuit compris. Sur un vrai réseau, une passerelle qui change d'adresse matérielle (une bascule VRRP) coupait le trafic de 8 à 53 s. Correction : les règles d'`arp_process` (mise à jour d'une entrée connue, « locktime » d'une seconde : la première réponse gagne, sauf ARP gratuit ; une réponse diffusée ne prouve pas que la machine est joignable).
7. **La MTU donnée par le DHCP était lue, jamais posée** (c05). Linux la pose. Sur un réseau à MTU 1460 qui le dit par DHCP (Google Cloud), nos paquets DF de 1461 à 1500 octets seraient perdus, et TCP aurait calculé sa MSS sur 1500. Correction : la MTU de l'interface change, dans les bornes de Linux (68 à celle de la carte).

## Les constats mineurs, et ce que j'en fais

**La couche matérielle (12 mineurs ; corrigés pour ceux de c01 à c04, en cours pour les trois de c07).** Une BAR mesurée « tous les bits à 1 » (une fonction qui ne répond plus) donnait une fenêtre de 16 octets au lieu de « pas de BAR » ; une mise en service ratée de la carte rendait ses anneaux avant de la remettre à zéro, et perdait 256 pages ; une trame plus grande qu'une case d'émission aurait bloqué pour toujours la petite file (un piège pour TCP) ; une trame jetée par `lo` comptait deux fois ; le repos du réseau ne voyait pas la trame en cours de traitement ; et six commentaires faux (l'ordre de `msix_capability_init`, le `used_event` de Linux, la MTU de `lo` « depuis 3.4 » au lieu de 3.7, le MSI-X de l'interface legacy de virtio, les largeurs d'accès à la table MSI-X, la remise à zéro d'une carte ratée). Les bus d'un second pont hôte (l'expandeur `pxb` de QEMU, les serveurs) ne sont pas parcourus : écart écrit, pour l'ACPI.

**La pile IPv4, ARP, DHCP, ICMP (14 mineurs).**
- À corriger (en cours) : les genres ICMP qui sont des erreurs (1, 2, 6, 7, 9, 10 manquaient) ; pas de « port injoignable » quand la longueur UDP est plus courte que le paquet IP ; le `ee_info` d'une redirection (la passerelle) ; IP_PMTUDISC_DONT jamais lu pour une « fragmentation nécessaire » ; la destination 0.0.0.0 qui devenait toujours 127.0.0.1 (Linux prend la source liée) ; 127.255.255.255 traitée comme une adresse locale au lieu de la diffusion de `lo` ; une requête ARP venue d'une source martienne qui recevait sa réponse et créait un voisin ; une réponse ARP jugée sur son champ `tha` au lieu de la trame ; le type de matériel 6 d'ARP ; un `format!` qui pouvait faire paniquer le noyau en lisant /proc/net/arp sans mémoire ; les octets de `lo` dans /proc/net/dev qui comptaient l'en-tête Ethernet (Linux non) ; les paquets à route source (LSRR, SSRR), que Linux jette par défaut ; 0.0.0.0 vers 0.0.0.0, que Linux reçoit comme une diffusion.
- Le DHCP : le DNS de repli (le serveur DHCP, quand il n'en donne pas), `siaddr` pour « bootserver », le refus d'une passerelle hors du réseau, le masque de classe D et E, à corriger comme `ipconfig.c` ; garder les valeurs de l'ACK plutôt que de l'offre (le choix de la RFC 2131) et ne pas attendre la porteuse 120 s : écarts écrits.
- Des commentaires faux : la boucle d'une diffusion (elle ne dépend pas d'IP_MULTICAST_LOOP), les options IP « sautées ».

**Les sockets (17 mineurs).**
- À corriger (en cours) : l'ordre des erreurs d'accept4 (EBADF avant les drapeaux) et de connect (l'adresse copiée avant ENOTSOCK) ; recvmsg qui rendait EFAULT pour un `msg_control` fautif et perdait le datagramme (Linux réussit) ; MSG_CMSG_CLOEXEC rendu dans `msg_flags` ; IP_PKTINFO d'une erreur ICMP (spec_dst nul) et d'un datagramme à notre adresse d'eth0 (l'interface 2, pas 1) ; ipi_ifindex d'un envoi (ENODEV s'il n'existe pas) ; SO_DONTROUTE, SO_OOBINLINE, SO_NO_CHECK gardés et relus (SO_DONTROUTE refuse une destination derrière une passerelle, comme Linux) ; IP_TOS qui récrivait SO_PRIORITY sans changer ; une socket de ping qui se liait à une diffusion ; SOCK_RAW de protocole 0 (EPROTONOSUPPORT) ; ping et MSG_OOB (EOPNOTSUPP) ; l'identifiant IP d'un envoi non connecté (tiré, sauf IP_PMTUDISC_DO, comme `ip_select_ident_segs`) ; un message de test faux.
- Le détecteur d'interblocage épargne un programme bloqué pour toujours dès qu'une de ses sockets est dans un epoll, même que personne n'attend. Linux ne tue jamais personne : épargner trop ne fait que rejoindre son comportement. Écart écrit, à revoir en 6h si la boucle de Bun le montre.

## Les écarts qui restent

Écrits en commentaire et dans « Reste à faire » de HISTORIQUE.md :
- les bus d'un autre pont hôte (l'ACPI, l'accès ECAM) ;
- l'identifiant IP d'un envoi sans DF vient d'un compteur global, là où Linux hache la destination avec une clé secrète : un tiers peut y compter nos réponses ICMP. Avec le générateur ChaCha20 de 6h, qui servira aussi aux numéros de séquence de TCP ;
- la limite ICMP par destination (`inet_peer`) ;
- le repli de virtio-net sur un vecteur partagé quand la carte a moins de trois entrées MSI-X ;
- le DHCP : les valeurs de l'ACK, la porteuse, pas de renouvellement du bail ;
- le détecteur d'interblocage et epoll ;
- la validation complète des options IP (`ip_options_compile`) ; seules les routes sources sont jetées.

Une différence avec le plan, confirmée par deux relecteurs : la limite globale des erreurs ICMP ne s'applique pas aux paquets reçus par `lo` (la source de Linux 6.18 les en exempte, et la mesure le confirme). Le code suit Linux.

## La suite

Les corrections deviennent des « fixups » des commits fautifs, repliés par `rebase --autosquash` ; puis `verifier-historique.sh` construit et teste chaque commit, et l'arbre final doit être identique à celui d'avant le repli. Ensuite les commits « Outillage : les pieges de 6g » et « Projet : etape 06g terminee » (CLAUDE.md, HISTORIQUE.md).
