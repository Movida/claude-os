# Reste à faire

Deux listes, depuis la relecture globale (`historique/relecture-globale.md`) : les **dettes**, à rembourser, chacune avec l'étape qui le fera, ou ce qui la déclenchera ; puis les **écarts voulus avec Linux**, permanents, chacun justifié.

## Les dettes

**6j** (le multiprocesseur)

- **Tout ce que disent les lignes `UNIPROCESSEUR`** du code, dont les listes par processeur du tas, et un ordre total des verrous des fichiers et des processus (deux ordres coexistent depuis /proc à la demande, 6f, sans danger sur un seul processeur : vfs.rs).
- **Le verrou qui dort** (6i) : un écrivain reçoit le verrou directement, sans le vol ni l'attente active de Linux (le drapeau HANDOFF, `rwsem_optimistic_spin`) ; munmap, MADV_DONTNEED et la fin d'un processus prennent sa mémoire en écriture, getrusage et statm en lecture (Linux rétrograde avant de rendre les pages, ne prend que le verrou de la zone, lit des compteurs) ; les verrous par zone de Linux 6.4+ (`lock_vma_under_rcu`, avec RCU). Sur un seul processeur, rien n'y gagnerait : une faute qui attend un munmap n'attend que le processeur.
- **Préempter en rendant un verrou** (Linux le fait) : chez nous, un réveil fait dans le noyau ne prend effet qu'au retour vers l'anneau 3 ou au tic suivant. Avec le compte de préemption que demandera le multiprocesseur.
- **Le test « lignes »** ne peut pas prouver le verrou des écritures de la console sous QEMU sans accélération (TCG ne livre l'horloge qu'entre deux blocs traduits) : avec plusieurs processeurs, ou sur un vrai processeur.
- **`unsafe` dans epoll.rs et sondage.rs**, pour inscrire leurs entrées de rappel dans les files d'attente : une interface sûre dans `attente.rs`, une entrée qui garde sa file et se retire d'elle-même quand on la lâche (celles d'epoll ne gardent pas leur fichier, comme chez Linux : il les retire en fermant), avec la reprise d'`attente.rs`.

**6k** (le terminal)

- **Console non bloquante.** Le port série fait attendre activement (87 µs par octet sur du vrai matériel) : un pilote à interruptions et une file d'attente, comme le tty de Linux.
- **La console écrit au plus 1024 octets par appel**, et ld-linux ne reprend pas une écriture courte (`ld.so --help` est coupé ; stdio et Bun reprennent). Linux n'écrit jamais court sur un terminal, mais il peut attendre et être interrompu.
- **Les signaux** (6f) : un programme qui devrait s'arrêter (SIGSTOP, SIGTSTP) est terminé, faute de contrôle des tâches pour lui envoyer SIGCONT (6k, 6l) ; une attente que rien ne finira (plus aucune tâche prête ni minuterie) arrête les programmes qui dorment, par SIGKILL et en le disant, faute de terminal pour les interrompre.

**6l** (`fork`, `execve`, un shell)

- **Le lanceur `/etc/demarrage`** cède la place à un vrai `/init` et à un shell avec `fork` et `execve`. Une limite de temps : le programme la pose (setrlimit), et le shell aura `ulimit -t`.
- **Le jeton reste sur le descripteur 3 de `claude`** (6i), sans FD_CLOEXEC, comme le pose sh : `claude` efface sa variable, pas le descripteur, et tout ce que lancera son outil Bash en héritera (`cat <&3`). Le fermer après sa lecture (un lanceur), ou un fichier en O_CLOEXEC, avec un test.
- **Les fils** : un processus neuf (fork, vfork), set_tid, CLONE_INTO_CGROUP, CLONE_CLEAR_SIGHAND rendent ENOSYS, un espace de noms EPERM (CLONE_NEWUSER compris, que Linux permet) ; CLOSE_RANGE_UNSHARE est refusé avec plusieurs fils (la table est au processus).
- **MAP_SHARED d'un fichier** reste refusé : il faudra écrire les pages dans le fichier, et les retrouver dans chaque processus qui le projette (la carte inverse `i_mmap`). Pour la même raison, raccourcir un fichier ne retire ses pages que des projections du processus en cours : un autre programme qui le projette (`&`) y lit l'ancien contenu au lieu d'un SIGBUS.
- **Les limites de ressources** : RLIMIT_NPROC avec `fork`, RLIMIT_CORE avec les fichiers core ; les autres sont appliquées (AS, DATA, STACK, FSIZE, CPU, NOFILE, SIGPENDING).
- **Les signaux**, le reste : pas de fichier core ; le pid 1 n'a pas le statut à part de Linux.

**6m** (le disque)

- **Le verrou des fichiers coupe aussi les interruptions** (mesuré en 6i : 1,1 ms pour une résolution de chemin sous QEMU sans accélération ; un gros fichier effacé rend ses pages d'un trait) : des verrous par inode qui dorment (le `i_rwsem` de Linux), avec la couche VFS, la transformation que 6i a faite pour la mémoire.
- **Le sommeil « tuable »** (`TASK_KILLABLE`, `mmap_read_lock_killable`), quand celui qui tient la mémoire pourra attendre le disque ; avec ses pièges, relevés par la relecture du plan de 6i : `exit()` d'un fil n'est pas mortel, `kill -9` doit réveiller un tuable, et toutes les prises ne doivent pas l'être.
- **Une couche VFS**, avec des opérations par système de fichiers (le trait `Arbre`/`Monte` couvre la résolution, pas les données), que demandera ext2 ; et un dentry au tmpfs : le texte d'un lien de /proc/<pid>/fd et de maps garde le chemin de l'ouverture, quand Linux suit le nom ouvert (un renommage s'y voit).
- **`unsafe` dans vfs.rs**, qui lit et écrit les pages des fichiers par leur numéro de cadre (celui que donne le tmpfs) : un type qui les possède, avec cette couche.

**6n** (le durcissement)

- **Pages globales** (CR4.PGE), KPTI, PCID ; **le vecteur auxiliaire** n'a pas AT_SYSINFO_EHDR (le vDSO), ni AT_RSEQ_* ; `rseq` rend ENOSYS : la glibc a un repli pour chacun.
- **Les allocations des bibliothèques.** Le noyau n'en a plus aucune qui panique (6h : `faillible.rs`, notre `Arc`, et `cargo clippy` qui le vérifie). Les bibliothèques qu'il embarque en gardent : `wasm` (plus d'une centaine d'appels, et le module d'un programme dans l'`Arc` de `alloc`), `fichiers` (environ 70), `formats` (environ 35), `inet` et `zones` (une dizaine chacune). Le même passage, et la même règle de clippy pour chacune, `fichiers` et `inet` d'abord (un programme ou un client du dehors peut les faire allouer).
- **La carte des zones et la réserve** : la carte d'un programme vient du tas du noyau, qui peut puiser dans la réserve (3 Mio au plus, 5 le temps de l'agrandir) ; Linux prend ses `vm_area_struct` au-dessus du seuil. Avec les allocations de `zones`.

**Avec les pilotes du vrai matériel** (« Plus tard »)

- **PCI** : seul le premier pont hôte est parcouru ; les bus d'un autre (un serveur à plusieurs complexes racines, l'expandeur `pxb` de QEMU) se trouvent par l'ACPI (l'AML de chaque pont hôte), et l'espace de configuration de PCI Express par ECAM (la table MCFG).
- **virtio-net** veut deux entrées MSI-X (la configuration, les deux files ensemble) ; une carte qui en a moins reste éteinte, là où Linux se replie sur INTx (dont la ligne se lit dans la table `_PRT` de l'ACPI). Aucune carte de QEMU n'en a moins, sauf demandé.
- **L'APIC n'est vérifié que sous QEMU**, en xAPIC ; x2APIC (que TCG n'imite pas) fait revenir au 8259. Le BPB factice, le NMI masqué pendant les passages en mode protégé, SYSRET sur AMD et MAXPHYADDR sont faits et vérifiés sous QEMU : à revoir sur le vrai matériel.

**Si une mesure ou un programme le demande**

- **Les mémoires WebAssembly**, avec le compilateur (« Plus tard ») : 4 Gio d'adresses suivies de pages de garde (comme wasmtime), ce qui supprimera aussi le contrôle des bornes ; jusque-là, un bloc du tas (en pages éparses au-delà de 4 Mio), dans un budget de 16 Mio par programme.
- **La recherche d'un nom dans un dossier** parcourt ses entrées ; une table de hachage (le dcache de Linux) si une mesure le demande.
- **RENAME_WHITEOUT** : refusé (EINVAL) ; il ne sert qu'à overlayfs.
- **/proc** (6f) : fabriqué à la demande, avec ce que demandent nos programmes et `claude` (maps, statm, comm, exe, task, fd), et ce que lisent les outils de Linux (stat, status, /proc/version, /proc/net/snmp, igmp, mcfilter et dev_mcast) ; pas `ns/`, que `claude -p` cherche et dont il se passe. **/proc et /sys** (6d) : root ne peut pas changer les droits de la racine de /proc ni d'un nœud de sysfs (Linux le permet).
- **Le détecteur d'interblocage** épargne un programme bloqué pour toujours dès qu'une de ses sockets est dans un epoll, même que personne n'attend (épargner trop rejoint Linux, qui ne tue jamais personne) : à revoir si la boucle de Bun le montre.

## Les écarts voulus avec Linux

- **Les programmes** : un interpréteur passe par toutes les vérifications du programme (Linux ne vérifie son genre et ses segments qu'après le point de non-retour, et tue le processus), et un interpréteur qui chevauche le programme est refusé (Linux le pose par-dessus). Écrits en commentaire.
- **La mémoire** : MAP_FIXED est refusé à une zone du maximum même quand les fusions l'auraient fait tenir (défaire un retrait ne sert qu'à 65 530 zones) ; une zone anonyme jamais écrite qui perd l'écriture perd sa promesse (VM_ACCOUNT) et la reprend ensuite (Linux la garde tant que la zone a un `anon_vma`, que nous n'avons pas). Écrits en commentaire.
- **Un seul utilisateur** (1000, root pour le noyau), sans groupes supplémentaires ni setuid : `protected_symlinks` et `protected_regular` ne sont pas suivis, ils ne protégeraient de rien.
- **Les filles d'une écoute TCP** restent de petites valeurs dans sa file jusqu'à `accept` (Linux en fait des sockets entières dès la poignée de main finie, la `request_sock` ne vivant que jusque-là) : la socket ne naît que dans l'appel système, où sa mémoire peut manquer sans rien perdre, et un client du dehors ne fait allouer au noyau que la petite valeur, sous la borne de la file. Ce qui concerne une fille établie (poll, un RST, une erreur ICMP) passe par son écoute. Choix de 6h, écrit en tête de `reseau/tcp.rs`.
- **Pas d'espaces de noms réseau** : /proc/net est un dossier fixe (Linux : un lien vers self/net). Pas d'IPv6, ni d'AF_NETLINK : la glibc s'en passe.
- **Le DHCP est dans le noyau**, comme l'`ipconfig.c` de Linux, qui ne sert chez lui qu'à démarrer sur le réseau (d'habitude, c'est un programme qui le fait) : faute de shell avant 6l. Il pourra passer dans un programme ensuite.
- **SIOCINQ d'AF_UNIX** dit ce qui reste à lire. Linux 6.18 tient un compte à part (`inq_len`), qui ne descend qu'à la fin d'un message (6 octets à lire, 1 lu : il dit 6), et qui oublie l'octet urgent sauté : il dit 1 sur une file vide, pour toujours. Pas un comportement sur lequel un programme peut compter.
- **Le ramasse-miettes d'AF_UNIX** numérote de vraies composantes : la forme où le `scc_index` de Linux se trompe (r → a → b → a, a → r) fuit chez lui, pas chez nous.
- **Un message d'AF_UNIX sort de sa file pendant sa copie vers le programme** (chez Linux, le paquet y reste) : une copie peut fauter et dormir, et les octets ne se prêtent pas hors du verrou. Il revient à sa place s'il n'est pas tout lu, et un `poll` qui aurait vu la file vide entre-temps est réveillé.
- **Les archives cpio** : une archive dont la fin manque est refusée (Linux démarre sur ce qu'il a lu) ; les archives compressées ne sont pas lues (la nôtre vient d'`archive.sh`). Écrits en tête de `formats/src/cpio.rs`.
- **Le temps de calcul sans TSC fiable** avance par tics : Linux garde pour `sched_clock` le TSC même non constant, recalé à chaque tic, ce que nous n'avons pas (`clock_getres` dit 1 ns, comme lui). Écrit dans `noyau/src/temps.rs`.
- **/proc/<pid>/fd d'un processus parti** rend EACCES (ses fichiers sont à root, comme ceux d'un zombie) ; Linux rend ENOENT à son propriétaire. Écrit en commentaire.
- **Un minuteur POSIX sur l'horloge de calcul d'un autre processus** est refusé (EINVAL) : Linux le range chez le processus visé, que regardent ses propres tics, quand les nôtres ne sont regardés qu'aux retours de leur processus. Écrit en tête de `noyau/src/minuteurs_posix.rs`.
- **Un espace de noms demandé à un pidfd** (ioctl) rend EOPNOTSUPP : Linux rend un descripteur de nsfs, et nous n'en avons aucun. Écrit dans `noyau/src/pidfd.rs`.
- **Le DHCP** garde les valeurs de l'ACK (ce que demande la RFC 2131 ; Linux, celles de l'offre) et ne renouvelle pas le bail, comme l'`ipconfig.c` de Linux (l'adresse reste ; le bail de slirp dure un jour).
- **La multidiffusion** : celle d'IPv4 seulement, sans routage (MRT_* : EOPNOTSUPP) ; une interface ne descend jamais (pas d'`ip_mc_down`) ; /proc/net/mcfilter montre toujours toutes les sources (Linux cache celles d'une interface dont le groupe le plus récent n'en a pas, un accident de son itérateur) ; pas de /proc/net/netstat ; pas de NETDEV_RESEND_IGMP (la carte n'annonce pas qu'elle a changé de réseau) ; /proc/net/dev_mcast sans le groupe de tous les nœuds d'IPv6 ; une tombe d'IGMP qui ne peut pas être allouée fait perdre un enregistrement à un rapport (Linux de même, sauf pour une source partie). Écrits en tête de `noyau/src/reseau/multidiffusion.rs` et d'`inet/src/multidiffusion/igmp.rs`.
- **Le bouchon d'UDP avec une route source** (IP_OPTIONS) : le datagramme bouché part vers la première étape, comme sans bouchon ; Linux l'adresse alors à la destination finale, un accident de `udp_sendmsg`. Et un `recv` d'un autre fil sur la socket attend la fin d'un envoi bouché qui attend de la place (Linux ne prend pas son verrou pour recevoir) : le prix d'un bouchon posé sous le `Mutex` de la socket. Décidé avec David le 15 novembre 2026, écrit dans `noyau/src/reseau/udp.rs`.
- **IP_IPSEC_POLICY et IP_XFRM_POLICY** répondent comme un Linux sans IPsec (CONFIG_XFRM) : EPERM sans root, puis ENOPROTOOPT. **virtio-net** n'a pas CTRL_VLAN : la carte laisse passer tous les VLAN.
- **La mémoire des sockets** : ce que fait la machine a la taille vraie des `sk_buff` de Linux (960 octets pour un datagramme de 100 octets par lo), avec l'avance par pages (FWD_ALLOC) et le report par lots d'UDP ; une trame venue de la carte garde la taille de notre tampon (plus un surcoût fixe), là où Linux compte celle des tampons de réception de son pilote. Écrit dans `noyau/src/reseau/paquet.rs`.
- **Pas de GRO depuis une carte** (UDP_SEGMENT) : Linux ne regroupe qu'au NAPI, à son gré ; un récepteur doit le tolérer. Et **pas de /proc/net/netstat** : les compteurs des SYN cookies (SyncookiesSent…) et des fusions de TCP (TCPRcvCoalesce…) ne se voient pas.
- **Pas d'eBPF** : les filtres des sockets sont en BPF classique, interprété ; SO_ATTACH_BPF et SO_ATTACH_REUSEPORT_EBPF répondent comme sans appel bpf (EBADF ou EINVAL), d'où ni la migration des demandes d'une écoute fermée vers une autre membre du groupe, ni les membres fermées d'un groupe SO_REUSEPORT. Le hachage des flux est SipHash, celui que nous avons déjà (Linux : jhash).
- **MSG_ZEROCOPY** copie toujours, et l'avis le dit (COPIED, ce que Linux dit sur lo) : un avis de pages jamais parties dit COPIED chez nous, pas chez Linux. Sa taille vraie compte pourtant les pages qu'épinglerait Linux, puisque SO_MEMINFO et SO_RCVBUF les voient.
