# Étape 6 : faire tourner Claude Code — découpage, et plan de la sous-étape 6a

Écrit le 24/10/2026, en effort élevé, contre le code de `05-elf/` (tag `etape-05`), `CLAUDE.md`, `HISTORIQUE.md` (dont « Reste à faire »), la méthode de l'étape 5 (`plans/05-elf/plan.md`, `plans/05-elf/relecture.md`), et surtout **le vrai binaire `claude` 2.1.310**, trouvé dans un conteneur Ubuntu 24.04 : lu par `readelf`, tracé par `strace`, essayé sous `qemu-x86_64` avec plusieurs processeurs. Les comportements de Linux que le plan affirme ont été vérifiés par un petit programme de sonde sur un noyau Linux 6.18.

Les traces de `claude` ne sont pas dans le dépôt, et n'y entreront jamais : celle de `claude --version` (574 appels) a servi à écrire ce plan ; dans celle de l'écran d'accueil, `claude` lit le jeton de connexion de la session qui le lance.

---

## 1. Ce que demande vraiment `claude` 2.1.310

| Question | Réponse mesurée |
|---|---|
| Format | ELF64 **ET_EXEC** (pas PIE) à 0x200000, 291 638 640 octets, Bun 1.4.4. Interpréteur `/lib64/ld-linux-x86-64.so.2`. |
| Bibliothèques | `libc.so.6`, `libm.so.6`, `libpthread.so.0`, `libdl.so.2`, `librt.so.1`, `ld-linux-x86-64.so.2`. Version de symbole la plus récente : GLIBC_2.17. La glibc 2.39 d'Ubuntu 24.04 (celle du devcontainer et de la CI) convient. |
| Segments | R 27 Mo, R+X 86 Mo, **R+W 178 Mo** (dont la section `.bun`, 176 Mo : le programme JavaScript embarqué), TLS 22 Kio, `PT_GNU_STACK` non exécutable. |
| Processeur | Sous `qemu-x86_64` : **qemu64 → SIGILL ; Nehalem → ok** (Westmere, SandyBridge, Haswell, max : ok). Il faut SSE4.2 et POPCNT, **pas AVX**. Le binaire contient 36 000 instructions AVX, choisies à l'exécution d'après CPUID. XSAVE n'est donc pas un prérequis : un processeur qui a AVX mais dont le système n'a pas mis CR4.OSXSAVE (ce que voit un programme sur notre noyau d'aujourd'hui) a été essayé aussi (`-cpu max,-xsave` : CPUID dit AVX = 1, XSAVE = 0, OSXSAVE = 0), et `claude` tourne. Les tests de `claude` tourneront avec `-cpu Nehalem` au moins (qemu64 ne suffit plus). |
| `claude --version` | **Un seul fil**, aucun réseau, 574 appels système (dont 337 `madvise`). Mémoire : 8 Gio réservés (`MAP_NORESERVE`, « JSStructureHeap »), 1 Gio à une adresse suggérée, 64 Mio **lisibles, inscriptibles et exécutables** (« JSJITCode », bordés de pages `PROT_NONE`), des `madvise(MADV_WILLNEED, MADV_POPULATE_READ, MADV_DONTNEED…)`. Fichiers : les `.so`, `/proc/self/maps` (lu pour trouver la pile), `/proc/self/statm`, `/proc/self/cgroup`, `/sys/devices/system/cpu/online`, `/etc/localtime`. Puis `rt_sigaction`, `sigaltstack`, `epoll_create1`, `eventfd2`, `futex(WAKE)`, `sched_getaffinity`, `sysinfo`, `uname`, `getcwd`… |
| Écran d'accueil (sans connexion) | **13 fils** (`clone3`), 11 000 appels, 169 Mo résidents, **78 zones de mémoire**, 832 Kio de tables de pages, 1280 `MADV_DONTNEED`, `munmap` de 2 Gio (réservation alignée puis rognée). Pas de `MAP_SHARED`, pas de `mremap`, pas de `fork` ni `execve`. Réseau dès l'accueil : TCP 443 vers api.anthropic.com, UDP 53 (DNS), une socket `AF_UNIX` en écoute dans `/tmp/cc-socks/`, `AF_NETLINK` (la glibc, pour `getaddrinfo`). Terminal : `TCGETS`, `TCSETS`, `TIOCGWINSZ`, `/dev/tty`. Fichiers : `~/.claude.json` réécrit par `rename` + `fsync`, `~/.claude/…`, `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/ssl/certs` s'il existe. |
| TLS | **Fait par Bun lui-même** (BoringSSL, dans le binaire). Le noyau n'a pas à faire TLS : il doit fournir TCP et un `getrandom` vraiment aléatoire (les clés en viennent). |
| Temps | `claude --version` : 13 ms sur la machine, 0,5 s sous `qemu-x86_64` : le budget de temps d'une seconde de l'étape 5 devra devenir un réglage (RLIMIT_CPU, infini par défaut, comme Linux). |

Deux conséquences pour tout le découpage :
1. **Rien ne peut être projeté d'avance.** 291 Mo de fichier, 8 Gio réservés : il faut la mémoire virtuelle de Linux (des zones, des pages données à la première faute), puis un cache des fichiers où les pages du binaire sont lues à la demande. C'est 6a, puis 6b.
2. **Le chemin le plus court vers une première preuve** est `claude --version` : un seul fil, pas de réseau, pas de terminal. Il ne demande « que » la mémoire, les fichiers et l'édition de liens dynamique.

---

## 2. Le découpage : quatorze sous-étapes

Comme l'étape 2 (02a, 02b), chaque sous-étape a son dossier, son tag (`etape-06a`, `etape-06b`…), sa relecture `fin-d-etape` avant le premier push, et son propre fil de discussion (le contexte de l'étape 5 était déjà lourd). Dossiers `06a-memoire/`, `06b-fichiers/`… : la lettre dans le nom garde l'ordre alphabétique égal à l'ordre des sous-étapes (à l'étape 2, `02-mode-long` se range avant `02-mode-protege`). Chacun est une copie du précédent, faite dans son premier commit, comme jusqu'ici.

Seul le plan de 6a est détaillé ici. Le plan de chaque sous-étape suivante sera écrit et relu de la même façon au début de son fil, avec ce que la précédente aura appris : le découpage lointain pourra bouger.

| | Dossier | Contenu | Jalon visible |
|---|---|---|---|
| **6a** | `06a-memoire/` | Mémoire virtuelle à la demande : zones (les VMA de Linux), fautes de page servies, page de zéros, pile qui grandit jusqu'à 8 Mio, `brk` paresseux, `mmap`/`munmap`/`mprotect`/`madvise` anonymes, surengagement et OOM comme Linux, pile exécutable (PT_GNU_STACK). | Un programme C réserve 8 Gio sur une machine de 128 Mio, et rejoue la séquence mémoire de `claude --version`. |
| **6b** | `06b-fichiers/` | Système de fichiers en mémoire (le tmpfs de Linux), déballé depuis l'archive cpio (dossiers, liens symboliques) puis archive rendue ; descripteurs de fichiers ; compteur de références par cadre et cache des pages ; `mmap` de fichiers (privé : copie à l'écriture) ; le chargeur ELF ne copie plus rien, les pages du binaire viennent à la demande ; `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/console` ; l'heure (horloge CMOS). Côté WebAssembly : `path_open`, `fd_read`, sur le même arbre. | Un programme C lit et écrit des fichiers, liste un dossier, projette un fichier. |
| **6c** | `06c-dynamique/` | Programmes dynamiques : PT_INTERP, ET_DYN (adresse de base), ld-linux et la glibc partagée de l'hôte copiées dans l'archive (`/lib/x86_64-linux-gnu`, lien `/lib64`), AT_BASE ; lancement par chemin, le premier programme comme le `/init` de Linux. | `bonjour-c-dynamique` (gcc sans `-static`) tourne. |
| **6d** | `06d-claude-version/` | `claude --version` : le binaire (jamais dans le dépôt) dans l'archive, chargement de 291 Mo par le chargeur, `-cpu Nehalem`, `-m 2G` ; `/proc/self/maps`, `statm`, `cgroup`, `/sys/devices/system/cpu/online` ; `rt_sigaction` enregistrés (pas encore délivrés), `epoll`/`eventfd` créés, `sysinfo`, `uname`… ; RLIMIT_CPU infini par défaut. | « 2.1.310 (Claude Code) » sur le port série. |
| **6e** | `06e-ordonnanceur/` | Ordonnanceur préemptif, une pile noyau par tâche ; les contrôleurs d'interruptions modernes à la place du 8259 et du PIT de 1981 : tables ACPI (RSDP, MADT), APIC local et son timer (le cœur de l'ordonnanceur, comme dans Linux), IO-APIC pour le clavier et le port série ; le temps (TSC étalonné, `clock_gettime`, `nanosleep`), les fils (`clone3`, `futex`), l'état x87/SSE par fil (XSAVE si le processeur l'a, sinon FXSAVE), la base de FS par fil. Un programme WebAssembly devient une tâche comme une autre. | Un programme C à plusieurs fils (pthread, mutex, condition) ; deux programmes à la fois. |
| **6f** | `06f-signaux/` | Signaux délivrés (cadre de signal, `rt_sigreturn`, `sigaltstack`, `SA_RESTART`, le `bad_iret` de Linux) : JavaScriptCore envoie des signaux à ses propres fils (pour les suspendre, ou interrompre le code compilé), et Bun installe ses gestionnaires de SIGSEGV dès le démarrage. Attente d'événements : `epoll`, `eventfd`, `poll`, tubes. | `claude -p` démarre, va jusqu'à essayer le réseau, et le dit. |
| **6g** | `06g-reseau/` | Bus PCI, pilote virtio-net et ses interruptions MSI-X (une par file, livrées à l'APIC local), Ethernet, ARP, IPv4, ICMP, UDP ; la configuration du réseau utilisateur de QEMU ; DNS par la glibc (`/etc/resolv.conf`). | `ping` de la passerelle, adresse de api.anthropic.com résolue. |
| **6h** | `06h-tcp/` | TCP, les sockets (`AF_INET`, `AF_UNIX`, refus propre d'`AF_NETLINK` et d'`AF_INET6`), un vrai générateur aléatoire (ChaCha20, comme `random.c` de Linux), avant toute clé TLS. | Un programme C télécharge une page HTTP. |
| **6i** | `06i-claude-p/` | `claude -p "bonjour"` : TLS par Bun, connexion avec l'abonnement par un jeton longue durée (`claude setup-token`, variable `CLAUDE_CODE_OAUTH_TOKEN`), sans stockage persistant ni interface. Version figée, mises à jour automatiques coupées (`DISABLE_AUTOUPDATER=1`). Le verrou du processus devient un verrou qui dort (le `mmap_lock` de Linux : ajouté par la relecture globale). | **La première réponse de Claude, sur notre OS.** |
| **6j** | `06j-multiprocesseur/` | Le multiprocesseur (ajouté le 2 novembre 2026, par la relecture globale du projet) : les processeurs secondaires éveillés par INIT-SIPI-SIPI, une zone par processeur et `swapgs`, des verrous qui attendent vraiment (et les sortes de Linux : `spin_lock`, `_irqsave`, `mutex`), le vidage des TLB par interruption entre processeurs, une file des prêtes par processeur ; tout ce que disent les lignes `UNIPROCESSEUR` du code. | Les fils de `claude` sur plusieurs cœurs (`-smp 4`). |
| **6k** | `06k-terminal/` | Le port série devient un vrai terminal : pilote à interruptions et files (la « console non bloquante » de « Reste à faire »), discipline de ligne (mode canonique ou brut, écho, ^C), `termios`, taille de fenêtre, `/dev/tty`, session et terminal de contrôle. | L'interface plein écran de Claude Code, dans le terminal de l'hôte (`make run`). |
| **6l** | `06l-processus/` | `fork` (copie à l'écriture), `vfork`/`posix_spawn`, `execve`, `wait4`, tubes, un shell et ses commandes : l'outil Bash de Claude Code. | Claude Code exécute `ls` et en lit le résultat. |
| **6m** | `06m-disque/` | virtio-blk et un système de fichiers persistant (ext2, lisible depuis l'hôte). | `~/.claude` survit à un redémarrage. |
| **6n** | `06n-durcissement/` | KPTI et PCID (Meltdown touche les Intel d'avant 2018, Nehalem compris), pages globales, ASLR (pile, `mmap`, `brk`, ET_DYN), vDSO. | Les mêmes jalons, durcis. |

**Pourquoi cet ordre**
- 6a à 6d d'abord : la preuve la plus rapide que le vrai binaire tourne, sans fils, ni réseau, ni terminal.
- Le réseau (6g à 6i) avant le terminal (6k) : `claude -p` répond sans terminal, et c'est le vrai but. L'interface plein écran vient juste après.
- Processus et disque ensuite : ils servent aux outils de Claude Code et au confort, pas à la première réponse.
- Le multiprocesseur (6j) juste après la première réponse, avant le terminal, `fork` et le disque, qui ajouteront beaucoup de code synchronisé : plus on écrit de code pour un seul processeur, plus le retour coûte (Linux a mis quinze ans à se défaire de son grand verrou).
- Le durcissement à la fin, sauf ce qui coûte moins à faire tout de suite : les adresses restent fixes pendant qu'on mettra au point ld-linux et `claude` (c'est ce que font les développeurs de Linux, avec `setarch -R`). 6a calcule déjà toute la disposition (pile, `mmap`, tas) en un seul endroit, où l'aléa viendra se brancher.

**Hors de l'étape 6, voulu** : des pilotes pour QEMU seulement (virtio n'existe qu'en VM : sur un vrai PC, il faudra un pilote de carte réseau et de disque réels, avec le chargeur UEFI).

**Côté WebAssembly**, format natif de l'OS : chaque service rejoint WASI quand il apparaît (fichiers en 6b, tâches en 6e, sockets en 6h). La ligne principale reste `claude`.

---

## 3. Sous-étape 6a : la mémoire virtuelle à la demande

### En bref

Aujourd'hui (étape 5), tout ce qu'un programme peut toucher est projeté **d'avance** : chaque page de chaque segment, 128 Kio de pile, et chaque page du tas dès que `brk` l'accorde (mise à zéro sur-le-champ). Une adresse non projetée est une faute, et la faute tue le programme.

`claude` réserve 8 Gio pour n'en toucher que quelques Mio, sa pile descend où elle veut jusqu'à 8 Mio, son moteur JavaScript rend des pages (`MADV_DONTNEED`) et en redemande des milliers de fois. Il faut le modèle de Linux :

- **Une carte des zones** par programme (les `vm_area_struct` de Linux) : des plages d'adresses avec des droits et une nature (code du programme, tas, pile, anonyme). C'est la carte qui dit ce que le programme a le droit de toucher, pas les tables de pages.
- **Les tables de pages se remplissent à la faute.** Une faute de page dans une zone permise n'est plus une erreur : le noyau donne la page et reprend l'instruction (la pagination à la demande). Une lecture reçoit d'abord la **page de zéros**, partagée et en lecture seule ; une écriture, une page neuve à zéro.
- **La politique de Linux pour la mémoire** : promettre plus que ce qu'on a (le « surengagement », avec la même heuristique que Linux), garder une réserve pour le noyau, et tuer le programme (SIGKILL, le tueur OOM) quand une page manque vraiment à la faute.
- **`mmap`, `munmap`, `mprotect`, `madvise`** sur cette carte, avec les codes d'erreur de Linux.

Les segments ELF restent copiés au chargement (le cache des fichiers est l'affaire de 6b), sauf leur .bss au-delà du fichier, qui devient paresseux.

### Les points à challenger : verdicts

| Point | Verdict | Pourquoi |
|---|---|---|
| Page de zéros, ou une page neuve à chaque faute de lecture | **Page de zéros** | C'est le comportement de Linux, il économise la mémoire des zones lues avant d'être écrites, et surtout il met en place dès 6a la **copie à l'écriture** (une écriture sur une page en lecture seule partagée) : c'est le même mécanisme que pour les fichiers projetés en privé (6b) et `fork` (6l). Rangée dans `.rodata` du noyau : le W^X de l'étape 4 la rend inaltérable, même pour le noyau, y compris par la projection directe. Jamais rendue à l'allocateur. |
| Carte des zones : tableau trié, arbre rouge-noir, ou arbre d'érable (maple tree, Linux depuis 6.1) | **Tableau trié** (`Vec`, recherche par dichotomie) | 78 zones mesurées pour `claude` à l'accueil : la dichotomie fait 7 comparaisons, l'insertion déplace quelques Kio. Un `Vec` sait échouer proprement (`try_reserve`), alors que `BTreeMap` de `alloc` panique quand la mémoire manque. Linux a vécu longtemps avec une liste plus un arbre ; on changera si une mesure le demande. Borné à 65 530 zones (`vm.max_map_count` de Linux) : ENOMEM au-delà. |
| Budget fixe par programme (aujourd'hui 256 Mio ou la moitié de la mémoire libre), ou la politique de Linux | **La politique de Linux** | `claude` occupe 169 Mo résidents à l'accueil et réserve 9 Gio : un budget fixe le bloquerait. Linux ne plafonne pas un processus ; il refuse une demande manifestement impossible (`mmap` ou `brk` plus grand que toute la mémoire, l'heuristique `OVERCOMMIT_GUESS`), garde une réserve pour le noyau (`min_free_kbytes`) et tue le processus fautif quand une page manque à la faute. Les tables de pages viennent de la même réserve et sont comptées (le `pgtables_bytes` de Linux). |
| Fautes de page servies interruptions coupées | **Oui, pour l'instant** | Servir une faute, c'est trouver la zone et mettre une page à zéro : une microseconde. Linux rouvre les interruptions parce qu'une faute peut attendre un disque ; ce sera le cas avec 6m, pas avant. Le noyau lit CR2 en tout premier, avant toute chose qui pourrait faire une autre faute. |
| `mprotect` sur une plage avec un trou | **Tout ou rien** (rien n'est changé, ENOMEM) | Linux change les zones qui précèdent le trou, puis rend ENOMEM. POSIX ne dit rien de l'état après l'erreur ; tout ou rien est plus simple à garantir, et aucun programme ne dépend de l'état partiel. L'écart est écrit en commentaire. `madvise`, lui, fait comme Linux (il s'applique aux parties projetées et rend ENOMEM à la fin) : c'est ce que vérifie la sonde. |
| L'ASLR maintenant | **Non (6n)** | Des adresses fixes pendant qu'on met au point ld-linux et `claude`. Mais la disposition (sommet de pile, `mmap_base`, début du tas) est calculée par une seule fonction, l'`arch_pick_mmap_layout` de Linux, où l'aléa viendra se brancher. |
| Grandes pages (THP) | **Non** | Des pages de 4 Kio seulement. `MADV_HUGEPAGE` et `MADV_NOHUGEPAGE` sont acceptés et sans effet, comme un Linux sans THP. |
| PT_GNU_STACK exécutable : refuser ou accepter | **Accepter, comme Linux** | Linux rend alors la pile exécutable. C'est un point de « Reste à faire » : aujourd'hui, la demande est ignorée et le programme plante sans explication. |
| Les segments ELF à la demande dès 6a | **Non (6b)** | Il faut le cache des fichiers et un compteur de références par cadre. En 6a, ils restent copiés au chargement ; seul leur .bss au-delà du fichier devient paresseux. |

### Conception

**La carte des zones** (bibliothèque `zones/`, sans `unsafe`, testée sur l'hôte comme `formats/` et `wasm/`). Une zone : `debut`, `fin` (alignés sur 4 Kio, `debut < fin`), droits (lecture, écriture, exécution), nature (`Programme`, `Tas`, `Pile`, `Anonyme`, pour les messages), drapeaux (grandit vers le bas, sans réservation, ne pas dupliquer au fork, effacer au fork). Invariants vérifiés après chaque opération par les tests : zones triées, disjointes, non vides, deux voisines identiques et contiguës toujours fusionnées (le `vma_merge` de Linux, qui garde le compte bas malgré les `mprotect` de JavaScriptCore), au plus 65 530. Opérations :
- trouver la zone d'une adresse (dichotomie) ;
- insérer une zone (refusée si elle chevauche) ;
- retirer une plage en coupant les zones aux bords, et dire au noyau chaque morceau retiré (pour rendre ses pages) ;
- changer les droits ou les drapeaux d'une plage, en coupant puis en refusionnant ;
- dire si une plage est couverte sans trou ;
- trouver un trou de taille donnée, du haut vers le bas, sous un plafond et au-dessus d'un plancher, en laissant l'écart de garde sous une zone qui grandit vers le bas (le `vm_unmapped_area` de Linux) ;
- étendre une zone de pile vers le bas.
Toute opération qui peut créer des zones réserve d'abord la place (`try_reserve`) : en cas d'échec, rien n'a changé. Les tests : des cas écrits à la main pour chaque bord, puis un **modèle** : des milliers d'opérations au hasard (un générateur xorshift écrit dans le test, graines fixes) sur un petit espace de 256 pages, comparées à un tableau qui décrit chaque page une à une.

**Les tables de pages, par plages.** Aujourd'hui `proteger` et `brk` parcourent page par page. Un `munmap` de 2 Gio en ferait 524 288 parcours de quatre niveaux, un de 64 Gio seize millions : bien plus d'une seconde dans QEMU. Les nouvelles opérations (retirer une plage, changer les droits d'une plage) descendent l'arbre et **sautent toute table absente** : leur coût suit les pages réellement projetées, comme `zap_page_range` et `change_protection` de Linux. Après un `munmap`, les tables qui ne couvrent plus aucune zone sont rendues (le `free_pgtables` de Linux, avec pour bornes la fin de la zone précédente et le début de la suivante).

**Le TLB.** Comme Linux (`tlb_single_page_flush_ceiling` = 33) : jusqu'à 33 pages, un `invlpg` par page ; au-delà, CR3 rechargé (tout est vidé). **Une table rendue l'est seulement après avoir rechargé CR3** : le processeur garde aussi en cache les entrées des niveaux supérieurs (les « paging-structure caches », manuel d'Intel vol. 3A, 4.10.3), et une entrée périmée pointerait vers une page déjà donnée à quelqu'un d'autre. Même règle qu'aujourd'hui pour les cadres : invalider d'abord, rendre ensuite. Une page de zéros remplacée par une page neuve exige un `invlpg` (la traduction vers la page de zéros peut être en cache) ; un droit ajouté sans changer de cadre n'en exige pas (Intel vol. 3A 4.10.4.3 : au pire une faute « fantôme », que le noyau reconnaît) mais on le fait quand même, c'est plus simple à relire.

**La faute de page** (vecteur 14), dans cet ordre :
1. Lire CR2 tout de suite.
2. Un bit réservé dans le code d'erreur (RSVD) : une table abîmée par le noyau, panique.
3. Adresse dans la moitié haute, ou noyau qui exécute une page de programme : comme aujourd'hui (le programme est tué, ou le noyau panique).
4. **Venue du noyau sur une adresse de programme** : servie seulement si l'instruction est dans la table d'exceptions (`__ex_table`), **si**, quand SMAP est actif, le drapeau AC du cadre est à 1 (c'est-à-dire entre `stac` et `clac`), **et** s'il y a un processus en cours. Sinon : violation de SMAP (jamais servie), ou copie sans processus (le test du démarrage) : la table d'exceptions rend EFAULT, comme aujourd'hui. Sans cette règle, `lire_octet_direct` (le test de SMAP du démarrage, dans la table d'exceptions et volontairement sans `stac`) serait « servi » sans fin : la page est présente et permise, la faute recommencerait à l'infini. C'est la règle de Linux (`do_user_addr_fault`).
5. Chercher la zone ; vérifier l'accès avec ses droits (écriture : droit d'écrire ; exécution : droit d'exécuter ; lecture : un droit quelconque, x86 ne sait pas interdire la lecture d'une page présente). Sous la zone de pile, à moins de RLIMIT_STACK (8 Mio) de son sommet et sans zone accessible à moins de l'écart de garde (1 Mio, `stack_guard_gap`) : la pile s'étend (`expand_stack`). Une zone `PROT_NONE` ne compte pas pour l'écart, comme dans Linux.
6. Servir : page absente et lecture → page de zéros (lecture seule) ; page absente et écriture → page neuve à zéro ; écriture sur la page de zéros → page neuve, `invlpg` ; écriture sur une page à nous restée en lecture seule dans une zone inscriptible → le droit d'écrire lui est rendu (la « réutilisation » de `do_wp_page`) ; entrée qui permet déjà l'accès → faute fantôme, `invlpg` et on reprend.
7. Échec : depuis le noyau, la table d'exceptions (EFAULT) ; depuis le programme, SIGSEGV (avec « pas de zone » ou « accès interdit »), ou SIGKILL quand la mémoire manque.

Pièges notés pour l'implémentation :
- `tache::arreter` ne revient pas (`basculer`) : le résultat de la faute est calculé sous le verrou du processus, et le programme est arrêté **après** l'avoir rendu. Un verrou emporté dans une tâche abandonnée ne serait jamais rendu.
- La règle de l'étape 5 tient toujours : jamais de copie depuis ou vers un programme sous le verrou du processus, sinon la faute de la copie le reprendrait. Sur un seul processeur, un `Verrou` déjà pris est forcément un interblocage (il coupe les interruptions, rien ne peut l'interrompre pour le reprendre, sauf une exception ou un NMI) : `verrouiller` le dit par une panique au lieu de boucler en silence, à revoir avec le multiprocesseur. La panique peut toujours afficher : `preparer_panique` force déjà le verrou de la console.
- La page de zéros n'est jamais rendue : le parcours qui rend les cadres (retrait d'une plage, destruction de l'espace) la reconnaît et la saute. `pages::liberer` la refuserait par une panique, puisqu'elle ne vient pas du buddy.
- `mprotect` qui ajoute l'écriture ne rend jamais inscriptible une entrée qui désigne la page de zéros : la prochaine écriture passera par la copie.
- Le message d'un programme tué dit dans quelle zone était RIP, comme Linux (« segfault at … error 6 in libc.so.6[7f…+1a5000] ») : « … error 6 dans bonjour-c[401000+9a000] ». Ce sera précieux pour mettre `claude` au point.

**La politique de la mémoire** (choix de conception, commit à part) :
- **Réserve du noyau** : une demande venue d'un programme (page à la faute, table de pages de son espace) n'est servie que si l'allocateur garde au-dessus d'un seuil, celui de Linux : `min_free_kbytes` = √(16 × mémoire en Kio), entre 128 Kio et 256 Mio (environ 1,4 Mio pour 128 Mio, 5,7 Mio pour 2 Gio). Le noyau, lui, peut descendre sous le seuil.
- **Surengagement** (`OVERCOMMIT_GUESS`) : une zone privée inscriptible sans `MAP_NORESERVE` (et chaque extension du tas par `brk`) est refusée seulement si elle dépasse à elle seule toute la mémoire de la machine. Le reste est promis sans être compté. La sonde le confirme : 2 × la mémoire en lecture-écriture → ENOMEM ; avec `MAP_NORESERVE`, ou en lecture seule → accepté.
- **Le tueur OOM** : une page qui manque à la faute tue le programme (SIGKILL, code de sortie 137), avec le message « plus de memoire » et ce qu'il occupait. Linux choisit le plus gros processus ; avec un seul programme, c'est lui.
- `sysinfo` (mémoire totale, libre, temps depuis le démarrage) : ce que lisent `claude` et la glibc pour se dimensionner.
- Le budget de temps d'une seconde de l'étape 5 reste en 6a (les tests en dépendent) ; il deviendra RLIMIT_CPU en 6d.

**La disposition de l'espace d'un programme** (une seule fonction, comme `arch_pick_mmap_layout`) :
- Pile : sommet à 0x7fff_ffff_f000, comme aujourd'hui. Zone initiale de 128 Kio sous ce qu'occupent arguments et environnement (le `stack_expand` de `setup_arg_pages`), qui grandit jusqu'à 8 Mio. Arguments et environnement limités au quart de RLIMIT_STACK (2 Mio), comme Linux. Linux mesuré : zone initiale de 140 Kio, récursion de 7 Mio réussie, de 9 Mio arrêtée par SIGSEGV.
- `mmap_base` : 128 Mio sous le sommet de la pile (l'écart minimal de Linux, puisque 8 Mio de pile plus 1 Mio d'écart font moins) ; recherche des trous du haut vers le bas à partir de là, puis, si rien n'est trouvé, de bas en haut au-dessus, comme Linux.
- Tas : à la page qui suit le dernier segment, comme aujourd'hui ; il ne s'approche jamais à moins d'une page de la zone suivante.
- Segments ELF : sous `mmap_base` (la plage permise du lecteur ELF passe à cette borne : la pile peut toujours grandir jusqu'à sa limite).

**Les appels**, avec les codes d'erreur de Linux (vérifiés par la sonde) :
- `mmap` anonyme privé : `MAP_FIXED` (retire d'abord ce qui est là, tout ou rien), `MAP_FIXED_NOREPLACE` (EEXIST), `MAP_NORESERVE`, `MAP_POPULATE` (au mieux, ses échecs sont ignorés comme dans Linux), `MAP_STACK` (sans effet) ; adresse suggérée suivie si le trou est libre (après arrondi à la page supérieure), ignorée sinon ; sous 64 Kio : EPERM pour `MAP_FIXED`, arrondie à 64 Kio pour une suggestion. Erreurs : longueur nulle, ni `MAP_PRIVATE` ni `MAP_SHARED`, `MAP_FIXED` non aligné, décalage non aligné → EINVAL ; trop grand, plus de place, trop de zones → ENOMEM ; un fichier (pas de `MAP_ANONYMOUS`) → EBADF jusqu'à 6b. `MAP_SHARED`, `MAP_GROWSDOWN`, `MAP_HUGETLB`, `MAP_32BIT`, `MAP_SYNC` : refusés (EINVAL) avec un message du noyau qui le dit (`claude` ne s'en sert pas).
- `munmap` : adresse non alignée ou longueur nulle → EINVAL ; une plage sans rien de projeté → 0.
- `mprotect` : comme aujourd'hui (W+X permis, `PROT_NONE`, PROT_SEM ignoré), sur les zones, tout ou rien ; `PROT_GROWSDOWN` appliqué depuis le bas de la zone de pile, refusé ailleurs (EINVAL, comme Linux).
- `madvise` : adresse non alignée → EINVAL ; longueur nulle → 0 ; conseil inconnu → EINVAL ; partie non projetée → ENOMEM (après avoir traité le reste). `MADV_DONTNEED` et `MADV_FREE` : pages retirées, relues à zéro (permis pour `MADV_FREE`, qui autorise l'un ou l'autre), **sauf dans une zone de segment ELF**, où ils sont sans effet en 6a (voir « Ce que la relecture critique a changé », point 14) ; `MADV_WILLNEED`, `MADV_NORMAL`, `MADV_RANDOM`, `MADV_SEQUENTIAL`, `MADV_HUGEPAGE`, `MADV_NOHUGEPAGE`, `MADV_DONTDUMP`, `MADV_DODUMP`, `MADV_COLD`, `MADV_PAGEOUT` : acceptés, sans effet ; `MADV_POPULATE_READ` et `MADV_POPULATE_WRITE` : fautes servies d'avance ; `MADV_DONTFORK`, `MADV_DOFORK`, `MADV_WIPEONFORK`, `MADV_KEEPONFORK` : drapeaux de zone, pour le futur `fork` ; `MADV_MERGEABLE` : EINVAL (pas de KSM, comme un Linux compilé sans).
- `brk` : paresseux (aucune page mise à zéro d'avance), heuristique de surengagement, recul qui rend les pages touchées.

### Les commits

Dossier `06a-memoire/`, copie de `05-elf/` faite dans le commit 1. Chaque commit passe `verifier.sh` ; on indique ce qu'on doit lire sur le port série.

**0. Outillage : les dossiers de sous-étapes.** `verifier.sh` et `verifier-historique.sh` cherchent `[0-9][0-9]-*/` : `06a-memoire/` n'en est pas. Le motif devient `[0-9][0-9]*-*/`. Le `.gitignore`, qui nomme chaque dossier (`05-elf/suite/`, `05-elf/linux/construits/`), passe à des motifs (`*/suite/`, `*/linux/construits/`). *Vérification* : `verifier.sh` donne le même résultat qu'avant.

**1. La carte des zones, bibliothèque testée sur l'hôte.** Copie de `05-elf/` en `06a-memoire/`, et la bibliothèque `zones/` (no_std + alloc, sans `unsafe`), ses tests (cas à la main, puis le modèle au hasard), branchés sur `make tests-hote` (avec la vérification qu'elle se compile pour le noyau sans avertissement). Le noyau ne s'en sert pas encore. *Vérification* : `make tests-hote` ; QEMU comme à l'étape 5.

**2. Chaque programme a sa carte de zones.** Le processus porte un objet mémoire (le `mm_struct` de Linux : sa carte, ses tables, son tas, sa pile, ses compteurs). Les segments, le tas et la pile deviennent des zones ; `brk` et `mprotect` s'appuient sur elles ; les parcours par plages remplacent les boucles page par page. Tout reste projeté d'avance : **le comportement ne change pas**, c'est le commit à relire pour la structure. *Vérification* : exactement les lignes de l'étape 5 (`attendu.txt` et les deux `tests-attendu`).

**3. Fautes de page servies, page de zéros** (choix de conception). La faute de page telle que décrite plus haut ; la page de zéros ; la pile en zone qui grandit ; le .bss au-delà du fichier et le tas paresseux ; les copies du noyau servies puis reprises (`rep movsb` reprend où il s'était arrêté : RCX, RSI et RDI disent où il en était) ; la pile initiale écrite par le noyau en faisant venir ses pages ; les messages avec le nom de la zone ; la panique d'un verrou déjà pris. Tant que la politique du commit 4 n'est pas là, le budget de l'étape 5 reste : `brk` refuse toujours un tas plus grand que lui (compté sur la taille du tas, sans rien mettre à zéro), et une faute qui le dépasserait, ou un cadre qui manque, tue le programme. Le test `tas` ne change donc qu'au commit 4. *Tests* :
- `pile` : une récursion de 7 Mio réussit, une de 9 Mio est arrêtée (SIGSEGV), comme sur l'hôte ;
- `zero` : le programme lit une page jamais écrite (zéros), puis `getrandom` y écrit (copie à l'écriture faite par le noyau, dans une copie protégée), puis il relit des octets non nuls ; `write` d'un tampon jamais écrit envoie des zéros ;
- `recursion` (étape 5) s'arrête maintenant à 8 Mio, toujours par SIGSEGV ;
- `brk-boucle` écrit un octet par page à chaque tour, sinon il ne coûterait plus rien et le budget de temps ne l'arrêterait plus ;
- le test de SMAP du démarrage passe toujours (la règle du drapeau AC).

**4. La mémoire des programmes : surengagement, réserve du noyau, OOM** (choix de conception). Le budget par programme disparaît ; la réserve, l'heuristique, le tueur OOM, les tables comptées, `sysinfo`. *Tests* :
- `tas` (étape 5) : 300 Mio accordés par `brk` sur une machine de 128 Mio (ils ne coûtent rien tant qu'on n'y touche pas) : le programme affiche alors la ligne qu'il affichait déjà sous Linux, « 300 Mio acceptes (pas de budget) » ; une extension plus grande que toute la mémoire est refusée ;
- `oom` : un programme écrit dans 256 Mio de tas, page par page ; dans QEMU (128 Mio), il est tué (« plus de memoire », SIGKILL, code 137), la mémoire est rendue, et le programme suivant tourne ; sur l'hôte, il réussit. À mesurer : 28 000 fautes doivent tenir dans le budget de temps sous QEMU sans accélération ; sinon, démarrer ce scénario avec `-m 64M`.

**5. `mmap` et `munmap` anonymes.** Les appels et la recherche des trous décrits plus haut, le rendu des tables vides, la politique du TLB. *Tests*, dans un programme C (`gcc -static`, `linux/memoire.c`), qui affiche une ligne par vérification et tourne **aussi sur l'hôte** :
- 8 Gio réservés (`MAP_NORESERVE`) sur une machine de 128 Mio, trois pages écrites loin les unes des autres, puis rendus ;
- adresse suggérée suivie si libre, ignorée sinon ; `MAP_FIXED` remplace ; `MAP_FIXED_NOREPLACE` → EEXIST ;
- les erreurs (EINVAL, ENOMEM, EPERM, EBADF) ;
- 64 Gio réservés puis rendus en un seul `munmap` : le parcours par plages doit tenir dans le budget de temps (il le dépasserait page par page) ;
- un `munmap` au milieu d'une zone coupe la zone en deux, et les deux bouts restent utilisables ;
- `MAP_POPULATE`.
`make tests-hote` lance aussi ce programme sur l'hôte : chaque ligne doit dire « ok » sous le vrai Linux. **C'est la vérification automatique que nos codes d'erreur sont ceux de Linux.** Aucune vérification ne doit dépendre des réglages de la machine (la sonde a trouvé `mmap_min_addr` = 4096 dans un conteneur, 65 536 sur Ubuntu ; la quantité de mémoire) : les cas qui en dépendent restent dans les tests QEMU seulement.

**6. `mprotect` et `madvise` sur les zones.** *Tests* (`linux/memoire.c`, suite) : une zone coupée en trois par `mprotect` puis rendue à ses droits d'origine ; une page de garde `PROT_NONE` qui fait faute ; W+X (le JIT) ; `MADV_DONTNEED` qui fait relire des zéros ; `MADV_POPULATE_WRITE` ; les erreurs ; un `mprotect` qui ajoute l'écriture à une zone lue seulement (page de zéros en place) puis une écriture, qui doit passer par la copie.

**7. Pile exécutable si le programme la demande (PT_GNU_STACK).** Le lecteur ELF lit les drapeaux de PT_GNU_STACK ; la zone de pile reçoit l'exécution s'ils la demandent. *Tests* : un programme lié avec `ld -z execstack` exécute du code copié sur sa pile et le dit ; `executer-pile` (pile non exécutable) est toujours arrêté (« error 15 »). Le point est retiré de « Reste à faire ».

**8. La mémoire de `claude --version`, rejouée.** Un programme C qui refait la séquence anonyme relevée par `strace` : 8 Gio sans réservation, 1 Gio à une adresse suggérée, 64 Mio W+X bordés de deux pages `PROT_NONE` posées par `MAP_FIXED`, des réservations alignées puis rognées par `munmap`, les `madvise` dans leurs proportions (des centaines de `MADV_WILLNEED` et de `MADV_DONTNEED`), des pages écrites puis relues comme le ferait le ramasse-miettes. Il tourne sur l'hôte et dans QEMU. *Vérification* : « [linux] Memoire de claude --version rejouee : ok. »

**9. Projet : étape 06a terminée**, après la relecture `fin-d-etape` : `CLAUDE.md` (feuille de route : l'étape 6 et ses sous-étapes), `HISTORIQUE.md` (ce que 6a a fait, ce qui reste), les pièges nouveaux dans le skill (la faute de page servie : SMAP et AC, CR2 lu d'abord, verrous et `terminer`, page de zéros jamais rendue, tables rendues après le vidage du TLB).

`make trace` connaît les nouveaux appels (`mmap`, `munmap`, `madvise`, `sysinfo`).

### Ce que la relecture critique a changé dans ce plan

Relu contre le code de `05-elf/`, les manuels d'Intel et ce que fait Linux (sonde et sources) :

1. **SMAP et la faute servie.** Première idée : servir toute faute du noyau sur une adresse de programme dont l'instruction est dans la table d'exceptions. Faux : `lire_octet_direct`, le test de SMAP du démarrage, y est aussi, et sa faute (page présente, accès sans `stac`) aurait été servie à l'infini. D'où la condition sur le drapeau AC, celle de Linux.
2. **Le coût des parcours.** `proteger` et `brk` parcourent page par page ; avec les `munmap` de 2 Gio de `claude`, le noyau y passerait des secondes. Parcours par plages qui sautent les tables absentes, et un test de 64 Gio qui le vérifie par le budget de temps.
3. **Rendre une table.** L'invalidation de l'étape 5 ne concerne que les pages ; une table rendue sans vider les caches des niveaux supérieurs laisserait le processeur la suivre.
4. **Les tests de l'étape 5 qui changeraient de sens en silence** : `brk-boucle` ne coûterait plus rien (donc ne serait plus arrêté par le temps), `tas` ne serait plus refusé à 300 Mio, `recursion` s'arrêterait 64 fois plus bas. Chacun est réécrit pour tester la même chose qu'avant, et dit pourquoi.
5. **La page de zéros et `pages::liberer`** : elle ne vient pas du buddy, sa libération ferait paniquer le noyau à la sortie de tout programme qui l'a lue.
6. **`terminer` ne revient pas** : arrêter le programme depuis la faute en tenant le verrou du processus le laisserait pris pour toujours.
7. **Les copies du noyau vers une page de zéros** : `copier_vers_utilisateur` fait aujourd'hui EFAULT sur toute faute ; elle doit d'abord être servie (copie à l'écriture), comme une faute du programme.
8. **La pile initiale** est écrite par le noyau par la projection directe, ce qui suppose ses pages présentes : elle doit les faire venir d'abord.
9. **Les tests sur l'hôte** ne doivent dépendre d'aucun réglage de la machine (la sonde l'a montré avec `mmap_min_addr`).
10. **Outillage** : `verifier.sh` et `verifier-historique.sh` n'auraient pas vu `06a-memoire/` ; le `.gitignore` nomme chaque dossier.
11. **Le budget de mémoire de l'étape 5** aurait bloqué `claude` (169 Mo à l'accueil) : la politique de Linux le remplace.
12. **Pour la suite du découpage** : XSAVE n'est pas un prérequis de `claude` (Nehalem suffit, mesuré), TLS n'est pas l'affaire du noyau (Bun le fait), `claude --version` ne demande ni fils ni réseau. Trois hypothèses de l'étape 5 corrigées.
13. **Une faute sans processus.** Le test du démarrage (`tester_espace_utilisateur`) copie vers une page absente d'un espace créé à la main, sans processus en cours. Le gestionnaire chercherait le processus, et `processus::avec` panique quand il n'y en a pas. Règle : sans processus en cours, une faute du noyau sur une adresse de programme n'est pas servie (la table d'exceptions rend EFAULT, comme aujourd'hui). Et l'ordre compte : la règle de SMAP (point 1) passe avant toute recherche.
14. **`MADV_DONTNEED` sur le programme lui-même.** `claude --version` demande un `MADV_DONTNEED` de 54 Mo : Bun rend 54 Mo de sa section `.bun`, c'est-à-dire de son propre segment ELF inscriptible. Sous Linux, ces pages sont celles du fichier (une projection privée) : après `MADV_DONTNEED`, le programme relit le **fichier**, pas des zéros. En 6a, nos segments sont des copies sans fichier derrière : y mettre des zéros casserait Bun en silence. D'où : sans effet sur une zone de segment en 6a (le contenu reste celui du fichier, tant que le programme ne l'a pas modifié, ce qui est le cas ici), et le vrai comportement en 6b, avec le cache des fichiers. La trace montre aussi `MADV_DOFORK` sur 4 Gio au milieu d'une réservation de 8 Gio : `madvise` coupe des zones, comme `mprotect`.

### Risques

- **Le temps sous QEMU sans accélération** : le scénario OOM (28 000 fautes) et le test de 64 Gio doivent tenir dans le budget d'une seconde. Remède prévu : `-m 64M` pour le scénario OOM, et mesurer avant d'écrire les lignes attendues.
- **Les différences de disposition entre l'hôte et notre noyau** (l'ASLR de l'hôte) : les programmes C n'affichent que des faits (« ok »), jamais des adresses.
- **La taille du commit 3** : c'est le cœur de 6a. S'il devient trop gros à relire, il se coupe en deux (le mécanisme de la faute et la pile, puis le .bss et le tas paresseux), sans changer l'ordre du reste.

---

## 4. Décisions qui viendront plus tard (rien à trancher pour 6a)

- **6d : le binaire `claude` dans la CI.** Le télécharger depuis la distribution officielle, à une version figée et vérifiée par SHA-256 (comme wabt), ou ne lancer les tests de `claude` que dans le devcontainer. Le binaire n'est jamais commité (« All rights reserved »). Il faudra l'accord écrit de David pour qu'une session le télécharge et l'exécute.
- **6i : le jeton de l'abonnement.** `claude setup-token` donne un jeton longue durée ; il ira dans l'archive de démarrage construite sur la machine de David, jamais dans le dépôt ni la CI.
- **6m : le système de fichiers du disque** (ext2, ou le nôtre).

---

## 5. Pour l'environnement et les prochaines sessions

- **`qemu-user` dans le devcontainer** (paquet `qemu-user`) : `qemu-x86_64 -cpu Nehalem claude --version` dit en une seconde ce qu'un binaire exige du processeur. C'est ainsi que la question « AVX ou pas » a été tranchée ici, après deux rapports contradictoires.
- **`make tests-hote` lance les programmes de test sur Linux** (à partir du commit 5) : nos codes d'erreur sont comparés à ceux du vrai noyau à chaque construction, dans la CI aussi.
- **La trace de `claude --version`** est gardée hors du dépôt : elle servira de liste de courses à 6d.
- **Sécurité** : ne jamais garder ni diffuser une trace de `claude` lancé dans une session cloud ; il y lit le jeton de connexion de la session, même avec un autre `HOME`.
- **Un fil par sous-étape**, et une session Remote Control par fil, avec ce plan pour consigne (comme à l'étape 5).

## Sources

- Mesures : `readelf -hlSdV`, `strace -f` de `claude --version` et de l'écran d'accueil, `qemu-x86_64 -cpu {qemu64, Nehalem, Westmere, SandyBridge, Haswell, max}`, `/proc/<pid>/maps` et `status` de `claude` en marche ; sonde C de `mmap`, `munmap`, `mprotect`, `madvise` et de la pile sur Linux 6.18 (Ubuntu 24.04, glibc 2.39).
- Linux : `mm/mmap.c` (`get_unmapped_area`, `vm_unmapped_area`, `stack_guard_gap`, `expand_downwards`, `brk`), `mm/memory.c` (`do_anonymous_page`, `do_wp_page`, `zap_page_range`, `free_pgtables`), `mm/mprotect.c`, `mm/madvise.c`, `mm/util.c` (`__vm_enough_memory`, `OVERCOMMIT_GUESS`), `mm/page_alloc.c` (`min_free_kbytes`), `mm/oom_kill.c`, `arch/x86/mm/fault.c` (`do_user_addr_fault`, SMAP), `arch/x86/mm/mmap.c` (`mmap_base`, écart de 128 Mio), `arch/x86/mm/tlb.c` (`tlb_single_page_flush_ceiling`), `fs/exec.c` (`setup_arg_pages`), `fs/binfmt_elf.c` (PT_GNU_STACK).
- Intel SDM vol. 3A : 4.7 (code d'erreur de la faute de page), 4.10.3 et 4.10.4 (caches des traductions et des tables, ce qui oblige à invalider).
