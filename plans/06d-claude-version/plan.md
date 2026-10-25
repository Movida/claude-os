# Sous-étape 6d : `claude --version` — plan détaillé

Écrit le 25/10/2026 contre le code de `06c-dynamique/` (tag `etape-06c`), `CLAUDE.md`, `HISTORIQUE.md` (sections 16 à 19, dont « Reste à faire »), le découpage de l'étape 6 (`plans/06a-memoire/plan.md`), le plan et la relecture de 6c, et la trace de référence de `claude --version` (574 appels, un seul fil, gardée hors du dépôt). Ce qui est dit « mesuré » l'a été sur la machine de David (Linux 6.18.33.2-microsoft-standard-WSL2, Ubuntu 24.04, glibc 2.39, QEMU 8.2.2), par des sondes C et des démarrages de QEMU ; ce qui vient seulement de la lecture des sources est marqué « lu ». Le plan a ensuite été relu par un relecteur indépendant, en effort élevé, contre le code et contre Linux (une douzaine de sondes de plus) : section 9, ce que la relecture a changé.

**Le binaire `claude` n'a été ni téléchargé ni exécuté** : celui que la fonctionnalité `claude-code` du devcontainer a installé (paquet npm, 2.1.310) a seulement été lu, par `readelf`, `strings` et `sha256sum`.

---

## 1. Ce que demande `claude --version`

### Le binaire (lu, sans l'exécuter)

| | |
|---|---|
| Fichier | `@anthropic-ai/claude-code-linux-x64` 2.1.310, le paquet npm officiel de la plateforme (son fichier `claude`, que le `postinstall` du paquet `@anthropic-ai/claude-code` lie physiquement à `bin/claude.exe`), 291 638 640 octets, SHA-256 `b73676430af12f97316a798b8371f81d640f90a58bdcb8f3ce56a835bb47df56`. Licence : « © Anthropic PBC. All rights reserved. » |
| Format | ELF64 **ET_EXEC** à 0x200000, point d'entrée 0x1be7900, 10 en-têtes de programme, PT_INTERP `/lib64/ld-linux-x86-64.so.2`, six NEEDED (`librt`, `libc`, `ld-linux`, `libpthread`, `libdl`, `libm`), au plus GLIBC_2.26 : tout ce que 6c sait charger |
| Segments | R 27 Mo (0x200000), R+X 86 Mo (0x1be7900), R+W 178 Mo (0x6e08dc0, `p_filesz` = `p_memsz` : la section `.bun` et un petit `.bss` sont dans le fichier), TLS 22 Kio. Croissants, congruents modulo la page, sans page commune, jamais W+X : ce que vérifie déjà `formats::elf` |
| PT_GNU_STACK | RW, avec un `p_memsz` de 12,8 Mio (une taille de pile souhaitée) : Linux n'en lit que les drapeaux pour le fil principal (lu, `load_elf_binary`) ; nous aussi déjà |

### Les appels (la trace de référence, 574 appels)

**Déjà faits par 6a à 6c** : `brk`, `mmap` (35), `munmap`, `mprotect` (11), `madvise` (336 : `MADV_WILLNEED`, `POPULATE_READ`, `DONTFORK`, `DOFORK`, `NOHUGEPAGE`, `DONTNEED` sur 54 Mo de `.bun`), `openat`, `open`, `read`, `pread64`, `fstat`, `lseek`, `close`, `close_range(CLOSE_RANGE_CLOEXEC)`, `access`, `getcwd`, `fcntl(F_DUPFD_CLOEXEC, 1023)`, `ioctl(TCGETS)` (ENOTTY dans la trace comme chez nous), `arch_prctl`, `set_tid_address`, `set_robust_list`, `rseq` (ENOSYS chez nous, la glibc s'en passe), `prlimit64`, `sysinfo`, `getrandom`, `getpid`, `gettid`, `write`, `exit_group`.

**Manquants** (10 numéros) :

| Appel | Combien | Ce que fait Bun |
|---|---|---|
| `futex(FUTEX_WAKE_PRIVATE)` | 37 | réveille des attentes de verrous ; personne n'attend (un seul fil) |
| `rt_sigaction` | 13 | gestionnaires de SIGSEGV, SIGILL, SIGBUS, SIGFPE, SIGABRT, SIGTRAP, SIGSYS, SIGPWR ; SIGPIPE et SIGXFSZ ignorés. **Avec des drapeaux inconnus** (`0xffffffff00000000`), que Linux efface sans erreur |
| `sigaltstack` | 1 | une pile de 512 Kio pour les gestionnaires |
| `rt_sigprocmask` | 1 | débloque SIGPWR |
| `sched_getaffinity` | 3 | combien de processeurs (glibc `pthread_getattr_np` avec 32 octets, libuv avec 128) |
| `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME)` | 3 | nomme ses zones (« JSJITCode ») ; EINVAL dans la trace, et Bun continue |
| `epoll_create1`, `eventfd2`, `epoll_ctl` (ADD puis MOD) | 4 | sa boucle d'événements, créée mais jamais attendue ici |
| `uname` | 1 | |

**Les fichiers lus** : `/proc/self/maps` (deux fois, par tranches de 1024 octets, le `st_blksize` de procfs : c'est `pthread_getattr_np` de la glibc, qui y cherche la pile du fil principal), `/proc/self/statm` (deux fois), `/proc/self/cgroup` (deux fois, puis des fichiers de cgroup v1 : libuv, dont `strings` montre les formats dans le binaire), `/proc/sys/vm/overcommit_memory`, `/proc/sys/vm/mmap_min_addr`, `/sys/kernel/mm/transparent_hugepage/enabled`, `/sys/devices/system/cpu/online` (`get_nprocs` de la glibc ; `get_nprocs_conf` lit `possible`, mesuré), `access("/sys/devices/system/node/node1" … "node5")` (ENOENT attendu), `/etc/localtime` (absent chez nous : la glibc passe en UTC, lu).

### Le chargement de 300 Mo (mesuré)

Une image de 06c avec un fichier factice de 291 638 640 octets (de l'aléa, pas `claude`) dans l'archive, 304 Mo en tout :

| Disque de QEMU | Archive lue | Déballée | Fin des programmes |
|---|---|---|---|
| IDE (aujourd'hui) | **73,9 s** | 74,9 s | 75,8 s |
| virtio-blk (`if=virtio`) | **3,3 s** | 4,6 s | 5,2 s |
| 06c tel quel, IDE (11 Mo) | 2,2 s | 2,4 s | 3,0 s |

Notre chargeur n'y est pour rien : il appelle `int 0x13` (AH=0x42) par blocs de 32 Kio dans les deux cas. C'est le BIOS de QEMU (SeaBIOS) qui lit un disque IDE en entrées-sorties programmées, mot de 16 bits par mot de 16 bits, chacun traduit par l'émulateur ; son pilote virtio-blk, lui, fait une copie directe (DMA).

La mémoire : avec 512 Mio, le fichier est refusé au déballage (ENOSPC : le tmpfs a droit à la moitié de la mémoire, comme Linux) ; 1 Gio suffit ; avec 128 Mio, le chargeur refuse proprement (« pas assez de memoire libre pour le noyau et l'archive (E820) »). Avec `-m 2G -cpu Nehalem` et le disque virtio, les 98 lignes attendues de 06c sont là (seul change le compte du déballage, d'un fichier).

### Linux, sondé (Linux 6.18, WSL2, dans le devcontainer)

Attention : dans le conteneur, `/sys` et `/proc/sys` sont montés **en lecture seule** (`/proc/self/mounts`) ; une écriture y rend EROFS, alors qu'une machine ordinaire (la CI) rend EACCES ou EPERM. Les errno d'écriture ci-dessous pour `/sys` et `/proc/sys` sont ceux de Linux lu, pas mesurés.

- **`sched_getaffinity`** : la longueur est vérifiée avant le pid ; plus petite que le masque du noyau, ou pas un multiple de 8 → EINVAL (4 → EINVAL même avec un pid inconnu) ; sinon la taille du masque du noyau (8 ici, au plus 64 processeurs possibles ; 32 sur la machine de la trace) ; un pid inconnu → ESRCH.
- **`rt_sigaction`** : SIGKILL ou SIGSTOP avec une action → EINVAL, sans (lecture) → 0 ; signal 0 ou 65 → EINVAL, 64 → 0 ; `sigsetsize` ≠ 8 → EINVAL. **Les drapeaux hors de UAPI_SA_FLAGS sont effacés en silence** (`0xffffffff00000400` accepté, relu `SA_RESTORER|SA_SIGINFO`), SIGKILL et SIGSTOP retirés de `sa_mask` (un masque plein relu `~[KILL STOP]`).
- **`rt_sigprocmask`** : `how` invalide → EINVAL **seulement si `set` n'est pas nul** ; `sigsetsize` ≠ 8 → EINVAL. **`rt_sigpending`** : toute taille ≤ 8 (0 et 4 → 0), 16 → EINVAL. Un signal ignoré par défaut (SIGWINCH), bloqué puis envoyé, reste en attente ; débloqué, il disparaît ; passer à SIG_IGN fait disparaître un signal en attente.
- **`sigaltstack`** : la valeur initiale relue est {NULL, SS_DISABLE, 0} ; 2047 octets → ENOMEM, 2048 → 0 ; drapeaux inconnus → EINVAL ; SS_ONSTACK accepté en entrée, SS_AUTODISARM gardé ; SS_DISABLE remet adresse et taille à 0 ; une adresse non alignée est acceptée (celle de Bun l'est).
- **`raise` et `abort`** de la glibc 2.39, un seul fil : `gettid`, `getpid`, `tgkill` ; `abort` fait d'abord `rt_sigprocmask(SIG_UNBLOCK, [ABRT])`.
- **RLIMIT_CPU** : à la limite courante, SIGXCPU, **et Linux relève la limite courante d'une seconde** (`getrlimit` le montre ; ignoré ou non) ; pour (1, 3), SIGXCPU à 0,92 s puis 1,85 s, SIGKILL à 3 s ; **courante = dure tue directement par SIGKILL** (137, pas 152 : la limite dure est vérifiée d'abord) ; RLIMIT_CPU à 0 → SIGXCPU au tic suivant ; dormir ne compte pas (un `sleep(3)` sous (1, 2) survit, temps de calcul 0,000).
- **eventfd** : `read` de 4 octets → EINVAL, `write` de 0xffffffffffffffff → EINVAL, compteur nul en non bloquant → EAGAIN, débordement → EAGAIN, `EFD_SEMAPHORE` rend 1 ; drapeau inconnu → EINVAL ; F_GETFL : 0x802 (O_RDWR|O_NONBLOCK) pour `eventfd2(EFD_NONBLOCK)`, 0x2 sinon. `fstat` : mode **0600 sans bits de type**, uid 0, taille 0, `nlink` 1, `st_blksize` 4096, `st_dev` 0:16 (anon_inodefs), **le même inode pour eventfd et epoll** (l'inode anonyme unique) ; `/proc/self/fd/N` → `anon_inode:[eventfd]`, `anon_inode:[eventpoll]`. `lseek` → **0** (`noop_llseek`) ; `pread`, `pwrite` → ESPIPE ; `mmap` → ENODEV ; FIONREAD et TCGETS → ENOTTY.
- **epoll** : `epoll_create1(1)` → EINVAL, `epoll_create(0)` → EINVAL ; `epoll_ctl` : `event` nul avec ADD → **EFAULT, avant EBADF** (même pour le descripteur 999), DEL avec `event` nul → 0 ; ADD deux fois → EEXIST, MOD ou DEL d'un absent → ENOENT, l'epoll lui-même → EINVAL, un epoll dans un epoll accepté, une boucle → ELOOP, opération inconnue → EINVAL, epfd qui n'est pas un epoll → EINVAL, fd fermé → EBADF ; EPOLLEXCLUSIVE avec MOD, ou MOD d'une inscription EPOLLEXCLUSIVE → EINVAL. **EPERM pour ce qui ne sait pas dire « prêt »** (pas de `poll`) : un fichier ordinaire, un dossier, `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`, `/proc/self/maps`, `statm` ; **accepté** : `/dev/random`, `/proc/sys/...`, `/sys/...`, un eventfd, un epoll, un terminal. Une inscription est le couple (fichier ouvert, numéro) : après `close` d'un numéro dont un `dup` vit encore, MOD par l'ancien numéro → EBADF, ADD du `dup` → 0. `read` d'un epoll → EINVAL ; `epoll_wait` avec 0 événements → EINVAL.
- **futex** :

  | Cas | Linux |
  |---|---|
  | WAKE_PRIVATE à l'adresse 0 ou sur une page PROT_NONE | 0 (rien n'est lu) |
  | WAKE partagé (sans PRIVATE) aux mêmes adresses | **EFAULT** (`get_futex_key` résout l'adresse) |
  | adresse non alignée | EINVAL |
  | WAIT : la valeur diffère → EAGAIN ; adresse 0 → EFAULT ; une page en lecture seule | permis |
  | `FUTEX_WAIT\|FUTEX_CLOCK_REALTIME` | **ENOSYS** (permis seulement avec WAIT_BITSET, WAIT_REQUEUE_PI, LOCK_PI2) |
  | WAIT_BITSET, WAKE_BITSET avec un bitset nul | EINVAL |
  | délai invalide (`tv_nsec` ≥ 10⁹, `tv_sec` négatif) | **EINVAL, avant la comparaison** |
  | délai à une adresse invalide | EFAULT |
  | délai nul, délai absolu passé | ETIMEDOUT |
  | REQUEUE, CMP_REQUEUE, WAKE_OP | réussissent (0, EAGAIN pour CMP_REQUEUE si la valeur diffère) |
  | LOCK_PI | ESRCH (sur une valeur qui désigne un fil inconnu) |
  | opération inconnue | ENOSYS |

- **`prctl`** : `PR_SET_VMA` **réussit sur ce noyau** (CONFIG_ANON_VMA_NAME), EINVAL sur celui de la trace : un test ne peut pas en dépendre. `PR_SET_NAME` tronque à 15 octets ; option inconnue → EINVAL.
- **`uname`** : « Linux », le nom de la machine, « 6.18.33.2-microsoft-standard-WSL2 » (la version de Linux, puis celui qui l'a construit), « #1 SMP PREEMPT_DYNAMIC … », « x86_64 ».
- **`/proc`** : `/proc/self` → le pid (lien 0777 à root) ; `/proc/self/` 0555 à l'utilisateur, `nlink` 9 ; `/proc` inode 1, `nlink` 384 (ses sous-dossiers), `/proc` et `/sys` sur deux `st_dev` différents ; **`st_blksize` 1024 dans tout procfs** (4096 dans sysfs) ; `maps` : `debut-fin rwxp décalage MA:MI inode`, des espaces jusqu'à la colonne 73, le nom (le chemin canonique : `/usr/lib/x86_64-linux-gnu/libc.so.6`, pas `/lib/...` ; un fichier ouvert par un lien est nommé par sa cible ; « (deleted) » pour un fichier effacé ; `[heap]`, `[stack]`, `[vdso]`, `[vvar]`), une zone anonyme sans nom finit par `00000000 00:00 0 ` (une espace) ; mode 0444 à l'utilisateur, taille 0 ; `exe` : lien 0777 à l'utilisateur ; `/proc/sys/vm/overcommit_memory` : 0644 à root. `/proc/self/cgroup` : `0::/` (cgroup v2, à la racine).
- **Lire `/proc` et `/sys`** : trois comportements.

  | Fichier | lire 1 octet, puis lire | `pread(…, 1)` | SEEK_END | SEEK_DATA |
  |---|---|---|---|---|
  | `/proc/self/maps`, `statm` (seq_file) | le 1er octet, puis la suite | la suite | EINVAL | EINVAL |
  | `/proc/sys/vm/...` (`proc_dointvec`) | le 1er octet, **puis 0 (fin)** | **0** | **0** | **ENXIO** |
  | `/sys/...` (kernfs) | le 1er octet, puis la suite | la suite | **4096** | **0** |

- **Modifier dans `/proc`** (`/proc/self/maps`, dont le processus est propriétaire) : `chown` vers les mêmes identifiants → **0**, `utimensat(NULL)` → **0**, `chmod`, `fchmod` → EPERM, `unlink` → **EPERM**, `truncate` → EACCES, `ftruncate` d'un descripteur en lecture → EINVAL, `rmdir("/proc/sys")` → EACCES, `mkdir`, `symlink` dans /proc → **ENOENT** (la recherche d'un nom absent échoue au lieu de rendre un nom libre), `O_CREAT|O_EXCL` sur `maps` → EEXIST, `rename` ou `link` depuis le tmpfs vers /proc → EXDEV et ENOENT, à l'intérieur de /proc → ENOENT ; `open(maps, O_WRONLY)` → EACCES ; `mmap` → ENODEV.
- **`/sys`** : `devices/system/cpu/online` 0444, taille **4096** (sysfs annonce une page) ; `kernel/mm/transparent_hugepage/enabled` **0644**, `always [madvise] never` ; `/sys/devices/system/cpu` 0755, `/sys` 0555.

---

## 2. En bref

6d fait tourner le vrai `claude` 2.1.310 jusqu'à sa première ligne : « 2.1.310 (Claude Code) » sur le port série. Il faut :

- **Le binaire dans l'archive** : téléchargé à une version figée depuis la distribution officielle, vérifié par SHA-256, jamais commité ni publié (à confirmer par David, § 8) ; 300 Mo lus par le chargeur, que QEMU sert maintenant par un disque **virtio-blk** (le chargeur ne change pas) ; `-m 2G -cpu Nehalem`.
- **`/proc` et `/sys`** : deux systèmes de fichiers du noyau, **montés** à côté du tmpfs, dont le contenu est fabriqué à la lecture, avec les trois comportements de Linux : `maps`, `statm`, `exe`, `/proc/sys/vm/...`, `cpu/online`, `transparent_hugepage/enabled`.
- **Les signaux enregistrés** (`rt_sigaction`, `rt_sigprocmask`, `sigaltstack`), pas encore délivrés (6f) ; l'action par défaut et SIG_IGN appliqués quand aucune livraison n'est en jeu.
- **eventfd et epoll** créés et réglés ; l'attente, en 6f.
- **Les petits appels** : `futex` exact pour un seul fil, `uname`, `sched_getaffinity`, `prctl`.
- **RLIMIT_CPU** remplace le budget fixe d'une seconde : infini par défaut, comme Linux.

Jalon : `claude --version` affiche « 2.1.310 (Claude Code) », sort avec 0, et le noyau dit « memoire rendue : ok ».

---

## 3. Les points à challenger : verdicts

| Point | Verdict | Pourquoi |
|---|---|---|
| D'où vient `claude` | **Téléchargé par le Makefile** depuis le registre npm (`@anthropic-ai/claude-code-linux-x64`, 2.1.310, le paquet officiel de la plateforme), **le binaire vérifié par SHA-256** (celle mesurée ci-dessus), gardé dans un cache hors du dépôt (`~/.cache/claude-os/`) que partagent les sous-étapes suivantes. **À décider par David** (§ 8) | La ligne attendue « 2.1.310 (Claude Code) » exige une version figée : celle du devcontainer suit la dernière version à chaque reconstruction. Même méthode que wabt (version figée, empreinte vérifiée), pour la VM de David comme pour la CI. La somme porte sur le binaire lui-même : c'est ce qu'on exécute. Écartés : copier le binaire du devcontainer (rien à télécharger, mais la version dérive et la CI ne l'a pas) ; le compartiment de l'installateur natif (`claude.ai/install.sh`) : officiel aussi, mais le registre npm est le canal que le devcontainer utilise déjà, et ses versions publiées sont immuables. Jamais commité ni publié : ni dans le dépôt, ni dans une pièce ou un cache de la CI (`actions/cache` est lisible par une demande de fusion venue d'une copie du dépôt), ni l'image `boot.bin` qui le contient. |
| Lire 300 Mo au démarrage | **Disque virtio-blk dans QEMU** (`-drive ...,if=virtio`) pour l'image de l'étape et celle de `make trace` ; le chargeur ne change pas | Mesuré : 74 s en IDE contre 3,3 s, avec le même `int 0x13`. Rien à écrire : le BIOS de QEMU a son pilote virtio-blk. Écartés : notre propre pilote de disque dès maintenant (c'est 6l) ; l'interface fw_cfg de QEMU (propre à QEMU, et le noyau ne serait plus chargé comme sur une machine) ; ne charger qu'une partie de l'archive (le noyau n'a pas encore de disque pour lire le reste). Sur une vraie machine, c'est le BIOS qui lit (AHCI par DMA : rapide ; clé USB « legacy » : lent), noté dans « Reste à faire » : à terme, le noyau lira `claude` lui-même sur son disque (6l). Les images de `make tests-qemu` (`test-garde`, `test-gros`, `test-programmes`) se construisent sur la petite archive des tests et restent sur IDE : les deux chemins du BIOS restent essayés. |
| La mémoire de la machine | **`-m 2G`** pour l'image de 6d | Mesuré : 1 Gio suffit (le tmpfs a droit à la moitié de la mémoire, et `claude` pèse 291 Mo), 512 Mio non. 2 Gio laissent de la marge pour les 169 Mo résidents de l'accueil (6i). Les tests à 128 Mio (OOM) restent dans leur propre image. |
| Le processeur | **`-cpu Nehalem`** pour l'image de 6d | Mesuré en 6a sous `qemu-x86_64` : qemu64 → SIGILL (il faut SSE4.2 et POPCNT), Nehalem suffit, sans AVX. Les 98 lignes de 06c passent avec Nehalem (mesuré). `make tests-qemu` garde qemu64 et `-cpu max`. |
| `/proc` et `/sys` : un vrai montage, des inodes spéciaux dans le tmpfs, ou des chemins interceptés dans `open` | **Un vrai montage** (le `vfsmount` de Linux) : une table des montages, un objet du système de fichiers devient le couple (système, numéro), la résolution traverse les points de montage par le trait `Arbre`, comme 6b l'avait prévu (`chemins.rs`, `vfs.rs`) | C'est ce que fait Linux, et ce qu'il faudra de toute façon pour le disque de 6l (ext2 monté), les `/proc/<pid>` de plusieurs processus (6k), l'inode anonyme d'eventfd et d'epoll (un système non monté de plus, l'anon_inodefs de Linux). Des inodes spéciaux dans le tmpfs : `/proc/self` ne pourrait pas dépendre de qui lit, root pourrait les effacer, `st_dev` serait celui de la racine. Intercepter les chemins qui commencent par `/proc` : un `..`, un lien, un dossier courant dans /proc le contourneraient. |
| Le contenu : fabriqué à l'ouverture d'un coup, ou à la lecture | **À la lecture, avec les trois comportements de Linux** (§ 1) : `/proc/<pid>` comme `seq_file` (enregistrement par enregistrement : le fichier ouvert garde sa position et l'endroit où reprendre, pour `maps` l'adresse de fin de la dernière zone écrite, comme `m_start`) ; `/proc/sys` comme `proc_dointvec` (la valeur lue d'un trait à la position 0, rien ailleurs) ; `/sys` comme kernfs (`seq_file` de taille annoncée 4096, `generic_file_llseek`) | Le contenu est toujours celui du moment, et la mémoire bornée : 65 530 zones font 6 Mo de `maps`, plus qu'un bloc du tas (4 Mio au plus). Une lecture `seq_file` à une autre position (`pread`, `lseek` en arrière) refait le parcours depuis le début jusqu'à elle, comme `traverse`. |
| `/proc/self/cgroup` | **Absent** (ENOENT), comme un Linux construit sans CONFIG_CGROUPS | Nous n'avons pas de cgroups ; prétendre en avoir (« 0::/ ») serait inventer. libuv traite son absence comme « aucune limite » (lu, de mémoire des sources : `uv_get_constrained_memory` → 0 ; rien de vérifié pour WebKit) ; **à vérifier sur `claude` au commit 9** : s'il en a besoin, « 0::/ » (un processus à la racine de cgroup v2, ce que montre la sonde) et aucun fichier sous `/sys/fs/cgroup`. |
| `/sys/kernel/mm/transparent_hugepage/enabled` | **`always madvise [never]`**, 0644 | Ce que 6a a déjà promis : `MADV_HUGEPAGE` est accepté « comme sur un Linux dont les grandes pages sont réglées sur never ». |
| `uname` | **sysname « Linux », release « 6.18.0-claude-os », version « #1 », machine « x86_64 », nodename et domainname « (none) »** | Les programmes testent `sysname` et lisent `release` pour choisir des fonctions : on annonce la version de Linux dont on imite le comportement (6.18, celle des sondes), suivie de qui l'a construit, comme WSL (mesuré). « (none) » est le nom par défaut de Linux tant que personne n'a appelé `sethostname` (son UTS_NODENAME). |
| Le numéro des programmes | **Un numéro neuf par programme lancé, à partir de 2** ; `getppid` rend 1 : le noyau tient le rôle d'init | Aujourd'hui tout programme est le pid 1. Sous Linux, l'init (SIGNAL_UNKILLABLE) ignore les signaux à action par défaut qu'il s'envoie : `raise(SIGTERM)` n'y fait rien, et des programmes traitent le pid 1 à part. Le lanceur joue le rôle d'init ; en 6k, un vrai `/init` sera le 1 et `claude` un de ses descendants, comme ici. Le noyau-init n'a pas d'entrée dans /proc (écart écrit, jusqu'en 6k). |
| Les signaux en 6d | **Enregistrés et rendus fidèlement** (§ 1) ; **appliqués quand aucune livraison n'est en jeu** : SIG_IGN et l'action par défaut, pour `kill`, `tkill`, `tgkill` vers soi-même et pour SIGXCPU ; un signal bloqué attend, comme Linux ; **un gestionnaire n'est jamais appelé** (6f) | `abort()` de la glibc passe par `tgkill(SIGABRT)` : si `claude` plante, on verra « SIGABRT » plutôt qu'une faute dans `abort`. Une faute (SIGSEGV...) d'un programme qui a un gestionnaire arrête toujours le programme, le message le dit (« gestionnaire enregistre, livraison en 6f ») : sous Linux, celui de Bun afficherait son rapport de plantage. SIGTSTP, SIGTTIN et SIGTTOU vers un groupe de processus orphelin (le nôtre, sans parent dans l'espace utilisateur) sont jetés, comme Linux (lu, `get_signal`) ; SIGSTOP arrête le programme avec un message (sans contrôle des tâches, personne ne pourrait le relancer). `kill(0, s)` vise soi-même, `kill(-1, s)` rend ESRCH (aucun autre processus). |
| eventfd et epoll en 6d | **eventfd complet sauf l'attente** ; **epoll : création et liste d'intérêt** (`epoll_ctl` avec toutes ses vérifications, § 1), `epoll_wait` en 6f | `claude --version` crée sa boucle sans l'attendre. L'attente demande que chaque sorte de fichier sache dire « prêt » et réveiller qui attend : c'est 6f, avec les tubes et `poll`. Chaque sorte dit dès 6d si elle saura le faire (le `file_can_poll` de Linux, qui décide de l'EPERM) : la console oui (un terminal), `/dev/random` oui, `/dev/urandom`, `/dev/null`, `/dev/zero`, `/dev/full` non, les fichiers du tmpfs non, `/proc/<pid>` non, `/proc/sys` et `/sys` oui, eventfd et epoll oui. |
| `futex` | **Exact pour un seul fil** (le tableau du § 1) : WAKE, WAKE_BITSET, REQUEUE, CMP_REQUEUE, WAKE_OP (qui fait son opération sur la seconde adresse) → personne à réveiller ; WAIT, WAIT_BITSET : EAGAIN si la valeur diffère, sinon attente du délai puis ETIMEDOUT ; **une attente sans délai, que rien ne peut finir, arrête le programme** (SIGKILL, 137, « attente sans fin : un seul fil, rien ne peut la terminer ») ; les futex PI → ENOSYS jusqu'en 6e (écart écrit) | Avec un seul fil et sans livraison de signaux, une telle attente ne finirait jamais : Linux bloquerait pour toujours, nous le disons. Le vrai futex (files d'attente par adresse) vient avec les fils, en 6e. La même règle pour un `read` ou un `write` bloquants d'un eventfd. Le délai relatif s'arrondit au tic supérieur (jamais une attente plus courte que demandé). |
| RLIMIT_CPU | **La limite de Linux** : par processus, infinie par défaut ; le temps compté tic par tic quand le programme s'exécute (le `account_process_tick` de Linux), pas quand il attend ; d'abord la limite dure (SIGKILL), puis la courante (SIGXCPU, et la courante relevée d'une seconde, comme `check_process_timers`) | Le budget fixe d'une seconde de l'étape 5 arrêterait `claude` et n'existe pas sous Linux. Les tests qui en dépendaient posent eux-mêmes leur limite (`prlimit64`), comme le ferait un programme sous Linux : `boucle` et `brk-boucle` à (1 s, infini), et `memoire` (son munmap de 64 Gio doit tenir en une seconde, sinon le test ne mord plus). **Écarté : une option du lanceur** (`--cpu=` comme `--dir=`) : une seconde entorse à la syntaxe de `sh`, et rien de tel n'existe à l'`execve` de Linux ; en 6k, le shell aura `ulimit -t`. Un programme qui s'emballe dans `make test` est arrêté par le `timeout` de QEMU. |
| `sched_getaffinity` | **Un processeur** : le masque {0}, la valeur rendue 8 | Comme Linux à un processeur (mesuré : la taille du masque du noyau), avec ses EINVAL et ESRCH dans l'ordre mesuré. |
| `prctl` | **`PR_SET_NAME` et `PR_GET_NAME`** : le nom du programme, 15 octets, celui qu'affichent les messages du noyau (le `comm` de Linux, que montre aussi son tueur OOM) ; **`PR_SET_VMA` → EINVAL**, comme un Linux sans CONFIG_ANON_VMA_NAME (celui de la trace) ; le reste EINVAL avec un message | Nommer les zones demanderait un nom par zone dans `zones/`, comparé à chaque fusion : utile au débogage, pas à `claude`, qui continue sans. |
| Où mettre `claude` dans l'archive | **`/usr/local/bin/claude`** | Ce qui ne vient pas de la distribution va dans `/usr/local`, comme `libessai.so` en 6c. |
| `make trace` sur l'hôte | **Les noms des appels seulement**, `claude` lancé avec un environnement vide (`env -i`) et un `HOME` neuf | La règle du projet : jamais de trace de `claude` qui pourrait contenir un jeton. Sans environnement ni `HOME`, il n'a rien à lire ; et la sortie de `strace` passe par un tuyau qui ne garde que le nom de chaque appel (`strace -f -o /dev/stdout ... \| sed`), jamais par le terminal. La trace de notre noyau n'imprime que des nombres, et l'archive ne contient aucun secret. Les horloges (`clock_gettime`...) passent par le vDSO sous Linux et n'apparaissent pas dans `strace` ; chez nous ce sont de vrais appels (pas de vDSO avant 6m) : notre trace en aura plus. |
| Le chemin d'un fichier dans `maps` | **Le chemin canonique, calculé à l'ouverture** (le `d_path` de Linux) : les dossiers réellement traversés, liens résolus, à travers les montages, gardé dans le fichier ouvert ; « (deleted) » s'il n'a plus de lien ; aussi pour les fichiers que le noyau ouvre lui-même (l'exécutable, ld-linux) ; son calcul ne fait jamais échouer `open` (au-delà de 4096 octets ou sans mémoire, un nom de repli) | Linux recalcule le chemin à la lecture (un renommage se voit) ; nous gardons celui de l'ouverture (écart écrit) : il faudrait au tmpfs un parent par fichier, qu'un lien physique rend ambigu (Linux tient le `dentry` de l'ouverture). |

---

## 4. Conception

### Les points de montage (`vfs.rs`, `fichiers/`)

- **La table des montages** : le tmpfs à la racine, `/proc` (procfs) et `/sys` (sysfs) montés au démarrage sur deux dossiers du tmpfs créés pour eux (`/proc` et `/sys` de l'archive, 0555, comme ceux d'une distribution), dans l'ordre de Linux (`proc_root_init`, `sysfs_init`, montés par l'init ; ici par le noyau, qui joue le rôle d'init).
- **Un objet** devient `Objet { systeme, numero }` (le couple `vfsmount` + inode). `Arbre` est implémenté sur la vue de tous les systèmes : `chercher` dans un dossier qui est un point de montage passe à la racine du système monté ; `parent` de la racine d'un système monté rend le parent du point de montage (`follow_up` de Linux). La résolution (`chemins.rs`) ne change pas, comme promis en 6b.
- **Le fichier ouvert** ne tient plus forcément un `Ouvert` du tmpfs : son objet est un `enum` (un fichier du tmpfs, un fichier d'un système du noyau, l'inode anonyme). Tout ce qui suppose aujourd'hui un `Ouvert` (`fstat`, `fermer`, les projections, `FIONREAD`, ETXTBSY) choisit d'après lui ; le compilateur montre chaque endroit.
- **Les appels** (`appels_fichiers.rs`) choisissent les opérations d'après le système de l'objet, comme Linux par `inode->i_op` et `file->f_op`. Dans procfs et sysfs, une modification échoue avec l'errno de Linux (§ 1 : ENOENT pour créer, EXDEV ou ENOENT pour `rename` et `link`, EPERM pour `chmod` et `unlink`, 0 pour un `chown` qui ne change rien et `utimensat(NULL)` par le propriétaire...).
- **`stat`** : un `st_dev` par système (tmpfs 0:20 comme aujourd'hui, procfs, sysfs et l'inode anonyme les suivants), que voient `stat` et `maps` ; `st_blksize` par système (procfs 1024, les autres 4096) ; l'inode 1 pour la racine de procfs et de sysfs. `getcwd` traverse les montages ; `chdir("/proc")` puis `..` remonte à la racine.
- **La bibliothèque** `fichiers/` apprend un **système de fichiers du noyau** générique (`noyaufs.rs`, sans `unsafe`, testé sur l'hôte) : un arbre décrit par une table (nom, mode, propriétaire, enfants ou « source » du contenu), à la façon des `proc_dir_entry` et des tables `ctl_table` de Linux ; des dossiers dynamiques (la liste des pid de /proc) ; des liens dont la cible est calculée (`/proc/self`). Le contenu vient d'une « source » que fournit le noyau, d'une de trois sortes : à enregistrements (`seq_file` : début, suivant, écrire l'enregistrement, et le lecteur générique qui découpe en lectures de N octets avec sa position), valeur de `/proc/sys`, attribut de sysfs. Testé sur l'hôte : la traversée des montages (`..`, liens, barre finale) par la résolution existante, `getdents` stable, les lectures morcelées et à une autre position, comparées au contenu d'un seul trait, et les trois `lseek`.

### `/proc`

- `/proc/self` : lien vers le pid du lecteur (la cible calculée à la résolution, comme le `proc_self_get_link` de Linux ; la vue garde le texte du pid, `cible` rendant une tranche empruntée) ; `/proc/<pid>/` (0555, au processus) : `maps`, `statm` (0444), `exe` (lien 0777 vers le chemin canonique de l'exécutable : Linux saute directement au fichier, un « lien magique » ; nous résolvons son texte, écart écrit) ; `/proc/sys/vm/overcommit_memory` (« 0\n » : OVERCOMMIT_GUESS, ce que fait 6a), `/proc/sys/vm/mmap_min_addr` (« 65536\n », notre `ADRESSE_MIN`), 0644 à root. Le reste viendra avec son besoin (`/proc/self/fd` en 6f, `/proc/self/task` en 6e, `/proc/meminfo` si une mesure le demande).
- **`maps`** : une ligne par zone, au format mesuré (`%08lx-%08lx %c%c%c%c %08llx %02x:%02x %lu`, des espaces jusqu'à la colonne 73, le nom) ; `p` partout (pas de MAP_SHARED) ; pour une zone de fichier, son décalage, le `st_dev` et l'inode du fichier, son chemin canonique ; sinon `[heap]` (la zone du tas), `[stack]` (la zone de pile), rien pour une zone anonyme. Lu sous le verrou du processus (la zone qui suit la dernière adresse écrite), puis le chemin sous celui des fichiers, dans cet ordre ; la ligne est copiée vers le programme hors des deux verrous.
- **`statm`** : `taille résident partagé texte 0 données 0`, en pages, comme Linux (`task_statm`) : la taille virtuelle (`Memoire::taille_virtuelle`), les pages en place (`EspaceUtilisateur::pages` + `pages_fichier`, déjà comptées depuis 6a et 6b), les pages de fichier, le texte (fin arrondie à la page moins début du segment exécutable du programme, gardés au chargement : 21 025 pages pour `claude`, ce que dit la trace), les données (zones privées inscriptibles hors pile, plus la pile : `data_vm + stack_vm`), sommées sur les zones à la lecture.

### `/sys`

`/sys/devices/system/cpu/online`, `possible`, `present` (« 0\n » : un processeur ; 0444), `/sys/kernel/mm/transparent_hugepage/enabled` (« always madvise [never]\n », 0644 ; une écriture : EACCES pour l'utilisateur 1000 par les droits). À root, taille annoncée 4096. Pas de `/sys/devices/system/node` : les `access(node1...)` de Bun rendent ENOENT, comme sur une machine sans NUMA (lu).

### Les signaux (`signaux.rs`)

Par processus (les `sighand` de Linux, partagés par les fils en 6e) : 64 actions (gestionnaire, drapeaux réduits à UAPI_SA_FLAGS, masque sans SIGKILL ni SIGSTOP, `sa_restorer`) ; par fil : le masque bloqué, la pile de secours, les signaux en attente. `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`, `sigaltstack` avec les règles mesurées (§ 1). `kill`, `tkill`, `tgkill` vers soi-même (un autre pid → ESRCH) : signal 0 → 0 ; sinon, s'il est bloqué, il attend (un signal ignoré, ou passé à SIG_IGN, ne s'ajoute pas ou disparaît) ; non bloqué : SIG_IGN → rien ; l'action par défaut (terminer, terminer avec image mémoire, ignorer, arrêter : la table de Linux, `sig_kernel_*`) ; un gestionnaire → le programme est arrêté avec « signal N, gestionnaire enregistre : livraison en 6f ». Débloquer un signal en attente l'applique de la même façon.

Le numéro du processus : un compteur du lanceur, à partir de 2 ; `getpid`, `gettid`, `set_tid_address`, `prlimit64`, `sched_getaffinity`, `kill` et `/proc/self` le lisent.

### eventfd et epoll (`evenements.rs`)

- **L'inode anonyme** : un système de fichiers du noyau non monté (l'anon_inodefs de Linux), un seul inode (mode 0600 sans type, à root, `st_dev` à lui), que voient `fstat` et, plus tard, `/proc/self/fd`.
- **eventfd** : le compteur (u64), `EFD_SEMAPHORE`, `EFD_NONBLOCK`, `EFD_CLOEXEC` ; `read` (8 octets au moins) et `write` avec les règles mesurées ; `lseek` → 0, `pread`/`pwrite` → ESPIPE, `mmap` → ENODEV, FIONREAD et TCGETS → ENOTTY ; bloquant sur un compteur vide (ou plein) : le programme est arrêté (la règle du futex). `eventfd` et `eventfd2`.
- **epoll** : `epoll_create` (taille > 0), `epoll_create1` (EPOLL_CLOEXEC seul), `epoll_ctl` ADD, MOD, DEL avec les règles mesurées (dont l'EPERM par sorte, l'epoll dans un epoll et ELOOP, EPOLLEXCLUSIVE) ; une inscription est le couple (fichier ouvert, numéro). Quand un fichier ouvert se ferme (sa dernière référence), il quitte les listes qui le contiennent (`eventpoll_release`) ; quand un epoll se ferme, sa liste est rendue. `epoll_wait`, `epoll_pwait`, `epoll_pwait2` : ENOSYS avec un message, jusqu'en 6f.

### Les petits appels

`futex` (le tableau du § 1), `uname`, `sched_getaffinity`, `sched_yield` (0), `prctl`. Le délai d'un futex s'attend comme le fait déjà le noyau (`sti ; hlt` jusqu'au tic voulu, arrondi au tic supérieur), et ce temps ne compte pas dans RLIMIT_CPU.

### RLIMIT_CPU (`tache.rs`, `processus.rs`)

Le processus compte ses tics de calcul (à chaque tic d'horloge où il s'exécute, en anneau 3 ou dans un appel système pour lui ; un compteur atomique lu sans prendre le verrou du processus, comme `DEPART` aujourd'hui) ; `CLOCK_PROCESS_CPUTIME_ID` les lit (aujourd'hui le temps écoulé depuis le départ, ce qui ne sera plus juste dès qu'un futex attend). À chaque retour vers l'anneau 3 (là où est aujourd'hui `verifier_budget`) : au-delà de la limite dure, SIGKILL ; au-delà de la courante, SIGXCPU, et la courante relevée d'une seconde (sans dépasser la dure). Le message dit la limite (« limite de temps de calcul atteinte (RLIMIT_CPU 1 s) »).

### Le binaire et la machine

- **Le Makefile** : `CLAUDE_VERSION = 2.1.310`, l'URL de l'archive npm (`https://registry.npmjs.org/@anthropic-ai/claude-code-linux-x64/-/claude-code-linux-x64-2.1.310.tgz` ; le membre `package/claude` est confirmé par le `package.json` du paquet installé), `CLAUDE_SHA256` (celle du binaire). Téléchargé une fois dans `~/.cache/claude-os/claude-2.1.310` : `curl -sSfL`, puis `tar -xzOf … package/claude` vers un fichier temporaire (un seul membre, aucun autre fichier ni lien créé), la somme vérifiée, puis `mv` : une copie à moitié écrite ne sert jamais.
- **L'archive** : `archive.sh` lit les chemins tels quels (sans `~` ni `$HOME`) ; `archive.txt` garde `dir /usr/local/bin`, et le Makefile y ajoute la ligne du binaire avec le chemin du cache, comme il fabrique déjà la description de `tests.cpio`. Rien n'entre dans le dossier de l'étape, `.gitignore` n'a rien à apprendre. **`racine/etc/demarrage`** : `/usr/local/bin/claude --version` en dernière ligne (ce qui précède a déjà dit si le noyau va bien).
- **La ligne de QEMU** de l'étape (`make run`, `make test`, `make debug`, `make trace`...) : `-drive format=raw,file=boot.bin,if=virtio -cpu Nehalem -m 2G`. Pour `verifier.sh`, qui lance QEMU depuis la racine du dépôt : `make -s qemu-disque` (l'interface : `virtio`) et `make -s qemu-options` (`-cpu Nehalem -m 2G`), sans chemin.
- **Les images de test** : `test-garde` et `test-gros` sur `tests.cpio` (elles ne testent que le noyau et le chargeur) ; `test-trace` sur l'archive de l'étape, avec sa ligne de QEMU. La macro `image` ne copie plus l'archive (`cat` direct dans l'image, puis `truncate` de l'image) : 300 Mo de moins par image.
- **`DUREE`** : mesurée (300 Mo lus en 3,3 s, déballés en 1,3 s, puis `claude` lui-même), avec la marge des relectures en parallèle.
- **`make trace`** : la trace de `claude --version` dans notre noyau, puis les noms des appels du même `claude` sur l'hôte (§ 3).
- **`make tests-hote`** : `formats::elf` lit le vrai `claude` (du cache) et vérifie des propriétés (ET_EXEC, PT_INTERP vers ld-linux, trois PT_LOAD sans W+X, point d'entrée dans le segment exécutable), comme il lit ld-linux de l'hôte depuis 6c.

---

## 5. Les commits

Dossier `06d-claude-version/`, copie de `06c-dynamique/` faite dans le commit 1. Chaque commit passe `verifier.sh` (avec `make tests-hote` et `make tests-qemu`) ; on indique ce qu'on doit lire sur le port série et les lignes attendues qui changent. Chaque appel nouveau entre dans `tracer` (`make trace`) avec son commit. Chaque programme de test C affiche une ligne par vérification et tourne **aussi sur l'hôte** (`make tests-hote`), sans dépendre des réglages de la machine : sur l'hôte, aucune écriture n'est vérifiée sous `/sys` ni `/proc/sys`, et ce qui dépend du noyau de l'hôte (le nombre de processeurs, `PR_SET_VMA`, la précision du résident) n'y est vérifié qu'au plus large ; chez nous, la valeur exacte.

**0. Outillage : verifier.sh demande à chaque étape comment démarrer QEMU.** `make -s qemu-disque` et `make -s qemu-options` (s'ils existent : sinon IDE et rien, comme aujourd'hui), à la façon de `make duree` en 6b. *Vérification* : `verifier.sh` donne le même résultat qu'avant.

**1. RLIMIT_CPU remplace le budget de temps.** Copie de `06c-dynamique/` en `06d-claude-version/`. Le compte des tics par processus, SIGKILL puis SIGXCPU et le relèvement de la limite courante, `CLOCK_PROCESS_CPUTIME_ID` ; `boucle` et `brk-boucle` posent (1 s, infini) par une macro de `commun.inc`, `memoire` pose (1 s, infini) aussi (sur l'hôte comme chez nous). *Tests* (`tests-qemu`) : `boucle` et `brk-boucle` arrêtés par SIGXCPU à 1 s (nouveau message, code 152) ; `calcul-long`, sans limite, qui calcule 1,5 s puis sort avec 0 (le défaut est bien infini) ; `limite-egale` à (1, 1), tué par SIGKILL (137). *Vérification* : les lignes de `boucle` et `brk-boucle` dans `tests-attendu.txt`.

**2. Les signaux enregistrés, et un numéro par programme** (`rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`, `sigaltstack`, `kill`, `tkill`, `tgkill` ; les pid à partir de 2). *Tests* : `linux/signaux.c`, sur l'hôte et chez nous : l'ancienne action rendue, les drapeaux hauts et SA_UNSUPPORTED acceptés et relus effacés, SIGKILL et SIGSTOP retirés de `sa_mask`, SIGKILL refusé, les numéros 0, 64, 65, `sigsetsize`, le masque et ses `how` (avec `set` nul), `rt_sigpending` et ses tailles, `sigaltstack` (valeur initiale, 2047 et 2048, SS_DISABLE, drapeaux), `raise(SIGPIPE)` ignoré qui continue, SIGWINCH bloqué en attente puis débloqué qui disparaît, SIGWINCH en attente effacé par SIG_IGN, `getpid` différent de 1 et `getppid` différent de 0. Dans `tests-qemu` : `raise(SIGTERM)` (143), `abort()` (SIGABRT, 134), un gestionnaire de SIGUSR1 puis `raise` (arrêté, « livraison en 6f »), une faute avec un gestionnaire de SIGSEGV (arrêté, le message le dit), SIGXCPU ignoré sous (1, 2) : la courante relue à 2 par `getrlimit` après le premier SIGXCPU, puis SIGKILL (137).

**3. Les petits appels de `claude`** : `futex`, `uname`, `sched_getaffinity`, `sched_yield`, `prctl`. *Tests* : `linux/systeme.c` : `uname` (« Linux », « x86_64 », une version qui commence par un chiffre ; le texte exact chez nous seulement), `sched_getaffinity` (1024 octets sur l'hôte : un multiple de 8, au plus 1024, au moins un processeur ; 8 exactement chez nous ; EINVAL avant ESRCH), `futex` (le tableau du § 1 sauf les PI ; les adresses 0 avec les opérations PRIVATE ; WAIT avec un délai de 100 ms dont il vérifie qu'il n'a pas fini plus tôt), `prctl` (PR_SET_NAME tronqué à 15, PR_GET_NAME ; PR_SET_VMA chez nous seulement) ; et **un futex qui attend 1,5 s sous RLIMIT_CPU (1, 2) : vivant, `CLOCK_PROCESS_CPUTIME_ID` proche de 0** (le seul test qui morde si l'on comptait le temps écoulé). Dans `tests-qemu` : un `futex` WAIT sans délai sur sa propre valeur, arrêté (137, le message) ; `PR_SET_NAME` puis une faute : le message du noyau porte le nouveau nom.

**4. Les points de montage** (choix de conception). La table des montages, l'objet (système, numéro), `Arbre` sur la vue de tous les systèmes, le fichier ouvert dont l'objet est un `enum`, les opérations choisies d'après le système, `st_dev` et `st_blksize` par système, EXDEV entre deux systèmes. **Rien n'est encore monté : le comportement ne change pas**, c'est le commit à relire pour la structure (comme le commit 2 de 6a). *Tests* : sur l'hôte, `fichiers/` apprend la traversée des montages par des cas à la main et le modèle au hasard (un second système monté dans l'arbre de test) ; `make tests-hote` et toutes les lignes attendues de 6c inchangées. S'il devient trop gros à relire, il se coupe en deux (l'objet d'abord, puis la table des montages).

**5. eventfd et epoll** (`eventfd`, `eventfd2`, `epoll_create`, `epoll_create1`, `epoll_ctl`) ; l'inode anonyme, un système non monté. *Tests* : `linux/evenements.c`, ce que la sonde a mesuré : le compteur, le sémaphore, les EINVAL et EAGAIN, F_GETFL (0x802), `fstat` (mode 0600 sans type, même inode et même `st_dev` pour les deux sortes, différent de celui d'un fichier), `lseek`, `pread`, `mmap`, `epoll_ctl` et ses erreurs (EFAULT avant EBADF, EPERM pour un fichier, un dossier, `/dev/null`, `/dev/urandom` ; accepté pour `/dev/random`, la console, un eventfd, un epoll ; ELOOP), l'inscription (fichier, numéro) après un `dup` et un `close`. Dans `tests-qemu` : un `read` bloquant d'un eventfd vide, arrêté (137, le message).

**6. Le chemin canonique des fichiers ouverts** (le `d_path` de Linux), calculé à l'ouverture à travers les montages, pour tous les fichiers ouverts (par `open` comme par le noyau : l'exécutable, ld-linux), avec son nom de repli ; `NomCourt` en est tiré comme aujourd'hui. *Tests* : les messages « dans libc.so.6[...] » inchangés ; sa vérification par `maps` vient au commit suivant (rien d'autre ne le montre).

**7. `/proc`** : `noyaufs` dans `fichiers/`, procfs monté sur `/proc`, ses fichiers (§ 4). *Tests* : `linux/proc.c`, sur l'hôte et chez nous : `maps` (chaque ligne lue au format de Linux par `sscanf`, sa propre ligne de code nomme son chemin canonique et son inode, celle d'un fichier ouvert par un lien nomme sa cible, `[heap]` après un `brk`, `[stack]` contient une variable locale, une projection de fichier avec son décalage, une zone entourée de pages PROT_NONE coupée par `mprotect` : la ligne qui contient l'adresse du milieu a les bornes et les droits attendus, un `munmap` qui la retire, « (deleted) » après `unlink`), `pthread_getattr_np` du fil principal (la pile contient une variable locale, au plus RLIMIT_STACK), `statm` (après une première lecture à blanc, `résident − partagé` grandit d'au moins N après N pages anonymes touchées, exactement N chez nous ; `partagé` compte des pages de fichier), `readlink("/proc/self")` (égal à `getpid`), `readlink("/proc/self/exe")` (le chemin que donne `maps`), `overcommit_memory` et `mmap_min_addr` (un nombre ; la valeur exacte chez nous), les trois comportements de lecture (lectures de 1, 7 et 1024 octets qui redonnent le texte d'une seule grande pour `maps` et `statm` ; « puis 0 » et `pread` à 1 → 0 pour `/proc/sys` ; les SEEK_END et SEEK_DATA du tableau), `st_blksize` 1024, les erreurs de modification de `maps` (le tableau du § 1). Le bilan du déballage compte le dossier `/proc` de plus ; « [noyau] /proc monte » dans `attendu.txt`. Un static-pie lit `/proc/self/exe` (ENOENT jusqu'ici) : `make trace` le montre.

**8. `/sys`**, monté sur `/sys`. *Tests* : `linux/proc.c` apprend `/sys` : `cpu/online`, `possible`, `present` lisibles et cohérents avec `get_nprocs()` et `get_nprocs_conf()` (égalité chez nous ; sur l'hôte, `online` compte au moins les processeurs de `sched_getaffinity`), `transparent_hugepage/enabled` a exactement un choix entre crochets ; taille 4096 et `st_blksize` 4096 dans `stat` ; lectures morcelées, SEEK_END → 4096 ; ses modes (0444, 0644, dossiers 0755). Le bilan du déballage compte le dossier `/sys`.

**9. `claude --version`.** Le binaire téléchargé, vérifié, dans l'archive ; la ligne de QEMU de l'étape (virtio, Nehalem, 2 Gio), `make qemu-disque`, `make qemu-options` ; les images de test sur la petite archive, la macro `image` sans copie ; `DUREE` mesurée ; la ligne du lanceur ; `make trace` et `make tests-hote` (§ 4). Ce que la mise au point de `claude` découvrira (un appel, un comportement qui diffère dans notre environnement : pas de cgroups, moins de mémoire, une autre disposition) sera **replié dans le commit de son sujet** (`--fixup`), ce commit restant celui du jalon. *Vérification* : « 2.1.310 (Claude Code) », « [noyau] claude : termine, code de sortie 0 ; memoire rendue : ok. », et le bilan du déballage (un dossier, un fichier de plus).

**10. Projet : étape 06d terminée**, après la relecture `fin-d-etape` : `CLAUDE.md` (les outils : le cache de `claude`, `make qemu-options`, la ligne de QEMU de 6d), `HISTORIQUE.md` (ce que 6d a fait, ce qui reste : le chargeur sur vraie machine, la lecture de `claude` par le noyau en 6l, la livraison des signaux, l'attente d'epoll, les futex PI, `/proc` de plusieurs processus), les pièges nouveaux dans le skill.

---

## 6. Pièges notés pour l'implémentation

- **L'ordre des verrous** : processus, puis fichiers, jamais l'inverse ; et aucune copie vers le programme sous l'un ou l'autre. Lire `maps` prend la zone sous le premier, son chemin sous le second, puis copie hors des deux.
- **Fermer un fichier inscrit dans un epoll** : c'est à la dernière référence du fichier ouvert (pas du descripteur) qu'il quitte la liste, comme Linux ; un `dup` le garde inscrit.
- **`..` à la racine d'un système monté** remonte au parent du point de montage ; `..` à la racine du processus reste sur place, même si c'est un point de montage. `getcwd` dans /proc doit le dire (« /proc/2 »).
- **La cible de `/proc/self`** se calcule à la résolution (le pid de qui résout) ; le trait `Arbre` rend une tranche empruntée : la vue garde le texte du pid.
- **Les tics de calcul** se comptent dans le gestionnaire d'horloge, interruptions coupées, dans un compteur atomique ; SIGXCPU une fois par seconde de plus (la courante relevée), pas à chaque tic ; la dure d'abord.
- **La position dans un fichier de `/proc/<pid>`** : lire à la position où l'on s'est arrêté continue ; ailleurs, on repart du début (le parcours coûte ce qui précède, comme Linux). `/proc/sys` : rien au-delà de la position 0.
- **Un futex WAKE partagé** résout l'adresse (EFAULT si elle n'est pas projetée) ; un WAKE privé ne lit rien.
- **Le chemin canonique** ne fait jamais échouer une ouverture.
- **La taille des images** : 300 Mo pour `boot.bin` et `test-trace.bin`, un démarrage par commit dans `verifier-historique.sh` à partir du 9 : de la place disque.
- **Jamais publier `boot.bin`, `test-trace.bin`** (ils contiennent `claude`) **ni le cache** : ni pièce, ni cache de la CI, ni fichier joint.
- **La durée** : `make duree` se recalcule une fois `claude` là, sur une machine tranquille, avec la marge des relectures.

---

## 7. Risques

- **Un chemin de Bun propre à notre environnement**, que la trace de l'hôte ne montre pas : pas de cgroups, 2 Gio, une autre disposition de la mémoire, pas de `/etc/localtime`, des pid qui ne sont pas ceux de l'hôte. Chaque appel nouveau se verra (« appel systeme inconnu », `make trace`) et sera traité dans le commit de son sujet.
- **Le temps sous QEMU sans accélération** : 0,5 s sous `qemu-x86_64`, plus sous QEMU système (chaque faute de page passe par notre noyau). À mesurer avant d'écrire `DUREE`.
- **Une faute dans `claude`** : son gestionnaire de SIGSEGV ne sera pas appelé (6f) ; notre message dit la zone de RIP (« dans claude[...] » ou « dans libc.so.6[...] »), ce qui suffit à commencer.
- **Le téléchargement** : 300 Mo par machine une fois (le cache), et chaque fois dans la CI (sans cache, voulu) ; l'URL du registre npm doit rester servie (les versions publiées y sont immuables).
- **`-cpu max`** : CPUID y dit AVX = 1 mais OSXSAVE = 0 (notre noyau n'active pas XSAVE). Mesuré en 6a avec `-cpu max,-xsave` seulement ; pas utilisé pour `claude` en 6d (Nehalem), à garder en tête.
- **La taille du commit 4** (les montages touchent presque tous les appels des fichiers) : la coupe prévue au § 5.
- **Les compteurs du résident sur l'hôte** : gardés par processeur et lus de façon approchée sur des noyaux plus anciens (la CI peut avoir un 6.8) : d'où la tolérance du test sur l'hôte.

---

## 8. À décider par David

1. **Télécharger et exécuter `claude`** 2.1.310 : le paquet officiel `@anthropic-ai/claude-code-linux-x64` du registre npm, le binaire vérifié par SHA-256 (celle du binaire déjà installé dans le devcontainer), gardé dans `~/.cache/claude-os/`, jamais commité ni publié. Exécuté dans notre OS sous QEMU (`make test`, `make run`, `make trace`, `verifier.sh`), et sur l'hôte seulement pour `make trace` (les noms des appels, environnement vide). (Recommandé : oui. L'autre option : copier le binaire du devcontainer, sans téléchargement, mais sa version suivra les reconstructions.)
2. **La CI** : la même chose dans GitHub Actions (télécharger `claude` à chaque passage, sans `actions/cache`, le lancer dans QEMU, rien de publié), pour que chaque envoi vérifie le jalon. (Recommandé : oui. Sinon, la ligne de `claude` irait dans un `attendu-claude.txt` lu seulement quand le binaire est là, et la CI sauterait `claude`.)
3. Le reste du plan : surtout les montages (le seul gros choix de structure), RLIMIT_CPU sans option du lanceur, les programmes numérotés à partir de 2, et les écarts voulus (l'attente sans fin qui arrête le programme, les signaux pas encore délivrés, les futex PI).

---

## 9. Ce que la relecture a changé

Relu par un relecteur indépendant, en effort élevé, contre le code de `06c-dynamique/`, la trace et Linux 6.18 (douze sondes C, des démarrages de QEMU sur des copies des images ; `claude` seulement lu). Seize constats, tous intégrés :

1. **Un commit 9 qui n'aurait pas passé** : `test-garde`, `test-gros` et `test-trace` sont construits sur l'archive de l'étape ; avec `claude`, 128 Mio et l'IDE, le chargeur l'aurait refusée (ou lue en 74 s). Les deux premiers passent sur la petite archive des tests, `test-trace` prend la ligne de QEMU de l'étape, la macro `image` ne copie plus l'archive.
2. **`/proc/sys` et `/sys` ne se lisent pas comme `maps`** : trois comportements (mesurés), trois sortes de source ; le test des lectures morcelées ne porte que sur ce qui les permet.
3. **Les erreurs des modifications dans `/proc`**, mesurées (`chown` qui ne change rien et `utimensat(NULL)` réussissent, `unlink` → EPERM...), et un piège du conteneur : `/sys` et `/proc/sys` y sont en lecture seule (EROFS), d'où aucune écriture vérifiée sur l'hôte.
4. **Les drapeaux inconnus de `rt_sigaction`**, que Bun passe et que Linux efface : les refuser aurait arrêté `claude` au démarrage.
5. **RLIMIT_CPU** : la limite courante relevée d'une seconde à chaque SIGXCPU, courante = dure qui tue par SIGKILL (d'où (1, ∞) pour `boucle`), et le test du futex qui attend sans consommer de temps de calcul, à la place d'un test qui ne vérifiait que `prlimit64`.
6. **futex** : WAKE partagé → EFAULT, CLOCK_REALTIME avec WAIT → ENOSYS, délai invalide → EINVAL avant la comparaison ; REQUEUE et WAKE_OP rendus exacts pour un seul fil plutôt qu'ENOSYS ; le délai arrondi au tic supérieur.
7. **eventfd et epoll** : quelles sortes de fichiers epoll accepte (mesuré, dont `/dev/random` oui et `/dev/urandom` non), `lseek` → 0, F_GETFL 0x802, EFAULT avant EBADF, ELOOP, EPOLLEXCLUSIVE.
8. **Des tests qui auraient dépendu de l'hôte** : `sched_getaffinity` sur 8 octets, l'exactitude du résident, un compte de lignes de `maps` après `mprotect` (les zones voisines fusionnent), un signal en attente qui aurait appelé un gestionnaire sur l'hôte.
9. **`archive.txt` ne peut pas désigner `~/.cache`** : le Makefile ajoute la ligne du binaire, comme pour `tests.cpio` ; l'extraction par `tar -xzOf`.
10. **`stat` dans `/proc` et `/sys`** : `st_blksize` 1024 dans procfs (d'où les lectures de 1024 octets de la trace), les modes et propriétaires exacts (THP en 0644, `/proc/self/exe` à l'utilisateur), l'inode 1 des racines.
11. **Des chiffres** : 10 appels manquants, pas 13 ; le lien physique du `postinstall` ; le texte de la licence.
12. **L'ordre** : les montages avant eventfd et epoll (l'inode anonyme n'est qu'un système non monté de plus, au lieu d'une variante inventée puis refaite) ; le chemin canonique dans son propre commit, aussi pour les fichiers que le noyau ouvre lui-même, et sans jamais faire échouer `open`.
13. **Le pid 1** : sous Linux, l'init ignore ses propres signaux à action par défaut ; les programmes sont maintenant numérotés à partir de 2, le noyau tenant le rôle d'init. SIGTSTP, SIGTTIN, SIGTTOU jetés pour un groupe orphelin ; `kill(-1)`, `kill(0)`.
14. **Des détails des signaux**, mesurés : `rt_sigpending` accepte une taille ≤ 8, la valeur initiale et les règles de `sigaltstack`, ce que font `raise` et `abort`.
15. **Outillage, CI et sécurité** : `make qemu-options` sans chemin (verifier.sh lance QEMU depuis la racine), que faire des lignes attendues si la CI saute `claude`, pas d'`actions/cache` pour le binaire, la sortie de `strace` sur l'hôte jamais par le terminal, les horloges sans vDSO dans notre trace.
16. **Des précisions** : le message, le signal et le code de sortie d'une attente sans fin ; `PR_SET_NAME` change le nom des messages du noyau ; ce qui reste à vérifier sur `claude` lui-même (cgroups absents, `/etc/localtime` absent).

Selon le relecteur, l'architecture tient ; rien ne remet en cause le découpage, à part l'ordre des commits 4 et 5, inversé.
