# Sous-étape 6f : les signaux livrés, l'attente d'événements, les tubes — plan détaillé

Écrit le 31/10/2026 contre le code de `06e-ordonnanceur/` (tag `etape-06e`), `CLAUDE.md`, `HISTORIQUE.md` (sections 18 à 21, dont « Reste à faire »), le découpage de l'étape 6 (`plans/06a-memoire/plan.md`) et le plan de 6e. Ce qui est dit « mesuré » l'a été dans le devcontainer de David (Linux 6.18.33.2-microsoft-standard-WSL2, Ubuntu 24.04, glibc 2.39, Ryzen 5 5600X : XCR0 des programmes = x87, SSE, AVX, comme le nôtre), par des sondes C ; « lu » : les sources de Linux 6.18 (kernel.org, tag v6.18).

**Le binaire `claude` 2.1.310** (accord écrit de David en 6d) a été lancé une dizaine de fois, sans environnement (`env -i`), avec un HOME neuf et vide, une **fausse clé** (`ANTHROPIC_API_KEY=faux`) et une adresse d'API injoignable (`ANTHROPIC_BASE_URL=http://127.0.0.1:9`) : aucun jeton n'existe dans ces essais, et rien n'est sorti de la machine. Les traces `strace -s 0` (sans le contenu des tampons) sont restées dans le brouillon de la session, jamais montrées ni gardées.

---

## 1. Ce que demande `claude -p`, mesuré

### Sous Linux

`claude -p bonjour`, sans clé : « Not logged in · Please run /login », sans toucher au réseau. Avec la fausse clé et `CLAUDE_CODE_MAX_RETRIES=0` : 0,4 s, 20 000 appels système, 26 fils, puis « API Error: Connection refused … (ECONNREFUSED) », code 1. Ce qu'il fait avant le réseau :

| | |
|---|---|
| Boucle d'événements | 3 epoll (`epoll_create1`), 3 eventfd en **EPOLLET** (le réveil de la boucle par les autres fils), 232 `epoll_pwait2` (avec délai en `timespec`, masque vide), 45 `epoll_ctl` (ADD, MOD, DEL ; EPOLLONESHOT pour les pidfd et l'entrée standard). |
| Signaux | 23 gestionnaires posés par Bun (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGABRT et SIGSYS en SA_ONSTACK\|SA_SIGINFO\|SA_RESETHAND, avec une pile de secours de 512 Kio ; SIGPWR en SA_SIGINFO\|SA_RESTART, masque [PWR] : la suspension des fils par JavaScriptCore ; SIGINT, SIGTERM, SIGHUP…). **Aucun signal livré** pendant le run (ni `tgkill`, ni `rt_sigreturn`) : seul SIGCHLD des processus fils, ignoré. |
| Processus fils (6k) | `vfork` + `execve` : `reg.exe` (parce que la machine est WSL), `git` trois fois, et `claude` lui-même deux fois sous le nom `rg` (le ripgrep embarqué) ; `socketpair` pour leurs entrées et sorties, `pidfd_open`, `wait4`. |
| Le reste | `socket(AF_UNIX)` + `bind` + `listen` (`/tmp/cc-socks/<pid>.sock`), `inotify_init1`, `getrusage`, `readlink("/proc/self/fd/N")` (54 fois), `/proc/self/stat`, `/proc/version`, `copy_file_range`, `sendfile`, `fadvise64`. |

### Notre noyau imité sur l'hôte

Pour savoir ce qui manque vraiment, `claude -p` a tourné sous un **filtre seccomp qui ne laisse passer que les appels de notre noyau de 6e** (une centaine, tous les autres rendent ENOSYS), plus des chemins de /proc et /sys absents chez nous rendus ENOENT par `strace -e inject` :

| Ce qui manque à 6e | Ce que fait `claude -p` |
|---|---|
| `getrusage` | « An internal error ended the session (Failed to get CPU usage) ». **Nécessaire.** |
| `epoll_pwait2` (ENOSYS chez nous) | ne va pas plus loin. **Nécessaire, qui attende vraiment.** |
| `/proc/self/fd/N` (le `realpath` de Bun : `open(O_PATH)` puis `readlink`) | « Error: Can't access working directory … does not exist ». **Nécessaire.** |
| `socket`, `socketpair`, `vfork`, `execve`, `inotify_init1`, `pidfd_open`, `wait4`, `copy_file_range`, `sendfile`, `fadvise64` (ENOSYS) | contournés : git et rg absents, pas de surveillance des fichiers, copies par read/write. |
| `/proc/self/stat`, `/proc/version`, `/proc/self/ns/pid`, `/sys/fs/cgroup/*`, `/sys/devices/system/node/*`… (ENOENT) | contournés. |

Avec les trois premiers, le run imité finit par **« API Error: Unable to connect to API (ENOSYS) »**, code 1 : la première fois que `claude` essaie le réseau, notre noyau dit qu'il n'en a pas (`socket` inconnu, comme un Linux compilé sans CONFIG_NET). C'est le jalon de 6f prévu par le découpage (« `claude -p` démarre, va jusqu'à essayer le réseau, et le dit »).

Entrée standard : quand elle n'est pas un terminal, `claude -p` attend 3 s des données (epoll sur le fd 0, EPOLLIN\|EPOLLHUP\|EPOLLONESHOT), puis continue avec un avertissement ; `/dev/null` répond tout de suite (fin de fichier). Chez nous, un programme lancé par `&` lit `/dev/null` (6e) ; au premier plan, `/dev/console`, dont la lecture rend fin de fichier : prêt aussi.

Temps : `claude --version` prend 10 ms de calcul, `claude -p` 440 ms (dont 150 ms dans le noyau) : 40 fois plus. Sous QEMU sans accélération, à mesurer (voir les risques).

---

## 2. Linux, sondé

### Le cadre de signal (x86_64, XSAVE x87\|SSE\|AVX, 832 octets)

| | Mesuré |
|---|---|
| Disposition, depuis le RSP interrompu `S` | zone rouge de 128 octets sautée ; l'état x87/SSE/AVX (`fpstate`, 836 octets : 832 + le mot magique final) aligné sur 64 ; dessous le `rt_sigframe` (440 octets : l'adresse de retour, l'`ucontext` de 304 octets, le `siginfo` de 128) ; RSP du gestionnaire = arrondi à 16 moins 8 (`get_sigframe`). Mesuré : RSP = S − 1448, `uc` = RSP + 8, `info` = RSP + 312, `fpstate` = `uc` + 448, multiple de 64. |
| `uc_flags` | 7 (UC_FP_XSTATE \| UC_SIGCONTEXT_SS \| UC_STRICT_RESTORE_SS) ; sans XSAVE, 6 (lu). `uc_link` nul ; `uc_stack` : la pile de secours telle que posée. |
| `sigcontext` | les 16 registres généraux, RIP, RFLAGS (DF compris), CS 0x33, SS 0x2b, fs = gs = 0, `err`, `trapno`, `cr2` (ceux de la **dernière exception du fil**, pas du signal : après un ud2, un kill montre encore trapno 6), `oldmask` (le masque d'avant), `fpstate`. `rax` = ce qu'a rendu l'appel interrompu. |
| `fpstate` | l'image XSAVE standard, `xstate_bv` tel que l'a écrit XSAVE (3 : AVX à l'état initial), en-tête effacé ; aux octets 464 à 511, les `fpx_sw_bytes` : magic1 0x46505853, extended_size 836, xfeatures 7, xstate_size 832 ; magic2 0x46505845 juste après. Sans XSAVE : l'image FXSAVE de 512 octets, avec quand même magic1, extended_size 516, xfeatures 0, xstate_size 512, et sans magic2 (lu ; section 10). |
| À l'entrée du gestionnaire | rdi = signal, rsi = &info, rdx = &uc, **rax = 0**, les autres registres ceux du programme ; RFLAGS sans DF, TF, RF (AC gardé, lu) ; **x87/SSE à l'état initial** (MXCSR 0x1F80, contrôle 0x37F) même si le programme les avait changés. |
| siginfo | tgkill : SI_TKILL (−6), si_pid, si_uid ; kill : SI_USER (0) ; sigqueue : SI_QUEUE (−1) et la valeur ; SIGPIPE d'un write : SI_USER, si_pid = soi. |

### Les fautes livrées à un gestionnaire

| Faute | signal, si_code, si_addr, err, trapno |
|---|---|
| lecture de 0x10 | SIGSEGV, SEGV_MAPERR (1), 0x10, 4, 14 ; cr2 = 0x10 |
| écriture dans .rodata, lecture d'une page PROT_NONE | SIGSEGV, SEGV_ACCERR (2), l'adresse, 7 ou 4, 14 |
| exécuter la pile | SIGSEGV, SEGV_ACCERR, l'adresse, 0x15, 14 |
| au-delà de la fin d'un fichier projeté | SIGBUS, BUS_ADRERR (2), l'adresse, 4, 14 |
| ud2 | SIGILL, ILL_ILLOPN (2), RIP, 0, 6 |
| division par zéro | SIGFPE, FPE_INTDIV (1), RIP, 0, 0 |
| int3 | SIGTRAP, SI_KERNEL (0x80), 0, 0, 3 |
| hlt, saut non canonique | SIGSEGV, SI_KERNEL, 0, 0, 13 |
| int 0x81 | SIGSEGV, SI_KERNEL, 0, **0x40a** (le vecteur × 8 + 2), 13 |

### Pile de secours, drapeaux, file

- SA_ONSTACK : le gestionnaire tourne sur la pile de secours ; dedans, `sigaltstack` dit SS_ONSTACK, et la changer rend **EPERM**. Avec SS_AUTODISARM : dedans elle est dite SS_DISABLE (adresse et taille nulles) et peut changer ; `rt_sigreturn` la rétablit.
- SA_RESETHAND : après le premier appel, l'action redevient SIG_DFL ; ses drapeaux restent (lu : `sa_handler = SIG_DFL` seulement).
- SA_RESTORER est obligatoire sur x86_64 (sinon SIGSEGV, lu) ; le siginfo n'est écrit qu'avec SA_SIGINFO (lu).
- Trois SIGRTMIN+3 et trois SIGWINCH bloqués puis débloqués : **4 appels** (les temps réel font une file, un ordinaire non).
- RLIMIT_SIGPENDING : 47799 sur l'hôte (`max_threads / 2`, `fork.c`) ; compté **par utilisateur**, sur tous ses processus. Au-delà : `sigqueue` et `tgkill` d'un temps réel rendent **EAGAIN**, `kill` réussit mais perd l'information (le signal reste marqué, sans siginfo) ; un ordinaire n'est jamais refusé, mais envoyé par tgkill ou sigqueue il perd son siginfo (lu : `__send_signal_locked` ; section 10).

### `rt_sigreturn` d'un contexte abîmé (le gestionnaire change `uc`, dans un fils)

| | |
|---|---|
| RIP non canonique | SIGSEGV (l'`iretq` fait une faute : le `bad_iret` de Linux) |
| RFLAGS = 0xffffffff | seuls les drapeaux de FIX_EFLAGS passent (IF, IOPL… non) ; TF passe : SIGTRAP à l'instruction suivante |
| CS = 0x2b, ou SS = 0x33 | SIGSEGV (`iretq` refuse le sélecteur) |
| SS = 0 sans UC_STRICT_RESTORE_SS | remis à 0x2b (`force_valid_ss`), le programme continue ; avec : SIGSEGV |
| `fpstate` = 8 | SIGSEGV |
| magie effacée | accepté, lu comme une image FXSAVE seule |
| `xstate_bv` avec un bit réservé | SIGSEGV (XRSTOR refuserait) |
| RSP non canonique | **SIGBUS** : `iretq` ne vérifie pas RSP, c'est le premier accès à la pile qui fait #SS |

### Les appels interrompus par un gestionnaire (un autre fil envoie SIGUSR1 au bout de 50 ms)

| Appel | avec SA_RESTART | sans | (lu) |
|---|---|---|---|
| read et write d'un tube, read d'un eventfd, futex WAIT sans délai | **reprend** | EINTR | ERESTARTSYS |
| futex WAIT avec délai, WAIT_BITSET absolu, nanosleep, clock_nanosleep relatif | EINTR | EINTR | ERESTART_RESTARTBLOCK (repris par `restart_syscall` s'il n'y a pas de gestionnaire) |
| clock_nanosleep absolu | EINTR | EINTR | ERESTARTNOHAND |
| clone, clone3 (un signal pendant la création) | reprend | reprend | ERESTARTNOINTR (lu) |
| poll avec ou sans délai | EINTR | EINTR | ERESTART_RESTARTBLOCK (repris avec son échéance absolue, section 10) |
| ppoll, select, pselect6, rt_sigsuspend, pause | EINTR | EINTR | ERESTARTNOHAND |
| epoll_wait, epoll_pwait2, rt_sigtimedwait | EINTR | EINTR | EINTR |

Le temps qui restait est écrit pour nanosleep et clock_nanosleep relatif (pas absolu), et dans le `timespec`/`timeval` de ppoll, select et pselect6 (0,949 s sur 1 s).

### epoll et poll

- **EPOLLET sur un eventfd** : chaque écriture le redonne, même sans lecture entre deux (ce que fait Bun) ; LT : tant que le compteur n'est pas nul ; EPOLLONESHOT : une fois, puis plus rien jusqu'à un MOD.
- epoll dans un epoll : l'intérieur prêt rend l'extérieur prêt ; `poll` d'un epoll : POLLIN.
- `close` d'un numéro qu'un `dup` double : l'inscription reste (au nom de l'ancien numéro, que DEL ne trouve plus : EBADF) ; au dernier `close`, elle disparaît.
- `epoll_wait` : maxevents 0 ou > INT_MAX/12 : EINVAL ; un tampon hors des adresses des programmes : EFAULT d'abord (access_ok) ; dans les bornes mais non projeté, il n'est vu qu'à la copie (EFAULT s'il y a des événements, 0 sinon) ; pas un epoll : EINVAL ; `epoll_pwait2` nsec ≥ 1e9 : EINVAL ; taille du masque ≠ 8 : EINVAL.
- `poll`, ce que rend chaque genre (0xffff demandé) : /dev/null, /dev/zero, /dev/urandom, un fichier, un dossier, /proc/self/maps : 0x145 (IN, OUT, RDNORM, WRNORM) ; /dev/random : 0x41 ; un eventfd à 1 : 0x5 ; un epoll prêt : 0x41 ; un tube vide côté lecture : 0, côté écriture : 0x104 ; sans écrivain : POLLHUP (0x10) ; sans lecteur, côté écriture : 0x10c (OUT, WRNORM, ERR) ; un O_PATH et un numéro fermé : POLLNVAL ; un numéro négatif, ou events = 0 : 0. nfds > RLIMIT_NOFILE : EINVAL ; tampon nul : EFAULT.

### Les tubes

- `pipe2` : O_CLOEXEC, O_NONBLOCK, O_DIRECT acceptés ; O_NOTIFICATION_PIPE : ENOPKG (pas de CONFIG_WATCH_QUEUE) ; un autre : EINVAL ; tampon invalide : EFAULT.
- `fstat` des deux bouts : S_IFIFO \| 0600, le même inode, nlink 1, uid du créateur, taille 0, st_blksize 4096 ; F_GETFL O_RDONLY / O_WRONLY ; lien `pipe:[ino]` ; lseek et pread : ESPIPE ; écrire le bout de lecture : EBADF.
- **Des pages, pas des octets** : 16 pages de 4 Kio ; une écriture colle le reste de sa longueur modulo 4096 à la dernière page s'il y tient, puis écrit par pages entières, ou attend (EAGAIN en non bloquant) ; d'où l'atomicité de PIPE_BUF : 64 écritures de 1000 octets remplissent le tube (64 000 octets) ; après 100 octets lus, 4096 et 100 sont refusés, 10 passent (la place restante de la dernière page). Au-delà de PIPE_BUF, une écriture non bloquante écrit ce qui tient (4096 sur 8192). FIONREAD : les octets présents.
- F_GETPIPE_SZ 65536 ; F_SETPIPE_SZ arrondi à une puissance de deux pages, une page au moins, `pipe-max-size` (1 Mio) au plus (EPERM au-delà sans CAP_SYS_RESOURCE, lu), EBUSY sous le contenu (lu).
- Sans écrivain : read rend 0 ; sans lecteur : write rend EPIPE et envoie SIGPIPE (au fil, SI_USER) ; ignoré, EPIPE seul. read ou write de 0 octet : 0.
- O_DIRECT (« paquets ») : chaque écriture est un paquet ; lire 3 octets d'un paquet de 6 jette les 3 autres.

### /proc/self/fd

- `readlink` : le chemin ; « (deleted) » après un unlink ; `anon_inode:[eventfd]`, `anon_inode:[eventpoll]`, `pipe:[ino]`, `/proc/<pid>/maps` pour /proc/self/maps.
- `lstat` : S_IFLNK, droits selon le mode d'ouverture (0500 en lecture, 0300 en écriture, 0700 les deux, 0 pour O_PATH), taille 64, à l'utilisateur ; `stat` suit le lien jusqu'au fichier ouvert (un « lien magique ») ; `open` aussi : un fichier effacé se rouvre, un tube aussi (côté choisi), un epoll non (EACCES : l'inode anonyme est à root, 0600) ; un numéro fermé : ENOENT.
- Le dossier : dr-x------, nlink 2, **taille = le nombre de descripteurs** ; getdents : `.`, `..`, puis les numéros, en DT_LNK.

### getrusage

RUSAGE_SELF, RUSAGE_THREAD, RUSAGE_CHILDREN ; RUSAGE_BOTH (−2) et les autres : EINVAL ; tampon invalide : EFAULT. `ru_maxrss` en Kio (le plus haut RSS), `ru_minflt` (les fautes servies), `ru_nvcsw` et `ru_nivcsw` (bascules volontaires et forcées). Le temps : utime et stime d'après les tics (où le tic a trouvé la tâche), mis à l'échelle du temps de calcul exact (`cputime_adjust`, lu).

### AT_MINSIGSTKSZ

Lu (`init_sigframe_size`) : sizeof(rt_sigframe) + 15 + la taille de l'état (+ 4 avec XSAVE) + 63, arrondi à 16. Sur l'hôte, 1776, parce que son noyau a l'émulation 32 bits (le cadre i386 et `fregs_state` comptés) ; un Linux 64 bits seul, comme nous : **1360** avec XSAVE (832), **1040** avec FXSAVE.

---

## 3. En bref

À la fin de 6f :

- **Les signaux sont livrés à leurs gestionnaires**, sur le cadre exact de Linux (le contexte complet, l'état x87/SSE/AVX par XSAVE, le siginfo), sur la pile ordinaire ou de secours ; `rt_sigreturn` rétablit tout, en vérifiant comme Linux ; une faute d'un programme qui a un gestionnaire l'appelle (Bun installe le sien dès le démarrage). Un `iretq` qui faute devient un signal (le `bad_iret` de Linux, de « Reste à faire »).
- **Les signaux font une file**, avec leur siginfo, les temps réel en plusieurs exemplaires, sous RLIMIT_SIGPENDING ; `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `rt_sigtimedwait`.
- **Les appels interrompus reprennent comme sous Linux** (SA_RESTART, `restart_syscall`), `rt_sigsuspend`, `pause`, et le masque rendu au retour (pour sigsuspend, `epoll_pwait`, `ppoll`, `pselect6`).
- **L'attente d'événements** : des files d'attente à entrées (le `wait_queue_entry` de Linux), le sondage de chaque sorte de fichier, `poll`, `ppoll`, `select`, `pselect6`, et **epoll qui attend vraiment** (LT, ET, ONESHOT, EXCLUSIVE, emboîtés).
- **Les tubes** : `pipe`, `pipe2`, le tube de Linux (16 pages), SIGPIPE.
- **/proc fabriqué à la demande** (de « Reste à faire ») et **/proc/<pid>/fd**, ses liens magiques.
- `getrusage` ; AT_MINSIGSTKSZ ; côté WebAssembly, `poll_oneoff` et `sched_yield`.

**Le jalon** : `claude -p bonjour`, avec une fausse clé, démarre sur notre noyau, va jusqu'à essayer le réseau et le dit : « API Error: Unable to connect to API (ENOSYS) ». Et `linux/gestionnaires.c`, `reprise.c`, `suspendre.c`, `attente.c`, `tubes.c` donnent les mêmes lignes « ok » sur l'hôte et chez nous ; `claude --version` passe toujours.

---

## 4. Les points à challenger : verdicts

| Point | Verdict |
|---|---|
| **Quel cadre de signal ?** | **Celui de Linux, octet pour octet** (mesuré, section 2). glibc, Bun et JavaScriptCore lisent `uc_mcontext` (JSC y prend les registres d'un fil suspendu pour son ramasse-miettes, Bun y lit RIP pour son rapport de plantage) : un cadre à nous casserait tout programme qui touche à son contexte. Le calcul de `get_sigframe` (zone rouge, alignements, pile de secours, débordement de la pile de secours qui donne une adresse « toujours fausse » pour mourir de SIGSEGV), de `x64_setup_rt_frame` et de `restore_sigcontext` (CS et SS forcés en anneau 3, FIX_EFLAGS, `force_valid_ss`, orig_ax à −1, `restart_block` effacé). |
| **L'état x87/SSE/AVX dans le cadre** | **XSAVE au format standard** (FXSAVE sans XSAVE), avec les `fpx_sw_bytes` et magic2, l'en-tête effacé d'abord ; le gestionnaire part de l'état initial (`fpu__clear_user_states`). Au retour, l'image du programme est **copiée dans un tampon du noyau puis vérifiée** (magic, `xstate_bv` dans XCR0, `xcomp_bv` nul, réserves nulles, MXCSR dans `mxcsr_mask`) avant le XRSTOR, qui a quand même une entrée dans la table d'exceptions : une image refusée donne SIGSEGV, jamais une faute du noyau. Option écartée : XRSTOR directement depuis la mémoire du programme (Linux le fait, pour la vitesse, avec une reprise sur faute de page) : la copie vérifiée est plus simple à relire, et 836 octets par signal ne coûtent rien. |
| **Où livrer ?** | Dans la boucle de sortie vers l'anneau 3 de 6e (`verifier_au_retour`), qui reçoit maintenant le cadre du programme : un signal à gestionnaire y construit son cadre puis la boucle recommence (un second signal non bloqué empile son cadre par-dessus, comme Linux) ; sans gestionnaire, l'action par défaut comme en 6e. Un cadre impossible à écrire (pile pleine, pile de secours trop petite) : SIGSEGV forcé (`force_sigsegv`), mortel si c'était déjà SIGSEGV. |
| **`sysretq` après un signal** (constat en lisant notre entrée) | Notre sortie prend `sysretq` dès que RIP est canonique et CS, SS ceux d'un programme ; `sysretq` met RIP dans RCX et RFLAGS dans R11. Après `rt_sigreturn`, le cadre a les RCX et R11 du contexte interrompu, peut-être vivants : `sysretq` les écraserait. **Comme Linux, `sysretq` seulement si RCX = RIP et R11 = RFLAGS** dans le cadre ; sinon `iretq`. |
| **Les fautes avec gestionnaire** | Livrées, avec si_code, si_addr, et les `trap_nr`, `error_code`, `cr2` du fil (gardés d'une exception à l'autre, comme le `thread_struct` de Linux) ; les codes du tableau de la section 2 (`do_trap`, `do_general_protection`, `do_user_addr_fault`). Bloquée ou ignorée, une faute remet l'action par défaut et tue (`force_sig_info_to_task`, comme en 6e). |
| **La file des signaux** | **Celle de Linux** : chaque signal en attente a son siginfo dans une file (`sigqueue`), au fil ou au processus ; un ordinaire n'y est qu'une fois (`legacy_queue`), un temps réel autant de fois qu'envoyé ; RLIMIT_SIGPENDING compté par utilisateur, avec les deux échecs mesurés ; le siginfo de chaque source (SI_USER, SI_TKILL, SI_QUEUE, SI_KERNEL, les codes des fautes). Les entrées viennent du tas, faillibles ; jetées avec le processus. |
| **Reprendre un appel interrompu** | **Les codes de Linux**, internes au noyau : ERESTARTSYS (512), ERESTARTNOINTR, ERESTARTNOHAND, ERESTART_RESTARTBLOCK (516), convertis à la livraison (`handle_signal`) ou sans gestionnaire (`arch_do_signal_or_restart`) : rax = orig_ax et RIP − 2 (l'instruction `syscall` refaite), ou `restart_syscall` (219) avec le `restart_block` du fil (nanosleep, clock_nanosleep, futex à délai, poll à délai : ce qui reste à attendre). Chaque appel bloquant rend le code que rend Linux (tableau de la section 2). Sans gestionnaire, la reprise arrive chez nous quand un signal du processus réveille un fil puis est pris par un autre fil, ou devient ignoré entre-temps. |
| **Le masque rendu au retour** (`saved_sigmask`) | Comme Linux : `rt_sigsuspend`, `epoll_pwait`, `ppoll`, `pselect6` posent un masque le temps de l'attente ; au retour, si un gestionnaire est appelé, c'est l'ancien masque qui va dans son cadre (et que `rt_sigreturn` rétablira) ; sinon, l'ancien masque est remis. C'est ce qui permet à JavaScriptCore de suspendre un fil (le gestionnaire de SIGPWR attend dans `sigsuspend` qu'un second SIGPWR le relance). |
| **Les files d'attente** (choix de conception) | **Des entrées, comme le `wait_queue_entry` de Linux** : une entrée dit qui réveiller et comment (une tâche ; un sondage de `poll` ; une inscription d'epoll, qui range l'élément dans la liste des prêts de son epoll), si elle est exclusive, et le réveil passe un masque d'événements (la « clé » de `wake_up_poll`), qu'une entrée d'epoll compare à ce qu'elle surveille. L'entrée d'une tâche reste dans la tâche (aucune allocation, comme en 6e) ; celles de `poll` sont allouées pour l'appel (ENOMEM possible, comme Linux) ; celle d'une inscription d'epoll, à `epoll_ctl` ADD. Options écartées : un compteur global « quelque chose a changé » et tout resonder (un réveil réveille tout le monde, epoll en O(n)) ; une liste d'epolls par fichier à côté des files de tâches (deux mécanismes au lieu d'un, et `poll` sans solution). |
| **Le sondage des fichiers** | Chaque sorte dit ce qui est prêt (le `f_op->poll` de Linux) et, si on le lui demande, inscrit une entrée dans sa ou ses files (`poll_wait`). Les valeurs mesurées de la section 2 ; un fichier ordinaire, un dossier, /dev/null…, `DEFAULT_POLLMASK` sans file (et epoll les refuse toujours, EPERM). La console : prête en lecture (elle rend fin de fichier, 6j) et en écriture. |
| **Les verrous des objets qu'on attend** | eventfd, epoll et tube deviennent des objets à part (`Arc`), chacun avec son verrou, tenus par leur fichier ouvert, au lieu de vivre sous le verrou de tous les fichiers (6e). Un appel prend le fichier (le `fdget` de 6e), puis travaille sur l'objet sans le verrou des fichiers. L'ordre : (verrou de données qui dort d'un tube) → verrou de la file de l'objet → verrou des prêts d'un epoll → files de l'epoll au-dessus. Comme Linux (`ep->mtx`, `wq_head->lock`, `ep->lock`). |
| **epoll** (choix de conception) | **Celui de Linux** : un élément (`epitem`) par (fichier ouvert, numéro), inscrit dans les files du fichier visé par son sondage ; une liste des prêts, remplie par le réveil ; `epoll_wait` resonde chaque prêt pour rendre ses événements du moment, remet un LT à la fin de la liste, oublie un ET, désarme un ONESHOT ; EPOLLEXCLUSIVE ; le délai en ms (ou en `timespec` pour pwait2), le masque de pwait ; emboîtés (le sondage d'un epoll dit s'il a des prêts) ; au dernier `close` d'un fichier, ses éléments quittent tous les epolls (`eventpoll_release`). Option écartée : resonder toute la liste à chaque `epoll_wait` (O(n) ; et ET ne se distinguerait pas de LT). |
| **Les tubes** | **Le `pipe_inode_info` de Linux** : un anneau de 16 pages (des cadres pris au-dessus de la réserve, rendus en lisant), l'écriture qui se colle à la dernière page, PIPE_BUF atomique, F_SETPIPE_SZ, O_DIRECT (paquets), SIGPIPE, le sondage mesuré, un inode de pipefs (numéro, dates, propriétaire, `pipe:[ino]`). Un verrou qui dort pour les données (les copies depuis le programme se font sans verrou qui coupe les interruptions), les compteurs et les files sous le verrou de l'objet. Les FIFO nommées (`mknod`) : 6k, avec le shell ; leur ouverture (`fifo_open`) sert déjà à rouvrir un tube par /proc/self/fd. |
| **/proc fabriqué à la demande** (choix de conception, de « Reste à faire ») | **Comme Linux, d'après les tables des tâches et des processus**, sans rien garder par processus : /proc/<pid>, /proc/<tid> (que Linux résout pour tout fil, sans le lister), task/, fd/. Les numéros d'inode des systèmes montés passent à **64 bits** et disent l'entrée : le genre, le numéro (processus ou fil), et l'indice (le descripteur pour fd/) ; un objet gardé (un fichier ouvert, un dossier courant) se retrouve par son numéro, ou répond ESRCH si son processus a disparu. Ce qui ne change pas (/proc/sys, /sys, /proc/self) reste dans `noyaufs`. Disparaissent : la place réservée pour tous les fils, l'écart « /proc/<tid> d'un fil non principal : ENOENT ». Option écartée : des entrées gardées pour fd/ (une par descripteur, créées à la recherche) : elles grandiraient pendant un programme, et « memoire rendue » le verrait. |
| **Les liens de /proc/<pid>/fd** | Des **liens magiques** : `readlink` rend le texte mesuré, mais les suivre (stat, open, chdir) mène au fichier ouvert lui-même (son objet), pas à un chemin : un fichier effacé se rouvre. Le dossier dit le nombre de descripteurs. `fdinfo/` : pas en 6f (rien ne le lit). |
| **getrusage** | **Le temps de Linux** : chaque tic compte pour l'anneau 3 ou pour le noyau (`account_process_tick`), puis utime + stime sont mis à l'échelle du temps de calcul exact du TSC, sans jamais reculer (`cputime_adjust`) ; `ru_maxrss` (le plus haut RSS, gardé avant chaque baisse, `hiwater_rss`), `ru_minflt` (chaque faute servie, aussi celles des copies du noyau), `ru_majflt` 0 (pas de disque), `ru_nvcsw`/`ru_nivcsw` (compter à la bascule) ; RUSAGE_CHILDREN : zéro, faute d'enfants avant 6k (ce que dirait Linux pour un processus sans enfant recueilli). |
| **AT_MINSIGSTKSZ** (de « Reste à faire ») | Le calcul de Linux pour un noyau 64 bits seul : 1360 avec XSAVE (x87, SSE, AVX), 1040 avec FXSAVE. |
| **Le mode 32 bits par `rt_sigreturn`** | Linux passe en mode compatibilité si le gestionnaire met CS = 0x23. Chez nous, ce sélecteur est nul (aucun programme 32 bits) : l'`iretq` faute et le programme reçoit SIGSEGV. Écart écrit. |
| **SIGSTOP, SIGTSTP** | Comme en 6e (terminé, sans contrôle des tâches) : 6k. |
| **Minuteries qui envoient des signaux** (`alarm`, `setitimer`, `timer_create`, `timerfd`) | **Pas en 6f** : rien de mesuré ne s'en sert (Bun attend avec les délais d'epoll), et les tests envoient leurs signaux depuis un autre fil. Dans « Reste à faire ». `signalfd` de même. |
| **WebAssembly** | `poll_oneoff` (des abonnements d'horloge, et de lecture/écriture sur les descripteurs WASI, par le même sondage) et `sched_yield` : le format natif de l'OS apprend à attendre. Pas de signaux en WASI. |

---

## 5. Conception

### Les signaux en file (`signaux.rs`)

- Une file par fil et une par processus (le `sigpending` de Linux) : l'ensemble des signaux en attente, et la liste de leurs siginfo (`Vec` d'entrées de 128 octets, réservée par `try_reserve`). Un siginfo neuf pour chaque envoi : SI_USER (kill, SIGPIPE), SI_TKILL (tkill, tgkill), SI_QUEUE (rt_sigqueueinfo, avec la valeur), SI_KERNEL (SIGXCPU, SIGKILL du détecteur), les codes des fautes.
- `legacy_queue` (un ordinaire déjà en attente : rien), RLIMIT_SIGPENDING (un compteur des entrées en file pour l'utilisateur 1000 ; la limite du destinataire), les deux échecs mesurés.
- Retirer un signal (`dequeue_signal`) rend son siginfo ; sans entrée (information perdue), un siginfo SI_USER vide.
- `rt_sigqueueinfo`, `rt_tgsigqueueinfo` (si_code ≥ 0 ou SI_TKILL refusés vers un autre processus : EPERM, lu) ; `rt_sigtimedwait` (le masque inversé, l'attente interruptible avec délai, EAGAIN, EINTR, `real_blocked`).
- Le fil garde aussi `trap_nr`, `error_code` et `cr2` de sa dernière exception (pour le sigcontext).

### Le cadre et `rt_sigreturn` (`cadre_signal.rs`)

- `verifier_au_retour(cadre)` : la boucle de 6e ; quand `a_livrer` rend un signal à gestionnaire, `livrer(cadre, sig, info, action)` : d'abord la reprise de l'appel interrompu (si le cadre vient d'un appel système : orig_ax ≠ −1), puis le cadre. Le cadre se construit dans un tampon du noyau (rt_sigframe + fpstate), puis une seule copie vers le programme (les copies protégées de 6e : une faute rend EFAULT, et `force_sigsegv`). Puis le masque (sa_mask, le signal sauf SA_NODEFER), SA_RESETHAND, SS_AUTODISARM, et RIP, RSP, rdi, rsi, rdx, rax, CS, RFLAGS (sans DF, RF, TF) du cadre ; l'état x87/SSE remis à l'initial.
- L'état x87/SSE/AVX du programme est dans les registres pendant son appel système (6e) : XSAVE (ou FXSAVE) vers le tampon, en-tête effacé avant.
- `rt_sigreturn` (15) : le cadre à RSP − 8, le masque (sans SIGKILL ni SIGSTOP, et le reconfiage de 6e), `restore_altstack` (seule une faute de copie compte), les registres, CS \| 3, SS \| 3, `force_valid_ss` sans UC_STRICT_RESTORE_SS, FIX_EFLAGS, orig_ax = −1, `restart_block` effacé ; l'état x87/SSE vérifié puis XRSTOR (ou FXRSTOR ; sans magie, FXSAVE seul : les composants au-delà de SSE à l'état initial). Un cadre illisible : SIGSEGV forcé (`signal_fault`). Rend le rax rétabli.
- `sigaltstack` apprend « dessus » (`on_sig_stack` : le RSP du programme dans la pile de secours, et EPERM pour la changer), comme le cadre.
- La sortie de `syscall` : `sysretq` seulement si RCX = RIP et R11 = RFLAGS (en plus de 6e).
- AT_MINSIGSTKSZ dans le vecteur auxiliaire.

### Le `bad_iret`

- L'instruction `iretq` de `retour_interruption` a une étiquette. Une #GP, #NP ou #SS venue du noyau à cette adresse : le cadre que l'`iretq` essayait de dépiler (RIP, CS, RFLAGS, RSP, SS du programme, à l'adresse du RSP de la faute) et les registres généraux du cadre de la faute (déjà ceux du programme : ils venaient d'être dépilés) font un cadre complet, recopié en haut de la pile de la tâche ; on continue de là comme pour une exception venue du programme (le `fixup_bad_iret` de Linux) : SIGSEGV (SIGBUS pour #SS), et sa livraison éventuelle.

### Reprendre (`reprise.rs`)

- Les quatre codes internes ; chaque appel bloquant rend le sien (le tableau de la section 2) au lieu d'EINTR.
- Le `restart_block` du fil : la fonction à reprendre et ses arguments (l'échéance absolue, l'horloge, l'adresse du `timespec` restant), `restart_syscall` qui l'appelle, effacé par `rt_sigreturn` (`do_no_restart_syscall` : EINTR).
- `saved_sigmask` et son drapeau (TIF_RESTORE_SIGMASK) : posés par `rt_sigsuspend`, `pause`, `epoll_pwait`, `ppoll`, `pselect6` ; lus par le cadre (`sigmask_to_save`) ; remis au retour sans gestionnaire.

### Les files d'attente à entrées (`attente.rs`)

- `EntreeAttente` : le lien suivant, la sorte (une tâche ; un sondage : la tâche et « déclenché » ; un élément d'epoll), exclusive ou non. Une entrée ne bouge pas tant qu'elle est inscrite (dans la tâche, dans un `Box`).
- `FileAttente` : la liste des entrées, sous le verrou de son objet ; `reveiller(cle, exclusifs)` appelle chaque entrée jusqu'au nombre d'exclusives réveillées (le `__wake_up_common` de Linux) ; les fonctions de 6e (`inscrire`, `retirer`, `reveiller_une`, `reveiller_toutes`) gardent leur sens, la tâche ayant son entrée à elle.
- Le détecteur d'interblocage de 6e voit aussi une tâche endormie dans `poll` ou `epoll_wait` sans délai.

### Le sondage (`sondage.rs`) et poll, select

- `sonder(fichier, table) -> masque` pour chaque sorte ; la table (le `poll_table`) inscrit une entrée dans chaque file rencontrée.
- `poll` (7), `ppoll` (271), `select` (23), `pselect6` (270) : dans l'ordre de `fs/select.c` (nfds, copie du tableau ou des ensembles, `poll_select_set_timeout`, la boucle `do_poll`/`do_select` : sonder tout, dormir si rien et délai, resonder au réveil, POLLNVAL, ERESTART*), le temps restant écrit (`poll_select_finish`).

### epoll (`epoll.rs`, qui remplace la moitié d'`evenements.rs`)

- L'objet : un `Mutex` pour la liste des éléments (`ep->mtx`), un `Verrou` pour la liste des prêts et les deux files (`ep->lock`, `ep->wq` pour `epoll_wait`, `ep->poll_wait` pour qui sonde l'epoll lui-même).
- L'élément : (fichier ouvert, numéro), les événements, la donnée, son état (prêt, désarmé), ses entrées dans les files du fichier visé.
- `epoll_ctl` : l'ordre de 6d (`do_epoll_ctl`), puis ADD inscrit (sonde avec une table qui pose les entrées, et le range prêt s'il l'est déjà), MOD resonde, DEL désinscrit.
- Le réveil (`ep_poll_callback`) : la clé comparée aux événements, l'élément ajouté aux prêts s'il n'y est pas et n'est pas désarmé, `ep->wq` réveillé (une tâche, exclusive), `ep->poll_wait` hors du verrou des prêts.
- `epoll_wait` (232), `epoll_pwait` (281), `epoll_pwait2` (441) : les vérifications mesurées, puis la boucle `ep_poll` ; `ep_send_events` resonde, copie, réarme.
- Au dernier `close` d'un fichier (et à la fin d'un epoll) : ses éléments sont désinscrits.

### Les tubes (`tube.rs`)

- L'objet `Tube` : `Mutex` des données (l'anneau des pages : cadre, début, longueur, paquet), et sous `Verrou` : tête, queue, nombre de lecteurs et d'écrivains, la taille de l'anneau, les deux files (`rd_wait`, `wr_wait`). Son inode de pipefs (numéro, propriétaire, dates).
- `pipe` (22), `pipe2` (293) ; `read`/`readv`, `write`/`writev` des deux bouts (`pipe_read`, `pipe_write` : l'attente, l'atomicité, l'écriture partielle, SIGPIPE) ; `fcntl` F_GETPIPE_SZ, F_SETPIPE_SZ ; FIONREAD ; fstat ; lseek/pread ESPIPE ; le sondage ; la fermeture d'un bout (réveil de l'autre, POLLHUP/POLLERR) ; la mémoire rendue au dernier bout.
- `fifo_open` pour rouvrir un tube par /proc/<pid>/fd (l'attente de l'autre bout, ENXIO en non bloquant sans lecteur).
- `/proc/sys/fs/pipe-max-size`.

### /proc à la demande (`procfs.rs`, `fichiers::montages`, `fichiers::noyaufs`)

- `Monte` et `Objet::Monte` en numéros de 64 bits ; `Attributs.numero` en 64 bits (st_ino l'est déjà dans `statx`).
- `ProcFs` : la racine fabriquée (les processus vivants et zombies listés d'après la table, `self`, `thread-self`, puis les entrées fixes de `noyaufs`) ; `chercher` de `<n>` : un processus, ou un fil (lui aussi) ; dans `<pid>` : maps, statm, comm, exe, task, fd ; dans task/<tid> : comm.
- Le numéro : genre (8 bits), numéro (32), indice (24).
- La décision du « fil principal mort » (section 9).

### /proc/<pid>/fd

- Le dossier (dr-x------, taille = nombre de descripteurs) ; `chercher` d'un numéro ouvert ; `lire_dossier` d'après la table.
- Le lien : le texte (chemin canonique de 6d, « (deleted) » si l'inode n'a plus de lien, `anon_inode:[…]`, `pipe:[ino]`, les chemins de /proc) ; lstat (S_IFLNK, droits selon le mode d'ouverture, 64) ; le suivre (`chemins.rs` apprend le lien magique : la résolution saute à l'objet du fichier ouvert, le `nd_jump_link` de Linux).

### getrusage (`rusage.rs`)

- Par tâche : les tics en anneau 3 et dans le noyau, les fautes, les bascules volontaires et forcées ; le processus garde ceux de ses fils morts ; la mémoire, le plus haut RSS.
- `getrusage` (98) : la mise à l'échelle (`cputime_adjust`, avec le dernier résultat pour ne pas reculer), les champs mesurés.

### WASI (`wasi.rs`)

- `poll_oneoff(in, out, nsubscriptions, nevents)` : abonnements d'horloge (relatifs ou absolus, sur les horloges de WASI) et `fd_read`/`fd_write` (par le sondage des descripteurs du programme) ; dort jusqu'au premier, rend les événements. `sched_yield`.

---

## 6. Les commits

Dossier `06f-signaux/`, copie de `06e-ordonnanceur/` faite dans le commit 1. Chacun vérifié dans QEMU (`verifier.sh`, `make tests-hote`, `make tests-qemu`), le noyau sans avertissement. L'ordre a changé après la relecture (section 10, constat 9) : le `bad_iret` vient avec `rt_sigreturn`, qui seul le rend possible ; et la GDT de Linux passe avant le cadre (section 10, A).

| # | Sujet | Contenu | Ce que montre QEMU |
|---|---|---|---|
| 1 | `Etape 06f : getrusage` | Copie de 6e. Les tics par anneau, `cputime_adjust` (le `prev_cputime` du fil pour RUSAGE_THREAD, du processus pour RUSAGE_SELF), maxrss, minflt, nvcsw/nivcsw ; RUSAGE_*. | `systeme.c` : une boucle en anneau 3 compte surtout en utime, des lectures de /dev/zero en stime, la somme suit CLOCK_PROCESS_CPUTIME, rien ne recule, minflt grandit avec des pages touchées, nvcsw avec un `nanosleep`, maxrss reste après munmap, les erreurs. |
| 2 | `Etape 06f : les signaux en file, et leur siginfo` | La file (une `VecDeque` par sorte), legacy_queue, RLIMIT_SIGPENDING (max_threads / 2), les siginfo, `rt_sigqueueinfo` (EPERM comparé au numéro du FIL appelant), `rt_tgsigqueueinfo`, `rt_sigtimedwait`. « memoire rendue » vérifie aussi que le compte des siginfo revient à 0. | `signaux.c` : le siginfo de kill, tgkill, sigqueue, rt_sigqueueinfo, lu par sigtimedwait ; trois temps réel et trois ordinaires ; la limite à 0 (seules des égalités : le compte de l'hôte inclut ses autres processus) ; un fil secondaire et la règle EPERM ; les délais et les erreurs (EINTR : au commit 6, avec les gestionnaires). |
| 3 | `Etape 06f : la GDT de Linux, pour les selecteurs que voient les programmes` (choix de conception) | La disposition de `asm/segment.h` : code noyau 0x10, programmes 0x2B (données) et 0x33 (code), TSS 0x40. | Inchangé. |
| 4 | `Etape 06f : le cadre de signal, rt_sigreturn, et l'iretq qui faute` (choix de conception) | Le cadre exact (les `fpx_sw_bytes` aussi sans XSAVE, xstate_bv \| 3, tampon effacé), l'état initial dans le gestionnaire, la pile de secours, SA_*, le masque, `rt_sigreturn` et ses vérifications (fpstate nul, xfeatures du programme, en-tête octets 8 à 23, MXCSR), CS et SS valides à la livraison, `sysretq` seulement si RCX = RIP et R11 = RFLAGS, une #GP du noyau reprise par la table d'exceptions, le `bad_iret` dans l'assembleur d'entrée (par un tampon), AT_MINSIGSTKSZ calculé. | `gestionnaires.c` (au démarrage avec Nehalem, et dans les tests avec qemu64 et max : FXSAVE puis XSAVE+AVX) : la disposition, les registres à l'entrée, DF, l'état initial et rétabli (XMM, YMM), le contexte changé (rax), SS nul sans STRICT, SA_ONSTACK, SS_AUTODISARM, deux cadres sur la pile de secours, SA_NODEFER, SA_RESETHAND, trois signaux empilés, abort quitté par siglongjmp ; `sig-gestion` continue ; tests de panne : sans SA_RESTORER, RSP perdu, pile de secours trop petite, MXCSR refusé, CS 0x23, SS 0x33, RIP non canonique (sous TCG il ne passe pas par le bad_iret : constat 10) : SIGSEGV, le noyau continue. |
| 5 | `Etape 06f : les fautes livrees a leurs gestionnaires` | Le siginfo des exceptions (tableau de la section 2, plus pas à pas TRAP_TRACE, icebp TRAP_BRKPT, #AC BUS_ADRALN, #XM FPE_FLTDIV ; #NP et #SS en SIGBUS), trap_nr, error_code et cr2 par fil ; la faute dans le gestionnaire de la même faute ; le SIGSEGV d'un `bad_iret` livré. | `gestionnaires.c` : chaque ligne des fautes ; une faute réparée en changeant RIP ; le SS abîmé réparé par le gestionnaire de SIGSEGV (constat 24) ; `sig-faute` sort par son gestionnaire. |
| 6 | `Etape 06f : les appels interrompus reprennent (SA_RESTART, restart_syscall)` | Les codes internes (seulement si `vecteur == VECTEUR_SYSCALL` et orig_ax ≠ −1 : constat 1), le `restart_block` (nanosleep, clock_nanosleep relatif, futex à délai, horloges de calcul), le temps restant écrit aussi quand l'appel est repris, `clone` en ERESTARTNOINTR. | `reprise.c` (délais courts, l'aide relance jusqu'à ce que le gestionnaire ait tourné : constat 26) : le tableau pour eventfd, futex, nanosleep, clock_nanosleep, rt_sigtimedwait ; la reprise sans gestionnaire (un signal du processus pris par un autre fil) avec la durée totale ; un programme qui boucle avec rax = −512 sous des signaux : ni rax ni RIP ne bougent. |
| 7 | `Etape 06f : rt_sigsuspend, pause, et le masque rendu au retour` | `saved_sigmask` : le premier cadre le reçoit, les suivants le masque courant (constat 13). | `reprise.c` : leurs lignes, et deux signaux pendant un sigsuspend (masques mesurés) ; `suspendre.c` : le protocole de JavaScriptCore. |
| 8 | `Etape 06f : des files d'attente a entrees, et le sondage des fichiers` (choix de conception) | Les entrées (ordinaires en tête, exclusives en queue), la clé (nulle : tout), l'identité stable d'un fichier ouvert et sa liste d'éléments d'epoll (constat 5) ; `sonder` pour chaque sorte ; eventfd devient un objet avec son verrou. | Inchangé (futex, eventfd, les verrous qui dorment passent par les entrées). |
| 9 | `Etape 06f : poll, ppoll, select, pselect6` | `fs/select.c` (poll repris par restart_syscall avec son échéance absolue ; select : EBADF d'un numéro fermé ; chaque entrée tient l'objet sondé). | `attente.c` : les revents des sortes qui existent, POLLNVAL, les délais et le temps restant ; `reprise.c` : leurs lignes. |
| 10 | `Etape 06f : epoll attend vraiment` (choix de conception) | Les éléments sur les files, la liste des prêts, `ep_send_events` qui décroche avant de sonder et garde les réveils du parcours (l'`ovflist`), LT/ET/ONESHOT/EXCLUSIVE, wait/pwait/pwait2 (access_ok d'abord), le sondage d'un epoll qui resonde, `epnested_mutex`, `max_user_watches`, la fin d'un fichier (`f_ep`). | `attente.c` : chaque ligne de la section 2, l'EXCLUSIVE qui n'éteint pas un `poll`, l'epoll intérieur vidé, dix mille écritures en ET d'un autre fil sans en perdre une, un fil qui ferme et rouvre des eventfd surveillés pendant l'attente ; `reprise.c` : leurs lignes. **Puis un essai de `claude -p` chez nous, hors commit, après celui-ci et chaque suivant** (constat 22). |
| 11 | `Etape 06f : les tubes` | `tube.rs` (fusion du reste modulo 4096, attentes exclusives et relance du suivant, `poll_usage`, la fermeture qui réveille tout, O_DIRECT par pages), pipefs, `pipe-max-size`. | `tubes.c` : chaque ligne de la section 2, plus `write(5000)` → 904 ; deux fils qui s'envoient 10 Mo ; `reprise.c` et `attente.c` : les tubes ; SIGPIPE par défaut (code 141). |
| 12 | `Etape 06f : /proc fabrique a la demande` (choix de conception) | Les numéros de 64 bits, `ProcFs`, /proc/<tid>, la place réservée retirée ; l'ordre des verrous écrit de nouveau (constat 14). | `proc.c` : ses lignes de 6d et 6e, plus /proc/<tid> d'un fil non principal ; « memoire rendue » avec deux cents fils. |
| 13 | `Etape 06f : /proc/<pid>/fd` | Le dossier, les liens magiques (« (deleted) » d'après le nom ouvert), `fifo_open`. | `proc.c` : le tableau de la section 2. |
| 14 | `Etape 06f : WASI, attendre (poll_oneoff, sched_yield)` | Borné comme le reste de WASI : une échéance au plus, nsubscriptions = 0 → EINVAL (constat 23). | Un programme WebAssembly dort 50 ms, puis attend la lecture d'un fichier. |
| 15 | `Etape 06f : claude -p` | Dans `/etc/demarrage`, en dernier. | « API Error: Unable to connect to API (ENOSYS) », code 1, mémoire rendue. |

Puis `Projet : etape 06f terminee` (CLAUDE.md, HISTORIQUE.md), après la relecture de fin d'étape.

`make trace` connaît les nouveaux appels ; il garde `claude --version` (et peut prendre `claude -p` par une variable, toujours les noms seuls).

**Les délais** (constat 26) : `DUREE` = 30 s pour tout le démarrage, et 30 s pour toute l'archive des tests. Chaque test nouveau a un budget court sous TCG, mesuré au commit qui l'ajoute ; `claude -p` mesuré avant d'écrire sa ligne, dans une archive à part s'il le faut.

---

**Ajusté en cours de route (commit 8)** : sans changer l'ordre, chaque morceau arrive avec son premier utilisateur (un commit sans avertissement du compilateur). Le commit 8 garde les entrées de tâche, exclusives ou non, la file à son propre verrou (celui du `wait_queue_head` de Linux, au lieu du verrou de l'objet : une entrée de `poll` doit se retirer sans connaître l'objet) et l'eventfd objet ; les entrées de rappel, la clé et `sonder` passent au commit 9, avec poll ; l'identité stable d'un fichier ouvert et `f_ep` au commit 10, avec les éléments d'epoll qui s'en servent.

## 7. Pièges notés pour l'implémentation

- **Le cadre est écrit par le noyau dans la mémoire du programme** : jamais sous le verrou du processus ni sous un `Verrou` (la copie peut faire une faute, servie). Construit dans un tampon du noyau, copié d'un coup.
- **`sysretq` écrase RCX et R11** : la condition de Linux (RCX = RIP, R11 = RFLAGS), sinon des registres vivants seraient perdus après `rt_sigreturn` ou après la livraison d'un signal interrompant une interruption.
- **L'état x87/SSE est dans les registres** pendant l'appel système : XSAVE au moment du cadre ; une préemption entre-temps les sauve et les rétablit (6e), rien n'est perdu ; jamais sur la zone en mémoire de la tâche, périmée.
- **orig_ax** : le cadre d'un appel système porte le numéro de l'appel dans `code_erreur` ; celui d'une interruption n'en a pas (−1) : pas de reprise. `rt_sigreturn` le met à −1.
- **Deux signaux à la suite** : le second cadre s'empile, et le premier appel interrompu a déjà été converti (son rax n'est plus un code de reprise).
- **Les codes de reprise ne doivent jamais sortir du noyau** : un test le vérifie (une boucle de ces appels interrompus, rax jamais ≥ −516 et ≤ −512 vu du programme).
- **Le masque d'un fil qui suspend les autres** : JavaScriptCore bloque SIGPWR pendant son gestionnaire puis attend dans sigsuspend sans lui ; le second SIGPWR appelle le gestionnaire DANS sigsuspend (imbriqué), et sigsuspend ne rend la main qu'après : le masque d'avant doit revenir à la fin.
- **Une entrée d'attente inscrite ne bouge pas** : jamais dans un `Vec` qui pourrait se réallouer pendant qu'elle est inscrite ; les entrées de `poll` dans un tableau alloué une fois.
- **L'ordre des verrous** (section 4) : un réveil d'epoll se fait sous le verrou de la file du fichier visé ; l'epoll prend le sien ensuite, jamais l'inverse ; la désinscription prend le `Mutex` de l'epoll, puis la file du fichier.
- **Le dernier `close`** d'un fichier surveillé passe par la table des fichiers ouverts (sous son verrou) : la désinscription de ses éléments se fait après l'avoir rendue, avec l'`Arc` de l'objet encore tenu.
- **Un tube ne copie jamais sous un `Verrou`** : les données sous le `Mutex` du tube, les copies depuis et vers le programme pendant qu'on le tient (il dort, il ne coupe pas les interruptions), les compteurs et les files sous le `Verrou`.
- **« Mémoire rendue »** : les pages d'un tube, les entrées de la file des signaux, les éléments d'epoll, les tables de `poll` : tous rendus avant la fin du programme ; aucune structure du noyau ne doit grandir pour de bon pendant un programme (les listes de prêts sont dans les objets, rendus avec eux).
- **Les tests sur l'hôte** : `suspendre.c` et les tests à plusieurs fils sous `timeout` ; aucun chemin fixe dans /tmp (suffixé par le pid, 6e) ; le filtre seccomp du devcontainer (clone3) ne gêne pas ces tests.

---

## 8. Risques

- **Le temps de `claude -p` sous QEMU sans accélération** : 40 fois le calcul de `claude --version`. S'il dépasse ce que le démarrage peut attendre, il passe dans une archive à part (`make claude-p`), comme le scénario OOM de 6a, sans changer le reste.
- **La taille des commits 3, 8 et 10** : s'ils deviennent trop gros à relire, ils se coupent, sans changer l'ordre.
- **Des courses nouvelles** (un fil reçoit un signal pendant qu'un autre ferme un fichier surveillé) : le compteur de verrous de 6e, et une variante de `courses.c` avec epoll et tubes.
- **QEMU sans accélération** ne livre les interruptions qu'entre deux blocs traduits : les tests de reprise ne comptent pas sur une fenêtre étroite (le signal vient d'un autre fil, après 50 ms).

---

## 9. À décider par David

- **/proc/<pid>/maps quand le fil principal a fini** et que d'autres fils vivent (la question laissée ouverte en 6e) : Linux montre alors maps vide et statm à zéro, parce qu'il range la mémoire dans la tâche du fil principal ; un programme qui lit /proc/self/maps depuis un autre fil voit vide. Avec /proc fabriqué à la demande, imiter Linux devient facile. **Je propose de garder l'écart** (montrer la vraie mémoire, tant que le processus vit) : le comportement de Linux est un effet de son organisation, pas une règle qu'un programme attend, et il ne pourrait que gêner. Si David préfère l'exactitude, c'est une ligne de `ProcFs`.
- Sinon rien de technique : le plan est à approuver (ou à changer) avant le premier commit. Les exécutions de `claude` faites pour ce plan sont restées dans l'accord de 6d (2.1.310, une fausse clé, rien d'enregistré que les noms des appels).

---

## 10. Ce que la relecture a changé

Le rapport complet est `relecture-plan.md` (26 constats : 3 graves, 17 moyens, 6 mineurs, chacun vérifié contre 06e, Linux 6.18 ou une sonde). Ce qu'ils changent :

**A. Avant la relecture, en écrivant les tests du commit 4 :** nos sélecteurs n'étaient pas ceux de Linux (programmes en 0x23 et 0x2B ; Linux : 0x2B et 0x33), et le contexte d'un gestionnaire les montre. D'où le commit 3, la GDT de Linux entrée pour entrée.

**Les graves**
1. *orig_ax* : une interruption porte 0 ou son code d'erreur, jamais −1 ; « vient d'un appel système » = `vecteur == VECTEUR_SYSCALL` et `code_erreur ≠ u64::MAX` (ce que pose `rt_sigreturn`). Un test : rax = −512 sous des signaux, ni rax ni RIP ne bougent.
5. *epoll et l'identité des fichiers ouverts* : la case d'un fichier fermé ne resservira qu'une fois ses éléments désinscrits ; le fichier ouvert tient la liste de ses éléments (`f_ep`) ; `ep_loop_check` sous un `Mutex` global (`epnested_mutex`). Un test de courses (fermer et rouvrir des eventfd surveillés pendant l'attente).
9. *L'ordre des commits* : le `bad_iret` dans le commit de `rt_sigreturn` ; la ligne EINTR de `rt_sigtimedwait` au commit 6 ; au commit 9, seulement les sortes qui existent.

**Le cadre** (2, 3, 4, 10, 11, 16, 17, 18, 24) : sans XSAVE, Linux écrit quand même magic1, extended_size 516, xfeatures 0, xstate_size 512 (pas de magic2) ; xstate_bv \| 3 ; fpstate nul accepté (état initial) ; le masque de rétablissement est le `xfeatures` du programme ; l'en-tête ne refuse que les octets 8 à 23 (mesuré aussi par une sonde à nous : les octets 24 à 63 passent sur l'hôte) ; tampon effacé avant d'être rempli ; SS rendu valide à la livraison ; AT_MINSIGSTKSZ calculé (1104 avec XSAVE sans AVX) ; #NP et #SS en SIGBUS, #AC BUS_ADRALN, #XM FPE_FLTDIV, pas à pas TRAP_TRACE, icebp TRAP_BRKPT ; le `bad_iret` dans `interruption_commune`, par un tampon (les trois zones de pile se recouvrent) ; sous TCG, un RIP non canonique ne passe pas par lui, et un RSP non canonique fait #GP (SIGSEGV) là où le matériel fait #SS (SIGBUS) : les tests l'acceptent et le disent. Mesuré en plus : avec une image FXSAVE seule (magie effacée), le MXCSR rendu reste ; un seul XRSTOR (en-tête x87 \| SSE) le garantit sur tout processeur.

**L'attente** (6, 7, 8, 20, 25) : entrées ordinaires en tête, exclusives en queue ; `ep_send_events` décroche avant de sonder, et une liste à part garde les réveils pendant le parcours ; le sondage d'un epoll resonde ses prêts ; `ep->poll_wait` a son verrou ; dans les tubes, fusion du reste modulo 4096 (`write(5000)` → 904), attentes exclusives, `poll_usage`, clé nulle à la fermeture, O_DIRECT par pages, `pipe-user-pages-soft` ; `epoll_wait` vérifie le tampon (access_ok) avant d'attendre ; `select` d'un numéro fermé : EBADF ; ENOSPC au-delà de `max_user_watches` ; chaque entrée de `poll` tient son objet.

**La reprise et les masques** (12, 13, 15) : `poll` sans délai aussi en ERESTART_RESTARTBLOCK (repris avec son échéance absolue) ; `clock_nanosleep` absolu en ERESTARTNOHAND ; le temps restant écrit aussi quand l'appel est repris ; les horloges de calcul ; `clone` en ERESTARTNOINTR ; le masque d'un gestionnaire se calcule sur le masque courant, le masque sauvé ne va qu'au premier cadre (mesuré) ; le premier départ d'un fil passe aussi son cadre.

**La file des signaux** (19) : tgkill d'un temps réel au-delà de la limite : EAGAIN ; un ordinaire par tgkill ou sigqueue au-delà : sans siginfo ; EPERM de `rt_sigqueueinfo` comparé au numéro du fil ; une `VecDeque` plutôt qu'un `Vec` ; le test de la limite ne compare que des égalités.

**/proc** (14) : la résolution se fait sous le verrou des fichiers ; ProcFs lira une table des processus sous son propre verrou, pris après celui des fichiers, et le nouvel ordre sera écrit (fichiers → table des processus → un processus) avec la preuve qu'aucune résolution ne tient déjà un processus ; `Monte` écrit noms et liens dans un tampon de l'appelant, et gagne un `saut` pour le lien magique ; un `Objet::Tube` et la table de pipefs pour rouvrir un tube.

**Le reste** : getrusage (21, ce que fait déjà le commit 1) ; WASI borné (23) ; l'imitation par seccomp ne filtre que les numéros : `claude -p` essayé chez nous dès le commit 10 (22) ; le budget de temps de chaque test (26) ; SA_RESETHAND au retrait du signal, « (deleted) » d'après le nom ouvert (25).
