# Relecture du plan de 6d (`claude --version`)

J'ai relu le plan contre le code de `06c-dynamique/`, la trace de référence et Linux 6.18 (WSL2, dans le devcontainer). Les sondes C : `signaux.c`, `cpu.c`, `cpu0.c`, `cpu11.c`, `evenements.c`, `futex.c`, `systeme.c`, `proc.c`, `maps.c`, `statm.c`, `nprocs.c`, `raise.c`. Le binaire `claude` n'a été ni téléchargé ni exécuté : je l'ai seulement lu, par `readelf`, `strings` et `sha256sum`. Je n'ai rien modifié dans le dépôt ; les essais QEMU ont tourné sur des copies des images, dans le dossier des sondes.

Chaque constat porte une étiquette : **[faux]** quand le plan affirme quelque chose d'inexact, **[manque]** quand il oublie quelque chose, **[suggestion]** pour le reste. Ils vont du plus grave au moins grave.

---

## 1. [faux] Les images de `make tests-qemu` et de `make trace` contiendront `claude`, et casseront

Le plan dit (§ 3, ligne « Lire 300 Mo ») : « Les tests de `make tests-qemu`, petits, restent sur IDE. » C'est faux pour deux des trois images :

- `test-garde.bin` et `test-gros.bin` sont fabriquées par la règle `test-%.bin: programmes.cpio` (Makefile:629-631). Elles embarquent donc l'archive complète ; aujourd'hui, `test-garde-archive.bin` fait 11 088 896 octets, la taille de `programmes.cpio`. `test-trace.bin` aussi (Makefile:621-623).
- `QEMU_TEST` (Makefile:592) ne passe ni `-m` ni `if=virtio` : 128 Mio par défaut, disque IDE.

À partir du commit 8, ces images feront donc plus de 300 Mo. Avec 128 Mio, le chargeur refusera l'archive (le plan l'a lui-même mesuré : « pas assez de memoire libre pour le noyau et l'archive (E820) »). Même avec la mémoire, la lecture IDE prendrait 74 s, bien au-delà de `DUREE`. `make tests-qemu` échouera, et `verifier.sh` avec lui. `make trace` échouera de la même façon.

S'y ajoute la place disque : la macro `image` copie l'archive dans `NOM-archive.bin` avant le `cat`. Cela fait environ 600 Mo par image, quatre images, et autant dans le worktree de `verifier-historique.sh`.

**Correction :**
- `test-garde` et `test-gros` n'ont besoin d'aucune archive particulière : les construire sur une petite archive (`tests.cpio`, ou un `programmes-sans-claude.cpio`).
- `test-trace.bin` prend la ligne QEMU de l'étape (virtio, Nehalem, 2 Gio).
- La macro `image` évite la copie intermédiaire : `cat` direct, puis `truncate` sur l'image finale.

## 2. [faux] Les fichiers de `/proc/sys` et de `/sys` ne se lisent pas comme `maps`

Le plan prévoit un seul lecteur générique, à la façon de `seq_file`, pour tout `/proc` et `/sys`, avec « `lseek` SEEK_SET et SEEK_CUR seulement (SEEK_END → EINVAL) ». Il prévoit aussi un test « lectures de 1, 7 et 1024 octets qui redonnent le même texte qu'une seule grande, `pread` en arrière ». Mesuré (`proc.c`), Linux a trois comportements distincts :

| Fichier | lire 1 octet, puis lire | `pread(…, 1)` | SEEK_END | SEEK_DATA |
|---|---|---|---|---|
| `/proc/self/maps`, `statm`, `cgroup` (seq_file) | « 6 », puis la suite | la suite | EINVAL | EINVAL |
| `/proc/sys/vm/overcommit_memory`, `mmap_min_addr` (proc_sys) | « 1 », **puis 0 (fin de fichier)** | **0** | **0** | **ENXIO** |
| `/sys/devices/system/cpu/online`, THP `enabled` (kernfs) | « 0 », puis « -11\n » | la suite | **4096** | **0** |

Pour `/proc/sys`, c'est `proc_dointvec` : toute lecture à une position non nulle rend 0. Le test prévu échouerait donc sur l'hôte s'il touchait `/proc/sys`, et notre noyau s'écarterait de Linux.

**Correction :** trois « sources » dans le système de fichiers du noyau :
- seq_file pour `/proc/<pid>` ;
- une valeur entière lue d'un seul coup pour `/proc/sys`, avec une position non nulle → 0 et `default_llseek` ;
- seq_file avec une taille de 4096 pour sysfs, dont `lseek` est `generic_file_llseek`.

Le test des lectures morcelées ne porte que sur `maps`, `statm` et `/sys`. Un test à part vérifie le « puis 0 » de `/proc/sys`.

## 3. [faux] Ce que rendent les modifications dans `/proc`, et des mesures faussées par le conteneur

Le plan, § 4, annonce : « chmod et chown → EPERM, utimensat → EACCES ou EPERM selon le propriétaire, à mesurer ». Mesuré sur `/proc/self/maps`, dont le processus est propriétaire :

| Appel | Résultat |
|---|---|
| `chown` vers les mêmes identifiants | **0** |
| `utimensat(…, NULL, 0)` | **0** |
| `chmod`, `fchmod` | EPERM |
| `unlink` | **EPERM** (pas EACCES) |
| `truncate` | EACCES |
| `ftruncate` sur un descripteur O_RDONLY | EINVAL |
| `rmdir("/proc/sys")` | EACCES |
| `symlink` ou `mkdir` dans `/proc` | ENOENT |
| `O_CREAT\|O_EXCL` sur `maps` | EEXIST |
| `rename` vers `maps` | EXDEV |
| `rename` ou `link` à l'intérieur de `/proc` | ENOENT |

**Piège d'environnement :** dans le devcontainer, `/sys` est monté en lecture seule, et `/proc/sys` aussi (`/proc/self/mounts` : `sysfs /sys sysfs ro`, `proc /proc/sys proc ro`). Ouvrir, `mkdir`, `unlink`, `chmod` ou `utimensat` sous `/sys` y rend **EROFS** ; sur la VM de la CI, ce sera EACCES ou EPERM. Les errno du plan pour `/sys` et `/proc/sys` ne sont donc pas ceux d'un Linux ordinaire.

**Correction :**
- Reprendre ce tableau dans le plan.
- Les tests sur l'hôte ne vérifient aucune écriture sous `/sys` ni `/proc/sys` (ou seulement « échoue »). Chez nous, c'est la valeur exacte : EACCES par les droits, comme sur une machine sans conteneur.
- Préciser dans le plan que les mesures sur `/sys` ont été faites dans un conteneur.

## 4. [manque] `rt_sigaction` : Bun passe des drapeaux inconnus, Linux les efface sans erreur

Bun ajoute à ses drapeaux connus des bits hauts qui n'en sont pas (`0xffffffff00000000`), pour SIGSEGV, SIGILL, SIGBUS, SIGFPE, SIGABRT et SIGTRAP. Plus loin, l'ancienne action relue revient **sans** les bits hauts. Linux 5.11 et suivants font `sa_flags &= UAPI_SA_FLAGS`, en silence.

Mesuré par strace sur `signaux.c` : `0xffffffff00000400` (les bits hauts plus SA_UNSUPPORTED) est accepté, et relu comme `SA_RESTORER|SA_SIGINFO`. Un masque plein est relu `~[KILL STOP]`. Une implémentation stricte, qui refuserait un drapeau inconnu par EINVAL, ferait échouer `claude` dès son démarrage.

**Correction :** dans le plan et dans `linux/signaux.c` :
- les drapeaux masqués par UAPI_SA_FLAGS (SA_NOCLDSTOP, SA_NOCLDWAIT, SA_SIGINFO, SA_UNSUPPORTED, SA_EXPOSE_TAGBITS, SA_RESTORER, SA_ONSTACK, SA_RESTART, SA_NODEFER, SA_RESETHAND), le reste effacé ;
- SIGKILL et SIGSTOP retirés de `sa_mask` ;
- un test « bits hauts et SA_UNSUPPORTED acceptés, relus effacés ».

## 5. [manque] RLIMIT_CPU : la limite courante relevée par Linux, et un piège dans les tests prévus

Mesuré (`cpu.c`, `cpu0.c`, `cpu11.c`) :
- **À chaque SIGXCPU, Linux relève `rlim_cur` d'une seconde**, et `getrlimit` le montre : pour (1, 3), le premier SIGXCPU arrive à 0,92 s avec ensuite `rlim_cur=2`, le second à 1,85 s avec `rlim_cur=3`, puis SIGKILL à 3 s (137). C'est vrai même quand SIGXCPU est ignoré : pour (1, 2), `rlim_cur=2` à 1,5 s, puis 137.
- **Courante = dure tue directement par SIGKILL** : pour (1, 1), le code est 137, pas 152. La limite dure est vérifiée d'abord (`check_process_timers`). Le plan prévoit que `boucle` et `brk-boucle` « posent leur limite (une seconde) » et soient arrêtés par SIGXCPU (152). Il faut donc qu'ils posent (1, ∞) ou (1, 2).
- RLIMIT_CPU à 0 : SIGXCPU au tic suivant (0,003 s), puis `rlim_cur=1`.
- Dormir ne compte pas : avec (1, 2), un `sleep(3)` survit, et le temps de calcul reste à 0,000.

**Correction :**
- Préciser (1, ∞) dans la macro de `commun.inc`.
- Imiter le relèvement de `rlim_cur`, et le tester (`getrlimit` après un SIGXCPU ignoré).
- Au commit 3, un test « futex avec un délai de 1,5 s sous RLIMIT_CPU (1, 2) : vivant, CLOCK_PROCESS_CPUTIME_ID proche de 0 ». Il marche sur l'hôte comme chez nous, et c'est le seul qui morde si l'on comptait le temps écoulé au lieu du temps de calcul.
- Le test prévu « pose 2 s puis la relit » ne vérifie que `prlimit64`, déjà testé en 6b : le remplacer par celui-ci.

## 6. [faux en partie] `futex` : ce que Linux vérifie vraiment

Le plan dit « WAKE → 0 (même à l'adresse 0 : rien n'est lu) » et « FUTEX_PRIVATE_FLAG et FUTEX_CLOCK_REALTIME acceptés ». Mesuré (`futex.c`) :

| Cas | Linux |
|---|---|
| WAKE_PRIVATE à l'adresse 0 ou sur une page PROT_NONE | 0 |
| WAKE partagé (sans PRIVATE) aux mêmes adresses | **EFAULT** (`get_futex_key` résout l'adresse) |
| `FUTEX_WAIT\|FUTEX_CLOCK_REALTIME` | **ENOSYS** (permis seulement avec WAIT_BITSET, WAIT_REQUEUE_PI, LOCK_PI2) |
| WAIT_BITSET ou WAKE_BITSET avec un bitset nul | EINVAL |
| délai invalide (`tv_nsec` = 10⁹, `tv_sec` négatif), même si la valeur diffère | **EINVAL**, vérifié avant la comparaison (pas EAGAIN) |
| délai à une adresse invalide | EFAULT |
| délai nul | ETIMEDOUT |
| délai absolu déjà passé (MONOTONIC ou REALTIME) | ETIMEDOUT |
| WAIT sur une page en lecture seule | permis |
| REQUEUE, CMP_REQUEUE, WAKE_OP | **réussissent** (0, ou EAGAIN si la valeur diffère) |
| LOCK_PI | ESRCH |

**Correction :**
- Écrire ces règles dans le plan.
- Les ENOSYS « jusqu'en 6e » pour REQUEUE et WAKE_OP sont un écart à déclarer, et à ne pas tester sur l'hôte.
- Dans `systeme.c`, les cas d'adresse 0 utilisent les opérations PRIVATE.
- Le délai relatif s'arrondit au tic supérieur : `attendre_ms` tronque au tic (horloge.rs:85-97), une attente pourrait finir un peu tôt.

## 7. [manque] eventfd et epoll : quels fichiers acceptent epoll, et le reste de leur comportement

Mesuré (`evenements.c`, sous strace) :
- `epoll_ctl ADD` rend **EPERM** pour `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`, `/proc/self/maps`, `/proc/self/statm`, un fichier ordinaire et un dossier. Il **réussit** pour `/dev/random`, `/proc/sys/vm/overcommit_memory`, `/sys/devices/system/cpu/online`, un eventfd et un epoll ; sous Linux, un terminal (donc la console) réussit aussi. Le plan ne cite que « un fichier ordinaire ou un dossier » ; il faut décider pour chaque sorte, la console surtout (pour la suite de `claude`).
- Un epoll dans un epoll est accepté ; une boucle → **ELOOP** ; l'epoll lui-même → EINVAL. MOD avec EPOLLEXCLUSIVE → EINVAL ; MOD d'un descripteur inscrit avec EPOLLEXCLUSIVE → EINVAL.
- `event` NULL avec ADD → **EFAULT, même pour un descripteur 999** : la copie vient avant EBADF. DEL avec NULL → 0.
- `lseek` sur un eventfd ou un epoll → **0** (`noop_llseek`), pas ESPIPE. `pread` et `pwrite` → ESPIPE. `mmap` → ENODEV. FIONREAD et TCGETS → ENOTTY.
- `fstat` : `st_dev` **0:16** (anon_inodefs), `nlink` 1, `blksize` 4096, le même inode (1042 ici) pour eventfd et epoll.
- F_GETFL rend **0x802** (O_RDWR|O_NONBLOCK) pour `eventfd2(EFD_NONBLOCK)`, ce que fait Bun, et 0x2 pour un epoll ou un `eventfd(284)`. Le plan dit seulement « O_RDWR ». `eventfd2(0, 0x1234)` → EINVAL.
- Après `close` d'un descripteur inscrit dont un `dup` vit encore : MOD par l'ancien numéro → EBADF, ADD du dup → 0. Linux identifie une inscription par le couple (fichier, numéro) : la clé prévue par le plan est la bonne.

**Correction :** ce tableau dans le plan et dans `linux/evenements.c`.

## 8. [manque] Des tests prévus qui dépendent de l'hôte

- **`sched_getaffinity` de 8 octets** : il ne rend 8 que si le noyau a au plus 64 processeurs possibles. La machine de la trace rendait 32 pour 32 et pour 128 octets (plus de 192 processeurs possibles) : là-bas, 8 octets → EINVAL. Sur l'hôte, tester avec 1024 octets (le résultat est un multiple de 8, au plus 1024) ; « 8 » exactement chez nous seulement. La longueur est vérifiée avant le pid : un pid inconnu avec 4 octets → EINVAL, pas ESRCH (mesuré).
- **« Le résident grandit de N »** : mesuré, +68 pour 37 pages touchées. Les pages de la glibc projetées entre les deux lectures comptent dans le résident. Après un échauffement, c'est exact (+87, +137…). Vérifier plutôt `résident − partagé` (les pages anonymes), après une première lecture « à blanc ». De plus, ces compteurs sont gardés par processeur, et lus de façon approchée par `task_statm` sur des noyaux plus anciens que celui-ci (la CI en Ubuntu 24.04 a un 6.8 ou 6.11 Azure). C'est lu de mémoire de l'historique du noyau, à vérifier sur la CI : prévoir une tolérance sur l'hôte.
- **« Un `mprotect` qui coupe une zone en trois lignes »** : une projection anonyme neuve fusionne souvent avec une voisine anonyme, chez Linux comme chez nous. Il faut chercher la ligne qui contient p+4096 et vérifier ses bornes et `---p`, pas compter des lignes. Ou entourer la zone de pages PROT_NONE.
- **« Un signal bloqué en attente puis débloqué »** : sur l'hôte, un gestionnaire serait appelé, et chez nous le programme serait arrêté. Il faut un signal ignoré par défaut : SIGWINCH bloqué puis envoyé reste en attente (mesuré), et disparaît au déblocage. Mesuré aussi : passer à SIG_IGN fait disparaître un signal en attente. Le plan ne le dit pas, il faut l'implémenter.
- Les écritures sous `/sys` et `/proc/sys` (constat 3).

## 9. [manque] `archive.txt` ne peut pas désigner `~/.cache` : `.gitignore` a quelque chose à apprendre

`archive.sh` lit les chemins sources tels quels (`read -r`, puis `cat "$2"`, archive.sh:67), sans développer `~` ni `$HOME`. Le binaire du cache doit donc apparaître dans le dossier de l'étape, par un lien ou une copie (par exemple `claude/claude`), ou bien le Makefile doit fabriquer `archive.txt`. Ce chemin doit entrer dans `.gitignore` (`*/claude/`, par exemple). Le plan dit le contraire, au commit 8 : « `.gitignore` n'a rien à apprendre ».

**Suggestion :** extraire du tgz par `tar -xzOf … package/claude > fichier.tmp` (vers la sortie standard, un seul membre), vérifier la somme, puis `mv`. Aucun autre fichier de l'archive ni aucun lien n'est créé.

**Vérifié localement, sans interroger le registre :** le paquet installé `@anthropic-ai/claude-code-linux-x64` déclare `"files": ["claude", …]`. Le membre `package/claude` est donc confirmé, et l'URL prévue suit la forme des paquets à portée de npm.

## 10. [manque] Les détails de `stat` dans `/proc` et `/sys`

Mesuré (`proc.c`) :
- `st_blksize` vaut **1024** pour tout procfs, 4096 pour sysfs. C'est pour cela que la trace lit `maps` par tranches de 1024 : stdio prend `st_blksize`. Aujourd'hui, `stat_linux` écrit une constante (`TAILLE_DE_BLOC = PAGE`, appels_fichiers.rs:830) : elle doit dépendre du système de fichiers.
- `st_nlink` : `/proc` 384 (il compte les sous-dossiers), `/proc/self/` 9, les fichiers 1. `/proc` et `/sys` ont l'inode 1, des `st_dev` différents (0:147 et 0:150 ici).
- `/proc/self` : lien 0777 à root. `/proc/self/exe` : lien 0777 **à l'utilisateur**. `/proc/self/` : 0555 à l'utilisateur.
- **`/sys/kernel/mm/transparent_hugepage/enabled` est en 0644**, pas en 0444 comme le dit le plan pour tout `/sys`. `cpu/online` est en 0444, le dossier `/sys/devices/system/cpu` en 0755, `/sys` en 0555.

## 11. [faux, mineur] Des chiffres et des faits sur le binaire

- « Manquants (13 numéros) » : la table en a **10** (futex, rt_sigaction, sigaltstack, rt_sigprocmask, sched_getaffinity, prctl, epoll_create1, eventfd2, epoll_ctl, uname). Tous les autres appels de la trace existent dans linux.rs:148-237.
- Le devcontainer a installé `@anthropic-ai/claude-code` 2.1.310. Son `postinstall` lie physiquement le fichier `claude` de la dépendance optionnelle `…-linux-x64` à `bin/claude.exe` : même inode, nombre de liens 2 (vérifié par `find -samefile`). Le SHA-256 `b736…df56` et la taille sont exacts.
- La licence dit : « © Anthropic PBC. All rights reserved. Use is subject to the Legal Agreements outlined here: https://code.claude.com/docs/en/legal-and-compliance. »
- « F_GETFL = O_RDWR » pour eventfd : voir le constat 7.

## 12. [suggestion] L'ordre des commits

- **Les montages (commit 5) avant eventfd et epoll (commit 4).** Sous Linux, l'inode d'un eventfd est celui d'un pseudo-système de fichiers (anon_inodefs, `st_dev` 0:16 mesuré), comme ceux de procfs. Une fois `Objet { systeme, numero }` en place, l'inode anonyme n'est qu'un système non monté de plus. Dans l'ordre du plan, le commit 4 invente une variante ad hoc de « fichier ouvert sans inode du tmpfs » (aujourd'hui, `FichierOuvert.ouvert` est toujours un `tmpfs::Ouvert`, descripteurs.rs:66), que le commit 5 refait. On évite ce travail en double.
- **Le chemin canonique du fichier ouvert dans son propre commit** (ou avec `/proc`), pas dans celui des montages, présenté comme « le comportement ne change pas » : un commit, un changement logique.
- **Le chemin canonique sert aussi aux fichiers que le noyau ouvre lui-même** : l'exécutable et ld-linux, par `ouvrir_inode` (appels_fichiers.rs:1279). Linux montre `/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2`. Son calcul ne doit jamais faire échouer `open` (ENAMETOOLONG au-delà de 4096 octets, ENOMEM) : garder alors un nom de repli.
- **La découpe du commit des montages** (le dernier risque du § 7 du plan) : si on la fait, `Objet` d'abord, puis la table des montages. Avec l'ordre proposé ici, l'inode anonyme suit `Objet` sans attendre la table. Rien d'autre à redire sur l'ordre : chaque commit peut passer `verifier.sh` seul, à condition de corriger le constat 1 dès le commit 8.

## 13. [suggestion] Le pid 1 et les signaux

Nos programmes ont le pid 1. Sous Linux, l'init (SIGNAL_UNKILLABLE) ignore les signaux à l'action par défaut qu'il s'envoie : chez un vrai init, `raise(SIGTERM)` ne fait rien. Le plan applique la règle d'un processus ordinaire (`raise(SIGTERM)` → 143). C'est le bon choix pour les tests, mais c'est un écart à écrire. On pourrait aussi donner aux programmes un pid de 2 ou plus, avec le noyau en init : Bun ou Claude Code pourraient un jour traiter le pid 1 à part.

D'autres cas à écrire (lus dans le code de Linux, `get_signal` et `kill_something_info`) :
- SIGTSTP, SIGTTIN et SIGTTOU vers un groupe de processus orphelin (le nôtre, sans parent) sont jetés ; seul SIGSTOP arrête.
- `kill(-1, s)` → ESRCH chez nous, puisqu'il n'y a ni autre processus ni init à exclure (l'hôte rend 0) ; `kill(0, s)` → soi-même.

## 14. [manque] Des détails sur les signaux, mesurés

- `rt_sigpending` accepte toute taille **≤ 8** : 4 → 0, 0 → 0 ; 16 → EINVAL. Le « sigsetsize ≠ 8 → EINVAL » du plan ne vaut que pour `rt_sigaction` et `rt_sigprocmask`.
- `sigaltstack` :
  - la valeur initiale relue est {NULL, SS_DISABLE, 0} ;
  - SS_ONSTACK est accepté en entrée, et SS_AUTODISARM gardé (relu 0x80000000) ;
  - SS_DISABLE remet `sp` et `size` à 0, quoi qu'on passe ;
  - 2047 octets → ENOMEM, 2048 → 0 ;
  - une adresse non alignée est acceptée (celle de Bun l'est aussi).
- `raise()` de la glibc 2.39, avec un seul fil, fait `gettid`, `getpid`, `tgkill`, sans rien bloquer. `abort()` fait `rt_sigprocmask(SIG_UNBLOCK, [ABRT])`, puis `tgkill` (strace de `raise.c`).

## 15. [suggestion] Outillage, CI et sécurité

- **`make options-qemu`** : `verifier.sh` construit `-drive …,file="$etape/boot.bin"` depuis la racine du dépôt, alors que le Makefile écrit `file=boot.bin`. La cible doit donc rendre des options sans chemin (`-cpu Nehalem -m 2G`), plus l'interface du disque à part (`virtio`). Sinon, `verifier.sh` lance QEMU depuis le dossier de l'étape.
- **Si David refuse la CI avec `claude`** : `attendu.txt` ne pourra pas contenir sans condition la ligne « 2.1.310 (Claude Code) ». Il faut un mécanisme (un `attendu-claude.txt` lu seulement quand le binaire est là) ; le plan ne le dit pas.
- **Jamais de `actions/cache` pour le binaire** : une PR venue d'un fork peut lire le cache de la branche principale, ce serait une redistribution.
- **`make trace` sur l'hôte** : que les arguments ne passent jamais par le terminal. Par exemple `strace -f -o /dev/stdout env -i HOME=… claude --version 2>/dev/null | sed -E 's/^([0-9]+ +)?([a-z0-9_]+)\(.*/\2/'`, ou `strace -c`.
- **La comparaison des traces** : sous Linux, `clock_gettime`, `gettimeofday`, `time` et `clock` passent par le vDSO et n'apparaissent pas dans strace. Chez nous, ce sont de vrais appels système (`claude` importe les quatre, et Zig lit CLOCK_BOOTTIME). Ils sont tous dans `temps.rs` (lignes 196-216), mais `make trace` en montrera bien plus que l'hôte : le dire dans le plan.

## 16. [suggestion] Des points à préciser

- **L'attente que rien ne peut finir** (futex sans délai, eventfd vide en bloquant) : préciser le message, le signal et le code de sortie, qui vont dans les lignes attendues.
- **`PR_SET_NAME`** change-t-il le nom des messages du noyau ? Sous Linux, `comm` change, et le tueur OOM l'affiche. À décider, pour ne pas casser plus tard une ligne « [noyau] claude : … ».
- **`/proc/self/cgroup` absent** : `strings` montre dans `claude` les formats de libuv (`/sys/fs/cgroup/memory/%.*s/memory.soft_limit_in_bytes`, `/proc/self/cgroup`). Les lectures de la trace (1023 octets, puis 31) sont donc bien celles de `uv__slurp` et `uv__read_uint64`. Que leur échec vaille « aucune limite » (`uv_get_constrained_memory` → 0, `uv__get_constrained_cpu` → UV_EIO), je ne le tiens que de ma connaissance des sources de libuv, absentes ici. Pour WebKit, rien de vérifié. Le « à vérifier au commit 8 » reste nécessaire.
- **`/etc/localtime` absent** : la trace le lit (114 octets, un TZif), à travers `tzset` de la glibc. Sans le fichier, la glibc passe en UTC sans erreur (lu, pas sondé).

---

## Vérifié sans rien trouver

- **La glibc 2.39** : `get_nprocs` lit `/sys/devices/system/cpu/online`, `get_nprocs_conf` lit `possible` (strace de `nprocs.c`). `pthread_getattr_np` fait `openat(maps)`, `prlimit64(RLIMIT_STACK)`, `fstat`, des lectures de 1024 octets, puis `sched_getaffinity(tid, 32)`, comme dans la trace. Le `sched_getaffinity(0, 128)` de la trace est libuv (`cpu_set_t`).
- **Le format de `maps`** (`maps.c`) :
  - le nom commence à la colonne 73 ;
  - une zone anonyme finit par « 0 \n », avec une espace ;
  - un fichier ouvert par un lien symbolique est nommé par son chemin canonique (`fichier-projete`, pas `lien-vers-fichier`) ;
  - « (deleted) » pour un fichier effacé ;
  - le décalage est en octets ;
  - `[heap]` et `[stack]` ;
  - une RWX anonyme s'écrit `rwxp`.
- **Les affirmations « sondé » du plan** :
  - `sched_getaffinity` sur cet hôte ;
  - `rt_sigaction` (SIGKILL, 0, 64, 65, `sigsetsize`) et `rt_sigprocmask` (`how` invalide avec `set` NULL → 0) ;
  - `sigaltstack` (1024 → ENOMEM) ;
  - eventfd (mode 0600, uid 0, un même inode, `anon_inode:[eventfd]`) ;
  - `epoll_ctl` (EEXIST, ENOENT, EINVAL, EBADF, EPERM) ;
  - `epoll_wait` avec `maxevents` nul → EINVAL ;
  - `prctl` (troncature à 15, option inconnue → EINVAL) ;
  - `uname` ;
  - `/proc/self/maps` (0444, à l'utilisateur, taille 0, O_WRONLY → EACCES, mmap → ENODEV, SEEK_END → EINVAL), `mkdir /proc/x` → ENOENT, `rename` → EXDEV, `link` → ENOENT ;
  - `/proc/self/cgroup` = « 0::/ » ;
  - `cpu/online` 0444 de taille 4096 ;
  - THP « always [madvise] never ».
- **`statm`** : le champ « texte » de la trace (21025 pages) est exactement `PAGE_ALIGN(fin) − début` du segment R+X de `claude` (0x1be7900 à 0x6e07dc0) : la méthode du plan, `end_code − start_code` des segments exécutables, est la bonne. Les compteurs `EspaceUtilisateur::pages` et `pages_fichier`, et `Memoire::taille_virtuelle`, existent (espace_utilisateur.rs:221-228, memoire.rs:413).
- **Le code de 06c** :
  - le budget en tics depuis le départ (`tache.rs`, `DEPART`, `verifier_budget` aux deux retours vers l'anneau 3) ;
  - `CLOCK_PROCESS_CPUTIME_ID` = le temps écoulé (temps.rs:191) ;
  - les limites gardées sans être appliquées, sauf NOFILE (processus.rs) ;
  - l'ordre des verrous « processus puis fichiers » (vfs.rs:28-33) ;
  - le trait `Arbre` prévu pour les montages, avec `cible` qui rend une tranche empruntée (chemins.rs:57-71) ;
  - `ADRESSE_MIN` = 0x10000, d'où « 65536 » ;
  - pas de MAP_SHARED (« p » partout est juste) ;
  - `close_range` CLOEXEC, `fcntl(F_DUPFD_CLOEXEC, 1023)`, `ioctl(TCGETS)` → ENOTTY ;
  - la console sur 0, 1 et 2 ;
  - `HOME=/home/utilisateur`, qui existe dans l'archive ;
  - `tracer` n'affiche que des nombres.
- **`claude` lui-même** :
  - ET_EXEC, PT_INTERP, six NEEDED ;
  - trois PT_LOAD sans page commune ni W+X ;
  - `.bss` à l'intérieur du segment RW (`p_filesz` = `p_memsz`) ;
  - PT_GNU_STACK RW de 0xc35000 ;
  - au plus GLIBC_2.26 demandé ;
  - `pidfd_*` faibles ;
  - ABI tag Linux 3.2.0, que la glibc 2.39 ne vérifie plus.
- **06c sous virtio, Nehalem et 2 Gio** : les 98 lignes de `attendu.txt` passent (mesuré). `test-programmes` dure 3,8 s pour qemu64 comme pour max : les tests de temps de calcul prévus (environ 6 s) tiennent dans le `timeout 30`.
- **Aucun test existant ne dépend du budget d'une seconde**, à part `boucle`, `brk-boucle` et le munmap de `memoire` : `hlt`, `pas-a-pas`, `oom` et les autres finissent d'eux-mêmes (tests-attendu.txt).
- **Aucun programme de 06c ne lit `/proc`**, sauf la lecture de `/proc/self/exe` par la glibc statique, qui rend ENOENT aujourd'hui (linux.rs:194). Monter `/proc` ne casse donc aucune ligne attendue en silence, en dehors du bilan du déballage, que le plan prévoit.
