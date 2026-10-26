# Sous-étape 6e : l'ordonnanceur, l'APIC, les fils et futex — plan détaillé

Écrit le 26/10/2026 contre le code de `06d-claude-version/` (tag `etape-06d`), `CLAUDE.md`, `HISTORIQUE.md` (sections 17 à 20, dont « Reste à faire »), le découpage de l'étape 6 (`plans/06a-memoire/plan.md`) et le plan de 6d. Ce qui est dit « mesuré » l'a été dans le devcontainer de David (Linux 6.18.33.2-microsoft-standard-WSL2, Ubuntu 24.04, glibc 2.39, QEMU 8.2.2, Ryzen 5 5600X), par des sondes C et des démarrages de QEMU ; « lu » : les sources de Linux 6.18 ou de QEMU 8.2.2. Le plan a ensuite été relu par un relecteur indépendant, contre le code, Linux et QEMU, avec une quinzaine de sondes de plus (`relecture-plan.md`) : 26 constats, dont 3 graves, tous intégrés ici (section 9).

**Le binaire `claude` 2.1.310** (accord écrit de David en 6d pour le télécharger et l'exécuter) a été lancé deux fois sous `strace`, comme le fait `make trace` : sans environnement (`env -i`), avec un HOME neuf et vide, la sortie de strace dans un tuyau qui n'a gardé que les noms des appels, les opérations de futex, les drapeaux de clone et les chemins sous /proc et /sys. Rien d'autre n'a été gardé.

---

## 1. Ce que demandent les fils

### `claude`, mesuré

| | `claude --version` | `claude --help` |
|---|---|---|
| Fils | 1 | 4 (3 `clone` + 1 `clone3` refusé, voir plus bas) |
| futex | 37 `FUTEX_WAKE_PRIVATE` | 149 `WAKE_PRIVATE`, 44 `WAIT_BITSET_PRIVATE\|FUTEX_CLOCK_REALTIME`, 5 `WAIT_PRIVATE` |
| Par fil | | `set_robust_list`, `rseq`, `rt_sigprocmask`, `prctl(PR_SET_NAME)` (3) |
| Processus | | `vfork` (2), `execve`, `wait4`, `socketpair` (6), `dup2` : c'est 6k |
| /proc, /sys | maps, statm, cgroup, overcommit_memory, mmap_min_addr, cpu/online | les mêmes, plus `/proc/version`, `/sys/fs/cgroup/{cpu.max,memory.max,memory.high}` |

Aucun futex à héritage de priorité (`LOCK_PI`), aucun `REQUEUE`, aucun `WAKE_OP`. Chaque création de fil passe les drapeaux de la glibc : `CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID`. `claude --help` ne peut pas être le jalon de 6e : il lance des programmes (`vfork`, `execve`), ce qui est 6k.

### pthread de la glibc 2.39, mesuré (`gcc -static`, mutex, condition, `__thread`, join)

```
rt_sigprocmask(SIG_BLOCK, ~[], [], 8)            le créateur bloque tout le temps de la création
clone3({flags=…, child_tid, parent_tid, exit_signal=0, stack, stack_size=0x800300, tls}, 88)
       = -1 ENOSYS                               (voir plus bas)
clone(child_stack, flags=…, parent_tid, tls, child_tidptr) = tid
[fil]  rseq, set_robust_list(…, 24), rt_sigprocmask(SIG_SETMASK, [])
[main] futex(&cond, FUTEX_WAIT_BITSET_PRIVATE|FUTEX_CLOCK_REALTIME, 0, NULL, MATCH_ANY)
[fil]  futex(&cond, FUTEX_WAKE_PRIVATE, 1) = 1
[fil]  rt_sigprocmask(SIG_BLOCK, ~[RT_1]), madvise(pile, 8 Mio, MADV_DONTNEED), exit(0)
[main] futex(&tid, FUTEX_WAIT_BITSET|FUTEX_CLOCK_REALTIME, tid, NULL, MATCH_ANY) = 0
                                                 pthread_join : PARTAGÉ (pas _PRIVATE), réveillé
                                                 par le noyau quand il efface le tid à la fin du fil
```

**Le filtre seccomp du devcontainer** (celui de Docker, `Seccomp: 2` dans `/proc/self/status`) rend ENOSYS pour `clone3`, pour forcer le repli sur `clone`, et EPERM pour un `clone` qui demande un espace de noms (mesuré par le relecteur). Le noyau de la CI (Ubuntu 24.04 sans conteneur) n'a pas ce filtre. Conséquences : notre noyau offre les deux appels, comme Linux ; les règles de `clone3` sont lues dans `kernel/fork.c` de 6.18 ; le test sur l'hôte reconnaît l'hôte filtré à la ligne `Seccomp: 2` de `/proc/self/status` (que notre /proc n'a pas) et ne saute ces cas que là, en le disant ; ils sont vérifiés sur l'hôte dans la CI.

### Linux, sondé

| Question | Réponse mesurée |
|---|---|
| Une attente privée est-elle réveillée par un réveil partagé, ou l'inverse ? | **Non** : seuls privé/privé et partagé/partagé se rencontrent (la clé dit « partagé », `FUT_OFF_MMSHARED`, lu). |
| FUTEX_WAKE avec `val` = 0 ou -1 | réveille **un** attendant (la boucle de `futex_wake`). |
| Un futex partagé sur une page anonyme en lecture seule (ou passée en lecture seule par `mprotect`) | **EFAULT** pour WAKE et WAIT ; le privé, non. La page de zéros est acceptée. |
| Le code de sortie d'un processus dont le fil principal fait `exit(3)` puis l'autre fil `exit(5)` | **5** : celui du dernier fil. `exit_group(7)` pendant une attente : 7 ; une faute dans un fil : SIGSEGV pour tout le groupe. |
| Un fil hérite-t-il de l'état x87/SSE de son créateur ? | **Oui** : `fesetround(FE_UPWARD)` puis `pthread_create`, le fil lit MXCSR = 0x5f80. |
| `clone` et ses drapeaux | seuls les 32 bits bas comptent (`clone(SIGCHLD \| 0xffffffff00000000)` crée l'enfant) ; CLONE_SETTLS : **EPERM** pour une TLS ≥ TASK_SIZE_MAX (0x7ffffffff000, 0x800000000000, 0xffff800000000000) ; CLONE_PIDFD et CLONE_PARENT_SETTID à la même adresse : EINVAL ; une faute en écrivant PARENT_SETTID ou CHILD_SETTID n'empêche pas la création. |
| `clock_nanosleep`, par l'appel brut | REALTIME, MONOTONIC, BOOTTIME, TAI : dorment ; PROCESS_CPUTIME_ID : attend que le **temps de calcul du processus** atteigne l'échéance (un processus d'un seul fil qui dort n'y arrive jamais) ; THREAD_CPUTIME_ID, MONOTONIC_RAW, *_COARSE : EOPNOTSUPP ; *_ALARM : EPERM ; inconnues : EINVAL ; l'horloge est vérifiée avant le `timespec` ; un drapeau autre que TIMER_ABSTIME est ignoré ; une échéance absolue passée rend 0 aussitôt. (La glibc rend elle-même EINVAL pour THREAD_CPUTIME_ID sans appeler le noyau.) |
| `nanosleep(50 ms)`, retard | au repos, 1,1 à 2,5 ms au pire sur 20 essais ; quand la machine calcule, 3,4 à 17 ms : une borne haute serrée échouerait sur l'hôte même. |
| /proc d'un processus terminé (fichier gardé ouvert) | zombie : `maps` vide, `statm` « 0 0 0 0 0 0 0 », `comm` et `stat` lisibles (état Z) ; recueilli : **ESRCH** pour tous. |

### Ce que QEMU 8.2 sait imiter sans accélération (TCG), mesuré

Pas de KVM dans WSL. TCG refuse (« TCG doesn't support requested feature ») : **x2APIC, TSC-deadline, invariant TSC (invtsc), XSAVEC, XSAVES, AVX-512, PCID**. Il imite : l'APIC local en xAPIC (registres en mémoire), XSAVE, XSAVEOPT (sans ses optimisations : il sauve toujours tout, lu), AVX, AVX2, PKU, FSGSBASE. Sous TCG, le TSC et le PIT avancent au rythme de l'horloge de l'hôte (lu) : ils mesurent du temps réel. Les processeurs : Nehalem = GenuineIntel 6/26, qemu64 et max = AuthenticAMD (15/107 pour qemu64), aucun n'a invtsc.

### Les tables ACPI de QEMU, mesurées (`pmemsave` par le moniteur)

Machines `pc` (celle de l'étape, 128 Mio et 2 Gio) et `q35` : RSDP **révision 0** (ACPI 1.0, « BOCHS ») à 0xf52b0 / 0xf52c0, **une RSDT, pas de XSDT**. `pc` : FACP APIC HPET WAET (q35 : + MCFG). FADT révision 1 (116 octets) ou 3 ; le siècle de l'horloge CMOS dans le registre 0x32. MADT : APIC local à 0xfee00000, PCAT_COMPAT ; un processeur ; IO-APIC 0 à 0xfec00000, GSI 0 à 23 ; remplacements : IRQ 0 → GSI 2 (conforme), IRQ 5, 9, 10, 11 actives hautes, en niveau ; NMI de tous les APIC sur LINT1. Les tables sont dans une étendue E820 « réservée » (type 2), pas « ACPI ». `-machine acpi=off` : plus de RSDP du tout.

### Les piles du noyau, mesurées

Une copie de 06d peinte d'un motif, l'archive de tests (qemu64 et max) puis celle du démarrage (`claude --version`, Nehalem) : la pile du lanceur, qui décode, valide et exécute aussi les programmes WebAssembly, descend de **8224 octets** au plus ; la pile noyau des programmes (appels système, fautes, interruptions) de **3112 octets**. 16 Kio (le `THREAD_SIZE` de Linux) suffisent donc à toutes les tâches, avec une marge à revérifier sur le chemin le plus long de 6e (appel système, faute de page, interruption, ordonnanceur, fin du processus).

---

## 2. En bref

À la fin de 6e :

- Le noyau lit les **tables ACPI** (RSDP, RSDT ou XSDT, MADT, FADT), par une bibliothèque sans `unsafe` testée sur l'hôte avec les vraies tables de QEMU.
- Il programme **l'APIC local et l'IO-APIC** comme Linux, et masque le 8259 (gardé en repli sans ACPI) ; leurs registres sont projetés sans cache par un **ioremap**, dans une région d'adresses du noyau gérée à la demande (**vmalloc**).
- Le temps vient du **TSC étalonné** quand il est fiable (la nanoseconde pour `clock_gettime`), le tic du **timer de l'APIC** à 1000 Hz ; sinon, du PIT, comme en 6d.
- **On ne meurt qu'au retour vers l'anneau 3** : une faute, une limite, un signal mortel ou la fin d'un groupe deviennent un signal en attente, et l'appel en cours se termine proprement.
- Chaque tâche a **sa pile noyau** (16 Kio dans vmalloc, sous une page de garde), et un **ordonnanceur préemptif** (EEVDF) partage le processeur, y compris entre tâches du noyau : un programme WebAssembly est une tâche comme une autre.
- **Dormir** : files d'attente, minuteries, `nanosleep`, `clock_nanosleep`, un `Mutex` qui dort ; futex et eventfd attendent vraiment.
- **Deux programmes à la fois** : `/etc/demarrage` apprend `&` et `wait`, avec leur sens exact de `sh` ; la table des processus, les zombies, le recueil par init.
- **XSAVE** : l'état x87, SSE et AVX de chaque tâche (FXSAVE sans XSAVE).
- **Les fils** : `clone` et `clone3`, `set_tid_address`, `exit` et `exit_group`, `gettid`, signaux par fil, `/proc/<pid>/task`, et des descripteurs partagés sans course.

**Le jalon** : `linux/fils.c`, un programme C à plusieurs fils (pthread : mutex, conditions, join, détachés, barrières, sémaphores, TLS, errno par fil, verrou robuste, `pthread_getname_np`), donne les mêmes lignes « ok » sur l'hôte et dans notre noyau ; `linux/courses.c` fait se croiser des fils sur les mêmes descripteurs sans panique ni fuite ; deux programmes tournent en même temps et se partagent le processeur ; `claude --version` affiche toujours « 2.1.310 (Claude Code) ».

---

## 3. Les points à challenger : verdicts

| Point | Verdict |
|---|---|
| **Préempter aussi le noyau, ou seulement au retour vers l'anneau 3 ?** | **Le noyau aussi** (le `PREEMPT` de Linux). Raison décisive : un programme WebAssembly s'exécute dans l'anneau 0, dans l'interpréteur du noyau ; sans préemption du noyau, il ne céderait le processeur qu'entre deux tranches de carburant, et sa validation (jusqu'à 1 s par Mio de module piégé, « Reste à faire ») jamais. Avec, ces deux points de « Reste à faire » tombent. Sûr chez nous : tous nos verrous coupent les interruptions, et on ne préempte que du code interrompu avec IF = 1, donc jamais verrou tenu (vérifié par le relecteur). La règle à garder : **ne jamais céder le processeur verrou tenu**, vérifiée par un compteur de verrous tenus (le `preempt_count` de Linux) : `ordonnancer` panique s'il n'est pas nul (« scheduling while atomic »). Écart avec Linux, écrit : Linux préempte aussi au déverrouillage ; chez nous, un réveil fait dans un appel système ne prend effet qu'au retour ou au tic suivant. |
| **Mais la préemption ouvre des courses entre deux sections** (constat grave de la relecture) | Le code de 6d lit un numéro de fichier ouvert ou un inode sous un verrou, puis s'en sert sous un autre : avec un seul fil, personne ne s'interposait. Avec des fils qui partagent descripteurs et dossiers, un `close` ou un `chdir` de l'autre fil entre les deux fait paniquer le noyau (`descripteurs.rs:241`, `tmpfs.rs:367`) ou désigne un autre fichier (un `mmap` projetterait un fichier dont le droit de lecture n'a pas été vérifié). Remède, celui de Linux, avant le premier `clone` : un **descripteur tenu** (`fdget`/`fdput` : une référence prise sous le verrou, rendue à la fin de l'appel), le **numéro de descripteur réservé** dans la section qui le choisit (`alloc_fd` puis `fd_install` ; le `debug_assert!` d'`installer`, absent en version optimisée, devient un vrai refus), le **dossier courant et la racine épinglés** le temps de la résolution (`get_fs_pwd`), la **position d'un fichier partagé** sous un verrou (`f_pos_lock`), et l'**écriture d'un fichier** sous le verrou de son inode (`inode_lock` : deux programmes en O_APPEND ne s'écrasent plus). Liste établie par `grep` de toutes les poignées qui traversent deux sections, et des commentaires `SAFETY` qui supposent « un seul programme » (dont `vfs::octets`, une tranche `&'static` d'une page qu'une autre tâche peut écrire : remplacée par des copies par pointeur brut). |
| **Où meurt un programme ?** (constat grave) | 6d abandonnait la pile noyau au milieu d'un appel (`tache::terminer`) : rien de ce que portaient ses cadres n'était rendu, et une faute venue de l'anneau 3 mourait dans son gestionnaire, y compris #DB sur sa pile IST de 8 Kio. Cela ne tient plus avec des `Arc`, des files d'attente et la fin de groupe. Règle de Linux : **on ne meurt qu'au retour vers l'anneau 3**, en haut de la pile du fil, interruptions actives. Une faute, une limite, `exit_group`, le détecteur : un signal en attente (forcé pour une faute), l'appel en cours se termine (une attente rend EINTR et quitte sa file sous son verrou), et la boucle de sortie (`exit_to_user_mode_loop`) le voit. Une exception à pile IST venue de l'anneau 3 recopie d'abord son cadre sur la pile du fil (`sync_regs`) ; jamais d'`ordonnancer()` sur une pile IST. `exit` lui-même appelle la fin du fil depuis cette boucle. |
| **Qui rend la mémoire d'un processus ?** (constat grave) | **Le dernier fil, dans sa propre tâche** (le `exit_mm` de Linux), après avoir mis son espace à celui du noyau, interruptions coupées : une préemption pendant la destruction (longue et préemptible) recharge alors la PML4 du noyau, jamais des tables qu'on détruit. Toute tâche du noyau tourne sur la PML4 du noyau (pas de « lazy TLB », qui demanderait un compteur d'utilisateurs). Le processus devient un **zombie** (numéro, code de sortie, temps de calcul, nom), qu'init recueille ; init seulement mesure ensuite la mémoire. La pile d'une tâche morte est rendue par la tâche qui la suit, y compris une tâche neuve (son premier départ passe par la même fin de bascule, le `schedule_tail` de Linux). |
| **Quel ordonnanceur ?** | **EEVDF** (« Earliest Eligible Virtual Deadline First »), celui de Linux depuis 6.6 : chaque tâche a un temps virtuel (son temps de calcul pondéré par son poids, donc par `nice`) ; elle est éligible si elle n'a pas pris plus que sa part (temps virtuel ≤ la moyenne pondérée) ; parmi les éligibles, celle dont l'échéance virtuelle (temps virtuel + tranche / poids) est la plus proche passe. Tranche de base 0,70 ms (`fair.c` de 6.18) : un tic. Le retard ou l'avance (« lag ») gardé au sommeil, borné à ± max(2 tranches, un tic) (`update_entity_lag`), comme le PLACE_LAG de 6.6 ; pas encore le DELAY_DEQUEUE de 6.12, écrit. La tâche inactive hors de la file. Option écartée : le tourniquet, sans équité entre une tâche qui dort souvent et une qui calcule. L'arbre rouge-noir de Linux devient un `Vec` parcouru : 13 fils mesurés pour `claude` à l'accueil, comme le `Vec` des zones en 6a. |
| **Tic périodique, ou minuterie à la demande (tickless, hrtimers) ?** | **Périodique, 1000 Hz.** `nanosleep` se réveille au tic qui suit l'échéance (1 ms de retard au plus, plus ce que l'hôte ajoute à QEMU). Le mode à la demande (APIC en un coup, TSC-deadline) dans « Reste à faire » ; TSC-deadline n'est pas imité par TCG. |
| **xAPIC ou x2APIC ?** | **xAPIC seulement** : x2APIC n'est pas imité par QEMU 8.2 sans KVM (mesuré), et un code qu'on ne peut pas exécuter n'est pas vérifié. Un APIC que le micrologiciel a laissé en x2APIC (bit 10 de `IA32_APIC_BASE`), ou désactivé (bit 11 à 0) : le noyau le dit et reste sur le 8259. Dans « Reste à faire, pour le vrai matériel » : repasser de x2APIC en xAPIC (x2APIC → désactivé → xAPIC, une transition permise par Intel, que Linux fait sans remappage des interruptions). |
| **L'heure fine : TSC, HPET, PIT ?** | **Le TSC quand il est fiable**, étalonné contre le canal 2 du PIT. Fiable : la règle de Linux 6.18, CPUID 0x80000007 bit 8 (invtsc), sinon, chez Intel seulement, les modèles où le TSC est constant sans le dire (Yonah à Ivy Bridge, famille 6 modèles 0x0E à 0x3A, et P4 famille 15 modèles 3 à 6, `cpu/intel.c`) : Nehalem en est, qemu64 et max non. **Sans TSC fiable, le PIT reste le tic et l'horloge**, comme en 6d (sa période est exacte), et l'heure entre deux tics vient du HPET, sinon du PM timer de l'ACPI (`compteur.rs`), comme les `clocksource` de Linux. Le chemin TSC est donc vérifié par le démarrage de l'étape (Nehalem, `temps.c`), le repli par `make tests-qemu` (qemu64 et max). |
| **Où mettre les piles noyau des tâches ?** | **Dans une région vmalloc, sous une page de garde non projetée** (le `VMAP_STACK` de Linux). Option écartée : des blocs de 16 Kio du buddy, sans garde : un débordement écraserait la tâche voisine. La région demande ce que « Reste à faire » avait prévu : créer d'avance ses tables de second niveau (`preallocate_vmalloc_pages`), pour que chaque espace, qui copie la PML4 du noyau, voie ce qu'on y projette. Les tables de dernier niveau de la zone des piles sont aussi créées d'avance, pour `max_threads` piles : elles ne grandissent jamais pendant un programme. |
| **XSAVE : quelle instruction, quel format, quand ?** | **XSAVE, au format standard (non compacté), à chaque bascule, sans sauvegarde paresseuse.** Pas XSAVEOPT en 6e : TCG n'imite pas ses optimisations (lu), on ne pourrait pas vérifier l'invariant qu'il demande (ne jamais écrire la zone entre son XRSTOR et le XSAVEOPT suivant, ce que fera `rt_sigreturn` en 6f) : dans « Reste à faire ». Le format standard est celui que verront les gestionnaires de signaux (6f) ; le compacté demande XSAVES ou XSAVEC, que TCG n'a pas. XCR0 : x87, SSE, AVX ; **pas AVX-512** (TCG le refuse : un chemin jamais exécuté, qui triplerait la zone et rendrait trop petite la pile de signal minimale tant qu'AT_MINSIGSTKSZ manque), pas AMX, pas PKRU. La sauvegarde paresseuse (CR0.TS) reste écartée : la faille LazyFP. Sans XSAVE (Nehalem, qemu64) : FXSAVE. Sous `-cpu max`, `claude` et la glibc passent à leurs versions AVX2 : ce que Linux leur donnerait. |
| **Fils : quelles créations accepter ?** | Celles d'un **fil** : `CLONE_THREAD` (qui exige `CLONE_SIGHAND`, qui exige `CLONE_VM`), avec `CLONE_FS` et `CLONE_FILES`, plus ce que la glibc passe ou peut passer (SYSVSEM, SETTLS, PARENT_SETTID, CHILD_SETTID, CHILD_CLEARTID, DETACHED pour `clone`, UNTRACED, IO). Tout le reste (sans `CLONE_VM` : `fork` ; `CLONE_VFORK` ; un fil qui ne partagerait pas ses descripteurs) : **ENOSYS, avec un message**, jusqu'en 6k, rendu à la place où Linux commencerait à copier (après toutes ses vérifications, qui gardent leurs errno et leur ordre). |
| **Combien de fils ?** | **`max_threads` de Linux** (mémoire / (8 × 16 Kio) : 1024 pour 128 Mio, 16 384 pour 2 Gio) et **RLIMIT_NPROC** à sa moitié, appliqué à chaque création (EAGAIN) ; toutes les allocations d'un fil faillibles, rien ne reste après un refus. Sans limite, une boucle de `pthread_create` ferait paniquer le noyau. |
| **futex à héritage de priorité (PI) ?** | **Toujours ENOSYS**, avec son message : aucun appel mesuré chez `claude` ni dans la glibc par défaut, et l'héritage de priorité n'a de sens qu'avec des priorités temps réel. Dans « Reste à faire ». |
| **Une attente que rien ne finira** | Linux reste bloqué pour toujours ; 6d arrêtait le programme. Avec des fils, l'attente devient vraie. Reste le cas où **plus rien** ne peut réveiller personne : aucune tâche prête, aucune minuterie armée, chaque tâche des programmes endormie sans délai. Sans terminal (6j), aucune touche ne peut l'interrompre : le noyau le voit quand le processeur n'a plus rien à faire, et envoie SIGKILL à ces programmes, en le disant. Un écart voulu, généralisé de 6d. |
| **Deux programmes à la fois : comment le demander ?** | `/etc/demarrage` apprend **`&` en fin de ligne et la commande `wait`**, exactement comme `sh` (vérifié avec dash par le relecteur) : la promesse de sous-ensemble strict reste vraie. Comme `sh` sans contrôle des tâches, un programme lancé par `&` lit `/dev/null`. À la fin du fichier, le noyau attend les programmes encore en marche (il tient le rôle d'`init`, qui recueille ses enfants). Écartées : une seconde entorse à la syntaxe, ou tout lancer en même temps. |
| **La console, avec deux programmes** | Elle rend son verrou tous les 8 octets (`console.rs`) : deux programmes entremêleraient leurs lignes. Comme le `atomic_write_lock` des terminaux de Linux, un `Mutex` qui dort est tenu pendant tout `write`/`writev` sur la console, et par les messages du noyau hors interruption. |
| **« Mémoire rendue : ok » avec plusieurs programmes** | La comparaison de la mémoire libre se fait quand le nombre de programmes en cours passe de 0 à 1, puis revient à 0 (« memoire rendue : ok » pour un programme qui a tourné seul, « programmes en parallele : memoire rendue : ok » au `wait`). Rien de ce que le noyau fait grandir pendant un programme ne doit rester : les tables de taille fixe (tâches, file des prêtes, table des processus) réservées au démarrage d'après `max_threads`, des minuteries qu'on retire vraiment, les tables de la zone des piles créées d'avance, /proc qui fabrique `task/` à la lecture au lieu de garder une entrée par fil. |
| **MAP_SHARED de fichiers** (« Reste à faire » le mettait en 6e) | **Reporté en 6k** : rien de mesuré ne le demande. (Il servirait aussi dans un seul processus, pour la cohérence avec `read`/`write` : la raison est corrigée dans « Reste à faire ».) |
| **Le verrou du processus coupe les interruptions** | **Pas en 6e** : un verrou qui dort pour la mémoire (`mmap_lock`) demande que les fautes de page puissent dormir, ce que rien n'exige avant le disque (6l). Le `Mutex` de 6e sert à la console, à l'écriture des fichiers, à leur position partagée. |
| **Plusieurs processeurs** | **Non**, comme prévu. Ce qui est « au processeur » (la TSS, la tâche courante, la file des prêtes, le compteur de verrous, « besoin de céder ») est rangé dans une structure `Processeur`, unique pour l'instant. |
| **FSGSBASE** | **Non** : la glibc ne s'en sert pas, et l'activer oblige à sauver aussi la base de GS des programmes. Avec le multiprocesseur (`swapgs`). |

---

## 4. Conception

### Les adresses du noyau à la demande (`vmalloc.rs`)

- Une région à l'adresse de Linux (`VMALLOC_START` = 0xffffc90000000000), une entrée de PML4 (512 Gio) : sa PDPT créée au démarrage, avant le premier espace d'adressage.
- Les plages libres : un `Vec` trié, la première qui convient (le `vmap_area` de Linux sans son arbre), chaque plage suivie d'une page de garde.
- Trois usages : `allouer_pile` (des pages du buddy), `ioremap` (registres, sans cache : PCD et PWT) et `memremap` (tables du micrologiciel, avec cache, en lecture seule, pour une étendue réservée ou ACPI de la carte E820, jamais de la mémoire vive donnée à l'allocateur).
- Les tables de la zone des piles créées d'avance pour `max_threads` piles (constat 8 de la relecture).
- Rendre une plage : retirer les pages, `invlpg`, rendre les cadres.
- `garde_touchee` apprend les gardes de la région : « debordement de la pile noyau de la tache <nom> ».

### ACPI (`formats/src/acpi.rs`, `noyau/src/acpi.rs`)

- La bibliothèque, sans `unsafe`, vérifie et lit des octets : la RSDP (révision 0 : 20 octets et sa somme ; 2 : 36 octets, seconde somme, adresse de la XSDT), l'en-tête commun (signature, longueur ≥ 36, somme), la XSDT (64 bits) ou la RSDT (32 bits), la MADT, la FADT. Une table mal formée est ignorée, avec son nom.
- La MADT : l'adresse de l'APIC local (et son remplacement 64 bits, type 5), les processeurs (type 0), les IO-APIC (type 1), les remplacements de sources (type 2), les NMI des APIC locaux (type 4), PCAT_COMPAT.
- La FADT : le registre du siècle (« Reste à faire » depuis 6b) ; l'année le lit s'il est là.
- La recherche de la RSDP comme Linux : le premier Kio de l'EBDA (segment au mot 0x40E), puis 0xE0000 à 0xFFFFF, tous les 16 octets ; chaque table projetée par `memremap`, lue, rendue.
- **Tests sur l'hôte** avec les vraies tables de QEMU 8.2 (`pc` et `q35`, capturées par `pmemsave`, quelques Kio fabriqués par QEMU, gardés dans le dépôt), des tables faites à la main pour la XSDT (que QEMU n'a pas) et chaque cas d'erreur, et des mutations à graine fixe (aucune panique, invariants vérifiés).

### L'APIC local et l'IO-APIC (`apic.rs`, `ioapic.rs`)

- 256 talons d'interruption au lieu de 48, comme Linux (`irq_entries_start`).
- Les vecteurs : 0x20 à 0x2F pour le 8259 en repli (ceux de 6d ; Linux, lui, met le 8259 sur 0x30), les IRQ ISA par l'IO-APIC à 0x30 + IRQ (`ISA_IRQ_VECTOR`), le timer de l'APIC à 0xEC (`LOCAL_TIMER_VECTOR`), l'erreur à 0xFE, le fantôme à 0xFF (sans EOI).
- L'APIC local : adresse de la MADT (ou `IA32_APIC_BASE`), `ioremap` ; activé par SVR ; TPR à 0 ; LINT0 masqué, LINT1 en NMI d'après la MADT ; vecteur d'erreur, ESR effacé ; EOI à la fin de chaque interruption, **avant** toute bascule.
- L'IO-APIC : chaque entrée masquée d'abord ; puis IRQ ISA n → vecteur 0x30 + n, sur le GSI de la MADT, avec polarité et déclenchement (ISA : front montant, actif haut, sauf remplacement) ; destination : notre APIC, mode physique.
- Le 8259 initialisé puis entièrement masqué.
- **Repli** : sans MADT, ou avec un APIC en x2APIC ou désactivé : 8259 et PIT, comme en 6d, et le noyau le dit. `make tests-qemu` le vérifie avec `-machine acpi=off` sur l'archive vide, arrêté dès sa ligne.

### Le temps (`tsc.rs`, `horloge.rs`, `temps.rs`)

- **Étalonnage du TSC** contre le canal 2 du PIT (porte par le port 0x61), fenêtres de 10 ms, comme `pit_calibrate_tsc` : un essai est rejeté si le PIT a été lu moins de 1000 fois, ou si un tour de boucle a duré plus de 10 fois le plus court (un retard peut aussi raccourcir un essai) ; cinq essais, et le résultat refusé si les essais retenus s'écartent de plus de 0,5 %. Puis une seconde mesure, une seconde plus tard, contre le PIT compté par ses tics (le `tsc_refine_calibration_work` de Linux, qui prend le HPET), qui affine la fréquence. Affichée.
- `cyc2ns` : (TSC - TSC du démarrage) × mult >> shift (`clocks_calc_mult_shift`).
- Avec TSC fiable : horloges à la nanoseconde (`clock_getres` = 1 ns), timer de l'APIC périodique à 1000 Hz étalonné contre le TSC, PIT arrêté. Sans : le PIT par l'IO-APIC reste le tic et l'horloge, l'APIC local ne fait que recevoir.
- **Le temps de calcul** de chaque tâche compté au TSC à chaque bascule et à chaque tic (le `sum_exec_runtime` de Linux) : RLIMIT_CPU et les horloges CPUTIME en viennent (« Reste à faire »). Sans TSC fiable : en tics.
- `CLOCK_THREAD_CPUTIME_ID` devient le temps du fil (6d rendait celui du processus) ; les horloges 2 et 3 de WASI, celui de la tâche WebAssembly.

### On ne meurt qu'au retour vers l'anneau 3 (`sortie.rs`)

- Une seule sortie vers l'anneau 3, pour les appels système et les interruptions : interruptions coupées, une boucle (`exit_to_user_mode_loop`) : céder le processeur si « besoin de céder » ; puis, si un signal attend et n'est pas bloqué (ou un SIGKILL, ou une faute forcée), le livrer, c'est-à-dire en 6e arrêter le programme (tout le groupe) ; recommencer jusqu'à ce qu'il n'y ait plus rien. Puis seulement `sysretq` ou `iretq`.
- Une faute de l'anneau 3 range son signal (forcé : bloqué ou ignoré, il tue quand même, `force_sig_info_to_task`) et son message, et revient ; la boucle fait le reste. RLIMIT_CPU, le tueur OOM, le détecteur, `exit_group` d'un autre fil : de même.
- `exit` et `exit_group` marquent la fin et reviennent jusqu'à la boucle, qui appelle la fin du fil (`do_exit`) en haut de sa pile, interruptions actives.
- #DB et #MC venus de l'anneau 3 recopient leur cadre de la pile IST vers la pile du fil (`sync_regs`), puis suivent le chemin commun. Le NMI et la double faute restent mortels pour le noyau.

### Les tâches et la bascule (`tache.rs`, `processeur.rs`)

- Une `Tache` : numéro, nom (`comm`), état (`Courante`, `Prete`, `Endormie { interruptible }`, `Morte`), contexte (le RSP), pile noyau (16 Kio, vmalloc), sélecteurs DS/ES/FS/GS et base de FS, état x87/SSE, temps de calcul, champs d'ordonnancement, et pour un fil de programme son processus et son espace (la PML4 à charger, qui devient celle du noyau à la fin du processus).
- Tâches du noyau : **inactive** (`noyau_main`, `sti ; hlt`), **init** (le lanceur), **clavier** (à partir du commit des files d'attente), une par **programme WebAssembly**.
- `basculer` : sauver l'état x87/SSE, les sélecteurs et la base de FS de l'ancienne ; charger CR3 si l'espace change ; `TSS.rsp0` ; restaurer ceux de la nouvelle ; échanger les piles. Interruptions coupées. Puis la **fin de bascule**, aussi au premier départ d'une tâche neuve : rendre la pile et la structure d'une tâche morte.
- Le `Processeur` : TSS, tâche courante, tâche inactive, file des prêtes, compteur de verrous, « besoin de céder ».

### L'ordonnanceur (`ordonnanceur.rs`)

- EEVDF (voir les verdicts), poids de `sched_prio_to_weight` (nice 0 = 1024).
- La table des tâches et la table des processus (par numéro : `kill`, `tgkill`, `sched_getaffinity`, /proc, le détecteur), de capacité réservée au démarrage.
- Le tic compte le temps de la courante ; échéance dépassée : « besoin de céder ».
- La préemption à la sortie de toute interruption, si le code interrompu le permet (anneau 3, ou noyau avec IF = 1), après l'EOI, jamais sur une pile IST ; et dans la boucle de sortie.
- Un réveil met la tâche dans la file, et « besoin de céder » si elle devrait passer avant (`check_preempt_wakeup_fair`).
- `sched_yield` cède vraiment.

### Dormir (`attente.rs`)

- Une file d'attente sous le verrou de l'objet attendu. Dormir sans réveil perdu : interruptions coupées, verrou pris, condition vérifiée, inscription, `Endormie`, verrou rendu (interruptions toujours coupées), `ordonnancer()` ; au réveil, revérifier (`prepare_to_wait` puis `schedule`).
- Une attente interruptible finit sur un signal non bloqué en attente : EINTR, retrait de la file sous son verrou.
- Les minuteries : un `BTreeMap<(échéance, numéro)>`, d'où l'on retire vraiment une minuterie annulée ; regardé à chaque tic.
- `nanosleep`, `clock_nanosleep` : le tableau mesuré de la section 1, dans l'ordre de Linux ; PROCESS_CPUTIME_ID par une minuterie de temps de calcul, vérifiée au tic (`posix_cpu_nsleep`) ; le temps restant écrit en cas d'interruption (relatif seulement).
- Un `Mutex` qui dort (verrou de la console, de l'écriture d'un inode, de la position d'un fichier partagé).
- **Le détecteur** (voir les verdicts).

### futex (`futex.rs`)

- 256 seaux sous verrou (`futex_hash_bucket`), clé (processus, adresse, partagé ?) : sans `MAP_SHARED` ni `fork`, la clé de Linux pour une page anonyme est la même (lu, `get_futex_key`) ; un futex partagé vérifie que la page est inscriptible (EFAULT, mesuré). Les clés d'inode : 6k.
- Une primitive de `copie_utilisateur` : lire, écrire et `lock cmpxchg` un `u32` du programme, avec une entrée dans la table d'exceptions et un compteur par tâche « ne pas servir la faute » (le `pagefault_disable` de Linux) lu par `faute_du_noyau` : sous le verrou d'un seau, une faute rend une erreur au lieu de prendre le verrou du processus ; on rend alors les verrous, on sert la page par une copie ordinaire, et on recommence (`futex_wait_setup`, `futex_wake_op`).
- WAIT, WAIT_BITSET : lire, comparer, s'inscrire et dormir sous le verrou du seau. Le délai : relatif pour WAIT, absolu pour WAIT_BITSET, sur l'horloge de `FUTEX_CLOCK_REALTIME`. **La décision au réveil** : si l'attente a été retirée de la file par un réveil, 0, même si l'échéance ou un signal sont arrivés aussi ; sinon ETIMEDOUT ou EINTR (`futex_unqueue`) ; après un REQUEUE, l'attente retrouve son nouveau seau.
- WAKE, WAKE_BITSET : jusqu'à `val` attentes (au moins une : mesuré), le bitset croisé ; rend le nombre.
- REQUEUE, CMP_REQUEUE : réveiller `val`, déplacer jusqu'à `val2`.
- WAKE_OP : l'opération indivisible (`lock cmpxchg` en boucle) sous les verrous des deux seaux, puis les deux réveils.
- Les vérifications et l'ordre de 6d restent.

### eventfd

- Lecture d'un compteur nul et écriture qui déborderait : une vraie attente dans le fichier ouvert, réveillée par l'opération inverse. `epoll_wait` reste en 6f.

### `/etc/demarrage` : `&` et `wait` (`formats/src/commande.rs`, `programmes.rs`)

- `&` à la fin d'une ligne (avant un commentaire), collé ou non au dernier mot ; ailleurs refusé. `wait`, seul, attend tous les programmes lancés par `&` ; avec des arguments, refusé.
- Le programme lancé par `&` a `/dev/null` en entrée.
- Init recueille les zombies, et fait la vérification de la mémoire de la section 3.
- Les tests de la bibliothèque comparent toujours au `sh` de la machine.

### XSAVE (`sse.rs`)

- CPUID.1:ECX.XSAVE ; XCR0 = x87 | SSE | AVX selon le processeur ; CR4.OSXSAVE ; la taille (CPUID 0xD, EBX après `xsetbv`).
- Chaque tâche de programme a sa zone, alignée sur 64. Une neuve part de l'état initial : `xrstor` d'une image dont l'en-tête (octets 512 à 575) est nul, avec MXCSR = 0x1F80 et le mot de contrôle x87 0x037F (XRSTOR, forme standard, charge MXCSR de la mémoire même si son bit d'état est à 0).
- Un fil créé par `clone` copie la zone de son créateur, après avoir sauvé les registres vivants du créateur (sa zone en mémoire est périmée pendant l'appel système, `fpu_clone`).
- Message : « SSE pour les programmes : XSAVE (x87, SSE, AVX), 832 octets par tache » ou « FXSAVE (x87, SSE) ».

### Le processus et ses fils (`processus.rs`, `fil.rs`)

| Au processus (partagé par ses fils) | Au fil |
|---|---|
| pid (= tgid), mémoire, descripteurs, dossier courant, racine, umask, identité, limites | tid, nom (`comm`), état, pile noyau, contexte, sélecteurs, base de FS, état x87/SSE |
| actions des signaux, signaux en attente du processus, fin de groupe en cours et son code | masque des signaux, signaux en attente du fil, pile de secours, signal forcé d'une faute |
| temps de calcul des fils morts | temps de calcul, `clear_child_tid`, liste robuste |

- Le processus est un `Arc` tenu par chacun de ses fils et par son zombie.
- Les numéros de fil viennent du compteur des processus ; le fil principal porte le pid.
- `processus::avec` garde son sens ; `fil::avec` donne le fil courant.

### clone et clone3 (`fils.rs`)

- `clone3(args, taille)` dans l'ordre de `kernel/fork.c` (lu) : taille < 64 (VER0) : EINVAL ; > une page : E2BIG ; octets non nuls au-delà des 88 connus (VER2) : E2BIG ; `set_tid_size` > 32, `set_tid` et sa taille incohérents, `exit_signal` hors de CSIGNAL, CLONE_INTO_CGROUP avec une taille < 88 : EINVAL ; puis `clone3_args_valid` (drapeaux connus, CLONE_DETACHED refusé, CLEAR_SIGHAND avec SIGHAND, THREAD ou PARENT avec un `exit_signal`, `stack` et `stack_size` nuls ensemble, plage sous TASK_SIZE_MAX) ; puis `kernel_clone` (PIDFD et PARENT_SETTID à la même adresse) ; puis `copy_process`.
- `clone(drapeaux, pile, parent_tid, child_tid, tls)`, l'ordre de x86_64 ; seuls les 32 bits bas des drapeaux.
- Le nouveau fil : copie du cadre du créateur, RAX = 0, RSP = la pile donnée (nulle : celle du créateur ; clone3 : pile + taille) ; CLONE_SETTLS : EPERM si `tls` ≥ TASK_SIZE_MAX (vérifié tard, comme `set_new_tls`) ; copie de l'état x87/SSE ; masque du créateur ; rien en attente ; pas de pile de secours.
- **L'ordre de la création** : le fil est attaché au processus sous son verrou, en vérifiant qu'aucune fin de groupe n'est en cours ni aucun SIGKILL en attente (sinon EINTR, tout défait : « Let kill terminate clone/fork in the middle ») ; PARENT_SETTID écrit **avant** que le fil soit prêt (sinon un fil qui finit aussitôt effacerait son tid avant que le créateur ne l'écrive, et `pthread_join` attendrait pour toujours) ; CHILD_SETTID écrit par le fil lui-même à son premier départ ; les fautes de ces écritures ignorées (mesuré).
- RLIMIT_NPROC et `max_threads` : EAGAIN.
- La fin d'un fil : la liste robuste (au plus 2048 entrées, `futex_offset`, `list_op_pending` en dernier et une seule fois, OWNER_DIED par `cmpxchg` si le tid est celui du mourant, réveil partagé seulement si FUTEX_WAITERS) ; puis `clear_child_tid` : 0 écrit et un réveil partagé ; plus aucun accès à la mémoire du programme ensuite (`pthread_join` peut déjà avoir rendu la pile).
- La fin de groupe (`exit_group`, une faute, un signal mortel) : SIGKILL aux autres fils, réveillés (`zap_other_threads`). Le code : celui du groupe, sinon celui du dernier fil (mesuré).
- Les signaux : `tkill` et `tgkill` visent un fil (de n'importe quel processus du même utilisateur) ; `kill` et SIGXCPU le processus, livrés à un fil qui ne les bloque pas, le principal d'abord (`complete_signal`), réveillé s'il dort ; une faute au fil fautif.
- `set_tid_address`, `gettid`, `prctl(PR_SET_NAME)` au fil, `sched_getaffinity(pid)` pour tout pid vivant (ESRCH sinon).
- RLIMIT_CPU sur le temps de tous les fils du processus.

### /proc

- `/proc/<pid>/task/<tid>/comm` (lu et écrit : `pthread_getname_np` et `pthread_setname_np` d'un autre fil), `/proc/<pid>/comm`, `/proc/thread-self` ; `task/` fabriqué à la lecture, d'après la table des tâches, sans entrée gardée par fil.
- Reste de 6d : un fichier d'un processus disparu rend ESRCH ; d'un zombie, `maps` vide et `statm` à zéro (mesuré).

---

## 5. Les commits

Chacun vérifié dans QEMU (`verifier.sh` sur le dossier, `make tests-hote`, `make tests-qemu`), le noyau sans avertissement.

| # | Sujet | Contenu | Ce que montre QEMU |
|---|---|---|---|
| 1 | `Etape 06e : les adresses du noyau a la demande (vmalloc, ioremap)` | Copie de 06d en `06e-ordonnanceur/`. La région, ses tables d'avance, les plages, `ioremap`, `memremap`. | « Adresses du noyau a la demande : page projetee, relue par la projection directe, rendue ; garde en place : ok. » |
| 2 | `Etape 06e : Reste de 6d : FIONREAD sur /dev/urandom rend EINVAL` | Constat de la relecture de 6d. | Une ligne de `fichiers.c`, comme sur l'hôte. |
| 3 | `Etape 06e : les tables ACPI` | `formats::acpi` et ses tests ; recherche, affichage ; le siècle. | « ACPI : RSDP v0 (BOCHS), RSDT : FACP APIC HPET WAET ; 1 processeur, IO-APIC 0 a 0xfec00000 (GSI 0-23), IRQ 0 -> GSI 2. » |
| 4 | `Etape 06e : l'APIC local et l'IO-APIC remplacent le 8259` (choix de conception) | 256 talons, vecteurs, APIC local, IO-APIC, 8259 masqué, repli. Le PIT, par l'IO-APIC, reste le tic. | « APIC local 0 a 0xfee00000 (xAPIC) ; IO-APIC : horloge sur 0x30, clavier sur 0x31. » ; `acpi=off` : « Pas de tables ACPI : PIC 8259 et PIT. » |
| 5 | `Etape 06e : le TSC etalonne, et le timer de l'APIC` | Étalonnage et rejets, `cyc2ns`, horloges à la nanoseconde, timer de l'APIC ; le repli sur le PIT. | Nehalem : « TSC : 3700 MHz, constant ; timer de l'APIC a 1000 Hz. » ; qemu64 : « TSC non fiable : le PIT reste l'horloge. » `temps.c` : sur 1000 paires de lectures, au moins un écart non nul et sous 1 ms, jamais de recul, et `clock_getres` = 1 ns (si TSC). |
| 6 | `Etape 06e : on ne meurt qu'au retour vers l'anneau 3` (choix de conception) | La boucle de sortie, les fautes en signaux forcés, `sync_regs` pour #DB et #MC, `exit` par la boucle ; encore une seule tâche par programme. | Comportement inchangé : les ~40 programmes fautifs de `make tests-qemu` donnent les mêmes messages. |
| 7 | `Etape 06e : une pile noyau par tache, et la bascule` (choix de conception) | `Tache`, `Processeur`, piles vmalloc, `basculer` complet, fin de bascule (aussi au premier départ), tâches inactive et init, WebAssembly dans sa tâche ; un programme à la fois (init lui passe la main et la reprend). | Inchangé ; `test-garde` déborde de la pile d'une tâche. |
| 8 | `Etape 06e : l'ordonnanceur EEVDF, et la preemption` (choix de conception) | File des prêtes, tables des tâches et des processus, EEVDF, tic, préemption du noyau, compteur de verrous, temps de calcul au TSC, `sched_yield`. | Une tâche WebAssembly qui calcule et init qui affiche pendant ce temps : la ligne d'init vient **avant** la fin du programme (ordre vérifié par le script, pas par `grep -F`). |
| 9 | `Etape 06e : dormir et se reveiller` | Files d'attente, minuteries retirables, `nanosleep`, `clock_nanosleep`, `Mutex`, tâche clavier, console tenue pendant tout `write`. | `temps.c` : `nanosleep(50 ms)` jamais plus tôt, le retard affiché ; le tableau de `clock_nanosleep` comme sur l'hôte. Une touche envoyée par `sendkey` affichée pendant qu'un programme dort. |
| 10 | `Etape 06e : futex et eventfd attendent vraiment` | Seaux, clés, primitive sans faute, toutes les opérations, décision au réveil ; eventfd ; le détecteur d'interblocage. | `systeme.c` : ses cas de 6d, plus attente à délai, EFAULT partagé en lecture seule, WAKE à 0 ; `futex-sans-fin` et `eventfd-bloque` : « plus rien ne peut le reveiller (interblocage) ». |
| 11 | `Etape 06e : deux programmes a la fois (& et wait)` | `commande.rs`, lanceur, `/dev/null`, zombies et recueil, vérification de la mémoire, `kill`/`tgkill` entre processus, verrou d'écriture de l'inode. | `partage` lancé deux fois par `&` : un rendez-vous par un fichier du tmpfs, puis le même calcul ; chacun voit 1,6 < réel / calcul < 2,6. Deux programmes qui ajoutent 2000 lignes au même fichier en O_APPEND, et qui écrivent 2000 lignes longues sur la console : aucune ligne coupée ni perdue. « programmes en parallele : memoire rendue : ok ». |
| 12 | `Etape 06e : Reste de 6d : un fichier de /proc d'un processus disparu rend ESRCH` | Constat de 6d, devenu testable, avec le tableau du zombie. | La ligne de `proc.c` (deux programmes par `&`, l'un ouvre `/proc/<l'autre>/maps`). |
| 13 | `Etape 06e : XSAVE, l'etat AVX de chaque tache` | XCR0, OSXSAVE, XSAVE, état initial. | `-cpu max` : « XSAVE (x87, SSE, AVX), 832 octets » ; deux programmes `avx` par `&`, rendez-vous, puis chacun remplit les YMM (moitiés hautes comprises), MXCSR et le mot de contrôle x87 de motifs à lui, cède par `sched_yield` 1000 fois et vérifie. Nehalem et qemu64 : FXSAVE, même test sur les XMM. |
| 14 | `Etape 06e : des descripteurs tenus le temps d'un appel` (choix de conception) | `fdget`/`fdput`, numéros réservés, dossiers épinglés, position partagée sous verrou, la liste des poignées et des `SAFETY` revue. | Inchangé (le test vient avec les fils). |
| 15 | `Etape 06e : le processus et ses fils` (choix de conception) | La séparation du tableau de la section 4, sans encore créer de fil. | Inchangé. |
| 16 | `Etape 06e : clone et clone3` | Création (ordre, EINTR, SETTID), `max_threads`, RLIMIT_NPROC, copie de l'état x87/SSE, fin d'un fil (liste robuste, CLEARTID), fin de groupe, signaux par fil, `set_tid_address`, `gettid`, `PR_SET_NAME`, `sched_getaffinity`. | `linux/clone.c` : les cas d'erreur de `clone3` et `clone` (sautés sur l'hôte filtré, jamais chez nous), un fil par appel brut qui attend son tid. |
| 17 | `Etape 06e : /proc, les fils` | `task/<tid>/comm`, `comm`, `thread-self`. | `proc.c`. |
| 18 | `Etape 06e : des programmes a plusieurs fils` | `linux/fils.c` et `linux/courses.c`, dans `/etc/demarrage` et `make tests-hote` ; `claude --version` en dernier. | « fils : toutes les verifications : ok » ; « courses : ok » ; « 2.1.310 (Claude Code) ». |

Puis `Projet : etape 06e terminee` (CLAUDE.md, HISTORIQUE.md), après la relecture de fin d'étape.

Les tests de panne gagnent : `-machine acpi=off` (sur l'archive vide, par `attendre`), une faute dans un fil pendant qu'un autre dort (tout le groupe s'arrête, la mémoire est rendue), `exit_group` pendant qu'un fil attend un futex, `pthread_create` jusqu'au refus (EAGAIN) puis tout rejoint, 10 000 attentes à long délai réveillées aussitôt (aucun ETIMEDOUT avant l'heure, mémoire rendue), une tâche du noyau qui déborde de sa pile.

**Les délais** : `make tests-qemu` prend déjà 11 s sur les 30 de son `timeout` fixe (mesuré), et une machine chargée multiplie par 3,8 (6c). Le délai de `QEMU_PROGRAMMES` vient de `DUREE`, mesurée à chaque commit qui ajoute des tests, et chaque test nouveau a un budget de calcul court (quelques centaines de ms sous TCG).

---

## 6. Pièges notés pour l'implémentation

- **L'EOI avant de basculer**, sinon l'APIC bloque les interruptions de même priorité tant que la tâche préemptée ne reprend pas.
- **`TSS.rsp2`** reste une case par processeur, juste avec plusieurs tâches.
- **Rien n'est plus « le programme en cours »** : `EN_COURS`, `NOM`, `CALCUL`, `A_TUER`, `DORT`, `CODE_SORTIE` (`tache.rs`) et `COURANT` (`processus.rs`) deviennent des champs de la tâche ou du processus ; `grep` de toutes les globales, des poignées qui traversent deux sections et des `SAFETY` qui supposent un seul programme (commits 7 et 14).
- **Une copie vers le programme peut être préemptée** : un autre fil a pu changer la mémoire entre-temps, comme sous Linux (EFAULT, ou la nouvelle page).
- **`ordonnancer` ne garde pas le verrou de la file des prêtes à travers `basculer`** : il le rend avant, interruptions toujours coupées (sur un processeur, elles suffisent) ; la tâche qui reprend n'a donc rien à rendre, même neuve.
- **La glibc sous `-cpu max`** choisira ses versions AVX2 dès OSXSAVE : les lignes de `tests-attendu-max.txt` qui dépendent d'une allocation de ld-linux (6c) peuvent changer.
- **Chaque ligne attendue doit rester unique** dans le journal : avec deux programmes à la fois, l'ordre n'est plus fixé ; quand un test a besoin d'un ordre, le script le vérifie lui-même.

---

## 7. Risques

- **La préemption du noyau et les fils** font apparaître des courses que rien ne montrait. Remèdes : la revue du commit 14, le compteur de verrous qui panique, `courses.c` (deux fils : l'un ferme et rouvre en boucle le même numéro, l'autre fait `read`, `mmap`, `openat(dirfd)`, `getcwd`, avec `chdir` et `rmdir` croisés), sous `-cpu max` et Nehalem.
- **La taille des commits 7, 8, 10 et 16** : s'ils deviennent trop gros à relire, ils se coupent, sans changer l'ordre.
- **Le vrai matériel** : l'APIC n'est vérifié que sous QEMU, en xAPIC ; le repli sur le 8259 reste.
- **Les délais de la CI** (machines partagées) : l'étalonnage du TSC a ses rejets ; les tests de durée ont une borne basse stricte (jamais plus tôt) et une borne haute large ou seulement affichée.

---

## 8. À décider par David

- Rien de technique. Le plan est à approuver (ou à changer) avant le premier commit. Les deux exécutions de `claude` faites pour ce plan sont restées dans l'accord de 6d (2.1.310, noms des appels seulement).

---

## 9. Ce que la relecture a changé

Le rapport complet est `relecture-plan.md`. Les 26 constats, et ce qu'ils ont changé :

1. **(grave)** Les poignées de fichiers et de dossiers traversaient deux sections sans référence : le commit 14 (descripteurs tenus, numéros réservés, dossiers épinglés, position partagée), et `courses.c`.
2. **(grave)** Mourir au milieu du noyau, et sur une pile IST : le commit 6, « on ne meurt qu'au retour vers l'anneau 3 », `sync_regs`.
3. **(grave)** La fin du dernier fil : l'espace mis à celui du noyau avant la destruction, pas de « lazy TLB », le zombie, la fin de bascule aussi au premier départ.
4. Lire-modifier-écrire en deux sections (O_APPEND, position, WAKE_OP, liste robuste) et la relecture « sans faute possible » sans mécanisme : le verrou d'écriture de l'inode, `f_pos_lock`, la primitive `cmpxchg` sans faute servie.
5. La fenêtre à la sortie vers l'anneau 3 : la boucle de sortie, interruptions coupées.
6. Un fil créé pendant une fin de groupe, l'ordre de PARENT_SETTID : EINTR, et SETTID avant que le fil soit prêt.
7. Réveils perdus entre réveil et échéance, minuteries sans borne : la règle de décision de `futex_unqueue`, un `BTreeMap` qu'on retire vraiment.
8. « Mémoire rendue » faussée par ce qui grandit : capacités réservées d'après `max_threads`, tables de la zone des piles d'avance, `task/` fabriqué à la lecture, la mesure de 0 à 1 et de 1 à 0 programme.
9. Lignes entremêlées sur la console : un `Mutex` pendant tout `write`.
10. Pas de limite au nombre de fils : `max_threads`, RLIMIT_NPROC.
11. Quatre inversions dans l'ordre : futex et eventfd réels avant les fils (10 avant 16), la tâche clavier avec les files d'attente (9), la table des processus avec l'ordonnanceur (8), la copie de l'état x87/SSE au clone (16).
12. Des tests qui ne mordaient pas : `temps.c` (un écart non nul exigé), `partage` (rendez-vous), l'ordre vérifié par le script, `avx` (moitiés hautes, MXCSR, x87, rendez-vous), `clone.c` (hôte filtré reconnu par `Seccomp: 2`, jamais sauté chez nous) ; et le test des courses.
13. La borne de 2 ms de `nanosleep` échouait sur l'hôte même : jamais plus tôt, le retard affiché.
14. Les délais de `make tests-qemu` : dérivés de `DUREE`, `acpi=off` sur l'archive vide.
15. L'étalonnage du TSC : les rejets de Linux et l'affinage ; la vraie règle `constant_tsc` de 6.18.
16. Sans TSC fiable, le tic de l'APIC n'aurait qu'une période estimée : le PIT reste tic et horloge.
17. XSAVE : XSAVE plutôt que XSAVEOPT, pas d'AVX-512, sauver les registres vivants avant la copie au clone, MXCSR dans l'image initiale, les sélecteurs à la bascule.
18. clone : 32 bits de drapeaux, EPERM de CLONE_SETTLS, pile nulle, taille 88, l'ordre de `fork.c`, l'ENOSYS à sa place, les fautes de SETTID ignorées, la liste des drapeaux d'un fil.
19. futex : WAKE à 0, EFAULT partagé en lecture seule, les détails de la liste robuste.
20. `clock_nanosleep` : le tableau corrigé (TAI, PROCESS_CPUTIME, EOPNOTSUPP, EPERM) ; THREAD_CPUTIME séparé, les horloges de WASI par tâche.
21. ACPI : révision 0 et RSDT chez QEMU, étendue « réservée » ; le 8259 de Linux est sur 0x30, le nôtre reste sur 0x20.
22. EEVDF : 0,70 ms, le lag borné, PLACE_LAG de 6.6 sans DELAY_DEQUEUE, la tâche inactive hors de la file, la préemption au déverrouillage écrite comme écart.
23. /proc : `stat` et `comm` n'existaient pas (`comm` créé, le test vise `maps`) ; le tableau du zombie ; `sched_getaffinity`, `kill`, `tgkill` vers tout processus vivant.
24. MAP_SHARED : le report gardé, sa raison corrigée.
25. Les `SAFETY` qui supposent un seul programme, dont `vfs::octets` : revus au commit 14.
26. x2APIC → xAPIC et `IA32_APIC_BASE.EN` pour le vrai matériel ; PCID non imité par TCG (pour 6m).
