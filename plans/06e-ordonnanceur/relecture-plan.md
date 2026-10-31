# Relecture indépendante du plan de 6e

Relu le 26/10/2026 : `plan.md`, confronté au code de `06d-claude-version/` (tag etape-06d), à Linux 6.18 (sources téléchargées : `kernel/fork.c`, `exit.c`, `signal.c`, `futex/*`, `sched/fair.c`, `features.h`, `arch/x86/kernel/{process.c,process_64.c,tsc.c,i8259.c,cpu/intel.c,cpu/amd.c,fpu/*}`, `entry/entry_64.S`, `fs/file.c`, `include/linux/uaccess.h`) et à QEMU 8.2.2 (TCG, `target/i386/tcg/fpu_helper.c` lu).

Légende : **mesuré** = sonde C sur l'hôte (Linux 6.18.33.2-microsoft-standard-WSL2, glibc 2.39, conteneur avec seccomp de Docker) ou démarrage de QEMU ; **lu** = source de Linux ou de QEMU lue, ligne citée ; **déduit** = raisonnement sur le code de 06d, sans exécution (le noyau de 6e n'existe pas encore).

Sondes (hors du dépôt : `proc_fin.c`, `codes_sortie.c`, `nsleep.c`, `futex_cles.c`, `futex_ro.c`, `futex_wake0.c`, `clone_regles.c`, `retard.c`, `acpi_qemu.py`). Rien n'a été modifié dans le dépôt ; `claude` n'a pas été lancé (pas de démarrage de `boot.bin`).

---

## Constats

### 1. Grave — Les poignées de fichiers et de dossiers traversent deux sections critiques sans référence : avec des fils, un `close` ou un `chdir` d'un autre fil fait paniquer le noyau, ou désigne un autre fichier

**Ce qui manque.** Le plan dit « le prix [de la préemption du noyau] est faible : tous nos verrous coupent déjà les interruptions ». C'est vrai à l'intérieur d'une section, mais le code de 6d enchaîne des sections : il lit une poignée (`Fichier`, numéro de case de la table des fichiers ouverts ; `Objet`/`Numero`, inode du tmpfs) sous le verrou du processus, le rend, puis s'en sert sous le verrou des fichiers, interruptions actives entre les deux. Avec un seul fil, personne ne pouvait s'interposer. Avec `CLONE_FILES` et `CLONE_FS` (exigés par le plan pour tout fil), un autre fil le peut, et la préemption du noyau rend la fenêtre réelle à chaque tic. Le plan n'en parle pas (ni fdget/fdput, ni réservation des numéros).

**Preuve (lu dans 06d, conséquence déduite).**
- `appels_fichiers.rs:101-104` `descripteur()` et `:528-543` `ouvert()` copient le `Fichier` sans `ouverts.prendre` ; `:446-450` `close` le lâche ; `descripteurs.rs:241-243` : `self.cases[f.0].as_mut().expect("fichier ouvert disparu")` ; `:229-232` : `ajouter` réutilise la première case libre. Un `read`/`write`/`lseek` dont le fd est fermé par un autre fil entre `ouvert()` et `changer_position()` (`:741-746`) panique, ou écrit la position d'un autre fichier ouvert entre-temps dans la même case.
- `linux.rs:539` `pour_projeter(fd)` puis `:610-622` `processus::avec(... m.ajouter(zone))` → `memoire.rs:112` `references(+1)` → `ouverts.prendre(f)` : même course ; si la case a été reprise, la zone projette **un autre fichier**, dont le droit de lecture n'a jamais été vérifié (la vérification `p.lecture` portait sur l'ancien) : un contournement de droits.
- `appels_fichiers.rs:356` (`openat`) prend `libre(0)` au début, `:425` `installer(fd, d)` à la fin ; `descripteurs.rs:401-403` : `installer` fait `replace` et seul un `debug_assert!` vérifie que la case était libre, absent du profil `release` (`noyau/Cargo.toml`). Deux fils qui ouvrent en même temps reçoivent le même numéro : le premier fichier fuit (jamais fermé : « memoire rendue : ECHEC »), et le premier fil écrit dans le fichier du second. Même schéma dans `installer_fichier` (`:455-466`) et `dup` (`:1183-1192`, puis `prendre` dans `installer_copie` sur un fichier peut-être déjà fermé).
- `depart()` (`:108-119`) et `getcwd` (`:1785-1801`) lisent `p.dossier`/`p.racine` puis résolvent sous un autre verrou : un `chdir` puis `rmdir` d'un autre fil détruit l'inode (`tmpfs.rs:998-1003`), et `tmpfs.rs:367-373` panique (« numero d'inode sans inode »).
- Linux : `fs/file.c:1153-1178` `__fget_light` prend une vraie référence dès que la table est partagée (`files->count != 1`) ; `alloc_fd` (`:570`) réserve le numéro avant `fd_install` ; `get_fs_pwd` fait un `path_get`.

**Correction.** Avant le premier `clone` (commit 12, qui sépare le processus de ses fils) : (a) `descripteur(fd)` rend un `FichierTenu` dont la référence est prise sous le verrou du processus en prenant celui des fichiers (l'ordre déjà permis, `memoire.rs:108-111`), rendue par `Drop` à la fin de l'appel — le fdget/fdput de Linux, avec, si l'on veut, l'optimisation « table non partagée » ; (b) réserver le numéro de descripteur dans la même section qui le choisit (une case « réservée », puis `installer`), et transformer le `debug_assert!` en vrai refus ; (c) épingler `dossier` et `racine` (une référence d'inode) avant de rendre le verrou du processus ; (d) établir la liste par `grep` de toutes les poignées qui traversent deux sections (pas seulement des variables globales, comme le dit le piège « Rien n'est plus le programme en cours »). Test : `linux/courses.c`, deux fils, l'un ferme et rouvre en boucle le même numéro, l'autre fait `read`, `mmap`, `openat(dirfd)`, `getcwd`, avec `chdir`/`rmdir` croisés, pendant 1 s : aucune panique, aucun fichier qui fuit (« memoire rendue : ok »), et chaque fil relit ce qu'il a écrit.

### 2. Grave — « Mourir » au milieu du noyau, et sur une pile de l'IST, ne tient plus avec des fils

**Ce qui est faux ou manque.** En 6d, `tache::terminer` (`tache.rs:213-224`) bascule et **abandonne** la pile noyau : tout ce que portent les cadres en cours (un `Arc`, un `Vec`, une inscription dans une file d'attente) n'est jamais rendu. 6d s'en sortait parce que les seuls appelants sont en haut de pile, sans objet du tas, et parce que la tâche du noyau détruisait ensuite tout le processus. Le plan garde ce modèle sans le dire, et y ajoute : la fin de groupe (`zap_other_threads`), un `Arc<Processus>` par fil, des files d'attente dont l'entrée vit sur la pile de l'attendant (comme le `futex_q` de Linux), et la destruction de la mémoire « dans sa propre tâche ». Deux appelants actuels meurent en plein appel système (`futex.rs:179`, `evenements.rs:85`), et toute exception venue de l'anneau 3 meurt dans son gestionnaire (`interruptions.rs:300-306`), y compris #DB (vecteur 1), qui s'exécute sur la pile IST de 8 Kio (`interruptions.rs:234-240`, `linker.ld:92-95`) : les tests `pas-a-pas` et `icebp` y passent. Avec 6e, le dernier fil d'un programme fautif détruirait sa mémoire sur cette pile de 8 Kio ; et une préemption « à la fin de toute interruption » pourrait basculer depuis une pile IST, que la prochaine exception de même vecteur, dans une autre tâche, écraserait.

**Preuve.** Lu (06d) ci-dessus. Linux : `arch/x86/entry/entry_64.S:424` (« Switch to the regular task stack and use the noist entry point » pour #DB et #MC venus de l'anneau 3) ; une faute fait `force_sig`, et la mort a lieu dans `exit_to_user_mode_loop` ; `do_exit` commence par `WARN_ON(irqs_disabled())` (`kernel/exit.c`).

**Correction.** Écrire la règle dans le plan : **on ne meurt qu'au retour vers l'anneau 3**, en haut de la pile du fil. Une faute, une limite, un `exit_group` d'un autre fil, le détecteur : un SIGKILL en attente (ou le signal de la faute, forcé), et l'appel en cours se déroule normalement (une attente rend EINTR et se retire de sa file sous son verrou). Une exception IST venue de l'anneau 3 recopie son cadre sur la pile du fil avant tout (le `sync_regs` de Linux) ; jamais d'`ordonnancer()` sur une pile IST. `do_exit` remet les interruptions avant de libérer quoi que ce soit, et l'EOI est déjà parti. Mesurer la profondeur de pile d'un fil (16 Kio) sur le chemin le plus long : appel système + faute de page + interruption + ordonnanceur, et la fin du processus si elle reste dans la tâche (constat 3).

### 3. Grave — La fin du dernier fil : CR3 rechargé sur des tables qu'on détruit, code de sortie sans support, pile morte pas toujours rendue

**Ce qui manque.** Le plan (§6) fait détruire la mémoire « dans sa propre tâche, après avoir chargé la PML4 du noyau dans CR3 ». Mais la destruction d'un gros espace (300 Mo pour `claude`) est longue et préemptible (les cadres sont rendus un à un hors du verrou du processus) ; si la tâche est préemptée puis reprise, `basculer` « charge CR3 si l'espace change » (§4) d'après l'espace **de la tâche**, qui désigne toujours la PML4 en cours de destruction. Même risque si une tâche du noyau garde le CR3 du programme précédent (le « lazy TLB » de Linux) quand ce programme disparaît. Deuxièmement, le code de sortie et la « fin de groupe » sont rangés dans le processus (§4, tableau), que le dernier fil rend : il faut un enregistrement qui survit (le zombie) pour l'attente d'init. Troisièmement, la pile d'une tâche morte est rendue « par la tâche suivante » : si la suivante est **neuve** (`premier_depart`, une tâche du noyau qui démarre), rien ne la rend (Linux passe par `schedule_tail` → `finish_task_switch`).

**Preuve.** Lu : `espace_utilisateur.rs:720-731` (le `Drop` ne quitte l'espace que s'il est le CR3 courant au moment du `Drop`) ; `programmes.rs:523-526` (6d détruit le processus dans init, puis mesure). Linux `kernel/exit.c:551-582` : `exit_mm` met `current->mm = NULL` sous `task_lock`, interruptions coupées, et garde l'espace par `mmgrab_lazy_tlb` avant `mmput`. Déduit pour la course.

**Correction.** Choisir et l'écrire : soit garder la destruction dans le recueilleur (init), comme 6d, ce qui supprime aussi le problème de pile du constat 2 ; soit, dans la tâche, mettre d'abord l'espace de la tâche à celui du noyau (interruptions coupées), puis détruire. Toute tâche du noyau tourne sur la PML4 du noyau (pas de lazy TLB sans compteur). Un zombie (numéro, code, temps de calcul, nom) survit au processus ; init le recueille, puis seulement mesure la mémoire. `premier_depart` et l'entrée des tâches du noyau appellent la même « fin de bascule » que le retour de `basculer`.

### 4. Moyen — Lire, calculer, réécrire à travers deux sections : la position des fichiers, O_APPEND, WAKE_OP, la liste robuste ; et la relecture « sans faute possible » n'existe pas

**Ce qui est faux.** (a) `write` sur un fichier (`appels_fichiers.rs:741-746`) lit la taille (O_APPEND) ou la position, copie page à page hors verrou, puis écrit la position : deux processus lancés par `&` qui ajoutent au même fichier s'écrasent (POSIX garantit l'ajout atomique ; Linux tient le verrou d'inode `inode_lock` pendant tout `generic_file_write_iter`) ; deux fils sur le même fichier ouvert perdent une mise à jour de la position (Linux : `fdget_pos`, `f_pos_lock`, `fs/file.c:1200`). (b) Le plan garde pour WAKE_OP « l'opération d'aujourd'hui » : lecture puis écriture séparées (`futex.rs:249-262`), dont le commentaire dit lui-même « Un seul fil : lire puis écrire suffit à rendre l'opération indivisible » (`futex.rs:232`) ; avec la préemption, ce n'est plus indivisible. (c) La liste robuste demande un `cmpxchg` sur la mémoire du programme (`futex_cmpxchg_value_locked`, `kernel/futex/core.c:1098`), que `copie_utilisateur.rs` n'offre pas. (d) « Relue verrou tenu sans faute possible » (futex_wait_setup) : la règle de 6d est « jamais de copie sous un verrou » (`copie_utilisateur.rs`, en-tête) et `faute_du_noyau` sert toujours la faute (`faute_de_page.rs:104-123`) ; le mécanisme (le `pagefault_disable` de Linux) est nommé mais pas conçu.

**Preuve.** Lu (06d, Linux) ; conséquences déduites.

**Correction.** Une primitive de `copie_utilisateur` : lecture, écriture et `lock cmpxchg` d'un `u32` du programme, avec entrée dans la table d'exceptions et un drapeau « ne pas servir la faute » (compteur par tâche lu par `faute_du_noyau`), pour futex_wait_setup, WAKE_OP (faite sous les verrous des deux seaux, et en cas de faute : verrous rendus, page servie, on recommence, comme `futex_wake_op`) et la liste robuste. Le `Mutex` qui dort, que le plan pose « pour d'autres usages » sans en nommer un, trouve ici ses premiers usages : le verrou d'écriture d'un inode, et la position d'un fichier ouvert partagé.

### 5. Moyen — La sortie vers l'anneau 3 garde une fenêtre où un fil tué, ou un signal, n'est pas vu

**Ce qui manque.** `verifier_au_retour` est appelé interruptions actives à la fin d'un appel (`appel_systeme.rs:255`), et le `cli` ne vient qu'après (`:133`) ; à la fin d'une interruption, il est appelé avant le point où le plan ajoute `ordonnancer()` (`interruptions.rs:282-292`). Un fil préempté entre les deux reprend et repart vers l'anneau 3 sans revoir ses signaux : un `exit_group` ou un `tgkill` d'un autre fil, pendant ce temps, n'est vu qu'à l'entrée suivante (jusqu'à un tic plus tard, pendant lequel le fil « tué » exécute encore du code du programme).

**Preuve.** Lu (06d). Linux : `exit_to_user_mode_loop` (kernel/entry/common.c) boucle, interruptions coupées, sur « besoin de céder » puis « signal en attente », jusqu'à ce qu'il n'y ait plus rien à faire.

**Correction.** Un seul chemin de sortie, interruptions coupées juste avant `sysretq`/`iretq` : boucle { céder si besoin ; livrer/mourir si un signal attend } jusqu'à état propre. L'écrire dans le plan (commit 7, et revu au 13).

### 6. Moyen — Créer un fil pendant une fin de groupe ; l'ordre de CLONE_PARENT_SETTID

**Ce qui manque.** Avec la préemption, un fil peut être en plein `clone` quand un autre fait `exit_group` : si le nouveau fil est ajouté au processus après le passage de `zap_other_threads`, il lui échappe. Linux le vérifie au moment d'attacher le fil, sous `siglock` : « Let kill terminate clone/fork in the middle » → EINTR (`kernel/fork.c:2359`). Et Linux écrit `parent_tid` **avant** de rendre le fil exécutable (`fork.c:2625` puis `:2640`) : si notre noyau le réveillait d'abord, un fil qui finit aussitôt efface son tid (CLEARTID) avant que le créateur ne l'écrive, et `pthread_join` attend un tid qui ne sera plus jamais effacé.

**Preuve.** Lu (fork.c) ; déduit pour notre noyau.

**Correction.** Attacher le fil au processus sous le verrou du processus en vérifiant « fin de groupe en cours / SIGKILL en attente » (EINTR, et tout défaire) ; écrire PARENT_SETTID avant de mettre le fil dans la file des prêtes ; CHILD_SETTID écrit par le fil lui-même à son premier départ, comme `schedule_tail`. Une fois le tid effacé (CLEARTID), plus aucun accès à la mémoire du programme (sa pile peut déjà être rendue par `pthread_join`).

### 7. Moyen — Réveils perdus dans les futex et minuteries qui s'accumulent

**Ce qui manque.** (a) Un attendant réveillé à la fois par un FUTEX_WAKE et par son échéance (ou un signal) : Linux décide d'après sa présence dans la file, sous le verrou du seau (`futex_unqueue`) — retiré par le réveil, il rend 0 ; sinon ETIMEDOUT/EINTR. Si notre noyau rend ETIMEDOUT parce que la minuterie est passée alors que le réveil l'a déjà compté (et rendu 1 à l'appelant), le réveil est perdu : une condition de la glibc ne se réveille plus. Avec REQUEUE, l'attendant a pu changer de seau : il doit retrouver le sien. (b) Les minuteries annulées restent dans le tas jusqu'à leur échéance (§4, « oubliée au moment où elle sort du tas ») : un programme qui fait un million de `pthread_cond_timedwait` à 10 s, chacune réveillée tout de suite, laisse un million d'entrées pendant 10 s — de la mémoire du noyau sans borne, et une « memoire rendue » fausse (constat 8).

**Preuve.** Lu (`kernel/futex/core.c`, `futex_unqueue`) ; déduit.

**Correction.** Écrire la règle de décision (membre de la file sous le verrou du seau ; le seau relu après un REQUEUE) ; des minuteries qu'on retire vraiment (un `BTreeMap<(échéance, numéro)>`, ou un tas indexé), ou un compactage quand les entrées mortes dépassent les vivantes. Test : un fil fait 10 000 attentes à délai long réveillées aussitôt, un autre réveille ; aucune attente ne rend ETIMEDOUT avant son délai et la mémoire revient.

### 8. Moyen (quasi certain) — « memoire rendue : ok » sera faux à cause des structures du noyau qui grandissent

**Ce qui manque.** Le contrôle compare `pages::libres()` avant et après (`programmes.rs:339`, `:526`), et le tas rend une page dès qu'elle se vide (`tas.rs`, en-tête) : tout objet du noyau qui **reste** après le programme est compté. 6e en ajoute beaucoup qui grandissent pendant un programme et ne rétrécissent pas : la file des prêtes et la table des tâches (`Vec`), le tas des minuteries (`BinaryHeap`, et ses entrées mortes, constat 7), les seaux de futex, la liste des plages de vmalloc, les **tables de pages** de la région vmalloc (créées à la première pile dans une nouvelle tranche de 2 Mio, jamais rendues), la table des pid, et les entrées de /proc : 6d avait déjà buté dessus et réserve 16 entrées d'avance (`procfs.rs:55-63` : « sinon la table des entrées grandirait pendant le premier programme, et « memoire rendue » le compterait ») ; `task/<tid>/comm` pour chaque fil de `fils.c` dépasse 16. Un échec, ou pire, une réussite par hasard (un objet tombé dans une page déjà entamée).

**Preuve.** Lu (06d) ; déduit pour 6e.

**Correction.** Le décider dans le plan : réserver d'avance au démarrage ce qui ne doit pas grandir (capacités calculées d'après max_threads, constat 10), créer d'avance les tables de second et premier niveau de la zone des piles (ou au moins en compter les pages à part), des minuteries qu'on retire ; et définir précisément le contrôle de groupe : instantané pris quand le nombre de programmes en cours passe de 0 à 1, comparé quand il revient à 0 (ce qui couvre aussi le programme lancé au premier plan pendant qu'un autre tourne).

### 9. Moyen — Deux programmes à la fois : leurs lignes s'entremêlent sur la console

**Ce qui est faux.** Le piège « les tests qui comparent l'ordre des lignes » conclut que `grep -F` ligne à ligne suffit. Mais `console::ecrire_octets` (`console.rs:42-55`) rend le verrou tous les 8 octets : avec la préemption, la ligne d'un programme est coupée par celle d'un autre, ou par un message du noyau (`afficherln!` d'init, qui lance le suivant). Une ligne attendue de `tests-attendu.txt` ou `attendu.txt` n'est alors plus trouvée, au hasard.

**Preuve.** Lu (06d). Linux : `tty_write_lock` (le mutex `atomic_write_lock`) est tenu pendant tout l'appel `write` sur un terminal (`iterate_tty_write`), donc deux `write` de deux processus ne s'entremêlent jamais.

**Correction.** Un `Mutex` d'écriture de la console tenu pendant tout `write`/`writev` (le spinlock de l'écran restant pris par paquets de 8 octets dedans) ; `afficherln!` le prend aussi hors interruption (jamais depuis un gestionnaire). Test : deux programmes qui écrivent chacun 2000 lignes longues en même temps ; chaque ligne relue entière.

### 10. Moyen — Aucune limite au nombre de fils : un programme peut épuiser le tas du noyau, qui panique

**Ce qui manque.** Chaque fil coûte une structure, 16 Kio de pile, une zone XSAVE. Sans limite, une boucle de `pthread_create` épuise la mémoire du noyau ; une allocation qui échoue hors de `try_reserve` fait paniquer (« Reste à faire », allocations faillibles). Linux limite par `max_threads` = mémoire / (8 × THREAD_SIZE) (`fork.c:765-784`), et donne RLIMIT_NPROC = max_threads/2 au premier processus (`fork.c:827-828`) ; `copy_process` rend EAGAIN (`:2064`). 6d l'avait prévu : « NPROC et SIGPENDING : Linux les tire de la mémoire (la moitié de max_threads) ; sans fils ni signaux (6e, 6f), infini » (`processus.rs:82-84`).

**Correction.** En 6e : max_threads calculé au démarrage (1024 pour 128 Mio, 16 384 pour 2 Gio), RLIMIT_NPROC par défaut à sa moitié et appliqué au fil créé (EAGAIN), et toutes les allocations d'un fil faillibles (EAGAIN/ENOMEM, rien ne reste). Test : créer des fils jusqu'au refus, puis tout rejoindre ; mémoire rendue.

### 11. Moyen — L'ordre des commits ne tient pas en quatre endroits

- **Commit 8** promet « futex-sans-fin et eventfd-bloque : « plus rien ne peut le reveiller » », mais l'attente de futex reste celle de 6d jusqu'au commit 14 (`futex.rs:176-180` arrête le programme aussitôt, « un seul fil »). Soit le commit 8 fait déjà dormir FUTEX_WAIT sur une vraie file (une file par adresse, sans REQUEUE), soit la ligne attendue de futex-sans-fin change au commit 14.
- **Commit 13** (clone) contient la liste robuste et le réveil de clear_child_tid, qui demandent les files de futex du commit 14 ; et `pthread_join` attend par FUTEX_WAIT sans délai, que 6d transforme en arrêt. Déplacer la liste robuste et le réveil de CLEARTID au commit 14 (le 13 se teste par un clone brut qui attend son tid en dormant par `nanosleep`), ou mettre 14 avant 13.
- **Commit 6** annonce la tâche « clavier, réveillée par l'IRQ 1 » : il faut la file des prêtes (7) et une attente (8). La laisser dans la tâche inactive jusqu'au 7 ou 8.
- **Commit 9** fait tourner deux processus, mais `/proc/<pid>` ne sait lire que « le processus en cours » (`procfs.rs:226-231`) : `/proc/<l'autre>/maps` se lit vide jusqu'à ce qu'une table des pid existe, ce qu'aucun commit ne prévoit (elle sert aussi à `kill`, `tgkill`, `sched_getaffinity`, au détecteur, à `/proc/<pid>/task`). L'ajouter au commit 9.
- Mineur : la « copie au clone (pour plus tard) » du commit 11 est du code mort non vérifié jusqu'au 13 : la mettre au 13. Le 8 (files, minuteries, deux appels, eventfd, détecteur) est aussi gros que le 7 : le couper (dormir/minuteries/nanosleep ; eventfd et détecteur).

### 12. Moyen — Des tests qui ne mordraient pas

- **temps.c, commit 5** : « deux lectures de suite diffèrent de moins d'une milliseconde » passe avec une horloge au tic (écart 0). Exiger, sur 1000 paires, au moins un écart **non nul** et inférieur à 1 ms, et `clock_getres(CLOCK_MONOTONIC)` = 1 ns quand le TSC sert.
- **partage, commit 9** : init lance A, puis charge B (ld-linux, la glibc) pendant que A calcule : le rapport « temps réel ≈ 2 × temps de calcul » ne vaut pas pour les deux, et sans préemption chacun verrait 1. Un rendez-vous par un fichier du tmpfs (chacun crée le sien et attend l'autre en dormant), puis le même temps de calcul pour les deux, puis vérifier 1,6 < réel/calcul < 2,6 pour chacun.
- **sendkey, commit 7** : `grep -F` ne vérifie pas l'ordre ; l'écho doit être trouvé **avant** la ligne de fin du programme WebAssembly (sinon un noyau qui affiche les touches après coup passe).
- **avx, commit 11** : prouver que les deux programmes se sont préemptés l'un l'autre (le rendez-vous ci-dessus, et un nombre de bascules involontaires, ou une durée mesurée), et vérifier les **moitiés hautes** des YMM (FXSAVE garde déjà les XMM) avec des motifs différents, ainsi que MXCSR et le mot de contrôle x87.
- **clone.c** : « saute ses cas de clone3 quand l'hôte rend ENOSYS » ne doit jamais s'appliquer dans notre noyau (qui pourrait rendre ENOSYS par erreur) ; et la glibc retombe d'elle-même sur `clone` quand `clone3` rend ENOSYS, donc `fils.c` ne teste pas clone3. Reconnaître l'hôte filtré par `/proc/self/status` (« Seccomp: 2 »), que notre /proc n'a pas. **Mesuré** : le seccomp de Docker rend aussi EPERM pour `clone` avec un drapeau d'espace de noms (CLONE_NEWNS|CLONE_FS, CLONE_THREAD|CLONE_NEWPID : EPERM au lieu de l'EINVAL que donne `copy_process`) : ces cas sont à sauter sur l'hôte filtré aussi (sonde `clone_regles.c`).
- **Un test qui manque** : celui du constat 1 (courses entre fils sur les descripteurs), le plus susceptible de trouver une panique.

### 13. Moyen — « nanosleep de 50 ms, pas plus de 2 ms en retard » échoue déjà sur l'hôte

**Mesuré** (`retard.c`, 20 `nanosleep(50 ms)` par mesure, quatre mesures) : pire retard sur la machine au repos 1,1 / 1,7 / 2,4 / 2,5 ms ; pendant que 24 fils calculent : 3,4 / 8,8 / 15,4 / 17,0 ms. `temps.c` tourne aussi sur l'hôte (`make tests-hote`) : la borne de 2 ms échoue sur l'hôte avant même notre noyau, et le §7 du plan (« marges larges, mesurées sous charge ») contredit le commit 8. Sous TCG, le TSC est le temps réel de l'hôte (lu) : une préemption de QEMU par l'hôte s'ajoute au retard. Garder « jamais plus tôt » strict, et une borne haute large (par exemple 50 ms) ou seulement affichée.

### 14. Moyen — Les délais de `make tests-qemu` sont déjà serrés

**Mesuré** : `test-programmes.bin` de 06d (avec `snapshot=on`, charge moyenne 0,34) : 10,97 s sous `-cpu qemu64`, 9,42 s sous `-cpu max`, contre le `timeout 30` fixe de `QEMU_PROGRAMMES` (`Makefile:728`). 6c a mesuré un facteur 3,8 sous charge (HISTORIQUE §16) : 11 s × 3,8 = 42 s, déjà au-delà. 6e ajoute l'étalonnage (≥ 50 ms), les attentes, `partage`, les tests de fils, et un démarrage `acpi=off`. Décider : le délai dérivé de `DUREE` et mesuré à chaque étape ; un budget de calcul par test nouveau ; le démarrage `acpi=off` sur l'archive vide (`vide.cpio`), arrêté dès sa ligne par `attendre`, plutôt que sur l'archive des tests.

### 15. Mineur à moyen — L'étalonnage du TSC : un retard peut aussi raccourcir un essai ; et la règle `constant_tsc` citée n'est plus celle de 6.18

- « On garde le plus petit (une interruption ou un hyperviseur ne peut que rallonger un essai) » est faux : un retard entre la programmation du canal 2 et la première lecture du TSC **raccourcit** l'intervalle mesuré, donc sous-estime la fréquence, et c'est le minimum qui est gardé. Linux rejette un essai si le PIT a été lu moins de 1000 fois ou si un tour de boucle a duré plus de 10 fois le plus court (`arch/x86/kernel/tsc.c:487`), puis affine la fréquence une seconde plus tard contre le HPET ou le timer ACPI (`tsc_refine_calibration_work`). Sous TCG, le TSC et le PIT suivent tous deux l'horloge de l'hôte (lu) : juste en moyenne, faux si QEMU est préempté au mauvais instant (CI chargée). Reprendre les deux rejets de Linux, et refuser un résultat si les essais retenus s'écartent de plus de 0,5 %.
- **Lu** : la règle de 6.18 n'est pas « Intel famille 6 modèle ≥ 0x0E, AMD famille ≥ 0x10 » : Intel, CPUID 80000007 bit 8, sinon les modèles Yonah à Ivy Bridge et P4 Prescott à Cedarmill (`cpu/intel.c:262-268`, `intel-family.h` : IFM(6,0x0E)…IFM(6,0x3A), IFM(15,3)…IFM(15,6)) ; AMD, seulement le bit 8 (`cpu/amd.c:626-629`). **Mesuré** (QMP `query-cpu-model-expansion`) : Nehalem = GenuineIntel 6/26 (dans la plage), qemu64 = AuthenticAMD 15/107, max = AuthenticAMD, invtsc absent partout : le résultat est le même pour les trois machines, mais le texte et le code doivent suivre la vraie règle (un Haswell sous un hyperviseur qui cache invtsc n'y a pas droit).

### 16. Mineur — Sans TSC fiable (qemu64 et max, donc **tous** les tests de panne), le temps au tic dépend de l'étalonnage du timer de l'APIC

`temps::nanosecondes` convertit les tics avec la période exacte du PIT (`temps.rs:92-94`). Si le tic devient le timer de l'APIC, sa période n'est plus qu'une estimation : la convertir avec la période mesurée, ou garder le PIT (par l'IO-APIC) comme tic quand le TSC n'est pas fiable (Linux prendrait alors le HPET ou le timer ACPI comme horloge, ce que le plan écarte « tant que le TSC suffit » — il ne suffit justement pas sous qemu64/max). Noter aussi que le chemin TSC n'est vérifié que par le démarrage principal (Nehalem), les tests de panne passant tous par le repli.

### 17. Mineur — XSAVE

- **Lu (QEMU 8.2.2, `fpu_helper.c:2627-2697`)** : sous TCG, XSAVEOPT sauve tout (`get_xinuse` rend « tout en service ») ; ses optimisations (état initial, « modifié depuis le dernier XRSTOR à cette adresse ») ne sont pas imitées. Le comportement propre de XSAVEOPT n'est donc pas vérifiable sous QEMU : l'argument du plan contre x2APIC (« un code qu'on ne peut pas exécuter n'est pas vérifié ») s'applique. Prendre XSAVE en 6e (XSAVEOPT dans « Reste à faire »), ou écrire l'invariant qui le rend sûr : ne jamais écrire la zone entre son XRSTOR et le XSAVEOPT suivant (6f : `rt_sigreturn`).
- **Mesuré** : TCG refuse AVX-512 (« TCG doesn't support requested feature: CPUID.07H:EBX.avx512f »). « Et AVX-512 si le processeur l'a » est un chemin jamais exécuté, qui triple la zone (≈ 2,7 Kio) et rend trop petite la pile de signal minimale tant qu'AT_MINSIGSTKSZ manque (6f). L'exclure de XCR0, comme x2APIC.
- La copie au clone doit sauver d'abord les registres vivants du créateur (`fpu_clone` → `save_fpregs_to_fpstate`) : pendant l'appel système, sa zone en mémoire est périmée.
- L'image initiale : MXCSR = 0x1F80 y est **nécessaire** (XRSTOR, forme standard, charge MXCSR depuis la mémoire même si XSTATE_BV[1] = 0 ; QEMU : « the standard form of XRSTOR loads MXCSR from memory ») ; l'en-tête (octets 512-575) à zéro, sinon #GP.
- Sauver aussi les sélecteurs DS, ES, FS, GS à la bascule (Linux copie `fsindex`, `gsindex`, `es`, `ds`, `process.c`) : un programme peut charger un sélecteur, que le fil suivant verrait sinon.

### 18. Mineur — clone et clone3 : ce que Linux fait vraiment (lu `fork.c` v6.18, mesuré pour `clone`)

- `clone` ne garde que les 32 bits bas des drapeaux (`fork.c:2741-2745`) ; **mesuré** : `clone(SIGCHLD | 0xffffffff00000000)` crée l'enfant. Les bits 32 et plus (CLONE_CLEAR_SIGHAND, CLONE_INTO_CGROUP) ne sont lus que par clone3.
- CLONE_SETTLS : EPERM si `tls ≥ TASK_SIZE_MAX` (`process.c:141-149` `set_new_tls`, appelé tard, dans `copy_thread`, `:266-267` ; la même règle que `arch_prctl(ARCH_SET_FS)`, `process_64.c:905-906`), y compris pour une adresse canonique du haut ; **mesuré** : 0x800000000000, 0x7ffffffff000 et 0xffff800000000000 → EPERM. « Refusée si non canonique » est à corriger.
- Pile nulle : le fil garde la pile du créateur (`process.c:245`, `if (sp)`) ; clone3 : `stack` et `stack_size` tous deux nuls ou tous deux non nuls, la plage sous TASK_SIZE_MAX, puis `stack += stack_size` (`clone3_stack_valid`).
- `copy_clone_args_from_user` : la taille connue est 88 (VER2), pas 64 ; puis `set_tid_size` > 32, `set_tid`/`set_tid_size` incohérents, `exit_signal` hors de CSIGNAL ou > 64, CLONE_INTO_CGROUP avec une taille < 88 : EINVAL ; puis `clone3_args_valid` ; puis `kernel_clone` (CLONE_PIDFD et CLONE_PARENT_SETTID à la même adresse : EINVAL, **mesuré** avec `clone`) ; puis `copy_process` (dont ERESTARTNOINTR si un signal attend, `:2007`, et l'EPERM d'un `set_tid` non privilégié dans `alloc_pid`). Les drapeaux d'espaces de noms sans privilège rendent EPERM dans `copy_namespaces`, après `copy_mm` : notre ENOSYS doit venir à cette place-là, pas avant.
- CLONE_PIDFD avec CLONE_THREAD : refusé (EINVAL) en 6.8, permis en 6.18 (lu) : la CI (6.8, non vérifié ici) et la référence lue diffèrent ; ne pas tester ce cas, ou accepter les deux.
- Les écritures de PARENT_SETTID et CHILD_SETTID ignorent leurs fautes (**mesuré** : une adresse 8 n'empêche pas la création).
- La liste des drapeaux acceptés pour un fil doit être complète : CLONE_SYSVSEM (la glibc le passe), SETTLS, PARENT_SETTID, CHILD_SETTID, CHILD_CLEARTID, CLONE_DETACHED (ignoré par `clone`, refusé par clone3), CLONE_UNTRACED, CLONE_IO.

### 19. Mineur — futex : détails mesurés

- **Mesuré** (`futex_wake0.c`) : FUTEX_WAKE avec `val` = 0 ou −1 réveille **un** attendant (la boucle `if (++ret >= nr_wake) break` de `futex_wake`).
- **Mesuré** (`futex_ro.c`) : un futex **partagé** sur une page anonyme en lecture seule rend EFAULT (WAKE et WAIT), le privé non (WAKE 0, WAIT ETIMEDOUT) ; une page passée en lecture seule par `mprotect` aussi. 6d, qui « lit » la valeur pour un futex partagé (`futex.rs:144-155`), l'accepte. À ajouter aux vérifications gardées.
- **Mesuré** (`futex_cles.c`) : confirme le tableau du plan (privé et partagé ne se rencontrent pas), et la page de zéros acceptée en partagé.
- Liste robuste (lu `core.c:1015-1210`) : `futex_offset`, `list_op_pending` traité en dernier et pas deux fois, propriétaire = tid du mourant, OWNER_DIED par `cmpxchg`, réveil seulement si FUTEX_WAITERS, et toujours **partagé** (`FLAGS_SHARED`). clear_child_tid n'est écrit que si l'espace a d'autres utilisateurs (`fork.c:1431-1436`) : sans effet visible en 6e.

### 20. Mineur — `clock_nanosleep` : le tableau du plan est faux sur cinq horloges

**Mesuré** (`nsleep.c`, appel brut) : REALTIME, MONOTONIC, BOOTTIME et **TAI** fonctionnent ; **PROCESS_CPUTIME_ID** aussi (une échéance passée rend 0 ; un délai relatif attend que le processus calcule) ; THREAD_CPUTIME_ID, MONOTONIC_RAW, REALTIME_COARSE, MONOTONIC_COARSE : **EOPNOTSUPP** ; les deux *_ALARM : **EPERM** ; 10, 12, 99 : EINVAL ; un drapeau inconnu est ignoré ; l'horloge est vérifiée avant le `timespec` (EOPNOTSUPP avant EFAULT ou EINVAL). Le plan disait « EINVAL pour les autres, ENOTSUP pour les horloges CPUTIME ». Par ailleurs `CLOCK_THREAD_CPUTIME_ID` rend aujourd'hui le temps du processus (`temps.rs:214`) : à séparer, comme `getrusage(RUSAGE_THREAD)` plus tard ; et les horloges 2 et 3 de WASI (`wasi.rs:483`) lisent le temps du programme Linux en cours, pas celui de la tâche WebAssembly.

### 21. Mineur — ACPI sous QEMU 8.2 : pas de XSDT, et les tables sont en « réservé »

**Mesuré** (`acpi_qemu.py`, `pmemsave` par le moniteur) : `pc` (128 Mio et 2 Gio, la machine de l'étape) et `q35` : RSDP à 0xf52b0/0xf52c0, **révision 0** (ACPI 1.0), RSDT seulement, aucune XSDT ; `pc` : RSDT = FACP APIC HPET WAET (q35 : + MCFG) ; FADT `pc` révision 1, 116 octets, siècle = registre 0x32 ; MADT : APIC local 0xfee00000, PCAT_COMPAT, IO-APIC 0 à 0xfec00000 (GSI 0), IRQ 0 → GSI 2, IRQ 5, 9, 10, 11 en niveau actif haut (drapeaux 0xd), NMI sur LINT1 pour tous (0xff). `-machine acpi=off` : plus de RSDP du tout. Donc : le message attendu du commit 3 (« RSDP v2 (BOCHS), XSDT ») est faux ; le chemin XSDT n'est vérifié que par des tables faites à la main ; et les tables sont dans une étendue E820 de type 2 (« reservee », la carte de 6d le montre : 0x7fe0000-0x7ffffff), pas « ACPI » : `memremap` doit l'accepter. Lu : Linux programme le 8259 sur 0x30-0x3F (`i8259.c:361`, `ISA_IRQ_VECTOR(0)`), pas 0x20-0x2F : « les vecteurs de Linux » ne vaut pas pour le repli.

### 22. Mineur — EEVDF : la tranche, DELAY_DEQUEUE, le lag, les points de préemption

**Lu** : la tranche de base de 6.18 est **0,70 ms** (`fair.c:79`), pas 0,75 ; DELAY_DEQUEUE et DELAY_ZERO sont actifs (`features.h:58-59`) : une tâche à lag négatif reste dans l'arbre en s'endormant. Le plan suit l'EEVDF de 6.6 (PLACE_LAG) : le dire. Le lag gardé doit être borné à ±max(2 × tranche, un tic) (`update_entity_lag`, `fair.c:693-703`), sinon une tâche peut monopoliser au réveil. La tâche inactive hors de l'arbre. Et la préemption prévue (fin d'interruption, retour d'appel) n'est pas tout à fait le `PREEMPT` de Linux, qui préempte aussi au déverrouillage : un réveil fait dans un appel système ne prend effet qu'au retour ou au tic suivant ; c'est acceptable, à écrire. Enfin, si `ordonnancer` garde le verrou de la file des prêtes à travers `basculer` (comme Linux), c'est la tâche qui reprend qui le rend, y compris une tâche neuve : le compteur de verrous doit le permettre.

### 23. Mineur — /proc : des fichiers qui n'existent pas, et ce que Linux rend vraiment

- `/proc/<pid>/stat` (commit 10) et `/proc/<pid>/comm` (« devient celui du fil principal ») n'existent pas en 6d : `procfs.rs:84-88` ne crée que `maps`, `statm`, `exe`. À créer, ou viser `maps`.
- **Mesuré** (`proc_fin.c`, fichiers gardés ouverts) : processus vivant → contenu ; **zombie** → `maps` 0 octet, `statm` « 0 0 0 0 0 0 0 », `comm` et `stat` lisibles (état Z) ; **recueilli** → ESRCH pour les quatre. Le « Reste de 6d » est juste une fois le processus recueilli ; avec un zombie (constat 3), la fenêtre entre la mort et le recueil existe et doit suivre ce tableau.
- `sched_getaffinity(tid)` « ESRCH hors des fils du processus » : Linux accepte tout pid vivant ; de même `kill`/`tgkill` vers l'autre programme lancé par `&` (même utilisateur) doivent marcher.

### 24. Mineur — MAP_SHARED : le report en 6k se défend, pas sa raison

« Il ne sert qu'entre processus qui partagent un fichier projeté, ce qui demande `fork` » : non. MAP_SHARED d'un fichier compte dans un seul processus (cohérence avec `read`/`write`, contenu gardé après `munmap`), et 6e crée précisément deux processus qui partagent le tmpfs (`&`). Garder le report (rien de mesuré ne le demande), corriger la raison dans « Reste à faire ».

### 25. Mineur — Les justifications `SAFETY` qui supposent « un seul processeur, un seul programme »

`vfs.rs:166-168` (« Un seul processeur : personne ne l'écrit pendant qu'on la lit ») donne un `&'static [u8]` d'une page de fichier pendant qu'un autre programme peut en tenir un `&'static mut` (`octets_mut`) : un alias interdit pour Rust dès que deux tâches copient la même page. `espace_utilisateur.rs:586-589` et `gdt.rs:117` raisonnent de même (justes sous le verrou du processus, mais à réécrire). Le `grep` du commit 6 doit couvrir les commentaires `SAFETY`, pas seulement les `static`. Les copies d'une page de fichier se font par pointeur brut (`copie_brute`), sans tranche Rust.

### 26. Mineur — Vrai matériel, et une note pour 6m

Un APIC laissé en x2APIC par le micrologiciel peut repasser en xAPIC (x2APIC → désactivé → xAPIC, transition permise par Intel, que Linux fait sans remappage des interruptions) plutôt que de rester sur le 8259 ; vérifier aussi `IA32_APIC_BASE.EN` (un micrologiciel peut le laisser à 0). Hors 6e : **mesuré**, TCG refuse aussi PCID et INVPCID (« TCG doesn't support requested feature: CPUID.01H:ECX.pcid ») : le PCID de 6m ne sera pas vérifiable sous QEMU sans KVM.

---

## Ce qui tient (vérifié)

- Les capacités de TCG du §1 : **mesuré**, avertissements identiques pour x2apic, tsc-deadline, invtsc, xsavec, xsaves, avx512f ; xsave, xsaveopt, avx, avx2, pku présents sous `max` ; FSGSBASE accepté.
- Code de sortie du dernier fil (5) : **mesuré**, et aussi exit_group pendant une attente (7), faute dans un fil (SIGSEGV), tgkill SIGTERM (signal 15) ; un fil principal sorti par `exit` avec un autre fil qui attend pour toujours : Linux reste bloqué (le détecteur du plan s'écarte volontairement) ; lu : `synchronize_group_exit` (`exit.c:868-881`).
- Futex privés et partagés distincts : **mesuré**.
- `&` donne `/dev/null` en entrée, `wait` sans argument rend 0, `&` seul ou `a &&` en fin de fichier refusés : **mesuré** avec dash.
- Sur un seul processeur, des verrous qui coupent les interruptions + « préempter seulement si le code interrompu avait IF = 1 » excluent toute préemption verrou tenu, y compris pour une faute sous verrou ; l'EOI avant la bascule, `TSS.rsp2`, la PDPT de vmalloc créée d'avance, la taille XSAVE de 832 octets : justes (lu, déduit).
- Le réveil de `pthread_join` partagé, l'héritage de MXCSR, l'effacement de la pile de secours : conformes à `fork.c` (lu).

## Résumé

1. Deux défauts graves de conception : des poignées de descripteurs et de dossiers prises sous un verrou et utilisées sous un autre (avec des fils : panique du noyau, mauvais fichier, numéros de fd en double), et la mort « au milieu du noyau » héritée de 6d (piles abandonnées, IST de 8 Kio), qui ne tient plus avec la fin de groupe.
2. Un troisième : la fin du dernier fil (CR3 rechargé sur des tables en cours de destruction, zombie, pile morte jamais rendue après une tâche neuve) ; puis des sections lire-modifier-écrire non indivisibles (O_APPEND, position, WAKE_OP, liste robuste) et une fenêtre à la sortie vers l'anneau 3.
3. Moyens : réveils perdus entre réveil et échéance, minuteries sans borne, « memoire rendue » faussée par les structures du noyau, lignes entremêlées sur la console, pas de max_threads, quatre inversions dans l'ordre des commits.
4. Mesuré : la borne de 2 ms de nanosleep échoue déjà sur l'hôte (jusqu'à 2,5 ms au repos, 17 ms chargé) ; les tests de panne prennent déjà 11 s sur 30 ; QEMU n'a pas de XSDT ; le tableau de clock_nanosleep, CLONE_SETTLS (EPERM) et le seccomp de Docker (EPERM aussi pour clone) diffèrent du plan.
5. Le reste est juste : les mesures de TCG, les codes de sortie, les clés de futex, `&` et `wait` comme dash, la préemption sûre vis-à-vis des verrous existants sur un processeur.
