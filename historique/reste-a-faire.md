# Reste à faire

**Dans le noyau**

- **Allocations faillibles.** Une allocation impossible, hors de `try_reserve`, fait paniquer le noyau. Rust pour Linux n'utilise que des allocations qui rendent une erreur : à généraliser avant que des programmes puissent en abuser.
- **Les mémoires WebAssembly**, avec le compilateur (« Plus tard ») : 4 Gio d'adresses suivies de pages de garde (comme wasmtime), ce qui supprimera aussi le contrôle des bornes ; jusque-là, un bloc du tas (en pages éparses au-delà de 4 Mio), dans un budget de 16 Mio par programme.
- **Console non bloquante.** Le port série fait attendre activement (87 µs par octet sur du vrai matériel) : un pilote à interruptions et une file d'attente, comme le tty de Linux.
- **Pages globales** (CR4.PGE) pour le noyau, maintenant qu'il y a un espace d'adressage par programme ; KPTI et PCID : en 6m.
- **La carte des zones et la réserve** : la carte d'un programme vient du tas du noyau, qui peut puiser dans la réserve (3 Mio au plus, 5 le temps de l'agrandir) ; Linux prend ses `vm_area_struct` au-dessus du seuil. Avec les allocations faillibles.
- **Le verrou du processus coupe les interruptions** : un munmap ou la fin d'un programme qui a touché des centaines de Mio rend ses cadres d'un trait, et des tics d'horloge se perdent ; il sérialise aussi les fautes de page de tous les fils. Un verrou qui dort, en lecture et écriture (le `mmap_lock` de Linux).
- **MAP_SHARED d'un fichier** reste refusé : il faudra écrire les pages dans le fichier, et les retrouver dans chaque processus qui le projette (la carte inverse `i_mmap`, 6k). Pour la même raison, raccourcir un fichier ne retire ses pages que des projections du processus en cours : un autre programme qui le projette (`&`) y lit l'ancien contenu au lieu d'un SIGBUS.
- **Le tueur OOM** tue le programme qui faute, pas le plus gros : avec plusieurs programmes à la fois, un petit peut payer pour un gros.
- **/proc** (6f) : fabriqué à la demande, avec ce que demandent nos programmes et `claude` (maps, statm, comm, exe, task, fd), et ce que lisent les outils de Linux (stat, status, /proc/version) ; pas `ns/`, que `claude -p` cherche et dont il se passe. Le texte d'un lien de fd/ et de maps garde le chemin de l'ouverture, et « (deleted) » se décide par le nombre de liens de l'inode : Linux suit le nom ouvert (son dentry), qui montre un renommage, et « (deleted) » pour un nom effacé dont un autre lien physique garde l'inode ; il faudrait au tmpfs ce dentry.
- **Les fils** : CLOSE_RANGE_UNSHARE refusé avec plusieurs fils (la table est au processus) ; set_tid, CLONE_INTO_CGROUP, CLONE_CLEAR_SIGHAND, un processus neuf (fork, vfork : 6k) rendent ENOSYS, un espace de noms EPERM (CLONE_NEWUSER compris, que Linux permet).
- **Préempter en rendant un verrou** (Linux le fait) : chez nous, un réveil fait dans le noyau ne prend effet qu'au retour vers l'anneau 3 ou au tic suivant.
- **Le test « lignes »** ne peut pas prouver le verrou des écritures de la console sous QEMU sans accélération (TCG ne livre l'horloge qu'entre deux blocs traduits) ; à revoir sur un vrai processeur ou avec le multiprocesseur.
- **Les limites de ressources** : RLIMIT_NPROC avec `fork`, RLIMIT_CORE avec les fichiers core ; les autres sont appliquées (AS, DATA, STACK, FSIZE, CPU, NOFILE, SIGPENDING).
- **Un seul utilisateur** (1000, root pour le noyau), sans groupes supplémentaires ni setuid : `protected_symlinks` et `protected_regular` ne sont pas suivis, ils ne protégeraient de rien.
- **RENAME_WHITEOUT** : refusé (EINVAL) ; il ne sert qu'à overlayfs.
- **La recherche d'un nom dans un dossier** parcourt ses entrées ; une table de hachage (le dcache de Linux) si une mesure le demande.
- **Écarts voulus avec Linux**, écrits en commentaire : un interpréteur passe par toutes les vérifications du programme (Linux ne vérifie son genre et ses segments qu'après le point de non-retour, et tue le processus), et un interpréteur qui chevauche le programme est refusé (Linux le pose par-dessus) ; MAP_FIXED est refusé à une zone du maximum même quand les fusions l'auraient fait tenir (défaire un retrait ne sert qu'à 65 530 zones) ; une zone anonyme jamais écrite qui perd l'écriture perd sa promesse (VM_ACCOUNT) et la reprend ensuite (Linux la garde tant que la zone a un `anon_vma`, que nous n'avons pas).
- **La console écrit au plus 1024 octets par appel**, et ld-linux ne reprend pas une écriture courte (`ld.so --help` est coupé ; stdio et Bun reprennent). Linux n'écrit jamais court sur un terminal, mais il peut attendre et être interrompu ; notre port série fait attendre activement : le terminal à interruptions et sa file (6j).
- **Le lanceur `/etc/demarrage`** cède la place à un vrai `/init` et à un shell avec `fork` et `execve` (6k) ; son dossier courant est `/`, que l'utilisateur 1000 ne peut pas écrire (à revoir pour `claude`, 6i). Une limite de temps : le programme la pose (setrlimit), et le shell aura `ulimit -t` (6k).
- **Le vecteur auxiliaire** n'a pas AT_SYSINFO_EHDR (le vDSO, 6m), AT_RSEQ_* ; `rseq` rend ENOSYS : la glibc a un repli pour chacun.
- **Tas :** des listes par processeur pour le multiprocesseur. Avec lui aussi, un ordre total des verrous des fichiers et des processus : deux ordres coexistent depuis /proc à la demande (6f), sans danger sur un seul processeur (vfs.rs).
- **Les signaux** (6f) : livrés à leurs gestionnaires, mais un programme qui devrait s'arrêter (SIGSTOP, SIGTSTP) est terminé, faute de contrôle des tâches pour lui envoyer SIGCONT (6j, 6k) ; pas de fichier core ; le pid 1 n'a pas le statut à part de Linux. Une attente que rien ne finira (plus aucune tâche prête ni minuterie) arrête les programmes qui dorment, par SIGKILL et en le disant, faute de terminal pour les interrompre.
- **/proc et /sys** (6d) : root ne peut pas changer les droits de la racine de /proc ni d'un nœud de sysfs (Linux le permet).
- **Ce que `claude -p` demande encore** : `socket` (le réseau, 6g et 6h), et `socketpair`, `copy_file_range`, `sendfile`, `fadvise64`, `inotify_init1`, qui rendent ENOSYS et dont il se passe (copies par read et write, pas de surveillance des fichiers). Sa vérification « memoire rendue » (`make claude-p`) échoue, à raison : les fichiers qu'il laisse dans HOME restent dans le tmpfs.

**Pour le vrai matériel**

- **L'APIC n'est vérifié que sous QEMU**, en xAPIC ; x2APIC (que TCG n'imite pas) fait revenir au 8259. Le BPB factice, le NMI masqué pendant les passages en mode protégé, SYSRET sur AMD et MAXPHYADDR sont faits et vérifiés sous QEMU : à revoir sur le vrai matériel.

**Écarts voulus avec Linux, écrits en commentaire**

- **Les archives cpio** : une archive dont la fin manque est refusée (Linux démarre sur ce qu'il a lu) ; les archives compressées ne sont pas lues (la nôtre vient d'`archive.sh`). Écrits en tête de `formats/src/cpio.rs`.
- **Le temps de calcul sans TSC fiable** avance par tics : Linux garde pour `sched_clock` le TSC même non constant, recalé à chaque tic, ce que nous n'avons pas (`clock_getres` dit 1 ns, comme lui). Écrit dans `noyau/src/temps.rs`.
- **/proc/<pid>/fd d'un processus parti** rend EACCES (ses fichiers sont à root, comme ceux d'un zombie) ; Linux rend ENOENT à son propriétaire. Écrit en commentaire.
- **Un minuteur POSIX sur l'horloge de calcul d'un autre processus** est refusé (EINVAL) : Linux le range chez le processus visé, que regardent ses propres tics, quand les nôtres ne sont regardés qu'aux retours de leur processus. Écrit en tête de `noyau/src/minuteurs_posix.rs`.
- **Un espace de noms demandé à un pidfd** (ioctl) rend EOPNOTSUPP : Linux rend un descripteur de nsfs, et nous n'en avons aucun. Écrit dans `noyau/src/pidfd.rs`.
