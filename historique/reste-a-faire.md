# Reste à faire

**Dans le noyau**

- **Allocations faillibles.** Une allocation impossible, hors de `try_reserve`, fait paniquer le noyau. Rust pour Linux n'utilise que des allocations qui rendent une erreur : à généraliser avant que des programmes puissent en abuser.
- **Les mémoires WebAssembly**, avec le compilateur (« Plus tard ») : 4 Gio d'adresses suivies de pages de garde (comme wasmtime), ce qui supprimera aussi le contrôle des bornes ; jusque-là, un bloc du tas (en pages éparses au-delà de 4 Mio), dans un budget de 16 Mio par programme.
- **Console non bloquante.** Le port série fait attendre activement (87 µs par octet sur du vrai matériel) : un pilote à interruptions et une file d'attente, comme le tty de Linux.
- **Pages globales** (CR4.PGE) pour le noyau, maintenant qu'il y a un espace d'adressage par programme ; KPTI et PCID : en 6m.
- **`iretq` qui fauterait** (un RIP non canonique écrit par le noyau, pour exec ou les signaux) : une entrée de la table d'exceptions qui transforme la faute en signal pour le programme (`bad_iret` de Linux). Inatteignable aujourd'hui : le RIP d'un cadre vient toujours du programme.
- **La carte des zones et la réserve** : la carte d'un programme vient du tas du noyau, qui peut puiser dans la réserve (3 Mio au plus, 5 le temps de l'agrandir) ; Linux prend ses `vm_area_struct` au-dessus du seuil. Avec les allocations faillibles.
- **Le verrou du processus coupe les interruptions** : un munmap ou la fin d'un programme qui a touché des centaines de Mio rend ses cadres d'un trait, et des tics d'horloge se perdent ; il sérialise aussi les fautes de page de tous les fils. Un verrou qui dort, en lecture et écriture (le `mmap_lock` de Linux).
- **MAP_SHARED d'un fichier** reste refusé : il faudra écrire les pages dans le fichier, et les retrouver dans chaque processus qui le projette (la carte inverse `i_mmap`, 6k). Pour la même raison, raccourcir un fichier ne retire ses pages que des projections du processus en cours : un autre programme qui le projette (`&`) y lit l'ancien contenu au lieu d'un SIGBUS.
- **Le tueur OOM** tue le programme qui faute, pas le plus gros : avec plusieurs programmes à la fois, un petit peut payer pour un gros.
- **/proc fabriqué à la demande** : les dossiers des processus et des fils sont des entrées gardées (la place réservée pour tous les fils possibles) ; Linux les fabrique d'après la table des tâches. Avec /proc/<pid>/fd (6f), qui le demandera vraiment : des numéros d'inode qui disent le processus, le fil et l'entrée. Écarts voulus d'ici là : /proc/<tid> d'un fil non principal (ENOENT), maps et statm quand le fil principal a fini.
- **Les fils** : CLOSE_RANGE_UNSHARE refusé avec plusieurs fils (la table est au processus) ; CLONE_PIDFD, set_tid, CLONE_INTO_CGROUP, CLONE_CLEAR_SIGHAND, un processus neuf (fork, vfork : 6k) rendent ENOSYS, un espace de noms EPERM (CLONE_NEWUSER compris, que Linux permet) ; RLIMIT_SIGPENDING n'est pas appliquée.
- **Préempter en rendant un verrou** (Linux le fait) : chez nous, un réveil fait dans le noyau ne prend effet qu'au retour vers l'anneau 3 ou au tic suivant.
- **Le test « lignes »** ne peut pas prouver le verrou des écritures de la console sous QEMU sans accélération (TCG ne livre l'horloge qu'entre deux blocs traduits) ; à revoir sur un vrai processeur ou avec le multiprocesseur.
- **Les limites de ressources** : RLIMIT_NPROC avec `fork`, RLIMIT_CORE avec les fichiers core, RLIMIT_SIGPENDING avec la file des signaux (6f) ; les autres sont appliquées (AS, DATA, STACK, FSIZE, CPU, NOFILE).
- **Un seul utilisateur** (1000, root pour le noyau), sans groupes supplémentaires ni setuid : `protected_symlinks` et `protected_regular` ne sont pas suivis, ils ne protégeraient de rien.
- **RENAME_WHITEOUT** : refusé (EINVAL) ; il ne sert qu'à overlayfs.
- **La recherche d'un nom dans un dossier** parcourt ses entrées ; une table de hachage (le dcache de Linux) si une mesure le demande.
- **Écarts voulus avec Linux**, écrits en commentaire : un interpréteur passe par toutes les vérifications du programme (Linux ne vérifie son genre et ses segments qu'après le point de non-retour, et tue le processus), et un interpréteur qui chevauche le programme est refusé (Linux le pose par-dessus) ; MAP_FIXED est refusé à une zone du maximum même quand les fusions l'auraient fait tenir (défaire un retrait ne sert qu'à 65 530 zones) ; une zone anonyme jamais écrite qui perd l'écriture perd sa promesse (VM_ACCOUNT) et la reprend ensuite (Linux la garde tant que la zone a un `anon_vma`, que nous n'avons pas).
- **La console écrit au plus 1024 octets par appel**, et ld-linux ne reprend pas une écriture courte (`ld.so --help` est coupé ; stdio et Bun reprennent). Linux n'écrit jamais court sur un terminal, mais il peut attendre et être interrompu ; notre port série fait attendre activement : le terminal à interruptions et sa file (6j).
- **Le lanceur `/etc/demarrage`** cède la place à un vrai `/init` et à un shell avec `fork` et `execve` (6k) ; son dossier courant est `/`, que l'utilisateur 1000 ne peut pas écrire (à revoir pour `claude`, 6i). Une limite de temps : le programme la pose (setrlimit), et le shell aura `ulimit -t` (6k).
- **Le vecteur auxiliaire** n'a pas AT_SYSINFO_EHDR (le vDSO, 6m), AT_MINSIGSTKSZ (6f), AT_RSEQ_* ; `rseq` rend ENOSYS : la glibc a un repli pour chacun.
- **Tas :** des listes par processeur pour le multiprocesseur.
- **Les signaux** (6d) sont enregistrés, pas encore livrés à un gestionnaire (le cadre de signal, `rt_sigreturn`, SA_RESTART : 6f) ; les signaux temps réel n'ont pas encore de file ; le pid 1 n'a pas le statut à part de Linux. Une attente que rien ne finira (plus aucune tâche prête ni minuterie) arrête les programmes qui dorment, par SIGKILL et en le disant, faute de terminal pour les interrompre ; `epoll_wait` rend ENOSYS (6f).
- **/proc et /sys** (6d) : root ne peut pas changer les droits de la racine de /proc ni d'un nœud de sysfs (Linux le permet) ; un numéro d'inode de /proc n'est jamais repris, ENOSPC après quatre milliards d'entrées.
- **`mknodat`** (259) est encore un appel inconnu (avec le shell, 6k).

**Pour le vrai matériel**

- **L'APIC n'est vérifié que sous QEMU**, en xAPIC ; x2APIC (que TCG n'imite pas) fait revenir au 8259. Le BPB factice, le NMI masqué pendant les passages en mode protégé, SYSRET sur AMD et MAXPHYADDR sont faits et vérifiés sous QEMU : à revoir sur le vrai matériel.

**Écarts voulus avec Linux, écrits en commentaire**

- **Les archives cpio** : une archive dont la fin manque est refusée (Linux démarre sur ce qu'il a lu) ; les archives compressées ne sont pas lues (la nôtre vient d'`archive.sh`). Écrits en tête de `formats/src/cpio.rs`.
- **Le temps de calcul sans TSC fiable** avance par tics : Linux garde pour `sched_clock` le TSC même non constant, recalé à chaque tic, ce que nous n'avons pas (`clock_getres` dit 1 ns, comme lui). Écrit dans `noyau/src/temps.rs`.
