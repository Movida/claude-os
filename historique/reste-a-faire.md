# Reste à faire

**Dans le noyau**

- **Allocations faillibles.** Une allocation impossible, hors de `try_reserve`, fait paniquer le noyau. Rust pour Linux n'utilise que des allocations qui rendent une erreur : à généraliser avant que des programmes puissent en abuser.
- **Grandes allocations.** Un bloc du tas ne dépasse pas 4 Mio (l'ordre maximal du buddy) : il faudra projeter des pages éparses d'un seul tenant (`vmalloc`). Pour les mémoires WebAssembly, réserver 4 Gio d'adresses suivies de pages de garde (comme wasmtime), ce qui supprimera aussi le contrôle des bornes une fois le code compilé.
- **Validation sous carburant.** Valider un module piégé coûte jusqu'à environ 1 s par Mio (le facteur 1000 de l'algorithme de la spécification) ; l'instanciation copie les segments actifs sans carburant (linéaire en la taille du module). À rendre interruptible avec l'ordonnanceur.
- **Console non bloquante.** Le port série fait attendre activement (87 µs par octet sur du vrai matériel) : un pilote à interruptions et une file d'attente, comme le tty de Linux.
- **Registres des périphériques** (ACPI, APIC…) : les projeter à la demande, sans cache (`ioremap`) ; la projection directe ne couvre que la mémoire vive.
- **Pages globales** (CR4.PGE) pour le noyau, maintenant qu'il y a un espace d'adressage par programme ; KPTI et PCID : en 6m.
- **Copie de la moitié haute des espaces d'adressage** : elle suppose que la PML4 du noyau ne change plus. Avec `vmalloc`, créer d'avance toutes les tables de second niveau de la moitié haute (`preallocate_vmalloc_pages` de Linux).
- **`iretq` qui fauterait** (un RIP non canonique écrit par le noyau, pour exec ou les signaux) : une entrée de la table d'exceptions qui transforme la faute en signal pour le programme (`bad_iret` de Linux). Inatteignable aujourd'hui : le RIP d'un cadre vient toujours du programme.
- **Temps de calcul au compteur de cycles** : compté en tics d'horloge (RLIMIT_CPU, CLOCK_PROCESS_CPUTIME_ID), il se laisse un peu tromper sous QEMU sans accélération (tics perdus dans de courtes sections critiques). Avec une horloge fine (TSC, HPET), mesurer le temps réel.
- **La carte des zones et la réserve** : la carte d'un programme vient du tas du noyau, qui peut puiser dans la réserve (3 Mio au plus, 5 le temps de l'agrandir) ; Linux prend ses `vm_area_struct` au-dessus du seuil. Avec les allocations faillibles.
- **Le verrou du processus coupe les interruptions** : un munmap ou la fin d'un programme qui a touché des centaines de Mio rend ses cadres d'un trait, et des tics d'horloge se perdent. Avec l'ordonnanceur, un verrou qui dort (le `mmap_lock` de Linux).
- **MAP_SHARED d'un fichier** reste refusé : il faudra écrire les pages dans le fichier, et les retrouver dans chaque processus qui le projette (la carte inverse `i_mmap`, avec l'ordonnanceur, 6e). Pour la même raison, raccourcir un fichier ne retire ses pages que des projections du processus en cours.
- **Les limites de ressources** : RLIMIT_NPROC avec `fork`, RLIMIT_CORE avec les fichiers core, RLIMIT_SIGPENDING avec la file des signaux (6f) ; les autres sont appliquées (AS, DATA, STACK, FSIZE, CPU, NOFILE).
- **Un seul utilisateur** (1000, root pour le noyau), sans groupes supplémentaires ni setuid : `protected_symlinks` et `protected_regular` ne sont pas suivis, ils ne protégeraient de rien.
- **Le siècle de l'horloge CMOS** est dans un registre que désigne la table ACPI FADT (6e) ; d'ici là, une année avant 70 est dans les années 2000, comme Linux.
- **RENAME_WHITEOUT** : refusé (EINVAL) ; il ne sert qu'à overlayfs.
- **La recherche d'un nom dans un dossier** parcourt ses entrées ; une table de hachage (le dcache de Linux) si une mesure le demande.
- **Écarts voulus avec Linux**, écrits en commentaire : un interpréteur passe par toutes les vérifications du programme (Linux ne vérifie son genre et ses segments qu'après le point de non-retour, et tue le processus), et un interpréteur qui chevauche le programme est refusé (Linux le pose par-dessus) ; MAP_FIXED est refusé à une zone du maximum même quand les fusions l'auraient fait tenir (défaire un retrait ne sert qu'à 65 530 zones) ; une zone anonyme jamais écrite qui perd l'écriture perd sa promesse (VM_ACCOUNT) et la reprend ensuite (Linux la garde tant que la zone a un `anon_vma`, que nous n'avons pas).
- **La console écrit au plus 1024 octets par appel**, et ld-linux ne reprend pas une écriture courte (`ld.so --help` est coupé ; stdio et Bun reprennent). Linux n'écrit jamais court sur un terminal, mais il peut attendre et être interrompu ; notre port série fait attendre activement : le terminal à interruptions et sa file (6j).
- **Le lanceur `/etc/demarrage`** cède la place à un vrai `/init` et à un shell avec `fork` et `execve` (6k) ; son dossier courant est `/`, que l'utilisateur 1000 ne peut pas écrire (à revoir pour `claude`, 6i). Une limite de temps : le programme la pose (setrlimit), et le shell aura `ulimit -t` (6k).
- **Le vecteur auxiliaire** n'a pas AT_SYSINFO_EHDR (le vDSO, 6m), AT_MINSIGSTKSZ (6f), AT_RSEQ_* ; `rseq` rend ENOSYS : la glibc a un repli pour chacun.
- **Tas :** des listes par processeur pour le multiprocesseur.
- **Les signaux** (6d) sont enregistrés, pas encore livrés à un gestionnaire (le cadre de signal, `rt_sigreturn`, SA_RESTART : 6f) ; les signaux temps réel n'ont pas encore de file ; le pid 1 n'a pas le statut à part de Linux. Une attente que rien ne finira (un futex sans délai, un eventfd vide lu en bloquant) arrête le programme ; `epoll_wait` rend ENOSYS (6e, 6f).
- **/proc et /sys** (6d) : un fichier d'un processus terminé se lit vide (Linux rend ESRCH) ; root ne peut pas changer les droits de la racine de /proc ni d'un nœud de sysfs (Linux le permet) ; un numéro d'inode de /proc n'est jamais repris, ENOSPC après quatre milliards d'entrées.
- **`mknodat`** (259) est encore un appel inconnu (avec le shell, 6k).

**Pour le vrai matériel**

- **Le NMI masqué pendant le passage éclair en mode protégé du chargeur** (par le port 0x70, comme Linux) n'est vérifié que sous QEMU : à revoir sur le vrai matériel.
- **Démarrage sur clé USB.** Pour une clé, certains BIOS « émulent » une disquette et réécrivent les octets 3 à 0x5A du secteur 0, où ils croient trouver un BPB (BIOS Parameter Block, la description d'un système de fichiers FAT). Le secteur 0 leur laisse cette place depuis l'étape 02b : à essayer sur une vraie clé.

**Écarts voulus avec Linux, écrits en commentaire**

- **Les archives cpio** : une archive dont la fin manque est refusée (Linux démarre sur ce qu'il a lu) ; les archives compressées ne sont pas lues (la nôtre vient d'`archive.sh`). Écrits en tête de `formats/src/cpio.rs`.
