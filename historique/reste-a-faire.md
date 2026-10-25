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
- **Budget de temps au compteur de cycles** : compté en tics d'horloge, il se laisse un peu tromper sous QEMU sans accélération (tics perdus dans de courtes sections critiques). Avec une horloge fine (TSC, HPET), mesurer le temps réel.
- **La carte des zones et la réserve** : la carte d'un programme vient du tas du noyau, qui peut puiser dans la réserve (2 à 3 Mio au plus) ; Linux prend ses `vm_area_struct` au-dessus du seuil. Avec les allocations faillibles.
- **Le verrou du processus coupe les interruptions** : un munmap ou la fin d'un programme qui a touché des centaines de Mio rend ses cadres d'un trait, et des tics d'horloge se perdent. Avec l'ordonnanceur, un verrou qui dort (le `mmap_lock` de Linux).
- **MADV_DONTNEED sur les pages du fichier** est sans effet, faute de fichier derrière : le vrai comportement (relire le fichier) avec le cache des pages (6b). De même MAP_SHARED, refusé jusque-là.
- **Écarts voulus avec Linux**, écrits en commentaire : MAP_FIXED est refusé à une zone du maximum même quand les fusions l'auraient fait tenir (défaire un retrait ne sert qu'à 65 530 zones) ; une zone anonyme jamais écrite qui perd l'écriture perd sa promesse (VM_ACCOUNT) et la reprend ensuite (Linux la garde tant que la zone a un `anon_vma`, que nous n'avons pas).
- **Lecture des formats** : `formats/` relit les octets après les avoir validés. Sans risque tant qu'ils viennent de l'archive en lecture seule ; valider une copie le jour où ils viendront d'une mémoire modifiable (le cache des fichiers, execve).
- **Archive cpio** : liens physiques (nlink > 1, contenu dans la dernière entrée), archives concaténées et compressées.
- **writev** : vérifier tous les morceaux avant d'écrire, comme Linux.
- **Tas :** rendre au buddy les pages vides des classes ; des listes par processeur pour le multiprocesseur.

**Pour le vrai matériel**

- **Le NMI masqué pendant le passage éclair en mode protégé du chargeur** (par le port 0x70, comme Linux) n'est vérifié que sous QEMU : à revoir sur le vrai matériel.
- **Démarrage sur clé USB.** Pour une clé, certains BIOS « émulent » une disquette et réécrivent les octets 3 à 0x5A du secteur 0, où ils croient trouver un BPB (BIOS Parameter Block, la description d'un système de fichiers FAT). Le secteur 0 leur laisse cette place depuis l'étape 02b : à essayer sur une vraie clé.
