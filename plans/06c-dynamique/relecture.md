# Sous-étape 6c : la relecture de fond

Trois relecteurs indépendants, en effort élevé, chacun sur un périmètre, sans mes conclusions :

- **les bibliothèques** (`formats::elf`, `formats::commande`, `Zones::trou`) : 80 millions d'ELF au hasard comparés à un modèle indépendant en u128, 12 millions de mutations de vrais fichiers, 40 millions de cas de `trou`, 300 000 lignes comparées à `dash`, 33 mutations du code ;
- **le noyau** (chargeur, interpréteur, lanceur, pile, WASI) : une sonde avant et après chaque ligne de `/etc/demarrage` (pages libres, références et écrivains des inodes, fichiers ouverts), des archives piégées, `-m 128M`, `-cpu max` ;
- **la construction, les tests et l'historique** : `verifier-historique.sh` commit par commit, des lignes attendues cassées exprès, la CI.

25 constats en tout, dont **un grave**. Chaque correction sera repliée dans le commit qui avait introduit le défaut, avec un test qui l'aurait vu.

## Le grave

1. **Une ligne de `/etc/demarrage` qui désigne un dossier fait paniquer le noyau** (`/bin`, ou un `/etc/demarrage` qui serait lui-même un dossier) : la signature est lue avant de vérifier que c'est un fichier exécutable. Correction : le droit d'exécuter (fichier ordinaire, bit x, EACCES sinon, comme `do_open_execat`) vérifié avant de lire quoi que ce soit, pour tous les formats ; ce qui corrige aussi un module WebAssembly sans droit x, qu'on lançait quand même. Commit 2 (le lanceur).

## À corriger

2. **Une barre finale ignorée** : `/bin/x/` exécute le fichier (Linux : ENOTDIR), avec un nom court vide ; pareil pour un PT_INTERP. Commit 2.
3. **Une fuite sur un échec de WASI** : si la place manque pour les arguments, les trois références de la console restent tenues. Commit 2.
4. **« memoire rendue : ECHEC » à tort** quand la table des en-têtes de l'interpréteur dépasse 2 Kio (la copie est rendue après le message). Commit 4.
5. **La promesse « sous-ensemble strict de sh » est fausse pour un mot réservé en tête** (`if /bin/x`) ou une commande interne (`exec`, `.`) : sans conséquence aujourd'hui (le noyau exige un chemin absolu), mais le refus va dans la bibliothèque, pour que la promesse soit vraie. Et on précise : sh POSIX (dash) ; bash diffère sur `_=` et `A+=`. Commit 2.
6. **La copie de la glibc ne voit pas une mise à jour par apt** : dpkg garde la date de construction du paquet, plus ancienne que notre copie. On décide par le contenu (une empreinte). Commit 4.
7. **La vérification « même glibc » est trop stricte** : elle compare la révision Ubuntu entière, alors que le format du cache ne dépend que de 2.39 ; une mise à jour partielle (possible dans la CI) la ferait échouer pour rien. Commit 4.
8. **`interp-milieu` passe sans ld-linux** : sa ligne est écrite quoi qu'il arrive ; il lira AT_BASE et ne dira « ok » que s'il n'est pas nul. Commit 4.
9. **« dlclose : la bibliothèque n'est plus projetée » ne demande rien au noyau** (dladdr ne lit que la liste de ld-linux) : on le vérifiera par un appel système (madvise sur la page doit rendre ENOMEM). Commit 5.
10. **Les lignes refusées du lanceur sont attendues sans leur numéro**, et l'`argv` de lecteur par un préfixe (un argument en trop passerait) : les lignes refusées en tête du fichier des tests, avec leur numéro ; lecteur affiche aussi argc. Commit 2.
11. **Un static-pie dont la première adresse tombe dans la région de la pile est refusé**, alors que Linux le lance ailleurs : la suggestion n'est suivie que si elle est permise. Commit 3.

## Détails

12. Le contrôle « tout en haut sous la base des projections » s'affiche « ECHEC » à tort pour un interpréteur ET_EXEC ou un ET_DYN dont l'adresse suggérée a été suivie : seulement quand il a un sens. Commits 3 et 4.
13. Un écart avec Linux non écrit : un ET_DYN dont un `p_vaddr` relatif est énorme est accepté (sans danger : `placer` vérifie les adresses absolues), Linux le tue. Écrit en commentaire. Commit 1.
14. Quatre mutations survivent dans les tests de `formats` (l'alignement d'un PT_LOAD vide, 1170/1171 en-têtes, une table qui finit au dernier octet, `A+=` dans une affectation) et le cas de débordement de `trou` n'est jamais essayé (son commentaire est faux) : un test pour chacun. Commits 1, 2, 3.
15. Le vecteur auxiliaire : les entrées que Linux 6.18 donne et pas nous (AT_SYSINFO_EHDR, AT_MINSIGSTKSZ, AT_RSEQ_*), écrites en commentaire. Commit 3.
16. `DUREE = 8` n'a que deux fois de marge (14,6 s mesurées sous une charge de 16, trois relecteurs en même temps) : 12 s, et le commentaire le dit. Commit 4.
17. Des commentaires faux ou en double (le TLS de libessai vient de malloc, pas d'un mmap ; le Makefile des tests ; un commentaire répété dans `programmes.rs`), et le message du commit 4 (onze programmes refusés et un douzième qui tourne, pas douze refusés).
18. Un test de 6a (`zones/tests/modele.rs`) ne tourne qu'en release (une multiplication qui déborde en debug) : `wrapping_mul`, dans la copie de 6c. Commit 1.

## Gardé pour plus tard

- **La console écrit au plus 1024 octets par appel**, et ld-linux ne reprend pas une écriture courte : `ld.so --help` est coupé. Linux n'écrit jamais court sur un terminal, mais il peut attendre (et être interrompu par un signal) ; chez nous, le port série fait attendre activement, 87 µs par octet sur du vrai matériel : écrire sans borne tiendrait le processeur des minutes. Ni la glibc (stdio reprend) ni Bun ne sont gênés. La vraie correction est le terminal à interruptions et sa file (6j) : dans « Reste à faire ».

## Vérifié sans rien trouver

Aucun segment hors des adresses permises, aucune panique ni débordement dans les bibliothèques ; aucune fuite de référence sur 45 lignes piégées ; l'ordre des verrous, les bornes des écritures WASI, les allocations faillibles ; `claude` en miniature (ET_EXEC dynamique, `gcc -no-pie`), les PIE et static-pie alignés jusqu'à 2^46, ld-linux lancé à la main de toutes les façons, 3000 arguments, 1500 `--dir=` ; `make trace` identique à `strace` ; le cache reproductible ; aucun binaire de la machine commité ; les cinq commits passent `verifier.sh` chacun seul (deux échecs dus à la charge de la machine, qui passent relancés seuls).
