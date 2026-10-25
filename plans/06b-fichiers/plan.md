# Sous-étape 6b : les fichiers — plan détaillé

Écrit le 25/10/2026 contre le code de `06a-memoire/` (tag `etape-06a`), `CLAUDE.md`, `HISTORIQUE.md` (sections 14 à 17, dont « Reste à faire »), le découpage de l'étape 6 (`plans/06a-memoire/plan.md`) et la trace de `claude --version` (gardée hors du dépôt). Les comportements de Linux que le plan affirme ont été mesurés par des sondes C (`gcc -static`, glibc 2.39) sur le noyau Linux 6.18 du devcontainer, dans un tmpfs (`/dev/shm`) ; les sources citées sont celles de Linux 6.18. Le plan a ensuite été relu par un relecteur indépendant, contre le code et contre Linux (section 7 : ce que la relecture a changé).

---

## 1. Ce que demandent les fichiers

**`claude --version`** (la trace, hors mémoire anonyme) :
- **ld-linux** (6c, mais c'est 6b qui doit le permettre) : `access("/etc/ld.so.preload")`, `openat` + `fstat` + `mmap(PROT_READ, MAP_PRIVATE)` de `/etc/ld.so.cache`, puis pour chacune des cinq bibliothèques : `openat`, `read` de 832 octets, `pread64` des en-têtes, `fstat`, un `mmap` de tout le fichier en lecture, puis trois ou quatre `mmap(MAP_FIXED)` **du fichier**, à des décalages différents, avec des droits différents (R, R+X, R+W), et `close`. C'est le cœur de 6b : des projections privées de fichiers, qui survivent au `close`.
- **Bun** : `open` (l'ancien appel, pas `openat`) de `/proc/sys/vm/overcommit_memory`, `openat` de `/proc/self/maps` (lu par morceaux de 1024 octets), `/proc/self/statm`, `/proc/self/cgroup`, `/sys/devices/system/cpu/online`, `/etc/localtime` (avec un `lseek(SEEK_CUR)` négatif), `fcntl(F_DUPFD_CLOEXEC)`, `close_range(CLOSE_RANGE_CLOEXEC)`, `getcwd`, `ioctl(TCGETS)` sur 0, 1 et 2, `write(1)`. `/proc` et `/sys` sont l'affaire de 6d ; 6b doit fournir tout le reste, et préparer la place de `/proc` (des systèmes de fichiers montés).

**Un programme C ordinaire** (la sonde, sous `strace`) : la glibc 2.39 statique passe par `openat` (jamais `open`), `newfstatat` pour `stat` et `lstat`, `fstat` pour `fstat`, `getdents64` (après `openat(O_DIRECTORY|O_NONBLOCK|O_CLOEXEC)` et `fstat`) pour `readdir`, `faccessat2` pour `faccessat`, et les appels directs pour le reste (`mkdir`, `rmdir`, `unlink`, `rename`, `symlink`, `readlink`, `lseek`, `ftruncate`, `dup2`, `fcntl`, `pwrite64`, `getcwd`, `chdir`). Rust (`std`) essaie `statx` d'abord ; Zig, donc Bun, ouvre des dossiers avec `O_PATH`.

**Mesuré sous Linux 6.18, à reproduire** (tmpfs, utilisateur ordinaire) :

| Cas | Linux |
|---|---|
| `open(O_CREAT\|O_EXCL)` d'un fichier existant ; `mkdir` d'un dossier existant | EEXIST |
| `open("d", O_RDWR)` d'un dossier ; `read` d'un dossier ouvert ; `unlink` d'un dossier ; `rename(fichier, dossier)` | EISDIR |
| `open("neuf/", O_CREAT)` et `open("fichier/", O_CREAT)` (barre finale avec création) | EISDIR |
| `open("f/x")` sous un fichier ; `open(f, O_DIRECTORY)` ; `rmdir(fichier)` ; `rename(dossier, fichier)` ; `rename("f", "x/")` ; `getdents64` sur un fichier | ENOTDIR |
| `rmdir` d'un dossier non vide ; `rmdir("d/..")` | ENOTEMPTY |
| `rmdir("d/.")` ; `open(O_CREAT\|O_DIRECTORY)` ; `lseek` à une position négative ; `lseek(dossier, 0, SEEK_END)` ; `getdents64` avec un tampon trop petit ; `ftruncate` d'un descripteur en lecture seule ou d'un dossier, ou à une longueur négative ; `fcntl(F_DUPFD)` au-delà de RLIMIT_NOFILE | EINVAL |
| `link(dossier)` | EPERM |
| `open(lien, O_NOFOLLOW)` | ELOOP |
| `open(lien_pendant, O_CREAT)` | **crée la cible** ; avec `O_EXCL` : EEXIST |
| `write` sur un dossier ouvert en lecture ; `close` d'un descripteur fermé ; `dup2` au-delà de RLIMIT_NOFILE (1024 réglé par le test : 1023 accepté, 1024 refusé) | EBADF |
| `access(f, X_OK)` sur un fichier 0644 | EACCES |
| `lseek(SEEK_DATA / SEEK_HOLE)` sur un fichier de 1 Mio écrit à 512 Kio | 524 288 et 528 384 : tmpfs donne ses trous, à la page près ; au-delà de la fin : ENXIO |
| `readdir` de a, b, c, d créés, b effacé, puis e | `. .. e d c a` : du plus récent au plus ancien (depuis 6.14 ; de 6.6 à 6.13, l'ordre de création) |
| `mmap` d'un fichier : décalage non aligné, puis descripteur invalide, puis longueur nulle, puis drapeaux sans type | EINVAL, puis EBADF, puis EINVAL, puis EINVAL (dans cet ordre : `mmap(0, 0, …, 999, 0)` rend EBADF) |
| `mmap` d'un fichier ouvert en écriture seule ; `MAP_SHARED` + `PROT_WRITE` d'un fichier ouvert en lecture | EACCES |
| `mmap` dont la page du fichier plus la longueur déborde, ou au-delà de la plus grande taille de fichier | EOVERFLOW |
| `mmap(MAP_PRIVATE, PROT_WRITE)` d'un fichier ouvert en lecture seule | accepté |
| `mmap` d'un dossier, de `/dev/null` | ENODEV |
| `mmap` de `/dev/zero` en privé | accepté (mémoire anonyme) |
| `mmap` à 1 Gio au-delà de la fin du fichier | accepté ; l'accès fait SIGBUS |
| Lecture d'une projection après la fin du fichier, dans la dernière page | des zéros, pas de signal |
| Accès à une page entière au-delà de la fin (après un `ftruncate` qui raccourcit) | SIGBUS (7) |
| Projection privée, puis `pwrite` dans le fichier | la projection voit le nouvel octet (page pas encore copiée) |
| Projection privée écrite (copiée), puis `pwrite` au même endroit | la projection garde sa copie |
| Écriture privée dans un trou du fichier | la page **du fichier** est créée d'abord (`st_blocks` + 8), puis copiée |
| `MADV_DONTNEED` sur une page privée copiée | le contenu du **fichier** revient |
| Page privée copiée, puis `ftruncate(0)` et `ftruncate(10)` | la copie est perdue, la page se relit à zéro (`truncate_pagecache` retire aussi les copies) |
| `open(O_WRONLY)`, `open(O_RDONLY\|O_TRUNC)` ou `truncate` d'un programme en cours d'exécution | ETXTBSY (`O_TRUNC` demande le droit d'écrire, même en lecture seule) |

---

## 2. En bref

Aujourd'hui (6a), les programmes sont des tranches de l'archive cpio ; un programme ne connaît que trois descripteurs (la console), et le chargeur ELF **copie** chaque segment dans des pages neuves. Il n'y a pas de fichiers.

6b donne au noyau le **système de fichiers en mémoire** de Linux (le tmpfs, où l'initramfs est déballé au démarrage) :

- **Une arborescence** : dossiers, fichiers, liens symboliques et physiques, périphériques (`/dev`), avec les droits Unix et les horodatages ; la résolution des chemins de Linux (`namei`), qui sait déjà traverser un point de montage.
- **Le cache des pages** : les pages d'un fichier de tmpfs sont **ses** données (il n'y a pas de disque derrière). Chaque fichier a son index de pages ; chaque cadre a un **descripteur** avec un compteur de références (une page du fichier peut être projetée chez un programme, lue par `read`, et rester dans le fichier).
- **Les descripteurs de fichiers**, indépendants de tmpfs (un fichier ouvert a des opérations selon sa sorte : fichier, dossier, périphérique, plus tard tube, socket, fichier de `/proc`), et les appels de la glibc et de ld-linux (§ 1).
- **`mmap` de fichiers, en privé** : les pages du fichier sont projetées en lecture seule, et copiées à la première écriture. `MADV_DONTNEED` retrouve enfin son vrai effet sur les segments (relire le fichier). Le chargeur ELF **ne copie plus rien** : les segments sont des projections du fichier, et les pages du binaire viennent à la demande. Pour `claude` (291 Mo), seul ce qui est touché est projeté.
- **L'heure** (l'horloge CMOS), pour les horodatages et `clock_gettime`.
- **Le tas qui rend ses pages vides** (un point de « Reste à faire ») : sans lui, les petits objets des fichiers feraient mentir la vérification « memoire rendue ».
- **Côté WebAssembly** : les mêmes fichiers par WASI (`path_open`, `fd_read`…), sous le dossier « pré-ouvert » du programme.

Jalon : un programme C lit et écrit des fichiers, liste un dossier, projette un fichier, et toutes ses vérifications disent « ok » sous le vrai Linux comme chez nous ; un programme WebAssembly lit un fichier.

---

## 3. Les points à challenger : verdicts

| Point | Verdict | Pourquoi |
|---|---|---|
| Le système de fichiers de démarrage : un tmpfs déballé de l'archive, une vue en lecture seule de l'archive, ou un ext2 en mémoire | **tmpfs déballé** (le rootfs de Linux) | C'est ce que fait Linux de l'initramfs (`init/initramfs.c` déballe le cpio dans le rootfs, un tmpfs). Une vue en lecture seule ne sait ni créer ni écrire (`claude` réécrit `~/.claude.json`) ; un disque, c'est 6l. |
| Copier le contenu de l'archive dans les pages des fichiers, ou projeter l'archive en place | **Copier, puis rendre l'archive** (le `free_initrd_mem` de Linux) | Le cpio aligne les contenus sur 4 octets, pas sur 4 Kio : une page de fichier ne peut pas être une page de l'archive. Le pic de mémoire est le double de l'archive le temps du déballage (600 Mo pour `claude` en 6d, sur 2 Gio : sans souci). Rendre l'archive page à page pendant le déballage supprimerait ce pic ; Linux ne le fait pas, on le fera si 6d le demande. |
| Les systèmes de fichiers : tmpfs seul, ou une couche commune (le VFS) | **Une couche commune dès 6b**, avec un seul système de fichiers monté | 6d montera `/proc` et `/sys`, 6f et 6h ajouteront tubes, `eventfd`, `epoll` et sockets. Un inode est désigné par (système de fichiers, numéro) ; la résolution des chemins traverse les points de montage (`/` seulement en 6b) ; un fichier ouvert porte ses opérations selon sa sorte (les `file_operations` de Linux, ici un `enum`). Sinon, il faudrait reprendre `namei` et les descripteurs en 6d. |
| L'index des pages d'un fichier : un `Vec` dense, un `Vec` trié de couples, ou un arbre | **Un arbre à 512 branches**, dont chaque nœud est une page (comme les tables de pages ; l'xarray de Linux a 64 branches) | Un fichier creux (`ftruncate` à 1 Tio) ne coûte que ses pages écrites, et l'arbre dit où sont les trous (SEEK_DATA, SEEK_HOLE). 291 Mo de `claude` font 71 000 pages, soit 140 feuilles et une racine : 0,2 % de plus. Chaque nœud vient de l'allocateur de pages ; allocation faillible, profondeur bornée. 512 plutôt que 64 : des pages de 4 Kio et pas de RCU, l'arbre plus plat est plus simple. |
| Un dossier : trié par nom, table de hachage, ou dans l'ordre des créations | **Une liste avec un « cookie » croissant par entrée, lue du plus récent au plus ancien**, recherche du nom par parcours | L'ordre de Linux 6.18 (mesuré : `. .. e d c a`), avec des positions de `readdir` stables même quand des entrées disparaissent pendant la lecture (POSIX interdit alors de sauter ou de répéter une autre entrée). Recherche linéaire : quelques centaines d'entrées au plus (`/etc/ssl/certs`) ; une table de hachage (le dcache de Linux) si une mesure le demande. L'ordre d'exécution des programmes ne dépend pas de `readdir` : c'est celui de l'archive, gardé au déballage. |
| Les inodes et les fichiers ouverts : `Rc`/`Arc`, ou des tables à index | **Des tables à index, avec des compteurs explicites** ; la table des inodes à deux niveaux (des pages d'inodes) | `Rc::new` et `Arc::new` paniquent quand la mémoire manque, et la règle de 6a est qu'une allocation demandée par un programme est faillible. Des numéros d'inode qui sont des index (avec une génération contre la réutilisation), les compteurs `i_nlink` et `i_count` de Linux. Une table d'un seul tenant ne passerait pas 40 000 inodes (un bloc du tas fait au plus 4 Mio) ; des pages d'inodes, prises une à une, vont jusqu'à la limite de tmpfs (la moitié des pages de la machine). |
| Un compteur par cadre : une table à côté, des bits libres des entrées de pages, ou un descripteur par cadre | **Un descripteur par cadre** (la `struct page`, le `mem_map` de Linux) : 8 octets, l'état du buddy, le compteur sur 32 bits, des drapeaux, et pour une page du tas le nombre d'objets occupés | Il faut savoir, pour chaque cadre, combien de fois il est pris (le fichier, chaque projection, une lecture en cours) et s'il appartient à un fichier : une page du fichier ne doit **jamais** devenir inscriptible dans une projection privée (6a « réutilise » une page à lui restée en lecture seule : sur une page du fichier, ce serait écrire dans le fichier). Le même descripteur sert au tas pour rendre ses pages vides (le `inuse` du slab de Linux). 8 octets pour 4 Kio : 0,2 % de la mémoire (Linux : 64 octets, 1,6 %). |
| Le tas : garder ses pages vides, ou les rendre | **Les rendre** (SLUB : une liste libre par page, le compte de ses objets) | Les noms des entrées, la table des descripteurs, les fichiers ouverts, les cibles des liens sont de petits objets des classes du tas : le premier programme qui fait grandir une classe laisserait « memoire rendue : ECHEC » pour rien. C'est un point de « Reste à faire », et la bonne correction plutôt qu'une vérification moins stricte. |
| Les verrous : un par inode, ou un pour tout le système de fichiers | **Un seul verrou** (comme le premier ramfs, avec le « gros verrou » du noyau) | Un processeur, pas d'ordonnanceur : rien ne peut attendre un verrou. Ordre fixe : processus, puis fichiers ; jamais de copie depuis ou vers un programme sous le verrou des fichiers (une copie fait des fautes, et une faute sur une projection de fichier prend ce verrou). Des verrous par inode viendront avec le multiprocesseur. |
| Les droits Unix : les vérifier ou non | **Les vérifier, comme Linux** (`generic_permission`) | Nos programmes tournent sous l'utilisateur 1000, pas root : `/tmp` (1777, sticky) et un dossier personnel à lui, le reste à root. Sans cela, nos codes d'erreur différeraient de ceux de l'hôte, et `claude` écrira dans `~/.claude`. |
| L'heure d'accès (atime) | **`relatime`**, le réglage par défaut de Linux | Mise à jour seulement si elle est plus ancienne que mtime ou ctime, ou de plus de 24 heures : cinq lignes, et le comportement que voit tout programme sous Linux. |
| La taille du tmpfs | **La moitié de la mémoire, ENOSPC au-delà** (la valeur par défaut de tmpfs), et autant d'inodes que la moitié des pages | Un programme qui remplit le système de fichiers reçoit ENOSPC au lieu de faire tuer quelqu'un ; une faute qui doit créer une page de trou dans un tmpfs plein donne SIGBUS, comme Linux. Les pages des fichiers sont prises au-dessus de la réserve du noyau, comme celles des programmes. |
| Une page d'un trou du fichier, lue par une projection | **Une page neuve, ajoutée au fichier** (le `shmem_fault` de Linux, mesuré) | Plutôt que la page de zéros : une seule règle, « une page privée pas encore copiée est la page du fichier », et une écriture ultérieure dans le fichier se voit dans la projection, comme sous Linux. `read` d'un trou, lui, copie des zéros sans rien allouer. |
| `ftruncate` qui raccourcit un fichier projeté | **Retirer les pages au-delà de la fin dans toutes les projections, copies comprises** (mesuré), puis SIGBUS à l'accès ; et remettre à zéro la fin de la page partielle | Il faut savoir qui projette l'inode (le `i_mmap` de Linux, une carte inverse). Avec un seul processus à la fois, c'est le processus en cours : on parcourt ses zones de ce fichier. La vraie carte inverse viendra avec plusieurs processus (6e). |
| `MAP_SHARED` | **Pas en 6b** (EINVAL, avec un message, comme en 6a) | Personne ne s'en sert avant `fork` (6k) ; sur tmpfs, ce serait presque gratuit, mais sa vraie difficulté (pages modifiées à réécrire, `msync`) vient avec le disque (6l). `claude` ne s'en sert pas. |
| Lire la console (descripteur 0) | **Fin de fichier (0 octet)** jusqu'à 6j | Sans ordonnanceur, rien ne peut attendre une touche ; dire « fin de fichier » est honnête. Le vrai terminal est 6j. |
| ETXTBSY | **Oui** (mesuré sur 6.18) | Les pages du programme **sont** celles du fichier : l'écrire pendant l'exécution changerait le code en marche. Un compteur d'écrivains par inode (`i_writecount`), qui couvre `open` en écriture, `O_TRUNC` et `truncate`. |
| `O_PATH`, `statx` | **Oui** | Peu de travail une fois le reste en place (un descripteur `O_PATH` sert à `fstat`, `fchdir`, aux appels `*at`) ; Bun et Rust s'en servent : mieux vaut les avoir avant 6d. |
| `O_TMPFILE`, `/proc`, `/sys`, `flock` | **`O_TMPFILE` refusé** (EOPNOTSUPP, avec un message) ; **`/proc` et `/sys` en 6d** ; **`flock` et `F_SETLK` acceptés sans effet** | Avec un seul processus, un verrou de fichier ne peut gêner personne ; `/proc` et `/sys` se brancheront sur la couche commune, d'après ce que lit vraiment `claude`. |
| Les dossiers pré-ouverts de WASI | **`/` en descripteur 3**, et une résolution qui ne remonte jamais au-dessus du dossier de départ | C'est `wasmtime --dir /`. La résolution « sous » un dossier (le `RESOLVE_BENEATH` d'`openat2`) est la même fonction que celle des programmes Linux, avec une option : un `..` qui sortirait, ou un lien symbolique absolu, est refusé (EPERM, comme wasmtime). Le choix des dossiers donnés à chaque programme viendra avec le lanceur (6c). |

---

## 4. Conception

### La bibliothèque `fichiers/` (no_std + alloc, sans `unsafe`, testée sur l'hôte)

Comme `zones/` en 6a : tout ce qui est décision (l'arborescence, les chemins, les règles de Linux) dans une bibliothèque testée sur l'hôte ; le noyau n'y ajoute que les cadres, les copies et les autres sortes de fichiers.

- **Les inodes** : une table à deux niveaux (des pages d'inodes ; numéro = index + 1, une génération par case). Un inode : type (fichier, dossier, lien symbolique, périphérique caractère), droits et propriétaire, `nlink`, horodatages (atime, mtime, ctime, en nanosecondes), taille ; pour un fichier, son index de pages et son compteur d'écrivains ; pour un dossier, ses entrées, son parent, et s'il est un point de montage ; pour un lien, sa cible ; pour un périphérique, majeur et mineur. Un inode vit tant que `nlink > 0` ou qu'on le tient (`i_count` : un fichier ouvert, une zone qui le projette, le dossier courant, un programme en cours).
- **Les dossiers** : entrées (nom, inode, cookie), lues du plus récent au plus ancien ; `.` et `..` ne sont pas stockés, `readdir` les donne d'abord. NAME_MAX = 255.
- **La résolution des chemins** (le `namei` de Linux, `link_path_walk`), **sans récursion** (une pile explicite des liens en cours, prise au tas : la pile noyau ne fait que 16 Kio) : composant par composant, droit de traverser (x) chaque dossier, au plus 40 liens symboliques suivis (ELOOP), PATH_MAX = 4096 (ENAMETOOLONG), `..` de la racine = la racine, la barre finale (un chemin qui finit par `/` désigne un dossier : ENOTDIR sinon, EISDIR avec `O_CREAT`, mais `mkdir("d/")` est permis), le dernier composant suivi ou non selon l'appel (`O_NOFOLLOW`, `lstat`, `unlink`), un chemin vide (ENOENT, sauf `AT_EMPTY_PATH`), la traversée d'un point de montage (rendue au noyau, qui sait ce qui y est monté). Une option « sous » pour WASI.
- **Les opérations** : créer (fichier, dossier, lien, nœud de périphérique ; et `open(O_CREAT)` sur un lien pendant crée sa cible), `link` (EPERM sur un dossier), `unlink`, `rmdir` (EINVAL sur `.`, ENOTEMPTY sur `..`), `rename` (avec RENAME_NOREPLACE et RENAME_EXCHANGE ; jamais un dossier dans son propre sous-arbre : EINVAL ; écraser un dossier vide par un dossier, jamais un dossier non vide : ENOTEMPTY), `readlink`, `readdir` à partir d'un cookie, `truncate` (avec la fin de la page partielle remise à zéro : **au-delà de la taille, la dernière page ne contient que des zéros**, sinon `ftruncate(100)` puis `ftruncate(8192)` ferait réapparaître les anciens octets), SEEK_DATA et SEEK_HOLE par l'index, `chmod`, `utimens`, les vérifications de droits (dont le sticky de `/tmp` : on n'efface que ses propres fichiers). Toutes dans l'ordre des vérifications de Linux, toutes tout ou rien (la place réservée d'abord).
- **L'index des pages** : l'arbre à 512 branches, générique en « ce qu'est une page » (un trait) : sur l'hôte, des tableaux de 4 Kio ; dans le noyau, des cadres. Trouver, insérer, retirer à partir d'un index (pour `truncate`), trouver la prochaine page présente ou le prochain trou, parcourir.
- **Les limites** : nombre d'inodes et de pages (ENOSPC), `try_reserve` partout.

*Tests* : des cas à la main pour chaque règle (les lignes du tableau du § 1, les cas limites des chemins) ; un **modèle** au hasard, comme pour `zones/` : des milliers d'opérations (créer, lier, renommer, effacer, écrire, raccourcir, lire un dossier pendant qu'on l'efface) sur un petit arbre, comparées à un modèle naïf (une table « chemin complet → objet », recalculée à chaque fois), avec les invariants (chaque inode atteignable a le bon `nlink`, chaque dossier un seul parent, la dernière page d'un fichier à zéro au-delà de sa taille, les compteurs de pages justes, rien ne fuit quand tout est effacé).

### Un descripteur par cadre

`pages.rs` garde pour chaque cadre 8 octets au lieu d'un : l'état du buddy (libre, alloué, ordre), un compteur de références (32 bits), des drapeaux (« page d'un fichier », « page du tas ») et, pour une page du tas, le nombre d'objets occupés. Allouer met le compteur à 1 ; `prendre` l'augmente ; `lacher` le diminue et rend le cadre à 0. Les pages des programmes (6a) passent par là ; la page de zéros reste hors du buddy et toujours sautée. Rendre un cadre après le vidage du TLB (6a) devient « lâcher » après le vidage.

L'espace d'un programme compte à part ses pages anonymes et ses pages de fichier (les `MM_ANONPAGES` et `MM_FILEPAGES` de Linux) : les deux nombres de `/proc/self/statm`, que Bun lit en 6d.

### Le tas rend ses pages vides

Chaque page d'une classe garde sa propre liste d'objets libres et son compte d'objets occupés (dans son descripteur de cadre) ; la classe garde la liste de ses pages qui ont de la place. Une page dont le dernier objet est rendu retourne à l'allocateur de pages. La libération retrouve la page d'un objet par son adresse (alignée sur 4 Kio), comme SLUB. C'est la condition pour que « memoire rendue » reste vrai avec des fichiers.

### Le système de fichiers dans le noyau

- **La couche commune** : la table des montages (un seul, tmpfs à `/`), les sortes de fichiers ouverts (fichier ou dossier de tmpfs, périphérique), la traversée des montages pour la résolution. `/proc` s'y branchera en 6d.
- **Le tmpfs** : l'arborescence de `fichiers/`, sous un verrou, avec des cadres pris au-dessus de la réserve du noyau pour les pages des fichiers et les nœuds de leurs index.
- **Au démarrage**, l'archive est déballée (le `populate_rootfs` de Linux), fichier par fichier, en rendant le verrou entre deux pages (sinon les tics d'horloge se perdent, et l'heure retarde) : dossiers, fichiers (avec leur contenu, copié page à page, et le mtime de l'archive), liens symboliques, liens physiques (même numéro d'inode et `nlink > 1`, le contenu dans la dernière entrée : un point de « Reste à faire »). Puis `/dev` est créé par le noyau (le devtmpfs) : `null` (1:3), `zero` (1:5), `full` (1:7), `random` (1:8), `urandom` (1:9), `console` (5:1, avec le mode et le propriétaire d'aujourd'hui : 020620, utilisateur 1000, comme la console d'une session ouverte). Puis l'archive est rendue à l'allocateur de pages.
- **L'archive** devient une arborescence : `archive.sh` lit une description au format de `gen_init_cpio` de Linux (`dir /bin 755 0 0`, `file /bin/bonjour-c linux/construits/bonjour-c 755 0 0`, `slink /lib64 /lib 777 0 0`), un fichier `archive.txt` par archive (celles de `make`, `tests-qemu`, `trace`). On y met `/bin` (les programmes), `/etc` (un fichier texte, un lien), `/tmp` (1777), `/home/utilisateur` (à l'utilisateur 1000, et `HOME` le désigne).
- **Les programmes** : le noyau exécute les fichiers de `/bin` dans l'ordre de l'archive (gardé au déballage). Le chemin devient `argv[0]` et AT_EXECFN, comme sous Linux : les lignes attendues qui l'affichent changent (« argv[0] = /bin/pile ») ; les messages du noyau gardent le nom de base. Le premier programme lancé par son chemin, comme le `/init` de Linux, c'est 6c.

### Les descripteurs

- **La table des descripteurs** du processus (le `files_struct` de Linux) : le plus petit numéro libre, RLIMIT_NOFILE à 1024 et 4096 (`prlimit64` sait désormais la régler jusqu'à la limite dure : Bun la relève), EMFILE, EBADF pour `dup2` au-delà, EINVAL pour `F_DUPFD` au-delà, le drapeau « fermer à l'exec » par descripteur.
- **Le fichier ouvert** (la `struct file`) : sa sorte et ses opérations, l'inode et le chemin par lequel il a été ouvert (pour les messages, et pour `/proc/self/maps` en 6d), la position, les drapeaux (mode d'accès, `O_APPEND`, `O_NONBLOCK`, `O_PATH`), un compteur (`dup` partage la position, une zone qui projette le fichier le tient). Une table du noyau, à index.
- **La console** devient un périphérique comme un autre : le processus reçoit `/dev/console` ouvert en lecture-écriture en 0, puis dupliqué en 1 et 2 (le `console_on_rootfs` de Linux). `fstat` le décrit comme aujourd'hui.
- **Lire et écrire** : sous le verrou des fichiers, trouver la page (et la créer pour une écriture), la **prendre** (compteur + 1), rendre le verrou ; copier entre la page (par la projection directe) et le programme ; lâcher la page. C'est le `filemap_read` de Linux : la page ne peut pas disparaître pendant la copie, même si une faute de la copie fait autre chose. Au plus 1024 octets par appel vers la console, comme aujourd'hui ; un fichier, par pages entières.
- **Les ioctl génériques** de Linux : `FIOCLEX`, `FIONCLEX`, `FIONBIO`, `FIONREAD` ; ENOTTY pour les requêtes de terminal, jusqu'à 6j.
- **Rien de gros sur la pile noyau** (16 Kio) : un chemin copié depuis le programme (4 Kio, deux pour `rename` et `link`), le tableau des iovec de `readv` et `writev` (jusqu'à 16 Kio, lu en entier avant d'écrire, comme Linux), la table des en-têtes de programme vont dans des blocs du tas (le `names_cache` de Linux).

### Les projections de fichiers

- **Les zones** (bibliothèque `zones/`) apprennent le fichier : une zone porte, en option, le **fichier ouvert** qu'elle projette (le `vm_file` de Linux : il tient l'inode, et garde le nom) et la page du fichier où elle commence. Deux voisines ne fusionnent que si elles projettent le même fichier à des pages contiguës (le `pgoff` de `vma_merge`) ; couper une zone décale la page de sa partie droite. Comme `Zone` est une valeur copiée et que les coupes et les fusions se font dans la bibliothèque, **elle signale au noyau chaque zone de fichier créée par une coupe et chaque zone disparue** (par fusion ou retrait) : le noyau prend ou lâche une référence au fichier (le `get_file` de `__split_vma`, le `fput` de `vma_merge`). Le modèle au hasard vérifie que les références tenues égalent le nombre de zones par fichier.
- **La faute sur une zone de fichier** : au-delà de la fin du fichier (à la page près), SIGBUS (« au-dela de la fin du fichier ») pour le programme, EFAULT pour une copie du noyau ; sinon, lecture → la page du fichier (créée si c'est un trou ; SIGBUS si le tmpfs est plein), en lecture seule, prise une fois de plus ; écriture → la page du fichier d'abord (créée si c'est un trou), puis une page neuve, sa copie (la copie à l'écriture de `do_cow_fault`) ; écriture sur une page du fichier déjà projetée → la copie, jamais la réutilisation (le drapeau du cadre le dit). Une page à lui (déjà copiée) que rien d'autre ne tient (compteur à 1) : réutilisée, comme en 6a.
- **`mmap` d'un fichier** : les vérifications de Linux, dans son ordre (§ 1 ; l'ordre de 6a, où l'absence de `MAP_ANONYMOUS` donnait EBADF d'emblée, change) ; la zone tient le fichier ouvert (une projection survit à `close` et à `unlink`) ; `/dev/zero` en privé devient une zone anonyme.
- **`MADV_DONTNEED`** sur une zone de fichier retire pages et copies : le fichier revient (le cas de Bun et de sa section `.bun`). `MADV_FREE` et `MADV_WIPEONFORK` restent EINVAL sur un fichier, comme Linux.
- **`ftruncate`** qui raccourcit, dans cet ordre : verrou du processus, puis des fichiers ; la nouvelle taille ; les entrées des pages au-delà retirées dans les zones de ce fichier, copies comprises ; le TLB vidé (le lot de 6a) ; **ensuite seulement** les pages lâchées par l'index ; la fin de la page partielle remise à zéro. C'est le noyau qui orchestre : `fichiers/` ne connaît pas les processus.

### Le chargeur ELF projette le fichier

`formats::elf` ne lit plus le fichier entier : il valide **une copie** des en-têtes (l'en-tête et la table des en-têtes de programme, lus par le noyau dans un bloc du tas, comme `load_elf_phdrs`), avec la taille du fichier pour borner les segments. C'est le point de « Reste à faire » sur les octets relus après validation : le fichier est désormais modifiable, et fait de pages éparses. Il vérifie en plus que chaque segment est projetable (`p_offset` et `p_vaddr` égaux modulo la page).

Chaque segment devient une zone du fichier, avec ses droits. **Seulement si `p_memsz > p_filesz`**, la fin de la dernière page du fichier, au-delà de `p_filesz`, est mise à zéro par le noyau (le `padzero` de Linux, une écriture, donc une copie de cette seule page) ; un segment de code garde les octets suivants du fichier, comme sous Linux. Le .bss au-delà reste une zone anonyme (6a), toujours en lecture-écriture comme celle de Linux (`vm_brk_flags`). Le fichier est protégé contre l'écriture tant que le programme tourne (ETXTBSY). Les messages d'un programme arrêté donnent le nom du fichier de la zone (« dans bonjour-c[401000+9a000] », puis « libc.so.6[...] » en 6c).

`EspaceUtilisateur::ecrire` (le noyau qui écrit par la projection directe, en 6a pour la pile initiale et les segments) vérifie que le cadre n'est pas une page de fichier : sans `servir(…, écriture)` d'abord, il écrirait dans le fichier.

### L'heure

L'horloge CMOS (le MC146818, ports 0x70 et 0x71), lue une fois au démarrage comme Linux (`mach_get_cmos_time`), le couple index et donnée sous un verrou (le `rtc_lock` de Linux), le bit 7 du port 0x70 toujours à 0 (il masquerait les NMI) : attendre la fin d'une mise à jour (bit UIP), relire jusqu'à deux lectures identiques, BCD ou binaire, 12 ou 24 heures, année à deux chiffres (inférieure à 70 : 20xx, la règle de Linux sans le champ « siècle » d'ACPI, qui viendra en 6e). L'heure UTC, comme Linux. Puis les tics de l'horloge : `CLOCK_REALTIME`, `CLOCK_MONOTONIC`, `CLOCK_BOOTTIME`, leurs versions `_COARSE`, `CLOCK_PROCESS_CPUTIME_ID` et `CLOCK_THREAD_CPUTIME_ID` (le temps passé par le programme, compté par le budget de temps de l'étape 5) ; `clock_getres` rend la vraie résolution, 1 ms (le TSC étalonné viendra en 6e). `clock_gettime`, `clock_getres`, `gettimeofday`, `time` ; les horodatages des fichiers.

### WASI

Le même arbre, par WASI : `fd_prestat_get`, `fd_prestat_dir_name` (le descripteur 3, « / »), `path_open`, `fd_read` (au plus 1024 octets, comme `fd_write`), `fd_write` (sur un fichier aussi), `fd_seek`, `fd_tell`, `fd_close`, `fd_fdstat_get` (l'`isatty` de wasi-libc), `fd_filestat_get`, `path_filestat_get`, `fd_readdir`, `clock_time_get`. Comme wasmtime, c'est le mode d'ouverture qui compte, pas les « rights » de preview1 (que wasmtime ne vérifie plus vraiment). Les descripteurs d'un programme WebAssembly sont à lui (la même table que pour Linux, tenue par l'hôte WASI). Chaque appel compte son travail en carburant.

### Pièges notés pour l'implémentation

- **L'ordre des verrous** : processus, puis fichiers. Une faute sur une zone de fichier tient le verrou du processus et prend celui des fichiers ; un appel système ne doit donc jamais prendre le verrou du processus en tenant celui des fichiers. `verrouiller` panique déjà sur un verrou pris (6a) : un écart se verra tout de suite.
- **Jamais de copie depuis ou vers un programme sous le verrou des fichiers**, ni sous celui du processus (règle de 6a).
- **La page d'un fichier ne devient jamais inscriptible dans une projection privée** : le drapeau du cadre, vérifié par `servir`, par `mprotect` (qui ajoute l'écriture sans changer de cadre en 6a) et par `EspaceUtilisateur::ecrire`.
- **Les références aux fichiers suivent les coupes et les fusions de zones** (voir plus haut) ; un fichier effacé mais ouvert ou projeté vit jusqu'à la dernière référence, ses pages aussi.
- **« memoire rendue »** après chaque programme : les fichiers qu'un programme laisse derrière lui restent (c'est le but), donc les programmes de test effacent ce qu'ils créent ; un `Vec` qui a grandi (les entrées de `/tmp`) est réduit (`shrink_to`) quand il se vide.
- **La carte des zones grossit** (le fichier et sa page dans chaque zone) : recalculer les commentaires « 2 Mio au plus pour 65 530 zones » de `espace_utilisateur.rs` et `memoire.rs`.
- **Les lignes attendues** : la liste de l'archive devient une arborescence ; `argv[0]` devient le chemin ; « code en place » relit le point d'entrée dans l'espace du programme, où la page n'est plus là d'avance (la faire venir d'abord, ou comparer au fichier).
- **Les tests sur l'hôte** ne vérifient que ce qui ne dépend pas du système de fichiers de l'hôte (ext4 ou tmpfs : ordre de `readdir`, `st_blocks`, trous) ni de son montage (`/dev/shm` est `noexec,nodev` et fait 64 Mio : rien d'exécutable ni de périphérique là-dedans). Le test règle lui-même RLIMIT_NOFILE à 1024 ; les cas de droits sont sautés si l'hôte les lance en root, et le sticky de `/tmp` seulement chez nous (il faut un fichier d'un autre utilisateur), d'après une condition affichée. Le test d'ETXTBSY passe par un programme qui appartient à l'utilisateur 1000 dans `archive.txt` : sinon EACCES passe avant ETXTBSY (dans `do_open`, `may_open` vient avant `get_write_access`).

---

## 5. Les commits

Dossier `06b-fichiers/`, copie de `06a-memoire/` faite dans le commit 1. Chaque commit passe `verifier.sh` ; on indique ce qu'on doit lire sur le port série.

**1. La bibliothèque des fichiers, testée sur l'hôte.** Copie de `06a-memoire/` en `06b-fichiers/`, et `fichiers/` (no_std + alloc, sans `unsafe`) : inodes, dossiers à cookies, chemins, opérations, index des pages, limites ; ses tests (cas à la main, modèle au hasard), branchés sur `make tests-hote` (avec la vérification qu'elle se compile pour le noyau sans avertissement). Le noyau ne s'en sert pas encore. *Vérification* : `make tests-hote` ; QEMU comme en 6a.

**2. Un descripteur par cadre** (choix de conception). La table `etats` du buddy devient le descripteur de 8 octets ; compteur et drapeaux ; les pages des programmes prises et lâchées ; pages anonymes et pages de fichier comptées à part. Comportement inchangé. *Vérification* : les lignes de 6a, à l'identique.

**3. Le tas rend ses pages vides.** Une liste libre et un compte par page, la liste des pages qui ont de la place, la page vide rendue. *Vérification* : la ligne du tas du démarrage dit aussi « pages vides rendues : ok » ; les lignes de 6a à l'identique.

**4. L'heure.** L'horloge CMOS, les horloges de Linux, `clock_gettime`, `clock_getres`, `gettimeofday`, `time`. *Vérification* : « [noyau] Heure (UTC) : 2026-10-25 01:23:45 » (la ligne attendue ne garde que le début) ; un programme C vérifie que l'heure est plausible, que `CLOCK_MONOTONIC` ne recule pas, que la résolution est de 1 ms.

**5. Les exécutables lus par leurs en-têtes** (`formats::elf`). La validation d'une copie des en-têtes, avec la taille du fichier ; la vérification que chaque segment est projetable. Le chargeur copie encore chaque segment, maintenant morceau par morceau, ce qui lui permettra de le lire dans des pages éparses. *Vérification* : `make tests-hote` (les tests de `formats/` passent aux en-têtes seuls, et refusent un segment non projetable) ; les lignes de 6a à l'identique.

**6. Le système de fichiers en mémoire, déballé de l'archive.** La couche commune (montages, sortes de fichiers), le tmpfs dans le noyau, `archive.sh` au format de `gen_init_cpio`, le déballage avec liens symboliques et physiques, `/dev`, l'archive rendue, les programmes lancés depuis `/bin`. Le chargeur ELF copie encore les segments, depuis les pages du fichier ; un module WebAssembly est lu dans un bloc du tas (4 Mio au plus, écrit en commentaire). *Vérification* : « [noyau] Archive deballee : N dossiers, N fichiers, N liens ; archive rendue (N Kio) », la liste de `/bin`, puis les programmes de 6a (avec `argv[0]` devenu le chemin).

**7. Les descripteurs de fichiers.** La table du processus, le fichier ouvert, la console en 0, 1 et 2 ; `openat`, `open`, `close`, `close_range`, `read`, `write`, `pread64`, `pwrite64`, `readv`, `writev` (qui vérifie maintenant tous les morceaux avant d'écrire, un point de « Reste à faire »), `lseek` (dont SEEK_DATA et SEEK_HOLE), `fstat`, `newfstatat`, `statx`, `dup`, `dup2`, `dup3`, `fcntl` (F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_SETFD, F_GETFL, F_SETFL, F_SETLK et ses voisins sans effet), `flock`, `ioctl` (les génériques), `access`, `faccessat`, `faccessat2`, `O_PATH`, `prlimit64` qui règle RLIMIT_NOFILE ; ETXTBSY. *Tests* : `linux/fichiers.c`, un programme qui affiche une ligne par vérification et tourne **aussi sur l'hôte** (dans un dossier temporaire) : créer, écrire, relire, `O_APPEND`, `O_EXCL`, `O_TRUNC`, position partagée par `dup`, `pread` qui ne bouge pas la position, les erreurs du § 1, un fichier effacé mais ouvert encore lisible. S'il devient trop gros, ce commit se coupe en deux (lire et écrire, puis `dup`, `fcntl` et le reste).

**8. L'arborescence par les appels système.** `mkdirat`, `mkdir`, `unlinkat`, `unlink`, `rmdir`, `renameat2`, `renameat`, `rename`, `linkat`, `link`, `symlinkat`, `symlink`, `readlinkat`, `readlink`, `getdents64`, `getcwd`, `chdir`, `fchdir`, `truncate`, `ftruncate`, `fsync`, `fdatasync`, `umask`, `chmod`, `fchmod`, `fchmodat`, `utimensat`. *Tests* : `fichiers.c` continue (un dossier lu par `readdir` pendant qu'on y efface, un renommage qui écrase, RENAME_EXCHANGE, les liens, les droits et le sticky de `/tmp`, `getcwd` après `chdir` par un lien, `ftruncate` qui raccourcit puis rallonge et relit des zéros) ; un petit `arbre.c` affiche l'arborescence de `/etc` (« liste un dossier »).

**9. Les zones apprennent les fichiers** (`zones/`). Le fichier ouvert et la page dans la zone, la fusion qui les respecte, la coupe qui décale, le signal de chaque zone de fichier créée ou disparue. *Tests* : cas à la main et modèle au hasard (dont les références tenues). Le noyau ne s'en sert pas encore : comportement inchangé.

**10. `mmap` de fichiers, en privé** (choix de conception : la copie à l'écriture des pages du fichier). La faute sur une zone de fichier, SIGBUS au-delà de la fin et dans un tmpfs plein, `mmap` avec un descripteur (l'ordre des vérifications de Linux, EOVERFLOW), `/dev/zero`, `MADV_DONTNEED` qui fait relire le fichier, `ftruncate` qui retire les pages projetées, dans l'ordre décrit plus haut. *Tests* : `fichiers.c` continue (les lignes « projection » du § 1 ; SIGBUS se vérifie par un programme à part qui en meurt, `linux/tests/au-dela-du-fichier.asm`, code de sortie 135, puisque les signaux ne sont pas encore délivrés) ; un fichier de 64 Mio projeté dont on ne touche qu'une page ne coûte qu'une page (`sysinfo`).

**11. Le chargeur ELF projette le fichier.** Les segments en zones du fichier, `padzero` aux deux conditions de Linux, le .bss toujours inscriptible, ETXTBSY pendant l'exécution, le nom du fichier dans les messages, `EspaceUtilisateur::ecrire` qui refuse une page de fichier. *Tests* : un programme dont le segment de données fait 8 Mio n'en a de résident que ce qu'il touche ; un programme qui écrit dans ses propres données, fait `MADV_DONTNEED`, et relit la valeur du fichier (le cas de Bun) ; les lignes de 6a à l'identique.

**12. WASI : les fichiers.** Les appels de WASI ci-dessus, le descripteur 3 pré-ouvert, la résolution « sous ». *Tests* : un second programme WebAssembly (`lecteur/`, Rust no_std comme `bonjour/`) lit `/etc/bonjour.txt`, liste `/etc`, et se voit refuser `../..` et un lien absolu (EPERM).

**13. Projet : étape 06b terminée**, après la relecture `fin-d-etape` : `CLAUDE.md`, `HISTORIQUE.md`, les pièges nouveaux dans le skill (ordre des verrous, page du fichier jamais inscriptible, références tenues pendant une copie et par les zones).

`make trace` apprend chaque nouvel appel avec son commit.

---

## 6. Risques

- **La taille des commits 1, 7 et 10.** La bibliothèque est le plus gros morceau ; s'il le faut, elle se coupe en deux (l'arborescence et les chemins, puis l'index des pages), sans changer l'ordre du reste.
- **Les différences entre l'hôte et notre noyau** : les tests n'affichent que des faits, jamais des numéros d'inode, des tailles de bloc ou un ordre de `readdir` de l'hôte.
- **SIGBUS sans signaux délivrés** : un programme qui attrape SIGBUS ne peut pas tourner chez nous avant 6f ; le cas se vérifie par un programme qui meurt, et par son code de sortie (135).
- **Le temps du déballage** sous QEMU sans accélération : quelques Mio en 6b, sans souci ; à mesurer pour les 300 Mio de 6d.
- **L'heure tirée des tics** retarde à chaque tic perdu dans une longue section sans interruptions (un `munmap` de centaines de Mio, déjà dans « Reste à faire ») ; le TSC (6e) y remédiera.

---

## 7. Ce que la relecture critique a changé dans ce plan

Relu par un relecteur indépendant contre le code de `06a-memoire/` et des sondes sur Linux 6.18 :

1. **Un commit 4 impossible à construire** : la première version déballait l'archive en pages éparses alors que `formats::elf` et `programmes.rs` veulent le fichier d'un seul tenant (et que le tas ne donne pas plus de 4 Mio d'un bloc). La lecture par en-têtes passe avant le tmpfs (commit 5).
2. **Les références des zones aux fichiers** : `Zone` est une valeur copiée, et la bibliothèque coupe et fusionne sans rien dire ; le compteur aurait été faux (fuite, ou fichier libéré encore projeté). La bibliothèque signale désormais chaque zone de fichier créée ou disparue, et la zone tient le fichier ouvert (qui garde le nom) plutôt que l'inode.
3. **« memoire rendue » aurait échoué sans raison** : les petits objets des fichiers viennent des classes du tas, qui gardaient leurs pages. Le tas les rend désormais (commit 3).
4. **Des comportements de Linux faux ou oubliés** : l'ordre de `readdir` (du plus récent au plus ancien depuis 6.14, et non l'ordre de création), SEEK_DATA et SEEK_HOLE (tmpfs donne ses trous ; ENXIO au-delà), la barre finale avec `O_CREAT` (EISDIR), l'ordre des vérifications de `mmap` et EOVERFLOW, `F_DUPFD`, `ftruncate`, `getdents64`, `link`, `rmdir`, `open` sur un lien pendant, ETXTBSY par `O_TRUNC` et `truncate`.
5. **`padzero`** : seulement si `p_memsz > p_filesz`, et le .bss toujours inscriptible.
6. **`ftruncate`** : la fin de la page partielle remise à zéro, l'ordre des opérations (pages lâchées après le vidage du TLB), SIGBUS dans un tmpfs plein.
7. **Des tests qui auraient différé de l'hôte** : ETXTBSY derrière EACCES, le sticky de `/tmp`, RLIMIT_NOFILE de l'hôte, le montage `noexec,nodev` de `/dev/shm`.
8. **Des lignes attendues qui changent** : `argv[0]` devient le chemin ; la console garde son mode et son propriétaire.
9. **La pile noyau de 16 Kio** : chemins, iovec, en-têtes de programme et liens en cours vont au tas ; résolution sans récursion.
10. **L'heure** : `clock_getres` à 1 ms, les horloges `_COARSE` et de temps processeur, le verrou et le bit NMI du CMOS, le déballage qui rend le verrou.
11. **La table des inodes** : à deux niveaux, faute de quoi elle plafonnait vers 40 000 inodes.
12. **La couche commune** (montages, sortes de fichiers ouverts) dès 6b, pour que `/proc` (6d) et les tubes (6f) ne fassent pas reprendre `namei` et les descripteurs.
13. **Deux pièges du code de 6a** : `EspaceUtilisateur::ecrire` aurait pu écrire dans un fichier ; les pages comptées d'un espace mélangeaient anonymes et fichier.
14. **Pour 6c à 6i** : `O_PATH`, `statx`, les ioctl génériques, `prlimit64` qui règle RLIMIT_NOFILE, `flock` accepté, le mtime de l'archive gardé ; pour WASI, `fd_fdstat_get`, `clock_time_get`, `fd_read` borné, EPERM pour une sortie du dossier.
