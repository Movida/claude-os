# Sous-étape 6c : les programmes dynamiques — plan détaillé

Écrit le 25/10/2026 contre le code de `06b-fichiers/` (tag `etape-06b`), `CLAUDE.md`, `HISTORIQUE.md` (sections 15 à 18, dont « Reste à faire »), le découpage de l'étape 6 (`plans/06a-memoire/plan.md`) et le plan de 6b (`plans/06b-fichiers/plan.md`). Les comportements de Linux affirmés ici ont été mesurés sur le noyau Linux 6.18 du devcontainer (glibc 2.39 d'Ubuntu 24.04), par `readelf`, `strace` et de petits programmes de sonde ; ce qui vient seulement de la lecture des sources (Linux 6.18, `fs/binfmt_elf.c`, `fs/exec.c` ; glibc 2.39, `elf/dl-load.c`, `elf/dl-map-segments.h`) est marqué « lu ». Le plan a ensuite été relu par un relecteur indépendant, contre le code et contre Linux (section 9 : ce que la relecture a changé).

---

## 1. Ce que demande un programme dynamique

**Le programme** (`bonjour-c-dynamique`, `gcc` sans `-static`, lu par `readelf`) : ELF **ET_DYN** (un PIE), point d'entrée 0x11a0, **adresses relatives** à partir de 0 ; un en-tête **PT_INTERP** qui nomme `/lib64/ld-linux-x86-64.so.2` ; quatre PT_LOAD (R, R+X, R, R+W) ; PT_DYNAMIC, PT_GNU_RELRO (une partie du segment R+W, que ld-linux rend lecture seule après les relocations), PT_GNU_STACK. Il ne dépend que de `libc.so.6`.

**`claude`** (rappel de `plans/06a-memoire/plan.md`) : ET_EXEC à 0x200000 (pas PIE), même interpréteur, cinq bibliothèques : `libc.so.6`, `libm.so.6`, `libpthread.so.0`, `libdl.so.2`, `librt.so.1` (depuis la glibc 2.34, les trois dernières sont des coquilles presque vides : tout est dans `libc.so.6`).

**Ce que fait ld-linux** (`strace` du programme, sur l'hôte) :

```
brk(NULL)
mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
access("/etc/ld.so.preload", R_OK)                        = -1 ENOENT
openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC)  = 3
fstat(3, ...) ; mmap(NULL, 16383, PROT_READ, MAP_PRIVATE, 3, 0) ; close(3)
openat(AT_FDCWD, "/lib/x86_64-linux-gnu/libc.so.6", O_RDONLY|O_CLOEXEC) = 3
read(3, ..., 832) ; pread64(3, ..., 784, 64) ; fstat(3, ...)
mmap(NULL, 2174352, PROT_READ, MAP_PRIVATE|MAP_DENYWRITE, 3, 0)          (toute l'étendue)
mmap(base+0x28000, 1609728, PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, 0x28000)
mmap(base+0x1b1000, 323584, PROT_READ, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, 0x1b1000)
mmap(base+0x200000, 24576, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, 0x1ff000)
mmap(base+0x206000, 52624, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0)   (le .bss)
close(3)
mmap(NULL, 12288, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)   (TLS et descripteur du fil)
arch_prctl(ARCH_SET_FS, ...) ; set_tid_address ; set_robust_list ; rseq
mprotect(libc RELRO, 16384, PROT_READ) ; mprotect(programme RELRO, 4096, PROT_READ) ; mprotect(ld-linux RELRO, 8192, PROT_READ)
prlimit64(0, RLIMIT_STACK, NULL, ...) ; munmap(cache)
... puis le programme : fstat(1), getrandom, brk, write, exit_group
```

Tout cela existe déjà depuis 6b : projections privées de fichiers à des décalages différents, MAP_FIXED par-dessus une zone de fichier (6a, tout ou rien), `mprotect` d'une partie d'une zone dont des pages ont été copiées, `MAP_DENYWRITE` accepté et ignoré (Linux l'ignore depuis 5.15). **Le noyau n'a à charger que deux fichiers : le programme et son interpréteur.** Ce sont ld-linux et la glibc qui font le reste, par les appels système.

**Sans `/etc/ld.so.cache`** (`ld.so --inhibit-cache`, mesuré) : ld-linux essaie pour chaque bibliothèque les dossiers `glibc-hwcaps/x86-64-v3/` puis `x86-64-v2/` (selon CPUID) avant `/lib/x86_64-linux-gnu/`, avec un `newfstatat` du dossier à chaque échec. Ça marche aussi, plus lentement.

**Mesuré sous Linux 6.18** (`execve` d'un programme construit avec `-Wl,--dynamic-linker=…`), à reproduire en messages du noyau :

| Interpréteur | Linux |
|---|---|
| absent | ENOENT (la célèbre erreur « No such file or directory » pour un programme qui existe) |
| fichier de 8 octets, pas ELF | EIO (la lecture de l'en-tête est trop courte) |
| fichier de 200 octets, pas ELF ; un `.o` (ET_REL, sans en-têtes de programme) | ELIBBAD |
| un dossier | EACCES |
| PT_INTERP qui sort du fichier | EIO (lecture trop courte) |
| PT_INTERP avec un zéro au milieu (`/lib64/ld-linux-x86-64.so.2\0XXX`) | accepté : Linux prend le préfixe |
| interpréteur aux en-têtes valides mais ni ET_EXEC ni ET_DYN (ET_CORE), ou tronqué (segments après la fin) | `execve` réussit, puis le processus est tué par SIGSEGV : l'échec vient après le point de non-retour (`begin_new_exec`) |
| interpréteur ET_EXEC statique à 0x400000 pour un programme ET_EXEC à 0x400000 | Linux projette l'interpréteur par-dessus le programme (MAP_FIXED) et l'exécute |
| `libc.so.6` copiée, sans le droit d'exécution | EACCES |
| un ET_EXEC statique | accepté (Linux prend un interpréteur ET_EXEC ou ET_DYN) |
| `libc.so.6` copiée (ET_DYN, qui a elle-même un PT_INTERP) | accepté, le PT_INTERP de l'interpréteur est ignoré (puis le programme fait SIGSEGV : ce n'est pas un éditeur de liens) |

**La disposition de Linux sans ASLR** (lu dans `load_elf_binary` de 6.18 ; `setarch -R` est refusé dans le conteneur, on ne peut pas la mesurer directement) :
- un ET_DYN **avec** interpréteur (un PIE ordinaire) est placé à `ELF_ET_DYN_BASE` = `DEFAULT_MAP_WINDOW / 3 * 2` = 0x555555554aaa (lu : `arch/x86/include/asm/elf.h` et `page_64_types.h` de v6.18 ; `DEFAULT_MAP_WINDOW` est notre `ADRESSE_MAX`, 0x7ffffffff000), arrondi à son plus grand `p_align` (une page au moins), soit **0x555555554000** ;
- un ET_DYN **sans** interpréteur (un `gcc -static-pie`, ou ld-linux lancé directement : `ld.so ./programme`) est placé comme une projection ordinaire, du haut vers le bas sous la base des projections ; son tas (`brk`) est alors déplacé à `ELF_ET_DYN_BASE` arrondi à la page supérieure, **0x555555555000**, pour ne pas buter contre la pile (lu dans `fs/binfmt_elf.c` de v6.18, lignes 1323 à 1330 : `if (!IS_ENABLED(CONFIG_COMPAT_BRK) && IS_ENABLED(CONFIG_ARCH_HAS_ELF_RANDOMIZE) && elf_ex->e_type == ET_DYN && !interpreter) elf_brk = ELF_ET_DYN_BASE;`, **sans condition sur l'ASLR**, qui n'intervient qu'après, ligne 1332 ; `CONFIG_COMPAT_BRK` est désactivé ici, mesuré. Avec l'ASLR, `brk(NULL)` de ld-linux lancé directement rend 0x5555820a7000, mesuré : `ELF_ET_DYN_BASE` plus l'aléa du tas) ;
- l'interpréteur est placé comme une projection ordinaire, sous la base des projections ;
- chaque image est d'abord réservée d'un bloc (`total_mapping_size`), puis ses segments y sont projetés ; les trous entre segments sont rendus.

---

## 2. En bref

Aujourd'hui (6b), le noyau refuse tout ET_DYN et tout PT_INTERP, et exécute les fichiers de `/bin` dans l'ordre de l'archive, sans arguments.

6c lui apprend :

- **Les ET_DYN** : un exécutable sans adresse fixe, placé par le noyau (une « base » ajoutée à chaque adresse), avec AT_PHDR et AT_ENTRY décalés. D'abord les `gcc -static-pie`, qui se relogent eux-mêmes.
- **PT_INTERP** : le noyau charge aussi l'interpréteur nommé par le programme (ld-linux), lui donne la main, et lui dit où est le programme (AT_PHDR, AT_ENTRY) et où il est lui-même (AT_BASE). ld-linux trouve et projette la glibc partagée.
- **La glibc partagée de la machine** dans l'archive : ld-linux, `libc.so.6` et les quatre autres bibliothèques de `claude`, aux chemins d'Ubuntu (`/usr` fusionné), avec un vrai `/etc/ld.so.cache` fabriqué par `ldconfig`. Copiées à la construction, **jamais commitées**.
- **Le lanceur** : `/etc/demarrage` dit quoi lancer, avec quels arguments et quel environnement, dans quel ordre (le noyau joue le rôle d'`init` jusqu'à `fork` et `execve`, en 6k). C'est ce qu'il faudra en 6d pour `claude --version`.
- **`dlopen`** et le TLS des bibliothèques, par un petit programme qui charge une bibliothèque à nous.

Jalon : `bonjour-c-dynamique` (gcc sans `-static`) affiche les mêmes lignes que `bonjour-c` ; `make trace` montre la même suite d'appels que `strace` sur l'hôte ; un programme lié aux cinq bibliothèques de `claude` fait `dlopen` d'une bibliothèque à lui.

---

## 3. Les points à challenger : verdicts

| Point | Verdict | Pourquoi |
|---|---|---|
| Qui charge les bibliothèques : le noyau, ou ld-linux | **ld-linux** (Linux) | Le noyau ne charge que le programme et son interpréteur. Les bibliothèques, leurs relocations, leurs symboles versionnés, `dlopen` sont l'affaire de l'espace utilisateur ; le noyau n'a qu'à fournir des projections de fichiers justes (6b). Un éditeur de liens dans le noyau serait plus de code privilégié pour rien. |
| D'où vient la glibc : celle de la machine, une glibc construite par nous, ou musl | **Celle de la machine** (Ubuntu 24.04, glibc 2.39), copiée dans l'archive à chaque construction | C'est celle que demande `claude` (GLIBC_2.17 au plus) et contre laquelle `gcc` lie nos programmes. Construire la glibc prend une heure et n'apprend rien sur le noyau ; musl ne ferait pas tourner `claude`. La glibc est LGPL ; elle n'est jamais commitée, seulement copiée dans `programmes.cpio` (ignoré par git). **À confirmer par David** : c'est un binaire que nous n'avons pas écrit, exécuté dans notre noyau (mais déjà installé et exécuté par chaque programme de la machine ; rien n'est téléchargé). |
| `/etc/ld.so.cache` : aucun, ou fabriqué | **Fabriqué par `ldconfig -r`** sur un dossier de préparation (mesuré : marche sans root), avec notre `/etc/ld.so.conf` | C'est ce qu'a un vrai système, et ce que lit `claude` (sa trace l'ouvre). Sans cache, ld-linux sonde les dossiers `glibc-hwcaps` à chaque bibliothèque (mesuré), ce qui marche aussi mais n'est pas le cas réel. Le format du cache dépend de la version de la glibc : il est fabriqué par l'`ldconfig` de la même glibc que les bibliothèques copiées. |
| Les chemins | **Ceux d'Ubuntu, `/usr` fusionné** : les fichiers dans `/usr/lib/x86_64-linux-gnu/`, `/lib → usr/lib`, `/lib64 → usr/lib64`, `/usr/lib64/ld-linux-x86-64.so.2 → ../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2` | Le PT_INTERP des programmes et le cache nomment ces chemins. La résolution de l'interpréteur passe ainsi par deux liens symboliques : notre `namei` de 6b s'en charge. |
| L'adresse d'un PIE | **`ELF_ET_DYN_BASE` = 0x555555554000**, sans aléa | Linux sans ASLR ; c'est l'adresse que tout développeur reconnaît dans GDB. L'aléa vient en 6m, au seul endroit où la disposition est calculée (`memoire::disposition`). |
| Un ET_DYN sans interpréteur (static-pie, ld-linux lancé directement) | **Placé comme une projection, et son tas déplacé à `ELF_ET_DYN_BASE`, arrondi au-dessus : 0x555555555000** (Linux 6.18, `binfmt_elf.c:1323-1330`) | Sinon le tas, juste au-dessus d'une image placée en haut, buterait vite contre la pile. |
| `p_align` | **Respecté là où Linux le respecte** : le PIE (base arrondie sous `ELF_ET_DYN_BASE`) et l'ET_DYN sans interpréteur (« Honor PT_LOAD alignment for static PIE ») ; pas pour l'interpréteur (lu dans v6.18 : `load_elf_interp`, lignes 645 à 720, n'appelle pas `maximum_alignment` ; sa première projection est une simple suggestion d'adresse, la première `p_vaddr` de l'interpréteur si le programme est un ET_EXEC, 0 sinon, que la recherche de place suit si elle est libre) ; ignoré pour un ET_EXEC. Le plus grand `p_align` des PT_LOAD qui est une puissance de deux. | La justesse n'en dépend pas : les décalages internes sont relatifs à la base, seule compte la congruence modulo la page (déjà vérifiée). L'alignement sert aux grandes pages et aux ABI à pages de 64 Kio. Un alignement absurde fait échouer le placement (ENOMEM), sans plafond arbitraire. |
| Réserver l'image d'un bloc, puis y projeter les segments | **Oui** : chercher une place libre pour toute l'étendue, puis y poser chaque segment, sans rien dans les trous | Deux segments d'une image doivent garder leur écart exact ; les placer un par un pourrait en glisser un ailleurs. C'est le `total_mapping_size` de Linux. |
| L'interpréteur peut-il être un ET_EXEC, ou avoir son propre PT_INTERP | **ET_EXEC ou ET_DYN, son PT_INTERP ignoré** (mesuré) | Comme Linux. Rien de dangereux : l'interpréteur est un programme ordinaire, avec ses propres droits. |
| ETXTBSY pour l'interpréteur | **Pendant son chargement seulement** (lu : `exe_file_allow_write_access(interpreter)` à la fin de `load_elf_binary` ; mesuré par le relecteur) | Seul le programme lui-même reste protégé tant qu'il tourne (6b). Les bibliothèques projetées par ld-linux ne le sont pas (MAP_DENYWRITE ignoré). |
| Les erreurs de l'interpréteur | **Celles de Linux, en messages** : ENOENT, EACCES (pas le droit, ou un dossier), EIO (en-tête de moins de 64 octets, ou PT_INTERP hors du fichier), ELIBBAD (pas ELF, mauvaise machine, pas d'en-têtes de programme, table des en-têtes coupée : mesuré avec les 200 premiers octets de ld-linux) ; PT_INTERP de moins de 2 ou plus de 4096 octets, ou sans zéro final : ENOEXEC ; un zéro au milieu : le préfixe, comme Linux. **Des écarts voulus**, écrits en commentaire : l'interpréteur passe par les mêmes vérifications que le programme (`lire_entetes`), alors que `load_elf_interp` ne vérifie que le type, la machine et les débordements. Sont donc refusés avant de rien charger : un interpréteur ni ET_EXEC ni ET_DYN, un segment hors du fichier (Linux : SIGSEGV après le point de non-retour), un point d'entrée hors d'un segment exécutable, un segment W+X, des segments non croissants ou qui partagent une page, une image qui chevauche celle du programme (Linux la pose par-dessus). Le PT_GNU_STACK de l'interpréteur est ignoré, comme chez Linux (seul celui du programme compte). | Il n'y a pas encore d'`execve` : le noyau affiche l'erreur avec le nom du programme, et passe au suivant. En 6k, ce qui vient avant le point de non-retour deviendra le code d'erreur d'`execve` ; chez Linux, un échec dans l'interpréteur vient après et tue le processus. Nous vérifions tout avant : plus simple et plus sûr. |
| Le lancement : tous les fichiers de `/bin`, une liste dans le noyau, la ligne de commande du noyau, ou un fichier de l'archive | **Un fichier de l'archive, `/etc/demarrage`** : une commande par ligne, comme un petit `inittab` | Sans `fork` ni `execve` (6k), un `/init` ne peut lancer personne : le noyau joue ce rôle, et le dit. La ligne de commande du noyau (le `init=` de Linux) ne sait lancer qu'un programme, et notre chargeur n'en a pas encore ; un fichier se change sans reconstruire le noyau, et chaque archive a le sien (`make`, `tests-qemu`, `trace`). En 6k, il sera remplacé par un vrai `/init` qui lance un shell. |
| Le format d'une ligne | **Un sous-ensemble strict de `sh`** : des mots séparés par des espaces, des guillemets simples (tout littéral) ou doubles (sans `$` ni `\`, refusés) pour un mot qui en contient, `#` pour un commentaire ; des `NOM=valeur` en tête ajoutent à l'environnement ou **remplacent** une variable du noyau (`HOME`, `TERM`), comme le shell ; `--dir=CHEMIN` en tête donne un dossier pré-ouvert à un programme WebAssembly (comme `wasmtime --dir`) ; **le programme par son chemin absolu**, sans recherche dans `PATH` (comme `execve`, pas `execvp` : le noyau n'a pas de `PATH`) | De quoi écrire `claude --version` (6d) et `DISABLE_AUTOUPDATER=1 claude -p "bonjour"` (6i) sans inventer plus tard une autre syntaxe. Lu par une petite fonction de `formats/`, testée sur l'hôte. Tout ce qu'elle accepte, `sh` le lit de la même façon, sauf `--dir=` (la seule entorse, écrite) : en 6k, le même fichier pourra être lancé par un vrai shell, comme un `/etc/rc`. Le choix des dossiers de WASI était promis par 6b pour le lanceur. |
| Les W+X | **Toujours refusés** | Ni ld-linux, ni la glibc, ni `claude` n'en ont (lu par `readelf`). Linux les accepte ; ce n'est pas le moment d'ouvrir cette porte. |
| Le vDSO | **Pas en 6c** (6m) | Sans AT_SYSINFO_EHDR, la glibc fait de vrais appels pour `clock_gettime` (mesuré en 6b avec la glibc statique : c'est le même code). |
| `/proc/self/exe` | **Pas en 6c** (6d) | ld-linux ne le lit que pour `$ORIGIN` dans un RPATH ; nos programmes n'en ont pas, notre bibliothèque de test est trouvée par le cache. |

---

## 4. Conception

### `formats::elf` apprend les ET_DYN (no_std, sans `unsafe`, testé sur l'hôte)

- `lire_entete` accepte ET_DYN ; l'`Entete` dit son type.
- `lire_entetes` ne vérifie plus les adresses absolues d'un ET_DYN : elle vérifie la **disposition relative** (segments croissants, sans page commune, congruents modulo la page, jamais W+X, dans le fichier, étendue sans débordement), puis le noyau choisit une base et appelle **`placer(base, permises)`**, qui vérifie que l'image décalée tient dans les adresses permises (sans débordement : une base est un `u64` donné par le noyau, mais l'étendue vient du fichier). Pour un ET_EXEC, la base est 0, comme aujourd'hui.
- **PT_INTERP** : le premier (comme Linux), sa position et sa longueur dans le fichier vérifiées (2 à 4096 octets, dans le fichier). Le noyau lit le chemin dans un bloc du tas, et `formats::elf::chemin_interpreteur` vérifie le zéro final (ENOEXEC sans lui) et garde le préfixe jusqu'au premier zéro, comme Linux.
- `alignement()` : le plus grand `p_align` des PT_LOAD qui est une puissance de deux (`maximum_alignment`).
- `etendue()` : de la première page du premier segment à la fin de la dernière page du dernier (le `total_mapping_size`).
- AT_PHDR, AT_ENTRY et la fin du dernier segment deviennent relatifs à la base.

*Tests* : sur l'hôte, de vrais fichiers acceptés (`bonjour-c-pie`, `bonjour-c-dynamique`, et ld-linux et `libc.so.6` **lus dans `/usr/lib/x86_64-linux-gnu/` au moment du test**, jamais copiés dans le dépôt) ; des variantes abîmées refusées (PT_INTERP sans zéro final, de 1 octet, de 5000, hors du fichier ; étendue qui déborde avec une base ; alignement qui n'est pas une puissance de deux, ignoré). Le fuzzing de l'étape 5 apprend les ET_DYN et les bases.

### Le placement

Une seule fonction de placement pour `mmap` et le chargeur (le `get_unmapped_area` de Linux : `Zones::trou`, dans la bibliothèque `zones/`), qui apprend un **alignement**, avec ses cas à la main et le modèle au hasard de `zones/` : trouver, du haut vers le bas sous la base des projections, une place libre de la taille demandée, à une adresse multiple de l'alignement. Le chargeur s'en sert pour un ET_DYN sans interpréteur et pour l'interpréteur ; un PIE avec interpréteur va à `ELF_ET_DYN_BASE` (arrondi à son alignement), en MAP_FIXED_NOREPLACE. `ELF_ET_DYN_BASE` est calculé dans `memoire::disposition`, avec le reste.

### Le chargeur

`chargeur_elf::charger` devient `charger_image(espace, executable, fichier, base)` (une image : le programme, ou l'interpréteur), appelée une ou deux fois. Puis :
- le **tas** à la page qui suit la fin du programme (base comprise), ou à `ELF_ET_DYN_BASE` pour un ET_DYN sans interpréteur ;
- le **vecteur auxiliaire** : AT_PHDR (base + adresse des en-têtes), AT_ENTRY (base + point d'entrée du programme), AT_BASE (base de l'interpréteur, 0 sans lui) ;
- le **point d'entrée** : celui de l'interpréteur s'il y en a un, sinon celui du programme.

L'interpréteur : résolu depuis la racine et le dossier courant du processus (relatif ou absolu, liens suivis), droit d'exécuter (EACCES), protégé contre l'écriture le temps du chargement, lu par ses en-têtes comme un programme (EIO s'il est trop court, ELIBBAD s'il n'est pas ELF, pas pour x86_64, ni ET_EXEC ni ET_DYN), son propre PT_INTERP ignoré. Chaque zone de l'interpréteur tient son fichier ouvert, comme celles du programme : ses pages sont celles du cache de 6b, partagées par tous les programmes dynamiques. Les messages d'un programme arrêté nomment déjà le fichier de la zone : une faute dans la glibc dira « dans libc.so.6[...] ».

« Code en place » (6b) vérifie le point d'entrée du programme ; avec un interpréteur, aussi celui de l'interpréteur.

### Le lanceur

`programmes::demarrer` ne parcourt plus `/bin` : après le déballage, il lit `/etc/demarrage` (absent : un message, et le noyau s'arrête comme aujourd'hui à la fin des programmes ; Linux, lui, panique « No working init found »). Chaque ligne, lue par `formats::commande` (mots, guillemets, commentaires, `NOM=valeur` et `--dir=` en tête), donne un chemin absolu, résolu comme celui d'`execve` (sans `PATH`), `argv` (le premier mot est `argv[0]`, tel qu'écrit, comme le fait un shell), et l'environnement (celui du noyau, `HOME` et `TERM`, remplacés ou complétés par la ligne). AT_EXECFN reste le chemin donné. Les chemins des messages restent le nom de base. Une ligne invalide (guillemet non fermé, `$` ou `\` entre guillemets doubles, `--dir=` sur un programme Linux, dossier de `--dir=` absent ou interdit) est refusée avec son numéro, les autres continuent. Le dossier courant reste « / » (non inscriptible pour l'utilisateur 1000 : à revoir en 6i, où `claude` écrit dans son dossier courant).

Les limites sont celles de Linux, pas un chiffre à nous : chaque chaîne au plus MAX_ARG_STRLEN (128 Kio), et chaînes plus tableaux de pointeurs au plus un quart de la pile (`PLACE_ARGUMENTS`), E2BIG au-delà. Les tables de `pile.rs` (aujourd'hui des tableaux fixes de 32 arguments et 32 variables sur la pile noyau de 16 Kio) passent dans des `Vec` du tas, pris par `try_reserve`.

**Le fichier du dépôt ne garde que ce que reprendront 6d et 6i** ; les lignes volontairement fausses et `lecteur.wasm` sans dossier vont dans le `demarrage` de `tests.cpio`. **Les secrets n'y entreront jamais** : en 6i, le jeton de l'abonnement ira dans un fichier fabriqué par le Makefile à partir d'un fichier non commité, comme le `demarrage` de `tests.cpio`.

Pour un programme WebAssembly :
- **`--dir=CHEMIN`** remplace le « / » pré-ouvert de 6b, aujourd'hui en dur (`PREOUVERT = 3`, `preouvert: bool`, le nom « / », `wasi.rs:135-148` et `505-533`) : une table des dossiers pré-ouverts (descripteur, nom donné, ouvert ou fermé), les descripteurs 3, 4… dans l'ordre des options, comme wasmtime. L'ouverture vérifie le droit de traverser pour l'utilisateur 1000 (`ouvrir_inode` ne vérifie rien). Sans option, aucun dossier, comme `wasmtime` sans `--dir`. Les programmes WebAssembly de l'archive reçoivent `--dir=/` et gardent leur comportement.
- **Les arguments et l'environnement** de la ligne lui parviennent : `args_sizes_get`, `args_get`, `environ_sizes_get`, `environ_get` (wasi.rs n'en a aucun aujourd'hui : ils seraient perdus sans un mot, et un module `wasm32-wasip1` avec la bibliothèque standard de Rust serait refusé pour import inconnu).

### L'archive

`archive.txt` gagne les fichiers de la glibc et du lanceur. **Les nouveaux fichiers de `/etc` sont écrits avant `bonjour.txt`** : le tmpfs liste un dossier du plus récent au plus ancien (6b), ils sortent donc en fin de la liste que lit `lecteur.wasm`, et sa ligne attendue reste une sous-chaîne.
```
file  /etc/demarrage    racine/etc/demarrage 644 0 0          (commit 2)
file  /etc/ld.so.conf   racine/etc/ld.so.conf 644 0 0         (commit 4)
file  /etc/ld.so.cache  glibc/ld.so.cache 644 0 0             (commit 4)
dir   /usr 755 0 0
dir   /usr/lib 755 0 0
dir   /usr/lib/x86_64-linux-gnu 755 0 0
file  /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2  glibc/ld-linux-x86-64.so.2 755 0 0
file  /usr/lib/x86_64-linux-gnu/libc.so.6             glibc/libc.so.6 755 0 0
...   (libm.so.6, libpthread.so.0, libdl.so.2, librt.so.1, au commit 5 ; libessai.so dans /usr/local/lib)
dir   /usr/lib64 755 0 0
slink /usr/lib64/ld-linux-x86-64.so.2  ../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 777 0 0
slink /lib    usr/lib 777 0 0
slink /lib64  usr/lib64 777 0 0
```
`/etc/ld.so.conf`, dans l'ordre de celui de l'hôte (mesuré : le cache garde les chemins dans cet ordre, et c'est ainsi qu'il donne `/lib/x86_64-linux-gnu/libc.so.6` comme sur l'hôte) :
```
/usr/local/lib          (à partir du commit 5 : ldconfig avertit pour un dossier absent)
/lib/x86_64-linux-gnu
/usr/lib/x86_64-linux-gnu
```
Le Makefile copie les bibliothèques de la machine dans `glibc/`, en vérifiant qu'elles sont de la même glibc que celle qui lie nos programmes, puis fabrique le cache par `/sbin/ldconfig -r <racine de préparation> -C /etc/ld.so.cache -f /etc/ld.so.conf` (chemin complet : `/sbin` n'est pas toujours dans le `PATH`, ni dans celui de la CI). `glibc/` et la racine de préparation entrent dans `.gitignore` (ce n'est pas le cas aujourd'hui). Les fichiers de l'hôte sont des dépendances de la copie (sinon une mise à jour de la glibc par `apt` laisserait l'ancienne dans l'archive), et `racine/etc/demarrage` une dépendance de `programmes.cpio`. Rien d'attendu n'affiche la version de la glibc ni une adresse qui en dépende : la CI (une autre machine Ubuntu 24.04) peut en avoir une révision voisine.

**L'archive des tests** (`tests.cpio`, fabriquée en ligne par le Makefile) reçoit un `dir /etc` et son `/etc/demarrage`, écrit d'après `TESTS_LINUX` (commit 2), puis la glibc, le cache et les liens de `/usr` fusionné (commit 4, pour les programmes au mauvais interpréteur et la faute dans la glibc).

---

## 5. Les commits

Dossier `06c-dynamique/`, copie de `06b-fichiers/` faite dans le commit 1. Chaque commit passe `verifier.sh` ; on indique ce qu'on doit lire sur le port série, et les lignes attendues qui changent.

**1. Les exécutables ET_DYN et PT_INTERP, lus par `formats::elf`.** Copie de `06b-fichiers/` en `06c-dynamique/`. ET_DYN accepté, disposition relative, `placer`, PT_INTERP (le préfixe jusqu'au premier zéro), `alignement`, `etendue` (§ 4). L'erreur « tronqué » se dédouble : l'en-tête de 64 octets (EIO pour un interpréteur) et la table des en-têtes (ELIBBAD). *Tests* : les variantes abîmées ; les vrais fichiers (`bonjour-c-pie`, `bonjour-c-dynamique`, ld-linux et `libc.so.6` de l'hôte) vérifiés par des **propriétés** (ET_DYN, un PT_INTERP qui nomme ld-linux pour le programme et pour `libc.so.6`, aucun pour ld-linux, étendue non nulle et alignée, point d'entrée dans un segment exécutable), jamais par des valeurs exactes, qui changent d'une révision de la glibc à l'autre (la CI peut en avoir une autre) ; et un test de mutations déterministe (une graine fixe, des milliers de vrais ET_DYN abîmés) dont le contrôle **recalcule les bornes depuis les octets bruts des en-têtes**, sans passer par `placer` : sinon il vérifierait la fonction par elle-même. Le fuzzing de l'étape 5 n'avait pas été commité ; celui-ci l'est. Le noyau refuse encore, avec ses propres messages : « ELF ET_DYN : pas encore pris en charge » et « programme dynamique (PT_INTERP /lib64/ld-linux-x86-64.so.2) : pas encore pris en charge ». *Vérification* : `make tests-hote` ; QEMU comme en 6b, sauf la ligne `et-dyn` de `tests-attendu.txt`, au nouveau message.

**2. Le lanceur : `/etc/demarrage`** (choix de conception). `formats::commande` et ses tests (dont : tout ce qu'elle accepte, `sh -c` le découpe de la même façon, vérifié sur l'hôte) ; `programmes::demarrer` lit le fichier ; arguments et environnement par ligne, aux limites de Linux, dans des `Vec` du tas ; côté WebAssembly, la table des dossiers pré-ouverts (`--dir=`) et `args_get`, `environ_get` et leurs `_sizes_get` ; `tests.cpio` reçoit `dir /etc` et son propre `demarrage`. `pile.asm` apprend à afficher tous ses arguments et son environnement ; `lecteur` affiche son `argv`. *Vérification* : « [noyau] Lancement : /etc/demarrage, N commandes » remplace « Programmes de /bin » et sa liste (les lignes de tailles de `bonjour.wasm` et `bonjour-asm` disparaissent d'`attendu.txt`) ; le bilan du déballage compte un fichier de plus ; `pile` lancé avec deux arguments, dont un entre guillemets simples, et `HOME` remplacé (`argc = 3`, ses lignes `argv[1]`, `argv[2]`, et un seul `HOME`) ; `bonjour.wasm` et `lecteur.wasm` reçoivent `--dir=/` et gardent leurs lignes, `lecteur` reçoit aussi un argument et l'affiche. Dans `tests.cpio` : `lecteur.wasm` sans `--dir`, qui dit n'avoir aucun dossier pré-ouvert ; une ligne au guillemet non fermé et une ligne `--dir=` devant un programme Linux, refusées avec leur numéro pendant que les suivantes tournent.

**3. Les exécutables ET_DYN placés par le noyau.** Le placement aligné dans `Zones::trou`, `ELF_ET_DYN_BASE` dans la disposition, la réservation de l'étendue, AT_PHDR et AT_ENTRY décalés, AT_ENTRY séparé du RIP de départ, le tas d'un ET_DYN sans interpréteur à `ELF_ET_DYN_BASE` (la ligne de Linux 6.18 citée en commentaire). Le message du noyau dit le type (« programme Linux (ELF ET_EXEC) » : la ligne attendue de `bonjour-asm` et des autres change). `bonjour.c` apprend à se distinguer : il affiche AT_BASE (nul ou non), si AT_ENTRY est son propre `_start`, une ligne de fin, et rend 1 si `printf` ou `fflush` échoue ; sans cela, ses lignes attendues, identiques pour ses quatre variantes et sans ancrage, passeraient dès qu'une seule tournerait. *Vérification* : `bonjour-c-pie` (`gcc -static-pie`, qui se reloge lui-même) affiche ses lignes et sa ligne de fin ; le noyau vérifie lui-même son placement (« base = base des projections - etendue : ok » ; l'adresse n'est pas dans les lignes attendues, elle dépend de la taille de `libc.a`) et son tas à 0x555555555000 ; `et-dyn` de `tests-qemu` (`ld -pie --no-dynamic-linker`, sans relocations) tourne désormais et sort avec 42 (nouvelle ligne attendue) ; le bilan du déballage compte un fichier de plus ; `memoire` et `claude-version` inchangés.

**4. PT_INTERP : le noyau charge ld-linux** (choix de conception : le noyau ne charge que le programme et son interpréteur). L'interpréteur résolu (un `Depart` explicite, avec l'identité du programme), vérifié, placé, protégé le temps du chargement ; AT_BASE ; le point d'entrée ; ld-linux, `libc.so.6`, les liens de `/usr` fusionné, `ld.so.conf` et le cache dans les deux archives. *Vérification* : `bonjour-c-dynamique` affiche ses lignes, AT_BASE non nul, et sa ligne de fin (« [noyau] bonjour-c-dynam : programme Linux (ELF ET_DYN) a 0x555555554000, interpreteur /lib64/ld-linux-x86-64.so.2 » : `NomCourt` garde 15 octets ; la base de l'interpréteur est vérifiée par le noyau, pas écrite dans les lignes attendues, elle dépend de la révision de ld-linux) ; la ligne `/lib64/ld-linux-x86-64.so.2 /bin/bonjour-c-dynamique` (ld-linux lancé directement : un ET_DYN sans interpréteur, qui projette lui-même le programme) affiche AT_BASE nul et la même ligne de fin ; le bilan du déballage (quatre dossiers, quatre fichiers, trois liens de plus) ; `make trace` montre `bonjour-c-dynam` à côté de `strace` sur l'hôte (son motif `sed` apprend ce nom, et son `timeout 5` en dur devient `$(DUREE)` : l'archive a 3,4 Mo de plus à lire) : mêmes appels dans le même ordre, adresses différentes, et une projection du cache plus petite (environ 600 octets pour nos sept bibliothèques, 16 Kio sur l'hôte). `make tests-qemu` gagne des programmes au mauvais interpréteur, chacun refusé avec son message pendant que les suivants tournent : absent (ENOENT), dossier (EACCES), sans droit d'exécution (EACCES), pas ELF (ELIBBAD), en-tête de moins de 64 octets (EIO), table coupée (ELIBBAD), ni ET_EXEC ni ET_DYN (refusé, écart voulu), qui chevauche le programme (refusé, écart voulu). Les plus simples sont liés par `gcc -Wl,--dynamic-linker=…` ; ceux dont l'en-tête est faux (PT_INTERP sans zéro final, hors du fichier) sont écrits à la main en `nasm -f bin`, un ELF octet par octet, comme les programmes fautifs de l'étape 5. Celui qui doit **tourner** (un zéro au milieu du PT_INTERP) porte en plus une section dynamique minimale (DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT, DT_NULL) : mesuré, ld-linux 2.39 fait SIGSEGV sur un programme sans elle, ou avec DT_NULL seul.

**5. Les bibliothèques de `claude`, et `dlopen`.** `libm.so.6`, `libpthread.so.0`, `libdl.so.2`, `librt.so.1` dans l'archive ; une bibliothèque à nous, `linux/essai.c` → `libessai.so` dans `/usr/local/lib` (listé par `ld.so.conf`, trouvé par le cache), avec un constructeur, un destructeur et une variable `__thread` ; `linux/dynamique.c` (`_GNU_SOURCE`, pour `dladdr`), lié aux cinq bibliothèques de `claude` par **`-Wl,--no-as-needed -lm -l:libpthread.so.0 -l:libdl.so.2 -l:librt.so.1`** (mesuré : depuis la glibc 2.34, `-lpthread -ldl -lrt` ne trouvent que des `.a` vides et ne donnent aucun NEEDED), vérifie ligne par ligne : ses cinq NEEDED chargés, AT_BASE non nul et AT_ENTRY égal à son `_start`, `cos` de la libm sur un `volatile double` (mesuré : `gcc -O2` calcule `cos(0)` à la compilation, même d'une variable locale), `dlopen("libessai.so")` puis `dlsym`, le constructeur passé avant, la variable `__thread` à sa valeur initiale (le TLS dynamique, `__tls_get_addr`), `dladdr` qui nomme un fichier `libessai.so` (le chemin complet seulement chez nous : sur l'hôte, c'est celui de `LD_LIBRARY_PATH`), `dlopen` d'une bibliothèque absente qui échoue, `dlclose` qui appelle le destructeur. Il tourne **aussi sur l'hôte** (`make tests-hote`, avec `LD_LIBRARY_PATH` pour `libessai.so`). Un programme fautif de `tests-qemu` appelle `strlen` sur un pointeur nul (passé par une variable `volatile`, sinon `-Werror=nonnull` refuse de compiler) et meurt avec « dans libc.so.6[...] », SIGSEGV, code 139. Le budget de temps d'un programme (1 s, `BUDGET_TICS`) est mesuré pour `dynamique` avec qemu64 et `-cpu max` avant d'écrire les lignes attendues ; s'il ne suffit pas, il devient un réglage de la ligne du lanceur (l'équivalent de RLIMIT_CPU, dont 6d aura besoin de toute façon). *Vérification* : « Programme dynamique : ok. » sur 128 Mio ; « memoire rendue : ok » après chacun ; le bilan du déballage.

**6. Projet : étape 06c terminée**, après la relecture `fin-d-etape` : `CLAUDE.md`, `HISTORIQUE.md`, les pièges nouveaux dans le skill.

`make trace` apprend chaque nouvel appel avec son commit. Aucun n'est prévu : `strace` d'un programme lié aux cinq bibliothèques qui fait `dlopen` d'une bibliothèque au `__thread` de 100 Ko, `dlsym`, `dladdr`, `dlopen` d'une absente et `dlclose` (mesuré par le relecteur) n'appelle que ce que 6b sait déjà faire ; ni `mremap` ni `madvise`. Un static-pie lit `/proc/self/exe` (ENOENT jusqu'en 6d, comme en 6b).

---

## 6. Pièges notés pour l'implémentation

- **Une base vient du noyau, une étendue du fichier** : chaque addition avec une base est vérifiée (`checked_add`), dans la bibliothèque, même si le noyau ne choisit que des bases raisonnables : un fichier piégé donne l'étendue.
- **AT_ENTRY et le RIP de départ** : `Programme.entree` sert aujourd'hui aux deux ; ils se séparent (le point d'entrée du programme pour AT_ENTRY, celui de l'interpréteur pour RIP).
- **Le chemin de l'interpréteur est dans le fichier, hors de la table des en-têtes** : il se lit dans un bloc du tas (jusqu'à 4 Kio, pas sur la pile noyau de 16 Kio), et se vérifie sur la copie.
- **Les verrous** : poser une zone de fichier (`zones.inserer(.., &mut memoire::references)`) et le `padzero` (`Memoire::ecrire`, par `vfs::page_projetee`) prennent le verrou des fichiers, qui n'est pas réentrant. Résoudre le chemin de l'interpréteur se fait donc à part, jamais dans une closure `vfs::avec_systeme` qui poserait ensuite des zones (le noyau se bloquerait).
- **Pas encore de processus pendant le chargement** : `appels_fichiers::depart()` passe par `processus::avec`, qui panique sans processus. La résolution de l'interpréteur part d'un `Depart` explicite (la racine du vfs pour racine et dossier courant), **avec l'identité du programme** (l'utilisateur 1000, pas root comme `ouvrir_pour_le_noyau`) : le droit de traverser chaque dossier et d'exécuter l'interpréteur se vérifie pour lui.
- **Deux images, un seul espace** : un échec au milieu de l'interpréteur rend aussi les zones du programme (l'espace est détruit en entier, comme en 6b).
- **MAP_FIXED de ld-linux par-dessus sa propre réservation** : coupe des zones de fichier, chaque coupe tient le fichier ouvert (6b) ; le modèle au hasard de `zones/` le couvre déjà, mais la fin de chaque programme dynamique doit encore dire « memoire rendue : ok ».
- **Les pages du cache partagées entre programmes** : la page de code de `libc.so.6` est la même pour tous ; la relocation (écriture) en fait une copie privée. Après la fin d'un programme, les pages du fichier restent dans le tmpfs (ce sont ses données), et « memoire rendue » les compte déjà comme telles (le fichier existait avant).
- **La version de la glibc** : copiée de la machine qui construit ; rien d'attendu ne doit en dépendre. La CI vérifie la même chose sur sa propre Ubuntu 24.04.
- **La durée du démarrage** grandit (3,4 Mo de plus à déballer, l'archive fait déjà 7,9 Mo, la relocation de la glibc sous QEMU sans accélération) : `make duree` se recalcule, à mesurer avant d'écrire les lignes attendues.

---

## 7. Risques

- **Un appel ou un comportement que ld-linux attend et que 6b n'a pas** : les traces disent que non (§ 5), mais une trace sur l'hôte ne montre pas un comportement qui diffère ; `make trace` et les lignes « ok » le diront.
- **`rseq`** rend ENOSYS : la glibc 2.39 s'en passe (vérifié en 6b avec la glibc statique, le même code). À surveiller : la glibc partagée le désactive de la même façon.
- **CPUID sous qemu64** : la glibc choisit ses variantes de `memcpy` et ses dossiers `glibc-hwcaps` d'après CPUID ; avec qemu64 (x86-64 v1), il faut qu'elle n'en choisisse aucune qu'il n'a pas. C'est la même glibc qu'Ubuntu fait tourner sur v1 : sans souci attendu, vérifié par `make tests-qemu` qui démarre aussi avec `-cpu max`.
- **La taille du commit 4** : c'est le cœur de 6c. S'il devient trop gros à relire, il se coupe en deux (l'archive et ses bibliothèques, puis l'interpréteur), sans changer l'ordre du reste.

---

## 8. À décider par David

1. **Copier la glibc de la machine dans l'archive de démarrage** (ld-linux, `libc.so.6`, `libm`, `libpthread`, `libdl`, `librt`), à chaque construction, sans rien télécharger ni commiter. C'est ce que prévoyait le découpage ; je le demande parce que ce sont des binaires que nous n'avons pas écrits. (Recommandé : oui.)
2. Le reste du plan (le lanceur `/etc/demarrage` surtout, le seul choix qui ne soit pas « comme Linux »).

---

## 9. Ce que la relecture critique a changé dans ce plan

Relu par un relecteur indépendant contre le code de `06b-fichiers/` et des sondes sur Linux 6.18 :

1. **`-lpthread -ldl -lrt` ne lient plus rien** depuis la glibc 2.34 (des `.a` vides) : le programme du commit 5 n'aurait eu que deux NEEDED. Il se lie par `-l:libpthread.so.0 -l:libdl.so.2 -l:librt.so.1`.
2. **Des lignes attendues qui auraient cassé sans le dire** : l'ordre de `readdir` de `/etc` (les nouveaux fichiers écrits avant `bonjour.txt`), le bilan du déballage, la liste de `/bin`, `argc` de `pile` (et `pile.asm` qui n'affichait pas ses arguments), la ligne `et-dyn` aux commits 1 et 3 ; une contradiction sur `lecteur.wasm` (`--dir=/` pour garder ses lignes, et une seconde ligne sans dossier).
3. **Les verrous mal décrits** : poser une zone de fichier prend le verrou des fichiers, et il n'y a pas encore de processus pendant le chargement (`depart()` paniquerait) : un `Depart` explicite, avec l'identité du programme.
4. **Les erreurs de l'interpréteur** : un zéro au milieu du PT_INTERP est accepté (le préfixe), un PT_INTERP hors du fichier donne EIO, un dossier EACCES ; ce qui échoue dans `load_elf_interp` tue le processus chez Linux (après le point de non-retour) : deux écarts voulus, écrits.
5. **L'alignement** : il ne conditionne pas la justesse ; Linux ne l'applique pas à l'interpréteur ; la recherche de place est `Zones::trou`, dans la bibliothèque, testée comme elle.
6. **Le tas d'un static-pie** : la date du changement de Linux corrigée, la ligne à citer.
7. **Les adresses calculées** (0x7ffff7f44000, 0x7ffff7fc5000), le contenu et l'ordre de `ld.so.conf`, `/sbin/ldconfig` par son chemin, `.gitignore`, l'archive des tests, la fabrication des programmes au mauvais interpréteur (`nasm -f bin`), `strlen(NULL)` et `-Werror`, `_GNU_SOURCE` pour `dladdr`.
8. **Le lanceur** : chemins absolus, sans `PATH` ; la limite de 32 arguments de `pile.rs` remplacée par celle de Linux (la taille) ; AT_ENTRY séparé du RIP de départ.
9. **Le fuzzing** de l'étape 5 n'était pas dans le dépôt : un test de mutations déterministe est commité au commit 1.
10. **Le vecteur auxiliaire** : rien ne manque à ld-linux 2.39 ; Linux 6.18 donne en plus AT_SYSINFO_EHDR (6m), AT_MINSIGSTKSZ (6f), AT_RSEQ_FEATURE_SIZE et AT_RSEQ_ALIGN (sans objet tant que `rseq` rend ENOSYS).

---

## 10. Ce que la seconde relecture a changé

Relu une seconde fois, en effort élevé, par un relecteur neuf qui ne voyait que ce plan et le code ; et les deux points « lus » vérifiés dans les sources de Linux v6.18 (le tas d'un static-pie déplacé sans condition sur l'ASLR, `binfmt_elf.c:1323-1330` ; aucun alignement pour l'interpréteur, `load_elf_interp`, lignes 645 à 720) :

1. **Un commit 4 qui n'aurait pas passé** : un ELF écrit à la main avec un PT_INTERP ne tourne sous ld-linux 2.39 qu'avec une section dynamique minimale (mesuré).
2. **Des adresses qui dépendent de la glibc dans les lignes attendues** (la base de `bonjour-c-pie` et celle de ld-linux) : le noyau vérifie le placement lui-même ; seule 0x555555554000 reste écrite. Le tas d'un static-pie est à 0x555555555000 (`ELF_ET_DYN_BASE` vaut 0x555555554aaa, arrondi au-dessus).
3. **Des vérifications qui ne mordaient pas** : les lignes de `bonjour-c`, identiques pour ses quatre variantes, passaient dès qu'une seule tournait ; `cos(0)` calculé à la compilation ; un test de mutations qui aurait vérifié `placer` par lui-même ; des valeurs exactes de la glibc de l'hôte dans les tests.
4. **Le lanceur côté WebAssembly** : ni arguments ni environnement (WASI n'avait pas `args_get` ni `environ_get`), et un dossier pré-ouvert en dur qu'il faut changer en table.
5. **Le lanceur, sa syntaxe et ses suites** : un sous-ensemble strict de `sh` (guillemets simples, `NOM=valeur` qui remplace), les lignes de test dans `tests.cpio` plutôt que dans le fichier que reprendront 6d et 6i, aucun secret dans un fichier commité, les limites de Linux (128 Kio par chaîne) et des `Vec` au lieu des tableaux fixes de `pile.rs`.
6. **Les erreurs de l'interpréteur** : ELIBBAD pour une table coupée (EIO seulement pour l'en-tête) ; la liste complète des écarts voulus (l'interpréteur passe par toutes les vérifications du programme).
7. **Des détails** : le nom court de 15 octets (`bonjour-c-dynam`), le `timeout 5` de `make trace`, le budget d'une seconde à mesurer, les bilans du déballage et le message « (ELF ET_EXEC) » à chaque commit, les dépendances du Makefile vers les fichiers de l'hôte, `dir /etc` dans `tests.cpio`.

Selon le relecteur, aucune de ces corrections ne remet en cause l'ordre des commits ni l'architecture.
