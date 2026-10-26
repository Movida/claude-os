# Relecture de fin de 6d : le noyau (06d-claude-version/noyau/src)

**Aucun défaut grave.** Je n'ai trouvé ni réentrance de verrou, ni verrou ou référence tenus pendant un arrêt du programme, ni fuite de mémoire. Ce que j'ai trouvé, ce sont 15 écarts avec Linux et 2 suggestions. Les écarts ont tous été mesurés par une sonde C lancée sur l'hôte (Linux 6.18) puis dans notre noyau, sauf le 15, dont je n'ai pas trouvé la cause dans les sources de Linux.

**État de la copie de l'étape** :
- `make` passe sans avertissement, et `make tests-qemu` aussi.
- L'image normale affiche « 2.1.310 (Claude Code) » puis « claude : termine, code de sortie 0 ; memoire rendue : ok. » dans trois configurations : `-m 2G -cpu Nehalem`, `-m 1G -cpu Nehalem`, et `-m 2G -cpu max` (SMEP, SMAP et UMIP actifs). Aucune ligne ne dit ECHEC.

**Les sondes** :
- les programmes : `sonde1.c`, `sonde2.c`, `sonde3.c`, `ordre.c`, `xcpu-bloque.c`, `xcpu-zero.c`, `segv-bloque.c`, `kill-segv.c`, et `wasmsonde/` (un programme WASI) ;
- les sorties : `hote*.txt` pour l'hôte, `nous*.txt` et `s*.log` pour notre noyau ;
- `image.sh` fabrique une image de test avec le noyau test-programmes.

## Écarts avec Linux (du plus utile au moins utile)

1. **open(O_NOFOLLOW) d'un lien de /proc rend ENXIO, Linux rend ELOOP.** Mesuré sur /proc/self/exe et sur /proc/self.
   - Cause : `ouvrir_monte` (appels_fichiers.rs:248) n'a pas de cas pour un lien. `vue.contenu` rend None, d'où ENXIO. Le tmpfs, lui, rend bien ELOOP.
   - Commits : « /proc » (/proc), sur la base de « les points de montage ».
   - Correction : rendre ELOOP si l'objet est un S_IFLNK et que l'ouverture n'est pas O_PATH.

2. **O_TRUNC ne demande pas le droit d'écrire dans un système monté.** open("/proc/self/maps", O_RDONLY|O_TRUNC) réussit chez nous ; Linux rend EACCES, car O_TRUNC ajoute MAY_WRITE. Même chose pour overcommit_memory. Le tmpfs, lui, rend bien EACCES.
   - Commits : « les points de montage » et « /proc ».
   - Correction : ajouter ECRIRE au masque de droits quand `o.tronquer` est demandé.

3. **O_CREAT sur un dossier monté qui existe est accepté.** open("/proc", O_RDONLY|O_CREAT) réussit chez nous ; Linux rend EISDIR. Le tmpfs rend bien EISDIR.
   - Commit : « /proc ».
   - Correction : rendre EISDIR si `o.creer` et que l'objet est un dossier.

4. **L'ordre de livraison des signaux n'est pas celui de Linux** (`a_livrer`). Le programme bloque SIGHUP et SIGTERM, s'envoie SIGHUP par kill, puis SIGTERM par tgkill, et les débloque.
   - Linux le tue par SIGTERM (143) : il vide d'abord la file du fil, puis celle du processus. Nous le tuons par SIGHUP (129).
   - La priorité des signaux synchrones, elle, est conforme : SIGSEGV envoyé par kill passe avant SIGINT (139 des deux côtés).
   - Commit : « les signaux enregistrés ».
   - Correction : deux ensembles en attente (le fil, puis le processus), ou bien écrire l'écart en commentaire.

5. **sigaltstack({NULL, 0, 0}) d'un programme neuf rend ENOMEM, Linux rend 0.** Linux ne fait rien quand la pile demandée est celle déjà posée. Le commentaire de signaux.rs:384 annonce ce cas (« inchangée, rien à faire »), mais le code ne le fait pas.
   - Commit : « les signaux enregistrés ».
   - Correction : si l'adresse, la taille et les drapeaux sont ceux déjà posés, rendre Ok avant les vérifications.

6. **FUTEX_WAKE_OP avec une comparaison inconnue (6 à 15) n'écrit rien.** Linux fait l'opération, puis rend ENOSYS. Mesuré : la valeur passe de 7 à 10 sous Linux et reste 7 chez nous ; les deux rendent -38. Le commentaire de futex.rs:244 ne dit pas cette différence.
   - Commit : « futex, uname, sched_getaffinity, prctl ».
   - Correction : vérifier `op > 4` avant d'écrire, et `cmp > 5` après.

7. **fsync rend 0 pour un eventfd, un epoll et un fichier de /proc.** Linux rend EINVAL (ces fichiers n'ont pas de fsync). /sys rend 0 des deux côtés. La fonction fsync (appels_fichiers.rs:1903) rend 0 pour toute sorte de fichier.
   - Commits : « eventfd et epoll » et « /proc », qui ont ajouté ces sortes de fichiers sans toucher à fsync.

8. **readv d'un eventfd en deux morceaux de 4 octets rend EINVAL, Linux rend 8.** Chez Linux, la lecture d'un eventfd regarde la taille totale. writev 4+4 rend EINVAL des deux côtés.
   - Commit : « eventfd et epoll ».

9. **epoll n'a pas de limite de profondeur.** Sous Linux, la 5e imbrication rend ELOOP (EP_MAX_NESTS = 4) ; chez nous, 0. `Ouverts::surveille` (descripteurs.rs:247) ne cherche que les boucles.
   - Commit : « eventfd et epoll ».

10. **lseek SEEK_DATA ou SEEK_HOLE d'un attribut de /sys avec un décalage négatif rend EINVAL, Linux rend ENXIO** (il compare en non signé). Le code en cause : procfs.rs:174-176. Pour /proc/sys, EINVAL est juste.
    - Commit : « /sys ».

11. **lstat("/proc/self/exe").st_size vaut 11 (la longueur de la cible) ; Linux annonce 0.**
    - Commit : « /proc ».

12. **FIONREAD sur un fichier de /proc ou /sys rend ENOTTY.** Linux rend 0 et écrit (taille − position).
    - Commits : « /proc » et « /sys ».

13. **fchmod d'un eventfd rend EPERM, Linux rend EOPNOTSUPP.**
    - Commit : « eventfd et epoll ».

14. **Avec RLIMIT_CPU à 0, SIGXCPU part dès la fin de setrlimit.** getrlimit, juste après, relit une limite de 1 chez nous et de 0 sous Linux, qui attend le tic suivant. Sans conséquence ; à écrire en commentaire.
    - Commit : « RLIMIT_CPU ».

15. **chown("/proc/self/", uid, gid) vers le même propriétaire rend 0 ; Linux rend EPERM** pour le dossier /proc/<pid>. Pour maps, les deux rendent 0. Je n'ai pas trouvé la cause dans les sources de Linux : à confirmer avant de corriger.
    - Commit : « /proc ».

## Suggestions

- **`NoyauFs::retirer`** (fichiers/src/noyaufs.rs:150, hors de mon périmètre). Quand `try_reserve` échoue faute de mémoire, un enfant reste orphelin. Le dossier du pid suivant pourrait alors recevoir le même index, et la création de son « maps » échouer avec EEXIST.
- **Hors de 6d** : mknodat (259) est un appel inconnu, et fsync de /dev/null rend 0 (Linux rend EINVAL).

## Vérifié sans rien trouver

- **Les verrous.** J'ai relu chaque closure de `vfs::avec` et `vfs::avec_systeme` dans appels_fichiers, wasi, procfs, evenements, programmes, processus et memoire.
  - Aucune n'appelle `attributs`, `systeme_de`, `procfs::lire` ni `processus::avec`.
  - L'ordre est toujours « processus puis fichiers ».
  - Aucune copie vers un programme ne se fait sous un verrou : procfs, readlinkat, getdents64, epoll_ctl, eventfd et sched_getaffinity copient hors des verrous, et WASI copie dans sa mémoire Wasm, qui est au noyau.
  - `tache::tic` ne prend aucun verrou ; `verifier_au_retour` n'est appelé qu'au retour vers l'anneau 3, ou à la fin d'un appel.
- **Les arrêts.** Les chemins futex et eventfd sans fin, `verifier_au_retour`, `arreter_par_faute` et `arreter_plus_de_memoire` ne tiennent ni verrou ni référence au moment d'arrêter. L'EOI est envoyé avant `verifier_au_retour`, et `Processus::drop` se fait hors du verrou.
- **RLIMIT_CPU.** La limite dure est vérifiée d'abord, puis la courante est relevée de 1. SIGXCPU bloqué reste en attente, puis SIGKILL tombe à la limite dure : 137 des deux côtés, avec la limite courante relue à 2. Le sommeil d'un futex ne compte pas, et son échéance n'est jamais en avance.
- **Les signaux.** rt_sigaction, rt_sigprocmask et rt_sigpending (y compris taille 0 avec NULL), kill, tkill et tgkill (ESRCH avant EINVAL), SIGCONT et SIGTSTP qui s'effacent l'un l'autre, un signal ignoré qui est jeté, une faute avec un gestionnaire mais SIGSEGV bloqué : tout est identique à Linux.
- **futex** : une vingtaine de cas sont identiques à Linux, dont REQUEUE avec val2 = 2^32 − 1 ou 2^32, les échéances passées en monotone et en temps réel, et les adresses limites.
- **eventfd et epoll** : identiques à Linux, y compris un numéro de fichier fermé puis repris (MOD rend ENOENT, ADD rend 0), les boucles (ELOOP), EXCLUSIVE, les opérations 0 et 4, les arguments au-delà de 32 bits, et l'EPERM pour les dossiers de /proc et /sys.
- **/proc et /sys.**
  - Le format de maps, et les décalages après un mprotect.
  - Les chemins canoniques, par `..//.`, par openat depuis un dossier ou un O_PATH, par /proc/self/exe et par un lien physique.
  - statm : la taille vaut la somme des zones, et les données les zones « w p » plus la pile.
  - Une lecture après un munmap fait en cours de lecture, une lecture vers NULL (EFAULT) puis la reprise, les déplacements au-delà de la fin.
  - getdents de /proc/self, fchdir dans /proc, et l'errno de chaque modification refusée.
- **La mémoire** : « memoire rendue : ok » après chaque sonde, même quand un programme sort avec des descripteurs de /proc, d'eventfd et d'epoll encore ouverts, et après claude.
- **WASI**, lancé avant et après des programmes Linux : /proc/sys et /sys se lisent ; /proc/self rend ENOENT, comme Linux sans pid ; `proc/../etc` revient bien au tmpfs ; aucune panique.
- **Les textes affichés** : aucun accent dans les nouveaux messages.
