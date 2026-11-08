# Relecture de la sous-étape 6i

7 novembre 2026. Trois relecteurs indépendants, chacun avec le code, le plan et les sources de Linux 6.18, sans mes conclusions : les verrous et la mémoire (commits 1 à 3b), le lanceur, les transferts et le jeton (4a à 8), inotify (9). Chaque constat est prouvé : une sonde C lancée sur l'hôte (un Linux 6.18) puis dans notre noyau, une mutation qui passe les tests, ou la ligne de Linux qui fait autrement.

## En bref

**39 constats : aucun grave, 8 moyens, 31 mineurs.** Aucun ne casse `claude -p` ni nos tests aujourd'hui. Les moyens touchent des chemins rares : une course entre une faute et une troncature, des erreurs de lancement, des cas limites des transferts, et un SIGIO.

**Ma proposition : tout corriger comme Linux**, chaque correction repliée dans le commit qui avait introduit le défaut, avec le test qui la montre (les sondes des relecteurs deviennent des lignes de nos programmes de test, qui tournent aussi sur l'hôte : elles mordront). Aucun écart à écrire.

**Déjà fait, avant ton premier essai avec le jeton :** le constat 11 du lanceur (ci-dessous). `make claude-bonjour` est réessayé avec un faux jeton : il marche toujours.

## Les 8 moyens

**Verrous**
1. **Une copie à l'écriture qui croise un `ftruncate`** pose une page neuve à zéro au-delà de la fin du fichier, au lieu du SIGBUS de Linux : la faute décide hors du verrou des tables, puis prépare sa page en restant préemptible, et la troncature (qui ne prend plus la mémoire qu'en lecture) passe entre les deux. Vu 4 fois sur 4 dans notre noyau, jamais sur l'hôte. **Correction :** revérifier l'entrée sous le verrou des tables, et recommencer si elle a changé (le `pte_same` de Linux) ; le relecteur l'a essayée.

**Lanceur, transferts, jeton**
2. **Des redirections que dash refuse sont lancées** : `/bin/x < 3<g`, `<3<g`, `3<4<g`, `< <g` (dash : « Syntax error »). Après `<`, un chiffre collé à `<` ou un `<` était pris pour le chemin. Une comparaison au hasard contre dash, 60 000 lignes, ne trouve rien d'autre. **Correction :** les refuser, et les ajouter au test contre dash.
3. **copy_file_range et sendfile s'écartent de Linux dans sept cas limites** (une position de sortie négative, une position au maximum, 0 octet depuis /dev/null, sendfile vers /dev/full, depuis /proc/sys, la position rendue même en erreur). Le message du commit et deux commentaires le disaient à l'envers pour /dev/full et /proc/sys. **Correction :** l'ordre exact de Linux, et ces cas dans `linux/copies.c`.
4. **Le tampon d'un transfert n'est pas effacé** quand la première écriture échoue : une page d'un fichier, ou de l'aléa de /dev/urandom, retourne au tas telle quelle. **Correction :** l'effacer sur tous les chemins.
5. **Des commentaires disent encore que Claude lit le jeton par le descripteur, d'un fichier de root** (l'idée du plan, que la mesure a démentie au commit 8). **Correction :** les dire vrais, dans le commit des redirections.
6. **Un lancement refusé après l'installation des descripteurs garde ses fichiers ouverts** : un programme ouvert en écriture ailleurs (ETXTBSY) suffit, et le fichier d'une redirection fuit (« memoire rendue : ECHEC (-6 pages) »). Une page fuyait déjà avant 6i par ce chemin (la console). **Correction :** vérifier ETXTBSY avant de remplir la table, comme Linux, et fermer ce qu'elle contient sur tout refus.
7. **`ulimit -c 0` ne protège pas le jeton sur ta machine** : sous WSL, `core_pattern` est un tube (`|/wsl-capture-crash`), et Linux ignore alors RLIMIT_CORE. Si QEMU plantait pendant `make claude-bonjour`, la mémoire de l'invité (jeton compris) partirait à l'outil de WSL. **Corrigé tout de suite** : `-machine dump-guest-core=off`, qui retire la mémoire de l'invité de tout vidage ; `ulimit -c 0` reste pour les autres cas.

**inotify**
8. **Un événement posé par le lanceur à une instance en O_ASYNC** (l'ouverture d'un programme, par exemple) perd son SIGIO, et tous les suivants, et l'instance n'est jamais rendue : le lanceur ne fait pas le travail de « sortie d'appel » qui envoie les signaux. **Correction :** le faire après chaque ligne.

## Les 31 mineurs, en groupes

- **Les verrous** (8) : l'ordre des verrous écrit en tête de processus.rs est l'inverse de celui du code ; six commentaires disent encore que la faute prend le verrou du processus ; toute faute en écriture prépare une page neuve même quand elle est déjà là (futex partagé, MADV_POPULATE_WRITE : là où Linux n'alloue rien, nous pouvons rendre ENOMEM) ; la vérification de chaque copie ne regarde pas les interruptions coupées ; la faute rouvre les interruptions avant de savoir si c'est une erreur du noyau ; des lignes UNIPROCESSEUR manquent (pour la liste de 6j) ; trois tests ne mordent pas (un écrivain qui reçoit le verrou sans l'exclure, la course faute/troncature, la fin des « fautes fin »).
- **Le lanceur** (9) : `A=1 /bin/x cd` refusé à tort ; `cd //tmp` donne PWD=/tmp (dash : //tmp) ; `cd '/a #b'` refusé à tort ; un groupe qui ne contient que `wait` ou `cd` est refusé « vide » ; un groupe dont la lecture manque de mémoire n'est sauté qu'à moitié ; le test des groupes refusés ne mord pas ; un commentaire faux dans `executer_elf` ; le test de `dossier` sur l'hôte ne vérifie rien ; un chiffre faux dans un message (66 pages pour 78).
- **Les transferts** (1) : le contrat `unsafe` de `copier_dans_le_noyau` est mal dit.
- **inotify** (10) : file pleine, un événement identique au dernier doit donner IN_Q_OVERFLOW ; chown -1 -1 d'un fichier setuid fait tomber le bit, Linux le dit (IN_ATTRIB) ; un fichier à deux noms, ouvert par l'un puis effacé par les deux, finit au dernier unlink chez Linux, au close chez nous ; readv pose IN_ACCESS même pour 0 octet chez Linux ; readv d'une instance avec des morceaux vides ; l'interpréteur d'un programme dynamique annoncé avant lui ; inotify_add_watch et rm_watch d'un descripteur O_PATH (EBADF) ; un commentaire périmé sur la raison des `Verrou` ; deux affirmations du commit sans test (RENAME_EXCHANGE, « . » et « .. ») ; et, plus ancien que 6i (le tmpfs de 6b), write et truncate ne font pas tomber le bit setuid, ce que Linux fait et qu'inotify voit.
- **J'en ajoute un** : les fichiers de /proc et /sys n'ont pas de lieu, donc leur dossier n'entend pas parler d'eux (le relecteur l'a noté sans le compter) : à corriger aussi.

## Trois choses à trancher

1. **Tout corriger comme Linux**, comme proposé ci-dessus ? C'est mon conseil.
2. **Le test `proprietaire` en 6h** (constat 17) : le « Reste de 6h » ne l'a corrigé que dans 6i, mais la CI repasse aussi le `verifier.sh` de 6h, où il peut échouer par hasard. L'exception de CLAUDE.md (ce qui empêche `verifier.sh` de passer dans la CI) s'applique : **je propose de le corriger aussi dans `06h-tcp/`**.
3. **Le jeton et les sessions de Claude Code** (constat 18) : CLAUDE.md recevra au commit « Projet » la règle de ne jamais lire `~/.config/claude-os/jeton`. Le relecteur suggère en plus un refus dans les réglages de Claude Code (`permissions.deny` sur ce fichier). Ce sont tes réglages : à toi de dire si tu le veux.

Le bit setuid (le dernier mineur d'inotify) est un défaut de 6b : comme pour proprietaire, sa correction irait dans un commit « Reste de 6b » de 6i, avant celui d'inotify.
