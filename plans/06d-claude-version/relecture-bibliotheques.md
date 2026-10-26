# Relecture de fin de 6d : les bibliothèques testées sur l'hôte

J'ai repris là où le tour avait été coupé. La relecture était presque finie : il ne restait qu'à classer les constats, contrôler l'état du dépôt et rendre le rapport. Le dépôt n'a pas été touché (`git status` vide) et la copie mutée est revenue à l'identique de `06d-claude-version/fichiers/src`. Je n'ai rien téléchargé et je n'ai pas exécuté `claude` (seulement lu, par readelf et le test ELF).

Les mesures viennent de Linux 6.18.33.2-WSL2. Ici, /sys et /proc/sys sont montés en lecture seule : pour eux, seul ce qui se passe avant EROFS a pu être mesuré, et le reste est noté « lu ».

## Constats, du plus grave au moins grave

**1. [Défaut latent, qui touchera 6e/6k] Un objet monté retiré fait paniquer le noyau, ou désigne en silence un autre fichier.** Commit « /proc ».
- **Ce qui est faux** :
  - `NoyauFs::entree` (noyaufs.rs:110-112) fait `expect("entree disparue")` ;
  - `retirer` raccourcit la table (noyaufs.rs:168-170) ;
  - `ajouter` reprend la première place libre (noyaufs.rs:139-141).
- **Preuve** (paniques.rs) :
  - `vue.attributs` d'une entrée retirée : « index out of bounds: the len is 2 but the index is 3 » ; `Vue::chemin` panique de la même façon ;
  - après `retirer(/proc/2)` puis l'ajout de `/proc/3/statm`, l'ancien numéro de maps désigne « statm », contenu (2, 3).
- **Pourquoi c'est latent** : c'est inatteignable aujourd'hui, car le processus rend ses descripteurs (programmes.rs:523) avant `retirer_processus` (:524). En 6k, un fd ou un dossier courant sur /proc/<autre> donnera une panique (fstat, getdents, getcwd), ou une lecture du fichier d'un autre processus.
- **Correction** : une génération dans l'objet, ou ne pas reprendre une place encore désignée ; et `entree` qui rend une `Option`, pour que la Vue réponde ENOENT/ESRCH au lieu de paniquer (Linux garde l'inode compté).

**2. [Écart avec Linux] `Vue::refus` ignore la barre finale pour unlink et rename.** Commit « les points de montage ».
- **Ce qui est faux** : montages.rs:338-379 ne lit jamais `fin.barre`. Pourtant `Tmpfs::effacer` (tmpfs.rs:673) et `Tmpfs::renommer` (:758) le font, et le commentaire dit « comme `Tmpfs::effacer` ». Dans Linux, `do_unlinkat` passe par `slashes` avant `may_delete`.
- **Preuve (mesuré)** :

| Appel | Linux | Nous |
|---|---|---|
| unlink("/proc/") | EISDIR | EACCES |
| unlink("/proc/tty/") | EISDIR | EACCES |
| unlink("/proc/meminfo/") | ENOTDIR | EACCES |
| unlink("/proc/self/maps/") | ENOTDIR | EPERM |
| unlink("/proc/self/attr/") | EISDIR | EPERM |
| rename("/proc/meminfo/", "/proc/version") | ENOTDIR | EACCES |
| rename("/proc/self/maps/", "/proc/self/statm") | ENOTDIR | EPERM |
| rename(f, "/proc/") | ENOTDIR | EACCES |

- **Correction** :
  - dans Effacer, après ENOENT : `if !rmdir && fin.barre { EISDIR si dossier, sinon ENOTDIR }` ;
  - dans Renommer, les tests de barre de `Tmpfs::renommer`.

**3. [Écart avec Linux] `Vue::refus(Renommer)` n'a pas les drapeaux de renameat2, et ne suit pas l'ordre de `do_renameat2`.** Commit « les points de montage », repris en « /proc ».
- **Ce qui manque**, dans l'ordre de `do_renameat2` : source absente (ENOENT), RENAME_NOREPLACE (EEXIST), RENAME_EXCHANGE (ENOENT), barres (ENOTDIR), même inode des deux côtés (0) ; puis `may_delete` avec son test de type.
- **Preuve (mesuré)** :

| Appel | Linux | Nous |
|---|---|---|
| rename("/tmp/absent", "/proc") | ENOENT | EACCES |
| renameat2(f, "/proc", NOREPLACE) | EEXIST | EACCES |
| renameat2("/proc/self/maps", "/proc/self/statm", NOREPLACE) | EEXIST | EPERM |
| renameat2("/proc/self/maps", "/proc/.", NOREPLACE) | EEXIST | EBUSY |
| renameat2("/proc", "/tmp/absent", EXCHANGE) | ENOENT | EACCES |
| rename("/proc/self/maps", "/proc/self/maps") | 0 | EPERM |
| rename("/proc/meminfo", "/proc/meminfo") | 0 | EACCES |

  Lu, root seulement : renommer un fichier sur /proc donne EISDIR (nous EBUSY) ; renommer /proc sur un fichier existant donne ENOTDIR (nous EBUSY).
- **Correction** : passer les drapeaux dans `Modification::Renommer` ; refaire dans la Vue les vérifications générales de `Tmpfs::renommer`, dans le même ordre ; puis `point_occupe`, avec le contrôle de type de `may_delete`.

**4. [Écart, et commentaire faux] L'inode anonyme rend EPERM, Linux 6.18 rend EOPNOTSUPP.** Commit « eventfd et epoll » ; le bras root est en « /proc ».
- **Ce qui est faux** : montages.rs:428-436. Linux 6.18 bloque le changement d'attributs de l'inode anonyme (`anon_inode_setattr`).
- **Preuve (sonde3)** :
  - uid 1000 : fchmod, fchown(-1,-1) et futimens(dates) → EOPNOTSUPP ; futimens(NULL) → EACCES ; ftruncate → EINVAL ;
  - root : pareil, sauf futimens(NULL) → EOPNOTSUPP.
- **Nous** : EPERM partout, y compris pour root (`_ if qui.root() => EPERM`), alors que le commentaire dit « Root, lui, le pourrait : sans effet ici ».
- **Correction** : EACCES pour une date mise à maintenant par un non-root ; EINVAL pour Tronquer ; EOPNOTSUPP pour le reste. Corriger le commentaire et le dire mesuré.

**5. [Écart] `NoyauFs::refuser(Tronquer)` : un dossier rend EACCES au lieu d'EISDIR.** Commit « /proc ».
- **Ce qui est faux** : noyaufs.rs:353. Le noyau (appels_fichiers.rs:1868-1871) appelle `refus` pour tout objet monté.
- **Preuve (mesuré)** : truncate("/proc/self"), truncate("/proc"), truncate("/proc/self/attr") et truncate("/sys/devices") → EISDIR ; nous EACCES.
- **Correction** : faire comme `vfs_truncate`, avant les droits : EISDIR pour un dossier, puis EINVAL pour ce qui n'est pas un fichier ordinaire.

**6. [Défaut mineur] `NoyauFs::retirer` alloue, et un échec d'allocation laisse des orphelins.** Commit « /proc ».
- **Ce qui est faux** : noyaufs.rs:150-171. Si `try_reserve` échoue, l'enfant est sauté et reste dans la table. Quand `ajouter` reprend la place du parent, l'orphelin devient l'enfant du nouveau dossier : « maps » du processus suivant rend alors EEXIST. Et `chemin` d'un orphelin panique.
- **Preuve** : la mutation N12 (ne plus retirer les enfants) passe les tests du dépôt.
- **Correction** : retirer sans allouer (marquer, puis balayer jusqu'au point fixe), et un test qui vérifie que maps et exe ont disparu.

**7. [Écart] Créer avec une barre finale.** Commit « /proc ».
- **Preuve (mesuré)** : dans sysfs, symlink("x", "/sys/x/") et mknod("/sys/x/") → ENOENT ; nous EACCES. `Interne::Creer` ne sait pas s'il s'agit de mkdir, ni s'il y a une barre.
- **Correction** : dans la Vue, une barre finale pour autre chose que mkdir rend ENOENT (il faut un booléen « mkdir » dans `Modification::Creer`).
- **Pour les relecteurs du noyau (mesuré)** :
  - open("/proc/self", O_CREAT) et open("/proc", O_CREAT) → Linux EISDIR ; `ouvrir_monte` (appels_fichiers.rs:249-280) ouvre le dossier ;
  - open("/proc/self/x/", O_CREAT) → Linux EISDIR ; nous ENOENT (appels_fichiers.rs:371-374, wasi.rs:709-711).

**8. [Écart non écrit] `Sequence::lire` découpe autrement que seq_file.** Commit « /proc ».
- **Preuve (sonde4, read de 128 Kio)** : Linux rend 4092, 4067, 4016 puis 201 octets, chaque lecture finie par un « \n ». Nous rendons jusqu'à 64 Kio (procfs.rs:52), coupés au milieu d'une ligne.
- **Ce qui reste juste** : le flot d'octets est identique (point 4 de la liste « vérifié »).
- **Correction** : s'arrêter à une frontière d'enregistrement, à une page, comme Linux ; ou au moins écrire l'écart.
- **Remarque** : une lecture de 0 octet à une autre position fabrique quand même jusqu'à elle. C'est sans conséquence, mais le commentaire du test (« sans rien fabriquer ») n'est vrai qu'à la position courante.

**9. [Écart non écrit] La taille d'un lien de /proc.** Commit « /proc ».
- **Ce qui est faux** : noyaufs.rs:210 rend la longueur de la cible.
- **Preuve (mesuré)** : lstat de /proc/self/exe, de /proc/self et des liens de sysfs → taille 0. Le commentaire juste au-dessus dit pourtant que procfs annonce une taille nulle.
- **Correction** : 0 pour tous les liens.

**10. [Suggestion] Des tests qui ne mordent pas.** Ces mutations passent les tests du dépôt (copie restaurée par `cp` sans `-p`) :
- PATH_MAX dans `chemin` et `chemin_de` (`>=` → `>`) ;
- dans la Vue :
  - créer « . », « .. » ou « / » ;
  - rmdir de « .. », unlink de « . » ;
  - EBUSY de Renommer ;
  - Lier vers un nom qui existe (EEXIST) ;
  - rename d'un absent de procfs (ENOENT) ;
  - `lire_dossier(Anonyme)`, `peripherique(Anonyme)` ;
- dans NoyauFs :
  - « . » et « .. » de `lire_dossier` (leur inode, et la position suivante : « . » suivie de la position 2 saute « .. ») ;
  - la taille d'un lien ;
  - chgrp vers son propre groupe ;
  - dates explicites par qui peut écrire sans être propriétaire ;
  - chown par root ;
  - `retirer` sans les enfants ;
  - `ajouter` qui reprend la mauvaise place ;
- `Sequence` qui garde `fini` à la remise à zéro.

  Deux mutants sont équivalents : ne repartir du début qu'en arrière, et retirer `self.position >= position`.

**11. [Écarts pour root seulement, et un pour 6l]**
- open(O_CREAT) d'un absent dans sysfs, en root : Linux EACCES, nous EPERM (lu).
- chown d'une entrée de /proc/sys en root : Linux EPERM, nous 0 (lu).
- chmod en root de la racine de /proc ou d'un nœud de sysfs : Linux permet, nous EPERM (lu).
- `point_occupe` ignore le bit collant du parent : sans effet sous « / », à revoir pour les montages de 6l.
- nlink des dossiers de /proc/sys : Linux 1 (mesuré), nous 2 plus les sous-dossiers.

**12. [Suggestions]**
- `NoyauFs::ajouter` accepte un parent qui n'existe pas (l'essai rend Ok(4), un orphelin) : rendre ENOENT ou ENOTDIR.
- `Sequence` : un producteur dont le curseur n'avance pas boucle sans fin. Linux a une garde pour ce cas ; ici, une ligne suffirait.

## Vérifié sans rien trouver
1. **La traversée des montages** : 2 400 000 résolutions sur 40 000 mondes à graine fixe, 0 écart.
   - Couvert : follow_mount, « .. » à la racine d'un système monté, chroot dans le tmpfs et dans un système monté, liens relatifs et absolus vers et depuis un montage, droits 0700/0711/0555/1777, résolution « sous » (EXDEV), barres finales et doubles, les quatre `Suivre`, des trous et des numéros repris.
   - Comparée au même `resoudre` sur un arbre aplati (les `Fin` entières), et à un résolveur indépendant par réécriture de chaîne.
   - Aucun objet caché sous un point de montage ne ressort.
2. **`Vue::chemin` et `chemin_de`** : égaux au modèle.
3. **PATH_MAX** : 4095 accepté, 4096 rend ENAMETOOLONG, comme `Tmpfs::chemin` et getcwd de Linux. La boucle de `Vue::chemin` est bornée, même sur un cycle.
4. **`Sequence::lire`** : 600 000 lectures au hasard, toujours égales à une lecture d'un seul trait.
   - Couvert : enregistrements vides ou de 80 Kio, pread en arrière et en avant, au-delà de la fin, lectures de 0 octet, pannes ENOMEM suivies d'une relecture.
   - Au plus deux parcours du producteur ; ni panique, ni boucle, ni mémoire non bornée.
5. **Contre Linux, justes (mesuré)** :
   - **Créer** : ENOENT de procfs, EEXIST (y compris pour /proc et /proc/self/.).
   - **Effacer** : « . » et « .. » ; un absent ; EPERM dans le dossier d'un processus ; EACCES ailleurs et sur le point de montage.
   - **Renommer** : EXDEV, même pour un ancien absent ; ENOENT vers un absent de procfs ; EBUSY sur « /proc/. ».
   - **Lier** : l'ordre EEXIST, ENOENT de procfs, puis EXDEV.
   - **Attributs** : chmod, chown et utimensat pour l'utilisateur ; truncate d'un fichier 0444.
   - **eventfd** : openat depuis un eventfd (ENOTDIR), link d'un eventfd (EXDEV).
   - **stat** : st_blksize 1024 et 4096, tailles 0 et 4096, inode 1 des racines.
6. **L'inode anonyme passé là où un dossier est attendu** : ENOTDIR ou ENOENT, jamais de panique.
7. **Le test `claude` d'elf_reels.rs** : il passe sur une copie. Le SHA-256 est conforme, et les tailles du commentaire (27, 86, 178 Mo, adresse 0x200000) sont celles de readelf.
8. **chemins.rs et lib.rs** : seuls des commentaires ont changé, et ils sont justes.
