# Relecture de 6b : les constats

Trois relecteurs indépendants, chacun avec des sondes C lancées sur l'hôte
(Linux 6.18) et dans notre noyau sous QEMU. Le cœur mémoire tient : aucun
cadre rendu alors qu'il est projeté, aucune fuite des octets d'après la fin
d'un fichier, aucune copie vers un programme sous le verrou des fichiers.
Ce qui reste : des écarts avec Linux, une attente sans borne, des commentaires
faux. Je corrige tout ce qui est « vérifié » ; chaque correction devient un
fixup du commit qui avait introduit le défaut, avec un test qui le montre.

## Les plus sérieux

1. **Une faute au milieu du tampon** (read, write, pread, pwrite, /dev/zero) :
   EFAULT au lieu du nombre d'octets transférés. Pire : pwrite a bel et bien
   écrit ces octets dans le fichier, et write en fin de fichier les jette.
   Correction : la copie rend combien elle a copié ; on compte le morceau
   partiel. (Trouvé par deux relecteurs.)
2. **read/write sans vérifier toute la plage** du tampon : `read(/dev/zero,
   buf, 1<<62)` écrase la pile du programme au lieu d'EFAULT. Correction :
   l'access_ok de Linux, avant de plafonner la longueur.
3. **Position + longueur qui déborde** : `pwrite` à LLONG_MAX-10 écrit et
   porte le fichier à 2^63-1 octets ; Linux rend EINVAL.
4. **Bit setgid gardé à la création** dans un dossier setgid d'un groupe dont
   on n'est pas : c'est la faille CVE-2018-13405 (`mode_strip_sgid`).
5. **chown** ne retire pas setuid/setgid comme Linux.
6. **utimensat (OMIT, NOW)** par un non-propriétaire : accepté, Linux EPERM.
7. **L'horloge CMOS** attend la fin de sa mise à jour sans limite,
   interruptions coupées : sur une machine sans RTC, le démarrage se fige.
   Correction : attente bornée (comme `mc146818_avoid_UIP`), date de repli
   avec un message.

## Codes d'erreur ou ordre des vérifications différents de Linux

8. open : EMFILE vérifié avant le chemin et les drapeaux (et le commentaire
   le dit) ; O_CREAT|O_DIRECTORY sur un chemin absent : ENOENT au lieu
   d'EINVAL ; `open("lien/", O_CREAT)` vers rien : ENOENT/ELOOP au lieu
   d'EISDIR ; `open(".", O_CREAT|O_EXCL)` : EISDIR au lieu d'EEXIST.
9. utimensat : quatre cas (OMIT/OMIT sur un chemin absent, chemin NULL avec
   drapeau, avec AT_FDCWD, sur un O_PATH).
10. ftruncate, pread64, pwrite64 sur un fd invalide avec -1 : EBADF au lieu
    d'EINVAL.
11. readlinkat("") sur autre chose qu'un lien : EINVAL au lieu d'ENOENT.
12. ioctl FIONREAD : dossier, /dev/null, position après la fin.
13. fcntl F_SETLK/F_GETLK : la struct flock n'est ni lue ni vérifiée.
14. lseek avec un whence > 4 : 0 au lieu d'EINVAL.
15. readv/writev : le total n'est pas plafonné à 2 Gio - 4 Kio.
16. prlimit64 : EPERM pour toute ressource autre que RLIMIT_NOFILE, même
    pour baisser une limite.
17. newfstatat/statx avec chemin NULL et AT_EMPTY_PATH (permis depuis 6.11),
    linkat AT_EMPTY_PATH sans être root (permis depuis 6.10).
18. getdents64 sur un dossier effacé : ENOENT sous Linux.
19. F_GETFL sur un O_PATH : O_LARGEFILE en trop.
20. renameat2 : drapeaux vérifiés après les chemins ; RENAME_WHITEOUT refusé
    par EPERM alors que Linux l'accepte depuis 5.8 (on rendra EINVAL, « pas
    pris en charge »).
21. symlink("", existant) : EEXIST au lieu d'ENOENT.
22. getcwd : pas de plafond à 4096 octets (ENAMETOOLONG), donc la glibc
    abandonne au lieu de se rabattre.
23. MADV_POPULATE au-delà de la fin du fichier : ENOMEM au lieu d'EFAULT.
24. mmap : la vérification EOVERFLOW a une page de retard.
25. WASI : fd_prestat_get répond pour le fd 3 sans regarder la table.
26. st_blksize des périphériques (1024 au lieu de 4096), st_blocks d'un long
    lien symbolique (0 au lieu de 8).

## Petits risques

27. Une archive qui répète un nom de /bin : le programme serait lancé deux
    fois (l'inode n'est pris qu'à la fin du déballage).
28. dup3 et l'ouverture de la console : sur ENOMEM, un descripteur perdu ou
    une fuite (cas extrêmes).

## Commentaires faux

29. « bientôt » une faute prendra le verrou des fichiers (c'est déjà le cas) ;
    « plus tard les zones » (déjà fait) ; le tas « garde ses pages vides »
    (plus vrai) ; la taille de la carte des zones (4 Mio, 6 pendant
    l'agrandissement, pas 3 et 4,5) ; `protected_hardlinks` n'est pas le
    réglage par défaut du noyau Linux, c'est celui de systemd.
