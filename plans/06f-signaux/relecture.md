# Constats de la relecture de fin d'étape 6f, et ce que j'en fais

Trois relecteurs indépendants : les signaux (constats S), l'attente (A), /proc et la bibliothèque `fichiers` (P). Chaque constat est
vérifié avant correction. Le commit est celui où la correction est repliée, par son numéro dans le plan (c02 : le deuxième).

| Constat | Gravité | Décision | Commit |
|---|---|---|---|
| systeme.c, MADV_NOHUGEPAGE (trouvé avant la relecture) | test | replié | c01 |
| S1 rt_sigtimedwait et signal ignoré (real_blocked) | moyen | corrigé, testé | c02 |
| S2 SIGSYS NSIGSYS 2 | mineur | corrigé, testé | c02 |
| S3 MXCSR après rt_sigreturn (un seul XRSTOR) | mineur | corrigé, testé (-cpu max) | c04 |
| S6 rt_sigreturn ne lit que 312 octets | mineur | corrigé, testé | c04 |
| S8 UC_STRICT_RESTORE_SS selon le CS interrompu | mineur | corrigé (c04), testé (c05) | c04, c05 |
| S7 commentaires | mineur | corrigés | c04, c07, c09, c10 |
| S5 sommeil échu + signal : 0 | mineur | corrigé (pas de test déterministe) | c06 |
| S4 reprise avant de rendre le masque | mineur | corrigé, testé, mutation : le test mord | c07 |
| A1 write d'eventfd = 8 octets (Reste de 6d) | mineur | corrigé, testé | c08 |
| A2 prêts d'epoll et mourants | moyen | corrigé (verrouiller les retire aussi) | c10 |
| A7 commentaires | mineur | corrigés | c10, c11 |
| P12 tubes sigpipe et SIGPIPE hérité | mineur | corrigé | c11 |
| A5 Drop de Tube : Mutex::seul | mineur | corrigé | c11 |
| A6 lecteurs comptés seulement après une attente | mineur | corrigé | c11 |
| P4 entrée disparue : mode, liens, à root | mineur | corrigé ; ESRCH pour y chercher : écart écrit | c12 |
| P5 zombie : propriétaire root ; exe ENOENT | mineur | corrigé | c12, c13 |
| P6 task/<tid> immuable, task/ suit ses droits | mineur | corrigé, testé | c12 |
| P7 ordre des verrous | mineur | commentaires (vfs.rs, procfs.rs), HISTORIQUE | c12 |
| P8 readlink d'un texte vide : ENOENT | mineur | corrigé | c12 |
| P9 restes de 6e (noyaufs), docs | mineur | retirés, tests réécrits | c12, c13 |
| P10 nlink de /proc + processus | mineur | corrigé, testé | c12 |
| P11 petits écarts | mineur | O_ACCMODE 3, find_map, commentaires ; O_PATH d'un tube fermé : écart écrit | c12, c13 |
| P1 open de /proc/self/fd/N d'un fichier nommé : panique | grave | corrigé (Monte::chemin_du_saut), testé | c13 |
| P2 lien magique et RESOLVE_BENEATH | moyen | corrigé (EXDEV), testé | c13 |
| P3 texte des liens | mineur | rouvert et O_PATH d'un tube corrigés ; (deleted) par le nom et renommage : écart écrit (pas de dentry) | c13 |
| P13 exe lien magique | mineur | corrigé | c13 |
| A3 TUBES quitté au dernier bout | mineur | corrigé | c13 |
| A4 poll_oneoff : horloge échue publiée | mineur | corrigé, testé ; écarts avec wasmtime écrits | c14 |
| P-hors path_filestat_get (Reste de 6e) | panique possible | corrigé | c14 |

Vérification : état final verifier : 0 ; les 15 instantanés verifier : 0 (c04 refait : include sys/mman.h) ; rejeu des 17 patchs : arbre final identique.
