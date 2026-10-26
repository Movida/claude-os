# Relecture de fin de 6d : la construction, les tests et l'historique

Rien n'est bloquant : les 10 commits passent verifier-historique.sh et aucun binaire ni jeton n'est dans le dépôt. Il y a un défaut de commentaire, six écarts à corriger avant le push (C1 à C6) et des suggestions.

Je n'ai rien modifié dans le dépôt. Les essais ont été faits sur une copie, et le vrai cache de claude n'a pas été touché.

## Résultat de `verifier-historique.sh etape-06c HEAD`
Lancé une seule fois, sur une machine peu chargée. Code 0, les dix commits sont OK, sans avertissement, et l'arbre final est identique à HEAD. Le worktree a été retiré et le dépôt est propre.

| Sujet | Résultat |
|---|---|
| Outillage : verifier.sh demande a chaque etape comment demarrer QEMU | OK |
| RLIMIT_CPU remplace le budget de temps | OK |
| les signaux enregistres, et un numero par programme | OK |
| futex, uname, sched_getaffinity, prctl | OK |
| les points de montage | OK |
| eventfd et epoll | OK |
| le chemin canonique des fichiers ouverts | OK |
| /proc | OK |
| /sys | OK |
| claude --version | OK |

Il y a dix commits, pas onze : un d'outillage et neuf de l'étape, autant que le plan en prévoyait. Rien ne semble manquer.

## Constats, du plus grave au moins grave

**C1. Écart : aucun test ne vérifie quand RLIMIT_CPU se déclenche.**
- **Preuve :** sur la copie, j'ai changé la comparaison dans noyau/src/tache.rs:351 pour que la limite tombe à 2 s au lieu de 1. `make tests-qemu` passe quand même (code 0). Le message du noyau affiche la limite (« RLIMIT_CPU 1 s »), pas le temps mesuré, et calcul-long finit à 1,5 s, avant la limite doublée.
- **Introduit par :** « RLIMIT_CPU », et « les signaux enregistrés » pour xcpu-ignore.
- **Correction :** xcpu-ignore lit CLOCK_PROCESS_CPUTIME_ID au moment où il voit rlim_cur passer à 2. Il n'écrit « ok » que si ce temps est entre 1,0 et 1,1 s, ce qui est vrai aussi sous Linux.

**C2. Écart : `linux/signaux.c:137` est un test qui dit « ok » quoi qu'il arrive.**
- **Preuve :** la ligne est `verifier(1, "SIGUSR2 debloque ensuite : rien ne se passe")`. Au moment du déblocage, l'action de SIGUSR2 est encore SIG_IGN, donc la ligne ne peut pas échouer. C'est le piège déjà noté en 6c dans fin-d-etape.
- **Introduit par :** « les signaux enregistrés ».
- **Correction :** remettre SIG_DFL avant de débloquer. Si le signal en attente n'avait pas été effacé, le programme serait tué (code 140), chez nous comme sur l'hôte. Puis vérifier `en_attente() == 0`.

**C3. Écart, lu mais pas mesuré : risque pour la CI dans proc.c (statm).**
- **Ce qui est faux :** proc.c:251 exige sur l'hôte `anonymes >= 64`. Sur les noyaux 6.2 à 6.15, statm lit les compteurs RSS de façon approchée, par défaut : ce qu'un processeur n'a pas encore reporté (jusqu'à max(32, 2 × nombre de CPU) pages) n'est pas compté. La lecture exacte n'est arrivée, de mémoire, qu'en 6.16.
- **Preuve :** sur 6.18, une sonde qui touche 20 pages sur le CPU 0 puis 44 sur le CPU 1 voit exactement 64. Sur un noyau 6.8 ou 6.11, comme celui de la CI, le même cas verrait 32. Il échouerait donc si le programme change de processeur pendant ses fautes, ou sur un hôte de plus de 48 CPU.
- **Ce que le plan prévoyait :** une tolérance qui ne couvre que le compte par excès.
- **Introduit par :** « /proc ».
- **Correction :** sur l'hôte, ne vérifier exactement que la taille et `anonymes > 0`, ou fixer le processeur et toucher 1024 pages avec une marge.

**C4. Écart : le binaire du cache n'est vérifié qu'une fois, et le fichier temporaire a un nom fixe.**
- **Preuve :** la cible `$(CLAUDE)` n'a aucun prérequis. J'ai mis un faux binaire « corrompu » dans un cache de la copie : `make -q` le dit à jour, et l'archive le prendrait tel quel. Même chose si CLAUDE_SHA256 change sans changer CLAUDE_VERSION.
- **Fichier temporaire :** `$@.tmp` a un nom fixe, dans un cache partagé entre le dossier de travail, les worktrees et les sous-étapes. Deux `make` en même temps écrivent le même fichier. Un Ctrl+C pendant curl laisse jusqu'à 291 Mo que rien n'efface.
- **Introduit par :** « claude --version ».
- **Correction :** mettre l'empreinte dans le nom du fichier du cache, ou revérifier la somme à chaque construction (environ 0,5 s). Utiliser `mktemp` avec un `trap`.

**C5. Écart : DUREE = 30 s s'applique aussi à test-garde et test-gros.**
- **Preuve :** QEMU_TEST, à Makefile:696, partage DUREE. Ces deux noyaux n'éteignent pas QEMU, donc chacun attend 30 s au lieu de 12. Sur la copie, `make tests-qemu` prend 88 s, dont 60 s pour ces deux scénarios. Avec tests.cpio, test-gros exécute aussi pour rien toute la suite de tests. verifier-historique et la CI paient 36 s de plus pour chaque commit de 6d.
- **Introduit par :** « claude --version ».
- **Correction :** leur donner leur propre délai, et une archive minimale à test-gros.

**C6. Écart : `make capture` photographie le chargeur au milieu de la lecture de l'archive.**
- **Preuve :** la recette prend l'écran à 1,5 s et coupe QEMU à 3 s. L'archive se lit en 3,8 s. Essayé : ecran.png ne montre que les trois lignes [16 bits].
- **Introduit par :** « claude --version », qui a mis claude dans l'archive.
- **Correction :** attendre qu'une ligne voulue apparaisse dans serial.log avant le `screendump`.

**C7. Défaut de commentaire : la macro `image` parle encore de NOM-archive.bin.**
- **Ce qui est faux :** Makefile:77-79 dit « en passant par NOM-noyau.bin, NOM-archive.bin et NOM-chargeur.bin ». La macro ne fabrique plus NOM-archive.bin.
- **Introduit par :** « claude --version ».
- **Correction :** enlever NOM-archive.bin de la phrase.
- **À noter :** de vieux fichiers *-archive.bin traînent dans le dossier de David. `make clean` les efface.

**C8. Suggestion : `make trace` se tait si strace manque ou échoue.**
- **Ce qui est faux :** les erreurs de env et de strace partent aussi à /dev/null, la section « sous Linux » sort vide, et make répond 0.
- **Correction :** `command -v strace >/dev/null || { echo "strace manque"; exit 1; }` au début. Puis garder le code du tuyau : `code=$${PIPESTATUS[0]}; rm -rf $$vide; test $$code -eq 0 || exit 1`.
- **Ce qui va bien :** lancé deux fois sur la copie, la section hôte ne contient que des noms (573 lignes, 39 noms, aucun socket ni connect). claude n'a créé aucun fichier hors de son HOME vide, d'après des instantanés de /tmp, /var/tmp, /dev/shm et du HOME avant et après. La section noyau ne contient que des lignes [trace], [linux] et claude.

**C9. Suggestion : « claude --version » mélange plusieurs changements logiques.**
Il contient le téléchargement et le cache de claude (un choix qui engage la licence, que CLAUDE.md voudrait dans un commit à part), la machine de l'étape (virtio, Nehalem, 2 Gio), la macro sans copie, les images de test sur la petite archive, DUREE, `make trace` et le test de formats::elf. On pourrait le couper en trois : la machine, le binaire téléchargé et vérifié, puis le jalon.

**C10. Suggestion : trois mesures différentes du temps de lecture virtio.**
Le Makefile dit 3,3 s à la ligne 65 et 3,8 s à la ligne 560, verifier.sh dit 3 s, et les messages de « Outillage : verifier.sh demande à chaque étape comment démarrer QEMU » et « claude --version » reprennent ces chiffres. Dire de quoi chaque nombre est la mesure. Ici, claude termine 7,2 s après le lancement de QEMU, et l'image démarre aussi avec `-m 1G`, comme le dit le commentaire.

**C11. Suggestion : les commentaires ajoutés en 6d dans racine/etc/demarrage n'ont pas d'accents.**
Le reste du fichier en a. Le lanceur saute les commentaires et ne les affiche jamais, donc rien n'oblige à les en priver.

**C12. Suggestion : proc.c ne lit pas statm par morceaux.**
Le plan prévoyait des lectures de 1, 7 et 1024 octets pour maps et pour statm. proc.c ne le fait que pour maps.

## Vérifié sans rien trouver
- **Image :** boot.bin est le chargeur, le noyau et programmes.cpio collés, complétés de zéros au secteur. Taille exacte vérifiée par `cmp`. boot.asm lit bien (ARCHIVE_OCTETS+511)/512 secteurs.
- **Téléchargement :** sur la copie, avec une URL `file://` vers de fausses archives et un autre cache. Une somme fausse, une archive tronquée ou une URL absente laissent toutes le cache vide et donnent le code 2 (pipefail). Sans HOME, le cache serait /.cache, et mkdir échoue clairement.
- **Dépendances :** programmes.cpio, boot.bin et tests.cpio dépendent de FORCE. Toute modification de archive.txt, de racine/etc/demarrage ou d'un programme reconstruit donc l'archive. Un make à vide prend 1,1 s.
- **`make clean` :** il ne reste que les fichiers suivis. Le cache de claude est gardé exprès.
- **Tests C sur l'hôte :** signaux, systeme, evenements et proc rendent 0 aussi sous `taskset`, avec une pile illimitée, avec des signaux ignorés hérités et sous `nice`. Aucune écriture n'est tentée sous /proc/sys ni /sys. glibc 2.39 lit cpu/possible pour get_nprocs_conf (sonde), donc ce test ne dépend pas de la machine.
- **Lignes attendues :** elles sont toutes spécifiques. Les tests sur l'hôte passent par pipefail, le code de sortie et l'absence d'ECHEC. Sans CLAUDE_BINAIRE, le test de formats échoue au lieu d'être sauté.
- **CI :** ni artefact ni cache. Au prochain envoi, elle télécharge claude (291 Mo), demande environ 1 Go de plus pour 6d (2 Go en tout pour les étapes), attend 30 s au démarrage de 6d et environ 90 s pour tests-qemu. curl n'a pas de nouvel essai : une panne du registre npm rend la CI rouge.
- **Dépôt :** aucun binaire suivi. Le plus gros objet fait 84 Ko et .git 41 Mo. Aucun motif de jeton.
- **Textes affichés :** aucun accent. Les seules chaînes accentuées (« nœuds perdus », dans fichiers/src/index.rs) viennent de 6b.
- **Fichiers hors du dépôt :** le binaire dans ~/.cache/claude-os (291 Mo), la socket /tmp/qemu-mon-os.sock de `make capture`, et le HOME temporaire de `make trace`, qui est effacé.
