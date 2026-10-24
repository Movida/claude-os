# Étape 5 : relecture de fond, les constats

Relecture du 24/10/2026, avant le premier push (skill `fin-d-etape`, cas A, BASE = `etape-04`, 11 commits).

Comment on a relu : quatre relecteurs indépendants, lancés sans nos conclusions (le chargeur et le Makefile ; l'entrée dans le noyau ; la mémoire et les appels système ; la bibliothèque `formats/`). Puis 60 millions d'ELF et 40 millions d'archives cpio abîmés passés au fuzzing (aucune panique), des mutations volontaires (toutes détectées par les tests), et des cas d'erreur provoqués : `-cpu qemu32`, de 2 Mio à 6 Gio de mémoire, processeur sans NX, image tronquée, NMI injecté pendant un programme.

**Bilan** : aucune faille d'entrée ou de sortie du noyau exploitable, aucune fuite de pages, aucune panique qu'un programme puisse provoquer. Deux vrais défauts, reproduits, et une série de points de robustesse.

Chaque correction sera repliée dans le commit qui avait introduit le défaut (indiqué entre crochets).

## Deux vrais défauts, reproduits

1. **Les registres x87/MMX fuient d'un programme au suivant** [commit 9, SSE]. `fninit` remet le contrôle à zéro, mais pas les données de ST0-7 / MM0-7, et `pxor` n'efface que les XMM. Reproduit : un programme écrit dans mm0, le suivant y lit « STERCES! ». Correction : un seul `fxrstor` depuis une image initiale de 512 octets (FCW = 0x37F, MXCSR = 0x1F80, tout le reste à zéro), comme `init_fpstate` dans Linux. Les deux programmes rejoignent `tests-qemu`, et le commentaire faux de `sse.rs` est corrigé.
2. **`brk` contourne le budget de temps d'une seconde** [commit 10]. Un `brk` de 100 Mio met ses pages à zéro interruptions coupées (sous le verrou du processus) : les tics de l'horloge tombés pendant ce temps sont perdus. Reproduit : 300 allers-retours de `brk` tournent 18 s sans être arrêtés, et l'horloge du noyau retarde d'autant. Correction : le verrou est pris page par page, les interruptions passent entre deux pages. Un test « brk-boucle » doit finir arrêté pour dépassement de temps.

## Le chargeur, pour le vrai matériel [commit 1]

3. La copie en mode irréel se fait interruptions ouvertes : une IRQ du BIOS (l'USB, par exemple) peut ramener la limite de DS à 64 Kio, ou abîmer ECX, ESI ou EDI au milieu de `rep movsd`. Correction : interruptions coupées du passage en mode irréel jusqu'à la fin de la copie.
4. La lecture de la carte E820 est moins prudente que celle de Linux (`arch/x86/boot/memory.c`) : le BIOS écrit directement dans notre structure, alors que certains BIOS supposent le même tampon à chaque appel, et une carte interrompue au milieu est gardée. Correction : un tampon fixe recopié zone par zone, et la carte jetée si le BIOS cesse de répondre « SMAP ».
5. Aucune nouvelle tentative après une erreur de lecture du disque. Avec les quelque 9 000 lectures qu'il faudra pour `claude`, une erreur passagère arrêterait tout. Correction : trois essais, avec une réinitialisation du disque entre chacun, comme GRUB.
6. Une archive vide fait vérifier une plage vide dans la carte E820, ce qui peut la faire refuser. Correction : rien à vérifier ni à lire quand l'archive fait 0 secteur.

## Le Makefile [commits 2 et 6]

7. Si `nm` ne trouve pas `__bss_fin`, le calcul de la place du noyau donne en silence près de 2 Gio. Correction : un test dans le Makefile, et une erreur d'assemblage au-delà d'une borne raisonnable.
8. L'archive de test ne dépend pas de `archive.sh`, et une archive à moitié écrite reste sur le disque si le script échoue. Correction : la dépendance, et `.DELETE_ON_ERROR`.

## Le noyau : petits défauts [commits 3, 4 et 5]

9. `exit(256)` affiche 256 et `exit(-1)` affiche -1 ; Linux ne garde que l'octet du bas. Correction : code & 0xff.
10. « code en place : ECHEC » s'affiche à tort quand il reste moins de 16 octets après le point d'entrée.
11. La lecture et l'écriture dans l'espace d'un programme ne bornent pas l'adresse : une adresse de la moitié haute descendrait dans les grandes pages du noyau. Inatteignable aujourd'hui, corrigé quand même.
12. Un segment ELF posé là où va la pile est bien refusé, mais avec le message « page deja projetee ». Correction : les adresses permises aux segments s'arrêtent sous la pile, et le refus devient « hors des adresses permises ».

## Écarts avec Linux, sans effet sur la glibc aujourd'hui [commit 10]

13. `mprotect` de longueur nulle rend 0 d'abord ; `getrandom` refuse GRND_RANDOM | GRND_INSECURE (EINVAL) ; les numéros de fichier sont comparés sur 32 bits.
14. `writev` ne valide pas tous ses morceaux avant d'écrire : documenté, pas changé. Le tas est affiché à la page, et non plus à l'octet.

## La bibliothèque `formats/` [commits 2 et 4]

15. Un segment qui n'est que du .bss (rien dans le fichier) est refusé si son décalage dans le fichier est hors du fichier ou mal aligné. Linux l'accepte (ld n'en produit pas). Correction : ces deux contrôles seulement quand le segment a des octets dans le fichier.
16. Des tests manquants : vérifier la raison exacte de chaque refus ; point d'entrée sur la borne exclusive ; en-têtes de programme absents ou dans un autre segment que le premier ; binaire gcc en 2 segments (`-z noseparate-code`) ; archive avec du contenu après `TRAILER!!!`.

## Commentaires faux ou à préciser [commits 5, 6 et 10]

17. `gdt.rs` disait que le noyau n'écrit la TSS qu'en démarrant un programme : faux, chaque `syscall` y range le RSP du programme. Et la raison donnée pour la pile de secours de #DB était fausse. La vraie raison est double : les futurs points d'arrêt matériels, et le cas `mov ss` suivi d'un `syscall` (la faille CVE-2018-8897). Un test de ce cas rejoint `tests-qemu`.
18. « Un programme ne peut pas prendre toute la mémoire » est faux quand son budget (256 Mio) dépasse la mémoire de la machine. Correction : le budget devient le plus petit de 256 Mio et de la moitié des pages libres au lancement.

## Notés pour l'étape 6 (dans « Reste à faire » de HISTORIQUE.md)

- Un `iretq` qui fauterait (quand le noyau écrira RIP pour exec ou les signaux) : il faudra une entrée dans la table d'exceptions, comme `bad_iret` dans Linux.
- Les tables de pages d'un programme, hors de son budget.
- Les liens physiques de l'archive cpio.
- `formats/` relit les octets après les avoir validés : il faudra valider une copie le jour où ils viendront d'une mémoire modifiable.
- Un NMI non masqué pendant le bref passage en mode irréel.
- Une pile demandée exécutable (PT_GNU_STACK) est ignorée : la pile reste non exécutable.
