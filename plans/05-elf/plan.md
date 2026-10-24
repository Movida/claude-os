# Étape 5 : exécuter un binaire Linux, plan révisé

Relu le 24/10/2026 en effort élevé, contre le code de `04-wasm/` (tag `etape-04`), `CLAUDE.md`, `HISTORIQUE.md`, un vrai `gcc -static` mesuré et tracé par `strace` (gcc 13.3, glibc 2.39 d'Ubuntu 24.04), et ce que le binaire `claude` exigera à l'étape 6. La première version du plan est gardée dans `plan-v1.md`.

## En bref : ce que la relecture change

1. **Le plan ne démarrait pas.** Le chargeur dépose le noyau dans un tampon en mémoire basse, de 0x10000 à 640 Kio au plus : 576 Kio de place (moins si l'EBDA est grande). Le noyau pèse 157 Kio, le bonjour C 767 Kio (690 Kio sans ses symboles) : avec `include_bytes!`, `nasm` s'arrête sur `%error "noyau trop gros pour la memoire basse"`.
   **Correction** : le chargeur lit par morceaux, directement au-dessus de 1 Mio (le mode « irréel »), et charge à côté du noyau une **archive de programmes**, au format de l'initramfs de Linux (cpio newc). C'est aussi le chemin vers `claude` (290 Mo, plus ld-linux et la glibc) sur du vrai matériel, avant le moindre pilote de disque.
2. **Le programme devient une tâche.** Le plan ne disait pas comment « le noyau continue » quand un programme se termine ou faute. Il faut au programme sa propre pile noyau (celle que donne TSS.RSP0) et une bascule de contexte (`__switch_to_asm` de Linux). C'est la primitive de l'ordonnanceur de l'étape 6, écrite dès maintenant.
3. **Trois trous de l'entrée dans le noyau, absents du plan :**
   - **NMI et #MC sur leur propre pile (IST).** Juste après `syscall`, le processeur est en anneau 0 mais RSP vaut encore ce que le programme a choisi. Un NMI à cet instant ne change pas de pile (pas de changement de privilège) et s'empilerait à cette adresse, par exemple au milieu des données du noyau. C'est pour cela que Linux met NMI, #MC, #DB et #DF sur des piles IST.
   - **`clac` en tête de chaque talon d'interruption.** Le processeur ne remet pas le drapeau AC à zéro en entrant dans une interruption, et AC = 1 en anneau 0 désactive SMAP. Un programme n'aurait qu'à mettre AC à 1 puis à provoquer une interruption (Linux : `ASM_CLAC` en tête de `idtentry`).
   - **Décider d'après le privilège du code interrompu (CS & 3), pour TOUS les vecteurs.** Aujourd'hui toute exception autre que int3 fait paniquer le noyau. Un `int 0x80` (son entrée de l'IDT est absente : #NP) ou un `icebp` (#DB) venus d'un programme doivent l'arrêter, lui, pas le noyau.
4. **W^X strict : oui pour les segments ELF, non pour mprotect et mmap.** JavaScriptCore, le moteur JavaScript de Bun, donc de Claude Code, réserve sur Linux x86_64 un domaine de 1 Gio de mémoire JIT à la fois inscriptible et exécutable. Un noyau qui refuse W+X dans mprotect ou mmap ne fera jamais tourner `claude`.
5. **SSE sans XSAVE.** Activer des états (AVX, AVX-512) qu'on ne sait pas encore sauvegarder, c'est poser une mine pour l'étape 6. Et le processeur par défaut de QEMU (qemu64) n'a pas XSAVE : ce chemin ne serait jamais testé. Sans CR4.OSXSAVE, la glibc voit AVX comme inutilisable et choisit d'elle-même ses versions SSE2.
6. **Pas de `swapgs` avant le multiprocesseur**, qui n'est pas sur la feuille de route. On écrit le même code d'entrée que Linux, sans `swapgs` et adressé par RIP au lieu de GS (détail plus bas).
7. **ELF et cpio lus par une bibliothèque testée sur l'hôte**, comme l'interpréteur de l'étape 4. Ce sont des entrées hostiles : le bon terrain pour les fichiers corrompus et le fuzzing.
8. **Un ordre de commits où chacun se vérifie dans QEMU.** L'ancien commit 2 (anneau 3) n'avait rien à exécuter : ni tables de pages utilisateur, ni chargeur.
9. **Le test « retour avec un RCX non canonique » est impossible tel quel.** Comme Linux (`TASK_SIZE_MAX`), la dernière page de la moitié basse n'est jamais projetable, donc RCX revient toujours canonique. On teste qu'un ELF qui vise cette page est refusé, et on garde la vérification avant `sysretq`, qui servira quand le noyau changera RIP (exec, signaux).
10. **Les chemins « si le processeur l'a » sont testés.** Un second démarrage avec `-cpu max` (SMEP, SMAP, UMIP, RDRAND, XSAVE) : qemu64 n'en a aucun.

## Les cinq points à challenger : verdicts

| Point | Verdict | Pourquoi |
|---|---|---|
| W^X strict | Gardé pour les PT_LOAD, abandonné pour mprotect et mmap | `ld` n'émet plus de segment RWX (il le signale depuis binutils 2.39) : le refuser ne coûte rien. Mais le JIT de JavaScriptCore a besoin de pages RWX, que Linux permet. |
| `swapgs` et zone par processeur | Reportés au multiprocesseur | Linux range le RSP du programme dans `TSS.sp2` et prend sa pile noyau dans une variable par processeur. Avec un seul processeur, ce sont la TSS unique et une variable, adressées par RIP : même code, sans `swapgs`. Le noyau ne touche jamais GS (la cible x86_64-unknown-none n'a ni TLS ni protection de pile), la base GS du programme reste donc la sienne. `swapgs` est la source de failles la plus fournie de l'entrée x86 (CVE-2014-9322, CVE-2019-1125) : on ne l'écrit que le jour où il sert. CR4.FSGSBASE reste éteint jusque-là, sinon un programme pourrait changer sa base GS lui-même. |
| Table d'exceptions plutôt que parcours des tables | Gardée | C'est la seule qui marchera avec la pagination à la demande (une page absente n'est pas une erreur) et avec les threads (un parcours est périmé dès qu'un autre thread fait munmap). Une seule routine `rep movsb` : après une faute, RCX donne le nombre d'octets non copiés. La vérification des bornes reste indispensable : en anneau 0, le processeur laisse lire les pages du noyau, le bit U/S ne protège rien dans ce sens. |
| SSE et XSAVE sans sauvegarde | SSE seul (FXSR), XSAVE à l'étape 6 | Voir le point 5. Le programme part d'un état propre : `fninit`, MXCSR = 0x1F80. |
| Pile projetée d'avance | Gardée : 128 Kio, rien de projeté en dessous | La croissance à la demande viendra avec la pagination à la demande. `prlimit64` annonce 8 Mio, comme Linux : ce n'est qu'une limite. Un débordement fait une faute, et le programme est arrêté. |

## Sous-étapes

Dossier `05-elf/`, copie de `04-wasm/` faite dans son premier commit (pas de commit de copie). Chaque commit passe `verifier.sh` ; on indique ce qu'on doit lire sur le port série.

**0. Outillage.** `actions/checkout@v5` (Node 20 abandonné). Le Dockerfile installe nommément `gcc`, `libc6-dev` (c'est lui qui fournit `libc.a`) et `strace` : aujourd'hui, ils ne sont là que parce que l'image de base les apporte.

**1. Le chargeur lit par morceaux, directement au-dessus de 1 Mio.** A20 et carte E820 d'abord. Puis le mode « irréel » : un passage éclair en mode protégé charge dans DS et ES un segment de 4 Gio ; de retour en mode réel, le processeur garde la limite de 4 Gio dans son cache de descripteurs. Les appels au BIOS marchent toujours, et `a32 rep movsd` recopie chaque morceau de 32 Kio du tampon vers sa place. On refait ce passage avant chaque copie, au cas où le BIOS aurait rechargé ses segments. Les comptes de secteurs passent sur 32 bits (`claude` en fera près de 600 000), et on vérifie avec la carte E820 que la destination est de la mémoire libre. La recopie en 64 bits disparaît, et avec elle la limite de 576 Kio.
- *Écartés* : int 0x15, ah = 0x87 (le BIOS ferait la copie à notre place) ; un aller-retour complet en mode protégé par morceau, comme GRUB (plus de code pour le même résultat) ; la lecture directe au-dessus de 1 Mio par l'adresse 64 bits du paquet EDD (peu de BIOS la prennent en charge).
- *Vérification* : le démarrage habituel, et un noyau gonflé exprès au-delà de 1 Mio (fonctionnalité de test) qui vérifie son dernier octet.

**2. Une archive de programmes : l'initramfs.** Le chargeur charge, juste après la place qu'occupe le noyau en mémoire (fichier, .bss et piles, calculée par le Makefile comme le champ `init_size` du protocole de démarrage de Linux), une archive cpio « newc » (magique 070701), le format de l'initramfs de Linux. Il passe au noyau une structure d'informations de démarrage, comme les `boot_params` de Linux : carte de la mémoire, adresse et taille de l'archive. Elle pourra grandir plus tard (ligne de commande, ACPI, chargeur UEFI).
- Le noyau réserve l'archive dans l'allocateur de démarrage : le buddy ne la donnera jamais.
- L'archive est fabriquée par notre propre script (`archive.sh`, quelques `printf`), comme Linux le fait avec son `usr/gen_init_cpio.c` plutôt qu'avec l'outil `cpio`.
- Le programme Wasm quitte `include_bytes!` pour l'archive. Le noyau exécute chaque programme de l'archive, dans l'ordre, reconnu à ses premiers octets (`\0asm` ou `\x7fELF`), comme les « binfmt » de Linux.
- La lecture de l'archive, puis de l'ELF au commit 4, vit dans une bibliothèque `no_std`, sans `unsafe`, testée sur l'hôte par `make tests-hote` : archive tronquée, champ qui n'est pas en hexadécimal, taille qui déborde, archive sans `TRAILER!!!`.
- *Vérification* : le noyau liste l'archive, et le bonjour Wasm tourne depuis elle.

**3. Un espace d'adressage par programme.** Chaque programme a sa PML4 : la moitié basse est à lui, la moitié haute reçoit une copie des 256 entrées du noyau, qui désignent les mêmes tables (le noyau est le même partout).
- Le bit U (utilisateur) est posé à tous les niveaux de la moitié basse, jamais dans la moitié haute.
- Les tables viennent du buddy. Aujourd'hui, `pagination.rs` ne sait les prendre qu'à l'allocateur de démarrage, cédé juste après : il faut le brancher sur le buddy.
- Adresses permises : de 64 Kio (le `vm.mmap_min_addr` des distributions : un pointeur nul fait toujours faute) à 0x7fff_ffff_f000 (le `TASK_SIZE_MAX` de Linux).
- Toute allocation demandée par un programme est faillible : -ENOMEM, jamais une panique du noyau.
- Destruction : revenir d'abord sur la PML4 du noyau, puis seulement rendre cadres et tables (sinon on libère les tables dont le processeur se sert).
- *Vérification* : créer un espace, y projeter une page, l'écrire par son adresse utilisateur, le détruire. `pages::libres()` doit revenir au même nombre (« memoire rendue : ok »).

**4. Le chargeur ELF.** Une validation complète, où chaque addition est vérifiée : ELFCLASS64, petit-boutiste, EM_X86_64, ET_EXEC seulement (ET_DYN et PT_INTERP refusés avec un message clair), `e_phentsize` = 56, `p_filesz` ≤ `p_memsz`, `p_offset + p_filesz` dans le fichier, `p_vaddr` ≡ `p_offset` modulo 4096, segments PT_LOAD croissants et disjoints, tous dans les adresses permises, point d'entrée dans un segment exécutable, aucun segment W+X.
- Chaque page est un cadre neuf mis à zéro, où l'on copie la part du fichier qui lui revient : le .bss est nul d'office. La copie passe par la projection directe, pas par l'adresse utilisateur : rien à ouvrir côté SMAP.
- Le chargeur calcule l'adresse des en-têtes de programme en mémoire, pour AT_PHDR.
- *Vérification* : le programme de test (nasm + ld, sans libc) est projeté, avec ses segments et son point d'entrée affichés. Sur l'hôte : le vrai `gcc -static` et ses variantes corrompues.

**5. Anneau 3 et instruction `syscall`.** C'est un choix de conception important, d'où un commit à part.
- **GDT**, dans l'ordre qu'impose le registre STAR : 0x08 code noyau, 0x10 données noyau, 0x18 code 32 bits utilisateur laissé nul, 0x20 données utilisateur, 0x28 code 64 bits utilisateur, 0x30 TSS. Le descripteur nul en 0x18 interdit le mode de compatibilité : aucun programme 32 bits, donc moins de surface d'attaque.
- **Registres** : EFER.SCE ; STAR ; LSTAR (l'entrée) ; FMASK, qui coupe en entrant IF, TF, DF, AC, NT, IOPL et le reste, comme Linux ; CSTAR vers un talon qui refuse ; SYSENTER_CS à 0, pour que `sysenter` fasse une faute de protection.
- **L'entrée, en assembleur** : le RSP du programme est mis de côté dans `TSS.rsp2`, puis on prend la pile noyau du programme et on y construit le même cadre que pour les interruptions (le `pt_regs` de Linux : un seul format pour tout ce qui entre dans le noyau). Les interruptions sont réactivées pendant l'appel : une écriture de 1024 octets sur le port série dure 90 ms, l'horloge et le clavier ne doivent pas attendre. Retour par `sysretq` si RCX est canonique (CVE-2012-0217), sinon par `iretq`.
- **Pourquoi pas `int 0x80`** : en 64 bits, il donne l'ABI 32 bits (d'autres numéros, des pointeurs tronqués), et la glibc 64 bits n'utilise que `syscall`, bien plus rapide. Ni `sysenter`, absent du mode long chez AMD.
- **Le programme est une tâche** : sa pile noyau (16 Kio, le `THREAD_SIZE` de Linux, avec sa page de garde ; dans `linker.ld`, puisqu'il n'y a qu'un programme à la fois), son contexte, et `basculer(ancien, nouveau)`, le `__switch_to_asm` de Linux. Le premier basculement « revient » dans un trampoline qui fait `iretq` vers l'anneau 3, tous les registres à zéro (rien du noyau ne doit fuir), FS, GS et leurs bases à zéro. `exit` rebascule vers le noyau, qui détruit alors l'espace d'adressage.
- **NMI et #MC** reçoivent leur pile IST, à côté de celle de la double faute.
- *Vérification* : « [linux] Bonjour depuis l'anneau 3 » écrit par `write`, puis « code de sortie 42 ».

**6. Un programme fautif est arrêté, le noyau continue.** Toute exception venue de l'anneau 3 termine le programme, avec un message à la Linux (« segfault at 0 ip ... error 4 ») et le code de sortie 128 + le signal (139 pour SIGSEGV). Une exception en anneau 0 reste une panique. Le programme a aussi un budget de temps, le carburant des programmes Wasm (ici RLIMIT_CPU) : l'horloge arrête un programme qui dépasse 1 s, après avoir acquitté l'IRQ.
- *Vérification* : les programmes fautifs (liste plus bas), tous dans une même archive, en un seul démarrage.

**7. Copies utilisateur, SMEP, SMAP et UMIP.**
- `copier_depuis_utilisateur` et `copier_vers_utilisateur` vérifient d'abord les bornes, puis font `stac ; rep movsb ; clac`. Une table d'exceptions (une section `__ex_table`, cherchée par le gestionnaire de faute de page) fait sauter la faute vers la sortie, avec le nombre d'octets non copiés : l'appel rend -EFAULT.
- Jamais d'accès à la mémoire du programme sous un verrou : on copie dans un tampon du noyau, puis on écrit. C'est une règle de Linux, indispensable quand une faute pourra dormir.
- SMEP, SMAP et UMIP s'ils existent. UMIP interdit aux programmes `sgdt` et `sidt`, qui donnent des adresses du noyau. Le `clac` en tête des talons est conditionnel : sur un processeur sans SMAP, `clac` est une instruction invalide. Linux réécrit son code au démarrage (ses « alternatives ») ; ici, un test d'un octet suffit.
- *Vérification* : `write` avec un pointeur du noyau, un pointeur non projeté, une plage qui franchit la limite : -EFAULT ; puis les mêmes sous `-cpu max`, SMAP actif.

**8. La pile initiale.** De haut en bas : les chaînes (argv, envp, « x86_64 », le nom du programme), les 16 octets d'AT_RANDOM, puis l'auxv, envp, argv et argc, RSP aligné sur 16.
- L'auxv : AT_PHDR, AT_PHENT, AT_PHNUM, AT_PAGESZ, AT_ENTRY, AT_BASE = 0, AT_FLAGS = 0, AT_UID, AT_EUID, AT_GID, AT_EGID, AT_SECURE = 0, AT_RANDOM, AT_HWCAP (cpuid), AT_HWCAP2 = 0, AT_CLKTCK = 100, AT_PLATFORM, AT_EXECFN.
- AT_RANDOM sert à la glibc pour le canari de pile et la garde des pointeurs ; sans lui, ce seraient des constantes devinables. Il vient de RDRAND si le processeur l'a, sinon du TSC, ce qui n'est pas cryptographique : à refaire avant TLS.
- *Vérification* : le programme asm affiche argc et argv[0], et retrouve AT_PAGESZ et AT_ENTRY.

**9. SSE pour les programmes.** Un choix de conception, donc un commit à part.
- CR0 : EM = 0, MP = 1, NE = 1, TS = 0. CR4 : OSFXSR et OSXMMEXCPT. Pas d'OSXSAVE.
- Le noyau, compilé sans SSE, ne touche jamais à ces registres, et un seul programme tourne à la fois : rien à sauvegarder pour l'instant.
- À l'étape 6 : XSAVE, avec sauvegarde à chaque bascule. Linux a abandonné la sauvegarde paresseuse après LazyFP (CVE-2018-3665). XCR0 sans AMX, que Linux n'accorde que sur demande.
- *Vérification* : un programme asm fait un calcul SSE2 et l'affiche.

**10. Les appels système de la glibc statique, et un bonjour en C** (`gcc -static`). Voici ce qu'appelle le programme, mesuré dans l'ordre : brk, arch_prctl(SET_FS), set_tid_address, set_robust_list, rseq, prlimit64, readlinkat, getrandom, brk, mprotect, fstat, write, exit_group.
- `write`, `writev`, `exit` et `exit_group`. `writev` sert à la glibc pour ses erreurs fatales : sans lui, elles seraient muettes.
- `brk` : un vrai tas après le .bss (valeur à l'octet près, projection à la page), plafonné par un budget mémoire du programme, comme le magasin Wasm.
- `arch_prctl(SET_FS, GET_FS)` : la base FS, celle du TLS.
- `set_tid_address` rend l'identifiant 1 ; `set_robust_list` rend 0.
- `rseq` : -ENOSYS ; la glibc s'en passe.
- `prlimit64(RLIMIT_STACK)`, en lecture : 8 Mio, et infini pour la limite dure.
- `readlinkat` : -ENOENT, puisqu'il n'y a pas encore de fichiers.
- `getrandom` : même source que AT_RANDOM.
- `mprotect` : réel. La glibc protège sa zone RELRO et s'arrête si ça échoue. W+X permis, comme Linux.
- `fstat(1)` : un périphérique caractère ; `ioctl(TCGETS)` rend -ENOTTY. Le vrai tty viendra à l'étape 6.
- Le reste : -ENOSYS, avec le message « appel systeme inconnu : N ».
- Une **trace des appels** (`make trace`, une fonctionnalité de compilation) les affiche à la façon de `strace`, pour comparer avec `strace` sur l'hôte. Ce sera l'outil principal de l'étape 6.
- *Vérification* : « [linux] Bonjour depuis un programme C, argc=1 ... », code de sortie 0, mémoire rendue.

**11. Projet : étape 05 terminée.** `CLAUDE.md`, `HISTORIQUE.md`, et les nouveaux pièges dans le skill `fin-d-etape` (pour chaque chemin d'entrée dans le noyau : état de IF et d'AC, pile utilisée, privilège d'origine), après la relecture de fond.

## Programmes de test (`make tests-qemu`)

Tous dans une archive de test, exécutés en un seul démarrage, avec qemu64 puis `-cpu max`. Le noyau doit les arrêter un par un et continuer. À la fin, il éteint QEMU (périphérique `isa-debug-exit`) : plus d'attente d'un délai fixe.
- Écriture dans son propre code ; exécution de la pile (NX) ; lecture d'une adresse du noyau ; lecture de l'adresse 0.
- `hlt` (faute de protection) ; `int 0x80` (« ABI 32 bits non prise en charge ») ; `icebp`.
- Débordement de la pile du programme (récursion).
- Boucle infinie, arrêtée par le budget de temps.
- `write` avec un pointeur invalide : -EFAULT, le programme continue et le dit ; un appel inconnu : -ENOSYS.
- ELF refusés : segment W+X (`ld -N`), segment dans la dernière page, ET_DYN, en-tête tronqué.

Le scénario de l'étape 4, la pile du noyau qui déborde, reste tel quel.

## Reporté à l'étape 6

- ET_DYN, ld-linux et la glibc partagée.
- mmap et la pagination à la demande : JavaScriptCore réserve 1 Gio d'un coup et ne s'en sert qu'au fur et à mesure.
- L'ordonnanceur, les threads (clone, futex) et la sauvegarde XSAVE.
- Le tty (termios, taille de la fenêtre) : Claude Code est une interface plein terminal.
- Un vrai générateur aléatoire : TLS en dépend.
- Un système de fichiers en mémoire, rempli depuis l'archive comme l'initramfs de Linux, et `/proc/self/exe`.
- KPTI (Meltdown, sur les processeurs Intel d'avant 2018), PCID et pages globales ; l'ASLR ; le vDSO.

Ce que `claude` exigera du processeur : au moins SSE4.2, et AVX2 selon les versions (deux rapports de juillet 2026 se contredisent). Il faudra donc XSAVE, et `-cpu max` dans QEMU.

## Pour l'environnement et les prochaines sessions

- Dépendances nommées dans le Dockerfile (commit 0).
- `-cpu max` en plus de qemu64 pour les tests de l'étape 5.
- La trace des appels système (commit 10), à comparer avec `strace` sur l'hôte.
- L'arrêt de QEMU par le noyau à la fin des tests.
- Ce plan fait foi pour la session de travail dans le devcontainer : elle le lit avant de commencer.

## Sources

- Mesures : `gcc -static -O2` d'un printf (glibc 2.39, Ubuntu 24.04) : ELF ET_EXEC à 0x400000, 785 328 octets (706 584 sans symboles), 4 PT_LOAD, PT_TLS, GNU_RELRO, 22 relocations IRELATIVE ; appels relevés par `strace`.
- JavaScriptCore, `jit/ExecutableAllocator.cpp` : [opensource.apple.com](https://opensource.apple.com/source/JavaScriptCore/JavaScriptCore-7611.2.7.0.4/jit/ExecutableAllocator.cpp.auto.html). Hors de Darwin, un seul domaine JIT inscriptible et exécutable, de 1 Gio sur x86_64.
- Processeur exigé par `claude` : [issue 75802](https://claudeissues.com/issue/75802-bug-darwin-x64-ships-avx2-requiring-bun-while-linux-x64-ships-baseline-sigill-on) (2.1.204, Bun « baseline », SSE4.2) et [issue 80443](https://claudeissues.com/issue/80443-bug-claude-code-fails-with-sigill-on-pre-sse4-1-cpus-request-for-a-lower-baselin) (2.1.218, instructions AVX2 relevées).
- Linux : `arch/x86/entry/entry_64.S` (entrée `syscall`, `ASM_CLAC` des `idtentry`), `arch/x86/include/asm/page_64_types.h` (`TASK_SIZE_MAX` et la faille de `sysret`), `Documentation/arch/x86/kernel-stacks.rst` (piles IST), `Documentation/arch/x86/boot.rst` (`init_size`, `ramdisk_image`), `usr/gen_init_cpio.c`.
