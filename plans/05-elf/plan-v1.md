# Étape 5 : exécuter un binaire Linux — plan

État de départ : dépôt propre sur `main`, au tag `etape-04`. gcc 13.3 et libc.a (glibc 2.39 d'Ubuntu) sont déjà dans le devcontainer et sur le runner CI ubuntu-24.04 : **rien à télécharger**.

Un `gcc -static` de « bonjour » donne un ELF ET_EXEC à 0x400000 (4 PT_LOAD + PT_TLS + GNU_RELRO, 767 Kio). Au démarrage, il appelle : brk, arch_prctl(SET_FS), set_tid_address, set_robust_list, rseq, prlimit64, readlinkat(/proc/self/exe), getrandom, mprotect, fstat, write, exit_group.

## Sous-étapes (dossier `05-elf/`, un commit chacune)

1. **Outillage** : `actions/checkout@v4` → `@v5` (Node 20 abandonné).
2. **Anneau 3 et instruction `syscall`.** La GDT reçoit les segments utilisateur, dans l'ordre qu'impose MSR_STAR. Le TSS reçoit RSP0. On active EFER.SCE et on règle STAR, LSTAR et FMASK. Le point d'entrée est en asm, avec `swapgs` et une zone par processeur (le modèle de Linux, prêt pour le multiprocesseur). Avant `sysretq`, on vérifie que RCX est canonique, sinon on repasse par `iretq` (CVE-2012-0217).
   *Pourquoi pas `int 0x80`* : en 64 bits, il prend l'ABI 32 bits (d'autres numéros, des pointeurs tronqués). La glibc 64 bits n'utilise que `syscall`, qui est aussi bien plus rapide. Quant à `sysenter`, il n'existe pas en mode long sur AMD.
3. **Un espace d'adressage par programme.** Chaque programme a sa PML4 : la moitié basse est à lui, la moitié haute est partagée avec le noyau. SMEP et SMAP sont activés si le processeur les a, avec `stac`/`clac`. Les copies utilisateur vérifient les bornes, et une table d'exceptions rend -EFAULT (comme `copy_from_user` et l'extable de Linux). Une faute du programme le termine proprement, et le noyau continue (l'équivalent de SIGSEGV).
4. **Chargeur ELF statique.** On valide l'en-tête ELF64, en contrôlant chaque débordement possible. Les PT_LOAD sont projetés avec leurs droits. W^X est strict : un segment à la fois W et X est refusé. On vérifie l'alignement et on met le .bss à zéro. Le binaire est embarqué par `include_bytes!`. Programme de test : nasm + ld, sans libc.
5. **Pile initiale.** On y pose argc, argv, envp, puis l'auxv : AT_PHDR/PHENT/PHNUM, PAGESZ, ENTRY, RANDOM (via RDRAND, sinon le TSC, ce qui n'est pas cryptographique), UID/GID, SECURE, HWCAP, CLKTCK, PLATFORM et EXECFN. RSP est aligné sur 16 et une page de garde est posée sous la pile.
6. **SSE pour les programmes** (un choix de conception, donc un commit à part). On règle CR0/CR4, et OSXSAVE/XCR0 si le processeur a XSAVE, car les ifunc de la glibc choisissent leur memcpy d'après cpuid et xgetbv. Le noyau reste sans flottants. La sauvegarde FPU attendra l'ordonnanceur (étape 6).
7. **Appels système pour la glibc statique et un « bonjour » en C** (`gcc -static`) :
   - write, writev, exit et exit_group ;
   - brk : un vrai tas après le .bss ;
   - arch_prctl(SET_FS) : écrit FS_BASE ;
   - set_tid_address et set_robust_list ;
   - rseq : -ENOSYS ;
   - prlimit64(RLIMIT_STACK) ;
   - readlinkat : -ENOENT ;
   - getrandom ;
   - mprotect : réel, et refuse W+X ;
   - fstat(1) : un tty ;
   - les autres appels : -ENOSYS, avec le message « appel systeme inconnu : N ».

   La glibc fait elle-même ses relocations IRELATIVE et son TLS. Le programme Wasm de l'étape 4 tourne toujours, avant le programme Linux.
8. **Projet** : étape 05 terminée (CLAUDE.md, HISTORIQUE.md), après la relecture fin-d-etape.

## Vérification

`attendu.txt` sur le port série, à chaque commit. `tests-qemu` reçoit des programmes fautifs, que le noyau doit terminer proprement en continuant de tourner :
- écriture dans son propre code ;
- exécution de la pile (NX) ;
- lecture d'une adresse du noyau ;
- `hlt` ;
- `write` avec un pointeur invalide (doit rendre -EFAULT) ;
- retour avec un RCX non canonique.

## Reporté à l'étape 6

ET_DYN/static-pie et ld-linux, la pagination à la demande, mmap, l'ordonnanceur et la sauvegarde FPU.

## À relire en effort élevé (ce plan a été fait vite)

Le plan a été écrit sans relire le code de `04-wasm/noyau` (gdt.rs, pagination.rs, espace.rs) et sans confronter chaque choix aux manuels Intel et AMD ni à arch/x86 de Linux. Points à challenger en priorité :
- W^X strict : refuser les segments W+X, contre le comportement de Linux ;
- swapgs et une zone par processeur dès maintenant, ou plus tard ;
- table d'exceptions pour copy_from_user, plutôt qu'un parcours des tables de pages ;
- activer SSE/XSAVE sans sauvegarder l'état avant l'étape 6 ;
- une pile utilisateur projetée d'avance plutôt qu'à la demande.
