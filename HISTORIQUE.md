# Historique

L'index du projet : ce qui est fait, ce qui vient, et où le lire. Chaque étape a son récit, écrit au commit qui la clôt. Les règles de travail sont dans `CLAUDE.md`.

## Les étapes

1. Secteur de démarrage 16 bits, démarrage BIOS legacy (fait) → [le récit](historique/01.md), [`01-boot/`](01-boot/LISEZMOI.md)
2. Passage en mode protégé 32 bits, puis en mode long 64 bits (fait) → [le récit](historique/02.md), [`02-mode-protege/`](02-mode-protege/LISEZMOI.md), [`02-mode-long/`](02-mode-long/LISEZMOI.md)
3. Noyau Rust : interruptions, horloge, clavier, mémoire physique (fait) → [le récit](historique/03.md), [`03-noyau-rust/`](03-noyau-rust/LISEZMOI.md)
4. Interpréteur WebAssembly dans le noyau (d'abord une bibliothèque testée sur l'hôte avec la suite de tests officielle de Wasm), puis WASI minimal (`fd_write`, `proc_exit`) (fait) → [le récit](historique/04.md), [`04-wasm/`](04-wasm/LISEZMOI.md)
5. Chargeur ELF et premiers appels système Linux : un programme C compilé par `gcc -static` tourne dans l'anneau 3 (fait) → [le récit](historique/05.md), [`05-elf/`](05-elf/LISEZMOI.md), [le plan](plans/05-elf/)
6. Jusqu'à Claude Code, en treize sous-étapes (le découpage et le plan de chacune : `plans/06a-memoire/plan.md`) :
   - 6a. Mémoire virtuelle à la demande : zones, fautes de page servies, page de zéros, pile qui grandit, surengagement et OOM, mmap/munmap/mprotect/madvise anonymes (fait) → [le récit](historique/06a.md), [`06a-memoire/`](06a-memoire/LISEZMOI.md), [le plan](plans/06a-memoire/)
   - 6b. Système de fichiers en mémoire, descripteurs, cache des pages, mmap de fichiers (fait) → [le récit](historique/06b.md), [`06b-fichiers/`](06b-fichiers/LISEZMOI.md), [le plan](plans/06b-fichiers/)
   - 6c. Programmes dynamiques : ET_DYN, PT_INTERP, ld-linux et la glibc partagée, un lanceur (`/etc/demarrage`) (fait) → [le récit](historique/06c.md), [`06c-dynamique/`](06c-dynamique/LISEZMOI.md), [le plan](plans/06c-dynamique/)
   - 6d. `claude --version` (fait) → [le récit](historique/06d.md), [`06d-claude-version/`](06d-claude-version/LISEZMOI.md), [le plan](plans/06d-claude-version/)
   - 6e. Ordonnanceur, APIC et IO-APIC, fils (`clone3`, `futex`) (fait) → [le récit](historique/06e.md), [`06e-ordonnanceur/`](06e-ordonnanceur/LISEZMOI.md), [le plan](plans/06e-ordonnanceur/)
   - 6f. Signaux, `epoll`, `eventfd`, tubes (fait) → [le récit](historique/06f.md), [`06f-signaux/`](06f-signaux/LISEZMOI.md), [le plan](plans/06f-signaux/)
   - 6g. PCI, virtio-net, Ethernet, IPv4, UDP, DNS (fait) → [le récit](historique/06g.md), [`06g-reseau/`](06g-reseau/LISEZMOI.md), [le plan](plans/06g-reseau/)
   - 6h. TCP, sockets, générateur aléatoire (ChaCha20) → [le plan](plans/06h-tcp/)
   - 6i. `claude -p "bonjour"` : la première réponse de Claude
   - 6j. Le port série devient un vrai terminal (termios, `/dev/tty`)
   - 6k. `fork`, `execve`, un shell : l'outil Bash de Claude Code
   - 6l. virtio-blk et un système de fichiers persistant
   - 6m. Durcissement : KPTI, PCID, pages globales, ASLR, vDSO

Plus tard : un chargeur UEFI, nécessaire pour démarrer sur les PC récents sans mode Legacy/CSM.

## Les décisions

- [Le début](historique/debut.md) : d'où vient le projet, l'architecture hybride, le choix de Rust, la façon de travailler.
- [Tous les choix de conception](DECISIONS.md), étape par étape, une ligne chacun.
- [Les plans et les relectures](plans/LISEZMOI.md), écrits avant et après chaque étape.

## Ce qui reste à faire

[La liste](historique/reste-a-faire.md), mise à jour à chaque clôture : ce qui manque encore, et les écarts voulus avec Linux.

## Questions ouvertes

- Aucune pour l'instant.

## Prochaine étape

Sous-étape 6h : TCP, les sockets de flux, AF_UNIX et le générateur aléatoire ChaCha20 (qui servira aussi aux identifiants IP et aux numéros de séquence) : `claude -p` ouvrira sa connexion à l'API (le TLS est l'affaire de Bun, dans le programme). Son plan sera écrit et relu au début de son fil, avec ce que 6g a appris (`plans/06a-memoire/plan.md` pour le découpage).
