# Historique

L'index du projet : ce qui est fait, ce qui vient, et où le lire. Chaque étape a son récit, écrit au commit qui la clôt. Les règles de travail sont dans `CLAUDE.md`.

## Les étapes

1. Secteur de démarrage 16 bits, démarrage BIOS legacy (fait) → [le récit](historique/01.md), [`01-boot/`](01-boot/LISEZMOI.md)
2. Passage en mode protégé 32 bits, puis en mode long 64 bits (fait) → [le récit](historique/02.md), [`02-mode-protege/`](02-mode-protege/LISEZMOI.md), [`02-mode-long/`](02-mode-long/LISEZMOI.md)
3. Noyau Rust : interruptions, horloge, clavier, mémoire physique (fait) → [le récit](historique/03.md), [`03-noyau-rust/`](03-noyau-rust/LISEZMOI.md)
4. Interpréteur WebAssembly dans le noyau (d'abord une bibliothèque testée sur l'hôte avec la suite de tests officielle de Wasm), puis WASI minimal (`fd_write`, `proc_exit`) (fait) → [le récit](historique/04.md), [`04-wasm/`](04-wasm/LISEZMOI.md)
5. Chargeur ELF et premiers appels système Linux : un programme C compilé par `gcc -static` tourne dans l'anneau 3 (fait) → [le récit](historique/05.md), [`05-elf/`](05-elf/LISEZMOI.md), [le plan](plans/05-elf/)
6. Jusqu'à Claude Code, en quatorze sous-étapes (le découpage et le plan de chacune : `plans/06a-memoire/plan.md` ; le multiprocesseur, 6j, ajouté par la relecture globale du 2 novembre 2026, qui a décalé les lettres suivantes, voir `historique/relecture-globale.md`) :
   - 6a. Mémoire virtuelle à la demande : zones, fautes de page servies, page de zéros, pile qui grandit, surengagement et OOM, mmap/munmap/mprotect/madvise anonymes (fait) → [le récit](historique/06a.md), [`06a-memoire/`](06a-memoire/LISEZMOI.md), [le plan](plans/06a-memoire/)
   - 6b. Système de fichiers en mémoire, descripteurs, cache des pages, mmap de fichiers (fait) → [le récit](historique/06b.md), [`06b-fichiers/`](06b-fichiers/LISEZMOI.md), [le plan](plans/06b-fichiers/)
   - 6c. Programmes dynamiques : ET_DYN, PT_INTERP, ld-linux et la glibc partagée, un lanceur (`/etc/demarrage`) (fait) → [le récit](historique/06c.md), [`06c-dynamique/`](06c-dynamique/LISEZMOI.md), [le plan](plans/06c-dynamique/)
   - 6d. `claude --version` (fait) → [le récit](historique/06d.md), [`06d-claude-version/`](06d-claude-version/LISEZMOI.md), [le plan](plans/06d-claude-version/)
   - 6e. Ordonnanceur, APIC et IO-APIC, fils (`clone3`, `futex`) (fait) → [le récit](historique/06e.md), [`06e-ordonnanceur/`](06e-ordonnanceur/LISEZMOI.md), [le plan](plans/06e-ordonnanceur/)
   - 6f. Signaux, `epoll`, `eventfd`, tubes (fait) → [le récit](historique/06f.md), [`06f-signaux/`](06f-signaux/LISEZMOI.md), [le plan](plans/06f-signaux/)
   - 6g. PCI, virtio-net, Ethernet, IPv4, UDP, DNS (fait) → [le récit](historique/06g.md), [`06g-reseau/`](06g-reseau/LISEZMOI.md), [le plan](plans/06g-reseau/)
   - 6h. TCP, sockets, générateur aléatoire (ChaCha20) (fait) → [le récit](historique/06h.md), [`06h-tcp/`](06h-tcp/LISEZMOI.md), [le plan](plans/06h-tcp/)
   - 6i. `claude -p "bonjour"` : la première réponse de Claude ; le verrou du processus devient un verrou qui dort (le `mmap_lock` de Linux) (fait) → [le récit](historique/06i.md), [`06i-claude-p/`](06i-claude-p/LISEZMOI.md), [le plan](plans/06i-claude-p/)
   - 6j. Le multiprocesseur : les processeurs secondaires (INIT-SIPI-SIPI), une zone par processeur et `swapgs`, des verrous qui attendent vraiment, le vidage des TLB par IPI, une file des prêtes par processeur, les verrous qui dorment qui tournent d'abord sur leur détenteur, `munmap` en lecture, la contention mesurée pendant `claude -p` (fait) → [le récit](historique/06j.md), [`06j-multiprocesseur/`](06j-multiprocesseur/LISEZMOI.md), [le plan](plans/06j-multiprocesseur/)
   - 6k. En plusieurs chantiers, fusionnés l'un après l'autre → [le récit](historique/06k.md), [`06k-terminal/`](06k-terminal/LISEZMOI.md), [le plan du traçage](plans/06k-terminal/plan-tracage.md) :
     - le traçage du noyau : ce qu'il a fait (`make tracer`), d'où vient une panique, où passe son temps (`make flamme`) (fait, tag `etape-06k-trace`) ;
     - un fuzzer d'appels système : les mêmes programmes tirés au hasard, ici et sous Linux, et les différences triées ;
     - le port série devient un vrai terminal (termios, `/dev/tty`)
   - 6l. `fork`, `execve`, un shell : l'outil Bash de Claude Code
   - 6m. virtio-blk et un système de fichiers persistant (avec une couche VFS : des opérations par système de fichiers, que demandera ext2)
   - 6n. Durcissement : KPTI, PCID, pages globales, ASLR, vDSO

Plus tard :

- un chargeur UEFI, nécessaire pour démarrer sur les PC récents sans mode Legacy/CSM ;
- un compilateur WebAssembly vers x86_64 dans le noyau (du code compilé en anneau 0, isolé par des pages de garde : ce qui fait la force de Nebulet), puis les flottants du processeur, dans une section « FPU du noyau » (le `kernel_fpu_begin` de Linux), à la place des flottants en arithmétique entière de l'interpréteur ;
- les pilotes du vrai matériel : un disque (AHCI ou NVMe), une carte réseau (e1000e ou Realtek), le clavier USB (xHCI), PCI Express par ECAM et l'AML de l'ACPI ; puis le démarrage sur une vraie clé USB.

(L'étape 2, antérieure à la règle des lettres : `02-mode-protege/` et `02-mode-long/`, tags `etape-02a` et `etape-02b`.)

## Les décisions

- [Le début](historique/debut.md) : d'où vient le projet, l'architecture hybride, le choix de Rust, la façon de travailler.
- [Tous les choix de conception](DECISIONS.md), étape par étape, une ligne chacun.
- [La relecture globale](historique/relecture-globale.md) (2 novembre 2026) : le projet face à ses volontés de départ, pendant 6h.
- [Les soldes](historique/soldes.md) (novembre 2026) : tout ce qui avait été mis de côté, réglé avant 6k ; puis [la refonte](plans/refonte/plan.md) (décembre 2026), qui a remis chaque correction dans son étape.
- [La même image partout](historique/image.md) (décembre 2026) : pourquoi un commit donnait plusieurs images, et ce qui le vérifie maintenant.
- [Les plans et les relectures](plans/LISEZMOI.md), écrits avant et après chaque étape.

## Ce qui reste à faire

[La liste](historique/reste-a-faire.md), mise à jour à chaque clôture : ce qui manque encore, et les écarts voulus avec Linux.

## Questions ouvertes

- **L'essai Fable 5.1** (`historique/06j.md`) : garder Fable 5.1 pour la suite, ou revenir à Opus 5.5. La recommandation des soldes : refaire l'essai sur 6k, avec le contexte standard, pour comparer à armes égales (6h et 6i manquent aussi au journal de pilotage).

- **La trace sert-elle ?** Le 1er février 2027, compter les vraies questions qu'elle a résolues sans qu'on touche au noyau (`historique/06k.md`, E7). Trois, et deux lots de plus se font, après un tag ; sinon, non.

## Prochaine étape

Le fuzzer d'appels système, déjà écrit à part, rejoint le dépôt. Puis le terminal de 6k : le port série devient un vrai terminal (termios, `/dev/tty`) : un pilote à interruptions et une file d'attente pour la console (la dette de 6k), les signaux du terminal (SIGINT, SIGTSTP et SIGCONT, le contrôle des tâches), ce que Claude Code demande à son terminal (`ioctl` TCGETS et TCSETS, TIOCGWINSZ, le mode brut). Son plan sera écrit et relu au début de son fil, avec ce que 6j a appris (`plans/06a-memoire/plan.md` pour le découpage).
