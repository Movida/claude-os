# Historique

L'index du projet : ce qui est fait, ce qui vient, et où le lire. Chaque étape a son récit, écrit au commit qui la clôt. Les règles de travail sont dans `CLAUDE.md`.

## Les étapes

1. Secteur de démarrage 16 bits, démarrage BIOS legacy (fait) → [le récit](historique/01.md), [`01-boot/`](01-boot/LISEZMOI.md)
2. Passage en mode protégé 32 bits, puis en mode long 64 bits → [le récit](historique/02.md), [`02-mode-protege/`](02-mode-protege/LISEZMOI.md)
3. Mémoire, interruptions, clavier
4. Chargement d'un exécutable ELF statique et premiers appels système Linux (`write`, `exit`)
5. Processus, système de fichiers, réseau (virtio), TLS… jusqu'à Claude Code

Plus tard : un chargeur UEFI, nécessaire pour démarrer sur les PC récents sans mode Legacy/CSM.

## Les décisions

- [Le début](historique/debut.md) : d'où vient le projet, la façon de travailler.
- [Tous les choix de conception](DECISIONS.md), étape par étape, une ligne chacun.

## Questions ouvertes

- Le langage du noyau (C recommandé ; Rust ou Zig possibles), à trancher avant de charger un vrai noyau après le passage en 32 bits.
- La place de WebAssembly dans l'architecture.
- Mettre le projet dans un dépôt GitHub (proposé, sans réponse pour l'instant).

## Prochaine étape

Passer du mode réel 16 bits au **mode protégé 32 bits** (table GDT, bit PE du registre CR0, saut lointain), puis au **mode long 64 bits**, indispensable puisque Claude Code est un binaire x86_64.
