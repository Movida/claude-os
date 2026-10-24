# Historique

L'index du projet : ce qui est fait, ce qui vient, et où le lire. Chaque étape a son récit, écrit au commit qui la clôt. Les règles de travail sont dans `CLAUDE.md`.

## Les étapes

1. Secteur de démarrage 16 bits, démarrage BIOS legacy (fait) → [le récit](historique/01.md), [`01-boot/`](01-boot/LISEZMOI.md)
2. Passage en mode protégé 32 bits, puis en mode long 64 bits (fait) → [le récit](historique/02.md), [`02-mode-protege/`](02-mode-protege/LISEZMOI.md), [`02-mode-long/`](02-mode-long/LISEZMOI.md)
3. Mémoire, interruptions, clavier
4. Interpréteur WebAssembly dans le noyau (d'abord une bibliothèque testée sur l'hôte avec la suite de tests officielle de Wasm), puis WASI minimal (`fd_write`, `proc_exit`)
5. Chargeur ELF et premiers appels système Linux (`write`, `exit`)
6. Processus, système de fichiers, réseau (virtio), TLS… jusqu'à Claude Code

Plus tard : un chargeur UEFI, nécessaire pour démarrer sur les PC récents sans mode Legacy/CSM.

## Les décisions

- [Le début](historique/debut.md) : d'où vient le projet, l'architecture hybride, la façon de travailler.
- [Tous les choix de conception](DECISIONS.md), étape par étape, une ligne chacun.

## Questions ouvertes

- Le langage du noyau (C recommandé ; Rust ou Zig possibles), à trancher maintenant : la suite du travail se fera dans un vrai noyau chargé par notre chargeur.

## Prochaine étape

Étape 3 : mémoire, interruptions, clavier. Une table d'interruptions (IDT) pour attraper les exceptions du processeur au lieu de redémarrer, l'horloge, puis le clavier. C'est aussi le moment de charger un vrai noyau, écrit dans le langage retenu.
