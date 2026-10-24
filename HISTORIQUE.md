# Historique

L'index du projet : ce qui est fait, ce qui vient, et où le lire. Chaque étape a son récit, écrit au commit qui la clôt. Les règles de travail sont dans `CLAUDE.md`.

## Les étapes

1. Secteur de démarrage 16 bits, démarrage BIOS legacy (fait) → [le récit](historique/01.md), [`01-boot/`](01-boot/LISEZMOI.md)
2. Passage en mode protégé 32 bits, puis en mode long 64 bits (fait) → [le récit](historique/02.md), [`02-mode-protege/`](02-mode-protege/LISEZMOI.md), [`02-mode-long/`](02-mode-long/LISEZMOI.md)
3. Noyau Rust : interruptions, horloge, clavier, mémoire physique (fait) → [le récit](historique/03.md), [`03-noyau-rust/`](03-noyau-rust/LISEZMOI.md)
4. Interpréteur WebAssembly dans le noyau (d'abord une bibliothèque testée sur l'hôte avec la suite de tests officielle de Wasm), puis WASI minimal (`fd_write`, `proc_exit`)
5. Chargeur ELF et premiers appels système Linux (`write`, `exit`)
6. Processus, système de fichiers, réseau (virtio), TLS… jusqu'à Claude Code

Plus tard : un chargeur UEFI, nécessaire pour démarrer sur les PC récents sans mode Legacy/CSM.

## Les décisions

- [Le début](historique/debut.md) : d'où vient le projet, l'architecture hybride, le choix de Rust, la façon de travailler.
- [Tous les choix de conception](DECISIONS.md), étape par étape, une ligne chacun.

## Ce qui reste à faire

[La liste](historique/reste-a-faire.md), mise à jour à chaque clôture.

## Questions ouvertes

- Aucune pour l'instant.

## Prochaine étape

Étape 4 : l'interpréteur WebAssembly. D'abord une bibliothèque Rust `no_std` testée sur l'hôte avec la suite de tests officielle de Wasm, puis intégrée au noyau avec un WASI minimal (`fd_write`, `proc_exit`). Il lui faudra un tas (allocation dynamique), construit sur l'allocateur de cadres, et donc une pagination gérée par le noyau lui-même.
