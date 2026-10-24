# Étape 4 : WebAssembly dans le noyau

Un interpréteur WebAssembly écrit à la main, d'abord bibliothèque testée sur la machine hôte (`wasm/`), puis exécuté par le noyau, qui lui donne deux fonctions de WASI : écrire et sortir. Le noyau passe dans la moitié haute de l'espace d'adresses, avec un allocateur de pages et un tas. Le récit est dans [`historique/04.md`](../historique/04.md).

## Ce qu'il faut

- `nasm`, `qemu-system-x86_64`, `make`, `bash`, et `objcopy` (paquet `binutils`) ;
- Rust par `rustup` : la version est figée dans `noyau/rust-toolchain.toml`, et installée à la première commande `cargo` ;
- pour `make tests-hote` : `curl`, et Internet la première fois ;
- `nc` (paquet `netcat-openbsd`) pour `make capture`, GDB pour `make gdb`.

## Construire et démarrer

| Commande | Ce qu'elle fait |
|---|---|
| `make` | compile le programme WebAssembly et le noyau qui l'embarque, assemble le chargeur, et colle le tout dans `boot.bin` |
| `make run` | démarre dans QEMU, avec une fenêtre ; le port série s'affiche dans le terminal |
| `make texte` | démarre avec l'écran dans le terminal, pour une machine sans fenêtre (quitter : Échap, puis 2, puis `quit`) ; le port série va dans `serial.log` |
| `make clean` | efface l'image, les journaux, la suite de tests et les compilations |

## Tester

| Commande | Ce qu'elle fait |
|---|---|
| `make test` | démarre 2 secondes sans écran, puis affiche `serial.log` |
| `make tests-hote` | sur la machine hôte : la suite officielle de WebAssembly contre la bibliothèque, avec un tableau par fichier ; et la bibliothèque compilée pour le noyau, sans avertissement |
| `make tests-qemu` | un noyau qui déborde exprès de sa pile : la page de garde doit l'arrêter, et il doit le dire |
| `make suite` | télécharge et convertit seulement la suite de tests |

`make test` montre le journal sans le juger. Pour le comparer aux lignes attendues, comme `verifier.sh`, ensuite, dans ce dossier :

```sh
LC_ALL=C awk -v etape=04-wasm -f ../verifier-ordre.awk serial.log attendu.txt
```

`./verifier.sh`, à la racine du dépôt, construit et vérifie toutes les étapes, celle-ci comprise : elle compare le démarrage à `attendu.txt`, puis lance `make tests-hote` et `make tests-qemu`.

La première fois, `make tests-hote` télécharge dans `suite/` la suite de tests de la spécification WebAssembly 2.0 et `wast2json`, qui la convertit (wabt 1.0.39, un binaire pour Linux x86_64) : deux versions figées, vérifiées par leur SHA-256. `make suite` ne fait que ce téléchargement ; `make clean` l'efface.

## Observer

| Commande | Ce qu'elle fait |
|---|---|
| `make debug` | un démarrage sans écran, avec les exceptions et les redémarrages du processeur dans `qemu.log` |
| `make capture` | l'écran, en image, dans `ecran.png` (demande `nc`, du paquet `netcat-openbsd`) |
| `make gdb` | QEMU figé au démarrage, en attente de GDB sur le port 1234 (dans GDB : `target remote :1234`) |
| `make dump` | l'image octet par octet |

## Les fichiers

- `boot.asm` : le chargeur de l'étape 3 ;
- `wasm/` : l'interpréteur, une bibliothèque sans système : `src/decodeur.rs`, `src/validateur.rs`, puis `src/interpreteur.rs` ; `tests/suite.rs` rejoue la suite officielle ;
- `bonjour/` : le programme WebAssembly, en Rust, compilé pour `wasm32-unknown-unknown` ;
- `noyau/` : le noyau ; `src/wasi.rs` relie le programme au noyau, `src/pages.rs` et `src/tas.rs` sont les deux allocateurs ;
- `attendu.txt` : les lignes que le démarrage doit écrire, dans l'ordre.

## La même image partout

Un commit donne une seule image, quel que soit le dossier où on la construit :

- le noyau et ses bibliothèques sont un espace de travail cargo (`Cargo.toml` à la racine de l'étape) : le dossier du dépôt n'entre pas dans le noyau. La version de Rust est figée par `rust-toolchain.toml` ;
- le chargeur, lui, est assemblé par le `nasm` de la machine.
