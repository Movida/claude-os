# Étape 5 : un programme Linux dans l'anneau 3

Le noyau charge des exécutables Linux (ELF statiques), les fait tourner dans l'anneau 3, chacun dans son espace d'adressage, et répond à leurs appels système. Un programme C ordinaire, compilé par `gcc -static`, tourne à côté du programme WebAssembly. Le récit est dans [`historique/05.md`](../historique/05.md), le plan et la relecture dans [`plans/05-elf/`](../plans/05-elf/).

## Ce qu'il faut

- `qemu-system-x86_64`, `make` et `bash` ;
- `curl` et `dpkg-deb`, et Internet la première fois : `make` télécharge la chaîne C de l'étape, qui apporte `gcc`, les binutils, `nasm` et la glibc (voir « La même image partout ») ;
- `gcc` et `libc6-dev`, pour ce qui se compile pour la machine elle-même : `cargo` s'en sert pour les tests sur l'hôte ;
- Rust par `rustup` : la version est figée dans `noyau/rust-toolchain.toml`, et installée à la première commande `cargo` ;
- pour `make tests-hote` : un Linux x86_64, `curl`, et Internet la première fois ;
- `strace` pour `make trace`, `nc` (paquet `netcat-openbsd`) pour `make capture`, GDB pour `make gdb`.

## Construire et démarrer

| Commande | Ce qu'elle fait |
|---|---|
| `make` | compile le noyau et les programmes, fabrique l'archive `programmes.cpio`, assemble le chargeur, et colle le tout dans `boot.bin` |
| `make run` | démarre dans QEMU, avec une fenêtre ; le port série s'affiche dans le terminal |
| `make texte` | démarre avec l'écran dans le terminal, pour une machine sans fenêtre (quitter : Échap, puis 2, puis `quit`) ; le port série va dans `serial.log` |
| `make clean` | efface les images, les archives, les journaux, les programmes, la suite de tests et les compilations |

Le noyau exécute les programmes de l'archive l'un après l'autre, dans l'ordre où la règle `programmes.cpio` du Makefile les donne. Pour en ajouter un : une règle qui le construit (comme celles de `linux/`), puis son nom dans la règle `programmes.cpio`, comme dépendance et sur la ligne de `archive.sh`, à la place où il doit tourner.

## Tester

| Commande | Ce qu'elle fait |
|---|---|
| `make test` | démarre 2 secondes sans écran, puis affiche `serial.log` |
| `make tests-hote` | sur la machine hôte : la lecture des archives et des ELF (`formats/`), essayée aussi sur de vrais programmes, puis la suite officielle de WebAssembly |
| `make tests-qemu` | trois scénarios dans QEMU (ci-dessous) |
| `make suite` | télécharge et convertit seulement la suite de tests de WebAssembly |

`make test` montre le journal sans le juger. Pour le comparer aux lignes attendues, comme `verifier.sh`, ensuite, dans ce dossier :

```sh
LC_ALL=C awk -v etape=05-elf -f ../verifier-ordre.awk serial.log attendu.txt
```

`./verifier.sh`, à la racine du dépôt, construit et vérifie toutes les étapes, celle-ci comprise : elle compare le démarrage à `attendu.txt`, puis lance `make tests-hote` et `make tests-qemu`.

Les scénarios de `make tests-qemu` :

- un noyau qui déborde de sa pile doit être arrêté par la page de garde, et le dire ;
- un noyau gonflé au-delà de 1 Mio doit être lu en entier par le chargeur ;
- une archive de programmes fautifs (`linux/tests/`) : le noyau doit arrêter chacun et continuer, puis éteindre QEMU. Deux fois, avec le processeur `qemu64` puis avec `-cpu max` (SMEP, SMAP, UMIP). Les lignes attendues : `tests-attendu.txt`, et `tests-attendu-qemu64.txt` ou `tests-attendu-max.txt`.

La première fois, `make tests-hote` télécharge dans `suite/` la suite de tests de la spécification WebAssembly 2.0 et `wast2json`, qui la convertit (wabt 1.0.39, un binaire pour Linux x86_64) : deux versions figées, vérifiées par leur SHA-256. `make suite` ne fait que ce téléchargement ; `make clean` l'efface.

## Observer

| Commande | Ce qu'elle fait |
|---|---|
| `make debug` | un démarrage sans écran, avec les exceptions et les redémarrages du processeur dans `qemu.log` |
| `make capture` | l'écran, en image, dans `ecran.png` (demande `nc`, du paquet `netcat-openbsd`) |
| `make gdb` | QEMU figé au démarrage, en attente de GDB sur le port 1234 (dans GDB : `target remote :1234`) |
| `make dump` | l'image octet par octet |
| `make trace` | les appels système de `bonjour-c` dans notre noyau, puis les mêmes sous Linux, par `strace` |

Les programmes de `linux/construits/` sont de vrais programmes Linux : `./linux/construits/bonjour-c` tourne aussi sur la machine hôte.

## Les fichiers

- `boot.asm` : le chargeur, qui lit maintenant par morceaux, en mode irréel, le noyau puis l'archive ;
- `archive.sh` : fabrique l'archive, au format de l'initramfs de Linux ;
- `formats/` : la lecture de l'archive et des ELF, une bibliothèque sans `unsafe` ;
- `linux/` : les programmes de test ; `linux/tests/`, les fautifs ;
- `noyau/` : le noyau ; `src/appel_systeme.rs` est l'entrée des appels, `src/linux.rs` leurs réponses ;
- `wasm/` et `bonjour/` : l'interpréteur et le programme de l'étape 4 ;
- `attendu.txt` : les lignes que le démarrage doit écrire, dans l'ordre.

## La même image partout

Un commit donne une seule image, où qu'on la construise :

- le noyau et ses bibliothèques sont un espace de travail cargo (`Cargo.toml` à la racine de l'étape) : le dossier du dépôt n'entre pas dans le noyau. La version de Rust est figée par `rust-toolchain.toml` ;
- les programmes en C et en assembleur, et le chargeur, sont construits par une chaîne figée (`CHAINE_C` dans le `Makefile`), que `make` installe la première fois dans `~/.cache/claude-os` : 24 paquets d'Ubuntu, 50 Mo à télécharger, vérifiés par leur empreinte (`outils/chaine-c.sh`). Il y faut `curl`, `dpkg-deb`, et une glibc 2.38 ou plus ; `make linux/construits/.chaine` ne fait que cette installation, avant de travailler sans réseau.
