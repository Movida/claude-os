# Étape 6c : les programmes dynamiques

Le noyau charge les exécutables sans adresse fixe et l'interpréteur qu'ils demandent, ld-linux, qui projette lui-même la glibc partagée. Un lanceur lit dans un fichier ce qu'il faut démarrer. Le récit est dans [`historique/06c.md`](../historique/06c.md), le plan et la relecture dans [`plans/06c-dynamique/`](../plans/06c-dynamique/).

## Ce qu'il faut

- `qemu-system-x86_64`, `make` et `bash` ;
- `curl` et `dpkg-deb`, et Internet la première fois : `make` télécharge la chaîne C de l'étape, qui apporte `gcc`, les binutils, `nasm` et la glibc (voir « La même image partout ») ;
- `gcc` et `libc6-dev`, pour ce qui se compile pour la machine elle-même : `cargo` s'en sert pour les tests sur l'hôte ;
- Rust par `rustup` : la version est figée dans `noyau/rust-toolchain.toml`, et installée à la première commande `cargo` ;
- pour `make tests-hote` : un Linux x86_64, avec sa glibc partagée (paquet `libc6`) ;
- `strace` pour `make trace`, `nc` (paquet `netcat-openbsd`) pour `make capture`, GDB pour `make gdb`.

## Construire et démarrer

| Commande | Ce qu'elle fait |
|---|---|
| `make` | compile le noyau et les programmes, fabrique l'archive `programmes.cpio`, assemble le chargeur, et colle le tout dans `boot.bin` |
| `make run` | démarre dans QEMU, avec une fenêtre ; le port série s'affiche dans le terminal |
| `make texte` | démarre avec l'écran dans le terminal, pour une machine sans fenêtre (quitter : Échap, puis 2, puis `quit`) ; le port série va dans `serial.log` |
| `make clean` | efface les images, les archives, les journaux, les programmes, la suite de tests et les compilations |

Ce que lance le noyau, dans l'ordre et avec ses arguments, est dans `racine/etc/demarrage` : une commande par ligne, dans un sous-ensemble strict de la syntaxe de `sh` (`formats/src/commande.rs`). Pour ajouter un programme : une ligne dans `archive.txt`, une dans `racine/etc/demarrage`, et sa construction dans le Makefile (une règle, et une dépendance de `programmes.cpio`).

## Tester

| Commande | Ce qu'elle fait |
|---|---|
| `make test` | démarre 12 secondes sans écran, puis affiche `serial.log` |
| `make tests-hote` | sur la machine hôte : les bibliothèques `formats/`, `zones/` et `fichiers/`, la suite officielle de WebAssembly, puis `linux/memoire`, `claude-version`, `temps`, `fichiers`, `segments`, `verrous` et `dynamique` sous le vrai Linux |
| `make tests-qemu` | trois scénarios dans QEMU (ci-dessous) |
| `make suite` | télécharge et convertit seulement la suite de tests de WebAssembly |

`make test` montre le journal sans le juger. Pour le comparer aux lignes attendues, comme `verifier.sh`, ensuite, dans ce dossier :

```sh
LC_ALL=C awk -v etape=06c-dynamique -f ../verifier-ordre.awk serial.log attendu.txt
```

`./verifier.sh`, à la racine du dépôt, construit et vérifie toutes les étapes, celle-ci comprise : elle compare le démarrage à `attendu.txt`, puis lance `make tests-hote` et `make tests-qemu`.

Les scénarios de `make tests-qemu` :

- un noyau qui déborde de sa pile doit être arrêté par la page de garde, et le dire ;
- un noyau gonflé au-delà de 1 Mio doit être lu en entier par le chargeur ;
- une archive de programmes de test (`linux/tests/`), dont treize dont l'interpréteur est faux ou inhabituel, et des lignes que le lanceur doit refuser avec leur numéro ; le noyau continue après chacun, puis éteint QEMU. Deux fois, avec le processeur `qemu64` puis avec `-cpu max`. Les lignes attendues : `tests-attendu.txt`, et `tests-attendu-qemu64.txt` ou `tests-attendu-max.txt`.

La première fois, `make tests-hote` télécharge dans `suite/` la suite de tests de la spécification WebAssembly 2.0 et `wast2json`, qui la convertit (wabt 1.0.39, un binaire pour Linux x86_64) : deux versions figées, vérifiées par leur SHA-256. `make suite` ne fait que ce téléchargement ; `make clean` l'efface.

### Le Linux de référence

`make tests-hote` lance aussi nos programmes de test sur la machine : leurs codes d'erreur doivent être ceux du vrai Linux. Lequel compte : c'est 6.18.33. Quand la machine a un autre noyau, `verifier.sh` lance ces tests dans une machine virtuelle qui a celui-là et voit les mêmes fichiers. À la main, depuis la racine du dépôt :

```sh
outils/linux-de-reference.sh make -C 06c-dynamique tests-hote
```

Le script télécharge ce noyau une fois, dans `~/.cache/claude-os` ; il demande `sudo` sans mot de passe, et va bien plus vite avec KVM. Le démarrage et `make tests-qemu`, eux, ne dépendent que de QEMU.

## Observer

| Commande | Ce qu'elle fait |
|---|---|
| `make debug` | un démarrage sans écran, avec les exceptions et les redémarrages du processeur dans `qemu.log` |
| `make capture` | l'écran, en image, dans `ecran.png` (demande `nc`, du paquet `netcat-openbsd`) |
| `make gdb` | QEMU figé au démarrage, en attente de GDB sur le port 1234 (dans GDB : `target remote :1234`) |
| `make dump` | l'image octet par octet |
| `make trace` | les appels système de `bonjour-c-dynamique` dans notre noyau, ceux de ld-linux compris, puis les mêmes sous Linux, par `strace` |
| `make duree` | le nombre de secondes laissé au démarrage : `verifier.sh` le demande |

## Les fichiers

- `racine/etc/demarrage` : ce que lance le noyau ; `racine/etc/ld.so.conf` : où ld-linux cherche les bibliothèques ;
- `archive.txt` et `archive.sh` : ce que contient l'archive, et le script qui la fabrique ;
- `formats/src/elf.rs` et `formats/src/commande.rs` : la lecture des exécutables et des lignes du lanceur ;
- `noyau/src/chargeur_elf.rs` et `noyau/src/programmes.rs` : le chargement d'un programme, et le lanceur ;
- `linux/dynamique.c` et `linux/essai.c` : un programme lié aux cinq bibliothèques de `claude`, et la bibliothèque à nous qu'il charge par `dlopen` ;
- le reste vient de 6b, de 6a et de l'étape 5 ;
- `attendu.txt` : les lignes que le démarrage doit écrire, dans l'ordre.

## À savoir

**La glibc de l'image** ne vient pas de la machine : c'est celle de la chaîne C (voir « La même image partout »), contre laquelle nos programmes sont liés. Le Makefile la copie dans `glibc/` et y fabrique le `ld.so.cache` ; ce dossier n'est jamais commité.

Le délai de 12 secondes laisse trois fois le temps mesuré : sur une machine saturée, un démarrage peut quand même être coupé, et l'échec ne dit alors rien du noyau.

## La même image partout

Un commit donne une seule image, où qu'on la construise :

- le noyau et ses bibliothèques sont un espace de travail cargo (`Cargo.toml` à la racine de l'étape) : le dossier du dépôt n'entre pas dans le noyau. La version de Rust est figée par `rust-toolchain.toml` ;
- les programmes en C et en assembleur, et le chargeur, sont construits par une chaîne figée (`CHAINE_C` dans le `Makefile`), que `make` installe la première fois dans `~/.cache/claude-os` : 24 paquets d'Ubuntu, 50 Mo à télécharger, vérifiés par leur empreinte (`outils/chaine-c.sh`). Il y faut `curl`, `dpkg-deb`, et une glibc 2.38 ou plus ; `make linux/construits/.chaine` ne fait que cette installation, avant de travailler sans réseau ;
- la glibc partagée de l'image vient de la même chaîne.
