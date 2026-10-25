# Étape 6b : les fichiers

Un système de fichiers en mémoire, le tmpfs de Linux, où l'archive de démarrage est déballée ; les descripteurs, les chemins, les droits, les verrous, et les fichiers projetés en mémoire. Les programmes WebAssembly voient le même arbre par WASI. Le récit est dans [`historique/06b.md`](../historique/06b.md), le plan et la relecture dans [`plans/06b-fichiers/`](../plans/06b-fichiers/).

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

L'archive est décrite par `archive.txt`, une ligne par fichier, dossier ou lien. Le noyau la déballe, puis exécute les programmes de `/bin` dans l'ordre de cette description : pour en ajouter un, une ligne dans `archive.txt`, et sa construction dans le Makefile (une règle, et une dépendance de `programmes.cpio`).

## Tester

| Commande | Ce qu'elle fait |
|---|---|
| `make test` | démarre 5 secondes sans écran, puis affiche `serial.log` |
| `make tests-hote` | sur la machine hôte : les bibliothèques `formats/`, `zones/` et `fichiers/`, la suite officielle de WebAssembly, puis `linux/memoire`, `claude-version`, `temps`, `fichiers`, `segments` et `verrous` sous le vrai Linux |
| `make tests-qemu` | trois scénarios dans QEMU (ci-dessous) |
| `make suite` | télécharge et convertit seulement la suite de tests de WebAssembly |

`make test` montre le journal sans le juger. Pour le comparer aux lignes attendues, comme `verifier.sh`, ensuite, dans ce dossier :

```sh
LC_ALL=C awk -v etape=06b-fichiers -f ../verifier-ordre.awk serial.log attendu.txt
```

`./verifier.sh`, à la racine du dépôt, construit et vérifie toutes les étapes, celle-ci comprise : elle compare le démarrage à `attendu.txt`, puis lance `make tests-hote` et `make tests-qemu`.

Les scénarios de `make tests-qemu` :

- un noyau qui déborde de sa pile doit être arrêté par la page de garde, et le dire ;
- un noyau gonflé au-delà de 1 Mio doit être lu en entier par le chargeur ;
- une archive de programmes de test (`linux/tests/`), dont un qui lit au-delà de la fin d'un fichier projeté (`bus-fichier`, SIGBUS) ; le noyau continue après chacun, puis éteint QEMU. Deux fois, avec le processeur `qemu64` puis avec `-cpu max`. Les lignes attendues : `tests-attendu.txt`, et `tests-attendu-qemu64.txt` ou `tests-attendu-max.txt`.

La première fois, `make tests-hote` télécharge dans `suite/` la suite de tests de la spécification WebAssembly 2.0 et `wast2json`, qui la convertit (wabt 1.0.39, un binaire pour Linux x86_64) : deux versions figées, vérifiées par leur SHA-256. `make suite` ne fait que ce téléchargement ; `make clean` l'efface.

### Le Linux de référence

`make tests-hote` lance aussi nos programmes de test sur la machine : leurs codes d'erreur doivent être ceux du vrai Linux. Lequel compte : c'est 6.18.33. Quand la machine a un autre noyau, `verifier.sh` lance ces tests dans une machine virtuelle qui a celui-là et voit les mêmes fichiers. À la main, depuis la racine du dépôt :

```sh
outils/linux-de-reference.sh make -C 06b-fichiers tests-hote
```

Le script télécharge ce noyau une fois, dans `~/.cache/claude-os` ; il demande `sudo` sans mot de passe, et va bien plus vite avec KVM. Le démarrage et `make tests-qemu`, eux, ne dépendent que de QEMU.

## Observer

| Commande | Ce qu'elle fait |
|---|---|
| `make debug` | un démarrage sans écran, avec les exceptions et les redémarrages du processeur dans `qemu.log` |
| `make capture` | l'écran, en image, dans `ecran.png` (demande `nc`, du paquet `netcat-openbsd`) |
| `make gdb` | QEMU figé au démarrage, en attente de GDB sur le port 1234 (dans GDB : `target remote :1234`) |
| `make dump` | l'image octet par octet |
| `make trace` | les appels système de `bonjour-c` dans notre noyau, puis les mêmes sous Linux, par `strace` |
| `make duree` | le nombre de secondes laissé au démarrage : `verifier.sh` le demande |

## Les fichiers

- `archive.txt`, `archive.sh` et `racine/` : ce que contient l'archive, le script qui la fabrique, et les fichiers qu'elle copie ;
- `fichiers/` : le système de fichiers et la résolution des chemins, une bibliothèque sans `unsafe`, comparée à un modèle sur des opérations au hasard ;
- `noyau/src/vfs.rs`, `descripteurs.rs`, `appels_fichiers.rs` et `verrous_de_fichiers.rs` : le même système dans le noyau, et les appels ;
- `linux/fichiers.c` et `linux/verrous.c` : ce que nos appels doivent répondre, sous Linux comme chez nous ;
- `lecteur/` : le programme WebAssembly qui lit des fichiers ;
- le reste vient de 6a et de l'étape 5 ;
- `attendu.txt` : les lignes que le démarrage doit écrire, dans l'ordre.

## À savoir

Un test qui peut s'emballer se lance avec `ulimit -v` et `timeout` : une boucle infinie a déjà rempli toute la mémoire de la machine hôte.

## La même image partout

Un commit donne une seule image, où qu'on la construise :

- le noyau et ses bibliothèques sont un espace de travail cargo (`Cargo.toml` à la racine de l'étape) : le dossier du dépôt n'entre pas dans le noyau. La version de Rust est figée par `rust-toolchain.toml` ;
- les programmes en C et en assembleur, et le chargeur, sont construits par une chaîne figée (`CHAINE_C` dans le `Makefile`), que `make` installe la première fois dans `~/.cache/claude-os` : 24 paquets d'Ubuntu, 50 Mo à télécharger, vérifiés par leur empreinte (`outils/chaine-c.sh`). Il y faut `curl`, `dpkg-deb`, et une glibc 2.38 ou plus ; `make linux/construits/.chaine` ne fait que cette installation, avant de travailler sans réseau.
