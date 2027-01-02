# claude-os

[![QEMU](https://github.com/Movida/claude-os/actions/workflows/qemu.yml/badge.svg)](https://github.com/Movida/claude-os/actions/workflows/qemu.yml)

Un OS x86 écrit de zéro, brique par brique, pour apprendre comment tout fonctionne au plus bas niveau. Son but à terme : faire tourner le vrai Claude Code.

> *A from-scratch x86 operating system, built step by step as a learning project: NASM boot sector, `no_std` Rust kernel, a WebAssembly/WASI runtime as the native program format, and a minimal Linux compatibility layer whose goal is to run the real, unmodified `claude` binary. Code and comments are in French.*

## Où en est le projet

Claude répond : le binaire officiel de Claude Code, un ELF x86_64 dynamique chargé avec ld-linux et la glibc d'Ubuntu, sans aucune modification, répond à `claude -p bonjour` dans notre noyau, avec l'abonnement de David. Il passe par notre pile TCP/IP, y fait son TLS, surveille ses réglages par inotify et copie ses fichiers par `copy_file_range`. `claude --version` y tourne depuis 6d. Depuis 6j, le noyau tourne sur quatre processeurs (une zone par processeur et `swapgs`, des verrous qui attendent vraiment, le vidage des TLB par IPI, une file des prêtes par processeur), et `claude -p` y répond en 18 s sous QEMU. Le noyau sait aussi dire ce qu'il fait : la suite des appels de chaque panique, une trace de ses événements, et un flamegraph de son temps, sans en construire un autre. La prochaine étape : un fuzzer d'appels système, puis le terminal (6k).

```
[16 bits] Noyau lu sur le disque, recopie a 1 Mio en mode irreel.
[64 bits] Mode long actif !
[noyau] Bonjour depuis le noyau Rust !
...
```

## Architecture

- **Démarrage** : notre propre chargeur en assembleur (BIOS legacy), passage du mode réel 16 bits au mode protégé 32 bits puis au mode long 64 bits.
- **Noyau Rust** `no_std` : interruptions, APIC, pagination W^X, allocateur buddy, mémoire virtuelle à la demande, système de fichiers en mémoire, ordonnanceur EEVDF et fils, verrous qui dorment, signaux, `epoll`, tubes, inotify, pile réseau (PCI, virtio-net, IPv4, UDP, TCP, DNS, AF_UNIX), générateur aléatoire de Linux (ChaCha20). Aucune crate qui fait le travail à notre place : seulement `core` et `alloc`, avec notre propre allocateur. `unsafe` est réservé aux modules d'abstraction de bas niveau, et aucune allocation du noyau ne panique : le compilateur et `cargo clippy` le vérifient.
- **WebAssembly est le format natif des programmes** : le noyau embarque un interpréteur Wasm, testé contre la suite officielle de WebAssembly, avec WASI comme interface système, sockets comprises (isolation à la façon de Nebulet).
- **Une couche de compatibilité Linux minimale**, uniquement pour exécuter `claude` tel quel : chargeur ELF, anneau 3, appels système de Linux, programmes dynamiques.

## Les étapes

Chaque étape est un dossier autonome avec son propre `Makefile`, et un tag `etape-NN` quand elle est vérifiée dans QEMU. Pour voir ce qu'une étape ajoute à la précédente : `git diff --no-index 01-boot/boot.asm 02-mode-protege/boot.asm`.

| Dossier | Ce qu'il apporte |
|---|---|
| `01-boot/` | Secteur de démarrage 16 bits |
| `02-mode-protege/`, `02-mode-long/` | Mode protégé 32 bits, puis mode long 64 bits |
| `03-noyau-rust/` | Noyau Rust : interruptions, horloge, clavier, mémoire physique |
| `04-wasm/` | Interpréteur WebAssembly et WASI minimal |
| `05-elf/` | Chargeur ELF : un programme C `gcc -static` dans l'anneau 3 |
| `06a-memoire/` | Mémoire virtuelle à la demande, `mmap` et compagnie |
| `06b-fichiers/` | Système de fichiers en mémoire, descripteurs, cache des pages |
| `06c-dynamique/` | Programmes dynamiques : ld-linux et la glibc partagée |
| `06d-claude-version/` | `claude --version` |
| `06e-ordonnanceur/` | Ordonnanceur EEVDF, APIC et IO-APIC, fils (`clone3`, `futex`) |
| `06f-signaux/` | Signaux, `epoll`, `eventfd`, tubes, `/proc` à la demande |
| `06g-reseau/` | PCI, virtio-net, Ethernet, IPv4, UDP, ICMP, DNS |
| `06h-tcp/` | Le générateur aléatoire de Linux, TCP, AF_UNIX, les sockets de WASI |
| `06i-claude-p/` | La première réponse de Claude : la mémoire sous un verrou qui dort, `sendfile` et `copy_file_range`, inotify |
| `06j-multiprocesseur/` | Le multiprocesseur : les processeurs secondaires, `swapgs`, des verrous qui attendent vraiment, le vidage des TLB, une file des prêtes par processeur |
| `06k-terminal/` (en cours) | Le traçage du noyau : un petit `ftrace`, la suite des appels d'une panique, un flamegraph pris par NMI. Le terminal viendra ensuite |

Chaque dossier a son `LISEZMOI.md` : comment le construire, le tester et l'observer. La feuille de route complète (le terminal, le shell, le disque…) et le récit de chaque étape sont dans [`HISTORIQUE.md`](HISTORIQUE.md), et tous les choix de conception, une ligne chacun, dans [`DECISIONS.md`](DECISIONS.md).

## Essayer

Outils : `nasm`, `qemu-system-x86_64` (8.2.3 ou plus : `outils/construire-qemu.sh` ; le paquet d'Ubuntu 24.04 a un bogue qui fait planter `claude`), `make`, `curl` et `dpkg-deb`, `gcc` et `libc6-dev` (pour ce que `cargo` compile pour la machine elle-même), et Rust via `rustup` (la version est figée dans `rust-toolchain.toml`). À partir de l'étape 5, la première construction télécharge la chaîne C qui fait l'image (`outils/chaine-c.sh`) : un commit donne la même image sur toute machine. Le `LISEZMOI.md` de chaque étape dit ce qu'il lui faut.

```sh
cd 03-noyau-rust
make          # construit l'image
make run      # démarre dans QEMU
```

Pour vérifier toutes les étapes d'un coup, comme la CI : `./verifier.sh`. Les tests sur la machine hôte y tournent sous un Linux figé, celui dont le noyau imite le comportement (6.18.33) : quand la machine a un autre noyau, dans une machine virtuelle sur son propre système de fichiers (`outils/linux-de-reference.sh` ; `sudo` sans mot de passe, et KVM pour aller vite).

### Vérifier l'image soi-même

Un commit donne la même image, octet pour octet, sur tout Linux x86_64 dont la glibc est au moins la 2.38. `empreintes/` dit ce qu'elle contient, étape par étape : l'empreinte du chargeur, du noyau, de chaque programme, puis de l'image entière.

```sh
make -C 06j-multiprocesseur
outils/empreintes.sh 06j-multiprocesseur > /tmp/obtenue.txt
outils/empreintes.sh --comparer empreintes/06j-multiprocesseur.txt /tmp/obtenue.txt    # rien : c'est la même
```

Cela prouve que cette source donne cette image, sans que l'image soit publiée : elle contient `claude`. Le message signé de chaque tag `etape-NN` finit par l'empreinte de son image. Cela ne prouve pas que ce qu'on télécharge est sain (Rust, les 24 paquets d'Ubuntu de `outils/chaine-c-20261024.sha256`, `claude`) : seulement que tout le monde a pris les mêmes octets. La CI construit chaque image deux fois, sur Ubuntu 24.04 et sur Debian 13 (`outils/deux-systemes.sh`, qui demande Docker).

L'étape 6d télécharge le binaire officiel de Claude Code (paquet npm, empreinte SHA-256 vérifiée) dans `~/.cache/claude-os`. Ce binaire appartient à Anthropic : il n'est ni commité ni redistribué par ce dépôt.

## Comment le projet est écrit

C'est un projet d'apprentissage mené avec Claude Code : Claude écrit le code, David apprend en le lisant. Chaque choix de conception retient l'option des noyaux modernes (Linux, sauf raison contraire), et le commentaire explique les options écartées et pourquoi. L'historique git se lit étape par étape, un commit par changement logique.

## Licence

[Apache 2.0](LICENSE).
