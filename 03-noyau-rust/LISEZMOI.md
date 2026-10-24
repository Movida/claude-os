# Étape 3 : un noyau en Rust

Notre chargeur lit un noyau écrit en Rust (avec `core` seulement) et lui passe la main en 64 bits. Le noyau installe ses tables (GDT, TSS, IDT), répond à l'horloge et au clavier, lit la carte de la mémoire et distribue des cadres de 4 Kio. Le récit est dans [`historique/03.md`](../historique/03.md).

## Ce qu'il faut

- `nasm`, `qemu-system-x86_64`, `make`, et `objcopy` (paquet `binutils`) ;
- Rust par `rustup` : la version est figée dans `noyau/rust-toolchain.toml`, et installée à la première commande `cargo` ;
- `nc` (paquet `netcat-openbsd`) pour `make capture`, GDB pour `make gdb`.

## Construire et démarrer

| Commande | Ce qu'elle fait |
|---|---|
| `make` | compile le noyau, assemble le chargeur, et colle les deux dans `boot.bin` |
| `make run` | démarre dans QEMU, avec une fenêtre ; le port série s'affiche dans le terminal |
| `make texte` | démarre avec l'écran dans le terminal, pour une machine sans fenêtre (quitter : Échap, puis 2, puis `quit`) ; le port série va dans `serial.log` |
| `make clean` | efface l'image, les journaux et la compilation du noyau |

Une fois le démarrage fini, le noyau écrit ce qu'on tape (AZERTY ; QWERTY en option dans `noyau/src/clavier.rs`) : c'est `make run` qu'il faut, avec la fenêtre de QEMU au premier plan.

## Tester

| Commande | Ce qu'elle fait |
|---|---|
| `make test` | démarre 2 secondes sans écran, puis affiche `serial.log` |

`make test` montre le journal sans le juger. Pour le comparer aux lignes attendues, comme `verifier.sh`, ensuite, dans ce dossier :

```sh
LC_ALL=C awk -v etape=03-noyau-rust -f ../verifier-ordre.awk serial.log attendu.txt
```

`./verifier.sh`, à la racine du dépôt, construit et vérifie toutes les étapes, celle-ci comprise : elle démarre l'image et compare son journal à `attendu.txt`.

## Observer

| Commande | Ce qu'elle fait |
|---|---|
| `make debug` | un démarrage sans écran, avec les exceptions et les redémarrages du processeur dans `qemu.log` |
| `make capture` | l'écran, en image, dans `ecran.png` (demande `nc`, du paquet `netcat-openbsd`) |
| `make gdb` | QEMU figé au démarrage, en attente de GDB sur le port 1234 (dans GDB : `target remote :1234`) |
| `make dump` | l'image octet par octet |

Une exception du noyau s'affiche d'elle-même (son numéro, RIP, CR2 pour une faute de page) ; `make debug` sert quand la machine redémarre avant de l'avoir dit.

## Les fichiers

- `boot.asm` : le chargeur, celui de l'étape 02b, qui lit aussi le noyau et la carte de la mémoire (E820) ;
- `noyau/` : le noyau ; `src/main.rs` donne l'ordre du démarrage, `linker.ld` la place de chaque section, `.cargo/config.toml` la cible sans système ;
- `attendu.txt` : les lignes que le démarrage doit écrire, dans l'ordre.

L'image disque : le premier étage du chargeur dans le secteur 0, puis le second, puis le noyau, complété au secteur.
