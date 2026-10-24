# Étape 02b : le mode long, 64 bits

Un chargeur en deux temps : le premier secteur lit la suite sur le disque, le second passe en mode protégé, construit des tables de pages et active le mode long. Le récit est dans [`historique/02.md`](../historique/02.md).

## Ce qu'il faut

`nasm`, `qemu-system-x86_64` et `make` ; `nc` (paquet `netcat-openbsd`) pour `make capture`, GDB pour `make gdb`.

## Construire et démarrer

| Commande | Ce qu'elle fait |
|---|---|
| `make` | assemble `boot.bin` (plusieurs secteurs : le premier étage, puis le second) |
| `make run` | démarre dans QEMU, avec une fenêtre ; le port série s'affiche dans le terminal |
| `make texte` | démarre avec l'écran dans le terminal, pour une machine sans fenêtre (quitter : Échap, puis 2, puis `quit`) ; le port série va dans `serial.log` |
| `make clean` | efface l'image et les journaux |

## Tester

| Commande | Ce qu'elle fait |
|---|---|
| `make test` | démarre 2 secondes sans écran, puis affiche `serial.log` |

`make test` montre le journal sans le juger. Pour le comparer aux lignes attendues, comme `verifier.sh`, ensuite, dans ce dossier :

```sh
LC_ALL=C awk -v etape=02-mode-long -f ../verifier-ordre.awk serial.log attendu.txt
```

`./verifier.sh`, à la racine du dépôt, construit et vérifie toutes les étapes, celle-ci comprise : elle démarre l'image et compare son journal à `attendu.txt`.

Pour voir le refus d'un processeur sans mode 64 bits :

```sh
qemu-system-x86_64 -cpu qemu32 -drive format=raw,file=boot.bin -serial stdio
```

## Observer

| Commande | Ce qu'elle fait |
|---|---|
| `make debug` | un démarrage sans écran, avec les exceptions et les redémarrages du processeur dans `qemu.log` |
| `make capture` | l'écran, en image, dans `ecran.png` (demande `nc`, du paquet `netcat-openbsd`) |
| `make gdb` | QEMU figé au démarrage, en attente de GDB sur le port 1234 (dans GDB : `target remote :1234`) |
| `make dump` | l'image octet par octet : 55 AA à 0x1FE, puis le second étage à 0x200 |

`make debug` est le premier réflexe quand la machine redémarre en boucle : une triple faute ne dit rien à l'écran, `qemu.log` dit quelle exception est venue d'abord.

## Les fichiers

- `boot.asm` : tout le code, avec le pourquoi de chaque réglage du processeur ;
- `attendu.txt` : les lignes que le démarrage doit écrire, dans l'ordre (format : `verifier-ordre.awk`, à la racine).
