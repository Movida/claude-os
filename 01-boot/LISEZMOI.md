# Étape 1 : un secteur de démarrage

512 octets d'assembleur que le BIOS charge à l'adresse 0x7C00, en mode réel 16 bits : ils effacent l'écran, puis affichent un message à l'écran et sur le port série. Le récit de l'étape est dans [`historique/01.md`](../historique/01.md).

## Ce qu'il faut

`nasm`, `qemu-system-x86_64` et `make` (sous Ubuntu : `sudo apt install nasm qemu-system-x86 make`).

## Construire et démarrer

| Commande | Ce qu'elle fait |
|---|---|
| `make` | assemble `boot.bin`, exactement 512 octets |
| `make run` | démarre dans QEMU, avec une fenêtre ; le port série s'affiche dans le terminal |
| `make dump` | les derniers octets de l'image, où l'on voit la signature 55 AA |
| `make clean` | efface l'image |

## Tester

`./verifier.sh`, à la racine du dépôt, démarre chaque étape sans écran pendant 2 secondes et compare ce qu'elle écrit sur le port série (`serial.log`) à son `attendu.txt`. À la main, dans ce dossier, après `make` :

```sh
timeout 2 qemu-system-x86_64 -drive format=raw,file=boot.bin -display none -no-reboot -serial file:serial.log
LC_ALL=C awk -v etape=01-boot -f ../verifier-ordre.awk serial.log attendu.txt
```

## Les fichiers

- `boot.asm` : tout le secteur, commenté ligne à ligne ;
- `attendu.txt` : la ligne que le démarrage doit écrire. Son format est décrit en tête de `verifier-ordre.awk`, à la racine.
