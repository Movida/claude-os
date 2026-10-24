#!/bin/sh
# Construit chaque étape avec son Makefile, la démarre dans QEMU sans écran
# et compare serial.log avec attendu.txt : ses lignes, entières et dans
# l'ordre (verifier-ordre.awk). Une étape peut aussi avoir, dans son Makefile :
#   - `tests-hote` : des tests qui tournent sur la machine hôte (la
#     bibliothèque WebAssembly de l'étape 4) ;
#   - `tests-qemu` : des scénarios de panne, dans QEMU (le noyau provoque
#     exprès une erreur, et doit l'arrêter avec un message clair).
# On les lance aussi.
# Code de sortie non nul si une étape ne produit pas ce qu'on attend, ou si
# son journal dit ECHEC ou PANIQUE.
echec=0
for etape in [0-9][0-9]-*/; do
    etape=${etape%/}
    [ -f "$etape/attendu.txt" ] || continue
    # make plutôt que nasm directement : depuis l'étape 3, l'image contient
    # aussi un noyau Rust. On n'affiche la sortie de make qu'en cas d'échec.
    if ! sortie=$(make -C "$etape" boot.bin 2>&1); then
        echo "$sortie"
        echo "ECHEC  $etape : construction"
        echec=1
        continue
    fi
    rm -f "$etape/serial.log"
    timeout 2 qemu-system-x86_64 -drive format=raw,file="$etape/boot.bin" \
        -display none -no-reboot -serial file:"$etape/serial.log" 2>/dev/null
    # Chaque ligne attendue après la précédente, dans l'ordre du journal
    # (verifier-ordre.awk : le format d'attendu.txt, les lignes qui peuvent
    # venir n'importe où, les parties qui changent d'un démarrage à l'autre).
    LC_ALL=C awk -v etape="$etape" -f verifier-ordre.awk "$etape/serial.log" "$etape/attendu.txt" || echec=1
    # Et aucun échec : ce que l'OS vérifie lui-même au démarrage, il le dit
    # « ECHEC » quand cela rate, et « PANIQUE » quand il s'arrête. Une ligne
    # attendue trouvée ne prouve pas qu'aucune autre vérification n'a raté.
    if grep -nE 'ECHEC|PANIQUE' "$etape/serial.log"; then
        echo "ECHEC  $etape : un ECHEC ou une PANIQUE dans le journal du demarrage"
        echec=1
    fi
done
for etape in [0-9][0-9]-*/; do
    etape=${etape%/}
    for cible in tests-hote tests-qemu; do
        grep -q "^$cible:" "$etape/Makefile" 2>/dev/null || continue
        if sortie=$(make -C "$etape" "$cible" 2>&1); then
            echo "OK     $etape : make $cible"
        else
            echo "$sortie"
            echo "ECHEC  $etape : make $cible"
            echec=1
        fi
    done
done
exit $echec
