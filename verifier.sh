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
#
# Les dossiers d'étape : deux chiffres, puis un nom (`05-elf/`), ou une
# lettre de sous-étape avant le nom (`06a-memoire/`) ; d'où le motif
# [0-9][0-9]*-*/. L'ordre alphabétique est celui des étapes.
echec=0
# La dernière étape : la seule qui peut être encore ouverte.
derniere=$(ls -d [0-9][0-9]*-*/ | tail -n 1)
for etape in [0-9][0-9]*-*/; do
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
    # Rien de cette machine dans le noyau : la même source donnerait sinon une
    # autre image ailleurs. Les messages de panique gardent le chemin de chaque
    # source : celui d'une crate de l'étape part de l'étape (« wasm/src/... »),
    # celui de la bibliothèque standard de /rustc/<commit>/ (CARGO_NOYAU, dans le
    # Makefile). Un chemin absolu qui mène à un fichier d'ici est donc de trop :
    # une crate prise hors du dossier de l'étape, ou le composant rust-src.
    # La question se pose à la machine, pas à la forme du chemin : le noyau met
    # ses textes bout à bout, sans rien entre eux, et « /task/ » suivi de
    # « noyau/src/... » a l'air d'un chemin absolu. Écarté : chercher le chemin
    # de ce dépôt ; une crate prise hors de lui, ou un dépôt atteint par un lien
    # symbolique, passerait. L'ordre des fonctions en dépend aussi, sans laisser
    # de trace lisible : construire dans deux dossiers le montre.
    if [ -f "$etape/Cargo.toml" ]; then
        sources=$(cat "$etape"/*noyau.bin | LC_ALL=C sed 's/\.rs/&\n/g' | LC_ALL=C tr '\000-\037' '\n' | LC_ALL=C grep -a '/.*\.rs$' | sort -u)
        ailleurs=$(printf '%s\n' "$sources" | while IFS= read -r source; do
            while [ "$source" != "${source#*/}" ]; do
                source=${source#*/}
                [ ! -f "/$source" ] || { echo "/$source"; break; }
            done
        done | sort -u)
        if [ -z "$sources" ] || [ -n "$ailleurs" ]; then
            echo "ECHEC  $etape : des sources de cette machine dans le noyau : ${ailleurs:-aucune trouvee, pas meme les siennes}"
            echec=1
        fi
    fi
    # L'image est celle que le dépôt annonce, morceau par morceau
    # (outils/empreintes.sh). Le même commit la redonne partout : un écart
    # vient d'un outil de cette machine entré dans la construction, ou d'une
    # étape close qu'on a modifiée. Seule la dernière étape, encore ouverte,
    # peut n'avoir pas sa liste (outils/deux-systemes.sh la construit deux
    # fois) : une étape close sans elle ne serait plus contrôlée, sans que rien
    # ne le dise.
    if [ -f "empreintes/$etape.txt" ]; then
        obtenue=$(mktemp)
        if ! ecarts=$(outils/empreintes.sh "$etape" 2>&1 > "$obtenue" && outils/empreintes.sh --comparer "empreintes/$etape.txt" "$obtenue"); then
            echo "ECHEC  $etape : l'image n'est pas celle d'empreintes/$etape.txt : $(echo "$ecarts" | tr '\n' ';')"
            echec=1
        fi
        rm -f "$obtenue"
    elif [ "$etape/" != "$derniere" ]; then
        echo "ECHEC  $etape : une etape close, sans empreintes/$etape.txt"
        echec=1
    fi
    rm -f "$etape/serial.log"
    # Le temps laissé au démarrage : 2 s, ou ce que dit l'étape (`make
    # duree`), quand elle a plus à faire (l'archive de l'étape 6, que le
    # BIOS lit secteur par secteur, grossit à chaque sous-étape).
    duree=$(make -s -C "$etape" duree 2>/dev/null) || duree=2
    # Le disque et la machine : ceux de l'étape, quand elle en demande
    # d'autres que ceux de QEMU par défaut (un disque IDE, 128 Mio, le
    # processeur qemu64). Depuis 6d, `make qemu-disque` rend l'interface du
    # disque (virtio : le BIOS de QEMU lit un disque IDE mot par mot, 74 s
    # pour les 307 Mo de l'archive de claude, contre 3,8 s en virtio), et
    # `make qemu-options` les autres options (le processeur, la mémoire).
    # Sans chemin : QEMU est lancé d'ici, pas du dossier de l'étape.
    disque=$(make -s -C "$etape" qemu-disque 2>/dev/null) && disque=",if=$disque" || disque=
    options=$(make -s -C "$etape" qemu-options 2>/dev/null) || options=
    # $options sans guillemets : plusieurs mots, un argument chacun.
    timeout "$duree" qemu-system-x86_64 -drive format=raw,file="$etape/boot.bin$disque" $options \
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
# Les tests sur l'hôte (`tests-hote`) dépendent du noyau de la machine : ils
# tournent sous le Linux de référence (6.18.33, CLAUDE.md), dans sa machine
# virtuelle quand la machine en a un autre (la CI de GitHub), sur elle sinon
# (WSL, sous le conteneur). Les démarrages et `tests-qemu` ne dépendent que de
# QEMU : sur la machine même. Écarté : toute la CI dans la machine virtuelle
# (essayé le 10 novembre 2026) : QEMU sans KVM y émulait deux fois plus
# lentement (64 min au lieu de 29), et des tests de temps y échouaient (le
# démarrage coupé par sa durée).
case "$(uname -r)" in
    6.18.33*) reference= ;;
    *) reference=outils/linux-de-reference.sh ;;
esac
for etape in [0-9][0-9]*-*/; do
    etape=${etape%/}
    for cible in tests-hote tests-qemu; do
        grep -q "^$cible:" "$etape/Makefile" 2>/dev/null || continue
        lanceur=
        [ "$cible" = tests-hote ] && lanceur=$reference
        if sortie=$($lanceur make -C "$etape" "$cible" 2>&1); then
            echo "OK     $etape : make $cible"
        else
            echo "$sortie"
            echo "ECHEC  $etape : make $cible"
            echec=1
        fi
    done
done
exit $echec
