#!/bin/sh
# linux-de-reference.sh COMMANDE [ARGUMENT...] : lance la commande sous le
# Linux de référence du projet (6.18.33), dans une machine virtuelle qui voit
# le système de fichiers de cette machine-ci : les mêmes programmes, le même
# dépôt, le même HOME ; seul le noyau change. Rend le code de sortie de la
# commande ; 125 si la machine n'a pas pu la lancer ou la mener au bout (le
# message dit pourquoi). Ctrl+C l'arrête, QEMU avec, et efface ce lancement.
#
#   outils/linux-de-reference.sh make -C 06a-memoire tests-hote
#   outils/linux-de-reference.sh true      (le noyau téléchargé ; la CI)
#
# Pourquoi : nos tests sur l'hôte (`make tests-hote`) comparent notre noyau
# au vrai Linux, celui dont nous lisons les sources : 6.18. Sous le noyau de
# la machine qui les lance, ils dépendraient de celui de la CI, qui change
# sans prévenir (Linux 7.0 depuis novembre 2026, et des processeurs à cinq
# niveaux de tables) : un test passerait au rouge pour un changement du
# noyau de GitHub, ou devrait tolérer « un autre noyau ». Sous un noyau
# figé, chaque test est strict, partout, et le reste.
#
# Le noyau : le paquet « mainline » d'Ubuntu de la 6.18 (la série à long
# terme de 2025), à une version figée, vérifiée par son SHA-256, comme
# tout ce que le projet télécharge. Laquelle : 6.18.33, la version du noyau de WSL sur
# lequel tous nos tests ont été écrits et mesurés. Une série à long terme
# change encore de comportement : la 6.18.51 annonce le MSS d'une connexion
# neuve d'après la MTU de l'interface, plus d'après celle que le chemin a
# apprise (2640e641959, « the wrong direction entirely ») ; sous 6.18.62,
# `linux/pmtu` le voit. Passer à une version plus récente se décide donc
# exprès, avec ce qu'elle change dans notre noyau et nos tests. La même
# version, pas le même noyau : sa configuration est celle d'Ubuntu
# (CONFIG_HZ=1000 contre 250 sous WSL, PREEMPT_VOLUNTARY contre
# PREEMPT_NONE, TMPFS_INODE64, LRU_GEN...), et la machine ne charge que les
# cinq modules de son archive (9p et overlayfs) : ce qu'Ubuntu charge à la
# demande (sctp, tls, tcp_bbr, inet_diag, vsock...) y manque. Aucun de nos
# tests n'en dépend ; un test qui en dépendrait le dirait.
#
# Le processeur de la machine n'a pas LA57 : quatre niveaux de tables, comme
# le nôtre et celui du PC de David. KVM quand la machine l'offre (les
# machines de GitHub, pour un dépôt public), sinon TCG, bien plus lent (le
# conteneur, sous WSL).
#
# Le /init de la machine : linux-de-reference.c, à côté (ce qu'il monte,
# les réglages d'un Ubuntu qu'il pose, pourquoi 9p, ce qui a été écarté).
#
# Réglages : MEMOIRE (la mémoire de la machine, 2G par défaut : le conteneur
# est plafonné à 8 Go et compte la machine parmi ses deux QEMU au plus ; la
# CI en donne 10G), PROCESSEURS (4 au plus par défaut), DUREE_MAX (en
# secondes, 7200).
set -eu
VERSION=6.18.33
PAQUET=$VERSION-061833
CONSTRUCTION=202605231243
ADRESSE=https://kernel.ubuntu.com/mainline/v$VERSION/amd64
SHA256_IMAGE=5a16395caf8ee72838ad4051b3b96b524bd86c524809ec70823be6ee3a11c0a6
SHA256_MODULES=b1146d2030b13521b768623149e0c63277388abb52f6801fa617ef8990d6bbbd
MODULES="fs/netfs/netfs net/9p/9pnet net/9p/9pnet_virtio fs/9p/9p fs/overlayfs/overlay"

dire() { echo "linux-de-reference : $*" >&2; }
[ $# -gt 0 ] || { echo "usage : linux-de-reference.sh COMMANDE [ARGUMENT...]" >&2; exit 2; }
ici=$(cd "$(dirname "$0")" && pwd -P)
depot=$(dirname "$ici")
maison=$(cd "$HOME" && pwd -P)
# Dans HOME, comme le Makefile (pas XDG_CACHE_HOME) : le dossier de ce
# lancement doit être dans un partage que la machine écrit (voir plus bas).
cache=$maison/.cache/claude-os/linux-$VERSION

# Le noyau et ses cinq modules, une fois : téléchargés, vérifiés, extraits
# dans un dossier à part, puis mis en place d'un coup (deux lancements à la
# fois ne voient jamais un noyau à moitié écrit ; un téléchargement
# interrompu ne laisse rien). Leurs empreintes, gardées à côté, sont
# revérifiées à chaque lancement.
if [ ! -f "$cache/empreintes" ]; then
    mkdir -p "$(dirname "$cache")"
    neuf=$(mktemp -d "$cache.XXXXXX")
    trap 'rm -rf "$neuf"' EXIT
    (
        cd "$neuf"
        curl -sSfL -o image.deb "$ADRESSE/linux-image-unsigned-$PAQUET-generic_$PAQUET.${CONSTRUCTION}_amd64.deb"
        curl -sSfL -o modules.deb "$ADRESSE/linux-modules-$PAQUET-generic_$PAQUET.${CONSTRUCTION}_amd64.deb"
        printf '%s  image.deb\n%s  modules.deb\n' "$SHA256_IMAGE" "$SHA256_MODULES" | sha256sum -c --quiet -
        dpkg-deb -x image.deb paquet
        dpkg-deb -x modules.deb paquet
        mkdir modules
        cp "paquet/boot/vmlinuz-$PAQUET-generic" vmlinuz
        for m in $MODULES; do
            cp "paquet/usr/lib/modules/$PAQUET-generic/kernel/$m.ko.zst" modules/
        done
        rm -rf paquet image.deb modules.deb
        sha256sum vmlinuz modules/* > empreintes
    )
    mv -T "$neuf" "$cache" 2>/dev/null || rm -rf "$neuf"
    trap - EXIT
fi
(cd "$cache" && sha256sum -c --quiet empreintes) || { dire "$cache ne correspond plus a ses empreintes : l'effacer"; exit 125; }

# Ce lancement : le /init, l'archive de démarrage, et ce que le /init lira
# (la commande, l'environnement, le dossier, le nom de la machine,
# l'identité, les partages) puis écrira (le statut). Effacé à la fin, même
# sur Ctrl+C : il a une copie de tout l'environnement (0700).
travail=$(mktemp -d "$cache/travail.XXXXXX")
qemu_pid=
finir() {
    [ -z "$qemu_pid" ] || kill "$qemu_pid" 2>/dev/null || true
    rm -rf "$travail"
}
trap finir EXIT
trap 'finir; trap - EXIT; exit 130' INT TERM HUP
gcc -static -O2 -Wall -Werror -o "$travail/init" "$ici/linux-de-reference.c"
# L'archive de démarrage, au format « newc » (celui de l'initramfs de
# Linux), écrite ici comme le fait l'archive.sh de nos étapes : chaque
# en-tête par printf, les dates et les numéros d'utilisateur nuls. Écarté :
# l'archive.sh d'une étape, fait pour ses images et qui change avec elles
# (cet outil de la racine ne dépend d'aucune étape) ; la commande cpio, que
# le conteneur n'a pas.
position=0
ino=1
entree() { # MODE NOM [FICHIER]
    taille=0
    [ -z "${3:-}" ] || taille=$(stat -c %s "$3")
    printf '070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X' \
        "$ino" "$((0$1))" 0 0 1 0 "$taille" 0 0 0 0 $(( ${#2} + 1 )) 0
    printf '%s\0' "$2"
    position=$(( position + 110 + ${#2} + 1 ))
    head -c $(( (4 - position % 4) % 4 )) /dev/zero
    position=$(( (position + 3) / 4 * 4 ))
    [ -z "${3:-}" ] || cat "$3"
    position=$(( position + taille ))
    head -c $(( (4 - position % 4) % 4 )) /dev/zero
    position=$(( (position + 3) / 4 * 4 ))
    ino=$(( ino + 1 ))
}
{
    for d in dev hote haut racine modules; do
        entree 40755 "$d"
    done
    entree 100755 init "$travail/init"
    for m in $MODULES; do
        entree 100644 "modules/${m##*/}.ko.zst" "$cache/modules/${m##*/}.ko.zst"
    done
    ino=0
    entree 0 'TRAILER!!!'
} > "$travail/initramfs.cpio"
printf '%s\0' "$@" > "$travail/commande"
env -0 > "$travail/environnement"
pwd -P > "$travail/dossier"
uname -n > "$travail/nom"
echo "$(id -u) $(id -G)" > "$travail/identite"

# Les partages. La racine de cette machine-ci, en lecture seule
# (readonly=on : QEMU refuse toute écriture, même d'un root de la machine,
# où sudo marche) : le dessous de la racine de la machine. Puis, en
# écriture, les dossiers où la commande écrit pour de bon : HOME (où est ce
# lancement) et le dépôt, s'il n'est pas dans HOME ; montés nosuid,nodev
# dans la machine. Le reste de ses écritures (/tmp) y reste.
partages="-virtfs local,path=/,mount_tag=racine,security_model=passthrough,multidevs=remap,readonly=on"
: > "$travail/partages"
n=0
for d in "$maison" "$depot"; do
    case "$d/" in
        "$maison/"?*) [ "$d" = "$maison" ] || continue ;;
    esac
    partages="$partages -virtfs local,path=$d,mount_tag=partage$n,security_model=passthrough,multidevs=remap"
    printf 'partage%s %s\n' "$n" "$d" >> "$travail/partages"
    n=$((n + 1))
done

# QEMU sous root (sudo, sans mot de passe : la CI et le conteneur l'ont) :
# le partage « passthrough » montre à la machine les fichiers de l'hôte
# tels qu'ils sont, ceux de root compris (sudo y lit /etc/sudoers, pour
# `make tests-hote-root`), et donne à ce qu'elle crée le propriétaire qui
# l'a créé. Écarté : QEMU sous l'utilisateur (« security_model=none ») :
# il ne lit pas ce qui n'est qu'à root, et sudo échoue dans la machine. Un
# root de la machine écrit donc en root dans HOME et dans le dépôt : pas plus
# que le sudo sans mot de passe que ce script demande déjà.
if [ "$(id -u)" = 0 ]; then root=; else root="sudo -n"; fi
if [ -n "$root" ] && ! sudo -n true 2>/dev/null; then
    dire "il faut sudo sans mot de passe (QEMU sous root)"
    exit 125
fi
qemu=$(command -v qemu-system-x86_64)
if $root test -w /dev/kvm 2>/dev/null; then
    machine="-accel kvm -cpu host,-la57"
    horloge=
else
    machine="-accel tcg -cpu max,-la57"
    # Sous TCG, le TSC de la machine est celui de l'hôte, et ses autres
    # horloges (HPET, PM timer) suivent l'heure de QEMU, l'horloge monotone
    # de l'hôte : sur un hôte qui en ajuste le rythme (WSL : mesuré contre
    # elle, le TSC y bat de 3 682 à 3 709 MHz en trente secondes), elles
    # divergent, et le chien de garde des horloges déclare le TSC instable
    # en pleine vérification (vers 18 s de marche, mesuré). Le noyau réécrit
    # alors son code en marche (la clé statique de sched_clock, posée par
    # int3, `text_poke_bp`), ce que TCG ne tient pas toujours avec plusieurs
    # processeurs : un « Oops: int3 » dans sched_clock_cpu, la machine en
    # panique (une fois, pendant `fautes`, le 21 novembre 2026). Déclaré
    # instable dès le démarrage, il n'y a plus rien à réécrire ensuite ; la
    # machine prend le HPET, ce qu'elle finissait par faire. Sous KVM, le
    # TSC est sûr : rien à changer.
    horloge=tsc=unstable
fi
processeurs=${PROCESSEURS:-$(nproc)}
[ -n "${PROCESSEURS:-}" ] || [ "$processeurs" -le 4 ] || processeurs=4
# $root, $machine et $partages sans guillemets : plusieurs mots, un argument
# chacun. L'entrée standard fermée : QEMU mettrait sinon un terminal en mode
# brut. `timeout --foreground` : il reste dans le groupe de premier plan, et
# QEMU, en arrière-plan de ce script, est arrêté par son trap sur Ctrl+C
# (sans quoi timeout, dans son propre groupe, ne le voit pas, et la machine
# tourne jusqu'à DUREE_MAX). loglevel=4 : les messages d'erreur du noyau de
# la machine (le tueur OOM) se voient.
timeout --foreground "${DUREE_MAX:-7200}" $root "$qemu" $machine \
    -smp "$processeurs" -m "${MEMOIRE:-2G}" \
    -kernel "$cache/vmlinuz" -initrd "$travail/initramfs.cpio" \
    -append "console=ttyS0 quiet loglevel=4 panic=-1 $horloge travail=$travail" \
    $partages \
    -netdev user,id=reseau -device virtio-net-pci,netdev=reseau \
    -nodefaults -display none -no-reboot -serial stdio </dev/null &
qemu_pid=$!
code=0
wait "$qemu_pid" || code=$?
qemu_pid=
if [ ! -f "$travail/statut" ]; then
    if [ "$code" = 124 ]; then
        dire "DUREE_MAX (${DUREE_MAX:-7200} s) atteinte : machine arretee"
    else
        dire "la machine s'est arretee sans finir la commande (QEMU : code $code)"
    fi
    exit 125
fi
exit "$(cat "$travail/statut")"
