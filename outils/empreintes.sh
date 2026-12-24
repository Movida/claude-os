#!/bin/sh
# empreintes.sh ETAPE : la liste des empreintes de l'image d'une étape déjà
# construite (make -C ETAPE), morceau par morceau : le chargeur, le noyau,
# chaque entrée de l'archive, l'archive entière, l'image.
# empreintes.sh --comparer ATTENDUE OBTENUE : dit, morceau par morceau, ce qui
# diffère entre deux de ces listes ; sort avec 1 s'il y en a un.
#
#   outils/empreintes.sh 06j-multiprocesseur > empreintes/06j-multiprocesseur.txt
#
# Pourquoi : un commit doit donner la même image partout (chaine-c.sh dit ce qui
# la ferait varier). L'empreinte de boot.bin suffirait
# à le vérifier, mais elle ne dirait que « différent » ; la liste dit
# « /bin/tcp est différent », et la panne est trouvée. C'est l'idée des
# fichiers .buildinfo de Debian. Et une image se vérifie ainsi sans être
# publiée : elle contient `claude`, qu'on ne redistribue pas.
#
# En tête, en commentaire, l'environnement (la version de Rust, la chaîne C) :
# deux listes qui diffèrent parce qu'une étape a changé de compilateur le
# disent d'abord.
#
# Le format : « SHA-256  NOM », puis pour une entrée de l'archive son type et
# ses droits (en octal), et son propriétaire. L'archive est lue ici, avec les
# outils de base, plutôt que par cpio, qui n'est pas toujours installé ; et
# rien n'est demandé au Makefile : la même commande marche pour toute étape.
set -eu
export LC_ALL=C

if [ "${1:-}" = --comparer ]; then
    [ $# -eq 3 ] || { echo "usage : empreintes.sh --comparer ATTENDUE OBTENUE" >&2; exit 2; }
    # liste=1, liste=2 : laquelle awk lit. Pas par NR == FNR, l'usage : devant une
    # liste attendue vide, il prendrait l'autre pour elle.
    exec awk '
        # Ce qui suit l empreinte, sans le nom : les droits, le propriétaire.
        function reste(l) { sub(/^[^ ]+ +[^ ]+ */, "", l); return l }
        liste == 1 && /^#/ { env[++n] = $0; next }
        /^#/               { if ($0 != env[++m]) print "environnement : « " env[m] " » attendu, « " $0 " » obtenu"; next }
        liste == 1         { attendu[$2] = $0; ordre[++k] = $2; next }
        !($2 in attendu)   { print "en trop : " $2; mal = 1; next }
        {
            vu[$2] = 1
            split(attendu[$2], a)
            if (a[1] != $1) { print "differe : " $2; mal = 1 }
            else if (reste(attendu[$2]) != reste($0)) {
                print "differe : " $2 " (" reste(attendu[$2]) " attendu, " reste($0) " obtenu)"; mal = 1
            }
        }
        END {
            for (i = 1; i <= k; i++) if (!(ordre[i] in vu)) { print "en moins : " ordre[i]; mal = 1 }
            if (!k) { print "la liste attendue est vide"; mal = 1 }
            exit mal
        }' liste=1 "$2" liste=2 "$3"
fi

etape=${1:?usage : empreintes.sh ETAPE, ou --comparer ATTENDUE OBTENUE}
etape=${etape%/}
[ -f "$etape/boot.bin" ] || { echo "empreintes : $etape/boot.bin n'est pas construit" >&2; exit 1; }

empreinte() { sha256sum "$1" | cut -d ' ' -f 1; }

echo "# ${etape##*/}"
if [ -d "$etape/noyau" ]; then
    echo "# $(cd "$etape/noyau" && rustc --version)"
fi
# Avant 05, il n'y a pas de chaîne figée : le chargeur s'assemble avec le nasm
# de la machine.
chaine=$(sed -n 's/^CHAINE_C *= *//p' "$etape/Makefile")
if [ -n "$chaine" ]; then echo "# chaine C $chaine"; else echo "# nasm de la machine"; fi

# Les morceaux : `boot-` depuis 05 (define image), sans préfixe avant.
for morceau in chargeur noyau; do
    for f in "$etape/boot-$morceau.bin" "$etape/$morceau.bin"; do
        if [ -f "$f" ]; then echo "$(empreinte "$f")  $morceau"; break; fi
    done
done

# L'archive, au format « newc » (voir archive.sh) : pour chaque entrée, un
# en-tête de 110 octets (« 070701 », puis 13 nombres de 8 chiffres
# hexadécimaux), le nom, le contenu, chacun complété au multiple de 4.
archive=$etape/programmes.cpio
if [ -f "$archive" ]; then
    # Les octets [$1, $1 + $2[ de l'archive. Écarté : `tail -c +N | head -c M`,
    # où tail écrit encore quand head a fini. SIGPIPE l'arrête sans bruit,
    # sauf là où ce signal est ignoré : une action de GitHub, où il se plaint.
    octets() { dd if="$archive" iflag=skip_bytes,count_bytes skip="$1" count="$2" bs=64K status=none; }
    position=0
    while :; do
        entete=$(octets "$position" 110)
        case $entete in
            070701*) ;;
            *) echo "empreintes : $archive : pas d'en-tete a l'octet $position" >&2; exit 1 ;;
        esac
        # shellcheck disable=SC2046 # un nombre par mot
        set -- $(echo "$entete" | sed 's/^070701//; s/......../0x& /g')
        # 1 inode, 2 mode, 3 uid, 4 gid, 5 liens, 6 date, 7 taille, 8 à 11
        # périphériques, 12 longueur du nom (avec son zéro), 13 somme.
        nom=$(octets $((position + 110)) $((${12} - 1)))
        [ "$nom" != 'TRAILER!!!' ] || break
        contenu=$(((position + 110 + ${12} + 3) / 4 * 4))
        printf '%s  /%s %o %d:%d\n' "$(octets $contenu $(($7)) | sha256sum | cut -d ' ' -f 1)" "$nom" "$2" "$3" "$4"
        position=$(((contenu + $7 + 3) / 4 * 4))
    done
    # L'archive entière dit ce que ses entrées ne disent pas : l'ordre, les
    # inodes, les dates.
    echo "$(empreinte "$archive")  archive"
fi
echo "$(empreinte "$etape/boot.bin")  image"
