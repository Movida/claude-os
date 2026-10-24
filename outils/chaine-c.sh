#!/bin/sh
# chaine-c.sh NOM : la chaîne C figée qui construit les programmes de l'image
# (gcc, les binutils, nasm, la glibc et ses en-têtes), installée une fois dans
# ~/.cache/claude-os/chaine-c-NOM. Écrit sur sa sortie l'empreinte de la
# chaîne, que les Makefile gardent pour tout recompiler quand elle change.
#
#   sh ../outils/chaine-c.sh 20261024     (le Makefile d'une étape)
#
# Pourquoi : `gcc -static` recopie dans chaque programme des morceaux de la
# libc.a de la machine, et même un programme dynamique garde le numéro de
# version de gcc (.comment) et un identifiant calculé sur son contenu. Avec
# les outils de la machine, le même commit donnerait donc une autre image à
# chaque mise à jour d'Ubuntu, sans que rien n'ait changé chez nous. Ici, les
# outils viennent de paquets désignés par leur empreinte : le même commit donne
# les mêmes octets sur tout Linux x86_64 dont la glibc est au moins la 2.38
# (ces programmes-là tournent avec celle de la machine).
#
# Choix de conception : les paquets d'Ubuntu 24.04, téléchargés et extraits
# sans être installés : ni root, ni Docker, et les octets mêmes que donne un
# Ubuntu à jour de cette date. Écartés :
#   - une image Docker figée : elle fixerait aussi sh et awk, mais il
#     faudrait reconstruire le conteneur à chaque changement, et Docker pour
#     refaire la moindre étape ;
#   - ne figer que la glibc, et faire taire gcc (-fno-ident, --build-id=none) :
#     cela suppose que deux gcc produisent le même code ;
#   - Nix ou Guix : ils fixent tout depuis les sources, au prix d'une grosse
#     dépendance extérieure ;
#   - une image attendue, sans figer les outils : elle dirait que l'image a
#     changé, pas comment retrouver la bonne.
#
# La liste des paquets est à côté : chaine-c-NOM.sha256. Chaque étape nomme sa
# chaîne (CHAINE_C dans son Makefile). Une chaîne publiée ne change plus, ses
# enveloppes (plus bas) comprises : en changer, c'est écrire une autre liste
# sous un autre nom, et les étapes closes gardent la leur.
set -eu

nom=${1:?usage : chaine-c.sh NOM}
ici=$(cd "$(dirname "$0")" && pwd)
liste=$ici/chaine-c-$nom.sha256
[ -f "$liste" ] || { echo "chaine-c : pas de liste $liste" >&2; exit 1; }
attendue=$(sed -n 's/^# empreinte : //p' "$liste")
chaine=$HOME/.cache/claude-os/chaine-c-$nom

# L'empreinte d'une chaîne installée : celle de la liste des empreintes de tous
# ses fichiers (et de la cible de ses liens). Refaite à chaque construction :
# un cache abîmé, ou d'un autre temps, arrête tout ; il n'entre jamais dans une
# image. Deux dixièmes de seconde pour 2 100 fichiers.
empreinte() {
    ( cd "$1" && {
        find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
        find . -type l -printf '%p -> %l\n' | LC_ALL=C sort
    } | sha256sum | cut -d ' ' -f 1 )
}

# Trois sources, essayées dans l'ordre pour ce qui manque encore : Launchpad,
# qui garde chaque version publiée ; snapshot.ubuntu.com, l'archive d'Ubuntu
# telle qu'elle était ce jour-là, sur d'autres serveurs ; archive.ubuntu.com,
# qui ne sert une révision que tant qu'elle est la dernière. Plusieurs, parce
# que chacune a ses pannes (Launchpad répond parfois 503). C'est l'empreinte qui
# juge, pas la source : un fichier qui n'a pas la bonne est effacé, et demandé à
# la suivante.
#
# Et le jour où aucune ne les a plus ? Une copie du dossier de la chaîne suffit,
# d'où qu'elle vienne : remise à sa place, elle est vérifiée comme les autres,
# fichier par fichier (plus bas). Il faut donc en garder une, hors du dépôt.
telecharger() {
    grep -v '^#' "$liste" > paquets
    for source in \
        https://launchpad.net/ubuntu/+archive/primary/+files \
        "https://snapshot.ubuntu.com/ubuntu/$(printf %.8s "$nom")T000000Z" \
        https://archive.ubuntu.com/ubuntu
    do
        adresses=
        while read -r somme chemin; do
            fichier=${chemin##*/}
            [ ! -f "$fichier" ] || continue
            case $source in
                *+files) adresses="$adresses $source/$fichier" ;;
                *) adresses="$adresses $source/$chemin" ;;
            esac
        done < paquets
        # Les erreurs de curl, chacune dite une fois : une source en panne
        # répond la même aux 24 paquets.
        # Une source qui accepte la connexion et n'envoie rien ne doit pas
        # retenir les suivantes : sans limite, curl attendrait pour toujours.
        # Après vingt secondes de silence, le paquet n'est plus redemandé ici
        # (--retry-max-time ; un 503 immédiat l'est encore). --parallel-immediate :
        # curl ouvrirait sinon une seule connexion, et attendrait sa réponse
        # avant les autres ; une source muette tiendrait vingt secondes par
        # paquet, l'un après l'autre.
        # shellcheck disable=SC2086 # une adresse par mot
        curl -sSfL --connect-timeout 10 --speed-limit 1000 --speed-time 20 --retry 3 --retry-max-time 20 --parallel --parallel-immediate --parallel-max 6 --remote-name-all $adresses 2>&1 | sort -u >&2 || true
        manque=0
        while read -r somme chemin; do
            fichier=${chemin##*/}
            echo "$somme  $fichier" | sha256sum -c --status 2>/dev/null || { rm -f "$fichier"; manque=$((manque + 1)); }
        done < paquets
        [ "$manque" -ne 0 ] || return 0
        echo "chaine-c : $source : $manque paquets sans succes, source suivante" >&2
    done
    return 1
}

# Une enveloppe : l'outil des paquets, avec ses bibliothèques à lui (lib/), et
# sans les réglages de l'utilisateur qui changeraient ce qu'il produit. Elle
# trouve la chaîne d'après son propre chemin : le cache peut être déplacé, ou
# monté ailleurs dans un conteneur.
enveloppe() {
    cat > "bin/$1" <<FIN
#!/bin/sh
c=\$(cd "\$(dirname "\$0")/.." && pwd)
unset CPATH C_INCLUDE_PATH LIBRARY_PATH COMPILER_PATH GCC_EXEC_PREFIX LD_RUN_PATH LDEMULATION NASMENV
export LD_LIBRARY_PATH="\$c/lib"
exec "\$c/racine/usr/bin/$2" $3"\$@"
FIN
    chmod 755 "bin/$1"
}

installer() {
    command -v dpkg-deb > /dev/null || { echo "chaine-c : il faut dpkg-deb (Debian, Ubuntu : le paquet dpkg)" >&2; exit 1; }
    echo "chaine-c : installation de la chaine $nom dans $chaine" >&2
    mkdir debs racine lib bin
    ( cd debs && telecharger ) || {
        echo "chaine-c : des paquets de $liste sont introuvables ; une copie du dossier $chaine, prise sur une autre machine, convient aussi" >&2; exit 1; }
    for paquet in debs/*.deb; do dpkg-deb -x "$paquet" racine; done
    # La documentation et les traductions : rien que lise une construction.
    rm -rf debs racine/usr/share
    # Les liens de /usr fusionné, qu'Ubuntu pose à l'installation et pas dans
    # les paquets : sans eux, l'éditeur de liens ne trouve ni libc.so.6 ni
    # ld-linux, que le script libc.so nomme par /lib et /lib64.
    for lien in lib lib64; do [ -e "racine/$lien" ] || ln -s "usr/$lien" "racine/$lien"; done
    # Les bibliothèques des outils eux-mêmes, à part : LD_LIBRARY_PATH ne doit
    # pas montrer la glibc figée, qui se mêlerait à celle de la machine (le
    # ld-linux de l'une avec la libc de l'autre : le programme meurt aussitôt).
    for b in libbfd- libopcodes- libctf libsframe libisl libmpc libmpfr libgmp libzstd libz.so libjansson; do
        cp -P racine/usr/lib/x86_64-linux-gnu/$b* lib/
    done
    # --sysroot : les en-têtes, crt1.o et la libc.a des paquets, jamais ceux de
    # la machine. -B : l'assembleur et l'éditeur de liens de la chaîne.
    enveloppe gcc x86_64-linux-gnu-gcc-13 '--sysroot="$c/racine" -B"$c/bin/" '
    for outil in as ld nm objcopy objdump readelf; do enveloppe $outil x86_64-linux-gnu-$outil ''; done
    enveloppe nasm nasm ''
}

if [ ! -d "$chaine" ]; then
    mkdir -p "$(dirname "$chaine")"
    # À part, puis mise en place d'un coup : deux constructions à la fois (le
    # dossier de travail et un worktree) ne voient jamais une chaîne à moitié
    # installée. La seconde trouve la place prise, et jette la sienne.
    neuve=$(mktemp -d "$chaine.XXXXXX")
    trap 'rm -rf "$neuve"' EXIT
    # Interrompu (Ctrl-C), dash n'exécute pas la ligne d'au-dessus : il faut lui
    # dire de sortir. Sinon chaque interruption laisserait 170 Mo dans le cache.
    trap 'exit 1' HUP INT TERM
    # mktemp crée en 0700, et umask peut être plus strict que d'habitude : un
    # autre utilisateur de la machine doit pouvoir lire la chaîne.
    ( umask 022; cd "$neuve" && installer )
    chmod 755 "$neuve"
    obtenue=$(empreinte "$neuve")
    [ "$obtenue" = "$attendue" ] || { echo "chaine-c : la chaine installee a l'empreinte $obtenue, $liste attend « $attendue »" >&2; exit 1; }
    mv -T "$neuve" "$chaine" 2>/dev/null || true
fi

obtenue=$(empreinte "$chaine")
[ "$obtenue" = "$attendue" ] || { echo "chaine-c : $chaine ne correspond plus a $liste : l'effacer" >&2; exit 1; }
echo "$obtenue"
