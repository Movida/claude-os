#!/bin/sh
# deux-systemes.sh [ETAPE...] : construit l'image de chaque étape (ou de celles
# qu'on nomme) deux fois, sur cette machine puis dans une Debian 13, et compare
# leurs listes d'empreintes (empreintes.sh), morceau par morceau. Sort avec 1 si
# un seul diffère. Il y faut Docker, et Internet.
#
# Pourquoi : verifier.sh compare déjà chaque étape close à sa liste
# (empreintes/), mais l'étape en cours n'en a pas encore, et c'est elle qu'on
# écrit. Deux constructions sur la même machine n'y verraient rien : elle a deux
# fois le même gcc. Dans la Debian, tout ce qui ne doit pas compter diffère : la
# distribution et ses outils (gcc, la glibc, awk), l'utilisateur, le dossier du
# dépôt, HOME, le fuseau, la langue, les droits des fichiers (umask). Et à
# partir de 05, les outils que la chaîne C remplace n'y sont que des leurres,
# qui échouent en disant leur nom : un écart dirait « /bin/tcp est différent »,
# le leurre dit par quel outil.
# Écartés : une seconde Ubuntu (elle aurait la même libc.a) ; deux machines de
# la CI qui s'échangeraient leurs listes (un travail de plus, et rien à lancer
# chez soi).
set -eu
debian=debian:13

# Construit les étapes nommées, dans le dossier du dépôt ; leurs listes vont
# dans $listes. $ou : le système, pour les messages.
construire() {
    for etape; do
        case $etape in
            # Avant 05, pas de chaîne C : le chargeur vient du nasm du système.
            0[1-4]*) chemin=$PATH ;;
            *) chemin=${leurres:+$leurres:}$PATH ;;
        esac
        journal=$(mktemp)
        if ! PATH=$chemin make -C "$etape" boot.bin > "$journal" 2>&1; then
            tail -n 30 "$journal"
            echo "ECHEC  $etape : construction $ou$(grep -m 1 '^leurre' "$journal" | sed 's/^/ : /')"
            exit 1
        fi
        rm -f "$journal"
        outils/empreintes.sh "$etape" > "$listes/$etape.txt"
        echo "$ou : $etape, $(tail -n 1 "$listes/$etape.txt" | cut -c 1-16)"
        # Ailleurs, l'image a servi : 600 Mo par étape à partir de 06d.
        [ -z "${leurres:-}" ] || rm -rf "$etape"
    done
}

case ${1:-} in
--debian)
    # Dans la Debian, sous root : de quoi construire, et un autre utilisateur.
    shift
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        make curl ca-certificates xz-utils gcc libc6-dev nasm rustup > /dev/null
    # Son numéro ne doit pas être celui de l'utilisateur de la machine : 1000,
    # celui que useradd choisirait, l'est souvent. Il lirait alors ici ce qu'il
    # ne lirait pas ailleurs, et l'essai ne vaudrait que pour cette machine.
    maison=/srv/la-maison-d-un-autre
    depot=/srv/un-dossier-bien-plus-long-que-celui-de-la-machine/claude-os
    useradd --uid 4242 --home-dir "$maison" autre
    mkdir -p "$maison/.cache/claude-os" "$depot"
    # Ce qui est déjà téléchargé ; make en revérifie l'empreinte.
    cp -r /travail/cache/. "$maison/.cache/claude-os/"
    chown -R autre "$maison" "${depot%/*}"
    cd "$depot"
    # C'est root qui ouvre l'archive : /travail n'est qu'à l'utilisateur de la
    # machine (mktemp -d), et n'a pas à s'ouvrir aux autres.
    runuser -u autre -- env -i HOME="$maison" PATH=/usr/local/bin:/usr/bin:/bin TZ=Asia/Tokyo LC_ALL=C.UTF-8 \
        sh -c 'umask 077; tar -xf - && exec sh outils/deux-systemes.sh --ailleurs "$@"' sh "$@" < /travail/sources.tar
    # Les listes, et rien d'autre : l'image contient claude.
    cp "$maison"/listes/*.txt /travail/ailleurs/
    chmod a+r /travail/ailleurs/*.txt
    ;;
--ailleurs)
    # Dans la Debian, sous l'autre utilisateur. `cc` n'a pas de leurre : cargo
    # s'en sert pour l'édition de liens de build.rs, qui n'entre pas dans
    # l'image.
    shift
    listes=$HOME/listes leurres=$HOME/leurres ou='dans la Debian'
    mkdir "$listes" "$leurres"
    for outil in gcc ld as ar nasm objcopy objdump nm strip ranlib readelf ldconfig; do
        printf '#!/bin/sh\necho "leurre : %s, un outil du systeme, la ou seule la chaine C doit servir" >&2\nexit 97\n' "$outil" > "$leurres/$outil"
        chmod 755 "$leurres/$outil"
    done
    # Le contrôle du contrôle : un leurre qu'on n'atteint pas ne dit rien.
    if (cd / && PATH=$leurres:$PATH gcc --version > /dev/null 2>&1); then
        echo "ECHEC  les leurres ne servent a rien"
        exit 1
    fi
    construire "$@"
    ;;
*)
    cd "$(dirname "$0")/.."
    # shellcheck disable=SC2046 # un dossier d'étape n'a pas d'espace
    [ $# -gt 0 ] || set -- $(ls -d [0-9][0-9]*-*/ | tr -d /)
    travail=$(mktemp -d)
    trap 'rm -rf "$travail"' EXIT
    mkdir "$travail/ici" "$travail/ailleurs" "$travail/cache"
    listes=$travail/ici leurres='' ou='sur cette machine'
    construire "$@"
    # Les fichiers suivis par git, tels qu'ils sont ici : ni les images ni les
    # compilations de cette machine, que l'autre reprendrait sans rien refaire.
    git ls-files -z | tar -c --null -T - -f "$travail/sources.tar"
    for f in "$HOME"/.cache/claude-os/chaine-c-* "$HOME"/.cache/claude-os/claude-*; do
        [ ! -e "$f" ] || cp -r "$f" "$travail/cache/"
    done
    docker run --rm -v "$travail:/travail" -v "$PWD/outils:/outils:ro" "$debian" sh /outils/deux-systemes.sh --debian "$@"
    mal=0
    for etape; do
        if ! [ -s "$travail/ici/$etape.txt" ] || ! [ -s "$travail/ailleurs/$etape.txt" ]; then
            echo "ECHEC  $etape : une des deux listes manque"
            mal=1
        elif ecarts=$(outils/empreintes.sh --comparer "$travail/ici/$etape.txt" "$travail/ailleurs/$etape.txt"); then
            echo "OK     $etape : la meme image sur les deux systemes"
        else
            echo "ECHEC  $etape : l'image depend du systeme : $(echo "$ecarts" | tr '\n' ';')"
            mal=1
        fi
    done
    exit $mal
    ;;
esac
