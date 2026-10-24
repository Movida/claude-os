#!/bin/sh
# decisions.sh : fabrique DECISIONS.md, la liste de tous les choix de
# conception du projet, à partir des messages de commit.
#
#   outils/decisions.sh > DECISIONS.md          la liste, jusqu'à HEAD
#   outils/decisions.sh --avec MESSAGE          la même, avec en plus le message
#                                               d'un commit qu'on prépare
#   outils/decisions.sh --verifier              échoue si DECISIONS.md n'est pas
#                                               à jour
#   outils/decisions.sh COMMIT                  la liste, jusqu'à ce commit
#
# La règle (CLAUDE.md) : un choix de conception s'explique dans le message du
# commit qui l'implémente, à côté de son code, et s'y résume par une ligne
#
#   Choix : <ce qui est retenu> ; écarté : <ce qui ne l'est pas>
#
# Une ligne par choix, seule sur sa ligne : c'est elle que ce script relève.
# DECISIONS.md se refait au commit qui clôt chaque étape.
#
# Pourquoi le fabriquer, plutôt que l'écrire : une liste tenue à la main
# oublie des choix, ou dit autre chose que le commit. Ici le message fait foi.
#
# Pourquoi aucune empreinte de commit : un rebase les change toutes, et le
# commit de clôture, qui contient DECISIONS.md, ne pourrait pas citer la
# sienne. Pour lire l'explication entière d'un choix, chercher ses mots :
#   git log --grep='allocateur buddy'
#
# L'ordre : celui des commits, par étape. Un commit « Etape NN : ... » est à
# son étape. Un commit « Projet : ... » ou « Outillage : ... » prépare ce qui
# le suit : il est rangé avec l'étape du premier commit d'étape d'après lui.
set -eu

racine=$(git rev-parse --show-toplevel)
message=
verifier=
commit=HEAD
while [ $# -gt 0 ]; do
    case $1 in
        --avec) message=$2; shift ;;
        --verifier) verifier=oui ;;
        -*) echo "usage : decisions.sh [--avec MESSAGE | --verifier] [COMMIT]" >&2; exit 2 ;;
        *) commit=$1 ;;
    esac
    shift
done

# Chaque message commence par un octet 1, qu'aucun texte ne contient : le
# sujet se reconnaît sans se confondre avec une ligne du corps.
messages() {
    git log --reverse --topo-order --no-merges --format='%x01%s%n%b' "$commit"
    if [ -n "$message" ]; then
        printf '\001'
        cat "$message"
    fi
}

fabriquer() {
    cat <<'FIN'
# Les choix de conception

Fabriqué par `outils/decisions.sh` à partir des lignes « Choix : » des messages de commit : ne pas le modifier à la main. Une ligne par choix, dans l'ordre où ils ont été faits ; un choix d'une étape peut en remplacer un d'avant. L'explication entière est dans le message du commit, à côté du code : `git log --grep='<quelques mots de la ligne>'`.
FIN
    # LC_ALL=C : les accents passent octet par octet, quel que soit l'awk.
    messages | LC_ALL=C awk '
        function etape(s) {
            if (match(s, /^Etape [0-9]+[a-z]? /)) s = substr(s, 7, RLENGTH - 7)
            else if (match(s, /^Projet : etape [0-9]+[a-z]? termin/)) s = substr(s, 16, RLENGTH - 22)
            else return ""
            return s ~ /^[0-9][a-z]?$/ ? "0" s : s
        }
        function ouvrir(e,   n) {
            if (e == courante) return
            courante = e
            n = e
            if (e == "02a" || e == "02b") n = "02"
            if (e == "") print "\n## En cours\n"
            else printf "\n## Étape %s ([le récit](historique/%s.md))\n\n", e, n
        }
        function vider(e,   i) {
            if (attente) ouvrir(e)
            for (i = 1; i <= attente; i++) print "- " choix[i]
            attente = 0
        }
        BEGIN { un = sprintf("%c", 1); courante = "-" }
        substr($0, 1, 1) == un {
            # Les choix du commit précédent, si son étape est connue.
            if (e != "") vider(e)
            e = etape(substr($0, 2))
            next
        }
        /^Choix : / {
            c = substr($0, 9)
            choix[++attente] = toupper(substr(c, 1, 1)) substr(c, 2)
        }
        END { vider(e) }
    '
}

if [ -n "$verifier" ]; then
    if fabriquer | cmp -s - "$racine/DECISIONS.md"; then
        echo "DECISIONS.md : à jour."
    else
        echo "DECISIONS.md n'est pas à jour : outils/decisions.sh > DECISIONS.md" >&2
        exit 1
    fi
else
    fabriquer
fi
