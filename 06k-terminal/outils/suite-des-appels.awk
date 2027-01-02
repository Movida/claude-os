# La suite des appels que montre une panique (noyau/src/derouler.rs), jugée
# dans les scénarios qui en provoquent une (make tests-qemu). Elle lit ce
# qu'en dit `trace-hote panique`.
#   ... | awk -v attendus="NOM NOM..." -f outils/suite-des-appels.awk
# Réussi si :
#   - il y en a une, et une seule, qui va jusqu'à la racine, ou jusqu'au
#     programme interrompu ;
#   - chaque adresse a un nom, et le compte y est ;
#   - ces fonctions y sont, dans cet ordre, d'autres pouvant les séparer ;
#     « * » devant un nom : son instruction doit avoir été coupée.
BEGIN { voulues = split(attendus, voulue, " "); i = 1 }
$1 == "noyau" { suites++; next }
$1 == "fin" {
    fin = $0; sub(/^fin : /, "", fin); annoncees = $3
    if ($0 !~ /jusqu'a la racine\.$/ && $0 !~ /jusqu'au programme interrompu\.$/) erreur = erreur "\n  " $0
    next
}
/^[ *] 0x[0-9a-f]+  / {
    n++
    nom = $0
    sub(/^..0x[0-9a-f]+  /, "", nom); sub(/\+0x[0-9a-f]+$/, "", nom)
    if (nom == "?") erreur = erreur "\n  sans nom : " $0
    if (i <= voulues && nom == substr(voulue[i], index(voulue[i], "*") + 1) && (voulue[i] !~ /^\*/ || /^\*/)) i++
    next
}
/^  \.\.\. [0-9]+ autres \.\.\.$/ { n += $2; next }
{ erreur = erreur "\n  " $0 }
END {
    if (suites != 1) erreur = erreur "\n  " suites + 0 " suites, une attendue"
    if (n != annoncees) erreur = erreur "\n  " n + 0 " adresses, " annoncees + 0 " annoncees"
    if (i <= voulues) erreur = erreur "\n  manque a sa place : " voulue[i]
    if (erreur) { print "la suite des appels de la panique : ECHEC" erreur; exit 1 }
    print "la suite des appels de la panique : " fin " : ok"
}
