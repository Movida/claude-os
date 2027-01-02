# Juge la pesee de la charge connue (6k, make tests-profil) : ce que rend
# `trace-hote plie --tache` pour l'une de ses deux taches.
#   awk -v source="par NMI" -v attendu=juste -f outils/charge-connue.awk
# La charge (noyau/src/essai_profil.rs) passe 70 % de son temps dans `grande`,
# et 30 % dans `petite`. `juste` : les deux parts sont rendues a cinq points
# pres. `faux` : elles ne le sont pas, et de la facon annoncee, `petite` passee
# devant `grande`. Un echec quelconque (pas de piles, une autre erreur) ne
# prouverait pas ce qu'on veut prouver du tic.
#
# Une pile compte pour une fonction si elle y passe : l'interruption qui l'a
# coupee prend de son temps, pas de celui d'un autre.
{ n = $NF; total += n }
/essai_profil::grande/ { grande += n }
/essai_profil::petite/ { petite += n }
END {
    if (total < 1000) { printf "charge connue, %s : ECHEC : %d piles, trop peu pour juger\n", source, total; exit 1 }
    g = 100 * grande / total; p = 100 * petite / total
    juste = g >= 65 && g <= 75 && p >= 25 && p <= 35
    verdict = juste ? "juste" : p > g ? "faux" : "ni juste, ni faux comme prevu"
    printf "charge connue, %s : grande %.1f %% (70), petite %.1f %% (30), ailleurs %.1f %% (0), sur %d piles : %s : %s\n", \
        source, g, p, 100 - g - p, total, verdict, verdict == attendu ? "ok" : "ECHEC"
    exit verdict != attendu
}
