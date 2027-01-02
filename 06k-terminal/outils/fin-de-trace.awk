# La fin de la trace que montre une panique (traceur.rs, `dire_la_fin`), jugée
# dans le scénario du NMI (make tests-qemu) : deux fils bouclent sur getpid.
#   awk -f outils/fin-de-trace.awk JOURNAL
# Réussi si :
#   - elle est entière : la dernière ligne compte celles d'avant ;
#   - les événements sont dans l'ordre du temps, trente-deux au plus par
#     processeur, et tous d'avant la panique, à 1 ms près (les TSC de deux
#     processeurs, et ce qu'un point de trace écrivait déjà) ;
#   - deux processeurs au moins montrent getpid (39), sous le nom du
#     programme : ce qu'ils faisaient quand le NMI est tombé.
{ sub(/\r$/, "") }
$1 != "[trace]" { next }
$2 == "Les" { ouverte = 1; next }
$2 == "Fin" { fin = 1; annonces = $4; next }
{
    n++; ns = $2 + 0; p = $3
    if (n > 1 && ns < avant) erreur = erreur "\n  pas dans l'ordre du temps : " $0
    if (ns > 1000000) erreur = erreur "\n  apres la panique : " $0
    if (++par[p] > 32) erreur = erreur "\n  plus de 32 evenements du processeur " p
    if ($4 ~ /^processeurs\/[0-9]+$/ && ($0 ~ / : appel 39$/ || $0 ~ / : retour 39 = [0-9]+$/)) getpid[p]++
    avant = ns
}
END {
    for (p in getpid) if (getpid[p] >= 16) bouclent++
    if (!ouverte || !fin) erreur = erreur "\n  pas de trace, ou coupee avant la fin"
    if (n != annonces) erreur = erreur "\n  " n + 0 " evenements, " annonces + 0 " annonces"
    if (bouclent < 2) erreur = erreur "\n  getpid sur " bouclent + 0 " processeurs, deux attendus"
    if (erreur) { print "la fin de la trace a la panique : ECHEC" erreur; exit 1 }
    print "la fin de la trace a la panique : " n " evenements dans l'ordre, getpid sur " bouclent " processeurs : ok"
}
