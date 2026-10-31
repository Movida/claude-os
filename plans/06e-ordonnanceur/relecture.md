# Relecture de fin de 6e : les constats retenus

Trois relecteurs indépendants ont relu les 18 commits de 6e : le cœur du noyau ; les fichiers, les processus et
les fils ; la construction et les tests. Aucune faille, aucune corruption de la
mémoire. Ci-dessous, ce que je propose de corriger, et dans quel commit replier chaque
correction (rien n'est encore poussé).

## À corriger (défauts)

| # | Constat | Correction | Commit |
|---|---|---|---|
| 1 | **Un programme peut geler la machine** : FUTEX_REQUEUE d'une adresse vers elle-même tourne `val2` fois sous le verrou du seau, interruptions coupées (8,3 s pour 10^8 ; Linux : 0 ms). | Parcourir la file une seule fois, comme Linux. Un test dans `systeme.c`. | futex |
| 2 | **« memoire rendue : ECHEC » intermittent** (vu 3 fois, -6/-7 pages puis +6/+7 au programme suivant) : le dernier fil fait du processus un zombie pendant qu'un autre fil, préempté, n'a pas fini de mourir ; init recueille et compte trop tôt. | Compter les fils vivants jusqu'à la vraie fin (la fin de bascule), et ne poser `zombie` qu'au dernier. Mutation qui élargit la fenêtre : le test doit passer. | le processus et ses fils |
| 3 | **Le repli sur le 8259 fige le démarrage** : l'APIC local est mis en service (LINT0 masqué) avant de savoir si l'IO-APIC est utilisable. | Vérifier l'IO-APIC d'abord ; sinon, laisser l'APIC éteint. Mutation « pas d'IO-APIC » : le démarrage doit aller au bout. | APIC |
| 4 | **La troncature** retire les projections puis raccourcit, en deux temps : un autre fil qui faute entre les deux garde une page au-delà de la fin. | Retirer une seconde fois après avoir raccourci (Linux fait de même). | descripteurs tenus |
| 5 | **`kill(tid d'un fil)`** rend ESRCH ; Linux l'envoie au processus du fil. | Chercher le processus du fil. Une ligne dans `clone.c`. | clone |
| 6 | **Plus de 121 fils à la fois** font grandir la table de /proc (2 entrées par fil, 256 réservées) : « memoire rendue » ECHEC. | Réserver selon `max_threads` (deux entrées par fil possible) ; noter la fabrication à la demande pour 6f. | /proc |
| 7 | **Tests qui ne mordent pas** : « lignes » passe sans le verrou de la console ; « cible/signaler » passe sans le réveil par signal (10 s de plus). La ligne « Programmes en parallele : memoire rendue : ok. » sort trois fois, un ECHEC peut être masqué. | lignes : des lignes plus longues qu'un morceau de console ; signaler : mesurer le délai ; nommer le groupe dans la ligne, et chercher ECHEC. | deux programmes à la fois, XSAVE, dormir et se réveiller |
| 8 | `tests-qemu` demande `nc`, ni installé par la CI ni cité. | L'installer dans la CI et le Dockerfile, le citer dans CLAUDE.md. | dormir et se réveiller |
| 9 | m.log (un journal de débogage) suivi par erreur ; l'en-tête de tache.rs faux dès l'ordonnanceur EEVDF. | Retirer m.log ; corriger l'en-tête. | une pile noyau par tâche, l'ordonnanceur EEVDF |

## Écarts à Linux à corriger au passage

- clone3 : EFAULT avant E2BIG (Linux : l'inverse) ; `clone(CLONE_PIDFD|CLONE_DETACHED)` : EINVAL, pas ENOSYS.
- `comm` écrit : couper au premier octet nul.
- `rt_sigprocmask` ne reconfie que le premier signal ; un signal confié à un fil qui finit y reste (sans gestionnaires, un simple retard) : reconfier à la fin du fil, écarter les fils qui finissent.
- L'ordonnanceur : le temps virtuel repart de 0 quand la file se vide, le crédit d'un fil réveillé est effacé, pas de RUN_TO_PARITY (un fil réveillé préempte au milieu d'une tranche) : à aligner sur fair.c, ou à dire dans les commentaires.

## Un choix pour David

Quand le fil principal a fini et que d'autres fils vivent, Linux montre /proc/self/maps vide et
statm à zéro ; nous montrons les vraies valeurs. Je propose de **l'écrire comme écart voulu**
(le comportement de Linux vient de sa façon de garder la mémoire au fil principal, sans intérêt
pour nous), plutôt que de l'imiter. Même chose pour `/proc/<tid>` d'un fil (ENOENT chez nous).

## Le reste

Une vingtaine de commentaires devenus faux (« bientôt un autre fil », « un seul fil d'exécution »,
« /proc viendra en 6d », les chiffres de durée de 6d...), corrigés dans leurs commits ; le
message du commit 18, qui disait l'échec rare non reproduit (c'était le constat 2) ; les chemins
fixes dans /tmp des tests sur l'hôte (suffixés par le pid) ; `verifier-historique.sh` garde le
journal d'un commit en échec. Puis CLAUDE.md et HISTORIQUE.md (Reste à faire), et les commandes
WSL.
