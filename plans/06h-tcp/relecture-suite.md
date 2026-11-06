# Relecture finale de la suite de 6h : les constats

Trois relecteurs indépendants ont relu les 22 commits de la suite contre les sources de Linux 6.18. Chaque constat vient avec sa preuve : une sonde C sur l'hôte, un test, ou la ligne de Linux. **66 constats : 7 graves, 27 moyens, 32 mineurs.** Ma proposition : tout corriger, sauf les deux écarts écrits ci-dessous. (David a demandé de les corriger aussi : c'est fait.)

## Les 7 graves

| Où | Ce qui est faux | Ce que ça fait |
|----|-----------------|----------------|
| Émission | Une fille garde `retrans_stamp` à l'heure de son SYN-ACK | Après 15 min de service, ETIMEDOUT dès le 2e RTO : 0,6 s de coupure au lieu de 15 min |
| Émission | Blocs SACK pas triés | Faux réordonnancement : `reordering` et la fenêtre de RACK déréglés jusqu'à la fin de la connexion |
| Réception | Une fille n'hérite pas de SO_REUSEADDR dans la table des ports | Un serveur ne redémarre pas : EADDRINUSE tant qu'une connexion vit, ou 60 s en TIME_WAIT |
| Réception | Après un FIN puis un RST, `recv` rend -EPIPE au lieu de 0 | Une erreur sur une connexion finie proprement |
| Réception | `MSG_PEEK \| MSG_TRUNC` retire les octets | Un trou dans le flux, sans aucune erreur |
| AF_UNIX | Un écrivain bloqué, dont le pair ferme : EPIPE et SIGPIPE, au lieu d'ECONNRESET sans signal | Un serveur qui n'ignore pas SIGPIPE est tué |
| AF_UNIX | `shutdown` d'une écoute ne réveille pas `accept` | Un fil d'accept ne s'arrête plus |

Le relecteur de l'émission note que son classement du SACK est discutable : rien ne casse tout de suite.

## Ce que je ne propose pas de corriger, mais d'écrire comme écart

- **F_SETOWN et SIGURG** : ils n'existent pas chez nous, pour aucun fichier ; ce n'est pas propre à 6h.
- **SO_PEEK_OFF** : ENOPROTOOPT. Récent et rare, sur TCP, UDP et AF_UNIX à la fois.

## Écarts avec Linux que je garde, écrits à côté du code

- **SIOCINQ d'AF_UNIX** dit ce qui reste à lire. Linux 6.18 compte un message entier jusqu'à sa fin, et oublie l'octet urgent sauté : il dit 1 sur une file vide, pour toujours.
- **Le ramasse-miettes** numérote de vraies composantes : la forme où le `scc_index` de Linux se trompe (r → a → b → a, a → r) fuit chez lui, pas chez nous.

## Ce qui tient

Les relecteurs n'ont trouvé ni panique ni débordement dans ces essais, faits sur l'hôte, sans QEMU :
- simulateur TCP et sa variante : 4 600 graines, sans compteur faux ;
- états TCP sous segments quelconques : 20 000 graines ;
- fenêtre annoncée : 300 graines, le bord droit ne recule jamais, sauf faute de mémoire, comme Linux ;
- ramasse-miettes : identique à une force brute sur 200 000 graphes.

Par lecture seulement : aucune fuite de descripteurs en vol, aucun réveil perdu dans la possession, aucun gros objet gardé sur la pile pendant un sommeil.

## Les tests

Les relecteurs et `cargo mutants` ont montré des tests trop faibles :
- l'horloge des tests partait de 0, valeur qui veut dire « aucune heure » : cela cachait le grave de `retrans_stamp` ;
- deux lignes de `linux/unix.c` échouaient au hasard : n'importe quel `close` AF_UNIX de la machine déclenche le ramassage ;
- l'auto-test de la MTU écrivait « ok » si une de ses étapes ne pouvait pas se dérouler.

Sur l'hôte, `linux/tcp.c` et `linux/unix.c` comparent les valeurs de Linux 6.18 : sur un autre noyau (celui de la CI n'est pas choisi ici), une différence se dira sans compter. Je n'ai pas pu voir le noyau de la CI, ni son état.
