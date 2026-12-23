# Les soldes avant la 6k : inventaire et découpage proposé

> L'inventaire de départ des soldes, tel qu'il a servi. Ce qui en a été fait est dans `historique/soldes.md`. En ont été retirés les chemins de travail, les empreintes de commits et un réglage du poste de David.

9 novembre 2026. Point de départ : le tag `etape-06j`, CI verte.

## En une minute

J'ai croisé « Reste à faire » d'HISTORIQUE.md (40 dettes, 11 écarts voulus), le bilan de l'essai Fable, CLAUDE.md, le skill `fin-d-etape`, les 225 renvois du code de 06j à « plus tard » ou à 6k-6n, les rapports de relecture (la globale, les finales de 6g, 6h, 6i, les constats de 6e, 6f, 6j), la mémoire du projet et la CI.

- **Le registre est fiable.** Rien de ce que les relecteurs ont mis de côté n'a été perdu : chaque écart est dans « Reste à faire », ou a été corrigé depuis (tcp_mem, le réveil des DGRAM d'AF_UNIX et la MTU du chemin en 6h ; le test « lignes » en 6j). Les renvois du code à 6k-6n disent la même chose que le registre.
- **Trois choses manquaient au registre**, trouvées dans le code : le TSC jamais affiné (Linux le fait une seconde après le démarrage, contre le timer de l'ACPI), l'état « à remettre à zéro » d'une carte virtio jamais suivi, et `MAP_SHARED` annoncé pour 6l dans HISTORIQUE mais pour 6m dans le code.
- **Une limite est plus lourde que son libellé** : « Grandes allocations » veut dire, aujourd'hui, qu'un programme WebAssembly (le format natif de l'OS) ne peut pas avoir plus de 4 Mio de mémoire, ni un module de plus de 4 Mio.
- **Un sujet de la mémoire est déjà réglé** : `actions/cache` tourne sur Node 24 depuis 6i (`@v6`, et `checkout@v5`) ; la CI de cette étape n'a plus aucune annotation.

Je classe tout en cinq lots à faire maintenant, ce qui reste à sa place dans la feuille de route (6k-6n), ce qui attend vraiment le vrai matériel, et les écarts voulus qui restent écrits. En tout, de l'ordre de 45 commits : une sous-étape et demie de travail.

## Lot 1 : hors du noyau (outillage, CI, dépôt)

1. **La CI tourne sous Linux 7.0, nos tests visent 6.18.** Deux fois déjà, la CI est passée au rouge parce que GitHub avait changé de noyau (LA57 en 6h, la limite de /sys en 6i), et sept programmes de test portent des tolérances pour « un autre noyau » (`tcp`, `unix`, `proprietaire` disent une différence au lieu d'échouer ; `copies` et `fichiers` ont une variante 7.0 ; `memoire` et `clone` une variante LA57). Ça recommencera à la prochaine image de GitHub.
   **Solution :** la CI entière tourne sous un Linux 6.18 figé (6.18.62, le paquet mainline d'Ubuntu, empreinte SHA-256, comme `claude` et wabt), dans une machine virtuelle qui démarre sur le système de fichiers de la machine de GitHub elle-même (le principe de `virtme-ng`, écrit à la main : QEMU, `-kernel`, la racine partagée par virtio, un `/init` qui lance `verifier.sh`). KVM sur les machines de GitHub (un dépôt public y a droit, à vérifier au premier essai ; sans lui, TCG, plus lent), le QEMU de nos tests en TCG dedans comme aujourd'hui. Aucune étape ne change ; les tolérances disparaissent, chaque test redevient strict partout. Le même script sert de témoin dans `fin-d-etape`.
   Écartés : suivre le noyau de GitHub (il changera encore), un exécuteur chez toi (ton PC devrait rester allumé), ne lancer les tests sur l'hôte que dans le conteneur (la CI ne les vérifierait plus).
2. **La glibc prise sur l'hôte** (« à faire si WSL et la CI divergent un jour ») : la figer, les paquets `libc6` d'Ubuntu 24.04 à une date fixe (`snapshot.ubuntu.com`, joignable d'ici), avec leurs empreintes ; WSL et la CI construisent alors la même image, quoi qu'apt mette à jour.
3. **`verifier.sh` ne vérifie pas l'ordre des lignes attendues**, et quelques morceaux sont très courts (« [noyau] TSC : »). Solution : l'ordre vérifié pour les étapes qui le demandent (les anciennes inchangées), une marque pour les lignes qui peuvent venir n'importe où (le DHCP, les secondaires) ; les morceaux trop courts allongés.
4. **Un vieux dossier de travail de la reprise de 6h**, propre : à retirer.
5. Un réglage du poste de David, sans rapport avec ce dépôt.

## Lot 2 : les défauts du noyau, là où il diffère de Linux

Chacun en commit « Reste de 6x : … », avec le test qui le montre sur l'hôte et chez nous.

- **6a, la mémoire** (aujourd'hui dans les écarts voulus, mais ce sont des différences sans raison) : `mprotect` sur une plage trouée ne change rien (Linux change ce qui précède le trou) ; `MAP_FIXED` refusé à une zone du maximum quand les fusions l'auraient fait tenir ; une zone rendue inscriptible deux fois est recomptée (le `VM_ACCOUNT` de Linux).
- **6a, le tueur OOM** vise le programme qui faute, pas le plus gros (`oom_badness`, avec les compteurs du résident que 6j a ajoutés).
- **6d, les limites de ressources** gardées mais pas appliquées : la pile reste à 8 Mio quoi qu'on demande ; `RLIMIT_AS` et `DATA` à `mmap` et `brk`, `FSIZE` et SIGXFSZ, `MEMLOCK`.
- **6b, les verrous de fichiers** toujours accordés : deux programmes lancés par `&` ne s'excluent pas. Une vraie table (POSIX, OFD, `flock`, EDEADLK), et l'O_TRUNC de `path_open` de WASI sous le verrou d'écriture.
- **6c** : un ET_DYN dont un `p_vaddr` relatif dépasse TASK_SIZE est accepté.
- **6f, /proc et /sys** : chercher dans le dossier d'un processus parti rend ENOENT (Linux : ESRCH) ; root ne peut pas changer les droits de la racine de /proc ni d'un nœud de sysfs.
- **6f, epoll** : pas de limite des 1000 chemins de réveil (`reverse_path_check`).
- **6f, les signaux** : un signal du processus est pris par le premier fil qui rentre vers l'anneau 3, Linux choisit un fil et le réveille (`complete_signal`).
- **6g, IP et ICMP** : la limite des erreurs ICMP par destination (`inet_peer`) ; les options IP pas validées une à une (`ip_options_compile`) ; une diffusion envoyée pas rendue aux sockets de la machine ; l'interface d'IP_PKTINFO à l'envoi seulement vérifiée ; SO_SNDBUF d'UDP ne fait jamais attendre.
- **6g, le DHCP** : les valeurs de l'ACK (la RFC 2131), la porteuse attendue, le renouvellement du bail (celui de slirp dure un jour : au-delà, l'OS perdrait son adresse).
- **6g, virtio** : l'état DEVICE_NEEDS_RESET d'une carte jamais suivi (absent du registre).
- **6e, l'heure** : le TSC n'est pas affiné (1/10 000 près, jusqu'à 9 s par jour) ; Linux l'affine une seconde après contre le HPET ou le timer de l'ACPI. Le timer de l'ACPI est dans la FADT, que nous lisons déjà (absent du registre).

## Lot 3 : la robustesse

- **Les allocations qui paniquent, dans les bibliothèques** : `inet` et `fichiers` d'abord (un client du dehors ou un programme peut les faire allouer), puis `formats`, `zones` et `wasm` (plus d'une centaine d'appels, et le module d'un programme dans l'`Arc` de `alloc`) ; la même règle de clippy pour chacune. Avec la carte des zones prise au-dessus du seuil de la réserve, comme les `vm_area_struct` de Linux.
- **Les grandes allocations** (le `vmalloc` général, au-delà des 4 Mio du buddy) : lève la limite des programmes WebAssembly.
- **Des piles d'interruption par processeur** (l'`irq_stack` de Linux) : nos interruptions s'empilent sur la pile de la tâche (8,5 Kio mesurés au plus, sur 16).
- **Le `Relais` d'AF_UNIX sur `EntreeRappel`** : sa propre inscription par pointeurs bruts, les derniers du genre depuis 6j.

## Lot 4 : le vrai matériel, ce qui se fait et se vérifie sous QEMU

- **Le BPB factice du secteur 0**, pour démarrer sur une clé USB : testé par une image dont les octets 3 à 0x5A sont abîmés exprès.
- **Le NMI masqué** pendant le passage éclair en mode protégé du chargeur (le port 0x70, comme Linux).
- **SYSRET et SS sur AMD** (`X86_BUG_SYSRET_SS_ATTRS`) : le contournement de Linux, joué sous `-cpu EPYC` (TCG n'imite pas le bogue, mais le chemin tourne).
- **Une adresse ACPI au-delà de MAXPHYADDR**, refusée comme Linux.
- **virtio-net avec moins de trois vecteurs MSI-X** : le vecteur partagé, vérifiable par `vectors=2` (INTx demande l'AML : reste plus tard).

## Lot 5 : ce que Linux a, et qu'aucun de nos programmes ne demande encore

C'est le seul lot que je trouve discutable : ce ne sont pas des défauts, mais des fonctions qui attendent un demandeur. Si tu veux atteindre la 6k plus vite, c'est lui qu'on coupe.

- `timerfd`, `signalfd`, `setitimer`, `alarm`, `timer_create` ;
- `mknodat` (les tubes nommés) et `O_TMPFILE` ;
- `/proc/<pid>/stat`, `status`, `/proc/version` (que `claude -p` cherche, et dont il se passe), `/proc/net/snmp` ;
- MSG_MORE et UDP_CORK, IP_OPTIONS et IP_RECVTTL, la multidiffusion (IGMP) ;
- les archives cpio concaténées ;
- ARCH_SET_GS (la base de GS sauvée par tâche).

## Ce qui reste à sa place dans la feuille de route

C'est le contenu même des sous-étapes à venir ; les avancer, ce serait les faire :

- **6k** : la console non bloquante et ses 1024 octets par appel ; SIGSTOP et SIGTSTP sans contrôle des tâches ; le détecteur d'interblocage (y compris son cas epoll, qui épargne trop) : avec Ctrl-C, son rôle est à redécider là.
- **6l** : le lanceur remplacé par `/init` et un shell ; le jeton sur le descripteur 3 (il ne compte qu'avec `execve`) ; `fork`, `vfork`, CLONE_PIDFD, CLOSE_RANGE_UNSHARE ; `MAP_SHARED` d'un fichier ; le statut à part du pid 1 ; les fichiers core.
- **6m** : le verrou des fichiers qui coupe les interruptions, le sommeil tuable, la couche VFS et ses dentries, l'`unsafe` de vfs.rs.
- **6n** : pages globales, KPTI, PCID, TLB paresseuse, vDSO, `rseq`.
- **Les verrous du multiprocesseur** mesurés en 6j (un verrou par table de pages, des listes de pages par processeur, un cache du tas par processeur, les verrous par zone) : la mesure dit qu'ils ne servent pas aujourd'hui ; à remesurer quand `claude` travaillera pour de bon, une ligne du plan de 6l.

## Ce qui attend vraiment le vrai matériel

- **x2APIC** : vérifié aujourd'hui, le QEMU 8.2.10 de nos tests l'ignore en TCG (« TCG doesn't support requested feature: x2apic ») ; écrit sans pouvoir le vérifier, il irait contre la règle du projet.
- Les bus d'un autre pont hôte et ECAM (l'AML de l'ACPI), INTx (la table `_PRT`), le mode sans tic, `vcpu_is_preempted` et la borne des 25 µs, le démarrage des secondaires sur une vraie carte.
- Des verrous courts sans couper les interruptions, une boîte de seize entrées pour `poll`, une table de hachage pour les noms d'un dossier : des optimisations qu'aucune mesure ne demande.

## Les écarts voulus qui restent écrits

Tous, sauf les trois de la mémoire et celui des ET_DYN (lot 2) : le multiprocesseur (des choix mesurés), l'interpréteur vérifié avant le point de non-retour (mieux que Linux, qui tue le processus), /proc/<pid>/maps (décidé avec toi le 1er novembre), un seul utilisateur, les filles d'une écoute TCP, ni espaces de noms, ni IPv6, ni netlink, le DHCP dans le noyau jusqu'au shell de 6l, SIOCINQ et le ramasse-miettes d'AF_UNIX (où Linux se trompe), le message d'AF_UNIX hors de sa file pendant sa copie. J'y ajoute RENAME_WHITEOUT (il ne sert qu'à overlayfs) et les cpio compressées (notre archive est la nôtre).

## L'essai Fable 5.1 : ce qui reste à décider

Le bilan est dans `historique/06j.md` ; la décision n'est pas prise :

- **Garder Fable 5.1 pour la suite, ou revenir à Opus 5.5.** Pour Fable : 355 M de jetons contre 570 à 610 M pour les fils Opus comparables. Contre : 51 constats dont 4 graves, contre 39 et aucun grave en 6i. Mais 6j était la plus difficile (des courses entre processeurs), la comparaison n'est pas à armes égales.
- **La comparaison est incomplète** : 6h et 6i manquent au journal de pilotage (le coordinateur peut les y mettre).
- **Le contexte 1M** a servi sans besoin annoncé, contre la règle du projet : à confirmer pour Fable, ou à interdire.

Ma recommandation : refaire l'essai sur la 6k en Fable, contexte standard, et trancher après, à armes égales.

## Les décisions, et ce que je fais sans réponse

1. **Où vont ces commits.** Je recommande : au début du dossier `06k-terminal/`, en « Reste de 6x », comme la relecture globale l'avait fait dans `06h-tcp/` ; le tag `etape-06k` viendra à la fin du terminal. L'autre voie, une sous-étape à part, redécalerait les lettres une deuxième fois (et une centaine de renvois du code).
2. **Le périmètre.** Je recommande les cinq lots, le 5 en dernier ; c'est lui qu'on coupe si tu veux la 6k plus tôt.
3. **Le rythme.** Un push par lot, chacun relu (`fin-d-etape`) avant ; ce fil commence par les lots 1 et 2.
4. **`make claude-bonjour` sur quatre processeurs** : la 6j ne l'a pas relancé (la vraie réponse avec ton abonnement). Une requête à l'API, que tu lances toi-même (le classifieur me le refuse).
5. **Le réglage du poste** (lot 1, point 5) : oui ou non.

Sans réponse, je pars sur ces recommandations et commence par le lot 1 (les commits restent chez nous jusqu'à ton feu vert pour le push).
