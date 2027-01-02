# Les choix de conception

Fabriqué par `outils/decisions.sh` à partir des lignes « Choix : » des messages de commit : ne pas le modifier à la main. Une ligne par choix, dans l'ordre où ils ont été faits ; un choix d'une étape peut en remplacer un d'avant. L'explication entière est dans le message du commit, à côté du code : `git log --grep='<quelques mots de la ligne>'`.

## Étape 01 ([le récit](historique/01.md))

- La façon de travailler : Claude écrit tout et justifie chaque choix en commentaire, David apprend en lisant ; pas d'exercices (décidé par David)
- Le but : le vrai Claude Code, par une couche de compatibilité Linux ; écarté : un agent maison, que l'abonnement de David n'autorise pas (décidé par David)
- Les lignes attendues d'un démarrage, entières et dans l'ordre ; écarté : chercher chacune n'importe où dans le journal
- Le démarrage par le BIOS (legacy), 512 octets en assembleur ; un chargeur UEFI plus tard

## Étape 02a ([le récit](historique/02.md))

- La GDT en modèle plat, comme Linux ; la protection de la mémoire viendra de la pagination

## Étape 02b ([le récit](historique/02.md))

- Le chargeur en deux étages, le second lu en LBA par le BIOS
- La place d'un BPB naît avec le chargeur en deux étages ; écarté : dès 01, elle disparaîtrait en 02a, qui n'a que 19 octets de libres
- Les tables du démarrage : le premier Gio à l'identique, en pages de 2 Mio

## Étape 03 ([le récit](historique/03.md))

- L'architecture hybride : WebAssembly, format natif des programmes ; une couche Linux minimale pour le seul binaire claude ; écarté : son JavaScript sur un moteur compilé en Wasm (décidé par David)
- Le noyau en Rust, plutôt qu'en C ; aucune crate qui fait le travail à notre place (décidé par David)
- Notre propre chargeur lance le noyau ; écarté : une crate de démarrage
- Une pile de secours (IST) pour la double faute
- Un verrou court coupe les interruptions pendant qu'on le tient (le spin_lock_irqsave de Linux)
- L'horloge : le PIT à 1000 Hz, le PIC remappé sur les vecteurs 32 à 47
- Les cadres physiques : une carte de bits, en attendant le buddy

## Étape 04 ([le récit](historique/04.md))

- Une relecture de fond avant le premier push de chaque étape, les corrections repliées dans leurs commits
- WebAssembly : le module n'est pas traduit, l'interpréteur lira ses octets sur place
- La suite de tests officielle de WebAssembly, à des versions figées vérifiées par leur empreinte
- Où mène chaque branchement : une table annexe que calcule le validateur
- Les flottants : tout NaN produit est le NaN canonique, le résultat ne dépend plus de la machine
- L'interpréteur : sur place et non récursif, l'état d'une exécution tient dans deux Vec
- La préemption d'un programme WebAssembly : un carburant, puis la reprise au même point
- Le noyau utilise core et alloc, servis par notre propre allocateur ; plus core seul
- Le noyau dans la moitié haute des adresses, comme Linux
- Le noyau en pages de 4 Kio, jamais inscriptibles et exécutables à la fois ; la mémoire vive dans une projection directe
- Une page de garde sous chaque pile du noyau
- La mémoire physique : l'allocateur buddy de Linux, de 4 Kio à 4 Mio
- Le tas du noyau : des classes de taille, comme SLUB, en plus simple (une seule liste, un seul verrou)
- WASI minimal pour le premier programme : fd_write et proc_exit
- Un espace de travail cargo par étape : le noyau ne dépend pas du dossier où il est construit ; écarté : --remap-path-prefix seul

## Étape 05 ([le récit](historique/05.md))

- Une chaîne C figée pour l'image (gcc, les binutils, nasm, la glibc) : des paquets d'Ubuntu, vérifiés par leur empreinte et extraits sans root ; écartés : les outils de la machine, une image Docker, Nix
- Trois sources pour ces paquets, jugées par la même empreinte ; écartés : une seule source, les paquets dans le dépôt
- Le noyau lu par morceaux et posé au-dessus de 1 Mio en mode irréel ; écartés : int 0x15 ah=0x87, un aller-retour en mode protégé par morceau
- Les programmes dans une archive cpio, comme l'initramfs de Linux, faite par notre script, sans date ni numéro d'utilisateur
- Un espace d'adressage par programme, le noyau visible dans tous ; toute allocation faite pour un programme peut échouer
- Le chargeur ELF : tout vérifier avant de s'en servir, dans une bibliothèque testée sur l'hôte
- L'entrée dans le noyau par syscall ; écartés : int 0x80 et sysenter ; le retour par sysretq, ou iretq quand il n'est pas sûr
- Un programme fautif est arrêté avec le signal que lui enverrait Linux, et le noyau continue
- La mémoire d'un programme ne se touche que par deux fonctions de copie, avec une table d'exceptions ; SMEP, SMAP et UMIP
- SSE pour les programmes, sans XSAVE ni AVX : on ne promet que ce qu'on sait sauver

## Étape 06a ([le récit](historique/06a.md))

- L'étape 6 en sous-étapes, chacune son dossier et son tag
- La carte des zones d'un programme : un tableau trié ; écarté : un arbre (BTreeMap ne sait pas échouer)
- Les tables de pages se parcourent par plages : le coût suit les pages projetées, pas la taille de la plage
- La pagination à la demande, comme Linux : la faute donne la page, la page de zéros sert les lectures
- La mémoire promise sans être comptée, une réserve pour le noyau et un tueur OOM, comme Linux ; écarté : un budget fixe par programme
- Les tests sur l'hôte sous un Linux figé (6.18.33), dans une machine virtuelle sur le système de fichiers de l'hôte ; écartés : virtiofs, une image d'Ubuntu
- La borne des adresses de mmap se vérifie en demandant la page ; écarté : lire le drapeau la57 du processeur
- Les droits d'une zone : des booléens nommés ; écarté : les bits de vm_flags

## Étape 06b ([le récit](historique/06b.md))

- Un dossier effacé garde son nom et son parent, comme le dentry de Linux ; écarté : garder son chemin entier
- Un descripteur de 8 octets par cadre, la struct page de Linux, avec un compte de références
- Une page vide du tas retourne aussitôt au buddy ; écartées : une liste par page, des pages vides en réserve
- La racine : un tmpfs déballé de l'archive au démarrage, comme le rootfs de Linux
- Un fichier à plusieurs liens de l'archive se retrouve par son nom, comme Linux, pas par notre numéro d'inode
- Une archive cpio malformée est refusée, là où Linux trie en silence (décidé par David)
- Deux étages comme Linux : le fichier ouvert dans une table du noyau, les descripteurs dans chaque processus
- Les verrous de fichiers : une seule table pour la machine ; écarté : une liste par inode
- Les drapeaux RWF_* suivent la requête ; écarté : les poser sur le fichier ouvert le temps de l'appel
- O_TMPFILE : un inode sans entrée, qu'un seul lien peut nommer ; écartés : une entrée cachée, un fichier créé puis effacé
- Un fichier projeté en privé : sa page même, en lecture seule, copiée à la première écriture ; écarté : la page de zéros pour un trou
- Le chargeur ELF projette le fichier au lieu de le copier

## Étape 06c ([le récit](historique/06c.md))

- Le lanceur : le noyau lit /etc/demarrage, un sous-ensemble strict de sh ; écartées : une liste dans le noyau, une ligne de commande
- Le noyau ne charge que le programme et ld-linux, qui fait le reste ; écarté : un éditeur de liens dans le noyau
- La glibc de l'image est celle de la chaîne C, contre laquelle nos programmes sont liés ; écartées : celle de la machine, une glibc figée à part

## Étape 06d ([le récit](historique/06d.md))

- Le temps de calcul limité par RLIMIT_CPU, comme Linux ; écartés : un budget fixe d'une seconde, une option du lanceur
- Les tests des limites de mémoire : une erreur rendue se teste dans le programme, une mort dans les scénarios de QEMU
- Le test de RLIMIT_FSIZE bloque SIGXFSZ et lit sigpending ; écartés : l'ignorer, le laisser tuer
- /proc et /sys : de vrais systèmes de fichiers montés ; écartés : des inodes spéciaux du tmpfs, intercepter les chemins
- /proc et /sys se listent dans l'ordre de Linux, fixé à l'ajout de chaque entrée ; écarté : l'ordre des ajouts
- La machine de l'étape : un disque virtio, un Nehalem et 2 Gio, ce que demande claude
- /proc/cpuinfo : l'identification du processeur règle par règle, comme Linux ; écarté : relire CPUID à chaque lecture
- Le binaire de claude : téléchargé du paquet officiel, à une version figée, vérifié, jamais commité ni publié

## Étape 06e ([le récit](historique/06e.md))

- La licence du dépôt : Apache 2.0, plutôt que MIT (décidé par David)
- Un grand bloc du tas en pages éparses quand les pages contiguës manquent (le kvmalloc de Linux)
- Les cadres d'un bloc rendus après l'oubli de ses traductions ; écarté : les rendre aussitôt, comme le vfree de Linux
- L'APIC local et l'IO-APIC, d'après l'ACPI ; le 8259 en repli
- Le TSC affiné contre le PM timer sur une seconde de démarrage ; écartés : une tâche du noyau qui dort, le HPET
- L'heure fine sans TSC constant : le HPET, puis le PM timer, étendus à 64 bits à chaque tic
- Un programme ne meurt qu'au retour vers l'anneau 3, sans verrou ni rien en cours, comme Linux
- Une pile noyau de 16 Kio par tâche, sous une page de garde ; écarté : une pile unique
- L'ordonnanceur EEVDF de Linux ; écarté : le tourniquet, sans équité
- Deux horloges, comme Linux : l'une pour dater, l'autre pour le temps de calcul
- Une tâche s'inscrit et vérifie sa condition sous le verrou de l'objet, puis dort : aucun réveil perdu
- Deux programmes à la fois par « & » et « wait », avec leur sens exact de sh
- Une seule file d'attente pour tous les verrous de fichiers ; écartées : les demandes bloquées de chaque verrou
- XSAVE au format standard à chaque bascule ; écartés : XSAVEOPT, le format compacté, AVX-512
- Un fichier, un dossier ou un inode est tenu par une référence le temps de l'appel qui s'en sert, comme le fdget de Linux
- Les fils rangés dans leur processus, sous un seul verrou (le siglock de Linux) ; écarté : l'état des signaux dans la tâche
- /proc/stat : le calcul compté au tic, le repos mesuré ; écarté : tout mesurer à chaque entrée du noyau

## Étape 06f ([le récit](historique/06f.md))

- Un fil qui finit verse ses comptes à son processus avant de quitter la liste, sous le même verrou
- Un signal du processus va à un fil choisi, comme complete_signal ; écarté : le premier fil qui revient vers l'anneau 3
- Les sélecteurs de segments de Linux, valeur pour valeur
- Le cadre de signal de Linux, octet pour octet
- DR6 se lit en tête de l'exception, avant tout ce qui peut céder le processeur
- Un appel interrompu rend l'un des quatre codes de reprise de Linux, et le retour vers l'anneau 3 tranche
- Les files d'attente sont des listes d'entrées sous leur propre verrou, comme Linux ; écartée : la file sous le verrou de son objet
- Epoll comme fs/eventpoll.c, pas à pas : epoll_wait ne regarde que les prêts
- Les minuteurs du noyau : une table triée par échéance, la place prise d'avance ; écartés : un arbre rouge-noir, une roue
- Un timerfd périodique se réarme à la lecture, pas dans le tic
- L'alarme d'un processus est réservée à sa création, et se réarme quand SIGALRM est pris ; écarté : la créer au premier setitimer
- Les minuteurs POSIX : le signal alloué d'avance, le réarmement quand il est pris ; écarté : réarmer dans le tic
- Signalfd attend dans une file du processus qui lit ; écartées : une file par signalfd, une file sans référence
- Les tubes comme fs/pipe.c : un anneau de seize pages
- /proc fabriqué à la demande ; écarté : des entrées gardées, ajoutées et retirées à chaque processus
- Le tube d'un tube nommé vit dans la table des tubes, pas dans l'inode ; son ouverture attend hors du verrou des fichiers
- Le processus garde la tâche de son fil principal jusqu'au recueil ; écarté : en recopier l'état à sa fin
- Les numéros de montage de Linux ; écarté : les compter de 1
- Les permissions de /proc demandées partout où les droits le sont, par une seule fonction
- Eventfd-id : le plus petit numéro libre, comme Linux ; écarté : un compteur qui ne fait que croître
- Les inodes de /proc et de /sys : une table bornée d'instances, avec une génération ; écartées : les dates dans l'entrée du processus
- Un pidfd tient l'entrée du processus ; une file d'attente par processus, pas par fil
- Yama à 1, comme Ubuntu ; écartés : 0, ou pas de Yama

## Étape 06g ([le récit](historique/06g.md))

- La configuration PCI par les ports 0xCF8 et 0xCFC ; ECAM viendra avec le vrai matériel
- Les vecteurs MSI-X donnés à la demande, un gestionnaire et un argument lus sans verrou ; écartée : une fermeture allouée
- Virtio par le transport PCI moderne ; écartés : l'interface d'avant 1.0, le transport MMIO
- Les files virtio « split », avec EVENT_IDX ; écartées : les files « packed »
- La configuration du réseau par un DHCP dans le noyau, comme le ip=dhcp de Linux ; écartés : un client en programme, une adresse en dur
- Les règles du réseau dans une bibliothèque testée sur l'hôte (inet) ; écarté : tout dans le noyau
- La socket et son protocole en deux étages, comme Linux ; écarté : un objet par protocole
- Un verrou court pour ce que touche la réception, un Mutex pour les appels du programme
- Ce que tient un envoi se compte dans un objet à part ; écarté : un paquet qui tiendrait sa socket
- Un paquet est rendu dès que la carte l'a recopié ; écarté : attendre la fin d'émission
- Un seul bloc de compteurs du réseau pour la machine ; un par processeur viendra avec les files de réception par processeur
- La somme d'UDP se vérifie à l'arrivée, le datagramme se compte à la lecture
- Le datagramme bouché : un seul tampon qui grandit ; écartés : une liste de paquets, 64 Kio d'emblée
- Le bouchon se pose et se remplit sous le Mutex de la socket ; écarté : le lâcher pendant l'attente
- Le dernier close ne pousse pas le bouchon : il est rendu avec la socket
- La plage de ports d'une socket voyage avec sa liaison dans la table des ports
- L'en-tête IP reçu se garde dans une copie à part ; écarté : ne garder que ce que la socket demande à l'arrivée
- Les options IP d'une socket : une copie de 56 octets par envoi ; écarté : un Arc partagé
- Un datagramme bouché à route source part vers sa première étape, là où Linux se trompe (décidé par David)
- Un paquet par lo porte sa route de sortie ; écarté : refaire le tri à l'arrivée
- La liaison à une interface est copiée dans la table des ports ; écarté : un atomique de la socket
- La multidiffusion dans une bibliothèque, la socket et l'interface ensemble ; écartés : des changements appliqués ensuite par le noyau
- Une allocation qui échoue fait échouer toute l'adhésion ; Linux en ignore deux
- Des tableaux qui rendent leur place ; écartés : shrink_to_fit, une liste chaînée
- Qu'une adresse de groupe soit à nous se décide après la route, dans le chemin ; écarté : à l'émission
- Une seule fonction pour la route d'un envoi qui demande une source ; écarté : ces règles chez chaque appelant
- Les rapports IGMP faits par la bibliothèque, envoyés une fois son verrou lâché ; écarté : un rappel du noyau par rapport
- Les minuteurs d'IGMP : des échéances dans la bibliothèque, une seule pour le noyau ; écartés : des minuteurs du noyau
- Les tombes d'IGMP rendent toute leur place une fois vides
- La liste des adresses de la carte vit avec les groupes ; écartés : un drapeau par adhésion, une liste tenue par le pilote
- La commande à la carte part de la tâche du réseau, sans limite de temps ; écarté : l'appel système qui adhère
- Une page de commande prise au démarrage ; au-delà de 680 adresses, toute la multidiffusion
- Le BPF classique interprété ; écarté : le traduire en eBPF, que nous n'avons pas
- Les en-têtes d'un paquet reçu restent dans son tampon, pour les filtres ; écarté : les recopier
- Les groupes SO_REUSEPORT dans la table des ports ; écartés : un pointeur dans chaque socket, un numéro dans chaque entrée
- La taille vraie d'un datagramme se calcule comme l'assemblage de Linux, nos paquets restant d'un seul tenant
- Notre carte n'a ni somme ni SG dans ce calcul, comme celle de QEMU
- Une seule file de réception par socket, dont le début est celle du lecteur ; la mémoire d'UDP comptée exactement
- UDP_SEGMENT : un mode de plus de l'assemblage existant ; écarté : une taille calculée à part
- La découpe d'UDP_SEGMENT au départ de l'interface, comme validate_xmit_skb ; écartées : dans UDP, à l'émission d'IP

## Étape 06h ([le récit](historique/06h.md))

- Nos propres ChaCha20, BLAKE2s et SipHash, testés sur l'hôte ; écartées : les crates
- Le générateur aléatoire de Linux ; écarté : un ChaCha20 réensemencé par RDRAND
- Le scénario sans carte a la mémoire de la machine de l'étape ; écartée : une archive réduite pour lui
- Les échéances du réseau : une liste triée, réservée au démarrage ; écartés : la roue de Linux, un tas aux entrées périmées
- La livraison par lo attend la fin du contexte réseau, comme un softirq
- La pile du noyau mesurée par un motif, à chaque démarrage ; écartée : une limite vérifiée à chaque appel
- TCP dans la bibliothèque inet, testée sur l'hôte ; écarté : TCP entier dans le noyau
- La liaison à une interface d'une fille est celle de son SYN
- Chaque segment porte ce qu'il compte dans les statistiques ; écarté : un compteur posé avant chaque envoi
- Le nombre de connexions établies est une jauge, que redescend aussi une connexion lâchée
- Les réponses de TCP se vérifient par une machine que joue l'hôte ; écartés : une socket brute sous sudo, python ou scapy
- L'état de la socket à côté de celui de TCP ; écartés : le tirer de TCP, deux booléens
- Une fille hérite de son écoute à sa naissance, d'un miroir de ses options ; écartés : à l'accept, sous le Mutex qui dort
- Le bloc d'une connexion dans le tas, jamais déplacé ; écartée : une pile de 32 Kio
- Aucune allocation du noyau ne panique, comme Rust pour Linux ; écartés : recompiler alloc, Box::try_new, une revue à la main (accepté par David)
- Notre propre Arc, faillible, que Rust stable n'a pas
- Clippy, lancé par make, refuse les allocations qui paniquent
- Ce qui suppose un seul processeur le dit par une ligne UNIPROCESSEUR (accepté par David)
- Le multiprocesseur en 6j, juste après la première réponse de Claude ; écartés : à la fin de l'étape 6, après Claude Code (accepté par David)
- Le verrou du processus deviendra un verrou qui dort en 6i, avant les minuteries de TCP
- Plus tard : un compilateur WebAssembly dans le noyau, et les pilotes du vrai matériel
- Unsafe permis aux seuls modules d'abstraction, et vérifié par le compilateur ; écartée : la règle d'avant, « ce qui touche le matériel » (accepté par David)
- Trois fichiers sortent d'unsafe par des interfaces sûres, plutôt que par une exception
- Ce qui reste à faire en deux listes : les dettes, avec leur étape, et les écarts voulus
- Un choix de conception vit dans le message du commit qui l'implémente ; écarté : un commit à part
- Une correction tardive ne touche que l'étape courante
- TCP sait avant d'émettre si le segment a une route ; écarté : défaire l'envoi après coup
- /proc/net/tcp reprend par le rang d'entrée dans la table, jamais redonné ; écartés : un compte de lignes, tout le fichier sous le verrou
- La place d'un message AF_UNIX sorti de sa file pour être copié lui est gardée ; écarté : la redemander à son retour
- Les écoutes d'un programme WebAssembly sont ouvertes par le lanceur, non bloquantes, après ses dossiers
- QEMU 8.2.10, compilé à une version figée, contre un bogue de la 8.2.2 ; écartés : la dernière version, relancer claude quand il plante
- La retransmission sur une file de segments marqués, comme Linux ; écarté : reculer SND.NXT, le modèle de BSD
- Les horodatages décalés par quadruplet, comme Linux 6.18.33 ; écartés : par couple d'adresses, au hasard
- SACK et RACK ensemble, comme dans Linux 6.18 ; écartée : la RFC 6675, à jeter ensuite
- F-RTO et l'annulation d'une fausse perte ; écarté : croire chaque RTO
- CUBIC, entier par entier, dans une énumération ; écartés : un dyn par connexion, BBR
- Ce qui survit à une connexion dans sa socket est une liste nommée ; écarté : garder tout son bloc
- La fenêtre de réception de Linux, fonction par fonction ; écarté : la moitié de la place libre
- Ce que la carte a encore d'une connexion se compte comme pour les datagrammes ; la fin d'émission la rappelle par une échéance
- La fragmentation dans les deux sens, comme Linux ; écarté : refuser l'envoi trop grand
- La MTU apprise se garde par destination ; écartée : une MTU par socket
- La MTU se vérifie par un auto-test au démarrage ; écartée : une interface de test pour les programmes
- Une fille qui attend a son minuteur à elle ; écarté : la traiter comme une perte
- Une fille prend les réglages de son écoute à sa naissance, prêtés avec chaque segment ; écartés : au SYN, à l'accept
- /proc/sys/net ne montre que ce que le noyau applique, à sa vraie valeur
- Le débit de TCP_INFO calculé comme tcp_rate.c ; écarté : le laisser à 0
- Le passage de descripteurs dès 6h, sans attendre fork
- Le ramasse-miettes d'AF_UNIX par composantes fortement connexes, comme Linux 6.10 ; écarté : le parcours de toutes les files
- SIOCINQ d'AF_UNIX dit ce qui reste à lire ; écarté : imiter le défaut de Linux
- Sur AF_UNIX, une lecture qui attend compte les dépôts ; écarté : une file plus longue que ce qu'elle a regardé
- La roue des minuteurs dans une bibliothèque à part ; écartés : dans inet, attendre 6j
- La roue à 250 Hz, comme Linux par défaut ; écarté : 1000 Hz
- Un minuteur désigné par un numéro ; écartée : l'entrée dans l'objet, comme la timer_list
- Le propriétaire d'un fichier (F_SETOWN) est un objet à part, alloué à la première demande
- La place rendue d'une socket de datagrammes réveille tout de suite, et SIGIO part de la tâche du réseau ; écarté : lui confier aussi le réveil, elle ne retrouve la socket que par son port
- SO_PEEK_OFF : un atomique de la socket ; écarté : un champ par protocole
- UDP aussi attend un dépôt de plus au bout de SO_PEEK_OFF ; écarté : une file plus longue, qu'un autre lecteur raccourcit
- La file de lo se vide sur une pile à part, celle des softirqs ; écartées : des piles de tâche plus grandes
- Pas d'option acceptée sans l'effet qu'elle promet ; SO_PEERSEC rend ENOPROTOOPT, comme un Linux sans module de sécurité
- Les groupes d'une identité sont dits vides en un seul endroit ; écartée : une liste vide copiée partout
- Une charge jetée compte pour un segment, puisque rien n'est fondu à l'arrivée (revu par la réception en sk_buff)
- L'heure d'arrivée prise pour chaque paquet (revu par SO_TIMESTAMPING, qui ne la prend que si une socket la veut)
- L'heure d'une lecture de TCP est celle du dernier segment en ordre ; écartée : une heure par segment
- L'heure d'arrivée n'est prise que si une socket la veut, comme Linux, sans sa course ; écartées : toujours, une clé par socket
- La demande d'horodatage voyage avec le paquet, son avis passe par la file de lo ; écarté : l'écrire sous les verrous de la carte
- La connexion garde les demandes d'horodatage jusqu'à l'ACK (revu par la file d'envoi en sk_buff) ; écartée : une copie à l'émission
- Les statistiques d'un horodatage se font au départ du segment ; écarté : les lire au passage, un interblocage
- MSG_ZEROCOPY copie toujours, et l'avis le dit ; écarté : l'avis dès la fin de l'envoi
- Un avis s'allonge avec les envois qui le suivent, comme Linux ; écarté : un avis par envoi
- Le rythme interne de TCP, sans ordonnanceur de paquets ; écartés : le modèle de fq, un minuteur de la roue
- Un paquet tient en 120 octets, ce que vérifie une assertion ; une fille prend le filtre de son écoute à sa naissance
- Un groupe SO_REUSEPORT choisit d'après le même compte que Linux, et hache par SipHash ; écarté : jhash
- Les droits d'AF_UNIX tiennent l'entrée du processus ; écarté : son seul numéro
- Les règles de TCP testées par leurs états aussi ; écarté : tout par les segments, de l'extérieur
- La file d'envoi en tranches, une par sk_buff de Linux, à côté des octets ; écartés : des blocs de stockage qui seraient les sk_buff
- Les horodatages et les avis vivent sur ces tranches ; écarté : les rattacher après coup par leurs octets
- La réception garde la suite des charges qu'un sk_buff aurait réunies ; écartée : une charge qui grandit en recopiant
- Lo recolle les segments d'un morceau en un paquet ; écarté : des envois entiers que le noyau découperait pour la carte
- Le partage d'un paquet de lo dit qui tient la tête et la page des copies ; écartées : une référence par page
- TCP prend sa mémoire par pages d'avance, aux mêmes moments que Linux ; écarté : déduire l'avance de ce qui est chargé
- Un SYN cookie passe par le code d'une demande ordinaire ; écartés : un SYN-ACK fabriqué à la main, une fille née établie
- MSG_ZEROCOPY compte les pages qu'épinglerait Linux, sans les épingler

## Étape 06i ([le récit](historique/06i.md))

- Les échecs de la CI dans des annotations, lisibles sans jeton ; écartés : un fichier joint, un jeton dans le conteneur
- Les verrous mesurés comme le lock_stat de Linux ; écarté : un seuil d'échec, qui dépendrait de la machine hôte
- Le verrou qui dort, en lecture et en écriture, remis dans l'ordre d'arrivée ; écartés : le vol de Linux, la priorité aux écrivains
- Tout ce qui change la mémoire d'un processus la prend en écriture (revu en 6j) ; écartés : les verrous par zone, un seul verrou pour tout le processus
- Le tueur OOM choisit le plus gros et attend sa fin, trois secondes au plus ; écarté : un moissonneur
- Les redirections de /etc/demarrage ouvertes par le lanceur ; écarté : le jeton dans une variable d'environnement
- PWD garde le chemin donné à cd, comme dash et bash ; écartés : les chemins relatifs, un dossier par programme
- Le groupe { } de sh pour mesurer la mémoire rendue ; écartée : une directive à nous
- Les cases d'un tube peuvent désigner la page d'un fichier ; écarté : en copier les octets
- Sendfile vers autre chose qu'un tube passe par un tampon du noyau
- L'heure d'accès de sendfile est poussée après le tube interne ; écarté : chez ses appelants
- La CI vérifie claude -p contre une fausse API, sans jeton ni Internet
- Le jeton lisible par le seul utilisateur de claude, qui l'ouvre lui-même ; écartés : à root, par un tube
- Un fichier ouvert garde le nom et le dossier qui l'ont ouvert ; écartés : des dentries dans le tmpfs, calculer le parent à l'événement
- La fin d'un inode s'annonce avant que son numéro ne resserve
- Fdinfo d'inotify dans l'ordre de Linux, avec la poignée de chaque inode ; écarté : pas de poignée

## Étape 06j ([le récit](historique/06j.md))

- La zone de chaque processeur par le segment GS, comme Linux ; écartés : le numéro d'APIC, rdtscp, FSGSBASE
- Un ticket lock ; écarté : le qspinlock, qui ne gagne qu'avec des dizaines de processeurs
- Le protocole de sommeil de Linux : l'état posé avant de vérifier la condition
- L'ordre mémoire de chaque atomique, classé un à un en trois classes
- Une tâche publie quand elle a quitté son processeur, et sa pile se rend plus tard, comme Linux
- Jamais le verrou d'un processus sous celui des fichiers ; la table des descripteurs a le sien
- Les processeurs secondaires un par un, par la séquence de Linux ; un qui ne répond pas en 5 s est abandonné
- La tâche inactive ne dort jamais, le démarrage passe dans la tâche init, comme Linux ; écarté : un réveil qui la traite à part
- Une pile d'interruption par processeur, comme Linux ; écartée : la place du pire gestionnaire dans chaque pile de tâche
- Les trois interruptions entre processeurs de Linux, l'ICR écrit sans verrou
- Le vidage des TLB de Linux, avec le masque des processeurs de chaque espace
- Une file des prêtes par processeur, un placement sans topologie
- « mémoire rendue » compte les octets du tas ; écartés : compacter le tas, tolérer une page d'écart
- La préemption dès qu'un verrou est rendu, comme Linux
- Un verrou qui dort tourne d'abord sur son détenteur, 25 µs au plus, sans vol
- Munmap rend les pages en lecture, comme Linux
- Le tas et le générateur gardent un seul verrou : la contention mesurée ne demande rien de plus
- Une entrée de rappel sûre, qui se retire d'elle-même de sa file ; écartés : des pointeurs bruts chez chaque appelant

## Étape 06k ([le récit](historique/06k.md))

- Une image se vérifie par la liste des empreintes de ses morceaux ; écartés : une seule empreinte, publier l'image
- Les empreintes d'une étape s'écrivent à sa clôture ; écarté : à chaque commit, où tout rebase deviendrait un conflit
- L'étape ouverte est construite deux fois, sur Ubuntu et sur Debian, avec des leurres pour les outils du système ; écarté : deux fois la même machine
- Un surcoût se compte en instructions (QEMU -icount), les mêmes à chaque fois, à 1 % près au pire ; écarté : le chronomètre, qui varie de 10 % d'un démarrage à l'autre
- Le noyau se compile en une seule unité (`codegen-units = 1`) ; écarté : les seize de cargo, plus rapides à compiler, mais dont le découpage coûte 15 % à un appel système et fausse toute mesure
- La trace a des places de taille fixe, le mot du tour écrit en dernier ; écarté : les événements de taille variable de Linux (ring_buffer.c)
- Un anneau de trace fait 1, 2 ou 4 blocs de 4 Mio, pour qu'une place se trouve par des décalages ; écarté : 3 blocs, qui demanderaient une division
- L'ancre de temps récente a deux places et un mot qui dit laquelle est bonne (seqcount_latch) ; écarté : une seule place, fausse si la machine s'arrête entre ses deux mots
- Le vérificateur de trace ne juge un état que quand il le connaît, sur l'intervalle où tous les anneaux sont complets ; écarté : tolérer toute fin sans début, qui ne prouverait plus rien
- L'hôte trie les événements par TSC ; écarté : l'ordre des places, qu'une interruption tombée avant la lecture du TSC inverse
- `nm -C` décode les symboles du noyau pour l'outil de trace ; écarté : lire la table des symboles nous-mêmes, le décodage des noms de Rust étant une grammaire entière
- Les noms de fonctions perdent leurs paramètres génériques, un profil additionnant leurs copies ; écarté : les garder, une ligne par type
- La trace s'exporte en JSON de Chrome pour Perfetto ; écarté : son format protobuf, dont il faudrait écrire l'encodeur
- La piste d'une tâche porte son numéro dans la trace ; écarté : son tid, que le noyau redonne après sa mort
- Une pile relevée est incomplète tant que le dérouleur n'a pas annoncé la racine ; écarté : la marquer en cas d'abandon, un oubli donnerait une pile fausse
- Les piles ont leur propre anneau ; écarté : celui des événements, qu'un NMI peut couper et qui les recouvrirait vite
- Une pile garde des adresses « à chercher », le dérouleur ayant ôté 1 à une adresse de retour ; écarté : l'adresse que `call` empile, parfois déjà dans la fonction suivante
- Les fonctions d'une pile inachevée pendent sous « [pile incomplete] » ; écartés : la jeter, qui fausserait les parts, et la ranger sans rien dire
- Le repos est compté à part du profil ; écarté : le dessiner, il écraserait le reste
- Les fils du même nom sont groupés dans un profil ; écarté : un groupe par fil, que --tache isole
- Une fonction mise en ligne compte pour celle qui l'a reçue ; écarté : lire les tables DWARF, un lecteur plus gros que l'outil
- Le flamegraph est un SVG écrit par notre outil, sans script ; écarté : flamegraph.pl, qui demande Perl et apporte son JavaScript
- La couleur du flamegraph répond à une question posée en ligne de commande, trois teintes au plus ; écarté : les tirer au hasard, comme l'original
- Le flamegraph est en police à chasse fixe, pour savoir quel nom tient ; écarté : la police du lecteur, dont on ne connaît pas les largeurs
- /etc/trace, un réglage par ligne, la première faute refuse le fichier ; écarté : des clés=valeurs, ou ignorer ce qu'on ne comprend pas
- Un anneau de trace par processeur, une place réservée par `xadd` sans `lock`, interruptions coupées ; écarté : un tampon commun sous un verrou, qui changerait ce qu'on observe
- La trace s'allume par `/etc/trace`, dans le noyau qu'on livre ; écarté : une fonctionnalité de cargo, un autre noyau que celui qui est tombé en panne
- La trace sort par `pmemsave`, machine arrêtée ; écarté : COM1, qui déforme et ralentit
- Bascules et réveils notés sous le verrou de la file, dans l'ordre des faits ; écarté : après l'avoir rendu, un réveil pouvant alors précéder le sommeil qu'il finit
- L'attente d'un verrou est une fonction à part, froide et unique ; écarté : la laisser dépliée dans chaque prise, qui paierait alors les points de trace de l'attente sans attendre
- La trace note les seules attentes de verrou, avec le lieu et le détenteur à l'arrivée ; écarté : noter chaque prise, des dizaines par appel système, qui rempliraient l'anneau
- Une petite archive par essai qui ne lance qu'un programme ; écarté : donner plus de mémoire à QEMU, qui repousse le débordement au lieu de l'ôter
- Une panique montre les 32 derniers événements de chaque processeur, mêlés par le temps, sur le port série ; écarté : à l'écran, d'où ils chasseraient le message de la panique
- `make tracer` trace n'importe quel programme de l'archive, dans le noyau et l'image de l'étape ; écarté : une petite archive par programme, dont il faudrait deviner les bibliothèques
- `make trace` montre par un `diff` ce qui distingue les appels de `claude --version` ici et sous Linux ; écarté : le noyau à part qui les écrivait sur le port série, où une ligne se perdait dans celle d'un autre
- Une table d'une ligne par changement de pile, comme l'ORC de Linux ; écarté : des pointeurs de cadre, 7 à 9 % d'instructions de plus à chaque appel système
- Une ligne de la table des piles dans un mot, trouvée par dichotomie ; écarté : l'index par blocs d'ORC, et un dictionnaire des règles, un quart de place en moins pour un accès de plus
- Le dérouleur ne touche à aucune mémoire, il demande chaque mot à une fonction qui peut refuser ; écarté : lire la pile lui-même, et ne plus pouvoir se tester sur l'hôte
- Le dérouleur s'arrête, et dit pourquoi, là où la table ne couvre plus une adresse ; écarté : fouiller la pile à la recherche d'adresses plausibles, les lignes « ? » de Linux
- Notre propre lecteur d'instructions, qui refuse celles qu'il ne connaît pas ; écarté : lire le texte d'objdump, dont rien ne promet le dialecte
- La table des piles vient de deux sources qui se vérifient, `.eh_frame` et les instructions ; écarté : une seule, aucune ne couvrant tout le noyau
- Un désaccord, ou une instruction que rien n'explique, arrête la construction ; écarté : une table avec une règle fausse, et un profil faux que personne ne verrait
- Les fonctions qui ne reviennent pas sont trouvées dans le code ; écarté : leur liste tenue à la main, comme celle de Linux
- L'assembleur du noyau dit où est son cadre par des directives `.cfi_`, que la construction vérifie ; écarté : des macros à nous comme `UNWIND_HINT`, que gdb ne lit pas, et des pointeurs de cadre, un registre et deux instructions par fonction
- La table des piles dans une section à elle, de taille fixe, remplie par `objcopy` après l'édition de liens ; écarté : une seconde édition de liens, comme Linux pour kallsyms, et un fichier de l'archive, qu'une panique au démarrage n'aurait pas encore
- Une panique montre des adresses, sept par ligne, et l'hôte les nomme avec l'ELF que désigne le build-id ; écarté : les noms dans le noyau, comme le `kallsyms` de Linux, près de 200 Kio de plus dans l'image
- Le dérouleur ne lit que les pages des piles du noyau, présentes dans ses tables ; écarté : les bornes de la pile de la tâche courante, comme Linux, fausses le temps d'une bascule
- Le dérouleur éprouvé à chaque vérification par un noyau à pointeurs de cadre, sous une pluie de NMI ; écarté : une pile fantôme tenue par un greffon de QEMU, seule à pouvoir juger le noyau ordinaire, faite une fois
- Les piles se demandent dans /etc/trace, avec leur fréquence ; écarté : les prendre dès que la trace est allumée, et perdre le NMI qui arrête une machine figée
- Les piles se prennent par un NMI du PIT, livré par l'IO-APIC ; écarté : le tic de l'horloge, masquable, dont le profil est net et faux, et les compteurs de performance, que QEMU n'imite pas sans KVM
- Un profileur se juge sur une charge dont on connaît le profil, et que le tic, lui, doit rater ; écarté : croire un flamegraph plausible
- 499 piles par seconde, et non 500, qui retomberait toujours au même endroit du tic ; écarté : 997, qui ralentit de 18 % un processeur occupé sous QEMU, contre 12
