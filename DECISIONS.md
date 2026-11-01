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
