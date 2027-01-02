# Le traçage intégré au noyau : orientation

23 décembre 2026. Document de conception, pas de code livré. Il prépare le deuxième chantier d'après la refonte (« traçage intégré, un mini-ftrace, avec des flamegraphs »). Un fil neuf doit pouvoir construire à partir de ce seul document, une fois `main` refaite et poussée.

Les mesures viennent d'un prototype jetable posé sur la `main` d'avant la refonte (son dossier `06k-terminal/` d'alors), sous le QEMU 8.2.10 du projet, sans KVM. Le prototype est détruit ; il reste ses chiffres, deux images, et quatre extraits en annexe. Un relecteur neuf a ensuite croisé le document avec le code : ses douze objections sont intégrées.

## En bref

- **Le problème.** Aujourd'hui, pour savoir ce que fait le noyau, on construit un autre noyau (`make trace`, `make verrous`) qui écrit sur le port série et se déforme en se regardant. On veut voir le noyau **normal** travailler : qui tourne, pourquoi on attend, où passe le temps.
- **La recommandation.** Des points de trace toujours compilés et presque gratuits quand ils sont éteints ; un anneau par processeur, sans verrou ; des piles prises par **NMI** et déroulées par une **table**, comme l'ORC de Linux ; une sortie par la mémoire de la machine virtuelle ; un outil maison sur l'hôte qui dessine.
- **La preuve que cela sert.** Le premier flamegraph a montré que 34 % du temps du noyau, dans ce démarrage, part à faire défiler l'écran VGA, et 25 % à attendre des verrous. Aucun des outils actuels ne le disait.
- **Quatre lots, puis deux en option.** Les deux premiers donnent la chronologie, les deux suivants le flamegraph. Les lots 5 et 6 ne se font que si la trace a servi, dans leur propre série.
- **La place, tranchée par David le 23 décembre 2026 : le tronc, dans `06k-terminal/`, avant le terminal** (A1, section 6), sans décaler les lettres. Une seule série de commits, une fusion, un tag `etape-06k-trace` avant le terminal, et un cœur qu'une autre lignée peut reprendre (« La série », section 6).

## 1. Ce qui est demandé

| N° | Demande | D'où elle vient | Où elle est servie |
|---|---|---|---|
| 1 | Un mini-ftrace, avec des flamegraphs | Ambition 2 de David, 1er décembre | Lots 1 à 6 |
| 2 | Étudier les points de trace, le tampon par processeur, l'horodatage, les piles, le coût éteint, la sortie, les flamegraphs | Brief du fil | Sections 3 et 4, un point par question |
| 3 | `core` et `alloc` seuls, aucune crate qui fait le travail, le niveau le plus bas possible | Décisions fermes | Section 4 ; l'outil de l'hôte n'a pas de crate non plus |
| 4 | Comparer avec les sources de Linux | Brief ; `CLAUDE.md` | Linux 6.18.33, la version de référence, fichier par fichier |
| 5 | Peser la place dans l'arbre sans tenir le tronc pour évident | Règle de David, 1er décembre | Section 6 |
| 6 | Un essai mesurable et des lots | Brief | Sections 5 et 7 |
| 7 | « Fais-moi progresser » | Préférences de David | Les encadrés « L'idée à garder » |

Hors du périmètre : l'image reproductible (un autre fil), le fuzzing, et la correction de ce que la trace a trouvé (section 9).

## 2. L'objectif, et comment on saura qu'il est atteint

**Voir ce que fait le noyau normal, sans le changer ni le ralentir.**

| Critère | Seuil |
|---|---|
| Éteinte, la trace est presque gratuite | au plus trois instructions par point, et 3 % en tout sur un appel vide, une faute de page et un aller-retour par tubes (dont 1 % de bruit de recompilation) |
| Allumée, elle ne déforme pas | au plus 5 % de temps en plus sur `make claude-p` |
| Elle dit vrai | une charge connue (70 % dans une fonction, 30 % dans une autre) est rendue à 5 points près, interruptions coupées ou non |
| Elle ne ment pas par omission | tout événement perdu est compté et annoncé |
| Elle ne fuit pas | aucun octet venu d'un programme, dont le jeton de `claude` ; seule exception, le nom que ses fils se donnent (15 octets) |
| **Elle sert** | en un mois, trois vraies questions sur le noyau ont trouvé leur réponse sans modifier le noyau |

Le dernier critère est le plus important : un traceur que personne n'allume passe tous les autres.

## 3. Les constats

### 3.1 Ce que le noyau a déjà

| Outil | Ce qu'il dit | Sa limite |
|---|---|---|
| `make trace` | les appels système, un par ligne, sur COM1 | un autre noyau (`--features trace`) ; `claude --version` seul, car tout le démarrage prenait six minutes |
| `make verrous` | les verrous tenus ou attendus le plus longtemps | un autre noyau ; des maximums, pas une chronologie |
| « Piles du noyau » | l'octet le plus bas atteint par chaque pile | la profondeur, pas le chemin |
| `/proc/stat` | user, system, irq, softirq, repos | des totaux |

Et une panique affiche RIP, mais pas la suite d'appels qui y a mené.

Le noyau offre déjà presque tout ce qu'il faut pour poser la trace : une zone par processeur atteinte par GS, `couper_preemption` en une instruction, un appel à tous les processeurs (`smp.rs`, `appeler`), des NMI sur leur propre pile (IST), une IO-APIC dont on écrit les entrées, un TSC étalonné, `pages::allouer(10)` (4 Mio d'un bloc) et un précédent de table remplie par l'éditeur de liens (`__ex_table`).

### 3.2 Échantillonner par le tic ment

C'est le constat le plus instructif de l'essai. Un profileur interrompt le processeur mille fois par seconde et note où il en est. L'interruption la plus simple est le tic. Mais le tic est **masquable** : s'il arrive pendant que les interruptions sont coupées, il attend. Il tombe alors sur l'instruction qui les rétablit, donc sur le rendu d'un verrou, quel que soit le coupable.

Le même noyau, le même démarrage, vus des deux façons :

(Les deux images ne sont pas dans le dépôt : `make flamme` en dessine une de la seconde sorte.)

| Part des échantillons du noyau | Par le tic | Par NMI |
|---|---|---|
| « un verrou est rendu » | **69 %** | 3 % |
| écran VGA | 0 % | **34 %** |
| attente d'un verrou | 0,3 % | **25 %** |

Le NMI (interruption non masquable) passe même quand les interruptions sont coupées. Notre QEMU n'émule pas les compteurs de performance que Linux utilise pour cela, mais un vieux montage marche : le PIT, arrêté depuis que le timer de l'APIC donne le tic, est branché par l'IO-APIC en mode de livraison NMI vers tous les processeurs. C'est un cousin du `nmi_watchdog=1` de Linux 2.6 (`Documentation/nmi_watchdog.txt`), qui faisait passer le même PIT par l'entrée LINT0 de chaque APIC local (`setup_nmi`).

> **L'idée à garder.** Un instrument qui dépend de ce qu'il mesure a un angle mort, et cet angle mort ressemble à un résultat. Le profil du tic n'était pas flou : il était net, et faux.

### 3.3 Compter les instructions plutôt que chronométrer

Sous QEMU sans KVM, un même noyau varie de 10 % d'un démarrage à l'autre, et un aller-retour par tubes de 200 à 300 µs selon la charge de l'hôte. Impossible d'y voir un surcoût de 1 %.

L'option `-icount shift=0,sleep=off` de QEMU (avec `-smp 1`) fait avancer l'horloge de la machine d'une nanoseconde **par instruction exécutée**. Le programme de mesure affiche des nanosecondes, et ce sont des instructions. Deux démarrages donnent le même nombre, à l'unité près pour l'appel et la faute de page, à 1 % pour les tubes.

| Noyau (instructions) | `getppid` | Faute de page | Aller-retour par tubes |
|---|---|---|---|
| D'origine | 1 048 | 3 783 | 20 933 |
| Avec pointeurs de cadre | 1 136 (+8,4 %) | 4 046 (+7,0 %) | 22 833 (+9,1 %) |
| Pointeurs de cadre et points éteints | 1 145 (+9,3 %) | 4 022 (+6,3 %) | 22 648 (+8,2 %) |
| Pointeurs de cadre et points allumés | 1 270 | 4 088 | 23 176 à 23 303 |
| **Table de piles et points éteints** | **1 067 (+1,8 %)** | **3 777 (−0,2 %)** | **21 033 (+0,5 %)** |

Recompiler suffit à bouger ces nombres d'environ 1 % (le compilateur replie autrement les fonctions) : c'est la limite de la méthode. Elle compte des instructions, pas des cycles : elle ne voit ni les défauts de cache ni les prédictions de branche.

> **L'idée à garder.** Quand la mesure est bruitée, on peut la répéter, ou changer de grandeur. Le nombre d'instructions n'est pas le temps, mais il est exact, et il suffit à refuser une régression.

### 3.4 Ce que coûte un point

Mesuré en natif sur un Xeon à 2,1 GHz, en cycles par passage, boucle comprise (la boucle vide en prend 0,68) :

| | Cycles |
|---|---|
| Point éteint, un drapeau en mémoire | 1,41 |
| Point éteint, une clé statique | 0,70 |
| Événement de 32 octets écrit (`rdtsc`, puis `xadd` sans `lock`) | 35, dont 32 pour `rdtsc` |
| Le même avec `lock xadd` | 65 |
| `lfence` puis `rdtsc` | 56 |

`claude -p` fait environ 137 000 appels système, donc 274 000 événements : en natif, 5 ms en tout ; sous QEMU, 62 instructions chacun, 17 millions en tout.

### 3.5 Suivre une fonction choisie marche

Le vrai ftrace peut suivre n'importe quelle fonction du noyau, sans point posé d'avance. Le compilateur de Linux laisse pour cela une place au début de chaque fonction (`-mfentry`) ; l'équivalent de `rustc` est instable, et notre version figée le refuse. L'essai a pris un autre chemin : remplacer le premier octet de la fonction (`push`) par `int3`, et faire le `push` à sa place dans le gestionnaire.

Quatre fonctions suivies (`linux::appel`, `ordonnancer`, la faute de page, l'allocateur de pages), quatre processeurs puis un, sur les deux noyaux (pointeurs de cadre, puis table) : 6,5 millions d'appels suivis, aucune panne, environ 190 instructions par appel. Et 71 % des 4 350 fonctions commencent par un `push` : 49 % sur un octet (`55` pour RBP), 23 % sur deux (`41 57` pour R15), que l'essai couvre aussi.

Le détail qui rend cela simple : à l'entrée d'une fonction, l'ABI garantit que RSP vaut 8 modulo 16. Le processeur aligne la pile sur 16 avant d'y poser son cadre d'exception, donc les 8 octets juste sous RSP, ceux où ira le `push`, sont libres. Vérifié sur les 6,5 millions d'appels. Linux, qui compile son noyau avec une pile alignée sur 8, doit creuser un trou à la main (`int3_emulate_push`, `arch/x86/include/asm/text-patching.h`).

## 4. Les choix de conception

### 4.1 Le point de trace : un drapeau d'abord, une clé statique ensuite

| Option | Pour | Contre |
|---|---|---|
| Une fonctionnalité de compilation (aujourd'hui) | gratuite quand absente | un autre noyau : ce qu'on observe n'est pas ce qui tourne |
| **Un drapeau en mémoire** (d'abord) | simple, sûr, 0,7 cycle de plus que rien | une lecture et un branchement à chaque point |
| **Une clé statique** (lot 6) | aucune lecture ; ce que fait Linux (`static_branch_unlikely`) | il faut écrire dans le code du noyau en marche |

Linux utilise la clé, y compris depuis Rust (`rust/kernel/jump_label.rs`). Mais les chiffres disent que le drapeau tient déjà le budget : la clé ne se justifie pas par la vitesse des points ordinaires. Elle se justifie parce que le suivi de fonctions (lot 6) demande la même brique, « écrire un octet dans le code », et que cette brique une fois là, la clé ne coûte presque rien. D'où l'ordre. La macro `point!` cache le mécanisme : les points posés au lot 1 ne changent pas au lot 6.

Notre clé tient en **un seul octet** : `test eax, imm32` (`A9`) et `jmp rel32` (`E9`) font tous deux cinq octets, et les quatre derniers portent déjà la distance du saut. Éteinte, l'instruction calcule un résultat que personne ne lit ; allumée, elle saute. Linux remplace un `nop` entier de cinq octets, d'où son protocole en trois temps (`int3` d'abord). Essai : 1 000 bascules pendant que trois processeurs passaient dessus, 82 µs chacune, aucun passage après l'extinction.

### 4.2 Le tampon : un anneau par processeur, à places fixes

| Option | Pour | Contre |
|---|---|---|
| Un tampon commun et un verrou | trivial | les processeurs s'attendent ; impossible depuis un NMI |
| **Un anneau par processeur, places de 32 octets, `xadd` sans `lock`** | quelques lignes, sûr face aux interruptions et aux NMI du même processeur | taille fixe : deux arguments par événement |
| L'anneau de Linux (`kernel/trace/ring_buffer.c`) | taille variable, lecteur simultané, `splice` | 7 805 lignes, pour des besoins que nous n'avons pas |

Une place : `[tsc : 64] [sorte : 16 | tour : 16 | tâche : 32] [a : 64] [b : 64]`. La tâche est un numéro propre à la trace, donné à chaque création (`Tache::brute`), et pas le tid : toutes les tâches du noyau et toutes les inactives ont le tid 0. Les règles :

- **Réserver** par `xadd` sans `lock` : une seule instruction ne peut pas être coupée en deux par une interruption du même processeur, et aucun autre processeur n'écrit ici.
- **Préemption coupée** du choix du processeur à la fin de l'écriture. Sans cela, une tâche déplacée entre les deux ferait écrire deux processeurs sur le même compteur.
- **Écrire le deuxième mot en dernier**, avec le numéro du tour de l'anneau, compté à partir de 1 : le lecteur reconnaît une place inachevée, recouverte ou jamais écrite (zéro).
- **Mettre l'anneau à zéro en le prenant.** `pages::allouer` rend une page dont « le contenu est quelconque » : sans cela, la copie emporterait d'anciennes pages de programmes, jeton compris.
- **Écraser les plus anciens** (l'enregistreur de vol d'un avion). La tête de l'anneau dit combien ont été perdus.
- **Rien de tracé, aucun `Verrou`, aucune allocation** pendant l'écriture.

**La taille se choisit** : de un à quatre blocs de 4 Mio par processeur, soit 131 072 événements par bloc. `claude -p` en demande sans doute trois (274 000 événements d'appels, plus les tics, les bascules et les fautes, mal répartis entre processeurs). Un masque dit quelles sortes noter, et un mode « s'arrêter quand c'est plein » garde le début au lieu de la fin.

**L'anneau, une fois pris, n'est jamais rendu.** Le rendre demanderait de prouver qu'aucun écrivain n'est arrêté au milieu d'une place, une interruption par-dessus : c'est le travail de RCU, que nous n'avons pas. Il est pris au démarrage, avant le premier programme, et seulement si la trace est demandée (4.7).

### 4.3 L'horodatage : le TSC brut

`rdtsc` sans barrière, 64 bits, jamais converti dans le noyau. L'en-tête de la trace porte la fréquence, deux points d'ancrage (TSC et temps, l'un pris à l'allumage, l'autre rafraîchi chaque seconde par le tic du processeur 0) et l'état du TSC (fiable, synchronisé). L'hôte convertit, et trie par horodatage : une interruption tombée entre la réservation et l'écriture peut inverser deux voisins.

Écartés : l'horloge du noyau (`tsc.rs` lit sous un seqlock, et un NMI tombé sur l'écrivain tournerait sans fin) ; `lfence` (24 cycles de plus pour un ordre dont on n'a pas besoin) ; les écarts de 27 bits de Linux (ils font gagner 4 octets sur des places variables, rien sur des places fixes). Sur un processeur sans TSC constant (`-cpu EPYC`), la trace garde l'ordre par processeur, et l'outil avertit que les durées sont approchées.

### 4.4 Les piles : une table, pas des pointeurs de cadre

Pour un flamegraph, il faut remonter la suite des appels depuis l'endroit interrompu.

| Option | Coût pour le noyau normal | Exactitude | Travail |
|---|---|---|---|
| Pointeurs de cadre (`-C force-frame-pointers=yes`) | **+7 à 9 % d'instructions**, tout le temps | l'appelant manque au début et à la fin des fonctions | une ligne |
| Copier un bout de pile et dérouler sur l'hôte (`perf --call-graph dwarf`) | nul | bonne | des Kio par échantillon, et des octets de pile qui peuvent porter des données d'un programme |
| **Une table, l'ORC de Linux** | **nul** ; 276 Kio de table | à l'instruction près | un outil sur l'hôte, un dérouleur de cent lignes |

J'étais parti pour les pointeurs de cadre : l'image ne grossit que de 0,5 %, et rien ne se voyait au chronomètre. Le compte d'instructions a dit le contraire, et retrouve les 5 à 10 % que Linux annonce (`arch/x86/Kconfig.debug`). C'est la raison pour laquelle Linux est passé à ORC.

**Le principe.** Pour chaque adresse du code, le compilateur sait de combien RSP est descendu depuis l'entrée de la fonction. Une ligne de table dit « à partir de cette adresse, l'adresse de retour est à RSP + n − 8 ». Dérouler, c'est chercher par dichotomie, lire un mot, recommencer. `rustc` donne ces informations sur sa version stable (`-C force-unwind-tables=yes`), `readelf --debug-dump=frames-interp` les met en clair : 35 488 lignes en RSP, 9 seulement en RBP.

**Ce que l'essai a appris.** 89,6 % des piles des tâches étaient complètes du premier coup, et le profil obtenu est le même que par pointeurs de cadre (35 % d'écran contre 34 %). Le reste a des causes connues :

- une seule fonction, `verifier_au_retour`, aligne sa pile et repère son cadre par RBP : elle fait à elle seule plus des deux tiers des piles manquées. Il faut donc suivre RBP aussi, comme ORC ;
- la bibliothèque `core` est livrée compilée **sans** ces tables (`memcpy`, l'affichage, 400 fonctions). L'outil les déduit en suivant les `push`, `pop` et `sub rsp` (ce que fait `objtool` pour Linux) ;
- l'assembleur (entrées, bascule, changement de pile) se décrit à la main, une dizaine de règles.

**Le garde-fou.** Le même noyau compilé avec les pointeurs de cadre *et* la table sert d'oracle dans les tests : les deux dérouleurs doivent rendre la même suite d'appels. De même, la déduction par les instructions se vérifie sur les 3 939 fonctions dont le compilateur donne la réponse. Une pile que la table ne sait pas finir est rendue incomplète, et marquée comme telle dans le flamegraph : on ne la jette pas, et on n'invente rien.

> **L'idée à garder.** Le même travail peut être payé par tout le monde tout le temps (les pointeurs de cadre), ou par celui qui en a besoin, quand il en a besoin (la table). C'est le même mouvement que la clé statique, et que `__ex_table`.

### 4.5 L'échantillonneur : le NMI du PIT, 997 fois par seconde

997 est premier, et n'est pas un multiple du tic : on n'échantillonne pas toujours au même endroit d'un travail périodique. Une place de 128 octets : TSC, tâche et drapeaux, puis 28 adresses de 32 bits (le noyau est lié dans les 2 derniers Gio, la moitié haute est toujours la même). 4 Mio tiennent 33 s. La pile la plus profonde vue en avait 20.

Un code qui s'exécute dans un NMI peut avoir interrompu n'importe quoi. Ses règles :

- **Ne jamais lire une adresse qui n'est pas prouvée présente.** L'essai a paniqué deux fois exactement là : un dérouleur qui sort de la pile touche la page de garde. Une faute de page dans un NMI est pire qu'une panique : son `iretq` rouvre la porte aux NMI, et le suivant écrase la pile du premier (le long commentaire de `arch/x86/entry/entry_64.S`). Chaque processeur publie donc les bornes de ses piles ; RSP doit tomber dans l'une d'elles, sinon on note RIP seul. C'est le cas pendant la bascule, quand la tâche courante et RSP ne s'accordent pas.
- Aucun verrou, aucun point de trace, aucune clé statique, aucun seqlock, **et aucune fonction suivie** : l'`iretq` d'un #BP rouvre la porte aux NMI comme celui d'une faute de page.
- **Le retour ne passe pas par `verifier_au_retour`** : on est sur la pile de l'IST, on ne peut pas céder.
- **Un NMI n'est à nous que si l'échantillonneur est allumé** et que personne n'a demandé l'arrêt (`smp::arret_demande`, lu d'abord). Sinon il reste fatal, comme `test-nmi` le vérifie.

De l'anneau 3, on ne note que le fait d'y être : lire la pile d'un programme pourrait fauter, et regarderait chez lui. Sur du vrai matériel, la source deviendra un compteur de performance (le `perf` de Linux), sans changer le reste.

### 4.6 La sortie : la mémoire de la machine virtuelle

| Voie | 4 Mio en | Remarque |
|---|---|---|
| **`pmemsave` du moniteur de QEMU** | 6 à 9 ms | le noyau n'écrit rien : il ne se déforme pas |
| `isa-debugcon` (`rep outsb`) | environ 4 s | QEMU seulement, sans avantage |
| COM1 sous QEMU | environ 5,5 s | |
| COM1 sur un vrai PC, 115 200 bauds | 6 minutes | le seul recours sans réseau ni disque |

Le format ne dépend pas du transport : un **descripteur** (magie, version, build-id, TSC, adresses physiques et têtes des anneaux, table des noms), puis les anneaux tels quels. Le descripteur est une variable statique du noyau : l'hôte trouve son adresse dans l'ELF par `nm`, sans que le noyau ait à la dire. **Une machine figée se lit donc comme une machine qui marche.** `make tracer` attend une ligne de son choix sur COM1 (ou un délai), arrête la machine (`stop`), et copie. Le build-id fait refuser un ELF qui n'est pas celui de la trace. Un fichier, puis le réseau, viendront quand un vrai PC en aura besoin.

**La panique écrit les 32 derniers événements de chaque processeur en texte**, si la trace est allumée : le `ftrace_dump_on_oops` de Linux. Une seule fois (une exception fatale passe deux fois par `preparer_panique`), trace éteinte d'abord, sur COM1 et pas à l'écran, où 128 lignes chasseraient le message. Les archives de `make tests-qemu` l'allument. Pour `fork`, le disque et le fuzzing, ce sera sans doute l'usage le plus rentable de tout le chantier. La suite des appels, elle, s'affiche à toute panique, trace allumée ou non (lot 3).

### 4.7 Allumer sans reconstruire

Un fichier de l'archive, **`/etc/trace`**, que le noyau lit avant de lancer le premier programme : les sortes d'événements, la taille des anneaux, la fréquence des piles, écraser ou s'arrêter. Pas de fichier, pas de trace. C'est déjà la façon de faire du projet : `/etc/demarrage` tient lieu de ligne de commande, et chaque usage a son archive. Le noyau tracé et le noyau livré sont alors **le même fichier, à l'octet près**.

Écartés :

- **un programme qui écrit dans `/sys/kernel/tracing/tracing_on`**, comme sous Linux. Nos programmes tournent sous l'utilisateur 1000, et ce fichier est à root : il faudrait ouvrir la trace à tous, `claude` compris. À reprendre quand il y aura un shell et un root ;
- **une commande de plus dans `/etc/demarrage`** : sa grammaire est un sous-ensemble strict de `sh`, vérifié contre `dash`, et cette promesse vaut plus qu'une commodité.

Une limite à connaître : les tests du démarrage, qui passent avant l'archive, ne sont pas tracés.

### 4.8 Sur l'hôte : un outil maison en Rust, sans crate

La description du format vit dans une crate `trace/` (`core` seul, sans `unsafe`), partagée par le noyau et l'outil : ils ne peuvent pas diverger. L'outil trie, nomme les adresses par `nm -C` (déjà demandé par le Makefile), et rend :

- la chronologie en texte ;
- un tableau par appel système : nombre, total, médiane, 99e centile, maximum ;
- le format « plié » et le **flamegraph SVG** (quatre-vingts lignes dans l'essai, pliage compris) ;
- un JSON que lit Perfetto (`ui.perfetto.dev`), une visionneuse qui affiche une ligne par processeur et traite le fichier dans le navigateur.

### 4.9 Ce que la trace note, et ne note jamais

| Événement | `a` | `b` |
|---|---|---|
| Entrée d'un appel système | numéro | |
| Sortie d'un appel système | numéro | résultat |
| Bascule | tâche suivante | volontaire ou non, état |
| Réveil | tâche réveillée | processeur choisi |
| Interruption, softirq : début, fin | vecteur | |
| Faute de page : début, fin | adresse | cause |
| Verrou : début, fin de l'attente | adresse du verrou | endroit (`Location`, 32 bits, que l'hôte lit dans l'ELF) et processeur qui le tient (`proprietaire`) |

Les noms des tâches vont dans une table à part, rangée par le numéro de la trace, avec le tid, à la création et au renommage (les `saved_cmdlines` de Linux) : ils sont aujourd'hui sous un `Verrou`, donc illisibles depuis une interruption. À l'allumage, on y verse ceux des tâches déjà là. C'est la seule chose qu'un programme choisit et que la trace garde (`prctl(PR_SET_NAME)`, 15 octets).

**Jamais** : les arguments d'un appel, le contenu d'une mémoire, un chemin, une variable d'environnement. Un numéro d'appel et une durée ne portent pas de jeton. Et la trace ne s'allume pas dans `make claude-bonjour`.

## 5. Les lots, dans l'ordre

Les lots 1 à 4 forment le chantier : une série, une fusion, un tag. Les lots 5 et 6 attendent le verdict de E7, un mois après, donc pendant le terminal. S'ils se font, c'est dans une série à eux, posée après un tag et jamais glissée entre deux commits du terminal ; leur place se repèse à ce moment-là.

Un fil par lot. Les tailles, tests compris, sont des estimations, d'après le prototype (312 lignes dans le noyau, 134 sur l'hôte).

| Lot | Ce qu'il apporte | Fini quand | Taille |
|---|---|---|---|
| **1. Les points et l'anneau** | la crate `trace/`, `noyau/src/trace.rs`, les points du 4.9, `/etc/trace`, le descripteur, la copie par `pmemsave` et un vérificateur sans rendu, les derniers événements à la panique | les invariants tiennent (ci-dessous) ; E1, E5 et E6 | 750 lignes |
| **2. Lire la trace** | `make tracer` et les rendus d'`outils/trace-hote` : texte, tableau, Perfetto | `make trace` rend la même suite d'appels par ce chemin, et la fonctionnalité `trace` disparaît | 350 lignes |
| **3. La table des piles** | l'outil qui la fabrique, le dérouleur, la suite des appels dans chaque panique | 98 % de piles complètes ; même réponse que les pointeurs de cadre | 500 lignes |
| **4. Le flamegraph** | le NMI du PIT, l'anneau des piles, le SVG, `make flamme` | la charge connue est rendue à 5 points près | 350 lignes |
| **5. Hors du processeur** | la pile à chaque bascule volontaire : un flamegraph de l'**attente** | un tube et un verrou qui dort y apparaissent sous leur nom, avec leur durée | 150 lignes |
| **6. Écrire dans le code** | une projection inscriptible temporaire, l'arrêt des autres processeurs, les clés statiques, le suivi de fonctions | 1 000 bascules en charge ; une fonction choisie suivie sans point posé | 500 lignes |

Les invariants du lot 1, vérifiés sur l'hôte à chaque `make tests-qemu` :

- pour chaque processeur, la tâche qui part à une bascule est celle qui était arrivée à la précédente ;
- chaque sortie d'appel système répond à l'entrée du même fil et du même numéro (sauf `exit`, et la première de chaque fil) ;
- débuts et fins d'interruption s'emboîtent ;
- après `stop`, aucune place inachevée, sauf celles d'un processeur arrêté au milieu d'une écriture (une par niveau d'imbrication au plus).

Après le lot 2, `make verrous` reste : il mesure autre chose (le temps interruptions coupées). On le compare aux événements d'attente du lot 1, et on décidera alors s'il fait double emploi.

## 6. La place dans l'arbre

**Décision de David, 23 décembre 2026 : A1**, le tronc, dans `06k-terminal/`, avant le terminal. Ce qui suit est la pesée qui l'a précédée.

Un fait pèse sur les trois places. **Une étape est un dossier copié.** Une branche qui modifie `06j-multiprocesseur/` ne porte rien dans `06k-…/`, qui en est la copie : Git suit les renommages, pas les copies. Vérifié sur un dépôt d'essai : après la fusion, le point de trace est dans 06j, et absent de 06k.

Et les fichiers où se posent les points sont ceux qui bougent le plus. Lignes ajoutées d'une étape à la suivante :

| | 6e → 6f | 6g → 6h | 6h → 6i | 6i → 6j | 6j → 06k |
|---|---|---|---|---|---|
| `ordonnanceur.rs` | 6 | 13 | 0 | 613 | 56 |
| `tache.rs` | 210 | 130 | 43 | 685 | 385 |
| `interruptions.rs` | 90 | 21 | 29 | 175 | 195 |
| `linux.rs` | 193 | 64 | 48 | 129 | 296 |

### A. Sur le tronc, après 6j

**Pour.** Les étapes suivantes en profitent dès leur première ligne : le terminal, `fork`, le disque et le fuzzing sont là où une panique muette coûte le plus. Les points suivent le code par la simple copie du dossier. On trace le noyau qui fait tourner `claude`.

**Contre.** Le tronc grossit d'environ 2 600 lignes, tests et outils de l'hôte compris, que `claude` ne demande pas. Tout ce qui se greffera plus haut en hérite, voulu ou non.

Sur le tronc, il reste à choisir le dossier :

| | A1. Dans `06k-terminal/`, avant le terminal | A2. Une sous-étape à elle, `06k-trace/` |
|---|---|---|
| Les lettres | inchangées | décalées : le terminal devient 6l, `fork` 6m, le disque 6n |
| Ce que cela casse | rien | environ 190 mentions de 6l, 6m et 6n dans le code des étapes closes (comptées sur `main`) deviennent fausses, et ces dossiers ne se retouchent plus |
| La lecture | le diff de 6j à 6k mêle la trace et le terminal ; la trace tient surtout dans ses propres fichiers | un dossier, une idée, un tag |

### B. Sur une branche, depuis 6j

**Pour.** Le tronc reste le strict nécessaire, plus court à lire. On peut l'abandonner sans rien défaire.

**Contre.** Il faut reporter les points à la main à chaque nouvelle étape, dans les fichiers les plus mouvants. La trace aurait toujours une étape de retard sur le noyau qu'on débogue, donc manquerait le jour où l'on en a besoin. C'est la voie qui a le plus de chances de finir en sommeil.

### C. Une nouvelle lignée, depuis un tag plus ancien

Le meilleur point de greffe serait `etape-06e` : le premier ordonnanceur, un seul processeur.

**Pour.** Le plus beau récit : la trace naît avec l'ordonnanceur, sans IPI ni bascule de clé entre processeurs, et grandit avec lui. Une future lignée Wasm ou à capacités, greffée tôt, l'aurait d'origine.

**Contre.** On ne verrait pas les problèmes du vrai noyau : l'attente des verrous, un quart du temps dans l'essai, n'existe qu'avec plusieurs processeurs. Il faudrait refaire la partie multiprocesseur. Et la faire redescendre dans le tronc, c'est rejouer 6f à 6j, juste après une refonte qui a demandé 282 commits.

### Ma recommandation : A1, avec un cœur détachable

Le tronc, parce que la valeur de la trace vient de sa présence dans le noyau qu'on est en train d'écrire. `06k-terminal/`, parce que décaler les lettres abîme des dossiers clos pour un gain de rangement. Un tag à la fin du chantier, `etape-06k-trace`, garde un point de greffe propre, avant le terminal. Il répond aussi au reproche fait à A1 : au tag, `git diff --no-index 06j-multiprocesseur 06k-terminal` montre la trace seule ; ensuite, `git diff etape-06k-trace etape-06k -- 06k-terminal` montrera le terminal seul. Comme si chacun avait son dossier.

Et on garde ce qui fait l'intérêt de C : la crate `trace/`, l'outil de l'hôte et le fabricant de table ne dépendent ni de Linux, ni du multiprocesseur, ni de `claude`. **Une autre lignée les reprend en copiant trois dossiers et en posant ses propres points**, une quinzaine de lignes. `noyau/src/trace.rs` et le NMI, eux, touchent au matériel et à la zone par processeur : ils se relisent et s'adaptent.

**Ce qui me ferait changer d'avis.** Si la prochaine lignée à écrire est celle du Wasm natif, et non la suite du tronc, C reprend l'avantage. Si le tronc doit rester « le plus court chemin jusqu'à `claude` », c'est B, en acceptant son retard. Si la règle « un dossier, une idée » compte plus que ces commentaires, c'est A2.

### La série : au plus propre dans l'arbre

David, le 23 décembre, juste après son choix : « fais au plus propre selon notre logique d'arbre ». Voici ce que cela fixe.

```text
etape-06j ── les empreintes ── base-saine-1 ── traçage (lots 1 à 4) ── le terminal ── etape-06k
                                                              │
                                                       etape-06k-trace   ← le point de greffe
```

1. **Une branche, une PR, une fusion.** Les quatre lots se suivent sur `travail/06k-trace`, partie de `base-saine-1`, la fin de la refonte. Son premier commit ouvre `06k-terminal/` : la 06j recopiée et, puisque la règle refuse un commit de copie seule, le programme de mesure de E1. Le point zéro se mesure ainsi sur un commit qui existe, avant tout traçage. Rien d'autre n'entre dans la série, et rien du terminal ne commence avant sa fusion. Le commit de fusion garde les commits et leurs signatures ; `git log --first-parent main` montre le chantier en une ligne. La branche ne porte pas le nom du tag : Git dirait « refname is ambiguous » (vu à l'essai).
2. **Relue avant la fusion, pas à la fin de la 6k.** Après la refonte, `main` ne se réécrit plus : un défaut trouvé plus tard ne pourrait plus se replier dans le commit qui l'a introduit. Le skill `fin-d-etape` passe donc sur la série entière, puis David signe, puis on fusionne. **Ce que cela change pour lui :** la règle du 22 novembre (une relecture, une signature et un push par étape entière) devient, dans la 6k, une séance par chantier fusionné, comme le prévoit déjà le flux par PR validé le 25 novembre (« une ligne par étape ou par lot »). L'image reproductible, elle, se signe avec la refonte.
3. **Le tag sur le commit de clôture**, le dernier de la série, signé par David, comme les autres `etape-*`. Il porte exactement les fichiers de la fusion, et son message porte l'empreinte de l'image, comme les autres. Le `LISEZMOI` de l'étape dit qu'à ce tag `06k-terminal/` n'a pas encore de terminal.
4. **Le cœur et l'accroche ne se mélangent pas dans un commit.** Le cœur, ce sont trois dossiers de l'étape : `trace/`, `outils/trace-hote/`, `outils/table-des-piles/`. L'accroche, c'est tout le reste. Un commit du cœur peut toucher en plus la ligne qui le branche (`Makefile`, `Cargo.toml`, `Cargo.lock`), rien d'autre.
5. **Ce qu'on trouve en chemin part ailleurs.** Le défilement de l'écran et les autres points de la section 9 ont leurs propres commits, dans une autre PR, après le tag : le flamegraph donnera l'avant et l'après.

**La série proposée.** Chaque commit se construit, passe les tests de l'étape et porte sa ligne « Choix : ». Le constructeur peut couper plus fin, pas mélanger.

| Lot | | Commit |
|---|---|---|
| 1 | accroche | `06k-terminal/` ouvert, avec le programme de mesure |
| 1 | cœur | la crate `trace/` : les événements, la place de 32 octets, le descripteur |
| 1 | cœur | l'outil de l'hôte lit une copie de la mémoire et vérifie les invariants |
| 1 | accroche | l'anneau par processeur, `/etc/trace` et la copie par `pmemsave` |
| 1 | accroche | les points : appels système, bascules, interruptions, fautes, verrous |
| 1 | accroche | une panique montre les derniers événements |
| 2 | cœur | les rendus : texte, tableau, Perfetto |
| 2 | accroche | `make tracer` ; `make trace` passe par lui, la fonctionnalité `trace` disparaît |
| 3 | cœur | la table des piles et le dérouleur |
| 3 | accroche | la table dans l'image, et les appels dans chaque panique |
| 4 | cœur | le pliage et le flamegraph SVG |
| 4 | accroche | l'échantillonneur par NMI et `make flamme` |
| | clôture | `LISEZMOI`, historique, décisions, plan |

Pour que le dérouleur soit vraiment du cœur, il ne lit pas la mémoire lui-même : le noyau lui passe une fonction qui rend un mot de la pile, ou refuse. L'`unsafe` et les bornes restent dans le noyau, et le dérouleur se teste sur l'hôte avec de fausses piles. Cette découpe n'a pas été essayée ; le prototype lisait la pile directement.

**Vérifier que rien n'est mélangé**, avant la relecture (essayé sur un dépôt jetable, avec un commit fautif, qu'il trouve) :

```bash
E=06k-terminal
coeur="^$E/(trace|outils/trace-hote|outils/table-des-piles)/"
libre="^$E/(Makefile|Cargo\.toml|Cargo\.lock)$"
for c in $(git rev-list --reverse main..travail/06k-trace); do
    f=$(git diff-tree --no-commit-id --name-only -r "$c")
    if grep -qE "$coeur" <<<"$f" && grep -vE "$coeur" <<<"$f" | grep -qvE "$libre"; then
        echo "MELANGE : $(git log -1 --format='%h %s' "$c")"
    fi
done
```

**Reprendre le cœur dans une autre lignée**, essayé de même, d'une étape `06k-terminal/` vers un dossier `07-wasm/` greffé sur `etape-06e` :

```bash
# les fichiers seuls, une commande par dossier :
git read-tree --prefix=07-wasm/trace/ -u etape-06k-trace:06k-terminal/trace

# ou avec leur histoire, sans l'accroche (AVANT : le commit d'où part la série) :
git format-patch --stdout --relative=06k-terminal AVANT..etape-06k-trace -- \
    06k-terminal/trace 06k-terminal/outils/trace-hote 06k-terminal/outils/table-des-piles \
  | git am --directory=07-wasm
```

La seconde ne rejoue que les commits du cœur : c'est la règle 4 qui la rend lisible. Dans les deux cas, il reste à brancher les trois dossiers dans le `Cargo.toml` et le `Makefile` de l'autre lignée. Et un correctif du cœur fait plus tard dans le tronc s'y reporte par la même commande.

### L'accord avec l'image reproductible

**Décision de David, 23 décembre, 18:49Z : l'image reproductible se corrige à l'origine**, en 04 et en 05, avant la signature de la refonte. Cela remplace son premier choix, en tête de 6k. La place du traçage ne change pas, et il y gagne : il n'attend plus que la refonte, et trouve l'espace de travail cargo et la chaîne C déjà là (`plans/image-reproductible/conception.md`, sections 5 et 6).

L'ordre a une raison technique. La table des piles entre dans le noyau, et elle est fabriquée par `readelf`, `nm`, `objdump` et `objcopy` : sans chaîne figée, deux machines pourraient produire deux noyaux.

Ce que le traçage fait pour s'y accorder :

- il appelle ces quatre outils par la chaîne figée, jamais par le `PATH`. `readelf` et `objdump` y sont ajoutés, l'autre document le prévoit ;
- la crate `trace/` rejoint les membres de l'espace de travail de l'étape ; `outils/trace-hote/` et `outils/table-des-piles/`, compilés pour l'hôte, vont dans `exclude` ;
- la double construction de la CI couvre la table : elle doit sortir identique sur les deux systèmes ;
- la ligne du noyau, dans la liste d'empreintes, doit être la même pour l'image tracée et pour l'image livrée.

**Si la correction à l'origine échoue sur l'arbre refait**, l'image reproductible revient en tête de la 6k : c'est le repli que son document prévoit. Le traçage attend alors sa fusion, part de `etape-06k-image`, et trouve `06k-terminal/` ouvert. Son premier commit n'apporte plus que le programme de mesure ; tout le reste de ce document tient.

## 7. L'essai mesurable

À relever à la fin de chaque lot, sur la machine de David. **Refaire d'abord la ligne « d'origine » sur la 06j refaite** : les nombres de ce document viennent de la `main` d'avant la refonte.

| | Mesure | Seuil | Si c'est raté |
|---|---|---|---|
| E1 | Trace éteinte : les instructions de chaque point, lues au désassemblage ; puis `getppid`, faute de page et tubes par `-icount` | trois par point (une après le lot 6) ; +3 % en tout (essai : +1,8, −0,2 et +0,5 %) | retirer le point le plus chaud, ou avancer le lot 6 |
| E2 | Durée de `make claude-p`, trace éteinte puis allumée, dix paires alternées | médiane des écarts à +5 % au plus, et l'intervalle publié avec elle | baisser la fréquence, puis enlever des sortes d'événements |
| E3 | Charge connue 70/30, dont une moitié interruptions coupées | 5 points au plus d'écart ; le même test par le tic doit **échouer** | l'échantillonneur est biaisé : ne rien publier |
| E4 | Piles complètes, hors repos | 98 % au moins (essai : 89,6 %) | décrire ce qui manque ; les piles incomplètes restent marquées. Les pointeurs de cadre feraient échouer E1 : pas sans l'accord de David |
| E5 | Invariants du lot 1, vingt démarrages | aucune violation, pertes annoncées | bloquant |
| E6 | Une marque écrite par un programme (argument, environnement, tampon, mémoire rendue juste avant) cherchée dans la trace, table des noms exclue | zéro occurrence | bloquant |
| E7 | Vraies questions résolues sans toucher au noyau, un mois après le lot 4 | trois | ne pas faire les lots 5 et 6 |

E3 porte son propre contrôle : un test qui passe aussi avec l'instrument biaisé ne prouve rien.

E7 est le contre-cliquet. Deux questions attendent déjà : que fait le noyau entre le lancement de `claude -p` et son premier octet vers l'API, et qui tient le verrou de `vfs::Systeme` pendant que les autres l'attendent.

## 8. Ce qui peut mal tourner

On est en juin, le chantier a échoué. Pourquoi ?

- **La trace fait paniquer le noyau qu'elle observe.** Le risque le plus réel, vu deux fois dans l'essai. Parade : les bornes de pile du 4.5, et un scénario qui échantillonne pendant les tests de bascule et de mort des tâches.
- **On retire un `int3` pendant qu'un processeur est dedans.** Le gestionnaire ne reconnaît plus l'adresse, et le `push` n'est jamais fait. Parade, dans l'ordre : remettre l'octet, attendre une IPI de tous les processeurs (la porte de #BP coupe les interruptions, donc répondre prouve qu'on en est sorti), puis seulement retirer l'adresse de la table.
- **Une bascule de clé se bloque.** Garer les autres processeurs se fait par une nouvelle fonction de `smp.rs`, distincte d'`appeler` (qui attend que tous aient *fini*) : envoyer, attendre qu'ils soient *arrivés*, interruptions actives, puis couper, écrire, relâcher. Un seul à la fois, par un verrou qui dort. Aucun interblocage avec nos `Verrou`, puisqu'ils coupent les interruptions : un processeur qui en tient un n'est pas encore garé.
- **On suit une fonction dont le gestionnaire a besoin, ou que le NMI traverse.** Récursion sans fin dans le premier cas, pile de l'IST écrasée dans le second. Parade : refuser par défaut. Une section de l'éditeur de liens range tout ce que #BP et le NMI atteignent (le `notrace` de Linux), `memcpy` compris, et un test le recalcule depuis le désassemblage.
- **La trace change l'ordonnancement**, et le bogue disparaît quand on l'allume. C'est inévitable en principe, et borné par E2.
- **La table des piles se périme.** Elle est fabriquée à chaque `make`, triée, dans une section de taille réservée, donc sans deuxième édition de liens. Si elle déborde, la construction échoue.
- **Le NMI du PIT s'arrête après un coup sous KVM.** Par défaut, KVM n'envoie le tic suivant du PIT que si le précédent a été acquitté (`arch/x86/kvm/i8254.c`, `irq_ack`), et un NMI ne s'acquitte pas. Deux issues, à essayer au début du lot 4, là où KVM existe (la CI) : `-global kvm-pit.lost_tick_policy=discard` du côté de QEMU, ou le montage de Linux 2.6 par LINT0. Rien de cela n'est essayé : pas de KVM ici.

## 9. Trouvé en chemin

Rien de tout cela n'est corrigé : `main` est gelée.

1. **Le défilement de l'écran VGA** (`vga.rs`, `nouvelle_ligne`) relit et réécrit 1 920 cases de la mémoire vidéo à chaque ligne, sous le verrou de l'écran : 34 % du temps du noyau dans ce démarrage. Linux déplace l'adresse de départ de l'affichage (le CRTC, `vgacon_scroll`) ; une copie en mémoire vive éviterait déjà les relectures. Tous les tests sous QEMU y gagneraient du temps. La fonction est la même, au caractère près, dans les 14 dossiers de 03 à 06k : elle pourrait donc se corriger à l'origine, comme l'image reproductible, avant la signature. Je ne le recommande pas : rien n'y est faux, c'est seulement lent, et il faudrait redémarrer chaque étape pour le vérifier. Le défilement simple de l'étape 3 est à sa place dans l'histoire ; celui de Linux viendra quand un flamegraph montrera pourquoi.
2. **Le verrou global de `vfs::Systeme`** fait l'essentiel des attentes (1 155 échantillons sur 1 635). À reprendre avec la couche VFS que demande l'étape du disque.
3. **Compter les instructions en CI.** Trois nombres par étape, exacts et insensibles à la machine : une régression de performance se verrait au commit près. Utile même sans le traçage.
4. Un commentaire en double dans `interruptions.rs` (le cas 2 du retour par `iretq`, « Le CS du cadre que dépilait iretq… »).

## 10. Limites

- Tout est mesuré sous QEMU sans KVM, sauf le tableau 3.4, natif. Aucun vrai PC.
- Le vrai `claude` n'a pas tourné ici : la part de la trace dans `claude -p` est calculée, pas mesurée.
- Le profil porte sur un démarrage court (douze programmes de test), pas sur un usage réel.
- La table des piles a été essayée à 89,6 %. Les 98 % sont un objectif, pas un constat. L'échantillonnage par la table n'a pas été repris après sa seconde panique (des bornes de pile trop larges) : le démarrage court l'a passé, pas le programme de mesure.

## 11. Pour le fil qui construit

**Avant de commencer.** La refonte est poussée et `base-saine-1` est posé : c'est le point de départ, il n'y a rien d'autre à attendre, sauf si l'image reproductible est revenue en tête de 6k (section 6, « L'accord »). Vérifier que `readelf` et `objdump` sont dans la chaîne C figée. Lire `CLAUDE.md`, puis ce document. Un fil par lot, tous sur la même branche `travail/06k-trace`. Suivre « La série » (section 6) : les cinq règles, le découpage des commits, la vérification du cœur.

**Ce qui peut commencer sans attendre la refonte.** Les commits du cœur des lots 1, 2 et 4 (la crate `trace/`, le vérificateur, les rendus, le flamegraph SVG) ne touchent pas au noyau et se testent sur l'hôte, avec des traces fabriquées. Une session cloud peut les écrire sur une branche à elle, puis on les rejoue dans la série par la commande de la section 6. La limite : une trace fabriquée ne montre que ce qu'on a imaginé, donc le format peut encore bouger quand le noyau écrira dedans. Ces commits se corrigent alors avant la signature.

**Lot 1, dans l'ordre :**

1. Ouvrir `06k-terminal/` : copier la 06j refaite et y ajouter le programme de mesure, dans le même commit. Relever aussitôt la ligne « d'origine » de E1. Le programme : 100 000 `getppid`, 20 fois 256 pages touchées, 2 000 allers-retours entre deux fils épinglés sur le même processeur, le minimum de neuf tours. La ligne de QEMU : `-smp 1 -icount shift=0,sleep=off`.
2. La crate `trace/` : les sortes d'événements, le codage d'une place, le descripteur. Tests sur l'hôte : aller et retour, place déchirée, anneau qui a fait le tour.
3. `noyau/src/trace.rs`, à ajouter aux modules où `unsafe` est permis (`main.rs`) : l'allumage, l'écriture d'une place (annexe A).
4. Les points :

| Fichier (dans `06k-terminal/noyau/src/` d'aujourd'hui) | Où |
|---|---|
| `linux.rs` | `appel` : à l'entrée, et une fois le résultat connu |
| `ordonnanceur.rs` | `ordonnancer`, là où `BASCULES` est compté ; `placer`, qui choisit le processeur d'une tâche réveillée ou neuve, et la branche de `reveiller` où la tâche est encore en file |
| `interruptions.rs` | `gerer_interruption`, autour de `gerer_un_vecteur` ; `comme_un_softirq` |
| `faute_de_page.rs` | `gerer` |
| `verrou.rs` | seulement la branche où le verrou est pris par un autre : la prise libre reste intacte |
| `tache.rs` | `Tache::brute`, pour le numéro de la trace et le nom ; `renommer_tache` |

5. `/etc/trace`, lu avant le premier programme (les anneaux pris avant que `programmes.rs` ne mesure la mémoire rendue, sinon il dirait ECHEC), le descripteur statique, les derniers événements à la panique.
6. Le scénario de `tests-qemu` : `stop`, `pmemsave`, le vérificateur et ses invariants, puis E1, E5 et E6.

**Déjà tranché, à ne pas rouvrir sans fait nouveau :** places fixes, TSC brut, NMI plutôt que tic, table plutôt que pointeurs de cadre, drapeau avant clé, `pmemsave` d'abord.

**Laissé au constructeur :** la syntaxe de `/etc/trace`, les noms des modules, la répartition des tests, une coupe plus fine des commits, et l'ordre des lots 5 et 6 s'ils se font.

**À la fin du lot 4 :** la vérification du cœur, `fin-d-etape` sur toute la série, la signature de David, la fusion, le tag `etape-06k-trace`, et la date de E7 un mois plus tard.

**Quatre pièges.** `retablir_preemption` peut céder le processeur : c'est voulu dans un appel système, et sans danger dans l'ordonnanceur, où les interruptions sont coupées ; à vérifier pour chaque nouveau point. `/DISCARD/` jette `.eh_frame` dans `linker.ld` : au lot 3, le garder le temps de fabriquer la table, puis l'ôter (`objcopy --remove-section`), sinon l'image binaire fait 2 Gio. Au premier essai, les processeurs secondaires finissent leur pile sur une adresse de retour nulle : c'est leur racine, pas une erreur. Et `sur_la_pile_d_interruption` ne garde l'ancien RSP que dans R12, qu'un dérouleur ne peut pas suivre : l'y empiler deux fois avant le `call` (l'alignement), et poser une étiquette après.

## Annexe : quatre extraits de l'essai

Pour l'idée. Le code livré s'écrira aux règles du projet, commentaires `SAFETY:` compris.

**A. Réserver une place**, sans `lock` :

```rust
let mut v = 1u64;
asm!("xadd [{}], {}", in(reg) tete.as_ptr(), inout(reg) v, options(nostack));
// v : le numéro de notre place, même si une interruption ou un NMI en a pris une entre-temps.
```

**B. La clé statique d'un octet.** `0xa9` (`test eax, imm32`) devient `0xe9` (`jmp rel32`) :

```rust
asm!("2: .byte 0xa9", ".long {l} - 3f", "3:",
     ".pushsection __cles,\"a\"", ".quad 2b", ".popsection",
     l = label { froid(a) }, options(nomem, nostack));
```

**C. Suivre une fonction.** `int3` a remplacé le premier octet de son `push` ; RIP désigne déjà l'octet suivant :

```rust
let appelant = *(cadre.rsp as *const u64);
noter(FONCTION, cadre.rip - 1, appelant);
cadre.rsp -= 8;                       // libre : le processeur a aligné la pile sur 16
*(cadre.rsp as *mut u64) = registre;  // le push, à la place de la fonction
cadre.rip += deux_octets as u64;      // 41 57 (push r15) : sauter aussi le second octet
```

**D. Dérouler par la table.** Une ligne : `(adresse, règle, n)` :

```text
règle « rsp + n »      : retour = [rsp + n - 8] ; rsp = rsp + n ; chercher à (retour - 1)
règle « interruption » : le Cadre est à rsp ; venu de l'anneau 3 : fini ; sinon reprendre à (Cadre.rip, Cadre.rsp), adresse exacte
règle « racine »       : fini (entree_syscall, depart_noyau, premier_depart, _start, départ d'un secondaire)
changement de pile     : l'ancien RSP, empilé en haut de la pile d'interruption (à ajouter au code, section 11) ; le relire, puis appliquer la règle
```

On cherche à `retour - 1` et non à `retour` : après un `call` en fin de fonction, l'adresse de retour appartient déjà à la fonction suivante.

## Sources

- **Linux 6.18.33** : `include/linux/tracepoint.h`, `rust/kernel/jump_label.rs`, `kernel/trace/ring_buffer.c`, `kernel/trace/trace_clock.c`, `arch/x86/kernel/alternative.c`, `arch/x86/include/asm/{jump_label,text-patching,orc_types}.h`, `arch/x86/entry/entry_64.S`, `arch/x86/Kconfig.debug`, `Documentation/arch/x86/orc-unwinder.rst`, `Documentation/trace/`.
- **Linux 2.6.32** : `Documentation/nmi_watchdog.txt`, `arch/x86/kernel/apic/io_apic.c`.
- **Le dépôt** d'avant la refonte : `06k-terminal/`, `HISTORIQUE.md`, `CLAUDE.md` ; le plan de la refonte (`plans/refonte/plan.md`), pour la disparition de ce `06k-terminal/` ; `plans/image-reproductible/conception.md`.
- Le flamegraph est une idée de Brendan Gregg (2011).
