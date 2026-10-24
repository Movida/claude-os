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
