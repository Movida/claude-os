# Étape 6k : le traçage du noyau, puis le terminal (en cours)

L'étape s'ouvre sur un petit `ftrace` : voir ce que fait le noyau normal, sans en construire un autre (`make tracer`, voir « Tracer »). Et une panique dit par quels appels elle est arrivée là (voir « Lire une panique »). Le terminal (termios, `/dev/tty`) viendra ensuite. Pour l'instant, le dossier est la 6j ([`06j-multiprocesseur/`](../06j-multiprocesseur/LISEZMOI.md)), plus ce traçage, et le programme qui mesure ce qu'il coûte (`make mesure`). Le récit est dans [`historique/06k.md`](../historique/06k.md), le plan dans [`plans/06k-terminal/`](../plans/06k-terminal/plan-tracage.md).

## Ce qu'il faut

- `qemu-system-x86_64` 8.2.10 (voir « À savoir »), `make` et `bash` ;
- `curl` et `dpkg-deb`, et Internet la première fois : `make` télécharge la chaîne C de l'étape, qui apporte `gcc`, les binutils, `nasm` et la glibc (voir « La même image partout ») ;
- `gcc` et `libc6-dev`, pour ce qui se compile pour la machine elle-même : `cargo` s'en sert pour les tests sur l'hôte ;
- Rust par `rustup` : la version est figée dans `noyau/rust-toolchain.toml`, et installée à la première commande `cargo` ;
- de la place : `claude` pèse 291 Mo, dans le cache et dans chaque image qui le contient ;
- Internet, chaque fois : `make` télécharge aussi `claude` la première, et le démarrage lui-même cherche une adresse par le DNS (voir « À savoir ») ;
- pour `make tests-hote` : un Linux x86_64, avec sa glibc partagée (paquet `libc6`) ;
- `nc` (paquet `netcat-openbsd`) pour `make tests-qemu`, `make tracer` et `make capture`, `strace` pour `make trace`, GDB pour `make gdb`.

## Construire et démarrer

| Commande | Ce qu'elle fait |
|---|---|
| `make` | vérifie les règles du noyau par `cargo clippy`, compile le noyau et les programmes, fabrique l'archive `programmes.cpio`, assemble le chargeur, et colle le tout dans `boot.bin` |
| `make run` | démarre dans QEMU, avec une fenêtre ; le port série s'affiche dans le terminal |
| `make texte` | démarre avec l'écran dans le terminal, pour une machine sans fenêtre (quitter : Échap, puis 2, puis `quit`) ; le port série va dans `serial.log` |
| `make clean` | efface les images, les archives, les journaux, les programmes, la suite de tests et les compilations |

Ce que lance le noyau, dans l'ordre et avec ses arguments, est dans `racine/etc/demarrage` : une commande par ligne, dans un sous-ensemble strict de la syntaxe de `sh` (`formats/src/commande.rs`) ; `&` et `wait`, des redirections d'entrée (`< f`, `3< f`), `cd`, des groupes entre `{` et `}`, et `--tcplisten=` pour un programme WebAssembly. Pour ajouter un programme : une ligne dans `archive.txt`, une dans `racine/etc/demarrage`, et sa construction dans le Makefile (une règle, et une dépendance de `programmes.cpio`). `claude --version` y vient en dernier : ce qui précède a déjà dit si le noyau va bien.

La machine de l'étape a quatre processeurs Nehalem (`claude` demande SSE4.2 et POPCNT), 2 Gio de mémoire, un disque virtio (le BIOS de QEMU lit l'archive en 4 secondes, contre 74 sur un disque IDE), une carte virtio-net sur le réseau « utilisateur » de QEMU et un générateur aléatoire virtio-rng. Sur ce réseau, une connexion vers 10.0.2.100:80 est servie par `outils/serveur-http` (une page, et une fausse API de Claude), que QEMU lance lui-même : ni port ouvert sur la machine, ni Internet. Les commandes du Makefile la donnent d'elles-mêmes.

## Tester

| Commande | Ce qu'elle fait |
|---|---|
| `make test` | démarre 210 secondes sans écran, puis affiche `serial.log` |
| `make tests-hote` | sur la machine hôte : les bibliothèques `formats/` (qui lit aussi le vrai `claude`, sans l'exécuter), `zones/`, `fichiers/`, `inet/`, `crypto/`, `roue/` et `trace/`, les outils `outils/trace-hote/` et `outils/table-des-piles/`, la suite officielle de WebAssembly, puis `linux/memoire`, `claude-version`, `temps`, `fichiers`, `segments`, `verrous`, `dynamique`, `signaux`, `systeme`, `evenements`, `proc`, `clone`, `fils`, `courses`, `ajout`, `pidfd`, `gestionnaires`, `reprise`, `suspendre`, `attente`, `tubes`, `minuteurs`, `reseau`, `dns`, `snmp`, `udp-segment`, `aleatoire`, `tcp`, `unix`, `options-socket`, `syncookies`, `proprietaire`, `autocode`, `fautes`, `troncature`, `redirections`, `dossier`, `effacer`, `copies`, `surveillance` et `processeurs` sous le vrai Linux |
| `make tests-hote-root` | avec `sudo` : `linux/pmtu` et `linux/options-ip`, qui forgent des paquets, et `linux/tubes` en root. `make tests-hote` les lance de lui-même quand `sudo` ne demande pas de mot de passe, et dit sinon qu'il les saute |
| `make claude-p` | `claude -p bonjour`, deux fois : avec une fausse clé, jusqu'à la réponse de l'API, puis contre une fausse API que sert `outils/serveur-http`, dans une image à part, 240 secondes au plus ; les lignes attendues : `claude-p-attendu.txt` |
| `make tests-qemu` | les scénarios ci-dessous, dans QEMU, puis `make claude-p` |
| `make claude-bonjour` | la vraie réponse de Claude à « bonjour », avec le jeton d'un abonnement, que `make jeton` a rangé (voir « À savoir ») |
| `make suite` | télécharge et convertit seulement la suite de tests de WebAssembly |

`make test` montre le journal sans le juger. Pour le comparer aux lignes attendues, comme `verifier.sh`, ensuite, dans ce dossier :

```sh
LC_ALL=C awk -v etape=06k-terminal -f ../verifier-ordre.awk serial.log attendu.txt
```

`./verifier.sh`, à la racine du dépôt, construit et vérifie toutes les étapes, celle-ci comprise : elle compare le démarrage à `attendu.txt`, puis lance `make tests-hote` et `make tests-qemu`.

Les scénarios de `make tests-qemu` :

- la trace du noyau en pleine charge, et l'échantillonneur devant une charge connue (`make tests-trace` et `make tests-profil`, plus bas) ;
- un noyau qui déborde de sa pile doit être arrêté par la page de garde, et dire par quels appels il en est venu là ;
- un noyau gonflé au-delà de 1 Mio doit être lu en entier par le chargeur ;
- une image dont la place du BPB est abîmée, comme le fait le BIOS de certains PC sur une clé USB, doit démarrer pareil ;
- un seul processeur ; un secondaire qui tarde, qu'on abandonne, et que l'échantillonneur refuse alors de réveiller ; un TSC qui n'est pas accordé aux autres ; un NMI envoyé à tous pendant que `processeurs boucle` tourne, dont la panique doit montrer la suite des appels et les derniers événements de la trace ;
- sans tables ACPI, sans TSC constant (tout le démarrage à l'heure du HPET) ou sans HPET (le PM timer), le noyau doit s'en passer et le dire ;
- la carte réseau : derrière un pont PCI, sans MSI-X (le noyau la laisse éteinte), avec deux entrées MSI-X seulement, absente ;
- le réseau : sans serveur DHCP, le câble débranché puis rebranché, débranché avant le démarrage ;
- la limite des erreurs ICMP, et ce qui entre et sort par la carte (les sommes d'UDP, IGMP, les réponses de TCP sans socket, face à une machine que joue l'hôte), lus dans l'enregistrement de QEMU ;
- une archive de programmes de test (`linux/tests/`) : des fautes, des signaux, des programmes en parallèle, des lignes que le lanceur doit refuser ; le noyau continue après chacun, puis éteint QEMU. Trois fois, avec les processeurs `qemu64`, `max` et `EPYC` (un AMD). Les lignes attendues : `tests-attendu.txt`, et `tests-attendu-qemu64.txt`, `tests-attendu-max.txt` ou `tests-attendu-EPYC.txt` ;
- la même archive, sous un noyau à pointeurs de cadre et une pluie de NMI : les suites d'appels qu'il déroule par la table des piles doivent toutes être entières, et être celles que donnent ces pointeurs.

Les bibliothèques du réseau ont des essais au hasard, à graine fixe, qu'on peut allonger. Dans `inet/` :

```sh
SIMULATEUR_ESSAIS=2000 cargo test --release --test simulateur            # 200 par défaut
RECEPTION_ESSAIS=1000 cargo test --release --test reception_au_hasard    # 100 par défaut
```

La première fois, `make tests-hote` télécharge dans `suite/` la suite de tests de la spécification WebAssembly 2.0 et `wast2json`, qui la convertit (wabt 1.0.39, un binaire pour Linux x86_64) : deux versions figées, vérifiées par leur SHA-256. `make suite` ne fait que ce téléchargement ; `make clean` l'efface.

### Le Linux de référence

`make tests-hote` lance aussi nos programmes de test sur la machine : leurs codes d'erreur doivent être ceux du vrai Linux. Lequel compte : c'est 6.18.33. Quand la machine a un autre noyau, `verifier.sh` lance ces tests dans une machine virtuelle qui a celui-là et voit les mêmes fichiers. À la main, depuis la racine du dépôt :

```sh
outils/linux-de-reference.sh make -C 06k-terminal tests-hote
```

Le script télécharge ce noyau une fois, dans `~/.cache/claude-os` ; il demande `sudo` sans mot de passe, et va bien plus vite avec KVM. Le démarrage et `make tests-qemu`, eux, se font toujours sur la machine même.

## Observer

| Commande | Ce qu'elle fait |
|---|---|
| `make debug` | un démarrage sans écran, avec les exceptions et les redémarrages du processeur dans `qemu.log` |
| `make capture` | l'écran, en image, dans `ecran.png`, une fois `claude` terminé (demande `nc`) |
| `make gdb` | QEMU figé au démarrage, en attente de GDB sur le port 1234 (dans GDB : `target remote :1234`) |
| `make dump` | l'image octet par octet |
| `make panique` | la suite des appels d'une panique, avec les noms (voir « Lire une panique ») |
| `make tracer` | un programme lancé la trace allumée, et ce qu'il a fait faire au noyau, dans `releve/` (voir « Tracer ») |
| `make flamme` | où passe le temps du noyau pendant un programme, en une image, `releve/flamme.svg` (voir « Où passe le temps ») |
| `make trace` | `make tracer` pour les appels système de `claude --version`, puis ce qui les distingue de ceux qu'il fait sous Linux, relevés sur la machine par `strace` (leurs noms seulement) |
| `make mesure` | ce que coûtent un appel système, une faute de page et un aller-retour par tubes, compté en instructions (QEMU avec `-icount`) : le même nombre à chaque fois et sur toute machine (à 1 % près pour les tubes), là où un chronomètre varie de 10 % |
| `make tests-trace` | la trace du noyau en pleine charge, copiée machine arrêtée, quatre fois par démarrage : elle doit se tenir, et ne rien contenir de la mémoire des programmes ; `DEMARRAGES=20` pour vingt démarrages |
| `make tests-profil` | l'échantillonneur de `make flamme`, jugé par une charge dont on connaît d'avance le profil : juste à cinq points près ; et la même charge pesée par le tic de l'horloge, qui doit se tromper ; puis une panique voulue, l'échantillonneur battant encore |
| `make verrous` | le démarrage d'un noyau qui mesure, pour chaque endroit qui prend un verrou, le temps le plus long passé interruptions coupées ; l'affiche après chaque programme, avec les endroits les plus attendus par un autre processeur |
| `make verrous-claude-p` | les mêmes mesures pendant les deux lancements de `make claude-p` |
| `make duree` | le nombre de secondes laissé au démarrage ; avec `make qemu-disque` et `make qemu-options`, ce que `verifier.sh` demande à l'étape |

### Lire une panique

Une panique dit d'où elle vient : la suite des appels, du dernier au premier, à l'écran et sur le port série.

```
[noyau] PANIQUE : panicked at noyau/src/interruptions.rs:914:5:
exception 8 non geree
[appels] Noyau 9cfd2e80475f7f66, du dernier appel au premier :
[appels]  801d6869  8013501c  8023ddab  801935b4  80202a91  80102291 *8013f903
[appels]  8013f936  8013f936  8020052e  8020a18e  801023bd
[appels] Fin : 12 adresses, jusqu'a la racine.
```

Chaque nombre est une adresse du code, sans ses huit premiers chiffres, toujours `ffffffff`. Une étoile : cette instruction-là a été coupée, par une exception ou par une interruption. `make panique` y met les noms, d'après `serial.log` et le noyau qui vient d'être construit :

```
* 0xffffffff8013f903  noyau::deborder+0x15
  0xffffffff8013f936  noyau::deborder+0x48
```

`make panique JOURNAL=... ELF=...` pour un autre journal, ou un autre noyau ; `make tracer` le fait de lui-même. Le journal peut être ce qu'on a recopié de l'écran d'une machine sans port série. Si le noyau a changé depuis, son empreinte aussi, et la commande refuse plutôt que de donner des noms faux.

Un NMI que le noyau n'attend pas (le bouton d'un serveur figé, le moniteur de QEMU) est une panique aussi, et c'est souvent pour cela qu'on l'envoie. Sauf quand `/etc/trace` demande des piles, comme le fait `make flamme` : le noyau ne distingue plus celui-là des siens.

D'où viennent ces adresses : la table des piles, que `outils/table-des-piles` tire du noyau à chaque construction, dit pour chaque instruction où est l'adresse de retour. Si une construction s'arrête sur `table-des-piles : ... pas de table`, c'est qu'un morceau d'assembleur ne dit pas, ou dit mal, où est son cadre : le message donne l'endroit, et `noyau/src/interruptions.rs` montre comment l'écrire (les directives `.cfi_`).

### Tracer

La trace note ce que fait le noyau, événement par événement : les appels système, les bascules d'une tâche à l'autre et les réveils, les interruptions, les softirqs, les fautes de page, les verrous qu'on attend. Chaque processeur écrit dans un anneau à lui, en mémoire ; l'hôte arrête QEMU et le copie. Le noyau est le même que d'habitude, à l'octet près : c'est un fichier de l'archive, `/etc/trace`, qui allume la trace.

```sh
make tracer                                      # claude --version
make tracer LANCER='/bin/tubes'                  # un autre programme : une ligne de /etc/demarrage
make tracer SCRIPT=racine/etc/demarrage          # tout un fichier de lignes
make tracer LANCER='/bin/fils' FAMILLES='bascules reveils' BLOCS=1
```

Un essai demande une vingtaine de secondes, plus la durée du programme. Il laisse dans `releve/` :

| Fichier | Ce qu'on y lit |
|---|---|
| `tableau.txt` (affiché aussi) | par appel système : combien de fois, le temps total, la médiane, le 99e centile, le maximum ; sommeil compris |
| `appels.txt` | un appel par ligne, avec la tâche, le résultat et la durée : `strace -f -T`, sans les arguments |
| `chronologie.txt` | un événement par ligne, tous processeurs mêlés, dans l'ordre du temps |
| `perfetto.json` | la même chose en image, une piste par processeur et par tâche : à ouvrir dans [ui.perfetto.dev](https://ui.perfetto.dev), qui le lit dans le navigateur, sans l'envoyer |
| `bilan.txt` | si la trace se tient (les tâches se suivent, les interruptions s'emboîtent…), et ce qui y manque |
| `journal.log` | le port série |

`FAMILLES` choisit ce qu'on note : `toutes`, ou une liste parmi `appels bascules reveils interruptions softirqs fautes verrous`. `BLOCS` donne la taille de chaque anneau, 1, 2 ou 4 blocs de 131 072 événements. Un anneau plein écrase ses plus anciens événements, ou s'arrête avec `PLEIN=s-arreter` ; dans les deux cas, les rendus disent combien sont perdus. `trace/src/reglages.rs` décrit le fichier `/etc/trace` que cela écrit.

Si le noyau panique, la trace s'arrête là, et `make tracer` la rend de même : ce qui a précédé est à la fin de `chronologie.txt`. Si rien ne finit, il la copie au bout de `DUREE` secondes (210, ou `make tracer DUREE=30`).

Pour relire la copie autrement, une seule tâche par exemple, `outils/trace-hote` seul dit ses commandes et ses options :

```sh
outils/trace-hote/target/release/trace-hote chronologie releve/copie --appels releve/appels-systeme --tache tubes
```

À la main, sur une autre machine : mettre `/etc/trace` dans son archive (même vide, il allume tout), donner à QEMU un moniteur (`-monitor unix:SOCKET,server,nowait`), puis `outils/copier-trace SOCKET NOYAU DOSSIER`.

**Ce que la trace ne note jamais** : les arguments d'un appel, un chemin, un octet de la mémoire d'un programme. Un numéro d'appel, une durée et un résultat ne portent pas de secret ; `make tests-trace` vérifie qu'une marque laissée partout par un programme n'y est nulle part. Le seul texte qu'un programme y met est le nom de ses fils. Et `make claude-bonjour`, là où est le jeton, refuse une archive qui l'allumerait.

### Où passe le temps

```sh
make flamme                                      # claude --version
make flamme LANCER='/bin/tubes'                  # un autre programme, comme make tracer
```

499 fois par seconde, chaque processeur note ce qu'il est en train de faire, et la suite des appels qui l'y a mené. `releve/flamme.svg`, à ouvrir dans un navigateur, empile ces suites : la tâche en bas, puis chaque fonction sur celle qui l'appelle.

- **La largeur d'une case est une part du temps.** On cherche les cases larges qui n'ont rien au-dessus d'elles : le temps passe là. La souris donne le nom entier et le compte.
- De gauche à droite, c'est l'ordre de l'alphabet, pas celui du temps.
- Le repos n'est pas dessiné. Ce qu'un programme fait chez lui n'est qu'une case, « programme (anneau 3) ».
- Une case `talon_14` sans rien au-dessus : le processeur livrait une faute de page. Il ne se laisse pas couper pendant ce temps, et le NMI tombe juste après, sur la première instruction du noyau. Il en va de même des autres `talon_`.

`releve/plie.txt` est le même profil en texte, une suite d'appels par ligne et son compte : pour `grep`, pour `diff` entre deux noyaux, ou pour [speedscope.app](https://www.speedscope.app). `PILES=1999` prend plus de piles, pour un programme très court (de 19 à 10 000 par seconde) ; `MARQUES='--marquer vfs=vfs::'` colore des fonctions, et donne leur part.

Ces parts sont-elles justes ? Rien, dans une image, ne le dirait : `make tests-profil` le vérifie, sur une charge dont on connaît la réponse. Les durées, elles, sont allongées : sous QEMU, prendre les piles ralentit d'un dixième un processeur occupé. Pour mesurer un temps, `make tracer` ou `make mesure`.

## Les fichiers

- `noyau/src/processeur.rs` : la zone de chaque processeur ; `noyau/src/gdt.rs`, `interruptions.rs` et `appel_systeme.rs` : `swapgs`, et les piles d'interruption ;
- `noyau/src/trampoline.rs`, `smp.rs` et `tsc.rs` : le démarrage des secondaires, les interruptions entre processeurs, l'accord des TSC ;
- `noyau/src/verrou.rs` et `attente.rs` : les verrous qui tournent, ceux qui dorment, et leurs mesures ;
- `noyau/src/ordonnanceur.rs` et `tache.rs` : une file des prêtes par processeur, et la bascule ;
- `noyau/src/espace_utilisateur.rs` et `vmalloc.rs` : le vidage des TLB, pour les programmes et pour le noyau ;
- `linux/processeurs.c` : ce qu'un programme voit des processeurs, sous Linux comme chez nous ; `linux/fautes.c` : la mémoire disputée par des fils ;
- `noyau/src/traceur.rs` : la trace, du côté du noyau ; `trace/` : son format, commun au noyau et à l'hôte ; `outils/trace-hote/` : ce qui la lit ; `outils/copier-trace` : ce qui la copie, par le moniteur de QEMU ;
- `outils/table-des-piles/` : la table des piles, tirée de l'ELF du noyau ; `trace/src/derouleur.rs` : comment on la suit ; `noyau/src/derouler.rs` : la suite des appels d'une panique ;
- `noyau/src/echantillonneur.rs` : le NMI qui prend la pile de chaque processeur ; `noyau/src/essai_profil.rs` : la charge connue qui le juge ;
- `racine/etc/demarrage-nmi`, `demarrage-trace` et `demarrage-mesure` : ce que lancent ces images ; `linux/mesure.c` : les trois chemins que mesure la dernière ;
- le reste vient de 6j et des étapes d'avant ;
- `attendu.txt` : les lignes que le démarrage doit écrire, dans l'ordre.

## À savoir

**`make claude-bonjour` et le jeton.** Cette commande demande un abonnement à Claude, et fait une requête à l'API à chaque lancement ; la CI ne la lance jamais. `claude setup-token` donne un jeton ; `make jeton`, dans un terminal, le range hors du dépôt, dans un fichier lisible par vous seul (la variable `JETON` du Makefile dit où). Ce fichier ne se lit pas, ne s'affiche pas et ne se copie pas : seul `make claude-bonjour` s'en sert.

**La version de QEMU compte.** Le paquet d'Ubuntu 24.04 (8.2.2) n'oublie pas toujours le code qu'un programme vient de modifier, ce qui fait planter `claude` de temps en temps ; `linux/autocode` le voit à chaque démarrage, et le dit. Un script compile la version 8.2.10, celle de nos vérifications, en quelques minutes. Depuis la racine du dépôt :

```sh
sh outils/construire-qemu.sh "$HOME/qemu"
export PATH="$HOME/qemu/bin:$PATH"
```

Les paquets que demande cette compilation sont dans `.github/workflows/qemu.yml`.

**Le démarrage demande Internet** : `passerelle` cherche `api.anthropic.com` par le DNS de QEMU, qui relaie celui de la machine, et `make claude-p` se connecte à l'API avec une fausse clé, qu'elle refuse. Sans Internet, leurs lignes manquent, et cela ne dit rien du noyau.

**Le chemin du dépôt** ne doit avoir ni espace ni virgule : QEMU lance `outils/serveur-http` par son chemin, écrit dans une de ses options.

**Les règles du noyau** sont vérifiées avant chaque construction : aucune allocation qui panique (`noyau/clippy.toml`) et un commentaire `SAFETY:` devant chaque bloc `unsafe` (`noyau/Cargo.toml`). Une règle enfreinte arrête `make`. `unsafe` n'est permis qu'aux modules nommés dans `noyau/src/main.rs`.

**Le binaire de `claude`** vient du paquet npm officiel, à une version figée. Il est téléchargé dans `~/.cache/claude-os`, et son SHA-256 est revérifié à chaque construction. Sa licence (« All rights reserved ») ne permet pas de le redistribuer : ni lui, ni les images qui le contiennent (`boot.bin`, `claude-p.bin`, `tracer.bin`, `test-verrous.bin`, `test-verrous-claude-p.bin`) ne se commitent ni ne se publient.

**Jamais de trace `strace` de `claude` gardée ou montrée** : elle pourrait contenir un jeton. `make trace` le lance sur la machine sans environnement, dans un dossier personnel vide, et n'en garde que les noms des appels. La trace de notre noyau, elle, n'a jamais d'arguments (voir « Tracer »).

**La glibc de l'image** ne vient pas de la machine : c'est celle de la chaîne C (voir « La même image partout »), contre laquelle nos programmes sont liés. Le Makefile la copie dans `glibc/` et y fabrique le `ld.so.cache` ; ce dossier n'est jamais commité.

**Une machine chargée fausse les tests** : le démarrage et plusieurs programmes mesurent des durées. Le délai laissé au démarrage est d'environ deux fois le temps mesuré ; ne rien construire pendant une vérification. Chaque QEMU occupe jusqu'à quatre cœurs.

## La même image partout

Un commit donne une seule image, où qu'on la construise :

- le noyau et ses bibliothèques sont un espace de travail cargo (`Cargo.toml` à la racine de l'étape) : le dossier du dépôt n'entre pas dans le noyau. La version de Rust est figée par `rust-toolchain.toml` ;
- les programmes en C et en assembleur, et le chargeur, sont construits par une chaîne figée (`CHAINE_C` dans le `Makefile`), que `make` installe la première fois dans `~/.cache/claude-os` : 24 paquets d'Ubuntu, 50 Mo à télécharger, vérifiés par leur empreinte (`outils/chaine-c.sh`). Il y faut `curl`, `dpkg-deb`, et une glibc 2.38 ou plus ; `make linux/construits/.chaine` ne fait que cette installation, avant de travailler sans réseau ;
- la glibc partagée de l'image vient de la même chaîne.
