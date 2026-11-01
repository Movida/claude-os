# Étape 6g : le réseau, jusqu'au DNS

Le noyau trouve la carte réseau de QEMU sur le bus PCI, la pilote (virtio-net), se configure par DHCP, et parle IPv4, ARP, ICMP et UDP. `claude -p bonjour` trouve l'adresse de l'API par le DNS, puis la connexion lui est refusée : il n'y a pas encore de TCP. Le récit est dans [`historique/06g.md`](../historique/06g.md), le plan et les relectures dans [`plans/06g-reseau/`](../plans/06g-reseau/).

## Ce qu'il faut

- `qemu-system-x86_64`, `make` et `bash` ;
- `curl` et `dpkg-deb`, et Internet la première fois : `make` télécharge la chaîne C de l'étape, qui apporte `gcc`, les binutils, `nasm` et la glibc (voir « La même image partout ») ;
- `gcc` et `libc6-dev`, pour ce qui se compile pour la machine elle-même : `cargo` s'en sert pour les tests sur l'hôte ;
- Rust par `rustup` : la version est figée dans `noyau/rust-toolchain.toml`, et installée à la première commande `cargo` ;
- de la place : `claude` pèse 291 Mo, dans le cache et dans chaque image qui le contient ;
- Internet, chaque fois : `make` télécharge aussi `claude` la première, et le démarrage lui-même cherche une adresse par le DNS (voir « À savoir ») ;
- pour `make tests-hote` : un Linux x86_64, avec sa glibc partagée (paquet `libc6`) ;
- `nc` (paquet `netcat-openbsd`) pour `make tests-qemu` et `make capture`, `strace` pour `make trace`, GDB pour `make gdb`.

## Construire et démarrer

| Commande | Ce qu'elle fait |
|---|---|
| `make` | compile le noyau et les programmes, fabrique l'archive `programmes.cpio`, assemble le chargeur, et colle le tout dans `boot.bin` |
| `make run` | démarre dans QEMU, avec une fenêtre ; le port série s'affiche dans le terminal |
| `make texte` | démarre avec l'écran dans le terminal, pour une machine sans fenêtre (quitter : Échap, puis 2, puis `quit`) ; le port série va dans `serial.log` |
| `make clean` | efface les images, les archives, les journaux, les programmes, la suite de tests et les compilations |

Ce que lance le noyau, dans l'ordre et avec ses arguments, est dans `racine/etc/demarrage` : une commande par ligne, dans un sous-ensemble strict de la syntaxe de `sh` (`formats/src/commande.rs`) ; `&` lance un programme sans l'attendre, `wait` attend ceux qui restent. Pour ajouter un programme : une ligne dans `archive.txt`, une dans `racine/etc/demarrage`, et sa construction dans le Makefile (une règle, et une dépendance de `programmes.cpio`). `claude --version` y vient en dernier : ce qui précède a déjà dit si le noyau va bien.

La machine de l'étape a un processeur Nehalem (`claude` demande SSE4.2 et POPCNT), 2 Gio de mémoire, un disque virtio (le BIOS de QEMU lit l'archive en 4 secondes, contre 74 sur un disque IDE) et une carte virtio-net sur le réseau « utilisateur » de QEMU : 10.0.2.0/24, la passerelle 10.0.2.2, son DNS 10.0.2.3. Les commandes du Makefile la donnent d'elles-mêmes.

## Tester

| Commande | Ce qu'elle fait |
|---|---|
| `make test` | démarre 60 secondes sans écran, puis affiche `serial.log` |
| `make tests-hote` | sur la machine hôte : les bibliothèques `formats/` (qui lit aussi le vrai `claude`, sans l'exécuter), `zones/`, `fichiers/` et `inet/`, la suite officielle de WebAssembly, puis `linux/memoire`, `claude-version`, `temps`, `fichiers`, `segments`, `verrous`, `dynamique`, `signaux`, `systeme`, `evenements`, `proc`, `clone`, `fils`, `courses`, `ajout`, `pidfd`, `gestionnaires`, `reprise`, `suspendre`, `attente`, `tubes`, `minuteurs`, `reseau`, `dns`, `snmp` et `udp-segment` sous le vrai Linux |
| `make claude-p` | `claude -p bonjour`, avec une fausse clé, jusqu'à la connexion refusée, dans une image à part, 240 secondes au plus ; les lignes attendues : `claude-p-attendu.txt` |
| `make tests-qemu` | les scénarios ci-dessous, dans QEMU, puis `make claude-p` |
| `make suite` | télécharge et convertit seulement la suite de tests de WebAssembly |

`make test` montre le journal sans le juger. Pour le comparer aux lignes attendues, comme `verifier.sh`, ensuite, dans ce dossier :

```sh
LC_ALL=C awk -v etape=06g-reseau -f ../verifier-ordre.awk serial.log attendu.txt
```

`./verifier.sh`, à la racine du dépôt, construit et vérifie toutes les étapes, celle-ci comprise : elle compare le démarrage à `attendu.txt`, puis lance `make tests-hote` et `make tests-qemu`.

Les scénarios de `make tests-qemu` :

- un noyau qui déborde de sa pile doit être arrêté par la page de garde, et le dire ;
- un noyau gonflé au-delà de 1 Mio doit être lu en entier par le chargeur ;
- sans tables ACPI, sans TSC constant (tout le démarrage à l'heure du HPET) ou sans HPET (le PM timer), le noyau doit s'en passer et le dire ;
- la carte réseau : derrière un pont PCI, sans MSI-X (le noyau la laisse éteinte), avec deux entrées MSI-X seulement, absente ;
- le réseau : sans serveur DHCP, le câble débranché puis rebranché, débranché avant le démarrage ;
- la limite des erreurs ICMP, et ce qui entre et sort par la carte (les sommes d'UDP, IGMP, les segments d'`UDP_SEGMENT`), lus dans l'enregistrement de QEMU ;
- une archive de programmes de test (`linux/tests/`) : des fautes, des signaux, des programmes en parallèle, une adresse qui ne répond pas ; le noyau continue après chacun, puis éteint QEMU. Trois fois, avec les processeurs `qemu64`, `max` et `EPYC` (un AMD). Les lignes attendues : `tests-attendu.txt`, et `tests-attendu-qemu64.txt`, `tests-attendu-max.txt` ou `tests-attendu-EPYC.txt`.

La première fois, `make tests-hote` télécharge dans `suite/` la suite de tests de la spécification WebAssembly 2.0 et `wast2json`, qui la convertit (wabt 1.0.39, un binaire pour Linux x86_64) : deux versions figées, vérifiées par leur SHA-256. `make suite` ne fait que ce téléchargement ; `make clean` l'efface.

### Le Linux de référence

`make tests-hote` lance aussi nos programmes de test sur la machine : leurs codes d'erreur doivent être ceux du vrai Linux. Lequel compte : c'est 6.18.33. Quand la machine a un autre noyau, `verifier.sh` lance ces tests dans une machine virtuelle qui a celui-là et voit les mêmes fichiers. À la main, depuis la racine du dépôt :

```sh
outils/linux-de-reference.sh make -C 06g-reseau tests-hote
```

Le script télécharge ce noyau une fois, dans `~/.cache/claude-os` ; il demande `sudo` sans mot de passe, et va bien plus vite avec KVM. Le démarrage et `make tests-qemu`, eux, se font toujours sur la machine même.

## Observer

| Commande | Ce qu'elle fait |
|---|---|
| `make debug` | un démarrage sans écran, avec les exceptions et les redémarrages du processeur dans `qemu.log` |
| `make capture` | l'écran, en image, dans `ecran.png`, une fois `claude` terminé (demande `nc`) |
| `make gdb` | QEMU figé au démarrage, en attente de GDB sur le port 1234 (dans GDB : `target remote :1234`) |
| `make dump` | l'image octet par octet |
| `make trace` | les appels système de `claude --version` dans notre noyau, puis leurs noms seulement sous Linux, par `strace` |
| `make duree` | le nombre de secondes laissé au démarrage ; avec `make qemu-disque` et `make qemu-options`, ce que `verifier.sh` demande à l'étape |

## Les fichiers

- `noyau/src/pci.rs`, `msix.rs`, `irq.rs`, `virtio.rs` et `virtqueue.rs` : le bus, les interruptions de la carte, virtio et ses files ;
- `noyau/src/reseau/` : la carte, la tâche du réseau, les interfaces, les protocoles et les sockets ; `noyau/src/appels_reseau.rs` : leurs appels système ;
- `inet/` : les règles de la pile (les routes, les voisins, le DHCP, les ports, la multidiffusion), une bibliothèque sans `unsafe`, testée à l'horloge simulée ;
- `formats/src/pci.rs` et `formats/src/reseau/` : la lecture et l'écriture des en-têtes ;
- `linux/reseau.c`, `dns.c`, `snmp.c` et `udp-segment.c` : ce que nos sockets doivent répondre, sous Linux comme chez nous ; `linux/passerelle.c` : le réseau de QEMU, dans notre noyau seulement ;
- `outils/erreurs-icmp.awk`, `igmp.awk` et `udp.awk` : la lecture des enregistrements de QEMU ;
- le reste vient de 6f et des étapes d'avant ;
- `attendu.txt` : les lignes que le démarrage doit écrire, dans l'ordre.

## À savoir

**Le démarrage demande Internet** : `passerelle`, puis `make claude-p`, cherchent `api.anthropic.com` par le DNS de QEMU, qui relaie celui de la machine. Sans lui, leurs lignes manquent, et cela ne dit rien du noyau.

**Le binaire de `claude`** vient du paquet npm officiel, à une version figée. Il est téléchargé dans `~/.cache/claude-os`, et son SHA-256 est revérifié à chaque construction. Sa licence (« All rights reserved ») ne permet pas de le redistribuer : ni lui, ni les images qui le contiennent (`boot.bin`, `claude-p.bin`, `test-trace.bin`) ne se commitent ni ne se publient.

**Jamais de trace de `claude` gardée ou montrée** : elle pourrait contenir un jeton. `make trace` le lance sur la machine sans environnement, dans un dossier personnel vide, et n'en garde que les noms des appels.

**La glibc de l'image** ne vient pas de la machine : c'est celle de la chaîne C (voir « La même image partout »), contre laquelle nos programmes sont liés. Le Makefile la copie dans `glibc/` et y fabrique le `ld.so.cache` ; ce dossier n'est jamais commité.

**« memoire rendue : ECHEC » après `claude -p`** n'est pas une fuite : il laisse dans son dossier personnel des fichiers que le système de fichiers en mémoire garde. `/bin/arbre`, juste après, les montre.

**Une machine chargée fausse les tests** : le démarrage et plusieurs programmes mesurent des durées. Le délai laissé au démarrage est d'environ deux fois le temps mesuré ; ne rien construire pendant une vérification.

## La même image partout

Un commit donne une seule image, où qu'on la construise :

- le noyau et ses bibliothèques sont un espace de travail cargo (`Cargo.toml` à la racine de l'étape) : le dossier du dépôt n'entre pas dans le noyau. La version de Rust est figée par `rust-toolchain.toml` ;
- les programmes en C et en assembleur, et le chargeur, sont construits par une chaîne figée (`CHAINE_C` dans le `Makefile`), que `make` installe la première fois dans `~/.cache/claude-os` : 24 paquets d'Ubuntu, 50 Mo à télécharger, vérifiés par leur empreinte (`outils/chaine-c.sh`). Il y faut `curl`, `dpkg-deb`, et une glibc 2.38 ou plus ; `make linux/construits/.chaine` ne fait que cette installation, avant de travailler sans réseau ;
- la glibc partagée de l'image vient de la même chaîne.
