# Relecture globale : le projet face à ses volontés de départ

> Le rapport, tel qu'il a servi, avec les lettres d'alors (6j y est le terminal, 6k les processus, 6l le disque, 6m le durcissement). Ce qui en a été décidé et fait est dans `historique/relecture-globale.md`.

Écrit le 2 novembre 2026, en lecture seule, contre le tag `etape-06g` (148 commits, étapes 1 à 6g), `CLAUDE.md`, `HISTORIQUE.md`, `README.md`, les instructions du projet et `etape-06/plan.md`. Le code relu est surtout celui de `06g-reseau/` (le noyau courant), l'historique par `git log`. Aucun commit : chaque correction viendra plus tard, en commit « Reste de 6x ».

Ce qui a été lancé ici : `cargo test` des bibliothèques `zones`, `fichiers`, `inet`, `formats` (tout passe, sauf `formats/tests/elf_reels`, qui demande d'abord `make tests-hote` et le dit : c'est voulu). **QEMU n'est pas installé sur la machine où elle a été faite** : rien n'a été démarré, les constats sur `verifier.sh` viennent de la lecture du code et des fichiers attendus.

## En une minute

Le projet tient très bien ses promesses de fond : **aucune crate externe** (aucun `source =` dans les `Cargo.lock`, uniquement nos bibliothèques par chemin), un chargeur entièrement maison, des bibliothèques en `#![forbid(unsafe_code)]`, et des choix presque tous calqués sur Linux, avec les options écartées écrites en commentaire (EEVDF, VMAP_STACK, buddy, files d'attente, `seq_file`, `ipconfig.c`…). Les défauts sont ailleurs :

1. **Des tests du démarrage qui ne peuvent pas échouer** : `verifier.sh` ne cherche ni « ECHEC » ni « PANIQUE » dans le journal du démarrage, et l'auto-test de l'espace utilisateur (copies protégées, SMAP, refus) n'a aucune ligne attendue à lui. *À corriger avant les commits TCP.*
2. **Le multiprocesseur n'est nulle part dans la feuille de route**, alors que 28 commentaires dans 13 fichiers s'appuient sur « un seul processeur ». Plus on attend, plus il y a de code à reprendre.
3. **La règle écrite sur `unsafe` est fausse** (CLAUDE.md : « cantonné aux quelques fonctions qui touchent le matériel »). La pratique est bonne, la règle ne l'est plus : il faut la réécrire, et la faire vérifier par le compilateur.
4. **Les allocations qui paniquent** : environ 70 appels infaillibles restent dans le noyau, au moment où TCP ouvre la machine au dehors.
5. **La documentation dérive** : `README.md` s'arrête à 6d, « Reste à faire » compte 41 points dont 25 sans étape prévue, et quelques commentaires parlent au futur de ce qui existe.

## Priorité 1 : avant ou pendant 6h

### 1.1 Des tests du démarrage qui ne mordent pas

**Le constat.** `verifier.sh` cherche chaque ligne de `attendu.txt` *n'importe où* dans `serial.log` (`grep -qF`). Il ne vérifie jamais l'absence d'un échec. Or le noyau affiche ses auto-tests sous la forme « … : ok » ou « … : ECHEC ». Deux résultats précis passent donc à travers :

- `noyau/src/main.rs:562`, « Espace d'un programme : page … ; memoire rendue : ok/ECHEC », qui résume cinq vérifications (copie protégée, hors des bornes, page absente, SMAP, mémoire rendue). **Aucune ligne de `attendu.txt` ne commence par « Espace d'un programme ».** La seule qui pourrait la viser, la ligne 46 (« memoire rendue : ok. » toute seule), se trouve aussi dans 33 autres lignes attendues : elle est toujours satisfaite.
- `main.rs:516`, « Pages allouees : … ; prise deux fois, rendue au second lacher : ok/ECHEC ; rendues et recollees : ok/ECHEC ». Seul le second résultat est attendu (ligne 27), et ce même morceau se trouve aussi dans la ligne de la mémoire des programmes.

`make tests-qemu` cherche bien « ECHEC » dans son journal depuis 6e, mais pas `verifier.sh` pour le démarrage normal.

**Pourquoi c'est important.** Un test qui ne peut pas échouer coûte le temps de l'écrire et donne une fausse assurance. Ici, c'est justement la frontière entre le noyau et les programmes (SMAP, copies), celle que TCP va solliciter depuis le réseau.

**La correction proposée** (un commit « Outillage ») : dans `verifier.sh`, après la comparaison, échouer sur `grep -nE 'ECHEC|PANIQUE' serial.log` pour chaque étape. C'est la règle déjà appliquée par `tests-qemu`, étendue à tout le monde. Puis remplacer la ligne 46 par un morceau propre à l'auto-test (par exemple « (copie protegee), relue par le cadre »). À vérifier au passage : qu'aucune étape ancienne n'affiche « ECHEC » exprès au démarrage.

**Moins grave, au même endroit :**

- L'**ordre** des lignes n'est pas vérifié. Une ligne attendue peut être satisfaite par un autre programme, plus loin. La ligne 88 (« Bonjour depuis un programme C, argv[0]=/bin/bonjour-c ») est aussi contenue dans celles de `-pie` et `-dynamique`. Les lignes 91 et 92 couvrent ce cas, donc rien n'est perdu, mais le principe reste fragile.
- Certains morceaux attendus sont très courts (« [noyau] TSC : », « Kio (SIGKILL) »). Ils prouvent seulement que la ligne existe.
- `make claude-p` ne contrôle pas « memoire rendue » (c'est écrit et justifié dans le Makefile). Une meilleure version, plus tard : faire lister par `arbre` les fichiers que `claude` laisse dans HOME, et vérifier que l'écart de mémoire correspond exactement à ces fichiers.
- Le test « lignes » ne prouve pas le verrou de la console sous TCG. C'est connu et noté dans « Reste à faire ».

**Pour aller plus loin (apprendre).** Le *mutation testing* répond à la question « mes tests mordent-ils ? » : il modifie le code (un `<` qui devient `<=`, un `return` supprimé) et regarde si un test échoue. `cargo mutants` le fait pour les bibliothèques testées sur l'hôte (`zones`, `fichiers`, `inet`, `formats`). C'est un outil de l'hôte, comme `wast2json`, pas une crate du noyau, donc la règle du plus bas niveau reste respectée. Les modules qui survivent à beaucoup de mutations sont ceux dont les tests ne vérifient pas assez.

### 1.2 Les allocations qui paniquent, face au réseau

**Le constat.** Le noyau compte environ 85 appels faillibles (`try_reserve`, `try_with_capacity`…) contre environ 70 appels infaillibles (`Box::new`, `Arc::new`, `vec!`, `.push`, `.to_vec`, `.collect`, hors commentaires). « Reste à faire » cite déjà ce point (« Allocations faillibles »), mais sans étape prévue. Le plan de 6h le traite pour la socket fille d'une écoute, ce qui est très bien. Le reste du noyau n'est pas encore à ce niveau.

**Pourquoi maintenant.** Jusqu'en 6g, seuls nos programmes pouvaient pousser le noyau à allouer. Avec TCP, un client du dehors le peut aussi. Rust pour Linux interdit les allocations infaillibles pour cette raison.

**La meilleure option, et celles qui sont écartées.**
- *Retenue* : un fichier `noyau/clippy.toml` avec `disallowed-methods` (`Box::new`, `Vec::push`, `Arc::new`…), et `cargo clippy -- -D warnings` dans `make` et la CI. Chaque exception (au démarrage, quand une panique est acceptable) porte un `#[allow]` justifié. Le compilateur stable suffit, et la règle devient vérifiée au lieu d'être seulement écrite.
- *Écartée* : compiler `alloc` avec `no_global_oom_handling`, ce que faisait Rust pour Linux. Cela demande `-Z build-std` et donc un compilateur *nightly*, contraire au Rust figé de `rust-toolchain.toml`.
- *Écartée* : un passage manuel sans outil. Il se relâcherait au premier oubli.

### 1.3 Le verrou du processus coupe les interruptions

« Reste à faire » le note, sans étape prévue. Deux commentaires sont devenus faux : `noyau/src/linux.rs:578` (« Avec l'ordonnanceur, ce verrou deviendra un verrou qui dort ») et `linux.rs:801` (« le mmap_lock qui dort, avec l'ordonnanceur, y remédiera »). L'ordonnanceur existe depuis 6e, et le verrou coupe toujours les interruptions.

Avec TCP, les tics perdus pendant un gros `munmap` retardent les minuteries de retransmission, et `claude` en fait de gros (Bun rend 54 Mio de `.bun` par `madvise`). L'heure reste juste, puisqu'elle vient du TSC : c'est la granularité de l'ordonnancement et des minuteries qui en souffre. **Proposition :** l'inscrire en 6i (le jalon où `claude -p` parle vraiment au réseau), corriger les deux commentaires dès maintenant, et le surveiller pendant les mesures de 6h.

## Priorité 2 : la cohérence avec les volontés de départ

### 2.1 Le multiprocesseur : la grande absence de la feuille de route

**Le constat.** `etape-06/plan.md` dit : « Hors de l'étape 6, voulu : un seul processeur ». Mais `CLAUDE.md` ne le reprend nulle part : la section « Plus tard » ne cite que l'UEFI. Pendant ce temps, le noyau accumule des hypothèses : 28 mentions de « seul processeur » ou « multiprocesseur » dans 13 fichiers (`verrou.rs`, `ordonnanceur.rs`, `attente.rs`, `tache.rs`, `vfs.rs`, `gdt.rs`, `appel_systeme.rs`, `horloge.rs`, `irq.rs`, `apic.rs`, `acpi.rs`, `procfs.rs`, `linux.rs`). Certaines sont structurantes :
- le `Verrou` unique, qui coupe les interruptions, sert d'exclusion. Sur un seul processeur, un verrou déjà pris *est* un interblocage, d'où la panique ;
- la préemption suppose que « interruptions actives » veut dire « aucun verrou tenu » ;
- le compteur `TENUS` est global, pas par processeur ;
- pas de `swapgs` ni de zone par processeur ;
- deux ordres de verrous coexistent, « sans danger sur un seul processeur » (vfs.rs).

**Rejugé contre Linux.** Linux est passé au multiprocesseur en 2.0 (1996) avec un « grand verrou » (BKL), et il lui a fallu quinze ans pour s'en défaire (2011). La leçon : plus on écrit de code en supposant un seul processeur, plus il coûte cher de revenir en arrière. 6j (terminal), 6k (fork, exec, shell) et 6l (disque) vont ajouter beaucoup de code synchronisé.

**Proposition (décision de David).** Inscrire le multiprocesseur comme sous-étape à part entière : démarrage des processeurs secondaires par INIT-SIPI-SIPI, zone par processeur avec `swapgs`, verrous qui attendent vraiment, IPI de vidage du TLB, ordonnanceur par processeur. Je recommande de la placer **juste après 6i**, une fois la première réponse de Claude obtenue et avant le terminal et `fork`. Dès 6h, chaque nouvelle hypothèse « un seul processeur » devrait porter un marqueur uniforme, par exemple `// UNIPROCESSEUR : …`, pour qu'un simple `grep` en donne la liste le jour venu. Les 28 mentions actuelles pourraient être converties dans le même commit.

### 2.2 `unsafe` : la pratique est bonne, la règle écrite est fausse

**Les mesures.** 44 fichiers du noyau contiennent le mot « unsafe ». En vrais blocs, fonctions et `impl`, hors commentaires, on en compte 240, dont 229 précédés d'un commentaire `SAFETY`. Les 11 restants sont des cas évidents (`port.rs`, documenté au-dessus de la fonction, `unsafe impl Send`, `GlobalAlloc`). Les fichiers d'appels système (`appels_fichiers.rs`, `appels_reseau.rs`, `signaux.rs`, `wasi.rs`) n'en ont **aucun**. Les bibliothèques `formats`, `zones`, `fichiers` et `inet` sont en `#![forbid(unsafe_code)]`. `wasm` n'a aucun `unsafe` non plus, mais ne l'interdit pas : il lui manque cette ligne. Hors commentaires, ces 240 `unsafe` se rangent en cinq familles :

| Famille | Fichiers | Chez Linux (Rust) |
|---|---|---|
| Matériel : ports, MMIO, `asm!`, MSR, CR | port, pic, apic, ioapic, msix, pci, virtio, virtqueue, virtio_net, serie, vga, clavier, cpu, tsc, horloge, gdt, interruptions, sse, aleatoire, acpi, demarrage | les abstractions de `kernel::io` |
| Mémoire physique par la projection directe | pagination, pages, cadres, tas, espace_utilisateur, **tube, vfs, programmes** | `kernel::page` |
| Copies vers et depuis l'anneau 3 | copie_utilisateur, vfs | `kernel::uaccess` |
| Synchronisation, listes intrusives | verrou, attente, **epoll, sondage**, ordonnanceur | `kernel::sync`, `wait_queue` |
| Bascule de contexte | tache | (en C chez Linux) |

**Le verdict.** L'esprit de la volonté de départ est tenu : `unsafe` est cantonné aux abstractions de bas niveau, et la logique (les appels système) n'en contient pas. Mais la phrase de `CLAUDE.md` et la section 9 de `HISTORIQUE.md` (« `unsafe` localisé au matériel ») ne décrivent plus la réalité. Les familles 2 à 5 sont inévitables dans un noyau. Rust pour Linux a les mêmes, dans sa crate `kernel`.

**Les propositions, de la plus utile à la plus fine :**
1. **Réécrire la règle** (CLAUDE.md, HISTORIQUE §9) : « `unsafe` cantonné aux modules d'abstraction de bas niveau (matériel, mémoire physique, copies utilisateur, synchronisation, bascule), chaque bloc justifié par un commentaire SAFETY ; les bibliothèques et la logique des appels système n'en ont pas ».
2. **La faire vérifier par le compilateur** : `#![deny(unsafe_code)]` en tête de `main.rs`, et `#[allow(unsafe_code)] mod port;`, et ainsi de suite, uniquement pour les modules autorisés. La liste des modules qui ont droit à `unsafe` devient alors lisible en un coup d'œil dans `main.rs`, et un `unsafe` glissé ailleurs ne compile plus. Ajouter aussi le lint `clippy::undocumented_unsafe_blocks`, qui exige le commentaire SAFETY (lié à 1.2 : le même `cargo clippy`).
3. **Regrouper ce qui déborde** (les fichiers en gras du tableau) :
   - `tube.rs:126`, `programmes.rs:114` et `vfs.rs:68-92` construisent chacun leur tranche d'octets sur un cadre (`from_raw_parts`). Une seule fonction de `cadres.rs` ou `espace.rs` (« les octets d'un cadre qu'on possède ») les remplacerait ;
   - `epoll.rs` et `sondage.rs` manipulent les entrées intrusives d'`attente.rs` (`preparer_rappel`, `Pin::new_unchecked`). Une API sûre dans `attente.rs` (une entrée de rappel qui se retire d'elle-même quand on la lâche) garderait l'`unsafe` dans `attente.rs` seul ;
   - `linux.rs:1555-1563` (`stmxcsr`) irait dans `sse.rs` ou `cpu.rs`.

   Cinq fichiers sortiraient de la liste (tube, programmes, epoll, sondage, linux), et ceux qui restent seraient tous des modules d'abstraction.

### 2.3 WebAssembly, « format natif », sans étape après la 4

Le constat n'est pas un défaut, mais un écart qui grandit et mérite une décision. Depuis l'étape 4, tout l'effort va vers la compatibilité Linux, ce qui est logique puisque `claude` l'exige. Côté Wasm, il y a 20 fonctions WASI (dans `wasi.rs`, 1042 lignes), deux programmes (`bonjour`, `lecteur`), un interpréteur et des flottants en arithmétique entière. « Reste à faire » évoque « une fois le code compilé » (4 Gio d'adresses et des pages de garde, comme wasmtime), mais **aucune étape ne le prévoit**. Le plan de 6h ajoute les sockets à WASI : c'est bien, cela garde la voie vivante.

**Proposition :** une ligne « Wasm » dans la section « Plus tard » de la feuille de route : un compilateur Wasm vers x86_64 dans le noyau (c'est ce qui fait la force de Nebulet : du code compilé en anneau 0, isolé par les pages de garde), puis les flottants matériels. Depuis 6e, chaque tâche a son état XSAVE, donc une section « FPU du noyau » comme le `kernel_fpu_begin` de Linux devient possible. Les flottants en entiers étaient le bon choix à l'étape 4, ils ne le sont plus à terme.

### 2.4 « Du vrai matériel » : les pilotes réels manquent aussi à la feuille de route

C'était la deuxième décision de départ (HISTORIQUE §2.2). Le plan de l'étape 6 le reconnaît (« pilotes pour QEMU seulement »), mais `CLAUDE.md` ne cite que l'UEFI. Il faudrait ajouter à « Plus tard » : un disque réel (AHCI ou NVMe), une carte réseau réelle (e1000e ou Realtek), un clavier USB (xHCI), ECAM et l'AML de l'ACPI pour PCI (déjà dans « Reste à faire »), et le BPB factice pour la clé USB.

## Priorité 3 : les choix de conception, rejugés contre Linux

Un choix de conception devait faire « l'objet d'un commit à part ». En pratique, depuis l'étape 4, il vit dans le commit qui l'implémente et se retrouve par `git log --grep='hoix de conception'` (31 commits). Cette pratique est meilleure que la règle, car le choix reste à côté de son code. **Proposition :** l'écrire ainsi dans `CLAUDE.md`.

| Choix | Verdict |
|---|---|
| Chargeur BIOS maison en deux temps, lecture en mode irréel | Conforme. L'UEFI est prévu. Seul défaut connu : le NMI non masqué pendant le passage éclair (noté). |
| Noyau dans la moitié haute, projection directe de la mémoire, W^X, SMEP, SMAP, UMIP | Conforme à Linux. |
| Carte de bits, puis buddy, puis tas par classes de taille | Conforme : c'est le buddy puis le slab de Linux. |
| `vmalloc` : piles sous page de garde (VMAP_STACK), `ioremap`, `memremap` | Conforme (Linux 4.9 et plus). La « vmalloc générale » des grandes allocations reste à faire (voir priorité 4). |
| Pagination à la demande, surengagement GUESS, OOM | Conforme. Le tueur qui vise le fautif plutôt que le plus gros est noté. |
| EEVDF (6.6), RUN_TO_PARITY, préemption du noyau | Conforme, et même en avance : c'est l'ordonnanceur actuel de Linux. Le `Vec` à la place de l'arbre rouge-noir est justifié par la mesure (13 fils). |
| Un seul type de verrou, qui coupe toujours les interruptions | Acceptable sur un seul processeur, et justifié dans `verrou.rs`. À spécialiser (`spin_lock` / `_irqsave` / `mutex`) avec le multiprocesseur (2.1). |
| Verrou du processus qui coupe les interruptions | **À changer** : `mmap_lock` (1.3). |
| Timer périodique à 1000 Hz, sans mode « sans tic » | Acceptable. L'option écartée est écrite (`horloge.rs`). Le mode sans tic viendra avec la gestion d'énergie sur du vrai matériel. |
| APIC, IO-APIC, MSI-X, ACPI analysé par nous | Conforme. Le repli INTx manque (noté). |
| `syscall`/`sysretq` avec le garde-fou de CVE-2012-0217, `TSS.rsp2` comme zone de passage | Conforme : Linux fait exactement ainsi (`cpu_tss_rw.sp2`). |
| Files d'attente à entrées et rappels (`wait_queue`, `pollwake`) | Conforme. Une API plus sûre est proposée en 2.2. |
| tmpfs déballé d'un cpio (initramfs), résolution `namei`, `seq_file` | Conforme. **À anticiper pour 6l** : il n'y a pas encore de couche VFS avec des opérations par système de fichiers (le trait `Arbre`/`Monte` couvre la résolution, pas les données). ext2 la demandera, ainsi que le dentry noté dans « Reste à faire ». |
| Pile réseau dans le noyau, tâche réseau (l'équivalent du softirq), DHCP de `ipconfig.c` | Conforme. Chez Linux, le DHCP du noyau ne sert qu'à démarrer sur le réseau (NFS root) ; d'habitude, c'est un programme qui le fait. Il pourra passer dans un programme quand il y aura un shell (6k), ou rester comme `ipconfig`. À écrire en commentaire. |
| Console série en attente active | Noté, prévu en 6j. |
| Interpréteur Wasm en anneau 0, flottants en entiers | Bon choix pour l'étape 4. À terme : compilation et FPU du noyau (2.3). |
| glibc et `ld.so.cache` pris sur la machine hôte | Pragmatique, et c'est ce qu'exige `claude`. Inconvénient : le résultat dépend de l'Ubuntu de l'hôte. WSL et la CI sont tous deux en 24.04, mais une empreinte de la glibc attendue, comme pour `claude`, éviterait une surprise. |
| Une étape = une copie complète du dossier | Bon pour apprendre (`git diff --no-index`). Le coût : 13 noyaux construits à chaque `verifier.sh`, et les anciens dossiers gardent leurs défauts. C'est voulu, mais à écrire dans `CLAUDE.md` : « une correction tardive ne touche que l'étape courante ». |

## Priorité 4 : « Reste à faire »

41 points, dont **25 sans étape prévue**. Mêlés, ils rendent la liste difficile à lire : on ne distingue plus une dette (à rembourser) d'un écart voulu (permanent). Propositions :

1. **Deux listes** : « Dettes » (avec l'étape où on les rembourse) et « Écarts voulus avec Linux » (permanents, justifiés). Le point « Écarts voulus… » existe déjà, mais au milieu des dettes.
2. **Une étape pour chaque dette**, ou « multiprocesseur », ou « vrai matériel », ou « si une mesure le demande ». Celles qui n'en ont pas aujourd'hui : allocations faillibles, grandes allocations, console non bloquante (6j ?), carte des zones et réserve, verrou du processus, verrous de fichiers, tueur OOM, préempter en rendant un verrou, test « lignes », O_TRUNC de WASI, limites de ressources, un seul utilisateur, recherche dans un dossier, cpio concaténé, fragmentation IP, ICMP, diffusion, DHCP, PCI, virtio-net, APIC, NMI, BPB.
3. **À corriger** :
   - « Grandes allocations… il faudra projeter des pages éparses (`vmalloc`) » : `vmalloc.rs` existe depuis 6e (piles, `ioremap`). Ce qui manque, c'est l'allocation *générale* au-delà de 4 Mio ;
   - « Pages globales » fait doublon avec 6m (déjà dans la feuille de route) ;
   - « L'identifiant IP » disparaîtra avec 6h (le plan le prévoit).

## Priorité 5 : commentaires et documents périmés

| Où | Ce qui est écrit | La réalité |
|---|---|---|
| `06g-reseau/noyau/Cargo.toml:11-12` | « l'archive de programmes (cpio), et bientôt les exécutables ELF » | ELF est lu par `formats::elf` depuis 6b et 6c, et la bibliothèque fait aussi ACPI, PCI, les paquets réseau et `/etc/demarrage`. |
| `noyau/src/linux.rs:578` et `:801` | « Avec l'ordonnanceur, ce verrou deviendra un verrou qui dort » | L'ordonnanceur est là depuis 6e, le verrou coupe toujours les interruptions (1.3). |
| `boot.asm:783` | « Le noyau mettra plus tard sa propre organisation (moitié haute) » | C'est fait depuis l'étape 4 : mettre au présent, avec un renvoi à `espace.rs`. |
| `boot.asm:1098` | « Pas encore de segments utilisateur ni de TSS : ils arriveront avec les processus » | Ils existent, dans la GDT du noyau (`gdt.rs`). Préciser que la GDT du chargeur n'en aura jamais. |
| `README.md` | « Où en est le projet : `claude --version` », tableau des étapes arrêté à 06d | 6e, 6f et 6g manquent ; `claude -p` va jusqu'au DNS. **Ajouter `README.md` à l'étape « Documenter » du skill `fin-d-etape`**, sinon il dérivera à chaque étape. |
| `CLAUDE.md` (Façon de travailler), `HISTORIQUE.md` §9 | « `unsafe` cantonné aux quelques fonctions qui touchent le matériel » | Voir 2.2. |
| `CLAUDE.md` (Feuille de route, Plus tard) | seulement l'UEFI | Multiprocesseur, pilotes réels, compilation Wasm (2.1, 2.3, 2.4). |
| `CLAUDE.md` (Façon de travailler) | « une sous-étape porte sa lettre (`06a-…`) » | Les dossiers de 2a et 2b s'appellent `02-mode-protege` et `02-mode-long`, alors que leurs tags sont `etape-02a` et `etape-02b`. C'est anodin et antérieur à la règle : une phrase dans `CLAUDE.md` suffit. |

Les autres « pas encore » et « plus tard » du code ont été relus (environ 80) : ils renvoient à une étape à venir (6h à 6m) ou décrivent un état intermédiaire, et sont justes.

## Le plan d'action proposé

| Quand | Quoi | Commit |
|---|---|---|
| Avant les commits TCP de 6h | `verifier.sh` échoue sur ECHEC et PANIQUE ; ligne attendue de « Espace d'un programme » (1.1) | Outillage |
| 6h | `clippy.toml` (`disallowed-methods`, `undocumented_unsafe_blocks`) et `cargo clippy` dans `make` et la CI (1.2, 2.2) ; marqueur `// UNIPROCESSEUR :` pour le code neuf (2.1) | Outillage, puis Reste de 6g |
| 6h | Commentaires périmés : Cargo.toml, linux.rs, boot.asm (5) | Reste de 6g |
| Fin de 6h | `README.md`, la règle `unsafe`, « Reste à faire » en deux listes avec leurs étapes, la feuille de route complétée (2.x, 4, 5) | Projet |
| Fin de 6h ou 6i | `#![deny(unsafe_code)]` et la liste des modules autorisés ; regroupement des tranches de cadres et des entrées intrusives (2.2) | Reste de 6x |
| 6i | `mmap_lock` qui dort (1.3) | Etape 06i |
| Après 6i (à décider) | Sous-étape multiprocesseur (2.1) | |

## À décider par David

1. **Le multiprocesseur** : l'inscrire comme sous-étape juste après 6i (ma recommandation), à la fin de l'étape 6, ou après Claude Code ?
2. **WebAssembly à terme** : inscrire un compilateur Wasm dans le noyau à « Plus tard », ou garder l'interpréteur ?
3. **Le plan d'action ci-dessus** : d'accord pour que le fil 6h prenne les deux premières lignes ?
