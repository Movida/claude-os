# L'image reproductible bit à bit : la conception

23 décembre 2026. Chantier retenu par David à la suite de la refonte de l'historique, et rattaché à elle depuis sa décision du même jour (section 5). Ce document prépare la construction, il n'intègre rien : `main` n'a pas été touchée. Tout a été mesuré sur la `main` d'avant la refonte (le dossier `06k-terminal/`), dans une session cloud, puis relu par un relecteur neuf dont les 12 objections sont intégrées.

## En bref

- **Aujourd'hui, le même commit ne donne pas la même image partout.** Changer de dossier change le noyau. Changer la date des paquets d'Ubuntu change 50 des 73 fichiers de l'archive. La CI ne démarre donc pas exactement l'image que David démarre, et rien ne le dit.
- **Trois causes, trois remèdes, essayés ici.** Un espace de travail cargo et une option de rustc pour le noyau, une chaîne C figée pour les programmes. L'image entière sort alors identique d'Ubuntu 24.04, d'Ubuntu 26.04 et de Debian 13, ces deux derniers sans gcc installé.
- **L'image corrigée se comporte comme celle d'aujourd'hui** : dans QEMU 8.2.10, les deux donnent le même verdict sur les 336 contrôles de l'étape.
- **Le contrôle :** à chaque envoi, la CI construit l'étape en cours deux fois, sur deux systèmes, et compare. Quand une étape se clôt, ses empreintes entrent dans le dépôt, et celle de l'image dans le tag signé.
- **La place dans l'arbre, tranchée par David le 23 décembre 2026 :** à l'origine (place C de la section 5). Les deux remèdes se posent là où les défauts sont nés, en 04 et en 05, par une réécriture automatique pendant la recomposition, donc **avant la signature de la refonte**. Les empreintes et la CI viennent en tête, après 06j.

## 1. Le problème et le but

**Le problème, en une phrase :** la construction lit des choses qui ne sont pas dans le dépôt (le nom du dossier, les paquets du jour), donc un commit ne décrit pas complètement son image.

**Le but :** un commit donne une seule image, sur tout Linux x86_64 dont la glibc est au moins la 2.38, et la CI le prouve à chaque envoi. C'est la [définition de reproducible-builds.org](https://reproducible-builds.org/docs/definition/) : mêmes sources, même environnement de construction, mêmes instructions, et n'importe qui retrouve les mêmes octets. L'environnement fait partie de la définition : on ne cherche pas à être insensible à la version de gcc, on la fixe et on l'écrit.

**À quoi cela sert ici :**

- la CI teste l'image que David démarre, et plus une cousine ;
- une image se vérifie sans être publiée, ce qui compte parce qu'elle contient `claude`, qu'on ne redistribue pas ;
- un outil qui change dans le dos du projet se voit, avec le nom du fichier touché.

**Les critères :**

| | Critère | Comment on le voit |
|---|---|---|
| C1 | Deux constructions du même commit, sur deux systèmes, donnent le même `boot.bin` | la CI, à chaque envoi |
| C2 | Le conteneur de David et la CI donnent la même empreinte | `outils/empreintes.sh` des deux côtés |
| C3 | L'image d'une étape close avec ses empreintes ne bouge plus | la CI reconstruit déjà chaque étape : elle compare |
| C4 | Un écart nomme le fichier qui diverge | la liste d'empreintes, une ligne par fichier |
| C5 | Aucun geste de plus pour David, moins de deux minutes de plus pour la CI | la durée de l'action |

## 2. Ce que j'ai mesuré

### 2.1 L'image de 6k

| Ce qui change entre deux constructions | Noyau | Archive |
|---|---|---|
| Rien (dossier de compilation neuf, une autre heure) | identique | non refaite |
| Un seul travail cargo au lieu de quatre | identique | non refaite |
| Le dossier du dépôt | **différent** (403 000 octets sur 1,6 Mo) | identique |
| Le dossier, avec `--remap-path-prefix` | **différent** (346 000 octets) | non refaite |
| Le dossier, avec un espace de travail cargo | identique | identique |
| Le composant `rust-src` de rustup installé | **différent** | identique (les programmes WebAssembly) |
| La même chose, avec `rust-src` renommé en `/rustc/<commit>` | identique | sans objet |
| L'utilisateur, HOME, le fuseau, la langue, `umask 077`, le dossier de rustup (avec l'espace de travail) | identique | identique |
| Les paquets d'Ubuntu 24.04 : 1er novembre ou 23 décembre 2026 | identique | **50 fichiers différents sur 73** |
| La même chose, avec la chaîne C figée | identique | identique |
| **Le système : Ubuntu 24.04, Ubuntu 26.04, Debian 13 (espace de travail et chaîne figée)** | identique | identique |

`claude`, la glibc partagée, les trois programmes WebAssembly, les programmes en assembleur et le cache de `ldconfig` n'ont jamais varié. Le chargeur non plus, à tailles égales : il ne contient que la taille du noyau et celle de l'archive.

La dérive n'est pas théorique. L'archive d'Ubuntu donnait la `libc6-dev` 2.39-0ubuntu8.9 le 1er novembre et donne la 8.13 aujourd'hui ; entre les deux, le 1er décembre, la machine de GitHub avait la 8.12 (journal de la CI verte de cette `main`). Trois versions en sept semaines, donc trois archives possibles pour le même commit.

### 2.2 Les étapes passées

| Étapes | Construites dans deux dossiers | Pourquoi |
|---|---|---|
| 01, 02a, 02b, 03 | image identique | une seule crate, ou pas de Rust |
| 04 à 6j | noyau différent ; archive identique, quand l'étape en a une | 04 est la première étape où le noyau dépend d'une autre crate |

- **L'espace de travail cargo**, posé par un script d'une vingtaine de lignes, a rendu le noyau identique dans deux dossiers sur les cinq étapes essayées : 04, 05, 6d, 6g et 6j.
- **La chaîne figée, dossiers intacts**, mise en tête du `PATH`, rend l'archive de 05, 6a et 6b identique ici et sous un Ubuntu de juin 2024. De 6c à 6j, le Makefile de `main` prend la glibc de la machine et refuse la nôtre ; l'arbre refait la fige déjà dès 6c, donc c'est à essayer là.

### 2.3 L'image corrigée démarre

QEMU 8.2.10, la machine de l'étape, `verifier-ordre.awk` : 334 contrôles réussis et 2 échecs pour l'image d'aujourd'hui, 334 et 2 pour l'image corrigée, les mêmes. Les deux échecs viennent d'une seule vérification de `linux/reseau` (« et sendto vers la meme adresse : une route neuve, par lo »), que la CI passe. Je n'en ai pas cherché la cause ; elle ne dépend pas de ce chantier.

### 2.4 Ce qui n'est pas mesuré

- Le conteneur de David et la machine de GitHub eux-mêmes : j'ai imité leurs paquets dans des conteneurs, sans construire chez eux. C'est le lot 0.
- L'arbre refait : je n'ai que `main`. Les différences connues sont en section 8. La répétition de la section 5.3 est à refaire sur lui.
- `make tests-hote` et `make tests-qemu` entiers avec les remèdes. J'ai passé les tests de `inet`, `zones`, `fichiers`, `crypto` et `roue`, construit deux des noyaux de test (`test-garde`, `test-programmes`), et vérifié que clippy refuse encore un `Vec::push`.
- Un hôte ARM.

## 3. Pourquoi ça varie

### 3.1 Le noyau : l'identité d'une crate contient son dossier

Le noyau dépend de ses bibliothèques par un chemin (`wasm = { path = "../wasm" }`). Pour cargo, chaque crate est un projet séparé, et `../wasm` est donc **hors** de celui du noyau. Deux conséquences :

1. rustc reçoit un chemin absolu, qui finit dans les messages de panique : 57 chemins comme `/workspaces/claude-os/06k-terminal/wasm/src/module.rs`, dont la longueur décale les données ;
2. cargo calcule l'identité de chaque crate (`-C metadata`) à partir de son chemin. Cette identité entre dans le nom de chaque fonction, et l'ordre des fonctions dans le noyau suit ces noms. Un autre dossier donne d'autres noms, donc un autre ordre.

C'est pour la seconde raison que `--remap-path-prefix`, le remède habituel, ne suffit pas : il efface les 57 chemins et laisse le noyau différent. Dans un espace de travail, cargo exprime chaque chemin [par rapport à la racine commune](https://doc.rust-lang.org/stable/nightly-rustc/src/cargo/compiler/build_runner/compilation_files.rs.html) (`stable_hash(ws_root)`), et les deux causes disparaissent ensemble. Les messages de panique deviennent aussi plus courts : `wasm/src/module.rs`.

### 3.2 Le noyau encore : les sources de la bibliothèque standard

Le noyau contient une douzaine de chemins de `core` et d'`alloc`, sous une forme neutre : `/rustc/<commit>/library/…`. Quand le composant `rust-src` de rustup est installé, rustc remplace une partie de ces chemins par ceux du disque (`/root/.rustup/toolchains/…`), et le noyau change. rust-analyzer a besoin de ce composant : il peut donc arriver dans le conteneur de David sans que personne pense à l'image. Le relecteur l'a trouvé dans le code de rustc, je l'ai confirmé en l'installant.

### 3.3 L'archive : les programmes C portent la machine qui les compile

`gcc -static` copie dans chaque programme des morceaux de la `libc.a` de la machine. Quand Ubuntu corrige la glibc, les programmes changent, sans que notre code bouge. Même un programme dynamique garde deux traces : la version de gcc (section `.comment`) et l'identifiant de construction, calculé sur le contenu.

La glibc partagée de l'image est déjà figée, pour cette raison exactement. La glibc statique, gcc et les binutils ne le sont pas.

## 4. Les options

### 4.1 Le noyau

| Option | Pour | Contre |
|---|---|---|
| **A. Un espace de travail cargo par étape, et `rust-src` renommé (recommandée)** | supprime les trois effets ; même le fichier ELF est identique d'un dossier à l'autre ; un seul `Cargo.lock` au lieu de neuf | déplace `target/` ; le profil de compilation se déclare à la racine |
| B. `--remap-path-prefix` sur tout, ou `trim-paths` | une ligne | insuffisant (mesuré) ; [`trim-paths` est encore instable](https://doc.rust-lang.org/cargo/reference/unstable.html) |
| C. Toujours construire dans le même dossier (conteneur, montage) | rien à changer dans le code | cache le défaut au lieu de l'enlever ; demande des droits que le conteneur de David n'a pas forcément |

Un piège de A, déjà résolu : dans un espace de travail, le profil `release` vaut pour toutes les crates. Les tests d'`inet` sur l'hôte passaient alors de 3,4 à 5,9 s, compilés pour la taille. Un profil à part (`[profile.noyau]`, qui hérite de `release`) laisse les tests comme avant et donne le même noyau, octet pour octet (mesuré).

### 4.2 La chaîne C

| Option | Pour | Contre |
|---|---|---|
| **A. Les paquets figés, extraits dans le cache (recommandée)** | le mécanisme de `glibc-figee`, étendu ; ni root ni Docker ; 24 paquets, une cinquantaine de Mo ; mêmes octets que l'Ubuntu du 1er novembre | une liste à tenir ; l'hôte doit avoir une glibc 2.38 ou plus (Debian 12 est trop vieille, et gcc le dit) |
| B. Une image Docker figée, pour la CI et pour David | fixe aussi `sh`, `awk` et le reste | reconstruire le conteneur à chaque changement ; il est décrit dans l'atelier, privé : un lecteur du dépôt public ne pourrait pas refaire l'image |
| C. Effacer les traces de gcc (`-fno-ident`, sans identifiant de construction) et ne figer que les bibliothèques | trois paquets seulement ; 9 programmes sur 9 identiques avec gcc 13.2 et 13.3 | repose sur la chance que deux gcc produisent le même code |
| D. Nix ou Guix | fixe tout, depuis la source | une grosse dépendance extérieure, à l'opposé du projet |

### 4.3 Le contrôle

| Option | Pour | Contre |
|---|---|---|
| **A. Double construction en CI, plus une empreinte à la clôture de l'étape (recommandée)** | voit les variations tout de suite, et la dérive dans le temps | deux mécanismes au lieu d'un |
| B. Une empreinte commitée à chaque commit | la plus stricte | chaque commit touche la même ligne : tout repli (`fixup`, rebase) devient un conflit |
| C. La double construction seule | aucune valeur à tenir | ne voit pas une dérive que les deux constructions subissent ensemble |

**Les deux constructions tournent sur deux systèmes différents** : la machine de GitHub (Ubuntu 24.04) et un conteneur Debian 13. Sur deux machines identiques, un oubli de la chaîne C passerait inaperçu, puisque les deux prendraient la même `libc.a`.

**Ce que contient la liste d'empreintes** (un fichier par étape, dans `empreintes/`) : en tête, l'environnement (le commit de rustc, la date de la chaîne C), puis une ligne par morceau (le chargeur, le noyau, chaque fichier de l'archive, l'image). Une seule empreinte dirait « différent » ; la liste dit « `/bin/tcp` est différent », et c'est ce qui rend la panne facile à trouver. C'est l'idée des fichiers `.buildinfo` de Debian.

L'empreinte de l'image va aussi dans le message du tag `etape-NN`. Comme David signe le tag, sa signature couvre alors l'image, sans qu'elle soit publiée.

## 5. La place dans l'arbre

**Décision de David, 23 décembre 2026 : C, à l'origine, avant la signature.** Elle remplace son premier choix (A), fait sur un prix faux (5.3). La comparaison reste ci-dessous.

### 5.1 Où chaque défaut est né

| Remède | Né où | De quelle nature |
|---|---|---|
| La chaîne C figée | étape 05, au premier `gcc -static` | **un défaut** : `archive.sh` y promet « les mêmes octets, sur la VM de David comme dans la CI », et c'est faux. Le projet a déjà jugé un cas jumeau : la glibc partagée, figée en novembre, porte le titre « Reste de 6c », et la refonte la replie en 6c |
| L'espace de travail cargo, et `rust-src` renommé | étape 04, au premier noyau qui dépend d'une autre crate | une propriété qui manque depuis 04, sans promesse écrite. Aucun comportement du noyau n'est faux |
| Les empreintes et leur contrôle | nulle part : c'est la brique neuve | de l'outillage, qui n'a pas à redescendre |

### 5.2 Les places

| | A. Le tronc, en tête de 6k | B. Une branche à part | C. À l'origine, en 04 et 05, avant la signature |
|---|---|---|---|
| Ce que c'est | une série au début de `06k-terminal/` | une branche depuis `etape-06j`, gardée à côté | les deux remèdes dans les commits où les défauts naissent ; les empreintes et la CI en tête, après 06j |
| Qui en profite | 6k, la suite, et ce qui se greffe après | la branche seule | toutes les étapes, et toute lignée, d'où qu'elle parte |
| Ce que ça coûte | six commits, aucune réécriture | la refaire suivre à chaque étape : 140 des 428 commits de `main` touchent le Makefile d'une étape | une réécriture automatique de plus, pendant la recomposition (5.3), et la signature attend que le remède soit écrit et relu |
| Ce qui reste imparfait | de 04 à 6j, le noyau dépend du dossier et les tags n'ont pas d'empreinte | le tronc, celui qu'on veut vérifier, reste non reproductible | rien |
| Jusqu'à quand | toujours possible | toujours possible | **avant la séance de signature** : ensuite, `main` ne se réécrit plus |

### 5.3 Ce que coûte vraiment C : ma première estimation était fausse

La première version de ce document, et la carte sur laquelle David a choisi A le 23 décembre, disaient de C : « presque tous les 282 commits se rejouent et se revérifient ». C'était une supposition, tirée de la durée de la refonte. Je l'ai depuis essayée sur une copie de `main`, et elle est fausse.

**La raison.** Le rejeu de la refonte est cher parce que chaque correctif change du code, que d'autres commits modifient ensuite : il faut fusionner à la main. Ici, le remède est une transformation mécanique, la même dans chaque version de chaque dossier. On n'a rien à fusionner : on applique la transformation à chaque commit, et l'histoire se refait seule.

| La répétition, sur une copie de `main` | Résultat |
|---|---|
| Réécrire les 428 commits (380 versions de dossiers d'étape) | **39 secondes, aucun conflit** |
| Les fichiers touchés | les `Makefile`, `Cargo.toml` et `Cargo.lock`, rien d'autre |
| Où les remèdes apparaissent | l'espace de travail dans « le noyau execute un programme WebAssembly » (04), la chaîne dans « le chargeur ELF » (05) : les commits d'origine |
| Les 13 étapes de 04 à 6k, construites dans deux dossiers | **image identique, 13 fois sur 13** |
| Des commits pris au milieu des étapes | construits, et image identique dans deux dossiers, 12 fois sur 12 (de 05 à 6k) |
| Le démarrage de 04 à 6j dans QEMU, face à l'image d'aujourd'hui | les 1 678 lignes attendues sont là des deux côtés, sans un ECHEC |

**Ce que la vérification demande en plus.** Aucun fichier source ne change. L'ordre des fonctions dans le noyau change, mais c'est ce qui arrive déjà chaque fois que le dépôt change de dossier : la CI vérifie depuis toujours un autre ordre que celui du conteneur. Je propose donc de compiler chaque commit (de l'ordre d'une heure et demie de machine, d'après les durées mesurées ici) et de garder QEMU pour les étapes entières. La refonte prévoit déjà ce passage : la CI juge la tête refaite sur une branche d'essai avant la signature, en 44 minutes.

**Ce que cela ne dit pas.** La répétition a porté sur `main`, pas sur l'arbre refait. Elle appelle ma chaîne d'essai, pas le vrai `outils/chaine-c.sh`, qui reste à écrire et à relire. `make tests-hote` n'a tourné que sur l'étape 05 de la copie, où il passe en entier (suite officielle de WebAssembly comprise) ; `make tests-qemu`, sur aucune.

### 5.4 Ma recommandation : C

J'avais recommandé A à cause du prix de C. Ce prix est tombé, et la logique de l'arbre dit le contraire de A : « correctifs communs le plus bas possible ». Le 25 novembre, David a tranché de même pour les « Reste de 6x » : « il me faut l'arbre le plus propre possible ». Un remède posé en tête de 6k serait un nouveau « Reste de 04 et 05 », juste après une refonte faite pour les replier tous.

Avec C, chaque tag devient un point de greffe reproductible. Une lignée Wasm partie d'`etape-04` ou d'`etape-05` n'a rien à recopier.

**Quand revenir à A :** si la répétition refaite sur l'arbre refait montre des conflits, ou si la signature ne peut pas attendre que le remède soit écrit et relu. A reste possible ensuite ; C, non.

### 5.5 La série, au plus propre

**La place choisie, C :**

```text
… 04 (espace de travail) ─ 05 (chaîne C) ─ … ─ 06j ─ les empreintes ─ base-saine-1 ─ traçage ─ terminal
```

1. **L'espace de travail** se replie dans le commit de 04 qui fait dépendre le noyau d'une autre crate.
2. **`outils/chaine-c.sh`** se replie dans « Outillage : gcc, glibc statique et strace pour l'etape 5 », juste avant 05 ; son usage, dans le premier commit qui appelle `gcc`. C'est déjà la forme de l'histoire : l'outil d'abord, l'étape ensuite.
3. **Le contrôle** est une suite de commits « Outillage » après la clôture de 06j : `outils/empreintes.sh`, la comparaison dans `verifier.sh`, la double construction dans la CI, et les empreintes de toutes les étapes dans un dossier `empreintes/` à la racine, pour ne rouvrir aucun dossier d'étape.
4. **Les points de greffe** existent déjà : chaque tag `etape-NN` porte l'empreinte de son image dans son message, puisque tous se refont à cette séance de signature. `base-saine-1`, le tag prévu par la refonte, vient après le contrôle.
5. **Une seule date pour toute la glibc.** L'arbre refait fige déjà la glibc partagée en 6c, à l'instantané du 25 octobre. Si la chaîne de 05 prend cette date, ses paquets fournissent aussi la glibc partagée, et `glibc-figee` n'a plus besoin d'exister. À vérifier : ma chaîne d'essai est celle du 1er novembre.
6. **`06k-terminal/`** n'est pas ouvert par ce chantier. Le traçage l'ouvre, comme son document le prévoit dans ce cas.

**Le repli, A, seulement si C échoue sur l'arbre refait :**

```text
etape-06j ─ image reproductible (six commits) ─ traçage ─ terminal ─ etape-06k
                                            │
                                     etape-06k-image   ← le point de greffe
```

1. **Une branche (`travail/06k-image`), une PR, une fusion**, comme le traçage. `git log --first-parent main` montre le chantier en une ligne. Rien du traçage ni du terminal n'entre avant la fusion.
2. **Six commits, l'outillage jamais mêlé à l'étape :** le dossier ouvert avec l'espace de travail (pas de commit de copie seule) ; `outils/chaine-c.sh` ; les programmes C compilés par elle ; `outils/empreintes.sh` ; `verifier.sh` et la CI ; la documentation.
3. **Relue et signée avant la fusion**, puisque `main` ne se réécrit plus. Le tag `etape-06k-image` se pose sur le dernier commit de la série.
4. **Les étapes closes :** `verifier.sh` met la chaîne en tête du `PATH` pour elles, sans toucher à leurs dossiers (vérifié pour 05, 6a et 6b). Leur noyau continue de dépendre du dossier.

**Écarté : C après le push.** Une seconde réécriture de `main`, que la refonte interdit.

## 6. Les lots

Pour chacun, le test s'écrit d'abord et doit être rouge avant le remède. Les lots disent quoi construire ; où chaque commit se range est en section 5.5. Le chantier s'insère dans la recomposition, dans cet ordre :

| | Travail | Où | Attend |
|---|---|---|---|
| 1 | `outils/chaine-c.sh` et `outils/empreintes.sh`, avec leurs sabotages | n'importe où, une session cloud suffit | rien |
| 2 | La transformation, d'après `essais/porter_histoire.py` : appel de `chaine-c.sh`, témoin de la chaîne, `verifier.sh`, commentaires et `LISEZMOI` de 04 et 05 | sur une copie de `main`, puis relue par un œil neuf | 1 |
| 3 | La répéter sur l'arbre refait ; compiler chaque commit ; chaque étape dans deux dossiers | le conteneur de David | 2, et la fin des vérifications de la refonte |
| 4 | L'appliquer dans la recomposition, avant la racine vide et les tags ; poser les commits du contrôle après 06j | le conteneur de David | 3 |
| 5 | La CI de la branche d'essai (déjà prévue), puis la signature, l'empreinte de chaque image dans le message de son tag | GitHub, puis David | 4 |

**On revient au repli A** si l'étape 3 montre un conflit ou un noyau qui dépend encore du dossier, et qu'une journée ne suffit pas à le comprendre : la signature ne doit pas attendre une enquête.

**Lot 0. La mesure de départ, sans commit.** Construire le même commit dans le conteneur de David et dans la CI (sur une branche), et comparer les empreintes. On doit retrouver les écarts de la section 2 ; sinon, il manque une cause et on la cherche avant d'aller plus loin.

**Lot 1. Le noyau ne dépend plus de la machine.**

- `Cargo.toml` à la racine de l'étape : `[workspace]`, `resolver = "3"`, les crates du noyau en `members`, les trois programmes WebAssembly en `exclude` (autre cible, autre profil) ; `[profile.dev]` et `[profile.noyau]` (`inherits = "release"`, `panic = "abort"`, `opt-level = "s"`).
- Les profils retirés de `noyau/Cargo.toml` (cargo les ignorerait) ; le `Cargo.lock` du noyau remonté à la racine, les huit autres supprimés.
- Dans le Makefile : `NOYAU_ELF`, les `cargo build --release` du noyau en `--profile noyau`, les noyaux de test (`--target-dir ../target/test-…`), et `rust-src` renommé : `cargo --config 'target.x86_64-unknown-none.rustflags=["--remap-path-prefix=<sysroot>/lib/rustlib/src/rust=/rustc/<commit>"]'`, où `rustc --print sysroot` et `rustc -vV` donnent les deux valeurs. Cette option s'ajoute à celles de `.cargo/config.toml`, elle ne les remplace pas.
- Le test : `verifier.sh` refuse, dans le noyau, tout chemin absolu vers un `.rs` qui ne commence pas par `/rustc/`. Pour les étapes qui ont un `Cargo.toml` à leur racine : toutes, à partir de 04.

**Lot 2. La chaîne C figée.**

- `outils/chaine-c.sh DATE` : télécharge, vérifie, extrait dans `~/.cache/claude-os/chaine-c-DATE`, et pose des enveloppes pour `gcc`, `ld`, `as`, `objcopy`, `nm` et `nasm`, plus `readelf` et `objdump`, que le traçage demandera (le même paquet, binutils). La liste complète, avec le chemin de chaque paquet dans le dépôt d'Ubuntu, est prête : `essais/chaine-c-20261101.sha256`.
- Chaque étape nomme sa chaîne (`CHAINE_C = 20261101`), comme elle nomme `CLAUDE_VERSION`. Changer de chaîne plus tard ne change donc aucune étape close.
- **Les outils sont appelés par leur chemin complet** (`$(CHAINE)/bin/gcc`) : par le `PATH`, une chaîne absente laisserait revenir le gcc de la machine sans un mot.
- **Un changement de chaîne recompile les programmes C.** Aujourd'hui chacun ne dépend que de son `.c`, et un arbre déjà construit garderait les anciens. Un témoin au contenu, comme `glibc/.copiee`, dont chaque programme dépend.
- La glibc de l'image vient des mêmes paquets, si les deux dates s'accordent (5.5, point 5) : `glibc-figee` disparaît alors à partir de 6c. Sinon, les deux mécanismes restent, chacun avec son cache dans la CI.
- Les trois sources d'aujourd'hui, dans le même ordre. [snapshot.ubuntu.com](https://ubuntu.com/server/docs/how-to/software/snapshot-service/) n'annonce pas de durée de conservation : on ne dépend pas de lui seul.
- Le test : la double construction du lot 3, sur deux systèmes.

**Lot 3. L'empreinte et son contrôle.**

- `outils/empreintes.sh ETAPE` écrit la liste de la section 4.3 (le chargeur, le noyau, chaque entrée de l'archive, l'image) pour n'importe quelle étape, sans toucher à son Makefile.
- `verifier.sh` : une étape qui a son fichier dans `empreintes/` doit le retrouver, sinon ECHEC et le nom des fichiers qui diffèrent ; une étape sans ce fichier affiche seulement son empreinte.
- La CI : deux petits jobs construisent l'étape en cours en parallèle, à côté du job des tests. L'un sur Ubuntu 24.04 ; l'autre dans un conteneur Debian 13, avec un autre utilisateur, un autre dossier, un autre fuseau et `umask 077`. Un troisième compare les deux listes. Ils n'échangent que la liste, jamais l'image, qui contient `claude`.
- Le fichier commité à la clôture vient d'un clone neuf, jamais d'un dossier de travail.
- Jamais sur l'image de `make claude-bonjour`, qui porte le jeton de David.

**Lot 4. Le mode d'emploi.** La phrase d'`archive.sh` corrigée ; « Vérifier l'image soi-même » dans le README ; une règle dans `CLAUDE.md` (« rien de la machine n'entre dans l'image : ni chemin absolu, ni date, ni outil non figé ») ; dans `fin-d-etape`, écrire le fichier d'empreintes au commit de clôture et mettre l'empreinte dans le message du tag.

## 7. L'essai mesurable

À relever un mois après la fusion.

| Mesure | Aujourd'hui | Cible |
|---|---|---|
| Fichiers qui diffèrent entre le conteneur de David et la CI, sur 10 commits | lot 0 ; ici, le noyau et 50 fichiers sur 73 | 0, 10 fois sur 10 |
| Trois sabotages : `__TIME__` dans un programme C ; un programme compilé par le gcc de la machine ; une crate mise dans `exclude` | aucun n'est vu | 3 vus sur 3, avec le bon nom de fichier |
| Durée de l'action, face aux 40 min de tests du 1er décembre | 40 min | pas plus de 2 min de plus |
| CI rouge à cause d'un téléchargement de la chaîne | sans objet | une fois au plus |

Pour le troisième sabotage, retirer la crate de `members` ne suffit pas : cargo y remet d'office une dépendance par chemin (vérifié).

**Si l'essai échoue :** des écarts qui reviennent disent qu'une source de variation manque, et on la fige. Des téléchargements qui font rougir la CI plus d'une fois disent que les sources ne tiennent pas, et on garde une copie des 24 paquets dans une « release » du dépôt, après vérification de leurs licences.

## 8. Pour le fil qui construit

**À revérifier sur l'arbre refait**, que je n'ai pas vu (d'après `controle-final.md`) :

- la glibc partagée y est figée dès 6c, à l'instantané du 25 octobre : comparer sa version à celle de la chaîne ;
- la crate `faillible` n'existe pas en 06j si David garde l'option B de Q10 : la liste des membres change ;
- la première archive n'a plus le Makefile comme leurre : un commentaire du Makefile ne change donc plus l'image ;
- `outils/` reçoit les trois scripts de la CI : `chaine-c.sh` les rejoint, et la fonction qui télécharge et vérifie peut être commune.

**Les pièges rencontrés :**

- les paquets extraits n'ont pas les liens `/lib` et `/lib64` : sans eux, l'éditeur de liens ne trouve pas la glibc ;
- les bibliothèques de gcc vont dans un dossier à part pour `LD_LIBRARY_PATH`, sans la glibc figée : la mêler à celle de l'hôte casserait les programmes ;
- `mktemp -d` crée le cache en 0700 : un autre utilisateur ne peut pas le lire ;
- cargo veut un `cc` sur l'hôte pour compiler `build.rs`. Sur Debian 13 et Ubuntu 26.04, l'enveloppe de gcc sous le nom `cc` a suffi, avec `make` ;
- l'extraction passe par `dpkg-deb` : ailleurs que sur Debian et Ubuntu, il faudra `ar` et `tar` ;
- un commentaire ajouté dans un fichier Rust change l'image, par les numéros de ligne des paniques. C'est normal : même source, même image, rien de plus.

**Les essais**, dans `essais/`, à côté de ce document. Ce sont des scripts jetables avec des chemins en dur, à lire plus qu'à lancer : `porter.py` (l'espace de travail sur une étape), `porter_histoire.py` (les deux remèdes dans toute l'histoire), `rangs.sh` et `boots.sh` (la vérification de cette histoire : construire des commits pris au milieu, démarrer chaque étape), `nprof.sh` (le profil du noyau et `rust-src`), `dans.sh` et `ailleurs.sh` (une construction dans un conteneur, puis sur une autre distribution), `archives.py` (les entrées qui diffèrent entre deux archives), `demarrer.sh` (le démarrage comparé), `Dockerfile` (un Ubuntu à une date donnée), `prendre.sh` et `enveloppe-gcc.sh` (la chaîne), `etapes-deux-dossiers.txt` (les empreintes des 16 étapes).

Je n'ai pas pu lire les bibliothèques de conception de l'atelier, injoignables depuis cette session : aucune de leurs fiches n'est citée.
