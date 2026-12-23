# Assainir l'arbre du dépôt : le plan de la refonte

> Le plan du 25 novembre 2026, avec la décision du 11 décembre sur la racine, tel qu'il a servi. En ont été retirés ce qui touche le poste de David (le conteneur, la signature, les accès), les listes de commits d'avant, et le déroulé de fin. « Aujourd'hui » y est le 25 novembre ; `06k-terminal/` y est le dossier des soldes, qui n'existe plus.

## En bref

- **Deux dépôts.** `claude-os` garde le code, ses tests, la CI et la documentation. L'environnement de travail (le conteneur, Remote Control, les scripts du poste) part dans un dépôt à part, l'atelier.
- **Un historique refait étape par étape, comme si chaque étape avait été juste du premier coup.** Les 145 « Reste de 6x » rejoignent leurs étapes et suivent dans toutes les copies d'après ; les tests corrigés après coup dans les étapes passées aussi ; la documentation de chaque étape (`LISEZMOI.md`, `historique/NN.md`, `DECISIONS.md`, `plans/NN/`) entre dans l'histoire au moment de l'étape. Environ 280 commits au lieu de 399, et chaque tag `etape-NN` avec tous ses correctifs.
- **La garantie :** la refonte ne change aucun comportement. La tête refaite doit redonner le code d'aujourd'hui, au fichier près, sauf les différences voulues et listées.
- **Le coût :** de l'ordre de 30 à 45 fils, deux à quatre semaines, 60 à 100 heures de vérification sur la machine, `main` gelée pendant la refonte.

## 1. Le point de départ

### 1.1 L'historique, classé fichier par fichier

| | Commits | Ce qu'ils touchent |
|---|---|---|
| Code | 351 | les étapes, `verifier.sh`, la CI, la documentation |
| Atelier | 27 | seulement le conteneur, Remote Control, les scripts du poste |
| Mixtes | 21 | les deux à la fois |

### 1.2 Le rattachement des soldes

Les 145 commits « Reste de 6x » nomment tous leur étape dans leur sujet. Vérifié aussi :

- **20 n'ont pas leur ligne « Pour le repli : »** : tous d'avant la règle du 9 novembre, faits pendant 6h, 6i et 6j. La recomposition l'ajoute.
- **L'origine, par une machine** : pour chaque commit, la plus ancienne étape dont la copie contient les lignes qu'il retire. 83 commits confirment leur étape ; 17 n'ajoutent que du neuf (rien à confronter) ; 45 retirent des lignes venues d'ailleurs. La plupart s'expliquent d'un premier coup d'œil : une règle transversale rattachée par décision à l'étape qui l'a posée (les allocations faillibles et `unsafe`, décidés à la relecture globale pendant 6g et 6h, retouchent du code de 4 à 6f), ou du code écrit pendant les soldes eux-mêmes. Les autres touchent une ligne écrite plus tôt, que l'étape nommée a faite sienne (le chargeur ELF de 5, repris par 6c, par exemple). La machine ne tranche pas ces cas : je les relis un par un pendant la recomposition, et je corrige le sujet de ceux qui se trompent d'étape.
- **27 messages citent un commit par son empreinte** : la recomposition les met à jour.

### 1.3 Tes cinq points, mesurés

- `CLAUDE.md` : 21,7 Ko, dont 13,4 Ko pour la section Outils.
- `HISTORIQUE.md` : 152 Ko en 28 sections ; les plus grosses : les soldes (28 Ko), 6h (18,5 Ko), « Reste à faire » (17 Ko), 6j (13 Ko), 6i (11 Ko).
- Plans et relectures : 60 fichiers dans les fichiers du projet, et 181 rapports de travail. Premier balayage : ni jeton, ni clé, ni adresse personnelle.
- Choix de conception : 157 commits en portent, 177 mentions en tout.

## 2. La cible

### 2.1 L'historique refait étape par étape (le repli complet)

Le but : que l'historique se lise comme si chaque étape avait été faite juste du premier coup. Chaque « Reste de 6x » rejoint l'étape que dit sa ligne « Pour le repli : » (sinon celle de son sujet) :

- un défaut est replié dans le commit qui l'avait introduit, comme `fin-d-etape` le fait déjà pour une relecture ;
- une fonction qui manquait (timerfd, signalfd, les pidfd, la multidiffusion, IGMP…) devient un commit de son étape, à sa place logique ;
- un correctif qui s'appuie sur une étape plus tardive (les lignes « Pour le repli » disent laquelle et quoi) est réécrit pour son étape, puis complété dans l'étape qui apporte ce qui lui manquait ;
- chacun suit ensuite dans toutes les copies des étapes d'après, adapté à leur code.

Se replient de même : les tests instables corrigés après coup dans les dossiers des étapes passées (l'exception de `CLAUDE.md` disparaît avec eux), et les « Outillage » qui ont réparé `verifier.sh` ou la CI pour une étape déjà faite. Le dossier `06k-terminal/`, qui ne contient aujourd'hui que les soldes, disparaît : 6k le recréera en copiant 06j quand elle commencera.

La méthode, une étape après l'autre, de 01 à 06j :

1. **Le premier commit de l'étape** recopie le dossier refait de l'étape précédente, puis rejoue ce que l'étape y avait changé : une fusion à trois voies par fichier, entre l'ancienne copie, la nouvelle et l'ancien commit.
2. **Chaque commit suivant** est rejoué de même, dans l'ordre, et les correctifs de l'étape sont repliés en chemin. Un conflit se résout à la main, et `git rerere` retient la résolution pour les commits d'après.
3. **Le commit qui clôt l'étape** porte sa documentation, à sa place dans l'histoire : le `LISEZMOI.md` de l'étape, `historique/NN.md`, `DECISIONS.md` à jour, et `CLAUDE.md` court tel qu'il aurait dû être à ce moment. Le plan de l'étape entre dans `plans/NN/` à son début, ses relectures à sa fin.
4. **La vérification**, commit par commit : `verifier-historique.sh` limité au dossier de l'étape, les tests sur l'hôte sous le Linux de référence, les scénarios de QEMU. Puis une relecture de fond des correctifs repliés dans l'étape.
5. **Le tag `etape-NN`** sur le commit de clôture.

Le contrôle final, qui fait de cette refonte une réorganisation et pas une réécriture du noyau : le dossier `06j-multiprocesseur/` refait doit être identique au `06k-terminal/` d'aujourd'hui, à la documentation près, et chaque différence restante est listée et expliquée. De même, chaque étape refaite doit passer les tests que ses correctifs ont apportés.

Dans le même passage : l'atelier retiré, une ligne « Choix : » par choix de conception, les empreintes citées remises à jour. Tout se fait sur des branches locales ; une seule séance de signature à la fin, un seul push forcé.

La nouvelle histoire : environ 280 commits (les 196 commits d'étapes, une trentaine de fonctions des soldes qui deviennent des commits de leur étape, les clôtures, la part de code des « Outillage »), au lieu de 399.

### 2.2 Tes cinq points, à leur place dans l'histoire

**1. `plans/`.** Un dossier par étape, entré avec l'étape : `plans/06j-multiprocesseur/plan.md` au premier commit de 6j, ses relectures au dernier. Plus `plans/soldes/inventaire.md`, `plans/relecture-globale/` et ce plan. N'entrent pas : les notes de travail et de relais, les journaux, les traces (et jamais celle de `claude`). Des versions horodatées de la bibliothèque, je garde la dernière, et la première quand une relecture du plan la cite. Chaque fichier est balayé (jetons, clés, adresses) puis relu, puisque le dépôt est public.

**2. `CLAUDE.md` court, et un `LISEZMOI.md` par étape.** `CLAUDE.md` garde le but et l'architecture, la façon de travailler, les règles de l'historique git, « Tester sans écran », la feuille de route et où trouver le reste : 6 Ko au plus. Ce que dit aujourd'hui la section Outils va dans le `LISEZMOI.md` de chaque étape, tout ce qu'il faut pour construire et tester cette étape, rangé par thème. Comme chaque étape est refaite, chaque `LISEZMOI.md` naît avec son étape : pas d'exception à la règle des dossiers passés.

**3. `historique/`.** Un fichier par étape, écrit au commit qui la clôt, à partir du texte d'aujourd'hui (déplacé tel quel, plus ce que la refonte replie dans l'étape) ; `historique/debut.md` pour les décisions du départ, `relecture-globale.md`, `soldes.md` (le récit de ce qui s'est passé, qui reste vrai), `reste-a-faire.md`. `HISTORIQUE.md` devient l'index, environ 6 Ko.

**4. `DECISIONS.md`.** `outils/decisions.sh` le fabrique à partir des lignes « Choix : » des messages, rangées par étape, sans empreinte. Chaque clôture d'étape le refait, et `fin-d-etape` vérifie qu'il est à jour.

### 2.3 Ce que coûte le repli complet

- **145 correctifs** vers 12 étapes : 1 et 2 (un chacun), 6a (4), 6b (7), 6c (2), 6d (6), 6e (8), 6f (18), 6g (37), 6h (46), 6i (4), 6j (11). Entre la copie de 06j et `06k-terminal` d'aujourd'hui : 224 fichiers, 47 000 lignes ajoutées et 4 200 retirées.
- **Environ 630 portages** (un correctif posé dans une copie d'étape), puisque chacun suit dans toutes les étapes d'après. Les plus lourds sont les 37 de 6g et les 46 de 6h, portés dans trois ou quatre copies chacun, dans le réseau que 6h, 6i et 6j ont beaucoup retravaillé.
- **De vraies réécritures, pas seulement des rebasages.** Deux refontes faites pendant 6h remontent en 6g (« aucune allocation qui panique », « `unsafe` seulement dans les modules d'abstraction ») : les commits de 6h qui les précédaient doivent alors être écrits sous ces règles. Même chose pour les correctifs qui s'appuyaient sur le multiprocesseur de 6j et remontent en 6e ou 6f.
- **Environ 280 commits à revérifier un par un.** Ceux de 6h à 6j prennent des dizaines de minutes chacun : de l'ordre de 60 à 100 heures de machine, à deux QEMU au plus.
- **En fils :** un ou deux par étape jusqu'à 6e, trois à six pour chacune de 6f, 6g, 6h et 6j, soit de l'ordre de 30 à 45 fils, deux à quatre semaines. Pour comparer : les lots 5 et 6 des soldes, 84 commits, ont demandé 64 fils en 13 jours.
- **`main` gelée** pendant la refonte : tout commit neuf serait à replier lui aussi.

Les risques et leurs parades : un correctif mal porté dans une vieille étape (la vérification commit par commit, la relecture de fond par étape, et le contrôle final contre `06k-terminal`) ; une étape qui ne passe plus ses tests après un portage (elle bloque la suivante, on ne continue pas au-dessus d'une étape rouge) ; la fatigue d'un chantier long (une note de relais par étape, chaque étape finie est un point de reprise).

## 3. La racine vide

**La racine vide (décision de David, 11/12/2026, sur proposition du coordinateur)** : la chaîne refaite part d'un commit vide, posé sous l'actuel premier commit (« Projet : documentation, conventions et facon de travailler » ; l'étape 01 ne vient qu'en troisième). Ses deux intérêts : replier ou rebaser même le premier commit sans `--root`, et une souche neutre pour greffer d'autres lignées (Wasm, vrai matériel).

## 4. Les décisions de David

| | La question | La réponse |
|---|---|---|
| D1 | L'environnement de travail dans un dépôt à part | oui |
| D2 | Replier chaque correction dans son étape, malgré son coût | oui : « il me faut l'arbre le plus propre possible » |
| D3 | Une branche et une PR par travail, après la refonte | oui |
| D4 | Une ligne « Choix : » par choix de conception | oui |
| D5 | L'adresse noreply pour tous les commits | oui |
| D6 | Le dernier lot des soldes avant la refonte, ou après | avant |
