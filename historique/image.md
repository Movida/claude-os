# La même image partout (décembre 2026)

Un commit de ce dépôt donne une seule image, octet pour octet, sur tout Linux x86_64 dont la glibc est au moins la 2.38. Cela n'a pas toujours été vrai, et rien ne le disait. La conception, avec les mesures et les options écartées, est dans [`plans/image-reproductible/`](../plans/image-reproductible/conception.md) ; voici ce qui en est sorti.

**À quoi cela sert.** La CI teste l'image que David démarre, et plus une cousine. Une image se vérifie sans être publiée, ce qui compte ici : elle contient `claude`, qu'on ne redistribue pas. Et un outil qui change dans le dos du projet se voit, avec le nom du fichier qu'il a touché.

## Pourquoi un commit donnait plusieurs images

Trois choses qui ne sont pas dans le dépôt entraient dans la construction. Deux dossiers donnaient deux noyaux, et deux dates d'Ubuntu, cinquante programmes différents sur les soixante-treize fichiers de l'archive.

1. **Le dossier du dépôt.** Pour cargo, `wasm = { path = "../wasm" }` est un projet étranger à celui du noyau, qu'il désigne par son chemin absolu. Ce chemin entrait dans les messages de panique, et surtout dans l'identité de la crate, qui fait partie du nom de chaque fonction : un autre dossier, d'autres noms, donc un autre ordre des fonctions dans le noyau. Le remède habituel, `--remap-path-prefix`, n'efface que les messages : 346 000 octets différaient encore. Un espace de travail cargo par étape ôte les deux à la fois : cargo ne compte plus que le chemin depuis cette racine.
2. **Le composant `rust-src` de rustup.** Installé (rust-analyzer le demande), il remplace dans le noyau les chemins neutres de la bibliothèque standard, `/rustc/<commit>/…`, par ceux du disque. Le Makefile les remet toujours sous leur nom neutre (`CARGO_NOYAU`).
3. **La glibc et le gcc du jour.** `gcc -static` recopie dans chaque programme des morceaux de la `libc.a` de la machine, qu'Ubuntu corrige sans prévenir : trois versions en sept semaines, à l'automne 2026. `gcc`, les binutils, `nasm` et la glibc viennent maintenant de vingt-quatre paquets d'Ubuntu désignés par leur empreinte, extraits sans root dans `~/.cache/claude-os` (`outils/chaine-c.sh`).

Les remèdes ne sont pas ici, à la fin, mais là où les défauts étaient nés : l'espace de travail en 04, au premier noyau qui dépend d'une autre crate ; la chaîne C en 05, au premier `gcc -static` (décidé par David le 23 décembre 2026, pendant la refonte). Chaque étape de l'historique a donc une image qu'on retrouve, et tout ce qui partira d'une étape passée en hérite.

## Ce qui le vérifie

- **`empreintes/`**, une liste par étape close : l'empreinte du chargeur, du noyau, de chaque entrée de l'archive avec ses droits, de l'archive, de l'image. Une liste plutôt qu'une seule empreinte, parce qu'elle dit « `/bin/tcp` est différent », et la panne est trouvée. `outils/empreintes.sh` l'écrit, `verifier.sh` la compare à chaque construction. Elle s'écrit au commit qui clôt l'étape, jamais avant : une empreinte tenue à chaque commit changerait la même ligne à chaque fois, et tout rebase deviendrait un conflit.
- **`outils/deux-systemes.sh`**, dans la CI, pour l'étape qu'on écrit et qui n'a pas encore sa liste : chaque image construite deux fois, sur Ubuntu 24.04 et dans une Debian 13, sous un autre utilisateur, dans un autre dossier, un autre fuseau, avec d'autres droits. Deux fois la même machine ne prouverait rien : elle a deux fois le même `gcc`. Et dans la Debian, `gcc`, `ld` et les autres outils que la chaîne remplace sont des leurres, qui échouent en disant leur nom.
- **`verifier.sh`** refuse aussi un noyau qui contient le chemin d'un fichier de la machine : une crate prise hors du dossier de l'étape, ou `rust-src`.
- **Le tag signé** de chaque étape finit par l'empreinte de son image : la signature de David la couvre.

Chaque défaut a été semé exprès, pour voir que le contrôle le voyait et nommait le bon fichier : la date de compilation dans un programme C, un programme fait par le `gcc` de la machine, une crate prise hors de l'étape, une ligne ôtée d'une liste, la liste d'une étape close effacée.

## Ce que cela ne dit pas

Que ce qu'on télécharge est sain : la version de Rust, les paquets d'Ubuntu et `claude` sont figés et vérifiés par leur empreinte, pas relus. Et si les trois sources des paquets disparaissent, un ancien commit ne se construit plus sans une copie de la chaîne : le dossier `~/.cache/claude-os/chaine-c-20261024`, pris sur une autre machine, convient, et `chaine-c.sh` en revérifie chaque fichier.

Jamais sur l'image de `make claude-bonjour`, qui contient le jeton de David : l'empreinte d'un petit fichier secret est déjà un renseignement sur lui.
