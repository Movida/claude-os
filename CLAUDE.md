# OS minimal pour Claude Code

Projet d'apprentissage : écrire soi-même, brique par brique, un OS x86 qui démarre sur du vrai matériel comme en VM, et qui fera tourner à terme le vrai Claude Code.

Architecture hybride :

- **WebAssembly est le format natif des programmes de l'OS.** Le noyau embarque un moteur Wasm, et chaque programme tourne dans le bac à sable Wasm (isolation à la façon de Nebulet), avec WASI comme interface système.
- **Une couche de compatibilité Linux minimale** sert uniquement à exécuter le binaire `claude` tel quel : un ELF x86_64 dynamique, qui demande aussi ld-linux et la glibc.
- Le socle natif est écrit en assembleur pour le démarrage (notre propre chargeur), puis en **Rust** pour le noyau (mémoire, interruptions, pilotes).

Le vrai Claude Code plutôt qu'un agent maison, parce que David veut utiliser son abonnement Claude, réservé aux applications officielles. Et il n'existe qu'en binaire natif : d'où la couche Linux à côté de Wasm.

Où trouver le reste : `HISTORIQUE.md` (l'index : la feuille de route, les récits, ce qui reste à faire), `DECISIONS.md` (tous les choix de conception), `<étape>/LISEZMOI.md` (la construire, la tester), `plans/`.

## Façon de travailler

- Le but est d'apprendre, pas d'aller vite. David apprend en lisant le code et ses commentaires, sans exercices pratiques : Claude écrit tout, y compris les morceaux qui comportent un vrai choix de conception.
- Pour chaque choix de conception, Claude retient l'option qui mène au meilleur noyau à terme (celle des noyaux modernes comme Linux, sauf raison contraire) et explique en commentaire les options écartées et pourquoi. Pas de `TODO(human)`.
- Le code est commenté en français et explique le *pourquoi*, pas seulement le *quoi*.
- Au plus bas niveau : aucune crate Rust qui fait le travail à notre place (pas de `bootloader`, `x86_64`, `pic8259`, `uart_16550`…). Le noyau n'utilise que `core` et `alloc` (les collections de Rust : `Vec`, `Box`, `String`…), avec notre propre allocateur ; tout accès au matériel passe par notre code. `unsafe` est cantonné aux modules d'abstraction de bas niveau (le matériel, la mémoire physique, les copies vers les programmes, la synchronisation, la bascule de contexte : leur liste est dans `noyau/src/main.rs`, et `#![deny(unsafe_code)]` le refuse ailleurs) ; chaque bloc dit pourquoi il est sûr (un commentaire `SAFETY:`). Les bibliothèques et la logique des appels système n'en ont pas. Aucune allocation qui panique : le noyau passe par `faillible.rs` et notre `Arc`.
- Les messages affichés par l'OS n'ont pas d'accents : la police du BIOS utilise la page de code 437, pas l'UTF-8.
- Une étape = un dossier numéroté (`01-boot/`, `02-…/`), chacun avec son propre Makefile. Une sous-étape porte sa lettre (`06a-memoire/`, `06b-…/`), avec son tag (`etape-06a`) et son propre fil de discussion.

## Historique git

Le dépôt (github.com/Movida/claude-os) doit se lire étape par étape.

- Un commit = un changement logique. Sujet sans accents : `Etape NN : ...`, `Outillage : ...` ou `Projet : ...`.
- Nouvelle étape : pas de commit de copie. Pour voir ce qu'une étape ajoute à la précédente, comparer les fichiers : `git diff --no-index 01-boot/boot.asm 02-mode-protege/boot.asm`. Une correction tardive ne touche que l'étape courante : les dossiers des étapes passées gardent ce qu'ils étaient.
- Un choix de conception important est écrit dans le message du commit qui l'implémente (« Choix de conception »), à côté de son code, et résumé par une ligne « Choix : » : `outils/decisions.sh` en fait `DECISIONS.md`, refait à la clôture de chaque étape.
- Avant le premier push d'une étape : relecture de fond, et chaque correction repliée dans le commit qui avait introduit le défaut. La marche à suivre est dans le skill `fin-d-etape`, dans l'atelier, un dépôt à part (le conteneur, ce skill) cloné dans `.devcontainer/` et ignoré ici ; `git clean -ffdx` l'effacerait.
- Étape vérifiée dans QEMU : tag `etape-NN` (à pousser depuis la VM de David, le proxy de la session cloud refuse les tags).
- On ne réécrit l'historique que tant que personne d'autre ne l'a récupéré ; ensuite, uniquement de nouveaux commits.

## À ne jamais oublier

- Rien de la machine n'entre dans l'image : ni outil (`outils/chaine-c.sh`), ni chemin, ni date. `empreintes/` a la liste de chaque étape, écrite à sa clôture ; `verifier.sh` la compare.
- Linux 6.18.33 est notre référence : ses sources se lisent dans cette version (`stable/linux.git`, `?h=v6.18.33`), pas v6.18 : la série stable change des comportements.
- Un test qui peut s'emballer se lance avec `ulimit -v` et `timeout`. Deux QEMU à la fois au plus, et rien ne se construit pendant qu'une vérification tourne.
- Le binaire `claude` : jamais commité ni publié. Jamais de trace `strace` de `claude` gardée ou montrée (elle pourrait contenir un jeton).
- Le jeton de l'abonnement : Claude ne le lit jamais, ne l'affiche pas, ne le passe ni dans une commande ni dans une variable. Lancer `make claude-bonjour` demande l'accord de David.

## Tester sans écran

Tout ce que l'OS affiche part aussi sur le port série COM1 (port 0x3F8). Pour vérifier une étape :

```sh
qemu-system-x86_64 -drive format=raw,file=boot.bin -display none \
  -serial file:serial.log -monitor unix:mon.sock,server,nowait
```

Puis lire `serial.log`. Pour une capture de l'écran, envoyer `screendump ecran.ppm` sur la socket du moniteur QEMU.

Une question sur ce que fait le noyau se pose d'abord à sa trace, sans le modifier, dans `06k-terminal/` : `make tracer` (les événements, avec les durées), `make flamme` (où passe le temps), `make panique` (les noms d'une suite d'appels). Chaque question ainsi résolue se note dans `historique/06k.md` (E7), jusqu'au 1er février 2027.

## Feuille de route

Fait : 1 à 6j, et le traçage du noyau, le premier chantier de 6k (`HISTORIQUE.md`). La suite :

- 6k. Un fuzzer d'appels système, comparé à Linux ; puis le port série devient un vrai terminal (termios, `/dev/tty`)
- 6l. `fork`, `execve`, un shell : l'outil Bash de Claude Code
- 6m. virtio-blk et un système de fichiers persistant (avec une couche VFS : des opérations par système de fichiers, que demandera ext2)
- 6n. Durcissement : KPTI, PCID, pages globales, ASLR, vDSO

Plus tard : un chargeur UEFI, un compilateur WebAssembly dans le noyau, les pilotes du vrai matériel.
