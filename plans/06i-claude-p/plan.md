# Sous-étape 6i : la première réponse de Claude, et le verrou de la mémoire qui dort

Version 2 : la relecture indépendante du plan (26 constats, 1 grave, 7 moyens ; `relecture-plan.md`) est intégrée, voir la section 8.

Écrit le 7 novembre 2026, au début du fil de 6i, contre le code de `06h-tcp/` (tag `etape-06h`), `CLAUDE.md`, `HISTORIQUE.md` (sections 21 à 25, dont « Reste à faire »), le découpage de l'étape 6 (`plans/06a-memoire/plan.md`), les sources de Linux 6.18, et des mesures faites ce jour : `claude -p` sur l'hôte, sous le filtre qui imite notre noyau, contre une fausse API ; et notre noyau de 6h instrumenté, dans QEMU (une copie jetable, hors du dépôt).

Dossier : `06i-claude-p/`, tag `etape-06i`.

---

## 1. En bref

Le découpage de l'étape 6 donne deux choses à 6i : **la première vraie réponse de Claude** (`claude -p "bonjour"` avec l'abonnement de David, par un jeton longue durée) et **le verrou de la mémoire qui dort** (le `mmap_lock` de Linux, ajouté par la relecture globale). « Reste à faire » lui donne aussi trois dettes : les appels que `claude -p` demande encore (`copy_file_range`, `sendfile`, `fadvise64`, `inotify_init1`), le contrôle « memoire rendue » qui échoue après `claude -p`, et le dossier courant du lanceur (`/`, que l'utilisateur 1000 ne peut pas écrire).

Les mesures changent l'ordre des risques :
- **`claude -p` sait déjà répondre avec les appels de 6h.** Sur l'hôte, sous le filtre seccomp qui ne laisse passer que les 143 appels de notre noyau, contre une fausse API locale (`ANTHROPIC_BASE_URL`), il affiche la réponse et rend 0. La première réponse ne demande donc aucun appel neuf : le risque est ailleurs (le jeton, la durée sous QEMU). Avec un jeton OAuth (faux), il fait en plus quatre connexions TLS à api.anthropic.com (le profil du compte), qu'il tolère de voir échouer.
- **Les 43 pages de « memoire rendue : ECHEC » sont exactement les fichiers laissés par Claude.** Effacés par un programme juste après (`effacer`, mesure jetable), le noyau rend +43 pages : aucune fuite. Le contrôle a besoin d'un moyen de dire « ces commandes ensemble doivent tout rendre ».
- **Le verrou du processus coupe peu les interruptions pendant `claude -p`** : le plus long, sous TCG, est un `mprotect` (1,1 ms) ; le record appartient à la console (2 à 6 ms par ligne, le port série attendu octet par octet : la dette de 6k). Mais un `munmap` ou un `madvise` coûte en proportion de sa taille, et un programme qui rend des centaines de Mio les coupe d'autant : c'est ce que corrige le verrou qui dort, et ce que l'outil de mesure montrera avant et après.

Le jalon : sur le port série, la réponse de Claude à « bonjour », par `make claude-bonjour` sur la machine de David (jamais dans la CI). Et dans la CI, la même réponse venue d'une fausse API servie par QEMU, sans jeton ni Internet.

---

## 2. Ce qui a été mesuré

### 2.1 `claude -p` sur l'hôte, contre une fausse API

Une fausse API de Messages (Python, hors dépôt) répond à `POST /v1/messages` par un flux SSE (message_start, content_block_start, un content_block_delta, content_block_stop, message_delta, message_stop). `env -i HOME=<neuf> ANTHROPIC_BASE_URL=http://127.0.0.1:N ANTHROPIC_API_KEY=faux CLAUDE_CODE_MAX_RETRIES=0 DISABLE_AUTOUPDATER=1 claude -p bonjour` :
- une seule requête, `POST /v1/messages?beta=true`, `stream: true` ; la réponse s'affiche, code 0, 4 s (dont 3 s d'attente de l'entrée standard : « no stdin data received in 3s » ; avec `< /dev/null`, plus d'attente) ;
- **sous le filtre `reseau6h`** (les appels de notre noyau à la fin de 6h, sans `rseq` ; AF_INET et AF_UNIX seulement) : la même réponse, code 0. ENOSYS reçus : `clone3` (le seccomp de Docker, pas nous), `copy_file_range`, `sendfile`, `fadvise64`, `inotify_init1` (deux fois), `rseq`, `vfork` (7 fois : git, rg ; 6l) ; EAFNOSUPPORT : AF_INET6 (5), AF_NETLINK (1) ;
- avec `CLAUDE_CODE_OAUTH_TOKEN=faux` au lieu de la clé : `Authorization` au lieu de `x-api-key`, le modèle choisi change, et quatre connexions à 160.79.104.10:443 (api.anthropic.com, malgré `ANTHROPIC_BASE_URL`) qui échouent sans l'arrêter ;
- sans filtre : `copy_file_range` (la copie de sauvegarde de `.claude.json`) ; `inotify_init1`, puis deux `inotify_add_watch` (le dossier de ses réglages, et une sonde dans son dossier temporaire, qu'il modifie pour voir si la surveillance marche) et deux `inotify_rm_watch` (les noms des appels seulement : la règle de CLAUDE.md sur les traces de `claude`, même avec une fausse clé ; les traces de la mesure sont effacées) ;
- fichiers laissés : `.claude.json`, `.claude/backups/.claude.json.backup.<date>`, `.claude/projects/<dossier courant>/<session>.jsonl` (la conversation), `.claude/projects/<...>/memory/`, `.claude/sessions/`.

Le jeton : `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=N` fait lire le jeton dans `/proc/self/fd/N`, ou directement dans le descripteur si l'ouverture est refusée (EACCES, EPERM). Il ne l'écrit sur disque que dans les sessions distantes (`CLAUDE_CODE_REMOTE`).

### 2.2 Notre noyau de 6h, instrumenté (copie jetable)

Pour chaque endroit qui prend un `Verrou` (par `#[track_caller]`, jusqu'à `processus::avec` et `vfs::avec`), le temps le plus long passé interruptions coupées, au TSC :
- **`make claude-p`** (QEMU sans accélération) : la console, 3,9 ms au plus, 27 fois plus d'1 ms ; le générateur aléatoire, 0,9 ms (le réensemencement, sous `spin_lock_irqsave` chez Linux aussi) ; la PCI et virtio au démarrage, 0,2 ms ; rien du processus au-dessus de 0,1 ms ;
- **le démarrage complet** (`make test`, tous les programmes) : la console partout (2 à 6 ms) ; puis la résolution d'un chemin sous le verrou des fichiers, 1,2 ms ; un `mprotect` sous le verrou du processus (`linux.rs:890`), 1,1 ms ; le reste sous 0,8 ms.
- **la mémoire rendue** : `claude -p` -43 pages, puis `effacer /home/utilisateur` +43 pages. Aucune fuite.

Le temps mesuré sous TCG est 10 à 30 fois celui d'un vrai processeur, mais les proportions tiennent : le coût d'un `munmap`, d'un `madvise(MADV_DONTNEED)` ou d'un `mprotect` sous le verrou du processus croît avec la taille de la plage (`claude` rend 54 Mio d'un coup ailleurs que dans `-p`), et le même défaut existe pour les fichiers (un gros fichier effacé rend ses pages sous le verrou des fichiers).

---

## 3. Conception

### 3.1 Le verrou qui dort, en lecture et en écriture (`rw_semaphore`)

Une primitive de plus dans `attente.rs`, à côté du `Mutex` (le `mutex` de Linux) : **`VerrouLE<T>`** (« lecteurs-écrivain »), pris par `lire()` (une garde qui donne `&T`) ou `ecrire()` (une garde qui donne `&mut T`).
- **La politique de Linux 6.18** (`kernel/locking/rwsem.c`, « phase-fair ») : une file unique, dans l'ordre d'arrivée ; un lecteur qui arrive alors que quelqu'un attend se range dans la file (un écrivain n'attend pas sans fin derrière un flot de lecteurs) ; à la libération, si le premier qui attend est un écrivain, il reçoit le verrou ; sinon, tous les lecteurs de la file le reçoivent ensemble (256 au plus), les écrivains gardant leur place. **Le verrou est remis** à qui est réveillé (le `waiter->task = NULL` de Linux) : il n'a pas à le reprendre, personne ne passe devant. Il faut pour cela savoir, pour chaque entrée de la file, si elle attend en lecture ou en écriture : un champ de plus dans `EntreeAttente`.
- **`retrograder`** (le `downgrade_write`) : l'écrivain devient lecteur et laisse entrer les lecteurs qui attendent en tête ; pour la faute qui doit d'abord étendre la pile (3.2).
- **Pas de sommeil « tuable »** (`TASK_KILLABLE`, `mmap_read_lock_killable`) en 6i : voir la section 8 (constats 1 et 3) ; avec le disque, en 6m.
- **`might_sleep`** : prendre un verrou qui dort sous un `Verrou` (interruptions coupées) arrête le noyau, avec l'endroit (`#[track_caller]`), au lieu de s'endormir verrou tenu (ce qu'`ordonnancer` refuse déjà, mais plus loin, sans dire qui).
- Options écartées : réveiller tout le monde et laisser chacun retenter (le « troupeau », et un écrivain qui peut perdre à chaque fois) ; donner la priorité aux écrivains (des lecteurs affamés) ; un verrou à attente active en lecture-écriture (`rwlock_t`) : c'est lui qui coupe les interruptions.
- UNIPROCESSEUR : l'état du verrou est sous un `Verrou` court ; 6j y ajoutera l'attente active optimiste de Linux (`rwsem_optimistic_spin`), qui n'a de sens qu'avec plusieurs processeurs.

### 3.2 La mémoire d'un processus sous son propre verrou (`mmap_lock`)

Aujourd'hui, `Processus` (sous un `Verrou` : interruptions coupées) contient la mémoire, les descripteurs, les signaux, le dossier courant, les fils. Linux sépare : `mm->mmap_lock` (un `rw_semaphore`) pour la mémoire, de courts verrous à attente active pour le reste (`files->file_lock`, `sighand->siglock`, `fs->lock`). On fait de même pour la mémoire, et seulement elle : le reste ne tient le verrou que le temps de lire ou changer un champ.
- **`Entree`** (processus.rs) reçoit `memoire: VerrouLE<Option<Memoire>>` à côté de `processus: Verrou<Option<Processus>>`. `processus::memoire_lue(|m| ...)` et `memoire_ecrite(|m| ...)` (et `_de_pid` pour /proc) remplacent `processus::avec(|p| p.memoire...)` (une vingtaine d'endroits).
- **Qui prend quoi**, comme Linux : en **écriture** mmap, munmap, mprotect, brk, madvise qui retire des pages, mremap (absent), la fin du processus (`exit_mmap`) ; en **lecture** la faute de page, la faute provoquée d'un futex (`fixup_user_fault`), /proc/<pid>/maps et statm, getrusage (le pic), le message d'un programme arrêté.
- **Les tables de pages sous un verrou court à elles** (le `page_table_lock` de Linux) : plusieurs fautes, en lecture, peuvent être en cours à la fois (préemptées, et en 6j sur plusieurs processeurs) et toucher les mêmes tables. `Memoire.espace` devient un `Verrou<EspaceUtilisateur>`. Un écrivain, qui a `&mut Memoire`, y accède par `Verrou::get_mut` (le `Mutex::get_mut` de la bibliothèque standard), sans le prendre ni couper les interruptions : c'est ce qui rend un gros `munmap` interruptible. La faute prépare tout hors du verrou court (le cadre neuf, mis à zéro ; la page du fichier, prise au cache), puis le prend juste pour poser l'entrée, si elle est encore vide (sinon un autre fil l'a posée : on rend le cadre), comme `do_anonymous_page` et `finish_fault`.
- **La faute de page rouvre les interruptions** (`do_user_addr_fault`) : toujours depuis le programme ; depuis le noyau, si le code interrompu les avait. Puis `lock_mm_and_find_vma` de Linux 6.18 : lecture ; si l'adresse est sous la pile et que la pile doit grandir, rendre la lecture, prendre l'écriture, revérifier, étendre (la leçon de StackRot, CVE-2023-3269), rétrograder, servir.
- **Les autres exceptions d'un programme** (la zone du code pour le message) rouvrent aussi les interruptions avant de lire sa mémoire (le `cond_local_irq_enable` de Linux).
- **Une faute du noyau qui ne peut pas dormir** : sous un `Verrou` (des interruptions coupées par le noyau), ou quand la tâche tient déjà la mémoire de son processus (une copie sous le verrou de la mémoire : la règle de processus.rs, « jamais de copie sous le verrou », s'étend à lui). La première rend EFAULT si la copie s'est déclarée sans faute (`sans_faute_servie`, le `pagefault_disable` du futex), et arrête le noyau sinon ; la seconde arrête le noyau, avec l'endroit (Linux : un interblocage, que lockdep signale). Un drapeau par tâche dit qu'elle tient la mémoire de son processus.
- **Les rendus en écriture rendent les cadres par lots**, interruptions actives : le `Lot` actuel (le `mmu_gather`), sans verrou court. UNIPROCESSEUR : avec plusieurs processeurs, le vidage des TLB des autres (6j).
- Options écartées : les verrous par zone de Linux 6.4+ (`lock_vma_under_rcu`) : ils demandent RCU, que nous n'avons pas, et ne servent qu'avec plusieurs processeurs (à revoir en 6j) ; garder un seul verrou de processus qui dort pour tout (Linux l'a fait, `mm->mmap_sem`, mais séparé du reste dès le début) : `poll` et les signaux prennent le processus depuis des contextes qui ne peuvent pas dormir.

### 3.3 Les statistiques des verrous (le `lock_stat` de Linux)

L'outil de la mesure 2.2, gardé : une fonctionnalité de cargo (`verrous`), comme `trace`, et `make verrous`, qui lance le démarrage de l'étape avec : pour chaque endroit qui prend un `Verrou` (par `#[track_caller]` jusqu'aux fonctions qui le prennent pour les autres), le temps le plus long interruptions coupées, et combien de fois au-delà d'1 ms, affichés à la fin de chaque programme. Sans la fonctionnalité, rien n'est compté (aucun coût). Linux : `CONFIG_LOCK_STAT` (`/proc/lock_stat`, `holdtime-max`) et le traceur `irqsoff`. Il dira ce que le verrou de la mémoire a changé, et servira à 6j (la contention) et à 6k (la console). Option écartée : un seuil d'ECHEC dans `verifier.sh` (sous TCG, le temps dépend de la machine hôte, et la console dépasse tout jusqu'à 6k).

### 3.4 Le lanceur, un peu plus près d'un shell

Trois ajouts à `formats/src/commande.rs` et au lanceur, toujours un sous-ensemble strict de `sh` (vérifié par le `sh` de la machine, comme le reste) :
- **les redirections d'entrée** `< chemin` et `N< chemin` (N de 0 à 9) : le lanceur ouvre le fichier en lecture (avec les droits du noyau, comme un init ou un shell root) et le donne au programme sous ce numéro. Pour `< /dev/null` (sinon `claude -p` attend 3 s son entrée standard) et pour le jeton (3.6). Seulement l'entrée : rien ne demande encore `>` ;
- **`cd /chemin`**, seul sur sa ligne : le dossier courant des programmes lancés ensuite (la dette « dossier courant du lanceur » : `claude` travaille dans `/home/utilisateur`, où l'utilisateur 1000 peut écrire, comme dans un projet) ;
- **le groupe `{` ... `}`**, chaque accolade seule sur sa ligne : « memoire rendue » est mesuré pour le groupe entier, au `}`, et pas pour chaque programme qu'il contient. C'est la dette du contrôle : `claude -p`, `arbre` qui liste ce qu'il a laissé, puis **`effacer`** (un nouveau programme de test, `rm -r` du contenu d'un dossier, testé aussi sur l'hôte) forment un groupe, qui doit tout rendre, à la page près. Une fuite dans le chemin des fichiers (créer, renommer par-dessus, effacer) se verrait là, ce que le simple ECHEC d'avant cachait. `arbre` descend désormais à toute profondeur (il s'arrêtait à 3 niveaux, et ne montrait pas la conversation gardée par Claude).
- Options écartées : compter ce que garde le tmpfs et le retrancher (exact pour les pages des fichiers, pas pour leurs inodes et leurs noms, pris au tas parmi d'autres objets) ; une directive hors de `sh` (le fichier ne pourrait plus être lancé tel quel par un shell en 6l).

### 3.5 Les appels qui manquent à `claude -p`

Comme Linux 6.18 (`fs/read_write.c`, `mm/fadvise.c`, `fs/notify/`), chacun vérifié sur l'hôte par un programme de test (`linux/copies.c`, `linux/surveillance.c`) puis dans notre noyau :
- **`fadvise64`** : les vérifications de Linux (EBADF, ESPIPE sur un tube ou une socket, EINVAL sur un conseil inconnu ou une longueur négative), puis rien : sur tmpfs, Linux ne fait rien non plus (pas de lecture anticipée sans disque) ;
- **`copy_file_range`** : entre deux fichiers ordinaires du même système de fichiers, par le cache des pages (la copie générique `splice_copy_file_range`), positions fournies ou celles des fichiers, `flags` à 0, les erreurs de Linux (EXDEV, EINVAL sur une plage qui se chevauche dans le même fichier, EBADF, EISDIR, EFBIG...) ;
- **`sendfile`** : d'un fichier ordinaire vers tout descripteur (fichier, tube, socket), position fournie ou celle du fichier, par blocs, interruptible comme une écriture ;
- **inotify** (`inotify_init1`, `inotify_add_watch`, `inotify_rm_watch`) : une file d'événements par instance, lue par `read` (`struct inotify_event` et son nom), `poll` et epoll, FIONREAD ; les événements de Linux posés aux mêmes endroits que ses `fsnotify_*` (création, effacement, renommage avec son cookie, écriture et troncature, attributs, ouverture, lecture, fermeture, et `IN_DELETE_SELF`, `IN_MOVE_SELF`, `IN_IGNORED`, `IN_Q_OVERFLOW`) ; les limites de `/proc/sys/fs/inotify` (128 instances, 8192 surveillances... celles de 6.18, à relire) ; la fusion d'un événement identique au dernier de la file. C'est le plus gros morceau de l'étape.

### 3.6 Le jeton de l'abonnement

- **David le crée** : `claude setup-token` dans un terminal (celui de VS Code dans le conteneur), puis `make jeton` (`outils/jeton-claude`), qui le lui demande sans l'afficher (`read -rs`) et l'écrit dans `~/.claude/claude-os/jeton`, droits 0600, dossier 0700. Pourquoi là : `~/.claude` est le volume du conteneur qui survit aux reconstructions (`devcontainer.json`), là où Claude Code garde déjà ses propres identifiants ; `~/.cache` et `/tmp` sont effacés à chaque reconstruction. Jamais dans le dépôt, jamais dans la CI, jamais dans le fil.
- **`make claude-bonjour`** : refuse sans jeton (en disant comment le créer) ; construit l'archive et l'image dans un dossier privé (`mktemp -d`, umask 077), où le jeton devient `/etc/claude/jeton` (0400, root) ; lance QEMU, attend la fin de Claude (240 s au plus), affiche la réponse, efface l'image et l'archive. `/etc/demarrage` de cette image : `cd /home/utilisateur`, puis `HOME=/home/utilisateur CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3 DISABLE_AUTOUPDATER=1 /usr/local/bin/claude -p bonjour < /dev/null 3< /etc/claude/jeton`. Le jeton n'est ni dans l'environnement, ni dans `/etc/demarrage` (lisible par tous) : c'est le lanceur, avec les droits du noyau, qui ouvre le fichier et le passe au programme, comme `LoadCredential=` de systemd. Claude, qui tourne sous l'utilisateur 1000, se voit refuser `/proc/self/fd/3` (EACCES, comme sous Linux : il faut le droit de lire le fichier) et lit alors le descripteur lui-même.
- **Ce que voit le journal** : la réponse de Claude, les lignes du noyau, la liste des fichiers laissés (noms et tailles). Jamais le jeton, ni une trace des appels de `claude` (`make trace` reste sur `--version`).

### 3.7 La fausse API, pour la CI

`outils/serveur-http` (sh et awk, lancé par QEMU pour chaque connexion vers 10.0.2.100:80) répond aussi à `POST /v1/messages` : il lit le corps (sa longueur, `Content-Length`), puis renvoie le flux SSE d'une réponse fixe, en texte ASCII. `make claude-p` (et donc `make tests-qemu`, la CI) lance dans un groupe : `claude -p` contre la vraie API avec une fausse clé (« Invalid API key » : DNS, TCP, TLS, comme en 6h), puis contre la fausse API (`ANTHROPIC_BASE_URL=http://10.0.2.100`) : la réponse fixe, code 0 ; `arbre` ; `effacer` ; et le groupe dit « memoire rendue : ok ». Une trentaine de secondes de plus sous QEMU.

---

## 4. Les commits

Dans `06i-claude-p/`, créé par le premier (pas de commit de copie). L'ordre suit les dépendances ; chacun construit, passe `verifier.sh` de l'étape et, à partir du 6, `make claude-p`.

| | Commit | Contenu | Vérifié par |
|---|---|---|---|
| 0 | Outillage (si besoin) | `actions/cache` sur Node 20 (déprécié) : la version qui tourne sur Node 24, si elle existe ; sinon rien | la CI |
| 1 | Etape 06i : les statistiques des verrous | 3.3 : fonctionnalité `verrous`, `make verrous`, `#[track_caller]` jusqu'aux fonctions qui prennent un verrou pour les autres | `make verrous` (la table de 2.2) |
| 2 | Etape 06i : le verrou qui dort en lecture et en ecriture | 3.1 : `VerrouLE`, `retrograder`, `might_sleep` (verrou court tenu, ou dans une interruption), le détecteur d'interblocage ; auto-test au démarrage (sept tâches du noyau : ordre de passage, lecteurs ensemble, écrivain qui n'attend pas sans fin, rétrogradation) | verifier |
| 3a | Etape 06i : les tables de pages sous leur propre verrou | 3.2, première moitié : `Memoire.espace` sous un verrou court, la faute en lecture (`servir(&self)`), la page neuve préparée avant, la page d'un fichier tenue et revérifiée ; encore sous le verrou du processus | verifier |
| 3b | Etape 06i : la memoire du processus sous un verrou qui dort | 3.2, seconde moitié : `VerrouLE<Option<Memoire>>`, la faute interruptions actives, `servir_faute` (la pile qui grandit en écriture, rétrogradée), la règle des copies vérifiée à chaque copie ; le message dit ce qu'a changé `make verrous` | verifier, `make verrous`, `make claude-p`, `linux/fautes.c` (des fils qui fautent pendant que d'autres font munmap, mprotect et madvise, une pile qui grandit, puis `exit_group` au milieu, répété) |
| 4a | Etape 06i : les redirections d'entree dans /etc/demarrage | 3.4 (redirections) ; tests de `formats` contre `dash` ; `linux/redirections.c`, lancé avec `< fichier` et `3< fichier`, lit ce qu'on lui a ouvert, puis `fchmod(3, 0)` et `/proc/self/fd/3` lui rend EACCES (comme sous Linux) | tests-hote, verifier |
| 4b | Etape 06i : cd dans /etc/demarrage | 3.4 (`cd`, PWD et OLDPWD) ; tests contre `dash` | tests-hote, verifier |
| 5 | Etape 06i : les groupes, et la memoire rendue d'un groupe | 3.4 (groupes), `linux/effacer.c`, `arbre` sans limite de profondeur | tests-hote, verifier |
| 6 | Etape 06i : fadvise64, copy_file_range et sendfile | 3.5 ; `linux/copies.c` | tests-hote, verifier |
| 7 | Etape 06i : inotify | 3.5 ; `linux/surveillance.c` ; `/proc/sys/fs/inotify` | tests-hote, verifier |
| 8 | Etape 06i : la fausse API, et claude -p qui repond | 3.7 ; `claude-p-attendu.txt` | `make claude-p`, tests-qemu |
| 9 | Etape 06i : la premiere reponse de Claude | 3.6 ; `make jeton`, `make claude-bonjour` | `make claude-bonjour` (sur la machine de David) |
| 10 | Outillage : les pieges de 6i | skill fin-d-etape, si 6i en apprend | |
| 11 | Projet : etape 06i terminee | CLAUDE.md, HISTORIQUE.md (dont : la CI revenue au vert le 6 novembre), README | |

Puis la relecture de fond (skill `fin-d-etape`) : des relecteurs indépendants, les corrections repliées dans leur commit, la vérification commit par commit, le tag `etape-06i`.

---

## 5. Ce qui part dans « Reste à faire »

- **Le verrou des fichiers coupe aussi les interruptions** (mesuré : 1,2 ms pour une résolution de chemin sous TCG ; un gros fichier effacé rend ses pages d'un trait) : avec la couche VFS de 6m (le `i_rwsem` de Linux, des verrous par inode), la même transformation que 6i pour la mémoire. Ajouté à la ligne de 6m.
- `vfork`/`execve` (git, rg) : 6l, déjà écrit. AF_INET6 et AF_NETLINK : écarts voulus, déjà écrits.
- La console qui attend le port série (2 à 6 ms interruptions coupées par ligne sous TCG) : 6k, déjà écrit ; `make verrous` le chiffrera.

---

## 6. Risques

- **La durée sous QEMU** : `claude -p` contre la vraie API avec un vrai jeton, le modèle qui réfléchit, le flux qui dure plus que « Invalid API key ». 240 s devraient suffire ; à mesurer au premier essai.
- **Le jeton refusé par l'API pour son étendue** (un jeton de `setup-token` n'a que l'inférence) : le profil échoue, Claude continue (mesuré avec un faux jeton : il tolère). À voir au premier essai.
- **Le verrou de la mémoire touche au cœur** : toute faute de page, tout appel de la mémoire. Un oubli (une copie sous le verrou, une prise sous un `Verrou`) arrête le noyau avec l'endroit, plutôt que de se taire ; les tests de fils de 6e et 6f (courses, suspendre, fils) et `claude` lui-même le mettront à l'épreuve.
- **inotify** est le plus gros morceau, et Claude ne s'en sert que pour surveiller ses réglages : s'il prend trop, il peut passer après le jalon (commits 8 et 9 avant 7), sans rien changer d'autre.

---

## 7. Ce que David doit faire

1. Dire si le plan lui va (et s'il veut un autre nom que `make claude-bonjour`).
2. Quand il veut (avant le commit 9) : `claude setup-token` dans un terminal du conteneur, puis `make jeton` dans `06i-claude-p/` (après le commit 9), ou, plus tôt, `mkdir -p -m 700 ~/.claude/claude-os && (umask 077; read -rs j && printf '%s\n' "$j" > ~/.claude/claude-os/jeton)` puis coller le jeton. **Ne jamais coller le jeton dans le fil.**
3. Son accord pour que je lance `make claude-bonjour` pendant la mise au point (chaque essai : une petite requête sur son abonnement).

---

## 8. Ce que la relecture a changé (version 2)

Le relecteur a lu le plan contre le code de 6h, les sources de Linux 6.18, libslirp 4.7.0 et `dash`, avec des sondes sur l'hôte. Ce que j'en retiens, par constat :

- **1 (grave) et 3 : le sommeil « tuable » est retiré de 6i.** La course décrite (le verrou remis à une tâche que la fin de son groupe réveille aussi) n'existe que si l'attente peut finir autrement que par la remise. Sans sommeil tuable, l'attente d'un `VerrouLE` est ininterruptible : seule la remise la finit, et la tâche vérifie au réveil, sous le verrou de l'état, qu'elle n'est plus dans la file (la file elle-même tient lieu du `waiter.task` de Linux ; la remise ne passe jamais par `FileAttente::reveiller` et son saut des tâches déjà réveillées). Pourquoi pas de tuable : chez Linux, il sert parce que celui qui tient la mémoire peut attendre le disque ; chez nous, il n'attend jamais rien (pas de disque avant 6m, une allocation qui manque échoue). Les pièges du constat 3 (`exit()` d'un fil qui n'est pas mortel, `kill -9` qui ne réveille pas un tuable, les prises qui ne doivent pas l'être) viendront avec lui, en 6m, dans « Reste à faire ». Le test du constat 1 est gardé : `exit_group` pendant que des fils se disputent la mémoire, répété (`linux/fautes.c`, commit 3b).
- **2 : la politique, décrite telle qu'elle est.** Comme Linux pour les lecteurs (remis ensemble, tous ceux de la file, à la libération et à la rétrogradation). Un écart pour les écrivains : remis directement, là où Linux réveille l'écrivain et le laisse se faire voler le verrou jusqu'au drapeau HANDOFF (4 ms) ; et un lecteur qui arrive ne vole pas un verrou libre quand quelqu'un attend. Sur un seul processeur, voler ne fait gagner que la bascule vers la tâche réveillée ; le prix de la remise stricte (un « convoi » d'écrivains) est écrit. UNIPROCESSEUR : 6j y reviendra, l'attente active de Linux supposant le vol.
- **4 : `might_sleep` regarde aussi « dans une interruption ».** Un compteur d'imbrication des interruptions matérielles (le `in_interrupt()` de Linux), qui servira à 6j.
- **5 : le détecteur d'interblocage parle d'un verrou de mémoire perdu.** Plus aucune tâche prête et un programme qui attend la mémoire de son processus : personne ne peut la rendre (celui qui la tient ne dort jamais), le noyau s'arrête en le disant.
- **6 : la copie à l'écriture.** Déjà faite sous le verrou des tables, qui relit l'entrée (l'équivalent de `pte_same`) ; seule la page neuve est préparée avant. Le texte de 3.2 le dit.
- **7 et 8 : la règle des copies vérifiée à chaque copie**, pas seulement quand la page manque (le `__might_fault` de Linux) : sous un `Verrou`, ou sous la mémoire du processus, le noyau s'arrête au premier passage. À la faute, l'ordre de Linux : SMAP, pas de processus (EFAULT), `sans_faute` (EFAULT), un `Verrou` ou la mémoire tenus (arrêt), interruptions coupées dans le code interrompu (arrêt : Linux ne sert jamais cette faute), puis servir.
- **9 : « comme Linux », corrigé.** munmap, MADV_DONTNEED et la fin du processus prennent la mémoire en écriture (Linux : rétrograde avant de rendre les pages, ou ne prend que le verrou de la zone) ; getrusage et statm la lisent (Linux lit des compteurs). Écrits comme écarts, avec une ligne UNIPROCESSEUR : sur un seul processeur, une faute qui attend un munmap n'attend que le processeur, qu'il occupe de toute façon.
- **10** : `retirer_projections` (la troncature) prend la mémoire en lecture et les tables tranche par tranche ; l'ordre « verrou d'un inode, puis mémoire » écrit en tête de processus.rs ; `peupler` et le futex ne font jamais grandir la pile.
- **11** : la ligne « Piles du noyau » regardée à chaque commit (8 416 octets sous `make claude-p` avec le verrou de la mémoire, comme avant).
- **12 à 14 : le lanceur suit `dash` à la lettre.** Un groupe est lu en entier avant d'en lancer une ligne, refusé en entier s'il est vide, sans `}`, ou si une ligne est refusée ; `} &` et les groupes imbriqués refusés ; `&` dans un groupe seulement si un `wait` le suit avant le `}`. La mémoire se mesure du `{` au `}`, et aucun programme du groupe ne dit la sienne. Redirections : un seul chiffre fait un numéro, `<` finit un mot, `<<`, `<>`, `<&` refusés, ouverture de gauche à droite, une ouverture qui échoue saute la commande. `cd` : `PWD` (et `OLDPWD`) dans l'environnement des programmes, comme `dash`.
- **15 et 16 : le jeton hors de `~/.claude`**, que les sessions de Claude Code parcourent : `~/.config/claude-os/jeton` (0600, dossier 0700). Le jeton ne passe que de fichier à fichier, jamais par une variable de make ou de shell ; l'image se construit dans `~/.config/claude-os/image/`, vidée au début et à la fin (trap) ; `ulimit -c 0`. Une règle dans CLAUDE.md : ne jamais lire ce fichier. Le volume du conteneur ne garde que `~/.claude` : après une reconstruction, `make jeton` à refaire. Un volume à part pour lui est possible (une ligne de `devcontainer.json`, et une reconstruction) : à David de dire.
- **17 et 18** : le test de `/proc/self/fd/3` par `fchmod(3, 0)` sur un fichier à soi ; le descripteur 3 hérité, pour 6l, dans « Reste à faire ».
- **19 et 20 : la fausse API** lit le corps par `head -c` (Content-Length sans tenir compte de la casse, CR retiré), répond `text/event-stream` avec `Connection: close`, le flux dans un fichier de l'étape ; `make claude-p` attend la ligne du groupe, ses lancements ont `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, et sa durée sera mesurée dans la CI.
- **21 à 24** : les erreurs et les règles de Linux relevées par les sondes (fadvise : ESPIPE pour un tube seulement ; copy_file_range : EOVERFLOW, EBADF pour O_APPEND, `do_splice_direct` ; sendfile : EINVAL vers O_APPEND, une écriture dont la source est dans le noyau ; inotify : la limite des surveillances d'après la mémoire, la fusion avec le dernier événement seulement, IN_DELETE_SELF au dernier `close`, un événement posé sous un `Verrou` seulement) sont la liste de travail des commits 6 et 7.
- **25 : le découpage.** Le commit 3 en deux (3a : les tables sous leur verrou court, la faute en lecture, encore sous le verrou du processus ; 3b : la mémoire sous son verrou qui dort, la faute interruptions actives) ; le commit 4 en deux (redirections, `cd`). `#[track_caller]` reste sans condition : il sert aussi au message d'un verrou déjà pris.
- **26** : fait (2.1 ne garde que des noms d'appels, les traces sont effacées).
