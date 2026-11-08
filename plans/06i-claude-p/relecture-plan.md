# Relecture du plan de 6i (relecteur indépendant, 7 novembre 2026)

Relu : `plan.md`, contre le code de `06h-tcp/`, `CLAUDE.md`, `HISTORIQUE.md` (§ 23), les sources de Linux 6.18, libslirp 4.7.0, le binaire `claude` 2.1.310 (lu, jamais lancé).

Sondes sur l'hôte (Linux 6.18.33 WSL), hors du dépôt : `procfd.c`, `fadvise.c`, `copies.c`, `inotif.c`, et des essais de `dash` (sorties citées plus bas). Pas de QEMU.

Gravités : 1 grave, 7 moyens, 18 mineurs.

---

## A. Le verrou qui dort (3.1) et le sommeil tuable

### 1. GRAVE : la remise du verrou et le sommeil tuable n'ont pas de protocole d'abandon : un verrou peut être perdu, et la fin du processus s'interbloquer

**Constat.** Le plan choisit de *remettre* le verrou à qui est réveillé (« il n'a pas à le reprendre ») et de dormir *tuable* (la faute, mmap_read_lock_killable). Il ne dit pas ce qui se passe quand les deux se croisent : une tâche à qui le verrou vient d'être remis est aussi réveillée par la fin de son groupe (ou l'inverse : tuée d'abord, puis désignée par la remise avant d'avoir couru).

Avec les primitives actuelles, la course est réelle sur un seul processeur :
- `tache::reveiller` garde la *première* raison (tache.rs:678-684). Une tâche réveillée d'abord par `Reveil::Signal` (exit_group d'un autre fil) puis désignée par la remise rend faux au second réveil.
- `FileAttente::reveiller` saute alors cette tâche et passe à l'exclusive suivante (attente.rs:395-399 et 408-411 : « Une tâche déjà réveillée ... ne compte pas : le réveil passe à l'exclusive suivante »). Si `VerrouLE` tient ses comptes (écrivain = vrai, ou lecteurs += k) avant ce réveil, l'état dit « remis à W » pendant que la file a réveillé quelqu'un d'autre.
- W, qui court ensuite, voit `raison_du_reveil() == Signal` et sort sans le verrou, qui reste « tenu » pour toujours.

Conséquence : le dernier fil, qui doit prendre la mémoire en écriture pour la rendre (sans pouvoir être tué), attend pour toujours. Le processus ne devient jamais zombie, le lanceur attend, l'étape se fige jusqu'au `timeout`. C'est exactement la fin de `claude` : `exit_group` tue d'un coup tous les fils pendant que ceux du ramasse-miettes de JavaScriptCore font `madvise`, `munmap` ou `mprotect` (en écriture) et que d'autres fautent (en lecture).

**Preuve, côté Linux** (kernel/locking/rwsem.c) :
- Un lecteur ne se fie qu'à `waiter.task` (mis à NULL par la remise, ligne 560). Sur un signal, il reprend `wait_lock`, et `if (waiter.task) goto out_nolock;`, sinon il *garde* le verrou (lignes 1073-1083).
- `rwsem_del_wake_waiter` (lignes 576-594) : celui qui quitte la file, s'il était le premier, relance `rwsem_mark_wake`, pour ne pas laisser dormir les lecteurs qu'il bloquait seul.
- L'écrivain n'est jamais remis : il retente `rwsem_try_write_lock` sous `wait_lock` (lignes 1158-1185), et rien n'est à défaire s'il s'en va.

**Correction.**
1. Un champ « accordé » dans l'entrée (en plus de lecture/écriture), écrit sous le `Verrou` de l'état au moment de la remise.
2. Au réveil, la tâche regarde ce champ, sous ce même `Verrou`, jamais `raison_du_reveil()`. Accordé : elle garde le verrou, et l'appelant voit le signal mortel plus tard (la faute revient, le programme meurt au retour). Pas accordé : elle se retire de la file. Si elle en était la tête, la remise est refaite.
3. Ne pas se servir de `FileAttente::reveiller` et de son saut des tâches déjà réveillées pour remettre le verrou : la remise désigne des entrées précises, puis les réveille. Un réveil qui « échoue » parce que la tâche l'était déjà ne compte pas comme un refus.
4. Un test dans le commit 3. Un programme à plusieurs fils : certains font `munmap` et `mprotect` en boucle, d'autres fautent, puis un fil fait `exit_group`. On attend « memoire rendue : ok » et aucun blocage, cent fois de suite (comme `courses`). L'auto-test du démarrage ne peut pas le couvrir : une tâche du noyau ne se tue pas.

### 2. MOYEN : la politique « de Linux 6.18 » décrite en 3.1 n'est pas celle de rwsem.c

**Constat.** Trois affirmations du plan ne correspondent pas aux sources :
- « Le verrou est remis à qui est réveillé (le `waiter->task = NULL`) ; personne ne passe devant ». C'est vrai des seuls *lecteurs*. Un écrivain est seulement réveillé, et « Until the task is actually later awoken later by the caller, other writers are able to steal it » (rwsem.c:427-433). La remise forcée (`RWSEM_FLAG_HANDOFF`) ne vient qu'après `RWSEM_WAIT_TIMEOUT` (4 ms, ligne 358) ou pour une tâche temps réel (lignes 613-641). Un *lecteur* qui arrive vole aussi le verrou quand il est libre et sans HANDOFF, même s'il y a des attendants (« Reader optimistic lock stealing », lignes 1010-1028).
- « `retrograder` laisse entrer les lecteurs qui attendent en tête ». Chez Linux, `rwsem_downgrade_wake` appelle `rwsem_mark_wake(RWSEM_WAKE_READ_OWNED)` (lignes 1235-1249). Si la tête est un lecteur, ce sont *tous* les lecteurs de la file (256 au plus) qui entrent, y compris ceux placés derrière des écrivains (lignes 486-528, le « phase-fair »). Si la tête est un écrivain, personne.
- « UNIPROCESSEUR : 6j y ajoutera l'attente active optimiste (`rwsem_optimistic_spin`) ». Cette attente *consiste* à voler le verrou à sa libération. Elle est incompatible avec la remise stricte choisie ici : 6j devra changer de politique, ce que le plan doit annoncer.

**Correction.** Garder la remise stricte, défendable sur un seul processeur, mais l'écrire comme un *écart* à Linux, avec ce qu'il coûte : un « convoi ». Chaque libération contestée force une bascule, car la tâche réveillée ne court qu'au tic suivant ou au retour vers l'anneau 3 (« Préempter en rendant un verrou », dette de 6j dans HISTORIQUE § 23). Annoncer aussi que 6j y reviendra. Corriger `retrograder` : tous les lecteurs si la tête en est un, comme Linux.

### 3. MOYEN : « tuable » n'est pas « fin prévue » : réveil, prédicat, et prises qui ne doivent pas l'être

**Constat.**
- **Le prédicat.** Linux finit un sommeil `TASK_KILLABLE` sur `fatal_signal_pending`, c'est-à-dire SIGKILL dans le pending du fil. Ce SIGKILL y est mis par `kill -9`, par `zap_other_threads` (exit_group d'un *autre* fil), par le tueur OOM, et aussi par un signal ordinaire mortel par défaut (`complete_signal` le change en SIGKILL de groupe : « pas un signal ordinaire » est donc faux pour SIGTERM sans gestionnaire). Notre `fin_prevue()` (tache.rs:392) est vraie aussi pour le `exit()` d'un fil sur lui-même (`Fin::Sortie`, tache.rs:1151-1157). Or ce fil fait encore des copies : `liberer_le_fil` (tache.rs:999-1009) lit sa liste robuste et efface `clear_child_tid`. Si l'une faute pendant qu'un autre fil tient la mémoire en écriture, l'attente tuable échoue, `clear_child_tid` n'est pas écrit et `pthread_join` attend pour toujours. Linux, lui, n'a pas de SIGKILL en attente pour ce fil, et réussit.
- **Le réveil.** `reveiller_par_signal` (tache.rs:689-693) et `arreter_avec_le_groupe` (tache.rs:1016-1021) ne réveillent que les fils qui dorment interruptibles. Un SIGKILL venu de `kill()` est mis en file (signaux.rs:619-623), et `signal_en_attente` (tache.rs:698-703) ne le voit que par le masque. Un fil endormi « tuable » n'est donc réveillé ni par `kill -9`, ni par la fin de son groupe.
- **Les prises qui ne doivent pas être tuables.** Le dernier fil qui rend la mémoire (`fil_termine`, processus.rs:252) a sa fin prévue : une prise tuable échouerait dès qu'il faudrait attendre (un lecteur de /proc). Linux prend `exit_mmap` sans « killable » (mm/mmap.c:1265-1288). De même le message du tueur OOM (`arreter_plus_de_memoire`, tache.rs:1188, `a_tuer` déjà posé).
- **Les écrivains.** Chez Linux, ils sont tuables aussi : `mmap_write_lock_killable` pour mmap, munmap, brk, mprotect et madvise en écriture (mm/util.c:579, `vm_mmap_pgoff` ; mm/vma.c:3153, `__vm_munmap` ; mm/mmap.c:125, brk ; mm/mprotect.c:892 ; mm/madvise.c:1733 ; et l'extension de pile, mm/mmap.c:1032). Le plan ne parle que de la lecture par la faute.

**Correction.** Un prédicat « mortel en attente » (SIGKILL en attente pour le fil, posé par kill(SIGKILL), la fin du groupe des *autres* fils, le tueur OOM, un signal mortel par défaut), distinct de `fin_prevue()`. Réveiller les fils « tuables » dans `reveiller_par_signal` (pour SIGKILL et les signaux mortels) et dans `arreter_avec_le_groupe`. Trois façons de prendre le verrou : tuable (appels et fautes), ininterruptible (la fin du processus, le message OOM, `liberer_le_fil` si on veut lui éviter tout échec), et `essayer`. Les écrire dans le plan.

### 4. MINEUR : `might_sleep` ne regarde que les `Verrou` tenus

**Constat.** `TENUS` (verrou.rs:47-58) ne voit ni un gestionnaire d'interruption (IF=0 par la porte, sans `Verrou`), ni le début du gestionnaire de faute avant `sti`.

**Correction.** Tester aussi « dans une interruption » : un compteur d'imbrication des entrées d'interruption, le `in_interrupt()` de Linux, que demandera de toute façon 6j.

### 5. MINEUR : le détecteur d'interblocage ne voit pas un verrou perdu

**Constat.** `detecter_interblocage` (attente.rs:581-600) ne tue que les fils qui dorment interruptibles. Un verrou de mémoire perdu (constat 1) fige des fils endormis « tuables » ou ininterruptibles, sans un mot, jusqu'au `timeout` de `make`.

**Correction.** Quand plus rien n'est prêt et que des fils attendent un `VerrouLE` ou un `Mutex`, l'écrire (« [noyau] interblocage : N taches attendent un verrou qui dort, tenu par ... »). C'est le `hung_task` de Linux, que rwsem.c alimente (`hung_task_set_blocker`, lignes 1070 et 1156).

---

## B. La mémoire sous son propre verrou (3.2)

### 6. MOYEN : la copie à l'écriture ne peut pas tester « l'entrée est encore vide »

**Constat.** 3.2 décrit la faute ainsi : « prend [le verrou court] juste pour poser l'entrée, si elle est encore vide (sinon un autre fil l'a posée : on rend le cadre) ». Pour une écriture sur la page de zéros ou sur une page de fichier (`a_copier`, espace_utilisateur.rs:310), l'entrée n'est *jamais* vide. Appliquée telle quelle, la règle rend toujours le cadre neuf : la faute revient à l'infini (une boucle de fautes à la première écriture dans un tableau lu avant). La faute d'une projection de fichier se fait de plus en deux temps (memoire.rs:252-293 : poser la page du fichier, puis la copier), chacun pouvant croiser la faute d'un autre fil.

**Preuve.** Linux, `wp_page_copy` (mm/memory.c) : copie hors du verrou, puis sous le PTL, `if (likely(vmf->pte && pte_same(ptep_get(vmf->pte), vmf->orig_pte)))`, sinon le cadre est rendu et la faute *revient* (le fil voit alors l'entrée posée par l'autre).

**Correction.** Noter l'entrée lue au début de la faute. Sous le verrou court, ne poser que si l'entrée est *inchangée* (vide pour `do_anonymous_page` et `finish_fault`, identique pour la copie). Garder vivant (`pages::prendre`) le cadre source d'une copie faite hors du verrou. Pour la faute de fichier en deux temps, revérifier à chaque temps.

### 7. MOYEN : une copie sous un `Verrou` marche aujourd'hui et arrêtera le noyau en 6i, mais seulement le jour où la page manque

**Constat.** Aujourd'hui, une copie faite sous un `Verrou` autre que celui du processus *réussit* quand elle faute : `faute_du_noyau` prend le verrou du processus et sert la page (faute_de_page.rs:106-128). En 6i, la même copie arrêtera le noyau (3.2), mais seulement si la page est absente : un cas rare, que les tests peuvent ne jamais produire. Mon balayage (heuristique : les appels de copie sous une garde ouverte) n'en trouve pas dans 06h : `epoll::envoyer` (epoll.rs:312-329) et `setsockopt` (appels_reseau.rs:1430-1465) copient sous un `Mutex`, ce qui reste permis. Mais la règle n'était tenue que par la relecture.

**Preuve.** Linux vérifie à chaque copie, pas à la faute : `__might_fault` (mm/memory.c:7093-7100) appelle `might_sleep()` puis `might_lock_read(&current->mm->mmap_lock)`, sauf sous `pagefault_disable`.

**Correction.** En tête de `copier_*` et de `cmpxchg_u32` (copie_utilisateur.rs) : si la tâche n'est pas en `sans_faute_servie`, arrêter le noyau (avec `#[track_caller]`) quand `verrou::tenus() > 0`, ou quand la tâche tient la mémoire de son processus. Le défaut se voit alors au premier passage, page présente ou non. Pour le test du démarrage (IF=0, sans processus), exempter les tâches sans processus.

### 8. MINEUR : la faute du noyau interruptions coupées, et l'ordre des vérifications

**Constat.**
- Linux 6.18 ne sert jamais une faute du noyau interruptions coupées. Dans `do_user_addr_fault` (arch/x86/mm/fault.c:1270-1281), il teste d'abord `faulthandler_disabled() || !mm` (bad_area : EFAULT par la table d'exceptions), puis `if (WARN_ON_ONCE(!(regs->flags & X86_EFLAGS_IF))) { bad_area_nosemaphore(...); return; }` (« Legacy check »), puis toujours `local_irq_enable()`. Le « si le code interrompu les avait » du plan décrit l'ancien code.
- Un piège d'ordre chez nous : `tester_espace_utilisateur` (main.rs:363, avant `cpu::activer_interruptions()`, main.rs:387) fait une copie qui faute, interruptions coupées, sans processus (`absente`, main.rs:653). Si « interruptions coupées → arrêt du noyau » passe avant « pas de processus → EFAULT », le démarrage s'arrête.

**Correction.** L'ordre de Linux : SMAP, puis pas de processus (EFAULT), puis `sans_faute` ou `Verrou` tenu (EFAULT ou arrêt), puis IF=0 (arrêt, avec l'endroit). Citer le code de 6.18.

### 9. MINEUR : « qui prend quoi, comme Linux » est inexact pour munmap, madvise, exit_mmap, getrusage et statm

**Constat.**
- **munmap** : Linux prend l'écriture, détache les zones, puis *rétrograde en lecture* avant de retirer les pages (`if (vms->unlock) mmap_write_downgrade(mm);`, mm/vma.c:1271-1277).
- **MADV_DONTNEED, DONTNEED_LOCKED et FREE** : en 6.18, ni l'écriture ni même `mmap_read_lock`, mais le verrou de la seule zone (`MADVISE_VMA_READ_LOCK`, mm/madvise.c:1715-1718).
- **exit_mmap** : lecture pour `unmap_vmas`, puis écriture pour `free_pgtables` (mm/mmap.c:1265-1291).
- **getrusage et /proc/<pid>/statm** : Linux ne prend pas `mmap_lock`, il lit des compteurs (`hiwater_rss`, `rss_stat`, `total_vm`, `data_vm`).

**Correction.** Tout en écriture reste un choix juste, avec l'espace changé sans verrou court (`get_mut`). Mais l'écrire comme un écart, avec son prix : les fautes de *tous* les fils attendent pendant un gros `munmap` ou pendant chaque `madvise` de JavaScriptCore (des centaines au démarrage). Pour getrusage, statm et le message OOM, des compteurs atomiques à côté du verrou (pages, pages de fichiers, pic, tables ; taille virtuelle et données tenues à jour en écriture), comme Linux. getrusage n'attend plus un `munmap`, et le message OOM n'a plus besoin du verrou (constat 3).

### 10. MINEUR : des endroits manquent à la liste de 3.2

**Constat et correction.**
- **`retirer_projections`** (appels_fichiers.rs:2653-2670, appelée par `tronquer`, 2639) change les tables. La prendre *en écriture*, et écrire l'ordre qu'elle impose : verrou d'écriture de l'inode (un `Mutex`), puis mémoire. C'est l'ordre de Linux (`i_rwsem` puis `mmap_lock`, en-tête de mm/rmap.c), et celui de `write()`, qui faute sous le verrou de l'inode (appels_fichiers.rs:1253-1304).
- **`peupler`** (linux.rs:809-819, MAP_POPULATE et MADV_POPULATE) et **la clé d'un futex partagé** (futex.rs:197-207, 510) appellent `Memoire::servir`, qui étend la pile (memoire.rs:254), ce qui demande l'écriture. Linux n'étend jamais la pile par GUP : `fixup_user_fault` passe par `gup_vma_lookup` (mm/gup.c:1265-1290), qui ne fait qu'avertir. Il faut un `servir` sans extension, en lecture.
- **`zone_du_code`** dans interruptions.rs:398 (les autres exceptions) : le plan la cite, mais elle prend aussi le verrou des fichiers (memoire.rs:400-405). C'est l'ordre « mémoire, puis fichiers », à écrire.
- **La PML4** : `programmes.rs:732`, `Lot::new(self.actif())` (espace_utilisateur.rs:419) et la bascule (tache.rs:766) la lisent. La garder dans un champ immuable *hors* du `Verrou<EspaceUtilisateur>`, pour ne pas prendre de verrou pour CR3.
- **L'ordre complet**, à écrire en tête de processus.rs (j'ai cherché un cycle et n'en ai pas trouvé) : les verrous qui dorment des objets (inode, tube, epoll, possession d'une socket, `Inet`), puis la mémoire (`VerrouLE`), puis les `Verrou` (processus, fichiers, espace, cadres, seaux des futex, files d'attente). Rien ne dort sous la mémoire.

### 11. MINEUR : la profondeur des piles du noyau

**Constat.** Piles de 16 Kio (vmalloc.rs:66), ECHEC au-delà des trois quarts (programmes.rs:195). Le journal de `claude -p` montre déjà 8 512 octets au plus. En 6i, une interruption (et l'ordonnanceur) peut s'empiler sur une faute *dans* une copie *dans* un appel système, ce qu'aucun chemin ne faisait : la faute était servie interruptions coupées. Linux a des piles d'interruption à part, pas nous.

**Correction.** Regarder la ligne « Piles du noyau » au commit 3 sous `make claude-p` et `make test`, et prévoir la parade (une pile d'interruption par processeur, comme Linux) si la marge fond.

---

## C. Le lanceur (3.4)

### 12. MOYEN : `sh` lit un groupe entier avant d'en exécuter une ligne

**Constat.** Le plan exécute le groupe ligne à ligne et mesure au `}`. `dash` analyse tout le `{ ... }` avant de rien lancer (sondes `g1` à `g12` ci-dessous) :
- un groupe sans `}` : « Syntax error: end of file unexpected (expecting "}") », et *rien* du groupe n'est lancé (g2) ;
- une ligne fautive dedans : rien du groupe ne tourne (g3) ;
- un groupe vide : erreur (g1) ;
- `}}` sur une ligne : fin de fichier inattendue (g12) ;
- `} &` lance tout le groupe en arrière-plan (g5) ;
- `cd` dans un groupe persiste après lui (g8) ;
- `wait` dans un groupe attend aussi ce qui a été lancé avant lui (g10).

Ligne à ligne, notre lanceur lancerait la moitié d'un groupe que `sh` refuserait en entier : la promesse « sous-ensemble strict » (formats/src/commande.rs:15-23) ne tient plus.

Pour la mesure (programmes.rs:140-345), quatre points à régler :
- `l.libres` est repris à chaque ligne quand `en_cours == 0` (ligne 151) ;
- chaque programme dit « memoire rendue » à sa fin (`recueillir`, 280-316), et un ECHEC intermédiaire (-43 pages après `claude`) fait échouer `verifier.sh` et `tests-qemu`, qui refusent tout « ECHEC » du journal ;
- un programme lancé par `&` dans le groupe peut survivre au `}`, car `sh` n'attend pas au `}` ;
- un programme d'avant le groupe peut tourner encore au `{`.

**Correction.**
- Analyser le groupe jusqu'à son `}` avant d'en lancer une ligne.
- Refuser le groupe *entier* (avec ses numéros de ligne) s'il manque le `}`, s'il est vide ou si l'une de ses lignes est refusée. On reprend après le `}`.
- Refuser `} &`, les groupes imbriqués (on peut les refuser) et `&` dans un groupe sans `wait` avant le `}`.
- Ne prendre la mémoire libre qu'au `{` si rien ne tourne (sinon, la règle « en parallèle »), ne rien dire de la mémoire entre `{` et `}`, et mesurer au `}`, une fois tout recueilli.
- Tests contre `dash` pour chacun de ces cas.

### 13. MINEUR : les redirections, d'après `dash`

Sondes (`dash -c`, réponses obtenues) :

| Ligne | `dash` |
|---|---|
| `x 3<f` | descripteur 3 = f |
| `x 3 <f` | argument « 3 », entrée = f |
| `x a3<f` | argument « a3 », entrée = f |
| `x '3'<f` | argument « 3 », entrée = f |
| `x 10<f`, `x 03<f` | argument « 10 » (« 03 »), entrée = f : **un seul chiffre** fait un numéro (bash, lui, ouvrirait 10) |
| `x <`, `x < #x` | erreur de syntaxe |
| `x <<f`, `x <>f`, `x <&3` | autre chose qu'une entrée (à refuser) |
| `x < ""`, `x <inexistant` | « cannot open », la commande n'est pas lancée, **la suite du fichier continue** |
| `<f A=1 B=2 x` | A et B restent des affectations |
| `x<f`, `x <f&` | valides, l'entrée explicite remplace le /dev/null d'un `&` |

**Correction.**
- `<` devient un opérateur qui finit un mot, comme `&`. Un mot fait d'un seul chiffre sans guillemets, collé à `<`, est un numéro ; tout autre mot collé reste un argument.
- Refuser `<<`, `<>`, `<&`, `<|`, et un `<` sans chemin ou suivi d'un `#`.
- Une redirection laisse les mots suivants « en tête » (affectations).
- Ouvrir de gauche à droite (`< a < b` ouvre a, puis b), ce qui échoue si a manque, comme `sh`.
- Un chemin relatif part du dossier courant du lanceur (après `cd`).
- Dire ce que devient `<` pour un programme WebAssembly (refusé, ou son fd 0 de WASI).

### 14. MINEUR : `cd` exporte PWD et OLDPWD chez `dash`

**Constat.**
- `env -i dash -c 'cd /tmp; env'` donne `PWD=/tmp` et `OLDPWD=<avant>`. Même sans `cd`, `env -i dash -c env` donne `PWD=/`, un écart déjà présent : ENVIRONNEMENT n'a que HOME et TERM, programmes.rs:39.
- `cd /nexistepas` : « can't cd to », et les lignes suivantes tournent dans l'ancien dossier.
- `cd /tmp &` ne change rien (un sous-shell).

**Correction.**
- Mettre `PWD` (et `OLDPWD` après un `cd`) dans l'environnement des programmes, comme `dash`, ou l'écrire comme écart.
- Refuser `cd ... &` et `A=1 cd ...` ; un `cd` raté laisse le dossier tel quel.
- Ouvrir le dossier avec les droits du lanceur (root), comme le reste.
- Rendre l'inode du dossier courant du lanceur à la fin.

---

## D. Le jeton (3.6)

### 15. MOYEN : la vraie exposition du jeton, ce sont les sessions de Claude Code elles-mêmes, et `make`

**Constat.**
- `~/.claude` est l'arbre que parcourent toutes les sessions de Claude Code du conteneur : leurs transcriptions (`~/.claude/projects/*.jsonl`), la mémoire, les rapports de relecture. Un agent qui y fait un `grep -r`, un `cat` ou un `ls -R` suivi d'une lecture fait entrer le jeton dans une transcription, envoyée à l'API et gardée sur disque. Le plan prévoit « jamais dans le fil », pas cette voie-là, alors qu'il demande à Claude (§ 7.3) de lancer lui-même `make claude-bonjour`.
- `make` affiche chaque ligne de recette *après* l'expansion des variables de make. Un `JETON := $(shell cat ...)` mis dans une recette s'afficherait en clair.

**Correction.**
- Une règle `permissions.deny` dans les réglages de Claude Code du projet, et dans ceux de l'utilisateur, pour `Read` et `Grep` de `~/.claude/claude-os/**`. Une phrase dans CLAUDE.md : ne jamais lire ce fichier, ne jamais le passer à une commande qui l'affiche.
- Dans la recette, le jeton ne passe que de fichier à fichier (`archive.sh` le copie par son chemin), jamais par une variable de make ou de shell, avec des recettes en `@`.
- `make jeton` écrit avec le `printf` interne de `sh` (pas `/usr/bin/printf`, visible dans `ps`).

### 16. MINEUR : le dossier privé de l'image, et ce qui peut rester

**Constat.**
- La macro `image` (Makefile:165-177) écrit trois fichiers sur plusieurs lignes de recette, donc dans plusieurs shells : un `mktemp -d` fait dans l'une n'existe pas pour les autres.
- Une recette qui échoue au milieu, ou un Ctrl-C, laisse l'archive et l'image, qui contiennent le jeton, là où elles étaient (dans /tmp, jusqu'à la prochaine reconstruction).
- Un cœur de QEMU écrit dans le dossier courant contiendrait la mémoire de l'invité.

**Correction.**
- Un dossier fixe en 0700 sous `~/.claude/claude-os/image/`, vidé au début de la recette et par `trap` à la fin (EXIT, INT, TERM), qui garde aussi le journal série.
- `ulimit -c 0` avant QEMU.
- Ni `--debug` ni `ANTHROPIC_LOG` pour `claude-bonjour`.
- Si l'on veut réduire la durée et le coût de chaque essai (§ 6 : « le modèle qui réfléchit »), `--model haiku`, au choix de David.

### 17. MINEUR : /proc/self/fd/3 : notre noyau rend bien EACCES, mais le test sur l'hôte du commit 4 ne peut pas être écrit ainsi

**Vérifié.**
- **Notre noyau.** L'ouverture de `/proc/self/fd/3` suit le lien magique jusqu'à l'inode du tmpfs (`en_tmpfs`, fichiers/src/montages.rs:624-628), puis `Tmpfs::ouvrir(depart.qui, ...)` (appels_fichiers.rs:707) vérifie `i.permis(qui, LIRE)` : EACCES (fichiers/src/tmpfs.rs:1009-1012).
- **Linux.** Pareil, sonde `procfd.c` : `open(/proc/self/fd/3) = -1 (Permission denied)` sur un fichier passé à 0000 après son ouverture. Et `claude` 2.1.310 lit le descripteur lui-même sur EACCES ou EPERM, puis le passe à `.trim()` : la fin de ligne de `make jeton` ne gêne pas.

**Constat.** « `/proc/self/fd/3` d'un fichier de root en 0400 lui rend EACCES » demande root pour fabriquer le fichier sur l'hôte. `tests-hote` ne l'a pas, ni la CI hors `tests-hote-root`.

**Correction.** Le programme reçoit un fichier à lui par `3<`, fait `fchmod(3, 0)`, puis ouvre `/proc/self/fd/3` (EACCES sur l'hôte et chez nous). Le fichier de root en 0400 reste pour l'image de `verifier`.

### 18. MINEUR (pour 6l) : le descripteur 3 restera ouvert, et sera hérité

**Constat.** `claude` efface la variable (`delete process.env[e]`) mais ne ferme pas le descripteur, et `3<` ne pose pas FD_CLOEXEC (comme `sh`). En 6l, tout ce que lancera l'outil Bash héritera du jeton (`cat <&3`).

**Correction.** À écrire dans « Reste à faire », pour 6l : un lanceur qui ferme le descripteur, ou un fichier en O_CLOEXEC, ou un test.

---

## E. La fausse API (3.7)

### 19. MOYEN : lire exactement Content-Length octets, et pourquoi c'est indispensable sous libslirp

**Constat.**
- **La lecture.** `read` de `sh` lit des lignes. Le corps JSON n'a pas de fin de ligne, et le client garde la connexion ouverte en attendant la réponse : `read` bloque. Sonde : `(printf 'X: 3\r\n\r\nabc'; sleep 2) | timeout 1 dash -c 'read a; read b; read c'` reste bloqué. `dd bs=N count=1` lit trop court sur une socket : « dd bs=6 count=1 : [abc] » sur un flux « abc » puis « def ». `head -c N` est juste : « [abcdef] ». `dash` lit les en-têtes octet par octet, le corps reste donc dans la socket.
- **Ne pas lire tout le corps a un prix.** La paire de libslirp pour `guestfwd ... cmd:` est une connexion **TCP** sur 127.0.0.1 (`slirp_socketpair_with_oob`, misc.c:80-120, v4.7.0). Un script qui sort en laissant des octets non lus fait envoyer un RST par l'hôte. `soread` voit alors ECONNRESET et appelle `tcp_drop` (socket.c:220-222), qui envoie un RST à l'invité et jette ce qui n'a pas encore été transmis : la fin du flux SSE peut se perdre, ou Bun voir ECONNRESET.
- **Les en-têtes.** `Content-Length` peut venir dans une autre casse, et la ligne garde son CR. Un corps en `Transfer-Encoding: chunked` est possible si l'appelant donne un flux. Le binaire contient « gzip, deflate, br, zstd » (l'`Accept-Encoding` du fetch natif de Bun).

**Correction.**
- Extraire `Content-Length` sans tenir compte de la casse, CR retiré, puis `head -c "$n" >/dev/null`.
- Refuser (400) un corps sans `Content-Length`.
- Ne jamais compresser. Répondre `Content-Type: text/event-stream` et `Connection: close`, sans longueur.
- Garder le flux SSE dans un fichier de l'étape plutôt qu'en `printf`, ce qui le rend relisible et identique à celui mesuré sur l'hôte.
- À la mesure sur l'hôte, relever les en-têtes réellement envoyés par Bun et les écrire dans le commit.

### 20. MINEUR : `make claude-p` avec deux `claude`

**Constat.**
- 28 à 33 s par `claude` sous TCG, « le double ou plus » en CI (Makefile:845-848). Deux lancements, plus `arbre` et `effacer`, s'approchent de `DUREE_CLAUDE_P = 240`.
- La boucle d'attente s'arrête sur « arbre : termine » (Makefile:864), ce qui ne sera plus la fin.
- Avec un vrai TCP et Internet dans la CI, la télémétrie de `claude` peut désormais partir des machines de GitHub. Le journal de 6h la montrait en échec : « la télémétrie qu'il n'a pas pu envoyer ».

**Correction.**
- Mesurer la durée en CI, et relever `DUREE_CLAUDE_P` si besoin.
- Attendre la ligne du groupe.
- `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` pour les deux lancements de la CI, ce qui rend aussi les fichiers laissés plus reproductibles.

---

## F. Les appels qui manquent (3.5) : affirmations sur Linux

### 21. MINEUR : fadvise64

**Constat.** Le plan annonce « ESPIPE sur un tube ou une socket ». Linux ne rend ESPIPE que pour une FIFO (mm/fadvise.c : `S_ISFIFO`). Une socket, un eventfd, un epoll, un inotify, /dev/null, /proc ou un dossier passent par la branche `noop_backing_dev_info` : 0, ou EINVAL. Sonde `fadvise.c` :
- socket : `conseil 4 : 0`, `conseil 99 : EINVAL`, `len -1 : EINVAL` ;
- tube : ESPIPE même pour un conseil inconnu, ESPIPE passe avant EINVAL ;
- O_PATH : EBADF.

**Correction.** ESPIPE pour un tube seulement, et EBADF pour O_PATH.

### 22. MINEUR : copy_file_range

**Constat.** Il manque à la liste du plan (sonde `copies.c` ; fs/read_write.c:1481-1550, 1648-1700, 1784-1800) :
- EINVAL pour tout ce qui n'est pas un fichier ordinaire (tube, socket, /dev/null), pas ESPIPE ;
- EISDIR pour un dossier, testé avant ;
- EBADF pour une destination en O_APPEND et pour O_PATH ;
- EXDEV entre /proc et le tmpfs ;
- **EOVERFLOW** pour une position négative (`off_in = -1` donne EOVERFLOW, pas EINVAL) ;
- EFAULT, pour un pointeur de position invalide, passe *avant* EINVAL pour `flags` (copie depuis le programme d'abord) ;
- une copie au-delà de la fin rend 0, une copie dans le même fichier sans chevauchement est permise (= 8) ;
- la longueur est bornée à `MAX_RW_COUNT` sur le chemin par splice.

`splice_copy_file_range` n'existe pas en 6.18 : `vfs_copy_file_range` appelle directement `do_splice_direct` (read_write.c:1632), et shmem n'a ni `copy_file_range` ni `remap_file_range` (mm/shmem.c:5207-5220).

**Correction.**
- Compléter la liste d'erreurs, et corriger le nom de la fonction.
- Ne prendre que le verrou d'écriture de la *destination* : ce sont 64 `Mutex` hachés (appels_fichiers.rs:1241-1246), et prendre aussi celui de la source interbloquerait la tâche avec elle-même quand les deux inodes tombent dans le même seau.
- Poser IN_ACCESS et IN_MODIFY après la copie (read_write.c:1634-1638), au commit 7.

### 23. MINEUR : sendfile

**Constat.** Le plan dit « vers tout descripteur ». Linux (do_sendfile, read_write.c:1302-1396 ; splice.c:1182-1204, 1027-1041) et la sonde donnent :
- vers un eventfd : EINVAL (pas d'opération `splice_write`) ;
- vers un inotify (ouvert en lecture seule) : EBADF ;
- vers un fichier en O_APPEND : **EINVAL**, là où copy_file_range rend EBADF ;
- vers /dev/null, un tube, une socket : permis ;
- *depuis* un tube : EINVAL (pas FMODE_LSEEK), ou ESPIPE avec une position ;
- *depuis* une socket vers un tube : **permis** (= 3) ;
- depuis une socket vers un fichier : EINVAL ;
- position -1 : EINVAL.

**Correction.**
- Écrire la liste.
- Si l'on n'accepte en entrée que les fichiers ordinaires, noter l'écart « socket vers tube ».
- Le plan ne dit pas comment écrire vers un tube ou une socket depuis le cache des pages : `tube::ecrire` et l'envoi des sockets prennent des adresses du programme (`&[(tampon, longueur)]`, appels_fichiers.rs:1218-1219). Il faut une variante dont la source est dans le noyau (l'`ITER_BVEC` de Linux).

### 24. MINEUR : inotify

**Constat.** Vérifié dans les sources et par la sonde `inotif.c` :
- **Limites** (fs/notify/inotify/inotify_user.c:819-855) : 128 instances et 16 384 événements, mais `max_user_watches` dépend de la mémoire : 1 % de la RAM divisé par `INOTIFY_WATCH_COST`, borné à [8192, 1048576]. Cela fait environ 14 000 pour `-m 2G`, pas 8192. Et l'hôte n'est pas une référence : on y lit 8192 instances et 1048576 surveillances, posées par la distribution.
- **Fusion** (inotify_fsnotify.c:32-55) : seulement avec le *dernier* événement de la file, jamais après un IN_IGNORED, le cookie n'étant pas comparé. Avec une surveillance du dossier et une du fichier, trois écritures donnent six événements, alternés, sans fusion.
- **IN_DELETE_SELF puis IN_IGNORED** arrivent à la *libération* de l'inode, au dernier `close`, pas à l'`unlink`. L'unlink donne IN_ATTRIB (le nombre de liens) au fichier et IN_DELETE au dossier. Chez nous, ce dernier lâcher peut venir de `munmap` (une zone tient son fichier), de la fin d'un processus (`Memoire::drop`, `Processus::drop`), sous le verrou de la mémoire en écriture et sous celui des fichiers. Poser un événement doit donc se faire sous `Verrou` seulement, sans dormir.
- **Le reste** :
  - les numéros de surveillance sont cycliques (`idr_alloc_cyclic`, ligne 402 ; la sonde rend 3 après la fin de 2) ;
  - un `read` avec un tampon trop petit rend EINVAL (ligne 184) ;
  - le nom est complété de zéros jusqu'à un multiple de 16 (`round_event_name_len`) ;
  - IN_Q_OVERFLOW quand l'allocation de l'événement échoue (inotify_fsnotify.c, `if (unlikely(!event)) { fsnotify_queue_overflow(group); ... }`) : notre règle « aucune allocation qui panique » a ainsi la réponse de Linux ;
  - il faut le droit de lire la cible (`path_permission(path, MAY_READ)`, ligne 381) ;
  - EEXIST avec IN_MASK_CREATE, EMFILE et ENOSPC pour les limites ;
  - les limites se comptent par utilisateur (tous nos programmes sont l'utilisateur 1000).

**Correction.** Reprendre ces points dans 3.5, et poser IN_ATTRIB à l'unlink.

---

## G. Le découpage et les règles du projet

### 25. MINEUR : les commits

- **Commit 3** : très gros (attente, tache, processus, memoire, espace_utilisateur, faute_de_page, interruptions, linux, futex, procfs, rusage, appels_fichiers). Proposer deux commits qui construisent seuls : (3a) `Memoire.espace` sous un `Verrou` court, `servir(&self)`, la PML4 hors du verrou, encore sous le verrou du processus ; (3b) la mémoire sous `VerrouLE`, la faute interruptible. Ajouter le test du constat 1.
- **Commit 4** : deux changements logiques (les redirections, puis `cd`).
- **Commit 5** : s'il met `claude -p` dans un groupe de `demarrage-claude-p`, il doit passer `make claude-p` (le plan ne l'exige qu'à partir du 6).
- **Fichiers à suivre à chaque commit qui ajoute une ligne au démarrage** (l'auto-test du verrou, `effacer`, `copies`, `surveillance`, `redirections`) : `tests-attendu*.txt` et `attendu.txt`.
- **Commit 1** :
  - `#[cfg_attr(feature = "verrous", track_caller)]` plutôt que `#[track_caller]` nu, qui ajoute un argument caché même sans la fonctionnalité (contre « aucun coût ») ;
  - une table de statistiques de taille fixe (aucune allocation, et `clippy --all-features` la vérifie) ;
  - l'outil ne mesure que les sections sous `Verrou`, pas tout IF=0 (le début des exceptions, `dormir`, `Mutex::verrouiller`) : ce n'est pas le traceur `irqsoff`, à dire ;
  - `clean` et `.gitignore` pour ses fichiers.
- **Commit 11** : CLAUDE.md « Outils » (`make verrous`, `make jeton`, `make claude-bonjour`, les nouveaux programmes de `tests-hote`), et SECURITY.md (le jeton).
- **« Choix de conception »** : à nommer pour les commits 2, 3, 4-5 et 9 (la règle de CLAUDE.md).

### 26. MINEUR : la règle sur les traces de `claude`

**Constat.** CLAUDE.md : « Jamais de trace `strace` de `claude` gardée ou montrée (elle pourrait contenir un jeton) ». Le § 2.1 du plan en montre des lignes avec leurs arguments. La clé était fausse, donc sans danger ici, mais c'est la lettre de la règle.

**Correction.** Ne garder que les noms d'appels (ce que fait `make trace`), ou dire pourquoi l'exception est sûre, et effacer toute trace gardée de la mesure.

---

## Vérifié, sans écart

- `lock_mm_and_find_vma` (mm/mmap_lock.c:424-477) : lecture ; sous la pile, la lecture est rendue puis l'écriture prise en tuable (`mmap_upgrade_trylock` rend toujours faux), revérifiée, étendue, rétrogradée. Le plan dit juste, et c'est bien la leçon de StackRot.
- `MAX_READERS_WAKEUP = 0x100` (rwsem.c:366) ; le « phase-fair » est bien le mot de Linux (lignes 491-494).
- L'EACCES de `/proc/self/fd/3`, chez Linux comme chez nous (constat 17).
- Aucun cycle entre verrous qui dorment et mémoire dans le code de 6h (constat 10).
