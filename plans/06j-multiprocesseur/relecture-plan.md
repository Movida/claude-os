# Relecture du plan de 6j (le multiprocesseur)

Relu le 8 novembre 2026 : la version 1 du plan contre le code de `06i-claude-p/noyau/src/`, `CLAUDE.md`, `HISTORIQUE.md` (sections 21, 23, 24), et les sources de Linux 6.18. Les numéros de ligne sont ceux du code de 6i. Quand une source de Linux citée n'est pas dans le dossier rapatrié (`mm/memory.c`, `kernel/fork.c`), je le dis.

Classement : **GRAVE** (le plan, codé tel qu'il est écrit, donne un noyau faux ou un interblocage), **MOYEN** (écart à Linux non justifié, oubli qui coûtera un commit, test qui ne prouve pas ce qu'il dit), **MINEUR** (précision, affirmation à corriger).

Fil conducteur : le plan est juste dans sa structure (zone par processeur, ticket lock, protocole `try_to_wake_up`, `mm_cpumask`, une `rq` par processeur, l'ordre « protocoles d'abord sur un processeur »). Ce qui ne va pas est concentré dans 3.3 (dormir et réveiller), où le plan affirme une couverture que le code n'a pas, et dans 3.5-3.6, où il suppose qu'on n'a jamais besoin d'être « non préemptible mais interruptible ». Ces deux trous sont de ceux qui donnent des pannes rares et silencieuses : il faut les régler dans le plan, pas à la relecture de fin d'étape.

---

## Constats GRAVES

### G1. L'état de sommeil tient en deux mots, et `interruptible` est posé après le test des signaux

**Ce qui est faux.** 3.3 fait de `Tache::reveil` le `__state` de Linux, mais la moitié de l'état (« ce sommeil est interruptible ») est dans un autre atomique, `Tache::interruptible`, que le plan ne mentionne pas. `attente::dormir` (attente.rs:491-505) fait, dans l'ordre : remise à zéro de `reveil`, `signal_en_attente()`, puis seulement `dort_interruptible(true)`. Le réveil par signal (`reveiller_par_signal`, tache.rs:717-721) et `arreter_avec_le_groupe` (tache.rs:1044-1049, appelé sous le verrou du processus par `finir_le_groupe`, processus.rs:172) lisent `interruptible` sans verrou, puis tentent le CAS.

Sur deux processeurs, deux pannes :
1. **Réveil perdu.** Le fil A teste les signaux (rien) ; l'émetteur B pose le signal sous le verrou du processus, le rend, lit `interruptible` = faux (A ne l'a pas encore écrit, ou son écriture est encore dans son tampon) et ne réveille personne ; A s'endort avec un signal en attente. Le cas concret : `exit_group` de Bun pendant qu'un de ses fils dort dans `futex_wait` ou `epoll_wait` sans délai. Ce fil ne finit jamais, `fil_termine` n'arrive jamais au dernier fil, `claude` ne rend pas la main (et le détecteur ne le sauve pas : il ne voit pas un programme bloqué si une minuterie d'un autre fil est armée).
2. **Faux signal sur un sommeil ininterruptible.** B a lu `interruptible` = vrai d'un sommeil précédent de A ; A est réveillé, puis s'endort ininterruptible (VerrouLE, `Possession::posseder`) avec `reveil = 0` ; le CAS 0 → Signal de B réussit. `Possession::attendre` (attente.rs:1425-1428) rend alors `Reveil::Signal` pour une attente ininterruptible, et `VerrouLE::prendre` tourne (voir G2c).

**Pourquoi.** Linux n'a qu'un mot : `try_to_wake_up(p, state)` compare `p->__state & state` (`ttwu_state_match`) sous `p->pi_lock` (sched/core.c:4181-4184), et un fil qui va dormir fait `set_current_state(TASK_INTERRUPTIBLE)` (un `smp_store_mb`) AVANT de tester `signal_pending` ; `__schedule` reteste `signal_pending_state` sous le verrou de la file (`try_to_block_task`, et le commentaire core.c:6816-6832 qui décrit exactement cette course).

**Correction.** Un seul atomique d'état, `etat: AtomicU8` : `EN_COURS` (valeur initiale, non nulle), `DORT`, `DORT_INTERRUPTIBLE`, `MORTE`, et la raison du réveil (dans le même mot, ou à part mais écrite par le CAS gagnant). `preparer_sommeil(sorte)` = un `swap` (ou un store `SeqCst` : `xchg` sur x86, la barrière complète de `smp_store_mb`). Réveil ordinaire : CAS `DORT|DORT_INTERRUPTIBLE` → réveillée. Réveil par signal : CAS `DORT_INTERRUPTIBLE` → Signal seulement. `dormir` pose l'état AVANT de tester les signaux. Le détecteur et `arreter_avec_le_groupe` passent par le même CAS (voir M2).

### G2. « Tout le reste est couvert par la règle 1 sans changer d'une ligne » est faux

**Ce qui est faux.** La règle 1 (l'état remis à zéro à l'inscription, « plus dans `dormir` ») ne couvre que les attentes qui (i) s'inscrivent dans une `FileAttente` par une entrée de tâche, (ii) à chaque tour, (iii) en testant la condition sous le verrou que prend le réveilleur pour la changer. Le code de 6i en a beaucoup d'autres.

a. **La condition testée AVANT l'inscription, hors du verrou du réveilleur** (sûr sur un processeur parce que les interruptions sont coupées entre les deux, faux sur deux) :
   - eventfd, `evenements.rs:97-113` : `essayer(&mut self.compteur.verrouiller(), ...)`, verrou rendu, PUIS `self.attente.inscrire()` ;
   - tubes, `tube.rs:350-372` (`attendre_en`) : `condition()` (qui prend et rend le verrou du tube), puis `file.inscrire()` ;
   - sockets UDP, `reseau/socket.rs:539-566` (`attendre_lecture` : `pret()` prend et rend `reception`, puis `inscrire_exclusive`) ;
   - AF_UNIX, `reseau/unix.rs:600-617` (même forme) ;
   - virtio-rng, `virtio_rng.rs:134-141` ;
   - `getrandom` qui attend, `aleatoire.rs:374-383` (`EST_PRET` testé hors du verrou de `PRET`).
   Le réveilleur change la condition, regarde la file (vide encore), ne réveille personne ; le dormeur s'inscrit et dort. Un DNS de `claude -p` qui attend sa réponse (UDP), un `read` sur un tube, un eventfd : réveil perdu.

b. **Les sommeils sans file, dont la remise à zéro est dans `dormir`** : `nanosleep` (linux.rs:1367-1383), `pause` (signaux.rs:1284-1286), `rt_sigtimedwait` (signaux.rs:1335), les sommeils à échéance du noyau (main.rs:573 et 717, programmes.rs:579, virtio_rng.rs:161, aleatoire.rs:350, reseau/dhcp.rs:200), et `poll`/`select` (sondage.rs:290-325), dont les entrées sont des rappels (`ajouter`, pas `inscrire*`) et qui ne s'inscrivent qu'au premier tour. Sans remise à zéro, `dormir` trouve encore la raison du réveil PRÉCÉDENT, ne retire pas la tâche (règle 2), revient tout de suite avec cette raison périmée. `nanosleep` rend 0 sans avoir dormi si la dernière raison était `Echeance`, et tourne sans fin (la minuterie armée puis annulée à chaque tour, son CAS toujours perdu) si c'était `Reveillee` ; `rt_sigtimedwait` rend EAGAIN à tort ; `poll` tourne à 100 %.

c. **`VerrouLE::prendre`** (attente.rs:1066-1071) se rendort dans une boucle sans se réinscrire : après un réveil parasite (G1.2, ou une raison restée d'avant), chaque `dormir` revient tout de suite, et la tâche tourne interruptions coupées jusqu'à la remise du verrou.

d. **`inscrire_tache`** (FUTEX_REQUEUE, futex.rs:405-406) inscrit une AUTRE tâche : lui remettre l'état à « dort » effacerait un réveil concurrent (un signal arrivé entre le retrait de la première file et l'inscription dans la seconde).

e. **La barrière.** `dormir_tant_que` et `attendre` (tache.rs:873-891, règle 4) n'ont pas de verrou commun avec leur réveilleur (`terminer` : `morte` puis le CAS) : c'est le motif de Dekker, que TSO ne garantit pas (une écriture peut passer après une lecture plus récente d'un autre mot). Le plan ne demande aucune barrière.

**Pourquoi.** Linux pose l'état à CHAQUE tour, avant de tester : `___wait_event` appelle `prepare_to_wait_event` (qui fait `set_current_state`) au début de chaque itération ; `poll_schedule_timeout` pose l'état puis teste `pwq->triggered` (écrit par `pollwake` après un `smp_wmb`) ; `rwsem_down_read_slowpath` refait `set_current_state` à chaque tour de sa boucle. Et `set_current_state` est `smp_store_mb`.

**Correction.** Énoncer la règle telle qu'elle est chez Linux : « l'état "je vais dormir" est posé, en `SeqCst`, au début de CHAQUE tour, avant de tester la condition ; l'inscription précède le test (ou les deux sont sous le verrou que prend le réveilleur) ». En faire une fonction (le `wait_event` de Linux : `attendre_que(file, sorte, echeance, condition)`), réécrire avec elle les sites de a et b au commit 3, garder un `preparer_sommeil` au début de chaque tour de `VerrouLE::prendre`, ne pas toucher l'état dans `inscrire_tache`, et faire de `declenchee` (sondage.rs:150) un `AtomicBool` (voir la liste en fin de rapport). Le « sans changer d'une ligne » de 3.3 est à retirer.

### G3. `ordonnancer` retire la tâche « si `reveil` vaut encore 0 » sans distinguer la préemption

**Ce qui est faux.** La règle 2 s'applique à tout appel d'`ordonnancer`, or il est aussi appelé pour PRÉEMPTER : `preempter()` à la fin d'une interruption (interruptions.rs:459-461), `verifier_au_retour` quand `besoin_de_ceder` (tache.rs:1389-1394), `ceder`, et demain le crochet de 3.8. Une tâche neuve a `reveil = 0` (tache.rs:379) : préemptée à son premier tic, elle serait retirée de la file et perdue. De même toute tâche préemptée entre « je vais dormir » et `dormir` : impossible aujourd'hui (interruptions coupées), inévitable dès que l'état est posé avant la condition comme l'exige G2 (`poll` sonde ses fichiers interruptions actives), et partout avec le crochet de 3.8 (un `Verrou` rendu interruptions actives entre les deux).

**Pourquoi.** `__schedule` : `else if (!preempt && prev_state)` (core.c:6857) ; une préemption (SM_PREEMPT) ne retire JAMAIS la tâche, quel que soit son état ; c'est ce qui rend sûr le motif « poser l'état, faire des choses préemptibles, puis dormir ».

**Correction.** `ordonnancer(Bascule::Sommeil | Bascule::Preemption)` : seuls `dormir`, `dormir_tant_que`/`attendre` et `terminer` demandent le retrait ; `preempter`, `verifier_au_retour`, `ceder`, le tic et le crochet de 3.8 préemptent. L'état initial est `EN_COURS`. Le commit 3 doit le vérifier sur un seul processeur par un test : une tâche qui pose « je vais dormir », calcule 5 ms (préemptée), puis teste sa condition (vraie) et ne dort pas, doit finir.

### G4. Le réveil teste `en_file` hors du verrou de la file, la file de la tâche n'est pas stabilisée, et le choix n'est pas publié sous le verrou

**Ce qui est faux, en quatre points.**
1. 3.3.3 : « Gagné : si la tâche est encore dans une file des prêtes (`en_file`), rien de plus ». Lu sans le verrou de cette file, c'est un réveil perdu : le dormeur lit `reveil == 0` sous le verrou de sa file et décide de se retirer ; le réveilleur fait son CAS, lit `en_file` = vrai (le retrait n'est pas encore écrit) et s'en va ; le dormeur se retire et dort.
2. Pour prendre « le verrou de la file de la tâche », il faut savoir laquelle : la tâche n'a pas de champ « son processeur » (le `task_cpu`), et une tâche prête peut être tirée ailleurs (3.7) entre la lecture et la prise du verrou.
3. `ordonnancer` rend le verrou de la file AVANT `basculer_vers` (ordonnanceur.rs:265-290). Si `sur_processeur(suivante) = vrai` et « la courante de cette file » ne sont posés qu'au moment de basculer, un processeur qui tire une tâche (3.7 : « pas une qui s'exécute ») voit la tâche choisie comme prête et non exécutée, la prend : deux processeurs sur la même pile.
4. `fin_de_bascule` (tache.rs:849-868) doit mettre `sur_processeur(précédente) = faux`, mais elle ne connaît pas la précédente (seule `A_RENDRE` passe), et elle fait déjà des choses longues qui prennent des verrous : rendre la pile d'une morte (et demain un vidage de TLB, G6), `fil_disparu` qui réveille le parent (verrou du parent, puis verrou d'une file des prêtes). Un réveilleur qui attend `sur_processeur` en tenant un verrou de file d'attente, ou la file des prêtes de ce processeur, peut s'y interbloquer si la remise à faux vient en dernier.

**Pourquoi.** `ttwu_runnable` refait le test sous `__task_rq_lock` (core.c:3759-3783), qui relit `task_cpu(p)` après avoir pris le verrou et recommence s'il a changé ; `prepare_task(next)` (`on_cpu = 1`) et `rq->curr = next` sont faits sous le verrou de la file (core.c:4938-4946, 5127, 6892) ; `finish_task(prev)` (`on_cpu = 0`, `smp_store_release`) est la PREMIÈRE chose de `finish_task_switch`, avant `put_task_stack` et `put_task_struct` (core.c:4950-4962, 5189 contre 5226-5228) ; et le réveilleur n'attend `on_cpu` qu'avec `pi_lock`, jamais le verrou d'une file (core.c:4279).

**Correction.** Écrire dans 3.3 : `Tache::processeur` (le `task_cpu`), changé seulement sous les deux verrous de file lors d'un déplacement ; le réveil prend le verrou de la file de la tâche, relit `processeur`, recommence s'il a changé, teste `en_file` SOUS ce verrou ; s'il doit attendre `sur_processeur`, il rend ce verrou d'abord (Acquire sur la lecture) ; `ordonnancer` pose `sur_processeur(suivante) = vrai` et `courante` de la file sous le verrou ; `basculer` rend la précédente (dans `rax`, comme `__switch_to_asm` pour `schedule_tail(prev)`), ou la garde dans la zone du processeur ; `fin_de_bascule` commence par `sur_processeur(précédente) = faux` (Release), et seulement ensuite s'occupe d'`A_RENDRE`.

### G5. Sans compte de préemption, `smp::appeler` et le vidage des TLB ne tiennent pas

**Ce qui est faux.** 3.2 conclut qu'avec une seule sorte de verrou, « la règle de préemption de 6e tient sans compte de préemption à part ». Mais 3.5 et 3.6 demandent justement d'être NON PRÉEMPTIBLE ET INTERRUPTIBLE : « une demande par processeur appelant », l'IPI, puis « l'appelant attend que le compte retombe à zéro, en tournant », interruptions actives ; « `smp::appeler` sur le masque sans soi, le vidage local en même temps ». Le noyau préempte à la fin d'une interruption (interruptions.rs:459-461) : la tâche qui attend peut être remplacée, et une autre tâche du même processeur réécrit la demande de ce processeur ; ou elle est déplacée : « soi » a été calculé sur A, le vidage local se fait sur B, et A, qui continue d'exécuter un autre fil du même processus sans changer de CR3, garde la traduction périmée. Le plan viole aussi sa propre règle d'accès (une donnée par processeur, interruptions coupées seulement).

**Pourquoi.** Linux : `smp_call_function_many` exige la préemption coupée (« Preemption must be disabled when calling this function », kernel/smp.c:891-892 ; `smp_call_function` l'encadre de `preempt_disable`, 919-923), parce que ses demandes sont par processeur (`this_cpu_ptr(&cfd_data)`, 813) ; `flush_tlb_mm_range` commence par `get_cpu()` (mm/tlb.c:1448-1453). Et `HISTORIQUE.md` §24, « Reste à faire » de 6j : « Préempter en rendant un verrou … Avec le compte de préemption que demandera le multiprocesseur. » Le plan contredit la dette qu'il est censé rembourser, sans le dire.

**Correction.** Un compte de préemption (le `preempt_count` de Linux : par processeur dans la zone, conservé à la bascule puisqu'on ne bascule qu'à zéro ; ou par tâche), `sans_preemption(|| …)`, respecté par `preempter`, `verifier_au_retour` et le crochet de 3.8 ; `Verrou` l'incrémente aussi (`tenus` devient sa part « verrous »), ce qui garde la règle de 6e. Il doit arriver avant le commit 5. Option à écarter en le disant : des demandes sur la pile de l'appelant (le `csd` sur la pile de Linux pour les appels synchrones), plus un vidage local fait en premier, interruptions coupées, avant d'envoyer les IPI ; possible, mais chaque futur appelant devra refaire ce raisonnement.

### G6. Des vidages à distance demandés là où les interruptions sont coupées

**Ce qui est faux.**
1. **Les piles du noyau.** 3.6 : la pile d'un fil mort, « tous l'oublient, tout de suite ». Elle est rendue dans `fin_de_bascule` (tache.rs:858 : `t.pile.verrouiller().take()`, puis `Pile::drop`, vmalloc.rs:169-182), au milieu d'une bascule, interruptions coupées : c'est un `smp::appeler` interruptions coupées, la panique de 3.5 à la première mort d'un fil, ou, sans elle, l'interblocage de deux processeurs qui rendent une pile en même temps. L'argument du plan contre le différé de Linux (« ce qui nous ferait compter une pile pas encore rendue comme une fuite ») ne voit pas que, chez Linux, le différé n'est pas une optimisation : `finish_task_switch` est atomique, et `put_task_stack` passe par le cache de piles par processeur (`NR_CACHED_STACKS`) ou par un `vfree` après RCU (kernel/fork.c, absent du dossier rapatrié).
2. **La troncature d'un fichier projeté.** 3.6 dit le lot « déjà vidé hors du verrou court depuis 6i ». Faux pour `EspaceUtilisateur::retirer_par_tranches` (espace_utilisateur.rs:482-490) : `espace.verrouiller().retirer_plage(a, b, false)`, et le lot est local à `retirer_plage` (509-543), donc vidé SOUS la garde. Appelé par la troncature (appels_fichiers.rs:3041). De même `poser_page_du_fichier` (memoire.rs:364-369) : `espace.retirer_plage(page, page + PAGE, false)` sous la garde, pour une entrée qu'un autre processeur a pu lire entre la pose et le retrait. Et le commit 11 en ajoute un troisième (MADV_DONTNEED en lecture, « sous le verrou des tables »).

**Correction.** `retirer_plage` rend son `Lot` (il n'emprunte pas `self`), que l'appelant vide après avoir lâché la garde ; une assertion dans le vidage à distance (`tenus() == 0` et IF). Les piles des mortes : une liste par processeur, vidée interruptions actives (par la tâche qui reprend, sortie de la bascule ; par l'inactive avant `hlt`), plus un petit cache de piles encore projetées (Linux en garde deux par processeur : une pile réutilisée sans être retirée ne demande aucun vidage) ; la vérification « mémoire rendue » vide la liste avant de compter.

### G7. Aucune barrière complète entre les tables modifiées et la lecture du masque

**Ce qui est faux.** 3.6 : « un processeur qui met son bit après la lecture du masque charge CR3 après la modification des tables : son TLB se remplira depuis les tables neuves (`mov cr3` sérialise) ». C'est encore Dekker : l'émetteur écrit l'entrée, puis lit le masque ; le receveur met son bit, puis charge CR3 et parcourt les tables. TSO permet à la lecture du masque par l'émetteur de passer avant que son écriture de l'entrée soit visible : l'émetteur ne voit pas le bit, le receveur lit l'ancienne entrée. `mov cr3` sérialise le receveur, pas l'émetteur ; et rendre le `Verrou` des tables n'est qu'une écriture (un ticket lock se rend par un simple `add`).

**Pourquoi.** Le plan écarte `tlb_gen`, mais c'est lui qui porte la barrière : `inc_mm_tlb_gen` (asm/tlbflush.h:339-347) : « This also serves as a full barrier that synchronizes with switch_mm(): callers are required to order their read of mm_cpumask after their writes to the paging structures », redit dans `flush_tlb_mm_range` (mm/tlb.c:1456 : « This is also a barrier that synchronizes with switch_mm() »). Côté receveur, `cpumask_set_cpu` (un `lock bts`) ou un `smp_mb()` explicite (mm/tlb.c:915-937).

**Correction.** Un `fence(SeqCst)` dans le lot avant de lire le masque, commenté comme la paire du `fetch_or` (instruction verrouillée) qui pose le bit avant `mov cr3` dans `basculer_vers`. Une ligne ; sans elle, la panne est exactement celle que le plan dit la plus dangereuse (une page relue périmée, rarement, sans bruit).

### G8. Commit 4 : des processeurs secondaires « sans tâche », mais avec leur tic, et une seule file

**Ce qui est faux.** Au commit 4, chaque secondaire règle son timer (3.4), mais la file reste unique jusqu'au commit 7. Son tic passe par `tache::tic` → `ordonnanceur::tic` (interruptions.rs:397-399, tache.rs:1303-1310) sur la file commune : il avance `depuis` avec son propre temps (le temps de calcul de la tâche du processeur 0 est faussé), et comme sa courante (son inactive) n'est pas dans la file, il lève SON `besoin_de_ceder` (ordonnanceur.rs:239-241). À la fin de l'interruption (vecteur ≥ 32, interrompu dans `hlt` avec IF = 1), `preempter()` appelle `ordonnancer()`, qui choisit dans la file commune, où la tâche qui s'exécute sur le processeur 0 est encore (la courante est dans `entites`) : deux processeurs sur la même tâche. Plus `horloge::tic` et `attente::tic` appelés par chacun (le temps compté quatre fois avec le PIT, les minuteries servies partout).

**Correction.** Au commit 4, la LVT du timer des secondaires reste masquée (ou leur gestionnaire ne fait que l'EOI), leur boucle d'inactivité ne fait que `cli ; hlt` et n'appelle jamais `ordonnancer` ; leur tic et leur ordonnanceur arrivent au commit 7. Ou bien la file par processeur (7) passe avant les secondaires (4) : elle se vérifie sur un seul processeur.

### G9. Commit 10 : l'attente active des verrous qui dorment, interruptions coupées

**Ce qui est faux.** `Mutex::verrouiller` (attente.rs:790-793) et `VerrouLE::prendre` (attente.rs:1052) coupent les interruptions avant de tester le verrou ; une attente active « tant que le détenteur s'exécute sur un autre processeur » insérée là tourne IF = 0. Or le détenteur d'un verrou qui dort s'exécute interruptions actives et peut vider des TLB : `mprotect` et `munmap` tiennent la mémoire du processus en écriture et vident à distance (3.6), vers le processeur d'un autre fil du même processus, justement celui qui tourne en attendant ce verrou. L'IPI n'est jamais servie : les deux processeurs bloqués pour toujours. Et lire `sur_processeur` du détenteur suppose qu'il vive encore : il peut rendre le verrou et mourir pendant qu'on le lit.

**Pourquoi.** Linux tourne préemption coupée mais interruptions actives (`mutex_spin_on_owner`, `rwsem_spin_on_owner`), sort si `need_resched()`, et tient le `task_struct` du détenteur par `rcu_read_lock()`.

**Correction.** L'attente active interruptions actives, préemption coupée (G5), sortie sur `besoin_de_ceder` ; un `Arc` du détenteur pris sous le verrou de l'état ; et la règle générale, à écrire dans `verrou.rs` : « on n'attend jamais, interruptions coupées, une chose dont la fin peut elle-même attendre une IPI ». (Le ticket lock la respecte, parce qu'on n'envoie pas d'IPI en tenant un `Verrou` ; l'attente de `sur_processeur` aussi, si G4 est corrigé ; pas cette attente-ci.)

---

## Constats MOYENS

### M1. La règle des ordres mémoire est fausse dans sa prémisse

3.2 : « Sur x86, le matériel ordonne déjà les lectures et les écritures ordinaires (TSO) ; `Relaxed` ne retient que le compilateur ». Deux erreurs. TSO laisse une écriture passer après une lecture plus récente d'une autre adresse (le tampon d'écriture) ; et `Relaxed` ne retient pas le compilateur vis-à-vis des autres adresses (il garantit seulement l'atomicité). La classification proposée (Relaxed, ou Release/Acquire) n'a pas de case pour le seul cas qui piège sur x86 : « j'écris un mot, puis je lis un autre mot qu'un autre processeur écrit avant de lire le mien » (G1, G2e, G7, le compte des inactifs de M2). **Correction :** une troisième classe, `SeqCst` ou `fence(SeqCst)`, pour chaque paire de Dekker, avec la paire nommée dans le commentaire des deux côtés.

### M2. Le détecteur d'interblocage peut tuer un programme qui vient d'être réveillé

« Ne tourne que sur le processeur 0, quand tous les processeurs sont inactifs (un compte) et toutes les files vides » : lus l'un après l'autre, sans verrou. Le processeur 2 réveille un programme (CAS, mise dans la file du 3, IPI) puis devient inactif ; le 0 a lu la file du 3 vide avant, le compte des inactifs après : tout semble arrêté. Et `detecter_interblocage` (attente.rs:654-658) fait `t.forcer(SIGKILL)` PUIS `reveiller` : même si le CAS échoue parce que la tâche a été réveillée normalement entre-temps, sa fin est prévue et elle mourra à son retour vers l'anneau 3. **Correction :** tuer seulement par le CAS `DORT_INTERRUPTIBLE` → Signal (G1), et ne prévoir la fin que s'il réussit ; un instantané cohérent, par exemple un compteur de réveils réussis lu avant et après le parcours, ou toutes les files prises dans l'ordre des numéros.

### M3. La panique sur plusieurs processeurs

- Deux pannes en même temps : `EN_PANIQUE` (main.rs:1046) n'est vu que dans le gestionnaire de panique, mais `exception_fatale` force la console et affiche AVANT (interruptions.rs:486-493). La commande `nmi` du moniteur de QEMU, prévue dans `make tests-qemu` (3.1), livre un NMI à TOUS les processeurs virtuels : quatre NMI fatals simultanés, quatre messages mêlés, et un test qui échoue.
- L'IPI d'arrêt (0xF8) est masquable : un processeur qui tourne interruptions coupées sur un `Verrou` ne s'arrête pas ; une fois la console forcée, il la prend et écrit au milieu du message.
- Forcer un ticket lock n'est plus « `pris = false` » : il faut servir le dernier numéro pris (`servi = prochain`).

**Pourquoi.** `native_stop_other_cpus` (arch/x86/kernel/smp.c) : seul le premier processeur passe (`stopping_cpu`, un CAS), IPI REBOOT, puis au bout d'une seconde un NMI aux retardataires ; `panic()` garde de même `panic_cpu`. **Correction :** le CAS du premier processeur en tête d'`exception_fatale` et de la panique (les autres s'arrêtent sans rien dire) ; le repli par NMI, avec un drapeau « arrêt demandé » testé en tête du gestionnaire de NMI ; `forcer_liberation` réécrit pour le ticket.

### M4. Le trampoline : l'affirmation sur Linux est fausse, et l'ordre en dépend

« Les tables de `_start` … c'est exactement ce que Linux garde pour cela (`trampoline_pgd`) ». Non : `setup_real_mode` (realmode/init.c:164-174) construit `trampoline_pgd` à partir de la PML4 DÉFINITIVE (`init_top_pgt`, toute la moitié haute) plus une entrée 0 à l'identique, « this way, all mappings present in the normal kernel page tables are usable while running on trampoline_pgd ». Linux ne garde pas ses tables de démarrage. Conséquence pour nous : les tables de `_start` ne projettent pas la région vmalloc, où est la pile du processeur (3.4) ; « la pile, puis le saut vers `depart_secondaire` … le processeur charge la vraie PML4 dès qu'il est en haut » doit donc se lire : `mov cr3` vers la PML4 du noyau en assembleur, depuis la moitié haute, AVANT de toucher RSP ou d'appeler du Rust (son prologue empile) ; sinon faute de page sans IDT, triple faute, et QEMU redémarre toute la machine. Elles projettent aussi le noyau en grandes pages RWX le temps du passage. **Correction :** soit la façon de Linux (une PML4 de trampoline = moitié haute de `PML4_NOYAU` + entrée 0 = `demarrage_pdpt_identite`), qui rend la pile utilisable dès le mode long ; soit garder les tables de `_start`, écrire l'ordre exact, et changer le commentaire de main.rs (« des tables provisoires … que le noyau remplacera ») : elles deviennent permanentes.

### M5. Ce que le premier processeur règle pour lui-même manque à la liste de `depart_secondaire`

La liste de 3.4 cite SMEP/SMAP/UMIP et « SSE et XSAVE (CR0, CR4, XCR0) », mais pas :
- **CR0.WP et CR0.AM, EFER.NXE**, posés dans `pagination::initialiser` (pagination.rs:465-481), et **EFER.SCE** (appel_systeme.rs:253). Sans WP sur un secondaire, `copier_vers_utilisateur` vers une page en lecture seule du programme (la page de zéros, partagée par tous ; une page de fichier avant sa copie) écrit à travers : la page de zéros de tous les programmes devient non nulle, sans un message. (Le plan dit « les valeurs du premier », mais entre parenthèses de SSE : à écrire pour tous les registres.)
- **GS_BASE après la GDT** : `gdt::initialiser` recharge GS (gdt.rs:225), ce qui remet la base active à 0 ; et sur le premier processeur, le premier `Verrou` (la console, dès `console::initialiser`) lira la zone par GS avant `gdt::initialiser`. GS_BASE doit être posé dans `_start` (assembleur), puis reposé après le rechargement des segments, sur chaque processeur.

**Correction :** garder les valeurs finales de CR0, CR4, EFER et XCR0 du premier processeur, les faire charger par le trampoline et `depart_secondaire` (Linux : `tr_cr4`, `tr_efer`, `CR0_STATE` dans l'en-tête du trampoline), et faire comparer à chaque secondaire ses registres à ceux du premier, ECHEC sinon.

### M6. `apic::initialiser` mélange la machine et le processeur

3.4 : « son APIC local (SVR, LVT, TPR : `apic::initialiser` par processeur) ». Telle qu'elle est, elle projette la page de l'APIC à chaque appel (apic.rs:165, une projection permanente de plus par processeur) et écrit `ID_APIC` (apic.rs:171), un global documenté « le numéro de l'APIC local de ce processeur » (apic.rs:268-271) et pris comme DESTINATION des MSI-X (msix.rs:156). Appelée sur chaque secondaire, elle fait du dernier la destination de toute MSI-X donnée ensuite : la section 5 du plan (« les interruptions des périphériques restent sur le processeur 0 ») deviendrait fausse sans bruit. Elle met aussi le NMI de la MADT sur LINT1, démasqué, partout (apic.rs:186-199) ; Linux ne le donne qu'au premier processeur (« Only the BSP sees the LINT1 NMI signal by default », apic.c:1619-1626), de même pour ExtINT (apic.c:1609). Enfin la boucle « pour chaque processeur de la MADT » doit sauter l'APIC du premier processeur : un INIT à soi-même le redémarre. **Correction :** séparer `apic::initialiser_machine` (projection, MADT) et `apic::initialiser_processeur` (SVR, LVT, TPR, ESR) ; le numéro d'APIC dans la zone par processeur ; la destination des périphériques nommée explicitement (l'APIC du processeur 0).

### M7. Sans timer de l'APIC, les secondaires n'ont pas de tic

`horloge::initialiser` (horloge.rs:83-133) ne prend le timer de l'APIC que si le TSC est fiable ; sinon le PIT, dont l'IRQ 0 ne va qu'au processeur 0. Or `make tests-qemu` lance l'archive sous `-cpu qemu64` (Makefile:1307), où le TSC n'est pas déclaré constant. Avec `-smp 4`, les secondaires ne reçoivent alors aucune interruption périodique : un fil qui calcule sur l'un d'eux n'est jamais préempté, ne voit jamais un signal ni un `exit_group` (le noyau ne les regarde qu'à ses entrées) : le processus ne finit pas. 3.4 n'en dit rien ; et `tsc::declasser` (« l'heure revient au tic ») fera sauter `ns_monotone` (le TSC compté depuis `ORIGINE`, les tics depuis l'horloge) si rien ne les raccorde. **Correction :** étalonner le timer de l'APIC contre le PIT quand le TSC n'est pas fiable (ce que fait Linux, `calibrate_APIC_clock`, contre l'horloge globale), ou ne pas réveiller les secondaires sans timer de l'APIC, en le disant ; un décalage gardé au déclassement pour que le temps ne recule pas.

### M8. L'ordre des commits

- **L'ordre total des verrous (9) vient après la file par processeur (7)** : l'interblocage ABBA décrit par vfs.rs:29-40 et procfs.rs:57-68 (processus puis fichiers ; fichiers puis table des processus puis processus) est vivant aux commits 7 et 8, qui doivent pourtant passer `verifier.sh`. C'est un correctif qui se fait sur un seul processeur : avant le commit 4.
- **Le test « TLB perimee » (6) ne prouve rien avant 7** : au commit 6, les secondaires n'exécutent aucune tâche et l'affinité n'est pas honorée ; les deux fils tournent sur le même processeur et le test passe sans vidage à distance. Il doit lire `getcpu` dans chaque fil et dire ECHEC s'ils ne sont pas sur deux processeurs (sous `-smp` > 1) ; il ne compte qu'à partir du 7.
- **Le compte de préemption (G5) avant le 5**, et la réécriture des attentes (G2) dans le 3.

### M9. Le `mm_cpumask` est dans `Memoire`, inaccessible à la bascule ; et « l'espace actif » est encore local

`Memoire` est derrière `Entree::memoire: VerrouLE<Option<Memoire>>` (processus.rs:547-566) : `basculer_vers`, interruptions coupées, ne peut pas prendre ce verrou qui dort pour mettre son bit. **Correction :** le masque dans `processus::Entree` (lu par `Tache::processus`), ou dans un `Arc` partagé avec le champ `espace` de la tâche. De plus, `Lot::new(self.actif())` et `EspaceUtilisateur::invalider` (espace_utilisateur.rs:434-438, 492-495, 510, 554) décident « rien à invalider » d'après le CR3 de CE processeur : faux dès qu'un autre l'a chargé ; et `terminer` (tache.rs:1097-1101) et `Drop for EspaceUtilisateur` (espace_utilisateur.rs:817-823) changent CR3 hors de `basculer_vers`, donc sans retirer leur bit. À noter aussi : Linux 6.18 ne retire plus son bit à chaque bascule, il le retire paresseusement quand une demande le trouve sur un autre espace (mm/tlb.c:1150-1155) ; le choix du plan (retirer à la bascule) se défend, mais c'est l'ancienne façon de Linux, à dire.

### M10. La copie à l'écriture et la page de zéros : poser, puis vider

3.6 : la nouvelle entrée posée, « l'ancienne traduction dans le lot, que la faute vide une fois le verrou rendu ». Linux fait l'inverse, et dit pourquoi (mm/memory.c, `wp_page_copy`, absent du dossier) : « Clear the pte entry and flush it first, before updating the pte with the new entry, to keep TLBs on different CPUs in sync. This code used to set the new PTE then flush TLBs, but that left a window where the new PTE could be loaded into some TLBs while the old PTE remains in others. » Dans cette fenêtre, un fil C écrit dans la page neuve pendant qu'un fil B lit encore la page de zéros par sa traduction périmée : B peut voir une écriture de C faite après, dans une autre page, et pas celle-ci (une violation de TSO). Le cas est courant avec la page de zéros (lue par un fil, écrite par un autre). Linux peut vider sous le `ptl` parce que ce verrou ne coupe pas les interruptions ; pas nous. **Correction :** une entrée « en cours de remplacement » (absente, un bit logiciel), le vidage, puis la nouvelle entrée, une faute concurrente qui trouve la marque attendant et recommençant (les « migration entries » de Linux) ; ou l'écart écrit dans le code et dans la section 5, avec la fenêtre décrite.

### M11. « EEVDF ne change pas d'une ligne » : faux pour une file qui n'est pas la sienne ; et l'affinité

`File::compter_courante` et `choisir` (ordonnanceur.rs:126, 145) et `rendre_prete` (214) prennent `tache::courante()` : pour un réveil dans la file d'un AUTRE processeur, c'est la tâche du réveilleur qui serait comptée dans cette file (son `depuis`, son temps virtuel, RUN_TO_PARITY). Elles doivent prendre la courante de la file. Et « une tâche dont le processeur courant n'est plus permis est déplacée à son prochain point d'ordonnancement » : la mettre dans une autre file pendant qu'elle s'exécute encore laisse la destination la choisir avant que la source ait fini de basculer (deux exécutions). Linux ne met jamais une tâche dans une file tant qu'elle est `on_cpu` (sa tâche d'arrêt, `migration_cpu_stop`, la déplace hors d'exécution). **Correction :** le déplacement fait après la bascule (dans la fin de bascule de la suivante), ou tout choix qui saute une tâche `sur_processeur`.

### M12. Le futex déplacé (FUTEX_REQUEUE) est relu sans verrou

`futex.rs:265` lit `t.futex()` (une `Cell`) hors de tout verrou de seau, alors qu'un REQUEUE sur un autre processeur le change et déplace l'entrée (futex.rs:402-406). Le fil réveillé par un signal prend l'ancien seau, ne s'y trouve pas, conclut « réveillé par WAKE » (`break 0`) alors qu'il est encore inscrit dans le nouveau : l'entrée reste, et le prochain `inscrire` panique (« inscrite deux fois »), ou un WAKE de la seconde clé le réveille pendant une autre attente. **Pourquoi :** `futex_unqueue` relit `q->lock_ptr` après avoir pris le verrou et recommence s'il a changé. **Correction :** la même boucle (lire la clé, prendre le seau, la relire, recommencer), et le champ atomique.

### M13. #DB venu de l'anneau 3 et l'entrée « paranoïaque »

3.1 : les vecteurs 1, 2, 8, 18 passent par le `paranoid_entry`, « et le `swapgs` inverse à la sortie ». Un #DB venu du programme est recopié sur la pile de la tâche (interruptions.rs:177-187) et sort par `retour_interruption`, qui fait son propre `swapgs` (CS de l'anneau 3) : avec le `swapgs` inverse en plus, le programme reprend avec la base du noyau active, et sa prochaine entrée fait tourner le noyau avec la base GS du programme (la famille de CVE-2018-8897 et 2019-1125). **Pourquoi :** chez Linux, un #DB de l'anneau 3 prend le chemin ordinaire (`swapgs`, `sync_regs`), le paranoïaque n'est que pour l'anneau 0 (`idtentry_mce_db`, entry_64.S). **Correction :** l'écrire ainsi, et ajouter les deux cas (#DB de l'anneau 3 par `icebp`, #DB de l'anneau 0 par `mov ss` puis `syscall`) au tableau des chemins du skill avec leur colonne GS.

### M14. La seconde d'attente qui panique, sous TCG chargé

La CI a quatre cœurs : quatre processeurs virtuels, le fil d'entrées-sorties de QEMU, et jusqu'à deux QEMU en parallèle. Un fil de processeur virtuel peut être suspendu par l'hôte ; un ticket lock est servi dans l'ordre, donc un attendant suspendu bloque tous ceux qui sont derrière lui même quand le verrou est libre (la raison pour laquelle Linux a remplacé le ticket, dans les machines virtuelles, par le qspinlock paravirtualisé). La panique à une seconde peut alors partir sans erreur du noyau, et `make claude-p` dépasser ses 240 s. **Correction :** à une seconde, dire l'endroit une fois et continuer d'attendre (ce que faisait `spin_dump` dans les spinlocks de débogage de Linux), paniquer bien plus tard ou jamais ; mesurer la contention au commit 7 ; envisager les scénarios de `tests-qemu` l'un après l'autre en CI.

---

## Constats MINEURS

- **m1. Affirmations sur le matériel et QEMU.** RDTSCP existe sur les vrais Nehalem (Intel l'y a introduit) : c'est le modèle « Nehalem » de QEMU qui ne l'annonce peut-être pas (à vérifier par CPUID dans l'invité). QEMU imite le x2APIC sous TCG depuis la 8.1 (à vérifier pour 8.2.10) : l'argument tient par le modèle Nehalem, pas par TCG. RDPID : TCG a un `helper_rdpid` (à vérifier).
- **m2. L'ICR.** Linux attend que l'ICR soit libre AVANT d'écrire (ipi.c:178-186), avec un délai borné pour un NMI ; le plan dit « puis attendre que le bit retombe ». `ipi_a_soi` (apic.rs:276-280) n'attend pas du tout.
- **m3. La vérification du TSC.** Celle de Linux est bornée en temps (2 ms, 20 ms pour le premier d'un boîtier, tsc_sync.c:328-340), autour d'un verrou partagé, pas 10 000 passes strictement alternées (sous TCG chargé, chaque passe de main peut coûter une tranche de l'hôte) ; et Linux corrige d'abord par TSC_ADJUST avant de renoncer. `tsc::nanosecondes` (tsc.rs:186-189) fait `wrapping_sub(ORIGINE)` : un secondaire dont le TSC a un cycle de retard sur `ORIGINE` donne un temps énorme ; `saturating_sub`.
- **m4. Un processeur en retard.** Après les 5 s, un secondaire qui démarre quand même trouverait les paramètres du suivant dans le trampoline (sa pile). Linux fait attendre le secondaire au point `cpuhp_ap_sync_alive` (smpboot.c:276) que le premier le libère ; ici, une poignée de main dans les deux sens, et un secondaire abandonné qui s'arrête (`cli ; hlt`).
- **m5. Le trampoline et le NMI.** `lidt` d'une IDT nulle en tête, comme Linux (« lidtl tr_idt # load idt with 0, 0 ») : un NMI y fait une triple faute nette plutôt que d'exécuter n'importe quoi. Le test du NMI par le moniteur doit venir une fois tous les secondaires en service.
- **m6. `debug_assert` dans `processeur::courant()`** ne vérifie rien : le noyau est construit en `--release` (Makefile:195) sans `debug-assertions`. Et la règle doit permettre les lectures stables dans le contexte courant interruptions actives (`verrou::tenus()`, `dans_une_interruption()`, lues par `VerrouLE::prendre`, attente.rs:1048-1050), comme `preempt_count` chez Linux.
- **m7. `tache::nombre()`** (tache.rs:1052-1054) ajoute 1 pour « l'inactive » : il y en aura une par processeur ; les inactives des secondaires ne doivent passer ni par `demarrer` (table `TOUTES`, `rendre_prete`) ni par une file.
- **m8. Le test « lignes »** ne prouve le verrou des écritures que si les deux écrivains ont vraiment tourné sur deux processeurs en même temps : le noter (`getcpu`), sinon la section 5 affirme plus que le test.
- **m9. `tester_ordonnanceur`** (main.rs:512-540) ne prouve la préemption que si les deux tâches sont sur le même processeur : sous `-smp 4`, les épingler. `tester_verrou_le` et les fichiers attendus (`attendu.txt`, l'ordre des lignes de tâches concurrentes) sont à revoir au commit 7.
- **m10. Le propriétaire d'un `Verrou`** doit être effacé avant de rendre le ticket (le `owner_cpu = -1` de `debug_spin_unlock`), sinon « le même processeur qui reprend son verrou » se trompe sur une valeur restée.
- **m11. Tirer une tâche (newidle)** : le processeur tient déjà sa file quand il la trouve vide ; il doit la rendre, prendre les deux dans l'ordre, et tout revérifier (le RETRY_TASK de Linux).
- **m12. `Projection::drop`** (vmalloc.rs:279-288) n'invalide que localement : vrai seulement avant les secondaires ; une assertion, ou le vidage de tous.
- **m13. « Accepter ARCH_SET_GS serait deux lignes »** : trois, avec le refus d'une base de la moitié haute ; sinon l'entrée paranoïaque, qui décide par le signe de GS_BASE, est trompée par le programme.
- **m14. La spéculation de `swapgs`** (CVE-2019-1125, citée par appel_systeme.rs:40) : Linux met un `lfence` après les `swapgs` conditionnels (FENCE_SWAPGS_USER_ENTRY, KERNEL_ENTRY). Pour 6n, à noter.
- **m15. Un signal pour un fil qui s'exécute ailleurs** : Linux le pousse dans le noyau par une IPI (`signal_wake_up` → `kick_process`) ; ici il attend le tic suivant. Le commentaire de `verifier_au_retour` (tache.rs:1351-1357, « rien ne peut plus arriver entre la dernière vérification et le retour ») n'est vrai que sur un processeur. Un écart à écrire, ou l'IPI de reprogrammation.
- **m16. 1000 tics par seconde sur chaque processeur inactif**, sous TCG, coûtent du temps de l'hôte (le mode sans tic est écarté par horloge.rs) : à mesurer au commit 4.
- **m17. Le commentaire de `Possession::attendre`** (attente.rs:1400-1405, « l'ordre de Linux perdrait le réveil ici : `dormir` efface un réveil venu avant lui ») devient faux avec la nouvelle règle : l'ordre de Linux redevient possible.
- **m18. statm et `maxrss` « sans le verrou de la mémoire »** (commit 11) : leurs compteurs sont dans `Memoire`, derrière le `VerrouLE` ; ils doivent passer dans des atomiques de `Entree` (le `rss_stat` de Linux).
- **m19. `sched_getaffinity`** rend le masque du FIL (après `sched_setaffinity`, commit 4), pas tous les processeurs en service.
- **m20. La zone par processeur en Rust** : des champs atomiques ou `Cell`, jamais un `&mut Processeur` (une interruption imbriquée sur le même processeur en ferait deux) ; la TSS dans une seule page (Linux aligne `cpu_tss_rw` sur une page) ; `processeur.rs` à ajouter à la liste des modules à `unsafe` de main.rs.
- **m21. Une tâche morte** : son état ne doit jamais valoir « dort » (le TASK_DEAD de Linux), pour qu'aucun réveil tardif ne la remette dans une file.
- **m22. `linux/processeurs.c` sur l'hôte** doit s'adapter au nombre de processeurs de la machine (la CI en a 4, un portable peut en avoir 2).

---

## Les endroits qui supposent un seul processeur sans le marqueur, et que le plan ne cite pas

| Où | Ce qui suppose un seul processeur | Constat |
|---|---|---|
| attente.rs:491-505 ; tache.rs:717-721, 1044-1049 | `interruptible` posé après le test des signaux, lu sans verrou par qui envoie un signal ou arrête le groupe | G1 |
| tache.rs:379, 632 | `reveil` vaut 0 à la création : « elle dort » dans le protocole du plan | G3 |
| evenements.rs:97-113 ; tube.rs:350-372 ; reseau/socket.rs:539-566 ; reseau/unix.rs:600-617 ; virtio_rng.rs:134-141 ; aleatoire.rs:374-383 | condition testée hors du verrou du réveilleur, avant l'inscription | G2a |
| linux.rs:1367-1383 ; signaux.rs:1284-1286, 1335 ; main.rs:573, 717 ; programmes.rs:579 ; virtio_rng.rs:161 ; aleatoire.rs:350 ; reseau/dhcp.rs:200 | sommeils sans file, remis à zéro par `dormir` | G2b |
| sondage.rs:150, 177, 291, 314, 321 | `declenchee: Cell<bool>` écrit sous le verrou d'une file, lu et remis sans verrou ; les rappels ne remettent pas l'état | G2b |
| attente.rs:1066-1071 | `VerrouLE::prendre` se rendort sans se réinscrire | G2c |
| futex.rs:265 contre 402-406 | la clé d'un futex relue sans le verrou du seau pendant un REQUEUE | M12 |
| tache.rs:849-868 | `fin_de_bascule` ne connaît pas la précédente, et rend la pile avant tout | G4, G6 |
| vmalloc.rs:169-182 | « Les autres espaces n'ont pas de traduction de cette page en cache », et appelé interruptions coupées | G6 |
| espace_utilisateur.rs:482-490 ; memoire.rs:364-369 | un `Lot` vidé sous le verrou des tables | G6 |
| espace_utilisateur.rs:434-438, 492-495, 510, 554 | « l'espace est actif » = le CR3 de ce processeur | M9 |
| tache.rs:1097-1101 ; espace_utilisateur.rs:817-823 | CR3 changé hors de `basculer_vers` | M9 |
| espace_utilisateur.rs:374-386 | la copie à l'écriture : nouvelle entrée posée, invalidation locale, ancienne page lâchée tout de suite | M10 (et 3.6) |
| apic.rs:89, 165, 171, 268-271 ; msix.rs:156 | `ID_APIC` global « de ce processeur », destination des MSI-X ; une projection par appel | M6 |
| apic.rs:186-199, 216-220 | NMI sur LINT1 et ExtINT programmables sur chaque processeur | M6 |
| pagination.rs:465-481 ; appel_systeme.rs:253 | WP, AM, NXE, SCE posés une fois, alors que ce sont des registres par processeur | M5 |
| gdt.rs:225 | `mov gs` remet la base active à 0 | M5 |
| horloge.rs:83-133 | le PIT, seul tic sans TSC fiable, n'atteint que le processeur 0 | M7 |
| attente.rs:631-662 | détecteur : « plus rien de prêt » lu sans instantané, `forcer` avant `reveiller` | M2 |
| interruptions.rs:486-505 ; main.rs:1041-1053 | l'exception fatale affiche avant la garde de la panique | M3 |
| ordonnanceur.rs:126, 145, 214, 239 | `tache::courante()` dans les méthodes de la file | M11, G8 |
| interruptions.rs:396-400, 459-461 | chaque timer appelle `horloge::tic`, `ordonnanceur::tic`, `attente::tic`, puis `preempter` | G8 |
| tache.rs:1052-1054 | « + 1 » : une seule inactive | m7 |
| tache.rs:1351-1357 | « rien ne peut plus arriver » entre la décision et le retour | m15 |
| tsc.rs:186-189 | `wrapping_sub(ORIGINE)` | m3 |
| main.rs:512-540 | le test de préemption suppose un processeur | m9 |
| attente.rs:1400-1405 | le commentaire de `Possession::attendre` | m17 |
| vmalloc.rs:279-288 | `Projection::drop` invalide localement | m12 |

Vérifiés et sans problème multiprocesseur : `partage.rs` (l'`Arc` décrémente en Release puis `fence(Acquire)`, comme celui de la bibliothèque standard) ; les gestionnaires d'`irq.rs` (publiés en Release/Acquire) ; le vidage de `lo` (`reseau/boucle.rs:120-147`, `VIDAGE` puis la file revue) ; `Mutex`, `Possession::posseder` et `Possession::attendre`, epoll (`epoll.rs:375-382`), futex WAIT/WAKE, clavier, tâche du réseau, `surveillance.rs:942` : inscription et condition sous le même verrou, couverts par la règle 1 ; les minuteries (`armer`, `tic` qui réveille sous `MINUTERIES`, `annuler` synchrone : pas de réveil tardif) ; les compteurs de pages (`pages.rs`, sous `PAGES`).

---

## Avis

1. Pas prêt à coder tel quel : la structure et l'ordre tiennent, mais 3.3 et 3.5-3.6 doivent être réécrits avant le premier commit (un seul mot d'état, posé à chaque tour avant la condition ; préemption distinguée du sommeil ; le réveil sous le verrou de la file ; un compte de préemption ; aucun vidage à distance interruptions coupées), avec la liste des sites de G2 dans le commit 3.
2. Les trois risques principaux : (a) les réveils perdus de G1-G2, sur les chemins mêmes de `claude` (DNS en UDP, eventfd, `exit_group` d'un programme à fils) ; (b) la préemption au milieu d'un vidage de TLB ou d'un `smp::appeler` (G5), et les vidages demandés interruptions coupées (G6), silencieux pour le premier, interbloquants pour le second ; (c) le commit 4, où les secondaires choisissent dans la file commune (G8), et TCG chargé sur quatre cœurs (M14, M7), qui peut rendre les échecs intermittents et la CI rouge sans erreur du noyau.
3. Les corrections tiennent en peu de code et viennent toutes de Linux (le `__state` unique, `prepare_to_wait_event` à chaque tour, SM_PREEMPT, `ttwu_runnable` sous `__task_rq_lock`, `finish_task` d'abord, `get_cpu()`, `inc_mm_tlb_gen` comme barrière, le différé des piles) : une version 2 du plan qui les intègre peut être codée.
