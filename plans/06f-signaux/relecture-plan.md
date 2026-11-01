# Relecture du plan de 6f (contre le code de 06e et Linux 6.18)

Relecteur indépendant, 31/10/2026. Chaque constat a été vérifié : lecture du code de `06e-ordonnanceur/` (fichier:ligne), lecture des sources de Linux 6.18, ou sonde C sur l'hôte (hors du dépôt). Format : numéro, gravité, ce qui est faux ou manquant, la preuve, la proposition.

---

## Constats

### 1. grave : « orig_ax = −1 pour une interruption » est faux chez nous ; le test de reprise tel qu'écrit réécrirait RIP et rax d'un programme interrompu par l'horloge

**Ce que dit le plan.** Section 7 : « le cadre d'un appel système porte le numéro de l'appel dans `code_erreur` ; celui d'une interruption n'en a pas (−1) : pas de reprise » ; section 5 : « la reprise de l'appel interrompu (si le cadre vient d'un appel système : orig_ax ≠ −1) ».

**Preuve.** Dans 06e, `code_erreur` d'une interruption n'est jamais −1 : les talons empilent 0 quand le processeur n'empile pas de code (`interruptions.rs:109-113`, `push 0`), et le vrai code d'erreur sinon (faute de page : 4 à 0x15, #GP : le sélecteur…). Seule l'entrée de `syscall` y range le numéro de l'appel (`appel_systeme.rs:103`), et c'est `vecteur` (256 = `VECTEUR_SYSCALL`, `appel_systeme.rs:52`) qui distingue les deux. Chez Linux, toutes les entrées autres que `syscall` mettent `orig_ax` à −1 (`idtentry_body` de `entry_64.S` : le code d'erreur est passé en argument et `ORIG_RAX` reçoit −1), et `handle_signal` / `arch_do_signal_or_restart` testent `syscall_get_nr(current, regs) != -1` (`arch/x86/kernel/signal.c:262` et `:338`).

Implémenté à la lettre (« orig_ax ≠ −1 »), un signal livré au retour d'une interruption d'horloge (code_erreur = 0, l'appel `read`) ou d'une faute de page servie, alors que le programme a par hasard −512 à −516 dans rax (une valeur à lui), ferait `rax = 0` (ou 219) et `RIP −= 2` : le programme repartirait au milieu d'une instruction. Un programme peut le provoquer exprès.

**Proposition.** Écrire la règle exacte : « vient d'un appel système » = `vecteur == VECTEUR_SYSCALL && code_erreur != u64::MAX` ; `rt_sigreturn` met `code_erreur` à `u64::MAX` (le `regs->orig_ax = -1` de `restore_sigcontext`), et le `restart_syscall` aussi ne doit rien voir d'autre. Ou, plus près de Linux et moins fragile : faire empiler −1 par les talons et passer le code d'erreur à part (mais `Raison.code` et `trapno/err` du sigcontext le lisent : à changer ensemble). Ajouter au test de la section 7 (« rax jamais entre −516 et −512 vu du programme ») le cas inverse : un programme qui boucle avec rax = −512 pendant qu'un autre fil lui envoie des signaux à gestionnaire, et qui vérifie que ni rax ni RIP ne bougent.

### 2. moyen : sans XSAVE, Linux écrit quand même les `fpx_sw_bytes` (magic1) ; le plan dit « sans magie »

**Ce que dit le plan.** Section 2 : « Sans XSAVE : l'image FXSAVE de 512 octets, sans magie (lu) ». Le commit 3 doit montrer « fpstate aligné et ses magies, uc_flags 7 ou 6 sans XSAVE » sur Nehalem et qemu64, qui n'ont pas XSAVE (`sse.rs:42`).

**Preuve.** `arch/x86/kernel/fpu/signal.c:232` : `if (use_fxsr() && !save_xstate_epilog(buf_fx, ia32_fxstate, fpstate))`, appelé avec FXSR seul. `save_xstate_epilog` (`:112-143`) copie TOUJOURS les `sw_bytes` remplis par `save_sw_bytes` (`:100-110` : magic1 = FP_XSTATE_MAGIC1, extended_size = user_size + 4, xfeatures = user_xfeatures, xstate_size = user_size), et ne s'arrête qu'ensuite (`if (!use_xsave()) return !err;`) : seul magic2 manque. Sans XSAVE, `fpu__init_system_xstate` rend la main tout de suite (`fpu/xstate.c:817-821`), `fpu_user_cfg.default_features` reste nul (`fpu/core.c:39`, `:570`), `user_size` = 512 (`fpu/init.c:198-207`). Donc sur Nehalem, Linux 6.18 écrit aux octets 464 à 479 : magic1 0x46505853, extended_size **516**, xfeatures **0**, xstate_size 512 ; rien après l'image (pas de magic2) ; uc_flags 6.

Au retour, sans XSAVE, Linux ne regarde pas du tout la magie (`__fpu_restore_sig`, `:322-345` : `user_xfeatures = XFEATURE_MASK_FPSSE` à la ligne 341, puis FXRSTOR direct).

**Proposition.** Écrire ces quatre champs aussi sans XSAVE (avec xfeatures 0 et extended_size 516), et que `gestionnaires.c` l'attende ainsi sur Nehalem et qemu64 (le test ne peut pas le vérifier sur l'hôte, qui a XSAVE : le dire dans le commentaire du test, avec la référence aux lignes de Linux).

### 3. moyen : Linux force FP|SSE dans le `xstate_bv` du cadre ; le plan le laisse « tel que l'a écrit XSAVE »

**Ce que dit le plan.** Section 2 : « `xstate_bv` tel que l'a écrit XSAVE (3 : AVX à l'état initial) ». Section 4 : « XSAVE au format standard … l'en-tête effacé d'abord ».

**Preuve.** `save_xstate_epilog` (`fpu/signal.c:140`) appelle `set_xfeature_in_sigframe(x, XFEATURE_MASK_FPSSE)` (`fpu/xstate.h:73-84`, téléchargé) : le `xstate_bv` du cadre reçoit TOUJOURS les bits 0 et 1, « pour les programmes qui changent l'image FXSAVE sans toucher à l'en-tête ». Sur un vrai processeur, XSAVE met à 0 le bit d'un composant à l'état initial (XINUSE) : un programme qui n'a jamais touché au x87 (presque tous) aurait le bit 0 à 0, et un gestionnaire qui change un XMM dans `uc_mcontext.fpregs` (ce que fait un ramasse-miettes ou un émulateur) verrait son changement ignoré par XRSTOR au retour si le bit 1 était à 0. Le « 3 » mesuré sur l'hôte vient de ce OU, pas de XSAVE. Sous QEMU sans accélération, XSAVE marque tout « en service » (`get_xinuse` rend −1, `target/i386/tcg/fpu_helper.c:2627-2639` de QEMU 8.2.2, téléchargé) : le cadre y aura 7, ce qui cache le défaut dans nos tests mais pas sur du vrai matériel, qui est le but du projet.

**Proposition.** Après XSAVE dans le tampon : `xstate_bv |= 3`. Et ne pas faire imprimer `xstate_bv` par un test qui compare l'hôte et QEMU (3 contre 7) : vérifier seulement que les bits 0 et 1 y sont.

### 4. mineur : `rt_sigreturn` et l'état x87/SSE : trois règles de Linux absentes du plan

**Preuve et détail.**
- `fpstate` nul : `fpu__restore_sig` (`fpu/signal.c:452-455`) remet l'état initial et RÉUSSIT (pas de SIGSEGV). Le plan ne parle que de `fpstate` = 8 (SIGSEGV).
- Le masque de rétablissement est le `xfeatures` des `fpx_sw_bytes` du programme, pas le `xstate_bv` : `restore_fpregs_from_user` fait XRSTOR avec `xrestore = fx_sw.xfeatures & user_xfeatures`, puis met à l'état initial `user_xfeatures & ~xrestore` (`:238-262`, `:264-271`). Un gestionnaire qui met xfeatures = 3 remet AVX à l'état initial.
- Les réserves de l'en-tête : le XRSTOR direct de Linux (64 bits) laisse le processeur juger, et le processeur ne refuse que XCOMP_BV non nul et les octets 16 à 23 (QEMU 8.2.2 fait de même : `fpu_helper.c:2880-2883`, `xcomp_bv || reserve0`). Rejeter aussi les octets 24 à 63, comme `validate_user_xstate_header` (qui ne sert qu'au chemin 32 bits et à ptrace), refuserait des cadres que Linux 64 bits accepte.

Et un point d'implémentation : la « table d'exceptions » de 06e ne sert qu'aux fautes de page (`faute_de_page.rs:107`) ; une #GP du noyau va droit à `exception_fatale` (`interruptions.rs:336`). Si le XRSTOR garde une entrée de reprise (ce que veut le plan), le cas 13 venu du noyau doit consulter `copie_utilisateur::reprise` comme le fait la faute de page.

**Proposition.** Les trois règles dans `rt_sigreturn` (et dans `gestionnaires.c` : fpstate nul → continue avec MXCSR 0x1F80 ; xfeatures = 3 → YMM haut à zéro après le retour) ; la vérification des réserves limitée aux octets 8 à 23.

### 5. grave : un élément d'epoll désigné par l'indice du fichier ouvert, désinscrit « après avoir rendu la table » : l'indice peut déjà servir à un autre fichier

**Ce que dit le plan.** Section 4 : « un élément (`epitem`) par (fichier ouvert, numéro) » ; section 7 : « Le dernier `close` d'un fichier surveillé passe par la table des fichiers ouverts (sous son verrou) : la désinscription de ses éléments se fait après l'avoir rendue, avec l'`Arc` de l'objet encore tenu » ; section 5 : les éléments de l'epoll sous un `Mutex` (`ep->mtx`).

**Preuve.** Dans 06e, le fichier ouvert n'a pas d'identité stable : c'est un indice dans `Ouverts.cases` (`descripteurs.rs:208-221`, `Fichier(u32)`), et `lacher` vide la case au dernier `close` (`descripteurs.rs:347`), qui reservira au prochain `ajouter` (`:234-236`, la première case libre). En 6e cela marche parce que tout se fait sous le même `Verrou` : la case est vidée et les `Interet` des epolls retirés dans la même section (`:348-352`). En 6f, la liste d'un epoll est sous un `Mutex` qui dort, qu'on ne peut pas prendre sous le `Verrou` des fichiers (`attente.rs:361-366` : jamais sous un Verrou) : il y aura donc forcément un moment où la case est libre et les éléments encore là. Ce moment n'est pas court : le fil qui ferme peut dormir sur le `Mutex` de l'epoll pendant qu'un autre fil y fait `ep_send_events` (qui le tient pendant ses sondages et ses copies vers le programme). Pendant ce temps, un troisième fil qui ouvre un fichier reçoit la même case ; alors :
- `epoll_ctl(ADD)` de ce nouveau fichier sous le même numéro rend EEXIST ;
- `epoll_ctl(DEL)` ou `MOD` touche l'ancien élément ;
- `ep_send_events` resonde « le fichier de la case » : le nouveau, et rend ses événements avec la donnée de l'ancien.
C'est exactement le cas de Bun (des descripteurs fermés par un fil pendant que la boucle attend dans `epoll_pwait2`).

Linux n'a pas ce trou : l'`epitem` désigne la `struct file` elle-même, qui n'est pas rendue avant la fin d'`eventpoll_release_file` (`fs/eventpoll.c:1015-1042`, le commentaire d'`epi_fget` : « any file in the process of being free'd will block in eventpoll_release_file() and thus the underlying file allocation will not be free'd, and the file re-use cannot happen »). Et le fichier connaît ses éléments (`file->f_ep`, rempli par `attach_epitem`, `:1527-1562`) : la fermeture ne parcourt pas tous les epolls.

Le plan ne dit pas non plus comment la fermeture retrouve les éléments qui visent le fichier (en 6e, un parcours de toutes les cases, `descripteurs.rs:348`, possible seulement parce que les listes sont sous le même verrou), ni comment `ep_loop_check` (`Ouverts::surveille` et `etages`, `descripteurs.rs:251-328`, qui lisent les listes de tous les epolls sous le verrou des fichiers) parcourra des listes qui seront chacune sous leur `Mutex`.

**Proposition.** Donner au fichier ouvert une identité qui ne se réutilise pas tant qu'un élément la désigne : soit la case reste « en fermeture » (ni libre ni lisible) jusqu'à la fin de la désinscription, puis est rendue ; soit un numéro de génération dans `Fichier` (indice + génération), vérifié partout où un élément est suivi. Ajouter au fichier ouvert la liste de ses éléments (le `f_ep`), sous un `Verrou` à lui, que la fermeture vide un à un (`eventpoll_release_file`, avec le drapeau `dying` contre la fin concurrente de l'epoll, `:1112-1144` et `__ep_remove`, `:833-891`). Pour `ep_loop_check`, un `Mutex` global des emboîtements (l'`epnested_mutex` de Linux, `:258`), pris avant les `Mutex` des epolls. Et un test dans `courses.c` (prévu au risque 3) : un fil ferme et rouvre en boucle des eventfd surveillés pendant qu'un autre attend dans `epoll_wait` et vérifie chaque donnée reçue.

### 6. moyen : une file d'attente avec des entrées exclusives doit mettre les autres en tête, sinon `reveiller(cle, exclusifs)` en oublie

**Ce que dit le plan.** Section 5 : « `reveiller(cle, exclusifs)` appelle chaque entrée jusqu'au nombre d'exclusives réveillées (le `__wake_up_common` de Linux) ; les fonctions de 6e (`inscrire`…) gardent leur sens ».

**Preuve.** `__wake_up_common` s'arrête dès que `nr_exclusive` entrées exclusives ont répondu (`kernel/sched/wait.c:104-112`) ; ce n'est juste que parce qu'`add_wait_queue` met une entrée ordinaire EN TÊTE (`:18-26`, `__add_wait_queue`) et `add_wait_queue_exclusive` une exclusive EN QUEUE (`:28-37`) ; le commentaire le dit (« Normally, exclusive tasks will be at the end of the list and any non-exclusive tasks will be woken first »). L'`inscrire` de 6e ajoute toujours en queue (`attente.rs:67-81`). Une inscription EPOLLEXCLUSIVE (exclusive, `ep_ptable_queue_proc`, `fs/eventpoll.c:1358-1383`, `add_wait_queue_exclusive` à la ligne 1378) suivie d'un `poll` ou d'une inscription d'epoll ordinaire sur le même eventfd : le premier réveil s'arrête à l'exclusive, l'autre n'est jamais réveillé. De même, `epoll_wait` s'inscrit EXCLUSIF dans `ep->wq` (`__add_wait_queue_exclusive`, `:2022`) : si `ep->wq` peut aussi recevoir des entrées ordinaires (un `poll` de l'epoll passe par `ep->poll_wait`, pas `ep->wq`, donc non, mais à garder en tête).

**Proposition.** Deux façons d'inscrire, comme Linux : ordinaire en tête, exclusive en queue. Les Mutex de 6e (`reveiller_une`, FIFO) gardent leur ordre en inscrivant en exclusif (c'est ce qu'ils sont). Un test : sur un eventfd, un epoll EPOLLEXCLUSIVE et un `poll` d'un autre fil ; une écriture doit réveiller les deux.

### 7. moyen : `ep_send_events` doit décrocher l'élément AVANT de le resonder, et garder les réveils qui tombent pendant le parcours (l'`ovflist`)

**Ce que dit le plan.** Section 4 : « `epoll_wait` resonde chaque prêt pour rendre ses événements du moment, remet un LT à la fin de la liste, oublie un ET, désarme un ONESHOT » ; section 5 : « `ep_send_events` resonde, copie, réarme ». Rien sur ce qui arrive pendant ce parcours.

**Preuve.** `ep_send_events` (`fs/eventpoll.c:1763-1853`) prend la liste des prêts d'un coup (`ep_start_scan`, `:733-748`, qui ouvre aussi l'`ovflist`), décroche chaque élément (`list_del_init`, `:1811`) AVANT `ep_item_poll` (`:1818`), et tout réveil qui tombe pendant le parcours (sans verrou, copies vers le programme comprises) va dans l'`ovflist` (`ep_poll_callback`, `:1284-1294`), recousue à la fin (`ep_done_scan`, `:750-797`). Chez nous le parcours dort (il tient un `Mutex`, copie vers le programme, peut être préempté) : un autre fil peut écrire l'eventfd entre le sondage d'un élément ET et son décrochage. Si l'élément est encore accroché quand le réveil arrive, le réveil ne fait rien (« déjà dans la liste »), puis le parcours l'oublie (ET) : l'écriture est perdue. C'est précisément ce que mesure la section 2 (« EPOLLET sur un eventfd : chaque écriture le redonne… ce que fait Bun ») : la boucle de Bun attendrait pour toujours.

**Proposition.** L'ordre de Linux, écrit dans le plan : décrocher, sonder, copier, puis (LT) raccrocher ; pendant le parcours, les réveils vont dans une liste à part (un drapeau « parcours en cours » sous le `Verrou` des prêts), recousue à la fin, et `ep->wq` réveillé s'il reste des prêts. Un test qui morde : deux fils, l'un écrit un eventfd en ET dix mille fois avec un petit délai aléatoire, l'autre compte les retours d'`epoll_wait` et lit le compteur ; aucun retour ne doit manquer (le compteur lu à la fin ≤ les écritures, et epoll ne doit jamais attendre au-delà d'un délai de garde).

### 8. moyen : le sondage d'un epoll doit resonder ses prêts, pas seulement regarder si la liste est vide

**Ce que dit le plan.** Section 4 : « emboîtés (le sondage d'un epoll dit s'il a des prêts) ».

**Preuve.** `__ep_eventpoll_poll` (`fs/eventpoll.c:973-1015`) prend `ep->mtx`, parcourt les prêts et RESONDE chacun (`ep_item_poll`, `:993`) ; un élément qui n'est plus prêt (un eventfd LT lu depuis) est décroché (`:1003`). Une liste non vide ne veut donc pas dire « prêt » : un LT reste dans la liste jusqu'au `epoll_wait` suivant même si son fichier a été vidé. Avec « la liste n'est pas vide », un `poll` (ou un epoll extérieur) dirait POLLIN pour un epoll intérieur dont `epoll_wait(…, 0)` rend 0 ; un epoll extérieur LT réveillerait sa boucle sans fin.

Mesuré sur l'hôte (sonde `emboite.c`) : eventfd dans `in`, `in` dans `out`, une écriture : `poll(in)` = 1 (POLLIN) ; après lecture du compteur : `poll(in)` = 0, `epoll_wait(out, 0)` = 0, `epoll_wait(in, 0)` = 0.

**Proposition.** Le sondage d'un epoll : `Mutex` de l'epoll (après celui de l'extérieur : l'ordre extérieur → intérieur, sans boucle grâce à `ep_loop_check`), resonder les prêts jusqu'au premier vrai, décrocher les faux. Un test dans `attente.c` : epoll intérieur sur un eventfd LT, écrire, lire le compteur, puis `poll` de l'intérieur : 0 (Linux : mesurable sur l'hôte).

### 9. grave : l'ordre des commits : le commit 3 rend possible un `iretq` qui faute, que seul le commit 5 sait servir ; ses propres tests de panne arrêteraient le noyau

**Ce que dit le plan.** Commit 3 (`le cadre de signal, et rt_sigreturn`) : « tests de panne : … un contexte abîmé (fpstate, xstate_bv, SS, CS) » ; le `bad_iret` vient au commit 5. « Chacun vérifié dans QEMU ».

**Preuve.** Dans 06e, une faute du noyau autre qu'une faute de page s'arrête : `gerer_interruption`, `_ => exception_fatale(cadre)` (`interruptions.rs:336`), qui panique (`:382`). Dès le commit 3, `rt_sigreturn` met dans le cadre le CS et le SS du programme (`| 3`, comme `restore_sigcontext`, `signal_64.c:81-82`) ; CS = 0x2b ou SS = 0x33 ne passent pas la condition de `sysretq` (`appel_systeme.rs:154-157`), donc `iretq` (`interruptions.rs:193`), qui fait une #GP en anneau 0 (QEMU 8.2.2 : `helper_ret_protected`, `seg_helper.c:1953-1979` pour CS et `:2030-2046` pour SS, téléchargé) : le noyau panique. Les tests de panne « SS, CS » du commit 3 ne peuvent donc pas passer avant le commit 5, et entre les deux, n'importe quel programme arrête la machine avec trois lignes de C.

Même chose, plus discrète, au commit 2 : le test annonce « rt_sigtimedwait … EINTR ». EINTR n'arrive que si un signal NON attendu et non bloqué réveille l'appel ; sans livraison aux gestionnaires (commit 3), ce signal tue le programme au retour (action par défaut, ou « gestionnaire pas encore appelé », `tache.rs:1214`), et un signal ignoré est jeté à l'envoi (`signaux.rs:301-303`) sans réveiller. La ligne EINTR ne peut être vérifiée qu'au commit 3.

Et au commit 9 (`poll`), « le tableau des revents » mesuré contient les tubes (commit 11) et « un epoll prêt » (le sondage d'un epoll vient avec le commit 10).

**Proposition.** Mettre le `bad_iret` dans le même commit que `rt_sigreturn` (c'est `rt_sigreturn` qui crée le cas : avant lui, aucun chemin ne met un CS ou un SS du programme dans le cadre), ou le mettre en commit à part JUSTE AVANT, testé dès le commit suivant ; à défaut, faire refuser par le `rt_sigreturn` du commit 3 un CS ≠ 0x33 et un SS invalide (SIGSEGV), refus retiré au commit 5. Déplacer la ligne EINTR de `signaux.c` au commit 3 ; au commit 9, ne mettre que les sortes qui existent (et dire ce que rend `poll` d'un epoll avant le commit 10).

### 10. moyen : #SS et #NP venus d'un programme donnent SIGBUS chez Linux, SIGSEGV chez nous ; et sous QEMU, un RSP non canonique donne #GP, pas #SS

**Preuve.** Linux : `exc_segment_not_present` → SIGBUS, `exc_stack_segment` → SIGBUS, `exc_alignment_check` → SIGBUS BUS_ADRALN (`arch/x86/kernel/traps.c:414-442`). 06e : `signal_de_l_exception` rend SIGSEGV pour tout ce qui n'est pas 0, 1, 3, 6, 7, 14, 16, 17, 19 (`linux.rs:1360-1371`), donc pour 11 et 12. Le plan mesure « RSP non canonique → SIGBUS : … c'est le premier accès à la pile qui fait #SS » et veut « SIGBUS pour #SS » dans le `bad_iret`, mais ne prévoit pas de changer la table de 06e. Et QEMU 8.2.2 sans accélération lève #GP pour TOUT accès non canonique, pile comprise (`target/i386/tcg/sysemu/excp_helper.c:570-573`, `EXCP0D_GPF`, téléchargé) : le test « un RSP non canonique » donnera SIGSEGV sous QEMU et SIGBUS sur l'hôte, quelle que soit notre table.

De même, `iretq` de QEMU 8.2.2 ne vérifie pas qu'un RIP est canonique (`helper_ret_protected`, `seg_helper.c:1898-2080` : aucune vérification de `new_eip`) : la faute vient ensuite, du programme, au chargement de l'instruction (#GP de l'anneau 3). Le test « un RIP non canonique » passe donc sous QEMU sans jamais passer par le `bad_iret` (il y passerait sur du vrai matériel). Seuls CS = 0x23 et SS = 0x33 l'exercent sous QEMU.

**Proposition.** Corriger la table (11, 12 → SIGBUS ; 17 → SIGBUS BUS_ADRALN, déjà SIGBUS) avec les si_code de Linux. Dans le test, accepter SIGSEGV ou SIGBUS pour le RSP non canonique, en expliquant pourquoi (QEMU contre le matériel), ou le retirer de la comparaison hôte/QEMU ; dire dans le commentaire du test du RIP non canonique qu'il n'exerce pas le `bad_iret` sous TCG, et garder CS/SS pour cela.

### 11. moyen : le `bad_iret` : ce que le plan doit préciser pour qu'il soit juste

**Preuve.** Chez Linux, la reconnaissance se fait dans l'assembleur d'entrée, AVANT d'appeler le gestionnaire C (`error_entry`, `entry_64.S:1036-1038`, `.Lerror_bad_iret` `:1068-1086`), et `fixup_bad_iret` (`traps.c:974-999`) recopie par un TAMPON (`tmp`) parce que la destination (le haut de la pile, `sp0 − sizeof(pt_regs)`) chevauche la source : chez nous, l'`iretq` de `retour_interruption` s'exécute avec RSP = haut − 40 (le cadre de 22 valeurs est en haut de la pile, `tache.rs:351-353`, `appel_systeme.rs:92-93`) ; la #GP empile ses 6 valeurs sous haut − 48 (alignement sur 16) et le talon ses 16, de haut − 224 à haut − 48 ; la destination est haut − 176 à haut : les trois zones se recouvrent. Puis `BUG_ON(!user_mode(new_stack))`. Le plan dit « recopié en haut de la pile de la tâche ; on continue de là », sans dire où (le changement de pile ne peut pas se faire dans `gerer_interruption`, qui tourne sur le cadre à déplacer), ni le recouvrement.

Et l'action : Linux, pour un `bad_iret`, rejoue l'exception comme venue du programme ; #NP donne SIGBUS comme #SS (constat 10), pas SIGSEGV.

**Proposition.** Dans `interruption_commune`, à côté de la recopie de #DB (`interruptions.rs:154-165`) : si vecteur ∈ {11, 12, 13}, CS du cadre = noyau et RIP du cadre = l'étiquette de l'`iretq`, appeler une petite fonction qui assemble le cadre complet dans un tampon (les 15 registres, vecteur et code d'erreur du cadre de la faute ; RIP, CS, RFLAGS, RSP, SS lus à l'adresse du RSP de la faute) puis le copie en haut de la pile, vérifie que CS a RPL 3, et rend la nouvelle adresse ; `mov rsp, rax`, puis la suite ordinaire (qui verra un cadre venu de l'anneau 3). Un test qui vérifie aussi que le contexte vu par le gestionnaire de ce SIGSEGV est celui de la cible de l'`iretq` (le RIP mis par le premier gestionnaire).

### 12. moyen : le tableau des codes de reprise : trois lignes fausses, deux appels de 06e oubliés

Le tableau « (lu) » de la section 2, contre les sources :
- **poll sans délai** : ERESTART_RESTARTBLOCK aussi, pas ERESTARTNOHAND. `SYSCALL_DEFINE3(poll)` (`fs/select.c:1062-1089`) transforme TOUJOURS l'ERESTARTNOHAND de `do_sys_poll` en `set_restart_fn(…, do_restart_poll)`, avec `has_timeout = 0` quand le délai est négatif ; `do_restart_poll` (`:1040-1059`) refait l'appel avec l'échéance ABSOLUE gardée.
- **clock_nanosleep TIMER_ABSTIME** : ERESTARTNOHAND, pas ERESTART_RESTARTBLOCK. `hrtimer_nanosleep` (`kernel/time/hrtimer.c:2164-2170`) : « Absolute timers do not update the rmtp value and restart » → `-ERESTARTNOHAND` ; seul le relatif pose un `restart_block`.
- **nanosleep et clock_nanosleep relatifs** : le temps restant est écrit (`nanosleep_copyout`) AVANT de savoir s'il y a un gestionnaire (`do_nanosleep`, `hrtimer.c:2107-2140`) : il l'est aussi quand l'appel est repris sans gestionnaire. Le plan ne parle que du cas EINTR.
- **oubli 1 : clock_nanosleep sur CLOCK_PROCESS_CPUTIME_ID**, que 06e sait faire (`linux.rs:1176-1181`, `attente.rs:287`) : relatif → ERESTART_RESTARTBLOCK avec `posix_cpu_nsleep_restart`, absolu → ERESTARTNOHAND (`kernel/time/posix-cpu-timers.c:1586-1590`, téléchargé).
- **oubli 2 : clone et clone3** : un signal en attente non bloqué pendant `copy_process` rend **ERESTARTNOINTR** (`kernel/fork.c:2007-2009`, téléchargé : le gestionnaire passe, puis l'appel est refait, même sans SA_RESTART) ; seul un signal mortel rend EINTR (`:2360-2363`, ce que fait déjà 06e, `tache.rs:790-793`). Sans gestionnaire avant 6f, la différence ne se voyait pas ; avec, un `pthread_create` qui croise un signal de son processus doit être refait de façon invisible.

Ce qui en dépend : « reprendre sans gestionnaire » (le cas du plan : un signal du processus pris par un autre fil) suit ces codes : `poll` repris par `restart_syscall` (219) et non par `poll` (7), visible de `strace` sur l'hôte et de notre `make trace`. Et l'échéance absolue d'un `poll` repris : un `poll(…, 1000)` interrompu deux fois sans gestionnaire ne doit pas attendre 3 s.

**Proposition.** Corriger le tableau ; ajouter les deux appels ; dans `reprise.c`, une colonne « sans gestionnaire » (le signal ignoré entre l'envoi et la livraison, ou pris par un autre fil) qui vérifie la durée totale (le délai n'est pas recommencé) et, sur l'hôte comme chez nous, le nom de l'appel refait (par `make trace` chez nous).

### 13. moyen : le masque du gestionnaire se calcule sur le masque TEMPORAIRE, et le « masque à rendre » ne sert qu'au premier cadre

**Ce que dit le plan.** Section 4 : « au retour, si un gestionnaire est appelé, c'est l'ancien masque qui va dans son cadre (et que `rt_sigreturn` rétablira) ; sinon, l'ancien masque est remis » ; section 7 : deux signaux à la suite, le second cadre s'empile.

**Preuve.** `signal_delivered` (`kernel/signal.c:3057-3075`, appelé par `signal_setup_done`) fait d'abord `clear_restore_sigmask()`, puis `blocked = current->blocked | sa_mask (| sig)` : `current->blocked` est à ce moment le masque TEMPORAIRE de `sigsuspend`/`ppoll`/`epoll_pwait`, pas l'ancien. Le premier cadre reçoit `saved_sigmask` (`sigmask_to_save`, `x64_setup_rt_frame`, `signal_64.c`), et comme le drapeau est effacé, un second signal livré dans la même sortie (cadre empilé) reçoit le masque courant (temporaire + sa_mask du premier). Si les deux cadres recevaient l'« ancien masque », le `rt_sigreturn` du second (qui s'exécute en premier) rendrait l'ancien masque pendant que le premier gestionnaire tourne encore : son `sa_mask` perdu, le premier signal plus bloqué, le gestionnaire réentrant. C'est le cas de JavaScriptCore (SIGPWR dans un gestionnaire de SIGPWR qui attend dans sigsuspend, section 7).

Mesuré sur l'hôte (sonde `masques.c`) : masque bloquant USR1, USR2, INT (0xa02) ; USR1 (sa_mask HUP) et USR2 (sa_mask QUIT) en attente ; `sigsuspend([TERM])`. Le gestionnaire de USR2 tourne d'abord : masque 0x4a05 (TERM | HUP | USR1 | QUIT | USR2), `uc_sigmask` 0x4201 (le masque du premier gestionnaire) ; puis celui de USR1 : masque 0x4201 (TERM | HUP | USR1), `uc_sigmask` 0xa02 (l'ancien) ; après, 0xa02.

**Proposition.** Écrire les trois règles dans le plan (le masque du gestionnaire = masque courant au moment de la livraison | sa_mask | sig ; le drapeau « masque à rendre » effacé à la première livraison réussie ; le cadre suivant prend le masque courant), et un test : sigsuspend avec un masque vide, deux signaux différents en attente au moment du réveil, chacun avec son sa_mask ; dans chaque gestionnaire, lire le masque (`sigprocmask(0, …)`) et le `uc_sigmask` du cadre ; comparer à l'hôte.

### 14. moyen : /proc à la demande lit les tables des processus PENDANT la résolution, donc sous le verrou des fichiers : l'ordre des verrous de 06e s'inverse, et le trait `Monte` ne peut pas rendre ce qu'il fabrique

**Ce que dit le plan.** Section 4 : « /proc fabriqué à la demande … d'après les tables des tâches et des processus » ; section 5 : `ProcFs` : `chercher` de `<n>`, dans `<pid>` ; `/proc/<pid>/fd` : « `chercher` d'un numéro ouvert ; `lire_dossier` d'après la table » ; « chemins.rs apprend le lien magique ». Rien sur les verrous.

**Preuve.**
- La résolution se fait tout entière sous le verrou des fichiers : `avec_fin` → `vfs::avec_systeme(|s, …| s.resoudre(…))` (`appels_fichiers.rs:339-341`), à travers la `Vue` (`vfs.rs:121-141`). Un `ProcFs` qui répond à `chercher(<pid>)` ou `chercher(fd, "3")` doit lire la table des processus (`processus::TABLE`, un `Verrou`, `processus.rs:334`, `existe` `:413-414`) et la table des descripteurs du processus (sous le verrou du processus, `appels_fichiers.rs:191-210`). Or la règle de 06e est « le verrou du processus, puis celui des fichiers, jamais l'inverse » (`vfs.rs:28-31`), suivie par `tenir` et `depart` (`appels_fichiers.rs:191-197`, `:322-329`). Sur un seul processeur, deux `Verrou` pris dans les deux ordres ne s'interbloquent pas (personne ne s'exécute pendant qu'on en tient un), mais la règle écrite tombe, un chemin qui tiendrait déjà le verrou d'un processus et résoudrait un chemin de /proc paniquerait (« verrou deja pris », `verrou.rs:77-79`), et le multiprocesseur rendra l'inversion mortelle.
- Le trait `Monte` rend des tranches empruntées à `&self` : `nom(&self, n) -> &[u8]` et `cible(&'a self, …) -> &'a [u8]` (`fichiers/src/montages.rs:115`, `:119`), et la `Vue` n'a qu'un type de système monté (`montes: &'a [(Numero, M)]`, `:195-202`, `Vue<NoyauFs>` dans `vfs.rs:121`). Un `<pid>` fabriqué (son nom en chiffres), le texte d'un lien de fd/ (le `chemin` du fichier ouvert, qui est dans `s.ouverts`, hors de la `Vue`), et un `ProcFs` du noyau (pas un `NoyauFs` de la bibliothèque) n'y entrent pas.
- Le lien magique doit aboutir à un objet qu'on sait ROUVRIR : pour un tube, son `Tube` (le plan veut `fifo_open`), qu'un `Objet` (`Copy`, des numéros, `montages.rs:49-54`) ne désigne pas aujourd'hui.

**Proposition.** Décider et écrire, dans le commit 12 qui est déjà marqué « choix de conception » :
- l'ordre : soit ProcFs ne lit que des copies prises AVANT le verrou des fichiers (impossible au milieu d'un chemin), soit une table des processus lisible sans verrou de processus (un instantané sous un verrou de lecture à elle, le `rcu_read_lock` + `tasklist` de Linux) et un nouvel ordre écrit : fichiers → table des processus → processus, avec la preuve qu'aucun chemin ne prend le processus puis la table des fichiers en résolvant ;
- le trait : `nom` et `cible` écrivent dans un tampon de l'appelant (`&mut [u8; …]`), et un `saut(lien) -> Option<Objet>` pour le lien magique ; la `Vue` sur une énumération (NoyauFs, ProcFs) ou un `&dyn Monte` ;
- un `Objet::Tube(numéro)` (l'inode de pipefs) et une table pipefs numéro → `Weak<Tube>`, pour que la résolution d'un `pipe:[ino]` mène au tube.

### 15. mineur : le premier départ d'un fil passe aussi par la sortie vers l'anneau 3, sans cadre en argument

**Preuve.** `verifier_au_retour()` est appelée de trois endroits : la fin d'un appel système (`appel_systeme.rs:255`), la fin d'une interruption venue du programme (`interruptions.rs:346-347`), et `debut_de_fil` (`tache.rs:810-818`), au premier départ d'un fil, avant le `jmp retour_interruption` de `premier_depart` (`tache.rs:107-116`). Le plan ne parle que d'un `verifier_au_retour(cadre)` « qui reçoit maintenant le cadre ». Au premier départ, le cadre est au sommet de la pile de la tâche (`preparer`, `tache.rs:351-353`), et un signal peut y être livré (un `tgkill` vers le fil juste après `clone`, un signal du processus qu'il est le seul à ne pas bloquer : `choisir_fil`, `signaux.rs:323-328`). Les autres chemins sont bons : tout cadre venu de l'anneau 3 est bien en haut de la pile (l'entrée de `syscall` prend `TSS.rsp0`, les exceptions et interruptions de l'anneau 3 aussi, et #DB est recopié depuis sa pile IST, `interruptions.rs:154-165`) ; NMI, #DF et #MC ne reviennent jamais vers un programme.

**Proposition.** `debut_de_fil` calcule le cadre (`haut − size_of::<Cadre>()`, ou le reçoit de `premier_depart` dans rdi) et le passe ; un test : un fil créé puis aussitôt visé par `tgkill` d'un signal à gestionnaire, dont le gestionnaire voit dans son contexte le RIP de retour de `clone` et rax = 0.

### 16. moyen : la table des fautes livrées est incomplète (pas à pas, icebp, #AC, #XM, #MF)

**Ce que dit le plan.** Section 2 : neuf lignes (pages, ud2, division, int3, hlt, int 0x81) ; commit 4 : « chaque ligne du tableau des fautes ».

**Preuve.** Mesuré sur l'hôte (sonde `trap.c`) :
- TF (pas à pas) : SIGTRAP, si_code TRAP_TRACE (2), si_addr = RIP (l'instruction suivante), trapno 1, err 0 ;
- `icebp` (0xF1) : SIGTRAP, TRAP_BRKPT (1), si_addr = RIP, trapno 1 ;
- #AC (AC dans RFLAGS, accès non aligné) : SIGBUS, BUS_ADRALN (1), si_addr NULL, trapno 17, err 0 ; et AC reste mis dans le gestionnaire (la sonde le lit : 1), ce qui confirme le « AC gardé » du plan ;
- #XM (division SSE par zéro démasquée) : SIGFPE, FPE_FLTDIV (3), si_addr = RIP, trapno 19.
06e a des programmes de test pour ces cas (`linux/tests/pas-a-pas.asm`, `icebp.asm`), qui jusqu'ici mouraient tous ; avec des gestionnaires, leurs si_code comptent (`get_si_code` dans `exc_debug_user`, `traps.c:1237` ; `math_error`, `traps.c:1304-1348`, avec `fpu__exception_code`, `fpu/core.c:911`, pour #MF et #XM). Le pas à pas, en plus, doit effacer TF dans le cadre du gestionnaire (fait : `handle_signal`) et ne pas re-déclencher au retour.

**Proposition.** Ajouter ces lignes au tableau et à `gestionnaires.c` (le gestionnaire efface AC d'abord, sinon son propre `printf` refait #AC, ce que la sonde a montré en plantant), avec les si_code de Linux.

### 17. moyen : le cadre construit dans un tampon du noyau : tout ce que Linux n'écrit pas doit être effacé, sinon le noyau livre sa propre mémoire au programme

**Ce que dit le plan.** Section 5 : « Le cadre se construit dans un tampon du noyau (rt_sigframe + fpstate), puis une seule copie vers le programme ».

**Preuve.** Linux écrit champ par champ dans la pile du programme (`x64_setup_rt_frame`, `signal_64.c`) : ce qu'il n'écrit pas reste ce qu'il y avait dans la pile du PROGRAMME. Il n'écrit pas : le siginfo sans SA_SIGINFO (« le siginfo n'est écrit qu'avec SA_SIGINFO », mesuré par le plan), les `reserved1[8]` du sigcontext, les trous d'alignement entre le `rt_sigframe` et le `fpstate` (jusqu'à 15 + 63 octets), les octets réservés de l'image FXSAVE (416 à 463), et XSAVE n'écrit pas les octets 8 à 63 de l'en-tête. Un tampon du noyau copié d'un coup emporte, à ces endroits, ce qu'il contenait : des restes de la pile du noyau (adresses du noyau, données d'autres tâches). C'est une fuite d'information, qui comptera dès l'ASLR de 6m.

**Proposition.** Tampon mis à zéro avant d'écrire quoi que ce soit, aligné sur 64 (XSAVE l'exige : un tableau `#[repr(align(64))]`), de taille bornée par la zone FPU (`sse::TAILLE`, `sse.rs:73`) ; et dans `gestionnaires.c`, un gestionnaire sans SA_SIGINFO qui lit son `info` doit trouver des zéros chez nous (l'hôte, lui, montre ce qu'il y avait dans la pile : ne pas comparer cette ligne).

### 18. mineur : AT_MINSIGSTKSZ : le calcul est juste, mais il faut le faire, pas l'écrire

**Preuve.** Recalculé : `init_sigframe_size` (`arch/x86/kernel/signal.c:214-226`) = `sizeof(rt_sigframe)` (440 : 8 + ucontext 304 + siginfo 128, sans `CONFIG_IA32_EMULATION`, `:181-185`) + 15 + `fpu__get_fpstate_size()` (`fpu/signal.c:506-525` : `fpu_user_cfg.max_size`, + 4 avec XSAVE, sans le `fregs_state` de 112 octets qui n'est compté qu'avec IA32) + 63, arrondi à 16. XSAVE x87|SSE|AVX : 440 + 15 + 836 + 63 = 1354 → **1360** ; FXSAVE : 440 + 15 + 512 + 63 = 1030 → **1040**. Les deux nombres du plan sont exacts. Mais 06e n'active AVX que si le processeur l'a (`sse.rs:117`) : XSAVE sans AVX donne une zone de 576 octets, soit 440 + 15 + 580 + 63 = 1098 → **1104**, que le plan n'annonce pas (un `-cpu` avec xsave sans avx).

**Proposition.** Calculer AT_MINSIGSTKSZ d'après `sse::TAILLE` (+ 4 si XSAVE), comme Linux, et le dire ainsi dans le plan (les deux valeurs comme exemples).

### 19. moyen : la file des signaux : deux règles mal dites, et un test qui dépend des autres processus de l'hôte

**Preuve** (`__send_signal_locked`, `kernel/signal.c`, et `sig_get_ucounts` `:402-430` ; sondes `file.c` et `compte.c`) :
- **tgkill d'un temps réel au-delà de la limite rend EAGAIN**, pas seulement `sigqueue` : pour un temps réel, `override_rlimit = 0` toujours, et l'échec rend EAGAIN dès que `si_code != SI_USER` (« sent by user using something other than kill() ») ; tgkill envoie SI_TKILL. Mesuré : `tgkill(SIGRTMIN)` bloqué au-delà de la limite → EAGAIN. Le plan (section 2) ne cite que `sigqueue`.
- **Un ordinaire envoyé par tgkill ou sigqueue au-delà de la limite perd son information** (pas de refus) : `override_rlimit = (is_si_special(info) || si_code >= 0)` ne couvre que SI_USER et SI_KERNEL ; SI_TKILL et SI_QUEUE sont négatifs. Mesuré : SIGUSR1 par tgkill au-delà de la limite, reçu par sigtimedwait avec si_code 0 et si_pid 0. (« un ordinaire n'est jamais refusé » est juste ; il faut ajouter que son siginfo peut se perdre.)
- **La règle EPERM de `rt_sigqueueinfo` compare au numéro du FIL appelant**, pas au processus : `(si_code >= 0 || si_code == SI_TKILL) && task_pid_vnr(current) != pid` (`:4192-4203`, `:4235-4249`). Mesuré : depuis un fil secondaire, `rt_sigqueueinfo(getpid(), …, SI_USER)` → EPERM ; avec SI_QUEUE → 0. Le plan dit « vers un autre processus ». Et deux détails : `si_signo` est remplacé par le numéro passé (`__copy_siginfo_from_user`, `:3533-3540`), et un si_code inconnu avec des octets non nuls au-delà de la partie connue rend E2BIG (`:3510-3531`).
- **Le compte est par utilisateur, sur TOUT l'hôte** : sur le devcontainer, avec la limite par défaut (47799), 47796 temps réel passent avant EAGAIN : trois signaux sont déjà en attente chez d'autres processus de l'utilisateur 1000 (VS Code, etc.). Un test qui pose une petite limite (`setrlimit(RLIMIT_SIGPENDING, 2)`) voit EAGAIN dès le premier envoi sur l'hôte (mesuré), et pas chez nous (où l'utilisateur n'a rien d'autre). Le test de la limite prévu au commit 2 ne donnera pas « les mêmes lignes » sur l'hôte et chez nous s'il imprime des nombres absolus.

Et une remarque de mise en œuvre : une file en `Vec` d'entrées de 128 octets, où l'on retire un signal en tête (ou au milieu : `collect_signal` prend la PREMIÈRE entrée du signal choisi, qui n'est pas forcément en tête), coûte un déplacement de toute la file à chaque retrait ; avec des dizaines de milliers d'entrées (la limite chez nous sera `max_threads / 2`), vider la file devient quadratique, sous QEMU sans accélération. Une liste chaînée d'entrées (`Box`), comme Linux, ou un `VecDeque` par signal temps réel.

**Proposition.** Corriger les trois règles dans le plan et dans `signaux.c` (avec la ligne « fil secondaire, SI_USER vers soi : EPERM ») ; pour la limite, un test relatif : remplir jusqu'à EAGAIN, compter, vérifier le comportement au bord (EAGAIN de tgkill RT, information perdue d'un ordinaire, kill RT qui réussit et se fond en un seul), et n'imprimer que des égalités, jamais le compte. La structure de la file : écrire le choix (liste) dans le plan.

### 20. moyen : les tubes : la règle de fusion est celle du RESTE modulo 4096, les attentes sont exclusives, et epoll veut un réveil à chaque écriture

**Preuve** (`fs/pipe.c` de 6.18 ; sonde `fusion.c`) :
- **Fusion.** `anon_pipe_write` (`:430-600`) ne regarde pas PIPE_BUF : il fusionne `chars = total_len & (PAGE_SIZE-1)`, le RESTE de la longueur modulo 4096, dans la dernière page si elle a CAN_MERGE et la place (`:477-494`), puis écrit le reste par pages entières. L'atomicité de PIPE_BUF en découle (≤ 4096 : tout dans la dernière page, ou tout dans une page neuve), mais la règle du plan (« une écriture ≤ PIPE_BUF se colle… ; au-delà, une écriture non bloquante écrit ce qui tient ») donne un autre résultat au-delà de 4096 : mesuré, tube plein sauf 1096 octets libres dans sa dernière page, `write(5000)` non bloquant rend **904** (5000 mod 4096 fusionnés), pas 1096 ni EAGAIN ; et une écriture d'exactement 4096 ne fusionne jamais (reste nul).
- **Attentes exclusives.** Les lecteurs et les écrivains bloqués attendent en EXCLUSIF (`wait_event_interruptible_exclusive`, `:388`, `:573`), et chacun relance le suivant (`wake_next_reader`, `wake_next_writer`, `:394-401`, `:583-599`) ; sinon dix lecteurs se réveillent pour une écriture d'un octet. Avec le constat 6 (les entrées ordinaires de poll/epoll en tête).
- **Le réveil que veut epoll.** Une écriture réveille `rd_wait` si le tube était vide OU si quelqu'un l'a déjà sondé (`if (was_empty || pipe->poll_usage)`, `:595` ; `pipe_poll` pose `poll_usage`, `:667`) : sans cela, un tube en EPOLLET ne redonnerait pas d'événement à la deuxième écriture (le même cas que l'eventfd de Bun, section 2).
- **La fermeture** réveille les deux files sans clé (`wake_up_interruptible_all`, `:737-738`) : la clé nulle veut dire « tous les événements » pour `ep_poll_callback` (`if (pollflags && !(pollflags & epi->event.events))`, `fs/eventpoll.c:1275`). Le plan doit le dire de sa « clé ».
- Détail : au-delà de `pipe-user-pages-soft` (16384 pages par utilisateur), un tube neuf n'a que 2 pages (`alloc_pipe_info`, `:809-812`).

**Proposition.** Écrire la règle exacte (reste modulo 4096) dans le plan et la ligne « 5000 → 904 » dans `tubes.c` ; attentes exclusives et relance du suivant ; `poll_usage` ; clé nulle = tout.

### 21. mineur : getrusage : quatre précisions de Linux que le plan doit porter

**Preuve** (`kernel/sys.c:1846-1944`, `kernel/sched/cputime.c:546-640`, `kernel/sched/core.c` téléchargé) :
- **Deux états de « ne pas reculer »** : RUSAGE_SELF passe par `thread_group_cputime_adjusted` avec le `prev_cputime` du PROCESSUS (`signal->prev_cputime`), RUSAGE_THREAD par `task_cputime_adjusted` avec celui du FIL (`p->prev_cputime`) (`cputime.c:624-642`). Le plan dit « avec le dernier résultat » sans dire lequel. Et la règle des zéros : sans aucun tic système (stime = 0), TOUT le temps va en utime, et réciproquement (`cputime.c:575-583`) : un programme court qui n'a pris aucun tic montre utime = temps exact, stime = 0 ; le test « une boucle d'appels compte en stime » doit durer assez pour prendre des tics (sous QEMU, à notre fréquence d'horloge).
- **RUSAGE_THREAD a le maxrss du processus** (`sig->maxrss` puis `setmax_mm_hiwater_rss`, `sys.c:1861-1865`, `:1921-1926`) et les compteurs du seul fil ; RUSAGE_SELF additionne les morts (`sig->nvcsw`, `min_flt`…) et chaque fil vivant (`:1887-1902`). `ru_maxrss` compte aussi le RSS courant (`setmax_mm_hiwater_rss` prend le maximum avec `get_mm_rss`).
- **Bascules** : `nivcsw` par défaut, `nvcsw` seulement si la tâche quitte la file des prêtes (état non nul et pas une préemption), et seulement si la tâche change (`__schedule`, `sched/core.c:6841-6866`) : `sched_yield` compte en INVOLONTAIRE, et un `sched_yield` sans autre tâche prête ne compte rien.
- **Le tic doit savoir où il tombe** : `tache::tic()` est appelé sans le cadre (`interruptions.rs:314-317`) ; pour compter « anneau 3 ou noyau » (`account_process_tick` : `user_mode(get_irq_regs())`), il faut lui passer `cadre.cs & 3`, et ne rien compter pour la tâche inactive.

**Proposition.** Les quatre lignes dans la section 5 ; dans `systeme.c`, une ligne `sched_yield` (nivcsw), une ligne « RUSAGE_THREAD d'un fil qui n'a rien fait : utime + stime ≈ son temps, maxrss = celui du processus ».

### 22. moyen : l'imitation sous seccomp ne filtre que les NUMÉROS d'appels : « il ne manque que trois choses » est optimiste

**Ce que dit le plan.** Section 1 : « un filtre seccomp qui ne laisse passer que les appels de notre noyau de 6e … Avec les trois premiers, le run imité finit par « API Error … (ENOSYS) » ». Section 8 : seul risque cité, le temps.

**Preuve.** `imiter.c` compare seulement `seccomp_data.nr` (lignes 14-37) : pour chaque appel permis, c'est le VRAI Linux qui répond, avec toutes ses variantes (chaque requête d'`ioctl`, chaque commande de `fcntl` et de `prctl`, chaque drapeau de `mmap`, `madvise`, `clone3`, `futex`, `statx`, `openat`), le vrai /proc (sauf les quelques chemins rendus ENOENT), les vrais gestionnaires de signaux, epoll et eventfd de Linux. Chez nous, chacun de ces appels a ses propres limites (`linux.rs:184-330`, et par exemple « MAP_SHARED pas encore pris en charge », `linux.rs:644`). Le run imité dit donc « aucun NUMÉRO ne manque », pas « aucune variante ». De plus, sous QEMU sans accélération le run durera des secondes au lieu de 0,4 s : ce qui dépend du temps (les minuteries de Bun, le ramasse-miettes de JavaScriptCore et sa suspension des fils par SIGPWR, que le run de l'hôte n'a jamais déclenchée : « Aucun signal livré pendant le run ») peut se produire chez nous et jamais sur l'hôte.

**Proposition.** Ne pas attendre le commit 15 pour lancer `claude -p` chez nous : un essai (hors commit, `make claude-p` du risque 1) dès que epoll attend (commit 10) puis après chaque commit, pour voir les messages « appel systeme inconnu » et les variantes refusées ; et compléter `imiter.c` d'un filtre sur les arguments des appels à variantes (`ioctl` : la requête ; `fcntl`, `prctl` : la commande ; `mmap` : les drapeaux), qui fait rendre l'erreur de 06e aux variantes que 06e ne connaît pas (sans garder la trace, comme le veut CLAUDE.md : les noms et les numéros de requêtes seulement). Et prévoir dans le plan que la suspension des fils de JSC puisse arriver pendant `claude -p` chez nous (le test `suspendre.c` le couvre).

### 23. mineur : WASI `poll_oneoff` : une attente qu'on ne peut ni interrompre ni détecter

**Preuve.** Un programme WebAssembly tourne dans une tâche du noyau (`tache.rs:7-11`), sans signaux ; `tache::signal_en_attente` ne regarde les signaux que pour un programme Linux (`tache.rs:579-584`), et le détecteur d'interblocage écarte les tâches du noyau (`attente.rs:349` : `t.est_programme()`). L'en-tête de `wasi.rs` pose la règle « chaque appel fait un travail borné » (lignes 39-44). Un `poll_oneoff` avec une échéance lointaine (ou un abonnement qui ne se réalise jamais, quand les tubes arriveront côté WASI) bloque donc init (qui attend le programme) sans recours.

**Proposition.** Dire dans le plan comment se termine un `poll_oneoff` (une borne, ou un sommeil interrompu par la fin de la tâche), et ce que rend `nsubscriptions = 0` (EINVAL chez wasmtime).

### 24. moyen : à la livraison, SS aussi doit être rendu valide, sinon le SIGSEGV d'un SS abîmé ne trouve jamais son gestionnaire

**Ce que dit le plan.** Section 5 : la livraison pose « RIP, RSP, rdi, rsi, rdx, rax, CS, RFLAGS (sans DF, RF, TF) du cadre ». SS n'y est pas ; `force_valid_ss` n'est cité que pour `rt_sigreturn`.

**Preuve.** `x64_setup_rt_frame` (`signal_64.c`, après la construction) : `regs->cs = __USER_CS; if (unlikely(regs->ss != __USER_DS)) force_valid_ss(regs);`, avec le commentaire : l'ancien SS peut être faux « if the signal we're trying to deliver is #GP or #SS caused by a bad SS value ». Mesuré sur l'hôte (sonde `ssbad.c`, dans un processus fils) : un gestionnaire met SS = 0x33 dans son contexte ; au retour, SIGSEGV (si_code SI_KERNEL) ; le gestionnaire de SIGSEGV TOURNE, avec SS = 0x2b, voit 0x33 dans son cadre, le corrige, et le programme continue. Sans cette règle chez nous : le cadre du SIGSEGV garde SS = 0x33, l'`iretq` vers le gestionnaire refait une #GP, le `bad_iret` rend un second SIGSEGV, maintenant bloqué (le masque du gestionnaire a été posé), donc mortel : le programme meurt là où Linux le laisse se réparer.

**Proposition.** À la livraison : CS = 0x33, et SS = 0x2b s'il n'est pas un segment de données valide de l'anneau 3 (chez nous, tout autre que 0x2b) ; la ligne de `ssbad.c` dans les tests de panne du `bad_iret`.

### 25. mineur : détails de Linux à reprendre (vérifiés)

- **`epoll_wait` et le tampon** : `ep_check_params` fait `access_ok` AVANT d'attendre (`fs/eventpoll.c:2406-2425`) : un tampon dans la moitié haute, ou qui en déborde, rend EFAULT même sans événement (mesuré, sonde `epf.c` : 0x10 → 0 ; 0xffff800000000000 → EFAULT ; 0x7ffffffff000 avec 1000 événements → EFAULT). Le plan dit « un tampon invalide n'est vu qu'à la copie ». 06e a `dans_les_bornes` pour cela.
- **`select` d'un numéro fermé rend EBADF** (`max_select_fd`, `fs/select.c:435`, `:445`), pas POLLNVAL comme `poll`.
- **`epoll_ctl` ADD et `max_user_watches`** : ENOSPC au-delà (`ep_insert`, `:1578-1580`).
- **O_DIRECT** : une écriture de plus de 4096 octets fait plusieurs paquets d'une page (`anon_pipe_write` découpe par pages, `PIPE_BUF_FLAG_PACKET` sur chacune, `:536-537`).
- **Les entrées de `poll` tiennent leur objet** : Linux prend une référence au fichier dans chaque entrée (`__pollwait` : `get_file(filp)`, `fs/select.c:226`) ; un autre fil peut fermer le descripteur pendant que `poll` dort. Chez nous, chaque entrée doit tenir l'`Arc` de l'objet dont elle occupe la file.
- **SA_RESETHAND se fait au retrait du signal** (`get_signal`, `kernel/signal.c:2937` : `if (ka->sa.sa_flags & SA_ONESHOT) ka->sa.sa_handler = SIG_DFL;`, sous le verrou des signaux), pas après la construction du cadre comme l'écrit la section 5 : sinon un second fil peut prendre le même signal entre-temps et appeler le gestionnaire une deuxième fois.
- **« (deleted) »** dépend du NOM ouvert, pas du nombre de liens de l'inode (`d_path` d'un dentry décroché) : mesuré (sonde `supprime.c`) : ouvert par `a`, lié à `b`, `a` effacé → « …/a (deleted) », alors que l'inode a encore un lien. La règle du plan (« si l'inode n'a plus de lien ») ne le montrerait pas.
- **`ep->poll_wait` a son propre verrou chez Linux** (une `wait_queue_head`) ; le plan met les deux files sous le `Verrou` des prêts et demande de réveiller `poll_wait` « hors du verrou des prêts » : contradictoire ; donner à `poll_wait` son `Verrou`.
- **AT_MINSIGSTKSZ dans un test** : comparer à la taille du cadre mesurée dans un gestionnaire (`AT_MINSIGSTKSZ` ≥ adresse de pile d'entrée − adresse du cadre), jamais la valeur (1776 sur l'hôte, 1360 ou 1040 chez nous).

### 26. moyen : le budget de temps des 30 secondes n'est compté que pour `claude -p`

**Preuve.** Le démarrage ordinaire et `make tests-qemu` ont chacun 30 s en tout : `DUREE = 30` (`Makefile:640`, `attendre` `:667-676`) et `QEMU_PROGRAMMES = timeout 30 …` (`:810-811`), pour TOUS les programmes de l'archive, à la suite (claude --version compris pour le démarrage). Le plan ajoute dans l'archive de démarrage `gestionnaires.c`, `reprise.c`, `suspendre.c`, `attente.c`, `tubes.c` (section 3). La sonde dont `reprise.c` doit sortir (`reprise.c:33-46`, `aide` et `ESSAI`) attend 50 ms + 150 ms par essai, deux fois (avec et sans SA_RESTART), pour 21 appels : 8,4 s d'attente pure, quelle que soit la vitesse de QEMU ; `suspendre.c` fait mille suspensions de quatre fils (chacune : deux signaux, deux cadres XSAVE, un sigsuspend), et `tubes.c` 10 Mo vérifiés octet par octet, sous TCG. Le plan ne mesure que `claude -p` (section 8).

**Proposition.** Au commit 1, mesurer la durée du démarrage de 6e sous TCG (Nehalem) et celle de `make tests-qemu` (horodater la ligne « Fin des tests » par le TSC) ; donner à chaque nouveau test un budget, et le vérifier à chaque commit. Pour `reprise.c` : un délai court (10 ms) et, au lieu d'attendre une durée fixe, l'aide qui renvoie son signal jusqu'à ce que le gestionnaire ait tourné, puis termine l'appel aussitôt ; sinon une archive à part, comme le plan le prévoit pour `claude -p`.

---

## Synthèse

Le plan est sérieux, bien mesuré, et suit Linux de près ; la plupart des chiffres vérifiés sont exacts (la disposition du cadre, AT_MINSIGSTKSZ 1360/1040, la condition de `sysretq`, la fusion « 64 × 1000 », la logique de RLIMIT_SIGPENDING côté noyau, `force_valid_ss`, SA_RESTORER, les verdicts sur `cputime_adjust`). Ce qui ne va pas tient en quatre familles.

**1. Trois défauts graves, à corriger avant le premier commit.**
- **La règle « orig_ax ≠ −1 »** (constat 1) ne correspond pas au cadre de 06e, où une interruption porte 0 ou son code d'erreur : écrite telle quelle, elle réécrit RIP et rax d'un programme interrompu par l'horloge. Il faut tester `vecteur == VECTEUR_SYSCALL` (et −1 après `rt_sigreturn`).
- **Les éléments d'epoll désignés par l'indice du fichier ouvert** (constat 5) : la désinscription « après avoir rendu la table » laisse un intervalle où la case resservira à un autre fichier, avec de faux événements et des DEL qui touchent le mauvais élément. Il faut une identité stable du fichier ouvert et sa liste d'éléments (`f_ep`), et repenser `ep_loop_check` hors du verrou des fichiers.
- **L'ordre des commits** (constat 9) : dès le commit 3, un CS ou un SS rétabli par `rt_sigreturn` fait fauter `iretq` en anneau 0, ce qui arrête le noyau jusqu'au commit 5 ; les tests du commit 3 ne peuvent pas passer. Le `bad_iret` doit venir avec `rt_sigreturn`. (Et la ligne EINTR du commit 2, les lignes de tubes et d'epoll du commit 9, ne peuvent pas être vérifiées là où le plan les met.)

**2. Le cadre de signal : « octet pour octet » pas encore tenu.** Linux écrit les `fpx_sw_bytes` même sans XSAVE (constat 2 : nos machines de test Nehalem et qemu64), force FP|SSE dans `xstate_bv` (3), accepte un `fpstate` nul et rétablit d'après les `xfeatures` du programme (4), rend SS valide à la livraison (24) ; un tampon du noyau doit être effacé avant d'être copié (17) ; la table des fautes doit couvrir pas à pas, icebp, #AC, #XM (16), et #SS/#NP donnent SIGBUS (10). Le `bad_iret` doit se faire dans l'assembleur d'entrée, par un tampon (11). Sous QEMU, un RIP ou un RSP non canonique ne passent pas par où le plan le croit (10).

**3. L'attente d'événements : les mécanismes de Linux qui évitent les réveils perdus manquent au plan.** Entrées ordinaires en tête et exclusives en queue (6) ; `ep_send_events` qui décroche avant de sonder et garde les réveils pendant le parcours (7, sans quoi la boucle de Bun en ET peut s'endormir pour toujours) ; le sondage d'un epoll qui resonde (8) ; dans les tubes, attentes exclusives, `poll_usage` pour ET, clé nulle à la fermeture, et la vraie règle de fusion (20). Le masque des gestionnaires empilés (13) et les codes de reprise (12 : poll, clock_nanosleep absolu, horloges de calcul, clone) sont à corriger. /proc à la demande inverse l'ordre des verrous de 06e et ne rentre pas dans le trait `Monte` (14).

**4. Tests et risques.** Des tests dépendent de l'hôte (RLIMIT_SIGPENDING compté sur tout l'utilisateur : 3 signaux déjà en attente sur le devcontainer, 19 ; `xstate_bv` 3 contre 7 ; RSP non canonique SIGBUS contre SIGSEGV) ; le budget de 30 s n'est compté que pour `claude -p` (26) ; l'imitation par seccomp ne filtre que les numéros d'appels, et le jalon peut révéler d'autres manques : lancer `claude -p` chez nous dès le commit 10 (22). Le premier départ d'un fil doit aussi recevoir son cadre (15), et getrusage (21), AT_MINSIGSTKSZ (18), WASI (23) et quelques détails (25) sont à préciser.

**Décompte : 26 constats — 3 graves, 17 moyens, 6 mineurs.**

Sondes écrites pour cette relecture (sur l'hôte, Linux 6.18 ; hors du dépôt) : (`emboite.c`, `masques.c`, `trap.c`, `ucstack.c`, `file.c`, `compte.c`, `fusion.c`, `epf.c`, `supprime.c`, `ssbad.c`). Sources lues en plus : Linux 6.18 (fpu/init.c, fpu/xstate.h, fork.c, posix-cpu-timers.c, syscall_64.c, sched/core.c) et QEMU 8.2.2 (seg_helper.c, excp_helper.c, fpu_helper.c).
