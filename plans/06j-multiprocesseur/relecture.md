# Constats de la relecture de fond de 6j, et où ils se replient

Trois relecteurs indépendants, avec les sources de Linux 6.18. Cible = le commit où la correction se replie, par son numéro dans le plan (c05 : le cinquième), ou « Reste de 6x » pour un défaut d'avant 6j.

État : à faire (☐), corrigé dans l'arbre (☑), replié (✔).

## Rapport 1 : l'entrée du noyau et GS (0 grave, 4 moyens, 11 mineurs)

| Id | Gravité | Cible | Constat (résumé) | Correction retenue | État |
|---|---|---|---|---|---|
| E-M1 | moyen | Reste de 6f | DR6 lu après `activer_interruptions` et un verrou qui dort : la tâche peut avoir migré (6j), on lit le DR6 d'un autre processeur ; `si_code` faux | lire et effacer DR6 en tête de `gerer_interruption` pour le vecteur 1, avant tout | ☑ |
| E-M2 | moyen | c05 | poignée de main : le secondaire écrit ARRIVE/FINI sans condition et écrase ABANDONNE ou EN_SERVICE ; un ECHEC de la mesure du TSC déclare quand même en service ; vérification du trampoline en trois lectures | `compare_exchange` des deux côtés (ATTENDU→ARRIVE, MESURE→FINI, REESSAI→ARRIVE ; ABANDONNE trouvé → `cli;hlt`) ; un ECHEC du TSC = abandon ; INIT au processeur abandonné ; test `test-retard` | ☑ |
| E-M3 | moyen | c05 | XD_DISABLE (IA32_MISC_ENABLE bit 34) effacé sur le premier seul ; le `wrmsr` d'EFER.NXE du trampoline fauterait sur un secondaire d'un vrai BIOS « Execute Disable off » | dans `trampoline_32`, avant EFER : `rdmsr 0x1A0 ; btr edx,2 ; wrmsr` si le premier a dû le faire (drapeau de l'en-tête) ; vérifier la séquence dans le désassemblage | ☑ |
| E-M4 | moyen | c06 | `EN_PANIQUE` global : le gagnant de PANIQUE_PAR peut se taire si un autre a paniqué entre-temps ; le perdant ne pose pas `arrete` (1 s + NMI) | `EN_PANIQUE` = numéro du processeur + 1 ; récursion → arrêt ; un autre → `smp::s_arreter()` | ☑ |
| E-m1 | mineur | c01 | `lfence` inutile après le `swapgs` inconditionnel de syscall ; absent sur les deux branches sans échange d'interruption_commune (FENCE_SWAPGS_KERNEL_ENTRY) ; commentaire « comme Linux » faux | retirer le premier ; ajouter les deux ou écrire l'invariant (base GS du programme = 0, zone sous ADRESSE_MIN) | ☑ |
| E-m2 | mineur | c05 | INIT et SIPI : les deux écritures de l'ICR interruptions actives | couper les interruptions dans `envoyer` (et `attendre_envoi`) comme `ipi()` | ☑ |
| E-m3 | mineur | c06 | le processeur qui panique s'arrête s'il reçoit un NMI pendant son message | `arret_demande() && PANIQUE_PAR != moi + 1` | ☑ |
| E-m4 | mineur | c01 | bad iret vers l'anneau 0 : `swapgs` inconditionnel du chemin 2 → fautes en chaîne au lieu de l'arrêt promis | lire le CS du cadre fautif avant d'échanger ; ou corriger le commentaire | ☑ |
| E-m5 | mineur | c08 | `inactif` reste vrai quand l'inactive est préemptée depuis `hlt` : `choisir_processeur` préfère un processeur occupé | remettre `inactif` à faux dans `fin_de_bascule` quand la précédente est l'inactive | ☑ |
| E-m6 | mineur | c01 | #DB venu de l'anneau 0 (`mov ss` + point d'arrêt matériel) arrête le noyau ; latent (pas de DR0-7 pour un programme) | le dire dans gdt.rs | ☑ |
| E-m7 | mineur | c15 | SKILL.md : les deux lignes de #DB sont fausses (FMASK efface TF ; pas de sysretq avec TF ; un #DB de l'anneau 3 prend le chemin 1 ; le paranoïaque décide d'après GS_BASE) | réécrire d'après interruptions.rs:147-182 | ☑ |
| E-m8 | mineur | c01, c3b | trois SAFETY inexacts (processeur.rs:173 `preemption` écrit interruptions actives ; :238 base GS posée par le trampoline ; tache.rs:1032 `swapgs ; mov gs ; swapgs`) | les réécrire | ☑ |
| E-m9 | mineur | c06, c05 | tests : le NMI du moniteur ne passe ni par l'anneau 3 ni par la base du programme ; la sortie du chemin 3 jamais exécutée ; rien ne teste un secondaire en retard ni `si_code` | programme `linux/` qui boucle sur `getpid` sur 4 processeurs + `nmi` ; commentaire sur la sortie du chemin 3 ; `test-retard` (E-M2) ; `si_code` (E-M1) | ☑ |
| E-m10 | mineur | c05 | piles IST des secondaires prises aux piles de tâches : un débordement dit « pile noyau d'une tache », et quinze piles retirées de `threads-max` sans le dire | nommer les cases (rôle), retrancher du compte | ☑ |
| E-m11 | mineur | c05 | `verifier_accord` peut conclure « accordés » sans comparaison si la source a attendu plus d'1 s | après un délai dépassé côté source, ne pas conclure : abandon ou nouvelle mesure | ☑ |

## Rapport 2 : la mémoire et les TLB (2 graves, 2 moyens, 15 mineurs)

| Id | Gravité | Cible | Constat (résumé) | Correction retenue | État |
|---|---|---|---|---|---|
| T-G1 | grave | c11 | deux retraits concurrents de la même plage en lecture (madvise, troncature) : le second trouve les entrées effacées, ne vide rien et revient pendant que le lot du premier (4096 cadres) n'est pas vidé : TLB périmée visible après l'appel | compteur « retraits en cours » dans le masque ; au dernier `vider`, s'il vaut plus de 1, vider tout le TLB même lot vide (le `mm_tlb_flush_nested` de Linux) ; test au démarrage | ☑ |
| T-G2 | grave | c07 | la marque EN_REMPLACEMENT n'identifie pas qui l'a posée (ABA) : retirée par DONTNEED/troncature puis reposée par un autre fil, `remplacer` du premier pose sa page pendant le vidage du second | un jeton unique dans l'entrée absente (bits 52-62) ; `remplacer` exige l'entrée entière ; préemption coupée de `servir` à `remplacer` ; test au démarrage | ☑ |
| T-M1 | moyen | c3b | `ranger_pile` : `cache.ajouter(p)` lâche la pile sous le Verrou du cache si `try_reserve` échoue → vidage à distance sous un Verrou → panique | `ajouter_ou_rendre`, et rendre hors du verrou ; ou réserver la place au démarrage des secondaires | ☑ |
| T-M2 | moyen | c07 | le test « TLB perimee » ne peut pas voir un vidage à distance manquant : B dort dans la barrière, son processeur passe à l'espace du noyau (CR3 change) | B attend activement sur un atomique d'une autre page, sans appel système ; valider une fois sans `appeler` : ECHEC attendu | ☑ |
| T-m1 | mineur | c07 | le bit du masque retiré AVANT le changement de CR3 (commentaire « fini de parcourir » faux) | retirer le bit après `activer` ; l'IPI de trop absorbée par la comparaison du CR3 | ☑ |
| T-m2 | mineur | Reste de 6i | le pic compte une page de trop pendant une copie à l'écriture d'une page de fichier (`compter_cadre` avant `decompter`) | décompter d'abord | ☑ |
| T-m3 | mineur | c11 | commentaire de `Compteurs` faux (statm et OOM tiennent la mémoire en lecture ; écrits aussi par qui tient la mémoire en écriture) | réécrire | ☑ |
| T-m4 | mineur | c11 | commentaires restés de c07 (« qui tient la mémoire en écriture (munmap, mprotect, madvise)... ») | réécrire | ☑ |
| T-m5 | mineur | c07 | un `Lot` construit (400 octets, un clone d'Arc) à chaque faute, sous le verrou des tables | `Lot::new` dans la seule branche de la copie | ☑ |
| T-m6 | mineur | c11 | 32 Kio du tas réservés à chaque munmap ou madvise même d'une page | `reserve.min(pages)` | ☑ |
| T-m7 | mineur | c07 | la copie de la page sous le verrou des tables ; commentaire « rien n'y change » faux pour une page de fichier | corriger le commentaire (Linux a la même fenêtre pour une page de fichier) ; la copie hors du verrou demanderait de tenir le cadre : écart écrit | ☑ |
| T-m8 | mineur | c07 | les fautes qui trouvent une marque tournent en reprenant le verrou des tables | préemption coupée de la marque à `remplacer` (avec T-G2), `spin_loop` dans la boucle | ☑ |
| T-m9 | mineur | c07 | `Memoire::ecrire` ne rend pas `neuve` sur ses chemins d'erreur | le même `if let Some(c) = neuve` en sortie | ☑ |
| T-m10 | mineur | c07 | `debug_assert!(lot.pml4 == self.pml4)` disparaît en release | `assert!` | ☑ |
| T-m11 | mineur | c08 | tables du noyau (vmalloc) changées par plusieurs processeurs sans verrou (`Pile::allouer` depuis clone, `Pile::drop`) ; la création d'une table manquante dans `suivante` | un `Verrou` pour les tables du noyau (le `init_mm.page_table_lock`) | ☑ |
| T-m12 | mineur | c07 | SAFETY de `parcourir_table` oublie les bits A/D posés par les MMU des autres processeurs | le dire ; à reprendre avec MAP_SHARED (6m) | ☑ |
| T-m13 | mineur | Reste de 6a | aucune barrière du compilateur entre la mise à zéro d'une page ou d'une table et la pose de son entrée | `compiler_fence(Release)` avant d'écrire une entrée présente | ☑ |
| T-m14 | mineur | c07 | `tester_tlb` prouve la livraison, pas le vidage ; `== avant + 1` peut échouer à tort | compter `>=` ; et le dire | ☑ |
| T-m15 | mineur | c11 | « munmap en lecture » : une seule faute comptée suffit, qui peut venir d'avant la prise de l'écriture | seuil (plus de 16) | ☑ |

## Rapport 3 : les verrous, les réveils et l'ordonnanceur (2 graves, 6 moyens, 9 mineurs)

| Id | Gravité | Cible | Constat (résumé) | Correction retenue | État |
|---|---|---|---|---|---|
| O-G1 | grave | c3a | le réveil n'est pas sérialisé : le compare_exchange de l'état est fait hors du verrou de la file ; une tâche qui a continué (rendormie ailleurs, ou morte) peut être remise en file, ou dans deux files par deux réveilleurs | le compare_exchange sous le verrou de la file de la tâche, dans la même section que `en_file` (le `pi_lock` de Linux) ; `reveiller` entier préemption coupée ; `assert!(!est_en_file())` et état ≠ MORTE dans `File::ajouter` ; test de torture avec injection de retard | ☑ |
| O-G2 | grave | c3a | `poll`/`select` sur un epoll avec délai : « je vais dormir » posé avant le tour ; le Mutex de l'epoll fait `reveille()` ; l'`assert!` de `dormir` panique (déterministe à `-smp 1`) | poser l'état après le tour, interruptions coupées, avant de lire `declenchee` (le `poll_schedule_timeout` de Linux) ; `assert!` « état EN_COURS » dans `on_va_peut_etre_dormir` (le `might_sleep`) ; test : `poll(epoll, 20 ms)` dans `linux/attente` | ☑ |
| O-M1 | moyen | c08 | = E-m5 : `inactif` reste vrai sur un processeur réveillé par IPI (l'inactive préemptée depuis l'interruption) | effacer `inactif` quand l'inactive cède (`fin_de_bascule`) | ☑ |
| O-M2 | moyen | c08 | une tâche dont l'affinité exclut son processeur reste dans sa file et peut attendre sans fin si les processeurs permis calculent | `affinite_changee` déplace une tâche en file ; une tâche en cours est poussée par son processeur dès qu'elle l'a quitté ; `equilibrer` tire toujours une tâche que la source ne peut pas exécuter ; test dans `linux/processeurs` | ☑ |
| O-M3 | moyen | c3b | `compter_courante` déréférence la courante d'un autre processeur, publiée hors du verrou de la file (après la mort, mémoire rendue) ; SAFETY faux | écrire `zone.courante` sous le verrou de la file dans `ordonnancer`, à côté de `prend_le_processeur` | ☑ |
| O-M4 | moyen | c13 (et 6h) | `EntreeRappel::inscrire` et `Relais::inscrire` sont des fonctions sûres qui permettent un comportement indéfini (`mem::forget`, file détruite avant l'entrée) | l'entrée tient l'Arc du propriétaire de la file et `R: 'static` (sondage : l'`Attente` dans un Arc) ; ou `unsafe fn` avec `# Safety`, et les sites redeviennent `unsafe` | ☑ |
| O-M5 | moyen | c02 | `make verrous` jette l'attente des verrous pris imbriqués ou dans une interruption (les files des prêtes, le tas sous un verrou, le générateur sous TCP) ; la décision de c12 repose sur cette mesure | noter l'attente et la contention de chaque garde ; garder « la première de la série » pour le temps interruptions coupées seulement ; refaire `make verrous-claude-p` | ☑ |
| O-M6 | moyen | c02, c3a | les tests de torture du plan n'existent pas (Verrou 4×100 000, Mutex en ping-pong, réveils croisés) | les écrire, avec les invariants de `ajouter` et une variante à retard injecté | ☑ |
| O-m1 | mineur | c3a | le détecteur d'interblocage réveille avant de prévoir la fin | prévoir la fin sous `fin` avant le compare_exchange | ☑ |
| O-m2 | mineur | c08 | `tirer_de` rend ses gardes dans le désordre (latent : les appelants coupent les interruptions) | `drop` dans l'ordre inverse, ou `assert!` | ☑ |
| O-m3 | mineur | c02 | commentaire faux dans verrou.rs : « on n'envoie jamais d'IPI en tenant un Verrou » (`faire_ceder` le fait ; vrai : on n'en attend jamais la réponse) | réécrire | ☑ |
| O-m4 | mineur | c3b | commentaires restés de 6i sur la pile des mortes et sur `contexte` | réécrire | ☑ |
| O-m5 | mineur | c3a | `tester_sommeil` ne prouve pas son second point (la dormeuse peut être rechoisie avant l'éveilleuse) | éveilleuse sur un autre processeur ; dormeuse qui attend le réveil en tournant ; `dormir` sans bascule volontaire | ☑ |
| O-m6 | mineur | c02 | les statistiques mélangent les endroits (remise à zéro d'une table pendant un `noter`) | ne vider une place qu'avec son `lieu` | ☑ |
| O-m7 | mineur | c06 | SAFETY de `forcer_liberation` suppose les autres arrêtés, ce qui n'est pas garanti | le dire (au mieux) | ☑ |
| O-m8 | mineur | c08 | l'épinglage d'init n'est pas immédiat (`poser_affinite` sans `affinite_changee`) | `affinite_changee` | ☑ |
| O-m9 | mineur | c08 | chaque tâche neuve prend FILES[0] pour rien | pour `neuve`, sauter la boucle | ☑ |

## Total : 4 graves, 12 moyens, 35 mineurs. Tous corrigés (règle du projet), chacun replié dans son commit.

## Validations et mesures (9 novembre, après les corrections)

- T-M2 : le vidage à distance coupé dans le noyau (expérience, smp.rs, `pml4.is_none()` seulement : tout couper fait tomber le noyau en #GP avant `fautes`, les piles de vmalloc), le test joué en premier dans `fautes` : avec les barrières de pthread, « jamais l'ancienne : ok » (B dort, CR3 rechargé) ; en tournant mais sans puits, « ok » encore (le cadre rendu par munmap est repris et mis à zéro par la première allocation venue) ; avec le puits et la valeur neuve 0x24 : « 1000 relectures de l'ancienne page sur 1000 : ECHEC ». Le test mord.
- E-M3 : trampoline désassemblé (objdump -m i386 sur .rodata) : `cmp DWORD PTR ds:0x8168,0 ; je ; mov ecx,0x1a0 ; rdmsr ; btr edx,2 ; wrmsr` avant le wrmsr d'EFER.
- Démarrage complet : dernière ligne attendue à 54 s (QEMU sort seul à 85 s) ; DUREE 90 → 120.
- O-M2 : test `processeurs` (migrant, deplace : < 100 ms) : ok sur l'hôte ; dans QEMU avec la vérification complète.
