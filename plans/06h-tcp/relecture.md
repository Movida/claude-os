# Relecture de la sous-étape 6h

3 novembre 2026. Trois relecteurs indépendants, chacun avec le code, le plan et les sources de Linux 6.18, sans mes conclusions : l'aléa et les échéances (commits 1 à 4), TCP (5 à 7), AF_UNIX, WASI et la page HTTP (8 à 10). Chaque constat est prouvé par une sonde C lancée sur l'hôte (un Linux 6.18) puis dans notre noyau, par un test de la bibliothèque, ou par la ligne de Linux qui fait autrement.

## En bref

**48 constats : 3 graves, 20 moyens, 25 mineurs.** Un constat grave a été trouvé par deux relecteurs : il compte une fois, ce qui en laisse 47 distincts. Aucun ne casse `claude -p` ni nos programmes de test aujourd'hui. Les trois graves touchent les chemins rares des serveurs : une connexion perdue, une connexion que `poll` ne voit pas, et une course possible.

Ma proposition : **corriger 44 constats comme Linux**, chacun replié dans le commit qui l'a introduit, avec le test qui le montre (une ligne de `tcp.c` ou de `unix.c`, ou un test de `inet` ou de `crypto`). **J'écrirais 3 constats en écart** dans « Reste à faire », avec l'étape qui les remboursera : chacun demande une machinerie qui n'a pas encore d'utilisateur.

## Les 3 graves

1. **`accept4` perd la connexion quand il échoue après l'avoir prise** (TCP n° 15, AF_UNIX n° 1 ; commits 5 et 8). L'échec vient d'EMFILE, d'ENFILE ou d'ENOMEM. En TCP, la connexion reste ouverte pour toujours sans descripteur, puis en CLOSE_WAIT, et « memoire rendue : ECHEC ». En AF_UNIX, le client parle dans le vide. Linux réserve le descripteur AVANT d'accepter : la connexion reste en file pour l'`accept` suivant. Le même défaut d'ordre fait qu'une adresse de retour fautive laisse un descripteur installé que le programme ignore (n° 12).
   **Correction :** faire comme `sock_accept` de WASI, qui fait déjà juste. On réserve le numéro, puis on accepte. On copie l'adresse, puis on installe. Si la suite échoue, la fille est fermée.
2. **Une fille TCP en CLOSE_WAIT n'est jamais signalée** (TCP n° 1, commit 5). Si le client envoie sa requête et son FIN avant l'`accept`, le cas de HTTP/1.0 et des sondes de santé, alors `poll` et epoll de l'écoute restent muets, et la connexion reste en file pour toujours. Le compte des filles prêtes ne connaît que l'état ESTABLISHED, alors qu'`accept` prend aussi CLOSE_WAIT.
   **Correction :** une seule définition de « prête », celle de Linux.
3. **Une course entre la recherche d'un segment et sa livraison** (TCP n° 21, commit 5, non reproduite malgré une injection de délais). La fille retirée entre-temps fait relivrer le segment à l'écoute, sous son propre verrou court, d'où « verrou deja pris ».
   **Correction :** une fille introuvable ne relivre pas ; son segment est traité sur place comme un segment de l'écoute.

## Les moyens

Aléa et échéances :
- La clé ChaCha20 d'avant l'effacement rapide reste dans l'état du tirage pendant la copie vers le programme. Qui la lit prédit les tirages suivants. Linux l'écrase exprès (`crng_make_state(..., &x[4])`). → corriger.
- Un programme WebAssembly lit `/dev/random` sans attendre que le générateur soit prêt. Son écriture dans `/dev/urandom` est jetée. → corriger.
- Huit mutations de `crypto::alea` survivent aux tests, dont « chaque tirage révèle la clé suivante ». Le relecteur a écrit les tests qui les tuent. → les ajouter.
- Deux courses d'échéances, rejouées sur l'hôte. Celle d'ARP vient de ce que l'échéance est calculée sous le verrou des voisins mais inscrite après ; celle d'`armer`, de ce que la tâche du réseau peut dormir au-delà d'une échéance TCP. → corriger, chacune dans un seul verrou.

TCP :
- `recv` rend 0, la fin du flux, quand seul l'octet urgent est en file. → corriger.
- Une fille n'hérite ni de SO_SNDBUF, ni de SO_RCVBUF, ni de SO_LINGER, SO_RCVTIMEO, etc. → corriger (`sk_clone_lock`).
- Après un `connect` refusé, ni `connect` ni `listen` ne marchent plus. → corriger.
- Une orpheline en FIN_WAIT_1 avale des données au lieu de répondre RST. → corriger.
- `send` pendant la poignée de main tourne sans dormir. → corriger.
- Aucune limite aux ACK hors fenêtre et aux ACK de défi : deux pairs désynchronisés s'échangent des ACK sans fin. Le plan demandait 500 ms par socket. → corriger.
- Un MSS de 0 ou 1 donne des segments d'un octet, la faille CVE-2019-11479 ; Linux applique un plancher de 48. → corriger.
- Une socket en TIME_WAIT puis reconnectée perd sa nouvelle connexion 60 s plus tard, à cause d'une collision de numéros. → corriger.
- 11 mutations de `inet` sur 30 survivent, dont Minshall, l'ACK au 2e segment, la borne de la file hors d'ordre et la tête renvoyée fenêtre fermée. La phrase de mon message du commit 6 qui dit l'avoir vue dans le simulateur est fausse aujourd'hui. → des tests, et le message corrigé.
- **Aucune limite globale à la mémoire de TCP** (`tcp_mem`) : un programme fait garder 1,9 Gio sur 2 au noyau, qui tient bon (ENOBUFS). → **écart, pour 6n** (le durcissement).

AF_UNIX et WASI :
- Le verrou des lecteurs (« iolock ») est tenu pendant l'attente : un `recv(MSG_DONTWAIT)` attend un autre lecteur. → corriger.
- `recv` sur une écoute SEQPACKET avale une connexion, avec trois autres écarts de SEQPACKET (ENOTCONN, ECONNRESET, l'adresse rendue). → corriger.
- Quatre mutations passent `unix.c` et `bonjour-tcp`. → des tests.
- **`poll(POLLOUT)` d'un DGRAM connecté, quand la file du destinataire est pleine des messages d'AUTRES émetteurs, n'est réveillé qu'à son délai.** Linux a pour cela un relais dans la file du pair (`unix_dgram_peer_wake_relay`). → **écart**, à faire quand un programme s'en servira (un client de syslog, en 6l au plus tôt). L'envoi bloquant, lui, marche.

## Les mineurs (25)

À corriger, pour la plupart en quelques lignes :
- **Les valeurs et le comportement de Linux :**
  - TCP_LINGER2 et TCP_DEFER_ACCEPT, et l'effet de TCP_LINGER2 ;
  - les détails de TIME_WAIT : quel RST l'efface, le FIN retransmis qui réarme les 60 s, l'ISN d'une reprise ;
  - les masques de `poll` après un RST, et TCP_INFO ;
  - FIONREAD et l'octet urgent ;
  - EFAULT après une copie partielle (des octets perdus) ;
  - SO_RCVLOWAT, pour TCP et AF_UNIX ;
  - l'ICMP « fragmentation nécessaire » traité en erreur, IP_TTL et IP_TOS ignorés ;
  - une fille remise à zéro avant `accept`.
- **AF_UNIX :**
  - la « taille vraie » au-delà de 3,7 Kio : un flux garde 128 Kio au lieu de 210, ce que voient les socketpair de Bun ;
  - les noms effacés à la fermeture, et un chemin de 108 octets ;
  - les noms abstraits par sorte, et le nom automatique qui part d'un nombre tiré au hasard ;
  - SO_PASSCRED hérité.
- **L'aléa :**
  - deux fichiers de `/proc/sys/kernel/random` ;
  - `blake2s` qui n'efface pas son état ;
  - deux CPUID et quatre RDSEED à chaque tirage.
- **WASI :** « comme wasmtime » est inexact. Le wasmtime d'aujourd'hui n'a plus de sockets en preview 1 : notre modèle est l'ancien wasi-common, et le texte doit le dire. Je propose aussi d'ajouter `fd_fdstat_set_flags` (NONBLOCK, APPEND), dont mio et tokio se servent. Le serveur de test s'en servirait pour accepter en bloquant, ce qui rend vrai le chemin « sock_accept qui attend ».
- **Des commentaires périmés :**
  - « Arc::new ne sait pas échouer », faux depuis la relecture globale ;
  - l'en-tête d'`aleatoire.rs` après virtio-rng ;
  - `black_box` présenté comme une garantie ;
  - « pas de TCP avant 6h » ;
  - etc.

Le troisième écart : l'ICMP « fragmentation nécessaire » reste sans découverte de la MTU du chemin. Il est déjà écrit dans le commit 7 ; la correction ne fait que l'ignorer, comme Linux sans PMTU.

## Comment je replierais

Il y a environ 44 corrections, chacune écrite pour le code du commit qu'elle vise. Le commit 5 en reçoit le plus. Puis chaque commit est revérifié dans QEMU (`verifier-historique.sh`), et l'arbre final est comparé à celui que j'aurai vérifié.

Comme la signature redemande ton accord au bout de quelques minutes, je replierais par la plomberie de git, comme en 6f, sans rien signer en route. À la fin, toute la chaîne est re-signée d'un seul coup quand tu es là : une vingtaine de commits, une minute, une seule notification si ton accord tient. Si tu peux régler 1Password pour qu'il retienne l'accord plus longtemps, un `rebase` ordinaire marcherait aussi.

Il faudra compter plusieurs heures. Je commence par les graves, puis TCP, l'aléa, puis AF_UNIX et WASI.
