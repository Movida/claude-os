/*
 * Les sockets TCP (6h), contre ce qu'en fait Linux 6.18 (mesuré, sonde
 * tcp.c du plan de 6h), sur l'interface de boucle (127.0.0.1, des ports
 * éphémères ; la carte aussi, pour les sockets liées à une interface) :
 *   - socket et ses refus ; une socket neuve (getpeername, recv, send,
 *     accept, shutdown, poll) ; les options (leurs valeurs de départ, leurs
 *     bornes) ;
 *   - listen (sans bind : un port éphémère ; deux fois ; bind après :
 *     EINVAL), une écoute (connect : EISCONN, recv, send, poll) ;
 *   - connect vers un port fermé (ECONNREFUSED, bloquant et non bloquant,
 *     SO_ERROR), un connect non bloquant réussi (EINPROGRESS, puis 0, puis
 *     EISCONN), accept4 (SOCK_NONBLOCK, SOCK_CLOEXEC, une adresse coupée),
 *     le port éphémère d'un connect (pair) ;
 *   - les données : FIONREAD, SIOCOUTQ, MSG_PEEK, MSG_TRUNC qui jette,
 *     recvfrom (une adresse de longueur 0) ; shutdown(SHUT_WR) ; l'autre
 *     fermé (EPIPE après son RST) ; close avec des données non lues (RST,
 *     ECONNRESET) ; SO_LINGER 0 ; connect(AF_UNSPEC) ;
 *   - la file d'écoute (listen(0) : un client établi, listen(2) : trois) ;
 *   - un connect vers une écoute dont la file est pleine (un « trou noir »
 *     sur lo : chaque SYN y est jeté) : SO_SNDTIMEO de 300 ms, EINPROGRESS,
 *     puis EALREADY ; TCP_SYNCNT 1 : ETIMEDOUT vers 3 s (trois SYN, à 0, 1
 *     et 2 s : Linux 6.x ne double pas les premiers délais d'un SYN) ;
 *   - la socket vue comme fichier (fstat) ; UDP et TCP sur le même port ;
 *   - un connect non bloquant suivi par epoll en déclenchement par front,
 *     comme Bun ; deux fils qui s'échangent 1 Mio en aller-retour ;
 *   - l'octet urgent (MSG_OOB : POLLPRI, lu à part, sauté dans le flux,
 *     SIOCATMARK) ; SO_SNDBUF agrandi à l'établissement, puis plein sans
 *     lecteur (EAGAIN, poll 0) ; SO_LINGER d'une seconde (close attend) ;
 *     le keepalive court sur une connexion vivante ; TCP_INFO ;
 *     /proc/net/tcp (l'écoute, comme la lisent ss et netstat) ; 64 Mio
 *     d'un fil à l'autre, la somme vérifiée (le débit affiché, sans être
 *     comparé) ;
 *   - les horodatages sur lo (advmss 65 483), TCP_MAXSEG dans le SYN, et
 *     hors d'une connexion établie (SYN_SENT, refusée, défaite), et un
 *     `connect` qui reprend le quadruplet d'un TIME_WAIT ;
 *   - IP_OPTIONS : leur place dans le MSS, la fille et l'écho de son SYN, le
 *     RST d'un port fermé, une route source ;
 *   - les options de SOL_IP : IP_PKTOPTIONS, IP_MINTTL, IP_FREEBIND,
 *     IP_BIND_ADDRESS_NO_PORT, une diffusion liée, IP_LOCAL_PORT_RANGE,
 *     IP_PROTOCOL ;
 *   - getsockname après la fin d'une connexion ou d'une écoute (l'ancien port se montre) ;
 *   - sendmmsg s'arrête après un message parti en partie, recvmmsg garde pour
 *     l'appel suivant l'erreur venue après des octets ;
 *   - les sockets liées à une interface (SO_BINDTODEVICE) : les écoutes, leurs
 *     filles, IP_PKTOPTIONS, IP_MTU ;
 *   - TCP_CONGESTION (cubic, reno, les refus, l'héritage par une fille) ;
 *     le débit calculé (`tcpi_pacing_rate`) ; SO_SNDBUF qui ne grandit que pour
 *     un programme qui attend de la place ;
 *   - la réception qui s'ajuste : les fenêtres du SYN et du SYN-ACK, SO_RCVBUF qui
 *     suit le débit, TCP_WINDOW_CLAMP, SO_RCVLOWAT ;
 *   - TCP_DEFER_ACCEPT, et /proc/sys/net ;
 *   - TCP_INFO jusqu'au bout : les compteurs, le débit livré, les chronomètres ;
 *   - les files d'une connexion finie (SIOCOUTQ, SIOCOUTQNSD, `tcpi_notsent_bytes`, le
 *     chronomètre qui court encore après un RST) et celles de /proc/net/tcp (le SYN, le FIN) ;
 *   - ce que la socket garde d'une connexion défaite (TCP_INFO, SIOCOUTQ), ce que la
 *     suivante en reprend, et ce qu'en ont les filles d'une écoute faite après ;
 *     `tcpi_rehash`, les RTO d'un SYN sans réponse ;
 *   - les coupures : un FIN puis un RST, shutdown en SYN_SENT et d'une écoute,
 *     connect(AF_UNSPEC), le connect qui suit une erreur ; les lectures sans copie
 *     ni retrait ; une connexion morte qui garde son port, le SO_REUSEADDR des filles ;
 *   - la file d'envoi comptée comme Linux, `sk_buff` par `sk_buff` (SO_MEMINFO) : la tête de
 *     960 octets, la queue qui grandit jusqu'à sa taille visée sans regarder SO_SNDBUF, MSG_EOR
 *     et MSG_OOB, le SYN, POLLOUT, les pages épinglées de MSG_ZEROCOPY ;
 *   - la file de lecture aussi : les paquets qui se fondent à l'arrivée, la mémoire rendue à la
 *     fin d'un `sk_buff`, le FIN seul ou fondu ;
 *   - la réserve de chaque socket (`sk_forward_alloc`, SO_MEMINFO) : la mémoire prise par pages,
 *     chargée à l'octet, rendue par pages entières ;
 *   - la TSO de lo : un `sk_buff` de plusieurs segments y passe entier, compté en segments et
 *     acquitté d'un ACK.
 * Les valeurs comparées sont celles d'un Linux 6.18 à sa configuration par défaut, sur l'hôte (le
 * Linux de référence) comme chez nous. Les délais sont des multiples de 4 ms (le tic du noyau :
 * HZ = 250 sous WSL, 1000 sous le Linux de référence).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <linux/sockios.h>

static int echecs;

static uint32_t champ(int s, int decalage);

static void verifier(int ok, const char *quoi)
{
    /* La référence, c'est Linux 6.18 (et notre noyau) : sur l'hôte, ce programme tourne sous le
     * Linux de référence (outils/linux-de-reference.sh, dans la CI), et chaque différence
     * compte. */
    printf("[linux] tcp : %s : %s\n", quoi, ok ? "ok" : "ECHEC");
    echecs += !ok;
}

/* L'errno d'un appel raté (0 s'il a réussi). */
static long erreur(long r)
{
    return r < 0 ? errno : 0;
}

static struct sockaddr_in lo(uint16_t port)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    return a;
}

static int port_de(int s)
{
    struct sockaddr_in a;
    socklen_t l = sizeof a;
    getsockname(s, (void *)&a, &l);
    return ntohs(a.sin_port);
}

static int option(int s, int niveau, int nom)
{
    int v = -1;
    socklen_t l = sizeof v;
    if (getsockopt(s, niveau, nom, &v, &l) < 0)
        return -1000 - errno;
    return v;
}

static int masque(int s)
{
    struct pollfd p = { s, POLLIN | POLLOUT | POLLRDHUP, 0 };
    poll(&p, 1, 0);
    return p.revents;
}

/* Une écoute liée à 127.0.0.1, sur un port éphémère. */
static int ecoute(int *port, int backlog)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = lo(0);
    bind(s, (void *)&a, sizeof a);
    listen(s, backlog);
    *port = port_de(s);
    return s;
}

/* Une connexion établie : le client et la socket acceptée. */
static void paire(int *c, int *a)
{
    int port, l = ecoute(&port, 1);
    *c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in x = lo(port);
    connect(*c, (void *)&x, sizeof x);
    *a = accept(l, NULL, NULL);
    close(l);
}

static void attendre_ms(int ms)
{
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&t, NULL);
}

/* Un port fermé : lié puis libéré (personne n'y écoute). */
static int port_ferme(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = lo(0);
    bind(s, (void *)&a, sizeof a);
    int p = port_de(s);
    close(s);
    return p;
}

static void neuve(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    verifier(s >= 0 && socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) >= 0, "socket(SOCK_STREAM), protocole 0 ou 6");
    verifier(erreur(socket(AF_INET, SOCK_STREAM, IPPROTO_UDP)) == EPROTONOSUPPORT, "SOCK_STREAM et IPPROTO_UDP : EPROTONOSUPPORT");
    char b[16];
    struct sockaddr_in a;
    socklen_t l = sizeof a;
    verifier(erreur(getpeername(s, (void *)&a, &l)) == ENOTCONN, "socket neuve : getpeername ENOTCONN");
    verifier(erreur(recv(s, b, 1, MSG_DONTWAIT)) == ENOTCONN, "socket neuve : recv ENOTCONN");
    verifier(erreur(send(s, "x", 1, MSG_NOSIGNAL)) == EPIPE, "socket neuve : send EPIPE");
    verifier(erreur(accept(s, NULL, NULL)) == EINVAL, "socket neuve : accept EINVAL");
    verifier(masque(s) == (POLLOUT | POLLHUP), "socket neuve : poll POLLOUT | POLLHUP");
    verifier(erreur(shutdown(s, SHUT_RDWR)) == ENOTCONN && masque(s) == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP),
             "socket neuve : shutdown ENOTCONN, mais les drapeaux poses");
    close(s);
    s = socket(AF_INET, SOCK_STREAM, 0);
    verifier(option(s, IPPROTO_TCP, TCP_MAXSEG) == 536 && option(s, IPPROTO_TCP, TCP_NODELAY) == 0
             && option(s, IPPROTO_TCP, TCP_CORK) == 0, "options neuves : TCP_MAXSEG 536, NODELAY et CORK 0");
    verifier(option(s, IPPROTO_TCP, TCP_KEEPIDLE) == 7200 && option(s, IPPROTO_TCP, TCP_KEEPINTVL) == 75
             && option(s, IPPROTO_TCP, TCP_KEEPCNT) == 9 && option(s, IPPROTO_TCP, TCP_SYNCNT) == 6,
             "options neuves : keepalive 7200, 75, 9 ; SYNCNT 6");
    int v = 0;
    verifier(erreur(setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &v, 4)) == EINVAL
             && erreur(setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &(int){32768}, 4)) == EINVAL
             && erreur(setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &(int){32767}, 4)) == 0,
             "TCP_KEEPIDLE : 0 et 32768 refuses, 32767 accepte");
    verifier(erreur(setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &v, 4)) == EINVAL
             && erreur(setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &(int){128}, 4)) == EINVAL
             && erreur(setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &v, 4)) == EINVAL,
             "TCP_KEEPCNT 0 et 128, TCP_KEEPINTVL 0 : refuses");
    verifier(erreur(setsockopt(s, IPPROTO_TCP, TCP_MAXSEG, &(int){1}, 4)) == EINVAL
             && erreur(setsockopt(s, IPPROTO_TCP, TCP_MAXSEG, &(int){88}, 4)) == 0
             && erreur(setsockopt(s, IPPROTO_TCP, TCP_MAXSEG, &(int){536}, 4)) == 0 && option(s, IPPROTO_TCP, TCP_MAXSEG) == 536,
             "TCP_MAXSEG : 1 refuse, 88 et 536 acceptes, relu 536");
    verifier(erreur(setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &(int){1}, 1)) == EINVAL
             && erreur(setsockopt(s, IPPROTO_TCP, 999, &(int){1}, 4)) == ENOPROTOOPT
             && option(s, IPPROTO_TCP, 999) == -1000 - ENOPROTOOPT,
             "SOL_TCP : longueur 1 EINVAL, option inconnue ENOPROTOOPT");
    char nom[16] = {0};
    socklen_t ln = sizeof nom;
    verifier(getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, nom, &ln) == 0 && nom[0] != 0, "TCP_CONGESTION : un nom");
    verifier(option(s, SOL_SOCKET, SO_RCVBUF) > 0 && option(s, SOL_SOCKET, SO_SNDBUF) > 0 && option(s, SOL_SOCKET, SO_TYPE) == SOCK_STREAM
             && option(s, SOL_SOCKET, SO_PROTOCOL) == IPPROTO_TCP && option(s, SOL_SOCKET, SO_ACCEPTCONN) == 0,
             "SO_RCVBUF, SO_SNDBUF, SO_TYPE, SO_PROTOCOL, SO_ACCEPTCONN");
    struct stat st;
    verifier(fstat(s, &st) == 0 && st.st_mode == (S_IFSOCK | 0777) && st.st_size == 0, "fstat : 0140777, taille 0");
    close(s);
}

/* Le noyau de WSL a SELinux, sans règles : il juge l'adresse d'un connect avant la pile
 * (selinux_socket_connect_helper), et répond à sa place, quel que soit l'état de la socket. L'ordre de
 * la pile ne s'y voit donc pas : ces vérifications y sont sautées, en le disant. Le Linux de référence
 * (la CI) et notre noyau les font. */
static int selinux(void)
{
    static int vu = -1;
    if (vu < 0) {
        char ligne[64];
        FILE *f = fopen("/proc/filesystems", "r");
        for (vu = 0; f && !vu && fgets(ligne, sizeof ligne, f);) vu = strstr(ligne, "selinuxfs") != NULL;
        if (f) fclose(f);
        if (vu) printf("[linux] tcp : connect, mauvaise adresse : saute (SELinux de l'hote la juge avant la pile)\n");
    }
    return vu;
}

static void ecoutes(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    verifier(listen(s, 5) == 0 && port_de(s) != 0, "listen sans bind : un port ephemere");
    verifier(listen(s, 5) == 0, "listen deux fois : 0");
    verifier(option(s, SOL_SOCKET, SO_ACCEPTCONN) == 1, "SO_ACCEPTCONN d'une ecoute : 1");
    struct sockaddr_in a = lo(port_de(s));
    verifier(erreur(connect(s, (void *)&a, sizeof a)) == EISCONN, "connect d'une ecoute : EISCONN");
    /* L'état de la socket avant l'adresse : trop courte, ou d'une autre famille ;
     * mais une famille coupée : EINVAL, avant tout. */
    struct sockaddr_in autre = a;
    autre.sin_family = AF_UNIX;
    if (!selinux())
        verifier(erreur(connect(s, (void *)&a, 5)) == EISCONN && erreur(connect(s, (void *)&autre, sizeof autre)) == EISCONN
                     && erreur(connect(s, (void *)&a, 1)) == EINVAL, "connect d'une ecoute, mauvaise adresse : EISCONN");
    char b[4];
    verifier(masque(s) == 0, "poll d'une ecoute vide : 0");
    verifier(erreur(recv(s, b, 1, MSG_DONTWAIT)) == ENOTCONN && erreur(send(s, "x", 1, MSG_NOSIGNAL)) == EPIPE,
             "une ecoute : recv ENOTCONN, send EPIPE");
    struct sockaddr_in z = lo(0);
    verifier(erreur(bind(s, (void *)&z, sizeof z)) == EINVAL, "bind apres listen : EINVAL");
    fcntl(s, F_SETFL, O_NONBLOCK);
    verifier(erreur(accept(s, NULL, NULL)) == EAGAIN, "accept non bloquant, rien : EAGAIN");
    /* Un client : POLLIN, puis accept4 avec ses drapeaux. */
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&a, sizeof a);
    attendre_ms(20);
    verifier(masque(s) == POLLIN, "poll d'une ecoute avec un client : POLLIN");
    struct sockaddr_in pa;
    socklen_t l = 3;
    int x = accept4(s, (void *)&pa, &l, SOCK_NONBLOCK | SOCK_CLOEXEC);
    verifier(x >= 0 && l == 16 && (fcntl(x, F_GETFL) & O_NONBLOCK) && (fcntl(x, F_GETFD) & FD_CLOEXEC),
             "accept4 : adresse coupee a 3, longueur 16 rendue ; SOCK_NONBLOCK, SOCK_CLOEXEC");
    struct sockaddr_in ca;
    socklen_t cl = sizeof ca;
    getsockname(c, (void *)&ca, &cl);
    verifier(ntohs(ca.sin_port) % 2 == 0, "le port ephemere d'un connect : pair");
    struct sockaddr_in xa;
    socklen_t xl = sizeof xa;
    getpeername(x, (void *)&xa, &xl);
    verifier(xa.sin_port == ca.sin_port && xa.sin_addr.s_addr == htonl(INADDR_LOOPBACK), "getpeername de l'acceptee : le client");
    close(x);
    close(c);
    close(s);
}

static void refus(void)
{
    int p = port_ferme();
    struct sockaddr_in a = lo(p);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    verifier(erreur(connect(s, (void *)&a, sizeof a)) == ECONNREFUSED && option(s, SOL_SOCKET, SO_ERROR) == 0,
             "connect vers un port ferme : ECONNREFUSED, SO_ERROR 0 ensuite");
    verifier(masque(s) == (POLLOUT | POLLHUP), "apres le refus : poll POLLOUT | POLLHUP");
    close(s);
    s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    long r = erreur(connect(s, (void *)&a, sizeof a));
    attendre_ms(20);
    int m = masque(s);
    /* La connexion morte a ses deux sens arrêtés (`tcp_done`) : POLLIN et
     * POLLRDHUP aussi. */
    verifier(r == EINPROGRESS && m == (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP),
             "connect non bloquant vers un port ferme : EINPROGRESS, puis POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP");
    verifier(option(s, SOL_SOCKET, SO_ERROR) == ECONNREFUSED && option(s, SOL_SOCKET, SO_ERROR) == 0,
             "SO_ERROR : ECONNREFUSED, puis 0");
    verifier(masque(s) == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP), "l'erreur lue : plus de POLLERR");
    close(s);
    /* Refusée, la socket peut se reconnecter (une écoute ouverte
     * entre-temps) ou écouter : elle est redevenue neuve
     * (`tcp_disconnect`). */
    s = socket(AF_INET, SOCK_STREAM, 0);
    int ok1 = erreur(connect(s, (void *)&a, sizeof a)) == ECONNREFUSED;
    int e2 = socket(AF_INET, SOCK_STREAM, 0), un = 1;
    setsockopt(e2, SOL_SOCKET, SO_REUSEADDR, &un, sizeof un);
    bind(e2, (void *)&a, sizeof a);
    listen(e2, 1);
    verifier(ok1 && connect(s, (void *)&a, sizeof a) == 0, "le meme connect refait, une ecoute ouverte entre-temps : 0");
    close(s);
    close(e2);
    s = socket(AF_INET, SOCK_STREAM, 0);
    p = port_ferme();
    a = lo(p);
    ok1 = erreur(connect(s, (void *)&a, sizeof a)) == ECONNREFUSED;
    verifier(ok1 && listen(s, 1) == 0, "listen apres un connect refuse : 0");
    close(s);
    /* Un connect non bloquant réussi : EINPROGRESS, puis 0, puis EISCONN. */
    int port, l = ecoute(&port, 5);
    a = lo(port);
    s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    r = erreur(connect(s, (void *)&a, sizeof a));
    struct pollfd pf = { s, POLLOUT, 0 };
    poll(&pf, 1, 1000);
    long r2 = erreur(connect(s, (void *)&a, sizeof a));
    long r3 = erreur(connect(s, (void *)&a, sizeof a));
    verifier((r == EINPROGRESS || r == 0) && r2 == 0 && r3 == EISCONN && option(s, SOL_SOCKET, SO_ERROR) == 0,
             "connect non bloquant : EINPROGRESS, poll POLLOUT, puis 0, puis EISCONN");
    a.sin_family = AF_UNIX;
    if (!selinux())
        verifier(erreur(connect(s, (void *)&a, sizeof a)) == EISCONN && erreur(connect(s, (void *)&a, 5)) == EISCONN,
                 "connect d'une socket connectee, mauvaise adresse : EISCONN");
    int neuve = socket(AF_INET, SOCK_STREAM, 0);
    if (!selinux())
        verifier(erreur(connect(neuve, (void *)&a, sizeof a)) == EAFNOSUPPORT && erreur(connect(neuve, (void *)&a, 5)) == EINVAL,
                 "connect d'une socket neuve, mauvaise adresse : EAFNOSUPPORT, EINVAL");
    close(neuve);
    close(s);
    close(l);
}

static void donnees(void)
{
    int c, a, n;
    char b[100];
    paire(&c, &a);
    send(c, "12345", 5, 0);
    send(c, "678", 3, 0);
    attendre_ms(20);
    verifier(ioctl(a, FIONREAD, &n) == 0 && n == 8, "FIONREAD : tout ce qui est en file (8)");
    verifier(ioctl(c, SIOCOUTQ, &n) == 0 && n == 0, "SIOCOUTQ : 0 une fois acquitte");
    verifier(recv(a, b, 2, MSG_PEEK) == 2 && recv(a, b, 100, 0) == 8 && memcmp(b, "12345678", 8) == 0,
             "MSG_PEEK laisse les octets, puis recv les prend");
    send(c, "abcd", 4, 0);
    attendre_ms(20);
    verifier(recv(a, NULL, 2, MSG_TRUNC) == 2 && ioctl(a, FIONREAD, &n) == 0 && n == 2, "MSG_TRUNC jette (2), il en reste 2");
    struct sockaddr_in x;
    socklen_t l = sizeof x;
    verifier(recvfrom(a, b, 100, 0, (void *)&x, &l) == 2 && l == 0, "recvfrom : une adresse de longueur 0");
    verifier(erreur(recv(a, b, 1, MSG_DONTWAIT)) == EAGAIN, "recv non bloquant, rien : EAGAIN");
    /* shutdown(SHUT_WR) : l'autre lit 0, peut encore écrire. */
    verifier(shutdown(c, SHUT_WR) == 0, "shutdown(SHUT_WR) : 0");
    attendre_ms(20);
    verifier(recv(a, b, 1, 0) == 0 && (masque(a) & POLLIN), "l'autre lit 0 (fin), POLLIN");
    verifier(erreur(send(c, "x", 1, MSG_NOSIGNAL)) == EPIPE, "send apres SHUT_WR : EPIPE");
    verifier(send(a, "yz", 2, 0) == 2 && (attendre_ms(20), recv(c, b, 10, 0)) == 2, "l'autre ecrit encore, et on lit");
    close(a);
    attendre_ms(20);
    verifier(recv(c, b, 10, 0) == 0 && (masque(c) & POLLHUP), "l'autre ferme : recv 0, POLLHUP");
    close(c);
    /* L'autre fermé sans qu'on ait fermé : un send passe, son RST revient,
     * puis EPIPE. */
    paire(&c, &a);
    close(a);
    attendre_ms(20);
    long s1 = send(c, "x", 1, MSG_NOSIGNAL);
    attendre_ms(20);
    int m = masque(c);
    long s2 = erreur(send(c, "x", 1, MSG_NOSIGNAL));
    verifier(s1 == 1 && (m & (POLLERR | POLLHUP)) == (POLLERR | POLLHUP) && s2 == EPIPE,
             "l'autre ferme : un send passe, son RST revient (POLLERR | POLLHUP), puis EPIPE");
    close(c);
    /* close avec des données non lues : RST, l'autre lit ECONNRESET. */
    paire(&c, &a);
    send(c, "abc", 3, 0);
    attendre_ms(20);
    close(a);
    attendre_ms(20);
    verifier(erreur(recv(c, b, 10, MSG_DONTWAIT)) == ECONNRESET, "close avec des donnees non lues : RST, ECONNRESET");
    close(c);
    /* SO_LINGER 0 : RST aussitôt. */
    paire(&c, &a);
    struct linger lg = { 1, 0 };
    setsockopt(a, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    close(a);
    attendre_ms(20);
    verifier(erreur(recv(c, b, 10, MSG_DONTWAIT)) == ECONNRESET, "SO_LINGER 0 : RST, ECONNRESET");
    close(c);
    /* connect(AF_UNSPEC) d'une connexion établie : RST. */
    paire(&c, &a);
    struct sockaddr sa = { .sa_family = AF_UNSPEC };
    verifier(connect(c, &sa, sizeof sa) == 0, "connect(AF_UNSPEC) d'une connexion etablie : 0");
    attendre_ms(20);
    verifier(erreur(recv(a, b, 1, MSG_DONTWAIT)) == ECONNRESET, "l'autre lit ECONNRESET");
    close(c);
    close(a);
}

/* sendmsg avec un message de contrôle que SOL_SOCKET ne connaît pas : son erreur. */
static int envoi_refuse(int s)
{
    char o[CMSG_SPACE(sizeof(int))] = { 0 };
    struct iovec v = { "ab", 2 };
    struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = o, .msg_controllen = sizeof o };
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = 99;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    return erreur(sendmsg(s, &m, 0));
}

/* Les messages de contrôle d'un envoi TCP : seul SOL_SOCKET compte
 * (`sock_cmsg_send`, dans `tcp_sendmsg_locked`) ; SOL_IP et SOL_UDP sont
 * sautés, même faux (un IP_TTL de 0, un genre inconnu), et un genre
 * inconnu de SOL_SOCKET rend EINVAL (mesuré). */
static void controle_d_un_envoi(void)
{
    int c, a;
    paire(&c, &a);
    struct { int niveau, genre; long attendu; } cas[] = {
        { IPPROTO_IP, IP_TTL, 0 }, { IPPROTO_IP, 99, 0 }, { IPPROTO_UDP, 103, 0 }, { SOL_SOCKET, 99, EINVAL },
    };
    int bons = 1;
    for (unsigned k = 0; k < sizeof cas / sizeof cas[0]; k++) {
        char o[CMSG_SPACE(sizeof(int))] = { 0 };
        struct iovec v = { "ab", 2 };
        struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = o, .msg_controllen = sizeof o };
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = cas[k].niveau;
        h->cmsg_type = cas[k].genre;
        h->cmsg_len = CMSG_LEN(sizeof(int));
        bons &= erreur(sendmsg(c, &m, 0)) == cas[k].attendu;
    }
    char t[16];
    attendre_ms(50);
    verifier(bons && recv(a, t, sizeof t, MSG_DONTWAIT) == 6 && memcmp(t, "ababab", 6) == 0,
             "sendmsg : SOL_IP et SOL_UDP sautes, meme faux ; SOL_SOCKET inconnu : EINVAL");
    /* Le refus ne se dit qu'une fois la connexion attendue (`sockc_err` de
     * `tcp_sendmsg_locked`) : sans elle, ou l'écriture fermée, EPIPE ; l'autre bout,
     * en CLOSE_WAIT, le refus. */
    int n = socket(AF_INET, SOCK_STREAM, 0);
    int neuve = envoi_refuse(n), arret = shutdown(c, SHUT_WR), fermee = envoi_refuse(c);
    attendre_ms(50);
    verifier(neuve == EPIPE && arret == 0 && fermee == EPIPE && envoi_refuse(a) == EINVAL,
             "sendmsg refuse : pas connectee, ou l'ecriture fermee : EPIPE ; en CLOSE_WAIT : EINVAL");
    close(n);
    close(c);
    close(a);
}

/* listen(backlog) : combien de clients sont établis avant accept. */
static int etablis(int backlog, int clients)
{
    int port, l = ecoute(&port, backlog), cs[8], ok = 0;
    for (int i = 0; i < clients; i++) {
        cs[i] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        struct sockaddr_in x = lo(port);
        connect(cs[i], (void *)&x, sizeof x);
    }
    attendre_ms(200);
    for (int i = 0; i < clients; i++)
        if ((masque(cs[i]) & POLLOUT) && option(cs[i], SOL_SOCKET, SO_ERROR) == 0)
            ok++;
    for (int i = 0; i < clients; i++)
        close(cs[i]);
    close(l);
    return ok;
}

static void file_d_ecoute(void)
{
    verifier(etablis(0, 4) == 1, "listen(0) : un client etabli");
    verifier(etablis(2, 6) == 3, "listen(2) : trois clients etablis");
    /* Le trou noir : une écoute à la file pleine jette chaque SYN. Un
     * connect bloquant avec SO_SNDTIMEO de 300 ms : EINPROGRESS. */
    int port, l = ecoute(&port, 0);
    int c1 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in x = lo(port);
    connect(c1, (void *)&x, sizeof x);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval tv = { 0, 300000 };
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    long r = erreur(connect(c, (void *)&x, sizeof x));
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    verifier(r == EINPROGRESS && ms >= 290 && ms < 2000, "connect vers une ecoute pleine, SO_SNDTIMEO 300 ms : EINPROGRESS");
    verifier(masque(c) == 0 && erreur(connect(c, (void *)&x, sizeof x)) == EALREADY, "poll 0, puis connect : EALREADY");
    if (!selinux())
        verifier(erreur(connect(c, (void *)&x, 5)) == EALREADY, "connect en cours, mauvaise adresse : EALREADY");
    close(c);
    /* Les SYN sans réponse, dans le même trou noir : avec TCP_SYNCNT 1,
     * trois SYN puis ETIMEDOUT, vers 3 s (Linux 6.18 : 3,06 s). */
    int d = socket(AF_INET, SOCK_STREAM, 0);
    int un = 1;
    setsockopt(d, IPPROTO_TCP, TCP_SYNCNT, &un, sizeof un);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    r = erreur(connect(d, (void *)&x, sizeof x));
    clock_gettime(CLOCK_MONOTONIC, &t1);
    ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    verifier(r == ETIMEDOUT && ms >= 2900 && ms < 4000, "TCP_SYNCNT 1, sans reponse : ETIMEDOUT vers 3 s");
    close(d);
    close(c1);
    close(l);
}

/* Le plus petit numéro de descripteur libre. */
static int plus_petit_libre(void)
{
    int d = dup(0);
    close(d);
    return d;
}

/* accept sans descripteur libre (RLIMIT_NOFILE au plus juste) : EMFILE, et
 * la connexion reste dans la file, avec ses données, pour l'accept suivant
 * (Linux réserve le numéro avant de prendre la connexion). Une adresse de
 * retour qui faute : EFAULT, aucun descripteur installé, et la connexion
 * fermée (le client voit la fin). */
static void accept_sans_place(void)
{
    int port, l = ecoute(&port, 4);
    struct sockaddr_in x = lo(port);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&x, sizeof x);
    send(c, "abc", 3, 0);
    struct rlimit r, juste;
    getrlimit(RLIMIT_NOFILE, &r);
    juste = r;
    juste.rlim_cur = plus_petit_libre();
    setrlimit(RLIMIT_NOFILE, &juste);
    long e = erreur(accept(l, NULL, NULL));
    setrlimit(RLIMIT_NOFILE, &r);
    int a = accept4(l, NULL, NULL, SOCK_NONBLOCK);
    char b[8] = { 0 };
    long n = a >= 0 ? recv(a, b, sizeof b, 0) : -1;
    verifier(e == EMFILE && n == 3 && memcmp(b, "abc", 3) == 0, "accept sans descripteur libre : EMFILE, la connexion reste en file");
    close(a);
    close(c);
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&x, sizeof x);
    int libre = plus_petit_libre();
    socklen_t lg = sizeof x;
    e = erreur(accept(l, (struct sockaddr *)8, &lg));
    attendre_ms(8);
    char o;
    long fin = recv(c, &o, 1, MSG_DONTWAIT);
    verifier(e == EFAULT && plus_petit_libre() == libre && fin == 0, "accept dont l'adresse faute : EFAULT, sans descripteur, la connexion fermee");
    close(c);
    close(l);
}

/* Des filles que leur client a déjà fermées avant l'accept : en CLOSE_WAIT
 * (sa requête puis son FIN : HTTP/1.0, une sonde de santé), poll de
 * l'écoute dit POLLIN, et accept la rend, avec la requête puis la fin ;
 * remise à zéro (SO_LINGER 0), elle reste aussi dans la file : accept la
 * rend, et sa lecture dit ECONNRESET. */
static void filles_avant_accept(void)
{
    int port, l = ecoute(&port, 4);
    fcntl(l, F_SETFL, O_NONBLOCK);
    struct sockaddr_in x = lo(port);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&x, sizeof x);
    send(c, "GET", 3, 0);
    shutdown(c, SHUT_WR);
    attendre_ms(8);
    struct pollfd p = { l, POLLIN, 0 };
    int n = poll(&p, 1, 200);
    int a = accept4(l, NULL, NULL, SOCK_NONBLOCK);
    char b[8];
    long r1 = a >= 0 ? recv(a, b, sizeof b, 0) : -1;
    long r2 = a >= 0 ? recv(a, b, sizeof b, 0) : -1;
    verifier(n == 1 && p.revents == POLLIN && r1 == 3 && r2 == 0,
             "une fille en CLOSE_WAIT avant accept : POLLIN sur l'ecoute, accept la rend, sa requete puis la fin");
    close(a);
    close(c);
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&x, sizeof x);
    struct linger z = { 1, 0 };
    setsockopt(c, SOL_SOCKET, SO_LINGER, &z, sizeof z);
    close(c);
    attendre_ms(8);
    a = accept4(l, NULL, NULL, SOCK_NONBLOCK);
    long e = a >= 0 ? erreur(recv(a, b, sizeof b, 0)) : -1;
    verifier(a >= 0 && e == ECONNRESET, "une fille remise a zero avant accept : accept la rend, sa lecture dit ECONNRESET");
    close(a);
    close(l);
}

static void meme_port(void)
{
    int port, l = ecoute(&port, 1);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = lo(port);
    verifier(bind(u, (void *)&a, sizeof a) == 0, "UDP sur le port d'une ecoute TCP : permis");
    int t = socket(AF_INET, SOCK_STREAM, 0);
    verifier(erreur(bind(t, (void *)&a, sizeof a)) == EADDRINUSE, "TCP sur le port d'une ecoute : EADDRINUSE");
    int r = 1;
    setsockopt(t, SOL_SOCKET, SO_REUSEADDR, &r, 4);
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &r, 4);
    verifier(erreur(bind(t, (void *)&a, sizeof a)) == EADDRINUSE, "meme avec SO_REUSEADDR des deux cotes : EADDRINUSE");
    close(t);
    close(u);
    close(l);
}

/* Le chemin de Bun : un connect non bloquant, epoll EPOLLOUT, SO_ERROR,
 * puis EPOLLIN | EPOLLET : un réveil à chaque arrivée. */
static void comme_bun(void)
{
    int port, l = ecoute(&port, 1);
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    struct sockaddr_in a = lo(port);
    long r = erreur(connect(s, (void *)&a, sizeof a));
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event e = { .events = EPOLLOUT, .data.fd = s }, sortie[4];
    epoll_ctl(ep, EPOLL_CTL_ADD, s, &e);
    int n = epoll_wait(ep, sortie, 4, 1000);
    verifier((r == EINPROGRESS || r == 0) && n == 1 && (sortie[0].events & EPOLLOUT) && option(s, SOL_SOCKET, SO_ERROR) == 0,
             "connect non bloquant, epoll EPOLLOUT, SO_ERROR 0");
    int x = accept(l, NULL, NULL);
    e.events = EPOLLIN | EPOLLET;
    epoll_ctl(ep, EPOLL_CTL_MOD, s, &e);
    send(x, "a", 1, 0);
    int n1 = epoll_wait(ep, sortie, 4, 1000);
    send(x, "b", 1, 0);
    int n2 = epoll_wait(ep, sortie, 4, 1000);
    int n3 = epoll_wait(ep, sortie, 4, 50);
    char b[8];
    verifier(n1 == 1 && n2 == 1 && n3 == 0 && recv(s, b, 8, MSG_DONTWAIT) == 2,
             "EPOLLIN | EPOLLET : un reveil par arrivee, meme sans lecture entre les deux");
    close(ep);
    close(x);
    close(s);
    close(l);
}

/* Deux fils qui s'échangent 1 Mio, par morceaux de tailles variées. */
#define TOTAL (1 << 20)
static int echo_fd;

static void *echo(void *arg)
{
    (void)arg;
    static char b[65536];
    long n;
    while ((n = recv(echo_fd, b, sizeof b, 0)) > 0) {
        long fait = 0;
        while (fait < n) {
            long k = send(echo_fd, b + fait, n - fait, 0);
            if (k <= 0)
                return NULL;
            fait += k;
        }
    }
    shutdown(echo_fd, SHUT_WR);
    return NULL;
}

static void *ecrivain(void *arg)
{
    int s = *(int *)arg;
    static unsigned char b[TOTAL];
    for (int i = 0; i < TOTAL; i++)
        b[i] = (unsigned char)(i * 7 + (i >> 8));
    long fait = 0;
    int pas = 1;
    while (fait < TOTAL) {
        long n = TOTAL - fait < pas ? TOTAL - fait : pas;
        long k = send(s, b + fait, n, 0);
        if (k <= 0)
            break;
        fait += k;
        pas = pas * 3 % 50000 + 1;
    }
    shutdown(s, SHUT_WR);
    return NULL;
}

static void aller_retour(void)
{
    int c, a;
    paire(&c, &a);
    echo_fd = a;
    pthread_t f1, f2;
    pthread_create(&f1, NULL, echo, NULL);
    pthread_create(&f2, NULL, ecrivain, &c);
    static unsigned char r[TOTAL];
    long recu = 0, n;
    while ((n = recv(c, r + recu, TOTAL - recu < 30000 ? TOTAL - recu : 30000, 0)) > 0)
        recu += n;
    pthread_join(f1, NULL);
    pthread_join(f2, NULL);
    int bon = recu == TOTAL;
    for (int i = 0; bon && i < TOTAL; i++)
        bon = r[i] == (unsigned char)(i * 7 + (i >> 8));
    verifier(bon, "deux fils s'echangent 1 Mio en aller-retour, tout arrive dans l'ordre");
    close(c);
    close(a);
}

/* Les options de SOL_SOCKET et les tampons que l'écoute avait, sa fille
 * acceptée les a (`sk_clone_lock`). */
static void heritage(void)
{
    int port, l = ecoute(&port, 1);
    int v = 65536, un = 1;
    setsockopt(l, SOL_SOCKET, SO_SNDBUF, &v, sizeof v);
    setsockopt(l, SOL_SOCKET, SO_RCVBUF, &v, sizeof v);
    setsockopt(l, SOL_SOCKET, SO_KEEPALIVE, &un, sizeof un);
    setsockopt(l, SOL_SOCKET, SO_OOBINLINE, &un, sizeof un);
    struct linger li = { 1, 7 };
    setsockopt(l, SOL_SOCKET, SO_LINGER, &li, sizeof li);
    struct timeval tv = { 3, 0 };
    setsockopt(l, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in x = lo(port);
    connect(c, (void *)&x, sizeof x);
    int a = accept(l, NULL, NULL);
    struct linger lf = { 0, 0 };
    struct timeval tf = { 0, 0 };
    socklen_t ll = sizeof lf, lt = sizeof tf;
    getsockopt(a, SOL_SOCKET, SO_LINGER, &lf, &ll);
    getsockopt(a, SOL_SOCKET, SO_RCVTIMEO, &tf, &lt);
    verifier(option(a, SOL_SOCKET, SO_SNDBUF) == 131072 && option(a, SOL_SOCKET, SO_RCVBUF) == 131072,
             "la fille acceptee : SO_SNDBUF et SO_RCVBUF de l'ecoute (65536, doubles)");
    verifier(option(a, SOL_SOCKET, SO_KEEPALIVE) == 1 && option(a, SOL_SOCKET, SO_OOBINLINE) == 1 && lf.l_onoff == 1
             && lf.l_linger == 7 && tf.tv_sec == 3, "la fille acceptee : SO_KEEPALIVE, SO_OOBINLINE, SO_LINGER, SO_RCVTIMEO de l'ecoute");
    close(a);
    close(c);
    close(l);
}

/* Les octets d'IP_OPTIONS de `s`, en hexadécimal dans `t` ; leur nombre. */
static int options_ip_de(int s, char *t)
{
    unsigned char o[40];
    socklen_t n = sizeof o;
    getsockopt(s, IPPROTO_IP, IP_OPTIONS, o, &n);
    for (unsigned k = 0; k < n; k++)
        sprintf(t + 2 * k, "%02x", o[k]);
    t[2 * n] = 0;
    return n;
}

/* IP_OPTIONS sur TCP (mesuré) : la place des options dans chaque segment
 * (`icsk_ext_hdr_len`) est ôtée du MSS, recalculé tout de suite
 * (`tcp_sync_mss`). Sans connexion, la borne vaut 0 et le MSS tombe au
 * plancher de 48 octets, plus 20 tant que l'en-tête TCP n'a pas de taille
 * (68 : une socket neuve, une écoute, les options posées ou retirées), moins
 * 12 après une connexion avec horodatages (36) ; TCP_MAXSEG posé se montre.
 * En SYN_SENT, 512 au lieu de 524, 976 au lieu de 988. Une connexion dont le
 * client note la route (RR) : les données passent ; la fille relit l'écho
 * des options de son SYN (les deux adresses notées), pas celles de son
 * écoute. Le RST d'un port fermé revient avec l'écho. Une route source :
 * EINVAL vers 0.0.0.0 ; vers une adresse, le SYN part à la première étape, et
 * lo le jette (`accept_source_route`) : SYN_SENT, sans réponse. */
static void options_ip(void)
{
    unsigned char rr[12] = {7, 11, 4};
    unsigned char lsrr[8] = {0x83, 7, 4, 127, 0, 0, 1};
    int s = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(s, IPPROTO_IP, IP_OPTIONS, rr, sizeof rr);
    int m1 = option(s, IPPROTO_TCP, TCP_MAXSEG);
    setsockopt(s, IPPROTO_IP, IP_OPTIONS, rr, 0);
    int m2 = option(s, IPPROTO_TCP, TCP_MAXSEG);
    setsockopt(s, IPPROTO_TCP, TCP_MAXSEG, &(int){1000}, sizeof(int));
    setsockopt(s, IPPROTO_IP, IP_OPTIONS, rr, sizeof rr);
    verifier(m1 == 68 && m2 == 68 && option(s, IPPROTO_TCP, TCP_MAXSEG) == 1000,
             "IP_OPTIONS, socket neuve : TCP_MAXSEG 68, retirees 68 ; TCP_MAXSEG 1000 pose : 1000");
    close(s);
    int port, l = ecoute(&port, 0);
    struct sockaddr_in x = lo(port);
    setsockopt(l, IPPROTO_IP, IP_OPTIONS, rr, sizeof rr);
    verifier(option(l, IPPROTO_TCP, TCP_MAXSEG) == 68, "IP_OPTIONS, une ecoute : TCP_MAXSEG 68");
    /* SYN_SENT, face à une file d'acceptation pleine. */
    int c1 = socket(AF_INET, SOCK_STREAM, 0);
    connect(c1, (void *)&x, sizeof x);
    int mss[3];
    for (int k = 0; k < 2; k++) {
        int c = socket(AF_INET, SOCK_STREAM, 0);
        fcntl(c, F_SETFL, O_NONBLOCK);
        if (k)
            setsockopt(c, IPPROTO_TCP, TCP_MAXSEG, &(int){1000}, sizeof(int));
        setsockopt(c, IPPROTO_IP, IP_OPTIONS, rr, sizeof rr);
        connect(c, (void *)&x, sizeof x);
        attendre_ms(50);
        mss[k] = option(c, IPPROTO_TCP, TCP_MAXSEG);
        setsockopt(c, IPPROTO_IP, IP_OPTIONS, rr, 0);
        mss[2] = option(c, IPPROTO_TCP, TCP_MAXSEG);
        close(c);
    }
    verifier(mss[0] == 512 && mss[1] == 976 && mss[2] == 988, "IP_OPTIONS en SYN_SENT : 512, 976 avec TCP_MAXSEG 1000 ; retirees, 988");
    close(c1);
    close(l);
    /* Une connexion avec RR, et une écoute avec RR. */
    char t[81];
    for (int k = 0; k < 2; k++) {
        l = ecoute(&port, 1);
        x = lo(port);
        int c = socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(k ? l : c, IPPROTO_IP, IP_OPTIONS, rr, sizeof rr);
        int r = connect(c, (void *)&x, sizeof x);
        int a = accept(l, NULL, NULL);
        char o[3] = {0};
        int passe = r == 0 && write(c, "abc", 3) == 3 && read(a, o, 3) == 3 && !memcmp(o, "abc", 3) && write(a, "de", 2) == 2
                    && read(c, o, 2) == 2;
        int n = options_ip_de(a, t);
        if (k)
            verifier(passe && n == 0, "IP_OPTIONS d'une ecoute : pas celles de la fille");
        else
            verifier(passe && n == 12 && !strcmp(t, "070b0c7f0000017f00000100"),
                     "IP_OPTIONS d'un client (RR) : les donnees passent ; la fille relit l'echo, les deux adresses notees");
        if (!k) {
            /* La fin de la connexion, puis IP_OPTIONS : 36. */
            struct sockaddr u = {.sa_family = AF_UNSPEC};
            connect(c, &u, sizeof u);
            setsockopt(c, IPPROTO_IP, IP_OPTIONS, rr, sizeof rr);
            verifier(option(c, IPPROTO_TCP, TCP_MAXSEG) == 36, "IP_OPTIONS apres AF_UNSPEC : TCP_MAXSEG 36");
        }
        close(a);
        close(c);
        close(l);
    }
    /* Le RST d'un port fermé, avec l'écho de RR. */
    int c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, IPPROTO_IP, IP_OPTIONS, rr, sizeof rr);
    verifier(erreur(connect(c, (void *)&x, sizeof x)) == ECONNREFUSED, "IP_OPTIONS (RR), un port ferme : ECONNREFUSED");
    close(c);
    /* Une route source. */
    l = ecoute(&port, 1);
    x = lo(port);
    c = socket(AF_INET, SOCK_STREAM, 0);
    fcntl(c, F_SETFL, O_NONBLOCK);
    setsockopt(c, IPPROTO_IP, IP_OPTIONS, lsrr, sizeof lsrr);
    struct sockaddr_in z = lo(port);
    z.sin_addr.s_addr = 0;
    int e1 = erreur(connect(c, (void *)&z, sizeof z));
    int e2 = erreur(connect(c, (void *)&x, sizeof x));
    attendre_ms(50);
    struct tcp_info i;
    socklen_t li = sizeof i;
    getsockopt(c, IPPROTO_TCP, TCP_INFO, &i, &li);
    int n = options_ip_de(c, t);
    verifier(e1 == EINVAL && e2 == EINPROGRESS && i.tcpi_state == TCP_SYN_SENT && n == 8 && !strcmp(t, "830704" "7f000001" "00"),
             "IP_OPTIONS (LSRR) : EINVAL vers 0.0.0.0 ; vers lo, SYN_SENT sans reponse ; relues defaites");
    close(c);
    close(l);
}

/* TCP_LINGER2 (0 se relit 60, borné à 120) et TCP_DEFER_ACCEPT (gardé en
 * retransmissions : 5 s se relisent 7). */
static void options_de_linux(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int v = 100;
    setsockopt(s, IPPROTO_TCP, TCP_LINGER2, &v, sizeof v);
    int l2 = option(s, IPPROTO_TCP, TCP_LINGER2);
    v = 0;
    setsockopt(s, IPPROTO_TCP, TCP_LINGER2, &v, sizeof v);
    int l0 = option(s, IPPROTO_TCP, TCP_LINGER2);
    v = 5;
    setsockopt(s, IPPROTO_TCP, TCP_DEFER_ACCEPT, &v, sizeof v);
    verifier(l2 == 100 && l0 == 60 && option(s, IPPROTO_TCP, TCP_DEFER_ACCEPT) == 7,
             "TCP_LINGER2 100 puis 0 : 100, 60 ; TCP_DEFER_ACCEPT 5 : 7");
    close(s);
}

/* Fermée par le programme (close : plus personne ne lit), une connexion en
 * FIN_WAIT_1 (son FIN retenu derrière ce que l'autre ne lit pas) coupe
 * par RST ce que l'autre lui envoie encore (RFC 1122 4.2.2.13) : l'autre
 * finit par lire ECONNRESET. Et un send pendant la poignée de main attend
 * qu'elle aboutisse, en dormant. */
static void orpheline_et_poignee(void)
{
    int c, a;
    paire(&c, &a);
    int petit = 4096;
    setsockopt(c, SOL_SOCKET, SO_RCVBUF, &petit, sizeof petit);
    fcntl(a, F_SETFL, O_NONBLOCK);
    static char gros[65536];
    while (send(a, gros, sizeof gros, 0) > 0)
        ;
    close(a);
    attendre_ms(20);
    send(c, "y", 1, 0);
    attendre_ms(20);
    long e = 0;
    char b[65536];
    for (int i = 0; i < 1000; i++) {
        long n = recv(c, b, sizeof b, MSG_DONTWAIT);
        if (n < 0) {
            e = errno;
            if (e != EAGAIN)
                break;
            attendre_ms(4);
        } else if (n == 0) {
            break;
        }
    }
    verifier(e == ECONNRESET, "des donnees vers une connexion fermee en FIN_WAIT_1 : RST, l'autre lit ECONNRESET");
    close(c);
    /* Le trou noir de lo (une écoute pleine) : un connect non bloquant, puis
     * un send bloquant (SO_SNDTIMEO 300 ms) qui attend la fin de la poignée
     * de main : EAGAIN, sans brûler le processeur. */
    int port, l = ecoute(&port, 0);
    struct sockaddr_in x = lo(port);
    int c1 = socket(AF_INET, SOCK_STREAM, 0);
    connect(c1, (void *)&x, sizeof x);
    int d = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(d, (void *)&x, sizeof x);
    fcntl(d, F_SETFL, 0);
    struct timeval tv = { 0, 300000 };
    setsockopt(d, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct timespec t0, t1;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t0);
    long r = erreur(send(d, "z", 1, 0));
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    verifier(r == EAGAIN && ms < 100, "send pendant la poignee de main : il attend en dormant, puis EAGAIN");
    close(d);
    close(c1);
    close(l);
}

static int suite_fd;

/* La suite, 100 ms plus tard. */
static void *envoyer_la_suite(void *arg)
{
    (void)arg;
    static char suite[100];
    attendre_ms(100);
    send(suite_fd, suite, sizeof suite, 0);
    return NULL;
}

/* Une copie qui faute après des octets déjà pris rend ceux-là, pas
 * EFAULT : un recv(MSG_WAITALL) de deux pages, dont la seconde n'existe
 * pas, reçoit une page, attend la suite, qui faute. (Arrivée avant le
 * recv, Linux l'aurait collée à la page dans un même paquet, et la copie
 * aurait fauté avant d'avoir rien pris : EFAULT.) */
static void faute(void)
{
    int c, a;
    paire(&c, &a);
    long page = sysconf(_SC_PAGESIZE);
    char *z = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(z + page, page);
    static char donnees[8192];
    send(c, donnees, page, 0);
    attendre_ms(20);
    suite_fd = c;
    pthread_t t;
    pthread_create(&t, NULL, envoyer_la_suite, NULL);
    long r = recv(a, z, 2 * page, MSG_WAITALL);
    pthread_join(t, NULL);
    verifier(r == page, "une copie qui faute apres une page deja prise : recv rend la page, pas EFAULT");
    munmap(z, page);
    close(c);
    close(a);
}

static void urgent(void)
{
    int c, a;
    char b[16];
    paire(&c, &a);
    verifier(erreur(recv(a, b, 1, MSG_OOB)) == EINVAL, "recv(MSG_OOB) sans donnee urgente : EINVAL");
    verifier(send(c, "abc", 3, MSG_OOB) == 3, "send(MSG_OOB) : 3");
    attendre_ms(20);
    struct pollfd p = { a, POLLPRI, 0 };
    verifier(poll(&p, 1, 0) == 1 && (p.revents & POLLPRI), "l'autre : POLLPRI");
    verifier(recv(a, b, 1, MSG_OOB) == 1 && b[0] == 'c', "recv(MSG_OOB) : l'octet urgent");
    int marque = -1;
    long n = recv(a, b, 16, 0);
    ioctl(a, SIOCATMARK, &marque);
    verifier(n == 2 && memcmp(b, "ab", 2) == 0 && marque == 1, "le flux s'arrete a la marque (ab), SIOCATMARK 1");
    send(c, "de", 2, 0);
    attendre_ms(20);
    n = recv(a, b, 16, 0);
    verifier(n == 2 && memcmp(b, "de", 2) == 0, "l'octet urgent n'est pas dans le flux");
    /* Seul l'octet urgent en file : rien à lire (EAGAIN), pas la fin du
     * flux ; avant comme après recv(MSG_OOB). */
    send(c, "x", 1, MSG_OOB);
    attendre_ms(20);
    long e1 = erreur(recv(a, b, 16, MSG_DONTWAIT));
    recv(a, b, 1, MSG_OOB);
    send(c, "y", 1, MSG_OOB);
    attendre_ms(20);
    recv(a, b, 1, MSG_OOB);
    long e2 = erreur(recv(a, b, 16, MSG_DONTWAIT));
    verifier(e1 == EAGAIN && e2 == EAGAIN, "seul l'octet urgent en file : recv rend EAGAIN, pas la fin");
    close(c);
    close(a);
    /* FIONREAD s'arrête à la marque (`tcp_inq`). */
    paire(&c, &a);
    send(c, "ab", 2, 0);
    send(c, "c", 1, MSG_OOB);
    attendre_ms(20);
    int avant = -1, apres = -1;
    ioctl(a, FIONREAD, &avant);
    recv(a, b, 16, 0);
    ioctl(a, FIONREAD, &apres);
    verifier(avant == 2 && apres == 0, "FIONREAD : les octets avant la marque (2), puis 0");
    close(c);
    close(a);
}

/* SO_SNDBUF grandit à l'établissement (Linux : 2 626 560 sur lo, une
 * valeur qui dépend du MSS : seule sa croissance est comparée) ; sans
 * lecteur, les envois finissent par EAGAIN, et poll ne dit plus POLLOUT. */
static void sans_lecteur(void)
{
    int c, a;
    paire(&c, &a);
    int sndbuf = option(c, SOL_SOCKET, SO_SNDBUF);
    verifier(sndbuf > 16384, "SO_SNDBUF agrandi a l'etablissement");
    static char b[65536];
    long envois = 0, r;
    while ((r = send(c, b, sizeof b, MSG_DONTWAIT)) > 0)
        envois++;
    verifier(envois > 0 && errno == EAGAIN && (masque(c) & POLLOUT) == 0, "sans lecteur : des envois, puis EAGAIN, poll sans POLLOUT");
    /* SO_LINGER d'une seconde : close attend que tout soit acquitté, en
     * vain (l'autre ne lit pas), une seconde. */
    struct linger lg = { 1, 1 };
    setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int f = close(c);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    verifier(f == 0 && ms >= 900 && ms < 3000, "SO_LINGER 1 s, rien d'acquitte : close attend 1 s");
    close(a);
}

/* Le keepalive sur une connexion vivante : sondée chaque seconde, elle
 * répond, et reste. TCP_INFO : l'état, le RTO, la fenêtre de
 * congestion. */
static void keepalive_et_info(void)
{
    int c, a, un = 1;
    paire(&c, &a);
    setsockopt(c, SOL_SOCKET, SO_KEEPALIVE, &un, sizeof un);
    setsockopt(c, IPPROTO_TCP, TCP_KEEPIDLE, &un, sizeof un);
    setsockopt(c, IPPROTO_TCP, TCP_KEEPINTVL, &un, sizeof un);
    setsockopt(c, IPPROTO_TCP, TCP_KEEPCNT, &un, sizeof un);
    attendre_ms(2500);
    char b[4];
    /* Une sonde par seconde : la connexion n'est pas restée muette. */
    verifier(champ(c, 136) >= 4 && option(c, SOL_SOCKET, SO_ERROR) == 0 && send(c, "k", 1, 0) == 1 && recv(a, b, 4, 0) == 1,
             "keepalive d'une seconde, l'autre repond : des sondes, et la connexion reste");
    struct tcp_info i;
    socklen_t l = sizeof i;
    memset(&i, 0, sizeof i);
    verifier(getsockopt(c, IPPROTO_TCP, TCP_INFO, &i, &l) == 0 && i.tcpi_state == 1 && i.tcpi_rto >= 200000 && i.tcpi_snd_cwnd > 0 &&
             i.tcpi_snd_mss > 0, "TCP_INFO : etablie, RTO de 200 ms au moins, une fenetre de congestion");
    close(c);
    close(a);
}

/* /proc/net/tcp : la ligne de l'écoute (état 0A), le port en hexadécimal. */
static void proc_net_tcp(void)
{
    int port, l = ecoute(&port, 1);
    FILE *f = fopen("/proc/net/tcp", "r");
    char ligne[256], cherche[32];
    snprintf(cherche, sizeof cherche, ":%04X 00000000:0000 0A", port);
    int trouve = 0, entete = 0;
    if (f) {
        if (fgets(ligne, sizeof ligne, f))
            entete = strncmp(ligne, "  sl  local_address rem_address   st tx_queue rx_queue", 54) == 0;
        while (fgets(ligne, sizeof ligne, f))
            trouve |= strstr(ligne, cherche) != NULL;
        fclose(f);
    }
    verifier(entete && trouve, "/proc/net/tcp : l'en-tete, et l'ecoute (etat 0A)");
    /* Une séquence (`seq_lseek`) : SEEK_SET et SEEK_CUR seulement. */
    int fd = open("/proc/net/tcp", O_RDONLY);
    verifier(erreur(lseek(fd, 0, SEEK_END)) == EINVAL && lseek(fd, 5, SEEK_SET) == 5,
             "/proc/net/tcp : lseek SEEK_END, EINVAL (une sequence)");
    close(fd);
    close(l);
}

/* 64 Mio d'un fil à l'autre, par morceaux de tailles variées, la somme
 * vérifiée ; le débit est affiché (il change d'une machine à l'autre). */
#define GROS (64 << 20)
static int gros_fd;

static void *gros_ecrivain(void *arg)
{
    (void)arg;
    static unsigned char b[65536];
    long fait = 0;
    int pas = 1000;
    while (fait < GROS) {
        long n = GROS - fait < pas ? GROS - fait : pas;
        for (long k = 0; k < n; k++)
            b[k] = (unsigned char)((fait + k) * 13 + ((fait + k) >> 12));
        long r = send(gros_fd, b, n, 0);
        if (r <= 0)
            break;
        fait += r;
        pas = pas * 7 % 65536 + 1;
    }
    shutdown(gros_fd, SHUT_WR);
    return NULL;
}

static void debit(void)
{
    int c, a;
    paire(&c, &a);
    gros_fd = c;
    pthread_t f;
    pthread_create(&f, NULL, gros_ecrivain, NULL);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    static unsigned char b[131072];
    long recu = 0, n;
    int bon = 1;
    while ((n = recv(a, b, sizeof b, 0)) > 0) {
        for (long k = 0; bon && k < n; k++)
            bon = b[k] == (unsigned char)((recu + k) * 13 + ((recu + k) >> 12));
        recu += n;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    pthread_join(f, NULL);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    verifier(bon && recu == GROS, "64 Mio d'un fil a l'autre, chaque octet a sa place");
    printf("[linux] tcp : 64 Mio en %ld ms (%ld Mio/s)\n", ms, ms ? 64000 / ms : 0);
    close(c);
    close(a);
}

/* SO_RCVLOWAT (`sock_rcvlowat`, `tcp_epollin_ready`) : poll attend le
 * seuil, et recv aussi. */
static void seuil(void)
{
    int c, a;
    paire(&c, &a);
    int dix = 10;
    setsockopt(a, SOL_SOCKET, SO_RCVLOWAT, &dix, sizeof dix);
    send(c, "12345", 5, 0);
    attendre_ms(20);
    struct pollfd p = { a, POLLIN, 0 };
    int n0 = poll(&p, 1, 0);
    send(c, "67890", 5, 0);
    attendre_ms(20);
    int n1 = poll(&p, 1, 0);
    char b[64];
    long r = recv(a, b, sizeof b, 0);
    verifier(n0 == 0 && n1 == 1 && r == 10, "SO_RCVLOWAT 10 : poll 0 a 5 octets, 1 a 10, recv 10");
    close(c);
    close(a);
}

/* Une connexion fermée d'un côté puis de l'autre, en TIME_WAIT : TCP_INFO
 * dit TCP_CLOSE (7) pour la socket que le programme tient encore. */
static void info_en_time_wait(void)
{
    int c, a;
    paire(&c, &a);
    shutdown(c, SHUT_WR);
    attendre_ms(20);
    close(a);
    attendre_ms(20);
    struct tcp_info i;
    socklen_t li = sizeof i;
    getsockopt(c, IPPROTO_TCP, TCP_INFO, &i, &li);
    verifier(i.tcpi_state == 7, "une connexion en TIME_WAIT, vue de sa socket : TCP_INFO dit TCP_CLOSE (7)");
    /* getpeername et shutdown le voient aussi (`inet_getname`,
     * `inet_shutdown`) : ENOTCONN ; connect, EISCONN ; send, EPIPE. */
    struct sockaddr_in p, x = lo(4);
    socklen_t lp = sizeof p;
    long gp = erreur(getpeername(c, (void *)&p, &lp)), sd = erreur(shutdown(c, SHUT_RDWR)), sr = erreur(shutdown(c, SHUT_RD));
    long cn = erreur(connect(c, (void *)&x, sizeof x)), se = erreur(send(c, "x", 1, MSG_NOSIGNAL));
    verifier(gp == ENOTCONN && sd == ENOTCONN && sr == ENOTCONN && cn == EISCONN && se == EPIPE,
             "en TIME_WAIT : getpeername et shutdown ENOTCONN, connect EISCONN, send EPIPE");
    close(c);
}

/* L'échelle de fenêtre proposée (`tcp_select_initial_window`) : avec
 * SO_RCVBUF fixé, celle de sa moitié, ilog2 - 15 ; sans, celle de
 * `tcp_rmem[2]`, qui dépend de la mémoire de la machine, et au moins celle
 * de SO_RCVBUF. Linux 6.18 : 5 avec 1 Mio demandé (rmem_max vaut 4 Mio), 10
 * sans sur l'hôte (12 Gio) ; nous, 5 aussi, et 8 sans (2 Gio). */
static void echelle(void)
{
    for (int fixe = 0; fixe <= 1; fixe++) {
        int port, l = ecoute(&port, 1);
        int c = socket(AF_INET, SOCK_STREAM, 0);
        int v = 1 << 20;
        if (fixe)
            setsockopt(c, SOL_SOCKET, SO_RCVBUF, &v, sizeof v);
        struct sockaddr_in x = lo(port);
        connect(c, (void *)&x, sizeof x);
        int a = accept(l, NULL, NULL);
        struct tcp_info i;
        socklen_t li = sizeof i;
        getsockopt(c, IPPROTO_TCP, TCP_INFO, &i, &li);
        int bits = 0;
        for (int place = option(c, SOL_SOCKET, SO_RCVBUF) / 2; place > 1; place >>= 1)
            bits++;
        int attendue = bits - 15 < 0 ? 0 : bits - 15 > 14 ? 14 : bits - 15;
        if (fixe)
            verifier((i.tcpi_options & TCPI_OPT_WSCALE) && i.tcpi_rcv_wscale == attendue,
                     "SO_RCVBUF fixe : l'echelle de sa moitie, ilog2 - 15");
        else
            verifier((i.tcpi_options & TCPI_OPT_WSCALE) && i.tcpi_rcv_wscale >= attendue && i.tcpi_rcv_wscale >= 7,
                     "sans SO_RCVBUF : l'echelle de la machine (tcp_rmem[2]), au moins 7");
        close(a);
        close(c);
        close(l);
    }
}

/* Les horodatages sur lo (mesuré sur l'hôte) : TCPI_OPT_TIMESTAMPS, et 12
 * octets de moins à ce qu'on dit pouvoir recevoir (advmss 65 483, sa MTU 65 535
 * reste) ; le MSS lu vaut au plus advmss. TCP_MAXSEG borne le MSS d'un côté
 * et de l'autre (`tcp_mss_clamp` : l'option du SYN). */
static void horodatages(void)
{
    int port, l = ecoute(&port, 1);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in x = lo(port);
    connect(c, (void *)&x, sizeof x);
    int a = accept(l, NULL, NULL);
    struct tcp_info i, j;
    socklen_t li = sizeof i;
    getsockopt(c, IPPROTO_TCP, TCP_INFO, &i, &li);
    getsockopt(a, IPPROTO_TCP, TCP_INFO, &j, &li);
    verifier((i.tcpi_options & TCPI_OPT_TIMESTAMPS) && (j.tcpi_options & TCPI_OPT_TIMESTAMPS), "lo : les horodatages en service, des deux cotes");
    verifier(i.tcpi_advmss == 65483 && j.tcpi_advmss == 65483 && i.tcpi_pmtu == 65535, "lo : advmss 65 483 (12 octets pour l'option), MTU 65 535");
    verifier(option(c, IPPROTO_TCP, TCP_MAXSEG) <= 65483 && option(a, IPPROTO_TCP, TCP_MAXSEG) <= 65483, "lo : TCP_MAXSEG au plus 65 483");
    verifier((i.tcpi_options & TCPI_OPT_SACK) && (j.tcpi_options & TCPI_OPT_SACK), "lo : SACK en service, des deux cotes");
    verifier(i.tcpi_sacked == 0 && i.tcpi_lost == 0 && i.tcpi_retrans == 0 && i.tcpi_reordering == 3, "lo, sans perte : rien de SACKe, ni perdu, ni renvoye ; reordering 3");
    /* De quoi mesurer : un aller-retour, et son plus petit RTT. La suite de
     * `struct tcp_info` (Linux 6.18, 248 octets) n'est pas dans l'en-tête de
     * la glibc : lue à ses décalages. */
    char o;
    verifier(write(c, "x", 1) == 1 && read(a, &o, 1) == 1 && write(a, "y", 1) == 1 && read(c, &o, 1) == 1, "un aller-retour");
    attendre_ms(20);
    unsigned char b[248];
    socklen_t lb = sizeof b;
    getsockopt(c, IPPROTO_TCP, TCP_INFO, b, &lb);
    uint32_t min_rtt, delivered, snd_wnd;
    uint64_t bytes_acked;
    memcpy(&min_rtt, b + 148, 4);
    memcpy(&delivered, b + 192, 4);
    memcpy(&snd_wnd, b + 228, 4);
    memcpy(&bytes_acked, b + 120, 8);
    verifier(lb >= 232 && min_rtt > 0 && min_rtt != ~0u && bytes_acked >= 1 && delivered >= 1 && snd_wnd > 0,
             "TCP_INFO, la suite : min_rtt, bytes_acked, delivered, snd_wnd");
    close(a);
    close(c);
    int v = 1000;
    c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, IPPROTO_TCP, TCP_MAXSEG, &v, sizeof v);
    connect(c, (void *)&x, sizeof x);
    a = accept(l, NULL, NULL);
    verifier(option(c, IPPROTO_TCP, TCP_MAXSEG) == 988 && option(a, IPPROTO_TCP, TCP_MAXSEG) == 988,
             "TCP_MAXSEG 1000 avant connect : annonce dans le SYN ; 988 lu des deux cotes, sans l'option");
    close(a);
    close(c);
    close(l);
}

/* TCP_MAXSEG hors d'une connexion établie (mesuré) : le MSS d'envoi de la
 * socket (`mss_cache`), sauf TCP_MAXSEG lui-même s'il est posé, pour une socket
 * sans connexion (TCP_CLOSE, TCP_LISTEN). En SYN_SENT, 536 moins les
 * horodatages (524), ou TCP_MAXSEG moins eux (988). Une connexion défaite
 * (AF_UNSPEC, ou refusée et vue par `connect` : `tcp_disconnect`) le garde,
 * avec la MTU et advmss (TCP_INFO), mais elle oublie TCP_MAXSEG, même posé
 * après l'établissement (`rx_opt` effacé : la connexion suivante annonce le
 * MSS de sa route), et `rcv_mss` revient à 88. Un SYN reste sans réponse quand la
 * file d'acceptation d'une écoute est pleine. */
static void maxseg_hors_connexion(void)
{
    int port, l = ecoute(&port, 0);
    struct sockaddr_in x = lo(port);
    verifier(option(l, IPPROTO_TCP, TCP_MAXSEG) == 536, "TCP_MAXSEG d'une ecoute : 536");
    int c1 = socket(AF_INET, SOCK_STREAM, 0);
    connect(c1, (void *)&x, sizeof x);
    int mss[2];
    for (int k = 0; k < 2; k++) {
        int c = socket(AF_INET, SOCK_STREAM, 0);
        fcntl(c, F_SETFL, O_NONBLOCK);
        if (k)
            setsockopt(c, IPPROTO_TCP, TCP_MAXSEG, &(int){1000}, sizeof(int));
        connect(c, (void *)&x, sizeof x);
        attendre_ms(50);
        struct tcp_info i;
        socklen_t li = sizeof i;
        getsockopt(c, IPPROTO_TCP, TCP_INFO, &i, &li);
        mss[k] = i.tcpi_state == TCP_SYN_SENT && i.tcpi_rcv_mss == 88 ? option(c, IPPROTO_TCP, TCP_MAXSEG) : -1;
        close(c);
    }
    verifier(mss[0] == 524 && mss[1] == 988, "SYN_SENT : TCP_MAXSEG 524, 988 avec TCP_MAXSEG 1000 ; rcv_mss 88");
    close(c1);
    close(l);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, IPPROTO_TCP, TCP_MAXSEG, &(int){1000}, sizeof(int));
    int refus = erreur(connect(c, (void *)&x, sizeof x));
    verifier(refus == ECONNREFUSED && option(c, IPPROTO_TCP, TCP_MAXSEG) == 988, "refusee : TCP_MAXSEG 1000 oublie, 988 garde");
    close(c);
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&x, sizeof x);
    struct tcp_info i;
    socklen_t li = sizeof i;
    getsockopt(c, IPPROTO_TCP, TCP_INFO, &i, &li);
    verifier(option(c, IPPROTO_TCP, TCP_MAXSEG) == 524 && i.tcpi_snd_mss == 524 && i.tcpi_pmtu == 65535 && i.tcpi_rcv_mss == 88,
             "refusee : TCP_MAXSEG 524 (celui du SYN), MTU 65 535, rcv_mss 88");
    /* Refusée sans que `connect` l'ait vu (non bloquant) : TCP_CLOSE, TCP_MAXSEG
     * posé se montre ; le `connect` suivant dit l'erreur, et l'oublie. */
    c = socket(AF_INET, SOCK_STREAM, 0);
    fcntl(c, F_SETFL, O_NONBLOCK);
    setsockopt(c, IPPROTO_TCP, TCP_MAXSEG, &(int){1000}, sizeof(int));
    connect(c, (void *)&x, sizeof x);
    attendre_ms(50);
    int avant = option(c, IPPROTO_TCP, TCP_MAXSEG);
    refus = erreur(connect(c, (void *)&x, sizeof x));
    verifier(avant == 1000 && refus == ECONNREFUSED && option(c, IPPROTO_TCP, TCP_MAXSEG) == 988,
             "refusee sans attendre : 1000, puis le connect suivant l'oublie : 988");
    close(c);
    l = ecoute(&port, 1);
    x = lo(port);
    c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, IPPROTO_TCP, TCP_MAXSEG, &(int){1000}, sizeof(int));
    connect(c, (void *)&x, sizeof x);
    int a = accept(l, NULL, NULL);
    setsockopt(c, IPPROTO_TCP, TCP_MAXSEG, &(int){2000}, sizeof(int));
    struct sockaddr u = {.sa_family = AF_UNSPEC};
    int r = connect(c, &u, sizeof u);
    getsockopt(c, IPPROTO_TCP, TCP_INFO, &i, &li);
    verifier(r == 0 && option(c, IPPROTO_TCP, TCP_MAXSEG) == 988 && i.tcpi_snd_mss == 988 && i.tcpi_advmss == 988
             && i.tcpi_pmtu == 65535 && i.tcpi_rcv_mss == 88 && i.tcpi_state == TCP_CLOSE,
             "defaite : TCP_MAXSEG 2000 oublie, 988 garde ; advmss 988, MTU 65 535, rcv_mss 88");
    close(a);
    connect(c, (void *)&x, sizeof x);
    a = accept(l, NULL, NULL);
    getsockopt(c, IPPROTO_TCP, TCP_INFO, &i, &li);
    verifier(i.tcpi_advmss == 65483, "defaite puis reconnectee : advmss 65 483, sans TCP_MAXSEG");
    close(a);
    close(c);
    close(l);
}

/* Reprendre le quadruplet d'un TIME_WAIT (`tcp_twsk_unique`) : un `connect`
 * d'une socket liée par `bind` au même port, avec SO_REUSEADDR ici et sur
 * l'ancienne, passe tout de suite (les horodatages protègent la neuve ; sans
 * délai, et sans `tcp_tw_reuse`, pour un port déjà lié) ; d'une socket sans
 * SO_REUSEADDR, `bind` refuse. */
static void reprise_time_wait(void)
{
    int port, l = ecoute(&port, 4), v = 1;
    struct sockaddr_in x = lo(port), moi = lo(0);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, SOL_SOCKET, SO_REUSEADDR, &v, sizeof v);
    bind(c, (void *)&moi, sizeof moi);
    socklen_t lm = sizeof moi;
    getsockname(c, (void *)&moi, &lm);
    connect(c, (void *)&x, sizeof x);
    int a = accept(l, NULL, NULL);
    /* Le client ferme le premier : TIME_WAIT de son côté. */
    close(c);
    attendre_ms(20);
    close(a);
    attendre_ms(20);
    c = socket(AF_INET, SOCK_STREAM, 0);
    verifier(erreur(bind(c, (void *)&moi, sizeof moi)) == EADDRINUSE, "le port d'un TIME_WAIT, sans SO_REUSEADDR : EADDRINUSE");
    close(c);
    c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, SOL_SOCKET, SO_REUSEADDR, &v, sizeof v);
    verifier(bind(c, (void *)&moi, sizeof moi) == 0, "le port d'un TIME_WAIT, avec SO_REUSEADDR : bind passe");
    verifier(connect(c, (void *)&x, sizeof x) == 0, "le meme quadruplet que le TIME_WAIT : connect le reprend, tout de suite");
    a = accept(l, NULL, NULL);
    verifier(a >= 0 && write(c, "x", 1) == 1, "et la connexion neuve marche");
    char o;
    verifier(read(a, &o, 1) == 1 && o == 'x', "et ce qu'elle envoie arrive");
    close(a);
    close(c);
    close(l);
}

/* TCP_CONGESTION (`tcp_set_congestion_control`, mesuré) : le nom sur 16 octets
 * complétés de zéros, ou coupé à la longueur demandée, sans zéro final ; à
 * l'écriture, 15 octets au plus, jusqu'au premier zéro ; un nom inconnu, ENOENT ;
 * sans longueur, EINVAL. Une fille prend le contrôle de son écoute, s'il a été
 * choisi par le programme. Sur l'hôte comme chez nous, cubic par défaut. */
static void lire_controle(int s, char *nom)
{
    socklen_t ln = 16;
    memset(nom, 0, 16);
    getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, nom, &ln);
}

static void congestion(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    char nom[32];
    socklen_t ln = sizeof nom;
    memset(nom, 'x', sizeof nom);
    verifier(getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, nom, &ln) == 0 && ln == 16 && strcmp(nom, "cubic") == 0 && nom[15] == 0 && nom[16] == 'x',
             "TCP_CONGESTION : cubic, sur 16 octets");
    ln = 4;
    memset(nom, 'x', sizeof nom);
    verifier(getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, nom, &ln) == 0 && ln == 4 && memcmp(nom, "cubi", 4) == 0 && nom[4] == 'x',
             "TCP_CONGESTION lu sur 4 octets : cubi, sans zero final");
    verifier(erreur(setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, "nimporte", 8)) == ENOENT, "TCP_CONGESTION : un nom inconnu, ENOENT");
    verifier(erreur(setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, "", 1)) == ENOENT, "TCP_CONGESTION : un nom vide, ENOENT");
    verifier(erreur(setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, "reno", 0)) == EINVAL, "TCP_CONGESTION : sans longueur, EINVAL");
    verifier(erreur(setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, "cubic", 5)) == 0, "TCP_CONGESTION : le meme, 0");
    verifier(erreur(setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, "renoXYZ", 4)) == 0, "TCP_CONGESTION : coupe a sa longueur, reno");
    lire_controle(s, nom);
    verifier(strcmp(nom, "reno") == 0, "TCP_CONGESTION relu : reno");
    verifier(erreur(setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, "cubic\0zz", 8)) == 0, "TCP_CONGESTION : jusqu'au premier zero");
    lire_controle(s, nom);
    verifier(strcmp(nom, "cubic") == 0, "TCP_CONGESTION relu : cubic");
    /* Une écoute en reno : sa fille aussi, le client garde le sien. */
    int port, l = ecoute(&port, 2);
    setsockopt(l, IPPROTO_TCP, TCP_CONGESTION, "reno", 4);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in x = lo(port);
    connect(c, (void *)&x, sizeof x);
    int a = accept(l, NULL, NULL);
    lire_controle(a, nom);
    verifier(strcmp(nom, "reno") == 0, "la fille d'une ecoute en reno : reno");
    lire_controle(c, nom);
    verifier(strcmp(nom, "cubic") == 0, "le client : cubic");
    /* Il change en route. */
    verifier(erreur(setsockopt(c, IPPROTO_TCP, TCP_CONGESTION, "reno", 4)) == 0, "TCP_CONGESTION sur une connexion etablie");
    lire_controle(c, nom);
    verifier(strcmp(nom, "reno") == 0, "relu : reno");
    close(a);
    close(c);
    close(l);
    close(s);
}

/* Le débit calculé (`tcp_update_pacing_rate`, `tcpi_pacing_rate`) : l'infini sur
 * une socket neuve ; dès le premier ACK : MSS × cwnd / SRTT, à 200 % ; et de même
 * pour la fille. Les décalages, comme plus haut. */
static uint64_t debit_de(int s, uint32_t *srtt, uint32_t *cwnd, uint32_t *ssthresh, uint32_t *mss, uint64_t *max)
{
    unsigned char b[248];
    socklen_t lb = sizeof b;
    uint64_t r = 0;
    getsockopt(s, IPPROTO_TCP, TCP_INFO, b, &lb);
    memcpy(&r, b + 104, 8);
    memcpy(max, b + 112, 8);
    memcpy(srtt, b + 68, 4);
    memcpy(ssthresh, b + 76, 4);
    memcpy(cwnd, b + 80, 4);
    memcpy(mss, b + 16, 4);
    return r;
}

/* MSS × cwnd × 200 % / SRTT, dans son intervalle exact : Linux divise par
 * `srtt_us`, le SRTT en huitièmes de µs, que TCP_INFO rend tronqué à la µs
 * (`tcpi_rtt`, srtt_us >> 3) ; le vrai diviseur est donc entre 8 × tcpi_rtt et
 * 8 × tcpi_rtt + 7, et le débit entre les deux quotients (des divisions entières,
 * comme la sienne). Après connect, le SRTT est la première mesure, un nombre
 * entier de µs : la borne haute, tout juste. Après un échange, il est lissé, et
 * la troncature pèse d'autant plus que l'aller-retour est court : jusqu'à 8 %
 * sur lo à 10 µs, 15 % à 5 µs (sous KVM). Une marge en pourcentage autour du
 * SRTT lu ne tiendrait donc pas sur toutes les machines. */
static int debit_attendu(uint64_t debit, uint32_t mss, uint32_t cwnd, uint32_t srtt)
{
    uint64_t k = (uint64_t)mss * 80000 * 200 * cwnd;
    return debit >= k / (8ULL * srtt + 7) && debit <= k / (8ULL * srtt);
}

static void debit_calcule(void)
{
    uint32_t srtt, cwnd, ssthresh, mss;
    uint64_t max;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    uint64_t d = debit_de(s, &srtt, &cwnd, &ssthresh, &mss, &max);
    verifier(d == ~0ULL && max == ~0ULL, "tcpi_pacing_rate d'une socket neuve : ~0");
    /* TCP_INFO sans connexion : les valeurs de départ ; une écoute : presque rien,
     * les filles prêtes et sa file à la place de tcpi_unacked et tcpi_sacked. */
    struct tcp_info i;
    socklen_t li = sizeof i;
    getsockopt(s, IPPROTO_TCP, TCP_INFO, &i, &li);
    verifier(i.tcpi_state == 7 && i.tcpi_rto == 1000000 && i.tcpi_snd_mss == 536 && i.tcpi_rttvar == 250000 && i.tcpi_snd_ssthresh == 0x7fffffff
             && i.tcpi_snd_cwnd == 10 && i.tcpi_reordering == 3 && i.tcpi_rtt == 0, "TCP_INFO d'une socket neuve");
    close(s);
    int port, l = ecoute(&port, 2);
    d = debit_de(l, &srtt, &cwnd, &ssthresh, &mss, &max);
    getsockopt(l, IPPROTO_TCP, TCP_INFO, &i, &li);
    verifier(d == ~0ULL && i.tcpi_state == 10 && i.tcpi_rto == 0 && i.tcpi_unacked == 0 && i.tcpi_sacked == 2 && i.tcpi_snd_cwnd == 10 && i.tcpi_reordering == 3,
             "TCP_INFO d'une ecoute, sans fille : sa file dans tcpi_sacked");
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in x = lo(port);
    connect(c, (void *)&x, sizeof x);
    /* (Le dernier ACK de la poignée de main arrive par lo avant que connect rende,
     * chez Linux comme chez nous.) */
    getsockopt(l, IPPROTO_TCP, TCP_INFO, &i, &li);
    verifier(i.tcpi_unacked == 1 && i.tcpi_sacked == 2, "une fille prete : tcpi_unacked 1");
    int a = accept(l, NULL, NULL);
    d = debit_de(c, &srtt, &cwnd, &ssthresh, &mss, &max);
    verifier(srtt > 0 && cwnd == 10 && max == ~0ULL && debit_attendu(d, mss, cwnd, srtt), "tcpi_pacing_rate apres connect : MSS x cwnd / SRTT, a 200 %");
    d = debit_de(a, &srtt, &cwnd, &ssthresh, &mss, &max);
    verifier(srtt > 0 && cwnd == 10 && debit_attendu(d, mss, cwnd, srtt), "tcpi_pacing_rate de la fille : de meme");
    char o;
    verifier(write(c, "x", 1) == 1 && read(a, &o, 1) == 1 && write(a, "y", 1) == 1 && read(c, &o, 1) == 1, "un aller-retour");
    d = debit_de(c, &srtt, &cwnd, &ssthresh, &mss, &max);
    verifier(srtt > 0 && debit_attendu(d, mss, cwnd, srtt), "tcpi_pacing_rate apres un ACK de donnees : de meme");
    close(a);
    close(c);
    close(l);
}

/* SO_SNDBUF ne grandit que pour un programme qui attend de la place
 * (`tcp_check_space`, SOCK_NOSPACE) : des envois qui tiennent ne le changent
 * pas, même lus et acquittés ; remplir le tampon, puis tout lire, oui. Avec un
 * petit MSS, pour que le tampon ait de la marge sous `tcp_wmem[2]`. */
static void sndbuf_seulement_si_plein(void)
{
    int port, l = ecoute(&port, 1), v = 1000;
    int c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, IPPROTO_TCP, TCP_MAXSEG, &v, sizeof v);
    struct sockaddr_in x = lo(port);
    connect(c, (void *)&x, sizeof x);
    int a = accept(l, NULL, NULL);
    close(l);
    int depart = option(c, SOL_SOCKET, SO_SNDBUF);
    static char b[1 << 20];
    int ok = 1;
    for (int i = 0; i < 64; i++)
        ok &= write(c, b, 100) == 100 && read(a, b, 100) == 100;
    attendre_ms(20);
    verifier(ok && option(c, SOL_SOCKET, SO_SNDBUF) == depart, "SO_SNDBUF inchange par des envois qui tiennent");
    /* Rempli puis vidé, il grandit au premier tour, chez nous comme sous Linux, sauf quand
     * Linux tient la mémoire des sockets pour « sous pression » (`tcp_should_expand_sndbuf` :
     * `tcp_under_memory_pressure`) : une récupération de pages difficile (moins de 40 % des
     * pages examinées rendues) l'y met pour une seconde (`vmpressure` :
     * `mem_cgroup_set_socket_pressure`, sur le memcg du programme ou l'un de ses parents), ce
     * qui arrive sur WSL quand la machine est chargée. D'autres tours donc, jusqu'à ce qu'il
     * grandisse, 1 500 au plus (plus de 30 s : chacun attend 20 ms) ; le voir grandir une
     * fois suffit. */
    long total, r;
    int apres, tours = 0, plein = 0;
    do {
        total = 0;
        while ((r = send(c, b, sizeof b, MSG_DONTWAIT)) > 0)
            total += r;
        if (tours++ == 0)
            plein = total > 0 && errno == EAGAIN;
        while (total > 0 && (r = read(a, b, sizeof b)) > 0)
            total -= r;
        attendre_ms(20);
        apres = option(c, SOL_SOCKET, SO_SNDBUF);
    } while (total == 0 && apres <= depart && tours < 1500);
    verifier(plein, "le tampon plein : EAGAIN");
    printf("[linux] tcp : SO_SNDBUF %d, puis %d une fois plein (%d tour%s)\n", depart, apres, tours,
           tours > 1 ? "s" : "");
    verifier(total == 0 && apres > depart, "le programme a attendu de la place : SO_SNDBUF grandit");
    close(a);
    close(c);
}

/* La réception qui s'ajuste : la fenêtre du SYN (`tcp_select_initial_window`), vue
 * de l'autre côté : 65 495 (65 536 arrondis au MSS annoncé), 65 483 pour la fille ;
 * SO_RCVBUF qui suit le débit d'un programme qui lit, `tcpi_rcv_ssthresh` et
 * `tcpi_rcv_space` qui grandissent ; pas avec SO_RCVBUF fixé. */
static uint32_t champ(int s, int decalage)
{
    unsigned char b[248];
    socklen_t lb = sizeof b;
    uint32_t v = 0;
    getsockopt(s, IPPROTO_TCP, TCP_INFO, b, &lb);
    memcpy(&v, b + decalage, 4);
    return v;
}

#define TCPI_RCV_SSTHRESH 64
#define TCPI_RTT 68
#define TCPI_TOTAL_RETRANS 100
#define TCPI_RCV_SPACE 96
#define TCPI_SND_WND 228
#define TCPI_RCV_WND 232
#define TCPI_RCV_MSS 20
#define TCPI_SEGS_OUT 136
#define TCPI_SEGS_IN 140
#define TCPI_DATA_SEGS_IN 152
#define TCPI_DATA_SEGS_OUT 156

static void *lire_tout(void *p)
{
    int a = *(int *)p;
    static char b[1 << 20];
    while (read(a, b, sizeof b) > 0)
        ;
    return NULL;
}

/* `mio` Mio écrits par `c`, lus par un fil sur `a` (lire_tout), puis la fin d'écriture ;
 * rend 1 si tout est parti. */
static int transferer(int c, int *a, int mio)
{
    pthread_t t;
    pthread_create(&t, NULL, lire_tout, a);
    static char b[1 << 20];
    int ok = 1;
    for (int i = 0; i < mio; i++)
        ok &= write(c, b, sizeof b) == sizeof b;
    shutdown(c, SHUT_WR);
    pthread_join(t, NULL);
    return ok;
}

static void reception_qui_s_ajuste(void)
{
    int port, l = ecoute(&port, 2);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in x = lo(port);
    connect(c, (void *)&x, sizeof x);
    int a = accept(l, NULL, NULL);
    verifier(champ(c, TCPI_SND_WND) == 65483, "lo : le SYN-ACK annonce 65 483");
    verifier(champ(a, TCPI_SND_WND) == 65536, "lo : le premier ACK du client annonce 65 536");
    verifier(champ(c, TCPI_RCV_SSTHRESH) == 65495 && champ(a, TCPI_RCV_SSTHRESH) == 65483, "lo : tcpi_rcv_ssthresh 65 495, et 65 483 pour la fille");
    verifier(champ(c, TCPI_RCV_SPACE) == 65495 && champ(a, TCPI_RCV_SPACE) == 65483, "lo : tcpi_rcv_space de meme");
    int rcvbuf = option(a, SOL_SOCKET, SO_RCVBUF), ss = champ(a, TCPI_RCV_SSTHRESH), esp = champ(a, TCPI_RCV_SPACE);
    int ok = transferer(c, &a, 64);
    verifier(ok && option(a, SOL_SOCKET, SO_RCVBUF) > rcvbuf, "64 Mio lus : SO_RCVBUF a grandi");
    verifier((int)champ(a, TCPI_RCV_SPACE) > esp, "tcpi_rcv_space a grandi");
    /* `rcv_ssthresh` grandit avec les segments reçus (`tcp_grow_window`), chez nous comme sous
     * Linux, sauf quand Linux tient la mémoire des sockets pour « sous pression »
     * (`tcp_under_memory_pressure`, comme pour SO_SNDBUF dans sndbuf_seulement_si_plein) : il
     * ne grandit plus, et redescend vers 4 MSS (`tcp_adjust_rcv_ssthresh`). `rcv_space` et
     * SO_RCVBUF suivent ce que le programme lit, pression ou pas. D'autres transferts donc, sur
     * une connexion neuve, jusqu'à le voir grandir, 300 au plus (plus de 10 s sous Linux) ; le
     * voir grandir une fois suffit. */
    int tours = 1;
    while ((int)champ(a, TCPI_RCV_SSTHRESH) <= ss && tours < 300) {
        close(a);
        close(c);
        c = socket(AF_INET, SOCK_STREAM, 0);
        connect(c, (void *)&x, sizeof x);
        a = accept(l, NULL, NULL);
        ss = champ(a, TCPI_RCV_SSTHRESH);
        ok &= transferer(c, &a, 64);
        tours++;
    }
    printf("[linux] tcp : tcpi_rcv_ssthresh %d, puis %u (%d tour%s)\n", ss, champ(a, TCPI_RCV_SSTHRESH), tours,
           tours > 1 ? "s" : "");
    verifier(ok && (int)champ(a, TCPI_RCV_SSTHRESH) > ss, "tcpi_rcv_ssthresh a grandi");
    close(a);
    close(c);
    /* SO_RCVBUF fixé (sur l'écoute, avant l'accept) : il ne bouge pas. */
    int v = 65536;
    setsockopt(l, SOL_SOCKET, SO_RCVBUF, &v, sizeof v);
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&x, sizeof x);
    a = accept(l, NULL, NULL);
    rcvbuf = option(a, SOL_SOCKET, SO_RCVBUF);
    ok &= transferer(c, &a, 16);
    verifier(ok && rcvbuf == 131072 && option(a, SOL_SOCKET, SO_RCVBUF) == rcvbuf, "SO_RCVBUF fixe : il ne bouge pas");
    close(a);
    close(c);
    close(l);
}

/* TCP_WINDOW_CLAMP (`tcp_set_window_clamp`, mesuré) : 0 sur une socket neuve, écrit
 * tel quel, au moins 1152 ; 0 refusé hors de TCP_CLOSE ; hérité par une fille, et la
 * fenêtre de son SYN-ACK le suit. */
static void window_clamp(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    verifier(option(s, IPPROTO_TCP, TCP_WINDOW_CLAMP) == 0, "TCP_WINDOW_CLAMP d'une socket neuve : 0");
    int v = 100;
    verifier(setsockopt(s, IPPROTO_TCP, TCP_WINDOW_CLAMP, &v, sizeof v) == 0 && option(s, IPPROTO_TCP, TCP_WINDOW_CLAMP) == 1152, "TCP_WINDOW_CLAMP 100 : 1152");
    v = -5;
    verifier(setsockopt(s, IPPROTO_TCP, TCP_WINDOW_CLAMP, &v, sizeof v) == 0 && option(s, IPPROTO_TCP, TCP_WINDOW_CLAMP) == 1152, "TCP_WINDOW_CLAMP negatif : 1152");
    v = 0;
    verifier(setsockopt(s, IPPROTO_TCP, TCP_WINDOW_CLAMP, &v, sizeof v) == 0 && option(s, IPPROTO_TCP, TCP_WINDOW_CLAMP) == 0, "TCP_WINDOW_CLAMP 0 d'une socket fermee : 0");
    close(s);
    int port, l = ecoute(&port, 2);
    v = 0;
    verifier(erreur(setsockopt(l, IPPROTO_TCP, TCP_WINDOW_CLAMP, &v, sizeof v)) == EINVAL, "TCP_WINDOW_CLAMP 0 d'une ecoute : EINVAL");
    v = 20000;
    setsockopt(l, IPPROTO_TCP, TCP_WINDOW_CLAMP, &v, sizeof v);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in x = lo(port);
    connect(c, (void *)&x, sizeof x);
    int a = accept(l, NULL, NULL);
    verifier(option(a, IPPROTO_TCP, TCP_WINDOW_CLAMP) == 20000, "la fille de l'ecoute : TCP_WINDOW_CLAMP 20 000");
    verifier(champ(c, TCPI_SND_WND) == 20000, "son SYN-ACK annonce 20 000");
    v = 0;
    verifier(erreur(setsockopt(a, IPPROTO_TCP, TCP_WINDOW_CLAMP, &v, sizeof v)) == EINVAL, "TCP_WINDOW_CLAMP 0 d'une connexion : EINVAL");
    close(a);
    close(c);
    close(l);
}

/* SO_RCVLOWAT de TCP (`tcp_set_rcvlowat`) : au plus la moitié de `tcp_rmem[2]`, et
 * SO_RCVBUF grandit pour le tenir ; 0 vaut 1 ; négatif : le plafond. */
static void rcvlowat(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int v = 0;
    setsockopt(s, SOL_SOCKET, SO_RCVLOWAT, &v, sizeof v);
    verifier(option(s, SOL_SOCKET, SO_RCVLOWAT) == 1, "SO_RCVLOWAT 0 : 1");
    int rcvbuf = option(s, SOL_SOCKET, SO_RCVBUF);
    v = 200000;
    setsockopt(s, SOL_SOCKET, SO_RCVLOWAT, &v, sizeof v);
    verifier(option(s, SOL_SOCKET, SO_RCVLOWAT) == 200000 && option(s, SOL_SOCKET, SO_RCVBUF) >= 400000 && rcvbuf < 400000, "SO_RCVLOWAT 200 000 : SO_RCVBUF grandit pour le tenir");
    v = -1;
    setsockopt(s, SOL_SOCKET, SO_RCVLOWAT, &v, sizeof v);
    verifier(option(s, SOL_SOCKET, SO_RCVLOWAT) > 200000, "SO_RCVLOWAT negatif : la moitie de tcp_rmem[2]");
    close(s);
}

/* TCP_DEFER_ACCEPT (`tcp_check_req`, `syn_ack_recalc`, mesuré) : relu arrondi à ses
 * périodes de SYN-ACK ; un client qui se connecte sans rien envoyer n'est pas accepté
 * avant ses données ; muet, à la fin de la période : 1 s pour 1, avec un SYN-ACK renvoyé ; 3 s
 * pour 2, avec un SYN-ACK renvoyé, à 3 s. */
static void defer_accept(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    const int demande[][2] = { {0, 0}, {1, 1}, {2, 3}, {3, 3}, {5, 7}, {10, 15}, {100, 127}, {1000, 1087} };
    int ok = 1;
    for (size_t i = 0; i < sizeof demande / sizeof demande[0]; i++) {
        setsockopt(s, IPPROTO_TCP, TCP_DEFER_ACCEPT, &demande[i][0], sizeof(int));
        ok &= option(s, IPPROTO_TCP, TCP_DEFER_ACCEPT) == demande[i][1];
    }
    verifier(ok, "TCP_DEFER_ACCEPT relu : 1, 3, 3, 7, 15, 127, 1087");
    close(s);
    /* Les premières données le font accepter. */
    int port, l = ecoute(&port, 2);
    int v = 1;
    setsockopt(l, IPPROTO_TCP, TCP_DEFER_ACCEPT, &v, sizeof v);
    struct sockaddr_in x = lo(port);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&x, sizeof x);
    attendre_ms(100);
    struct pollfd p = { l, POLLIN, 0 };
    int r0 = poll(&p, 1, 0);
    verifier(write(c, "a", 1) == 1, "TCP_DEFER_ACCEPT 1 : le client ecrit");
    int r1 = poll(&p, 1, 500);
    int a = accept(l, NULL, NULL);
    char o;
    verifier(r0 == 0 && r1 == 1 && read(a, &o, 1) == 1 && o == 'a', "TCP_DEFER_ACCEPT 1 : pas pret sans donnees, pret des qu'elles arrivent");
    close(a);
    close(c);
    /* Un client muet : à la fin de la période, et le temps qu'elle dure. */
    for (int defer = 1; defer <= 2; defer++) {
        setsockopt(l, IPPROTO_TCP, TCP_DEFER_ACCEPT, &defer, sizeof defer);
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        c = socket(AF_INET, SOCK_STREAM, 0);
        connect(c, (void *)&x, sizeof x);
        int pret = poll(&p, 1, 6000);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        a = accept(l, NULL, NULL);
        struct tcp_info i;
        socklen_t li = sizeof i;
        getsockopt(a, IPPROTO_TCP, TCP_INFO, &i, &li);
        long attendu = defer == 1 ? 1000 : 3000;
        verifier(pret == 1 && ms >= attendu - 100 && ms < attendu + 500 && i.tcpi_total_retrans == 1, defer == 1 ? "TCP_DEFER_ACCEPT 1, client muet : pret a 1 s, un SYN-ACK renvoye" : "TCP_DEFER_ACCEPT 2, client muet : pret a 3 s, un SYN-ACK renvoye");
        /* Les RTO de la demande (`tcp_create_openreq_child`) : autant que d'échéances, un
         * épisode, et son temps, 1 s ou 3 s. */
        uint32_t rtos = champ(a, 240), temps = champ(a, 244);
        verifier((rtos & 0xFFFF) == (uint32_t)defer && (rtos >> 16) == 1 && temps + 100 >= (uint32_t)attendu && temps < (uint32_t)attendu + 500,
                 "la fille : ses RTO, un episode, et son temps");
        close(a);
        close(c);
    }
    close(l);
}

static uint64_t champ64(int s, int decalage)
{
    unsigned char b[280];
    socklen_t l = sizeof b;
    uint64_t v = 0;
    if (getsockopt(s, IPPROTO_TCP, TCP_INFO, b, &l) == 0 && l >= (socklen_t)decalage + 8)
        memcpy(&v, b + decalage, 8);
    return v;
}

/* Les décalages de `struct tcp_info` (Linux 6.18, 280 octets), qui ne sont pas dans l'en-tête
 * de la glibc. */
enum { BYTES_ACKED = 120, BYTES_RECEIVED = 128, SEGS_OUT = 136, SEGS_IN = 140, NOTSENT = 144, DATA_SEGS_IN = 152, DATA_SEGS_OUT = 156,
       DELIVERY_RATE = 160, BUSY = 168, RWND_LIMITED = 176, DELIVERED = 192, BYTES_SENT = 200, BYTES_RETRANS = 208, OOOPACK = 224,
       TOTAL_RTO = 240, RTO_TIME = 244 };

/* Le bit de `tcpi_delivery_rate_app_limited`, et les deux mots de 16 bits. */
static unsigned app_limite(int s)
{
    unsigned char b[8];
    socklen_t l = sizeof b;
    getsockopt(s, IPPROTO_TCP, TCP_INFO, b, &l);
    return b[7] & 1;
}

/* Attend que tout ce qu'a envoyé `s` soit acquitté. */
static void attendre_acquittement(int s)
{
    for (int k = 0; k < 100 && champ(s, 24) != 0; k++)
        attendre_ms(5);
}

/* TCP_INFO, jusqu'au bout (`tcp_get_info`) : les compteurs d'une conversation, comptés
 * exactement ; le débit livré ; les chronomètres. */
static void info_complete(void)
{
    unsigned char t[512];
    socklen_t lt = sizeof t;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    verifier(getsockopt(s, IPPROTO_TCP, TCP_INFO, t, &lt) == 0 && lt == 280, "TCP_INFO : 280 octets");
    verifier(app_limite(s) == 1 && champ64(s, DELIVERY_RATE) == 0, "TCP_INFO d'une socket neuve : pas de debit, limite par le programme");
    close(s);
    int port, l = ecoute(&port, 2);
    verifier(app_limite(l) == 0, "TCP_INFO d'une ecoute : pas limite");
    struct sockaddr_in x = lo(port);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    int v = 1;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &v, sizeof v);
    connect(c, (void *)&x, sizeof x);
    int a = accept(l, NULL, NULL);
    setsockopt(a, IPPROTO_TCP, TCP_NODELAY, &v, sizeof v);
    /* La poignée de main : le SYN et l'ACK du client ; le SYN et l'ACK vus par la fille, dont
     * le SYN-ACK n'est pas compté (il part de la demande). */
    verifier(champ(c, SEGS_OUT) == 2 && champ(c, SEGS_IN) == 1, "le client : 2 segments envoyes, 1 recu");
    verifier(champ(a, SEGS_OUT) == 0 && champ(a, SEGS_IN) == 2, "la fille : 0 envoye, 2 recus");
    verifier(champ(c, DELIVERED) == 1 && champ(a, DELIVERED) == 1, "le SYN et le SYN-ACK : livres");
    verifier(champ64(c, BYTES_ACKED) == 1 && champ64(a, BYTES_ACKED) == 0, "tcpi_bytes_acked : le SYN compte pour le client");
    /* Le SYN n'a pas de `delivered_mstamp`, compté dans `packets_out` avant de partir. */
    verifier(champ64(c, DELIVERY_RATE) == 0 && app_limite(c) == 1 && champ64(a, DELIVERY_RATE) == 0 && app_limite(a) == 1,
             "la poignee de main : pas encore de debit");
    static char o[4096];
    verifier(write(c, o, 1000) == 1000 && read(a, o, 1000) == 1000, "1000 octets");
    attendre_acquittement(c);
    verifier(champ(c, SEGS_OUT) == 3 && champ(c, DATA_SEGS_OUT) == 1 && champ64(c, BYTES_SENT) == 1000 && champ64(c, BYTES_ACKED) == 1001,
             "le client : 3 segments envoyes, dont 1 de donnees, 1000 octets, 1001 acquittes");
    verifier(champ(c, SEGS_IN) == 2 && champ(a, SEGS_IN) == 3 && champ(a, DATA_SEGS_IN) == 1 && champ64(a, BYTES_RECEIVED) == 1000,
             "la fille : 3 recus, dont 1 de donnees, 1000 octets");
    verifier(champ(c, DELIVERED) == 2, "tcpi_delivered : 2");
    verifier(champ64(c, DELIVERY_RATE) > 0, "le client : un debit, celui de ce segment");
    verifier(write(a, o, 500) == 500 && read(c, o, 500) == 500, "500 octets dans l'autre sens");
    attendre_acquittement(a);
    verifier(champ(a, DATA_SEGS_OUT) == 1 && champ64(a, BYTES_SENT) == 500 && champ64(c, BYTES_RECEIVED) == 500 && champ64(a, BYTES_ACKED) == 500,
             "dans l'autre sens : 1 segment de donnees, 500 octets");
    verifier(champ(c, NOTSENT) == 0, "tcpi_notsent_bytes : 0");
    setsockopt(c, IPPROTO_TCP, TCP_CORK, &v, sizeof v);
    verifier(write(c, o, 10) == 10 && champ(c, NOTSENT) == 10, "TCP_CORK : 10 octets retenus, dans tcpi_notsent_bytes");
    int zero = 0;
    setsockopt(c, IPPROTO_TCP, TCP_CORK, &zero, sizeof zero);
    verifier(champ(c, NOTSENT) == 0 && read(a, o, 10) == 10, "et ils partent");
    verifier(champ64(c, BYTES_RETRANS) == 0 && champ(c, OOOPACK) == 0 && champ(a, OOOPACK) == 0 && (champ(c, TOTAL_RTO) >> 16) == 0 && champ(c, RTO_TIME) == 0,
             "rien de renvoye, ni de hors d'ordre, ni de RTO");
    /* Le FIN compte dans tcpi_bytes_received (`tcp_rcv_nxt_update`). */
    uint64_t recus = champ64(a, BYTES_RECEIVED);
    shutdown(c, SHUT_WR);
    verifier(read(a, o, 1) == 0 && champ64(a, BYTES_RECEIVED) == recus + 1, "le FIN : un octet de plus recu");
    close(a);
    close(c);
    /* Sans lecteur : la fenêtre de l'autre borne, et le temps passe à son compte. */
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&x, sizeof x);
    a = accept(l, NULL, NULL);
    fcntl(c, F_SETFL, O_NONBLOCK);
    static char gros[1 << 20];
    while (write(c, gros, sizeof gros) > 0)
        ;
    attendre_ms(60);
    while (write(c, gros, sizeof gros) > 0)
        ;
    verifier(champ64(c, BUSY) > 0 && champ64(c, RWND_LIMITED) > 0, "sans lecteur : occupe, limite par la fenetre de l'autre");
    verifier(champ(c, NOTSENT) > 0, "des octets qui attendent de partir");
    int lu = 0;
    fcntl(a, F_SETFL, O_NONBLOCK);
    for (int k = 0; k < 1000; k++) {
        long n = read(a, gros, sizeof gros);
        if (n > 0) {
            lu += n;
            k = 0;
        } else {
            attendre_ms(5);
        }
        if (champ(c, NOTSENT) == 0 && champ(c, 24) == 0 && n <= 0)
            break;
    }
    verifier(lu > 0 && champ64(c, DELIVERY_RATE) > 0, "le debit livre d'un gros envoi");
    uint64_t occupe = champ64(c, BUSY);
    attendre_ms(30);
    verifier(champ64(c, BUSY) == occupe && occupe > 0, "tout acquitte : plus occupe, le temps reste");
    close(a);
    close(c);
    close(l);
}

/* /proc/sys/net : les réglages que suit notre TCP, lisibles par tous, avec les valeurs d'un
 * Linux 6.18 ; ceux qui dépendent de la mémoire, en forme. Écrire demande root : EACCES.
 * (tcp_mem n'existe que dans l'espace réseau initial : absent d'un conteneur.) */
static int reglage(const char *nom, char *o, size_t n)
{
    char c[128];
    snprintf(c, sizeof c, "/proc/sys/net/%s", nom);
    int f = open(c, O_RDONLY);
    if (f < 0)
        return -1;
    long r = read(f, o, n - 1);
    close(f);
    o[r < 0 ? 0 : r] = 0;
    return r;
}

static void reglages(void)
{
    static const struct { const char *nom, *valeur; } connus[] = {
        {"ipv4/tcp_timestamps", "1\n"}, {"ipv4/tcp_sack", "1\n"}, {"ipv4/tcp_dsack", "1\n"}, {"ipv4/tcp_window_scaling", "1\n"},
        {"ipv4/tcp_congestion_control", "cubic\n"}, {"ipv4/tcp_available_congestion_control", "reno cubic\n"},
        {"ipv4/tcp_allowed_congestion_control", "reno cubic\n"}, {"ipv4/tcp_fin_timeout", "60\n"}, {"ipv4/tcp_keepalive_time", "7200\n"},
        {"ipv4/tcp_keepalive_intvl", "75\n"}, {"ipv4/tcp_keepalive_probes", "9\n"}, {"ipv4/tcp_syn_retries", "6\n"}, {"ipv4/tcp_synack_retries", "5\n"}, {"ipv4/tcp_syncookies", "1\n"},
        {"ipv4/tcp_retries2", "15\n"}, {"ipv4/tcp_orphan_retries", "0\n"}, {"ipv4/tcp_tw_reuse", "2\n"}, {"ipv4/tcp_recovery", "1\n"},
        {"ipv4/tcp_early_retrans", "3\n"}, {"ipv4/tcp_frto", "2\n"}, {"ipv4/tcp_moderate_rcvbuf", "1\n"}, {"ipv4/tcp_autocorking", "1\n"},
        {"ipv4/tcp_comp_sack_nr", "44\n"}, {"ipv4/tcp_comp_sack_delay_ns", "1000000\n"}, {"ipv4/tcp_comp_sack_slack_ns", "100000\n"},
        {"ipv4/tcp_min_rtt_wlen", "300\n"}, {"ipv4/tcp_reordering", "3\n"}, {"ipv4/tcp_max_reordering", "300\n"},
        {"ipv4/tcp_limit_output_bytes", "4194304\n"}, {"ipv4/tcp_app_win", "31\n"}, {"ipv4/tcp_pingpong_thresh", "1\n"}, {"ipv4/tcp_mtu_probing", "0\n"},
        {"ipv4/tcp_slow_start_after_idle", "1\n"}, {"ipv4/tcp_pacing_ss_ratio", "200\n"}, {"ipv4/tcp_pacing_ca_ratio", "120\n"},
        {"ipv4/ip_no_pmtu_disc", "0\n"}, {"ipv4/ip_local_port_range", "32768\t60999\n"}, {"ipv4/ip_default_ttl", "64\n"},
        {"ipv4/ipfrag_high_thresh", "4194304\n"}, {"ipv4/ipfrag_time", "30\n"}, {"ipv4/ipfrag_max_dist", "64\n"},
        {"ipv4/route/mtu_expires", "600\n"}, {"ipv4/route/min_pmtu", "552\n"},
        {"core/somaxconn", "4096\n"}, {"core/rmem_max", "4194304\n"}, {"core/wmem_max", "4194304\n"}, {"core/rmem_default", "212992\n"}, {"core/wmem_default", "212992\n"},
    };
    char o[128];
    int ok = 1;
    for (size_t i = 0; i < sizeof connus / sizeof connus[0]; i++) {
        if (reglage(connus[i].nom, o, sizeof o) < 0 || strcmp(o, connus[i].valeur) != 0) {
            printf("[linux] tcp : %s : %s", connus[i].nom, o);
            ok = 0;
        }
    }
    verifier(ok, "/proc/sys/net : les valeurs d'un Linux 6.18");
    long a, b, c;
    verifier(reglage("ipv4/tcp_rmem", o, sizeof o) > 0 && sscanf(o, "%ld\t%ld\t%ld", &a, &b, &c) == 3 && a == 4096 && b == 131072 && c >= 131072,
             "/proc/sys/net/ipv4/tcp_rmem : 4096, 131072, et d'apres la memoire");
    verifier(reglage("ipv4/tcp_wmem", o, sizeof o) > 0 && sscanf(o, "%ld\t%ld\t%ld", &a, &b, &c) == 3 && a == 4096 && b == 16384 && c >= 65536,
             "/proc/sys/net/ipv4/tcp_wmem : 4096, 16384, et d'apres la memoire");
    /* Absent dans un conteneur : un réglage de l'espace réseau initial ; notre noyau, lui, l'est. */
    int absent = reglage("ipv4/tcp_mem", o, sizeof o) < 0;
    struct utsname u;
    uname(&u);
    verifier((absent && !strstr(u.release, "claude-os")) || (!absent && sscanf(o, "%ld\t%ld\t%ld", &a, &b, &c) == 3 && a < b && b < c),
             "/proc/sys/net/ipv4/tcp_mem : trois seuils croissants, en pages");
    verifier(open("/proc/sys/net/ipv4/tcp_sack", O_WRONLY) < 0 && errno == EACCES, "/proc/sys/net : ecrire demande root : EACCES");
    struct stat st;
    verifier(stat("/proc/sys/net/ipv4/tcp_sack", &st) == 0 && st.st_mode == (S_IFREG | 0644) && stat("/proc/sys/net/ipv4/tcp_available_congestion_control", &st) == 0
             && st.st_mode == (S_IFREG | 0444), "/proc/sys/net : les droits, 0644, et 0444");
}

/* Une écoute sur un port donné, SO_REUSEADDR ou non : -1 si le port est pris. */
static int ecoute_sur(int port, int partage)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = lo(port);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &partage, sizeof partage);
    if (bind(s, (void *)&a, sizeof a) < 0 || listen(s, 4) < 0) {
        close(s);
        return -1;
    }
    return s;
}

/* Une connexion établie sur l'écoute `l` : le client, la fille. */
static void paire_sur(int l, int port, int *c, int *f)
{
    struct sockaddr_in x = lo(port);
    *c = socket(AF_INET, SOCK_STREAM, 0);
    connect(*c, (void *)&x, sizeof x);
    *f = accept(l, 0, 0);
}

/* SO_LINGER 0 : la fermeture envoie un RST. */
static void couper(int s)
{
    struct linger g = { 1, 0 };
    setsockopt(s, SOL_SOCKET, SO_LINGER, &g, sizeof g);
    close(s);
}

static int etat_de(int s)
{
    struct tcp_info i;
    socklen_t n = sizeof i;
    getsockopt(s, IPPROTO_TCP, TCP_INFO, &i, &n);
    return i.tcpi_state;
}

/* La ligne de /proc/net/tcp de la socket `s` (son inode ; pas son port, qu'une entrée de TIME_WAIT
 * d'un essai d'avant peut avoir aussi, vers un autre port) : l'état, et ses files (`tx_queue` :
 * write_seq - snd_una ; `rx_queue` : rcv_nxt - copied_seq). 0 : absente. */
static int files_proc(int s, unsigned *etat, unsigned *tx, unsigned *rx)
{
    char ligne[256];
    struct stat st;
    unsigned long inode;
    FILE *f = fopen("/proc/net/tcp", "r");
    int trouve = 0;
    fstat(s, &st);
    while (f && !trouve && fgets(ligne, sizeof ligne, f))
        trouve = sscanf(ligne, "%*d: %*x:%*x %*x:%*x %x %x:%x %*x:%*x %*x %*u %*d %lu", etat, tx, rx, &inode) == 4 && inode == st.st_ino;
    if (f)
        fclose(f);
    return trouve;
}

static int ioctl_de(int s, unsigned long requete)
{
    int v = -1;
    ioctl(s, requete, &v);
    return v;
}

/* Les files d'une connexion finie, comptées comme Linux par numéros : `write_seq` reste quand
 * les files sont jetées (un RST), et le chronomètre qui court encore, s'il y avait de quoi
 * envoyer (`tcp_write_queue_purge` l'arrête avant de vider, seulement vides). Une poignée de
 * main qui échoue compte son SYN dans SIOCOUTQ. Et /proc/net/tcp : le SYN dans `tx_queue`, le
 * FIN dans `rx_queue` tant qu'aucune lecture ne l'a passé. */
static void files_d_une_connexion_finie(void)
{
    struct sockaddr_in f = lo(port_ferme());
    int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(c, (void *)&f, sizeof f);
    attendre_ms(20);
    verifier(ioctl_de(c, SIOCOUTQ) == 1 && ioctl_de(c, SIOCOUTQNSD) == 0 && champ(c, NOTSENT) == 0,
             "refusee : SIOCOUTQ 1 (le SYN), SIOCOUTQNSD 0, notsent 0");
    close(c);
    /* L'autre ne lit pas, sa fenêtre se ferme : tout reste en file, la fenêtre de l'autre
     * chronométrée ; puis son RST. */
    int petit = 4096, port;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in x = lo(0);
    setsockopt(l, SOL_SOCKET, SO_RCVBUF, &petit, sizeof petit);
    bind(l, (void *)&x, sizeof x);
    listen(l, 4);
    port = port_de(l);
    x = lo(port);
    c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(c, (void *)&x, sizeof x);
    attendre_ms(20);
    int a = accept(l, NULL, NULL);
    static char t[1 << 16];
    while (write(c, t, sizeof t) > 0)
        ;
    attendre_ms(300);
    int q = ioctl_de(c, SIOCOUTQ), nsd = ioctl_de(c, SIOCOUTQNSD);
    uint32_t ns = champ(c, NOTSENT);
    int ok = q > 0 && champ64(c, RWND_LIMITED) > 0;
    couper(a);
    attendre_ms(20);
    uint64_t occupe = champ64(c, BUSY), fenetre = champ64(c, RWND_LIMITED);
    attendre_ms(300);
    uint64_t occupe2 = champ64(c, BUSY), fenetre2 = champ64(c, RWND_LIMITED);
    verifier(ok && etat_de(c) == TCP_CLOSE && ioctl_de(c, SIOCOUTQ) == q && ioctl_de(c, SIOCOUTQNSD) == nsd && champ(c, NOTSENT) == ns,
             "coupee par un RST, ses donnees en file : SIOCOUTQ, SIOCOUTQNSD et notsent restent");
    verifier(occupe2 >= occupe + 250000 && fenetre2 >= fenetre + 250000,
             "coupee par un RST, ses donnees en file : le chronometre court encore");
    close(c);
    close(l);
    /* /proc/net/tcp : en SYN_SENT (face à une écoute pleine), le SYN ; trois octets et le FIN
     * reçus, quatre ; lus, plus rien : la lecture des trois octets passe le FIN, que Linux a
     * fondu dans leur segment (`tcp_try_coalesce`). */
    l = ecoute(&port, 0);
    x = lo(port);
    int d = socket(AF_INET, SOCK_STREAM, 0);
    connect(d, (void *)&x, sizeof x);
    c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(c, (void *)&x, sizeof x);
    attendre_ms(20);
    unsigned etat = 0, tx = 9, rx = 9;
    verifier(files_proc(c, &etat, &tx, &rx) && etat == TCP_SYN_SENT && tx == 1 && rx == 0, "/proc/net/tcp, SYN_SENT : tx_queue 1, le SYN");
    close(c);
    a = accept(l, NULL, NULL);
    int b = write(a, "abc", 3);
    shutdown(a, SHUT_WR);
    attendre_ms(20);
    ok = b == 3 && files_proc(d, &etat, &tx, &rx) && etat == TCP_CLOSE_WAIT && tx == 0 && rx == 4;
    char o[8];
    long lu = recv(d, o, sizeof o, MSG_PEEK);
    ok &= lu == 3 && files_proc(d, &etat, &tx, &rx) && rx == 4;
    lu = read(d, o, 3);
    verifier(ok && lu == 3 && files_proc(d, &etat, &tx, &rx) && rx == 0,
             "/proc/net/tcp : trois octets et le FIN, rx_queue 4 (MSG_PEEK n'y change rien) ; lus par un read de 3, 0");
    close(a);
    close(d);
    close(l);
}

/* Les champs de `struct tcp_info` que lit `ce_que_garde_la_socket`, en plus de l'énumération
 * plus haut. */
enum { RCV_MSS = 20, LAST_DATA_RECV = 52, RCV_SSTHRESH = 64, REORDERING = 88, RCV_RTT = 92, RCV_SPACE = 96, PACING = 104,
       MIN_RTT = 148, SND_WND = 228, RCV_WND = 232, REHASH = 236 };

static unsigned octet_info(int s, int decalage)
{
    unsigned char b[8];
    socklen_t l = sizeof b;
    getsockopt(s, IPPROTO_TCP, TCP_INFO, b, &l);
    return b[decalage];
}

/* Une fille de l'écoute `l` (un client neuf, qui reste dans *client). */
static int fille_de(int l, int *client)
{
    struct sockaddr_in x = lo(port_de(l));
    *client = socket(AF_INET, SOCK_STREAM, 0);
    connect(*client, (void *)&x, sizeof x);
    return accept(l, NULL, NULL);
}

/* Ce que la socket garde d'une connexion défaite (`tcp_disconnect` ne le remet pas, mesuré sous
 * Linux 6.18) : les retransmissions de la dernière série, la fenêtre de l'autre et la nôtre, ce qui
 * bornait celle-ci, `rcvq_space`, le débit de l'envoi, le plus petit RTT, le débit livré (limité
 * par le programme désormais), `timeout_rehash` ; et ce qu'elle remet (`rcv_mss` 88, l'heure de la
 * dernière réception). La suite des numéros saute de la plus grande fenêtre de l'autre, plus 2, à
 * chaque déconnexion (`tcpi_notsent_bytes`, SIOCOUTQ). La connexion suivante reprend le plus petit
 * RTT. Une écoute après garde le débit de l'envoi ; ses filles naissent avec ce que la connexion
 * d'avant lui a laissé et que `tcp_create_openreq_child` ne remet pas (`sk_clone_lock` copie la
 * `tcp_sock` de l'écoute) : le RTT vu du récepteur, le temps occupé, le débit livré,
 * `timeout_rehash`. */
static void ce_que_garde_la_socket(void)
{
    int port, l = ecoute(&port, 4);
    struct sockaddr_in x = lo(port);
    struct sockaddr u = { .sa_family = AF_UNSPEC };
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&x, sizeof x);
    int a = accept(l, NULL, NULL);
    static char t[200000];
    int ok = 1;
    for (int k = 0; k < 4 && ok; k++) {
        ok = write(c, t, sizeof t) == (long)sizeof t;
        for (size_t lu = 0; ok && lu < sizeof t;) {
            long r = read(a, t, sizeof t - lu);
            ok = r > 0;
            lu += r > 0 ? r : 0;
        }
        ok &= write(a, t, 1000) == 1000 && recv(c, t, 1000, MSG_WAITALL) == 1000;
    }
    attendre_ms(50);
    uint32_t ssthresh = champ(c, RCV_SSTHRESH), espace = champ(c, RCV_SPACE), snd_wnd = champ(c, SND_WND), rcv_wnd = champ(c, RCV_WND);
    uint32_t min_rtt = champ(c, MIN_RTT), reord = champ(c, REORDERING);
    uint64_t pacing = champ64(c, PACING), debit = champ64(c, DELIVERY_RATE);
    int r = connect(c, &u, sizeof u);
    uint32_t n1 = champ(c, NOTSENT), recu = champ(c, LAST_DATA_RECV);
    /* L'heure de la dernière réception est remise : Linux compte alors depuis l'origine de ses
     * jiffies (des jours, ou 2^32 ms moins 5 minutes au démarrage), ce qui ne dit rien : 0 chez
     * nous. */
    ok &= r == 0 && etat_de(c) == TCP_CLOSE && octet_info(c, 2) == 0 && champ(c, RCV_MSS) == 88 && (recu == 0 || recu > 100000);
    verifier(ok && min_rtt != 0xffffffff && debit > 0 && champ(c, RCV_SSTHRESH) == ssthresh && champ(c, RCV_SPACE) == espace
                 && champ(c, SND_WND) == snd_wnd && champ(c, RCV_WND) == rcv_wnd && champ(c, MIN_RTT) == min_rtt
                 && champ(c, REORDERING) == reord && champ64(c, PACING) == pacing && champ64(c, DELIVERY_RATE) == debit
                 && (octet_info(c, 7) & 1) == 1,
             "AF_UNSPEC : les fenetres, rcv_ssthresh, rcv_space, pacing, min_rtt, le debit livre restent ; rcv_mss 88");
    int q = ioctl_de(c, SIOCOUTQ), nsd = ioctl_de(c, SIOCOUTQNSD);
    connect(c, &u, sizeof u);
    verifier(n1 >= snd_wnd + 2 && q == (int)n1 && nsd == (int)n1 && champ(c, NOTSENT) == 2 * n1,
             "AF_UNSPEC : notsent, SIOCOUTQ et SIOCOUTQNSD sautent de la plus grande fenetre et 2, a chaque fois");
    close(a);
    r = connect(c, (void *)&x, sizeof x);
    a = accept(l, NULL, NULL);
    verifier(r == 0 && champ(c, MIN_RTT) <= min_rtt, "reconnectee : le plus petit RTT d'avant, au plus");
    pacing = champ64(c, PACING);
    connect(c, &u, sizeof u);
    r = listen(c, 1);
    verifier(r == 0 && champ64(c, PACING) == pacing && champ(c, REORDERING) == 3, "une ecoute apres : le debit de l'envoi garde");
    close(c);
    close(a);
    close(l);
    struct sockaddr_in f = lo(port_ferme());
    c = socket(AF_INET, SOCK_STREAM, 0);
    r = connect(c, (void *)&f, sizeof f);
    verifier(r < 0 && ioctl_de(c, SIOCOUTQ) == 3 && ioctl_de(c, SIOCOUTQNSD) == 2 && champ(c, NOTSENT) == 2,
             "refusee (bloquante) : SIOCOUTQ 3, SIOCOUTQNSD 2, notsent 2");
    close(c);
    /* Un SYN sans réponse (une écoute pleine) : chaque RTO change le hachage du flux. */
    l = ecoute(&port, 0);
    x = lo(port);
    int d = socket(AF_INET, SOCK_STREAM, 0);
    connect(d, (void *)&x, sizeof x);
    c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(c, (void *)&x, sizeof x);
    attendre_ms(1300);
    uint32_t rehash = champ(c, REHASH);
    unsigned rto = champ(c, TOTAL_RTO) & 0xffff, retrans = octet_info(c, 2);
    connect(c, &u, sizeof u);
    verifier(rehash >= 1 && rto == rehash && retrans == rehash && champ(c, REHASH) == rehash && octet_info(c, 2) == retrans
                 && (champ(c, TOTAL_RTO) & 0xffff) == 0,
             "SYN sans reponse : tcpi_rehash suit les RTO ; AF_UNSPEC le garde, et les retransmissions");
    fcntl(c, F_SETFL, 0);
    listen(c, 1);
    int client, nee = fille_de(c, &client);
    verifier(nee >= 0 && champ(nee, REHASH) == rehash && octet_info(nee, 2) == 0,
             "la fille d'une ecoute qui a ete une connexion : son tcpi_rehash, pas ses retransmissions");
    close(nee);
    close(client);
    close(c);
    close(d);
    close(l);
    /* Une connexion qui a eu de quoi s'occuper (des mégaoctets dans un sens, que l'autre tarde
     * à lire : du temps occupé ; des réponses : un débit livré, un RTT vu du récepteur), défaite,
     * puis une écoute : sa fille les a, celle d'une écoute neuve non. L'attente vient entre
     * l'écriture et la lecture : le chronomètre compte en jiffies entiers (`tcp_chrono_set`), et
     * sur lo un mégaoctet lu aussitôt passe en moins d'un tic (4 ms à HZ=250) ; 30 ms où la
     * fenêtre de l'autre retient les données comptent sûrement (`TCP_CHRONO_RWND_LIMITED`). La
     * file d'envoi les tient toutes sans lecteur (2 626 560 octets sur lo, `tcp_sndbuf_expand`). */
    l = ecoute(&port, 4);
    x = lo(port);
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&x, sizeof x);
    a = accept(l, NULL, NULL);
    static char m[1 << 20];
    ok = 1;
    for (int k = 0; k < 4 && ok; k++) {
        ok = write(c, m, sizeof m) == (long)sizeof m;
        attendre_ms(30);
        ok &= recv(a, m, sizeof m, MSG_WAITALL) == (long)sizeof m && write(a, m, 200000) == 200000
              && recv(c, m, 200000, MSG_WAITALL) == 200000;
    }
    connect(c, &u, sizeof u);
    uint64_t occupe = champ64(c, BUSY);
    uint32_t rcv_rtt = champ(c, RCV_RTT);
    listen(c, 1);
    int client_neuve, nee_neuve = fille_de(l, &client_neuve);
    nee = fille_de(c, &client);
    verifier(ok && nee >= 0 && occupe > 0 && rcv_rtt > 0 && champ64(nee, BUSY) == occupe && champ(nee, RCV_RTT) == rcv_rtt
                 && champ64(nee, DELIVERY_RATE) > 0 && champ64(nee_neuve, BUSY) == 0 && champ64(nee_neuve, DELIVERY_RATE) == 0
                 && champ(nee_neuve, RCV_RTT) == 0,
             "la fille d'une ecoute qui a ete une connexion : son temps occupe, son debit livre, son RTT du recepteur");
    close(nee);
    close(client);
    close(nee_neuve);
    close(client_neuve);
    close(a);
    close(c);
    close(l);
}

/* Un FIN puis un RST : la fin se lit (SOCK_DONE vient avant l'erreur), SO_ERROR dit EPIPE
 * (`tcp_reset` en CLOSE_WAIT), et l'écriture EPIPE. */
static void fin_puis_rst(void)
{
    int port, l = ecoute(&port, 4), c, f;
    char o[8];
    paire_sur(l, port, &c, &f);
    shutdown(f, SHUT_WR);
    attendre_ms(40);
    couper(f);
    attendre_ms(40);
    verifier(etat_de(c) == TCP_CLOSE && recv(c, o, 8, 0) == 0, "un FIN puis un RST : recv rend la fin");
    verifier(option(c, SOL_SOCKET, SO_ERROR) == EPIPE, "un FIN puis un RST : SO_ERROR EPIPE");
    verifier(recv(c, o, 8, 0) == 0, "un FIN puis un RST : recv rend encore la fin");
    close(c);
    paire_sur(l, port, &c, &f);
    shutdown(f, SHUT_WR);
    attendre_ms(40);
    verifier(recv(c, o, 8, 0) == 0, "le FIN lu d'abord : 0");
    couper(f);
    attendre_ms(40);
    verifier(recv(c, o, 8, 0) == 0, "le FIN lu d'abord, puis un RST : 0");
    verifier(masque(c) == (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP), "le FIN lu d'abord, puis un RST : poll");
    verifier(send(c, "x", 1, MSG_NOSIGNAL) < 0 && errno == EPIPE, "le FIN lu d'abord, puis un RST : send EPIPE");
    close(c);
    /* MSG_WAITALL coupé par un RST : les octets, puis l'erreur, puis la fin. */
    paire_sur(l, port, &c, &f);
    send(f, "abcde", 5, 0);
    attendre_ms(40);
    couper(f);
    attendre_ms(40);
    char m[100];
    verifier(recv(c, m, 100, MSG_WAITALL) == 5, "MSG_WAITALL coupe par un RST : les octets d'abord");
    long r = recv(c, m, 100, 0);
    verifier(r < 0 && errno == ECONNRESET, "MSG_WAITALL coupe par un RST : puis ECONNRESET");
    verifier(recv(c, m, 100, 0) == 0, "MSG_WAITALL coupe par un RST : puis 0");
    close(c);
    close(l);
}

/* shutdown en SYN_SENT, quel que soit le sens, défait la connexion, comme AF_UNSPEC : 0, CLOSE,
 * ECONNRESET en attente. Une écoute pleine ne répond pas au SYN. */
static void arret_en_syn(void)
{
    int port, l = ecoute(&port, 0);
    struct sockaddr_in x = lo(port);
    int d = socket(AF_INET, SOCK_STREAM, 0);
    connect(d, (void *)&x, sizeof x);
    for (int sens = 0; sens < 3; sens++) {
        int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        char o[1];
        connect(c, (void *)&x, sizeof x);
        attendre_ms(20);
        int avant = etat_de(c);
        int r = shutdown(c, sens);
        int ok = avant == TCP_SYN_SENT && r == 0 && etat_de(c) == TCP_CLOSE;
        ok &= masque(c) == (POLLOUT | POLLERR | POLLHUP);
        ok &= option(c, SOL_SOCKET, SO_ERROR) == ECONNRESET;
        long lu = recv(c, o, 1, MSG_DONTWAIT);
        ok &= lu < 0 && errno == ENOTCONN;
        lu = send(c, o, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
        ok &= lu < 0 && errno == EPIPE;
        char quoi[64];
        snprintf(quoi, sizeof quoi, "shutdown(%d) en SYN_SENT : defaite, ECONNRESET", sens);
        verifier(ok, quoi);
        close(c);
    }
    close(d);
    close(l);
}

/* shutdown d'une écoute : SHUT_WR, rien ; SHUT_RD la défait, ses filles coupées, elle peut écouter
 * de nouveau. connect(AF_UNSPEC) de même. */
static void arret_d_ecoute(void)
{
    int port, l = ecoute(&port, 4);
    verifier(shutdown(l, SHUT_WR) == 0 && option(l, SOL_SOCKET, SO_ACCEPTCONN) == 1, "une ecoute, SHUT_WR : rien");
    struct sockaddr_in x = lo(port);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    verifier(connect(c, (void *)&x, sizeof x) == 0, "une ecoute, SHUT_WR : les clients passent");
    verifier(shutdown(l, SHUT_RD) == 0 && option(l, SOL_SOCKET, SO_ACCEPTCONN) == 0, "une ecoute, SHUT_RD : defaite");
    char o[1];
    long r = recv(c, o, 1, 0);
    verifier(r < 0 && errno == ECONNRESET, "une ecoute, SHUT_RD : la fille en attente est coupee");
    close(c);
    fcntl(l, F_SETFL, O_NONBLOCK);
    verifier(accept(l, 0, 0) < 0 && errno == EINVAL, "une ecoute, SHUT_RD : accept EINVAL");
    c = socket(AF_INET, SOCK_STREAM, 0);
    verifier(connect(c, (void *)&x, sizeof x) < 0 && errno == ECONNREFUSED, "une ecoute, SHUT_RD : un client est refuse");
    close(c);
    verifier(listen(l, 4) == 0, "une ecoute, SHUT_RD : listen de nouveau");
    struct sockaddr u = { .sa_family = AF_UNSPEC };
    verifier(connect(l, &u, sizeof u) == 0 && option(l, SOL_SOCKET, SO_ACCEPTCONN) == 0, "connect(AF_UNSPEC) d'une ecoute : defaite");
    c = socket(AF_INET, SOCK_STREAM, 0);
    verifier(connect(c, (void *)&x, sizeof x) < 0 && errno == ECONNREFUSED, "connect(AF_UNSPEC) d'une ecoute : un client est refuse");
    close(c);
    close(l);
    /* Un port nommé par bind reste à elle ; pas à ses filles, que `sk_clone_lock` ne lie pas
     * au port (SOCK_BINDPORT_LOCK n'est pas recopié) : déconnectée, par AF_UNSPEC ou par un
     * RST, une fille le rend (getsockname le montre encore) ; l'écoute fermée, il est libre,
     * même les filles ouvertes. */
    l = ecoute(&port, 4);
    close(l);
    l = ecoute_sur(port, 0);
    if (l >= 0) {
        shutdown(l, SHUT_RD);
        listen(l, 4);
        verifier(port_de(l) == port, "une ecoute a un port nomme, SHUT_RD : elle le garde");
        int cf[2], ff[2];
        paire_sur(l, port, &cf[0], &ff[0]);
        paire_sur(l, port, &cf[1], &ff[1]);
        verifier(connect(ff[0], &u, sizeof u) == 0 && port_de(ff[0]) == port, "sa fille, AF_UNSPEC : getsockname montre son port");
        couper(cf[1]);
        attendre_ms(40);
        close(cf[0]);
        close(l);
        int n = ecoute_sur(port, 0);
        verifier(etat_de(ff[1]) == TCP_CLOSE && n >= 0,
                 "ses filles, deconnectees par AF_UNSPEC et par un RST : l'ecoute fermee, le port est libre");
        close(n);
        close(ff[0]);
        close(ff[1]);
    }
    /* Une connexion établie : RST, l'erreur reste à lire. */
    int f;
    l = ecoute(&port, 4);
    paire_sur(l, port, &c, &f);
    verifier(connect(c, &u, sizeof u) == 0 && etat_de(c) == TCP_CLOSE, "connect(AF_UNSPEC) d'une connexion : 0, CLOSE");
    verifier(masque(c) == (POLLOUT | POLLERR | POLLHUP), "connect(AF_UNSPEC) d'une connexion : poll");
    verifier(option(c, SOL_SOCKET, SO_ERROR) == ECONNRESET, "connect(AF_UNSPEC) d'une connexion : SO_ERROR");
    r = recv(f, o, 1, 0);
    verifier(r < 0 && errno == ECONNRESET, "connect(AF_UNSPEC) d'une connexion : l'autre recoit le RST");
    close(c);
    close(f);
    close(l);
}

/* Le backlog se compare sans signe (`__sys_listen_socket`) : un négatif, le plus grand. Un autre
 * `listen` le change (tcpi_sacked : le backlog d'une écoute). */
static void backlog_sans_signe(void)
{
    verifier(etablis(-1, 8) == 8 && etablis(-2147483647, 8) == 8, "listen(-1) : le plus grand backlog");
    verifier(etablis(0, 8) == 1, "listen(0) : un client");
    int port, l = ecoute(&port, -1);
    verifier(champ(l, 28) == 4096, "listen(-1) : relu 4096");
    listen(l, 7);
    verifier(champ(l, 28) == 7, "listen(7) ensuite : relu 7");
    close(l);
}

/* L'erreur d'un connect non bloquant et les connect suivants (`__inet_stream_connect`). */
static void connect_apres_erreur(void)
{
    int t = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = lo(0);
    socklen_t n = sizeof a;
    bind(t, (void *)&a, sizeof a);
    getsockname(t, (void *)&a, &n);
    close(t);
    int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    verifier(connect(c, (void *)&a, sizeof a) < 0 && errno == EINPROGRESS, "connect refuse : EINPROGRESS");
    attendre_ms(20);
    verifier(option(c, SOL_SOCKET, SO_ERROR) == ECONNREFUSED, "connect refuse : SO_ERROR");
    verifier(connect(c, (void *)&a, sizeof a) < 0 && errno == ECONNABORTED, "connect refuse, erreur lue : ECONNABORTED");
    verifier(connect(c, (void *)&a, sizeof a) < 0 && errno == EINPROGRESS, "connect refuse, puis un autre : EINPROGRESS");
    attendre_ms(20);
    verifier(connect(c, (void *)&a, sizeof a) < 0 && errno == ECONNREFUSED, "connect refuse, erreur pas lue : ECONNREFUSED");
    verifier(connect(c, (void *)&a, sizeof a) < 0 && errno == EINPROGRESS, "connect refuse, et encore un autre : EINPROGRESS");
    close(c);
    /* Établie par un connect non bloquant jamais redit : pour `connect`, elle est encore en
     * cours (SS_CONNECTING) ; coupée, le connect suivant voit l'échec, et `listen` la prend. */
    int port, l = ecoute(&port, 4), f;
    struct sockaddr_in x = lo(port);
    c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(c, (void *)&x, sizeof x);
    attendre_ms(20);
    f = accept(l, 0, 0);
    couper(f);
    attendre_ms(20);
    verifier(option(c, SOL_SOCKET, SO_ERROR) == ECONNRESET && etat_de(c) == TCP_CLOSE, "connect jamais redit, un RST : SO_ERROR");
    verifier(connect(c, (void *)&x, sizeof x) < 0 && errno == ECONNABORTED, "connect jamais redit, un RST : ECONNABORTED");
    verifier(listen(c, 1) == 0, "connect jamais redit, un RST : listen");
    close(c);
    /* Établie par un connect bloquant : EISCONN, et l'erreur n'est pas prise. */
    paire_sur(l, port, &c, &f);
    couper(f);
    attendre_ms(20);
    verifier(connect(c, (void *)&x, sizeof x) < 0 && errno == EISCONN, "connect bloquant, un RST : EISCONN");
    verifier(option(c, SOL_SOCKET, SO_ERROR) == ECONNRESET, "connect bloquant, un RST : l'erreur reste");
    verifier(listen(c, 1) < 0 && errno == EINVAL, "connect bloquant, un RST : listen EINVAL");
    close(c);
    close(l);
}

static int fil_cible, fil_sorte;

static void *defaire_plus_tard(void *x)
{
    (void)x;
    attendre_ms(200);
    if (fil_sorte == 0) {
        struct sockaddr u = { .sa_family = AF_UNSPEC };
        connect(fil_cible, &u, sizeof u);
    } else {
        shutdown(fil_cible, SHUT_RDWR);
    }
    return NULL;
}

static void rien(int n)
{
    (void)n;
}

/* L'état de la socket pour connect, listen et shutdown (`sock->state` : SS_UNCONNECTED,
 * SS_CONNECTING, SS_CONNECTED, SS_DISCONNECTING), à côté de celui de TCP : `listen` ne prend
 * qu'une socket dont aucun connect n'est en cours à ses yeux, même refusée ; `shutdown` pendant
 * qu'elle l'est la dit connectée (établie) ou défaite (refusée : EINVAL jusqu'à AF_UNSPEC). Un
 * connect bloquant interrompu reste en cours. Un connect bloquant qui dort voit AF_UNSPEC d'un
 * autre fil : EPIPE (`sk_disconnects`), l'erreur reste ; shutdown : l'erreur. */
static void etat_de_la_socket(void)
{
    struct sockaddr u = { .sa_family = AF_UNSPEC };
    struct sockaddr_in f = lo(port_ferme());
    int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(c, (void *)&f, sizeof f);
    attendre_ms(20);
    int e1 = erreur(listen(c, 1));
    int ok = option(c, SOL_SOCKET, SO_ERROR) == ECONNREFUSED;
    verifier(e1 == EINVAL && ok && erreur(listen(c, 1)) == EINVAL, "connect non bloquant refuse, pas redit : listen EINVAL, meme l'erreur lue");
    close(c);
    c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(c, (void *)&f, sizeof f);
    attendre_ms(20);
    e1 = erreur(shutdown(c, SHUT_RDWR));
    int e2 = erreur(shutdown(c, SHUT_RDWR));
    int e3 = erreur(connect(c, (void *)&f, sizeof f));
    int e4 = erreur(listen(c, 1));
    int r1 = connect(c, &u, sizeof u);
    verifier(e1 == ENOTCONN && e2 == ENOTCONN && e3 == EINVAL && e4 == EINVAL && r1 == 0 && listen(c, 1) == 0,
             "refusee, shutdown : ENOTCONN ; connect et listen EINVAL ; AF_UNSPEC, puis listen");
    close(c);
    int port, l = ecoute(&port, 8);
    struct sockaddr_in x = lo(port);
    for (int sens = SHUT_RD; sens <= SHUT_WR; sens++) {
        c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        connect(c, (void *)&x, sizeof x);
        attendre_ms(20);
        r1 = shutdown(c, sens);
        verifier(r1 == 0 && erreur(connect(c, (void *)&x, sizeof x)) == EISCONN,
                 sens == SHUT_RD ? "etablie, pas redite, SHUT_RD : connect EISCONN" : "etablie, pas redite, SHUT_WR : connect EISCONN");
        close(c);
        close(accept(l, NULL, NULL));
    }
    c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(c, (void *)&x, sizeof x);
    attendre_ms(20);
    couper(accept(l, NULL, NULL));
    attendre_ms(20);
    int etat = etat_de(c);
    e1 = erreur(listen(c, 1));
    e2 = erreur(shutdown(c, SHUT_RDWR));
    e3 = erreur(connect(c, (void *)&x, sizeof x));
    r1 = connect(c, &u, sizeof u);
    e4 = erreur(connect(c, (void *)&x, sizeof x));
    verifier(etat == TCP_CLOSE && e1 == EINVAL && e2 == ENOTCONN && e3 == EINVAL && r1 == 0 && e4 == EINPROGRESS,
             "etablie, pas redite, un RST : listen EINVAL ; shutdown ENOTCONN, connect EINVAL ; AF_UNSPEC, et connect repart");
    close(c);
    close(accept(l, NULL, NULL));
    close(l);
    /* Une écoute pleine ne répond pas : SYN_SENT. Un connect bloquant interrompu par un signal
     * (sans SA_RESTART) : EINTR, toujours en cours ; puis établi quand la place se libère : le
     * connect suivant rend 0, une fois. */
    l = ecoute(&port, 0);
    x = lo(port);
    int d = socket(AF_INET, SOCK_STREAM, 0);
    connect(d, (void *)&x, sizeof x);
    struct sigaction sa = { .sa_handler = rien }, avant;
    sigaction(SIGALRM, &sa, &avant);
    /* Répétée : une machine qui cale peut faire passer la première avant le connect. */
    struct itimerval it = { .it_value = { 0, 200000 }, .it_interval = { 0, 50000 } }, plus_rien = { { 0, 0 }, { 0, 0 } };
    c = socket(AF_INET, SOCK_STREAM, 0);
    setitimer(ITIMER_REAL, &it, NULL);
    e1 = erreur(connect(c, (void *)&x, sizeof x));
    setitimer(ITIMER_REAL, &plus_rien, NULL);
    sigaction(SIGALRM, &avant, NULL);
    e2 = erreur(listen(c, 1));
    fcntl(c, F_SETFL, O_NONBLOCK);
    e3 = erreur(connect(c, (void *)&x, sizeof x));
    close(accept(l, NULL, NULL));
    for (int k = 0; k < 40 && etat_de(c) != TCP_ESTABLISHED; k++)
        attendre_ms(100);
    r1 = connect(c, (void *)&x, sizeof x);
    e4 = erreur(connect(c, (void *)&x, sizeof x));
    verifier(e1 == EINTR && e2 == EINVAL && e3 == EALREADY && r1 == 0 && e4 == EISCONN,
             "connect bloquant interrompu : EINTR, listen EINVAL, EALREADY ; etablie : 0, puis EISCONN");
    close(c);
    close(accept(l, NULL, NULL));
    /* Défait par un autre fil pendant qu'il dort. */
    d = socket(AF_INET, SOCK_STREAM, 0);
    connect(d, (void *)&x, sizeof x);
    for (fil_sorte = 0; fil_sorte < 2; fil_sorte++) {
        fil_cible = socket(AF_INET, SOCK_STREAM, 0);
        pthread_t t;
        pthread_create(&t, NULL, defaire_plus_tard, NULL);
        e1 = erreur(connect(fil_cible, (void *)&x, sizeof x));
        pthread_join(t, NULL);
        e2 = option(fil_cible, SOL_SOCKET, SO_ERROR);
        r1 = listen(fil_cible, 1);
        if (fil_sorte == 0)
            verifier(e1 == EPIPE && e2 == ECONNRESET && r1 == 0, "connect bloquant, AF_UNSPEC d'un autre fil : EPIPE, ECONNRESET en attente ; listen");
        else
            verifier(e1 == ECONNRESET && e2 == 0 && r1 == 0, "connect bloquant, shutdown d'un autre fil : ECONNRESET ; listen");
        close(fil_cible);
    }
    close(d);
    close(l);
}

static int plus_tard_fd;

static void *ecrire_plus_tard(void *p)
{
    (void)p;
    attendre_ms(100);
    send(plus_tard_fd, "4567", 4, 0);
    return 0;
}

/* Les lectures sans copie ou sans retrait : MSG_TRUNC, MSG_PEEK, une place de 0, SHUT_RD. */
static void lectures_fines(void)
{
    int port, l = ecoute(&port, 4), c, f, q = -1;
    char o[32] = { 0 };
    paire_sur(l, port, &c, &f);
    send(f, "0123456789", 10, 0);
    attendre_ms(20);
    verifier(recv(c, 0, 100, MSG_PEEK | MSG_TRUNC) == 10, "MSG_PEEK|MSG_TRUNC : compte sans copier");
    ioctl(c, FIONREAD, &q);
    verifier(q == 10, "MSG_PEEK|MSG_TRUNC : rien de retire");
    verifier(recv(c, o, 4, 0) == 4 && !memcmp(o, "0123", 4), "apres MSG_PEEK|MSG_TRUNC : recv");
    verifier(recv(c, 0, 3, MSG_TRUNC) == 3, "MSG_TRUNC : retire sans copier");
    ioctl(c, FIONREAD, &q);
    verifier(q == 3 && recv(c, o, 3, 0) == 3 && !memcmp(o, "789", 3), "apres MSG_TRUNC : la suite");
    /* MSG_PEEK|MSG_WAITALL attend tout, et relit depuis la tête. */
    send(f, "0123", 4, 0);
    attendre_ms(20);
    plus_tard_fd = f;
    pthread_t t;
    pthread_create(&t, 0, ecrire_plus_tard, 0);
    struct timeval d = { 2, 0 };
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &d, sizeof d);
    memset(o, 0, sizeof o);
    verifier(recv(c, o, 8, MSG_PEEK | MSG_WAITALL) == 8 && !memcmp(o, "01234567", 8), "MSG_PEEK|MSG_WAITALL : attend tout");
    pthread_join(t, 0);
    verifier(recv(c, o, 8, 0) == 8, "apres MSG_PEEK|MSG_WAITALL : tout est encore la");
    /* SO_RCVLOWAT : le délai passé, ce qu'il y a. */
    int v = 4;
    setsockopt(c, SOL_SOCKET, SO_RCVLOWAT, &v, sizeof v);
    send(f, "01", 2, 0);
    attendre_ms(20);
    struct timeval court = { 0, 100000 };
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &court, sizeof court);
    verifier(recv(c, o, 8, MSG_PEEK) == 2, "SO_RCVLOWAT et MSG_PEEK : apres le delai, ce qu'il y a");
    verifier(recv(c, o, 8, 0) == 2, "SO_RCVLOWAT : apres le delai, ce qu'il y a");
    long r = recv(c, o, 8, 0);
    verifier(r < 0 && errno == EAGAIN, "SO_RCVLOWAT : plus rien, EAGAIN");
    v = 1;
    setsockopt(c, SOL_SOCKET, SO_RCVLOWAT, &v, sizeof v);
    /* Une place de 0. */
    r = recv(c, o, 0, MSG_DONTWAIT);
    verifier(r < 0 && errno == EAGAIN, "recv(0), file vide, sans attendre : EAGAIN");
    verifier(recv(c, o, 0, 0) == 0, "recv(0), file vide : 0 une fois le delai passe");
    send(f, "x", 1, 0);
    attendre_ms(20);
    verifier(recv(c, o, 0, MSG_DONTWAIT) == 0, "recv(0), un octet en file : 0");
    recv(c, o, 1, 0);
    /* SHUT_RD : la fin, mais ce qui arrive se lit encore. */
    shutdown(c, SHUT_RD);
    verifier(recv(c, o, 8, 0) == 0, "SHUT_RD : 0");
    send(f, "apres", 5, 0);
    attendre_ms(20);
    verifier(recv(c, o, 8, 0) == 5, "SHUT_RD : ce qui arrive ensuite se lit");
    verifier(recv(c, o, 8, 0) == 0, "SHUT_RD : puis 0");
    close(c);
    close(f);
    close(l);
}

/* Une fille hérite du SO_REUSEADDR de son écoute : un serveur redémarre tant que vivent ses
 * connexions, et même en TIME_WAIT. */
static void serveur_qui_redemarre(void)
{
    int port, s0 = socket(AF_INET, SOCK_STREAM, 0), oui = 1, c, f;
    setsockopt(s0, SOL_SOCKET, SO_REUSEADDR, &oui, sizeof oui);
    struct sockaddr_in a = lo(0);
    socklen_t n = sizeof a;
    bind(s0, (void *)&a, sizeof a);
    getsockname(s0, (void *)&a, &n);
    port = ntohs(a.sin_port);
    listen(s0, 4);
    /* Le serveur ferme le premier : TIME_WAIT de son côté. */
    paire_sur(s0, port, &c, &f);
    close(f);
    attendre_ms(20);
    close(c);
    attendre_ms(20);
    close(s0);
    int l = ecoute_sur(port, 1);
    verifier(l >= 0, "SO_REUSEADDR : le serveur redemarre sur son TIME_WAIT");
    /* Une connexion encore vivante. */
    paire_sur(l, port, &c, &f);
    close(l);
    l = ecoute_sur(port, 1);
    verifier(l >= 0, "SO_REUSEADDR : le serveur redemarre sur une connexion vivante");
    close(l);
    l = ecoute_sur(port, 0);
    verifier(l < 0 && errno == EADDRINUSE, "sans SO_REUSEADDR : refus");
    if (l >= 0)
        close(l);
    close(f);
    attendre_ms(20);
    close(c);
    attendre_ms(20);
    /* Le TIME_WAIT d'une écoute sans SO_REUSEADDR : la neuve, même avec, ne passe pas. */
    int b = ecoute(&port, 4);
    paire_sur(b, port, &c, &f);
    close(f);
    attendre_ms(20);
    close(c);
    attendre_ms(20);
    close(b);
    l = ecoute_sur(port, 1);
    verifier(l < 0 && errno == EADDRINUSE, "le TIME_WAIT d'une ecoute sans SO_REUSEADDR : refus");
    if (l >= 0)
        close(l);
}

/* Une connexion morte quitte son quadruplet : un nouveau SYN du même client ne va pas à elle. Et
 * son port reste à elle s'il vient de bind, jusqu'à sa fermeture. */
static void morte_mais_tenue(void)
{
    int port, l = ecoute(&port, 4), f;
    struct sockaddr_in x = lo(port);
    /* Un client au port nommé, coupé par un RST, le descripteur gardé. */
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in moi = lo(0);
    socklen_t n = sizeof moi;
    int oui = 1;
    setsockopt(c, SOL_SOCKET, SO_REUSEADDR, &oui, sizeof oui);
    bind(c, (void *)&moi, sizeof moi);
    getsockname(c, (void *)&moi, &n);
    int port_moi = ntohs(moi.sin_port);
    connect(c, (void *)&x, sizeof x);
    /* bind l'a nommé (port 0 : non) : on refait la même chose à un port nommé, celui-ci. */
    close(c);
    attendre_ms(20);
    f = accept(l, 0, 0);
    close(f);
    attendre_ms(20);
    c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, SOL_SOCKET, SO_REUSEADDR, &oui, sizeof oui);
    moi = lo(port_moi);
    verifier(bind(c, (void *)&moi, sizeof moi) == 0, "un port nomme : bind");
    verifier(connect(c, (void *)&x, sizeof x) == 0, "un port nomme : connect");
    f = accept(l, 0, 0);
    couper(f);
    attendre_ms(20);
    verifier(etat_de(c) == TCP_CLOSE, "un port nomme, un RST : la connexion est morte");
    int d = socket(AF_INET, SOCK_STREAM, 0);
    verifier(bind(d, (void *)&moi, sizeof moi) < 0 && errno == EADDRINUSE, "un port nomme, un RST : il reste pris, sans SO_REUSEADDR");
    setsockopt(d, SOL_SOCKET, SO_REUSEADDR, &oui, sizeof oui);
    verifier(bind(d, (void *)&moi, sizeof moi) == 0, "un port nomme, un RST : pris par SO_REUSEADDR");
    verifier(connect(d, (void *)&x, sizeof x) == 0, "un port nomme, un RST : le quadruplet est libre");
    f = accept(l, 0, 0);
    close(d);
    close(f);
    close(c);
    close(l);
}

/* Ce qu'une fille hérite ou non, IP_TOS et ses bits d'ECN, TCP_QUICKACK et l'état vivant,
 * TCP_MAXSEG et ce qu'on annonce (advmss, sans les 12 octets d'horodatage). */
static void herites(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0), v = 0xFF;
    setsockopt(s, IPPROTO_IP, IP_TOS, &v, sizeof v);
    verifier(option(s, IPPROTO_IP, IP_TOS) == 0xFC, "IP_TOS sur TCP : les bits d'ECN restent a TCP");
    close(s);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(s, IPPROTO_IP, IP_TOS, &v, sizeof v);
    verifier(option(s, IPPROTO_IP, IP_TOS) == 0xFF, "IP_TOS sur UDP : tout");
    close(s);
    int l = socket(AF_INET, SOCK_STREAM, 0), c, f;
    struct sockaddr_in a = lo(0);
    socklen_t n = sizeof a;
    bind(l, (void *)&a, sizeof a);
    getsockname(l, (void *)&a, &n);
    v = 0;
    setsockopt(l, IPPROTO_TCP, TCP_QUICKACK, &v, sizeof v);
    verifier(option(l, IPPROTO_TCP, TCP_QUICKACK) == 0, "TCP_QUICKACK a 0 : relu");
    v = 1;
    setsockopt(l, IPPROTO_TCP, TCP_NODELAY, &v, sizeof v);
    setsockopt(l, IPPROTO_TCP, TCP_CORK, &v, sizeof v);
    v = 30;
    setsockopt(l, IPPROTO_TCP, TCP_DEFER_ACCEPT, &v, sizeof v);
    v = 1234;
    setsockopt(l, IPPROTO_TCP, TCP_USER_TIMEOUT, &v, sizeof v);
    listen(l, 4);
    verifier(option(l, IPPROTO_TCP, TCP_QUICKACK) == 1, "listen efface TCP_QUICKACK a 0");
    /* Les premières données font accepter (TCP_DEFER_ACCEPT). */
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&a, sizeof a);
    send(c, "x", 1, 0);
    attendre_ms(20);
    f = accept(l, 0, 0);
    int ok = option(f, IPPROTO_TCP, TCP_NODELAY) == 1 && option(f, IPPROTO_TCP, TCP_CORK) == 1;
    ok &= option(f, IPPROTO_TCP, TCP_USER_TIMEOUT) == 1234;
    verifier(ok, "une fille herite TCP_NODELAY, TCP_CORK, TCP_USER_TIMEOUT");
    verifier(option(f, IPPROTO_TCP, TCP_DEFER_ACCEPT) == 0 && option(f, IPPROTO_TCP, TCP_QUICKACK) == 1, "une fille n'herite pas TCP_DEFER_ACCEPT ni TCP_QUICKACK");
    close(c);
    close(f);
    close(l);
    /* TCP_QUICKACK relu : l'état vivant ; une conversation entre dans le ping-pong :
     * une réponse envoyée moins d'un `ato` (40 ms au départ, TCP_ATO_MIN) après la
     * réception (`tcp_event_data_sent`). Sur une machine chargée (le Linux de
     * référence sous TCG, deux vérifications à la fois), les deux attentes de 4 ms
     * peuvent durer plus : l'échange est refait, vingt fois au plus, jusqu'à un
     * aller-retour de moins de 30 ms, le seul qui prouve quelque chose. */
    int port, client_neuf = 1, pingpong = 0, rapide = 0;
    char o[100] = { 0 };
    for (int essai = 0; essai < 20 && !rapide; essai++) {
        l = ecoute(&port, 4);
        paire_sur(l, port, &c, &f);
        client_neuf &= option(c, IPPROTO_TCP, TCP_QUICKACK) == 1;
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        send(f, o, 100, 0);
        attendre_ms(4);
        recv(c, o, 100, 0);
        send(c, o, 100, 0);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        attendre_ms(4);
        rapide = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 < 30;
        pingpong = option(c, IPPROTO_TCP, TCP_QUICKACK) == 0;
        close(c);
        close(f);
        close(l);
    }
    verifier(client_neuf, "TCP_QUICKACK d'un client neuf : 1");
    verifier(rapide && pingpong, "TCP_QUICKACK apres un echange : le ping-pong");
    /* TCP_MAXSEG : ce qu'on annonce, ce qu'on envoie. */
    l = socket(AF_INET, SOCK_STREAM, 0);
    a = lo(0);
    n = sizeof a;
    bind(l, (void *)&a, sizeof a);
    getsockname(l, (void *)&a, &n);
    v = 1000;
    setsockopt(l, IPPROTO_TCP, TCP_MAXSEG, &v, sizeof v);
    listen(l, 4);
    c = socket(AF_INET, SOCK_STREAM, 0);
    v = 1200;
    setsockopt(c, IPPROTO_TCP, TCP_MAXSEG, &v, sizeof v);
    connect(c, (void *)&a, sizeof a);
    f = accept(l, 0, 0);
    struct tcp_info i, j;
    n = sizeof i;
    getsockopt(c, IPPROTO_TCP, TCP_INFO, &i, &n);
    getsockopt(f, IPPROTO_TCP, TCP_INFO, &j, &n);
    verifier(i.tcpi_advmss == 1188 && j.tcpi_advmss == 988, "TCP_MAXSEG : advmss 1188 et 988");
    verifier(i.tcpi_snd_mss == 988 && j.tcpi_snd_mss == 988, "TCP_MAXSEG : le plus petit des deux, pour envoyer");
    verifier(i.tcpi_rcv_space == 11880 && j.tcpi_rcv_space == 9880, "TCP_MAXSEG : rcv_space, dix fois advmss");
    close(c);
    close(f);
    close(l);
}

/* SO_PEEK_OFF (6.18 : `sk_set_peek_off` aussi pour TCP) : où MSG_PEEK reprend. */
static int peek_off(int s)
{
    return option(s, SOL_SOCKET, SO_PEEK_OFF);
}

static void pose_peek_off(int s, int v)
{
    setsockopt(s, SOL_SOCKET, SO_PEEK_OFF, &v, sizeof v);
}

static int peek_fd;

static void *peek_plus_tard(void *p)
{
    (void)p;
    attendre_ms(60);
    send(peek_fd, "XYZ", 3, 0);
    return 0;
}

static void peek_avec_decalage(void)
{
    int port, l = ecoute(&port, 4), c, f;
    char o[32];
    long r;
    verifier(peek_off(l) == -1, "SO_PEEK_OFF : -1 au depart");
    paire_sur(l, port, &c, &f);
    send(c, "abcdefgh", 8, 0);
    attendre_ms(20);
    pose_peek_off(f, 2);
    verifier(peek_off(f) == 2, "SO_PEEK_OFF : relu");
    r = recv(f, o, 3, MSG_PEEK);
    verifier(r == 3 && !memcmp(o, "cde", 3) && peek_off(f) == 5, "SO_PEEK_OFF 2 : MSG_PEEK cde, il avance");
    r = recv(f, o, 10, MSG_PEEK);
    verifier(r == 3 && !memcmp(o, "fgh", 3) && peek_off(f) == 8, "SO_PEEK_OFF 5 : MSG_PEEK fgh, la suite");
    r = recv(f, o, 10, MSG_PEEK | MSG_DONTWAIT);
    verifier(r < 0 && errno == EAGAIN && peek_off(f) == 8, "SO_PEEK_OFF au bout : EAGAIN");
    r = recv(f, o, 4, 0);
    verifier(r == 4 && !memcmp(o, "abcd", 4) && peek_off(f) == 4, "une lecture part de la tete, et le fait reculer");
    r = recv(f, o, 10, MSG_PEEK | MSG_DONTWAIT);
    verifier(r < 0 && errno == EAGAIN && peek_off(f) == 4, "SO_PEEK_OFF toujours au bout : EAGAIN");
    /* Il attend ce qui viendra après. */
    pthread_t t;
    peek_fd = c;
    pthread_create(&t, 0, peek_plus_tard, 0);
    r = recv(f, o, 10, MSG_PEEK);
    verifier(r == 3 && !memcmp(o, "XYZ", 3) && peek_off(f) == 7, "SO_PEEK_OFF au bout : MSG_PEEK attend la suite");
    pthread_join(t, 0);
    /* Négatif : relu tel quel, et MSG_PEEK revient à la tête, sans y toucher. */
    pose_peek_off(f, -5);
    verifier(peek_off(f) == -5, "SO_PEEK_OFF negatif : relu tel quel");
    r = recv(f, o, 4, MSG_PEEK);
    verifier(r == 4 && !memcmp(o, "efgh", 4) && peek_off(f) == -5, "SO_PEEK_OFF negatif : MSG_PEEK a la tete");
    recv(f, o, 2, 0);
    verifier(peek_off(f) == -5, "SO_PEEK_OFF negatif : une lecture n'y touche pas");
    /* Loin devant, et la fin. */
    pose_peek_off(f, 100);
    r = recv(f, o, 10, MSG_PEEK | MSG_DONTWAIT);
    verifier(r < 0 && errno == EAGAIN && peek_off(f) == 100, "SO_PEEK_OFF loin devant : EAGAIN");
    shutdown(c, SHUT_WR);
    attendre_ms(20);
    verifier(recv(f, o, 10, MSG_PEEK) == 0, "SO_PEEK_OFF loin devant, le FIN : 0");
    close(c);
    close(f);
    /* Une marque urgente : la place de l'octet compte, pas ce qu'on en rend. */
    paire_sur(l, port, &c, &f);
    send(c, "abc", 3, MSG_OOB);
    send(c, "de", 2, 0);
    attendre_ms(20);
    pose_peek_off(f, 1);
    r = recv(f, o, 32, MSG_PEEK);
    verifier(r == 1 && o[0] == 'b' && peek_off(f) == 2, "SO_PEEK_OFF 1, urgent : b, on s'arrete a la marque");
    r = recv(f, o, 32, MSG_PEEK);
    verifier(r == 2 && !memcmp(o, "de", 2) && peek_off(f) == 4, "SO_PEEK_OFF 2, a la marque : on la saute, de");
    r = recv(f, o, 32, MSG_PEEK | MSG_DONTWAIT);
    verifier(r == 1 && o[0] == 'e' && peek_off(f) == 5, "SO_PEEK_OFF 4 : le saut ne compte pas, e");
    pose_peek_off(f, -1);
    /* MSG_WAITALL s'arrête aussi à la marque. */
    r = recv(f, o, 32, MSG_WAITALL | MSG_DONTWAIT);
    verifier(r == 2 && !memcmp(o, "ab", 2), "MSG_WAITALL s'arrete a la marque");
    r = recv(f, o, 32, MSG_DONTWAIT);
    verifier(r == 2 && !memcmp(o, "de", 2), "puis une lecture la saute");
    close(c);
    close(f);
    /* MSG_TRUNC : compté, sans rien copier. */
    paire_sur(l, port, &c, &f);
    send(c, "abcdefgh", 8, 0);
    attendre_ms(20);
    pose_peek_off(f, 2);
    verifier(recv(f, 0, 3, MSG_PEEK | MSG_TRUNC) == 3 && peek_off(f) == 5, "SO_PEEK_OFF et MSG_TRUNC : compte, il avance");
    verifier(recv(f, 0, 2, MSG_TRUNC) == 2 && peek_off(f) == 3, "MSG_TRUNC qui retire : il recule");
    close(c);
    close(f);
    /* Une écoute le garde, et une fille en hérite. */
    pose_peek_off(l, 5);
    paire_sur(l, port, &c, &f);
    verifier(peek_off(l) == 5 && peek_off(f) == 5, "SO_PEEK_OFF : une fille herite");
    close(c);
    close(f);
    close(l);
}

/* Les messages de contrôle qu'IP_PKTOPTIONS doit rendre (`put_cmsg`, 80 octets) : IP_PKTINFO
 * (l'interface, l'adresse locale deux fois), IP_TTL et IP_TOS (deux entiers) ; le bourrage
 * de chacun n'est pas écrit (il garde 0x55). */
static void pktoptions_attendues(unsigned char *o, int interface, int ttl, int tos)
{
    memset(o, 0x55, 80);
    struct { uint64_t longueur; int niveau, sorte; } h;
    uint32_t lo = htonl(INADDR_LOOPBACK);
    h = (typeof(h)) { 28, IPPROTO_IP, IP_PKTINFO };
    memcpy(o, &h, 16);
    memcpy(o + 16, &interface, 4);
    memcpy(o + 20, &lo, 4);
    memcpy(o + 24, &lo, 4);
    h = (typeof(h)) { 20, IPPROTO_IP, IP_TTL };
    memcpy(o + 32, &h, 16);
    memcpy(o + 48, &ttl, 4);
    h = (typeof(h)) { 20, IPPROTO_IP, IP_TOS };
    memcpy(o + 56, &h, 16);
    memcpy(o + 72, &tos, 4);
}

static int poser(int s, int option, int v)
{
    return setsockopt(s, IPPROTO_IP, option, &v, sizeof v);
}

static int adresse_de(int s, uint32_t *ip)
{
    struct sockaddr_in a = { 0 };
    socklen_t l = sizeof a;
    getsockname(s, (void *)&a, &l);
    *ip = ntohl(a.sin_addr.s_addr);
    return ntohs(a.sin_port);
}

/* Deux ports libres pour TCP, P pair et P + 1, à partir de 40000 : P. Une plage
 * d'IP_LOCAL_PORT_RANGE se choisit ainsi, pas d'avance : un port de la plage que tient
 * déjà une connexion (une connexion en TIME_WAIT d'un cas précédent, sur un port
 * éphémère que `connect` a tiré au hasard, 60 s) est sauté par bind(0), et le cas
 * échouait (vu une fois dans notre noyau : « bind(0) prend 40001, puis 40000 »). Libre
 * se vérifie en s'y liant, sans SO_REUSEADDR : une socket liée, ni connectée ni à
 * l'écoute, rend son port à sa fermeture. */
static int paire_libre(void)
{
    for (int p = 40000; p < 60000; p += 2) {
        int a = socket(AF_INET, SOCK_STREAM, 0), b = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in x = lo(p), y = lo(p + 1);
        int libres = bind(a, (void *)&x, sizeof x) == 0 && bind(b, (void *)&y, sizeof y) == 0;
        close(a), close(b);
        if (libres)
            return p;
    }
    return 40000;
}

/* Les options de SOL_IP d'une socket TCP (Linux 6.18 mesuré) :
 * IP_RECVFRAGSIZE et IP_MULTICAST_TTL refusées (un flux) ; IP_PKTOPTIONS, les messages de
 * contrôle qu'aurait un segment reçu (le client : interface 0, TTL 1, TOS 0 ; la fille :
 * ceux du dernier segment de sa poignée de main) ; IP_MINTTL, qui jette les SYN et les
 * segments d'un TTL plus petit ; IP_FREEBIND, IP_BIND_ADDRESS_NO_PORT, une adresse de
 * diffusion liée (`connect` prend la source de sa route) ; IP_LOCAL_PORT_RANGE et
 * IP_PROTOCOL. */
static void sol_ip(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    verifier(poser(s, IP_RECVFRAGSIZE, 1) < 0 && errno == EINVAL && poser(s, IP_MULTICAST_TTL, 2) < 0 && errno == EINVAL
                 && option(s, IPPROTO_IP, IP_MULTICAST_TTL) == 1 && option(s, IPPROTO_IP, IP_PROTOCOL) == 0,
             "IP_RECVFRAGSIZE et IP_MULTICAST_TTL : EINVAL (un flux) ; IP_PROTOCOL sans port : 0");
    unsigned char o[96], attendu[80];
    socklen_t n = sizeof o;
    verifier(getsockopt(s, IPPROTO_IP, IP_PKTOPTIONS, o, &n) == 0 && n == 0, "IP_PKTOPTIONS sans drapeau : rien");
    /* IP_TOS de 256 : l'octet reste 0, mais l'entier diffère de l'ancien
     * octet (`__ip_sock_set_tos` les compare) : SO_PRIORITY suit, 0. */
    int trois = 3;
    setsockopt(s, SOL_SOCKET, SO_PRIORITY, &trois, sizeof trois);
    verifier(poser(s, IP_TOS, 256) == 0 && option(s, SOL_SOCKET, SO_PRIORITY) == 0 && option(s, IPPROTO_IP, IP_TOS) == 0,
             "IP_TOS de 256 : TOS 0, SO_PRIORITY 0 (l'entier compare)");
    close(s);

    int port, l = ecoute(&port, 4), c = socket(AF_INET, SOCK_STREAM, 0);
    for (int i = 0; i < 2; i++) {
        poser(i ? c : l, IP_PKTINFO, 1);
        poser(i ? c : l, IP_RECVTTL, 1);
        poser(i ? c : l, IP_RECVTOS, 1);
    }
    poser(c, IP_TTL, 40);
    poser(c, IP_TOS, 0x20);
    struct sockaddr_in x = lo(port);
    connect(c, (void *)&x, sizeof x);
    int f = accept(l, NULL, NULL);
    memset(o, 0x55, sizeof o);
    n = sizeof o;
    pktoptions_attendues(attendu, 0, 1, 0);
    int ok = getsockopt(c, IPPROTO_IP, IP_PKTOPTIONS, o, &n) == 0 && n == 80 && memcmp(o, attendu, 80) == 0;
    memset(o, 0x55, sizeof o);
    n = sizeof o;
    pktoptions_attendues(attendu, 1, 40, 0x20);
    ok = ok && getsockopt(f, IPPROTO_IP, IP_PKTOPTIONS, o, &n) == 0 && n == 80 && memcmp(o, attendu, 80) == 0;
    n = 8;
    verifier(ok && getsockopt(f, IPPROTO_IP, IP_PKTOPTIONS, o, &n) == 0 && n == 0 && option(f, IPPROTO_IP, IP_MULTICAST_TTL) == 40
                 && option(c, IPPROTO_IP, IP_PROTOCOL) == port_de(c) && option(f, IPPROTO_IP, IP_PROTOCOL) == port,
             "IP_PKTOPTIONS : client (interface 0, TTL 1, TOS 0), fille (lo, TTL 40 et TOS 0x20 de la poignee de main), "
             "trop court : rien ; IP_PROTOCOL : le port");

    /* IP_MINTTL de la fille (héritée de l'écoute, posée après) : un segment de TTL 40 est
     * jeté ; repris à TTL 255, il passe. */
    poser(f, IP_MINTTL, 255);
    send(c, "x", 1, 0);
    struct pollfd p = { f, POLLIN, 0 };
    ok = poll(&p, 1, 300) == 0;
    poser(c, IP_TTL, 255);
    verifier(ok && poll(&p, 1, 3000) == 1 && option(f, IPPROTO_IP, IP_MINTTL) == 255,
             "IP_MINTTL 255 : un segment de TTL 40 jete, sa reprise a TTL 255 passe");
    close(c);
    close(f);
    /* Celle de l'écoute : ses SYN. */
    poser(l, IP_MINTTL, 255);
    c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    poser(c, IP_TTL, 64);
    connect(c, (void *)&x, sizeof x);
    p = (struct pollfd) { c, POLLOUT, 0 };
    ok = poll(&p, 1, 300) == 0;
    poser(c, IP_TTL, 255);
    verifier(ok && poll(&p, 1, 3000) == 1 && option(c, SOL_SOCKET, SO_ERROR) == 0,
             "IP_MINTTL 255 d'une ecoute : un SYN de TTL 64 jete, sa reprise a TTL 255 passe");
    close(c);
    close(l);

    /* IP_FREEBIND : bind d'une adresse qui n'est pas à nous ; connect depuis elle : ENETUNREACH. */
    s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in d = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0xc0000201) };
    int r = bind(s, (void *)&d, sizeof d) < 0 ? errno : 0;
    poser(s, IP_FREEBIND, 1);
    uint32_t ip;
    l = ecoute(&port, 4);
    x = lo(port);
    verifier(r == EADDRNOTAVAIL && bind(s, (void *)&d, sizeof d) == 0 && adresse_de(s, &ip) != 0 && ip == 0xc0000201
                 && connect(s, (void *)&x, sizeof x) < 0 && errno == ENETUNREACH,
             "IP_FREEBIND : bind de 192.0.2.1 (EADDRNOTAVAIL sans lui), connect : ENETUNREACH");
    close(s);
    /* Une diffusion liée : connect prend la source de sa route, garde le port. */
    s = socket(AF_INET, SOCK_STREAM, 0);
    d.sin_addr.s_addr = htonl(0xffffffff);
    int pd = bind(s, (void *)&d, sizeof d) == 0 ? adresse_de(s, &ip) : 0;
    ok = pd != 0 && ip == 0xffffffff;
    verifier(ok && connect(s, (void *)&x, sizeof x) == 0 && adresse_de(s, &ip) == pd && ip == INADDR_LOOPBACK,
             "bind de 255.255.255.255 : permis ; connect, de 127.0.0.1 et du meme port");
    close(s);

    /* SO_DONTROUTE : les routes de la socket sont de portée « lien »
     * (`ip_sock_rt_scope`) : une machine d'ailleurs n'a pas de route (la route
     * par défaut passe par une passerelle) ; lo garde la sienne (mesuré sous
     * Linux 6.18.33). */
    int un = 1;
    s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    setsockopt(s, SOL_SOCKET, SO_DONTROUTE, &un, sizeof un);
    d.sin_addr.s_addr = htonl(0xc0000201);
    d.sin_port = htons(9);
    ok = connect(s, (void *)&d, sizeof d) < 0 && errno == ENETUNREACH;
    close(s);
    s = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(s, SOL_SOCKET, SO_DONTROUTE, &un, sizeof un);
    verifier(ok && connect(s, (void *)&x, sizeof x) == 0, "SO_DONTROUTE : connect vers 192.0.2.1, ENETUNREACH ; vers lo, permis");
    close(s);
    /* Posée ou retirée, elle oublie la route gardée d'une connexion (`sk_setsockopt` :
     * `sk_dst_reset`) : IP_MTU dit ENOTCONN jusqu'au segment suivant, qui en retrouve une
     * (lo est de portée « lien »). */
    int pdr, ld = ecoute(&pdr, 1);
    struct sockaddr_in xd = lo(pdr);
    s = socket(AF_INET, SOCK_STREAM, 0);
    connect(s, (void *)&xd, sizeof xd);
    int dr = accept(ld, NULL, NULL), zero = 0;
    char lu;
    int dr_avant = option(s, IPPROTO_IP, IP_MTU);
    setsockopt(s, SOL_SOCKET, SO_DONTROUTE, &un, sizeof un);
    int dr_pose = option(s, IPPROTO_IP, IP_MTU);
    send(s, "a", 1, 0);
    int dr_recu = recv(dr, &lu, 1, 0) == 1;
    int dr_apres = option(s, IPPROTO_IP, IP_MTU);
    setsockopt(s, SOL_SOCKET, SO_DONTROUTE, &zero, sizeof zero);
    verifier(dr_avant == 65535 && dr_pose == -1000 - ENOTCONN && dr_recu && dr_apres == 65535
                 && option(s, IPPROTO_IP, IP_MTU) == -1000 - ENOTCONN,
             "SO_DONTROUTE pose, puis retire : IP_MTU ENOTCONN, la route retrouvee par le segment suivant");
    close(s);
    close(dr);
    close(ld);

    /* IP_BIND_ADDRESS_NO_PORT : l'adresse sans port ; le port à listen, ou à connect ; la
     * déconnexion garde l'adresse. */
    s = socket(AF_INET, SOCK_STREAM, 0);
    poser(s, IP_BIND_ADDRESS_NO_PORT, 1);
    struct sockaddr_in b = lo(0);
    ok = bind(s, (void *)&b, sizeof b) == 0 && adresse_de(s, &ip) == 0 && ip == INADDR_LOOPBACK && bind(s, (void *)&b, sizeof b) == 0;
    verifier(ok && listen(s, 1) == 0 && adresse_de(s, &ip) != 0 && ip == INADDR_LOOPBACK,
             "IP_BIND_ADDRESS_NO_PORT : bind sans port (deux fois), le port a listen");
    close(s);
    s = socket(AF_INET, SOCK_STREAM, 0);
    poser(s, IP_BIND_ADDRESS_NO_PORT, 1);
    bind(s, (void *)&b, sizeof b);
    struct sockaddr u = { .sa_family = AF_UNSPEC };
    int pc = connect(s, (void *)&x, sizeof x) == 0 ? adresse_de(s, &ip) : 0;
    ok = pc != 0 && ip == INADDR_LOOPBACK;
    verifier(ok && connect(s, &u, sizeof u) == 0 && adresse_de(s, &ip) == pc && ip == INADDR_LOOPBACK && option(s, IPPROTO_IP, IP_PROTOCOL) == 0,
             "IP_BIND_ADDRESS_NO_PORT : le port a connect ; deconnectee, l'adresse reste, le port se montre sans etre tenu");
    close(s);
    close(l);

    /* IP_LOCAL_PORT_RANGE : bind(0) prend l'impair, puis le pair ; connect, chaque port.
     * Chaque fois sur deux ports libres (`paire_libre`). */
    int t[3], q = paire_libre();
    char quoi[120];
    for (int i = 0; i < 3; i++) {
        t[i] = socket(AF_INET, SOCK_STREAM, 0);
        poser(t[i], IP_LOCAL_PORT_RANGE, q | (q + 1) << 16);
    }
    b = lo(0);
    ok = bind(t[0], (void *)&b, sizeof b) == 0 && port_de(t[0]) == q + 1 && bind(t[1], (void *)&b, sizeof b) == 0 && port_de(t[1]) == q;
    snprintf(quoi, sizeof quoi, "IP_LOCAL_PORT_RANGE %d-%d : bind(0) prend %d, puis %d, puis EADDRINUSE", q, q + 1, q + 1, q);
    verifier(ok && bind(t[2], (void *)&b, sizeof b) < 0 && errno == EADDRINUSE && option(t[0], IPPROTO_IP, IP_PROTOCOL) == q + 1, quoi);
    for (int i = 0; i < 3; i++)
        close(t[i]);
    l = ecoute(&port, 4);
    x = lo(port);
    q = paire_libre();
    for (int i = 0; i < 3; i++) {
        t[i] = socket(AF_INET, SOCK_STREAM, 0);
        poser(t[i], IP_LOCAL_PORT_RANGE, q | (q + 1) << 16);
    }
    ok = connect(t[0], (void *)&x, sizeof x) == 0 && connect(t[1], (void *)&x, sizeof x) == 0 && port_de(t[0]) + port_de(t[1]) == 2 * q + 1;
    snprintf(quoi, sizeof quoi, "IP_LOCAL_PORT_RANGE %d-%d : connect prend les deux, puis EADDRNOTAVAIL", q, q + 1);
    verifier(ok && connect(t[2], (void *)&x, sizeof x) < 0 && errno == EADDRNOTAVAIL, quoi);
    for (int i = 0; i < 3; i++)
        close(t[i]);
    close(l);
}

static void *couper_plus_tard(void *arg)
{
    attendre_ms(200);
    couper(*(int *)arg);
    return NULL;
}

/* sendmmsg et recvmmsg sur un flux. Un message dont la suite est illisible
 * part en partie : le suivant ne part pas (il se collerait derrière un
 * message tronqué, sans que personne le sache). Une coupure après des
 * octets : recvmmsg rend les octets, l'appel suivant l'erreur. */
static void plusieurs_messages(void)
{
    static char bon[100000], lu[65536];
    char *mauvais = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int c, a;
    long total = 0, b = 0, n;
    memset(bon, 'A', sizeof bon);
    struct iovec un[2] = { { bon, sizeof bon }, { mauvais, 4096 } }, deux = { "BBBB", 4 };
    struct mmsghdr m[2] = { { .msg_hdr = { .msg_iov = un, .msg_iovlen = 2 } }, { .msg_hdr = { .msg_iov = &deux, .msg_iovlen = 1 } } };
    paire(&c, &a);
    int r = sendmmsg(c, m, 2, 0);
    shutdown(c, SHUT_WR);
    while ((n = recv(a, lu, sizeof lu, 0)) > 0) {
        total += n;
        for (long i = 0; i < n; i++)
            b += lu[i] == 'B';
    }
    verifier(r == 1 && m[0].msg_len > 0 && m[0].msg_len <= sizeof bon && total == m[0].msg_len && b == 0,
             "sendmmsg, le premier message parti en partie : 1, et rien du second");
    close(c);
    close(a);
    munmap(mauvais, 4096);
    paire(&c, &a);
    send(c, "xyz", 3, 0);
    attendre_ms(20);
    char o[2][8];
    struct iovec i[2] = { { o[0], 8 }, { o[1], 8 } };
    for (int k = 0; k < 2; k++)
        m[k].msg_hdr = (struct msghdr){ .msg_iov = &i[k], .msg_iovlen = 1 };
    pthread_t f;
    pthread_create(&f, NULL, couper_plus_tard, &c);
    r = recvmmsg(a, m, 2, 0, NULL);
    pthread_join(f, NULL);
    long e = erreur(recv(a, lu, 8, 0));
    verifier(r == 1 && m[0].msg_len == 3 && e == ECONNRESET && recv(a, lu, 8, 0) == 0,
             "recvmmsg, un RST apres 3 octets : 1, puis ECONNRESET, puis 0");
    close(a);
    paire(&c, &a);
    send(c, "u", 1, MSG_OOB);
    attendre_ms(20);
    r = recvmmsg(a, m, 2, MSG_OOB, NULL);
    verifier(r == 1 && m[0].msg_len == 1 && (m[0].msg_hdr.msg_flags & MSG_OOB) && option(a, SOL_SOCKET, SO_ERROR) == 0,
             "recvmmsg, l'octet urgent : rien apres lui, et aucune erreur gardee");
    close(c);
    close(a);
}

/* Ce que montre getsockname quand une connexion ou une écoute finit (`tcp_disconnect`) :
 * l'adresse de bind reste, une autre redevient 0.0.0.0 ; un port qui n'était pas de bind est
 * rendu (IP_PROTOCOL, `inet_num` : 0), mais se montre encore (`inet_sport` : mesuré). */
static void nom_apres_la_fin(void)
{
    int port, l = ecoute(&port, 8);
    struct sockaddr_in x = lo(port), b = lo(0);
    struct sockaddr u = { .sa_family = AF_UNSPEC };
    uint32_t ip;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int p = connect(s, (void *)&x, sizeof x) == 0 ? port_de(s) : 0;
    int ok = p != 0 && connect(s, &u, sizeof u) == 0 && adresse_de(s, &ip) == p && ip == 0 && option(s, IPPROTO_IP, IP_PROTOCOL) == 0;
    verifier(ok && connect(s, (void *)&x, sizeof x) == 0 && option(s, IPPROTO_IP, IP_PROTOCOL) == port_de(s),
             "connect, AF_UNSPEC : 0.0.0.0 et l'ancien port, sans le tenir ; reconnectee, un port tenu");
    close(s);
    s = socket(AF_INET, SOCK_STREAM, 0);
    bind(s, (void *)&b, sizeof b);
    p = connect(s, (void *)&x, sizeof x) == 0 ? port_de(s) : 0;
    verifier(p != 0 && connect(s, &u, sizeof u) == 0 && adresse_de(s, &ip) == p && ip == INADDR_LOOPBACK && option(s, IPPROTO_IP, IP_PROTOCOL) == 0,
             "bind de 127.0.0.1:0, connect, AF_UNSPEC : l'adresse de bind et l'ancien port");
    close(s);
    s = socket(AF_INET, SOCK_STREAM, 0);
    p = listen(s, 1) == 0 ? port_de(s) : 0;
    verifier(p != 0 && connect(s, &u, sizeof u) == 0 && adresse_de(s, &ip) == p && ip == 0 && option(s, IPPROTO_IP, IP_PROTOCOL) == 0,
             "listen sans bind, AF_UNSPEC : l'ancien port se montre, sans etre tenu");
    close(s);
    s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in f = lo(port_ferme());
    verifier(connect(s, (void *)&f, sizeof f) < 0 && errno == ECONNREFUSED && adresse_de(s, &ip) != 0 && ip == 0
                 && option(s, IPPROTO_IP, IP_PROTOCOL) == 0,
             "un connect refuse : 0.0.0.0 et le port de l'essai, sans le tenir");
    close(s);
    close(l);

    /* La fin d'une connexion que le programme tient encore rend aussi un port qui n'était
     * pas de bind (`tcp_set_state`, TCP_CLOSE : `inet_put_port`) : coupée par un RST, ou
     * passée à TIME_WAIT ; getsockname le montre encore. Un port de bind reste tenu
     * (SOCK_BINDPORT_LOCK). */
    l = ecoute(&port, 4);
    x = lo(port);
    char o;
    s = socket(AF_INET, SOCK_STREAM, 0);
    p = connect(s, (void *)&x, sizeof x) == 0 ? port_de(s) : 0;
    couper(accept(l, NULL, NULL));
    ok = recv(s, &o, 1, 0) < 0 && errno == ECONNRESET;
    verifier(p != 0 && ok && option(s, IPPROTO_IP, IP_PROTOCOL) == 0 && adresse_de(s, &ip) == p && ip == INADDR_LOOPBACK,
             "coupee par un RST : le port rendu (IP_PROTOCOL 0), getsockname le montre");
    close(s);
    int pb = port_ferme(), un = 1;
    for (int lier = 0; lier < 2; lier++) {
        s = socket(AF_INET, SOCK_STREAM, 0);
        b = lo(pb);
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &un, sizeof un);
        if (lier)
            bind(s, (void *)&b, sizeof b);
        p = connect(s, (void *)&x, sizeof x) == 0 ? port_de(s) : 0;
        int a = accept(l, NULL, NULL);
        shutdown(s, SHUT_WR);
        ok = recv(a, &o, 1, 0) == 0;
        close(a);
        ok = ok && recv(s, &o, 1, 0) == 0 && etat_de(s) == TCP_CLOSE;
        verifier(p != 0 && ok && option(s, IPPROTO_IP, IP_PROTOCOL) == (lier ? pb : 0) && adresse_de(s, &ip) == p && ip == INADDR_LOOPBACK,
                 lier ? "en TIME_WAIT, un port de bind : encore tenu (IP_PROTOCOL)"
                      : "en TIME_WAIT, un port ephemere : rendu (IP_PROTOCOL 0), getsockname le montre");
        close(s);
    }
    close(l);
}

/* Une socket dont le connect non bloquant est refusé, sans que rien ne l'ait encore vu. */
static int refusee(int ferme)
{
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in x = lo(ferme);
    connect(s, (void *)&x, sizeof x);
    struct pollfd p = { s, POLLOUT, 0 };
    poll(&p, 1, 1000);
    return s;
}

/* bind de `ip`:`port` : son errno. */
static long lier_a(int s, uint32_t ip, int port)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(ip) };
    return erreur(bind(s, (void *)&a, sizeof a));
}

/* Le port est-il tenu (EADDRINUSE pour une autre socket), à cette adresse, ou à une quelconque ? */
static int tenu_a(uint32_t ip, int port)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    long e = lier_a(s, ip, port);
    close(s);
    return e == EADDRINUSE;
}

static int tenu(int port)
{
    return tenu_a(INADDR_ANY, port);
}

/* Une entrée de TIME_WAIT a-t-elle ce port ? Une connexion finie d'un essai d'avant, que connect et
 * bind peuvent partager (vers un autre port, à une autre adresse) : ce port ne se dirait pas rendu. */
static int en_temps_d_attente(int port)
{
    char ligne[256];
    unsigned p, etat;
    int trouve = 0;
    FILE *f = fopen("/proc/net/tcp", "r");
    while (f && !trouve && fgets(ligne, sizeof ligne, f))
        trouve = sscanf(ligne, "%*d: %*x:%x %*x:%*x %x", &p, &etat) == 2 && (int)p == port && etat == TCP_TIME_WAIT;
    if (f)
        fclose(f);
    return trouve;
}

/* bind ne demande qu'une socket à TCP_CLOSE et sans port (`__inet_bind`) : aussi une dont la
 * connexion est finie, refusée, coupée ou en TIME_WAIT, sans qu'un connect l'ait vu. Elle
 * change d'adresse et n'a plus de pair ; son erreur, ses octets et ce que connect et listen
 * en savent restent. Le port pris ainsi est à elle : une fin déjà passée ne le rend pas. */
static void lier_apres_la_fin(void)
{
    const uint32_t deux = 0x7f4d0002;   /* 127.77.0.2, que nul autre essai ne prend : pas de TIME_WAIT */
    int ferme = port_ferme(), un = 1;
    struct sockaddr_in f = lo(ferme);
    struct sockaddr u = { .sa_family = AF_UNSPEC };
    uint32_t ip;
    char b[8];
    int s = refusee(ferme);
    while (en_temps_d_attente(port_de(s))) {
        close(s);
        s = refusee(ferme);
    }
    int m = masque(s), ancien = port_de(s);
    struct sockaddr_in d;
    socklen_t l = sizeof d;
    int avant = option(s, IPPROTO_IP, IP_MTU) > 0 && getsockopt(s, SOL_SOCKET, SO_PEERNAME, &d, &l) == 0;
    int ok = lier_a(s, deux, 0) == 0;
    int p = adresse_de(s, &ip);
    verifier(ok && p != 0 && ip == deux && option(s, IPPROTO_IP, IP_PROTOCOL) == p && masque(s) == m && (m & POLLERR) && !tenu(ancien),
             "bind apres un connect non bloquant refuse : 0, un port neuf, l'ancien rendu, l'erreur en attente");
    verifier(avant && option(s, IPPROTO_IP, IP_MTU) == -1000 - ENOTCONN && erreur(getsockopt(s, SOL_SOCKET, SO_PEERNAME, &d, &l)) == ENOTCONN,
             "plus de route ni de pair : IP_MTU, SO_PEERNAME ENOTCONN");
    /* Des options qui repassent par la connexion finie. */
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &un, sizeof un);
    setsockopt(s, IPPROTO_TCP, TCP_QUICKACK, &un, sizeof un);
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &un, sizeof un);
    verifier(tenu(p) && lier_a(s, deux, 0) == EINVAL && erreur(listen(s, 1)) == EINVAL, "ce port est tenu ; bind encore, listen : EINVAL");
    ok = erreur(connect(s, (void *)&f, sizeof f)) == ECONNREFUSED && adresse_de(s, &ip) == p && ip == deux && tenu(p);
    ok &= lier_a(s, deux, 0) == EINVAL && listen(s, 1) == 0 && adresse_de(s, &ip) == p;
    close(s);
    verifier(ok && !tenu_a(deux, p), "le connect suivant dit ECONNREFUSED et laisse le port, listen s'en sert, close le rend");

    s = refusee(ferme);
    ok = option(s, SOL_SOCKET, SO_ERROR) == ECONNREFUSED && lier_a(s, INADDR_ANY, 0) == 0;
    p = adresse_de(s, &ip);
    ok &= ip == INADDR_ANY && erreur(connect(s, (void *)&f, sizeof f)) == ECONNABORTED && port_de(s) == p;
    ok &= erreur(connect(s, (void *)&f, sizeof f)) == EINPROGRESS && port_de(s) == p;
    attendre_ms(20);
    ok &= option(s, SOL_SOCKET, SO_ERROR) == ECONNREFUSED && lier_a(s, INADDR_LOOPBACK, 0) == 0;
    verifier(ok, "l'erreur deja lue : bind 0, connect ECONNABORTED ; refusee encore : bind 0 encore");
    close(s);

    s = refusee(ferme);
    p = port_ferme();
    ok = lier_a(s, INADDR_LOOPBACK, p) == 0 && erreur(connect(s, (void *)&f, sizeof f)) == ECONNREFUSED && port_de(s) == p;
    ok &= erreur(connect(s, (void *)&f, sizeof f)) == EINPROGRESS;
    attendre_ms(20);
    verifier(ok && lier_a(s, INADDR_LOOPBACK, 0) == EINVAL && port_de(s) == p && tenu(p), "bind d'un port nomme : la fin suivante ne le rend pas, bind EINVAL");
    close(s);

    int autre = socket(AF_INET, SOCK_STREAM, 0);
    lier_a(autre, INADDR_ANY, 0);
    s = refusee(ferme);
    p = port_de(s);
    ok = lier_a(s, deux, port_de(autre)) == EADDRINUSE && adresse_de(s, &ip) == p && ip == INADDR_ANY;
    verifier(ok && lier_a(s, deux, 0) == 0 && adresse_de(s, &ip) != 0 && ip == deux, "bind d'un port pris : EADDRINUSE, l'adresse effacee, puis bind 0");
    close(s);
    s = refusee(ferme);
    setsockopt(s, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, &un, sizeof un);
    ok = lier_a(s, deux, 0) == 0 && adresse_de(s, &ip) == 0 && ip == deux && lier_a(s, deux + 1, 0) == 0
         && option(s, IPPROTO_IP, IP_MTU) == -1000 - ENOTCONN;
    ok &= erreur(connect(s, (void *)&f, sizeof f)) == ECONNREFUSED && adresse_de(s, &ip) == 0 && ip == deux + 1;
    verifier(ok, "IP_BIND_ADDRESS_NO_PORT apres le refus : l'adresse seule, port 0, et un second bind");
    /* L'adresse choisie, puis effacée, par un port pris ou par un bind de 0.0.0.0 : le
     * connect en prend une, qui reste (SOCK_BINDADDR_LOCK ne s'efface pas). */
    for (int i = 0; i < 2; i++) {
        ok = i == 0 ? lier_a(s, deux, port_de(autre)) == EADDRINUSE : lier_a(s, INADDR_ANY, 0) == 0;
        ok &= adresse_de(s, &ip) == 0 && ip == INADDR_ANY;
        connect(s, (void *)&f, sizeof f);
        attendre_ms(20);
        ok &= erreur(connect(s, (void *)&f, sizeof f)) == ECONNREFUSED && adresse_de(s, &ip) != 0 && ip == INADDR_LOOPBACK;
        verifier(ok, i == 0 ? "une adresse choisie, puis effacee par un port pris : celle de la connexion reste"
                            : "ou par un bind de 0.0.0.0 : de meme");
    }
    close(s);
    /* Une diffusion : connect la remplace par la source de sa route, qui reste, avec le port. */
    s = socket(AF_INET, SOCK_STREAM, 0);
    p = port_ferme();
    ok = lier_a(s, INADDR_BROADCAST, p) == 0 && adresse_de(s, &ip) == p && ip == INADDR_BROADCAST;
    ok &= erreur(connect(s, (void *)&f, sizeof f)) == ECONNREFUSED && adresse_de(s, &ip) == p && ip == INADDR_LOOPBACK;
    close(autre);
    autre = socket(AF_INET, SOCK_STREAM, 0);
    verifier(ok && lier_a(autre, INADDR_LOOPBACK, p) == EADDRINUSE && lier_a(autre, deux, p) == 0,
             "bind d'une diffusion et d'un port nomme, connect refuse : liee a la source de sa route");
    close(s);
    close(autre);

    int c, a;
    paire(&c, &a);
    send(a, "abc", 3, 0);
    attendre_ms(8);
    couper(a);
    attendre_ms(8);
    ok = lier_a(c, deux, 0) == 0;
    p = adresse_de(c, &ip);
    ok &= ip == deux && recv(c, b, sizeof b, 0) == 3 && erreur(recv(c, b, sizeof b, 0)) == ECONNRESET && lier_a(c, deux, 0) == EINVAL;
    ok &= erreur(connect(c, (void *)&f, sizeof f)) == EISCONN && erreur(listen(c, 1)) == EINVAL && tenu(p);
    verifier(ok, "bind apres un RST : 0, ses octets puis ECONNRESET, connect EISCONN, listen EINVAL");
    ok = connect(c, &u, sizeof u) == 0 && adresse_de(c, &ip) == p && ip == deux && tenu(p) && lier_a(c, deux, 0) == EINVAL;
    close(c);
    verifier(ok && !tenu_a(deux, p), "puis AF_UNSPEC : le port reste a elle, close le rend");

    paire(&c, &a);
    ancien = port_de(c);
    shutdown(c, SHUT_WR);
    ok = recv(a, b, sizeof b, 0) == 0 && send(a, "abcd", 4, 0) == 4;
    close(a);
    attendre_ms(8);
    ok &= lier_a(c, deux, 0) == 0;
    p = adresse_de(c, &ip);
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &un, sizeof un);
    setsockopt(c, IPPROTO_TCP, TCP_QUICKACK, &un, sizeof un);
    ok &= ip == deux && tenu(p) && tenu(ancien) && recv(c, b, sizeof b, 0) == 4 && recv(c, b, sizeof b, 0) == 0 && tenu(p);
    close(c);
    verifier(ok && !tenu_a(deux, p) && tenu(ancien), "bind en TIME_WAIT : 0, ses octets puis la fin ; close rend ce port, pas celui de TIME_WAIT");

    int port, e = ecoute(&port, 4);
    struct sockaddr_in x = lo(port);
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&x, sizeof x);
    couper(c);
    attendre_ms(8);
    a = accept(e, NULL, NULL);
    verifier(lier_a(a, deux, 0) == 0 && adresse_de(a, &ip) != port && ip == deux && erreur(recv(a, b, sizeof b, 0)) == ECONNRESET,
             "bind d'une fille coupee avant accept : 0, son erreur en attente");
    close(a);
    close(e);

    s = socket(AF_INET, SOCK_STREAM, 0);
    lier_a(s, INADDR_LOOPBACK, 0);
    p = port_de(s);
    ok = connect(s, &u, sizeof u) == 0 && adresse_de(s, &ip) == p && ip == INADDR_LOOPBACK && tenu(p) && lier_a(s, INADDR_LOOPBACK, 0) == EINVAL;
    verifier(ok, "bind d'un port automatique, puis AF_UNSPEC : le port reste a elle");
    close(s);
}

/* L'index de la carte et notre adresse (dans l'ordre du réseau) : celle
 * qu'une socket UDP connectée à 192.0.2.1 prend (rien ne part), et
 * l'interface par laquelle arrive un datagramme qu'elle s'envoie (la route de
 * notre adresse est celle de la carte). 0 : pas de carte. */
static int carte_et_adresse(uint32_t *moi)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0), r = socket(AF_INET, SOCK_DGRAM, 0), un = 1, carte = 0;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(0xc0000201) };
    socklen_t l = sizeof a;
    if (connect(s, (void *)&a, sizeof a) == 0 && getsockname(s, (void *)&a, &l) == 0) {
        *moi = a.sin_addr.s_addr;
        a.sin_port = 0;
        setsockopt(r, IPPROTO_IP, IP_PKTINFO, &un, sizeof un);
        l = sizeof a;
        if (bind(r, (void *)&a, sizeof a) == 0 && getsockname(r, (void *)&a, &l) == 0
            && sendto(s, "x", 1, 0, (void *)&a, sizeof a) == 1) {
            char o[4], c[CMSG_SPACE(sizeof(struct in_pktinfo))];
            struct iovec v = { o, sizeof o };
            struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c };
            struct pollfd p = { r, POLLIN, 0 };
            if (poll(&p, 1, 1000) == 1 && recvmsg(r, &m, 0) == 1)
                for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
                    if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO)
                        carte = ((struct in_pktinfo *)CMSG_DATA(h))->ipi_ifindex;
        }
    }
    close(s);
    close(r);
    return carte;
}

/* L'interface d'IP_PKTOPTIONS de la fille (son `mc_index`) : -1 sans message. */
static int interface_pktoptions(int f)
{
    char o[128];
    socklen_t n = sizeof o;
    if (getsockopt(f, IPPROTO_IP, IP_PKTOPTIONS, o, &n) != 0)
        return -1;
    struct msghdr m = { .msg_control = o, .msg_controllen = n };
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
        if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO)
            return ((struct in_pktinfo *)CMSG_DATA(h))->ipi_ifindex;
    return -1;
}

/* Une socket TCP liée à l'interface `k` (0 : non liée), puis à 0.0.0.0:`port`
 * (0 : un port éphémère) ; elle écoute si `ecouter`. -errno si bind échoue. */
static int liee_a(int k, int port, int ecouter)
{
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (k)
        setsockopt(s, SOL_SOCKET, SO_BINDTOIFINDEX, &k, sizeof k);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    if (bind(s, (void *)&a, sizeof a) != 0) {
        int e = errno;
        close(s);
        return -e;
    }
    if (ecouter)
        listen(s, 4);
    return s;
}

/* La fille de l'écoute `l` (non bloquante), attendue au plus `ms` ms ; -1 sans. */
static int accepter(int l, int ms)
{
    struct pollfd p = { l, POLLIN, 0 };
    poll(&p, 1, ms);
    return accept(l, NULL, NULL);
}

/* Connecte une socket neuve (liée à `k`, 0 : non) vers `vers`:`port` ; attend au
 * plus `ms` ms. Rend la socket, son erreur (SO_ERROR, ou EINPROGRESS si rien
 * n'est venu) dans `*e`. */
static int connecter_par(int k, uint32_t vers, int port, int ms, int *e)
{
    int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (k)
        setsockopt(c, SOL_SOCKET, SO_BINDTOIFINDEX, &k, sizeof k);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = vers };
    if (connect(c, (void *)&a, sizeof a) == 0) {
        *e = 0;
        return c;
    }
    *e = errno;
    if (*e != EINPROGRESS)
        return c;
    struct pollfd p = { c, POLLOUT, 0 };
    if (poll(&p, 1, ms) != 1)
        return c;
    socklen_t l = sizeof *e;
    getsockopt(c, SOL_SOCKET, SO_ERROR, e, &l);
    return c;
}

/* Les sockets TCP liées à une interface (SO_BINDTODEVICE, mesurées sous Linux 6.18) :
 * deux écoutes du même port, liées à lo et à la carte, coexistent, une troisième non
 * liée non ; chacune ne voit que les connexions qui arrivent par son interface (celle de
 * la route : notre adresse arrive par la carte), et ses filles sont liées comme elle ;
 * un client lié à lo vers notre adresse n'aboutit jamais (le SYN-ACK revient par la
 * carte) ; IP_PKTOPTIONS dit l'interface de la poignée de main ; IP_MTU dit ENOTCONN
 * après la liaison, jusqu'au segment suivant qui trouve sa route ; une interface qui
 * n'existe pas : ENODEV au connect. */
static void liees(void)
{
    uint32_t moi, boucle = htonl(INADDR_LOOPBACK);
    int carte = carte_et_adresse(&moi), e, un = 1;
    if (!carte) {
        verifier(1, "pas de carte : les sockets liees a une interface, sautees");
        return;
    }
    int l1 = liee_a(1, 0, 1), port = port_de(l1), lc = liee_a(carte, port, 1), ln = liee_a(0, port, 0);
    verifier(l1 >= 0 && lc >= 0 && ln == -EADDRINUSE, "deux ecoutes d'un port, liees a lo et a la carte : permis ; non liee : EADDRINUSE");
    int c = connecter_par(0, boucle, port, 1000, &e), f = accepter(l1, 1000), g = accept(lc, NULL, NULL);
    int ok = e == 0 && f >= 0 && g < 0 && option(f, SOL_SOCKET, SO_BINDTOIFINDEX) == 1;
    close(c);
    close(f);
    c = connecter_par(0, moi, port, 1000, &e);
    f = accepter(lc, 1000);
    g = accept(l1, NULL, NULL);
    verifier(ok && e == 0 && f >= 0 && g < 0 && option(f, SOL_SOCKET, SO_BINDTOIFINDEX) == carte,
             "vers 127.0.0.1 : l'ecoute liee a lo ; vers notre adresse : celle de la carte ; chaque fille liee comme son ecoute");
    close(c);
    close(f);
    close(lc);
    c = connecter_par(0, moi, port, 1000, &e);
    verifier(e == ECONNREFUSED, "l'ecoute de la carte fermee, vers notre adresse : ECONNREFUSED (celle de lo ne la voit pas)");
    close(c);
    close(l1);

    /* Un client lié à lo vers notre adresse : son SYN part par lo, le SYN-ACK revient par
     * la route de notre adresse (la carte), qu'il ne voit pas. */
    int l = liee_a(0, 0, 1);
    port = port_de(l);
    c = connecter_par(1, moi, port, 500, &e);
    verifier(e == EINPROGRESS && accept(l, NULL, NULL) < 0, "client lie a lo vers notre adresse : en cours, jamais accepte");
    couper(c);

    /* IP_PKTOPTIONS : l'interface de la poignée de main (`inet_iif`). */
    setsockopt(l, IPPROTO_IP, IP_PKTINFO, &un, sizeof un);
    int vu[3];
    struct { int k; uint32_t vers; } cas[3] = { { 0, moi }, { 0, boucle }, { carte, moi } };
    for (int i = 0; i < 3; i++) {
        c = connecter_par(cas[i].k, cas[i].vers, port, 1000, &e);
        f = accepter(l, 1000);
        vu[i] = e == 0 && f >= 0 ? interface_pktoptions(f) : -2;
        close(c);
        close(f);
    }
    verifier(vu[0] == carte && vu[1] == 1 && vu[2] == carte,
             "IP_PKTOPTIONS de la fille : la carte vers notre adresse, lo vers 127.0.0.1, la carte pour un client lie a elle");
    close(l);

    /* IP_MTU d'une connexion liée après coup. */
    l = liee_a(0, 0, 1);
    port = port_de(l);
    c = connecter_par(0, boucle, port, 1000, &e);
    f = accepter(l, 1000);
    int avant = option(c, IPPROTO_IP, IP_MTU);
    setsockopt(c, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3);
    int apres = option(c, IPPROTO_IP, IP_MTU);
    send(c, "abc", 3, 0);
    struct pollfd p = { f, POLLIN, 0 };
    ok = poll(&p, 1, 1000) == 1;
    verifier(e == 0 && avant == 65535 && apres == -1000 - ENOTCONN && ok && option(c, IPPROTO_IP, IP_MTU) == 65535,
             "connectee a 127.0.0.1, liee a lo : IP_MTU ENOTCONN, puis 65535 apres un envoi");
    /* Un IP_TOS qui change l'oublie aussi (`__ip_sock_set_tos` : `sk_dst_reset`), pas un
     * qui ne change rien. */
    char lu[4];
    recv(f, lu, sizeof lu, 0);
    int tos_meme = poser(c, IP_TOS, 0) == 0 ? option(c, IPPROTO_IP, IP_MTU) : -1;
    int tos_change = poser(c, IP_TOS, 0x10) == 0 ? option(c, IPPROTO_IP, IP_MTU) : -1;
    send(c, "d", 1, 0);
    ok = recv(f, lu, sizeof lu, 0) == 1;
    verifier(tos_meme == 65535 && tos_change == -1000 - ENOTCONN && ok && option(c, IPPROTO_IP, IP_MTU) == 65535,
             "puis IP_TOS : le meme garde la route, un autre l'oublie jusqu'au segment suivant");
    couper(c);
    couper(f);
    /* Liée à la carte, une connexion de 127.0.0.1 n'a plus de route (une source de la
     * boucle par une carte) : rien ne part, IP_MTU reste ENOTCONN. Ce qui est écrit attend
     * (`tcp_write_xmit` s'arrête sur l'échec de son envoi) : rien en vol, rien de renvoyé ;
     * la sonde le réessaie (`tcp_check_probe_timer`, puis `tcp_send_probe0`, après 200 ms
     * au moins : ses essais comptés). */
    c = connecter_par(0, boucle, port, 1000, &e);
    f = accepter(l, 1000);
    setsockopt(c, SOL_SOCKET, SO_BINDTOIFINDEX, &carte, sizeof carte);
    send(c, "abc", 3, 0);
    p.fd = f;
    ok = poll(&p, 1, 700) == 0;
    struct tcp_info ti;
    socklen_t tl = sizeof ti;
    ok = ok && getsockopt(c, IPPROTO_TCP, TCP_INFO, &ti, &tl) == 0;
    verifier(e == 0 && ok && option(c, IPPROTO_IP, IP_MTU) == -1000 - ENOTCONN && ti.tcpi_unacked == 0 && ti.tcpi_total_retrans == 0
                 && ti.tcpi_probes >= 1 && ioctl_de(c, SIOCOUTQNSD) == 3,
             "connectee a 127.0.0.1, liee a la carte : rien ne part ni n'est en vol, la sonde reessaie ; IP_MTU ENOTCONN");
    couper(c);
    couper(f);
    close(l);
    /* Un SYN sans réponse (l'écoute, sa file pleine, l'ignore), puis liée à la carte : ses
     * renvois n'ont pas de route ; ils ne partent pas et ne comptent pas
     * (`__tcp_retransmit_skb` : `rebuild_header` d'abord), le minuteur recule quand même
     * (le premier à 1 s). */
    int pp, lp = ecoute(&pp, 0);
    struct sockaddr_in xp = lo(pp);
    int c1 = socket(AF_INET, SOCK_STREAM, 0);
    connect(c1, (void *)&xp, sizeof xp);
    c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    ok = connect(c, (void *)&xp, sizeof xp) < 0 && errno == EINPROGRESS;
    setsockopt(c, SOL_SOCKET, SO_BINDTOIFINDEX, &carte, sizeof carte);
    usleep(1300000);
    tl = sizeof ti;
    ok = ok && getsockopt(c, IPPROTO_TCP, TCP_INFO, &ti, &tl) == 0;
    verifier(ok && ti.tcpi_state == TCP_SYN_SENT && ti.tcpi_retransmits >= 1 && ti.tcpi_total_retrans == 0,
             "un SYN sans reponse, puis liee a la carte : ses renvois ne partent pas, ni ne comptent ; le minuteur recule");
    close(c);
    close(c1);
    close(lp);

    /* Une interface qui n'existe pas (SO_BINDTOIFINDEX ne le vérifie pas) : ENODEV. */
    c = connecter_par(9999, boucle, 9, 100, &e);
    verifier(e == ENODEV, "liee a l'index 9999 : connect ENODEV");
    close(c);
}

/* La file d'envoi (`sk_wmem_queued`, que dit SO_MEMINFO) : ce qu'elle garde. */
static unsigned file_envoi(int s)
{
    unsigned m[9] = {0};
    socklen_t l = sizeof m;
    getsockopt(s, SOL_SOCKET, SO_MEMINFO, m, &l);
    return m[5];
}

/* Une connexion sur lo dont le client a SO_SNDBUF `sndbuf` (0 : rien) et la fille
 * SO_RCVBUF `rcvbuf` (0 : rien), posés avant la poignée de main. */
static void paire_reglee(int *c, int *a, int sndbuf, int rcvbuf)
{
    int port, l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in x = lo(0);
    if (rcvbuf)
        setsockopt(l, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    bind(l, (void *)&x, sizeof x);
    listen(l, 1);
    port = port_de(l);
    *c = socket(AF_INET, SOCK_STREAM, 0);
    if (sndbuf)
        setsockopt(*c, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf);
    x = lo(port);
    connect(*c, (void *)&x, sizeof x);
    *a = accept(l, NULL, NULL);
    close(l);
}

/* Attend que qui ne lit pas ait fini d'absorber ce qui arrivait de `c` : sa fenêtre fermée
 * (tcpi_snd_wnd 0) et plus rien en vol (SIOCOUTQ égal à SIOCOUTQNSD : tout ce qui est parti
 * est acquitté), 5 s au plus (au-delà, la mesure se fait quand même, et sa vérification
 * échoue). Le dernier sk_buff qu'il prend n'est acquitté que par son ACK retardé : mesuré sous
 * 6.18.33, 2048 octets sont en vol juste après le 16e envoi, acquittés 42 à 46 ms plus tard
 * (TCP_DELACK_MIN vaut 40 ms, et le délai grandit avec l'écart entre les arrivées, jusqu'au
 * RTO). Une attente fixe de 50 ms ne laissait que 10 ms à cet ACK : sous une machine chargée,
 * ou chez nous sous QEMU, il arrivait entre les deux mesures et rognait la file d'un sk_buff
 * (188 octets de moins par envoi, 316 en MSG_ZEROCOPY). Une attente fixe plus longue ne ferait
 * que déplacer la course ; l'état attendu, lui, se lit. */
static void attendre_fenetre_fermee(int c)
{
    for (int i = 0; i < 1250 && (champ(c, TCPI_SND_WND) != 0 || ioctl_de(c, SIOCOUTQ) != ioctl_de(c, SIOCOUTQNSD)); i++)
        attendre_ms(4);
}

/* Envoie des morceaux de 8 Kio de `p` (MSG_ZEROCOPY ou non) à qui ne lit pas, jusqu'à EAGAIN ;
 * rend ce qu'a pris chacun, en moyenne, de la file d'envoi, entre le 16e et le 32e : chaque
 * mesure attend que l'autre ait fini d'absorber ce qui lui arrivait. */
static unsigned remplir_par_8_kio(char *p, int zc)
{
    int c, a, un = 1;
    paire_reglee(&c, &a, 0, 4096);
    if (zc)
        setsockopt(c, SOL_SOCKET, SO_ZEROCOPY, &un, sizeof un);
    unsigned q16 = 0, q32 = 0;
    for (int i = 1; i <= 32 && send(c, p, 8192, MSG_DONTWAIT | (zc ? MSG_ZEROCOPY : 0)) == 8192; i++) {
        if (i == 16 || i == 32)
            attendre_fenetre_fermee(c);
        if (i == 16)
            q16 = file_envoi(c);
        if (i == 32)
            q32 = file_envoi(c);
    }
    close(c), close(a);
    return (q32 - q16) / 16;
}

/* La TSO de lo : un sk_buff de plusieurs segments (TCP_MAXSEG 1000 : des segments de 988
 * octets) y passe entier, en un paquet. Le récepteur compte ses segments (tcpi_segs_in,
 * tcpi_data_segs_in : 4), mesure leur taille (tcpi_rcv_mss 988, pas 3000), l'acquitte d'un
 * seul ACK (tcpi_segs_out + 1 ; l'émetteur, tcpi_segs_in + 1) et le garde à la taille vraie
 * qu'il avait chez l'émetteur : sa tête et ses octets, 3960 (SO_MEMINFO). Découpé en quatre
 * paquets, il en aurait coûté quatre têtes, et trois ACK de plus (le mode « quickack »).
 *
 * Deux choses y dépendent de l'instant, sous Linux aussi. Un sk_buff ne porte que ce que le
 * débit estimé envoie en une milliseconde (`tcp_tso_autosize`) : après une poignée de main de
 * plus de 5 ms (une machine chargée), 3000 octets en font deux (mesuré : deux fois sur cent
 * chez nous, quatorze calculs à côté de QEMU). Et la sonde de fin de rafale renvoie le dernier
 * segment si l'ACK tarde de quelques millisecondes. On recommence alors, cent fois au plus. */
static void tso_de_lo(void)
{
    static char b[3000];
    int ok = 0, mesure = 0;
    for (int essai = 0; essai < 100 && !mesure; essai++) {
        int port, l = ecoute(&port, 1), un = 1, mss = 1000;
        int c = socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(c, IPPROTO_TCP, TCP_MAXSEG, &mss, sizeof mss);
        setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &un, sizeof un);
        struct sockaddr_in x = lo(port);
        connect(c, (void *)&x, sizeof x);
        int a = accept(l, NULL, NULL);
        close(l);
        if (champ(c, TCPI_RTT) < 2000) {
            attendre_ms(20);
            uint32_t in0 = champ(a, TCPI_SEGS_IN), din0 = champ(a, TCPI_DATA_SEGS_IN), out0 = champ(a, TCPI_SEGS_OUT);
            uint32_t cin0 = champ(c, TCPI_SEGS_IN), cdout0 = champ(c, TCPI_DATA_SEGS_OUT);
            ok = send(c, b, sizeof b, 0) == (long)sizeof b;
            attendre_ms(50);
            unsigned m[9] = {0};
            socklen_t lm = sizeof m;
            getsockopt(a, SOL_SOCKET, SO_MEMINFO, m, &lm);
            ok &= champ(a, TCPI_SEGS_IN) - in0 == 4 && champ(a, TCPI_DATA_SEGS_IN) - din0 == 4 && champ(a, TCPI_RCV_MSS) == 988
                && champ(a, TCPI_SEGS_OUT) - out0 == 1 && champ(c, TCPI_SEGS_IN) - cin0 == 1
                && champ(c, TCPI_DATA_SEGS_OUT) - cdout0 == 4 && m[0] == 960 + 3000;
            mesure = champ(c, TCPI_TOTAL_RETRANS) == 0;
        }
        close(c), close(a);
    }
    verifier(mesure && ok, "TSO de lo : 3000 octets en segments de 988, un paquet : 4 segments recus, rcv_mss 988, un ACK, 3960 octets");
}

/* Un sk_buff de TCP de plus de 64 Kio par lo : deux segments de plus de 32 Kio (le minimum de
 * tcp_tso_segs, quand tcp_grow_skb y absorbe le suivant), dont la trame dépasse ce que lo
 * prend d'un coup (gso_ipv4_max_size). GSO le découpe en ses segments avant lo
 * (gso_features_check), et le récepteur reçoit tout aussitôt : chaque lecture d'une file
 * pleine rouvre la fenêtre, et ce qu'y envoie l'émetteur est arrivé quand elle revient
 * (mesuré sous 6.18.33 : 2,6 Mo écrits jusqu'à EAGAIN, lus par 64 Kio sans jamais attendre).
 * Sans le découpage, la longueur de l'en-tête IP (16 bits) débordait : le récepteur perdait
 * 64 Kio, et attendait un renvoi (le RTO). */
static long long compteur_ip(const char *nom)
{
    static char t[8192];
    FILE *f = fopen("/proc/net/snmp", "r");
    size_t n = f ? fread(t, 1, sizeof t - 1, f) : 0;
    if (f)
        fclose(f);
    t[n] = 0;
    /* La ligne des noms d'Ip, puis celle des valeurs, colonne pour colonne. */
    char *noms = strstr(t, "Ip: "), *valeurs = noms ? strstr(noms + 1, "Ip: ") : NULL;
    if (!valeurs)
        return -1;
    for (char *x = noms + 4, *v = valeurs + 4; *x != '\n' && *v;) {
        size_t l = strcspn(x, " \n");
        if (l == strlen(nom) && strncmp(x, nom, l) == 0)
            return atoll(v);
        x += l + (x[l] == ' ');
        v += strcspn(v, " \n");
        v += *v == ' ';
    }
    return -1;
}

static void gso_avant_lo(void)
{
    static char b[65536];
    int c, a;
    paire(&c, &a);
    fcntl(c, F_SETFL, O_NONBLOCK);
    long r, ecrit = 0, lu = 0;
    long long entres = compteur_ip("InReceives"), sortis = compteur_ip("OutRequests");
    while ((r = send(c, b, sizeof b, 0)) > 0)
        ecrit += r;
    while (lu < ecrit && (r = recv(a, b, sizeof b, MSG_DONTWAIT)) > 0)
        lu += r;
    entres = compteur_ip("InReceives") - entres, sortis = compteur_ip("OutRequests") - sortis;
    verifier(ecrit > 1000000 && lu == ecrit, "GSO avant lo : un sk_buff de plus de 64 Kio arrive en ses segments, une file pleine se lit sans attendre");
    /* IP compte le sk_buff une fois, avant GSO (OutRequests, à __ip_local_out) ; chacun de ses
     * segments à l'arrivée (InReceives). Sur une machine où d'autres programmes parlent, leur
     * trafic s'ajoute aux deux : la vingtaine de sk_buff découpés reste au-dessus du bruit. */
    verifier(sortis > 0 && entres > sortis, "GSO avant lo : IP compte le sk_buff une fois a l'envoi, ses segments a l'arrivee");
    close(c), close(a);
}

/* La file d'envoi comptée comme Linux (mesuré sous 6.18.33 ; notre
 * inet/src/tcp/tranches.rs) : un `sk_buff` coûte une tête de 960 octets et ses données ; la
 * queue, tant qu'elle n'est pas partie, grandit jusqu'à sa taille visée (la moitié de la plus
 * grande fenêtre de l'autre), même au-delà de SO_SNDBUF ; un `sk_buff` neuf ne se fait que
 * sous SO_SNDBUF, sauf le premier d'une connexion sans rien en file ; MSG_EOR le finit, et
 * le suivant le fait partir même bouché ; MSG_OOB pousse tout. Le SYN est un `sk_buff`
 * jusqu'à son ACK. POLLOUT : le libre, au moins la moitié de la file. MSG_ZEROCOPY compte les
 * pages entières qu'il épingle, à chaque envoi, même déjà épinglées. */
static void file_d_envoi(void)
{
    static char b[1 << 20];
    int c, a, un = 1;
    /* Bouchée. */
    paire(&c, &a);
    setsockopt(c, IPPROTO_TCP, TCP_CORK, &un, sizeof un);
    send(c, b, 100, 0);
    unsigned q1 = file_envoi(c);
    send(c, b, 100, 0);
    unsigned q2 = file_envoi(c);
    send(c, b, 1, MSG_EOR);
    unsigned q3 = file_envoi(c);
    send(c, b, 100, 0);
    attendre_ms(20);
    unsigned q4 = file_envoi(c);
    int outq = -1;
    ioctl(c, SIOCOUTQ, &outq);
    send(c, b, 100, MSG_OOB);
    attendre_ms(20);
    unsigned q5 = file_envoi(c);
    verifier(q1 == 960 + 100 && q2 == 960 + 200 && q3 == 960 + 201 && q4 == 960 + 100 && outq == 100 && q5 == 0,
             "file d'envoi bouchee : 960 octets par sk_buff et ses donnees ; MSG_EOR le finit, le suivant le pousse ; MSG_OOB pousse tout");
    close(c), close(a);
    /* SO_SNDBUF minimal (4608), bouchée : la queue grandit sans le regarder ; le sk_buff
     * neuf qu'il faudrait après MSG_EOR ne passe plus. */
    paire_reglee(&c, &a, 1, 0);
    setsockopt(c, IPPROTO_TCP, TCP_CORK, &un, sizeof un);
    int ok = option(c, SOL_SOCKET, SO_SNDBUF) == 4608;
    for (unsigned i = 1; i <= 6; i++)
        ok &= send(c, b, 3000, MSG_DONTWAIT) == 3000 && file_envoi(c) == 960 + 3000 * i;
    ok &= send(c, b, 3000, MSG_DONTWAIT | MSG_EOR) == 3000;
    ok &= erreur(send(c, b, 3000, MSG_DONTWAIT)) == EAGAIN && file_envoi(c) == 960 + 21000 && !(masque(c) & POLLOUT);
    verifier(ok, "SO_SNDBUF minimal, bouchee : 21 000 octets dans un sk_buff, au-dela de SO_SNDBUF ; un neuf : EAGAIN, pas de POLLOUT");
    close(c), close(a);
    /* SO_SNDBUF à 4096 (8192) : un envoi non bloquant de 1 Mio écrit le premier sk_buff, à
     * sa taille visée : la moitié de la fenêtre du SYN-ACK de lo (65 483). */
    paire_reglee(&c, &a, 4096, 0);
    long n = send(c, b, sizeof b, MSG_DONTWAIT);
    verifier(n == 32741, "SO_SNDBUF 4096 : un envoi non bloquant de 1 Mio ecrit 32 741 octets (la taille visee du premier sk_buff)");
    close(c), close(a);
    /* Le SYN, tant qu'il n'est pas acquitté (une file d'acceptation pleine le jette). */
    int port, l = ecoute(&port, 0);
    struct sockaddr_in x = lo(port);
    int c1 = socket(AF_INET, SOCK_STREAM, 0);
    connect(c1, (void *)&x, sizeof x);
    c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(c, (void *)&x, sizeof x);
    attendre_ms(20);
    unsigned syn = file_envoi(c), etablie = file_envoi(c1);
    verifier(syn == 960 && etablie == 0, "SO_MEMINFO en SYN_SENT : le sk_buff du SYN (960) ; etablie : rien");
    close(c), close(c1), close(l);
    /* POLLOUT : SO_SNDBUF fixé (65536), l'autre lit 4 Kio à la fois. */
    paire_reglee(&c, &a, 32768, 4096);
    while (send(c, b, 1000, MSG_DONTWAIT) > 0)
        ;
    int sndbuf = option(c, SOL_SOCKET, SO_SNDBUF), regle = 1, vu = 0;
    for (int i = 0; i < 400 && !vu; i++) {
        attendre_ms(2);
        unsigned q = file_envoi(c);
        int m = masque(c) & POLLOUT;
        regle &= (m != 0) == (q < (unsigned)sndbuf && 2 * ((unsigned)sndbuf - q) >= q);
        vu = m != 0;
        recv(a, b, 4096, MSG_DONTWAIT);
    }
    verifier(vu && regle, "POLLOUT quand SO_SNDBUF moins la file vaut au moins la moitie de la file (__sk_stream_is_writeable)");
    close(c), close(a);
    /* MSG_ZEROCOPY, bouché : chaque envoi compte ses pages entières. */
    paire(&c, &a);
    setsockopt(c, SOL_SOCKET, SO_ZEROCOPY, &un, sizeof un);
    setsockopt(c, IPPROTO_TCP, TCP_CORK, &un, sizeof un);
    char *p = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(p, 1, 4 * 4096);
    send(c, p, 100, MSG_ZEROCOPY);
    unsigned z1 = file_envoi(c);
    send(c, p + 100, 100, MSG_ZEROCOPY);
    unsigned z2 = file_envoi(c);
    send(c, p + 4000, 200, MSG_ZEROCOPY);
    unsigned z3 = file_envoi(c);
    send(c, b, 100, 0);
    unsigned z4 = file_envoi(c);
    /* 17 fragments au plus (quatre déjà pris : [0, 200), [4000, 4096) et [0, 104) de la page
     * suivante, la copie) : des envois d'un octet qui ne se suivent pas en font chacun un ; le
     * sk_buff plein part (il n'est plus la queue), 7 restent dans le suivant. */
    for (int i = 0; i < 20; i++)
        send(c, p + 8192 + (i % 2) * 8, 1, MSG_ZEROCOPY);
    attendre_ms(20);
    unsigned z5 = file_envoi(c);
    ioctl(c, SIOCOUTQ, &outq);
    verifier(z1 == 960 + 4096 && z2 == z1 + 4096 && z3 == z2 + 8192 && z4 == z3 + 100 && z5 == 960 + 7 * 4096 && outq == 7,
             "MSG_ZEROCOPY : les pages entieres epinglees, a chaque envoi ; 17 fragments par sk_buff");
    close(c), close(a);
    /* Une faute dans un morceau de l'iovec d'un envoi MSG_ZEROCOPY défait tout l'appel
     * (`skb_zerocopy_iter_stream` : `iov_iter_revert`, `___pskb_trim`) : EFAULT, rien d'écrit,
     * pas d'avis, la file d'envoi comme avant (la tranche vide est ôtée : `tcp_remove_empty_skb`,
     * `tcp_wmem_free_skb`) ; que le morceau fautif soit le premier ou le second (mesuré sous le
     * Linux de référence). Puis un envoi sain passe. */
    char *mal = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    paire(&c, &a);
    setsockopt(c, SOL_SOCKET, SO_ZEROCOPY, &un, sizeof un);
    unsigned avant_faute = file_envoi(c);
    struct iovec bon_puis_mal[2] = {{p, 1000}, {mal, 1000}}, mal_puis_bon[2] = {{mal, 1000}, {p, 1000}};
    struct msghdr mh = {.msg_iov = bon_puis_mal, .msg_iovlen = 2};
    long f1 = sendmsg(c, &mh, MSG_ZEROCOPY);
    int e1 = errno;
    mh.msg_iov = mal_puis_bon;
    long f2 = sendmsg(c, &mh, MSG_ZEROCOPY);
    int e2 = errno;
    attendre_ms(30);
    long lu_apres = recv(a, b, sizeof b, MSG_DONTWAIT);
    int pas_d_avis = recvmsg(c, &(struct msghdr){.msg_control = b, .msg_controllen = 64}, MSG_ERRQUEUE | MSG_DONTWAIT) < 0;
    unsigned apres_faute = file_envoi(c);
    long sain = send(c, p, 100, MSG_ZEROCOPY);
    verifier(f1 == -1 && e1 == EFAULT && f2 == -1 && e2 == EFAULT && lu_apres == -1 && pas_d_avis && apres_faute == avant_faute && sain == 100,
             "MSG_ZEROCOPY, un morceau de l'iovec qui faute : EFAULT, tout defait, rien envoye, pas d'avis ; un envoi sain ensuite");
    close(c), close(a);
    munmap(mal, 4096);
    /* Vers qui ne lit pas (SO_RCVBUF 4096 : des sk_buff de 2048, la moitié de sa fenêtre) : un
     * envoi de 8 Kio prend 4 têtes et ses octets, ou ses pages. */
    unsigned copie = remplir_par_8_kio(p, 0), alignes = remplir_par_8_kio(p, 1), decales = remplir_par_8_kio(p + 100, 1);
    printf("[linux] tcp : 8 Kio vers qui ne lit pas : %u, %u en MSG_ZEROCOPY, %u decales\n", copie, alignes, decales);
    verifier(copie == 8192 + 4 * 960 && alignes == 4 * (960 + 4096) && decales == 4 * 960 + 3 * 8192,
             "8 Kio en sk_buff de 2048 : 4 tetes, et les octets, ou les pages epinglees (deux de plus, decales)");
    munmap(p, 4 * 4096);
}

/* La mémoire de la file de lecture (`sk_rmem_alloc`, que dit SO_MEMINFO). */
static unsigned file_lecture(int s)
{
    unsigned m[9] = {0};
    socklen_t l = sizeof m;
    getsockopt(s, SOL_SOCKET, SO_MEMINFO, m, &l);
    return m[0];
}

/* Vingt envois de 4000 octets : chacun un sk_buff, dont les octets sont copiés à la suite
 * dans les pages de 32 Kio de l'émetteur (sk_page_frag_refill) ; un sk_buff qui passe d'une
 * page à la suivante a deux fragments. Le récepteur les fond jusqu'à 17 fragments : le 17e
 * envoi (de 64000 à 68000, à cheval sur la 2e et la 3e page) en fait un neuf, où se fondent
 * les trois suivants. La page ne resservit pas depuis son début quand l'émetteur rend ses
 * sk_buff acquittés : ce que le récepteur garde la tient (mesuré sous 6.18.33).
 *
 * Les envois partent d'un fil neuf (`b` : leurs octets). Chez Linux, la page des copies est
 * celle du fil (`sk_page_frag` : `current->task_frag`), que partagent toutes ses sockets, et
 * elle ne repart de son début que si plus rien d'autre ne la tient (`page_ref_count` 1). Dans
 * le fil principal, les vingt copies commençaient où les tests d'avant l'avaient laissée, ou
 * à son début, selon le moment où leurs sk_buff étaient rendus : décalées, elles passent deux
 * fois d'une page à l'autre avant le 16e envoi, qui fait alors le sk_buff neuf (mesuré sous
 * 6.18.33, cent essais de suite dans un même fil : 21 échecs, 43 en attendant l'ACK avant
 * chaque mesure, tous de cette forme ; un fil neuf par essai : aucun, avec comme sans
 * l'attente). Un fil neuf n'a pas de page (`dup_task_struct` : `task_frag.page` à NULL) : la
 * première copie en prend une neuve, à son début. Chez nous, chaque connexion a la sienne
 * (inet/src/tcp/tranches.rs) : neuve aussi. Un échec dit l'écart à l'attendu après chaque
 * envoi. */
static void *vingt_envois(void *b)
{
    int c, a, un = 1;
    paire(&c, &a);
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &un, sizeof un);
    unsigned v[20];
    for (int i = 0; i < 20; i++) {
        send(c, b, 4000, 0);
        attendre_ms(10);
        v[i] = file_lecture(a);
    }
    int ok = 1;
    for (int i = 0; i < 20; i++)
        ok &= v[i] == 960u + 4000u * (i + 1) + (i >= 16 ? 960u : 0u);
    if (!ok) {
        printf("[linux] tcp : file de lecture, l'ecart a l'attendu apres chaque envoi :");
        for (int i = 0; i < 20; i++)
            printf(" %d", (int)(v[i] - (960u + 4000u * (i + 1) + (i >= 16 ? 960u : 0u))));
        printf("\n");
    }
    verifier(ok, "file de lecture : 20 envois de 4000, le 17e fait un sk_buff neuf (17 fragments, la page des copies tenue)");
    close(c), close(a);
    return NULL;
}

/* La file de lecture en `sk_buff` (mesuré sous 6.18.33 ; notre inet/src/tcp/recus.rs) : ce qui
 * arrive à la suite du dernier `sk_buff` s'y fond (`tcp_try_coalesce`), et sa tête est rendue :
 * chaque envoi qui suit le premier ajoute moins que lui, et toujours autant ; la mémoire d'un
 * `sk_buff` fondu ne revient qu'à sa dernière lecture ; un FIN seul compte (un `sk_buff` vide),
 * jusqu'à la lecture qui rend 0 ; un FIN derrière des octets s'y fond. */
static void file_de_lecture(void)
{
    static char b[4000];
    int c, a, un = 1;
    unsigned r[4];
    paire(&c, &a);
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &un, sizeof un);
    for (int i = 0; i < 4; i++) {
        send(c, b, 1000, 0);
        attendre_ms(8);
        r[i] = file_lecture(a);
    }
    verifier(r[0] == 1960 && r[1] == 2960 && r[2] == 3960 && r[3] == 4960, "file de lecture : ce qui suit se fond, sa tete rendue (1960, puis 1000 de plus)");
    verifier(recv(a, b, 500, 0) == 500 && file_lecture(a) == r[3], "file de lecture : lue en partie, rien ne revient");
    verifier(recv(a, b, 3500, 0) == 3500 && file_lecture(a) == 0, "file de lecture : lue en entier, tout revient");
    shutdown(c, SHUT_WR);
    attendre_ms(8);
    unsigned f = file_lecture(a);
    verifier(f == 960 && recv(a, b, 10, 0) == 0 && file_lecture(a) == 0, "file de lecture : un FIN seul compte (960), jusqu'a la lecture de 0");
    close(c), close(a);
    paire(&c, &a);
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &un, sizeof un);
    send(c, b, 1000, 0);
    attendre_ms(8);
    unsigned d = file_lecture(a);
    shutdown(c, SHUT_WR);
    attendre_ms(8);
    verifier(file_lecture(a) == d && recv(a, b, 1000, 0) == 1000 && file_lecture(a) == 0 && recv(a, b, 10, MSG_DONTWAIT) == 0,
             "file de lecture : un FIN derriere des octets s'y fond");
    close(c), close(a);
    pthread_t fil;
    pthread_create(&fil, NULL, vingt_envois, b);
    pthread_join(fil, NULL);
}

/* L'avance de la réserve (`sk_forward_alloc`, SO_MEMINFO[4]) : la socket prend la mémoire de
 * TCP par pages, y charge chaque sk_buff à l'octet et rend les pages entières à chaque
 * décharge (mesuré sous 6.18.33 ; notre inet/src/reserve.rs). */
static int avance(int s)
{
    int m[9] = {0};
    socklen_t l = sizeof m;
    getsockopt(s, SOL_SOCKET, SO_MEMINFO, m, &l);
    return m[4];
}

static void la_reserve(void)
{
    static char b[40000];
    int c, a, un = 1;
    /* L'envoi bouché : une page prise pour la tête et ses 100 octets ; 100 de plus sur l'avance ;
     * puis tout acquitté, tout rendu. */
    paire(&c, &a);
    setsockopt(c, IPPROTO_TCP, TCP_CORK, &un, sizeof un);
    send(c, b, 100, 0);
    int e1 = avance(c);
    send(c, b, 100, 0);
    int e2 = avance(c);
    setsockopt(c, IPPROTO_TCP, TCP_CORK, &(int){0}, sizeof un);
    attendre_ms(20);
    verifier(e1 == 4096 - 1060 && e2 == 4096 - 1160 && avance(c) == 0, "reserve de l'envoi : 3036, 2936, puis tout rendu (0)");
    close(c), close(a);
    /* La réception : la taille vraie entière prévue, puis ce que la fusion ajoute chargé ; lue
     * en partie, rien ; lue en entier, rien ne reste. */
    paire(&c, &a);
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &un, sizeof un);
    int tailles[] = {100, 1000, 3000, 30000}, r[4];
    for (int i = 0; i < 4; i++) {
        send(c, b, tailles[i], 0);
        attendre_ms(8);
        r[i] = avance(a);
    }
    verifier(r[0] == 3036 && r[1] == 2036 && r[2] == 3132 && r[3] == 1804, "reserve de la reception : 3036, 2036, 3132, 1804");
    recv(a, b, 50, 0);
    int r5 = avance(a);
    while (recv(a, b, sizeof b, MSG_DONTWAIT) > 0)
        ;
    verifier(r5 == 1804 && avance(a) == 0, "reserve de la reception : lue en partie 1804, en entier 0");
    close(c), close(a);
    /* MSG_ZEROCOPY : un sk_buff pur ne charge pas ses pages ; une copie le rend ordinaire (ses
     * pages prévues puis chargées) ; la page épinglée ensuite est chargée sans prévision :
     * l'avance devient négative. */
    char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    paire(&c, &a);
    setsockopt(c, SOL_SOCKET, SO_ZEROCOPY, &un, sizeof un);
    setsockopt(c, IPPROTO_TCP, TCP_CORK, &un, sizeof un);
    send(c, p, 100, MSG_ZEROCOPY);
    int z1 = avance(c);
    send(c, b, 100, 0);
    int z2 = avance(c);
    send(c, p, 100, MSG_ZEROCOPY);
    int z3 = avance(c);
    verifier(z1 == 3136 && z2 == 3036 && z3 == -1060, "reserve et MSG_ZEROCOPY : 3136, 3036, puis -1060");
    close(c), close(a);
    munmap(p, 4096);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    neuve();
    ecoutes();
    refus();
    donnees();
    controle_d_un_envoi();
    file_d_ecoute();
    accept_sans_place();
    filles_avant_accept();
    meme_port();
    comme_bun();
    aller_retour();
    heritage();
    options_de_linux();
    orpheline_et_poignee();
    faute();
    urgent();
    sans_lecteur();
    keepalive_et_info();
    proc_net_tcp();
    debit();
    seuil();
    info_en_time_wait();
    echelle();
    horodatages();
    maxseg_hors_connexion();
    options_ip();
    reprise_time_wait();
    sol_ip();
    nom_apres_la_fin();
    lier_apres_la_fin();
    plusieurs_messages();
    liees();
    congestion();
    debit_calcule();
    sndbuf_seulement_si_plein();
    reception_qui_s_ajuste();
    window_clamp();
    rcvlowat();
    defer_accept();
    reglages();
    info_complete();
    files_d_une_connexion_finie();
    ce_que_garde_la_socket();
    fin_puis_rst();
    arret_en_syn();
    arret_d_ecoute();
    backlog_sans_signe();
    connect_apres_erreur();
    etat_de_la_socket();
    lectures_fines();
    serveur_qui_redemarre();
    morte_mais_tenue();
    file_d_envoi();
    file_de_lecture();
    la_reserve();
    tso_de_lo();
    gso_avant_lo();
    herites();
    peek_avec_decalage();
    printf("[linux] tcp : toutes les verifications : %s\n", echecs ? "ECHEC" : "ok");
    return echecs != 0;
}
