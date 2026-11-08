/*
 * UDP_SEGMENT et UDP_GRO : un seul envoi de plusieurs segments, comme sous Linux 6.18
 * (mesuré sur l'hôte et sous le Linux de référence, identiques).
 *   - l'option : SOL_UDP/UDP_SEGMENT, un entier de 0 à 65 535 (EINVAL en dehors, la valeur
 *     reste ; moins de 4 octets : EINVAL), relue sur 4 octets au plus ; TCP et ping : ENOPROTOOPT
 *     à la pose (SOL_UDP n'est pas leur niveau, `ip_setsockopt`), EOPNOTSUPP à la lecture
 *     (`ip_getsockopt`) ; le message de contrôle de sendmsg, un `u16` (EINVAL sinon, comme tout
 *     autre message de SOL_UDP), qui remplace l'option pour cet envoi, 0 compris ;
 *   - la découpe : un datagramme plus long que `gso_size` arrive en un datagramme par
 *     segment (le dernier ce qui reste), chacun à sa lecture, avec ses octets à leur place ;
 *     plus court, un datagramme ordinaire ; UDP compte un envoi (OutDatagrams) et autant de
 *     lectures (InDatagrams) ; la mémoire de la réception compte 960 octets et ceux de
 *     chaque segment ;
 *   - les limites d'`udp_send_skb` : 128 segments au plus (EINVAL au 129e, sur 1, 2
 *     octets par segment), SO_NO_CHECK (EINVAL, même pour un seul segment), EMSGSIZE à
 *     65 508 octets comme sans UDP_SEGMENT, un segment de 65 535 octets : un seul
 *     datagramme ; rien de tout cela ne compte dans OutDiscards ;
 *   - par lo, un seul `sk_buff` (IP compte un paquet, InReceives et OutRequests) tant que
 *     sa trame tient dans ce que lo prend d'un coup : 65 493 octets de charge, au-delà
 *     (65 494) GSO le découpe avant lo : un paquet reçu par segment ;
 *   - MSG_MORE et UDP_CORK : les envois s'assemblent, la taille des segments est celle du
 *     premier (l'option changée entre deux envois bouchés ne compte pas), et rien ne
 *     part avant le dernier envoi ou le retrait d'UDP_CORK ;
 *   - SO_SNDBUF : un envoi de 60 000 octets passe avec un SO_SNDBUF de 4096 ;
 *   - UDP_GRO (la socket qui reçoit) : un entier, 0 ou 1 (toute valeur non nulle : 1) ;
 *     le datagramme reste entier (un seul `recvmsg` rend tous ses octets, avec le message
 *     de contrôle SOL_UDP/UDP_GRO, un entier de 20 octets en tout : la taille des
 *     segments), même lu court (MSG_TRUNC, et le message de contrôle quand même) ;
 *     FIONREAD en dit le total ; un datagramme d'un seul segment n'a pas de message ;
 *   - le filtre de la socket (SO_ATTACH_FILTER) passe par segment, une fois sans UDP_GRO ;
 *   - une diffusion à deux sockets du même port : chacune selon son UDP_GRO.
 * Sur l'hôte comme chez nous.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/errqueue.h>
#include <linux/filter.h>
#include <linux/net_tstamp.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_CORK
#define UDP_CORK 1
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#ifndef SO_MEMINFO
#define SO_MEMINFO 55
#endif
#ifndef SO_NO_CHECK
#define SO_NO_CHECK 11
#endif

static int echecs;

static void verifier(int ok, const char *quoi)
{
    printf("[linux] udp-segment : %s : %s\n", quoi, ok ? "ok" : "ECHEC");
    echecs += !ok;
}

/* L'erreur d'un appel : 0 s'il a réussi, sinon errno. */
static int erreur(ssize_t r)
{
    return r < 0 ? errno : 0;
}

/* L'octet d'un datagramme à sa place `i` : de quoi vérifier que chaque segment reçoit les
 * siens, à la suite des précédents. */
static uint8_t motif(size_t i)
{
    return (uint8_t)(i * 7 + 3);
}

static int sioc_outq(int s)
{
    int v = -1;
    ioctl(s, SIOCOUTQ, &v);
    return v;
}

static void attendre_ms(int ms)
{
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&t, NULL);
}

/* Un compteur de /proc/net/snmp : `proto` ("Ip", "Udp"), `champ`. */
static unsigned long snmp(const char *proto, const char *champ)
{
    char ligne[2048], noms[2048] = "";
    FILE *f = fopen("/proc/net/snmp", "r");
    unsigned long v = 0;
    char marque[16];
    snprintf(marque, sizeof marque, "%s:", proto);
    while (f && fgets(ligne, sizeof ligne, f)) {
        if (strncmp(ligne, marque, strlen(marque)) != 0)
            continue;
        if (!noms[0]) {
            strcpy(noms, ligne);
            continue;
        }
        char *a, *b, *pa, *pb;
        a = strtok_r(noms, " \n", &pa);
        b = strtok_r(ligne, " \n", &pb);
        while (a && b) {
            if (strcmp(a, champ) == 0)
                v = strtoul(b, NULL, 10);
            a = strtok_r(NULL, " \n", &pa);
            b = strtok_r(NULL, " \n", &pb);
        }
        break;
    }
    if (f)
        fclose(f);
    return v;
}

/* Un récepteur lié à 127.0.0.1 (port choisi par la machine), avec de la place, et un
 * émetteur ; `a` : l'adresse du récepteur. */
static void paire(int *r, int *e, struct sockaddr_in *a)
{
    *r = socket(AF_INET, SOCK_DGRAM, 0);
    *e = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in l = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    bind(*r, (void *)&l, sizeof l);
    socklen_t n = sizeof l;
    getsockname(*r, (void *)&l, &n);
    int v = 1 << 20;
    setsockopt(*r, SOL_SOCKET, SO_RCVBUF, &v, sizeof v);
    *a = l;
}

/* Envoie `n` octets du motif à `a`, avec UDP_SEGMENT en message de contrôle si `cmsg` >= 0
 * (la valeur d'un u16 ; `taille_cmsg` : la longueur de ses données, 2 pour qu'il soit bon),
 * et `drapeaux`. Rend ce que rend sendmsg. */
static ssize_t envoyer(int e, const struct sockaddr_in *a, size_t n, int cmsg, int taille_cmsg, int drapeaux)
{
    uint8_t *d = malloc(n ? n : 1);
    for (size_t i = 0; i < n; i++)
        d[i] = motif(i);
    struct iovec v = { d, n };
    char c[CMSG_SPACE(4) + CMSG_SPACE(4)] = { 0 };
    struct msghdr m = { .msg_name = (void *)a, .msg_namelen = a ? sizeof *a : 0, .msg_iov = &v, .msg_iovlen = 1 };
    if (cmsg >= 0) {
        m.msg_control = c;
        m.msg_controllen = CMSG_SPACE(taille_cmsg);
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_UDP;
        h->cmsg_type = UDP_SEGMENT;
        h->cmsg_len = CMSG_LEN(taille_cmsg);
        uint16_t u16 = cmsg;
        int entier = cmsg;
        memcpy(CMSG_DATA(h), taille_cmsg == 2 ? (void *)&u16 : (void *)&entier, taille_cmsg);
    }
    ssize_t r = sendmsg(e, &m, drapeaux);
    free(d);
    return r;
}

/* Attend un datagramme (au plus 300 ms), puis lit tout ce qui est là (le silence de 20 ms
 * le finit) : les longueurs dans `t` (au plus `max`), le nombre de datagrammes ; `bon` dit
 * si les octets de chacun suivent le motif de l'envoi, à la suite du précédent. */
static int tout_lire(int r, size_t *t, int max, int *bon)
{
    int n = 0;
    size_t debut = 0;
    static uint8_t b[70000];
    *bon = 1;
    struct pollfd p = { .fd = r, .events = POLLIN };
    if (poll(&p, 1, 300) <= 0)
        return 0;
    for (;;) {
        ssize_t k = recv(r, b, sizeof b, MSG_DONTWAIT);
        if (k < 0) {
            if (poll(&p, 1, 20) <= 0)
                return n;
            continue;
        }
        for (ssize_t i = 0; i < k; i++)
            if (b[i] != motif(debut + i))
                *bon = 0;
        debut += k;
        if (n < max)
            t[n] = k;
        n++;
    }
}

/* Reçoit ce que `tout_lire` voit, et dit si ce sont exactement les `n` longueurs de `voulu`. */
static int recu_ok(int r, const size_t *voulu, int n)
{
    size_t t[200];
    int bon;
    int k = tout_lire(r, t, 200, &bon);
    if (k != n || !bon)
        return 0;
    for (int i = 0; i < n; i++)
        if (t[i] != voulu[i])
            return 0;
    return 1;
}

/* SO_MEMINFO : la mémoire de la réception (le premier compteur). */
static unsigned rmem(int s)
{
    unsigned m[12];
    socklen_t l = sizeof m;
    memset(m, 0x55, sizeof m);
    getsockopt(s, SOL_SOCKET, SO_MEMINFO, m, &l);
    return m[0];
}

static int lire_option(int s, int niveau, int option, void *v, socklen_t *l)
{
    return getsockopt(s, niveau, option, v, l);
}

static int poser(int s, int option, int v)
{
    return setsockopt(s, SOL_UDP, option, &v, sizeof v);
}

static int lire_entier(int s, int option)
{
    int v = -77;
    socklen_t l = sizeof v;
    lire_option(s, SOL_UDP, option, &v, &l);
    return v;
}

/* L'option : sa valeur, ses refus, sa longueur ; et les autres sockets. */
static void option(void)
{
    int r, e;
    struct sockaddr_in a;
    paire(&r, &e, &a);
    verifier(lire_entier(e, UDP_SEGMENT) == 0 && lire_entier(e, UDP_GRO) == 0, "UDP_SEGMENT et UDP_GRO valent 0 au depart");
    verifier(poser(e, UDP_SEGMENT, 1000) == 0 && lire_entier(e, UDP_SEGMENT) == 1000, "UDP_SEGMENT : 1000 se pose et se relit");
    verifier(poser(e, UDP_SEGMENT, 65535) == 0 && lire_entier(e, UDP_SEGMENT) == 65535, "UDP_SEGMENT : 65 535, le plus grand");
    int ok = poser(e, UDP_SEGMENT, 65536) == -1 && errno == EINVAL;
    ok &= poser(e, UDP_SEGMENT, -1) == -1 && errno == EINVAL;
    verifier(ok && lire_entier(e, UDP_SEGMENT) == 65535, "UDP_SEGMENT : 65 536 et -1 : EINVAL, la valeur reste");
    char c = 1;
    verifier(setsockopt(e, SOL_UDP, UDP_SEGMENT, &c, 1) == -1 && errno == EINVAL, "UDP_SEGMENT dans un octet : EINVAL");
    poser(e, UDP_SEGMENT, 1000);
    uint8_t petit[4] = { 0x55, 0x55, 0x55, 0x55 };
    socklen_t l = 1;
    ok = lire_option(e, SOL_UDP, UDP_SEGMENT, petit, &l) == 0 && l == 1 && petit[0] == (1000 & 0xFF) && petit[1] == 0x55;
    l = 100;
    uint8_t grand[8];
    ok &= lire_option(e, SOL_UDP, UDP_SEGMENT, grand, &l) == 0 && l == 4;
    verifier(ok, "UDP_SEGMENT relu : au plus 4 octets, l'octet de poids faible dans un seul");
    verifier(poser(r, UDP_GRO, 5) == 0 && lire_entier(r, UDP_GRO) == 1, "UDP_GRO : toute valeur non nulle vaut 1");
    verifier(poser(r, UDP_GRO, 0) == 0 && lire_entier(r, UDP_GRO) == 0, "UDP_GRO : 0 le retire");
    int t = socket(AF_INET, SOCK_STREAM, 0);
    int v = 1000;
    ok = setsockopt(t, SOL_UDP, UDP_SEGMENT, &v, sizeof v) == -1 && errno == ENOPROTOOPT;
    socklen_t lv = sizeof v;
    ok &= getsockopt(t, SOL_UDP, UDP_SEGMENT, &v, &lv) == -1 && errno == EOPNOTSUPP;
    ok &= setsockopt(t, SOL_UDP, UDP_GRO, &v, sizeof v) == -1 && errno == ENOPROTOOPT;
    verifier(ok, "TCP : UDP_SEGMENT et UDP_GRO, ENOPROTOOPT a la pose, EOPNOTSUPP a la lecture");
    close(t);
    int p = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (p >= 0) {
        v = 1000;
        ok = setsockopt(p, SOL_UDP, UDP_SEGMENT, &v, sizeof v) == -1 && errno == ENOPROTOOPT;
        ok &= getsockopt(p, SOL_UDP, UDP_SEGMENT, &v, &lv) == -1 && errno == EOPNOTSUPP;
        verifier(ok, "ping : UDP_SEGMENT, ENOPROTOOPT a la pose, EOPNOTSUPP a la lecture");
        close(p);
    }
    close(r), close(e);
}

/* Le message de contrôle de l'envoi. */
static void controle(void)
{
    int r, e;
    struct sockaddr_in a;
    paire(&r, &e, &a);
    verifier(envoyer(e, &a, 2500, 1000, 2, 0) == 2500 && recu_ok(r, (size_t[]){ 1000, 1000, 500 }, 3), "message UDP_SEGMENT de 1000 : trois datagrammes");
    verifier(erreur(envoyer(e, &a, 2500, 1000, 4, 0)) == EINVAL, "message UDP_SEGMENT d'un entier de 4 octets : EINVAL");
    verifier(erreur(envoyer(e, &a, 100, 1000, 1, 0)) == EINVAL, "message UDP_SEGMENT d'un octet : EINVAL");
    /* Un autre message de SOL_UDP : EINVAL. */
    for (int sorte = 0; sorte < 3; sorte++) {
        int type = sorte == 0 ? 0 : sorte == 1 ? UDP_CORK : UDP_GRO;
        char c[CMSG_SPACE(4)] = { 0 };
        uint8_t d[10] = { 0 };
        struct iovec v = { d, sizeof d };
        struct msghdr m = { .msg_name = &a, .msg_namelen = sizeof a, .msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c };
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_UDP;
        h->cmsg_type = type;
        h->cmsg_len = CMSG_LEN(4);
        char nom[80];
        snprintf(nom, sizeof nom, "message de SOL_UDP de type %d : EINVAL", type);
        verifier(erreur(sendmsg(e, &m, 0)) == EINVAL, nom);
    }
    /* `udp_cmsg_send` lit SOL_UDP en premier, `ip_cmsg_send` ensuite SOL_IP et SOL_SOCKET : un
     * SO_MARK sans CAP_NET_ADMIN (EPERM) devant un message de SOL_UDP faux donne EINVAL, devant un
     * juste son EPERM (avec les droits, il passe). */
    for (int faux = 0; faux < 2; faux++) {
        char c[CMSG_SPACE(4) + CMSG_SPACE(4)] = { 0 };
        uint8_t d[100] = { 0 };
        struct iovec v = { d, sizeof d };
        struct msghdr m = { .msg_name = &a, .msg_namelen = sizeof a, .msg_iov = &v, .msg_iovlen = 1, .msg_control = c,
                            .msg_controllen = sizeof c };
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_SOCKET;
        h->cmsg_type = SO_MARK;
        h->cmsg_len = CMSG_LEN(4);
        h = CMSG_NXTHDR(&m, h);
        h->cmsg_level = SOL_UDP;
        h->cmsg_type = UDP_SEGMENT;
        h->cmsg_len = CMSG_LEN(faux ? 4 : 2);
        *(uint16_t *)CMSG_DATA(h) = 1000;
        long r1 = sendmsg(e, &m, 0);
        int attendu_ok = !faux && geteuid() == 0;
        char nom[120];
        snprintf(nom, sizeof nom, "SO_MARK puis un message de SOL_UDP %s : %s", faux ? "faux" : "juste",
                 faux ? "EINVAL, avec ou sans droits" : geteuid() == 0 ? "tout passe (les droits)" : "EPERM (sans les droits)");
        verifier(attendu_ok ? r1 == 100 && recu_ok(r, (size_t[]){ 100 }, 1) : erreur(r1) == (faux ? EINVAL : EPERM), nom);
    }
    /* Le message remplace l'option de la socket, 0 compris. */
    poser(e, UDP_SEGMENT, 1000);
    int ok = envoyer(e, &a, 3000, 0, 2, 0) == 3000 && recu_ok(r, (size_t[]){ 3000 }, 1);
    ok &= envoyer(e, &a, 3000, 1500, 2, 0) == 3000 && recu_ok(r, (size_t[]){ 1500, 1500 }, 2);
    ok &= envoyer(e, &a, 3000, -1, 0, 0) == 3000 && recu_ok(r, (size_t[]){ 1000, 1000, 1000 }, 3);
    verifier(ok, "le message remplace l'option : 0, 1500, puis l'option de la socket (1000)");
    /* Avec un message de SOL_IP en plus, tout passe. */
    char c[CMSG_SPACE(2) + CMSG_SPACE(4)] = { 0 };
    uint8_t d[2500];
    for (size_t i = 0; i < sizeof d; i++)
        d[i] = motif(i);
    struct iovec v = { d, sizeof d };
    struct msghdr m = { .msg_name = &a, .msg_namelen = sizeof a, .msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c };
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_UDP;
    h->cmsg_type = UDP_SEGMENT;
    h->cmsg_len = CMSG_LEN(2);
    *(uint16_t *)CMSG_DATA(h) = 1000;
    h = CMSG_NXTHDR(&m, h);
    h->cmsg_level = IPPROTO_IP;
    h->cmsg_type = IP_TTL;
    h->cmsg_len = CMSG_LEN(4);
    *(int *)CMSG_DATA(h) = 7;
    m.msg_controllen = CMSG_SPACE(2) + CMSG_SPACE(4);
    verifier(sendmsg(e, &m, 0) == 2500 && recu_ok(r, (size_t[]){ 1000, 1000, 500 }, 3), "un message de SOL_IP avec lui : tout passe");
    close(r), close(e);
}

/* La découpe, ce qu'UDP et IP en comptent, la mémoire de la réception. */
static void decoupe(void)
{
    int r, e;
    struct sockaddr_in a;
    paire(&r, &e, &a);
    poser(e, UDP_SEGMENT, 1000);
    unsigned long sortis = snmp("Udp", "OutDatagrams"), lus = snmp("Udp", "InDatagrams");
    verifier(envoyer(e, &a, 2500, -1, 0, 0) == 2500, "2500 octets, UDP_SEGMENT 1000 : envoyes d'un coup");
    unsigned m = rmem(r);
    verifier(m == 960 + 1000 + 960 + 1000 + 960 + 500, "la memoire de la reception : 960 et les octets de chaque segment");
    verifier(recu_ok(r, (size_t[]){ 1000, 1000, 500 }, 3), "trois datagrammes : 1000, 1000, 500, leurs octets a leur place");
    unsigned long d_sortis = snmp("Udp", "OutDatagrams") - sortis, d_lus = snmp("Udp", "InDatagrams") - lus;
    verifier(d_sortis >= 1 && d_sortis <= 2 && d_lus >= 3 && d_lus <= 5, "UDP : un envoi, trois lectures");
    verifier(rmem(r) == 0, "la memoire rendue a la lecture");
    /* IP : un seul paquet par envoi, 1 InReceives et 1 OutRequests (un noyau qui en compterait un
     * par segment en ferait 3). Chez nous, rien d'autre ne parle sur lo : exactement 1 et 1. Sur
     * l'hote, d'autres programmes y parlent (un envoi mesure 1 a 6 sans rien prouver) : vingt
     * envois de trois segments, 20 paquets d'un seul par envoi, 60 d'un par segment, la marge
     * (moins de 40) separe les deux. */
    int chez_nous = access("/etc/bonjour.txt", F_OK) == 0;
    int envois = chez_nous ? 1 : 20, tous = 1;
    unsigned long recus_ip = snmp("Ip", "InReceives"), demandes_ip = snmp("Ip", "OutRequests");
    for (int i = 0; i < envois; i++)
        tous &= envoyer(e, &a, 2500, -1, 0, 0) == 2500 && recu_ok(r, (size_t[]){ 1000, 1000, 500 }, 3);
    unsigned long d_recus = snmp("Ip", "InReceives") - recus_ip, d_demandes = snmp("Ip", "OutRequests") - demandes_ip;
    verifier(tous && (chez_nous ? d_recus == 1 && d_demandes == 1 : d_recus >= 20 && d_recus < 40 && d_demandes >= 20 && d_demandes < 40),
             "IP : un seul paquet par lo");
    /* Un seul segment : un datagramme ordinaire. */
    verifier(envoyer(e, &a, 800, -1, 0, 0) == 800 && recu_ok(r, (size_t[]){ 800 }, 1), "800 octets : un datagramme ordinaire");
    verifier(envoyer(e, &a, 1000, -1, 0, 0) == 1000 && recu_ok(r, (size_t[]){ 1000 }, 1), "1000 octets, d'un segment : un datagramme");
    verifier(envoyer(e, &a, 1001, -1, 0, 0) == 1001 && recu_ok(r, (size_t[]){ 1000, 1 }, 2), "1001 octets : 1000 et 1");
    verifier(envoyer(e, &a, 0, -1, 0, 0) == 0 && recu_ok(r, (size_t[]){ 0 }, 1), "0 octet : un datagramme vide");
    /* Une socket connectee. */
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    poser(c, UDP_SEGMENT, 700);
    verifier(connect(c, (void *)&a, sizeof a) == 0 && envoyer(c, NULL, 2000, -1, 0, 0) == 2000 && recu_ok(r, (size_t[]){ 700, 700, 600 }, 3),
             "une socket connectee : 700, 700, 600");
    close(c);
    close(r), close(e);
}

/* L'`ee_info` de l'erreur locale (SO_EE_ORIGIN_LOCAL, `ip_local_error`) en attente dans la file
 * d'erreurs de `s` (IP_RECVERR) : la MTU que dit un EMSGSIZE ; 0 s'il n'y en a pas. */
static unsigned info_locale(int s)
{
    char c[256], o[8];
    struct iovec v = { o, sizeof o };
    struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c };
    if (recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT) < 0)
        return 0;
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
        if (h->cmsg_level == SOL_IP && h->cmsg_type == IP_RECVERR) {
            uint32_t w[4];
            memcpy(w, CMSG_DATA(h), sizeof w);
            if (((unsigned char *)w)[4] == 1)
                return w[2];
        }
    return 0;
}

/* Les limites d'`udp_send_skb`. */
static void limites(void)
{
    int r, e;
    struct sockaddr_in a;
    paire(&r, &e, &a);
    unsigned long jetes = snmp("Ip", "OutDiscards");
    poser(e, UDP_SEGMENT, 1);
    int ok = envoyer(e, &a, 127, -1, 0, 0) == 127 && recu_ok(r, (size_t[]){ [0 ... 126] = 1 }, 127);
    ok &= envoyer(e, &a, 128, -1, 0, 0) == 128 && recu_ok(r, (size_t[]){ [0 ... 127] = 1 }, 128);
    verifier(ok, "128 segments de 1 octet : 127 et 128 passent");
    verifier(erreur(envoyer(e, &a, 129, -1, 0, 0)) == EINVAL, "129 segments : EINVAL");
    poser(e, UDP_SEGMENT, 2);
    ok = envoyer(e, &a, 256, -1, 0, 0) == 256 && recu_ok(r, (size_t[]){ [0 ... 127] = 2 }, 128);
    verifier(ok && erreur(envoyer(e, &a, 257, -1, 0, 0)) == EINVAL, "128 segments de 2 octets : 256 passe, 257 : EINVAL");
    /* Plus de 128 segments : EINVAL, mais un seul segment de la taille voulue passe. */
    poser(e, UDP_SEGMENT, 1000);
    verifier(erreur(envoyer(e, &a, 65508, -1, 0, 0)) == EMSGSIZE, "65 508 octets : EMSGSIZE");
    poser(e, UDP_SEGMENT, 65535);
    verifier(envoyer(e, &a, 65507, -1, 0, 0) == 65507 && recu_ok(r, (size_t[]){ 65507 }, 1), "UDP_SEGMENT 65 535, 65 507 octets : un datagramme");
    verifier(erreur(envoyer(e, &a, 65508, -1, 0, 0)) == EMSGSIZE, "UDP_SEGMENT 65 535, 65 508 octets : EMSGSIZE");
    /* IP_RECVERR : l'erreur locale d'un EMSGSIZE dit la MTU. Avec UDP_SEGMENT, `__ip_append_data`
     * compte IP_MAX_MTU, 65 535 (`mtu = cork->gso_size ? IP_MAX_MTU : cork->fragsize`) ; sans,
     * celle de la route : par lo (65 536), IP_MAX_MTU aussi (`ipv4_mtu`), mais par une carte, la
     * sienne (mesuré sous 6.18.33 : 65 535 et 65 535 par lo ; 65 535 et 1500 par la route par
     * défaut de la machine). */
    int un_recverr = 1;
    setsockopt(e, IPPROTO_IP, IP_RECVERR, &un_recverr, sizeof un_recverr);
    while (info_locale(e))
        ;
    poser(e, UDP_SEGMENT, 1000);
    int e1 = erreur(envoyer(e, &a, 65508, -1, 0, 0)) == EMSGSIZE;
    unsigned info1 = info_locale(e);
    poser(e, UDP_SEGMENT, 0);
    int e2 = erreur(envoyer(e, &a, 65508, -1, 0, 0)) == EMSGSIZE;
    unsigned info2 = info_locale(e);
    verifier(e1 && e2 && info1 == 65535 && info2 == 65535, "IP_RECVERR, EMSGSIZE par lo : l'info de l'erreur est 65 535, avec UDP_SEGMENT et sans");
    /* Par une route qui n'est pas lo (la route par défaut, vers une adresse de documentation que
     * personne n'écoute : rien ne part). */
    int d = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in loin = { .sin_family = AF_INET, .sin_port = htons(9) };
    inet_pton(AF_INET, "192.0.2.1", &loin.sin_addr);
    if (connect(d, (void *)&loin, sizeof loin) < 0) {
        printf("[linux] udp-segment : pas de route par defaut : l'erreur locale d'EMSGSIZE par une carte est sautee\n");
    } else {
        setsockopt(d, IPPROTO_IP, IP_RECVERR, &un_recverr, sizeof un_recverr);
        int mtu = 0;
        socklen_t lm = sizeof mtu;
        getsockopt(d, IPPROTO_IP, IP_MTU, &mtu, &lm);
        poser(d, UDP_SEGMENT, 1000);
        e1 = erreur(envoyer(d, NULL, 65508, -1, 0, 0)) == EMSGSIZE;
        info1 = info_locale(d);
        poser(d, UDP_SEGMENT, 0);
        e2 = erreur(envoyer(d, NULL, 65508, -1, 0, 0)) == EMSGSIZE;
        info2 = info_locale(d);
        printf("[linux] udp-segment : EMSGSIZE par la route par defaut (IP_MTU %d) : info %u avec UDP_SEGMENT, %u sans\n", mtu, info1, info2);
        verifier(e1 && e2 && info1 == 65535 && info2 == (unsigned)mtu && mtu < 65535,
                 "IP_RECVERR, EMSGSIZE par une carte : l'info est 65 535 avec UDP_SEGMENT, la MTU de la route sans");
    }
    close(d);
    /* SO_NO_CHECK, avant la taille : EINVAL, même pour un seul segment. */
    poser(e, UDP_SEGMENT, 1000);
    int un = 1;
    setsockopt(e, SOL_SOCKET, SO_NO_CHECK, &un, sizeof un);
    verifier(erreur(envoyer(e, &a, 500, -1, 0, 0)) == EINVAL && erreur(envoyer(e, &a, 2500, -1, 0, 0)) == EINVAL, "SO_NO_CHECK : EINVAL");
    un = 0;
    setsockopt(e, SOL_SOCKET, SO_NO_CHECK, &un, sizeof un);
    verifier(envoyer(e, &a, 2500, -1, 0, 0) == 2500 && recu_ok(r, (size_t[]){ 1000, 1000, 500 }, 3), "SO_NO_CHECK retire : l'envoi repasse");
    verifier(snmp("Ip", "OutDiscards") - jetes <= 2, "un envoi refuse ne compte pas dans OutDiscards");
    close(r), close(e);
}

/* Ce que lo prend d'un coup : 65 493 octets d'UDP, un paquet ; 65 494, un par segment. */
static void frontiere_lo(void)
{
    int r, e;
    struct sockaddr_in a;
    paire(&r, &e, &a);
    poser(e, UDP_SEGMENT, 1000);
    unsigned long recus = snmp("Ip", "InReceives"), demandes = snmp("Ip", "OutRequests");
    size_t voulu[66];
    for (int i = 0; i < 65; i++)
        voulu[i] = 1000;
    voulu[65] = 493;
    verifier(envoyer(e, &a, 65493, -1, 0, 0) == 65493 && recu_ok(r, voulu, 66), "65 493 octets : 66 datagrammes");
    unsigned long d_recus = snmp("Ip", "InReceives") - recus, d_demandes = snmp("Ip", "OutRequests") - demandes;
    verifier(d_recus >= 1 && d_recus <= 8 && d_demandes >= 1 && d_demandes <= 8, "65 493 octets : IP compte un paquet, entier par lo");
    recus = snmp("Ip", "InReceives"), demandes = snmp("Ip", "OutRequests");
    voulu[65] = 494;
    verifier(envoyer(e, &a, 65494, -1, 0, 0) == 65494 && recu_ok(r, voulu, 66), "65 494 octets : 66 datagrammes");
    d_recus = snmp("Ip", "InReceives") - recus, d_demandes = snmp("Ip", "OutRequests") - demandes;
    verifier(d_recus >= 66 && d_recus <= 80 && d_demandes >= 1 && d_demandes <= 8, "65 494 octets : un paquet de lo par segment, une demande d'envoi");
    close(r), close(e);
}

/* MSG_MORE et UDP_CORK. */
static void bouche(void)
{
    int r, e;
    struct sockaddr_in a;
    paire(&r, &e, &a);
    poser(e, UDP_SEGMENT, 1000);
    int ok = envoyer(e, &a, 1500, -1, 0, MSG_MORE) == 1500;
    size_t t[4];
    int bon;
    ok &= tout_lire(r, t, 4, &bon) == 0;
    ok &= envoyer(e, &a, 1500, -1, 0, MSG_MORE) == 1500;
    ok &= envoyer(e, &a, 200, -1, 0, 0) == 200;
    /* Le motif repart de 0 a chaque envoi : on ne verifie que les longueurs. */
    int n = tout_lire(r, t, 4, &bon);
    ok &= n == 4 && t[0] == 1000 && t[1] == 1000 && t[2] == 1000 && t[3] == 200;
    verifier(ok, "MSG_MORE : rien ne part, puis 1000, 1000, 1000, 200");
    /* La taille du premier envoi tient : l'option changee entre deux envois ne compte pas. */
    ok = envoyer(e, &a, 1500, -1, 0, MSG_MORE) == 1500;
    poser(e, UDP_SEGMENT, 500);
    ok &= envoyer(e, &a, 1500, -1, 0, 0) == 1500;
    n = tout_lire(r, t, 4, &bon);
    ok &= n == 3 && t[0] == 1000 && t[1] == 1000 && t[2] == 1000;
    verifier(ok, "MSG_MORE : la taille des segments est celle du premier envoi");
    poser(e, UDP_SEGMENT, 1000);
    ok = poser(e, UDP_CORK, 1) == 0;
    ok &= envoyer(e, &a, 1500, -1, 0, 0) == 1500 && envoyer(e, &a, 1500, -1, 0, 0) == 1500 && envoyer(e, &a, 200, -1, 0, 0) == 200;
    attendre_ms(20);
    ok &= tout_lire(r, t, 4, &bon) == 0;
    ok &= poser(e, UDP_CORK, 0) == 0;
    n = tout_lire(r, t, 4, &bon);
    ok &= n == 4 && t[0] == 1000 && t[1] == 1000 && t[2] == 1000 && t[3] == 200;
    verifier(ok, "UDP_CORK : rien ne part avant son retrait, puis 1000, 1000, 1000, 200");
    close(r), close(e);
}

/* SO_SNDBUF : un seul `sk_buff`, seule l'attente de la place d'avant l'allocation compte. */
static void sndbuf(void)
{
    int r, e;
    struct sockaddr_in a;
    paire(&r, &e, &a);
    poser(e, UDP_SEGMENT, 1000);
    int v = 4096;
    setsockopt(e, SOL_SOCKET, SO_SNDBUF, &v, sizeof v);
    size_t voulu[60];
    for (int i = 0; i < 60; i++)
        voulu[i] = 1000;
    verifier(envoyer(e, &a, 60000, -1, 0, 0) == 60000 && recu_ok(r, voulu, 60), "SO_SNDBUF 4096 : 60 000 octets en 60 segments passent");
    unsigned m[12];
    socklen_t l = sizeof m;
    verifier(getsockopt(e, SOL_SOCKET, SO_MEMINFO, m, &l) == 0 && m[2] == 0, "la memoire d'envoi est rendue (wmem 0)");
    close(r), close(e);
}

/* Lit un datagramme avec `recvmsg` dans `n` octets : sa longueur, les drapeaux, et la taille
 * de segment du message UDP_GRO (-1 : sans). */
static ssize_t lire_gro(int r, size_t n, int *drapeaux, int *gso)
{
    static uint8_t b[70000];
    char c[64];
    struct iovec v = { b, n };
    struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c };
    ssize_t k = recvmsg(r, &m, MSG_DONTWAIT);
    *drapeaux = m.msg_flags;
    *gso = -1;
    for (struct cmsghdr *h = k >= 0 ? CMSG_FIRSTHDR(&m) : NULL; h; h = CMSG_NXTHDR(&m, h))
        if (h->cmsg_level == SOL_UDP && h->cmsg_type == UDP_GRO && h->cmsg_len == CMSG_LEN(4))
            memcpy(gso, CMSG_DATA(h), 4);
    return k;
}

/* UDP_GRO : le datagramme reste entier. */
static void gro(void)
{
    int r, e;
    struct sockaddr_in a;
    paire(&r, &e, &a);
    poser(e, UDP_SEGMENT, 1000);
    poser(r, UDP_GRO, 1);
    verifier(envoyer(e, &a, 2500, -1, 0, 0) == 2500, "UDP_GRO : 2500 octets, segments de 1000");
    int fionread = -1;
    ioctl(r, FIONREAD, &fionread);
    verifier(fionread == 2500, "FIONREAD en dit le total");
    verifier(rmem(r) == 960 + 2500, "la memoire de la reception : 960 et tous les octets");
    int d, gso;
    ssize_t k = lire_gro(r, 4000, &d, &gso);
    verifier(k == 2500 && gso == 1000 && !(d & MSG_TRUNC), "un recvmsg rend les 2500 octets, avec le message UDP_GRO de 1000");
    verifier(lire_gro(r, 4000, &d, &gso) < 0 && errno == EAGAIN, "et rien d'autre");
    /* Lu court : MSG_TRUNC, et le message quand meme. */
    envoyer(e, &a, 2500, -1, 0, 0);
    k = lire_gro(r, 1000, &d, &gso);
    verifier(k == 1000 && (d & MSG_TRUNC) && gso == 1000, "lu court : MSG_TRUNC, et le message UDP_GRO quand meme");
    /* Un datagramme d'un seul segment n'a pas de message. */
    envoyer(e, &a, 800, -1, 0, 0);
    k = lire_gro(r, 4000, &d, &gso);
    verifier(k == 800 && gso == -1, "un datagramme d'un seul segment : pas de message UDP_GRO");
    /* UDP_GRO retire a la lecture : le datagramme entier, sans message. */
    envoyer(e, &a, 2500, -1, 0, 0);
    poser(r, UDP_GRO, 0);
    k = lire_gro(r, 4000, &d, &gso);
    verifier(k == 2500 && gso == -1, "UDP_GRO retire avant la lecture : le datagramme entier, sans message");
    /* Pose apres l'arrivee : deja coupe en segments. */
    envoyer(e, &a, 2500, -1, 0, 0);
    poser(r, UDP_GRO, 1);
    verifier(recu_ok(r, (size_t[]){ 1000, 1000, 500 }, 3), "UDP_GRO pose apres l'arrivee : trois datagrammes");
    poser(r, UDP_GRO, 0);
    /* Entier par lo seulement : au-dela de ce que lo prend d'un coup, un par segment. */
    poser(r, UDP_GRO, 1);
    envoyer(e, &a, 65494, -1, 0, 0);
    /* Par lo, les 66 paquets sont livres par le traitement des paquets recus, qui s'arrete au bout
     * de 64 paquets ou de 2 ms (netdev_budget_usecs) et laisse le reste a un autre fil : tout lire
     * apres une attente (`tout_lire`), pas 66 lectures sans attente juste apres l'envoi, que la
     * lenteur d'une machine emulee ferait echouer. */
    size_t t[100];
    int bon;
    int n = tout_lire(r, t, 100, &bon);
    verifier(n == 66 && bon, "UDP_GRO, 65 494 octets : 66 datagrammes (lo ne le prend pas entier)");
    envoyer(e, &a, 65493, -1, 0, 0);
    verifier(lire_gro(r, 70000, &d, &gso) == 65493 && gso == 1000, "UDP_GRO, 65 493 octets : un seul");
    close(r), close(e);
}

/* Ce que dit la file d'erreurs d'une socket : une entree par message (l'horodatage SCHED ou SND avec la
 * trame ; l'erreur ICMP d'un voisin muet avec la charge qu'elle cite). */
struct entree {
    ssize_t octets;
    int origine, info, erreur;
    unsigned ip, id, udp; /* si la charge commence par une trame d'Ethernet, d'IPv4 et d'UDP */
};

static int vider(int s, struct entree *t, int max)
{
    static uint8_t d[70000];
    int n = 0;
    for (;;) {
        char c[256];
        struct iovec v = { d, sizeof d };
        struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c };
        ssize_t k = recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT);
        if (k < 0)
            return n;
        if (n < max) {
            struct entree *e = &t[n];
            memset(e, 0, sizeof *e);
            e->octets = k;
            e->origine = e->info = e->erreur = -1;
            for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
                if (h->cmsg_level == SOL_IP && h->cmsg_type == IP_RECVERR) {
                    struct sock_extended_err *x = (void *)CMSG_DATA(h);
                    e->origine = x->ee_origin, e->info = x->ee_info, e->erreur = x->ee_errno;
                }
            }
            if (k >= 14 + 20 + 8 && d[12] == 8 && d[13] == 0) {
                e->ip = d[16] << 8 | d[17], e->id = d[18] << 8 | d[19], e->udp = d[14 + 20 + 4] << 8 | d[14 + 20 + 5];
            }
        }
        n++;
    }
}

/* Une machine qui a la carte de QEMU en reseau utilisateur (la notre, le Linux de reference) : 10.0.2.15
 * est a elle ; sa passerelle, 10.0.2.2, repond a l'ARP, personne d'autre (10.0.2.99). */
static int machine_slirp(void)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET };
    inet_pton(AF_INET, "10.0.2.15", &a.sin_addr);
    int ok = bind(s, (void *)&a, sizeof a) == 0;
    close(s);
    return ok;
}

/* SCHED, dans `__dev_queue_xmit`, voit le `sk_buff` GSO ENTIER (sa trame de 14 + 28 + n octets, la
 * longueur d'IP et celle d'UDP de tout le datagramme) ; SND, au pilote, le premier segment, ou, par lo
 * quand il passe entier, le meme. Mesure sous 6.18.33 : par la carte de QEMU 2542 octets puis 1042,
 * par lo 2542 et 2542, 65 535 et 65 535 (65 493 octets), 65 536 puis 1042 (65 494, que GSO decoupe
 * avant lo). */
static void sched(const char *nom, const char *ip, int octets, int segment, long sched_voulu, long snd_voulu)
{
    int r = socket(AF_INET, SOCK_DGRAM, 0), e = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(0) };
    inet_pton(AF_INET, ip, &a.sin_addr);
    int lo = strcmp(ip, "127.0.0.1") == 0;
    if (lo) {
        bind(r, (void *)&a, sizeof a);
        socklen_t n = sizeof a;
        getsockname(r, (void *)&a, &n);
        int v = 1 << 20;
        setsockopt(r, SOL_SOCKET, SO_RCVBUF, &v, sizeof v);
    } else {
        a.sin_port = htons(9);
    }
    connect(e, (void *)&a, sizeof a);
    if (!lo) {
        send(e, "a", 1, 0); /* le voisin se resout */
        attendre_ms(300);
    }
    int f = SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_TX_SCHED;
    setsockopt(e, SOL_SOCKET, SO_TIMESTAMPING, &f, sizeof f);
    poser(e, UDP_SEGMENT, segment);
    struct entree t[4];
    vider(e, t, 4);
    uint8_t *b = malloc(octets);
    memset(b, 'a', octets);
    ssize_t k = send(e, b, octets, 0);
    free(b);
    attendre_ms(200);
    int n = vider(e, t, 4);
    char quoi[160];
    snprintf(quoi, sizeof quoi, "%s, %d octets en segments de %d : SCHED la trame entiere, SND le premier segment", nom, octets, segment);
    int entier_ip = 28 + octets, premier_ip = 28 + (octets > 65493 || !lo ? segment : octets);
    verifier(k == octets && n == 2 && t[0].info == SCM_TSTAMP_SCHED && t[1].info == SCM_TSTAMP_SND
                 && t[0].octets == sched_voulu && t[0].ip == (unsigned)entier_ip && t[0].udp == (unsigned)(8 + octets)
                 && t[1].octets == snd_voulu && t[1].ip == (unsigned)premier_ip && t[1].id == t[0].id,
             quoi);
    close(r), close(e);
}

static void horodatage(void)
{
    sched("lo", "127.0.0.1", 2500, 1000, 2542, 2542);
    sched("lo", "127.0.0.1", 65493, 1000, 65535, 65535);
    sched("lo", "127.0.0.1", 65494, 1000, 65536, 1042);
    if (!machine_slirp()) {
        printf("[linux] udp-segment : pas la carte de QEMU (10.0.2.15) : SCHED, le voisin muet et le bouchon par la carte sont sautes\n");
        return;
    }
    sched("la carte", "10.0.2.2", 2500, 1000, 2542, 1042);
}

/* Par la carte de QEMU, sans fragments de pages ni somme ni GSO (mesure sous 6.18.33 : ethtool n'en
 * annonce aucune) : un datagramme bouche prend une tete de la MTU par `sk_buff` (2304) et les envois
 * suivants y entrent ; un sk_buff GSO attend ENTIER l'ARP d'un voisin muet (960 et les 2000 octets) et
 * n'en fait qu'UNE erreur, pas une par segment. */
static void carte(void)
{
    if (!machine_slirp())
        return;
    int e = socket(AF_INET, SOCK_DGRAM, 0), un = 1, zero = 0;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(9) };
    inet_pton(AF_INET, "10.0.2.2", &a.sin_addr);
    connect(e, (void *)&a, sizeof a);
    send(e, "a", 1, 0);
    attendre_ms(300);
    char b[1500];
    memset(b, 'a', sizeof b);
    setsockopt(e, SOL_UDP, UDP_CORK, &un, sizeof un);
    int ok = send(e, b, 100, MSG_MORE) == 100;
    int m1 = sioc_outq(e);
    ok &= send(e, b, 100, MSG_MORE) == 100;
    int m2 = sioc_outq(e);
    ok &= send(e, b, 1400, MSG_MORE) == 1400;
    int m3 = sioc_outq(e);
    ok &= send(e, b, 1400, MSG_MORE) == 1400;
    int m4 = sioc_outq(e);
    setsockopt(e, SOL_UDP, UDP_CORK, &zero, sizeof zero);
    attendre_ms(100);
    verifier(ok && m1 == 2304 && m2 == 2304 && m3 == 4608 && m4 == 6912 && sioc_outq(e) == 0,
             "la carte, 100, 100, 1400, 1400 octets bouches : 2304, 2304, 4608, 6912 (une tete de la MTU par sk_buff), puis rien");
    close(e);
    /* Le voisin muet. */
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    inet_pton(AF_INET, "10.0.2.99", &a.sin_addr);
    setsockopt(s, IPPROTO_IP, IP_RECVERR, &un, sizeof un);
    connect(s, (void *)&a, sizeof a);
    poser(s, UDP_SEGMENT, 500);
    uint8_t *gros = calloc(1, 2000);
    ssize_t k = send(s, gros, 2000, 0);
    free(gros);
    int attente = sioc_outq(s);
    verifier(k == 2000 && attente == 960 + 2000, "voisin muet, UDP_SEGMENT 500 de 2000 octets : le sk_buff entier attend l'ARP (960 et 2000)");
    struct pollfd pe = { s, 0, 0 };
    for (int i = 0; i < 160 && sioc_outq(s) != 0; i++)
        poll(&pe, 1, 50);
    attendre_ms(100);
    struct entree t[8];
    int n = vider(s, t, 8);
    verifier(sioc_outq(s) == 0 && n == 1 && t[0].origine == SO_EE_ORIGIN_ICMP && t[0].erreur == EHOSTUNREACH,
             "voisin muet : la memoire rendue, et UNE erreur EHOSTUNREACH (pas une par segment)");
    close(s);
}

/* Le filtre de la socket passe par segment (une fois pour tout avec UDP_GRO). */
static void filtre(void)
{
    int r, e;
    struct sockaddr_in a;
    paire(&r, &e, &a);
    poser(e, UDP_SEGMENT, 1000);
    /* Garde ceux de 600 octets et plus (l'en-tete d'UDP compte : 8 de plus). */
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 600, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0xFFFFFFFF),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog p = { 4, f };
    setsockopt(r, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof p);
    unsigned long erreurs = snmp("Udp", "InErrors");
    int ok = envoyer(e, &a, 2500, -1, 0, 0) == 2500 && recu_ok(r, (size_t[]){ 1000, 1000 }, 2);
    verifier(ok && snmp("Udp", "InErrors") - erreurs >= 1, "le filtre passe par segment : 1000 et 1000 gardes, 500 jete");
    poser(r, UDP_GRO, 1);
    int d, gso;
    envoyer(e, &a, 2500, -1, 0, 0);
    verifier(lire_gro(r, 4000, &d, &gso) == 2500 && gso == 1000, "avec UDP_GRO, il passe une fois sur le tout");
    close(r), close(e);
}

/* Une diffusion a deux sockets du meme port : chacune selon son UDP_GRO. */
static void diffusion(void)
{
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0), e = socket(AF_INET, SOCK_DGRAM, 0);
    int un = 1;
    setsockopt(a, SOL_SOCKET, SO_REUSEADDR, &un, sizeof un);
    setsockopt(b, SOL_SOCKET, SO_REUSEADDR, &un, sizeof un);
    setsockopt(e, SOL_SOCKET, SO_BROADCAST, &un, sizeof un);
    struct sockaddr_in l = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY) };
    bind(a, (void *)&l, sizeof l);
    socklen_t n = sizeof l;
    getsockname(a, (void *)&l, &n);
    int ok = bind(b, (void *)&l, sizeof l) == 0;
    poser(b, UDP_GRO, 1);
    poser(e, UDP_SEGMENT, 1000);
    struct sockaddr_in d = { .sin_family = AF_INET, .sin_port = l.sin_port, .sin_addr.s_addr = htonl(0x7FFFFFFF) };
    ok &= envoyer(e, &d, 2500, -1, 0, 0) == 2500;
    ok &= recu_ok(a, (size_t[]){ 1000, 1000, 500 }, 3);
    int dr, gso;
    ok &= lire_gro(b, 4000, &dr, &gso) == 2500 && gso == 1000;
    verifier(ok, "une diffusion a deux sockets : trois datagrammes pour l'une, un seul avec UDP_GRO pour l'autre");
    close(a), close(b), close(e);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    option();
    controle();
    decoupe();
    limites();
    frontiere_lo();
    bouche();
    sndbuf();
    gro();
    filtre();
    diffusion();
    horodatage();
    carte();
    printf("[linux] udp-segment : %s\n", echecs ? "ECHEC" : "toutes les verifications : ok");
    return echecs != 0;
}
