/*
 * Les SYN cookies : ce que fait une écoute dont la file des demandes est pleine, comme sous
 * Linux 6.18 (mesuré sur l'hôte et sous le Linux de référence, identiques).
 *   - `net.ipv4.tcp_syncookies` vaut 1 ;
 *   - la file des demandes (les connexions que TCP_DEFER_ACCEPT garde en SYN_RECEIVED, sans
 *     donnée) est pleine quand elle en compte PLUS que le backlog : un backlog de 1 garde
 *     deux demandes, et le troisième SYN reçoit un cookie ; un backlog de 0, une seule ;
 *   - le client d'un cookie croit sa connexion établie (le SYN-ACK est parti, son ACK part) ;
 *     la fille naît de cet ACK seul, sans TCP_DEFER_ACCEPT (Linux ne le regarde pas pour un
 *     cookie) : elle est dans la file d'acceptation avant que le client n'écrive ;
 *   - cette fille ne sait du SYN que ce que le cookie a gardé : le MSS de la table
 *     (536, 1300, 1440 ou 1460 : le plus grand qui ne dépasse pas celui du client, borné par
 *     TCP_MAXSEG de l'écoute), moins 12 d'horodatages : TCP_MAXSEG 1448 pour un client dont
 *     le MSS est grand (lo : 65 483) ; une demande ordinaire, celui de la route de lo ;
 *   - elle garde les options du SYN, que le cookie cachait dans les 6 bits bas de notre
 *     horodatage : échelle du client, SACK, horodatages ; sa fenêtre s'arrondit sur le MSS du
 *     CLIENT (64 240 octets : 44 segments de 1460), pas sur le nôtre ;
 *   - son RTT vient de TSecr (notre horodatage, arrondi à 64 ms par le bas) : jamais nul, et
 *     de 1 à ~130 ms, pas les quelques dizaines de microsecondes d'un lo ordinaire ;
 *   - un échange de données entre elle et son client est intact ;
 *   - quand la file d'acceptation est pleine (plus de filles prêtes que de backlog), le SYN
 *     est jeté, même quand un cookie était voulu : son client attend, sans erreur ;
 *   - ce que la table et TCP_MAXSEG décident du MSS de la fille d'un cookie ;
 *   - un SYN qui reprend une entrée de TIME_WAIT fait toujours une demande, même file des
 *     demandes pleine (`tcp_conn_request`, « if (!isn) ») : sa fille a le MSS de la route.
 * Sur l'hôte comme chez nous. Les cas qu'un programme ne sait pas faire sans socket brute (un
 * SYN sans option, un ACK sans cookie envoyé, un faux cookie : le RST) sont vérifiés par
 * l'auto-test du noyau (reseau/autotest.rs) et les tests d'inet (cookies.rs).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <arpa/inet.h>

static int echecs;

static void verifier(int ok, const char *quoi)
{
    printf("[linux] syncookies : %s : %s\n", quoi, ok ? "ok" : "ECHEC");
    echecs += !ok;
}

/* Une écoute de 127.0.0.1 (port choisi par la machine) au backlog `backlog`, avec
 * TCP_DEFER_ACCEPT (les demandes restent dans la file des SYN tant que leur client n'écrit
 * pas : c'est ce qui la remplit sans socket brute) et, si `maxseg` n'est pas nul,
 * TCP_MAXSEG ; `a` : son adresse. */
static int ecoute(int backlog, int defer, int maxseg, struct sockaddr_in *a)
{
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in b = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    bind(l, (void *)&b, sizeof b);
    socklen_t n = sizeof b;
    getsockname(l, (void *)&b, &n);
    if (defer)
        setsockopt(l, IPPROTO_TCP, TCP_DEFER_ACCEPT, &(int){ 30 }, sizeof(int));
    if (maxseg)
        setsockopt(l, IPPROTO_TCP, TCP_MAXSEG, &maxseg, sizeof maxseg);
    listen(l, backlog);
    *a = b;
    return l;
}

/* Un client qui se connecte, sans attendre. */
static int client(const struct sockaddr_in *a)
{
    int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(c, (const void *)a, sizeof *a);
    return c;
}

/* Le client dit-il sa connexion établie dans les `ms` qui suivent ? */
static int etabli(int c, int ms)
{
    struct pollfd p = { c, POLLOUT, 0 };
    int erreur = 0;
    socklen_t n = sizeof erreur;
    if (poll(&p, 1, ms) <= 0)
        return 0;
    getsockopt(c, SOL_SOCKET, SO_ERROR, &erreur, &n);
    return erreur == 0;
}

/* La fille que rend `accept` dans les `ms` qui suivent, ou -1. */
static int accepter(int l, int ms)
{
    struct pollfd p = { l, POLLIN, 0 };
    if (poll(&p, 1, ms) <= 0)
        return -1;
    return accept(l, NULL, NULL);
}

static int port_local(int s)
{
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    getsockname(s, (void *)&a, &n);
    return ntohs(a.sin_port);
}

static int port_distant(int s)
{
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    getpeername(s, (void *)&a, &n);
    return ntohs(a.sin_port);
}

static int maxseg(int s)
{
    int v = 0;
    socklen_t n = sizeof v;
    getsockopt(s, IPPROTO_TCP, TCP_MAXSEG, &v, &n);
    return v;
}

static struct tcp_info info(int s)
{
    struct tcp_info i;
    socklen_t n = sizeof i;
    memset(&i, 0, sizeof i);
    getsockopt(s, IPPROTO_TCP, TCP_INFO, &i, &n);
    return i;
}

static int tampon(int s, int option)
{
    int v = 0;
    socklen_t n = sizeof v;
    getsockopt(s, SOL_SOCKET, option, &v, &n);
    return v;
}

/* Le MSS d'une fille ordinaire de lo (la route de lo : la demande n'a rien arrondi), mesuré
 * dans la même machine : ce que la fille d'un cookie ne doit PAS avoir. */
static int maxseg_ordinaire(void)
{
    struct sockaddr_in a;
    int l = ecoute(8, 0, 0, &a), c = client(&a);
    int s = accepter(l, 1000), v = s >= 0 ? maxseg(s) : -1;
    if (s >= 0)
        close(s);
    close(c), close(l);
    return v;
}

/* Un échange de données entre le client et la fille d'un cookie : chaque côté lit ce que
 * l'autre a écrit, octet pour octet. */
static int echange(int c, int s)
{
    char buf[64] = "";
    struct pollfd p = { s, POLLIN, 0 };
    if (write(c, "ping", 4) != 4 || poll(&p, 1, 1000) <= 0 || read(s, buf, sizeof buf) != 4 || memcmp(buf, "ping", 4) != 0)
        return 0;
    p = (struct pollfd){ c, POLLIN, 0 };
    memset(buf, 0, sizeof buf);
    return write(s, "pong", 4) == 4 && poll(&p, 1, 1000) > 0 && read(c, buf, sizeof buf) == 4 && memcmp(buf, "pong", 4) == 0;
}

/* Un backlog de 1 garde deux demandes ; les deux SYN suivants reçoivent un cookie, dont les
 * filles naissent de leur ACK seul. */
static void apres_la_file(void)
{
    struct sockaddr_in a;
    int ordinaire = maxseg_ordinaire();
    int l = ecoute(1, 1, 0, &a);
    int c[4];
    int ok = 1;
    for (int i = 0; i < 4; i++) {
        c[i] = client(&a);
        ok &= etabli(c[i], 1000);
    }
    verifier(ok, "backlog 1 : les quatre clients se croient connectes, les demandes comme les cookies");
    /* Les filles des cookies (les clients 2 et 3) sont dans la file d'acceptation, sans avoir
     * écrit : TCP_DEFER_ACCEPT ne compte pas pour elles. Pas celles des demandes. Chaque fille
     * est rapprochée de son client par le port. */
    int s[2], k2[2] = { -1, -1 }, nees = 0;
    for (int k = 0; k < 2; k++) {
        s[k] = accepter(l, 1000);
        nees += s[k] >= 0;
        for (int i = 2; i < 4; i++)
            if (s[k] >= 0 && port_distant(s[k]) == port_local(c[i]))
                k2[k] = i;
    }
    int de_trop = accepter(l, 150);
    verifier(nees == 2 && k2[0] >= 2 && k2[1] >= 2 && k2[0] != k2[1] && de_trop < 0,
             "deux filles nees des cookies, sans donnee du client : les demandes, elles, attendent");
    if (de_trop >= 0)
        close(de_trop);
    if (nees < 2 || k2[0] < 2 || k2[1] < 2) {
        printf("  (filles nees : %d)\n", nees);
        for (int i = 0; i < 4; i++)
            close(c[i]);
        close(l);
        return;
    }
    struct tcp_info i0 = info(s[0]), i1 = info(s[1]);
    int ms0 = maxseg(s[0]), ms1 = maxseg(s[1]);
    verifier(ms0 == 1448 && ms1 == 1448 && ordinaire != 1448,
             "le MSS d'une fille de cookie : 1460 de la table moins 12 d'horodatages, pas celui de la route de lo");
    if (ms0 != 1448 || ms1 != 1448 || ordinaire == 1448)
        printf("  (maxseg des filles : %d et %d ; d'une ordinaire : %d)\n", ms0, ms1, ordinaire);
    /* Les options du SYN, que le cookie a cachées dans notre horodatage : horodatages, SACK,
     * échelle (TCPI_OPT_* = 1, 2, 4), et la même échelle que le client voit. */
    struct tcp_info ic0 = info(c[k2[0]]), ic1 = info(c[k2[1]]);
    int opt_ok = (i0.tcpi_options & 7) == 7 && (i1.tcpi_options & 7) == 7;
    int ech_ok = i0.tcpi_snd_wscale == ic0.tcpi_rcv_wscale && i0.tcpi_rcv_wscale == ic0.tcpi_snd_wscale
                 && i1.tcpi_snd_wscale == ic1.tcpi_rcv_wscale && i1.tcpi_rcv_wscale == ic1.tcpi_snd_wscale;
    verifier(opt_ok && ech_ok, "ses options : horodatages, SACK et l'echelle de son client");
    if (!opt_ok || !ech_ok)
        printf("  (options %#x et %#x ; echelles %u/%u et %u/%u, ses clients : %u/%u et %u/%u)\n", i0.tcpi_options, i1.tcpi_options,
               i0.tcpi_snd_wscale, i0.tcpi_rcv_wscale, i1.tcpi_snd_wscale, i1.tcpi_rcv_wscale, ic0.tcpi_snd_wscale,
               ic0.tcpi_rcv_wscale, ic1.tcpi_snd_wscale, ic1.tcpi_rcv_wscale);
    /* La fenêtre initiale : arrondie sur le MSS du client (1460 pour la table), 44 segments
     * (mesuré : rcv_space 64 240 = rcv_ssthresh) ; et les tampons que le MSS de la table donne
     * (mesuré : SO_SNDBUF 87 040). */
    verifier(i0.tcpi_rcv_space == 64240 && i1.tcpi_rcv_space == 64240,
             "sa fenetre initiale s'arrondit sur le MSS du client : 64240 octets");
    if (i0.tcpi_rcv_space != 64240 || i1.tcpi_rcv_space != 64240)
        printf("  (rcv_space : %u et %u)\n", i0.tcpi_rcv_space, i1.tcpi_rcv_space);
    int sb0 = tampon(s[0], SO_SNDBUF), sb1 = tampon(s[1], SO_SNDBUF);
    verifier(sb0 == 87040 && sb1 == 87040, "son tampon d'envoi suit le MSS de la table : 87040 octets");
    if (sb0 != 87040 || sb1 != 87040)
        printf("  (SO_SNDBUF : %d et %d)\n", sb0, sb1);
    /* Son RTT : celui de TSecr (notre horodatage arrondi à 64 ms par le bas), pas celui du
     * SYN-ACK qu'elle n'a pas envoyé : de 1 ms (le plancher) à une soixantaine de millisecondes
     * de trop. */
    int rtt_ok = i0.tcpi_rtt >= 1000 && i0.tcpi_rtt <= 200000 && i1.tcpi_rtt >= 1000 && i1.tcpi_rtt <= 200000;
    verifier(rtt_ok, "son RTT vient de TSecr : de 1 ms a 200 ms, jamais les microsecondes de lo");
    if (!rtt_ok)
        printf("  (rtt : %u et %u microsecondes)\n", i0.tcpi_rtt, i1.tcpi_rtt);
    verifier(echange(c[k2[0]], s[0]) && echange(c[k2[1]], s[1]), "un echange de donnees avec le client, octet pour octet");
    /* Les demandes naissent quand leur client écrit : des filles ordinaires. */
    int ordinaires = 0, ms_ord_ok = 1;
    int ecrits = write(c[0], "x", 1) + write(c[1], "x", 1);
    for (int k = 0; k < 2; k++) {
        int o = accepter(l, 1000);
        if (o >= 0) {
            ordinaires += 1;
            ms_ord_ok &= maxseg(o) == ordinaire;
            close(o);
        }
    }
    verifier(ecrits == 2 && ordinaires == 2 && ms_ord_ok, "les demandes naissent des donnees de leur client, avec le MSS ordinaire de lo");
    for (int k = 0; k < 2; k++)
        close(s[k]);
    for (int k = 0; k < 4; k++)
        close(c[k]);
    close(l);
}

/* Un backlog de 0 : une demande, un cookie, puis la file d'acceptation est pleine (une fille
 * prête de plus que le backlog) : les SYN suivants sont jetés, même quand un cookie était
 * voulu, et leur client attend, sans erreur. */
static void file_pleine(void)
{
    struct sockaddr_in a;
    int l = ecoute(0, 1, 0, &a);
    int c[4];
    int etablis[4];
    for (int i = 0; i < 4; i++) {
        c[i] = client(&a);
        etablis[i] = etabli(c[i], i < 2 ? 1000 : 250);
    }
    verifier(etablis[0] && etablis[1], "backlog 0 : la demande et le cookie se croient connectes");
    verifier(!etablis[2] && !etablis[3], "la file d'acceptation pleine : les SYN suivants sont jetes, leur client attend");
    int s = accepter(l, 1000);
    int de_trop = accepter(l, 150);
    verifier(s >= 0 && port_distant(s) == port_local(c[1]) && maxseg(s) == 1448 && de_trop < 0,
             "une seule fille, celle du cookie, avant toute donnee");
    if (de_trop >= 0)
        close(de_trop);
    if (s >= 0)
        close(s);
    for (int i = 0; i < 4; i++)
        close(c[i]);
    close(l);
}

/* TCP_MAXSEG de l'écoute borne le MSS du SYN avant la table (`tcp_parse_options` : `user_mss`) :
 * 1000 tombe sur 536, 1400 sur 1300, 1460 sur 1460 ; la fille a 12 de moins (horodatages). */
static void maxseg_de_l_ecoute(void)
{
    static const struct { int ecoute, fille; } cas[] = { { 1000, 524 }, { 1400, 1288 }, { 1460, 1448 }, { 9000, 1448 } };
    int ok = 1;
    for (unsigned k = 0; k < sizeof cas / sizeof cas[0]; k++) {
        struct sockaddr_in a;
        int l = ecoute(0, 1, cas[k].ecoute, &a);
        int c0 = client(&a), c1 = client(&a);
        int e0 = etabli(c0, 1000), e1 = etabli(c1, 1000);
        int s = accepter(l, 1000), v = s >= 0 ? maxseg(s) : -1;
        if (!e0 || !e1 || v != cas[k].fille) {
            printf("  (TCP_MAXSEG de l'ecoute %d : %d, attendu %d)\n", cas[k].ecoute, v, cas[k].fille);
            ok = 0;
        }
        if (s >= 0)
            close(s);
        close(c0), close(c1), close(l);
    }
    verifier(ok, "TCP_MAXSEG de l'ecoute borne le MSS que le cookie rend : 1000 > 536, 1400 > 1300, 1460, 9000 > 1460");
}

/* Un SYN qui reprend le quadruplet d'une entrée de TIME_WAIT du serveur (qui a fermé le premier) fait
 * TOUJOURS une demande, d'ISN `tw_isn`, même quand la file des demandes est pleine (`tcp_conn_request` :
 * « TW buckets are converted to open requests without limitations »), et jamais un cookie : sa fille a le
 * MSS de la route de lo, pas le 1448 d'un cookie. Le client reprend son port avec SO_REUSEADDR ; la file
 * est remplie par deux demandes (TCP_DEFER_ACCEPT, backlog 1). */
static void reprise_d_un_time_wait(void)
{
    struct sockaddr_in a, moi = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int ordinaire = maxseg_ordinaire(), un = 1;
    int l = ecoute(8, 0, 0, &a);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, SOL_SOCKET, SO_REUSEADDR, &un, sizeof un);
    bind(c, (void *)&moi, sizeof moi);
    socklen_t n = sizeof moi;
    getsockname(c, (void *)&moi, &n);
    connect(c, (void *)&a, sizeof a);
    int s = accepter(l, 1000);
    char o[8];
    close(s); /* le serveur ferme le premier : le TIME_WAIT est de son côté */
    int fin = poll(&(struct pollfd){ c, POLLIN, 0 }, 1, 1000) > 0 && read(c, o, sizeof o) == 0;
    close(c);
    usleep(50000);
    /* La file des demandes pleine : deux demandes retenues par TCP_DEFER_ACCEPT, au backlog 1. */
    setsockopt(l, IPPROTO_TCP, TCP_DEFER_ACCEPT, &(int){ 30 }, sizeof(int));
    listen(l, 1);
    int plein[2] = { client(&a), client(&a) };
    int etablis = etabli(plein[0], 1000) && etabli(plein[1], 1000);
    int d = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    setsockopt(d, SOL_SOCKET, SO_REUSEADDR, &un, sizeof un);
    int lie = bind(d, (void *)&moi, sizeof moi) == 0;
    connect(d, (void *)&a, sizeof a);
    int connecte = etabli(d, 1000);
    int ecrit = write(d, "x", 1) == 1;
    int f = accepter(l, 1000), v = f >= 0 ? maxseg(f) : -1;
    verifier(fin && etablis && lie && connecte && ecrit && f >= 0 && port_distant(f) == ntohs(moi.sin_port) && v == ordinaire,
             "un SYN qui reprend un TIME_WAIT, file des demandes pleine : une demande, le MSS de la route (pas un cookie)");
    if (f < 0 || v != ordinaire)
        printf("  (fille %d, TCP_MAXSEG %d, attendu %d ; fin %d, etablis %d, lie %d, connecte %d, ecrit %d)\n", f, v, ordinaire, fin, etablis,
               lie, connecte, ecrit);
    if (f >= 0)
        close(f);
    close(d), close(plein[0]), close(plein[1]), close(l);
}

/* Le réglage, tel que le lit un programme. */
static void reglage(void)
{
    char buf[16] = "";
    FILE *f = fopen("/proc/sys/net/ipv4/tcp_syncookies", "r");
    if (f) {
        if (!fgets(buf, sizeof buf, f))
            buf[0] = 0;
        fclose(f);
    }
    verifier(strcmp(buf, "1\n") == 0, "/proc/sys/net/ipv4/tcp_syncookies vaut 1");
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    reglage();
    apres_la_file();
    file_pleine();
    maxseg_de_l_ecoute();
    reprise_d_un_time_wait();
    printf("[linux] syncookies : %s\n", echecs ? "ECHEC" : "toutes les verifications : ok");
    return echecs != 0;
}
