/* Les verrous de fichiers, dans un seul processus. Sur l'hôte comme chez
 * nous, dans le dossier DOSSIER (un tmpfs : /dev/shm sur l'hôte, /tmp chez
 * nous).
 *
 *   verrous DOSSIER : ce qui s'y voit :
 *     - les verrous OFD (F_OFD_*), à la description ouverte : deux open du
 *       même fichier se gênent ; F_OFD_GETLK dit le verrou qui gêne (pid
 *       -1) ; un verrou rendu au milieu se coupe en deux, deux verrous du
 *       même genre qui se touchent se fondent, l'écriture rétrogradée en
 *       lecture laisse lire ; la dernière fermeture de la description les
 *       rend ;
 *     - un verrou POSIX gêne un OFD du même processus (deux propriétaires),
 *       et tombe dès que le processus ferme un AUTRE descripteur du fichier,
 *       sauf un descripteur O_PATH ;
 *     - flock : exclusif et partagé, LOCK_NB (EWOULDBLOCK), la conversion
 *       qui rend d'abord l'ancien verrou, l'indépendance d'avec fcntl, la
 *       description partagée par dup (le verrou reste jusqu'à la dernière
 *       fermeture).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static int echecs;
static char chemin[256];

static void verifier(int ok, const char *quoi)
{
    printf("[linux] verrous : %s : %s\n", quoi, ok ? "ok" : "ECHEC");
    fflush(stdout);
    echecs += !ok;
}

/* Une demande de plage : le résultat de fcntl, et errno. */
static int plage(int fd, int commande, short genre, off_t debut, off_t longueur)
{
    struct flock l = { .l_type = genre, .l_whence = SEEK_SET, .l_start = debut, .l_len = longueur };
    return fcntl(fd, commande, &l) == 0 ? 0 : errno;
}

/* F_GETLK ou F_OFD_GETLK : la réponse. */
static struct flock tester(int fd, int commande, short genre, off_t debut, off_t longueur)
{
    struct flock l = { .l_type = genre, .l_whence = SEEK_SET, .l_start = debut, .l_len = longueur };
    if (fcntl(fd, commande, &l) != 0)
        l.l_type = -1;
    return l;
}

/* Une demande d'une plage donnée par l_whence (SEEK_CUR, SEEK_END). */
static int plage_depuis(int fd, int commande, short genre, short depuis, off_t debut, off_t longueur)
{
    struct flock l = { .l_type = genre, .l_whence = depuis, .l_start = debut, .l_len = longueur };
    return fcntl(fd, commande, &l) == 0 ? 0 : errno;
}

static int ouvrir(void)
{
    return open(chemin, O_RDWR | O_CREAT, 0644);
}

static void un_processus(void)
{
    int f1 = ouvrir(), f2 = ouvrir();
    static char cent[100];
    int ecrit = write(f1, cent, sizeof cent) == (ssize_t)sizeof cent;
    verifier(ecrit && plage(f1, F_OFD_SETLK, F_WRLCK, 0, 10) == 0 && plage(f2, F_OFD_SETLK, F_WRLCK, 5, 10) == EAGAIN,
             "OFD : deux descriptions du meme fichier, l'ecriture de [0, 9] gene [5, 14] : EAGAIN");
    struct flock l = tester(f2, F_OFD_GETLK, F_WRLCK, 5, 10);
    verifier(l.l_type == F_WRLCK && l.l_whence == SEEK_SET && l.l_start == 0 && l.l_len == 10 && l.l_pid == -1,
             "OFD : F_OFD_GETLK dit le verrou qui gene : ecriture, 0, 10 octets, pid -1");
    verifier(plage(f2, F_OFD_SETLK, F_RDLCK, 10, 10) == 0, "OFD : une lecture a cote, [10, 19] : accordee");
    /* F_OFD_GETLK de F_UNLCK (Linux 6.10) : le verrou de la MÊME
     * description ; F_GETLK de F_UNLCK : EINVAL. */
    l = tester(f1, F_OFD_GETLK, F_UNLCK, 0, 100);
    struct flock refus = tester(f1, F_GETLK, F_UNLCK, 0, 100);
    int e = errno;
    verifier(l.l_type == F_WRLCK && l.l_start == 0 && l.l_len == 10 && l.l_pid == -1 && refus.l_type == -1 && e == EINVAL,
             "F_OFD_GETLK de F_UNLCK dit le verrou de la meme description ; F_GETLK de F_UNLCK : EINVAL");
    verifier(plage(f1, F_SETLK, F_WRLCK, 0, 1) == EAGAIN && tester(f1, F_GETLK, F_WRLCK, 0, 1).l_pid == -1,
             "un verrou POSIX du meme processus est gene par un OFD (deux proprietaires), F_GETLK dit pid -1");
    plage(f1, F_OFD_SETLK, F_UNLCK, 3, 2);
    l = tester(f2, F_OFD_GETLK, F_WRLCK, 2, 2);
    verifier(tester(f2, F_OFD_GETLK, F_WRLCK, 3, 2).l_type == F_UNLCK && l.l_type == F_WRLCK && l.l_start == 0 && l.l_len == 3,
             "OFD : [3, 4] rendu au milieu de [0, 9] : [0, 2] et [5, 9] restent");
    plage(f1, F_OFD_SETLK, F_WRLCK, 3, 2);
    l = tester(f2, F_OFD_GETLK, F_WRLCK, 9, 1);
    verifier(l.l_type == F_WRLCK && l.l_start == 0 && l.l_len == 10, "OFD : [3, 4] repris : fondu en [0, 9]");
    plage(f1, F_OFD_SETLK, F_RDLCK, 0, 10);
    verifier(plage(f2, F_OFD_SETLK, F_RDLCK, 0, 1) == 0 && plage(f2, F_OFD_SETLK, F_WRLCK, 0, 1) == EAGAIN,
             "OFD : retrograde en lecture, l'autre lit, mais n'ecrit pas");
    close(f1);
    verifier(plage(f2, F_OFD_SETLK, F_WRLCK, 0, 10) == 0, "OFD : la derniere fermeture de la description rend ses verrous");
    plage(f2, F_OFD_SETLK, F_UNLCK, 0, 0);
    /* L'ordre de F_GETLK : un verrou fondu garde sa place (Linux le change
     * en place) : f1 lit [0, 9], puis g lit [0, 9], puis f1 étend à
     * [0, 19] ; le premier qui gêne une écriture est celui de f1. */
    {
        int a = ouvrir(), g = ouvrir();
        plage(a, F_OFD_SETLK, F_RDLCK, 0, 10);
        plage(g, F_OFD_SETLK, F_RDLCK, 0, 10);
        plage(a, F_OFD_SETLK, F_RDLCK, 0, 20);
        l = tester(f2, F_OFD_GETLK, F_WRLCK, 0, 5);
        verifier(l.l_type == F_RDLCK && l.l_start == 0 && l.l_len == 20, "F_GETLK : un verrou fondu garde sa place, le premier qui gene");
        close(a);
        close(g);
    }
    /* Les plages : une longueur nulle (jusqu'au bout, l_len 0 en retour),
     * négative (vers l'arrière), depuis la position (SEEK_CUR) et depuis la
     * fin (SEEK_END, le fichier a 100 octets). */
    {
        int a = ouvrir();
        plage(a, F_OFD_SETLK, F_WRLCK, 200, 0);
        struct flock bout = tester(f2, F_OFD_GETLK, F_WRLCK, 1000000, 1);
        plage(a, F_OFD_SETLK, F_UNLCK, 0, 0);
        lseek(a, 50, SEEK_SET);
        plage_depuis(a, F_OFD_SETLK, F_WRLCK, SEEK_CUR, 0, -10);
        struct flock arriere = tester(f2, F_OFD_GETLK, F_WRLCK, 45, 1);
        plage(a, F_OFD_SETLK, F_UNLCK, 0, 0);
        plage_depuis(a, F_OFD_SETLK, F_WRLCK, SEEK_END, -5, 5);
        struct flock fin = tester(f2, F_OFD_GETLK, F_WRLCK, 97, 1);
        verifier(bout.l_start == 200 && bout.l_len == 0 && arriere.l_start == 40 && arriere.l_len == 10 && fin.l_start == 95 && fin.l_len == 5,
                 "les plages : longueur nulle, negative, depuis SEEK_CUR et SEEK_END");
        close(a);
    }
    /* POSIX : tombe quand le processus ferme un AUTRE descripteur. */
    int f4 = ouvrir();
    plage(f4, F_SETLK, F_WRLCK, 50, 10);
    l = tester(f2, F_OFD_GETLK, F_WRLCK, 50, 1);
    int vu = l.l_type == F_WRLCK && l.l_start == 50 && l.l_len == 10 && l.l_pid == getpid();
    /* Sauf un descripteur O_PATH : `filp_flush` ne lâche pas les verrous
     * POSIX d'un fichier FMODE_PATH, qui ne peut pas en poser (EBADF). */
    int seul = open(chemin, O_PATH);
    int refuse = plage(seul, F_SETLK, F_RDLCK, 0, 1) == EBADF;
    close(seul);
    l = tester(f2, F_OFD_GETLK, F_WRLCK, 50, 1);
    int gardee = l.l_type == F_WRLCK && l.l_pid == getpid();
    verifier(vu && refuse && gardee,
             "POSIX : F_OFD_GETLK le voit, avec notre pid ; F_SETLK sur un O_PATH : EBADF ; le fermer garde le verrou");
    int f5 = ouvrir();
    close(f5);
    verifier(tester(f2, F_OFD_GETLK, F_WRLCK, 50, 1).l_type == F_UNLCK, "POSIX : fermer un autre descripteur du fichier le rend");
    close(f4);
    close(f2);

    /* flock. */
    int a = ouvrir(), b = ouvrir();
    verifier(flock(a, LOCK_EX) == 0 && flock(b, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK
             && flock(b, LOCK_SH | LOCK_NB) == -1 && errno == EWOULDBLOCK,
             "flock : exclusif, l'autre description ne prend rien (EWOULDBLOCK)");
    verifier(flock(a, LOCK_SH) == 0 && flock(b, LOCK_SH | LOCK_NB) == 0, "flock : retrograde en partage, l'autre partage");
    verifier(flock(a, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK && flock(b, LOCK_EX | LOCK_NB) == 0,
             "flock : la conversion rend d'abord l'ancien verrou (refusee, il n'y en a plus)");
    verifier(plage(a, F_OFD_SETLK, F_WRLCK, 0, 0) == 0 && plage(a, F_OFD_SETLK, F_UNLCK, 0, 0) == 0,
             "flock et fcntl s'ignorent");
    int c = dup(b);
    close(b);
    int garde = flock(a, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK;
    close(c);
    verifier(garde && flock(a, LOCK_EX | LOCK_NB) == 0, "flock : dup partage la description, le verrou tient jusqu'a sa derniere fermeture");
    close(a);
    unlink(chemin);
}

int main(int argc, char **argv)
{
    const char *dossier = argc > 1 ? argv[1] : "/tmp";
    snprintf(chemin, sizeof chemin, "%s/verrous", dossier);
    un_processus();
    printf("[linux] verrous : %s\n", echecs ? "ECHEC" : "toutes les verifications : ok");
    return echecs != 0;
}
