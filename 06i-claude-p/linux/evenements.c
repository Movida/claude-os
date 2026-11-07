/*
 * eventfd et epoll (6d) : la boucle d'événements de Bun, sa création et
 * ses inscriptions (son attente, depuis 6f : attente.c). Il tourne dans notre noyau et
 * sur l'hôte (make tests-hote) : chaque ligne doit dire « ok » des deux
 * côtés, d'après ce qu'a mesuré la sonde sur Linux 6.18. Rien n'y attend :
 * les eventfd lus vides sont non bloquants.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static int echecs;
/* L'heure du début du programme (CLOCK_REALTIME). */
static struct timespec debut;

static void verifier(int ok, const char *quoi)
{
    printf("[linux] evenements : %s : %s\n", quoi, ok ? "ok" : "ECHEC");
    echecs += !ok;
}

/* Le numéro d'erreur d'un appel (0 s'il a réussi). */
static int erreur(long r)
{
    return r < 0 ? errno : 0;
}

/* Deux heures égales ; la première avant la seconde. */
static int meme(struct timespec a, struct timespec b)
{
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

static int avant(struct timespec a, struct timespec b)
{
    return a.tv_sec < b.tv_sec || (a.tv_sec == b.tv_sec && a.tv_nsec < b.tv_nsec);
}

static void compteurs(void)
{
    uint64_t v;
    int e = eventfd(3, 0);
    verifier(e >= 0 && read(e, &v, 8) == 8 && v == 3, "eventfd(3) : read rend 3");
    verifier(erreur(read(e, &v, 4)) == EINVAL, "read de 4 octets : EINVAL");
    v = 0xffffffffffffffffULL;
    verifier(erreur(write(e, &v, 8)) == EINVAL, "write de 0xffffffffffffffff : EINVAL");
    v = 5;
    verifier(write(e, &v, 8) == 8 && write(e, &v, 8) == 8 && read(e, &v, 8) == 8 && v == 10,
             "deux write de 5, un read de 10 (le compteur s'ajoute, puis se vide)");
    verifier(erreur(syscall(SYS_write, e, (void *)8, 8)) == EFAULT, "write d'une adresse invalide : EFAULT");
    close(e);

    int n = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    verifier(erreur(read(n, &v, 8)) == EAGAIN, "non bloquant et vide : EAGAIN");
    v = 0xfffffffffffffffeULL;
    verifier(write(n, &v, 8) == 8, "jusqu'a 0xfffffffffffffffe : accepte");
    v = 1;
    verifier(erreur(write(n, &v, 8)) == EAGAIN, "un de plus deborderait : EAGAIN");
    verifier(fcntl(n, F_GETFL) == (O_RDWR | O_NONBLOCK), "F_GETFL : O_RDWR | O_NONBLOCK");
    verifier(fcntl(n, F_GETFD) == FD_CLOEXEC, "EFD_CLOEXEC : FD_CLOEXEC");
    close(n);

    int s = eventfd(2, EFD_SEMAPHORE | EFD_NONBLOCK);
    verifier(read(s, &v, 8) == 8 && v == 1 && read(s, &v, 8) == 8 && v == 1 && erreur(read(s, &v, 8)) == EAGAIN,
             "EFD_SEMAPHORE : 1, puis 1, puis vide");
    close(s);
    verifier(erreur(eventfd(0, 0x10)) == EINVAL, "un drapeau inconnu : EINVAL");
    verifier(fcntl(e = eventfd(0, 0), F_GETFL) == O_RDWR, "F_GETFL d'un eventfd bloquant : O_RDWR");
    close(e);
}

static void fichier_anonyme(void)
{
    int e = eventfd(0, 0), p = epoll_create1(0);
    struct stat se, sp, sf;
    fstat(e, &se);
    fstat(p, &sp);
    stat("/", &sf);
    verifier((se.st_mode & 07777) == 0600 && (se.st_mode & S_IFMT) == 0 && se.st_uid == 0 && se.st_size == 0
             && se.st_nlink == 1, "fstat d'un eventfd : 0600 sans type, a root, vide, un lien");
    verifier(se.st_ino == sp.st_ino && se.st_dev == sp.st_dev && se.st_dev != sf.st_dev,
             "eventfd et epoll : le meme inode anonyme, un autre systeme que la racine");
    uint64_t v;
    verifier(lseek(e, 10, SEEK_SET) == 0 && lseek(p, 0, SEEK_END) == 0, "lseek : 0 (pas de position)");
    verifier(erreur(pread(e, &v, 8, 0)) == ESPIPE && erreur(pwrite(e, &v, 8, 0)) == ESPIPE, "pread, pwrite : ESPIPE");
    verifier(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, e, 0) == MAP_FAILED && errno == ENODEV, "mmap : ENODEV");
    int n;
    verifier(erreur(ioctl(e, FIONREAD, &n)) == ENOTTY, "FIONREAD : ENOTTY");
    verifier(erreur(read(p, &v, 8)) == EINVAL && erreur(write(p, &v, 8)) == EINVAL, "un epoll ne se lit ni ne s'ecrit : EINVAL");
    verifier(fcntl(p, F_GETFL) == O_RDWR, "F_GETFL d'un epoll : O_RDWR");
    verifier(erreur(fchdir(e)) == ENOTDIR, "fchdir vers un eventfd : ENOTDIR");
    verifier(erreur(ioctl(p, FIONREAD, &n)) == EINVAL, "FIONREAD d'un epoll : EINVAL (il repond lui-meme)");
    verifier(erreur(fsync(e)) == EINVAL && erreur(fdatasync(p)) == EINVAL && syncfs(e) == 0,
             "fsync, fdatasync : EINVAL (pas d'operation fsync) ; syncfs : 0");
    /* ftruncate : l'inode anonyme n'est pas un fichier ordinaire (Linux 6.18 ;
     * celui de pidfs l'est en interne, EOPNOTSUPP : linux/pidfd). */
    verifier(erreur(ftruncate(e, 0)) == EINVAL && erreur(ftruncate(p, 0)) == EINVAL, "ftruncate : EINVAL");
    /* Ses dates de modification : celles de sa création, au démarrage
     * (`anon_inode_init`) : égales, avant ce programme (pas 1970), et fixes
     * (un write ne les change pas). Pas comparées à l'heure du démarrage que
     * donnent les horloges : celle de WSL se règle après lui, de quelques
     * secondes. Son heure d'accès, une pour toute la machine : au moins
     * celle-là ; chaque sendfile qui le lit la pousse (`file_accessed`, à la
     * fin de `splice_direct_to_actor`), même pour 0 octet ou un refus
     * (EINVAL : il n'a pas de `splice_read`), à chaque fois (son montage
     * interne n'a pas relatime) ; pas un read. 20 ms entre deux : l'heure
     * des inodes de Linux avance par tics de l'horloge. Poussée se lit à une
     * heure qui change, pas à une heure plus tardive : l'heure murale se règle
     * par pas (sous WSL, la synchronisation avec Windows la recule de quelques
     * secondes toutes les 30 s), et deux heures prises de part et d'autre d'un
     * recul iraient à rebours ; une heure laissée reste la même, à la
     * nanoseconde près. */
    uint64_t un_ = 1, repris;
    struct stat lu_, zero_, refus_;
    int nul = open("/dev/null", O_WRONLY);
    verifier(write(e, &un_, 8) == 8 && read(e, &repris, 8) == 8 && fstat(e, &lu_) == 0, "un write et un read, puis fstat");
    usleep(20000);
    verifier(sendfile(nul, e, NULL, 0) == 0 && fstat(e, &zero_) == 0, "sendfile d'un eventfd, 0 octet : 0");
    usleep(20000);
    verifier(erreur(sendfile(nul, e, NULL, 8)) == EINVAL && fstat(e, &refus_) == 0, "sendfile d'un eventfd : EINVAL");
    verifier(meme(se.st_ctim, se.st_mtim) && se.st_mtim.tv_sec > 1000000000 && avant(se.st_mtim, debut)
                 && !avant(se.st_atim, se.st_mtim) && meme(refus_.st_mtim, se.st_mtim) && meme(refus_.st_ctim, se.st_ctim),
             "ses dates : celles du demarrage, avant le programme, fixes");
    verifier(meme(lu_.st_atim, se.st_atim) && !meme(lu_.st_atim, zero_.st_atim) && !meme(zero_.st_atim, refus_.st_atim),
             "son heure d'acces : poussee par chaque sendfile (0 octet, EINVAL), pas par read");
    close(nul);
    /* Ses attributs ne changent pas : EOPNOTSUPP (anon_inode_setattr),
     * sauf les dates à maintenant, refusées avant par les droits. */
    struct timespec dates[2] = { { 1, 0 }, { 1, 0 } };
    verifier(erreur(fchmod(e, 0644)) == EOPNOTSUPP && erreur(fchown(e, -1, -1)) == EOPNOTSUPP
             && erreur(futimens(e, dates)) == EOPNOTSUPP && erreur(futimens(e, NULL)) == EACCES,
             "fchmod, fchown, futimens : EOPNOTSUPP ; futimens a maintenant : EACCES");
    /* readv lit un eventfd d'un coup, sur tous les morceaux ; writev,
     * morceau par morceau. */
    uint64_t un = 5, lu = 0;
    struct iovec deux[2] = { { &lu, 4 }, { (char *)&lu + 4, 4 } };
    struct iovec deux_w[2] = { { &un, 4 }, { (char *)&un + 4, 4 } };
    verifier(write(e, &un, 8) == 8 && readv(e, deux, 2) == 8 && lu == 5, "readv de 4 + 4 octets : 8, le compteur");
    verifier(erreur(writev(e, deux_w, 2)) == EINVAL, "writev de 4 + 4 octets : EINVAL");
    /* Un write prend exactement 8 octets (Linux 6.6) ; un writev de 8 + 8,
     * deux fois 8. */
    uint64_t seize[2] = { 1, 1 };
    struct iovec huit_huit[2] = { { &seize[0], 8 }, { &seize[1], 8 } };
    verifier(erreur(write(e, seize, 16)) == EINVAL && writev(e, huit_huit, 2) == 16 && read(e, &lu, 8) == 8 && lu == 2,
             "write de 16 octets : EINVAL ; writev de 8 + 8 : 16, deux ajouts");
    /* Un morceau vide en tête est donné à write (EINVAL : pas 8 octets) ;
     * ailleurs, il est sauté (`do_loop_readv_writev`, mesuré). */
    struct iovec vide_d_abord[2] = { { &seize[0], 0 }, { &seize[1], 8 } };
    struct iovec vide_au_milieu[3] = { { &seize[0], 8 }, { &seize[0], 0 }, { &seize[1], 8 } };
    verifier(erreur(writev(e, vide_d_abord, 2)) == EINVAL && writev(e, vide_au_milieu, 3) == 16 && read(e, &lu, 8) == 8 && lu == 2,
             "writev d'un morceau vide puis 8 : EINVAL ; de 8, vide, 8 : 16");
    close(e);
    close(p);
}

static void surveillance(void)
{
    int p = epoll_create1(EPOLL_CLOEXEC), e = eventfd(0, 0), e2 = eventfd(0, 0);
    struct epoll_event ev = { .events = EPOLLIN, .data.u64 = 7 };
    verifier(p >= 0 && fcntl(p, F_GETFD) == FD_CLOEXEC, "epoll_create1(EPOLL_CLOEXEC)");
    verifier(erreur(epoll_create1(1)) == EINVAL && erreur(epoll_create(0)) == EINVAL,
             "epoll_create1(1), epoll_create(0) : EINVAL");
    verifier(epoll_ctl(p, EPOLL_CTL_ADD, e, &ev) == 0, "ADD d'un eventfd");
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_ADD, e, &ev)) == EEXIST, "ADD deux fois : EEXIST");
    ev.events = EPOLLIN | EPOLLET;
    verifier(epoll_ctl(p, EPOLL_CTL_MOD, e, &ev) == 0, "MOD (EPOLLET, comme Bun)");
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_MOD, e2, &ev)) == ENOENT, "MOD d'un absent : ENOENT");
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_DEL, e2, NULL)) == ENOENT, "DEL d'un absent : ENOENT");
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_ADD, p, &ev)) == EINVAL, "ADD de l'epoll lui-meme : EINVAL");
    verifier(erreur(epoll_ctl(p, 9, e, &ev)) == EINVAL, "une operation inconnue : EINVAL");
    verifier(erreur(epoll_ctl(e, EPOLL_CTL_ADD, e2, &ev)) == EINVAL, "un premier descripteur qui n'est pas un epoll : EINVAL");
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_ADD, 999, &ev)) == EBADF, "un descripteur ferme : EBADF");
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_ADD, 999, NULL)) == EFAULT, "un evenement nul : EFAULT, avant EBADF");
    verifier(epoll_ctl(p, EPOLL_CTL_DEL, e, NULL) == 0, "DEL avec un evenement nul : 0");
    /* Ce qui ne sait pas dire « pret » : EPERM. */
    int f = open("/etc/hosts", O_RDONLY), d = open("/", O_RDONLY | O_DIRECTORY);
    int nul = open("/dev/null", O_RDONLY), zero = open("/dev/zero", O_RDONLY), u = open("/dev/urandom", O_RDONLY);
    int r = open("/dev/random", O_RDONLY);
    if (f < 0)
        f = open("/etc/bonjour.txt", O_RDONLY);
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_ADD, f, &ev)) == EPERM && erreur(epoll_ctl(p, EPOLL_CTL_ADD, d, &ev)) == EPERM,
             "un fichier ordinaire, un dossier : EPERM");
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_ADD, nul, &ev)) == EPERM && erreur(epoll_ctl(p, EPOLL_CTL_ADD, zero, &ev)) == EPERM
             && erreur(epoll_ctl(p, EPOLL_CTL_ADD, u, &ev)) == EPERM, "/dev/null, /dev/zero, /dev/urandom : EPERM");
    verifier(epoll_ctl(p, EPOLL_CTL_ADD, r, &ev) == 0, "/dev/random : accepte");
    int o = open("/", O_PATH);
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_ADD, o, &ev)) == EBADF, "un descripteur O_PATH : EBADF");
    /* EPOLLEXCLUSIVE. */
    struct epoll_event ex = { .events = EPOLLIN | EPOLLEXCLUSIVE };
    verifier(epoll_ctl(p, EPOLL_CTL_ADD, e2, &ex) == 0, "ADD avec EPOLLEXCLUSIVE");
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_MOD, e2, &ev)) == EINVAL, "MOD d'une inscription EPOLLEXCLUSIVE : EINVAL");
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_MOD, e, &ex)) == EINVAL, "MOD avec EPOLLEXCLUSIVE : EINVAL");
    ex.events |= EPOLLRDNORM;
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_ADD, e, &ex)) == EINVAL, "EPOLLEXCLUSIVE avec EPOLLRDNORM : EINVAL");
    /* Un epoll dans un epoll, et une boucle. */
    int q = epoll_create1(0);
    verifier(epoll_ctl(q, EPOLL_CTL_ADD, p, &ev) == 0, "un epoll dans un epoll : accepte");
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_ADD, q, &ev)) == ELOOP, "une boucle : ELOOP");
    /* Pas plus de quatre étages d'epoll (EP_MAX_NESTS) : une chaîne de
     * cinq emboîtements, le cinquième est refusé. */
    int chaine[6], refus = -1;
    for (int i = 0; i < 6; i++)
        chaine[i] = epoll_create1(0);
    for (int i = 1; i < 6 && refus < 0; i++)
        if (epoll_ctl(chaine[i], EPOLL_CTL_ADD, chaine[i - 1], &ev) < 0)
            refus = errno == ELOOP ? i : 99;
    verifier(refus == 5, "cinq epoll emboites : le cinquieme, ELOOP");
    for (int i = 0; i < 6; i++)
        close(chaine[i]);
    /* L'inscription est (fichier, numero) : un dup garde l'inscription au
     * nom du premier numero, meme ferme ; le dup peut s'inscrire a son tour. */
    int e3 = eventfd(0, 0);
    verifier(epoll_ctl(p, EPOLL_CTL_ADD, e3, &ev) == 0, "ADD d'un troisieme eventfd");
    int copie = dup(e3);
    close(e3);
    verifier(erreur(epoll_ctl(p, EPOLL_CTL_MOD, e3, &ev)) == EBADF, "son numero ferme : EBADF");
    verifier(epoll_ctl(p, EPOLL_CTL_ADD, copie, &ev) == 0, "le dup s'inscrit sous son propre numero");
    /* Fermer le dernier fait quitter le fichier de l'epoll : un eventfd neuf,
     * qui reprend le plus petit numero libre (celui du troisieme), s'inscrit
     * sans EEXIST. (Chez nous, il reprend aussi la place du fichier ferme
     * dans la table du noyau : une inscription restee la le ferait
     * refuser.) */
    close(copie);
    int e4 = eventfd(0, 0);
    verifier(e4 == e3 && epoll_ctl(p, EPOLL_CTL_ADD, e4, &ev) == 0, "un fichier ferme quitte l'epoll");
    close(o); close(r); close(u); close(zero); close(nul); close(d); close(f);
    close(e4); close(q); close(e); close(e2); close(p);
}

/* Les chemins de réveil vers un même fichier (`reverse_path_check`) : un
 * eventfd surveillé par n epolls, chacun sous une chaîne de `etages` epolls
 * jusqu'à un sommet commun. Rend le rang de l'ajout refusé (EINVAL), -1 si
 * aucun ne l'est, -2 pour un autre échec. `ordre` : l'eventfd ajouté à
 * chaque epoll avant (0) ou après (1) que celui-ci soit sous le sommet. */
static int chemins(int etages, int n, int ordre)
{
    struct epoll_event ev = { .events = EPOLLIN };
    int f = eventfd(0, 0), t = epoll_create1(0), refus = -1;
    int ouverts[5 * 600], k = 0;
    for (int i = 0; i < n && refus == -1; i++) {
        int e = epoll_create1(0), bas = e;
        ouverts[k++] = e;
        if (ordre == 0 && epoll_ctl(e, EPOLL_CTL_ADD, f, &ev) != 0)
            refus = -2;
        for (int j = 1; j < etages && refus == -1; j++) {
            int m = epoll_create1(0);
            ouverts[k++] = m;
            if (epoll_ctl(m, EPOLL_CTL_ADD, bas, &ev) != 0)
                refus = -2;
            bas = m;
        }
        if (refus == -1 && epoll_ctl(t, EPOLL_CTL_ADD, bas, &ev) != 0)
            refus = errno == EINVAL ? i : -2;
        if (refus == -1 && ordre == 1 && epoll_ctl(e, EPOLL_CTL_ADD, f, &ev) != 0)
            refus = errno == EINVAL ? i : -2;
    }
    while (k > 0)
        close(ouverts[--k]);
    close(t);
    close(f);
    return refus;
}

int main(void)
{
    clock_gettime(CLOCK_REALTIME, &debut);
    compteurs();
    fichier_anonyme();
    surveillance();
    /* Le 501e epoll intermédiaire est refusé, le 101e d'une chaîne de deux,
     * le 51e de trois, le 11e de quatre (mesuré sous Linux 6.18) ; que
     * l'eventfd soit ajouté avant ou après l'emboîtement. */
    verifier(chemins(1, 600, 0) == 500 && chemins(1, 600, 1) == 500, "chemins de reveil : 500 par un epoll intermediaire, puis EINVAL");
    verifier(chemins(2, 200, 0) == 100 && chemins(3, 100, 0) == 50 && chemins(4, 50, 1) == 10,
             "chemins de reveil : 100, 50, 10 par deux, trois, quatre epolls");
    printf("[linux] evenements : toutes les verifications : %s\n", echecs ? "ECHEC" : "ok");
    return echecs != 0;
}
