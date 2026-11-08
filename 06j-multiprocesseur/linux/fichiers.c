/*
 * Les appels système des fichiers, contre ce qu'en fait le vrai Linux.
 * Comme memoire.c : ce programme tourne dans notre noyau ET sur l'hôte
 * (`make tests-hote` le lance), et chaque ligne doit dire « ok » des deux
 * côtés. C'est la vérification que nos codes d'erreur sont ceux de Linux.
 *
 * Rien ici ne doit dépendre du système de fichiers de l'hôte (ext4,
 * tmpfs, overlay : ni l'ordre de readdir, ni st_blocks, ni les numéros
 * d'inode), ni de qui le lance : les cas de droits sont sautés en root, et
 * ce qui suppose notre archive (/etc/bonjour.txt) n'est vérifié que si elle
 * est là. Tout se passe dans /tmp, sous des noms à ce programme
 * (fichiers.<pid>.*), effacés à la fin : chez nous, le noyau vérifie ensuite
 * que toute la mémoire est revenue.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <signal.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#include <linux/random.h>

static int echecs;

static void verifier(int ok, const char *quoi)
{
    printf("[linux] fichiers : %s : %s\n", quoi, ok ? "ok" : "ECHEC");
    if (!ok)
        echecs++;
}

/* L'appel `r` a-t-il échoué avec l'erreur `e` ? */
#define ERREUR(r, e) ((r) == -1 && errno == (e))

static char nom_a[64];

/* Un nom de fichier à nous, dans /tmp. */
static const char *nom(char *tampon, const char *suffixe)
{
    snprintf(tampon, 64, "/tmp/fichiers.%d.%s", getpid(), suffixe);
    return tampon;
}

static void ecrire_lire(void)
{
    const char *a = nom(nom_a, "a");
    int fd = open(a, O_CREAT | O_EXCL | O_RDWR, 0644);
    verifier(fd >= 3, "creer un fichier (O_CREAT | O_EXCL)");
    errno = 0;
    verifier(ERREUR(open(a, O_CREAT | O_EXCL | O_RDWR, 0644), EEXIST), "le recreer avec O_EXCL : EEXIST");
    char lu[16] = {0};
    verifier(write(fd, "bonjour", 7) == 7 && lseek(fd, 0, SEEK_SET) == 0 && read(fd, lu, sizeof lu) == 7
             && memcmp(lu, "bonjour", 7) == 0, "ecrire, revenir au debut, relire");
    verifier(read(fd, lu, sizeof lu) == 0, "a la fin : 0 octet");
    struct stat st;
    verifier(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0644 && st.st_size == 7
             && st.st_nlink == 1 && st.st_uid == getuid(), "fstat : fichier ordinaire, 0644, 7 octets, a nous");

    /* La position est celle du fichier ouvert : partagée par dup. */
    int copie = dup(fd);
    lseek(fd, 2, SEEK_SET);
    verifier(copie > fd && lseek(copie, 0, SEEK_CUR) == 2, "dup partage la position");
    close(copie);

    /* pread et pwrite ne bougent pas la position. */
    memset(lu, 0, sizeof lu);
    verifier(pread(fd, lu, 3, 3) == 3 && memcmp(lu, "jou", 3) == 0 && lseek(fd, 0, SEEK_CUR) == 2,
             "pread lit ailleurs sans bouger la position");
    verifier(pwrite(fd, "B", 1, 0) == 1 && lseek(fd, 0, SEEK_CUR) == 2 && pread(fd, lu, 1, 0) == 1 && lu[0] == 'B',
             "pwrite ecrit ailleurs sans bouger la position");

    /* Un trou : écrire loin, la taille suit, le trou se lit à zéro. */
    char zeros[100], trou[100];
    memset(zeros, 0, sizeof zeros);
    memset(trou, 1, sizeof trou);
    verifier(pwrite(fd, "x", 1, 10000) == 1 && fstat(fd, &st) == 0 && st.st_size == 10001
             && pread(fd, trou, sizeof trou, 5000) == sizeof trou && memcmp(trou, zeros, sizeof trou) == 0,
             "ecrire au-dela de la fin : un trou, lu a zero");
    errno = 0;
    verifier(lseek(fd, 0, SEEK_DATA) == 0, "SEEK_DATA depuis le debut : 0");
    errno = 0;
    verifier(ERREUR(lseek(fd, 20000, SEEK_DATA), ENXIO), "SEEK_DATA au-dela de la fin : ENXIO");
    errno = 0;
    verifier(lseek(fd, 0, SEEK_END) == 10001 && ERREUR(lseek(fd, -1, SEEK_SET), EINVAL),
             "SEEK_END, et une position negative : EINVAL");

    /* readv et writev : plusieurs morceaux d'un coup. */
    struct iovec v[2] = {{"abc", 3}, {"defg", 4}};
    lseek(fd, 0, SEEK_SET);
    verifier(writev(fd, v, 2) == 7, "writev de deux morceaux");
    char x[3], y[4];
    struct iovec w[2] = {{x, 3}, {y, 4}};
    lseek(fd, 0, SEEK_SET);
    verifier(readv(fd, w, 2) == 7 && memcmp(x, "abc", 3) == 0 && memcmp(y, "defg", 4) == 0, "readv de deux morceaux");
    /* Un morceau dans la moitié haute (le noyau) : rien n'est écrit,
     * EFAULT, même si le premier morceau était bon (Linux vérifie tout
     * avant d'écrire). */
    struct iovec mauvais[2] = {{"zzz", 3}, {(void *)0xffff800000000000UL, 4}};
    lseek(fd, 0, SEEK_SET);
    errno = 0;
    verifier(ERREUR(writev(fd, mauvais, 2), EFAULT) && pread(fd, x, 3, 0) == 3 && memcmp(x, "abc", 3) == 0,
             "writev avec un morceau hors des adresses : EFAULT, rien d'ecrit");

    /* FIONREAD : ce qu'il reste à lire ; TCGETS (isatty) : ENOTTY. */
    int reste = -1;
    lseek(fd, 10000, SEEK_SET);
    verifier(ioctl(fd, FIONREAD, &reste) == 0 && reste == 1, "ioctl FIONREAD : ce qu'il reste");
    errno = 0;
    verifier(!isatty(fd) && errno == ENOTTY, "isatty d'un fichier : ENOTTY");
    verifier(flock(fd, LOCK_EX) == 0 && flock(fd, LOCK_UN) == 0, "flock pose et retire un verrou");
    errno = 0;
    verifier(ERREUR(flock(fd, 0), EINVAL), "flock, operation inconnue : EINVAL");
    /* L'opération d'abord, le descripteur ensuite ; LOCK_MAND (32), que
     * Linux ne sert plus, réussit sans regarder ni l'un ni l'autre. */
    errno = 0;
    int inconnue = ERREUR(flock(-1, 3), EINVAL);
    errno = 0;
    verifier(inconnue && ERREUR(flock(-1, LOCK_SH), EBADF) && flock(-1, 32) == 0,
             "flock sur -1 : EINVAL si l'operation est inconnue, EBADF sinon, 0 pour LOCK_MAND");
    close(fd);

    /* O_APPEND : toujours à la fin, même après lseek. */
    fd = open(a, O_WRONLY | O_APPEND);
    lseek(fd, 0, SEEK_SET);
    verifier(write(fd, "!", 1) == 1 && fstat(fd, &st) == 0 && st.st_size == 10002, "O_APPEND ecrit a la fin");
    verifier((fcntl(fd, F_GETFL) & (O_ACCMODE | O_APPEND)) == (O_WRONLY | O_APPEND), "F_GETFL : O_WRONLY | O_APPEND");
    errno = 0;
    verifier(ERREUR(read(fd, lu, 1), EBADF), "lire un fichier ouvert en ecriture seule : EBADF");
    close(fd);
    /* O_TRUNC : le fichier revient à zéro octet. */
    fd = open(a, O_RDWR | O_TRUNC);
    verifier(fd >= 0 && fstat(fd, &st) == 0 && st.st_size == 0, "O_TRUNC vide le fichier");
    verifier(close(fd) == 0, "fermer");
    errno = 0;
    verifier(ERREUR(close(fd), EBADF), "fermer deux fois : EBADF");
}

/* Un int en argument d'appel système : la moitié haute de son registre n'est
 * pas définie (l'ABI), Linux la jette. */
#define HAUT(x) ((long)((uint32_t)(x) | 0x5a5a5a5a00000000UL))

static void moities_hautes(void)
{
    char o[16];
    struct iovec v = { o, sizeof o };
    struct stat st;
    struct statx stx;
    int fd = open(nom_a, O_RDONLY);
    int ok = syscall(SYS_readv, fd, &v, HAUT(1)) >= 0 && syscall(SYS_fcntl, HAUT(fd), HAUT(F_GETFD), 0) == 0
             && syscall(SYS_dup3, HAUT(fd), HAUT(60), HAUT(O_CLOEXEC)) == 60
             && syscall(SYS_close_range, HAUT(60), HAUT(60), HAUT(0)) == 0;
    verifier(ok, "readv, fcntl, dup3 et close_range ne lisent que 32 bits d'un int");
    ok = syscall(SYS_newfstatat, HAUT(AT_FDCWD), nom_a, &st, HAUT(0)) == 0
         && syscall(SYS_statx, HAUT(AT_FDCWD), nom_a, HAUT(0), HAUT(STATX_BASIC_STATS), &stx) == 0
         && syscall(SYS_access, nom_a, HAUT(R_OK)) == 0
         && syscall(SYS_faccessat2, HAUT(AT_FDCWD), nom_a, HAUT(R_OK), HAUT(AT_EACCESS)) == 0;
    errno = 0;
    verifier(ok && ERREUR(syscall(SYS_unlinkat, HAUT(AT_FDCWD), "/tmp/fichiers-absent", HAUT(0)), ENOENT),
             "newfstatat, statx, access, faccessat2 et unlinkat non plus");
    errno = 0;
    ok = ERREUR(syscall(SYS_linkat, HAUT(AT_FDCWD), nom_a, HAUT(AT_FDCWD), nom_a, HAUT(0)), EEXIST)
         && syscall(SYS_fchownat, HAUT(AT_FDCWD), nom_a, HAUT(-1), HAUT(-1), HAUT(0)) == 0
         && syscall(SYS_utimensat, HAUT(AT_FDCWD), nom_a, NULL, HAUT(0)) == 0;
    /* fchmodat2 (452), que la glibc 2.39 ne nomme pas. */
    verifier(ok && syscall(452, HAUT(AT_FDCWD), nom_a, HAUT(0644), HAUT(0)) == 0, "linkat, fchownat, utimensat et fchmodat2 non plus");
    close(fd);
}

static void erreurs(void)
{
    const char *a = nom_a;
    errno = 0;
    verifier(ERREUR(open("/tmp/fichiers-inexistant/x", O_RDONLY), ENOENT), "un chemin qui n'existe pas : ENOENT");
    char sous[80];
    snprintf(sous, sizeof sous, "%s/x", a);
    errno = 0;
    verifier(ERREUR(open(sous, O_RDONLY), ENOTDIR), "sous un fichier : ENOTDIR");
    errno = 0;
    verifier(ERREUR(open(a, O_RDONLY | O_DIRECTORY), ENOTDIR), "O_DIRECTORY sur un fichier : ENOTDIR");
    errno = 0;
    verifier(ERREUR(open("/tmp", O_RDWR), EISDIR), "un dossier en ecriture : EISDIR");
    errno = 0;
    verifier(ERREUR(open("/tmp/fichiers-neuf", O_CREAT | O_DIRECTORY | O_RDWR, 0644), EINVAL),
             "O_CREAT avec O_DIRECTORY : EINVAL");
    char barre[80];
    snprintf(barre, sizeof barre, "/tmp/fichiers.%d.neuf/", getpid());
    errno = 0;
    verifier(ERREUR(open(barre, O_CREAT | O_RDWR, 0644), EISDIR), "O_CREAT avec une barre finale : EISDIR");
    int dossier = open("/tmp", O_RDONLY | O_DIRECTORY);
    char octet;
    errno = 0;
    verifier(dossier >= 0 && ERREUR(read(dossier, &octet, 1), EISDIR), "lire un dossier : EISDIR");
    errno = 0;
    verifier(ERREUR(write(dossier, "x", 1), EBADF), "ecrire dans un dossier ouvert en lecture : EBADF");
    close(dossier);
    errno = 0;
    verifier(ERREUR(access(a, X_OK), EACCES) && access(a, R_OK | W_OK) == 0, "access : X_OK refuse, R_OK | W_OK permis");
    errno = 0;
    verifier(ERREUR(access(a, 8), EINVAL), "access, droit inconnu : EINVAL");
}

/* close_range avec CLOSE_RANGE_CLOEXEC, par l'appel direct (pas
 * d'enveloppe dans toutes les glibc) : le descripteur reste ouvert, marqué
 * FD_CLOEXEC. */
static int syscall_close_range_cloexec(int fd)
{
    if (syscall(SYS_close_range, fd, fd, 4 /* CLOSE_RANGE_CLOEXEC */) != 0)
        return 0;
    return fcntl(fd, F_GETFD) == FD_CLOEXEC;
}

/* La mémoire partagée de sysinfo : les pages des tmpfs, dont celles d'un
 * fichier qu'on vient d'y écrire. */
static void memoire_partagee(void)
{
    static char mebi[1 << 20];
    char n[64];
    struct sysinfo s;
    snprintf(n, sizeof n, "%s/fichiers.%d.p", access("/dev/shm", W_OK) == 0 ? "/dev/shm" : "/tmp", getpid());
    memset(mebi, 1, sizeof mebi);
    int fd = open(n, O_CREAT | O_EXCL | O_RDWR, 0600);
    int ok = write(fd, mebi, sizeof mebi) == sizeof mebi && sysinfo(&s) == 0;
    verifier(ok && s.sharedram * s.mem_unit >= sizeof mebi && s.sharedram <= s.totalram, "sysinfo : la memoire partagee compte les fichiers des tmpfs");
    close(fd);
    unlink(n);
}

static void descripteurs(void)
{
    /* La limite par défaut de Linux, posée par le test lui-même : l'hôte
     * peut en avoir une autre. */
    struct rlimit l = {1024, 4096};
    verifier(setrlimit(RLIMIT_NOFILE, &l) == 0, "RLIMIT_NOFILE a 1024");
    /* L'ordre des refus : la nouvelle limite, puis le processus, puis la
     * ressource. */
    void *faux = (void *)8;
    errno = 0;
    int ordre = ERREUR(syscall(SYS_prlimit64, 0x7ffffff0, 99, faux, NULL), EFAULT);
    errno = 0;
    ordre &= ERREUR(syscall(SYS_prlimit64, 0x7ffffff0, 99, &l, NULL), ESRCH);
    errno = 0;
    verifier(ordre && ERREUR(syscall(SYS_prlimit64, 0, 99, &l, NULL), EINVAL),
             "prlimit64 : EFAULT, puis ESRCH, puis EINVAL pour une ressource inconnue");
    int fd = open(nom_a, O_RDONLY);
    errno = 0;
    verifier(dup2(fd, 1023) == 1023 && ERREUR(dup2(fd, 1024), EBADF), "dup2 a 1023 permis, a 1024 : EBADF");
    close(1023);
    errno = 0;
    verifier(ERREUR(fcntl(fd, F_DUPFD, 1024), EINVAL), "F_DUPFD au-dela de la limite : EINVAL");
    int haut = fcntl(fd, F_DUPFD, 100);
    verifier(haut == 100, "F_DUPFD : le plus petit numero libre a partir de 100");
    close(haut);
    errno = 0;
    verifier(ERREUR(dup3(fd, fd, 0), EINVAL) && dup2(fd, fd) == fd, "dup3 sur lui-meme : EINVAL ; dup2 : permis");
    verifier(fcntl(fd, F_GETFD) == 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC,
             "F_GETFD et F_SETFD : FD_CLOEXEC");
    int ce = open(nom_a, O_RDONLY | O_CLOEXEC);
    verifier(fcntl(ce, F_GETFD) == FD_CLOEXEC, "O_CLOEXEC pose FD_CLOEXEC");
    fcntl(fd, F_SETFD, 0);
    verifier(syscall_close_range_cloexec(fd), "close_range avec CLOSE_RANGE_CLOEXEC");
    close(ce);
    /* EMFILE : une limite de 8 descripteurs, puis on ouvre jusqu'au refus. */
    struct rlimit petite = {8, 4096};
    setrlimit(RLIMIT_NOFILE, &petite);
    int ouverts[8], n = 0, dernier;
    errno = 0;
    while ((dernier = open(nom_a, O_RDONLY)) >= 0 && n < 8)
        ouverts[n++] = dernier;
    verifier(dernier == -1 && errno == EMFILE, "plus de numero libre : EMFILE");
    while (n > 0)
        close(ouverts[--n]);
    setrlimit(RLIMIT_NOFILE, &l);
    close(fd);
}

/* O_ACCMODE à 3, ni O_RDONLY, ni O_WRONLY, ni O_RDWR : les droits de lire et d'écrire sont
 * demandés, mais le fichier n'est ouvert pour aucun des deux (un usage des pilotes, pour
 * leurs ioctl). Puis les drapeaux qu'open ne connaît pas. */
static void acces_trois(void)
{
    char o = 'x', b[64];
    struct stat st;
    int fd = open(nom_a, O_ACCMODE);
    verifier(fd >= 0 && fcntl(fd, F_GETFL) == (O_ACCMODE | 0100000 /* O_LARGEFILE */), "open(O_ACCMODE) : ouvert, F_GETFL rend 3");
    verifier(ERREUR(read(fd, &o, 1), EBADF) && ERREUR(pread(fd, &o, 1, 0), EBADF) && ERREUR(write(fd, &o, 1), EBADF),
             "open(O_ACCMODE) : ni lire ni ecrire, EBADF");
    verifier(fstat(fd, &st) == 0 && lseek(fd, 0, SEEK_END) == st.st_size, "open(O_ACCMODE) : fstat et lseek permis");
    verifier(ERREUR(flock(fd, LOCK_SH), EBADF) && ERREUR(flock(fd, LOCK_EX | LOCK_NB), EBADF) && flock(fd, LOCK_UN) == 0,
             "flock d'un fichier ouvert pour rien : EBADF, sauf LOCK_UN");
    close(fd);
    verifier(ERREUR(open("/tmp", O_ACCMODE), EISDIR), "open(dossier, O_ACCMODE) : EISDIR");
    static const struct { const char *nom; mode_t mode; } moities[] = { { "sans-ecrire", 0444 }, { "sans-lire", 0222 } };
    int refus = 0;
    for (int i = 0; i < 2; i++) {
        close(open(nom(b, moities[i].nom), O_CREAT | O_WRONLY, moities[i].mode));
        fd = open(b, O_ACCMODE);
        /* Root n'a pas besoin des droits. */
        refus += getuid() == 0 || ERREUR(fd, EACCES);
        if (fd >= 0)
            close(fd);
        unlink(b);
    }
    verifier(refus == 2, "open(O_ACCMODE) sans le droit d'ecrire, ou de lire : EACCES");
    fd = open(nom_a, O_RDONLY | 074);
    verifier(fcntl(fd, F_GETFL) == 0100000, "open, drapeaux inconnus : ignores, F_GETFL ne les rend pas");
    close(fd);
    fd = open(nom_a, O_RDONLY | 04000000 /* __O_SYNC */);
    verifier(fcntl(fd, F_GETFL) == (O_SYNC | 0100000), "open(__O_SYNC) : F_GETFL rend O_SYNC, avec O_DSYNC");
    close(fd);
}

/* O_DIRECT : un fichier ordinaire seulement (FMODE_CAN_ODIRECT), à l'ouverture comme par F_SETFL ;
 * refusé, rien ne change, et O_PATH l'ignore. */
static void sans_le_cache(void)
{
    int fd = open(nom_a, O_RDONLY | O_DIRECT);
    verifier(fd >= 0 && (fcntl(fd, F_GETFL) & O_DIRECT) && fcntl(fd, F_SETFL, 0) == 0 && fcntl(fd, F_SETFL, O_DIRECT) == 0
             && (fcntl(fd, F_GETFL) & O_DIRECT), "O_DIRECT, un fichier ordinaire : permis, par open et F_SETFL");
    close(fd);
    int libre = dup(0);
    close(libre);
    verifier(ERREUR(open("/dev/null", O_RDWR | O_DIRECT), EINVAL) && ERREUR(open("/tmp", O_RDONLY | O_DIRECT), EINVAL)
             && dup(0) == libre, "O_DIRECT, un peripherique ou un dossier : EINVAL, rien ne reste ouvert");
    close(libre);
    fd = open("/dev/null", O_RDWR);
    verifier(ERREUR(fcntl(fd, F_SETFL, O_DIRECT | O_NONBLOCK), EINVAL) && fcntl(fd, F_GETFL) == (O_RDWR | 0100000),
             "F_SETFL, O_DIRECT sur un peripherique : EINVAL, O_NONBLOCK n'est pas pose");
    close(fd);
    fd = open("/dev/null", O_PATH | O_DIRECT);
    verifier(fd >= 0, "O_PATH | O_DIRECT : O_DIRECT ignore");
    close(fd);
}

/* Les bornes de read, write et des appels voisins : ce que Linux vérifie
 * avant de transférer, et ce qu'il rend quand le tampon s'arrête au milieu.
 * Un tampon de 100 octets valides suivis d'une page absente : une page
 * anonyme, puis un trou (la page d'après rendue par munmap). */
static void bornes(void)
{
    char *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(m, 'x', 4096);
    munmap(m + 4096, 4096);
    char *cent = m + 4096 - 100;
    char z[8192];
    struct stat st;
    int fd = open(nom_a, O_RDWR | O_TRUNC);
    verifier(pwrite(fd, cent, 300, 0) == 100 && fstat(fd, &st) == 0 && st.st_size == 100,
             "pwrite, tampon coupe apres 100 octets : 100, et le fichier les a");
    memset(z, 'a', sizeof z);
    int x = 0;
    verifier(pwrite(fd, z, sizeof z, 0) == sizeof z && pwrite(fd, cent, 300, 10) == 100 && pread(fd, z, 400, 0) == 400,
             "pwrite coupe au milieu du fichier : 100");
    for (int i = 0; i < 400; i++)
        x += z[i] == 'x';
    verifier(x == 100, "les 100 octets sont ecrits, pas un de plus");
    verifier(pread(fd, cent, 300, 0) == 100, "pread dans un tampon coupe : 100");
    int zero = open("/dev/zero", O_RDONLY), null = open("/dev/null", O_RDWR);
    verifier(read(zero, cent, 300) == 100, "read de /dev/zero dans un tampon coupe : 100");
    /* access_ok : toute la plage, même vide, avant de rien toucher. */
    errno = 0;
    verifier(ERREUR(syscall(SYS_read, zero, z, 1UL << 62), EFAULT), "read de 2^62 octets : EFAULT, rien d'ecrit");
    errno = 0;
    verifier(ERREUR(syscall(SYS_write, null, z, (size_t)-1), EFAULT), "write de SIZE_MAX octets : EFAULT");
    errno = 0;
    verifier(ERREUR(syscall(SYS_read, fd, (void *)0xffff800000000000UL, 0), EFAULT), "read de 0 octet vers le noyau : EFAULT");
    verifier(syscall(SYS_write, null, NULL, 10) == 10, "write de NULL vers /dev/null : 10 (le tampon n'est pas lu)");
    /* La position plus la longueur sous 2^63 : EINVAL, avant le plafond. */
    errno = 0;
    verifier(ERREUR(pwrite(fd, z, 100, INT64_MAX - 10), EINVAL) && ERREUR(pread(fd, z, 100, INT64_MAX - 10), EINVAL),
             "pwrite et pread a 2^63 - 11 : EINVAL");
    verifier(pwrite(fd, z, 0, INT64_MAX) == 0, "pwrite de 0 octet a 2^63 - 1 : 0");
    errno = 0;
    verifier(ERREUR(syscall(SYS_pread64, 999, z, 1, -1L), EINVAL) && ERREUR(syscall(SYS_pwrite64, 999, z, 1, -1L), EINVAL),
             "pread et pwrite a -1, descripteur invalide : EINVAL d'abord");
    /* readv : la position plus le total des morceaux, avant de rien lire.
     * Dans un tmpfs, qui permet toute position jusqu'à 2^63 - 1 (le /tmp de
     * l'hôte peut en avoir une plus petite : ext4, 16 Tio) : /dev/shm sur
     * l'hôte, notre /tmp chez nous. */
    char loin_nom[64];
    snprintf(loin_nom, sizeof loin_nom, "%s/fichiers.%d.loin", access("/dev/shm", W_OK) == 0 ? "/dev/shm" : "/tmp", getpid());
    int lf = open(loin_nom, O_CREAT | O_EXCL | O_RDWR, 0600);
    struct iovec loin[2] = {{z, 5}, {z, 10}};
    errno = 0;
    verifier(lseek(lf, INT64_MAX - 12, SEEK_SET) == INT64_MAX - 12 && ERREUR(readv(lf, loin, 2), EINVAL) && readv(lf, loin, 1) == 0
             && close(lf) == 0 && unlink(loin_nom) == 0, "readv a 2^63 - 13 : 5 + 10 octets, EINVAL (le total compte) ; 5 octets, 0");
    /* Un descripteur sans position : la console chez nous, un terminal ou
     * un tube sur l'hôte (sauf si la sortie va dans un fichier, que lseek
     * dit). ESPIPE avant tout, même un tampon faux. */
    if (ERREUR(lseek(1, 0, SEEK_CUR), ESPIPE)) {
        errno = 0;
        verifier(ERREUR(syscall(SYS_pread64, 1, NULL, 1, 0L), ESPIPE) && ERREUR(syscall(SYS_pwrite64, 1, NULL, 1, 0L), ESPIPE),
                 "la sortie, sans position : pread et pwrite, ESPIPE avant le tampon");
    }
    /* readv et writev : le total plafonné à 2 Gio moins une page. */
    /* (Des adresses basses, celles du programme : 2,5 Gio plus loin, on est
     * encore dans les adresses des programmes, ce que la pile, tout en
     * haut, ne garantit pas.) */
    struct iovec gros[2] = {{nom_a, 1UL << 30}, {nom_a, 3UL << 29}};
    verifier(writev(null, gros, 2) == 0x7ffff000, "writev de 2,5 Gio vers /dev/null : 2 Gio moins une page");
    struct iovec vers_noyau[2] = {{(void *)0xffff800000000000UL, 0}, {z, 2}};
    errno = 0;
    verifier(ERREUR(writev(null, vers_noyau, 2), EFAULT), "writev, un morceau vide vers le noyau : EFAULT");
    /* FIONREAD : les fichiers ordinaires seulement ; la valeur, en int,
     * peut être négative. */
    int dossier = open("/tmp", O_RDONLY | O_DIRECTORY), reste = 0;
    errno = 0;
    verifier(ERREUR(ioctl(dossier, FIONREAD, &reste), ENOTTY) && ERREUR(ioctl(null, FIONREAD, &reste), ENOTTY),
             "FIONREAD sur un dossier ou /dev/null : ENOTTY");
    close(fd);
    fd = open(nom_a, O_RDWR | O_TRUNC);
    verifier(write(fd, "abcdef", 6) == 6 && lseek(fd, 10, SEEK_SET) == 10 && ioctl(fd, FIONREAD, &reste) == 0 && reste == -4,
             "FIONREAD au-dela de la fin : -4");
    errno = 0;
    verifier(ERREUR(lseek(null, 5, 99), EINVAL), "lseek avec un whence inconnu : EINVAL, meme pour /dev/null");
    /* Les verrous : la demande est vérifiée, même si rien ne bloque. */
    int lecture = open(nom_a, O_RDONLY);
    struct flock v = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    errno = 0;
    verifier(ERREUR(fcntl(lecture, F_SETLK, NULL), EFAULT), "F_SETLK sans struct flock : EFAULT");
    errno = 0;
    verifier(ERREUR(fcntl(lecture, F_SETLK, &v), EBADF), "verrou d'ecriture sur un descripteur en lecture : EBADF");
    v.l_type = 77;
    errno = 0;
    verifier(ERREUR(fcntl(fd, F_SETLK, &v), EINVAL), "verrou d'un type inconnu : EINVAL");
    v.l_type = F_RDLCK;
    v.l_whence = SEEK_SET;
    v.l_start = -1;
    errno = 0;
    verifier(ERREUR(fcntl(fd, F_SETLK, &v), EINVAL), "verrou qui commence avant le debut : EINVAL");
    v.l_whence = SEEK_END;
    v.l_start = INT64_MAX;
    errno = 0;
    verifier(ERREUR(fcntl(fd, F_SETLK, &v), EOVERFLOW), "verrou qui commence au-dela de la plus grande position : EOVERFLOW");
    /* Depuis la fin d'un dossier : il a une taille, lui aussi. */
    int un_dossier = open("/tmp", O_RDONLY | O_DIRECTORY);
    v.l_start = -1;
    verifier(fstat(un_dossier, &st) == 0 && st.st_size > 0 && fcntl(un_dossier, F_SETLK, &v) == 0,
             "verrou d'un dossier, depuis sa fin : un octet avant");
    close(un_dossier);
    v.l_whence = SEEK_SET;
    v.l_start = 0;
    verifier(fcntl(fd, F_SETLK, &v) == 0 && fcntl(fd, F_GETLK, &v) == 0 && v.l_type == F_UNLCK,
             "F_SETLK accorde, F_GETLK : rien ne bloque");
    close(lecture);
    /* O_PATH : F_GETFL ne rend que ses drapeaux, sans O_LARGEFILE. */
    int chemin = open(nom_a, O_PATH);
    verifier(fcntl(chemin, F_GETFL) == O_PATH, "F_GETFL d'un descripteur O_PATH : O_PATH seul");
    /* Linux 6.11 et plus : fstat par un chemin nul et AT_EMPTY_PATH. */
    verifier(syscall(SYS_newfstatat, fd, NULL, &st, AT_EMPTY_PATH) == 0 && st.st_size == 6,
             "newfstatat(fd, NULL, AT_EMPTY_PATH)");
    close(chemin);
    struct stat sn;
    verifier(fstat(null, &sn) == 0 && sn.st_blksize == 4096, "st_blksize de /dev/null : 4096");
    /* open : les drapeaux, puis le chemin, puis le numéro libre, puis la
     * résolution. */
    errno = 0;
    verifier(ERREUR(open("/tmp/fichiers-absent/x", O_CREAT | O_DIRECTORY, 0644), EINVAL),
             "O_CREAT | O_DIRECTORY sous un dossier absent : EINVAL d'abord");
    struct rlimit l, petite = {8, 4096};
    getrlimit(RLIMIT_NOFILE, &l);
    setrlimit(RLIMIT_NOFILE, &petite);
    int ouverts[8], n = 0, dernier;
    while (n < 8 && (dernier = open("/dev/null", O_RDONLY)) >= 0)
        ouverts[n++] = dernier;
    /* Le chemin d'abord : Linux 6.18, et notre noyau (Linux 7.0 réserve d'abord le numéro :
     * EMFILE). */
    errno = 0;
    verifier(syscall(SYS_openat, AT_FDCWD, NULL, O_RDONLY) == -1 && errno == EFAULT,
             "table pleine, chemin nul : EFAULT");
    errno = 0;
    verifier(open("", O_RDONLY) == -1 && errno == ENOENT,
             "table pleine, chemin vide : ENOENT");
    errno = 0;
    verifier(ERREUR(open("/tmp/fichiers-absent/x", O_RDONLY), EMFILE), "table pleine, chemin absent : EMFILE");
    while (n > 0)
        close(ouverts[--n]);
    setrlimit(RLIMIT_NOFILE, &l);
    /* Les autres limites se baissent ; relever la dure demande d'être root. */
    struct rlimit core = {0, 0}, lu;
    verifier(setrlimit(RLIMIT_CORE, &core) == 0 && getrlimit(RLIMIT_CORE, &lu) == 0 && lu.rlim_max == 0,
             "RLIMIT_CORE baissee a 0");
    if (getuid() != 0) {
        core.rlim_max = 1;
        errno = 0;
        verifier(ERREUR(setrlimit(RLIMIT_CORE, &core), EPERM), "la relever, sans etre root : EPERM");
    }
    close(dossier);
    close(zero);
    close(null);
    close(fd);
    munmap(m, 4096);
}

static void peripheriques(void)
{
    char tampon[16];
    int null = open("/dev/null", O_RDWR);
    verifier(null >= 0 && read(null, tampon, sizeof tampon) == 0 && write(null, "abc", 3) == 3,
             "/dev/null : rien a lire, tout s'ecrit");
    close(null);
    int zero = open("/dev/zero", O_RDONLY);
    memset(tampon, 1, sizeof tampon);
    verifier(zero >= 0 && read(zero, tampon, sizeof tampon) == sizeof tampon && tampon[0] == 0 && tampon[15] == 0,
             "/dev/zero : des zeros");
    close(zero);
    int plein = open("/dev/full", O_WRONLY);
    errno = 0;
    verifier(plein >= 0 && ERREUR(write(plein, "x", 1), ENOSPC), "/dev/full : ENOSPC");
    close(plein);
    int alea = open("/dev/urandom", O_RDONLY);
    memset(tampon, 0, sizeof tampon);
    int non_nul = 0;
    verifier(alea >= 0 && read(alea, tampon, sizeof tampon) == sizeof tampon, "/dev/urandom : 16 octets");
    for (unsigned i = 0; i < sizeof tampon; i++)
        non_nul |= tampon[i];
    verifier(non_nul != 0, "/dev/urandom : pas tous nuls");
    /* Ses ioctl sont ceux du pilote (random_ioctl), après les requêtes
       communes à tous les fichiers : FIONREAD et TCGETS n'en sont pas
       (EINVAL, pas ENOTTY) ; le compte d'entropie se lit (0 à 256),
       le changer demande d'être root (EPERM). */
    int compte = -1, reste = 0;
    verifier(alea >= 0 && ERREUR(ioctl(alea, FIONREAD, &reste), EINVAL) && ERREUR(ioctl(alea, TCGETS, &reste), EINVAL),
             "/dev/urandom : FIONREAD et TCGETS : EINVAL");
    verifier(ioctl(alea, RNDGETENTCNT, &compte) == 0 && compte >= 0 && compte <= 256
             && ERREUR(ioctl(alea, RNDGETENTCNT, (void *)8), EFAULT) && ERREUR(ioctl(alea, RNDZAPENTCNT, 0), EPERM),
             "/dev/urandom : RNDGETENTCNT lu, RNDZAPENTCNT : EPERM");
    close(alea);
}

static void notre_archive(void)
{
    struct stat a, b;
    if (stat("/etc/bonjour.txt", &a) != 0) {
        printf("[linux] fichiers : /etc/bonjour.txt absent (pas notre archive) : saute\n");
        return;
    }
    char texte[64] = {0};
    int fd = open("/etc/lien-bonjour", O_RDONLY);
    verifier(fd >= 0 && read(fd, texte, sizeof texte - 1) > 0 && strcmp(texte, "Bonjour depuis un fichier de /etc !\n") == 0,
             "/etc/bonjour.txt, lu par son lien symbolique");
    close(fd);
    verifier(stat("/etc/salut.txt", &b) == 0 && a.st_ino == b.st_ino && a.st_nlink == 2,
             "/etc/salut.txt : le meme fichier (deux liens physiques)");
    verifier(lstat("/etc/lien-bonjour", &b) == 0 && S_ISLNK(b.st_mode) && b.st_size == 11, "lstat d'un lien symbolique");
    verifier(a.st_uid == 0 && (a.st_mode & 0777) == 0644, "/etc/bonjour.txt : a root, 0644");
}

/* Les entrées d'un dossier, par getdents64 directement, avec un tampon
 * de `taille` octets : leurs noms, dans le tableau `noms`. */
struct entree64 {
    unsigned long long ino;
    long long suivante;
    unsigned short taille;
    unsigned char genre;
    char nom[];
};

static int compter(int fd, char noms[][16], int max, int taille)
{
    char tampon[1024];
    int n = 0;
    long lus;
    while ((lus = syscall(SYS_getdents64, fd, tampon, taille)) > 0) {
        for (long p = 0; p < lus;) {
            struct entree64 *e = (struct entree64 *)(tampon + p);
            if (n < max)
                snprintf(noms[n++], 16, "%.15s", e->nom);
            p += e->taille;
        }
    }
    return n;
}

static int contient(char noms[][16], int n, const char *nom)
{
    for (int i = 0; i < n; i++)
        if (strcmp(noms[i], nom) == 0)
            return 1;
    return 0;
}

static void arborescence(void)
{
    char d[64], c[96], e[96];
    nom(d, "d");
    verifier(mkdir(d, 0755) == 0, "mkdir");
    errno = 0;
    verifier(ERREUR(mkdir(d, 0755), EEXIST), "mkdir d'un dossier qui existe : EEXIST");
    snprintf(c, sizeof c, "%s/sous/", d);
    verifier(mkdir(c, 0755) == 0, "mkdir avec une barre finale");
    struct stat st;
    verifier(stat(d, &st) == 0 && S_ISDIR(st.st_mode) && st.st_nlink == 3, "un dossier et un sous-dossier : 3 liens");
    errno = 0;
    verifier(ERREUR(rmdir(d), ENOTEMPTY), "rmdir d'un dossier non vide : ENOTEMPTY");
    errno = 0;
    verifier(ERREUR(unlink(d), EISDIR), "unlink d'un dossier : EISDIR");
    snprintf(e, sizeof e, "%s/.", d);
    errno = 0;
    verifier(ERREUR(rmdir(e), EINVAL), "rmdir de d/. : EINVAL");
    snprintf(e, sizeof e, "%s/..", d);
    errno = 0;
    verifier(ERREUR(rmdir(e), ENOTEMPTY), "rmdir de d/.. : ENOTEMPTY");

    /* Des fichiers dans le dossier, listés par getdents64 avec un petit
     * tampon (deux entrées par appel), en effaçant pendant la lecture :
     * aucune autre entrée n'est sautée ni répétée (POSIX). */
    const char *noms_fichiers[] = {"f1", "f2", "f3", "f4", "f5"};
    for (int i = 0; i < 5; i++) {
        snprintf(e, sizeof e, "%s/%s", d, noms_fichiers[i]);
        close(open(e, O_CREAT | O_WRONLY, 0644));
    }
    int fd = open(d, O_RDONLY | O_DIRECTORY);
    char noms[16][16];
    int n = compter(fd, noms, 16, 1024);
    verifier(n == 8 && contient(noms, n, ".") && contient(noms, n, "..") && contient(noms, n, "sous")
             && contient(noms, n, "f1") && contient(noms, n, "f5"), "getdents64 : les 8 entrees");
    errno = 0;
    lseek(fd, 0, SEEK_SET);
    char petit[16];
    verifier(syscall(SYS_getdents64, fd, petit, sizeof petit) == -1 && errno == EINVAL,
             "getdents64, tampon trop petit : EINVAL");
    /* Une première lecture de 64 octets (deux ou trois petites entrées),
     * puis on efface un fichier pas encore vu, puis on lit le reste. */
    lseek(fd, 0, SEEK_SET);
    char tampon[64];
    char vus[16][16];
    int nvus = 0;
    long l = syscall(SYS_getdents64, fd, tampon, sizeof tampon);
    for (long p = 0; p < l && nvus < 16;) {
        struct entree64 *x = (struct entree64 *)(tampon + p);
        snprintf(vus[nvus++], 16, "%.15s", x->nom);
        p += x->taille;
    }
    const char *efface = NULL;
    for (int i = 0; i < 5 && !efface; i++)
        if (!contient(vus, nvus, noms_fichiers[i]))
            efface = noms_fichiers[i];
    if (efface) {
        snprintf(e, sizeof e, "%s/%s", d, efface);
        unlink(e);
    }
    char suite[16][16];
    int nsuite = compter(fd, suite, 16, 64), doubles = 0;
    for (int i = 0; i < nsuite; i++) {
        doubles += contient(vus, nvus, suite[i]);
        if (nvus < 16)
            snprintf(vus[nvus++], 16, "%.15s", suite[i]);
    }
    int tous = 1;
    for (int i = 0; i < 5; i++)
        if (noms_fichiers[i] != efface)
            tous &= contient(vus, nvus, noms_fichiers[i]);
    verifier(efface && doubles == 0 && tous, "effacer pendant la lecture : rien de saute ni de repete");
    close(fd);
    fd = open(nom_a, O_RDONLY);
    errno = 0;
    verifier(ERREUR(syscall(SYS_getdents64, fd, tampon, sizeof tampon), ENOTDIR), "getdents64 d'un fichier : ENOTDIR");
    close(fd);

    /* Renommer. */
    char f1[96], f2[96], g[96];
    snprintf(f1, sizeof f1, "%s/f1", d);
    snprintf(f2, sizeof f2, "%s/f2", d);
    snprintf(g, sizeof g, "%s/sous/g", d);
    /* Le fichier effacé pendant la lecture revient, s'il servait ensuite. */
    if (efface && strcmp(efface, "f1") == 0)
        close(open(f1, O_CREAT | O_WRONLY, 0644));
    if (efface && strcmp(efface, "f2") == 0)
        close(open(f2, O_CREAT | O_WRONLY, 0644));
    struct stat a1, a2;
    stat(f1, &a1);
    verifier(rename(f1, f2) == 0 && stat(f2, &a2) == 0 && a2.st_ino == a1.st_ino && stat(f1, &a2) == -1,
             "rename par-dessus un fichier : l'ancien disparait");
    snprintf(e, sizeof e, "%s/sous", d);
    errno = 0;
    verifier(ERREUR(rename(f2, e), EISDIR), "rename d'un fichier sur un dossier : EISDIR");
    errno = 0;
    verifier(ERREUR(rename(e, f2), ENOTDIR), "rename d'un dossier sur un fichier : ENOTDIR");
    snprintf(c, sizeof c, "%s/sous/x", d);
    errno = 0;
    verifier(ERREUR(rename(d, c), EINVAL), "rename d'un dossier dans lui-meme : EINVAL");
    errno = 0;
    verifier(ERREUR(rename(f2, "/tmp/fichiers-inexistant/"), ENOTDIR) || errno == ENOENT,
             "rename vers un nom avec une barre finale");
    close(open(g, O_CREAT | O_WRONLY, 0644));
    errno = 0;
    verifier(ERREUR(renameat2(AT_FDCWD, f2, AT_FDCWD, g, RENAME_NOREPLACE), EEXIST), "RENAME_NOREPLACE : EEXIST");
    struct stat s_f2, s_g;
    stat(f2, &s_f2);
    stat(g, &s_g);
    verifier(renameat2(AT_FDCWD, f2, AT_FDCWD, g, RENAME_EXCHANGE) == 0 && stat(f2, &a1) == 0 && stat(g, &a2) == 0
             && a1.st_ino == s_g.st_ino && a2.st_ino == s_f2.st_ino, "RENAME_EXCHANGE echange les deux");

    /* Les liens. */
    char lien[96], dur[96];
    snprintf(lien, sizeof lien, "%s/lien", d);
    snprintf(dur, sizeof dur, "%s/dur", d);
    verifier(link(f2, dur) == 0 && stat(dur, &a1) == 0 && stat(f2, &a2) == 0 && a1.st_ino == a2.st_ino && a1.st_nlink == 2,
             "link : un second nom, 2 liens");
    errno = 0;
    verifier(ERREUR(link(d, lien), EPERM), "link d'un dossier : EPERM");
    char cible[64] = {0};
    verifier(symlink("f2", lien) == 0 && readlink(lien, cible, sizeof cible) == 2 && memcmp(cible, "f2", 2) == 0,
             "symlink puis readlink");
    errno = 0;
    verifier(ERREUR(readlink(f2, cible, sizeof cible), EINVAL), "readlink de ce qui n'est pas un lien : EINVAL");
    char pendant[96], cree[96];
    snprintf(pendant, sizeof pendant, "%s/pendant", d);
    snprintf(cree, sizeof cree, "%s/cree", d);
    verifier(symlink("cree", pendant) == 0, "un lien pendant");
    errno = 0;
    verifier(ERREUR(open(pendant, O_CREAT | O_EXCL | O_WRONLY, 0644), EEXIST), "O_CREAT | O_EXCL sur un lien pendant : EEXIST");
    fd = open(pendant, O_CREAT | O_WRONLY, 0644);
    verifier(fd >= 0 && stat(cree, &a1) == 0, "O_CREAT sur un lien pendant cree sa cible");
    close(fd);
    errno = 0;
    verifier(ERREUR(open(lien, O_RDONLY | O_NOFOLLOW), ELOOP), "O_NOFOLLOW sur un lien : ELOOP");

    /* Le dossier courant. */
    char ici[128];
    verifier(chdir(d) == 0 && getcwd(ici, sizeof ici) && strcmp(ici, d) == 0, "chdir puis getcwd");
    verifier(access("f2", R_OK) == 0 && chdir("sous") == 0 && access("../f2", R_OK) == 0 && chdir("..") == 0,
             "des chemins relatifs au dossier courant");
    errno = 0;
    verifier(ERREUR(chdir("f2"), ENOTDIR), "chdir vers un fichier : ENOTDIR");
    errno = 0;
    verifier(getcwd(ici, 4) == NULL && errno == ERANGE, "getcwd, tampon trop petit : ERANGE");
    fd = open("/", O_RDONLY | O_DIRECTORY);
    verifier(fchdir(fd) == 0 && getcwd(ici, sizeof ici) && strcmp(ici, "/") == 0, "fchdir");
    close(fd);

    /* Tronquer : raccourcir puis rallonger relit des zéros. */
    fd = open(f2, O_RDWR | O_TRUNC);
    char lu[8];
    verifier(write(fd, "abcdefgh", 8) == 8 && ftruncate(fd, 3) == 0 && ftruncate(fd, 8) == 0
             && pread(fd, lu, 8, 0) == 8 && memcmp(lu, "abc\0\0\0\0\0", 8) == 0,
             "ftruncate qui raccourcit puis rallonge : des zeros");
    close(fd);
    fd = open(f2, O_RDONLY);
    errno = 0;
    verifier(ERREUR(ftruncate(fd, 0), EINVAL), "ftruncate en lecture seule : EINVAL");
    close(fd);
    errno = 0;
    verifier(ERREUR(truncate(f2, -1), EINVAL) && truncate(f2, 100) == 0 && stat(f2, &a1) == 0 && a1.st_size == 100,
             "truncate : -1 refuse, 100 accepte");
    errno = 0;
    verifier(ERREUR(truncate(d, 0), EISDIR), "truncate d'un dossier : EISDIR");
    fd = open(f2, O_RDONLY);
    verifier(fsync(fd) == 0 && fdatasync(fd) == 0, "fsync et fdatasync");
    close(fd);
    fd = open("/dev/null", O_RDWR);
    verifier(ERREUR(fsync(fd), EINVAL) && ERREUR(fdatasync(fd), EINVAL) && syncfs(fd) == 0,
             "fsync et fdatasync de /dev/null : EINVAL (pas d'operation fsync) ; syncfs : 0");
    close(fd);

    /* Les droits et les dates. */
    mode_t ancien = umask(077);
    snprintf(e, sizeof e, "%s/prive", d);
    fd = open(e, O_CREAT | O_WRONLY, 0666);
    verifier(fstat(fd, &a1) == 0 && (a1.st_mode & 0777) == 0600 && umask(ancien) == 077, "umask 077 : 0666 devient 0600");
    close(fd);
    verifier(chmod(e, 0640) == 0 && stat(e, &a1) == 0 && (a1.st_mode & 07777) == 0640, "chmod");
    verifier(chown(e, getuid(), getgid()) == 0, "chown vers soi-meme");
    struct timespec dates[2] = {{0, UTIME_OMIT}, {1000000000, 5}};
    verifier(utimensat(AT_FDCWD, e, dates, 0) == 0 && stat(e, &a1) == 0 && a1.st_mtim.tv_sec == 1000000000
             && a1.st_mtim.tv_nsec == 5, "utimensat pose la date de modification");
    if (getuid() != 0) {
        errno = 0;
        verifier(ERREUR(chown(e, 0, 0), EPERM), "chown vers root, sans l'etre : EPERM");
        chmod(e, 0);
        errno = 0;
        verifier(ERREUR(open(e, O_RDONLY), EACCES), "un fichier 0000 : EACCES");
    }

    /* Tout effacer. */
    const char *a_effacer[] = {"f2", "dur", "lien", "pendant", "cree", "prive", "sous/g", "f3", "f4", "f5"};
    int efface_ok = 1;
    for (unsigned i = 0; i < sizeof a_effacer / sizeof *a_effacer; i++) {
        snprintf(e, sizeof e, "%s/%s", d, a_effacer[i]);
        if (unlink(e) != 0 && errno != ENOENT)
            efface_ok = 0;
    }
    snprintf(e, sizeof e, "%s/sous", d);
    verifier(efface_ok && rmdir(e) == 0 && rmdir(d) == 0, "tout effacer");
}

/* L'arborescence : les cas où Linux vérifie dans un ordre précis, ou
 * répond autrement qu'on l'attendrait. */
static void arborescence_bornes(void)
{
    char d[64], e[96], f[96];
    nom(d, "bornes");
    mkdir(d, 0755);
    snprintf(f, sizeof f, "%s/f", d);
    int fd = open(f, O_CREAT | O_RDWR, 0644);
    /* utimensat : les deux dates à UTIME_OMIT, rien à faire, même sur un
     * chemin absent ; un chemin nul désigne le descripteur. */
    struct timespec omit[2] = {{0, UTIME_OMIT}, {0, UTIME_OMIT}};
    verifier(utimensat(AT_FDCWD, "/tmp/fichiers-absent/x", omit, 0) == 0, "utimensat(OMIT, OMIT) sur un chemin absent : 0");
    errno = 0;
    verifier(ERREUR(syscall(SYS_utimensat, fd, NULL, NULL, AT_SYMLINK_NOFOLLOW), EINVAL),
             "utimensat, chemin nul et un drapeau : EINVAL");
    errno = 0;
    verifier(ERREUR(syscall(SYS_utimensat, AT_FDCWD, NULL, NULL, 0), EFAULT), "utimensat(AT_FDCWD, NULL) : EFAULT");
    int chemin = open(f, O_PATH);
    errno = 0;
    verifier(ERREUR(syscall(SYS_utimensat, chemin, NULL, NULL, 0), EBADF), "utimensat sur un descripteur O_PATH : EBADF");
    struct timespec faux[2] = {{0, UTIME_OMIT}, {0, 2000000000}};
    errno = 0;
    verifier(ERREUR(utimensat(AT_FDCWD, "/tmp/fichiers-absent/x", faux, 0), ENOENT) && ERREUR(utimensat(AT_FDCWD, f, faux, 0), EINVAL),
             "utimensat, une date fausse : le chemin d'abord (ENOENT), puis EINVAL");
    /* readlinkat d'un chemin vide qui n'est pas un lien : ENOENT. */
    char lu[16];
    errno = 0;
    verifier(ERREUR(readlinkat(fd, "", lu, sizeof lu), ENOENT), "readlinkat(fichier, \"\") : ENOENT");
    /* linkat avec AT_EMPTY_PATH (Linux 6.10 et plus) : un nom pour le
     * fichier d'un descripteur, ouvert par nous. */
    snprintf(e, sizeof e, "%s/autre-nom", d);
    struct stat a, b;
    verifier(linkat(fd, "", AT_FDCWD, e, AT_EMPTY_PATH) == 0 && stat(e, &a) == 0 && fstat(fd, &b) == 0 && a.st_ino == b.st_ino,
             "linkat(fd, \"\", AT_EMPTY_PATH) : un nom de plus");
    unlink(e);
    errno = 0;
    verifier(ERREUR(syscall(SYS_renameat2, AT_FDCWD, NULL, AT_FDCWD, e, 0xff), EINVAL),
             "renameat2, drapeaux inconnus : EINVAL avant les chemins");
    errno = 0;
    verifier(ERREUR(symlink("", f), ENOENT), "symlink vers \"\" sur un nom qui existe : ENOENT");
    errno = 0;
    verifier(ERREUR(syscall(SYS_ftruncate, 999, -1L), EINVAL), "ftruncate(999, -1) : EINVAL d'abord");
    /* open avec O_CREAT : la barre finale, avant de suivre le lien. */
    snprintf(e, sizeof e, "%s/pendant", d);
    int lien = symlink("nulle/part", e);
    strcat(e, "/");
    errno = 0;
    verifier(lien == 0 && ERREUR(open(e, O_CREAT | O_WRONLY, 0644), EISDIR), "O_CREAT sur \"lien/\" qui ne mene a rien : EISDIR");
    errno = 0;
    verifier(ERREUR(open(d, O_CREAT | O_EXCL | O_WRONLY, 0644), EEXIST), "O_CREAT | O_EXCL sur un dossier : EEXIST");
    /* chown(-1, -1) retire le setuid, même à son propriétaire. */
    fchmod(fd, 04755);
    verifier(fchown(fd, -1, -1) == 0 && fstat(fd, &a) == 0 && (a.st_mode & 07777) == 0755, "chown(-1, -1) retire S_ISUID");
    /* Une écriture et une troncature aussi, sauf pour root
     * (`file_remove_privs`) ; une écriture de 0 octet, non. */
    if (getuid() != 0) {
        fchmod(fd, 04755);
        int vide = write(fd, "", 0) == 0 && fstat(fd, &a) == 0 && (a.st_mode & 07777) == 04755;
        int ecrit = write(fd, "x", 1) == 1 && fstat(fd, &a) == 0 && (a.st_mode & 07777) == 0755;
        fchmod(fd, 06775);
        int tronque = ftruncate(fd, 0) == 0 && fstat(fd, &a) == 0 && (a.st_mode & 07777) == 0775;
        verifier(vide && ecrit && tronque, "write et ftruncate retirent S_ISUID (et S_ISGID avec le x du groupe) ; write de 0 octet, non");
    }
    /* Un dossier effacé, encore ouvert : rien à y lire (ENOENT). */
    snprintf(e, sizeof e, "%s/efface", d);
    mkdir(e, 0755);
    int mort = open(e, O_RDONLY | O_DIRECTORY);
    rmdir(e);
    errno = 0;
    verifier(ERREUR(syscall(SYS_getdents64, mort, lu, sizeof lu), ENOENT), "getdents64 d'un dossier efface : ENOENT");
    close(mort);
    /* getcwd au-delà de PATH_MAX : ENAMETOOLONG (la glibc se rabat alors
     * sur sa propre méthode). 21 dossiers de 200 caractères. */
    char long_nom[201];
    memset(long_nom, 'n', 200);
    long_nom[200] = 0;
    int ici = open(".", O_RDONLY | O_DIRECTORY), profondeur = 0, retour = chdir(d) == 0;
    while (profondeur < 21 && mkdir(long_nom, 0755) == 0 && chdir(long_nom) == 0)
        profondeur++;
    char *grand = malloc(8192);
    errno = 0;
    verifier(retour && profondeur == 21 && ERREUR(syscall(SYS_getcwd, grand, 8192), ENAMETOOLONG),
             "getcwd au-dela de 4096 octets : ENAMETOOLONG");
    free(grand);
    while (profondeur-- > 0)
        retour &= chdir("..") == 0 && rmdir(long_nom) == 0;
    verifier(retour && fchdir(ici) == 0, "remonter, effacer les dossiers longs");
    close(ici);
    close(chemin);
    close(fd);
    unlink(f);
    snprintf(e, sizeof e, "%s/pendant", d);
    unlink(e);
    verifier(rmdir(d) == 0, "tout effacer (bornes)");
}

/* Les projections de fichiers, en privé : les comportements mesurés sous
 * Linux (le plan de 6b). */
static void projections(void)
{
    char p_nom[64];
    nom(p_nom, "p");
    int fd = open(p_nom, O_CREAT | O_RDWR | O_TRUNC, 0644);
    char page[4096];
    memset(page, 'a', sizeof page);
    verifier(write(fd, page, sizeof page) == sizeof page && write(fd, "bonjour", 7) == 7, "un fichier de 4103 octets");

    /* En lecture : le contenu du fichier ; au-delà de la fin, dans la
     * dernière page, des zéros. */
    char *p = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE, fd, 0);
    verifier(p != MAP_FAILED && p[0] == 'a' && memcmp(p + 4096, "bonjour", 7) == 0 && p[4103] == 0 && p[8191] == 0,
             "projection en lecture : le fichier, puis des zeros dans la derniere page");
    /* Une page pas encore copiée voit ce qu'on écrit dans le fichier. */
    verifier(pwrite(fd, "B", 1, 4096) == 1 && p[4096] == 'B', "la projection voit une ecriture dans le fichier");
    munmap(p, 8192);

    /* En écriture privée : la copie à l'écriture, le fichier ne change pas. */
    p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    p[1] = 'Z';
    char lu[8];
    verifier(pread(fd, lu, 2, 0) == 2 && lu[1] == 'a' && p[1] == 'Z', "ecrire dans une projection privee ne change pas le fichier");
    verifier(pwrite(fd, "Y", 1, 1) == 1 && p[1] == 'Z', "une page copiee ne voit plus le fichier");
    verifier(madvise(p, 4096, MADV_DONTNEED) == 0 && p[1] == 'Y', "MADV_DONTNEED : le contenu du fichier revient");
    munmap(p, 8192);

    /* mprotect qui ajoute l'écriture : la page du fichier n'est toujours
     * pas écrite, elle est copiée. */
    p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    char avant = p[2];
    verifier(mprotect(p, 4096, PROT_READ | PROT_WRITE) == 0, "mprotect ajoute l'ecriture");
    p[2] = 'Q';
    verifier(pread(fd, lu, 1, 2) == 1 && lu[0] == avant, "apres mprotect, l'ecriture est encore une copie");
    munmap(p, 4096);

    /* Une projection survit à close et à unlink. */
    p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    int ro = open(p_nom, O_RDONLY);
    close(fd);
    unlink(p_nom);
    verifier(p[3] == 'a', "la projection survit a close et a unlink");
    munmap(p, 4096);

    /* Les erreurs, dans l'ordre de Linux. */
    errno = 0;
    verifier(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, ro, 1) == MAP_FAILED && errno == EINVAL, "decalage non aligne : EINVAL");
    errno = 0;
    verifier(mmap(NULL, 0, PROT_READ, MAP_PRIVATE, 999, 0) == MAP_FAILED && errno == EBADF,
             "descripteur invalide, meme avec une longueur nulle : EBADF");
    errno = 0;
    verifier(mmap(NULL, 0, PROT_READ, MAP_PRIVATE, ro, 0) == MAP_FAILED && errno == EINVAL, "longueur nulle : EINVAL");
    errno = 0;
    verifier(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE, ro, 0x7ffffffffffff000L) == MAP_FAILED && errno == EOVERFLOW,
             "au-dela de la plus grande taille de fichier : EOVERFLOW");
    /* La dernière page permise finit juste sous 2^63 octets : à 2^51 - 2
     * pages, une page tient ; à 2^51 - 1, plus. */
    char *bord = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, ro, ((1L << 51) - 2) * 4096);
    errno = 0;
    verifier(bord != MAP_FAILED && mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, ro, ((1L << 51) - 1) * 4096) == MAP_FAILED
             && errno == EOVERFLOW, "la derniere page sous 2^63 octets : permise, la suivante : EOVERFLOW");
    munmap(bord, 4096);
    /* MADV_POPULATE_READ au-delà de la fin du fichier : la faute ferait
     * SIGBUS, madvise rend EFAULT. */
    char *peuple = mmap(NULL, 3 * 4096, PROT_READ, MAP_PRIVATE, ro, 0);
    errno = 0;
    verifier(madvise(peuple, 2 * 4096, MADV_POPULATE_READ) == 0 && madvise(peuple, 3 * 4096, MADV_POPULATE_READ) == -1
             && errno == EFAULT, "MADV_POPULATE_READ : jusqu'a la fin du fichier, puis EFAULT");
    munmap(peuple, 3 * 4096);
    char *loin = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, ro, 1L << 30);
    verifier(loin != MAP_FAILED, "un decalage au-dela de la fin est permis (l'acces fera SIGBUS)");
    munmap(loin, 4096);
    char *ecrire = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, ro, 0);
    verifier(ecrire != MAP_FAILED, "PROT_WRITE en prive d'un fichier en lecture seule : permis");
    munmap(ecrire, 4096);
    errno = 0;
    verifier(mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ro, 0) == MAP_FAILED && errno == EACCES,
             "MAP_SHARED et PROT_WRITE d'un fichier en lecture seule : EACCES");
    close(ro);
    char w_nom[64];
    int w = open(nom(w_nom, "w"), O_CREAT | O_WRONLY, 0644);
    errno = 0;
    verifier(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, w, 0) == MAP_FAILED && errno == EACCES,
             "un fichier ouvert en ecriture seule : EACCES");
    close(w);
    unlink(w_nom);
    int d = open("/tmp", O_RDONLY | O_DIRECTORY);
    errno = 0;
    verifier(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, d, 0) == MAP_FAILED && errno == ENODEV, "un dossier : ENODEV");
    close(d);
    int null = open("/dev/null", O_RDWR);
    errno = 0;
    verifier(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, null, 0) == MAP_FAILED && errno == ENODEV, "/dev/null : ENODEV");
    close(null);
    int zero = open("/dev/zero", O_RDWR);
    char *z = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, zero, 0);
    verifier(z != MAP_FAILED && z[0] == 0 && (z[4096] = 1) == 1, "/dev/zero en prive : de la memoire anonyme");
    munmap(z, 8192);
    close(zero);

    /* Une page copiée, puis le fichier raccourci à zéro et rallongé : la
     * copie est perdue, la page se relit à zéro (truncate_pagecache retire
     * aussi les copies). */
    fd = open(p_nom, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (ftruncate(fd, 10) != 0)
        verifier(0, "ftruncate");
    p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    p[0] = 'a';
    verifier(ftruncate(fd, 0) == 0 && ftruncate(fd, 10) == 0 && p[0] == 0,
             "ftruncate retire aussi les pages copiees des projections");
    munmap(p, 4096);

    /* Un fichier de 64 Mio, creux, projeté en entier : n'en toucher qu'une
     * page ne coûte qu'une page (et quelques tables). Mesuré par sysinfo,
     * ce qui n'a de sens que chez nous : sur l'hôte, d'autres programmes
     * prennent et rendent de la mémoire en même temps. */
    if (access("/etc/bonjour.txt", F_OK) == 0) {
        struct sysinfo avant, apres;
        verifier(ftruncate(fd, 64 << 20) == 0, "un fichier creux de 64 Mio");
        p = mmap(NULL, 64 << 20, PROT_READ, MAP_PRIVATE, fd, 0);
        sysinfo(&avant);
        volatile char c = p[32 << 20];
        (void)c;
        sysinfo(&apres);
        long prises = (long)(avant.freeram - apres.freeram) / 4096;
        verifier(p != MAP_FAILED && prises >= 1 && prises <= 8, "64 Mio projetes, une page touchee : quelques pages prises");
        munmap(p, 64 << 20);
    }
    close(fd);
    unlink(p_nom);
}

/* Le sticky de /tmp : on n'y efface pas le fichier d'un autre. Il faut un
 * fichier d'un autre utilisateur : notre archive en met un (/tmp/a-root) ;
 * sur l'hôte, le cas est sauté. */
static void sticky(void)
{
    struct stat st;
    if (getuid() == 0 || stat("/tmp/a-root", &st) != 0 || st.st_uid == getuid()) {
        printf("[linux] fichiers : pas de fichier d'un autre dans /tmp : sticky saute\n");
        return;
    }
    errno = 0;
    verifier(ERREUR(unlink("/tmp/a-root"), EPERM), "/tmp sticky : effacer le fichier d'un autre : EPERM");
}

/* Laisse passer 30 ms, à l'horloge monotone (insensible aux sauts de la
 * date) : plus qu'un tic de l'horloge grossière qui date les fichiers chez
 * Linux (`current_time`), pour qu'une heure poussée se voie. */
static void laisser_passer_30_ms(void)
{
    struct timespec debut, t;
    clock_gettime(CLOCK_MONOTONIC, &debut);
    do
        clock_gettime(CLOCK_MONOTONIC, &t);
    while ((t.tv_sec - debut.tv_sec) * 1000000000L + (t.tv_nsec - debut.tv_nsec) < 30000000L);
}

/* La même heure, à la nanoseconde ? */
static int meme_heure(struct timespec a, struct timespec b)
{
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

/* O_NOATIME : lire sans pousser l'heure d'accès (le `file_accessed` de
 * Linux le regarde d'abord), réservé au propriétaire du fichier (ou à
 * root) : EPERM à l'ouverture, même de /dev/null, et pour F_SETFL, qui ne
 * change alors rien (ni O_NONBLOCK ni O_APPEND du même appel) ; O_PATH
 * l'ôte, O_CREAT d'un fichier neuf le permet ; F_GETFL le montre. Le
 * fichier est vide et jamais modifié : son heure d'accès est celle de sa
 * création, égale à sa date de modification, et la première lecture la
 * pousse (relatime), même à la fin du fichier (`shmem_file_read_iter`
 * finit toujours par `file_accessed`). Dans un tmpfs, comme le reste de
 * ce qui touche à ses règles : /dev/shm sur l'hôte, notre /tmp chez nous. */
static void sans_heure_d_acces(void)
{
    char n[64], octet;
    snprintf(n, sizeof n, "%s/fichiers.%d.atime", access("/dev/shm", W_OK) == 0 ? "/dev/shm" : "/tmp", getpid());
    struct stat cree, lu;
    int fd = open(n, O_CREAT | O_EXCL | O_RDONLY | O_NOATIME, 0600);
    verifier(fd >= 0 && (fcntl(fd, F_GETFL) & O_NOATIME) && fstat(fd, &cree) == 0,
             "O_CREAT | O_NOATIME d'un fichier neuf : permis, F_GETFL le montre");
    laisser_passer_30_ms();
    verifier(read(fd, &octet, 1) == 0 && fstat(fd, &lu) == 0 && meme_heure(lu.st_atim, cree.st_atim),
             "O_NOATIME : read ne pousse pas l'heure d'acces");
    int ote = fcntl(fd, F_SETFL, 0) == 0 && !(fcntl(fd, F_GETFL) & O_NOATIME);
    verifier(ote && read(fd, &octet, 1) == 0 && fstat(fd, &lu) == 0 && !meme_heure(lu.st_atim, cree.st_atim),
             "F_SETFL ote O_NOATIME : read pousse l'heure d'acces");
    verifier(fcntl(fd, F_SETFL, O_NOATIME) == 0 && (fcntl(fd, F_GETFL) & O_NOATIME), "F_SETFL remet O_NOATIME (a nous)");
    int chemin = open("/dev/null", O_PATH | O_NOATIME);
    verifier(chemin >= 0 && !(fcntl(chemin, F_GETFL) & O_NOATIME), "O_PATH | O_NOATIME de /dev/null : permis, sans O_NOATIME");
    if (getuid() != 0) {
        errno = 0;
        verifier(ERREUR(open("/dev/null", O_RDWR | O_NOATIME), EPERM), "O_NOATIME de /dev/null (a root) : EPERM");
        int nul = open("/dev/null", O_RDWR);
        errno = 0;
        verifier(ERREUR(fcntl(nul, F_SETFL, O_NOATIME | O_NONBLOCK | O_APPEND), EPERM)
                     && (fcntl(nul, F_GETFL) & (O_NOATIME | O_NONBLOCK | O_APPEND)) == 0,
                 "F_SETFL O_NOATIME de /dev/null : EPERM, sans rien changer");
        close(nul);
        /* Un système monté (/proc) : la même règle, à l'ouverture comme par
         * F_SETFL ; /proc/<pid> est à son processus (mesuré). */
        const char *reglage = "/proc/sys/vm/overcommit_memory";
        int a_root = open(reglage, O_RDONLY), moi = open("/proc/self/maps", O_RDONLY);
        errno = 0;
        int ouvert_refuse = ERREUR(open(reglage, O_RDONLY | O_NOATIME), EPERM);
        errno = 0;
        int pose_refuse = ERREUR(fcntl(a_root, F_SETFL, O_NOATIME), EPERM);
        int a_moi = open("/proc/self/maps", O_RDONLY | O_NOATIME);
        verifier(a_root >= 0 && moi >= 0 && ouvert_refuse && pose_refuse && a_moi >= 0
                     && fcntl(moi, F_SETFL, O_NOATIME) == 0 && (fcntl(moi, F_GETFL) & O_NOATIME),
                 "O_NOATIME d'un reglage de /proc/sys (a root), ouvert ou par F_SETFL : EPERM ; de /proc/self/maps (a nous) : permis");
        close(a_moi);
        close(moi);
        close(a_root);
    }
    close(chemin);
    close(fd);
    unlink(n);
    /* getdents, de même (`iterate_dir` finit par `file_accessed`). */
    char liste[256];
    struct stat neuf;
    mkdir(n, 0700);
    int d = open(n, O_RDONLY | O_DIRECTORY | O_NOATIME);
    fstat(d, &neuf);
    laisser_passer_30_ms();
    long sans = syscall(SYS_getdents64, d, liste, sizeof liste);
    int garde = fstat(d, &lu) == 0 && meme_heure(lu.st_atim, neuf.st_atim);
    long avec = lseek(d, 0, SEEK_SET) == 0 && fcntl(d, F_SETFL, 0) == 0 ? syscall(SYS_getdents64, d, liste, sizeof liste) : -1;
    verifier(sans > 0 && garde && avec > 0 && fstat(d, &lu) == 0 && !meme_heure(lu.st_atim, neuf.st_atim),
             "O_NOATIME : getdents ne pousse pas l'heure d'acces du dossier ; sans lui, si");
    close(d);
    rmdir(n);
}

/* mmap d'un fichier du tmpfs pousse son heure d'accès (`shmem_mmap_prepare` :
 * `file_accessed`), avant toute faute ; pas en O_NOATIME, ni pour un mmap
 * refusé avant (EACCES : un fichier ouvert en écriture seule). Un fichier
 * vide et jamais modifié, comme pour read (`sans_heure_d_acces`). */
static void projection_lue(void)
{
    char n[64];
    snprintf(n, sizeof n, "%s/fichiers.%d.mmap", access("/dev/shm", W_OK) == 0 ? "/dev/shm" : "/tmp", getpid());
    int a = open(n, O_CREAT | O_EXCL | O_RDWR, 0600), sans = open(n, O_RDONLY | O_NOATIME), w = open(n, O_WRONLY);
    struct stat cree, vu;
    int ouverts = a >= 0 && sans >= 0 && w >= 0 && fstat(a, &cree) == 0;
    laisser_passer_30_ms();
    void *m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, sans, 0);
    int lu_sans = fstat(a, &vu) == 0 && !meme_heure(vu.st_atim, cree.st_atim);
    errno = 0;
    int refuse = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, w, 0) == MAP_FAILED && errno == EACCES;
    int lu_refuse = fstat(a, &vu) == 0 && !meme_heure(vu.st_atim, cree.st_atim);
    void *m2 = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, a, 0);
    int lu = fstat(a, &vu) == 0 && !meme_heure(vu.st_atim, cree.st_atim);
    verifier(ouverts && m != MAP_FAILED && !lu_sans && refuse && !lu_refuse && m2 != MAP_FAILED && lu,
             "mmap d'un fichier pousse l'heure d'acces ; pas en O_NOATIME, ni refuse (EACCES)");
    munmap(m, 4096);
    munmap(m2, 4096);
    close(a);
    close(sans);
    close(w);
    unlink(n);
}

static void programme_en_cours(const char *moi)
{
    /* Le binaire de ce programme, en cours d'exécution : personne ne peut
     * l'écrire. (Chez nous, il appartient à l'utilisateur 1000, voir
     * archive.txt : sinon EACCES passerait avant.) */
    errno = 0;
    verifier(ERREUR(open(moi, O_WRONLY), ETXTBSY), "ouvrir en ecriture le programme en cours : ETXTBSY");
}

/* Le dossier des cas qui comparent les noms de /proc/self/fd : /dev/shm
 * sur l'hôte (un tmpfs, comme notre /tmp : le /tmp de la machine de
 * référence est un overlayfs, qui nomme autrement), /tmp chez nous. */
static char lieu[32];

static void choisir_lieu(void)
{
    snprintf(lieu, sizeof lieu, "%s", access("/dev/shm", W_OK) == 0 ? "/dev/shm" : "/tmp");
}

/* Le texte du lien /proc/self/fd/<fd> dans `lu` ; 0 si readlink échoue. */
static int lien_fd(int fd, char *lu, size_t taille)
{
    char p[32];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(p, lu, taille - 1);
    if (n < 0)
        return 0;
    lu[n] = 0;
    return 1;
}

/* /proc/self/fd/<fd> dit-il exactement `attendu` ? */
static int nomme(int fd, const char *attendu)
{
    char lu[256];
    return lien_fd(fd, lu, sizeof lu) && strcmp(lu, attendu) == 0;
}

/* Les appels à deux chemins : le premier jugé en entier (jusqu'à son dossier) avant l'adresse
 * du second. */
static void chemins_dans_l_ordre(void)
{
    char b[64], absent[80];
    nom(b, "ordre");
    snprintf(absent, sizeof absent, "%s/absent/x", "/tmp");
    verifier(ERREUR(syscall(SYS_linkat, AT_FDCWD, absent, AT_FDCWD, NULL, 0), ENOENT)
             && ERREUR(syscall(SYS_linkat, AT_FDCWD, "", AT_FDCWD, NULL, 0), ENOENT)
             && ERREUR(syscall(SYS_linkat, AT_FDCWD, nom_a, AT_FDCWD, NULL, 0), EFAULT), "linkat : l'ancien chemin d'abord");
    verifier(ERREUR(syscall(SYS_renameat2, AT_FDCWD, absent, AT_FDCWD, NULL, 0), ENOENT)
             && ERREUR(syscall(SYS_renameat2, AT_FDCWD, "", AT_FDCWD, NULL, 0), ENOENT)
             && ERREUR(syscall(SYS_renameat2, AT_FDCWD, absent, 999, "x", 0), ENOENT)
             && ERREUR(syscall(SYS_renameat2, AT_FDCWD, nom_a, 999, "x", 0), EBADF)
             && ERREUR(syscall(SYS_renameat2, AT_FDCWD, b, AT_FDCWD, NULL, 0), EFAULT),
             "renameat2 : le dossier de l'ancien chemin d'abord, puis le nouveau");
    verifier(ERREUR(syscall(SYS_symlinkat, "", AT_FDCWD, NULL), ENOENT) && ERREUR(syscall(SYS_symlinkat, "x", AT_FDCWD, NULL), EFAULT)
             && ERREUR(syscall(SYS_symlinkat, NULL, AT_FDCWD, ""), EFAULT), "symlinkat : la cible d'abord");
    /* Un chemin vide est refusé en le copiant (`getname`), avant le dossier. */
    verifier(ERREUR(syscall(SYS_mkdirat, 999, "", 0700), ENOENT) && ERREUR(syscall(SYS_mkdirat, 999, "x", 0700), EBADF)
             && ERREUR(syscall(SYS_symlinkat, "x", 999, ""), ENOENT) && ERREUR(syscall(SYS_linkat, AT_FDCWD, nom_a, 999, "", 0), ENOENT)
             && ERREUR(syscall(SYS_renameat2, 999, "", AT_FDCWD, "x", 0), ENOENT)
             && ERREUR(syscall(SYS_renameat2, AT_FDCWD, nom_a, 999, "", 0), ENOENT), "un chemin vide : ENOENT, avant EBADF");
}

/* Un dossier effacé encore tenu garde son nom et son parent (le dentry de
 * Linux) : « .. » y remonte encore, /proc le nomme par son dernier chemin
 * suivi de « (deleted) », même rouvert par « . » après l'effacement ;
 * getcwd, lui, refuse (ENOENT). */
static void dossier_efface(void)
{
    char p[64], s[80], attendu[100];
    snprintf(p, sizeof p, "%s/fichiers.%d.p", lieu, getpid());
    snprintf(s, sizeof s, "%s/sous", p);
    struct stat sp, st;
    verifier(mkdir(p, 0755) == 0 && mkdir(s, 0755) == 0 && stat(p, &sp) == 0, "dossier efface : mkdir");
    int fd = open(s, O_RDONLY | O_DIRECTORY);
    verifier(fd >= 0 && rmdir(s) == 0, "dossier efface : rmdir d'un dossier tenu");
    int haut = openat(fd, "..", O_RDONLY | O_DIRECTORY);
    verifier(haut >= 0 && fstat(haut, &st) == 0 && st.st_ino == sp.st_ino, "dossier efface : .. remonte a l'ancien parent");
    int point = openat(fd, ".", O_RDONLY | O_DIRECTORY);
    snprintf(attendu, sizeof attendu, "%s (deleted)", s);
    verifier(point >= 0 && nomme(fd, attendu) && nomme(point, attendu), "dossier efface : /proc/self/fd, meme rouvert par . : <chemin> (deleted)");
    /* Y renommer son ancien parent : le nom ne se cherche pas dans un
     * dossier mort (ENOENT), avant le piège de l'ancêtre (EINVAL). */
    errno = 0;
    verifier(renameat(AT_FDCWD, p, fd, "y") == -1 && errno == ENOENT, "dossier efface : y renommer son ancien parent : ENOENT");
    /* Son parent, effacé à son tour, vit tant qu'il le tient. */
    verifier(rmdir(p) == 0, "dossier efface : rmdir de son parent");
    snprintf(attendu, sizeof attendu, "%s (deleted)", p);
    int pp = openat(fd, "../..", O_RDONLY | O_DIRECTORY);
    verifier(nomme(haut, attendu) && pp >= 0 && nomme(pp, lieu), "dossier efface : ../.. remonte encore, au-dessus du parent efface");
    char c[64];
    int ici = open(".", O_RDONLY | O_DIRECTORY);
    errno = 0;
    verifier(fchdir(fd) == 0 && getcwd(c, sizeof c) == NULL && errno == ENOENT, "dossier efface : getcwd dedans : ENOENT");
    verifier(fchdir(ici) == 0, "dossier efface : en sortir");
    close(ici);
    close(pp);
    close(point);
    close(haut);
    close(fd);
}

/* Les drapeaux de preadv2 et pwritev2 (include/uapi/linux/fs.h de Linux
 * 6.18 ; la glibc n'a pas les derniers). */
#define V_HIPRI 0x01
#define V_DSYNC 0x02
#define V_SYNC 0x04
#define V_NOWAIT 0x08
#define V_APPEND 0x10
#define V_NOAPPEND 0x20
#define V_ATOMIC 0x40
#define V_DONTCACHE 0x80
#define V_NOSIGNAL 0x100

/* preadv2 ou pwritev2 d'un seul morceau, par syscall : la position telle
 * quelle (-1 : celle du fichier), sa moitié haute à 0. */
static long v2(int fd, int ecrire, const void *tampon, size_t longueur, long position, int drapeaux)
{
    struct iovec v = {(void *)tampon, longueur};
    errno = 0;
    return syscall(ecrire ? SYS_pwritev2 : SYS_preadv2, fd, &v, 1, position, 0L, drapeaux);
}

static volatile sig_atomic_t sigpipes;

static void compter_sigpipe(int s)
{
    (void)s;
    sigpipes++;
}

/* preadv, pwritev, preadv2 et pwritev2, mesurés sous Linux 6.18 : readv et
 * writev à une position ; à -1 (preadv2 et pwritev2), à celle du fichier,
 * qui avance ; et les drapeaux RWF_*, que chaque sorte de fichier accepte
 * selon son opération (read_iter, ou read seul : RWF_HIPRI seul permis) et
 * selon qu'elle sait ne pas attendre (FMODE_NOWAIT). */
static void vecteurs_a_une_position(void)
{
    /* Dans un tmpfs, comme notre /tmp : sur l'hôte, /tmp est souvent un
     * overlay (le conteneur, la machine de référence), qui écrit dans le
     * fichier du dessous, ouvert avec O_APPEND : RWF_NOAPPEND n'y fait rien
     * (mesuré). Nous n'avons pas de /dev/shm. */
    const char *dossier = access("/dev/shm", W_OK) == 0 ? "/dev/shm" : "/tmp";
    char n[64], f[64], lu[16] = {0};
    snprintf(n, sizeof n, "%s/fichiers.%d.v", dossier, getpid());
    snprintf(f, sizeof f, "%s/fichiers.%d.fifo", dossier, getpid());
    int fd = open(n, O_CREAT | O_EXCL | O_RDWR, 0600);
    verifier(write(fd, "0123456789", 10) == 10 && lseek(fd, 2, SEEK_SET) == 2, "preadv : un fichier de 10 octets, a la position 2");
    char x[3], y[4];
    struct iovec w[2] = {{x, 3}, {y, 4}};
    /* La moitié haute de la position est ignorée sur x86_64. */
    verifier(syscall(SYS_preadv, fd, w, 2, 1L, 0x7777L) == 7 && memcmp(x, "123", 3) == 0 && memcmp(y, "4567", 4) == 0
             && lseek(fd, 0, SEEK_CUR) == 2, "preadv : deux morceaux a la suite, a une position, sans bouger celle du fichier");
    struct iovec e[2] = {{"ab", 2}, {"cd", 2}};
    verifier(syscall(SYS_pwritev, fd, e, 2, 8L, 0L) == 4 && lseek(fd, 0, SEEK_CUR) == 2 && pread(fd, lu, 16, 0) == 12
             && memcmp(lu, "01234567abcd", 12) == 0, "pwritev : au-dela de la fin, le fichier grandit, la position reste");
    verifier(v2(fd, 0, lu, 3, -1, 0) == 3 && memcmp(lu, "234", 3) == 0 && lseek(fd, 0, SEEK_CUR) == 5,
             "preadv2 a -1 : a la position du fichier, qui avance");
    verifier(v2(fd, 1, "XY", 2, -1, 0) == 2 && lseek(fd, 0, SEEK_CUR) == 7 && pread(fd, lu, 2, 5) == 2 && memcmp(lu, "XY", 2) == 0,
             "pwritev2 a -1 : de meme");

    /* Les erreurs, dans l'ordre de Linux. */
    struct iovec un = {lu, 1};
    errno = 0;
    verifier(ERREUR(syscall(SYS_preadv, fd, &un, 1, -1L, 0L), EINVAL) && ERREUR(syscall(SYS_preadv, 999, &un, 1, -1L, 0L), EINVAL),
             "preadv a -1 : EINVAL, avant le descripteur");
    verifier(ERREUR(v2(999, 0, lu, 1, -1, 0), EBADF) && ERREUR(v2(fd, 0, lu, 1, -2, 0), EINVAL) && ERREUR(v2(999, 0, lu, 1, -2, 0), EINVAL),
             "preadv2 : a -1, le descripteur (EBADF) ; a -2, EINVAL avant lui");
    int p[2];
    verifier(pipe(p) == 0, "un tube");
    errno = 0;
    verifier(ERREUR(syscall(SYS_preadv, p[0], &un, 1, 0L, 0L), ESPIPE) && ERREUR(syscall(SYS_pwritev, p[1], &un, 1, 0L, 0L), ESPIPE),
             "preadv et pwritev d'un tube : ESPIPE");
    int ro = open(n, O_RDONLY);
    verifier(ERREUR(v2(ro, 1, "z", 1, 0, 0x200), EBADF), "pwritev2 d'un fichier en lecture seule : EBADF, avant les drapeaux");
    verifier(ERREUR(v2(fd, 0, lu, 1, 0, 0x200), EOPNOTSUPP) && v2(fd, 0, lu, 0, 0, 0x200) == 0,
             "un drapeau inconnu : EOPNOTSUPP ; rien a lire : 0, sans regarder les drapeaux");
    struct iovec trop[1025];
    for (int i = 0; i < 1025; i++)
        trop[i] = (struct iovec){lu, 1};
    errno = 0;
    verifier(ERREUR(syscall(SYS_preadv2, fd, trop, 1025, 0L, 0L, 0x200), EINVAL), "1025 morceaux et un drapeau inconnu : EINVAL (les morceaux d'abord)");
    struct iovec loin[2] = {{lu, 5}, {lu, 10}};
    errno = 0;
    verifier(ERREUR(syscall(SYS_preadv, fd, loin, 2, INT64_MAX - 12, 0L), EINVAL) && syscall(SYS_preadv, fd, loin, 1, INT64_MAX - 12, 0L) == 0,
             "preadv a 2^63 - 13 : 5 + 10 octets, EINVAL (le total compte) ; 5 octets, 0");
    verifier(ERREUR(v2(fd, 1, "z", 1, 0, V_APPEND | V_NOAPPEND), EINVAL) && ERREUR(v2(fd, 0, lu, 1, 0, V_ATOMIC), EOPNOTSUPP)
             && ERREUR(v2(fd, 1, "z", 1, 0, V_ATOMIC), EOPNOTSUPP) && ERREUR(v2(fd, 0, lu, 1, 0, V_DONTCACHE), EOPNOTSUPP),
             "RWF_APPEND avec RWF_NOAPPEND : EINVAL ; RWF_ATOMIC et RWF_DONTCACHE : EOPNOTSUPP (tmpfs)");
    verifier(v2(fd, 0, lu, 1, 0, V_HIPRI | V_DSYNC | V_SYNC | V_NOSIGNAL) == 1 && v2(fd, 1, "0", 1, 0, V_HIPRI | V_DSYNC | V_SYNC | V_NOSIGNAL) == 1
             && ERREUR(v2(fd, 0, lu, 1, 0, V_NOWAIT), EOPNOTSUPP) && ERREUR(v2(fd, 1, "0", 1, 0, V_NOWAIT), EOPNOTSUPP),
             "un fichier : RWF_HIPRI, DSYNC, SYNC et NOSIGNAL permis ; RWF_NOWAIT, EOPNOTSUPP (tmpfs)");

    /* L'ajout : RWF_APPEND écrit à la fin ; RWF_NOAPPEND, sur un fichier en
     * O_APPEND, à la position donnée (ou à celle du fichier, à -1). */
    verifier(ftruncate(fd, 4) == 0 && lseek(fd, 1, SEEK_SET) == 1 && v2(fd, 1, "ab", 2, 0, V_APPEND) == 2 && lseek(fd, 0, SEEK_CUR) == 1
             && v2(fd, 1, "cd", 2, -1, V_APPEND) == 2 && lseek(fd, 0, SEEK_CUR) == 8 && pread(fd, lu, 8, 0) == 8
             && memcmp(lu, "0123abcd", 8) == 0, "RWF_APPEND : a la fin ; a -1, la position du fichier y va aussi");
    int aj = open(n, O_RDWR | O_APPEND);
    struct iovec ef = {"ef", 2};
    verifier(syscall(SYS_pwritev, aj, &ef, 1, 0L, 0L) == 2 && v2(aj, 1, "GH", 2, 1, V_NOAPPEND) == 2 && lseek(aj, 0, SEEK_CUR) == 0
             && pread(fd, lu, 10, 0) == 10 && memcmp(lu, "0GH3abcdef", 10) == 0,
             "O_APPEND : pwritev a la fin quand meme ; avec RWF_NOAPPEND, a la position donnee");
    verifier(lseek(aj, 4, SEEK_SET) == 4 && v2(aj, 1, "IJ", 2, -1, V_NOAPPEND) == 2 && lseek(aj, 0, SEEK_CUR) == 6
             && pread(fd, lu, 10, 0) == 10 && memcmp(lu, "0GH3IJcdef", 10) == 0,
             "O_APPEND et RWF_NOAPPEND a -1 : a la position du fichier, qui avance");

    /* Chaque sorte de fichier. */
    int d = open("/tmp", O_RDONLY | O_DIRECTORY);
    verifier(ERREUR(v2(d, 0, lu, 1, 0, V_HIPRI), EISDIR) && ERREUR(v2(d, 0, lu, 1, 0, V_DSYNC), EOPNOTSUPP),
             "un dossier (read) : RWF_HIPRI, EISDIR ; RWF_DSYNC, EOPNOTSUPP");
    int nul = open("/dev/null", O_RDWR), plein = open("/dev/full", O_RDWR);
    verifier(v2(nul, 0, lu, 1, -1, V_NOWAIT) == 0 && v2(nul, 1, "z", 1, -1, V_NOWAIT) == 1, "/dev/null : RWF_NOWAIT permis");
    verifier(ERREUR(v2(plein, 0, lu, 1, -1, V_NOWAIT), EOPNOTSUPP) && v2(plein, 0, lu, 1, -1, V_DSYNC) == 1
             && ERREUR(v2(plein, 1, "z", 1, -1, V_HIPRI), ENOSPC) && ERREUR(v2(plein, 1, "z", 1, -1, V_DSYNC), EOPNOTSUPP),
             "/dev/full : lu par read_iter, sans RWF_NOWAIT ; ecrit par write (RWF_DSYNC : EOPNOTSUPP)");
    verifier(ERREUR(v2(p[0], 0, lu, 1, -1, V_NOWAIT), EAGAIN) && write(p[1], "abc", 3) == 3 && v2(p[0], 0, lu, 8, -1, V_NOWAIT) == 3,
             "tube de pipe2, bloquant : RWF_NOWAIT, EAGAIN vide, sinon ce qu'il y a");
    char chemin[32];
    snprintf(chemin, sizeof chemin, "/proc/self/fd/%d", p[0]);
    int r = open(chemin, O_RDONLY | O_NONBLOCK);
    verifier(ERREUR(v2(r, 0, lu, 1, -1, V_NOWAIT), EOPNOTSUPP) && ERREUR(v2(r, 0, lu, 1, -1, V_HIPRI), EAGAIN),
             "le meme tube rouvert par /proc/self/fd : pas de RWF_NOWAIT (fifo_open)");
    verifier(mkfifo(f, 0600) == 0, "un tube nomme");
    int fi = open(f, O_RDWR);
    verifier(ERREUR(v2(fi, 0, lu, 1, -1, V_NOWAIT), EOPNOTSUPP) && ERREUR(v2(fi, 1, "z", 1, -1, V_NOWAIT), EOPNOTSUPP)
             && v2(fi, 1, "z", 1, -1, V_DSYNC | V_NOSIGNAL) == 1 && v2(fi, 0, lu, 1, -1, V_DSYNC) == 1,
             "tube nomme : pas de RWF_NOWAIT, les autres permis");
    int so = socket(AF_INET, SOCK_DGRAM, 0);
    verifier(ERREUR(syscall(SYS_preadv, so, &un, 1, 0L, 0L), ESPIPE) && ERREUR(v2(so, 0, lu, 1, -1, V_NOWAIT), EAGAIN)
             && ERREUR(v2(so, 1, "z", 1, -1, V_NOWAIT | V_NOSIGNAL), EDESTADDRREQ),
             "socket UDP : preadv, ESPIPE ; RWF_NOWAIT, EAGAIN ; RWF_NOSIGNAL permis (sans destination : EDESTADDRREQ)");
    int sp[2];
    verifier(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0 && ERREUR(v2(sp[0], 0, lu, 1, -1, V_NOWAIT), EAGAIN),
             "socket AF_UNIX bloquante : RWF_NOWAIT, EAGAIN");
    uint64_t compte = 1;
    int ev = eventfd(0, 0);
    verifier(ERREUR(v2(ev, 0, &compte, 8, -1, V_NOWAIT), EAGAIN) && ERREUR(v2(ev, 1, &compte, 8, -1, V_DSYNC), EOPNOTSUPP)
             && v2(ev, 1, &compte, 8, -1, V_HIPRI) == 8, "eventfd : lu par read_iter (RWF_NOWAIT : EAGAIN), ecrit par write (RWF_HIPRI seul)");
    int tf = timerfd_create(CLOCK_MONOTONIC, 0);
    verifier(ERREUR(v2(tf, 0, &compte, 8, -1, V_NOWAIT), EAGAIN) && ERREUR(v2(tf, 1, &compte, 8, -1, 0), EINVAL),
             "timerfd : RWF_NOWAIT, EAGAIN ; ne s'ecrit pas, EINVAL");
    sigset_t m, avant;
    sigemptyset(&m);
    sigaddset(&m, SIGUSR2);
    sigprocmask(SIG_BLOCK, &m, &avant);
    int sf = signalfd(-1, &m, 0);
    struct signalfd_siginfo si;
    verifier(ERREUR(v2(sf, 0, &si, sizeof si, -1, V_NOWAIT), EAGAIN), "signalfd : RWF_NOWAIT, EAGAIN");
    struct iovec vide = {lu, 0};
    verifier(readv(ev, &vide, 1) == 0 && readv(tf, &vide, 1) == 0 && readv(sf, &vide, 1) == 0 && ERREUR(read(ev, lu, 0), EINVAL)
             && ERREUR(read(tf, lu, 0), EINVAL) && ERREUR(read(sf, lu, 0), EINVAL),
             "eventfd, timerfd, signalfd : readv de 0 octet, 0 (un read de 0 octet : EINVAL)");
    struct iovec au_noyau = {(void *)0xffff800000000000UL, 8};
    int ep = epoll_create1(0);
    errno = 0;
    verifier(ERREUR(readv(ep, &au_noyau, 1), EINVAL) && ERREUR(readv(ep, &vide, 1), EINVAL) && ERREUR(writev(tf, &au_noyau, 1), EINVAL),
             "readv d'un epoll, writev d'un timerfd : EINVAL avant les morceaux, meme vides");
    int in = inotify_init1(IN_NONBLOCK);
    verifier(ERREUR(v2(in, 0, lu, 16, -1, V_NOWAIT), EOPNOTSUPP) && ERREUR(v2(in, 0, lu, 16, -1, V_HIPRI), EAGAIN),
             "inotify (read) : RWF_HIPRI seul");
    /* /proc et /sys : par read (/proc/<pid>) ou par read_iter ; aucun sans
     * attendre ; pwrite, ESPIPE pour un seq_file (même en lecture seule),
     * EBADF pour /proc/sys. */
    int ma = open("/proc/self/maps", O_RDONLY), ve = open("/proc/version", O_RDONLY);
    int oc = open("/proc/sys/vm/overcommit_memory", O_RDONLY), cpu = open("/sys/devices/system/cpu/online", O_RDONLY);
    verifier(ERREUR(v2(ma, 0, lu, 1, 0, V_DSYNC), EOPNOTSUPP) && v2(ma, 0, lu, 1, 0, V_HIPRI) == 1 && v2(ve, 0, lu, 1, 0, V_DSYNC) == 1
             && v2(oc, 0, lu, 1, 0, V_DSYNC) == 1 && v2(cpu, 0, lu, 1, 0, V_DSYNC) == 1,
             "/proc/self/maps par read (RWF_HIPRI seul) ; /proc/version, /proc/sys et /sys par read_iter");
    verifier(ERREUR(v2(ve, 0, lu, 1, 0, V_NOWAIT), EOPNOTSUPP) && ERREUR(v2(oc, 0, lu, 1, 0, V_NOWAIT), EOPNOTSUPP)
             && ERREUR(v2(cpu, 0, lu, 1, 0, V_NOWAIT), EOPNOTSUPP), "/proc et /sys : pas de RWF_NOWAIT");
    verifier(ERREUR(pwrite(ma, "x", 1, 0), ESPIPE) && ERREUR(pwrite(cpu, "x", 1, 0), ESPIPE) && ERREUR(pwrite(oc, "x", 1, 0), EBADF),
             "pwrite : /proc/self/maps et /sys, ESPIPE ; /proc/sys en lecture seule, EBADF");
    int co = open("/proc/self/comm", O_RDWR);
    struct iovec nouveau = {"x", 1};
    verifier(ERREUR(pwrite(co, "x", 1, 0), ESPIPE) && ERREUR(syscall(SYS_pwritev, co, &nouveau, 1, 0L, 0L), ESPIPE),
             "/proc/self/comm ouvert en ecriture : pwrite et pwritev, ESPIPE");
    close(co);

    /* RWF_NOSIGNAL : EPIPE, sans SIGPIPE. */
    struct sigaction sa = {.sa_handler = compter_sigpipe}, ancien;
    sigaction(SIGPIPE, &sa, &ancien);
    sigset_t tuyau;
    sigemptyset(&tuyau);
    sigaddset(&tuyau, SIGPIPE);
    sigprocmask(SIG_UNBLOCK, &tuyau, NULL);
    close(p[0]);
    close(r);
    sigpipes = 0;
    verifier(ERREUR(v2(p[1], 1, "z", 1, -1, V_NOSIGNAL), EPIPE) && sigpipes == 0 && ERREUR(v2(p[1], 1, "z", 1, -1, 0), EPIPE) && sigpipes == 1,
             "tube sans lecteur : RWF_NOSIGNAL, EPIPE sans SIGPIPE");
    close(sp[1]);
    sigpipes = 0;
    verifier(ERREUR(v2(sp[0], 1, "z", 1, -1, V_NOSIGNAL), EPIPE) && sigpipes == 0 && ERREUR(v2(sp[0], 1, "z", 1, -1, 0), EPIPE)
             && sigpipes == 1, "socket sans pair : de meme");
    sigaction(SIGPIPE, &ancien, NULL);
    sigprocmask(SIG_SETMASK, &avant, NULL);
    int tous[] = {fd, ro, aj, d, nul, plein, p[1], fi, so, sp[0], ev, tf, sf, ep, in, ma, ve, oc, cpu};
    for (unsigned i = 0; i < sizeof tous / sizeof *tous; i++)
        close(tous[i]);
    verifier(unlink(n) == 0 && unlink(f) == 0, "preadv : effacer le fichier et le tube nomme");
}

/* `chemin` est-il un point de montage en lecture seule (d'après
 * /proc/self/mountinfo : le 5e champ, puis ses options) ? Un conteneur monte
 * ainsi /proc/sys, qui répond alors EROFS avant tout (le `mnt_want_write` de
 * Linux). Notre noyau n'a pas ce fichier : non. */
static int monte_en_lecture_seule(const char *chemin)
{
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f)
        return 0;
    char ligne[1024], point[256], options[256];
    int oui = 0;
    while (!oui && fgets(ligne, sizeof ligne, f))
        if (sscanf(ligne, "%*s %*s %*s %*s %255s %255s", point, options) == 2 && strcmp(point, chemin) == 0)
            oui = strncmp(options, "ro", 2) == 0 && (options[2] == ',' || options[2] == 0);
    fclose(f);
    return oui;
}

/* Le O_TMPFILE seul, sans le O_DIRECTORY qu'y ajoute la glibc. */
#define O_TMPFILE_SEUL 020000000

/* O_TMPFILE : un fichier ordinaire sans nom, dans un dossier (le
 * `do_o_tmpfile` de Linux). Mesuré sous Linux 6.18.33 : les drapeaux, le
 * chemin (un dossier, même effacé), le fichier (nlink 0, droits sous
 * l'umask avec les bits spéciaux, F_GETFL), son nom dans /proc (« #<inode>
 * (deleted) », même lié), linkat (une fois, jamais avec O_EXCL), et les
 * systèmes montés, qui ne savent pas en faire. */
static void temporaires(void)
{
    char d[64], x[96], attendu[128];
    snprintf(d, sizeof d, "%s/fichiers.%d.t", lieu, getpid());
    verifier(mkdir(d, 0755) == 0, "O_TMPFILE : mkdir");
    errno = 0;
    verifier(ERREUR(open(d, O_TMPFILE_SEUL | O_RDWR, 0600), EINVAL), "O_TMPFILE sans O_DIRECTORY : EINVAL");
    errno = 0;
    verifier(ERREUR(open(d, O_TMPFILE | O_RDONLY, 0600), EINVAL) && ERREUR(open(d, O_TMPFILE | O_RDONLY | O_TRUNC, 0600), EINVAL),
             "O_TMPFILE en lecture seule, meme avec O_TRUNC : EINVAL");
    errno = 0;
    verifier(ERREUR(open(d, O_TMPFILE | O_RDWR | O_CREAT, 0600), EINVAL), "O_TMPFILE avec O_CREAT : EINVAL");
    int p = open(d, O_TMPFILE | O_PATH | O_RDWR, 0600);
    struct stat st;
    verifier(p >= 0 && fstat(p, &st) == 0 && S_ISDIR(st.st_mode) && fcntl(p, F_GETFL) == (O_PATH | O_DIRECTORY),
             "O_PATH | O_TMPFILE : un O_PATH du dossier");
    close(p);

    /* Le chemin : un dossier, le lien final suivi sauf O_NOFOLLOW. */
    snprintf(x, sizeof x, "%s/absent", d);
    errno = 0;
    verifier(ERREUR(open(x, O_TMPFILE | O_RDWR, 0600), ENOENT), "O_TMPFILE dans un dossier absent : ENOENT");
    snprintf(x, sizeof x, "%s/f", d);
    close(open(x, O_CREAT | O_WRONLY, 0600));
    errno = 0;
    verifier(ERREUR(open(x, O_TMPFILE | O_RDWR, 0600), ENOTDIR), "O_TMPFILE sur un fichier : ENOTDIR");
    unlink(x);
    snprintf(x, sizeof x, "%s/lien", d);
    verifier(symlink(".", x) == 0, "O_TMPFILE : symlink");
    int t = open(x, O_TMPFILE | O_RDWR, 0600);
    verifier(t >= 0, "O_TMPFILE par un lien vers le dossier : suivi");
    close(t);
    errno = 0;
    verifier(ERREUR(open(x, O_TMPFILE | O_RDWR | O_NOFOLLOW, 0600), ENOTDIR), "O_TMPFILE | O_NOFOLLOW sur un lien : ENOTDIR");
    snprintf(x, sizeof x, "%s/lien/", d);
    t = open(x, O_TMPFILE | O_RDWR | O_NOFOLLOW, 0600);
    verifier(t >= 0, "O_TMPFILE | O_NOFOLLOW sur lien/ : suivi");
    close(t);
    snprintf(x, sizeof x, "%s/lien", d);
    unlink(x);

    /* Le fichier : les droits sous l'umask, bits spéciaux compris (sans
     * setgid, que le noyau n'enlève qu'à qui n'est pas du groupe d'un
     * dossier setgid), aucun lien, aucune entrée ; F_GETFL garde
     * O_DIRECTORY et O_TMPFILE ; O_TRUNC est ignoré. */
    mode_t avant = umask(022);
    t = open(d, O_TMPFILE | O_RDWR | O_APPEND | O_TRUNC, 06777);
    umask(avant);
    verifier(t >= 0 && fstat(t, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 06755 && st.st_nlink == 0
                 && st.st_size == 0,
             "O_TMPFILE : un fichier ordinaire, 06777 sous l'umask 022 : 06755, sans lien");
    verifier(fcntl(t, F_GETFL) == (O_TMPFILE_SEUL | O_DIRECTORY | 0100000 | O_APPEND | O_RDWR), "O_TMPFILE : F_GETFL");
    char b[8] = {0};
    verifier(write(t, "abc", 3) == 3 && pread(t, b, sizeof b, 0) == 3 && memcmp(b, "abc", 3) == 0, "O_TMPFILE : ecrire, relire");
    struct stat sd;
    verifier(stat(d, &sd) == 0 && sd.st_nlink == 2, "O_TMPFILE : le dossier n'a pas d'entree de plus");
    snprintf(attendu, sizeof attendu, "%s/#%lu (deleted)", d, (unsigned long)st.st_ino);
    verifier(nomme(t, attendu), "O_TMPFILE : /proc/self/fd : <dossier>/#<inode> (deleted)");

    /* linkat : par AT_EMPTY_PATH, une fois ; le nom de /proc ne change pas. */
    snprintf(x, sizeof x, "%s/lie", d);
    struct stat sl;
    verifier(linkat(t, "", AT_FDCWD, x, AT_EMPTY_PATH) == 0 && stat(x, &sl) == 0 && sl.st_ino == st.st_ino && sl.st_nlink == 1
                 && sl.st_size == 3,
             "O_TMPFILE : linkat(AT_EMPTY_PATH) lui donne un nom");
    verifier(nomme(t, attendu), "O_TMPFILE : lie, /proc/self/fd dit encore #<inode> (deleted)");
    unlink(x);
    errno = 0;
    verifier(ERREUR(linkat(t, "", AT_FDCWD, x, AT_EMPTY_PATH), ENOENT), "O_TMPFILE : lie puis efface, plus de lien : ENOENT");
    close(t);
    /* Par /proc/self/fd/N et AT_SYMLINK_FOLLOW ; avec O_EXCL, jamais. */
    t = open(d, O_TMPFILE | O_WRONLY, 0600);
    char lien[32];
    snprintf(lien, sizeof lien, "/proc/self/fd/%d", t);
    verifier(linkat(AT_FDCWD, lien, AT_FDCWD, x, AT_SYMLINK_FOLLOW) == 0 && unlink(x) == 0,
             "O_TMPFILE : linkat par /proc/self/fd/N (AT_SYMLINK_FOLLOW)");
    close(t);
    t = open(d, O_TMPFILE | O_RDWR | O_EXCL, 0600);
    errno = 0;
    verifier(t >= 0 && ERREUR(linkat(t, "", AT_FDCWD, x, AT_EMPTY_PATH), ENOENT), "O_TMPFILE | O_EXCL : jamais lie (ENOENT)");
    close(t);

    /* Dans un dossier effacé, tenu : permis (pas de may_create, qui
     * refuse O_CREAT), et nommé par le dernier chemin du dossier. */
    snprintf(x, sizeof x, "%s/sous", d);
    mkdir(x, 0755);
    int s = open(x, O_RDONLY | O_DIRECTORY);
    rmdir(x);
    errno = 0;
    verifier(ERREUR(openat(s, "n", O_CREAT | O_RDWR, 0600), ENOENT), "dossier efface : O_CREAT : ENOENT");
    t = openat(s, ".", O_TMPFILE | O_RDWR, 0600);
    verifier(t >= 0 && fstat(t, &st) == 0, "dossier efface : O_TMPFILE permis");
    snprintf(attendu, sizeof attendu, "%s/#%lu (deleted)", x, (unsigned long)st.st_ino);
    verifier(nomme(t, attendu), "dossier efface : O_TMPFILE : <dossier>/#<inode> (deleted)");
    close(t);
    close(s);

    /* Les droits du dossier (sauté en root), puis les systèmes montés. */
    if (geteuid() != 0) {
        chmod(d, 0555);
        errno = 0;
        verifier(ERREUR(open(d, O_TMPFILE | O_RDWR, 0600), EACCES), "O_TMPFILE sans le droit d'ecrire dans le dossier : EACCES");
        chmod(d, 0755);
    }
    errno = 0;
    verifier(ERREUR(open("/proc/self", O_TMPFILE | O_RDWR, 0600), EPERM), "O_TMPFILE dans /proc/self (immuable) : EPERM");
    errno = 0;
    verifier(ERREUR(open("/proc/self/fd", O_TMPFILE | O_RDWR, 0600), EOPNOTSUPP), "O_TMPFILE dans /proc/self/fd : EOPNOTSUPP");
    errno = 0;
    verifier(ERREUR(open("/proc/sys", O_TMPFILE | O_RDWR, 0600), monte_en_lecture_seule("/proc/sys") ? EROFS : EACCES),
             "O_TMPFILE dans /proc/sys : EACCES (monte en lecture seule : EROFS)");
    errno = 0;
    verifier(ERREUR(open("/proc", O_TMPFILE | O_RDWR, 0600), geteuid() == 0 ? EOPNOTSUPP : EACCES),
             "O_TMPFILE dans /proc : EACCES (root : EOPNOTSUPP)");
    verifier(rmdir(d) == 0, "O_TMPFILE : le dossier est reste vide");
}

static volatile int xfsz_recus;

static void compter_xfsz(int sig)
{
    (void)sig;
    xfsz_recus++;
}

/* RLIMIT_FSIZE (`generic_write_check_limits`, `inode_newsize_ok`) : une écriture coupée à la
 * limite ; à partir d'elle, SIGXFSZ et EFBIG ; agrandir par ftruncate au-delà, de même ;
 * raccourcir, toujours permis. writev, coupé d'avance sur le total : à cheval sur la limite,
 * une écriture courte, sans signal (mesuré sous Linux 6.18). */
static void limite_de_taille(void)
{
    struct sigaction sa = { .sa_handler = compter_xfsz }, ancienne;
    sigaction(SIGXFSZ, &sa, &ancienne);
    struct rlimit avant, l;
    getrlimit(RLIMIT_FSIZE, &avant);
    char chemin[64], t[8192] = { 0 };
    snprintf(chemin, sizeof chemin, "/tmp/fichiers-fsize.%d", getpid());
    int fd = open(chemin, O_RDWR | O_CREAT | O_TRUNC, 0600);
    l = (struct rlimit){ 4096, avant.rlim_max };
    setrlimit(RLIMIT_FSIZE, &l);
    long a = write(fd, t, sizeof t);
    int vus = xfsz_recus;
    long b = write(fd, t, 1);
    int e = errno;
    verifier(a == 4096 && vus == 0 && b == -1 && e == EFBIG && xfsz_recus == 1,
             "RLIMIT_FSIZE : une ecriture coupee a la limite, puis SIGXFSZ et EFBIG");
    verifier(write(fd, t, 0) == 0 && xfsz_recus == 1, "RLIMIT_FSIZE : 0 octet a la limite, sans signal");
    verifier(ERREUR(ftruncate(fd, 8192), EFBIG) && xfsz_recus == 2 && ftruncate(fd, 100) == 0,
             "RLIMIT_FSIZE : ftruncate au-dela, SIGXFSZ et EFBIG ; en deca, permis");
    /* writev de 4096 puis 1 octet, depuis 0 : 4096, sans signal ; depuis la limite : SIGXFSZ. */
    struct iovec v[2] = { { t, 4096 }, { t, 1 } };
    lseek(fd, 0, SEEK_SET);
    long c = writev(fd, v, 2);
    vus = xfsz_recus;
    long d = writev(fd, v, 2);
    e = errno;
    verifier(c == 4096 && vus == 2 && d == -1 && e == EFBIG && xfsz_recus == 3,
             "RLIMIT_FSIZE : writev a cheval sur la limite, coupe sans signal ; depuis elle, SIGXFSZ et EFBIG");

    setrlimit(RLIMIT_FSIZE, &avant);
    sigaction(SIGXFSZ, &ancienne, NULL);
    close(fd);
    unlink(chemin);
}

int main(int argc, char **argv)
{
    (void)argc;
    ecrire_lire();
    erreurs();
    descripteurs();
    acces_trois();
    sans_le_cache();
    memoire_partagee();
    bornes();
    moities_hautes();
    peripheriques();
    sans_heure_d_acces();
    notre_archive();
    programme_en_cours(argv[0]);
    arborescence();
    arborescence_bornes();
    projections();
    projection_lue();
    sticky();
    choisir_lieu();
    dossier_efface();
    chemins_dans_l_ordre();
    temporaires();
    vecteurs_a_une_position();
    limite_de_taille();
    struct stat st;
    verifier(unlink(nom_a) == 0 && stat(nom_a, &st) == -1 && errno == ENOENT, "effacer le fichier");
    printf("[linux] fichiers : toutes les verifications : %s\n", echecs ? "ECHEC" : "ok");
    return echecs != 0;
}
