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
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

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
    }
    close(chemin);
    close(fd);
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
    char n[64], lu[16] = {0};
    snprintf(n, sizeof n, "%s/fichiers.%d.v", dossier, getpid());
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
    /* Un descripteur sans position (la sortie : voir bornes) : ESPIPE avant
     * tout, même des morceaux faux. */
    if (ERREUR(lseek(1, 0, SEEK_CUR), ESPIPE)) {
        errno = 0;
        verifier(ERREUR(syscall(SYS_preadv, 1, NULL, 1, 0L, 0L), ESPIPE) && ERREUR(syscall(SYS_pwritev, 1, NULL, 1, 0L, 0L), ESPIPE),
                 "la sortie, sans position : preadv et pwritev, ESPIPE avant les morceaux");
    }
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
     * O_APPEND, à la position donnée (ou à celle du fichier, à -1). Le
     * fichier recommence à "0123" (O_TRUNC, puis write). */
    int re = open(n, O_WRONLY | O_TRUNC);
    verifier(write(re, "0123", 4) == 4 && close(re) == 0 && lseek(fd, 1, SEEK_SET) == 1 && v2(fd, 1, "ab", 2, 0, V_APPEND) == 2 && lseek(fd, 0, SEEK_CUR) == 1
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
    int tous[] = {fd, ro, aj, d, nul, plein};
    for (unsigned i = 0; i < sizeof tous / sizeof *tous; i++)
        close(tous[i]);
    verifier(unlink(n) == 0, "preadv : effacer le fichier");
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
    vecteurs_a_une_position();
    struct stat st;
    verifier(unlink(nom_a) == 0 && stat(nom_a, &st) == -1 && errno == ENOENT, "effacer le fichier");
    printf("[linux] fichiers : toutes les verifications : %s\n", echecs ? "ECHEC" : "ok");
    return echecs != 0;
}
