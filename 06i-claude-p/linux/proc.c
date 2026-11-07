/*
 * /proc et /sys (6d) : ce qu'y lit Bun (maps, statm, /proc/sys/vm, le
 * nombre de processeurs, le réglage des grandes pages), et ce qu'en dit
 * Linux 6.18 (mesuré). Il tourne dans notre noyau et sur l'hôte (make
 * tests-hote) : chaque ligne doit dire « ok » des deux côtés. Ce qui dépend
 * de la machine (les valeurs des réglages, le nombre exact de pages
 * résidentes, ce que contient /proc en plus) n'est vérifié exactement que
 * chez nous ; sur l'hôte, aucune écriture n'est essayée sous /proc/sys
 * ni sous /sys (montés en lecture seule dans un conteneur).
 */
#define _GNU_SOURCE
#include <cpuid.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/fs.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/auxv.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sched.h>
#include <signal.h>
#include <time.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static int echecs;
static int chez_nous;

/* Un essai à refaire (`avec_essais`) : ses échecs ne comptent pas encore ; on les
 * dit (sans le mot ECHEC) et `essai_rate` le retient. */
static int essai_a_refaire;
static int essai_rate;

static void verifier(int ok, const char *quoi)
{
    if (essai_a_refaire && !ok) {
        essai_rate = 1;
        printf("[linux] proc : %s : rate, a refaire\n", quoi);
        return;
    }
    printf("[linux] proc : %s : %s\n", quoi, ok ? "ok" : "ECHEC");
    echecs += !ok;
}

static int erreur(long r)
{
    return r < 0 ? errno : 0;
}

static double en_secondes(struct timespec t);
static int meme_date(struct timespec a, struct timespec b);

/* Les noms de `liste` que contient le dossier `chemin` y viennent-ils dans
 * cet ordre (getdents) ? Les autres noms n'y comptent pas ; chez nous, tous
 * ceux de la liste doivent y être. Linux liste un dossier de /proc ou de
 * /sys dans l'ordre de l'arbre où il range ses entrées (noyaufs.rs). */
static int dans_l_ordre(const char *chemin, const char *const *liste, int n)
{
    DIR *d = opendir(chemin);
    if (!d)
        return 0;
    int suivant = 0, vus = 0, ok = 1;
    struct dirent *e;
    while ((e = readdir(d)))
        for (int k = 0; k < n; k++)
            if (!strcmp(e->d_name, liste[k])) {
                ok &= k >= suivant;
                suivant = k + 1;
                vus++;
            }
    closedir(d);
    return ok && (!chez_nous || vus == n);
}

#define DANS_L_ORDRE(chemin, ...) \
    dans_l_ordre(chemin, (const char *const[]){ __VA_ARGS__ }, sizeof (const char *const[]){ __VA_ARGS__ } / sizeof (char *))

/* Tout un fichier, lu par morceaux de `morceau` octets. */
static size_t lire_tout(const char *chemin, char *tampon, size_t taille, size_t morceau)
{
    int fd = open(chemin, O_RDONLY);
    size_t fait = 0;
    ssize_t n;
    while (fd >= 0 && fait < taille - 1 && (n = read(fd, tampon + fait, morceau < taille - 1 - fait ? morceau : taille - 1 - fait)) > 0)
        fait += n;
    tampon[fait] = 0;
    if (fd >= 0)
        close(fd);
    return fait;
}

static char cartes[65536], morceaux[65536];

/* Une ligne de maps, lue au format de Linux. */
struct ligne {
    unsigned long debut, fin, decalage, inode;
    char droits[5];
    unsigned majeur, mineur;
    const char *nom; /* NULL sans nom */
};

static int lire_ligne(const char *texte, struct ligne *l)
{
    int lu = 0;
    if (sscanf(texte, "%lx-%lx %4s %lx %x:%x %lu %n", &l->debut, &l->fin, l->droits, &l->decalage, &l->majeur, &l->mineur,
               &l->inode, &lu) < 7)
        return 0;
    const char *fin = strchr(texte, '\n');
    l->nom = NULL;
    if (texte + lu < fin)
        l->nom = texte + lu;
    /* Le nom commence à la colonne 73 (des espaces avant) quand la ligne
     * est assez courte. */
    if (l->nom && lu < 73 && l->nom != texte + 73)
        return 0;
    return 1;
}

/* La ligne de `cartes` qui contient l'adresse `a` ; 0 s'il n'y en a pas. */
static int trouver(unsigned long a, struct ligne *l, char *nom, size_t taille)
{
    for (const char *p = cartes; *p; p = strchr(p, '\n') + 1) {
        if (!lire_ligne(p, l))
            return 0;
        if (l->debut <= a && a < l->fin) {
            nom[0] = 0;
            if (l->nom) {
                size_t n = strchr(l->nom, '\n') - l->nom;
                if (n >= taille)
                    n = taille - 1;
                memcpy(nom, l->nom, n);
                nom[n] = 0;
            }
            return 1;
        }
    }
    return 0;
}

static void carte(void)
{
    char exe[4096] = { 0 }, nom[4096];
    struct ligne l;
    verifier(readlink("/proc/self/exe", exe, sizeof exe - 1) > 0 && exe[0] == '/', "/proc/self/exe : un chemin absolu");
    if (chez_nous)
        verifier(strcmp(exe, "/bin/proc") == 0, "/proc/self/exe, chez nous : /bin/proc");
    char moi[32], lien[32] = { 0 };
    snprintf(moi, sizeof moi, "%d", getpid());
    verifier(readlink("/proc/self", lien, sizeof lien - 1) > 0 && strcmp(lien, moi) == 0, "/proc/self : le numero du processus");

    size_t n = lire_tout("/proc/self/maps", cartes, sizeof cartes, sizeof cartes);
    int toutes = n > 0;
    for (const char *p = cartes; *p; p = strchr(p, '\n') + 1)
        toutes &= lire_ligne(p, &l);
    verifier(toutes, "chaque ligne de maps au format de Linux (nom a la colonne 73)");
    struct stat s;
    stat(exe, &s);
    verifier(trouver((unsigned long)&carte, &l, nom, sizeof nom) && strcmp(nom, exe) == 0 && l.droits[2] == 'x'
             && l.inode == s.st_ino && makedev(l.majeur, l.mineur) == s.st_dev,
             "la ligne de son code : r-x, son chemin canonique, son inode et son peripherique");
    int local;
    verifier(trouver((unsigned long)&local, &l, nom, sizeof nom) && strcmp(nom, "[stack]") == 0 && strcmp(l.droits, "rw-p") == 0,
             "[stack] contient une variable locale");
    char *tas = sbrk(0);
    sbrk(4 * 4096);
    tas[0] = 1;
    lire_tout("/proc/self/maps", cartes, sizeof cartes, sizeof cartes);
    verifier(trouver((unsigned long)tas, &l, nom, sizeof nom) && strcmp(nom, "[heap]") == 0, "[heap] apres un brk");

    /* Une page lisible et inscriptible entre deux pages PROT_NONE. */
    char *p = mmap(NULL, 3 * 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(p + 4096, 4096, PROT_READ | PROT_WRITE);
    lire_tout("/proc/self/maps", cartes, sizeof cartes, sizeof cartes);
    verifier(trouver((unsigned long)p + 4096, &l, nom, sizeof nom) && l.debut == (unsigned long)p + 4096
             && l.fin == (unsigned long)p + 8192 && strcmp(l.droits, "rw-p") == 0 && l.decalage == 0 && l.inode == 0
             && l.majeur == 0 && l.mineur == 0 && nom[0] == 0, "une zone coupee par mprotect : ses bornes, ses droits, sans nom");
    verifier(trouver((unsigned long)p, &l, nom, sizeof nom) && strcmp(l.droits, "---p") == 0, "les pages PROT_NONE autour : ---p");
    munmap(p + 4096, 4096);
    lire_tout("/proc/self/maps", cartes, sizeof cartes, sizeof cartes);
    verifier(!trouver((unsigned long)p + 4096, &l, nom, sizeof nom), "apres munmap, plus de ligne");
    munmap(p, 3 * 4096);

    /* Un fichier projeté par un lien : nommé par son chemin canonique, avec
     * son décalage ; « (deleted) » une fois effacé. */
    char fichier[64], vers[64];
    snprintf(fichier, sizeof fichier, "/tmp/proc.%d.f", getpid());
    snprintf(vers, sizeof vers, "/tmp/proc.%d.l", getpid());
    int fd = open(fichier, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (ftruncate(fd, 3 * 4096) < 0)
        verifier(0, "ftruncate");
    close(fd);
    if (symlink(fichier, vers) < 0)
        verifier(0, "symlink");
    fd = open(vers, O_RDONLY);
    char *f = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 4096);
    fstat(fd, &s);
    lire_tout("/proc/self/maps", cartes, sizeof cartes, sizeof cartes);
    verifier(trouver((unsigned long)f, &l, nom, sizeof nom) && strcmp(nom, fichier) == 0 && l.decalage == 4096
             && l.inode == s.st_ino && strcmp(l.droits, "r--p") == 0,
             "un fichier projete par un lien : sa cible, son decalage, son inode");
    unlink(fichier);
    unlink(vers);
    lire_tout("/proc/self/maps", cartes, sizeof cartes, sizeof cartes);
    char efface[80];
    snprintf(efface, sizeof efface, "%s (deleted)", fichier);
    verifier(trouver((unsigned long)f, &l, nom, sizeof nom) && strcmp(nom, efface) == 0, "efface : (deleted)");
    munmap(f, 4096);
    close(fd);

    /* La pile du fil principal, comme la cherche la glibc (et Bun). */
    pthread_attr_t a;
    void *pile;
    size_t taille;
    struct rlimit r;
    getrlimit(RLIMIT_STACK, &r);
    verifier(pthread_getattr_np(pthread_self(), &a) == 0 && pthread_attr_getstack(&a, &pile, &taille) == 0
             && (char *)pile <= (char *)&a && (char *)&a < (char *)pile + taille && taille <= r.rlim_cur,
             "pthread_getattr_np : la pile du fil principal contient une variable locale");
}

static void lectures(void)
{
    /* maps d'un seul trait, puis par morceaux de 1, 7 et 1024 octets : le
     * même texte (rien ne change la carte entre-temps). */
    size_t un = lire_tout("/proc/self/maps", cartes, sizeof cartes, sizeof cartes);
    int memes = un > 0;
    size_t tailles[] = { 1, 7, 1024 };
    for (int i = 0; i < 3; i++)
        memes &= lire_tout("/proc/self/maps", morceaux, sizeof morceaux, tailles[i]) == un && memcmp(cartes, morceaux, un) == 0;
    verifier(memes, "maps lu par morceaux de 1, 7, 1024 : le texte d'une seule lecture");
    /* De même statm, un seul enregistrement plus long que la lecture. */
    char st[256], st_morceaux[256];
    un = lire_tout("/proc/self/statm", st, sizeof st, sizeof st);
    memes = un > 0;
    for (int i = 0; i < 3; i++)
        memes &= lire_tout("/proc/self/statm", st_morceaux, sizeof st_morceaux, tailles[i]) == un && memcmp(st, st_morceaux, un) == 0;
    verifier(memes, "statm lu par morceaux de 1, 7, 1024 : le texte d'une seule lecture");

    /* Plus d'une page de lignes (200 zones : des pages aux droits
     * alternés) : comme le seq_file de Linux, une grande lecture rend au
     * plus une page de lignes ENTIERES ; à la suite, tout le texte. */
    char *z = mmap(NULL, 200 * 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < 200; i += 2)
        mprotect(z + i * 4096, 4096, PROT_READ | PROT_WRITE);
    int fd = open("/proc/self/maps", O_RDONLY);
    size_t total = 0, lectures_ = 0;
    int entieres = 1;
    ssize_t r;
    while ((r = read(fd, cartes + total, sizeof cartes - 1 - total)) > 0) {
        entieres &= r < 4096 && cartes[total + r - 1] == '\n';
        total += r;
        lectures_++;
    }
    cartes[total] = 0;
    verifier(entieres && lectures_ >= 3 && total == lire_tout("/proc/self/maps", morceaux, sizeof morceaux, sizeof morceaux),
             "maps de 200 zones : des lectures de moins d'une page, de lignes entieres");
    close(fd);
    munmap(z, 200 * 4096);
    un = lire_tout("/proc/self/maps", cartes, sizeof cartes, sizeof cartes);

    fd = open("/proc/self/maps", O_RDONLY);
    char c[4];
    verifier(pread(fd, c, 1, 1) == 1 && c[0] == cartes[1], "pread a la position 1");
    int reste = 7;
    verifier(read(fd, c, 3) == 3 && ioctl(fd, FIONREAD, &reste) == 0 && reste == -3,
             "FIONREAD apres 3 octets : la taille (0) moins la position, -3");
    verifier(erreur(fsync(fd)) == EINVAL && erreur(fdatasync(fd)) == EINVAL && syncfs(fd) == 0,
             "fsync, fdatasync : EINVAL (pas d'operation fsync) ; syncfs : 0");
    verifier(erreur(lseek(fd, 0, SEEK_END)) == EINVAL && erreur(lseek(fd, 0, SEEK_DATA)) == EINVAL
             && lseek(fd, 3, SEEK_SET) == 3, "lseek : SEEK_SET seulement (SEEK_END, SEEK_DATA : EINVAL)");
    struct stat s;
    fstat(fd, &s);
    verifier(s.st_size == 0 && s.st_blksize == 1024 && (s.st_mode & 07777) == 0444 && s.st_uid == getuid() && S_ISREG(s.st_mode),
             "fstat de maps : taille 0, blocs de 1024, 0444, a l'utilisateur");
    verifier(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED && errno == ENODEV, "mmap de maps : ENODEV");
    int ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN };
    verifier(erreur(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev)) == EPERM, "epoll de maps : EPERM");
    close(fd);

    /* Une valeur de /proc/sys : tout d'un coup, rien ensuite. */
    fd = open("/proc/sys/vm/overcommit_memory", O_RDONLY);
    char v[32] = { 0 };
    verifier(read(fd, v, 1) == 1 && v[0] >= '0' && v[0] <= '2' && read(fd, v + 1, 10) == 0, "overcommit_memory : 1 octet, puis rien");
    verifier(pread(fd, v + 1, 10, 1) == 0 && lseek(fd, 0, SEEK_END) == 0 && erreur(lseek(fd, 0, SEEK_DATA)) == ENXIO,
             "pread a 1 : rien ; SEEK_END : 0 ; SEEK_DATA : ENXIO");
    verifier(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0, "epoll d'une valeur de /proc/sys : accepte");
    verifier(erreur(lseek(fd, -5, SEEK_DATA)) == EINVAL && lseek(fd, -5, SEEK_HOLE) == 0 && erreur(fsync(fd)) == EINVAL,
             "SEEK_DATA a -5 : EINVAL ; SEEK_HOLE a -5 : la fin, 0 ; fsync : EINVAL");
    close(fd);
    close(ep);
    memset(v, 0, sizeof v);
    lire_tout("/proc/sys/vm/overcommit_memory", v, sizeof v, sizeof v);
    if (chez_nous)
        verifier(strcmp(v, "0\n") == 0, "overcommit_memory, chez nous : 0 (OVERCOMMIT_GUESS)");
    memset(v, 0, sizeof v);
    lire_tout("/proc/sys/vm/mmap_min_addr", v, sizeof v, sizeof v);
    verifier(atol(v) > 0 && strchr(v, '\n'), "mmap_min_addr : un nombre");
    if (chez_nous)
        verifier(strcmp(v, "65536\n") == 0, "mmap_min_addr, chez nous : 65536");
}

static long statm(long champs[7])
{
    char t[256];
    lire_tout("/proc/self/statm", t, sizeof t, sizeof t);
    return sscanf(t, "%ld %ld %ld %ld %ld %ld %ld", &champs[0], &champs[1], &champs[2], &champs[3], &champs[4], &champs[5], &champs[6]);
}

/* /proc/.../stat : les 52 champs, numérotés comme dans proc(5) (champ[1]
 * le numéro, champ[3] l'état...), le nom à part, ses parenthèses ôtées.
 * Rend le numéro du dernier champ lu (52 s'il y sont tous). */
static int champs_de_stat(const char *chemin, unsigned long long champ[53], char *etat, char *nom, size_t taille)
{
    char t[1024];
    if (lire_tout(chemin, t, sizeof t, sizeof t) == 0)
        return 0;
    char *g = strchr(t, '('), *d = strrchr(t, ')');
    if (!g || !d || d[1] != ' ')
        return 0;
    snprintf(nom, taille, "%.*s", (int)(d - g - 1), g + 1);
    champ[1] = strtoull(t, NULL, 10);
    *etat = d[2];
    int n = 3;
    char *p = d + 3;
    while (n < 52) {
        char *fin;
        unsigned long long v = strtoull(p, &fin, 10);
        if (fin == p)
            break;
        champ[++n] = v;
        p = fin;
    }
    return *p == '\n' ? n : 0;
}

/* La valeur de la ligne « nom: » de status (le premier nombre, en base
 * `base`) ; -1 sans elle. */
static long long ligne_de_status(const char *texte, const char *nom, int base)
{
    size_t k = strlen(nom);
    for (const char *p = texte; p && *p; p = strchr(p, '\n') ? strchr(p, '\n') + 1 : NULL)
        if (strncmp(p, nom, k) == 0 && p[k] == ':')
            return strtoll(p + k + 1, NULL, base);
    return -1;
}

static void memoire(void)
{
    long avant[7], apres[7];
    statm(avant); /* à blanc : les pages de la lecture elle-même */
    verifier(statm(avant) == 7 && avant[0] >= avant[1] && avant[1] >= avant[2] && avant[2] > 0 && avant[3] > 0 && avant[4] == 0
             && avant[6] == 0, "statm : sept nombres, taille >= resident >= partage > 0, du code");
    char *p = mmap(NULL, 64 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < 64; i++)
        p[i * 4096] = 1;
    statm(apres);
    long anonymes = (apres[1] - apres[2]) - (avant[1] - avant[2]);
    /* La taille (total_vm) est exacte partout. Le résident, non : de
     * Linux 6.2 à 6.15 (celui de la CI), statm lit des compteurs par
     * processeur de façon approchée, par défaut (jusqu'à 2 fois le nombre
     * de processeurs, ou 32, pages par processeur non encore versées) ; il
     * est exact depuis 6.16. Sur l'hôte, seulement « il grandit » ; chez
     * nous, exactement. */
    verifier(anonymes > 0 && apres[0] - avant[0] == 64, "64 pages anonymes touchees : la taille grandit d'autant, le resident aussi");
    if (chez_nous)
        verifier(anonymes == 64, "chez nous, le resident exactement de 64");
    munmap(p, 64 * 4096);
}

static void arborescence(void)
{
    struct stat r, p, s;
    stat("/", &r);
    stat("/proc", &p);
    lstat("/proc/self", &s);
    verifier(p.st_dev != r.st_dev && p.st_ino == 1 && S_ISDIR(p.st_mode) && (p.st_mode & 07777) == 0555,
             "/proc : un autre systeme, l'inode 1, 0555");
    verifier(S_ISLNK(s.st_mode) && s.st_uid == 0, "/proc/self : un lien, a root");
    stat("/proc/self/", &s);
    verifier(S_ISDIR(s.st_mode) && s.st_uid == getuid() && (s.st_mode & 07777) == 0555, "/proc/<pid> : a l'utilisateur, 0555");
    lstat("/proc/self/exe", &s);
    verifier(S_ISLNK(s.st_mode) && s.st_size == 0 && lstat("/proc/self", &s) == 0 && s.st_size == 0,
             "les liens de /proc annoncent une taille nulle");
    stat("/proc/sys", &s);
    stat("/proc/sys/vm", &p);
    verifier(s.st_nlink == 1 && p.st_nlink == 1, "les dossiers de /proc/sys : un seul lien");
    int fd = open("/proc", O_RDONLY);
    verifier(erreur(fsync(fd)) == EINVAL && syncfs(fd) == 0, "fsync d'un dossier de /proc : EINVAL ; syncfs : 0");
    close(fd);
    DIR *d = opendir("/proc");
    struct dirent *e;
    char moi[32];
    snprintf(moi, sizeof moi, "%d", getpid());
    int vu_self = 0, vu_fil = 0, vu_moi = 0, vu_sys = 0, vu_net = 0, vu_version = 0, vu_stat = 0, vu_uptime = 0;
    int vu_cpuinfo = 0;
    int autres = 0, numeros = 0;
    while ((e = readdir(d))) {
        numeros += e->d_name[0] >= '1' && e->d_name[0] <= '9';
        if (!strcmp(e->d_name, "self"))
            vu_self = e->d_type == DT_LNK;
        else if (!strcmp(e->d_name, "thread-self"))
            vu_fil = e->d_type == DT_LNK;
        else if (!strcmp(e->d_name, moi))
            vu_moi = e->d_type == DT_DIR;
        else if (!strcmp(e->d_name, "sys"))
            vu_sys = e->d_type == DT_DIR;
        else if (!strcmp(e->d_name, "net"))
            /* Un lien vers self/net chez Linux, un dossier chez nous (6g). */
            vu_net = e->d_type == DT_DIR || e->d_type == DT_LNK;
        else if (!strcmp(e->d_name, "version"))
            vu_version = e->d_type == DT_REG;
        else if (!strcmp(e->d_name, "stat"))
            vu_stat = e->d_type == DT_REG;
        else if (!strcmp(e->d_name, "uptime"))
            vu_uptime = e->d_type == DT_REG;
        else if (!strcmp(e->d_name, "cpuinfo"))
            vu_cpuinfo = e->d_type == DT_REG;
        else if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
            autres++;
    }
    closedir(d);
    verifier(vu_self && vu_fil && vu_moi && vu_sys && vu_net && vu_version && vu_stat && vu_uptime && vu_cpuinfo,
             "/proc contient self, thread-self, sys, net, stat, uptime, cpuinfo, version et le dossier du processus");
    /* Les liens de /proc : deux, un par sous-dossier fixe, et un par
     * processus (`proc_root_getattr`) ; sur l'hôte, bien plus de dossiers
     * fixes, et tous les processus de la machine. */
    stat("/proc", &p);
    verifier(p.st_nlink >= 3 + (nlink_t)numeros, "/proc : un lien de plus par processus");
    if (chez_nous)
        verifier(autres == 0, "chez nous, rien d'autre");
    /* L'ordre des listes : dans /proc et /proc/net, par la longueur du nom
     * puis ses octets (`proc_match`), self et thread-self après, puis les
     * processus ; dans le dossier d'un processus, celui du tableau de Linux
     * (`tgid_base_stuff`) ; dans /proc/sys, par les octets (`namecmp`). */
    verifier(DANS_L_ORDRE("/proc", "net", "sys", "stat", "uptime", "cpuinfo", "version", "self", "thread-self", moi)
             && DANS_L_ORDRE("/proc/net", "arp", "dev", "pnp", "tcp", "unix", "route")
             && DANS_L_ORDRE("/proc/self", "task", "fd", "fdinfo", "status", "comm", "stat", "statm", "maps", "exe")
             && DANS_L_ORDRE("/proc/sys", "fs", "kernel", "net", "vm")
             && DANS_L_ORDRE("/proc/sys/fs", "inotify", "pipe-max-size", "pipe-user-pages-hard", "pipe-user-pages-soft")
             && DANS_L_ORDRE("/proc/sys/vm", "mmap_min_addr", "overcommit_memory")
             && DANS_L_ORDRE("/proc/sys/net/ipv4", "ip_default_ttl", "ip_local_port_range", "ipfrag_time", "route",
                             "tcp_fin_timeout"),
             "/proc liste ses dossiers dans l'ordre de Linux");
    char cwd[256];
    char attendu[64];
    snprintf(attendu, sizeof attendu, "/proc/%d", getpid());
    verifier(chdir("/proc/self") == 0 && getcwd(cwd, sizeof cwd) && strcmp(cwd, attendu) == 0, "cd /proc/self : getcwd /proc/<pid>");
    verifier(chdir("..") == 0 && getcwd(cwd, sizeof cwd) && strcmp(cwd, "/proc") == 0, "cd .. : /proc");
    verifier(chdir("..") == 0 && getcwd(cwd, sizeof cwd) && strcmp(cwd, "/") == 0, "cd .. : /");
    verifier(access("/proc/self/maps", W_OK) == -1 && errno == EACCES && access("/proc/self/exe", X_OK) == 0,
             "access : maps non inscriptible, exe executable");
}

static void modifications(void)
{
    char fichier[64];
    snprintf(fichier, sizeof fichier, "/tmp/proc.%d.m", getpid());
    close(open(fichier, O_RDWR | O_CREAT, 0644));
    const char *maps = "/proc/self/maps";
    verifier(erreur(open(maps, O_WRONLY)) == EACCES, "open en ecriture : EACCES");
    verifier(erreur(open(maps, O_RDONLY | O_TRUNC)) == EACCES, "open avec O_TRUNC : EACCES (il demande d'ecrire)");
    verifier(erreur(open(maps, O_CREAT | O_EXCL | O_RDONLY, 0644)) == EEXIST, "O_CREAT|O_EXCL : EEXIST");
    verifier(erreur(open("/proc", O_RDONLY | O_CREAT, 0644)) == EISDIR && erreur(open("/proc", O_RDONLY | O_TRUNC)) == EISDIR,
             "un dossier avec O_CREAT ou O_TRUNC : EISDIR");
    verifier(erreur(open(maps, O_ACCMODE)) == EACCES && erreur(open("/proc", O_ACCMODE)) == EISDIR,
             "O_ACCMODE, a 3, demande aussi d'ecrire : EACCES, un dossier EISDIR");
    verifier(erreur(open(maps, O_RDONLY | O_DIRECT)) == EINVAL && erreur(open("/proc", O_RDONLY | O_DIRECT)) == EINVAL,
             "O_DIRECT dans /proc : EINVAL");
    /* fd/ s'ecrit pour son processus, puis l'operation manque ; fdinfo/ suit ses droits (0555). */
    verifier(erreur(unlink("/proc/self/fd/1")) == EPERM && erreur(rmdir("/proc/self/fd/1")) == ENOTDIR,
             "effacer dans fd/ : EPERM, et par rmdir ENOTDIR");
    verifier(getuid() == 0 || (erreur(unlink("/proc/self/fdinfo/1")) == EACCES && erreur(rmdir("/proc/self/fdinfo/1")) == EACCES),
             "effacer dans fdinfo/ : EACCES");
    verifier(erreur(open("/proc/self/x/", O_RDONLY | O_CREAT, 0644)) == EISDIR, "O_CREAT et une barre finale : EISDIR");
    int fd = open("/proc/self/exe", O_PATH | O_NOFOLLOW);
    verifier(erreur(open("/proc/self/exe", O_RDONLY | O_NOFOLLOW)) == ELOOP && erreur(open("/proc/self", O_RDONLY | O_NOFOLLOW)) == ELOOP
             && fd >= 0, "un lien avec O_NOFOLLOW : ELOOP (avec O_PATH : ouvert)");
    close(fd);
    verifier(erreur(mkdir("/proc/x", 0755)) == ENOENT && erreur(symlink("a", "/proc/self/x")) == ENOENT,
             "mkdir, symlink dans /proc : ENOENT");
    verifier(erreur(mkdir("/proc/self", 0755)) == EEXIST, "mkdir d'un nom qui existe : EEXIST");
    verifier(erreur(rename(fichier, "/proc/x")) == EXDEV && erreur(rename(maps, "/tmp/x")) == EXDEV,
             "rename d'un systeme a l'autre : EXDEV");
    verifier(erreur(link(fichier, "/proc/x")) == ENOENT && erreur(link(maps, "/tmp/x")) == EXDEV,
             "link vers /proc : ENOENT ; depuis /proc : EXDEV");
    verifier(erreur(rename(maps, "/proc/self/x")) == ENOENT, "rename dans /proc : ENOENT");
    verifier(erreur(unlink(maps)) == EPERM && erreur(unlink("/proc/self/absent")) == ENOENT, "unlink : EPERM, ENOENT");
    verifier(erreur(unlink("/proc/self/maps/")) == ENOTDIR && erreur(unlink("/proc/sys/")) == EISDIR && erreur(unlink("/proc/")) == EISDIR,
             "unlink avec une barre finale : ENOTDIR (un fichier), EISDIR (un dossier, le point de montage)");
    verifier(erreur(rename("/proc/self/maps/", "/proc/self/statm")) == ENOTDIR && erreur(rename(fichier, "/proc/")) == ENOTDIR,
             "rename avec une barre finale : ENOTDIR");
    char absent[64];
    snprintf(absent, sizeof absent, "/tmp/proc.%d.absent", getpid());
    verifier(erreur(rename(absent, "/proc")) == ENOENT, "rename d'un absent sur le point de montage : ENOENT");
    int r2 = erreur(syscall(SYS_renameat2, AT_FDCWD, fichier, AT_FDCWD, "/proc", RENAME_NOREPLACE));
    int r3 = erreur(syscall(SYS_renameat2, AT_FDCWD, maps, AT_FDCWD, "/proc/self/statm", RENAME_NOREPLACE));
    int r4 = erreur(syscall(SYS_renameat2, AT_FDCWD, maps, AT_FDCWD, "/proc/.", RENAME_NOREPLACE));
    int r5 = erreur(syscall(SYS_renameat2, AT_FDCWD, "/proc", AT_FDCWD, absent, RENAME_EXCHANGE));
    verifier(r2 == EEXIST && r3 == EEXIST && r4 == EEXIST && r5 == ENOENT,
             "renameat2 : NOREPLACE sur ce qui existe, EEXIST ; EXCHANGE avec un absent, ENOENT");
    verifier(rename(maps, maps) == 0, "rename de maps sur lui-meme : 0");
    verifier(erreur(truncate("/proc/self", 0)) == EISDIR && erreur(truncate("/proc", 0)) == EISDIR, "truncate d'un dossier : EISDIR");
    verifier(erreur(rmdir("/proc/sys")) == EACCES, "rmdir de /proc/sys : EACCES");
    verifier(erreur(chmod(maps, 0400)) == EPERM, "chmod : EPERM");
    struct stat avant_chown, apres_chown;
    stat(maps, &avant_chown);
    usleep(100000);
    verifier(chown(maps, getuid(), getgid()) == 0 && chown(maps, -1, -1) == 0 && erreur(chown(maps, 0, 0)) == EPERM,
             "chown : sans changement 0, vers root EPERM");
    /* Même sans rien changer, `chown_common` pose ATTR_CTIME : l'inode prend ctime à l'heure de l'appel
     * (`setattr_copy`), ni atime ni mtime. Un ctime qui change, pas un écart d'au moins 50 ms : l'heure
     * de la machine peut sauter pendant les 100 ms d'attente (celle de WSL se règle par à-coups), et
     * le ctime que pose l'appel n'en est pas moins le sien. */
    verifier(stat(maps, &apres_chown) == 0 && !meme_date(apres_chown.st_ctim, avant_chown.st_ctim)
             && meme_date(apres_chown.st_mtim, avant_chown.st_mtim),
             "chown permis : son ctime suit, pas mtime");
    struct timeval tv[2] = { { 1, 0 }, { 1, 0 } };
    verifier(utimes(maps, NULL) == 0 && utimes(maps, tv) == 0, "utimes par le proprietaire : 0");
    /* Les dates vont à son inode (`proc_setattr`, `setattr_copy`), qui les garde tant
     * qu'il est en mémoire ; ctime, à l'heure de l'appel. */
    struct stat apres;
    verifier(stat(maps, &apres) == 0 && apres.st_atime == 1 && apres.st_mtime == 1 && apres.st_ctime > 1,
             "utimes : les dates vont a son inode, qui les garde");
    /* Le dossier du processus est immuable (S_IMMUTABLE) : même vers son
     * propriétaire, chown rend EPERM, et ses dates ne changent pas. */
    verifier(erreur(chown("/proc/self/", getuid(), -1)) == EPERM && erreur(chown("/proc/self/", -1, getgid())) == EPERM
             && chown("/proc/self/", -1, -1) == 0, "chown de /proc/<pid> vers lui-meme : EPERM (immuable) ; -1, -1 : 0");
    verifier(erreur(utimes("/proc/self/", NULL)) == EPERM && erreur(utimes("/proc/self/", tv)) == EPERM,
             "utimes de /proc/<pid> : EPERM");
    verifier(erreur(truncate(maps, 0)) == EACCES, "truncate : EACCES");
    if (chez_nous)
        verifier(erreur(chmod("/proc/sys/vm/overcommit_memory", 0600)) == EPERM, "chmod d'un reglage, chez nous : EPERM");
    unlink(fichier);
}

/* Le nombre de processeurs d'une liste de Linux (« 0-3,5 »). */
static int compter(const char *liste)
{
    int n = 0, a, b;
    const char *p = liste;
    while (*p && *p != '\n') {
        int lu = 0;
        if (sscanf(p, "%d-%d%n", &a, &b, &lu) == 2)
            n += b - a + 1;
        else if (sscanf(p, "%d%n", &a, &lu) == 1)
            n += 1;
        else
            return -1;
        p += lu;
        if (*p == ',')
            p++;
    }
    return n;
}

static void sys(void)
{
    char online[64] = { 0 }, possible[64] = { 0 }, present[64] = { 0 }, thp[128] = { 0 };
    lire_tout("/sys/devices/system/cpu/online", online, sizeof online, sizeof online);
    lire_tout("/sys/devices/system/cpu/possible", possible, sizeof possible, sizeof possible);
    lire_tout("/sys/devices/system/cpu/present", present, sizeof present, sizeof present);
    /* L'ordre de kernfs : par une empreinte du nom (`kernfs_name_hash`). */
    verifier(DANS_L_ORDRE("/sys", "kernel", "devices") && DANS_L_ORDRE("/sys/devices/system/cpu", "possible", "present", "online"),
             "/sys liste ses dossiers dans l'ordre de Linux");
    cpu_set_t c;
    sched_getaffinity(0, sizeof c, &c);
    verifier(compter(online) >= CPU_COUNT(&c) && compter(online) == get_nprocs() && compter(possible) == get_nprocs_conf()
             && compter(present) >= 1, "cpu/online, possible, present : des listes de Linux, celles de get_nprocs et get_nprocs_conf");
    if (chez_nous)
        verifier(!strcmp(online, "0\n") && !strcmp(possible, "0\n") && !strcmp(present, "0\n") && get_nprocs() == 1
                 && get_nprocs_conf() == 1, "chez nous : le processeur 0 seul");
    lire_tout("/sys/kernel/mm/transparent_hugepage/enabled", thp, sizeof thp, sizeof thp);
    const char *ouvre = strchr(thp, '['), *ferme = strchr(thp, ']');
    verifier(ouvre && ferme > ouvre && strchr(ouvre + 1, '[') == NULL, "transparent_hugepage/enabled : un choix entre crochets");
    if (chez_nous)
        verifier(!strcmp(thp, "always madvise [never]\n"), "chez nous : always madvise [never]");
    struct stat s, r, p;
    stat("/sys/devices/system/cpu/online", &s);
    verifier(s.st_size == 4096 && s.st_blksize == 4096 && (s.st_mode & 07777) == 0444 && s.st_uid == 0,
             "fstat de cpu/online : une page, blocs de 4096, 0444, a root");
    stat("/sys/kernel/mm/transparent_hugepage/enabled", &s);
    verifier((s.st_mode & 07777) == 0644, "transparent_hugepage/enabled : 0644");
    stat("/sys/devices/system/cpu", &s);
    stat("/", &r);
    stat("/proc", &p);
    verifier(S_ISDIR(s.st_mode) && (s.st_mode & 07777) == 0755 && s.st_dev != r.st_dev && s.st_dev != p.st_dev,
             "/sys/devices/system/cpu : 0755, un systeme a lui");
    /* Un attribut se lit comme un seq_file, et se déplace comme un fichier
     * d'une page. */
    char un[64] = { 0 }, morceaux_[64] = { 0 };
    lire_tout("/sys/devices/system/cpu/online", morceaux_, sizeof morceaux_, 1);
    lire_tout("/sys/devices/system/cpu/online", un, sizeof un, sizeof un);
    verifier(!strcmp(un, morceaux_), "lu octet par octet : la meme valeur");
    int fd = open("/sys/devices/system/cpu/online", O_RDONLY);
    char x;
    verifier(pread(fd, &x, 1, 1) == 1 && x == un[1], "pread a la position 1");
    verifier(lseek(fd, 0, SEEK_END) == 4096 && lseek(fd, 0, SEEK_DATA) == 0 && lseek(fd, 0, SEEK_HOLE) == 4096
             && erreur(lseek(fd, 5000, SEEK_DATA)) == ENXIO, "lseek : SEEK_END 4096, SEEK_DATA 0, SEEK_HOLE 4096, au-dela ENXIO");
    verifier(erreur(lseek(fd, -5, SEEK_DATA)) == ENXIO && erreur(lseek(fd, -5, SEEK_HOLE)) == ENXIO,
             "SEEK_DATA et SEEK_HOLE a -5 : ENXIO (compare sans signe)");
    int reste = 7;
    verifier(lseek(fd, 3, SEEK_SET) == 3 && ioctl(fd, FIONREAD, &reste) == 0 && reste == 4093 && fsync(fd) == 0,
             "FIONREAD a la position 3 : 4093 ; fsync : 0 (sysfs en a un)");
    int ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN };
    verifier(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0, "epoll d'un attribut : accepte");
    close(ep);
    close(fd);
    fd = open("/sys/devices", O_RDONLY);
    verifier(erreur(fsync(fd)) == EINVAL, "fsync d'un dossier de /sys : EINVAL");
    close(fd);
    verifier(erreur(symlink("x", "/sys/x/")) == ENOENT, "symlink vers un nom de /sys avec une barre finale : ENOENT");
    if (chez_nous)
        verifier(erreur(access("/sys/devices/system/node/node1", R_OK)) == ENOENT
                 && erreur(open("/sys/kernel/mm/transparent_hugepage/enabled", O_WRONLY)) == EACCES
                 && erreur(mkdir("/sys/x", 0755)) == EACCES, "chez nous : pas de NUMA, rien a ecrire (EACCES)");
}

/* Les fils dans /proc (6e), mesurés sous Linux 6.18 : comm (le nom, un
 * saut de ligne), task/<tid>/comm pour chaque fil, /proc/thread-self ;
 * écrire comm renomme le fil (15 octets au plus, tout compte comme écrit) ;
 * pthread_setname_np et pthread_getname_np pour un autre fil passent par
 * task/<tid>/comm. */
static pthread_mutex_t verrou = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
static int fini;
static volatile pid_t tid_autre;

static void *fil_qui_attend(void *a)
{
    tid_autre = syscall(SYS_gettid);
    pthread_mutex_lock(&verrou);
    while (!fini)
        pthread_cond_wait(&condition, &verrou);
    pthread_mutex_unlock(&verrou);
    return a;
}

/* Le nombre d'entrées d'un dossier, sans « . » ni « .. ». */
static int entrees(const char *chemin)
{
    DIR *d = opendir(chemin);
    struct dirent *e;
    int n = 0;
    if (d == NULL)
        return -1;
    while ((e = readdir(d)) != NULL)
        n += strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0;
    closedir(d);
    return n;
}

static int dans_task(pid_t tid)
{
    char chemin[64];
    snprintf(chemin, sizeof chemin, "/proc/self/task/%d", tid);
    return access(chemin, F_OK) == 0;
}

static void fils(void)
{
    char t[256], chemin[64], attendu[64], nom[16];
    pid_t pid = getpid(), tid = syscall(SYS_gettid);
    lire_tout("/proc/self/comm", t, sizeof t, 1024);
    verifier(strcmp(t, "proc\n") == 0, "comm : le nom du programme, et un saut de ligne");
    snprintf(chemin, sizeof chemin, "/proc/self/task/%d/comm", tid);
    lire_tout(chemin, t, sizeof t, 1024);
    verifier(strcmp(t, "proc\n") == 0, "task/<tid>/comm du fil principal");
    ssize_t n = readlink("/proc/thread-self", t, sizeof t - 1);
    t[n < 0 ? 0 : n] = 0;
    snprintf(attendu, sizeof attendu, "%d/task/%d", pid, tid);
    verifier(strcmp(t, attendu) == 0, "/proc/thread-self : <pid>/task/<tid>");
    int fd = open("/proc/self/comm", O_WRONLY);
    verifier(fd >= 0 && write(fd, "nouveau", 7) == 7, "ecrire comm");
    verifier(prctl(PR_GET_NAME, nom) == 0 && strcmp(nom, "nouveau") == 0, "comm ecrit : le nom du fil (PR_GET_NAME)");
    verifier(write(fd, "0123456789abcdefghij", 20) == 20, "ecrire 20 octets dans comm : 20");
    lire_tout("/proc/self/comm", t, sizeof t, 1024);
    verifier(strcmp(t, "0123456789abcde\n") == 0, "comm : les 15 premiers seulement");
    verifier(write(fd, "proc", 4) == 4, "comm remis");
    close(fd);
    pthread_t f;
    verifier(pthread_create(&f, NULL, fil_qui_attend, NULL) == 0, "un fil (pthread_create)");
    while (tid_autre == 0)
        sched_yield();
    verifier(dans_task(tid_autre), "task/<tid> du nouveau fil");
    struct rlimit sienne, notre;
    verifier(prlimit(tid_autre, RLIMIT_STACK, NULL, &sienne) == 0 && getrlimit(RLIMIT_STACK, &notre) == 0
             && sienne.rlim_cur == notre.rlim_cur && sienne.rlim_max == notre.rlim_max,
             "prlimit64 par le numero d'un fil : les limites de son processus");
    {
        /* Le stat d'un fil : le sien (exit_signal -1, créé par clone :
         * PF_FORKNOEXEC, ses fautes de page parmi celles du processus). */
        unsigned long long c[53] = { 0 }, p[53] = { 0 };
        char etat, n2[32];
        snprintf(chemin, sizeof chemin, "/proc/self/task/%d/stat", tid_autre);
        int ok = champs_de_stat(chemin, c, &etat, n2, sizeof n2) == 52;
        ok &= champs_de_stat("/proc/self/stat", p, &etat, n2, sizeof n2) == 52;
        snprintf(chemin, sizeof chemin, "/proc/self/task/%d", tid_autre);
        verifier(ok && c[1] == (unsigned long long)tid_autre && (long long)c[38] == -1 && (c[9] & 0x40) && c[10] <= p[10]
                 && c[20] == 2 && DANS_L_ORDRE(chemin, "status", "comm", "stat"),
                 "task/<tid>/stat d'un fil : le sien");
    }
    verifier(entrees("/proc/self/task") == 2, "task : deux fils");
    verifier(pthread_setname_np(f, "autre") == 0 && pthread_getname_np(f, nom, sizeof nom) == 0 && strcmp(nom, "autre") == 0,
             "nommer un autre fil (task/<tid>/comm)");
    verifier(prctl(PR_GET_NAME, nom) == 0 && strcmp(nom, "proc") == 0, "le nom du fil principal n'a pas change");
    /* /proc/<tid> d'un fil qui n'est pas le principal (6f) : résolu, sans
     * être listé dans /proc ; son comm est celui du fil. */
    struct stat st;
    snprintf(chemin, sizeof chemin, "/proc/%d", tid_autre);
    int resolu = stat(chemin, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == getuid();
    snprintf(chemin, sizeof chemin, "/proc/%d/comm", tid_autre);
    lire_tout(chemin, t, sizeof t, 1024);
    DIR *racine = opendir("/proc");
    struct dirent *e;
    int liste = 0;
    while (racine && (e = readdir(racine)) != NULL)
        liste |= atoi(e->d_name) == tid_autre;
    if (racine)
        closedir(racine);
    verifier(resolu && strcmp(t, "autre\n") == 0 && !liste, "/proc/<tid> d'un autre fil : resolu (son comm), sans etre liste");
    /* Le dossier d'un fil est immuable comme celui du processus
     * (`proc_task_instantiate`) ; task/ suit ses droits (0555). */
    snprintf(chemin, sizeof chemin, "/proc/self/task/%d", tid_autre);
    verifier(erreur(utimensat(AT_FDCWD, chemin, NULL, 0)) == EPERM && erreur(chown(chemin, getuid(), getgid())) == EPERM
                 && erreur(rmdir(chemin)) == EACCES,
             "task/<tid> : immuable (utimensat, chown : EPERM) ; rmdir : EACCES");
    pthread_mutex_lock(&verrou);
    fini = 1;
    pthread_cond_signal(&condition);
    pthread_mutex_unlock(&verrou);
    verifier(pthread_join(f, NULL) == 0, "pthread_join");
    /* Le fil efface son numéro (ce qu'attend pthread_join) un peu avant de
     * disparaître tout à fait. */
    int parti = 0;
    for (int i = 0; i < 1000 && !parti; i++) {
        parti = !dans_task(tid_autre);
        if (!parti)
            sched_yield();
    }
    verifier(parti && entrees("/proc/self/task") == 1, "task/<tid> retire a la fin du fil");
}

/* /proc/cpuinfo : Bun le lit pour os.cpus() (« model name », « cpu MHz »).
 * Chaque bloc est confronté à CPUID, que le programme exécute lui-même sur
 * le processeur du bloc (sched_setaffinity ; chez nous, un seul processeur
 * et pas encore sched_setaffinity, 6j : CPUID est le sien) ; sous les
 * processeurs que QEMU imite pour nos machines, aux lignes mesurées sous
 * Linux 6.18.33 (le Linux de référence en -cpu Nehalem, EPYC et max, quatre
 * processeurs) ; chez nous sans ce qui dit ce que fait Linux et pas notre
 * noyau : pti (la séparation des tables du noyau, 6n), ospke (PKE n'est pas
 * dans CR4), mpx (pas dans XCR0). « ht » et « cmp_legacy » suivent CPUID
 * (QEMU ne les met qu'avec plusieurs processeurs). */
static const struct modele_qemu {
    const char *nom, *drapeaux, *defauts;
    unsigned cache, tlb, microcode, niveau;
} modeles_qemu[] = {
    { "Intel Core i7 9xx (Nehalem Class Core i7)",
      "fpu de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx lm "
      "constant_tsc rep_good nopl xtopology cpuid pni ssse3 cx16 sse4_1 sse4_2 popcnt hypervisor lahf_lm pti",
      "cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs itlb_multihit bhi spectre_v2_user its",
      16384, 0, 0x1, 11 },
    { "AMD EPYC Processor",
      "fpu de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext "
      "pdpe1gb rdtscp lm rep_good nopl xtopology cpuid extd_apicid pni pclmulqdq monitor ssse3 fma cx16 sse4_1 sse4_2 "
      "movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm cmp_legacy svm cr8_legacy abm sse4a 3dnowprefetch ssbd "
      "vmmcall fsgsbase bmi1 avx2 smep bmi2 rdseed adx smap clflushopt sha_ni xsaveopt xgetbv1 arat npt",
      "fxsave_leak sysret_ss_attrs null_seg spectre_v1 spectre_v2 spec_store_bypass retbleed smt_rsb srso div0 "
      "spectre_v2_user",
      512, 1024, 0x1000065, 13 },
    { "QEMU TCG CPU version 2.5+",
      "fpu de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush acpi mmx fxsr sse sse2 ss ht syscall "
      "nx mmxext pdpe1gb rdtscp lm 3dnowext 3dnow nopl xtopology cpuid pni pclmulqdq monitor ssse3 fma cx16 sse4_1 "
      "sse4_2 movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm cmp_legacy svm cr8_legacy abm sse4a "
      "3dnowprefetch vmmcall fsgsbase bmi1 avx2 smep bmi2 erms mpx rdseed adx smap clflushopt clwb sha_ni xsaveopt "
      "xgetbv1 xsaveerptr wbnoinvd arat npt vgif umip pku ospke vaes rdpid fsrm",
      "sysret_ss_attrs null_seg spectre_v1 spectre_v2 spec_store_bypass spectre_v2_user",
      512, 1024, 0x1000065, 13 },
};

/* Les clés d'un bloc, dans l'ordre et la mise en page de `show_cpuinfo`
 * (arch/x86/kernel/cpu/proc.c), et celles qui peuvent manquer. */
static const char *const cles_cpuinfo[] = {
    "processor\t: ", "vendor_id\t: ", "cpu family\t: ", "model\t\t: ", "model name\t: ", "stepping\t: ",
    "microcode\t: ", "cpu MHz\t\t: ", "cache size\t: ", "physical id\t: ", "siblings\t: ", "core id\t\t: ",
    "cpu cores\t: ", "apicid\t\t: ", "initial apicid\t: ", "fpu\t\t: ", "fpu_exception\t: ", "cpuid level\t: ",
    "wp\t\t: ", "flags\t\t:", "vmx flags\t:", "bugs\t\t:", "bogomips\t: ", "TLB size\t: ", "clflush size\t: ",
    "cache_alignment\t: ", "address sizes\t: ", "power management:",
};
enum { PROCESSOR, VENDOR, FAMILLE, MODELE, NOM, PAS, MICROCODE, MHZ, CACHE, PAQUET, FRERES, COEUR, COEURS, APIC,
       APIC_INITIAL, FPU, FPU_EXCEPTION, NIVEAU, WP, DRAPEAUX, VMX, DEFAUTS, BOGOMIPS, TLB, CLFLUSH, ALIGNEMENT,
       ADRESSES, PUISSANCE, CLES };
static const char optionnelle[CLES] = { [MICROCODE] = 1, [MHZ] = 1, [CACHE] = 1, [VMX] = 1, [TLB] = 1 };

/* Découpe un bloc (ses lignes, terminées par des zéros) : chaque ligne doit
 * commencer par la clé suivante dans l'ordre (les facultatives sautées) ;
 * `valeur[k]` pointe après la clé, NULL si elle manque. */
static int decouper_bloc(char *b, const char *valeur[CLES])
{
    memset(valeur, 0, CLES * sizeof *valeur);
    size_t k = 0;
    for (char *l = b; l != NULL && *l != 0;) {
        char *fin = strchr(l, '\n');
        if (fin != NULL)
            *fin = 0;
        while (k < CLES && strncmp(l, cles_cpuinfo[k], strlen(cles_cpuinfo[k])) != 0) {
            if (!optionnelle[k])
                return 0;
            k++;
        }
        if (k == CLES)
            return 0;
        valeur[k] = l + strlen(cles_cpuinfo[k]);
        k++;
        l = fin != NULL ? fin + 1 : NULL;
    }
    for (; k < CLES; k++)
        if (!optionnelle[k])
            return 0;
    return 1;
}

/* Une liste de noms (« flags », « bugs ») contient-elle `nom` ? */
static int dans_la_liste(const char *liste, const char *nom)
{
    size_t n = strlen(nom);
    for (const char *p = liste; (p = strstr(p, nom)) != NULL; p += n)
        if ((p == liste || p[-1] == ' ') && (p[n] == 0 || p[n] == ' '))
            return 1;
    return 0;
}

/* `attendu` sans les noms de `otes` (séparés par des blancs), comparé à
 * `vu` (qui commence par un blanc, comme la ligne de Linux). */
static int meme_liste(const char *vu, const char *attendu, const char *otes)
{
    char t[1024] = "", nom[64];
    for (const char *p = attendu; sscanf(p, "%63s", nom) == 1; p = strchr(p, ' ') ? strchr(p, ' ') + 1 : p + strlen(p)) {
        if (!dans_la_liste(otes, nom)) {
            strcat(t, " ");
            strcat(t, nom);
        }
        if (strchr(p, ' ') == NULL)
            break;
    }
    return strcmp(vu, t) == 0;
}

static void cpuid_de(unsigned feuille, unsigned sous, unsigned r[4])
{
    __cpuid_count(feuille, sous, r[0], r[1], r[2], r[3]);
}

/* Les drapeaux de base, que Linux montre tels que CPUID les dit (aucune
 * règle de Linux ne les touche sur un processeur de 64 bits récent). */
static const struct { const char *nom; unsigned feuille, registre, bit; } drapeaux_de_base[] = {
    { "fpu", 1, 3, 0 }, { "tsc", 1, 3, 4 }, { "msr", 1, 3, 5 }, { "pae", 1, 3, 6 }, { "cx8", 1, 3, 8 },
    { "cmov", 1, 3, 15 }, { "mmx", 1, 3, 23 }, { "fxsr", 1, 3, 24 }, { "sse", 1, 3, 25 }, { "sse2", 1, 3, 26 },
    { "ht", 1, 3, 28 }, { "pni", 1, 2, 0 }, { "ssse3", 1, 2, 9 }, { "cx16", 1, 2, 13 }, { "sse4_1", 1, 2, 19 },
    { "sse4_2", 1, 2, 20 }, { "popcnt", 1, 2, 23 }, { "hypervisor", 1, 2, 31 }, { "syscall", 0x80000001, 3, 11 },
    { "nx", 0x80000001, 3, 20 }, { "lm", 0x80000001, 3, 29 },
};

static char cpuinfo_entier[65536], cpuinfo_morceaux[65536];

static void cpuinfo(void)
{
    struct stat p;
    verifier(stat("/proc/cpuinfo", &p) == 0 && p.st_mode == (S_IFREG | 0444) && p.st_size == 0 && p.st_uid == 0,
             "/proc/cpuinfo : fichier 0444 de root, taille 0");
    size_t n = lire_tout("/proc/cpuinfo", cpuinfo_entier, sizeof cpuinfo_entier, sizeof cpuinfo_entier);
    size_t m = lire_tout("/proc/cpuinfo", cpuinfo_morceaux, sizeof cpuinfo_morceaux, 100);
    verifier(n > 0 && n < sizeof cpuinfo_entier - 1 && m == n && memcmp(cpuinfo_entier, cpuinfo_morceaux, n) == 0,
             "/proc/cpuinfo : lu en entier ou par morceaux de 100 octets, le meme texte");
    cpuinfo_entier[n] = 0;
    long en_ligne = sysconf(_SC_NPROCESSORS_ONLN);
    cpu_set_t avant;
    sched_getaffinity(0, sizeof avant, &avant);
    /* Les blocs, séparés par une ligne vide. */
    char *blocs[256];
    int nb = 0, forme = 1, cpuid_ok = 1, base_ok = 1, nombres_ok = 1, modele_ok = 1, vu_modele = 0;
    for (char *b = cpuinfo_entier; *b != 0 && nb < 256;) {
        char *fin = strstr(b, "\n\n");
        if (fin == NULL) {
            forme = 0;
            break;
        }
        fin[1] = 0;
        blocs[nb++] = b;
        b = fin + 2;
    }
    static const char *valeurs[256][CLES];
    for (int i = 0; i < nb; i++) {
        if (!decouper_bloc(blocs[i], valeurs[i]) || atoi(valeurs[i][PROCESSOR]) != i) {
            forme = 0;
            printf("[linux] proc : /proc/cpuinfo, bloc %d mal forme : %.200s\n", i, blocs[i]);
            break;
        }
        const char **v = valeurs[i];
        unsigned mhz, mhz_f, bogo, bogo_f;
        int f1 = sscanf(v[BOGOMIPS], "%u.%2u", &bogo, &bogo_f) == 2 && strlen(strchr(v[BOGOMIPS], '.')) == 3;
        int f2 = v[MHZ] == NULL || (sscanf(v[MHZ], "%u.%3u", &mhz, &mhz_f) == 2 && strlen(strchr(v[MHZ], '.')) == 4);
        if (!f1 || !f2 || strcmp(v[FPU], "yes") || strcmp(v[FPU_EXCEPTION], "yes") || strcmp(v[WP], "yes")
            || (v[DRAPEAUX][0] != 0 && v[DRAPEAUX][0] != ' ') || (v[DEFAUTS][0] != 0 && v[DEFAUTS][0] != ' '))
            forme = 0;
        /* Chez nous, la même mesure du TSC pour les deux (khz / 1000 et
         * khz / 500). */
        if (chez_nous && f1 && f2 && v[MHZ] != NULL) {
            long long a = (long long)bogo * 100 + bogo_f, b = (long long)mhz * 1000 + mhz_f;
            if (a * 5 < b - 5 || a * 5 > b + 5)
                nombres_ok = 0;
        }
        /* CPUID, sur le processeur du bloc. */
        cpu_set_t un;
        CPU_ZERO(&un);
        CPU_SET(i, &un);
        if (sched_setaffinity(0, sizeof un, &un) != 0 && !(chez_nous && errno == ENOSYS && en_ligne == 1)) {
            cpuid_ok = 0;
            continue;
        }
        unsigned r[4], r1[4], e[4];
        cpuid_de(0, 0, r);
        char fabricant[13];
        memcpy(fabricant, &r[1], 4);
        memcpy(fabricant + 4, &r[3], 4);
        memcpy(fabricant + 8, &r[2], 4);
        fabricant[12] = 0;
        unsigned niveau = r[0];
        cpuid_de(1, 0, r1);
        unsigned base = r1[0] >> 8 & 0xF, famille = base + (base == 0xF ? r1[0] >> 20 & 0xFF : 0);
        unsigned modele = (r1[0] >> 4 & 0xF) + (famille >= 6 ? (r1[0] >> 16 & 0xF) << 4 : 0);
        cpuid_de(0x80000000, 0, e);
        unsigned etendu = (e[0] & 0xFFFF0000) == 0x80000000 ? e[0] : 0;
        char nom[49] = "";
        if (etendu >= 0x80000004) {
            for (unsigned f = 0; f < 3; f++)
                cpuid_de(0x80000002 + f, 0, (unsigned *)(nom + 16 * f));
            nom[48] = 0;
            char *d = nom;
            while (*d == ' ')
                d++;
            memmove(nom, d, strlen(d) + 1);
            for (size_t k = strlen(nom); k > 0 && (nom[k - 1] == ' ' || nom[k - 1] == '\t'); k--)
                nom[k - 1] = 0;
        }
        unsigned clflush = (r1[1] >> 8 & 0xFF) * 8, physiques = 36, virtuels = 48;
        if (etendu >= 0x80000008) {
            cpuid_de(0x80000008, 0, e);
            physiques = e[0] & 0xFF;
            virtuels = e[0] >> 8 & 0xFF;
        }
        unsigned ap[3] = { r1[1] >> 24, r1[1] >> 24, r1[1] >> 24 };
        if (niveau >= 0xB) {
            cpuid_de(0xB, 0, e);
            if (e[1] & 0xFFFF)
                ap[1] = e[3];
        }
        if (etendu >= 0x8000001E) {
            cpuid_de(0x8000001E, 0, e);
            ap[2] = e[0];
        }
        unsigned vu_phys, vu_virt, vu_apic = atoi(v[APIC_INITIAL]);
        int adresses = sscanf(v[ADRESSES], "%u bits physical, %u bits virtual", &vu_phys, &vu_virt) == 2;
        if (strcmp(v[VENDOR], fabricant) || (unsigned)atoi(v[FAMILLE]) != famille || (unsigned)atoi(v[MODELE]) != modele
            || (unsigned)atoi(v[PAS]) != (r1[0] & 0xF) || (nom[0] && strcmp(v[NOM], nom))
            || (unsigned)atoi(v[NIVEAU]) != niveau || !adresses || vu_virt != virtuels || vu_phys > physiques
            || (r1[3] & 1 << 19 && clflush && (unsigned)atoi(v[CLFLUSH]) != clflush)
            || (atoi(v[ALIGNEMENT]) != atoi(v[CLFLUSH]) && atoi(v[ALIGNEMENT]) != 2 * atoi(v[CLFLUSH]))
            || (vu_apic != ap[0] && vu_apic != ap[1] && vu_apic != ap[2]) || atoi(v[APIC]) != (int)vu_apic) {
            cpuid_ok = 0;
            printf("[linux] proc : /proc/cpuinfo, bloc %d : %s %u %u %u \"%s\" niveau %u, adresses %u/%u, apic %u\n", i,
                   fabricant, famille, modele, r1[0] & 0xF, nom, niveau, physiques, virtuels, ap[0]);
        }
        for (size_t k = 0; k < sizeof drapeaux_de_base / sizeof *drapeaux_de_base; k++) {
            cpuid_de(drapeaux_de_base[k].feuille, 0, e);
            int a = (e[drapeaux_de_base[k].registre] >> drapeaux_de_base[k].bit & 1) != 0;
            if (dans_la_liste(v[DRAPEAUX], drapeaux_de_base[k].nom) != a) {
                base_ok = 0;
                printf("[linux] proc : /proc/cpuinfo, bloc %d : %s\n", i, drapeaux_de_base[k].nom);
            }
        }
        /* Un processeur de QEMU que nous connaissons. */
        for (size_t k = 0; k < sizeof modeles_qemu / sizeof *modeles_qemu; k++) {
            const struct modele_qemu *q = &modeles_qemu[k];
            if (strcmp(v[NOM], q->nom) != 0)
                continue;
            vu_modele = 1;
            char otes[128] = "";
            if (chez_nous)
                strcpy(otes, "pti ospke mpx");
            if (!(r1[3] & 1 << 28))
                strcat(otes, " ht");
            cpuid_de(0x80000001, 0, e);
            if (!(e[2] & 1 << 1))
                strcat(otes, " cmp_legacy");
            char cache[32], tlb[32];
            snprintf(cache, sizeof cache, "%u KB", q->cache);
            snprintf(tlb, sizeof tlb, "%u 4K pages", q->tlb);
            if (!meme_liste(v[DRAPEAUX], q->drapeaux, otes) || !meme_liste(v[DEFAUTS], q->defauts, "")
                || v[CACHE] == NULL || strcmp(v[CACHE], cache) || (q->tlb ? v[TLB] == NULL || strcmp(v[TLB], tlb) : v[TLB] != NULL)
                || v[MICROCODE] == NULL || strtoul(v[MICROCODE], NULL, 16) != q->microcode
                || (unsigned)atoi(v[NIVEAU]) != q->niveau || strcmp(v[PUISSANCE], "") || v[VMX] != NULL) {
                modele_ok = 0;
                printf("[linux] proc : /proc/cpuinfo, bloc %d (%s) :\n  flags :%s\n  bugs :%s\n", i, q->nom, v[DRAPEAUX],
                       v[DEFAUTS]);
            }
        }
    }
    sched_setaffinity(0, sizeof avant, &avant);
    verifier(forme && nb == en_ligne,
             "/proc/cpuinfo : un bloc par processeur en service, numerote dans l'ordre, les cles de show_cpuinfo "
             "dans son ordre et sa mise en page");
    verifier(cpuid_ok, "/proc/cpuinfo : fabricant, famille, modele, pas, nom, niveau de CPUID, adresses, clflush, "
                       "APIC : ce que dit CPUID sur chaque processeur");
    verifier(base_ok, "/proc/cpuinfo : les drapeaux de base, ceux de CPUID");
    verifier(nombres_ok, "/proc/cpuinfo : cpu MHz en %u.%03u, bogomips en %lu.%02lu (chez nous : le double)");
    /* Les frères (même paquet) et les cœurs de chaque paquet. */
    int topologie = 1;
    for (int i = 0; i < nb && forme; i++) {
        int freres = 0, coeurs = 0;
        for (int j = 0; j < nb; j++) {
            if (strcmp(valeurs[j][PAQUET], valeurs[i][PAQUET]) != 0)
                continue;
            freres++;
            int deja = 0;
            for (int k = 0; k < j; k++)
                deja |= !strcmp(valeurs[k][PAQUET], valeurs[i][PAQUET]) && !strcmp(valeurs[k][COEUR], valeurs[j][COEUR]);
            coeurs += !deja;
        }
        topologie &= atoi(valeurs[i][FRERES]) == freres && atoi(valeurs[i][COEURS]) == coeurs;
    }
    verifier(topologie, "/proc/cpuinfo : siblings, les processeurs du paquet ; cpu cores, ses coeurs");
    if (vu_modele || chez_nous)
        verifier(vu_modele && modele_ok, "/proc/cpuinfo : sous un processeur de QEMU, flags, bugs, cache, TLB, microcode "
                                         "et niveau de CPUID mesures sous Linux 6.18.33");
}

/* « proc cible » : écrit son numéro dans /tmp/proc-cible.pid, attend
 * 200 ms et se termine. « proc autre », lancé ensuite : ouvre maps et statm
 * de la cible tant qu'elle vit, les lit, change ses limites (prlimit64),
 * puis les relit jusqu'à ce qu'elle ait été recueillie (kill(pid, 0) :
 * ESRCH) ; ses fichiers, gardés ouverts, se lisent alors ESRCH, comme sous
 * Linux (mesuré). Dans notre noyau, lancés ensemble par /etc/demarrage,
 * init recueillant la cible dès sa fin. */
static int autre(void)
{
    struct timespec ms = { 0, 1000000 };
    int fd = -1;
    for (int i = 0; i < 10000 && (fd = open("/tmp/proc-cible.pid", O_RDONLY)) < 0; i++)
        nanosleep(&ms, NULL);
    char t[16] = { 0 }, chemin[64], tampon[256];
    if (read(fd, t, sizeof t - 1) <= 0)
        return 1;
    close(fd);
    unlink("/tmp/proc-cible.pid");
    int cible = atoi(t);
    snprintf(chemin, sizeof chemin, "/proc/%d/maps", cible);
    int maps = open(chemin, O_RDONLY);
    snprintf(chemin, sizeof chemin, "/proc/%d/statm", cible);
    int statm = open(chemin, O_RDONLY);
    snprintf(chemin, sizeof chemin, "/proc/%d", cible);
    int dossier = open(chemin, O_RDONLY | O_DIRECTORY);
    snprintf(chemin, sizeof chemin, "/proc/%d/task", cible);
    int dossier_task = open(chemin, O_RDONLY | O_DIRECTORY);
    snprintf(chemin, sizeof chemin, "/proc/%d/task/%d", cible, cible);
    int dossier_fil = open(chemin, O_RDONLY | O_DIRECTORY);
    snprintf(chemin, sizeof chemin, "/proc/%d/fdinfo", cible);
    int dossier_fdinfo = open(chemin, O_RDONLY | O_DIRECTORY);
    snprintf(chemin, sizeof chemin, "/proc/%d/fdinfo/1", cible);
    int fdinfo_1 = open(chemin, O_RDONLY);
    snprintf(chemin, sizeof chemin, "/proc/%d/fd", cible);
    int dossier_fd = open(chemin, O_RDONLY | O_DIRECTORY);
    /* Les inodes tenus gardent leurs dates une fois le processus recueilli. */
    struct stat avant_dossier, avant_statm;
    fstat(dossier, &avant_dossier);
    fstat(statm, &avant_statm);
    verifier(maps >= 0 && statm >= 0 && read(maps, tampon, sizeof tampon) > 0 && read(statm, tampon, sizeof tampon) > 0,
             "maps et statm d'un autre processus, vivant : lus");
    verifier(dossier_fdinfo >= 0 && fdinfo_1 >= 0 && read(fdinfo_1, tampon, sizeof tampon) > 0 && strncmp(tampon, "pos:\t", 5) == 0,
             "fdinfo/1 d'un autre processus du meme utilisateur, vivant : lu");
    /* Ses limites : baissées, elles se relisent telles quelles tant qu'il
     * est là, même zombie (recueilli entre-temps, il n'en a plus). */
    struct rlimit avant, lue;
    int limites = prlimit(cible, RLIMIT_STACK, NULL, &avant) == 0;
    struct rlimit basse = { 1 << 20, avant.rlim_max };
    limites &= prlimit(cible, RLIMIT_STACK, &basse, NULL) == 0 && prlimit(cible, RLIMIT_STACK, NULL, &lue) == 0
               && lue.rlim_cur == basse.rlim_cur && lue.rlim_max == basse.rlim_max;
    for (int i = 0; i < 10000 && kill(cible, 0) == 0; i++) {
        if (prlimit(cible, RLIMIT_STACK, NULL, &lue) == 0)
            limites &= lue.rlim_cur == basse.rlim_cur;
        nanosleep(&ms, NULL);
    }
    verifier(limites && erreur(prlimit(cible, RLIMIT_STACK, NULL, &lue)) == ESRCH,
             "les limites d'un autre processus : lues et changees, jusqu'a son recueil (ESRCH)");
    lseek(maps, 0, SEEK_SET);
    lseek(statm, 0, SEEK_SET);
    verifier(kill(cible, 0) == -1 && erreur(read(maps, tampon, sizeof tampon)) == ESRCH && erreur(read(statm, tampon, sizeof tampon)) == ESRCH,
             "ses fichiers gardes ouverts, une fois recueilli : ESRCH");
    /* fdinfo/1, gardé ouvert, se fabrique à la lecture : la tâche partie, ENOENT (`seq_show`) ;
     * chercher dans fdinfo/, ESRCH (`proc_fdinfo_permission`) ; access de son dossier aussi
     * (`proc_pid_permission`, pour tout droit demandé). */
    lseek(fdinfo_1, 0, SEEK_SET);
    verifier(erreur(read(fdinfo_1, tampon, sizeof tampon)) == ENOENT && erreur(openat(dossier_fdinfo, "1", O_RDONLY)) == ESRCH
             && erreur(faccessat(dossier, "", R_OK, AT_EMPTY_PATH)) == ESRCH,
             "fdinfo, une fois recueilli : lu, ENOENT ; y chercher, ESRCH ; access de son dossier, ESRCH");
    /* Son dossier, gardé ouvert : le même mode, à root (`pid_getattr`) ; y chercher un nom,
     * ESRCH (la permission de traverser, `proc_pid_permission`) ; le lister, ENOENT. */
    struct stat d;
    verifier(dossier >= 0 && fstat(dossier, &d) == 0 && d.st_mode == (S_IFDIR | 0555) && d.st_uid == 0
             && d.st_mtim.tv_sec == avant_dossier.st_mtim.tv_sec && d.st_mtim.tv_nsec == avant_dossier.st_mtim.tv_nsec,
             "son dossier garde ouvert, une fois recueilli : le meme mode et les memes dates, a root");
    /* statm, gardé ouvert : son inode garde le propriétaire de sa dernière recherche
     * (`generic_fillattr`), et ses dates. */
    verifier(fstat(statm, &d) == 0 && d.st_uid == getuid() && d.st_mtim.tv_sec == avant_statm.st_mtim.tv_sec
             && d.st_mtim.tv_nsec == avant_statm.st_mtim.tv_nsec,
             "statm garde ouvert, une fois recueilli : son proprietaire et ses dates");
    char liste[256];
    verifier(erreur(openat(dossier, "maps", O_RDONLY)) == ESRCH && erreur(fstatat(dossier, "statm", &d, 0)) == ESRCH
             && erreur(syscall(SYS_getdents64, dossier, liste, sizeof liste)) == ENOENT,
             "y chercher, une fois recueilli : ESRCH ; le lister : ENOENT");
    /* Seuls lui et task/ ont cette permission ; task/<tid> (aucune) cherche, et ne trouve
     * plus la tâche : ENOENT. fd/ a la sienne (`proc_fd_permission`) : son inode garde le
     * propriétaire du processus vivant, qui passe, et ne trouve plus rien (ENOENT). */
    verifier(dossier_task >= 0 && dossier_fil >= 0 && erreur(openat(dossier_task, "1", O_RDONLY)) == ESRCH
             && erreur(openat(dossier_fil, "comm", O_RDONLY)) == ENOENT,
             "dans task/, une fois recueilli : ESRCH ; dans task/<tid> : ENOENT");
    /* Son fstat compte ses descripteurs (`proc_fd_getattr`) : la tâche partie, ENOENT. */
    verifier(dossier_fd >= 0 && erreur(fstat(dossier_fd, &d)) == ENOENT && erreur(openat(dossier_fd, "1", O_PATH)) == ENOENT,
             "fd/ garde ouvert, une fois recueilli : son ancien proprietaire y cherche, ENOENT ; fstat, ENOENT");
    printf("[linux] proc autre : toutes les verifications : %s\n", echecs ? "ECHEC" : "ok");
    return echecs != 0;
}

static double heure(void)
{
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static double en_secondes(struct timespec t)
{
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* L'heure grossière (CLOCK_REALTIME_COARSE) : celle dont Linux date ses inodes
 * (`current_time` lit `ktime_get_coarse_real_ts64`). Elle retarde de quelques ms sur
 * l'horloge fine (le dernier tic). */
static double heure_grossiere(void)
{
    struct timespec t;
    clock_gettime(CLOCK_REALTIME_COARSE, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* La date `t` d'un inode, datée pendant la fenêtre qui va de `avant` à `apres` ?
 * `avant` se lit à l'horloge GROSSIÈRE (`heure_grossiere`) et `apres` à la fine
 * (`heure`) : l'inode est daté de l'heure grossière du moment, qui ne recule pas, donc
 * au moins celle lue avant ; et jamais plus tard que la fine lue après. Aucune marge à
 * deviner : la borne basse en prenait une d'un tic (11 ms) sur l'horloge fine. Notre
 * noyau date à l'horloge fine, jamais en dessous de la grossière : la fenêtre le tient
 * aussi. */
static int entre(struct timespec t, double avant, double apres)
{
    return en_secondes(t) >= avant && en_secondes(t) <= apres;
}

/* Les groupes de vérifications qui comparent des heures d'inode à celles que le
 * programme lit sont troublés, sur l'hôte, par deux choses que le noyau testé n'a
 * pas faites : un lecteur étranger de /proc/<pid>/fd (celui du serveur de VS Code, qui
 * cherche les ports ouverts toutes les 2 s : 15 fenêtres de 100 ms sur 300) qui
 * fait l'inode à notre place, ou pousse son heure d'accès avant nous ; et, sur WSL, le
 * saut de l'horloge murale (la synchronisation avec Windows la recule). Un groupe est
 * donc un « essai » : s'il échoue, il est refait, sur des descripteurs neufs, jusqu'à
 * `ESSAIS` fois, et seul le dernier compte. Un défaut du noyau (un inode daté de
 * l'ouverture, une heure d'accès jamais poussée) échoue à chaque fois : cinq essais
 * ratés d'un coup par hasard (5 % de chances chacun, puis 5 % de 5 %...) ne se voient pas. */
#define ESSAIS 5

static void avec_essais(void (*groupe)(int base, const void *arg), const void *arg)
{
    for (int n = 1; n <= ESSAIS; n++) {
        essai_a_refaire = n < ESSAIS;
        essai_rate = 0;
        groupe(300 + 10 * n, arg);
        if (!essai_rate)
            break;
    }
    essai_a_refaire = 0;
}

static int meme_date(struct timespec a, struct timespec b)
{
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

static void un_dixieme(void)
{
    struct timespec t = { 0, 100000000 };
    nanosleep(&t, NULL);
}

/* Le point de montage `point` est-il en lecture seule (/proc/self/mountinfo : ses
 * options de montage, le sixième champ) ? Non s'il n'y est pas, ou sans mountinfo. */
static int en_lecture_seule(const char *point)
{
    FILE *f = fopen("/proc/self/mountinfo", "r");
    char ligne[1024], lieu[512], options[512];
    int ro = 0;
    while (f && fgets(ligne, sizeof ligne, f))
        if (sscanf(ligne, "%*s %*s %*s %*s %511s %511s", lieu, options) == 2 && strcmp(lieu, point) == 0)
            ro = strcmp(options, "ro") == 0 || strncmp(options, "ro,", 3) == 0;
    if (f)
        fclose(f);
    return ro;
}

/* Un chemin à vérifier par `acces_du_noyau`, et s'il se lit comme un dossier. */
struct acces { const char *chemin; int dossier; };

/* L'heure d'accès d'un inode de /proc/sys ou de /sys : sendfile la pousse, au réglage
 * relatime (si elle n'est pas déjà plus récente que ses autres dates), et getdents
 * celle d'un dossier de /sys (kernfs n'a pas SB_NODIRATIME) ; rien si le montage est
 * en lecture seule (`mnt_get_write_access` refuse : le conteneur de développement). Ses
 * dates restent d'une recherche à l'autre. */
static void acces_du_noyau(int base, const void *arg)
{
    (void)base;
    const char *chemin = ((const struct acces *)arg)->chemin;
    int dossier = ((const struct acces *)arg)->dossier;
    struct stat avant, apres;
    int ro = en_lecture_seule(strncmp(chemin, "/sys/", 5) == 0 ? "/sys" : "/proc/sys");
    int r = stat(chemin, &avant);
    un_dixieme();
    int f = open(chemin, O_RDONLY), vers = open("/dev/null", O_WRONLY);
    if (dossier) {
        char liste[4096];
        while (syscall(SYS_getdents64, f, liste, sizeof liste) > 0) {}
    } else {
        sendfile(vers, f, NULL, 100);
    }
    close(f);
    close(vers);
    char quoi[160];
    snprintf(quoi, sizeof quoi, "%s de %s : dates gardees, heure d'acces %s", dossier ? "getdents" : "sendfile", chemin,
             ro ? "inchangee (lecture seule)" : "poussee");
    verifier(r == 0 && stat(chemin, &apres) == 0 && meme_date(apres.st_mtim, avant.st_mtim)
             && (ro ? meme_date(apres.st_atim, avant.st_atim)
                    : en_secondes(avant.st_atim) > en_secondes(avant.st_mtim)
                          || en_secondes(apres.st_atim) >= en_secondes(avant.st_mtim) + 0.05),
             quoi);
}

/* Les inodes de /proc (6f), mesurés sous Linux 6.18 : faits à leur première
 * recherche ou au readdir de leur dossier, datés de cet instant, et gardés ; fd/N
 * fermé, la recherche qui ne le trouve plus rend son inode invalide, et le suivant
 * est neuf (une autre date, un autre numéro) ; sous /proc/net (6g), un inode neuf à
 * chaque recherche, sous le même numéro ; l'heure d'accès poussée par sendfile (même
 * en EINVAL) et readlink, pas par read ni getdents. Chaque groupe est un essai
 * (`avec_essais`) sur des descripteurs neufs, à des numéros que le groupe d'avant n'a
 * pas cherchés : un lecteur étranger de /proc/<pid>/fd peut les trouver avant nous. */
static void inodes_des_descripteurs(int base, const void *arg)
{
    (void)arg;
    char fdinfo[64], fd[64], autre_fdinfo[64], autre_fd[64], texte[256];
    struct stat info, lien, s1, s2;
    int nul = open("/dev/null", O_RDONLY);
    int x = dup2(nul, base);
    snprintf(fdinfo, sizeof fdinfo, "/proc/self/fdinfo/%d", x);
    snprintf(fd, sizeof fd, "/proc/self/fd/%d", x);
    un_dixieme();
    double t0 = heure_grossiere();
    int r = stat(fdinfo, &info);
    double t1 = heure();
    un_dixieme();
    verifier(r == 0 && entre(info.st_mtim, t0, t1) && meme_date(info.st_atim, info.st_mtim) && meme_date(info.st_ctim, info.st_mtim)
             && stat(fdinfo, &s1) == 0 && meme_date(s1.st_mtim, info.st_mtim) && s1.st_ino == info.st_ino,
             "fdinfo/N : date de sa premiere recherche, gardee");
    t0 = heure_grossiere();
    r = lstat(fd, &lien);
    t1 = heure();
    close(x);
    x = dup2(nul, base);
    un_dixieme();
    verifier(r == 0 && entre(lien.st_mtim, t0, t1) && lstat(fd, &s1) == 0 && meme_date(s1.st_mtim, lien.st_mtim)
             && s1.st_ino == lien.st_ino,
             "fd/N ferme puis rouvert, sans recherche entre deux : le meme inode");
    close(x);
    verifier(erreur(lstat(fd, &s1)) == ENOENT, "fd/N ferme : ENOENT");
    x = dup2(nul, base);
    t0 = heure_grossiere();
    r = lstat(fd, &s1);
    t1 = heure();
    verifier(r == 0 && entre(s1.st_mtim, t0, t1) && s1.st_ino != lien.st_ino,
             "fd/N rouvert apres une recherche qui ne l'a pas trouve : un inode neuf (sa date, son numero)");
    un_dixieme();
    verifier(readlink(fd, texte, sizeof texte) > 0 && lstat(fd, &s2) == 0 && meme_date(s2.st_mtim, s1.st_mtim)
             && en_secondes(s2.st_atim) >= en_secondes(s1.st_mtim) + 0.05,
             "readlink de fd/N : son heure d'acces suit");
    /* fdinfo/N, retrouvé par sa recherche (le descripteur est là) : le même inode. */
    int f = open(fdinfo, O_RDONLY), vers = open("/dev/null", O_WRONLY);
    un_dixieme();
    errno = 0;
    long envoye = sendfile(vers, f, NULL, 100);
    int e = errno;
    verifier(envoye == -1 && e == EINVAL && fstat(f, &s1) == 0 && meme_date(s1.st_mtim, info.st_mtim)
             && en_secondes(s1.st_atim) >= en_secondes(info.st_mtim) + 0.05,
             "sendfile de fdinfo/N : EINVAL, et son heure d'acces suit (file_accessed)");
    int w = dup2(nul, base + 1);
    snprintf(autre_fdinfo, sizeof autre_fdinfo, "/proc/self/fdinfo/%d", w);
    int g = open(autre_fdinfo, O_RDONLY);
    un_dixieme();
    verifier(g >= 0 && read(g, texte, sizeof texte) > 0 && fstat(g, &s1) == 0 && meme_date(s1.st_atim, s1.st_mtim),
             "read de fdinfo/N : son heure d'acces ne bouge pas (seq_read)");
    DIR *dd = opendir("/proc/self/fdinfo");
    un_dixieme();
    while (dd && readdir(dd)) {}
    verifier(dd && fstat(dirfd(dd), &s1) == 0 && meme_date(s1.st_atim, s1.st_mtim),
             "getdents de fdinfo/ : son heure d'acces ne bouge pas (SB_NODIRATIME)");
    if (dd)
        closedir(dd);
    int z = dup2(nul, base + 2);
    snprintf(autre_fd, sizeof autre_fd, "/proc/self/fd/%d", z);
    t0 = heure_grossiere();
    dd = opendir("/proc/self/fd");
    while (dd && readdir(dd)) {}
    if (dd)
        closedir(dd);
    t1 = heure();
    un_dixieme();
    verifier(lstat(autre_fd, &s1) == 0 && entre(s1.st_mtim, t0, t1), "readdir de fd/ : l'inode de chaque descripteur, date du readdir");
    close(z);
    close(g);
    close(w);
    close(f);
    close(vers);
    close(x);
    close(nul);
}

static void inodes_de_net(int base, const void *arg)
{
    (void)base;
    (void)arg;
    struct stat s1, s2;
    double t0 = heure_grossiere();
    int r = stat("/proc/net/dev", &s1);
    double t1 = heure();
    un_dixieme();
    double t2 = heure_grossiere();
    int r2 = stat("/proc/net/dev", &s2);
    double t3 = heure();
    verifier(r == 0 && r2 == 0 && entre(s1.st_mtim, t0, t1) && entre(s2.st_mtim, t2, t3) && s1.st_ino == s2.st_ino,
             "/proc/net/dev : un inode neuf a chaque recherche, sous le meme numero");
    int net = open("/proc/net/dev", O_RDONLY);
    fstat(net, &s1);
    un_dixieme();
    stat("/proc/net/dev", &s2);
    struct stat ouvert;
    verifier(fstat(net, &ouvert) == 0 && meme_date(ouvert.st_mtim, s1.st_mtim) && en_secondes(s2.st_mtim) >= en_secondes(s1.st_mtim) + 0.05,
             "/proc/net/dev ouvert garde son inode ; une recherche en fait un autre");
    close(net);
}

static void inodes(void)
{
    avec_essais(inodes_des_descripteurs, NULL);
    avec_essais(inodes_de_net, NULL);
    static const struct acces chemins[] = { { "/proc/sys/vm/overcommit_memory", 0 }, { "/sys/devices/system/cpu/present", 0 },
                                          { "/sys/devices/system/cpu", 1 } };
    for (int i = 0; i < 3; i++)
        avec_essais(acces_du_noyau, &chemins[i]);
}

/* /proc/self/fdinfo (6f), mesuré sous Linux 6.18 : pour
 * chaque descripteur, sa position, ses drapeaux (ceux de F_GETFL, plus
 * O_CLOEXEC si le descripteur l'a), le numéro de son montage (celui de
 * statx, STATX_MNT_ID), son inode ; ses verrous ; puis ce que sa sorte a à
 * dire. Ce qui dépend de la machine (les numéros d'eventfd, l'ordre de deux
 * fichiers dans un epoll, la poignée qu'inotify ajoute pour un système qui
 * en fait) est lu, pas imposé ; nos numéros de montage, chez nous. */
static int fdinfo_de(int fd, char *t, size_t n)
{
    char chemin[64];
    snprintf(chemin, sizeof chemin, "/proc/self/fdinfo/%d", fd);
    int f = open(chemin, O_RDONLY);
    if (f < 0)
        return -errno;
    ssize_t r = read(f, t, n - 1);
    int e = errno;
    close(f);
    if (r < 0)
        return -e;
    t[r] = 0;
    return (int)r;
}

/* Les quatre premières lignes attendues, d'après lseek, fcntl, statx et
 * fstat ; et leur longueur. */
static size_t entete(int fd, char *t, size_t n)
{
    struct statx x = { 0 };
    struct stat st = { 0 };
    off_t pos = lseek(fd, 0, SEEK_CUR);
    int fl = fcntl(fd, F_GETFL), d = fcntl(fd, F_GETFD);
    statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &x);
    fstat(fd, &st);
    return (size_t)snprintf(t, n, "pos:\t%lld\nflags:\t0%o\nmnt_id:\t%llu\nino:\t%lu\n", pos < 0 ? 0LL : (long long)pos,
                            (unsigned)(fl | (d & FD_CLOEXEC ? O_CLOEXEC : 0)), (unsigned long long)x.stx_mnt_id,
                            (unsigned long)st.st_ino);
}

/* fdinfo de `fd` : l'en-tête attendu, des drapeaux `drapeaux` (-1 : ne pas
 * les imposer), un montage `montage` chez nous (0 : ne pas l'imposer), puis
 * exactement `suite`. */
static int fdinfo_est(int fd, int drapeaux, unsigned montage, const char *suite)
{
    char t[4096], e[256];
    size_t k = entete(fd, e, sizeof e);
    if (fdinfo_de(fd, t, sizeof t) < 0 || strncmp(t, e, k) != 0)
        return 0;
    unsigned fl = 0, mnt = 0;
    if (sscanf(t, "pos:\t%*d\nflags:\t%o\nmnt_id:\t%u", &fl, &mnt) != 2)
        return 0;
    if ((drapeaux >= 0 && fl != (unsigned)drapeaux) || (chez_nous && montage && mnt != montage))
        return 0;
    return suite == NULL || strcmp(t + k, suite) == 0;
}

/* Le texte de fdinfo après l'en-tête. */
static const char *apres_entete(int fd, char *t, size_t n)
{
    char e[256];
    size_t k = entete(fd, e, sizeof e);
    if (fdinfo_de(fd, t, n) < 0 || strncmp(t, e, k) != 0)
        return "";
    return t + k;
}

/* Envoie les descripteurs `fds` par `s` (SCM_RIGHTS), avec un octet. */
static int envoyer_fds(int s, const int *fds, int n)
{
    char c = 'x', place[CMSG_SPACE(4 * sizeof(int))] = { 0 };
    struct iovec v = { &c, 1 };
    struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = place, .msg_controllen = CMSG_SPACE(n * sizeof(int)) };
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(n * sizeof(int));
    memcpy(CMSG_DATA(h), fds, n * sizeof(int));
    return sendmsg(s, &m, 0) == 1;
}

/* Reçoit un message de `s` et ferme les descripteurs qu'il apporte. */
static void recevoir_fds(int s)
{
    char c, place[CMSG_SPACE(4 * sizeof(int))];
    struct iovec v = { &c, 1 };
    struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = place, .msg_controllen = sizeof place };
    if (recvmsg(s, &m, 0) != 1)
        return;
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
        for (size_t i = 0; h->cmsg_type == SCM_RIGHTS && i < (h->cmsg_len - CMSG_LEN(0)) / sizeof(int); i++)
            close(((int *)CMSG_DATA(h))[i]);
}

/* Où mettre un fichier dont fdinfo écrit le périphérique (la ligne `lock:`, le `sdev:` d'inotify), que
 * ce test compare à celui de `stat` : le `s_dev` de son superbloc, que Linux écrit, et le `st_dev`
 * de `stat` ne sont les mêmes que sur un système de fichiers simple. Sur un overlay sans `xino` dont
 * les couches sont de systèmes de fichiers différents (la racine de la machine de référence, donc
 * son /tmp), `stat` rend un périphérique à part pour chaque fichier (qui n'est pas un dossier) et
 * Linux celui de l'overlay : 0:26 contre 0:19 mesurés. Un tmpfs (/dev/shm sur l'hôte, notre /tmp
 * chez nous, où il n'y a pas de /dev/shm) les accorde. */
static const char *dossier_simple(void)
{
    struct stat s;
    return !chez_nous && stat("/dev/shm", &s) == 0 && S_ISDIR(s.st_mode) && access("/dev/shm", W_OK) == 0 ? "/dev/shm" : "/tmp";
}

static void fdinfo(void)
{
    char nom[64], t[4096], attendu[512];
    snprintf(nom, sizeof nom, "%s/proc-fdinfo-%d", dossier_simple(), getpid());
    unlink(nom);
    int f = open(nom, O_RDWR | O_CREAT | O_APPEND, 0644);
    if (write(f, "bonjour\n", 8) != 8)
        verifier(0, "ecrire le fichier");
    lseek(f, 3, SEEK_SET);
    struct stat st;
    fstat(f, &st);
    /* Les drapeaux : O_LARGEFILE (0100000) à l'open, pas pour pipe2, socket, eventfd ; O_CLOEXEC
     * d'après le descripteur. Nos montages, chez nous : 21 la racine, 22 /proc, 16 pipefs, 10
     * sockfs, 17 anon_inodefs, 4 pidfs (ceux de Linux pour ces quatre-là). */
    verifier(fdinfo_est(f, 0102002, 21, ""), "fdinfo d'un fichier O_RDWR|O_APPEND a la position 3 : pos, flags 0102002, mnt_id, ino");
    int g = open(nom, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    verifier(fdinfo_est(g, 02104000, 21, ""), "O_RDONLY|O_CLOEXEC|O_NONBLOCK : flags 02104000");
    fcntl(g, F_SETFD, 0);
    verifier(fdinfo_est(g, 0104000, 21, ""), "apres F_SETFD 0 : sans O_CLOEXEC");
    int g2 = fcntl(g, F_DUPFD_CLOEXEC, 0);
    fcntl(g, F_SETFD, FD_CLOEXEC);
    verifier(fdinfo_est(g2, 02104000, 21, ""), "F_DUPFD_CLOEXEC : avec O_CLOEXEC");
    close(g2);
    /* Les verrous : le flock sous g, le POSIX sous f (et sous son double, la même description), pas
     * sous g (une autre description du même fichier) ; un OFD sous g. */
    flock(g, LOCK_SH);
    struct flock l = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 2, .l_len = 3 };
    fcntl(f, F_SETLK, &l);
    struct flock lo = { .l_type = F_RDLCK, .l_whence = SEEK_SET, .l_start = 10, .l_len = 10 };
    verifier(fcntl(g, F_OFD_SETLK, &lo) == 0, "un verrou OFD sur g");
    char ou[32];
    snprintf(ou, sizeof ou, "%02x:%02x:%lu", major(st.st_dev), minor(st.st_dev), (unsigned long)st.st_ino);
    snprintf(attendu, sizeof attendu, "lock:\t1: FLOCK  ADVISORY  READ %d %s 0 EOF\nlock:\t2: OFDLCK ADVISORY  READ -1 %s 10 19\n",
             getpid(), ou, ou);
    verifier(fdinfo_est(g, -1, 0, attendu), "fdinfo : le flock et l'OFD de sa description, pas le POSIX d'une autre");
    snprintf(attendu, sizeof attendu, "lock:\t1: POSIX  ADVISORY  WRITE %d %s 2 4\n", getpid(), ou);
    int h = dup(f);
    verifier(fdinfo_est(f, -1, 0, attendu) && fdinfo_est(h, -1, 0, attendu), "fdinfo : le POSIX sous sa description (et son double)");
    close(h); /* ce close rend le POSIX (le défaut de POSIX) */
    verifier(fdinfo_est(f, -1, 0, ""), "le POSIX rendu par un close : plus de ligne");
    /* La description d'un verrou POSIX fondu : celle de la demande qui remplace un verrou d'un autre
     * genre, puis fond les verrous du même genre qui touchent (`posix_lock_inode` : la copie de la
     * demande), et non celle du premier qui s'y fond. */
    int da = open(nom, O_RDWR), db = open(nom, O_RDWR), dc = open(nom, O_RDWR);
    struct flock verrou_a = { .l_type = F_RDLCK, .l_whence = SEEK_SET, .l_start = 100, .l_len = 10 };
    struct flock verrou_b = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 110, .l_len = 10 };
    struct flock verrou_c = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 100, .l_len = 10 };
    verifier(fcntl(da, F_SETLK, &verrou_a) == 0 && fcntl(db, F_SETLK, &verrou_b) == 0 && fcntl(dc, F_SETLK, &verrou_c) == 0,
             "trois verrous POSIX : lecture 100-109 (a), ecriture 110-119 (b), ecriture 100-109 (c) qui remplace a et fond b");
    snprintf(attendu, sizeof attendu, "lock:\t1: POSIX  ADVISORY  WRITE %d %s 100 119\n", getpid(), ou);
    verifier(fdinfo_est(dc, -1, 0, attendu) && fdinfo_est(da, -1, 0, "") && fdinfo_est(db, -1, 0, ""),
             "le verrou fondu garde la description de la demande (c), ni celle de a ni celle de b");
    close(da); /* rend les verrous POSIX du processus sur ce fichier */
    close(db);
    close(dc);
    /* Un dossier, lu jusqu'au bout : sa position est celle de lseek ; O_PATH. */
    int d = open("/tmp", O_RDONLY | O_DIRECTORY);
    char liste[4096];
    while (syscall(SYS_getdents64, d, liste, sizeof liste) > 0)
        ;
    verifier(fdinfo_est(d, 0300000, 21, ""), "un dossier lu jusqu'au bout : pos de lseek, flags 0300000");
    int p = open(nom, O_PATH);
    verifier(fdinfo_est(p, 010000000, 21, ""), "O_PATH : flags 010000000, sans verrou");
    /* Un tube, une socket inet, /dev/null, /proc/self/stat : rien après l'en-tête. */
    int tube[2];
    if (pipe2(tube, O_NONBLOCK) != 0)
        verifier(0, "pipe2");
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    int nul = open("/dev/null", O_WRONLY);
    int pr = open("/proc/self/stat", O_RDONLY);
    if (read(pr, t, 10) != 10)
        verifier(0, "lire /proc/self/stat");
    verifier(fdinfo_est(tube[0], 04000, 16, "") && fdinfo_est(tube[1], 04001, 16, "") && fdinfo_est(udp, 02, 10, "")
             && fdinfo_est(nul, 0100001, 0, "") && fdinfo_est(pr, 0100000, 22, ""),
             "un tube, une socket UDP, /dev/null, /proc/self/stat lu de 10 : l'en-tete seul");
    /* eventfd : le compteur sur 16 colonnes, son numéro, sémaphore ou non. */
    int e1 = eventfd(5, EFD_SEMAPHORE | EFD_NONBLOCK), e2 = eventfd(0, 0);
    uint64_t max = 0xfffffffffffffffeULL;
    if (write(e2, &max, 8) != 8)
        verifier(0, "ecrire l'eventfd");
    int id1 = -1, id2 = -1, id3 = -1;
    const char *x = apres_entete(e1, t, sizeof t);
    int ok1 = sscanf(x, "eventfd-count:                5\neventfd-id: %d\neventfd-semaphore: 1\n", &id1) == 1;
    snprintf(attendu, sizeof attendu, "eventfd-count:                5\neventfd-id: %d\neventfd-semaphore: 1\n", id1);
    ok1 = ok1 && strcmp(x, attendu) == 0 && fdinfo_est(e1, 04002, 17, NULL);
    x = apres_entete(e2, t, sizeof t);
    int ok2 = sscanf(x, "eventfd-count: fffffffffffffffe\neventfd-id: %d\n", &id2) == 1 && id2 != id1;
    snprintf(attendu, sizeof attendu, "eventfd-count: fffffffffffffffe\neventfd-id: %d\neventfd-semaphore: 0\n", id2);
    ok2 = ok2 && strcmp(x, attendu) == 0;
    verifier(ok1 && ok2 && fdinfo_est(e2, 02, 17, NULL), "fdinfo d'un eventfd : eventfd-count, eventfd-id, eventfd-semaphore");
    close(e1);
    int e3 = eventfd(0, 0);
    sscanf(apres_entete(e3, t, sizeof t), "eventfd-count: %*x\neventfd-id: %d", &id3);
    /* Le plus petit numéro libre (un IDA) : chez nous seulement, d'autres en prennent sur l'hôte. */
    verifier(!chez_nous || id3 == id1, "eventfd-id : le plus petit numero libre, repris");
    /* epoll : une ligne par élément ; deux descripteurs du même tube, dans l'ordre de leurs
     * numéros ; ERR et HUP ajoutés, EPOLLET gardé ; le fichier fermé, les lignes restent tant
     * que son double le tient. */
    int r2 = dup(tube[0]);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = { .events = EPOLLIN | EPOLLET, .data.u64 = 0x1122334455667788ULL };
    epoll_ctl(ep, EPOLL_CTL_ADD, tube[0], &ev);
    ev.events = EPOLLIN;
    ev.data.u64 = 2;
    epoll_ctl(ep, EPOLL_CTL_ADD, r2, &ev);
    ev.events = EPOLLOUT;
    ev.data.u64 = 7;
    epoll_ctl(ep, EPOLL_CTL_ADD, e2, &ev);
    struct stat ts, es;
    fstat(tube[0], &ts);
    fstat(e2, &es);
    char lt[256], le[128];
    snprintf(lt, sizeof lt, "tfd: %8d events: %8x data: %16llx  pos:0 ino:%lx sdev:%x\ntfd: %8d events: %8x data: %16llx  pos:0 ino:%lx sdev:%x\n",
             tube[0], 0x80000019, 0x1122334455667788ULL, (unsigned long)ts.st_ino, major(ts.st_dev) << 20 | minor(ts.st_dev),
             r2, 0x19, 2ULL, (unsigned long)ts.st_ino, major(ts.st_dev) << 20 | minor(ts.st_dev));
    snprintf(le, sizeof le, "tfd: %8d events: %8x data: %16llx  pos:0 ino:%lx sdev:%x\n", e2, 0x1c, 7ULL,
             (unsigned long)es.st_ino, major(es.st_dev) << 20 | minor(es.st_dev));
    x = apres_entete(ep, t, sizeof t);
    verifier(fdinfo_est(ep, 02000002, 17, NULL) && strlen(x) == strlen(lt) + strlen(le) && strstr(x, lt) && strstr(x, le),
             "fdinfo d'un epoll : tfd, events, data, pos, ino, sdev de chaque element");
    int ancien = tube[0];
    close(tube[0]);
    x = apres_entete(ep, t, sizeof t);
    verifier(strlen(x) == strlen(lt) + strlen(le) && strstr(x, lt), "un element dont le descripteur est ferme reste, le fichier tenu par un double");
    close(r2);
    verifier(strcmp(apres_entete(ep, t, sizeof t), le) == 0, "les deux fermes : leurs lignes s'en vont");
    (void)ancien;
    /* inotify : la surveillance la plus récente d'abord ; IN_ONESHOT dans le masque ; puis la
     * poignée de l'inode (`show_mark_fhandle`, toujours là sous Linux 6.18) : tmpfs, type 1,
     * une génération et le numéro sur 8 octets ; /sys (génération 1) et /proc (0), type 0x81, le
     * numéro sur 8 octets puis la génération. */
    int in = inotify_init1(IN_NONBLOCK);
    struct stat ds;
    stat("/tmp", &ds);
    int w1 = inotify_add_watch(in, "/tmp", IN_CREATE | IN_DELETE);
    int w2 = inotify_add_watch(in, nom, IN_MODIFY | IN_ONESHOT);
    char i1[160], i2[160];
    snprintf(i2, sizeof i2, "inotify wd:%x ino:%lx sdev:%x mask:80000002 ignored_mask:0 ", w2, (unsigned long)st.st_ino,
             major(st.st_dev) << 20 | minor(st.st_dev));
    snprintf(i1, sizeof i1, "inotify wd:%x ino:%lx sdev:%x mask:300 ignored_mask:0 ", w1, (unsigned long)ds.st_ino,
             major(ds.st_dev) << 20 | minor(ds.st_dev));
    x = apres_entete(in, t, sizeof t);
    const char *y = strchr(x, '\n');
    const char *poignee_tmpfs = "fhandle-bytes:c fhandle-type:1 f_handle:";
    verifier(fdinfo_est(in, 04000, 17, NULL) && strncmp(x, i2, strlen(i2)) == 0 && y && strncmp(y + 1, i1, strlen(i1)) == 0
             && strncmp(x + strlen(i2), "fhandle-bytes:", 14) == 0 && strncmp(y + 1 + strlen(i1), "fhandle-bytes:", 14) == 0,
             "fdinfo d'inotify : la plus recente d'abord, wd, ino, sdev, mask, poignee");
    if (chez_nous) {
        /* Notre /tmp est un tmpfs : la génération au hasard (8 chiffres), puis le numéro, petit-boutiste. */
        char ino_en_hex[17];
        for (int k = 0; k < 8; k++)
            snprintf(ino_en_hex + 2 * k, 3, "%02x", (unsigned)((st.st_ino >> (8 * k)) & 0xff));
        char premier[512];
        snprintf(premier, sizeof premier, "%s", x);
        const char *p = premier + strlen(i2);
        verifier(strncmp(p, poignee_tmpfs, strlen(poignee_tmpfs)) == 0 && strncmp(p + strlen(poignee_tmpfs) + 8, ino_en_hex, 16) == 0
                 && p[strlen(poignee_tmpfs) + 24] == '\n' && strcmp(apres_entete(in, t, sizeof t), premier) == 0,
                 "fdinfo d'inotify, un tmpfs : poignee de type 1, generation puis numero, la meme a chaque lecture");
    }
    /* Une surveillance d'un objet de /sys et d'un de /proc : le texte de Linux, mot pour mot. */
    struct stat ss, ps;
    if (stat("/sys/devices/system/cpu/present", &ss) == 0 && stat("/proc/version", &ps) == 0) {
        int in2 = inotify_init1(IN_NONBLOCK);
        inotify_add_watch(in2, "/proc/version", IN_MODIFY | IN_ONESHOT);
        char voulu[256];
        snprintf(voulu, sizeof voulu,
                 "inotify wd:1 ino:%lx sdev:%x mask:80000002 ignored_mask:0 fhandle-bytes:c fhandle-type:81 f_handle:%02lx%02lx%02lx%02lx%02lx%02lx%02lx%02lx00000000\n",
                 (unsigned long)ps.st_ino, major(ps.st_dev) << 20 | minor(ps.st_dev), (unsigned long)ps.st_ino & 0xff,
                 (unsigned long)(ps.st_ino >> 8) & 0xff, (unsigned long)(ps.st_ino >> 16) & 0xff, (unsigned long)(ps.st_ino >> 24) & 0xff,
                 (unsigned long)(ps.st_ino >> 32) & 0xff, (unsigned long)(ps.st_ino >> 40) & 0xff, (unsigned long)(ps.st_ino >> 48) & 0xff,
                 (unsigned long)(ps.st_ino >> 56) & 0xff);
        char *lu = (char *)apres_entete(in2, t, sizeof t);
        int proc_ok = strcmp(lu, voulu) == 0;
        int in3 = inotify_init1(IN_NONBLOCK);
        inotify_add_watch(in3, "/sys/devices/system/cpu/present", IN_MODIFY | IN_ONESHOT);
        snprintf(voulu, sizeof voulu,
                 "inotify wd:1 ino:%lx sdev:%x mask:80000002 ignored_mask:0 fhandle-bytes:c fhandle-type:81 f_handle:%02lx%02lx%02lx%02lx%02lx%02lx%02lx%02lx01000000\n",
                 (unsigned long)ss.st_ino, major(ss.st_dev) << 20 | minor(ss.st_dev), (unsigned long)ss.st_ino & 0xff,
                 (unsigned long)(ss.st_ino >> 8) & 0xff, (unsigned long)(ss.st_ino >> 16) & 0xff, (unsigned long)(ss.st_ino >> 24) & 0xff,
                 (unsigned long)(ss.st_ino >> 32) & 0xff, (unsigned long)(ss.st_ino >> 40) & 0xff, (unsigned long)(ss.st_ino >> 48) & 0xff,
                 (unsigned long)(ss.st_ino >> 56) & 0xff);
        lu = (char *)apres_entete(in3, t, sizeof t);
        verifier(proc_ok && strcmp(lu, voulu) == 0,
                 "fdinfo d'inotify, /proc et /sys : poignee de type 81, le numero sur 8 octets puis la generation (0 : procfs, 1 : kernfs)");
        close(in2);
        close(in3);
    }
    /* signalfd, timerfd, pidfd. */
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGUSR1);
    sigaddset(&m, SIGRTMIN + 2);
    int sf = signalfd(-1, &m, SFD_CLOEXEC);
    verifier(fdinfo_est(sf, 02000002, 17, "sigmask:\t0000000800000200\n"), "fdinfo d'un signalfd : sigmask");
    int tf = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    struct itimerspec it = { .it_value = { 100, 5 }, .it_interval = { 2, 500000000 } };
    timerfd_settime(tf, 0, &it, NULL);
    long long ns = -1;
    x = apres_entete(tf, t, sizeof t);
    int okt = sscanf(x, "clockid: 1\nticks: 0\nsettime flags: 00\nit_value: (99, %lld)\nit_interval: (2, 500000000)\n", &ns) == 1;
    snprintf(attendu, sizeof attendu, "clockid: 1\nticks: 0\nsettime flags: 00\nit_value: (99, %lld)\nit_interval: (2, 500000000)\n", ns);
    int tf2 = timerfd_create(CLOCK_REALTIME, 0);
    struct itimerspec it2 = { .it_value = { 1, 0 } };
    timerfd_settime(tf2, TFD_TIMER_ABSTIME, &it2, NULL);
    struct pollfd pf = { tf2, POLLIN, 0 };
    poll(&pf, 1, 1000);
    int tf3 = timerfd_create(CLOCK_BOOTTIME, 0);
    verifier(okt && strcmp(x, attendu) == 0 && ns > 0 && fdinfo_est(tf, 04002, 17, NULL)
             && fdinfo_est(tf2, 02, 17, "clockid: 0\nticks: 1\nsettime flags: 01\nit_value: (0, 0)\nit_interval: (0, 0)\n")
             && fdinfo_est(tf3, 02, 17, "clockid: 7\nticks: 0\nsettime flags: 00\nit_value: (0, 0)\nit_interval: (0, 0)\n"),
             "fdinfo d'un timerfd : clockid, ticks, settime flags, it_value, it_interval");
    int pidfd = syscall(SYS_pidfd_open, getpid(), 0);
    char p1[64], p2[64];
    snprintf(p1, sizeof p1, "Pid:\t%d\n", getpid());
    snprintf(p2, sizeof p2, "Pid:\t%d\nNSpid:\t%d\n", getpid(), getpid());
    x = apres_entete(pidfd, t, sizeof t);
    verifier(fdinfo_est(pidfd, 02000002, 4, NULL) && (strcmp(x, p1) == 0 || (!chez_nous && strcmp(x, p2) == 0)),
             "fdinfo d'un pidfd : Pid (et NSpid, avec les espaces de noms des processus)");
    /* AF_UNIX : les descripteurs en vol vers la socket (scm_fds). */
    int paire[2], dg[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, paire);
    socketpair(AF_UNIX, SOCK_DGRAM, 0, dg);
    int deux[2] = { nul, pr };
    verifier(envoyer_fds(paire[0], deux, 2) && envoyer_fds(dg[0], deux, 1) && fdinfo_est(paire[1], 02, 10, "scm_fds: 2\n")
             && fdinfo_est(paire[0], 02, 10, "scm_fds: 0\n") && fdinfo_est(dg[1], 02, 10, "scm_fds: 1\n"),
             "fdinfo d'une socket AF_UNIX : scm_fds, les descripteurs en vol vers elle");
    recevoir_fds(paire[1]);
    recevoir_fds(dg[1]);
    int ecoute = socket(AF_UNIX, SOCK_STREAM, 0), seule = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    snprintf(a.sun_path + 1, sizeof a.sun_path - 1, "proc-fdinfo-%d", getpid());
    socklen_t la = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(a.sun_path + 1);
    int client = socket(AF_UNIX, SOCK_STREAM, 0);
    int ok = bind(ecoute, (struct sockaddr *)&a, la) == 0 && listen(ecoute, 4) == 0 && connect(client, (struct sockaddr *)&a, la) == 0
             && envoyer_fds(client, deux, 1);
    verifier(ok && fdinfo_est(paire[1], 02, 10, "scm_fds: 0\n") && fdinfo_est(ecoute, 02, 10, "scm_fds: 1\n")
             && fdinfo_est(seule, 02, 10, "scm_fds: 0\n"),
             "scm_fds : 0 une fois recus ; une ecoute compte ceux de ses filles ; une socket seule, 0");
    int fille = accept(ecoute, NULL, NULL);
    verifier(fdinfo_est(fille, 02, 10, "scm_fds: 1\n") && fdinfo_est(ecoute, 02, 10, "scm_fds: 0\n"), "la fille acceptee les a, l'ecoute plus");
    /* Le dossier fdinfo/ et ses fichiers ; la liste, celle de fd/, en DT_REG. */
    struct stat a1, a2;
    snprintf(t, sizeof t, "/proc/self/fdinfo/%d", f);
    verifier(stat("/proc/self/fdinfo", &a1) == 0 && a1.st_mode == (S_IFDIR | 0555) && a1.st_nlink == 2 && a1.st_size == 0
             && stat(t, &a2) == 0 && a2.st_mode == (S_IFREG | 0444) && a2.st_nlink == 1 && a2.st_size == 0
             && a1.st_uid == getuid() && a2.st_uid == getuid() && erreur(access("/proc/self/fdinfo/999", F_OK)) == ENOENT,
             "/proc/self/fdinfo : dr-xr-xr-x, deux liens ; ses fichiers -r--r--r-- ; un descripteur ferme, ENOENT");
    char noms_fd[2048] = "", noms_fdinfo[2048] = "";
    int types = 1;
    for (int k = 0; k < 2; k++) {
        DIR *dir = opendir(k ? "/proc/self/fdinfo" : "/proc/self/fd");
        struct dirent *de;
        while (dir && (de = readdir(dir))) {
            if (k && strcmp(de->d_name, ".") && strcmp(de->d_name, "..") && de->d_type != DT_REG)
                types = 0;
            if (strlen(k ? noms_fdinfo : noms_fd) + strlen(de->d_name) + 2 < 2048)
                strcat(strcat(k ? noms_fdinfo : noms_fd, de->d_name), " ");
        }
        if (dir)
            closedir(dir);
    }
    verifier(types && strcmp(noms_fd, noms_fdinfo) == 0, "getdents de /proc/self/fdinfo : les descripteurs de fd/, dans l'ordre, en DT_REG");
    /* Lu après la fermeture de son descripteur : ENOENT (`seq_show`, à la lecture). */
    int q = open(nom, O_RDONLY);
    snprintf(t, sizeof t, "/proc/self/fdinfo/%d", q);
    int lecteur = open(t, O_RDONLY);
    close(q);
    verifier(lecteur >= 0 && erreur(read(lecteur, t, sizeof t)) == ENOENT, "ouvert, son descripteur ferme, puis lu : ENOENT");
    close(lecteur);
    /* Le processus 1, à un autre utilisateur : ni fdinfo/ ni ses fichiers (ptrace_may_access). */
    struct stat un;
    if (stat("/proc/1", &un) == 0 && un.st_uid != getuid() && getuid() != 0)
        verifier(erreur(access("/proc/1/fdinfo", R_OK)) == EACCES && erreur(open("/proc/1/fdinfo/0", O_RDONLY)) == EACCES
                 && access("/proc/1/fd", F_OK) == 0,
                 "fdinfo d'un processus d'un autre utilisateur : EACCES");
    else
        /* Chez nous, aucun processus 1 et une seule identité : rien à comparer ; sur l'hôte, en root ou
         * avec un processus 1 du même utilisateur (un conteneur). Le dire, plutôt que de passer sans rien. */
        printf("[linux] proc : fdinfo d'un processus d'un autre utilisateur : saute (aucun processus d'une autre identite)\n");
    int fermer[] = { f, g, d, p, tube[1], udp, nul, pr, e2, e3, ep, in, sf, tf, tf2, tf3, pidfd, paire[0], paire[1], dg[0], dg[1],
                     ecoute, seule, client, fille };
    for (size_t k = 0; k < sizeof fermer / sizeof *fermer; k++)
        close(fermer[k]);
    unlink(nom);
}

/* /proc/self/fd (6f), mesuré sous Linux 6.18 : le texte de chaque lien (le
 * chemin, « (deleted) », anon_inode:[...], pipe:[...]), ses droits (le mode
 * d'ouverture) et sa taille (64), le dossier (dr-x------, sa taille : le
 * nombre de descripteurs), et le LIEN MAGIQUE : stat et open vont droit au
 * fichier ouvert, même effacé ; un tube se rouvre du côté qu'on veut ; un
 * epoll non (EACCES : son inode anonyme est à root, 0600). */
static void lien_de(int fd, char *t, size_t n)
{
    char chemin[64];
    snprintf(chemin, sizeof chemin, "/proc/self/fd/%d", fd);
    ssize_t r = readlink(chemin, t, n - 1);
    t[r < 0 ? 0 : r] = 0;
}

static mode_t droits_du_lien(int fd)
{
    char chemin[64];
    struct stat s;
    snprintf(chemin, sizeof chemin, "/proc/self/fd/%d", fd);
    return lstat(chemin, &s) == 0 && S_ISLNK(s.st_mode) && s.st_size == 64 && s.st_uid == getuid() ? s.st_mode & 07777 : 07777;
}

static void descripteurs(void)
{
    char nom[64], t[256], attendu[256], chemin[64];
    snprintf(nom, sizeof nom, "/tmp/proc-fd-%d", getpid());
    int f = open(nom, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (write(f, "contenu", 7) != 7)
        verifier(0, "ecrire le fichier");
    int lu = open(nom, O_RDONLY), ecrit = open(nom, O_WRONLY), chemin_seul = open(nom, O_PATH);
    lien_de(f, t, sizeof t);
    verifier(strcmp(t, nom) == 0, "readlink /proc/self/fd/N : le chemin du fichier");
    verifier(droits_du_lien(lu) == 0500 && droits_du_lien(ecrit) == 0300 && droits_du_lien(f) == 0700 && droits_du_lien(chemin_seul) == 0,
             "lstat d'un lien : r-x en lecture, -wx en ecriture, rwx les deux, rien pour O_PATH ; taille 64, a l'utilisateur");
    struct stat a, b;
    snprintf(chemin, sizeof chemin, "/proc/self/fd/%d", f);
    verifier(stat(chemin, &a) == 0 && stat(nom, &b) == 0 && a.st_ino == b.st_ino && S_ISREG(a.st_mode),
             "stat d'un lien : le fichier ouvert");
    /* Ce qu'on ouvre par un lien garde le chemin du fichier ouvert : un
     * fichier qui a son nom, la sortie standard (la console chez nous, un
     * tuyau sous make sur l'hôte), un dossier, l'exécutable. */
    int par_lien = open(chemin, O_RDONLY);
    char c[8] = { 0 }, t2[256];
    lien_de(par_lien, t2, sizeof t2);
    verifier(par_lien >= 0 && read(par_lien, c, 7) == 7 && strcmp(c, "contenu") == 0 && strcmp(t2, nom) == 0,
             "open d'un lien vers un fichier qui a son nom : ouvert, le meme chemin");
    close(par_lien);
    int sortie = open("/proc/self/fd/1", O_WRONLY);
    lien_de(1, t, sizeof t);
    lien_de(sortie, t2, sizeof t2);
    verifier(sortie >= 0 && t[0] != 0 && strcmp(t, t2) == 0, "open de /proc/self/fd/1 (/dev/stdout) : ouvert, le meme chemin");
    close(sortie);
    int tmp = open("/tmp", O_RDONLY | O_DIRECTORY);
    snprintf(chemin, sizeof chemin, "/proc/self/fd/%d", tmp);
    int dossier = open(chemin, O_RDONLY | O_DIRECTORY);
    lien_de(dossier, t2, sizeof t2);
    verifier(dossier >= 0 && strcmp(t2, "/tmp") == 0, "open d'un lien vers un dossier : ouvert, le meme chemin");
    close(dossier);
    close(tmp);
    char exe[256] = { 0 };
    struct stat e_lien, e_ouvert;
    int par_exe = open("/proc/self/exe", O_RDONLY);
    if (readlink("/proc/self/exe", exe, sizeof exe - 1) <= 0)
        exe[0] = 0;
    lien_de(par_exe, t2, sizeof t2);
    verifier(par_exe >= 0 && stat("/proc/self/exe", &e_lien) == 0 && fstat(par_exe, &e_ouvert) == 0 && e_lien.st_ino == e_ouvert.st_ino
                 && exe[0] == '/' && strcmp(t2, exe) == 0,
             "open de /proc/self/exe : l'executable, son chemin");
    close(par_exe);
    snprintf(chemin, sizeof chemin, "/proc/self/fd/%d", f);
    unlink(nom);
    lien_de(f, t, sizeof t);
    snprintf(attendu, sizeof attendu, "%s (deleted)", nom);
    verifier(strcmp(t, attendu) == 0, "le fichier efface : (deleted)");
    /* Le LIEN MAGIQUE : son texte ne mène plus nulle part, le suivre mène
     * encore au fichier. */
    verifier(stat(chemin, &a) == 0 && a.st_ino == b.st_ino && a.st_nlink == 0, "stat d'un lien vers un fichier efface : le fichier (un lien magique)");
    int rouvert = open(chemin, O_RDONLY);
    memset(c, 0, sizeof c);
    lien_de(rouvert, t2, sizeof t2);
    verifier(rouvert >= 0 && read(rouvert, c, 7) == 7 && strcmp(c, "contenu") == 0 && strcmp(t2, attendu) == 0,
             "open d'un lien vers un fichier efface : il se rouvre, avec son chemin et (deleted)");
    close(rouvert);

    int e = eventfd(0, 0), ep = epoll_create1(0), tube[2];
    if (pipe(tube) != 0)
        verifier(0, "pipe");
    int m = open("/proc/self/maps", O_RDONLY);
    char e_t[64], ep_t[64], tl[64], te[64], m_t[64];
    lien_de(e, e_t, sizeof e_t);
    lien_de(ep, ep_t, sizeof ep_t);
    lien_de(tube[0], tl, sizeof tl);
    lien_de(tube[1], te, sizeof te);
    lien_de(m, m_t, sizeof m_t);
    struct stat st;
    fstat(tube[0], &st);
    snprintf(attendu, sizeof attendu, "pipe:[%lu]", (unsigned long)st.st_ino);
    char maps[64];
    snprintf(maps, sizeof maps, "/proc/%d/maps", getpid());
    verifier(strcmp(e_t, "anon_inode:[eventfd]") == 0 && strcmp(ep_t, "anon_inode:[eventpoll]") == 0 && strcmp(tl, attendu) == 0
                 && strcmp(te, attendu) == 0 && strcmp(m_t, maps) == 0,
             "anon_inode:[eventfd], anon_inode:[eventpoll], pipe:[inode] pour les deux bouts, /proc/<pid>/maps");
    snprintf(chemin, sizeof chemin, "/proc/self/fd/%d", tube[0]);
    int autre_bout = open(chemin, O_WRONLY);
    char x = 0;
    verifier(autre_bout >= 0 && write(autre_bout, "y", 1) == 1 && read(tube[0], &x, 1) == 1 && x == 'y',
             "open O_WRONLY du lien d'un bout de lecture : un bout d'ecriture du meme tube");
    close(autre_bout);
    int tube_chemin = open(chemin, O_PATH);
    lien_de(tube_chemin, t2, sizeof t2);
    verifier(tube_chemin >= 0 && strcmp(t2, attendu) == 0, "open O_PATH du lien d'un tube : pipe:[inode]");
    close(tube_chemin);
    snprintf(chemin, sizeof chemin, "/proc/self/fd/%d", ep);
    verifier(open(chemin, O_RDONLY) == -1 && errno == EACCES, "open du lien d'un epoll : EACCES");
    int ferme = dup(e);
    close(ferme);
    snprintf(chemin, sizeof chemin, "/proc/self/fd/%d", ferme);
    verifier(readlink(chemin, t, sizeof t) == -1 && errno == ENOENT && open(chemin, O_RDONLY) == -1 && errno == ENOENT,
             "un numero ferme : ENOENT");

    struct stat d;
    DIR *dir = opendir("/proc/self/fd");
    int n = 0, dt = 1, croissants = 1, precedent = -1, points = 0;
    struct dirent *x_;
    while (dir && (x_ = readdir(dir)) != NULL) {
        if (strcmp(x_->d_name, ".") == 0 || strcmp(x_->d_name, "..") == 0) {
            points++;
            continue;
        }
        n++;
        dt &= x_->d_type == DT_LNK;
        croissants &= atoi(x_->d_name) > precedent;
        precedent = atoi(x_->d_name);
    }
    if (dir)
        closedir(dir);
    stat("/proc/self/fd", &d);
    verifier(S_ISDIR(d.st_mode) && (d.st_mode & 07777) == 0500 && d.st_nlink == 2 && d.st_uid == getuid(),
             "/proc/self/fd : dr-x------, deux liens, a l'utilisateur");
    /* Sa taille : le nombre de descripteurs ouverts (celui de opendir, fermé
     * depuis, n'y est plus ; la liste l'avait). */
    verifier((long)d.st_size == n - 1, "/proc/self/fd : sa taille est le nombre de descripteurs");
    verifier(points == 2 && dt && croissants, "getdents de /proc/self/fd : . et .., puis les numeros, croissants, en DT_LNK");
    close(f);
    close(lu);
    close(ecrit);
    close(chemin_seul);
    close(e);
    close(ep);
    close(tube[0]);
    close(tube[1]);
    close(m);
}

static long long tics_de(struct timeval t)
{
    return t.tv_sec * 100LL + t.tv_usec / 10000;
}

static void gestionnaire_vide(int sig)
{
    (void)sig;
}

/* stat et status : ce qu'ils disent du processus, comparé à ce que disent
 * les appels système. Les comptes de stat entre deux getrusage : Linux
 * partage le temps de calcul du processus de la même façon pour les deux
 * (`thread_group_cputime_adjusted`), qui ne reculent jamais l'un par
 * rapport à l'autre. Les signaux : un gestionnaire de SIGUSR1 (attrapé, le
 * bit 9), SIGUSR2 ignoré (le bit 11), SIGHUP bloqué et envoyé au fil (en
 * attente : le bit 0). */
static char **arguments;

static void stat_et_status(void)
{
    char chemin[64], etat = 0, nom[64], t[4096], zone[256];
    unsigned long long c[53] = { 0 };
    long sm[7];
    struct rusage r1, r2;
    struct rlimit rss;
    sigset_t hup, avant;
    signal(SIGUSR1, gestionnaire_vide);
    signal(SIGUSR2, SIG_IGN);
    sigemptyset(&hup);
    sigaddset(&hup, SIGHUP);
    sigprocmask(SIG_BLOCK, &hup, &avant);
    raise(SIGHUP);
    snprintf(chemin, sizeof chemin, "/proc/%d/stat", getpid());
    getrusage(RUSAGE_SELF, &r1);
    int n = champs_de_stat(chemin, c, &etat, nom, sizeof nom);
    getrusage(RUSAGE_SELF, &r2);
    long pages = statm(sm) ? sm[0] : -1;
    verifier(n == 52 && c[1] == (unsigned long long)getpid() && strcmp(nom, "proc") == 0 && etat == 'R',
             "stat : 52 champs, le numero, le nom, R");
    verifier(c[4] == (unsigned long long)getppid() && c[5] == (unsigned long long)getpgrp() && c[6] == (unsigned long long)getsid(0),
             "stat : ppid, pgrp, session");
    verifier(tics_de(r1.ru_utime) <= (long long)c[14] && (long long)c[14] <= tics_de(r2.ru_utime)
             && tics_de(r1.ru_stime) <= (long long)c[15] && (long long)c[15] <= tics_de(r2.ru_stime)
             && (unsigned long long)r1.ru_minflt <= c[10] && c[10] <= (unsigned long long)r2.ru_minflt,
             "stat : utime, stime et minflt entre deux getrusage");
    struct timespec depuis;
    clock_gettime(CLOCK_BOOTTIME, &depuis);
    verifier((c[9] & 0x40) == 0 && c[20] == 1 && c[22] <= (unsigned long long)depuis.tv_sec * 100 + depuis.tv_nsec / 10000000
             && c[39] < (unsigned long long)sysconf(_SC_NPROCESSORS_CONF),
             "stat : drapeaux, un fil, starttime, processeur");
    getrlimit(RLIMIT_RSS, &rss);
    lire_tout("/proc/self/maps", cartes, sizeof cartes, sizeof cartes);
    struct ligne l;
    verifier(pages > 0 && c[23] == (unsigned long long)pages * 4096 && c[25] == rss.rlim_cur
             && trouver(c[28], &l, zone, sizeof zone) && strcmp(zone, "[stack]") == 0,
             "stat : vsize (statm), rsslim, startstack dans [stack]");
    verifier(c[48] == (unsigned long)arguments[0] && c[49] == c[50] && c[50] == (unsigned long)environ[0]
             && c[51] == getauxval(AT_EXECFN),
             "stat : arguments et environnement");
    verifier((c[31] & 1) && (c[32] & 1) && (c[33] & 1 << 11) && (c[34] & 1 << 9) && c[35] == 0,
             "stat : signaux en attente, bloques, ignores, attrapes ; wchan");
    verifier(c[38] == 17 && c[52] == 0, "stat : exit_signal SIGCHLD, exit_code 0");
    if (chez_nous)
        verifier(c[7] == 0 && (long long)c[8] == -1, "stat : pas de terminal");
    /* status, puis stat de nouveau, pour VmSize. */
    snprintf(chemin, sizeof chemin, "/proc/%d/status", getpid());
    lire_tout(chemin, t, sizeof t, sizeof t);
    pages = statm(sm) ? sm[0] : -1;
    verifier(ligne_de_status(t, "Pid", 10) == getpid() && ligne_de_status(t, "Tgid", 10) == getpid()
             && ligne_de_status(t, "PPid", 10) == getppid() && ligne_de_status(t, "Uid", 10) == getuid()
             && ligne_de_status(t, "Gid", 10) == getgid() && ligne_de_status(t, "Threads", 10) == 1
             && strstr(t, "\nState:\tR (running)\n"),
             "status : numeros, utilisateur, un fil, R (running)");
    long long taille = ligne_de_status(t, "VmSize", 10), rss_kio = ligne_de_status(t, "VmRSS", 10);
    verifier(taille == pages * 4 && rss_kio > 0 && ligne_de_status(t, "VmPeak", 10) >= taille
             && ligne_de_status(t, "VmHWM", 10) >= rss_kio && strstr(t, "\nVmSize:\t") && strstr(t, " kB\nVmLck:\t"),
             "status : VmSize (statm), VmRSS, VmPeak, VmHWM");
    verifier((ligne_de_status(t, "SigPnd", 16) & 1) && (ligne_de_status(t, "SigBlk", 16) & 1)
             && (ligne_de_status(t, "SigIgn", 16) & 1 << 11) && (ligne_de_status(t, "SigCgt", 16) & 1 << 9),
             "status : SigPnd, SigBlk, SigIgn, SigCgt");
    /* Cpus_allowed_list d'après sched_getaffinity. */
    cpu_set_t ens;
    char liste[256] = "", morceau[32];
    sched_getaffinity(0, sizeof ens, &ens);
    for (int i = 0; i < CPU_SETSIZE; i++) {
        if (!CPU_ISSET(i, &ens))
            continue;
        int j = i;
        while (j + 1 < CPU_SETSIZE && CPU_ISSET(j + 1, &ens))
            j++;
        snprintf(morceau, sizeof morceau, j > i ? "%s%d-%d" : "%s%d", *liste ? "," : "", i, j);
        strncat(liste, morceau, sizeof liste - strlen(liste) - 1);
        i = j;
    }
    char ligne_liste[300];
    snprintf(ligne_liste, sizeof ligne_liste, "\nCpus_allowed_list:\t%s\n", liste);
    verifier(strstr(t, ligne_liste) != NULL, "status : Cpus_allowed_list (sched_getaffinity)");
    if (chez_nous) {
        /* Chez nous, la liste exacte des lignes, dans l'ordre. */
        static const char *const noms[] = {
            "Name", "Umask", "State", "Tgid", "Ngid", "Pid", "PPid", "TracerPid", "Uid", "Gid", "FDSize", "Groups",
            "Kthread", "VmPeak", "VmSize", "VmLck", "VmPin", "VmHWM", "VmRSS", "RssAnon", "RssFile", "RssShmem",
            "VmData", "VmStk", "VmExe", "VmLib", "VmPTE", "VmSwap", "CoreDumping", "THP_enabled", "untag_mask",
            "Threads", "SigQ", "SigPnd", "ShdPnd", "SigBlk", "SigIgn", "SigCgt", "CapInh", "CapPrm", "CapEff",
            "CapBnd", "CapAmb", "NoNewPrivs", "Speculation_Store_Bypass", "SpeculationIndirectBranch",
            "Cpus_allowed", "Cpus_allowed_list", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches",
        };
        int k = 0, bon = 1;
        for (const char *p = t; *p && bon; p = strchr(p, '\n') + 1, k++) {
            size_t m = strcspn(p, ":");
            bon = k < (int)(sizeof noms / sizeof *noms) && strlen(noms[k]) == m && strncmp(p, noms[k], m) == 0;
        }
        verifier(bon && k == (int)(sizeof noms / sizeof *noms), "status : les lignes de Linux, dans l'ordre");
    }
    signal(SIGHUP, SIG_IGN); /* jette le SIGHUP en attente */
    sigprocmask(SIG_SETMASK, &avant, NULL);
    signal(SIGHUP, SIG_DFL);
    signal(SIGUSR1, SIG_DFL);
    signal(SIGUSR2, SIG_DFL);
}

/* « proc parti » (6f) : le fil principal finit le premier (pthread_exit),
 * un autre fil regarde alors /proc/<pid>. Linux le montre d'après la tâche
 * du fil principal, qui n'a plus de mémoire ni de descripteurs (mesuré
 * sous 6.18) : maps vide, statm à zéro, exe ENOENT, fd/ à root et vide ;
 * son comm reste, et le fil vivant garde tout dans /proc/<tid>. maps,
 * ouvert avant la fin du principal, garde la mémoire qu'il a trouvée à
 * l'ouverture (`proc_mem_open`). */
static pid_t pid_parti;
static int maps_ouvert = -1;

static void *apres_le_principal(void *a)
{
    char chemin[64], t[4096];
    pid_t tid = syscall(SYS_gettid);
    /* Le principal a effacé son numéro (pthread_join le guette) un peu
     * avant de quitter sa mémoire : exe le dit. */
    struct timespec ms = { 0, 1000000 };
    snprintf(chemin, sizeof chemin, "/proc/%d/exe", pid_parti);
    int parti = 0;
    for (int i = 0; i < 10000 && !parti; i++) {
        parti = readlink(chemin, t, sizeof t) == -1 && errno == ENOENT;
        if (!parti)
            nanosleep(&ms, NULL);
    }
    verifier(parti, "parti : exe du fil principal, ENOENT");
    /* stat et status d'après la tâche du principal : zombie (Linux le
     * garde jusqu'au recueil), compté parmi les fils, sans mémoire ;
     * drapeaux : dans sa sortie, morte (PF_EXITING, PF_POSTCOREDUMP,
     * PF_NOFREEZE). Il devient zombie un peu après avoir quitté sa
     * mémoire : attendre. */
    unsigned long long champ[53] = { 0 };
    char etat = 0, nom[32];
    snprintf(chemin, sizeof chemin, "/proc/%d/stat", pid_parti);
    int zombie = 0;
    for (int i = 0; i < 10000 && !zombie; i++) {
        zombie = champs_de_stat(chemin, champ, &etat, nom, sizeof nom) == 52 && etat == 'Z' && (champ[9] & 0x8000);
        if (!zombie)
            nanosleep(&ms, NULL);
    }
    verifier(zombie && champ[20] == 2 && champ[23] == 0 && (champ[9] & 0x800C) == 0x800C && champ[52] == 0 && champ[45] == 0,
             "parti : stat, zombie, deux fils, sans memoire, drapeaux de sa fin");
    snprintf(chemin, sizeof chemin, "/proc/%d/status", pid_parti);
    lire_tout(chemin, t, sizeof t, sizeof t);
    verifier(!strstr(t, "\nUmask:") && !strstr(t, "\nVmSize:") && strstr(t, "\nFDSize:\t0\n") && strstr(t, "\nState:\tZ (zombie)\n")
             && ligne_de_status(t, "Threads", 10) == 2,
             "parti : status, ni masque ni memoire, zombie, deux fils");
    snprintf(chemin, sizeof chemin, "/proc/%d/maps", pid_parti);
    verifier(lire_tout(chemin, t, sizeof t, sizeof t) == 0, "parti : maps vide");
    snprintf(chemin, sizeof chemin, "/proc/%d/statm", pid_parti);
    lire_tout(chemin, t, sizeof t, sizeof t);
    verifier(strcmp(t, "0 0 0 0 0 0 0\n") == 0, "parti : statm a zero");
    verifier(maps_ouvert >= 0 && read(maps_ouvert, t, sizeof t) > 0, "parti : maps ouvert avant, la memoire du processus");
    /* fd/ passe à root (`task_dump_owner`), mais un fil du même processus
     * le lit toujours (`proc_fd_permission`) : vide. */
    struct stat st, m, c;
    snprintf(chemin, sizeof chemin, "/proc/%d/fd", pid_parti);
    verifier(stat(chemin, &st) == 0 && st.st_uid == 0 && st.st_mode == (S_IFDIR | 0500) && entrees(chemin) == 0,
             "parti : fd/ a root, vide");
    snprintf(chemin, sizeof chemin, "/proc/%d/fd/0", pid_parti);
    verifier(erreur(readlink(chemin, t, sizeof t)) == ENOENT, "parti : fd/0, ENOENT");
    /* exe d'un processus dont le fil principal est parti : plus de fichier, ENOENT ; mais `do_readlinkat`
     * a poussé l'heure d'accès du lien avant (`touch_atime`, puis `vfs_readlink`). Celui de task/<tid>/,
     * un inode que la boucle d'attente plus haut n'a pas lu. Un autre lecteur de /proc a pu pousser
     * l'heure avant nous (relatime ne le refait pas) : alors rien à juger, et on le dit. */
    snprintf(chemin, sizeof chemin, "/proc/%d/task/%d/exe", pid_parti, pid_parti);
    struct stat exe_avant, exe_apres;
    if (lstat(chemin, &exe_avant) == 0 && meme_date(exe_avant.st_atim, exe_avant.st_mtim)) {
        usleep(100000);
        int e = erreur(readlink(chemin, t, sizeof t));
        verifier(e == ENOENT && lstat(chemin, &exe_apres) == 0
                 && en_secondes(exe_apres.st_atim) >= en_secondes(exe_avant.st_mtim) + 0.05,
                 "parti : exe, ENOENT, et l'heure d'acces du lien poussee quand meme");
    } else {
        printf("[linux] proc : parti : exe, heure d'acces : saute (un autre lecteur de /proc l'avait deja poussee)\n");
    }
    /* chdir et fchdir y entrent aussi (`proc_fd_permission`, par
     * `inode_permission`). */
    int ici = open(".", O_RDONLY | O_DIRECTORY);
    snprintf(chemin, sizeof chemin, "/proc/%d/fd", pid_parti);
    int dfd = open(chemin, O_RDONLY | O_DIRECTORY);
    int entre = chdir(chemin) == 0 && fchdir(ici) == 0 && dfd >= 0 && fchdir(dfd) == 0 && fchdir(ici) == 0;
    verifier(entre, "parti : chdir et fchdir vers fd/, permis au processus");
    close(dfd);
    close(ici);
    /* L'horloge de calcul du fil parti se lit encore (Linux garde sa tâche
     * jusqu'à la fin du groupe), et celle du processus. */
    struct timespec h;
    clockid_t fil_parti = (clockid_t)((~(unsigned)pid_parti << 3) | 4 | 2), processus_parti = (clockid_t)((~(unsigned)pid_parti << 3) | 2);
    verifier(clock_gettime(fil_parti, &h) == 0 && clock_gettime(processus_parti, &h) == 0,
             "parti : son horloge de calcul et celle du processus se lisent");
    /* Ce qui n'est pas un dossier 0555 passe à root, sous task/<pid> aussi. */
    snprintf(chemin, sizeof chemin, "/proc/%d/maps", pid_parti);
    int r = stat(chemin, &m);
    snprintf(chemin, sizeof chemin, "/proc/%d/task/%d/comm", pid_parti, pid_parti);
    r |= stat(chemin, &c);
    snprintf(chemin, sizeof chemin, "/proc/%d/task/%d", pid_parti, pid_parti);
    r |= stat(chemin, &st);
    verifier(r == 0 && m.st_uid == 0 && c.st_uid == 0 && st.st_uid == getuid(),
             "parti : maps et task/<pid>/comm a root, task/<pid> a lui");
    snprintf(chemin, sizeof chemin, "/proc/%d/comm", pid_parti);
    lire_tout(chemin, t, sizeof t, sizeof t);
    verifier(strcmp(t, "proc\n") == 0 && entrees("/proc/self/task") == 2, "parti : son comm reste, et sa place dans task/");
    snprintf(chemin, sizeof chemin, "/proc/%d/maps", tid);
    int carte = lire_tout(chemin, t, sizeof t, sizeof t) > 0;
    snprintf(chemin, sizeof chemin, "/proc/%d/exe", tid);
    verifier(carte && readlink(chemin, t, sizeof t) > 0, "parti : le fil vivant garde maps et exe");
    printf("[linux] proc parti : toutes les verifications : %s\n", echecs ? "ECHEC" : "ok");
    exit(echecs != 0);
    return a;
}

static int principal_parti(void)
{
    char chemin[64];
    pid_parti = getpid();
    snprintf(chemin, sizeof chemin, "/proc/%d/maps", pid_parti);
    maps_ouvert = open(chemin, O_RDONLY);
    pthread_t f;
    if (pthread_create(&f, NULL, apres_le_principal, NULL) != 0)
        return 1;
    pthread_exit(NULL);
}

/* Les nombres de `p`, chacun après une espace (`seq_put_decimal_ull`), et
 * rien d'autre : leur nombre (-1 sinon), les `max` premiers dans `v`, leur
 * somme dans `*somme`. */
static int nombres(const char *p, unsigned long long *v, int max, unsigned long long *somme)
{
    int n = 0;
    *somme = 0;
    while (*p) {
        if (p[0] != ' ' || p[1] < '0' || p[1] > '9')
            return -1;
        char *f;
        unsigned long long x = strtoull(p + 1, &f, 10);
        if (n < max)
            v[n] = x;
        *somme += x;
        n++;
        p = f;
    }
    return n;
}

/* /proc/stat, découpé (`show_stat`, fs/proc/stat.c). */
struct stat_noyau {
    int forme;                          /* toutes les lignes, dans l'ordre */
    unsigned long long cpu[10];         /* la ligne « cpu  » (la machine) */
    int cpus;                           /* les lignes cpuN */
    unsigned long long somme_cpus[10];
    int colonnes_intr;
    unsigned long long intr, irq0, somme_intr;
    unsigned long long ctxt, btime, processes, running, blocked;
    unsigned long long softirq[10], total_softirq, somme_softirq;
};

static int lire_stat(struct stat_noyau *s)
{
    static char t[1 << 16];
    static const char *const suite[] = { "intr ", "ctxt ", "btime ", "processes ", "procs_running ", "procs_blocked ", "softirq " };
    memset(s, 0, sizeof *s);
    size_t n = lire_tout("/proc/stat", t, sizeof t, 7);
    if (n == 0 || n >= sizeof t - 1)
        return 0;
    int etape = 0, forme = 1;
    long precedent = -1;
    unsigned long long v[11], somme;
    for (char *l = t; *l && forme;) {
        char *fin = strchr(l, '\n');
        if (!fin)
            break;
        *fin = 0;
        if (etape == 0) {
            forme = strncmp(l, "cpu  ", 5) == 0 && nombres(l + 4, s->cpu, 10, &somme) == 10;
            etape = 1;
        } else if (etape == 1 && !strncmp(l, "cpu", 3) && l[3] >= '0' && l[3] <= '9') {
            char *f;
            long k = strtol(l + 3, &f, 10);
            forme = k > precedent && nombres(f, v, 10, &somme) == 10;
            precedent = k;
            for (int i = 0; i < 10; i++)
                s->somme_cpus[i] += v[i];
            s->cpus++;
        } else {
            etape += etape == 1;
            int k = etape - 2, c = -1;
            size_t lg = k < 7 ? strlen(suite[k]) : 0;
            if (k < 7 && !strncmp(l, suite[k], lg))
                c = nombres(l + lg - 1, v, k == 6 ? 11 : k == 0 ? 2 : 1, &somme);
            switch (k) {
            case 0:
                s->colonnes_intr = c - 1;
                s->intr = v[0];
                s->irq0 = c >= 2 ? v[1] : 0;
                s->somme_intr = somme - v[0];
                forme = c >= 1;
                break;
            case 1: s->ctxt = v[0]; break;
            case 2: s->btime = v[0]; break;
            case 3: s->processes = v[0]; break;
            case 4: s->running = v[0]; break;
            case 5: s->blocked = v[0]; break;
            case 6:
                s->total_softirq = v[0];
                s->somme_softirq = somme - v[0];
                memcpy(s->softirq, v + 1, sizeof s->softirq);
                forme = c == 11;
                break;
            default: forme = 0;
            }
            forme &= k == 0 || k == 6 || c == 1;
            etape++;
        }
        l = fin + 1;
    }
    s->forme = forme && etape == 9;
    return 1;
}

/* Le nombre de processeurs possibles (/sys/devices/system/cpu/possible :
 * « 0-3 » ou « 0 »). */
static int possibles(void)
{
    char t[64];
    lire_tout("/sys/devices/system/cpu/possible", t, sizeof t, sizeof t);
    char *tiret = strchr(t, '-');
    return atoi(tiret ? tiret + 1 : t) + 1;
}

static double temps_de(int horloge)
{
    struct timespec t;
    clock_gettime(horloge, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* Les temps de calcul du programme, en secondes : en anneau 3, dans le noyau. */
static double calcul(int noyau)
{
    struct rusage r;
    getrusage(RUSAGE_SELF, &r);
    struct timeval t = noyau ? r.ru_stime : r.ru_utime;
    return t.tv_sec + t.tv_usec / 1e6;
}

static void *fil_vide(void *a)
{
    return a;
}

/* /proc/uptime : « S.CC S.CC\n » (`uptime_proc_show`). */
static int lire_uptime(double *depuis, double *repos)
{
    char t[128];
    lire_tout("/proc/uptime", t, sizeof t, 1);
    const char *p = t;
    double d[2];
    for (int i = 0; i < 2; i++) {
        char *f;
        unsigned long long e = strtoull(p, &f, 10);
        if (f == p || f[0] != '.' || f[1] < '0' || f[1] > '9' || f[2] < '0' || f[2] > '9' || f[3] != (i ? '\n' : ' '))
            return 0;
        d[i] = e + ((f[1] - '0') * 10 + f[2] - '0') / 100.0;
        p = f + 4;
    }
    *depuis = d[0];
    *repos = d[1];
    return *p == 0;
}

/* /proc/stat et /proc/uptime : ce qu'en lisent top, uptime ou Bun
 * (`os.cpus()`, `os.uptime()`). Les valeurs bougent avec toute la
 * machine : on vérifie leur forme, et qu'elles avancent avec ce que fait
 * le programme ; leur valeur exacte, chez nous seulement. */
static void comptes_du_noyau(void)
{
    struct stat p;
    verifier(stat("/proc/stat", &p) == 0 && p.st_mode == (S_IFREG | 0444) && p.st_size == 0 && p.st_uid == 0
             && stat("/proc/uptime", &p) == 0 && p.st_mode == (S_IFREG | 0444) && p.st_size == 0,
             "/proc/stat et /proc/uptime : fichiers 0444 de root, taille 0");
    struct stat_noyau a, b;
    int n = possibles();
    long en_service = sysconf(_SC_NPROCESSORS_ONLN);
    verifier(lire_stat(&a) && a.forme && a.cpus == en_service,
             "/proc/stat : cpu, une ligne par processeur en service, intr, ctxt, btime, processes, procs_running, "
             "procs_blocked, softirq");
    int sommes = 1;
    for (int i = 0; i < 10; i++)
        sommes &= a.somme_cpus[i] + a.cpus >= a.cpu[i];
    verifier(sommes && a.intr >= a.somme_intr && a.total_softirq == a.somme_softirq && a.running >= 1,
             "/proc/stat : cpu au plus la somme des cpuN (plus un par processeur), intr au moins ses IRQ, "
             "softirq la somme des sortes, procs_running >= 1");
    double rt = temps_de(CLOCK_REALTIME), bt = temps_de(CLOCK_BOOTTIME);
    verifier((double)a.btime > rt - bt - 1.5 && (double)a.btime < rt - bt + 1.5, "/proc/stat : btime, la date du demarrage");
    if (chez_nous) {
        /* nr_irqs (`arch_probe_nr_irqs`) : 24 broches d'IO-APIC sous QEMU. */
        int irqs = 24 + 16 + 8 * n + 24 * 16;
        if (irqs > 256 * n)
            irqs = 256 * n;
        /* Le tic : LOC (le timer de l'APIC, en plus des IRQ), ou l'IRQ 0
         * (le PIT, quand le timer de l'APIC n'a pas pu être étalonné : sans
         * TSC fiable). */
        verifier(a.colonnes_intr == irqs && (a.intr > a.somme_intr || a.irq0 > 0),
                 "chez nous, intr : une colonne par IRQ de Linux ; le tic, LOC en plus ou l'IRQ 0 (le PIT)");
        verifier(a.cpu[1] == 0 && a.cpu[4] == 0 && a.cpu[5] == 0 && a.cpu[7] == 0 && a.cpu[8] == 0 && a.cpu[9] == 0
                 && a.blocked == 0,
                 "chez nous, nice, iowait, irq, steal, guest, guest_nice et procs_blocked : 0");
        /* Le vidage de la boucle locale tient seul la place d'un softirq
         * (NET_RX) ; zéro fois si rien n'est encore passé par lo. */
        int autres = 0;
        for (int i = 0; i < 10; i++)
            autres += i != 3 && a.softirq[i] != 0;
        verifier(autres == 0, "chez nous, softirq : NET_RX seul (la boucle locale)");
    } else {
        verifier(a.colonnes_intr >= 16, "intr : au moins les 16 IRQ ISA");
    }

    /* Une tâche créée, un processus puis un fil (`total_forks`) ; chez
     * nous, fork attend 6l. */
    pid_t f = fork();
    if (f == 0)
        _exit(0);
    if (f > 0)
        waitpid(f, NULL, 0);
    lire_stat(&b);
    int processus = f > 0 ? b.processes >= a.processes + 1 : chez_nous;
    pthread_t fil;
    pthread_create(&fil, NULL, fil_vide, NULL);
    pthread_join(fil, NULL);
    lire_stat(&a);
    verifier(processus && a.processes >= b.processes + 1, "/proc/stat : processes compte chaque fork et chaque fil");

    /* Du calcul en anneau 3, puis dans le noyau (lire /dev/zero) : la
     * machine en compte au moins la moitié (les tics). */
    static volatile unsigned long x;
    double u = calcul(0);
    while (calcul(0) - u < 0.3)
        for (int i = 0; i < 1000000; i++)
            x += i;
    u = calcul(0) - u;
    lire_stat(&b);
    static char zeros[1 << 20];
    int z = open("/dev/zero", O_RDONLY);
    double s = calcul(1);
    while (calcul(1) - s < 0.3 && read(z, zeros, sizeof zeros) > 0)
        ;
    close(z);
    s = calcul(1) - s;
    struct stat_noyau c;
    lire_stat(&c);
    verifier(b.cpu[0] - a.cpu[0] >= u * 50 && c.cpu[2] - b.cpu[2] >= s * 50,
             "/proc/stat : user et system avancent avec le calcul du programme");

    /* Un sommeil : du repos (idle), des bascules, et /proc/uptime. */
    double avant = temps_de(CLOCK_BOOTTIME);
    double depuis, repos;
    int uptime = lire_uptime(&depuis, &repos);
    double apres = temps_de(CLOCK_BOOTTIME);
    verifier(uptime && depuis >= avant - 0.01 && depuis <= apres && repos <= depuis * n + 0.01 * n,
             "/proc/uptime : S.CC S.CC, le temps depuis le demarrage (CLOCK_BOOTTIME), le repos au plus autant par processeur");
    /* Un seul sommeil chez nous, où personne d'autre ne calcule. Sur l'hôte,
     * une compilation peut occuper tous les processeurs pendant 200 ms (0
     * centième de repos, mesuré sur douze) : cinquante, au plus. */
    struct timespec deux_dixiemes = { 0, 200000000 };
    int repose = 0;
    for (int i = 0; i < (chez_nous ? 1 : 50) && !repose; i++) {
        if (i > 0)
            lire_stat(&c);
        nanosleep(&deux_dixiemes, NULL);
        lire_stat(&a);
        repose = a.cpu[3] >= c.cpu[3] + 10 && a.ctxt >= c.ctxt + 2;
    }
    verifier(repose, "/proc/stat : un sommeil fait du repos et des bascules");
    /* Le repos de /proc/uptime est celui de /proc/stat (`get_idle_time`),
     * lu entre deux lectures de /proc/stat : entre les deux. */
    lire_uptime(&depuis, &repos);
    lire_stat(&b);
    unsigned long long centiemes = (unsigned long long)(repos * 100 + 0.5);
    verifier(a.cpu[3] <= centiemes && centiemes <= b.cpu[3], "/proc/uptime : le repos de /proc/stat");
}

int main(int argc, char **argv)
{
    arguments = argv;
    if (argc == 2 && strcmp(argv[1], "cible") == 0) {
        char t[16];
        int k = snprintf(t, sizeof t, "%d", getpid());
        int fd = open("/tmp/proc-cible.tmp", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (write(fd, t, k) != k)
            return 1;
        close(fd);
        rename("/tmp/proc-cible.tmp", "/tmp/proc-cible.pid");
        struct timespec deux_cents = { 0, 200000000 };
        nanosleep(&deux_cents, NULL);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "autre") == 0)
        return autre();
    if (argc == 2 && strcmp(argv[1], "parti") == 0)
        return principal_parti();
    chez_nous = access("/etc/bonjour.txt", F_OK) == 0;
    printf("[linux] proc : debut\n"); /* le tampon de stdout, alloue avant de lire les cartes */
    carte();
    lectures();
    memoire();
    arborescence();
    modifications();
    sys();
    stat_et_status();
    fils();
    descripteurs();
    fdinfo();
    inodes();
    comptes_du_noyau();
    cpuinfo();
    printf("[linux] proc : toutes les verifications : %s\n", echecs ? "ECHEC" : "ok");
    return echecs != 0;
}
