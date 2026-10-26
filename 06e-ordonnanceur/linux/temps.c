/*
 * L'heure, vue d'un programme : clock_gettime, clock_getres,
 * gettimeofday, time. Il tourne dans notre noyau et sur l'hôte (make
 * tests-hote), et n'affiche que des faits vrais des deux côtés : jamais
 * l'heure elle-même, qui change, ni la résolution exacte (une
 * nanoseconde sous Linux, et chez nous quand le TSC est fiable ; sinon un
 * tic : on vérifie seulement qu'elle ne dépasse pas une milliseconde).
 */
#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int echecs;

static void verifier(int ok, const char *quoi)
{
    printf("[linux] temps : %s : %s\n", quoi, ok ? "ok" : "ECHEC");
    echecs += !ok;
}

static long long ns(struct timespec t)
{
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

/* Les horloges de calcul encodées (posix-cpu-timers.c) : le pid ou le tid
 * complémenté, décalé de trois bits, le bit 2 pour un fil, la mesure dans
 * les bits 0 et 1 (PROF 0, VIRT 1, SCHED 2 ; 3 avec le bit 2 : aucune). Le
 * calcul en non signé : décaler un int négatif n'est pas défini en C. */
#define HORLOGE_PROCESSUS(pid, mesure) ((clockid_t)((~(unsigned)(pid) << 3) | (mesure)))
#define HORLOGE_FIL(tid, mesure) ((clockid_t)((~(unsigned)(tid) << 3) | 4 | (mesure)))
#define PROF 0
#define VIRT 1
#define SCHED 2

static long erreur(long r)
{
    return r == -1 ? -errno : r;
}

static long long lire(clockid_t c)
{
    struct timespec t;
    return clock_gettime(c, &t) == 0 ? ns(t) : -errno;
}

static void calculer(long long duree)
{
    long long debut = lire(CLOCK_THREAD_CPUTIME_ID);
    volatile unsigned long somme = 0;
    while (lire(CLOCK_THREAD_CPUTIME_ID) - debut < duree)
        for (int i = 0; i < 10000; i++)
            somme += i;
}

/* Ce que la glibc fait des horloges de calcul : clock_getcpuclockid les
 * encode, et les vérifie par clock_getres (-6 pour le pid 0, mesuré par
 * strace sous Linux 6.18) ; puis les mêmes par l'appel brut, et les
 * horloges PROF et VIRT. */
static void horloges_de_calcul(void)
{
    clockid_t c = 0;
    struct timespec res;
    long long avant = lire(CLOCK_PROCESS_CPUTIME_ID);
    int r = clock_getcpuclockid(0, &c);
    verifier(r == 0 && c == -6 && lire(c) >= avant, "clock_getcpuclockid(0) : -6, lue par clock_gettime");
    verifier(clock_getcpuclockid(0x0fffffff, &c) == ESRCH, "clock_getcpuclockid d'un pid qui n'existe pas : ESRCH");
    long g1 = erreur(syscall(SYS_clock_getres, HORLOGE_PROCESSUS(0, 3), &res));
    long g2 = erreur(syscall(SYS_clock_getres, HORLOGE_FIL(0, 3), &res));
    long g3 = erreur(syscall(SYS_clock_gettime, HORLOGE_FIL(0, 3), &res));
    long g4 = erreur(syscall(SYS_clock_gettime, HORLOGE_PROCESSUS(0x0fffffff, SCHED), &res));
    long g5 = erreur(syscall(SYS_clock_gettime, HORLOGE_FIL(0x0fffffff, SCHED), &res));
    verifier(g1 == -EINVAL && g2 == -EINVAL && g3 == -EINVAL && g4 == -EINVAL && g5 == -EINVAL,
             "clock_getres et clock_gettime : descripteur, mesure 3, pid ou tid absent : EINVAL");

    /* PROF et VIRT : comptées au tic (sa durée : 1 ms chez nous, et sous le
     * Linux de référence, HZ 1000 ; 4 ms sous celui de WSL, HZ 250) ; PROF
     * au moins VIRT, et elles avancent. */
    struct timespec res_prof = { 0, 0 }, res_virt = { 0, 0 };
    clock_getres(HORLOGE_PROCESSUS(0, PROF), &res_prof);
    clock_getres(HORLOGE_FIL(0, VIRT), &res_virt);
    verifier(res_prof.tv_sec == 0 && res_prof.tv_nsec == res_virt.tv_nsec && res_prof.tv_nsec >= 1000000
             && res_prof.tv_nsec <= 10000000, "PROF et VIRT : la finesse d'un tic");
    /* SCHED (CLOCK_PROCESS_CPUTIME_ID, CLOCK_THREAD_CPUTIME_ID, et leurs formes de pid) : 1 ns,
     * quelle que soit l'horloge de l'ordonnanceur (`posix_cpu_clock_getres`). */
    struct timespec res_processus = { 9, 9 }, res_fil_sched = { 9, 9 }, res_sched = { 9, 9 };
    long r1 = erreur(clock_getres(CLOCK_PROCESS_CPUTIME_ID, &res_processus));
    long r2 = erreur(clock_getres(CLOCK_THREAD_CPUTIME_ID, &res_fil_sched));
    long r3 = erreur(clock_getres(HORLOGE_PROCESSUS(0, SCHED), &res_sched));
    verifier(r1 == 0 && r2 == 0 && r3 == 0 && res_processus.tv_sec == 0 && res_processus.tv_nsec == 1 && res_fil_sched.tv_sec == 0
             && res_fil_sched.tv_nsec == 1 && res_sched.tv_sec == 0 && res_sched.tv_nsec == 1,
             "SCHED (calcul du processus et du fil) : 1 ns, la finesse que Linux annonce toujours");
    long long virt = lire(HORLOGE_PROCESSUS(0, VIRT)), prof = lire(HORLOGE_PROCESSUS(0, PROF));
    long long virt_fil = lire(HORLOGE_FIL(0, VIRT)), prof_fil = lire(HORLOGE_FIL(0, PROF));
    calculer(50000000);
    long long prof_apres = lire(HORLOGE_PROCESSUS(0, PROF)), prof_fil_apres = lire(HORLOGE_FIL(0, PROF));
    verifier(virt >= 0 && prof >= virt && virt_fil >= 0 && prof_fil >= virt_fil && prof_apres > prof && prof_fil_apres > prof_fil,
             "PROF au moins VIRT, et PROF avance avec le calcul, du processus et du fil");
}

int main(void)
{
    struct timespec reel, mono, cpu, res, avant, apres;
    clock_gettime(CLOCK_REALTIME, &reel);
    /* Le 1er janvier 2024 et le 1er janvier 2100, en secondes depuis 1970. */
    verifier(reel.tv_sec > 1704067200 && reel.tv_sec < 4102444800 && reel.tv_nsec < 1000000000,
             "date plausible (entre 2024 et 2100)");

    /* Mille lectures : MONOTONIC ne recule jamais. */
    int recule = 0;
    clock_gettime(CLOCK_MONOTONIC, &avant);
    for (int i = 0; i < 1000; i++) {
        clock_gettime(CLOCK_MONOTONIC, &apres);
        recule |= ns(apres) < ns(avant);
        avant = apres;
    }
    verifier(!recule, "CLOCK_MONOTONIC ne recule pas");

    /* Un calcul d'au moins quelques millisecondes : le temps de calcul et le
     * temps monotone avancent tous les deux. */
    struct timespec cpu_avant, mono_avant;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_avant);
    clock_gettime(CLOCK_MONOTONIC, &mono_avant);
    volatile unsigned long somme = 0;
    do {
        for (int i = 0; i < 100000; i++)
            somme += i;
        clock_gettime(CLOCK_MONOTONIC, &mono);
    } while (ns(mono) - ns(mono_avant) < 5000000);
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu);
    verifier(ns(cpu) > ns(cpu_avant), "CLOCK_PROCESS_CPUTIME_ID avance avec le calcul");

    verifier(clock_getres(CLOCK_MONOTONIC, &res) == 0 && res.tv_sec == 0 && res.tv_nsec > 0 && res.tv_nsec <= 1000000,
             "resolution de CLOCK_MONOTONIC d'une milliseconde au plus");
    /* Une horloge qui se dit fine (une nanoseconde, sous Linux comme chez
     * nous avec le TSC) doit l'être : sur 1000 paires de lectures de
     * suite, au moins un écart non nul et de moins de 100 µs. Une
     * horloge au tic n'en a que de nuls ou d'un tic. */
    if (res.tv_nsec == 1) {
        int fin = 0;
        for (int i = 0; i < 1000 && !fin; i++) {
            struct timespec a, b;
            clock_gettime(CLOCK_MONOTONIC, &a);
            clock_gettime(CLOCK_MONOTONIC, &b);
            long long d = ns(b) - ns(a);
            fin = d > 0 && d < 100000;
        }
        verifier(fin, "CLOCK_MONOTONIC a la nanoseconde (resolution 1 ns)");
    } else {
        printf("[linux] temps : CLOCK_MONOTONIC au tic (resolution %ld ns)\n", res.tv_nsec);
    }
    verifier(clock_getres(CLOCK_REALTIME, NULL) == 0, "clock_getres sans resultat");

    /* gettimeofday et time disent la même date que CLOCK_REALTIME, à une
     * seconde près. */
    struct timeval tv;
    gettimeofday(&tv, NULL);
    clock_gettime(CLOCK_REALTIME, &reel);
    verifier(tv.tv_usec < 1000000 && reel.tv_sec - tv.tv_sec <= 1 && reel.tv_sec >= tv.tv_sec,
             "gettimeofday d'accord avec CLOCK_REALTIME");
    time_t t = 0;
    time_t r = time(&t);
    /* Sur l'hôte, time() lit l'horloge grossière (le vDSO,
     * CLOCK_REALTIME_COARSE, en retard d'un tic au plus) : juste après un
     * changement de seconde, il peut encore dire la précédente. */
    verifier(r == t && r - reel.tv_sec <= 1 && r >= reel.tv_sec - 1, "time d'accord avec CLOCK_REALTIME");

    struct timespec grossier;
    clock_gettime(CLOCK_MONOTONIC_COARSE, &grossier);
    clock_gettime(CLOCK_MONOTONIC, &mono);
    verifier(ns(mono) - ns(grossier) < 20000000 && ns(mono) - ns(grossier) > -20000000,
             "CLOCK_MONOTONIC_COARSE proche de CLOCK_MONOTONIC");
    clock_gettime(CLOCK_BOOTTIME, &apres);
    verifier(ns(apres) >= ns(mono), "CLOCK_BOOTTIME au moins CLOCK_MONOTONIC");
    /* sysinfo dit la même durée, en secondes : celle qui est entamée compte. */
    struct sysinfo machine;
    int lue = sysinfo(&machine);
    struct timespec ensuite;
    clock_gettime(CLOCK_BOOTTIME, &ensuite);
    verifier(lue == 0 && machine.uptime >= apres.tv_sec + (apres.tv_nsec > 0) && machine.uptime <= ensuite.tv_sec + (ensuite.tv_nsec > 0),
             "sysinfo : la duree de marche de CLOCK_BOOTTIME, la seconde entamee comptee");

    errno = 0;
    verifier(clock_gettime(99, &reel) == -1 && errno == EINVAL, "horloge inconnue : EINVAL");

    horloges_de_calcul();

    printf("[linux] temps : toutes les verifications : %s\n", echecs ? "ECHEC" : "ok");
    return echecs != 0;
}
