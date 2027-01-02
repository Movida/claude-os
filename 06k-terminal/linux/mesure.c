/* mesure : ce que coûtent trois chemins du noyau (6k), pour voir une
 * modification les ralentir : un appel système qui ne fait rien
 * (getppid), une faute de page servie (la première écriture d'une page
 * anonyme), un aller-retour entre deux fils par deux tubes (quatre appels,
 * deux réveils, deux bascules).
 *
 * `make mesure` le lance avec -icount shift=0,sleep=off et un seul
 * processeur : l'horloge de la machine avance alors d'une nanoseconde par
 * INSTRUCTION exécutée, et les nanosecondes affichées sont des
 * instructions. Le compte ne dépend ni de la machine ni de sa charge : à
 * l'unité près pour l'appel et la faute, à 1 % pour les tubes. Au
 * chronomètre, le même noyau varie de 10 % d'un démarrage à l'autre, et
 * l'on n'y verrait pas ce que l'on cherche. Ce qu'il ne dit pas : le temps.
 * Une instruction qui manque le cache en vaut cent autres.
 *
 * LE MINIMUM de neuf tours, pas la moyenne : ce qui dérange un tour (le
 * tic de l'horloge, le réseau) ne fait qu'ajouter. Les deux fils sont
 * épinglés sur le même processeur : chaque réveil est alors suivi d'une
 * bascule, au lieu de dépendre du processeur choisi pour l'autre.
 *
 * Compilé avec gcc -static ; sur l'hôte aussi (make tests-hote), où ces
 * nombres sont de vraies nanosecondes, et ne se comparent pas. */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define TOURS 9
#define APPELS 100000
#define PROJECTIONS 20
#define PAGES 256
#define ALLERS_RETOURS 2000

/* Une mesure faussée ne doit pas passer pour une mesure. */
static void exiger(int vrai, const char *quoi)
{
    if (vrai)
        return;
    printf("[linux] mesure : ECHEC : %s\n", quoi);
    exit(1);
}

static long ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000L + t.tv_nsec;
}

static long appels(void)
{
    long debut = ns();
    for (int i = 0; i < APPELS; i++)
        getppid();
    return ns() - debut;
}

/* Seules les écritures sont chronométrées : ni mmap, ni munmap. Une
 * projection neuve à chaque fois, donc aussi ses tables de pages : c'est
 * ce que paie un programme qui démarre. */
static long fautes(void)
{
    long total = 0;
    for (int i = 0; i < PROJECTIONS; i++) {
        volatile char *p = mmap(NULL, PAGES * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        exiger(p != MAP_FAILED, "mmap");
        long debut = ns();
        for (int j = 0; j < PAGES; j++)
            p[j * 4096] = 1;
        total += ns() - debut;
        munmap((void *)p, PAGES * 4096);
    }
    return total;
}

static int aller[2], retour[2];

static void *echo(void *arg)
{
    char c;
    while (read(aller[0], &c, 1) == 1)
        exiger(write(retour[1], &c, 1) == 1, "write de l'echo");
    return arg;
}

static long tubes(void)
{
    char c = 0;
    long debut = ns();
    for (int i = 0; i < ALLERS_RETOURS; i++)
        exiger(write(aller[1], &c, 1) == 1 && read(retour[0], &c, 1) == 1, "un aller-retour");
    return ns() - debut;
}

/* Le meilleur de TOURS tours, pour une opération, arrondi. */
static long meilleur(long (*tour)(void), long operations)
{
    long m = tour();
    for (int i = 1; i < TOURS; i++) {
        long t = tour();
        if (t < m)
            m = t;
    }
    return (m + operations / 2) / operations;
}

int main(void)
{
    /* Le fil créé ensuite hérite du masque. */
    cpu_set_t c;
    CPU_ZERO(&c);
    CPU_SET(sched_getcpu(), &c);
    exiger(sched_setaffinity(0, sizeof c, &c) == 0, "sched_setaffinity");
    pthread_t fil;
    exiger(pipe(aller) == 0 && pipe(retour) == 0, "pipe");
    exiger(pthread_create(&fil, NULL, echo, NULL) == 0, "pthread_create");

    printf("[linux] mesure : getppid %ld ns\n", meilleur(appels, APPELS));
    printf("[linux] mesure : faute de page %ld ns\n", meilleur(fautes, PROJECTIONS * PAGES));
    printf("[linux] mesure : aller-retour par tubes %ld ns\n", meilleur(tubes, ALLERS_RETOURS));

    close(aller[1]);
    pthread_join(fil, NULL);
    return 0;
}
