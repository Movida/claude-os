/* marque : laisse partout une marque, que la trace du noyau ne doit jamais
 * contenir (6k, make tests-trace).
 *
 * La trace peut porter sur claude, qui a un jeton dans son environnement et
 * en mémoire. Elle ne note que des numéros, des durées et des adresses ;
 * encore faut-il le vérifier sur ce qu'elle écrit vraiment, et pas sur ce
 * qu'on croit y avoir mis. Ce programme joue claude : la marque, qu'il
 * reçoit en argument et par la variable MARQUE, passe partout où un jeton
 * passerait :
 *   - 32 Mio de sa mémoire, qu'il rend ensuite (ce que prendrait un anneau
 *     qu'on n'aurait pas mis à zéro) ;
 *   - un tube et un fichier : le noyau la copie, dans les deux sens ;
 *   - un chemin, que le noyau lit et n'ouvre pas ;
 *   - les six arguments d'un appel système, à la place des nombres attendus.
 * Puis l'hôte la cherche dans la copie de la trace (outils/essai-trace).
 *
 * UN SEUL ENDROIT la garde, et c'est voulu : le nom que le programme se
 * donne (PR_SET_NAME), 15 octets, dans la table des noms. L'hôte doit l'y
 * trouver : sans cela, ne rien trouver ailleurs prouverait seulement qu'il
 * cherche mal.
 *
 * Compilé avec gcc -static ; sur l'hôte aussi (make tests-hote). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MARQUE 8 /* sa longueur : un mot du processeur */
#define MEMOIRE (32 << 20)
#define TUBE 4096

static void exiger(int vrai, const char *quoi)
{
    if (vrai)
        return;
    printf("[linux] marque : ECHEC : %s (errno %d)\n", quoi, errno);
    exit(1);
}

int main(int argc, char **argv)
{
    const char *env = getenv("MARQUE");
    exiger(argc == 2 && env && strcmp(argv[1], env) == 0 && strlen(env) == MARQUE, "MARQUE=m marque m, huit octets");
    const char *marque = argv[1];
    char bloc[TUBE], relu[TUBE];
    for (int i = 0; i < TUBE; i++)
        bloc[i] = marque[i % MARQUE];

    char *p = mmap(NULL, MEMOIRE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    exiger(p != MAP_FAILED, "mmap");
    for (int i = 0; i < MEMOIRE; i += TUBE)
        memcpy(p + i, bloc, TUBE);

    int tube[2];
    exiger(pipe(tube) == 0, "pipe");
    exiger(write(tube[1], p, TUBE) == TUBE && read(tube[0], relu, TUBE) == TUBE, "le tube");
    exiger(memcmp(relu, bloc, TUBE) == 0, "le tube l'a changee");

    int f = open("/tmp/marque", O_RDWR | O_CREAT | O_TRUNC, 0600);
    exiger(f >= 0 && write(f, p, TUBE) == TUBE && pread(f, relu, TUBE, 0) == TUBE, "le fichier");
    exiger(memcmp(relu, bloc, TUBE) == 0, "le fichier l'a changee");
    unlink("/tmp/marque");

    exiger(open(marque, O_RDONLY) == -1 && errno == ENOENT, "un fichier au nom de la marque ?");

    long mot;
    memcpy(&mot, marque, sizeof mot);
    exiger(syscall(SYS_getppid, mot, mot, mot, mot, mot, mot) > 0, "getppid");
    exiger(syscall(SYS_close, mot) == -1, "close(marque)");

    exiger(munmap(p, MEMOIRE) == 0, "munmap");
    /* Le nom ne garde que 15 octets : la marque entière, et sept de plus. */
    exiger(prctl(PR_SET_NAME, bloc) == 0, "PR_SET_NAME");
    printf("[linux] marque : posee partout : ok\n");
    return 0;
}
