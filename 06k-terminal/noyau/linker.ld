/*
 * Script d'édition de liens : dit où ranger chaque morceau du noyau en mémoire.
 *
 * Le chargeur recopie l'image à 1 Mio et saute sur son PREMIER octet : la
 * section .text.debut (le point d'entrée _start) doit donc venir en tête.
 *
 * Deux adresses pour chaque section, comme pour Linux (vmlinux.lds.S) :
 *   - son adresse VIRTUELLE, où le code s'exécute : dans la moitié haute,
 *     à BASE_NOYAU + 1 Mio (voir src/espace.rs) ;
 *   - son adresse de CHARGEMENT (AT), où elle est en mémoire physique :
 *     1 Mio, là où le chargeur la recopie. objcopy range les octets de
 *     l'image selon ces adresses-là.
 * _start commence à son adresse physique, construit des tables de pages
 * qui projettent l'une sur l'autre, puis saute en haut (voir src/main.rs).
 */
ENTRY(_start)

BASE_NOYAU = 0xffffffff80000000;

SECTIONS
{
    . = BASE_NOYAU + 0x100000;

    .text : AT(ADDR(.text) - BASE_NOYAU) {
        __texte_debut = .;
        KEEP(*(.text.debut))
        *(.text .text.*)
    }

    /* Chaque sorte de données commence sur une page de 4 Kio : la
       pagination interdit ainsi l'écriture dans le code et les constantes,
       et l'exécution des données, page par page (voir src/pagination.rs). */
    .rodata : AT(ADDR(.rodata) - BASE_NOYAU) ALIGN(4096) {
        __lecture_seule_debut = .;
        *(.rodata .rodata.*)
        /* La table d'exceptions (src/copie_utilisateur.rs) : des paires
           d'adresses (instruction qui peut fauter, adresse de reprise),
           lues par le gestionnaire de faute de page. En lecture seule :
           une erreur du noyau ne doit pas pouvoir y ajouter de reprise. */
        . = ALIGN(8);
        __debut_ex_table = .;
        KEEP(*(__ex_table))
        __fin_ex_table = .;
    }

    /* L'empreinte du noyau (--build-id, .cargo/config.toml), que la trace
       donne à l'hôte (src/traceur.rs). Dans sa propre section, et pas dans
       .rodata : c'est sous ce nom que les outils la cherchent dans l'ELF.
       KEEP : aucun code ne la désigne, le ménage des sections inutilisées
       l'emporterait. */
    .note.gnu.build-id : AT(ADDR(.note.gnu.build-id) - BASE_NOYAU) ALIGN(4) {
        __build_id_debut = .;
        KEEP(*(.note.gnu.build-id))
        __build_id_fin = .;
    }

    /* La table des piles (../trace/src/table.rs) : une place vide, que
       remplit outils/table-des-piles une fois le noyau lié, donc une fois
       toutes les adresses connues. Sa taille est fixe : rien ne se déplace,
       et il n'y a pas de seconde édition de liens (Linux en fait jusqu'à
       trois pour kallsyms). Si la table n'y tient plus, l'outil le dit et la
       construction s'arrête. Le QUAD, parce qu'une section où rien n'est
       écrit n'aurait pas d'octets dans le fichier. Avant .data : le noyau ne
       fait que la lire, comme .rodata. */
    .table_des_piles : AT(ADDR(.table_des_piles) - BASE_NOYAU) ALIGN(8) {
        __table_des_piles_debut = .;
        QUAD(0)
        . = __table_des_piles_debut + 320K;
        __table_des_piles_fin = .;
    }

    .data : AT(ADDR(.data) - BASE_NOYAU) ALIGN(4096) {
        __donnees_debut = .;
        *(.data .data.*)
        /* La GOT (Global Offset Table) : une table d'adresses par laquelle
           passe le code « indépendant de la position », que produit la
           cible x86_64-unknown-none. Comme le noyau est lié à une adresse
           fixe, l'éditeur de liens y écrit directement les bonnes adresses :
           rien à corriger au chargement. Sans cette ligne, il la plaçait
           seul, entre .rodata et .data, hors de toute règle de ce script. */
        *(.got .got.*)
    }

    /* .bss : les variables initialisées à zéro. Elle n'occupe aucune place
       dans l'image (objcopy n'écrit pas ces zéros) : c'est _start qui la
       met à zéro au démarrage, entre __bss_debut et __bss_fin. La pile du
       noyau y est aussi, pour ne dépendre d'aucune adresse du chargeur,
       avec en dessous une page de garde que la pagination laisse sans
       projection (src/pagination.rs) : une pile qui déborde y fait une
       faute de page, au lieu d'écraser en silence ce qui est en dessous. */
    .bss : AT(ADDR(.bss) - BASE_NOYAU) ALIGN(4096) {
        __bss_debut = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        __garde = .;
        . += 4K;
        __pile_bas = .;
        /* 16 Kio, la pile d'une tâche (le THREAD_SIZE de l'init_task de
           Linux) : elle ne porte que noyau_main jusqu'à sa boucle, puis la
           tâche inactive du processeur 0 ; le reste du démarrage se fait
           dans la tâche init, sur sa propre pile (main.rs). */
        . += 16K;
        __pile_haut = .;
        /* Les piles de l'IST (src/gdt.rs), chacune avec sa propre page de
           garde : la double faute (16 Kio), puis le NMI, le débogage (#DB)
           et la vérification machine (#MC), 8 Kio chacune. Ces exceptions
           peuvent tomber à un instant où la pile courante n'est pas sûre
           (voir src/gdt.rs) ; un gestionnaire qui déborderait arrête alors
           la machine (triple faute) au lieu d'écraser en silence ce qui
           précède sa pile. */
        . = ALIGN(4096);
        __garde_secours = .;
        . += 4K;
        __pile_secours_bas = .;
        . += 16K;
        __pile_secours_haut = .;
        __garde_nmi = .;
        . += 4K;
        . += 8K;
        __pile_nmi_haut = .;
        __garde_debogage = .;
        . += 4K;
        . += 8K;
        __pile_debogage_haut = .;
        __garde_mc = .;
        . += 4K;
        . += 8K;
        __pile_mc_haut = .;
        /* Les piles des tâches (6e) sont dans la région vmalloc, chacune
           sous sa page de garde (src/vmalloc.rs). */
        __bss_fin = .;
    }

    /* Ce que le compilateur et l'assembleur disent de la pile : ce dont
       outils/table-des-piles tire la table. Derrière la .bss : elle ne va pas
       dans l'image, le Makefile l'ôte une fois la table faite. */
    .eh_frame : { KEEP(*(.eh_frame)) }

    /DISCARD/ : {
        *(.eh_frame_hdr .comment)
    }
}
