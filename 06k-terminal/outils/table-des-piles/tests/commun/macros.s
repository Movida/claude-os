# Le code d'essai des tests (mod.rs) : ce que ses fichiers partagent.

# Une fonction dont on ne déclare que la taille : celles de `core` sont ainsi.
.macro FONCTION nom
    .balign 16, 0xcc
    .globl \nom
    .type \nom, @function
\nom:
.endm

.macro FIN nom
    .size \nom, . - \nom
.endm

# Une fonction décrite, par des directives .cfi_... .
.macro DECRITE nom
    FONCTION \nom
    .cfi_startproc
.endm

.macro FIN_DECRITE nom
    .cfi_endproc
    FIN \nom
.endm

# « R » : l'éditeur de liens la garde, même si rien n'y mène.
.section .text.essais, "axR", @progbits
