; RLIMIT_STACK s'applique : la pile ne grandit pas au-delà de la limite
; COURANTE, comme sous Linux (acct_stack_growth refuse d'étendre la zone
; quand sa taille dépasserait rlimit(RLIMIT_STACK) : la faute de page n'est
; plus servie, SIGSEGV). Le programme baisse lui-même sa limite à 1 Mio
; (prlimit64), puis descend sa pile : de 512 Kio, ce qui doit passer (une
; limite n'interdit pas la croissance en dessous d'elle), puis de 2 Mio :
; arrêté vers 1 Mio, et non à 8 Mio, la limite par défaut que grande-pile
; ne dépasse qu'à 9 Mio. Faute de page, code 6 (absente, écriture, anneau
; 3) ; pas de zone, comme grande-pile : sous la pile, on n'a plus de zone.
; Sous Linux, sur l'hôte, de même.
;
; Pas de gestionnaire de signal pour attraper la faute, ni de pile de
; secours (siglongjmp) : les signaux sont l'affaire de 6f, et ce programme
; est justement celui qui meurt, comme recursion et grande-pile ; la
; vérification d'un gestionnaire qui reprend la main viendra avec eux.
%include "commun.inc"

RLIMIT_STACK equ 3
UN_MIO       equ 1024 * 1024

_start:
    ECRIRE debut
    ; prlimit64(0, RLIMIT_STACK, {1 Mio, infini}, NULL) : la structure est
    ; posée sur la pile, le temps de l'appel (comme LIMITER_CALCUL, qui ne
    ; vise que RLIMIT_CPU).
    sub rsp, 16
    mov qword [rsp], UN_MIO
    mov qword [rsp + 8], INFINI
    mov eax, SYS_PRLIMIT64
    xor edi, edi
    mov esi, RLIMIT_STACK
    mov rdx, rsp
    xor r10d, r10d
    syscall
    add rsp, 16
    test rax, rax
    jz .limitee
    ECRIRE refuse
    SORTIR 1
.limitee:
    mov ecx, 128                   ; 128 cadres de 4 Kio : 512 Kio
    call descendre
    ECRIRE sous
    mov ecx, 512                   ; 512 cadres de 4 Kio : 2 Mio, la limite
    call descendre                 ; est franchie au 256e environ
    ECRIRE rate
    SORTIR 1
; ecx cadres de 4 Kio chacun (l'adresse de retour, puis le reste), en
; écrivant un octet dans chacun : la pile descend page par page.
descendre:
    sub rsp, 4096 - 8
    mov byte [rsp], 0
    dec ecx
    jz .fond
    call descendre
.fond:
    add rsp, 4096 - 8
    ret
section .rodata
TEXTE debut, "[linux] Test : pile limitee a 1 Mio (RLIMIT_STACK), 512 Kio puis 2 Mio."
TEXTE sous, "[linux] Pile de 512 Kio sous la limite de 1 Mio : ok."
TEXTE refuse, "[linux] ECHEC : prlimit64(RLIMIT_STACK) refuse."
TEXTE rate, "[linux] ECHEC : pile de 2 Mio acceptee sous une limite de 1 Mio."
