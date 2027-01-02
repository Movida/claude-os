# Des erreurs, une par fonction : l'outil doit voir chacune.

DECRITE f_menteuse
    push rbx
    .cfi_adjust_cfa_offset 8
    sub rsp, 16
    .cfi_adjust_cfa_offset 24
    add rsp, 16
    .cfi_adjust_cfa_offset -24
    pop rbx
    .cfi_adjust_cfa_offset -8
    ret
FIN_DECRITE f_menteuse

DECRITE f_mauvais_rbp
    push rbx
    .cfi_adjust_cfa_offset 8
    push rbp
    .cfi_adjust_cfa_offset 8
    .cfi_offset rbp, -16
    nop
    pop rbp
    .cfi_adjust_cfa_offset -8
    .cfi_restore rbp
    pop rbx
    .cfi_adjust_cfa_offset -8
    ret
FIN_DECRITE f_mauvais_rbp

# e_bascule, sans redire où est le cadre.
DECRITE f_bascule
    push rbp
    .cfi_def_cfa_offset 16
    .cfi_offset rbp, -16
    mov rsp, [rsi]
    pop rbp
    .cfi_restore rbp
    .cfi_def_cfa_offset 8
    ret
FIN_DECRITE f_bascule

FONCTION f_ret_trop_tot
    push rbx
    ret
FIN f_ret_trop_tot

FONCTION f_deux_piles
    test edi, edi
    je 1f
    push rax
1:  nop
    ret
FIN f_deux_piles

FONCTION f_saut_avec_un_cadre
    push rbx
    jmp e_deduite
FIN f_saut_avec_un_cadre

FONCTION f_milieu
    jmp .Lmilieu + 1
.Lmilieu:
    mov eax, 5
    ret
FIN f_milieu

FONCTION f_illisible
    vzeroupper
    ret
FIN f_illisible

DECRITE f_expression
    .cfi_escape 0x0f, 0x03, 0x77, 0x08, 0x06
    ret
FIN_DECRITE f_expression

# De l'assembleur que personne n'a décrit : une étiquette, sans plus.
    .balign 16, 0xcc
f_etiquette:
    push rax
    pop rax
    ret
    .balign 16, 0xcc
