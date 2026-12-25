# Ce que la table doit savoir dire. Aucune de ces fonctions n'a de problème.

# Le compilateur annonce RBP rangé un peu après l'avoir empilé.
DECRITE e_decrite
    push rbp
    .cfi_adjust_cfa_offset 8
    push rbx
    .cfi_adjust_cfa_offset 8
    sub rsp, 40
    .cfi_adjust_cfa_offset 40
    .cfi_offset rbp, -16
    call e_deduite
    add rsp, 40
    .cfi_adjust_cfa_offset -40
    pop rbx
    .cfi_adjust_cfa_offset -8
    pop rbp
    .cfi_adjust_cfa_offset -8
    ret
FIN_DECRITE e_decrite

# La même, sans rien.
FONCTION e_deduite
    push rbp
    push rbx
    sub rsp, 40
    call e_decrite
    add rsp, 40
    pop rbx
    pop rbp
    ret
FIN e_deduite

# Ce que fait `asm!("pushfq", "pop {}")` : la description se tait.
DECRITE e_trou
    pushfq
    pop rax
    ret
FIN_DECRITE e_trou

# Le même, quand le compilateur choisit RBP, déjà rangé : il garde là une
# valeur à lui, et le `pop rbp` ne rend pas celui de l'appelant.
DECRITE e_trou_rbp
    push rbp
    .cfi_def_cfa_offset 16
    .cfi_offset rbp, -16
    pushfq
    pop rbp
    push rbp
    popfq
    pop rbp
    .cfi_restore rbp
    .cfi_def_cfa_offset 8
    ret
FIN_DECRITE e_trou_rbp

# LLVM glisse parfois une instruction entre un `push` et sa description : elle
# est en retard d'une instruction, puis le rattrape.
DECRITE e_en_retard
    push rbx
    mov eax, ecx
    .cfi_adjust_cfa_offset 8
    pop rbx
    .cfi_adjust_cfa_offset -8
    ret
FIN_DECRITE e_en_retard

# Une feuille : 20 octets, pas même un mot entier.
DECRITE e_feuille
    sub rsp, 20
    .cfi_adjust_cfa_offset 20
    mov dword ptr [rsp], eax
    add rsp, 20
    .cfi_adjust_cfa_offset -20
    ret
FIN_DECRITE e_feuille

# Elle change de pile, et garde l'ancienne par RBP.
DECRITE e_autre_pile
    push rbp
    .cfi_def_cfa_offset 16
    .cfi_offset rbp, -16
    mov rbp, rsp
    .cfi_def_cfa_register rbp
    mov rsp, rdi
    call rsi
    mov rsp, rbp
    pop rbp
    .cfi_restore rbp
    .cfi_def_cfa rsp, 8
    ret
FIN_DECRITE e_autre_pile

# La bascule d'une tâche à l'autre : le cadre est le même, mais dans une
# autre pile. L'auteur le redit, et on le croit.
DECRITE e_bascule
    push rbp
    .cfi_def_cfa_offset 16
    .cfi_offset rbp, -16
    mov [rdi], rsp
    mov rsp, [rsi]
    .cfi_def_cfa rsp, 16
    pop rbp
    .cfi_restore rbp
    .cfi_def_cfa_offset 8
    ret
FIN_DECRITE e_bascule

# Une entrée d'interruption, comme celles du noyau : un code d'erreur
# ajouté, des registres, le gestionnaire, et l'iret.
FONCTION e_interruption
    .cfi_startproc simple
    .cfi_def_cfa rsp, 40
    .cfi_offset rip, -40
    .cfi_offset rsp, -16
    push 0
    .cfi_adjust_cfa_offset 8
    push rbp
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset rbp, 0
    push rax
    .cfi_adjust_cfa_offset 8
    call e_deduite
    pop rax
    .cfi_adjust_cfa_offset -8
    pop rbp
    .cfi_adjust_cfa_offset -8
    .cfi_restore rbp
    add rsp, 8
    .cfi_adjust_cfa_offset -8
    iretq
    .cfi_endproc
FIN e_interruption

# Une interruption dont le cadre est refait en route : le temps de l'appel, il
# n'y en a plus à suivre (`reparer_iret`, dans le noyau).
FONCTION e_cadre_refait
    .cfi_startproc simple
    .cfi_def_cfa rsp, 40
    .cfi_offset rip, -40
    .cfi_offset rsp, -16
    mov rdi, rsp
    .cfi_undefined rip
    call e_deduite
    mov rsp, rax
    .cfi_def_cfa rsp, 40
    .cfi_offset rip, -40
    iretq
    .cfi_endproc
FIN e_cadre_refait

# Personne ne l'a appelée. Les instructions n'ont pas à s'y retrouver.
DECRITE e_racine
    .cfi_undefined rip
    mov rsp, gs:[8]
    push rax
    call e_deduite
    ud2
FIN_DECRITE e_racine

# Un appel dont on ne revient pas, puis un bloc avec une autre pile.
FONCTION e_panique
    push rax
    call e_decrite
    ud2
FIN e_panique

FONCTION e_verifie
    test edi, edi
    je 1f
    push rax
    call e_panique
1:  ret
FIN e_verifie

# Un `match` : un saut calculé dans la fonction, et un autre qui en sort.
FONCTION e_match
    push rbx
    cmp edi, 2
    ja 3f
    movsxd rax, dword ptr [rcx + 4*rdi]
    add rax, rcx
    jmp rax
    xor eax, eax
    pop rbx
    ret
3:  pop rbx
    jmp qword ptr [rsi + 24]
FIN e_match
