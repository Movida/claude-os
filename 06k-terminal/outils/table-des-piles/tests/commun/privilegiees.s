# Ce que le compilateur n'écrit pas, mais un noyau, si : à lire comme objdump
# (instructions.rs).

FONCTION f_privilegiees
    cli
    sti
    hlt
    swapgs
    clac
    stac
    pause
    wbinvd
    invlpg [rax]
    invpcid rax, [rcx]
    rdmsr
    wrmsr
    rdpmc
    rdtscp
    cpuid
    xsetbv
    xgetbv
    xsave64 [rdi]
    xsaveopt64 [rdi]
    xrstor64 [rdi]
    fxsave64 [rdi]
    fxrstor64 [rdi]
    fninit
    ldmxcsr [rsp]
    clflush [rax]
    lgdt [rax]
    lidt [rax]
    sidt [rax]
    ltr ax
    mov cr3, rax
    mov rax, cr2
    mov cr8, r8
    mov dr7, rax
    mov ds, ax
    mov gs, ax
    mov ax, ss
    rdfsbase rax
    wrgsbase r12
    rdrand rax
    rdseed r9
    in al, dx
    in eax, 0x40
    out dx, al
    out 0x80, al
    rep insw
    rep movsb
    rep stosq
    lock cmpxchg [rdi], rsi
    lock cmpxchg16b [rdi]
    lock xadd gs:[8], rax
    movabs rax, 0x1122334455667788
    movabs al, [0x1122334455667788]
    mov word ptr [rax + 4*rcx + 0x12345678], 0x1234
    test dword ptr [r13], 0x12345678
    not byte ptr [r12]
    enter 16, 0
    bt r12, 5
    retfq
    int 0x80
    int3
    syscall
    sysretq
    iretq
FIN f_privilegiees

    .balign 16, 0xcc
