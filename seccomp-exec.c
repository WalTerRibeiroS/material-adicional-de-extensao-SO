// aplica um filtro seccomp (denylist) e faz exec do comando
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "uso: %s comando [args...]\n", argv[0]);
        return 1;
    }

    // 1) no_new_privs
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("prctl");
        return 1;
    }

    // 2) filtro com ação padrão ALLOW  =>  isso é uma DENYLIST
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    if (!ctx) {
        fprintf(stderr, "seccomp_init falhou\n");
        return 1;
    }

    // 3) syscalls bloqueadas (retornam EPERM em vez de executar)
    int bloqueadas[] = {
        SCMP_SYS(mkdir), SCMP_SYS(mkdirat),          // só para ver o efeito
        SCMP_SYS(mount), SCMP_SYS(umount2),
        SCMP_SYS(pivot_root), SCMP_SYS(unshare), SCMP_SYS(setns),
        SCMP_SYS(ptrace), SCMP_SYS(reboot), SCMP_SYS(kexec_load),
        SCMP_SYS(init_module), SCMP_SYS(finit_module), SCMP_SYS(delete_module),
    };
    for (unsigned i = 0; i < sizeof(bloqueadas) / sizeof(bloqueadas[0]); i++) {
        if (seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), bloqueadas[i], 0) != 0) {
            fprintf(stderr, "falha ao adicionar regra %u\n", i);
            return 1;
        }
    }

    // 4) carrega o filtro no kernel (a partir daqui não tem volta)
    if (seccomp_load(ctx) != 0) {
        fprintf(stderr, "seccomp_load falhou\n");
        return 1;
    }
    seccomp_release(ctx);

    // 5) troca este processo pelo comando; o filtro vai junto
    execvp(argv[1], &argv[1]);
    perror("execvp");
    return 1;
}