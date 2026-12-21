#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

#include "logging.hpp"
#include "misc.hpp"
#include "zygisk.hpp"

// Our monitor arms PTRACE_O_TRACEEXEC on every zygote candidate, so the exec event leaves
// zygote holding its own pid in task->ptrace_message for each app it forks to inherit. A
// PTRACE_EVENT_SECCOMP overwrites that with the filter's return data, which is zero here.
// Later kernels clear the field on their own, where a filter would buy nothing and only add
// to the count /proc/self/status reports since 5.9.
void send_seccomp_event_if_needed() {
    if (!kernel_keeps_ptrace_message()) {
        return;
    }

    std::array<uint32_t, 4> args{};

    // Read random bytes to create a unique syscall signature.
    {
        int random_fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (random_fd < 0) {
            PLOGE("seccomp: open(/dev/urandom)");
            return;
        }
        ssize_t nread = read(random_fd, args.data(), args.size() * sizeof(uint32_t));
        close(random_fd);
        if (nread != static_cast<ssize_t>(args.size() * sizeof(uint32_t))) {
            PLOGE("seccomp: read(random_file)");
            return;
        }
    }

    // Use a reserved unused prctl() option range (0x4E5Axxxx) so no real prctl() call
    // can match, and even if an older kernel fails to skip the syscall it returns -EINVAL
    // harmlessly instead of terminating zygote.
    args[0] = (args[0] & 0xFFFFu) | 0x4E5A0000u;

    const std::array<sock_filter, 12> filter = {{
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0, 9),

        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, args[0], 0, 7),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, args[1], 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, args[2], 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[3])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, args[3], 0, 1),

        // Only our own signature is traced, and its return data, which the event message
        // takes, is zero. Everything else is allowed, so this filter never tightens the ones
        // zygote installs later.
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    }};

    sock_fprog prog = {
        .len = static_cast<unsigned short>(filter.size()),
        // prctl API requires a non-const pointer.
        .filter = const_cast<sock_filter *>(filter.data()),
    };

    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) {
        if (errno == EINVAL) {
            LOGV("seccomp: PR_SET_SECCOMP(SECCOMP_MODE_FILTER) unsupported (Linux < 3.5); skipping");
        } else {
            PLOGE("seccomp: prctl(PR_SET_SECCOMP)");
        }
        return;
    }

    // The tracer skips the syscall at the event stop. Even if an older kernel fails to skip
    // it (or the tracer never armed PTRACE_O_TRACESECCOMP), prctl() with this reserved option
    // returns -EINVAL/-ENOSYS harmlessly without terminating zygote.
    syscall(__NR_prctl, static_cast<unsigned long>(args[0]), static_cast<unsigned long>(args[1]),
            static_cast<unsigned long>(args[2]), static_cast<unsigned long>(args[3]), 0UL);
}
