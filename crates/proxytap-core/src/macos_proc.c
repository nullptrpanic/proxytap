#ifdef __APPLE__
#include <arpa/inet.h>
#include <libproc.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/proc_info.h>

int proxytap_find_tcp_socket_pid(uint16_t client_port, uint16_t server_port, int skip_pid) {
    // Note: unlike proc_pidinfo(), proc_listallpids() returns a PID count (not byte count).
    int needed = proc_listallpids(NULL, 0);
    if (needed <= 0) {
        return 0;
    }
    int count = needed + 128;
    int *pids = (int *)calloc((size_t)count, sizeof(int));
    if (!pids) {
        return 0;
    }
    int written = proc_listallpids(pids, count * (int)sizeof(int));
    int actual = written > 0 ? written : 0;
    if (actual > count) {
        actual = count;
    }

    int self_hit = 0;
    int result = 0;

    for (int i = 0; i < actual && result == 0; i++) {
        int pid = pids[i];
        if (pid <= 0) {
            continue;
        }
        int fd_needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (fd_needed <= 0) {
            continue;
        }
        int fd_count = (fd_needed / (int)sizeof(struct proc_fdinfo)) + 8;
        struct proc_fdinfo *fds =
            (struct proc_fdinfo *)calloc((size_t)fd_count, sizeof(struct proc_fdinfo));
        if (!fds) {
            continue;
        }
        int fd_written = proc_pidinfo(
            pid,
            PROC_PIDLISTFDS,
            0,
            fds,
            fd_count * (int)sizeof(struct proc_fdinfo)
        );
        int fd_actual = fd_written > 0 ? fd_written / (int)sizeof(struct proc_fdinfo) : 0;
        if (fd_actual > fd_count) {
            fd_actual = fd_count;
        }

        for (int j = 0; j < fd_actual; j++) {
            if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) {
                continue;
            }
            struct socket_fdinfo sinfo;
            int r = proc_pidfdinfo(
                pid,
                fds[j].proc_fd,
                PROC_PIDFDSOCKETINFO,
                &sinfo,
                (int)sizeof(sinfo)
            );
            if (r < (int)sizeof(sinfo)) {
                continue;
            }
            if (sinfo.psi.soi_kind != SOCKINFO_TCP) {
                continue;
            }
            uint16_t lport =
                ntohs((uint16_t)(sinfo.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport & 0xffff));
            uint16_t fport =
                ntohs((uint16_t)(sinfo.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport & 0xffff));
            if (lport == client_port && fport == server_port) {
                if (pid == skip_pid) {
                    self_hit = pid;
                } else {
                    result = pid;
                }
                break;
            }
        }
        free(fds);
    }

    free(pids);
    return result != 0 ? result : self_hit;
}
#endif
