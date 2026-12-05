#ifdef __APPLE__
#include <arpa/inet.h>
#include <libproc.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/socket.h>

static int is_ipv6_loopback(const struct in6_addr *addr) {
    static const uint8_t lo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return memcmp(addr->s6_addr, lo6, 16) == 0;
}

int proxytap_pid_owns_tcp_socket(
    int pid,
    int addr_family,
    const uint8_t *client_ip,
    uint16_t client_port,
    uint16_t server_port
) {
    if (pid <= 0 || !client_ip || (addr_family != AF_INET && addr_family != AF_INET6)) {
        return 0;
    }

    int fd_needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (fd_needed <= 0 || fd_needed > (INT_MAX / 2)) {
        return 0;
    }
    int fd_count = (fd_needed / (int)sizeof(struct proc_fdinfo)) + 8;
    if (fd_count <= 0 || fd_count > (INT_MAX / (int)sizeof(struct proc_fdinfo))) {
        return 0;
    }

    struct proc_fdinfo stack_fds[64];
    struct proc_fdinfo *fds = stack_fds;
    int heap_alloc = 0;
    if (fd_count > 64) {
        fds = (struct proc_fdinfo *)calloc((size_t)fd_count, sizeof(struct proc_fdinfo));
        if (!fds) {
            return 0;
        }
        heap_alloc = 1;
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

    int matched = 0;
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
        const struct in_sockinfo *ini = &sinfo.psi.soi_proto.pri_tcp.tcpsi_ini;
        uint16_t lport = ntohs((uint16_t)(ini->insi_lport & 0xffff));
        uint16_t fport = ntohs((uint16_t)(ini->insi_fport & 0xffff));
        if (lport != client_port || fport != server_port) {
            continue;
        }

        if (addr_family == AF_INET && (ini->insi_vflag & INI_IPV4)) {
            uint32_t faddr = ntohl(ini->insi_faddr.ina_46.i46a_addr4.s_addr);
            if (memcmp(&ini->insi_laddr.ina_46.i46a_addr4, client_ip, 4) == 0 &&
                ((faddr >> 24) == 127)) {
                matched = 1;
                break;
            }
        } else if (addr_family == AF_INET6 && (ini->insi_vflag & INI_IPV6)) {
            if (memcmp(&ini->insi_laddr.ina_6, client_ip, 16) == 0 &&
                is_ipv6_loopback(&ini->insi_faddr.ina_6)) {
                matched = 1;
                break;
            }
        }
    }

    if (heap_alloc) {
        free(fds);
    }
    return matched;
}

int proxytap_find_tcp_socket_pid(
    int addr_family,
    const uint8_t *client_ip,
    uint16_t client_port,
    uint16_t server_port,
    int skip_pid
) {
    if (!client_ip || (addr_family != AF_INET && addr_family != AF_INET6)) {
        return 0;
    }
    // Note: unlike proc_pidinfo(), proc_listallpids() returns a PID count (not byte count).
    int needed = proc_listallpids(NULL, 0);
    if (needed <= 0 || needed > (INT_MAX / (int)sizeof(int)) - 128) {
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
        if (proxytap_pid_owns_tcp_socket(pid, addr_family, client_ip, client_port, server_port)) {
            if (pid == skip_pid) {
                self_hit = pid;
            } else {
                result = pid;
            }
        }
    }

    free(pids);
    return result != 0 ? result : self_hit;
}

int proxytap_parent_pid(int pid) {
    if (pid <= 1) {
        return 0;
    }
    struct proc_bsdinfo info;
    int r = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, (int)sizeof(info));
    if (r < (int)sizeof(info)) {
        return 0;
    }
    return (int)info.pbi_ppid;
}
#endif
