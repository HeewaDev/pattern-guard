/*
 * srcbind.so: an LD_PRELOAD shim that binds every outgoing IPv4 connection to one of
 * SRCBIND_N loopback addresses (127.1.0.1, 127.1.0.2, ... in turn), so a tool that has
 * no source-address option (slowhttptest) looks like SRCBIND_N clients to a server on
 * 127.0.0.1. Unset or 0: connections are left alone. Test harness only (localhost).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/socket.h>

static atomic_uint next_source;

int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    static int (*real_connect)(int, const struct sockaddr *, socklen_t);
    if (!real_connect)
        real_connect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_NEXT, "connect");
    const char *n = getenv("SRCBIND_N");
    unsigned count = n ? (unsigned)strtoul(n, NULL, 10) : 0;
    if (addr && addr->sa_family == AF_INET && count > 0 && count < 65000) {
        unsigned i = atomic_fetch_add(&next_source, 1) % count;
        struct sockaddr_in src = {0};
        src.sin_family = AF_INET;
        /* 127.1.0.1 + i: inside 127/8, so local on lo, and never 127.0.0.x */
        src.sin_addr.s_addr = htonl(0x7f010001u + i);
        (void)bind(fd, (const struct sockaddr *)&src, sizeof src);
    }
    return real_connect(fd, addr, len);
}
