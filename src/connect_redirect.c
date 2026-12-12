#define _GNU_SOURCE
#include <sys/socket.h>
#include <netinet/in.h>
#include <dlfcn.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>

/*
 * Redirect connect() calls targeting 127.0.0.1:8883 to FAKE_PRINTER_PORT.
 * When FAKE_PRINTER_PORT is unset or equals 8883, the redirect is a no-op.
 *
 * Also, for auditing/containment:
 *   BAMBU_CONNECT_LOG=path  append one line per connect() target to `path`
 *   BAMBU_BLOCK_EXTERNAL=1  fail any connect() to a non-loopback address with
 *                           ECONNREFUSED (the plugin only ever needs the fake
 *                           printer on 127.0.0.1). AF_UNIX etc. are untouched.
 *
 * Always overrides SSL_CTX_set_verify / SSL_set_verify to SSL_VERIFY_NONE
 * so the daemon accepts the fake broker's ephemeral self-signed certificate.
 */

static int (*real_connect)(int, const struct sockaddr *, socklen_t);

static void cr_log(const char *verb, const char *ip, int port)
{
    const char *p = getenv("BAMBU_CONNECT_LOG");
    if (!p || !p[0]) return;
    FILE *f = fopen(p, "ab");
    if (!f) return;
    fprintf(f, "%s %s:%d\n", verb, ip, port);
    fclose(f);
}

int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (!real_connect)
        real_connect = (int (*)(int, const struct sockaddr *, socklen_t))
                       dlsym(RTLD_NEXT, "connect");

    if (addr && addr->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        unsigned long hip = ntohl(sin->sin_addr.s_addr);
        int port = ntohs(sin->sin_port);
        char ips[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &sin->sin_addr, ips, sizeof(ips));
        int is_loopback = (hip >> 24) == 127;  /* 127.0.0.0/8 */

        /* Redirect the fake-printer port. */
        if (hip == 0x7f000001 && port == 8883) {
            const char *redir = getenv("FAKE_PRINTER_PORT");
            if (redir && redir[0]) {
                struct sockaddr_in sa2;
                memcpy(&sa2, sin, sizeof(sa2));
                sa2.sin_port = htons((unsigned short)atoi(redir));
                cr_log("REDIR", ips, port);
                return real_connect(fd, (const struct sockaddr *)&sa2, len);
            }
        }

        /* Containment: refuse any non-loopback destination. On unless the env
         * var is explicitly "0". */
        const char *blk = getenv("BAMBU_BLOCK_EXTERNAL");
        if (!is_loopback && blk && strcmp(blk, "0") != 0) {
            cr_log("BLOCK", ips, port);
            errno = ECONNREFUSED;
            return -1;
        }
        cr_log(is_loopback ? "ALLOW-LO" : "ALLOW-EXT", ips, port);
    }
    return real_connect(fd, addr, len);
}

void SSL_CTX_set_verify(SSL_CTX *ctx, int mode, SSL_verify_cb cb)
{
    typedef void (*fn_t)(SSL_CTX *, int, SSL_verify_cb);
    fn_t real = (fn_t)dlsym(RTLD_NEXT, "SSL_CTX_set_verify");
    if (real) real(ctx, SSL_VERIFY_NONE, NULL);
}

void SSL_set_verify(SSL *ssl, int mode, SSL_verify_cb cb)
{
    typedef void (*fn_t)(SSL *, int, SSL_verify_cb);
    fn_t real = (fn_t)dlsym(RTLD_NEXT, "SSL_set_verify");
    if (real) real(ssl, SSL_VERIFY_NONE, NULL);
}
