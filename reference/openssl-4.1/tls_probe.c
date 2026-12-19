/*
 * tls-probe: TLS handshakes with the newest OpenSSL release, reported as JSON.
 *
 * This is a pqassay reference peer with two modes, both using OpenSSL's
 * default configuration or the groups given by -groups (OpenSSL syntax,
 * e.g. "X25519:P-256:P-384"):
 *
 *   client (-connect host:port [-servername name]): connects once to the
 *          application under test and prints one JSON object describing the
 *          handshake.
 *   server (-accept port -cert file -key file): accepts connections from the
 *          application until it is stopped, prints "ACCEPT" on stderr once it
 *          is listening, and prints one JSON object per handshake.
 *
 * The JSON format is shared by all non-OpenSSL peers:
 *
 *   {"peer": "...", "ok": true, "version": "TLSv1.3", "group": "X25519MLKEM768",
 *    "cipher": "...", "hello_retry_request": false, "error": ""}
 *
 * The OpenSSL 3.5 LTS reference is driven through s_client and s_server; this
 * peer adds the newest OpenSSL series, whose defaults can move ahead of the
 * LTS, in the peer matrix's format. It is a port of reference/boringssl's
 * tls_probe.c: OpenSSL has no SSL_used_hello_retry_request, so a
 * HelloRetryRequest is detected by counting ClientHello messages in the
 * message callback (two ClientHellos in one handshake mean the server sent
 * one). In client mode the certificate is not verified,
 * like `openssl s_client` without -verify_return_error: pqassay judges key
 * exchange, not the certificate. With -client-cert and -client-key, the
 * client presents a certificate when the server asks for one (mTLS) and
 * waits briefly after the handshake for the server to reject it. The exit
 * status is 0 whenever a result was printed.
 */
#include <netdb.h>
#include <stdint.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define TIMEOUT_S 10

static const char *opt_connect, *opt_servername, *opt_groups;
static const char *opt_cert, *opt_key;
static const char *opt_client_cert, *opt_client_key;
/* How long a client with a certificate waits for the server to reject it. */
#define CLIENT_CERT_WAIT_S 3
static int opt_accept;

/* Index for the ClientHello counter stored on each SSL object. */
static int hello_count_idx = -1;

/* Names as the other peers report them (IANA names, X25519 in capitals). */
static const char *canonical_group(SSL *ssl)
{
    const char *name = SSL_get0_group_name(ssl);

    if (name == NULL)
        return NULL;
    if (strcmp(name, "x25519") == 0)
        return "X25519";
    if (strcmp(name, "x448") == 0)
        return "X448";
    return name;
}

static void count_client_hellos(int write_p, int version, int content_type,
                                const void *buf, size_t len, SSL *ssl, void *arg)
{
    (void)write_p, (void)version, (void)arg;
    /* SSL3_RT_HANDSHAKE, first byte SSL3_MT_CLIENT_HELLO. */
    if (content_type == SSL3_RT_HANDSHAKE && len > 0
        && ((const unsigned char *)buf)[0] == SSL3_MT_CLIENT_HELLO) {
        long n = (long)(intptr_t)SSL_get_ex_data(ssl, hello_count_idx);
        SSL_set_ex_data(ssl, hello_count_idx, (void *)(intptr_t)(n + 1));
    }
}

static int used_hello_retry_request(SSL *ssl)
{
    return ssl != NULL && (long)(intptr_t)SSL_get_ex_data(ssl, hello_count_idx) >= 2;
}

static void print_json_string(const char *s)
{
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\')
            printf("\\%c", c);
        else if (c < 0x20)
            printf("\\u%04x", c);
        else
            putchar(c);
    }
    putchar('"');
}

static void print_result(SSL *ssl, int ok, const char *error)
{
    printf("{\"peer\":");
    print_json_string("OpenSSL " OPENSSL_VERSION_STR);
    printf(",\"ok\":%s", ok ? "true" : "false");
    if (ok) {
        const char *group = canonical_group(ssl);
        const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);

        printf(",\"version\":");
        print_json_string(SSL_get_version(ssl));
        if (group != NULL) {
            printf(",\"group\":");
            print_json_string(group);
        }
        if (cipher != NULL) {
            printf(",\"cipher\":");
            print_json_string(SSL_CIPHER_standard_name(cipher));
        }
    }
    printf(",\"hello_retry_request\":%s",
           used_hello_retry_request(ssl) ? "true" : "false");
    if (error != NULL && *error) {
        printf(",\"error\":");
        print_json_string(error);
    }
    printf("}\n");
    fflush(stdout);
}

static void last_error(char *buf, size_t len, const char *fallback)
{
    unsigned long err = ERR_get_error();

    if (err != 0)
        ERR_error_string_n(err, buf, len);
    else
        snprintf(buf, len, "%s", fallback);
    ERR_clear_error();
}

static void set_timeouts(int fd)
{
    struct timeval tv = {TIMEOUT_S, 0};

    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static SSL_CTX *make_ctx(int server)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());

    if (ctx == NULL)
        return NULL;
    SSL_CTX_set_msg_callback(ctx, count_client_hellos);
    if (opt_groups != NULL && !SSL_CTX_set1_groups_list(ctx, opt_groups))
        goto err;
    if (server && (SSL_CTX_use_certificate_chain_file(ctx, opt_cert) != 1
                   || SSL_CTX_use_PrivateKey_file(ctx, opt_key, SSL_FILETYPE_PEM) != 1))
        goto err;
    if (!server && opt_client_cert != NULL
        && (SSL_CTX_use_certificate_chain_file(ctx, opt_client_cert) != 1
            || SSL_CTX_use_PrivateKey_file(ctx, opt_client_key, SSL_FILETYPE_PEM) != 1))
        goto err;
    return ctx;
err:
    SSL_CTX_free(ctx);
    return NULL;
}

static int run_client(void)
{
    char host[256], sni[256], error[256] = "";
    const char *colon = strrchr(opt_connect, ':');
    struct addrinfo hints, *res = NULL;
    SSL_CTX *ctx;
    SSL *ssl = NULL;
    int fd = -1, ok = 0;

    if (colon == NULL || (size_t)(colon - opt_connect) >= sizeof(host)) {
        print_result(NULL, 0, "-connect must be host:port");
        return 0;
    }
    memcpy(host, opt_connect, colon - opt_connect);
    host[colon - opt_connect] = '\0';

    ctx = make_ctx(0);
    if (ctx == NULL) {
        last_error(error, sizeof(error), "could not configure the client");
        print_result(NULL, 0, error);
        return 0;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, colon + 1, &hints, &res) != 0 || res == NULL) {
        snprintf(error, sizeof(error), "could not resolve %s", opt_connect);
        goto done;
    }
    fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    set_timeouts(fd);
    if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        snprintf(error, sizeof(error), "could not connect to %s", opt_connect);
        goto done;
    }
    ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    /* OpenSSL's macro takes a non-const name. */
    snprintf(sni, sizeof(sni), "%s", opt_servername != NULL ? opt_servername : host);
    SSL_set_tlsext_host_name(ssl, sni);
    if (SSL_connect(ssl) == 1)
        ok = 1;
    else
        last_error(error, sizeof(error), "handshake failed");
    if (ok && opt_client_cert != NULL) {
        /*
         * In TLS 1.3 the client's handshake ends before the server has
         * checked its certificate; a server that rejects it says so with an
         * alert right after. No alert before the timeout means accepted.
         */
        struct timeval wait = {CLIENT_CERT_WAIT_S, 0};
        char byte;
        int n;

        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
        n = SSL_read(ssl, &byte, 1);
        if (n <= 0 && SSL_get_error(ssl, n) == SSL_ERROR_SSL) {
            ok = 0;
            last_error(error, sizeof(error), "server rejected the client certificate");
        }
    }
done:
    print_result(ssl, ok, error);
    if (ssl != NULL)
        SSL_free(ssl);
    if (fd >= 0)
        close(fd);
    if (res != NULL)
        freeaddrinfo(res);
    SSL_CTX_free(ctx);
    return 0;
}

/*
 * Behave like openssl s_server -www after the handshake: read the client's
 * request (until a blank line, the end of the stream or a short timeout),
 * answer with one line. Closing before the client has sent its request
 * would make the client's write fail, which pqassay would wrongly blame on
 * the client.
 */
static void answer(SSL *ssl, int fd, const char *reply, size_t reply_len)
{
    struct timeval tv = {2, 0};
    char request[16384];
    size_t len = 0;

    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    while (len < sizeof(request) - 1) {
        int n = SSL_read(ssl, request + len, (int)(sizeof(request) - 1 - len));

        if (n <= 0)
            break;
        len += (size_t)n;
        request[len] = '\0';
        if (strstr(request, "\n\r\n") != NULL || strstr(request, "\n\n") != NULL)
            break;
    }
    ERR_clear_error();
    SSL_write(ssl, reply, (int)reply_len);
}

static int run_server(void)
{
    static const char reply[] = "HTTP/1.0 200 OK\r\n\r\npqassay tls-probe\n";
    struct sockaddr_in addr;
    int one = 1, lfd;
    SSL_CTX *ctx = make_ctx(1);

    if (ctx == NULL) {
        char error[256];
        last_error(error, sizeof(error), "could not configure the server");
        fprintf(stderr, "%s\n", error);
        return 2;
    }
    /* IPv4 only: Docker networks have no IPv6 unless configured. */
    lfd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(opt_accept);
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0
        || listen(lfd, 16) != 0) {
        perror("listen");
        return 2;
    }
    fprintf(stderr, "ACCEPT\n");
    for (;;) {
        char error[256] = "";
        int fd = accept(lfd, NULL, NULL);
        SSL *ssl;
        int ok;

        if (fd < 0)
            continue;
        set_timeouts(fd);
        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        ok = SSL_accept(ssl) == 1;
        if (!ok)
            last_error(error, sizeof(error), "handshake failed");
        print_result(ssl, ok, error);
        if (ok)
            answer(ssl, fd, reply, sizeof(reply) - 1);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(fd);
    }
}

int main(int argc, char **argv)
{
    int i;

    signal(SIGPIPE, SIG_IGN);
    hello_count_idx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    for (i = 1; i + 1 < argc; i += 2) {
        const char *flag = argv[i] + strspn(argv[i], "-");
        const char *value = argv[i + 1];

        if (strcmp(flag, "connect") == 0)
            opt_connect = value;
        else if (strcmp(flag, "servername") == 0)
            opt_servername = value;
        else if (strcmp(flag, "groups") == 0)
            opt_groups = value;
        else if (strcmp(flag, "accept") == 0)
            opt_accept = atoi(value);
        else if (strcmp(flag, "cert") == 0)
            opt_cert = value;
        else if (strcmp(flag, "key") == 0)
            opt_key = value;
        else if (strcmp(flag, "client-cert") == 0)
            opt_client_cert = value;
        else if (strcmp(flag, "client-key") == 0)
            opt_client_key = value;
        else {
            print_result(NULL, 0, "unknown argument");
            return 0;
        }
    }
    if (opt_accept > 0) {
        if (opt_cert == NULL || opt_key == NULL) {
            fprintf(stderr, "-cert and -key are required with -accept\n");
            return 2;
        }
        return run_server();
    }
    if (opt_connect == NULL) {
        print_result(NULL, 0, "-connect host:port or -accept port is required");
        return 0;
    }
    return run_client();
}
