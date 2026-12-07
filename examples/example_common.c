/* 示例工具：严格解析参数、设置超时、生成可识别连接/轮次的数据、汇总校验结果。
 * 不包含协议栈内部头文件，不访问 us 或 TCP 状态；学习主线时可以先跳过本文件。 */
#include "example_common.h"
#ifdef EXAMPLE_USE_USTACK
#include "ustack.h"
#endif
#include <errno.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

int ex_stack_start(void) {
    signal(SIGPIPE, SIG_IGN);
#ifdef EXAMPLE_USE_USTACK
    return ustack_init();
#else
    return 0;
#endif
}

void ex_stack_stop(void) {
#ifdef EXAMPLE_USE_USTACK
    ustack_stop();
#endif
}

const char *ex_backend(void) {
#ifdef EXAMPLE_USE_USTACK
    return "ustack";
#else
    return "kernel";
#endif
}

uint64_t ex_now_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}

/* 不接受负数、溢出或尾随字符，避免 atoi 把无效输入悄悄解释为零。 */
static int number(const char *text, unsigned low, unsigned high, unsigned *out) {
    if (!text[0]) return -1;
    for (const char *p = text; *p; p++)
        if (*p < '0' || *p > '9') return -1;
    char *end;
    errno = 0;
    unsigned long value = strtoul(text, &end, 10);
    if (errno || *end || value < low || value > high) return -1;
    *out = (unsigned)value;
    return 0;
}

static void client_usage(const char *name) {
    fprintf(stderr, "usage: %s IP PORT [MESSAGE] [options]\n"
            "  -c, --connections N   connections (single/UDP client: 1)\n"
            "  -n, --rounds N        echo rounds per connection (default: 10)\n"
            "  -s, --bytes N         binary payload bytes (default: 64)\n"
            "  -t, --timeout-ms N    send/receive timeout (default: 3000)\n"
            "  -q, --quiet           print only the final summary\n"
            "MESSAGE seeds the test data; connection/round IDs are embedded when space permits.\n",
            name);
}

int ex_client_options(int argc, char **argv, struct ex_options *o,
                      unsigned defaults, unsigned max_connections, int type) {
    *o = (struct ex_options){.connections = defaults, .rounds = 10,
                            .timeout_ms = 3000, .bytes = 64, .message = "hello"};
    if (argc == 2 && !strcmp(argv[1], "--help")) { client_usage(argv[0]); return 1; }
    unsigned port;
    if (argc < 3 || number(argv[2], 1, 65535, &port) ||
        inet_pton(AF_INET, argv[1], &o->peer.sin_addr) != 1) goto invalid;
    o->peer.sin_family = AF_INET;
    o->peer.sin_port = htons((uint16_t)port);
    bool message_set = false;
    for (int i = 3; i < argc; i++) {
        const char *key = argv[i];
        if (!strcmp(key, "-q") || !strcmp(key, "--quiet")) { o->quiet = true; continue; }
        if (!strcmp(key, "--help")) { client_usage(argv[0]); return 1; }
        if (key[0] != '-' && !message_set) { o->message = key; message_set = true; continue; }
        if (i + 1 >= argc) goto invalid;
        unsigned value;
        if (!strcmp(key, "-c") || !strcmp(key, "--connections")) {
            if (number(argv[++i], 1, max_connections, &o->connections)) goto invalid;
        } else if (!strcmp(key, "-n") || !strcmp(key, "--rounds")) {
            if (number(argv[++i], 1, 1000000, &o->rounds)) goto invalid;
        } else if (!strcmp(key, "-s") || !strcmp(key, "--bytes")) {
            unsigned high = type == SOCK_DGRAM ? EX_UDP_MAX_BYTES : EX_TCP_MAX_BYTES;
            if (number(argv[++i], type == SOCK_DGRAM ? 0 : 1, high, &value)) goto invalid;
            o->bytes = value;
        } else if (!strcmp(key, "-t") || !strcmp(key, "--timeout-ms")) {
            if (number(argv[++i], 100, 300000, &o->timeout_ms)) goto invalid;
        } else goto invalid;
    }
    return 0;
invalid:
    fprintf(stderr, "invalid client arguments\n");
    client_usage(argv[0]);
    return -1;
}

int ex_server_options(int argc, char **argv, unsigned defaults,
                      unsigned *port, bool *verbose) {
    *port = defaults; *verbose = false;
    bool port_set = false;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--help")) {
            printf("usage: %s [PORT] [--verbose]\n", argv[0]); return 1;
        }
        if (!strcmp(argv[i], "--verbose")) { *verbose = true; continue; }
        if (port_set || number(argv[i], 1, 65535, port)) {
            fprintf(stderr, "usage: %s [PORT] [--verbose]\n", argv[0]); return -1;
        }
        port_set = true;
    }
    return 0;
}

int ex_socket_timeouts(int fd, unsigned recv_ms, unsigned send_ms) {
    struct timeval receive = {.tv_sec = recv_ms / 1000, .tv_usec = (recv_ms % 1000) * 1000};
    struct timeval send = {.tv_sec = send_ms / 1000, .tv_usec = (send_ms % 1000) * 1000};
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &receive, sizeof(receive)) ||
           setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &send, sizeof(send)) ? -1 : 0;
}

int ex_tcp_options(int fd, unsigned timeout_ms) {
    int one = 1;
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one))) return -1;
    return ex_socket_timeouts(fd, timeout_ms, timeout_ms);
}

/* 阻塞版本的共用连接工具。用户态握手总超时另由 ustack.conf 控制。 */
int ex_tcp_connect(const struct ex_options *o) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (ex_tcp_options(fd, o->timeout_ms) || connect(fd, (const void *)&o->peer, sizeof(o->peer))) {
        int error = errno; close(fd); errno = error; return -1;
    }
    return fd;
}

/* 阻塞 send 也可能短写；返回成功只表示整份数据已被发送接口接受。 */
int ex_send_all(int fd, const void *data, size_t bytes) {
    size_t sent = 0;
    while (sent < bytes) {
        ssize_t n = send(fd, (const unsigned char *)data + sent, bytes - sent, MSG_NOSIGNAL);
        if (n > 0) sent += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else { if (!n) errno = EPIPE; return -1; }
    }
    return 0;
}

/* TCP 没有消息边界：按已知的本轮长度累计，而不是假设一次 recv 收齐。 */
int ex_recv_exact(int fd, void *data, size_t bytes) {
    size_t received = 0;
    while (received < bytes) {
        ssize_t n = recv(fd, (unsigned char *)data + received, bytes - received, 0);
        if (n > 0) received += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else { if (!n) errno = ECONNRESET; return -1; }
    }
    return 0;
}

struct ex_connection *ex_connections_new(const struct ex_options *o) {
    struct ex_connection *cs = calloc(o->connections, sizeof(*cs));
    if (!cs) return NULL;
    for (unsigned i = 0; i < o->connections; i++) { cs[i].fd = -1; cs[i].id = i; }
    for (unsigned i = 0; i < o->connections; i++) {
        cs[i].expected = malloc(o->bytes ? o->bytes : 1);
        cs[i].reply = malloc(o->bytes + 1); /* UDP 多一字节，识别超长回显。 */
        if (!cs[i].expected || !cs[i].reply) { ex_connections_free(cs, o->connections); return NULL; }
    }
    return cs;
}

void ex_connections_free(struct ex_connection *cs, unsigned count) {
    if (!cs) return;
    for (unsigned i = 0; i < count; i++) {
        if (cs[i].fd >= 0) close(cs[i].fd);
        free(cs[i].expected); free(cs[i].reply);
    }
    free(cs);
}

void ex_prepare_round(struct ex_connection *c, const struct ex_options *o) {
    size_t seed_length = strlen(o->message);
    for (size_t i = 0; i < o->bytes; i++) {
        unsigned char seed = seed_length ? (unsigned char)o->message[i % seed_length] : 0;
        c->expected[i] = seed ^ (unsigned char)((i + c->id * 37u + c->completed * 13u) % 251u);
    }
    if (o->bytes >= 8) {
        uint32_t id = htonl(c->id), round = htonl(c->completed);
        memcpy(c->expected, &id, 4); memcpy(c->expected + 4, &round, 4);
    }
    c->sent = c->received = 0;
    c->deadline_ms = ex_now_ms() + o->timeout_ms;
}

bool ex_verify_round(struct ex_connection *c, const struct ex_options *o) {
    if (memcmp(c->expected, c->reply, o->bytes)) {
        ex_fail_text(c, "echo content mismatch"); return false;
    }
    c->completed++;
    return true;
}

void ex_fail_text(struct ex_connection *c, const char *reason) {
    if (c->failed) return;
    c->failed = true;
    snprintf(c->failure, sizeof(c->failure), "round %u: %s", c->completed + 1, reason);
}

void ex_fail(struct ex_connection *c, const char *operation) {
    int error = errno;
    char reason[128];
    snprintf(reason, sizeof(reason), "%s: %s", operation, strerror(error));
    ex_fail_text(c, reason);
}

int ex_summary(const struct ex_options *o, const struct ex_connection *cs) {
    unsigned passed = 0;
    uint64_t echoes = 0;
    for (unsigned i = 0; i < o->connections; i++) {
        bool ok = !cs[i].failed && cs[i].completed == o->rounds;
        passed += ok; echoes += cs[i].completed;
        if (!o->quiet || !ok)
            printf("connection %u: %s, %u/%u%s%s\n", i, ok ? "PASS" : "FAIL",
                   cs[i].completed, o->rounds, cs[i].failed ? ", " : "", cs[i].failure);
    }
    printf("backend=%s connections=%u passed=%u failed=%u echoes=%llu/%llu bytes=%zu\n",
           ex_backend(), o->connections, passed, o->connections - passed,
           (unsigned long long)echoes, (unsigned long long)o->connections * o->rounds, o->bytes);
    return passed == o->connections ? 0 : 1;
}
