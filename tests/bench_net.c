/* 原生 Linux 对端压测：校验回显内容，同时测 QPS、有效吞吐和批次往返延迟。
 * 不加载 libustack.so；TCP 可并发，UDP 用一个 socket 和有界发送窗口。 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include <time.h>
#include <unistd.h>

#define HIST_SIZE 200001
#define HIST_STEP_NS 1000u /* 每格 1 微秒；最后一格涵盖 >=200ms，避免低延迟样本全被记成 0.1ms。 */
static uint64_t histogram[HIST_SIZE], samples, messages, bytes, lost, late;
static uint64_t begin_at, finish_at;
static unsigned char *pattern;
static size_t payload, batch;
struct connection { int fd; size_t sent, received; uint64_t started; };

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}
static void fail(const char *why) { perror(why); exit(1); }
static void record(uint64_t start, uint64_t end, unsigned count) {
    if (start < begin_at || end >= finish_at) return; /* 排除预热与测量窗口外的批次。 */
    uint64_t slot = (end - start) / HIST_STEP_NS;
    if (slot >= HIST_SIZE) slot = HIST_SIZE - 1;
    histogram[slot]++; samples++; messages += count; bytes += count * payload;
}
static double percentile(double fraction) {
    uint64_t wanted = (uint64_t)(samples * fraction + 0.999999), seen = 0;
    for (unsigned i = 0; i < HIST_SIZE; i++) {
        seen += histogram[i];
        if (seen >= wanted) return (i + 1) * HIST_STEP_NS / 1000000.0;
    }
    return 0;
}
static int open_peer(int type, const struct sockaddr_in *peer) {
    int fd = socket(AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) fail("socket");
    if (type == SOCK_STREAM) {
        int one = 1;
        if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one))) fail("TCP_NODELAY");
    }
    if (connect(fd, (const void *)peer, sizeof(*peer)) && errno != EINPROGRESS) fail("connect");
    struct pollfd p = {.fd = fd, .events = POLLOUT};
    if (poll(&p, 1, 10000) != 1) { errno = ETIMEDOUT; fail("connect poll"); }
    int error = 0; socklen_t length = sizeof(error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) || error) {
        if (error) errno = error;
        fail("SO_ERROR");
    }
    return fd;
}
static void tcp_write(struct connection *c) {
    while (c->sent < batch) {
        ssize_t n = send(c->fd, pattern + c->sent, batch - c->sent, MSG_NOSIGNAL);
        if (n > 0) c->sent += (size_t)n;
        else if (n < 0 && (errno == EAGAIN || errno == EINTR)) break;
        else fail("TCP send");
    }
}
static void tcp_test(const struct sockaddr_in *peer, unsigned count, unsigned depth, double seconds) {
    struct connection *cs = calloc(count, sizeof(*cs));
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (!cs || ep < 0) fail("allocate epoll");
    for (unsigned i = 0; i < count; i++) {
        cs[i].fd = open_peer(SOCK_STREAM, peer);
        struct epoll_event event = {.events = EPOLLIN | EPOLLOUT, .data.u32 = i};
        if (epoll_ctl(ep, EPOLL_CTL_ADD, cs[i].fd, &event)) fail("epoll add");
    }
    begin_at = now_ns() + 1000000000u; /* 固定预热一秒，所有连接已完成握手。 */
    finish_at = begin_at + (uint64_t)(seconds * 1000000000u);
    for (unsigned i = 0; i < count; i++) cs[i].started = now_ns();
    struct epoll_event events[128];
    unsigned char buffer[65536];
    while (now_ns() < finish_at) {
        int n = epoll_wait(ep, events, 128, 10);
        if (n < 0) { if (errno == EINTR) continue; fail("epoll wait"); }
        for (int i = 0; i < n; i++) {
            struct connection *c = &cs[events[i].data.u32];
            if (events[i].events & (EPOLLERR | EPOLLHUP)) { errno = ECONNRESET; fail("TCP event"); }
            if (events[i].events & EPOLLIN) {
                for (;;) {
                    ssize_t got = recv(c->fd, buffer, sizeof(buffer), 0);
                    if (got < 0 && (errno == EAGAIN || errno == EINTR)) break;
                    if (got <= 0) { errno = ECONNRESET; fail("TCP recv"); }
                    if ((size_t)got > batch - c->received ||
                        memcmp(buffer, pattern + c->received, (size_t)got)) {
                        fprintf(stderr, "TCP payload mismatch\n"); exit(1);
                    }
                    c->received += (size_t)got;
                    if (c->received == batch) {
                        record(c->started, now_ns(), depth);
                        c->sent = c->received = 0;
                        c->started = now_ns();
                        break;
                    }
                }
            }
            tcp_write(c);
            struct epoll_event event = {.events = EPOLLIN | (c->sent < batch ? EPOLLOUT : 0),
                                        .data.u32 = events[i].data.u32};
            if (epoll_ctl(ep, EPOLL_CTL_MOD, c->fd, &event)) fail("epoll mod");
        }
    }
    for (unsigned i = 0; i < count; i++) close(cs[i].fd);
    close(ep); free(cs);
}
static void udp_test(const struct sockaddr_in *peer, unsigned depth, double seconds) {
    int fd = open_peer(SOCK_DGRAM, peer);
    uint64_t sequence = 0;
    unsigned char buffer[1472];
    begin_at = now_ns() + 1000000000u;
    finish_at = begin_at + (uint64_t)(seconds * 1000000000u);
    while (now_ns() < finish_at) {
        uint64_t first = sequence, started = now_ns();
        bool seen[256] = {0}; unsigned received = 0, submitted = 0;
        for (unsigned i = 0; i < depth; i++) {
            uint64_t id = sequence++;
            memcpy(pattern, &id, sizeof(id));
            ssize_t n = send(fd, pattern, payload, MSG_NOSIGNAL);
            if (n == (ssize_t)payload) submitted++;
            else if (n < 0 && errno == EAGAIN) break;
            else fail("UDP send");
        }
        while (received < submitted && now_ns() < started + 500000000u) {
            struct pollfd p = {.fd = fd, .events = POLLIN};
            int ready = poll(&p, 1, 10);
            if (ready < 0) { if (errno == EINTR) continue; fail("UDP poll"); }
            if (!ready) continue;
            for (;;) {
                ssize_t n = recv(fd, buffer, sizeof(buffer), 0);
                if (n < 0 && (errno == EAGAIN || errno == EINTR)) break;
                if (n != (ssize_t)payload || memcmp(buffer + 8, pattern + 8, payload - 8)) {
                    fprintf(stderr, "UDP payload mismatch\n"); exit(1);
                }
                uint64_t id; memcpy(&id, buffer, sizeof(id));
                if (id < first || id >= first + submitted || seen[id - first]) { late++; continue; }
                seen[id - first] = true; received++;
                record(started, now_ns(), 1);
            }
        }
        if (started >= begin_at && started < finish_at) lost += submitted - received;
    }
    close(fd);
}
int main(int argc, char **argv) {
    if (argc != 8) {
        fprintf(stderr, "usage: %s tcp|udp IP PORT CONNECTIONS BYTES SECONDS DEPTH\n", argv[0]);
        return 2;
    }
    bool udp = !strcmp(argv[1], "udp");
    if (!udp && strcmp(argv[1], "tcp")) return 2;
    unsigned port = (unsigned)strtoul(argv[3], NULL, 10);
    unsigned count = (unsigned)strtoul(argv[4], NULL, 10);
    payload = strtoul(argv[5], NULL, 10);
    double seconds = strtod(argv[6], NULL);
    unsigned depth = (unsigned)strtoul(argv[7], NULL, 10);
    if (!port || port > 65535 || !count || count > 1024 || payload < 8 || payload > 65536 ||
        seconds < 0.1 || seconds > 120 || !depth || depth > 256 ||
        (udp && (count != 1 || payload > 1472))) return 2;
    batch = payload * depth;
    pattern = malloc(batch);
    if (!pattern) fail("pattern allocation");
    for (size_t i = 0; i < batch; i++) pattern[i] = (unsigned char)(i % 251);
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    if (inet_pton(AF_INET, argv[2], &peer.sin_addr) != 1) return 2;
    if (udp) udp_test(&peer, depth, seconds); else tcp_test(&peer, count, depth, seconds);
    printf("{\"protocol\":\"%s\",\"connections\":%u,\"payload\":%zu,\"depth\":%u,"
           "\"seconds\":%.3f,\"messages\":%" PRIu64 ",\"qps\":%.3f,\"mib_s\":%.3f,"
           "\"batch_rtt_p50_ms\":%.3f,\"batch_rtt_p99_ms\":%.3f,\"lost\":%" PRIu64 ",\"late\":%" PRIu64 "}\n",
           argv[1], count, payload, depth, seconds, messages, messages / seconds,
           bytes / seconds / 1048576.0, percentile(.50), percentile(.99), lost, late);
    free(pattern);
    return messages ? 0 : 1;
}
