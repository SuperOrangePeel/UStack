// 原生 Linux 单连接/P1 GET 客户端：poll 与忙轮询使用相同请求、校验和计时。
// 不链接、不加载 libustack。用于分辨“客户端睡眠唤醒”对端到端结果的影响。
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define BINS 100001u
#define BIN_NS 100u // 0.1 微秒分辨率；超过 10ms 的延迟放入最后一格。
static uint64_t histogram[BINS]; // 仅记录完成且内容正确的请求；错误立即终止本轮。
static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000u + t.tv_nsec;
}
static void fail(const char *what) { perror(what); exit(1); }
static unsigned number(const char *s, unsigned max) {
    char *end;
    errno = 0;
    unsigned long n = strtoul(s, &end, 10);
    if (errno || *s == '-' || !*s || *end || !n || n > max) {
        fprintf(stderr, "invalid positive integer: %s\n", s);
        exit(2);
    }
    return (unsigned)n;
}
// 同一份收发循环只切换等待策略：poll 让客户端休眠，busy 持续尝试系统调用。
static void wait_ready(int fd, short events, uint64_t deadline, bool busy) {
    if (now_ns() >= deadline) { errno = ETIMEDOUT; fail("request deadline"); }
    if (busy)
        return; // 继续非阻塞读写；占用同一个客户端 CPU，不增线程。
    struct pollfd p = {.fd = fd, .events = events};
    int n = poll(&p, 1, 100);
    if (n < 0 && errno != EINTR) fail("poll");
    if (n > 0 && (p.revents & (POLLERR | POLLNVAL))) { errno = EIO; fail("poll error"); }
}
// 返回所在直方图桶的上界；P50/P95/P99 分辨率为 0.1us，最大延迟单独精确记录。
static double percentile(unsigned count, unsigned percent) {
    uint64_t needed = ((uint64_t)count * percent + 99) / 100, seen = 0;
    for (unsigned i = 0; i < BINS; i++) {
        seen += histogram[i];
        if (seen >= needed) return (i + 1) * BIN_NS / 1000000.0;
    }
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 7 || (strcmp(argv[6], "busy") && strcmp(argv[6], "poll"))) {
        fprintf(stderr, "usage: %s IP PORT KEY VALUE_BYTES REQUESTS busy|poll\n", argv[0]);
        return 2;
    }
    unsigned port = number(argv[2], 65535), size = number(argv[4], 1048576);
    unsigned count = number(argv[5], 100000000);
    bool busy = !strcmp(argv[6], "busy");
    size_t key_len = strlen(argv[3]);
    if (key_len > 1024) { errno = EINVAL; fail("key length"); }
    char request[1200];
    int request_len = snprintf(request, sizeof(request), "*2\r\n$3\r\nGET\r\n$%zu\r\n%s\r\n", key_len, argv[3]);
    if (request_len < 0 || (size_t)request_len >= sizeof(request)) { errno = EINVAL; fail("request"); }
    uint8_t *expected = malloc(size + 32), *reply = malloc(size + 32);
    if (!expected || !reply) fail("malloc");
    int header_len = snprintf((char *)expected, size + 32, "$%u\r\n", size);
    for (unsigned i = 0; i < size; i++) expected[header_len + i] = "0123456789abcdef"[i % 16];
    memcpy(expected + header_len + size, "\r\n", 2);
    size_t reply_len = header_len + size + 2;

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) fail("socket");
    int one = 1;
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one))) fail("TCP_NODELAY");
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(port)};
    if (inet_pton(AF_INET, argv[1], &peer.sin_addr) != 1) { errno = EINVAL; fail("IPv4"); }
    if (connect(fd, (void *)&peer, sizeof(peer)) < 0 && errno != EINPROGRESS) fail("connect");
    struct pollfd p = {.fd = fd, .events = POLLOUT};
    if (poll(&p, 1, 10000) != 1) { errno = ETIMEDOUT; fail("connect wait"); }
    int error = 0; socklen_t len = sizeof(error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len)) fail("SO_ERROR");
    if (error) { errno = error; fail("connect result"); }

    // 握手不计时；P1 表示完整收到并校验本次回复后，才允许发送下一条 GET。
    uint64_t first = now_ns(), sum = 0, minimum = UINT64_MAX, maximum = 0;
    for (unsigned i = 0; i < count; i++) {
        uint64_t begin = now_ns(), deadline = begin + 10000000000ull;
        size_t sent = 0, got = 0;
        while (sent < (size_t)request_len) {
            ssize_t n = send(fd, request + sent, request_len - sent, MSG_NOSIGNAL);
            if (n > 0) sent += (size_t)n;
            else if (n < 0 && (errno == EAGAIN || errno == EINTR)) wait_ready(fd, POLLOUT, deadline, busy);
            else fail("send");
        }
        while (got < reply_len) {
            ssize_t n = recv(fd, reply + got, reply_len - got, 0);
            if (n > 0) got += (size_t)n;
            else if (n < 0 && (errno == EAGAIN || errno == EINTR)) wait_ready(fd, POLLIN, deadline, busy);
            else { if (!n) errno = ECONNRESET; fail("recv"); }
        }
        if (memcmp(reply, expected, reply_len)) { errno = EPROTO; fail("GET reply mismatch"); }
        uint64_t ns = now_ns() - begin, bin = ns / BIN_NS;
        histogram[bin < BINS ? bin : BINS - 1]++;
        sum += ns;
        if (ns < minimum) minimum = ns;
        if (ns > maximum) maximum = ns;
    }
    uint64_t elapsed = now_ns() - first;
    printf("\"test\",\"rps\",\"avg_latency_ms\",\"min_latency_ms\",\"p50_latency_ms\",\"p95_latency_ms\",\"p99_latency_ms\",\"max_latency_ms\"\n");
    printf("\"GET-%s\",%.2f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f\n", argv[6],
           count * 1e9 / elapsed, sum / (double)count / 1e6, minimum / 1e6,
           percentile(count, 50), percentile(count, 95), percentile(count, 99), maximum / 1e6);
    close(fd); free(reply); free(expected);
    return 0;
}
