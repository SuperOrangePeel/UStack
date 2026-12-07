/* HTTP/1.1 keep-alive 对照工具：单线程 poll，同步推进多个连接。
 * 每个连接每次只保留一个请求；验证完整 1024 字节正文后才计入 QPS。
 * 它使用内核 socket，作为两组相同的原生压测端，不链接 libustack。 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static const char request[] = "GET /payload HTTP/1.1\r\nHost: bench\r\nConnection: keep-alive\r\n\r\n";
struct connection { size_t sent, received; uint64_t start; char data[8192]; };
static uint64_t histogram[1000001];

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static void fail(const char *s) { perror(s); exit(1); }

static double percentile(uint64_t total, unsigned percent) {
    uint64_t target = (total * percent + 99) / 100, seen = 0;
    for (size_t i = 0; i <= 1000000; ++i)
        if ((seen += histogram[i]) >= target) return i / 1000.;
    return 1000.;
}

int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: %s IP PORT CONNECTIONS SECONDS WARMUP\n", argv[0]);
        return 2;
    }
    int count = atoi(argv[3]); double seconds = atof(argv[4]), warmup = atof(argv[5]);
    if (count < 1 || count > 256 || seconds <= 0 || warmup < 0) return 2;
    struct connection *c = calloc((size_t)count, sizeof(*c));
    struct pollfd *fds = calloc((size_t)count, sizeof(*fds));
    if (!c || !fds) fail("calloc");
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(argv[2]))};
    if (inet_pton(AF_INET, argv[1], &address.sin_addr) != 1) return 2;
    for (int i = 0; i < count; ++i) {
        fds[i].fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fds[i].fd < 0 || connect(fds[i].fd, (void *)&address, sizeof(address))) fail("connect");
        if (fcntl(fds[i].fd, F_SETFL, O_NONBLOCK)) fail("fcntl");
        fds[i].events = POLLOUT;
    }
    uint64_t start = now_ns(), measure = start + (uint64_t)(warmup*1e9);
    uint64_t end = measure + (uint64_t)(seconds*1e9), complete = 0;
    while (now_ns() < end) {
        int n = poll(fds, (nfds_t)count, 100);
        if (n < 0) { if (errno == EINTR) continue; fail("poll"); }
        for (int i = 0; i < count; ++i) {
            if (fds[i].revents & (POLLERR | POLLNVAL)) fail("socket error");
            if (fds[i].revents & POLLOUT) {
                if (!c[i].sent) c[i].start = now_ns();
                ssize_t sent = send(fds[i].fd, request + c[i].sent,
                    sizeof(request)-1-c[i].sent, MSG_NOSIGNAL);
                if (sent < 0) { if (errno == EAGAIN || errno == EINTR) continue; fail("send"); }
                if (!sent) fail("short send");
                c[i].sent += (size_t)sent;
                if (c[i].sent == sizeof(request)-1) fds[i].events = POLLIN;
            }
            if (fds[i].revents & (POLLIN | POLLHUP)) {
                ssize_t got = recv(fds[i].fd, c[i].data+c[i].received, sizeof(c[i].data)-1-c[i].received, 0);
                if (got < 0) { if (errno == EAGAIN || errno == EINTR) continue; fail("recv"); }
                if (!got) { fprintf(stderr, "unexpected HTTP EOF\n"); return 1; }
                c[i].received += (size_t)got;
                c[i].data[c[i].received] = 0;
                char *body = strstr(c[i].data, "\r\n\r\n");
                if (!body) { if (c[i].received == sizeof(c[i].data)-1) fail("HTTP header too large"); continue; }
                body += 4;
                size_t headers = (size_t)(body-c[i].data);
                if (c[i].received < headers+1024) continue;
                char *length = strcasestr(c[i].data, "\r\nContent-Length:");
                if (strncmp(c[i].data, "HTTP/1.1 200 ", 13) || !length ||
                    strtoul(length+17, NULL, 10) != 1024 || c[i].received != headers+1024) {
                    fprintf(stderr, "HTTP status/length mismatch\n"); return 1;
                }
                for (size_t k = 0; k < 1024; ++k)
                    if ((unsigned char)body[k] != (k*7+11)%251) {
                        fprintf(stderr, "HTTP payload mismatch\n"); return 1;
                    }
                uint64_t finish = now_ns();
                if (c[i].start >= measure && finish <= end) {
                    uint64_t us = (finish-c[i].start)/1000;
                    histogram[us < 1000000 ? us : 1000000]++;
                    complete++;
                }
                c[i].sent = c[i].received = 0;
                fds[i].events = POLLOUT;
            }
        }
    }
    for (int i = 0; i < count; ++i) close(fds[i].fd);
    if (!complete) { fprintf(stderr, "no complete requests\n"); return 1; }
    printf("{\"protocol\":\"HTTP/1.1\",\"connections\":%d,\"requests\":%llu,"
        "\"seconds\":%.3f,\"qps\":%.3f,\"p50_ms\":%.3f,\"p99_ms\":%.3f,"
        "\"errors\":0,\"body_bytes\":1024,\"full_payload_verified\":true,\"warmup_seconds\":%.3f}\n",
        count, (unsigned long long)complete, seconds, complete/seconds,
        percentile(complete, 50), percentile(complete, 99), warmup);
    free(c); free(fds);
    return 0;
}
