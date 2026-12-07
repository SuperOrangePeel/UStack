/* UDP echo 服务端：一轮 recvfrom 对应一条报文，再 sendto 回原发送方。
 * 接收超时只是为了定期检查退出标志；零字节报文也必须正常回显。 */
#include "example_common.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;
static void stop_handler(int number) { (void)number; stopping = 1; }

int main(int argc, char **argv) {
    unsigned port; bool verbose;
    int parsed = ex_server_options(argc, argv, 8889, &port, &verbose);
    if (parsed) return parsed < 0 ? 2 : 0;
    if (ex_stack_start()) { perror("stack init"); return 1; }
    signal(SIGINT, stop_handler); signal(SIGTERM, stop_handler);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), result = 1;
    if (fd < 0) { perror("socket"); goto cleanup; }
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    if (ex_socket_timeouts(fd, 100, 3000) || bind(fd, (void *)&local, sizeof(local))) {
        perror("UDP setup"); goto cleanup;
    }
    printf("%s UDP echo ready: port=%u\n", ex_backend(), port); fflush(stdout);
    result = 0;
    while (!stopping) {
        unsigned char data[EX_UDP_MAX_BYTES];
        struct sockaddr_in peer;
        socklen_t peer_size = sizeof(peer);
        ssize_t n = recvfrom(fd, data, sizeof(data), MSG_TRUNC, (void *)&peer, &peer_size);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            perror("recvfrom"); result = 1; break;
        }
        if ((size_t)n > sizeof(data)) { fprintf(stderr, "oversized UDP datagram dropped\n"); continue; }
        ssize_t sent;
        do { sent = sendto(fd, data, (size_t)n, 0, (void *)&peer, peer_size); }
        while (sent < 0 && errno == EINTR);
        if (sent != n) { perror("sendto"); result = 1; break; }
        if (verbose) printf("echoed %zd bytes\n", n);
    }
cleanup:
    if (fd >= 0) close(fd);
    ex_stack_stop();
    return result;
}
