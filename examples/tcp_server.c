/* TCP echo 服务端：单线程、非阻塞 socket、水平触发 epoll。
 * 主线：初始化 → listen → 等待 → accept/read/write → 清理。
 * 每条连接独立保存未写完的响应；服务端不解析客户端测试数据。 */
#include "example_common.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <unistd.h>

#define MAX_CLIENT_FD 65536

struct echo_client {
    int fd;
    uint32_t interest;
    size_t size, offset;
    unsigned char data[EX_TCP_MAX_BYTES];
};

static volatile sig_atomic_t stopping;
static void stop_handler(int number) { (void)number; stopping = 1; }

/* 先撤销事件，再释放应用缓冲；协议栈自行继续处理 close 后的 FIN。 */
static void close_client(int epfd, struct echo_client **clients, int fd) {
    epoll_ctl(epfd, EPOLL_CTL_DEL, fd, NULL);
    close(fd);
    free(clients[fd]);
    clients[fd] = NULL;
}

/* 保留 size/offset 处理短写；有未写完的数据时先等可写，再读取下一批。 */
static int echo_ready(struct echo_client *c, uint32_t events) {
    if (!c->size && (events & (EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLRDHUP))) {
        ssize_t n = read(c->fd, c->data, sizeof(c->data));
        if (n > 0) c->size = (size_t)n;
        else if (!n) return -1;
        else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
    }
    while (c->offset < c->size) {
        ssize_t n = write(c->fd, c->data + c->offset, c->size - c->offset);
        if (n > 0) c->offset += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        else return -1;
    }
    if (c->offset == c->size) c->offset = c->size = 0;
    return 0;
}

int main(int argc, char **argv) {
    unsigned port; bool verbose;
    int parsed = ex_server_options(argc, argv, 9999, &port, &verbose);
    if (parsed) return parsed < 0 ? 2 : 0;
    if (ex_stack_start()) { perror("stack init"); return 1; }
    signal(SIGINT, stop_handler); signal(SIGTERM, stop_handler);

    int listener = -1, epfd = -1, result = 1;
    struct echo_client **clients = calloc(MAX_CLIENT_FD, sizeof(*clients));
    if (!clients) { perror("clients"); goto cleanup; }
    listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listener < 0) { perror("socket"); goto cleanup; }
    int one = 1;
    if (setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one))) {
        perror("SO_REUSEADDR"); goto cleanup;
    }
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    if (bind(listener, (void *)&local, sizeof(local)) || listen(listener, 256)) {
        perror("bind/listen"); goto cleanup;
    }
    epfd = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event interest = {.events = EPOLLIN, .data.fd = listener};
    if (epfd < 0 || epoll_ctl(epfd, EPOLL_CTL_ADD, listener, &interest)) {
        perror("epoll setup"); goto cleanup;
    }
    printf("%s TCP echo ready: port=%u\n", ex_backend(), port); fflush(stdout);
    result = 0;

    while (!stopping) {
        struct epoll_event events[128];
        /* 用户态版在等待期间运行 us_step；内核版由内核协议栈处理网络。 */
        int count = epoll_wait(epfd, events, 128, 100);
        if (count < 0) {
            if (errno == EINTR) continue;
            perror("epoll_wait"); result = 1; break;
        }
        for (int i = 0; i < count; i++) {
            int fd = events[i].data.fd;
            if (fd == listener) {
                for (;;) {
                    int peer = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (peer < 0) {
                        if (errno == EINTR) continue;
                        if (errno != EAGAIN && errno != EWOULDBLOCK) perror("accept4");
                        break;
                    }
                    if (peer >= MAX_CLIENT_FD || ex_tcp_options(peer, 3000)) { close(peer); continue; }
                    struct echo_client *client = calloc(1, sizeof(*client));
                    if (!client) { close(peer); continue; }
                    client->fd = peer; client->interest = EPOLLIN;
                    interest = (struct epoll_event){.events = EPOLLIN, .data.fd = peer};
                    if (epoll_ctl(epfd, EPOLL_CTL_ADD, peer, &interest)) {
                        close(peer); free(client); continue;
                    }
                    clients[peer] = client;
                    if (verbose) { printf("accepted fd=%d\n", peer); fflush(stdout); }
                }
            } else if (fd >= 0 && fd < MAX_CLIENT_FD && clients[fd]) {
                struct echo_client *client = clients[fd];
                if (echo_ready(client, events[i].events)) { close_client(epfd, clients, fd); continue; }
                uint32_t wanted = client->size ? EPOLLOUT : EPOLLIN;
                if (wanted != client->interest) {
                    interest = (struct epoll_event){.events = wanted, .data.fd = fd};
                    if (epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &interest)) {
                        close_client(epfd, clients, fd); continue;
                    }
                    client->interest = wanted;
                }
            }
        }
    }
cleanup:
    if (clients) {
        for (int fd = 0; fd < MAX_CLIENT_FD; fd++)
            if (clients[fd]) close_client(epfd, clients, fd);
        free(clients);
    }
    if (listener >= 0) close(listener);
    if (epfd >= 0) close(epfd);
    ex_stack_stop();
    return result;
}
