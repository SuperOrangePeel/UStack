/* 多连接非阻塞版：一个线程通过 epoll 同时推进连接建立、部分发送和部分接收。
 * 每连接状态只有 connecting、sent、received、completed；一轮回显收齐后才发下一轮。 */
#include "example_common.h"
#include <errno.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <unistd.h>

/* EINPROGRESS 之后必须读 SO_ERROR，不能把 EPOLLOUT 本身当成握手成功。 */
static void finish_connect(struct ex_connection *c, const struct ex_options *o) {
    int error = 0;
    socklen_t length = sizeof(error);
    if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &error, &length) || error) {
        if (error) errno = error;
        ex_fail(c, "connect SO_ERROR");
        return;
    }
    c->connecting = false;
    c->deadline_ms = ex_now_ms() + o->timeout_ms;
}

/* 只接收本轮剩余长度；即使 TCP 把数据拆成多次 recv，也不会提前宣告成功。 */
static void receive_ready(struct ex_connection *c, const struct ex_options *o) {
    while (c->received < o->bytes) {
        ssize_t n = recv(c->fd, c->reply + c->received, o->bytes - c->received, 0);
        if (n > 0) c->received += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        else { if (!n) errno = ECONNRESET; ex_fail(c, "recv"); return; }
    }
    if (!ex_verify_round(c, o)) return;
    if (c->completed < o->rounds) ex_prepare_round(c, o);
}

static void send_ready(struct ex_connection *c, const struct ex_options *o) {
    while (c->sent < o->bytes) {
        ssize_t n = send(c->fd, c->expected + c->sent, o->bytes - c->sent, MSG_NOSIGNAL);
        if (n > 0) c->sent += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        else { if (!n) errno = EPIPE; ex_fail(c, "send"); return; }
    }
}

/* 完成或失败的连接立即退出 epoll；后面的事件先检查 fd，避免使用已关闭对象。 */
static void retire(int epfd, struct ex_connection *c, unsigned *active) {
    epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);
    close(c->fd); c->fd = -1;
    (*active)--;
}

int main(int argc, char **argv) {
    struct ex_options options;
    int parsed = ex_client_options(argc, argv, &options, 4, 256, SOCK_STREAM);
    if (parsed) return parsed < 0 ? 2 : 0;
    if (ex_stack_start()) { perror("stack init"); return 1; }
    struct ex_connection *clients = ex_connections_new(&options);
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (!clients || epfd < 0) {
        perror("allocate/epoll");
        if (epfd >= 0) close(epfd);
        ex_connections_free(clients, options.connections); ex_stack_stop(); return 1;
    }

    unsigned active = 0;
    for (unsigned i = 0; i < options.connections; i++) {
        struct ex_connection *c = &clients[i];
        ex_prepare_round(c, &options);
        c->fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (c->fd < 0 || ex_tcp_options(c->fd, options.timeout_ms)) ex_fail(c, "socket setup");
        else if (connect(c->fd, (const void *)&options.peer, sizeof(options.peer))) {
            if (errno == EINPROGRESS) c->connecting = true;
            else ex_fail(c, "connect");
        }
        if (c->failed) continue;
        c->interest = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
        struct epoll_event event = {.events = c->interest, .data.u32 = i};
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, c->fd, &event)) ex_fail(c, "epoll ADD");
        else active++;
    }

    while (active) {
        struct epoll_event events[128];
        int count = epoll_wait(epfd, events, 128, 10);
        if (count < 0) {
            if (errno == EINTR) continue;
            for (unsigned i = 0; i < options.connections; i++)
                if (clients[i].fd >= 0 && !clients[i].failed) ex_fail(&clients[i], "epoll_wait");
            break;
        }
        for (int i = 0; i < count; i++) {
            struct ex_connection *c = &clients[events[i].data.u32];
            if (c->fd < 0 || c->failed) continue;
            if (c->connecting) finish_connect(c, &options);
            if (!c->failed && (events[i].events & (EPOLLIN | EPOLLHUP | EPOLLRDHUP | EPOLLERR)))
                receive_ready(c, &options);
            if (!c->failed && c->completed < options.rounds) send_ready(c, &options);
            if (c->failed || c->completed == options.rounds) { retire(epfd, c, &active); continue; }

            /* 数据已全部提交时取消 OUT，避免水平触发的可写事件持续空转。 */
            uint32_t wanted = EPOLLIN | EPOLLRDHUP | (c->sent < options.bytes ? EPOLLOUT : 0);
            if (wanted != c->interest) {
                struct epoll_event event = {.events = wanted, .data.u32 = c->id};
                if (epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &event)) {
                    ex_fail(c, "epoll MOD"); retire(epfd, c, &active);
                } else c->interest = wanted;
            }
        }
        uint64_t now = ex_now_ms();
        for (unsigned i = 0; i < options.connections; i++) {
            struct ex_connection *c = &clients[i];
            if (c->fd >= 0 && !c->failed && now >= c->deadline_ms) {
                ex_fail_text(c, c->connecting ? "connect timeout" : "echo timeout");
                retire(epfd, c, &active);
            }
        }
    }

    int result = ex_summary(&options, clients);
    close(epfd); ex_connections_free(clients, options.connections); ex_stack_stop();
    return result;
}
