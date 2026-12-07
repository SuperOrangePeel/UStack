/* 设备/配置等替代入口使用 __wrap_ 前缀，链接此测试时由 --wrap 接入。
 * 正式源码中的 us_* 定义保持唯一，clangd 跳转不会落到测试替身。
 * 调用点仍写 us_*，替代关系见 Makefile（独立 RDMA 工具见 five_class.mk）。 */
/* 就绪队列回归：只替换配置和设备，使用真实 TCP、socket 与事件实现。
 * 在调用 epoll_wait 前检查入队结果，确保事件由生产者通知，而非等待时全表扫描。
 */
#include "internal.h"
#include "config.h"
#include <assert.h>
#include <stdio.h>

static uint32_t peer_ip;
static const uint8_t peer_mac[6] = {2, 0, 0, 0, 0, 2};

const char *__wrap_us_config_default_path(void) { return "test.conf"; }
int __wrap_us_config_load(const char *path, struct us_config *out) {
    (void)path;
    *out = (struct us_config){.iface = "test", .cpus = "0",
        .ip = inet_addr("192.168.0.119"), .min_rto_ms = 1000, .connect_timeout_ms = 30000};
    return 0;
}
int __wrap_us_dpdk_start(const char *iface, const char *cpus, enum us_backend backend, bool offload, uint8_t mac_out[6]) {
    (void)backend; (void)offload;
    (void)iface; (void)cpus;
    memcpy(mac_out, "\x02\0\0\0\0\x01", 6);
    return 0;
}
struct us_offload_caps __wrap_us_dpdk_offloads(void) { return (struct us_offload_caps){0}; }
int __wrap_us_frame_sendv(const void *header, size_t header_len, const void *data, size_t len,
                   const struct us_tx_metadata *metadata) {
    (void)metadata;
    uint8_t frame[1514];
    assert(header_len + len <= sizeof(frame));
    memcpy(frame, header, header_len);
    if (len) memcpy(frame + header_len, data, len);
    return us_frame_send(frame, header_len + len);
}
uint8_t *__wrap_us_tx_data_alloc(unsigned capacity, void **reference) {
    *reference = NULL; return malloc(capacity);
}
void __wrap_us_tx_data_free(uint8_t *data, void *reference) { (void)reference; free(data); }
unsigned __wrap_us_dpdk_receive(void) { return 0; }
void __wrap_us_dpdk_flush(void) {}
void __wrap_us_dpdk_stop(void) {}
int __wrap_us_frame_send(const uint8_t *frame, size_t len) { (void)frame; (void)len; return 0; }

static struct us_epoll *epoll_object(int fd) {
    for (struct us_epoll *e = us.epolls; e; e = e->next)
        if (e->fd == fd)
            return e;
    abort();
}
static void close_epoll(int fd) {
    us_epoll_destroy(fd);
    assert(syscall(SYS_close, fd) == 0);
}
static void put16(uint8_t *p, uint16_t value) {
    value = htons(value); memcpy(p, &value, sizeof(value));
}
static void put32(uint8_t *p, uint32_t value) {
    value = htonl(value); memcpy(p, &value, sizeof(value));
}
static void input_tcp(unsigned sport, unsigned dport, uint32_t seq, uint32_t ack,
                      unsigned flags, const void *data, unsigned len) {
    uint8_t packet[20 + US_MSS] = {0};
    assert(len <= US_MSS);
    put16(packet, sport); put16(packet + 2, dport);
    put32(packet + 4, seq); put32(packet + 8, ack);
    packet[12] = 0x50; packet[13] = flags;
    put16(packet + 14, 65535);
    if (len)
        memcpy(packet + 20, data, len);
    put16(packet + 16, us_transport_checksum(peer_ip, us.ip, IPPROTO_TCP, packet, 20 + len));
    us_tcp_input(peer_ip, packet, 20 + len);
}
static void input_connection(struct us_socket *s, uint32_t seq, uint32_t ack,
                             unsigned flags, const void *data, unsigned len) {
    input_tcp(s->remote_port, s->local_port, seq, ack, flags, data, len);
}

static void test_lt_queue(void) {
    int ep = us_epoll_create(0), fds[3];
    assert(ep >= 0);
    struct us_epoll *e = epoll_object(ep);
    struct epoll_event event = {.events = EPOLLOUT}, got[8];
    for (unsigned i = 0; i < 3; i++) {
        fds[i] = ustack_socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        event.data.u64 = i;
        assert(fds[i] >= 0 && ustack_epoll_ctl(ep, EPOLL_CTL_ADD, fds[i], &event) == 0);
    }
    assert(e->ready_count == 3);
    for (unsigned i = 0; i < 100; i++)
        us_event_notify(us.fds[fds[0]]);
    assert(e->ready_count == 3);
    assert(ustack_epoll_wait(ep, got, 8, 0) == 3);
    unsigned seen[3] = {0};
    for (unsigned i = 0; i < 6; i++) {
        assert(ustack_epoll_wait(ep, got, 1, 0) == 1);
        assert(got[0].data.u64 < 3);
        seen[got[0].data.u64]++;
    }
    assert(seen[0] == 2 && seen[1] == 2 && seen[2] == 2);
    for (unsigned i = 0; i < 3; i++) {
        event.events = EPOLLIN;
        assert(ustack_epoll_ctl(ep, EPOLL_CTL_MOD, fds[i], &event) == 0);
    }
    assert(e->ready_count == 0 && !e->ready_head && !e->ready_tail);

    int other = us_epoll_create(0);
    event.events = EPOLLOUT;
    assert(ustack_epoll_ctl(other, EPOLL_CTL_ADD, fds[0], &event) == 0);
    assert(ustack_epoll_ctl(ep, EPOLL_CTL_MOD, fds[0], &event) == 0);
    assert(epoll_object(other)->ready_count == 1 && e->ready_count == 1);
    close_epoll(other);
    assert(us.fds[fds[0]]->event_regs && !us.fds[fds[0]]->event_regs->socket_next);
    for (unsigned i = 0; i < 3; i++)
        assert(ustack_close(fds[i]) == 0);
    assert(!e->ready_count && !e->ready_head && !e->ready_tail);
    close_epoll(ep);
    puts("LT dedup, one event per registration, FIFO fairness, multiple epolls, queued close: PASS");
}

static void test_tcp_notifications(void) {
    int listener = ustack_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(9999)};
    assert(listener >= 0 && ustack_bind(listener, (void *)&local, sizeof(local)) == 0);
    assert(ustack_listen(listener, 8) == 0);
    int ep = us_epoll_create(0);
    struct us_epoll *e = epoll_object(ep);
    struct epoll_event event = {.events = EPOLLIN, .data.u64 = 1}, got[8];
    assert(ustack_epoll_ctl(ep, EPOLL_CTL_ADD, listener, &event) == 0 && !e->ready_count);
    input_tcp(12345, 9999, 1000, 0, US_SYN, NULL, 0);
    struct us_socket *s = us.sockets;
    assert(s->state == US_SYN_RCVD);
    us_tcp_tick(s, us_now());
    input_connection(s, s->rcv_nxt, s->snd_nxt, US_ACK, NULL, 0);
    assert(s->state == US_ESTABLISHED && e->ready_count == 1);
    assert(ustack_epoll_wait(ep, got, 8, 0) == 1 && got[0].data.u64 == 1);
    int fd = ustack_accept(listener, NULL, NULL, SOCK_NONBLOCK);
    assert(fd == s->fd && !e->ready_count);
    event = (struct epoll_event){.events = EPOLLIN | EPOLLRDHUP, .data.u64 = 2};
    assert(ustack_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == 0);
    uint32_t start = s->rcv_nxt;
    input_connection(s, start + 4, s->snd_nxt, US_ACK, "efgh", 4);
    assert(!e->ready_count && s->rx_len == 0);
    input_connection(s, start, s->snd_nxt, US_ACK, "abcd", 4);
    assert(e->ready_count == 1 && s->rx_len == 8);
    assert(ustack_epoll_wait(ep, got, 8, 0) == 1 && got[0].data.u64 == 2);
    assert(ustack_epoll_wait(ep, got, 8, 0) == 1);
    char data[16];
    assert(ustack_recv(fd, data, 3, 0) == 3 && !memcmp(data, "abc", 3));
    assert(e->ready_count == 1);
    assert(ustack_recv(fd, data, 2, MSG_PEEK) == 2 && !memcmp(data, "de", 2));
    assert(e->ready_count == 1);
    assert(ustack_recv(fd, data, 5, 0) == 5 && !memcmp(data, "defgh", 5));
    assert(!e->ready_count);

    assert(ustack_epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL) == 0);
    input_connection(s, s->rcv_nxt, s->snd_nxt, US_ACK, "xy", 2);
    assert(!e->ready_count && s->rx_len == 2);
    assert(ustack_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == 0 && e->ready_count == 1);
    event.events = EPOLLOUT;
    assert(ustack_epoll_ctl(ep, EPOLL_CTL_MOD, fd, &event) == 0);
    unsigned char *payload = calloc(US_TX_CAP, 1);
    assert(payload && ustack_send(fd, payload, US_TX_CAP, 0) == US_TX_CAP);
    free(payload);
    assert(s->tx_bytes == US_TX_CAP && !e->ready_count);
    us_tcp_tick(s, us_now());
    input_connection(s, s->rcv_nxt, s->snd_nxt, US_ACK, NULL, 0);
    assert(s->tx_bytes < US_TX_CAP && e->ready_count == 1);
    assert(ustack_epoll_wait(ep, got, 8, 0) == 1 && got[0].events == EPOLLOUT);
    while (s->tx_head) {
        us_tcp_tick(s, us_now());
        assert(s->snd_nxt != s->snd_una);
        input_connection(s, s->rcv_nxt, s->snd_nxt, US_ACK, NULL, 0);
    }
    assert(ustack_recv(fd, data, 2, 0) == 2);
    event.events = EPOLLIN | EPOLLRDHUP;
    assert(ustack_epoll_ctl(ep, EPOLL_CTL_MOD, fd, &event) == 0 && !e->ready_count);
    input_connection(s, s->rcv_nxt, s->snd_nxt, US_ACK | US_FIN, NULL, 0);
    assert(s->state == US_CLOSE_WAIT && e->ready_count == 1);
    assert(ustack_epoll_wait(ep, got, 8, 0) == 1);
    assert(got[0].events == (EPOLLIN | EPOLLRDHUP));
    assert(ustack_recv(fd, data, 1, 0) == 0 && e->ready_count == 1);
    assert(ustack_close(fd) == 0 && !e->ready_count && !s->event_regs);
    us_tcp_tick(s, us_now());
    input_connection(s, s->rcv_nxt, s->snd_nxt, US_ACK, NULL, 0);
    assert(s->state == US_CLOSED);
    assert(ustack_close(listener) == 0);
    close_epoll(ep);
    puts("TCP handshake, OOO merge, LT/PEEK/partial read, late ADD/MOD, full send/ACK, FIN: PASS");
}

static void test_udp_notifications(void) {
    int fd = ustack_socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), ep = us_epoll_create(0);
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(9001)};
    assert(fd >= 0 && ustack_bind(fd, (void *)&local, sizeof(local)) == 0);
    struct us_epoll *e = epoll_object(ep);
    struct epoll_event event = {.events = EPOLLIN}, got;
    assert(ustack_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == 0 && !e->ready_count);
    uint8_t packet[8] = {0};
    put16(packet, 12345); put16(packet + 2, 9001); put16(packet + 4, 8);
    us_udp_input(peer_ip, packet, sizeof(packet));
    assert(e->ready_count == 1);
    assert(ustack_epoll_wait(ep, &got, 1, 0) == 1 && got.events == EPOLLIN);
    char byte;
    assert(ustack_recv(fd, &byte, 1, 0) == 0 && !e->ready_count);
    event.events = EPOLLOUT;
    assert(ustack_epoll_ctl(ep, EPOLL_CTL_MOD, fd, &event) == 0 && e->ready_count == 1);
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(9000), .sin_addr.s_addr = peer_ip};
    for (unsigned i = 0; i < 256; i++)
        assert(ustack_sendto(fd, "x", 1, 0, (void *)&peer, sizeof(peer)) == 1);
    assert(!e->ready_count);
    us_udp_tick(us.fds[fd], us_now());
    assert(e->ready_count == 1 && us.fds[fd]->udp_tx_count < 256);
    assert(ustack_close(fd) == 0 && !e->ready_count);
    close_epoll(ep);
    puts("UDP empty datagram receive/drain and full send queue recovery: PASS");
}

static void test_connect_error(void) {
    int fd = ustack_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), ep = us_epoll_create(0);
    struct us_epoll *e = epoll_object(ep);
    struct epoll_event event = {.events = EPOLLOUT}, got;
    assert(fd >= 0 && ustack_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == 0);
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(9000), .sin_addr.s_addr = peer_ip};
    assert(ustack_connect(fd, (void *)&peer, sizeof(peer)) == -1 && errno == EINPROGRESS);
    struct us_socket *s = us.fds[fd];
    us_tcp_tick(s, us_now());
    input_connection(s, 0, s->snd_nxt, US_RST | US_ACK, NULL, 0);
    assert(s->error == ECONNREFUSED && e->ready_count == 1);
    assert(ustack_epoll_wait(ep, &got, 1, 0) == 1 && (got.events & EPOLLERR));
    int error = 0; socklen_t len = sizeof(error);
    assert(ustack_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) == 0 && error == ECONNREFUSED);
    assert(!e->ready_count);
    assert(ustack_close(fd) == 0);
    close_epoll(ep);
    puts("nonblocking connect refusal and SO_ERROR consumption: PASS");
}

int main(void) {
    assert(ustack_init() == 0);
    peer_ip = inet_addr("192.168.0.2");
    us_arp_learn(peer_ip, peer_mac);
    test_lt_queue();
    test_tcp_notifications();
    test_udp_notifications();
    test_connect_error();
    while (us.sockets)
        us_free_socket(us.sockets);
    assert(!us.epolls);
    puts("producer notification and ready queue regression: PASS");
}
