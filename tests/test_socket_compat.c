/* 设备/配置等替代入口使用 __wrap_ 前缀，链接此测试时由 --wrap 接入。
 * 正式源码中的 us_* 定义保持唯一，clangd 跳转不会落到测试替身。
 * 调用点仍写 us_*，替代关系见 Makefile（独立 RDMA 工具见 five_class.mk）。 */
/* iperf3 所需的 socket 语义回归：TCP 选项、地址复用、UDP 对端优先分流。
 * 配置和设备使用替身，socket/TCP/UDP/事件均链接正式实现。 */
#include "internal.h"
#include "config.h"
#include "buffer.h"
#include <assert.h>
#include <stdio.h>

static uint32_t peer_ip;
static struct us_socket *refresh_rx_timer;
static struct us_socket *receive_error_on_step;
static bool shared_payload;
const char *__wrap_us_config_default_path(void) { return "compat-test.conf"; }
int __wrap_us_config_load(const char *path, struct us_config *out) {
    (void)path;
    *out = (struct us_config){.iface = "test", .cpus = "0",
        .ip = inet_addr("192.168.0.119"), .min_rto_ms = 1000, .connect_timeout_ms = 30000};
    return 0;
}
int __wrap_us_dpdk_start(const char *iface, const char *cpus, enum us_backend backend, bool offload, uint8_t mac[6]) {
    (void)backend; (void)offload;
    (void)iface; (void)cpus; memcpy(mac, "\x02\0\0\0\0\x01", 6); return 0;
}
struct us_offload_caps __wrap_us_dpdk_offloads(void) {
    return (struct us_offload_caps){.shared_payload = shared_payload};
}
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
unsigned __wrap_us_dpdk_receive(void) {
    if (receive_error_on_step) {
        receive_error_on_step->error = ECONNRESET;
        receive_error_on_step->eof = true;
        receive_error_on_step = NULL;
    }
    if (refresh_rx_timer) {
        uint64_t start = us_now();
        while (us_now() == start) {} // 模拟 RX 解析跨过毫秒边界，并像新 ACK 一样刷新计时起点。
        refresh_rx_timer->rto_started_at = us_now();
    }
    return 0;
}
void __wrap_us_dpdk_flush(void) {}
void __wrap_us_dpdk_stop(void) {}
int __wrap_us_frame_send(const uint8_t *frame, size_t len) { (void)frame; (void)len; return 0; }

static struct sockaddr_in address(unsigned port, bool peer) {
    return (struct sockaddr_in){.sin_family = AF_INET, .sin_port = htons(port),
                               .sin_addr.s_addr = peer ? peer_ip : us.ip};
}
static int make_socket(int type, bool reuse) {
    int fd = ustack_socket(AF_INET, type | SOCK_NONBLOCK, 0), one = 1;
    assert(fd >= 0);
    if (reuse)
        assert(ustack_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);
    return fd;
}
static int bind_port(int fd, unsigned port) {
    struct sockaddr_in local = address(port, false);
    return ustack_bind(fd, (void *)&local, sizeof(local));
}

static void test_tcp_options(void) {
    int fd = make_socket(SOCK_STREAM, false), mss = 0;
    struct us_socket *s = us.fds[fd];
    socklen_t len = sizeof(mss);
    assert(ustack_getsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &mss, &len) == 0 && mss == US_MSS);
    char algorithm[16]; memset(algorithm, 0xa5, sizeof(algorithm));
    len = sizeof(algorithm);
    assert(ustack_getsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, algorithm, &len) == 0);
    assert(len == 5 && strcmp(algorithm, "reno") == 0 && (unsigned char)algorithm[5] == 0xa5);
    assert(ustack_setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "reno", 4) == 0);
    assert(ustack_setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "reno", 5) == 0);
    assert(ustack_setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "cubic", 5) < 0 && errno == ENOENT);
    len = 3; memset(algorithm, 0xa5, sizeof(algorithm));
    assert(ustack_getsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, algorithm, &len) == 0);
    assert(len == 3 && memcmp(algorithm, "ren", 3) == 0 && (unsigned char)algorithm[3] == 0xa5);

    s->state = US_ESTABLISHED; s->cwnd = 5 * US_MSS; s->ssthresh = 10 * US_MSS;
    s->rto_ms = 1500; s->srtt_ms = 7; s->rttvar_ms = 3; s->retransmissions = 4;
    assert(us_tcp_queue(s, (const uint8_t *)"abc", 3, US_ACK) == 0);
    s->tx_head->in_flight = true;
    s->snd_nxt = s->snd_end;
    struct tcp_info info; len = sizeof(info);
    assert(ustack_getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) == 0);
    assert(len == sizeof(info) && info.tcpi_state == TCP_ESTABLISHED);
    assert(info.tcpi_snd_cwnd == 5 && info.tcpi_snd_ssthresh == 10);
    assert(info.tcpi_snd_mss == US_MSS && info.tcpi_unacked == 1);
    assert(info.tcpi_rto == 1500000 && info.tcpi_rtt == 7000 && info.tcpi_rttvar == 3000);
    assert(info.tcpi_total_retrans == 4);
    s->srtt_ms = s->rttvar_ms = UINT32_MAX;
    len = sizeof(info);
    assert(ustack_getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) == 0);
    assert(info.tcpi_rtt == UINT32_MAX && info.tcpi_rttvar == UINT32_MAX);
    unsigned char small[8]; memset(small, 0xa5, sizeof(small)); len = 3;
    assert(ustack_getsockopt(fd, IPPROTO_TCP, TCP_INFO, small, &len) == 0);
    assert(len == 3 && memcmp(small, &info, 3) == 0 && small[3] == 0xa5);
    len = 1;
    assert(ustack_getsockopt(fd, SOL_SOCKET, SO_TYPE, small, &len) == 0 && len == 1);
    len = 0;
    assert(ustack_getsockopt(fd, IPPROTO_TCP, TCP_INFO, small, &len) == 0 && len == 0);
    us_free_socket(s);
    puts("TCP MSS/congestion/info, units, short option buffers: PASS");
}

static void test_pending_write_merge(void) {
    int fd = make_socket(SOCK_STREAM, false);
    struct us_socket *s = us.fds[fd];
    s->state = US_ESTABLISHED;
    s->connected = true;
    s->snd_una = s->snd_nxt = s->snd_end = 1000;
    uint8_t expected[4096], observed[4096];
    for (unsigned i = 0; i < sizeof(expected); i++)
        expected[i] = (uint8_t)(i * 17 + 3);
    for (unsigned i = 0; i < sizeof(expected); i += 64)
        assert(ustack_send(fd, expected + i, 64, 0) == 64);
    unsigned offset = 0, nodes = 0;
    for (struct us_segment *p = s->tx_head; p; p = p->next) {
        assert(!p->in_flight && p->seq == 1000 + offset && p->len <= US_MSS);
        memcpy(observed + offset, p->data, p->len);
        offset += p->len;
        nodes++;
        p->in_flight = true;
    }
    assert(nodes == 3 && offset == sizeof(expected) && !memcmp(observed, expected, offset));
    assert(s->tx_bytes == sizeof(expected) && s->snd_end == 1000 + sizeof(expected));
    // 模拟全部已发出：下一次 write 必须另建段，不能修改在途尾段。
    struct us_segment *old_tail = s->tx_tail;
    unsigned old_len = old_tail->len;
    s->snd_nxt = s->snd_end;
    assert(ustack_send(fd, "next", 4, 0) == 4);
    assert(old_tail->len == old_len && old_tail->next == s->tx_tail && s->tx_tail->len == 4);
    assert(s->tx_tail->seq == 1000 + sizeof(expected) && !memcmp(s->tx_tail->data, "next", 4));
    us_free_socket(s);
    puts("small writes merge only unsent tails; byte order, sequence and in-flight immutability: PASS");
}

/* 连续大写入跨缓存块拼接；零窗口保留全部字节，已发尾块不得再修改。 */
static void test_large_write_merge(void) {
    shared_payload = true;
    const unsigned write_size = 128u * 1024u, total = 2 * write_size;
    uint8_t *expected = malloc(total), *observed = malloc(total);
    assert(expected && observed);
    for (unsigned i = 0; i < total; ++i)
        expected[i] = (uint8_t)(i * 31u + 7u);
    int fd = make_socket(SOCK_STREAM, false);
    struct us_socket *s = us.fds[fd];
    s->state = US_ESTABLISHED;
    s->connected = true;
    s->remote_ip = peer_ip;
    s->snd_una = s->snd_nxt = s->snd_end = 1000;
    s->snd_wnd = 0;
    assert(ustack_send(fd, expected, write_size, 0) == write_size);
    assert(ustack_send(fd, expected + write_size, write_size, 0) == write_size);
    unsigned offset = 0, nodes = 0;
    for (struct us_segment *p = s->tx_head; p; p = p->next) {
        assert(!p->in_flight && p->seq == 1000 + offset && p->len <= US_TX_BLOCK);
        assert(p->len <= p->capacity && offset + p->len <= total);
        memcpy(observed + offset, p->data, p->len);
        offset += p->len;
        ++nodes;
        p->in_flight = true;
    }
    assert(offset == total && !memcmp(expected, observed, total));
    assert(nodes == (total + US_TX_BLOCK - 1) / US_TX_BLOCK);
    assert(s->tx_bytes == total && s->snd_end == 1000 + total);
    struct us_segment *old_tail = s->tx_tail;
    unsigned old_len = old_tail->len;
    s->snd_nxt = s->snd_end;
    assert(ustack_send(fd, expected, 4096, 0) == 4096);
    assert(old_tail->len == old_len && old_tail->next == s->tx_tail);
    assert(s->tx_tail->seq == 1000 + total && s->tx_tail->len == 4096);
    assert(!memcmp(old_tail->data, expected + total - old_len, old_len));
    us_free_socket(s);

    // 不满主动推进阈值的数据，在下一轮等待驱动时也必须发出。
    fd = make_socket(SOCK_STREAM, false);
    s = us.fds[fd];
    s->state = US_ESTABLISHED;
    s->connected = true;
    s->remote_ip = peer_ip;
    s->snd_una = s->snd_nxt = s->snd_end = 1000;
    s->snd_wnd = s->cwnd = US_TX_CAP;
    assert(ustack_send(fd, expected, 4096, 0) == 4096);
    assert(s->snd_nxt == 1000);
    us_step();
    assert(s->snd_nxt == s->snd_end && s->snd_nxt == 5096);
    us_free_socket(s);
    // 普通后端不为 4 KiB 写入预留整块内存。
    shared_payload = false;
    fd = make_socket(SOCK_STREAM, false);
    s = us.fds[fd];
    assert(us_tcp_queue(s, expected, 4096, US_ACK) == 0);
    assert(s->tx_head->capacity == 4096);
    us_free_socket(s);
    free(expected);
    free(observed);
    puts("large writes: tail coalescing, zero-window data, in-flight immutability, short-write progress: PASS");
}

static void test_rx_timer_snapshot(void) {
    int fd = make_socket(SOCK_STREAM, false);
    struct us_socket *s = us.fds[fd];
    s->state = US_ESTABLISHED;
    s->connected = true;
    s->remote_ip = peer_ip;
    s->snd_una = s->snd_nxt = s->snd_end = 1000;
    assert(us_tcp_queue(s, (const uint8_t *)"data", 4, US_ACK) == 0);
    s->tx_head->in_flight = true;
    s->tx_head->rtt_sample_pending = true;
    s->snd_nxt = s->snd_end;
    refresh_rx_timer = s;
    us_step();
    refresh_rx_timer = NULL;
    assert(s->retransmissions == 0 && s->tx_head->rtt_sample_pending);
    us_free_socket(s);
    puts("RX refreshes timer before tick takes its time snapshot: PASS");
}

static void input_udp(unsigned sport, unsigned dport) {
    uint16_t packet[5] = {htons(sport), htons(dport), htons(9), 0, 0};
    ((uint8_t *)packet)[8] = 'x';
    us_udp_input(peer_ip, (const uint8_t *)packet, 9);
}
static void test_udp_reuse(void) {
    int exclusive = make_socket(SOCK_DGRAM, false), denied = make_socket(SOCK_DGRAM, true);
    assert(!us.fds[exclusive]->rx && !us.fds[denied]->rx);
    assert(bind_port(exclusive, 8800) == 0);
    assert(bind_port(denied, 8800) < 0 && errno == EADDRINUSE);
    assert(ustack_close(denied) == 0 && ustack_close(exclusive) == 0);
    int connected = make_socket(SOCK_DGRAM, true);
    assert(bind_port(connected, 8801) == 0);
    struct sockaddr_in peer = address(9001, true);
    assert(ustack_connect(connected, (void *)&peer, sizeof(peer)) == 0);
    int wildcard = make_socket(SOCK_DGRAM, true);
    assert(bind_port(wildcard, 8801) == 0);
    struct us_socket *a = us.fds[connected], *b = us.fds[wildcard];
    input_udp(9001, 8801); input_udp(9002, 8801);
    assert(a->udp_rx_count == 1 && b->udp_rx_count == 1);
    char byte;
    assert(ustack_recv(connected, &byte, 1, 0) == 1 && byte == 'x');
    assert(ustack_recv(wildcard, &byte, 1, 0) == 1 && byte == 'x');
    for (unsigned i = 0; i < 257; i++) input_udp(9001, 8801);
    assert(a->udp_rx_count == 256 && b->udp_rx_count == 0);
    assert(ustack_close(connected) == 0 && ustack_close(wildcard) == 0);
    puts("UDP both-sided reuse, connected precedence, full queue does not fall back: PASS");
}

static void put32(uint8_t *data, uint32_t value) { value = htonl(value); memcpy(data, &value, 4); }
static void input_tcp(unsigned flags, uint32_t seq, uint32_t ack) {
    uint8_t packet[20] = {0};
    uint16_t value = htons(9000); memcpy(packet, &value, 2);
    value = htons(8810); memcpy(packet+2, &value, 2);
    put32(packet+4, seq); put32(packet+8, ack); packet[12] = 0x50; packet[13] = flags;
    value = htons(65535); memcpy(packet+14, &value, 2);
    value = htons(us_transport_checksum(peer_ip, us.ip, IPPROTO_TCP, packet, sizeof(packet)));
    memcpy(packet+16, &value, 2);
    us_tcp_input(peer_ip, packet, sizeof(packet));
}
static void test_tcp_rebind(void) {
    int listener = make_socket(SOCK_STREAM, true);
    int window = 32768;
    assert(ustack_setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &window, sizeof(window)) == 0);
    assert(bind_port(listener, 8810) == 0 && ustack_listen(listener, 8) == 0);
    input_tcp(US_SYN, 100, 0);
    struct us_socket *child = us.sockets;
    assert(child->listener == us.fds[listener] && child->reuseaddr && child->rx_limit == 32768);
    us_tcp_tick(child, us_now());
    input_tcp(US_ACK, 101, child->snd_nxt);
    int fd = ustack_accept(listener, NULL, NULL, SOCK_NONBLOCK);
    assert(fd == child->fd && child->connected);
    assert(ustack_close(listener) == 0);
    int alias = make_socket(SOCK_STREAM, true);
    assert(bind_port(alias, 8810) == 0);
    struct sockaddr_in peer = address(9000, true);
    assert(ustack_connect(alias, (void *)&peer, sizeof(peer)) < 0 && errno == EADDRNOTAVAIL);
    assert(ustack_close(alias) == 0);
    int replacement = make_socket(SOCK_STREAM, true);
    assert(bind_port(replacement, 8810) == 0 && ustack_listen(replacement, 8) == 0);
    int duplicate = make_socket(SOCK_STREAM, true);
    assert(bind_port(duplicate, 8810) < 0 && errno == EADDRINUSE);
    input_tcp(US_RST | US_ACK, child->rcv_nxt, child->snd_nxt);
    assert(child->state == US_CLOSED && child->error == ECONNRESET);
    assert(ustack_listen(fd, 1) < 0 && errno == EINVAL);
    assert(ustack_listen(replacement, 12) == 0 && us.fds[replacement]->backlog == 12);
    assert(ustack_close(duplicate) == 0 && ustack_close(replacement) == 0 && ustack_close(fd) == 0);
    puts("TCP child inherits reuse, listener rebuild with live connection, duplicate listener denied: PASS");
}

/* 用同一 TCP socket 覆盖读数据、EOF、错误及 WAITALL 的优先级。
 * RX 位于环尾，确保拆出读取工具函数后仍正确处理跨界复制。 */
static void test_receive_outcomes(void) {
    int fd = make_socket(SOCK_STREAM, false);
    struct us_socket *s = us.fds[fd];
    s->connected = true;
    s->state = US_ESTABLISHED;
    s->remote_ip = peer_ip;
    s->remote_port = 9000;
    s->rx_head = US_RX_CAP - 2;
    us_ring_write(s->rx, US_RX_CAP, s->rx_head, "hello", 5);
    s->rx_len = 5;
    s->eof = true;
    s->state = US_CLOSE_WAIT;

    char buffer[16] = {0};
    assert(ustack_recv(fd, buffer, sizeof(buffer), MSG_PEEK) == 5);
    assert(!memcmp(buffer, "hello", 5) && s->rx_len == 5);
    assert(ustack_recv(fd, buffer, 2, 0) == 2 && !memcmp(buffer, "he", 2));
    s->nonblock = false;
    assert(ustack_recv(fd, buffer, sizeof(buffer), MSG_WAITALL) == 3);
    assert(!memcmp(buffer, "llo", 3) && s->rx_len == 0);
    struct sockaddr_in peer = {0};
    socklen_t peer_len = sizeof(peer);
    assert(ustack_recvfrom(fd, buffer, sizeof(buffer), 0, (void *)&peer, &peer_len) == 0);
    assert(peer.sin_addr.s_addr == peer_ip && ntohs(peer.sin_port) == 9000);
    assert(ustack_recv(fd, buffer, sizeof(buffer), MSG_DONTWAIT) == 0);

    // RST 与 EOF 同时存在时，先交付旧数据，读空后报告错误。
    s->error = ECONNRESET;
    us_ring_write(s->rx, US_RX_CAP, s->rx_head, "old", 3);
    s->rx_len = 3;
    assert(ustack_recv(fd, buffer, sizeof(buffer), 0) == 3 && !memcmp(buffer, "old", 3));
    assert(ustack_recv(fd, buffer, sizeof(buffer), 0) == -1 && errno == ECONNRESET);

    // 空缓冲但连接仍开放：非阻塞返回 EAGAIN，零长度请求返回 0。
    s->error = 0;
    s->eof = false;
    s->state = US_ESTABLISHED;
    assert(ustack_recv(fd, buffer, sizeof(buffer), MSG_DONTWAIT) == -1 && errno == EAGAIN);
    assert(ustack_recv(fd, NULL, 0, 0) == 0);

    // WAITALL 已复制部分数据后，下一轮网络推进发生重置，返回已读字节。
    us_ring_write(s->rx, US_RX_CAP, s->rx_head, "abc", 3);
    s->rx_len = 3;
    receive_error_on_step = s;
    assert(ustack_recv(fd, buffer, sizeof(buffer), MSG_WAITALL) == 3);
    assert(!memcmp(buffer, "abc", 3) && !receive_error_on_step);
    assert(ustack_recv(fd, buffer, sizeof(buffer), 0) == -1 && errno == ECONNRESET);
    s->error = 0;
    s->eof = false;
    assert(ustack_shutdown(fd, SHUT_RD) == 0);
    assert(ustack_recv(fd, buffer, sizeof(buffer), 0) == 0);
    us_free_socket(s);
    puts("TCP receive: ring wrap, PEEK, buffered EOF, WAITALL short read, reset, EAGAIN, shutdown: PASS");
}

int main(void) {
    assert(ustack_init() == 0);
    peer_ip = inet_addr("192.168.0.2");
    const uint8_t mac[6] = {2, 0, 0, 0, 0, 2}; us_arp_learn(peer_ip, mac);
    test_tcp_options(); test_pending_write_merge(); test_large_write_merge(); test_rx_timer_snapshot();
    test_udp_reuse(); test_tcp_rebind(); test_receive_outcomes();
    while (us.sockets) us_free_socket(us.sockets);
    puts("socket compatibility regression: PASS");
}
