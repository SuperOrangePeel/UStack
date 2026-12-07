/* 报文级测试替代设备 I/O 和配置，保留真实的 TCP、缓存和 socket 代码。
 * __wrap_ 名称只在测试链接时生效，clangd 跳转仍指向生产实现。 */
#include "internal.h"
#include "config.h"
#include "tcp_wire.h"
#include <assert.h>
#include <stdio.h>

static uint8_t captured[US_TX_BLOCK + 14 + 20 + TCP_MAX_HEADER_BYTES];
static size_t captured_len;
static bool emulate_offload, reject_frame;
static struct us_tx_metadata captured_metadata;
static unsigned frames;
static uint64_t clock_ms;
static bool clock_controlled;
uint64_t __real_us_protocol_now(void);
uint64_t __wrap_us_protocol_now(void) {
    return clock_controlled ? clock_ms : __real_us_protocol_now();
}
static uint32_t peer_ip; // peer_ip 是模拟对端的 IPv4，保存网络字节序。
static const uint8_t peer_mac[6] = {2, 0, 0, 0, 0, 2}; // peer_mac 是模拟对端的固定六字节单播 MAC。
// 配置替身：沿用本测试预置的协议参数，避免用户编辑 ustack.conf 影响报文单测。
const char *__wrap_us_config_default_path(void) { return "test.conf"; }
int __wrap_us_config_load(const char *path, struct us_config *out) {
    (void)path;
    *out = (struct us_config){.iface = "test-s", .cpus = "0", .ip = us.ip,
        .gateway = us.gateway, .trace = us.trace, .min_rto_ms = us.min_rto_ms,
        .connect_timeout_ms = us.connect_timeout_ms};
    return 0;
}
int __wrap_us_dpdk_start(const char *iface, const char *cpus, enum us_backend backend, bool offload, uint8_t mac_out[6]) {
    (void)backend; (void)offload;
    (void)iface;
    (void)cpus;
    memcpy(mac_out, us.mac, 6); // 测试替身：沿用预置 MAC，不启动真实 DPDK。
    return 0;
}
struct us_offload_caps __wrap_us_dpdk_offloads(void) {
    return (struct us_offload_caps){.tcp_checksum=emulate_offload, .tcp_segmentation=emulate_offload};
}
int __wrap_us_frame_sendv(const void *header, size_t header_len, const void *data, size_t len,
                   const struct us_tx_metadata *metadata) {
    if (reject_frame) return -1;
    captured_metadata = metadata ? *metadata : (struct us_tx_metadata){0};
    uint8_t frame[US_TX_BLOCK + 14 + 20 + TCP_MAX_HEADER_BYTES];
    assert(header_len + len <= sizeof(frame));
    memcpy(frame, header, header_len);
    if (len) memcpy(frame + header_len, data, len);
    return us_frame_send(frame, header_len + len);
}
uint8_t *__wrap_us_tx_data_alloc(unsigned capacity, void **reference) {
    *reference = NULL; return malloc(capacity);
}
void __wrap_us_tx_data_free(uint8_t *data, void *reference) { (void)reference; free(data); }
unsigned __wrap_us_dpdk_receive(void) { return 0; } // 测试替身：不从设备接收，测试用 inject 主动输入报文。
void __wrap_us_dpdk_flush(void) {}
void __wrap_us_dpdk_stop(void) {} // 测试替身：没有真实设备资源需要关闭。
int __wrap_us_frame_send(const uint8_t *p, size_t n) { // 测试发送入口：p 指向完整帧，n 为字节数；复制到 captured 供断言检查。
    assert(n <= sizeof(captured)); // 确保被测封包不会超过最大无 VLAN 以太网帧容量。
    memcpy(captured, p, n); // 复制完整帧，不保留指向发送方临时缓冲的悬空指针。
    captured_len = n; // 记录这一帧的实际长度。
    frames++; // 累计发送次数，让丢包/回复数量也能被测试。
    return 0;
}
// 测试帧的字段可能没有对齐。复制后再转主机序，写入时顺序相反。
static void put16(uint8_t *p, uint16_t value) {
    value = htons(value);
    memcpy(p, &value, sizeof(value));
}
static void put32(uint8_t *p, uint32_t value) {
    value = htonl(value);
    memcpy(p, &value, sizeof(value));
}
static uint16_t get16(const uint8_t *p) {
    uint16_t value;
    memcpy(&value, p, sizeof(value));
    return ntohs(value);
}
static uint32_t get32(const uint8_t *p) {
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return ntohl(value);
}

static void inject(uint8_t protocol, const uint8_t *payload, unsigned n) { // 函数入口：测试辅助：构造合法 Ethernet/IPv4 首部，直接调用真实收包解析入口
    uint8_t frame[1514] = {0}; // frame 是清零的最大以太网帧，接下来按字节偏移构造首部。
    assert(n <= 1480); // IPv4 payload 最大 1480 字节，另加 20 字节 IP 首部才能符合 MTU。
    memcpy(frame, us.mac, 6); // Ethernet 偏移 0..5 写本栈目的 MAC。
    memcpy(frame + 6, peer_mac, 6); // 偏移 6..11 写模拟对端源 MAC。
    put16(frame + 12, 0x800); // 偏移 12 的 EtherType 设为 0x0800，表示 IPv4。
    frame[14] = 0x45; // 偏移 14 是 IPv4 第一字节：版本 4、IHL=5，即无选项的 20 字节首部。
    put16(frame + 16, 20 + n); // IP 总长度是 20 字节首部加 n 字节传输层报文。
    frame[22] = 64; // TTL 字段设为 64。
    frame[23] = protocol; // protocol 指定 TCP、UDP 或 ICMP，决定真实解析入口的分发。
    memcpy(frame + 26, &peer_ip, 4); // 偏移 26 写网络序源 IPv4。
    memcpy(frame + 30, &us.ip, 4); // 偏移 30 写网络序目的 IPv4，即本栈地址。
    put16(frame + 24, us_checksum(frame + 14, 20)); // 计算 20 字节 IPv4 首部校验和，并写入偏移 24。
    memcpy(frame + 34, payload, n); // 偏移 34 开始是 IPv4 payload，复制本次传输层报文。
    us_network_input(frame, 34 + n); // 直接调用真实以太网收包入口，总长度为 14+20+n。
}
// 固定测试对端为 12345，本端为 9999。可选的时间戳占 12 字节（含对齐）。
static void peer_tcp(uint32_t seq, uint32_t ack, uint8_t flags, unsigned window,
                     const void *data, unsigned len, const uint32_t *tsval) {
    uint8_t p[1480] = {0};
    unsigned header_len = TCP_BASE_HEADER_BYTES;
    if (tsval) {
        const uint8_t prefix[] = {1, 1, 8, 10};
        memcpy(p + header_len, prefix, sizeof(prefix));
        put32(p + header_len + 4, *tsval);
        header_len += TCP_PADDED_TIMESTAMP_BYTES;
    }
    assert(header_len + len <= sizeof(p));
    put16(p, 12345);
    put16(p + 2, 9999);
    put32(p + 4, seq);
    put32(p + 8, ack);
    p[12] = (uint8_t)((header_len / 4) << 4);
    p[13] = flags;
    put16(p + 14, window);
    if (len)
        memcpy(p + header_len, data, len);
    put16(p + 16, us_transport_checksum(peer_ip, us.ip, IPPROTO_TCP, p, header_len + len));
    inject(IPPROTO_TCP, p, header_len + len);
}

static void tcp(uint32_t seq, uint32_t ack, uint8_t flags, unsigned window,
                const void *data, unsigned len) {
    peer_tcp(seq, ack, flags, window, data, len, NULL);
}

static struct us_socket *established_peer(void) {
    struct us_socket *s = us_alloc_socket(SOCK_STREAM, true);
    assert(s);
    s->state = US_ESTABLISHED;
    s->connected = true;
    s->local_port = 9999;
    s->remote_port = 12345;
    s->remote_ip = peer_ip;
    s->rcv_nxt = 101;
    s->snd_una = s->snd_nxt = s->snd_end = UINT32_MAX - 1;
    us_arp_learn(peer_ip, peer_mac);
    return s;
}

static void test_rtt_and_retransmission_timer(void) {
    unsigned saved_minimum = us.min_rto_ms;
    us.min_rto_ms = 100;
    clock_controlled = true;
    clock_ms = 10;
    struct us_socket *s = established_peer();
    uint32_t start = s->snd_una;
    assert(us_tcp_buffer_write(s, (const uint8_t *)"A", 1) == 1);
    reject_frame = true;
    us_tcp_tick(s, clock_ms);
    assert(s->snd_nxt == start && !s->rto_started_at && !s->tx_head->rtt_sample_pending);
    reject_frame = false;
    us_tcp_tick(s, clock_ms);

    clock_ms = 20;
    assert(us_tcp_buffer_write(s, (const uint8_t *)"B", 1) == 1);
    us_tcp_tick(s, clock_ms);
    assert(s->rto_started_at == 10 && s->tx_tail->first_sent_at == 20);
    clock_ms = 80;
    tcp(s->rcv_nxt, start + 1, US_ACK, 65535, NULL, 0);
    assert(s->srtt_ms == 70 && s->rto_started_at == 80 && s->tx_head->first_sent_at == 20);
    clock_ms = 85;
    tcp(s->rcv_nxt, start + 1, US_ACK, 65535, NULL, 0);
    assert(s->rto_started_at == 80 && s->tx_head->rtt_sample_pending);
    clock_ms = 90;
    tcp(s->rcv_nxt, start + 2, US_ACK, 65535, NULL, 0);
    assert(!s->tx_head && !s->rto_started_at);
    assert(s->srtt_ms == 70 && s->rttvar_ms == 26 && s->rto_ms == 174);

    // C 丢失，D 也在途。计时精确到期才重传，累计确认 C+D 不能提供 RTT 样本。
    clock_ms = 100;
    assert(us_tcp_buffer_write(s, (const uint8_t *)"C", 1) == 1);
    us_tcp_tick(s, clock_ms);
    clock_ms = 101;
    assert(us_tcp_buffer_write(s, (const uint8_t *)"D", 1) == 1);
    us_tcp_tick(s, clock_ms);
    us_tcp_tick(s, 273);
    assert(!s->retransmissions);
    clock_ms = 274;
    reject_frame = true;
    us_tcp_tick(s, clock_ms);
    assert(!s->retransmissions && s->rto_started_at == 100 && s->tx_head->rtt_sample_pending);
    reject_frame = false;
    us_tcp_tick(s, clock_ms);
    assert(s->retransmissions == 1 && s->rto_started_at == 274 && s->rto_ms == 348);
    clock_ms = 280;
    tcp(s->rcv_nxt, s->snd_nxt, US_ACK, 65535, NULL, 0);
    assert(!s->rto_started_at && s->srtt_ms == 70 && s->rttvar_ms == 26);
    us_free_socket(s);
    clock_controlled = false;
    us.min_rto_ms = saved_minimum;
    puts("RTT samples A=70/B=70 ms, RTO=174 ms, exact timeout and Karn: PASS");
}

static void test_partial_ack_timing(void) {
    clock_controlled = true;
    clock_ms = 0; // 零是合法的发送时刻。是否有在途数据由序号决定。
    struct us_socket *s = established_peer();
    uint32_t start = s->snd_una;
    s->snd_wnd = 4;
    assert(us_tcp_buffer_write(s, (const uint8_t *)"abcdef", 6) == 6);
    us_tcp_tick(s, clock_ms);
    assert(s->snd_nxt == start + 4 && s->tx_head->rtt_sample_pending);
    clock_ms = 40;
    tcp(s->rcv_nxt, start + 2, US_ACK, 0, NULL, 0);
    assert(s->tx_head->in_flight && s->tx_head->len == 4 && !s->tx_head->rtt_sample_pending);
    assert(s->srtt_ms == 40 && s->rto_started_at == 40);
    clock_ms = 60;
    tcp(s->rcv_nxt, start + 4, US_ACK, 65535, NULL, 0);
    assert(!s->tx_head->in_flight && !s->rto_started_at && s->rttvar_ms == 20);
    us_tcp_tick(s, clock_ms);
    assert(s->tx_head->first_sent_at == 60 && s->rto_started_at == 60);
    clock_ms = 100;
    tcp(s->rcv_nxt, start + 6, US_ACK, 65535, NULL, 0);
    assert(!s->tx_head && s->srtt_ms == 40 && s->rttvar_ms == 15);
    us_free_socket(s);
    clock_controlled = false;
    puts("partial ACK, unsent suffix, zero timestamp and sequence wrap: PASS");
}

static void test_fast_retransmit_sampling(void) {
    clock_controlled = true;
    clock_ms = 10;
    struct us_socket *s = established_peer();
    assert(us_tcp_buffer_write(s, (const uint8_t *)"abc", 3) == 3);
    us_tcp_tick(s, clock_ms);
    for (unsigned i = 0; i < 3; i++)
        tcp(s->rcv_nxt, s->snd_una, US_ACK, 65535, NULL, 0);
    assert(s->recovery == US_RECOVERY_FAST && s->tx_head->retransmit_requested);
    clock_ms = 18;
    us_tcp_tick(s, clock_ms);
    assert(s->retransmissions == 1 && !s->tx_head->rtt_sample_pending);
    assert(s->rto_started_at == 18 && s->tx_head->first_sent_at == 10);
    clock_ms = 32;
    tcp(s->rcv_nxt, s->snd_nxt, US_ACK, 65535, NULL, 0);
    assert(!s->srtt_ms && !s->rto_started_at && s->recovery != US_RECOVERY_FAST);
    us_free_socket(s);
    clock_controlled = false;
    puts("fast retransmit invalidates its RTT sample: PASS");
}

static void test_overlapping_receive(void) {
    struct us_socket *s = established_peer();
    uint32_t start = UINT32_MAX - 3;
    s->rcv_nxt = start;
    s->rx_limit = 10;
    tcp(start + 4, s->snd_nxt, US_ACK, 65535, "ef", 2);
    tcp(start + 4, s->snd_nxt, US_ACK, 65535, "efgh", 4);
    tcp(start + 3, s->snd_nxt, US_ACK, 65535, "defghi", 6);
    tcp(start + 8, s->snd_nxt, US_ACK | US_FIN, 65535, "i", 1);
    assert(!s->rx_len && s->ooo_bytes == 6 && s->pending_fin && !s->eof);
    us_tcp_tick(s, us_now());
    assert(get16(captured + 48) == 10);
    tcp(start, s->snd_nxt, US_ACK, 65535, "abcdef", 6);
    assert(s->eof && s->state == US_CLOSE_WAIT && s->rcv_nxt == start + 10);
    assert(s->rx_len == 9 && !s->ooo && !s->ooo_bytes && !s->ooo_count);
    char result[9];
    assert(ustack_recv(s->fd, result, sizeof(result), 0) == 9 && !memcmp(result, "abcdefghi", 9));
    assert(ustack_recv(s->fd, result, sizeof(result), 0) == 0);
    us_free_socket(s);
    puts("overlapping out-of-order ranges, unique bytes, receive window and deferred FIN: PASS");
}

// 序号回绕、窗口截断、部分 ACK 与单 MSS 重传。
static void test_large_transmit(void) {
    struct us_socket *s = us_alloc_socket(SOCK_STREAM, true);
    assert(s);
    s->state = US_ESTABLISHED; s->connected = true;
    s->local_port = 9999; s->remote_port = 12345; s->remote_ip = peer_ip;
    s->snd_una = s->snd_nxt = s->snd_end = UINT32_MAX - 1000;
    s->rcv_nxt = 101;
    s->cwnd = 3 * s->mss + 17;
    uint8_t data[US_TX_BLOCK + 101];
    for (unsigned i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i * 13 + 5);
    assert(us_tcp_buffer_write(s, data, sizeof(data)) == sizeof(data));
    struct us_segment *block = s->tx_head;
    assert(block->len == US_TX_BLOCK && block->next == s->tx_tail);
    uint32_t beginning = s->snd_una;
    emulate_offload = true;
    reject_frame = true;
    us_tcp_tick(s, us_now());
    assert(s->snd_nxt == beginning && !block->in_flight); // 设备拒绝时不能消费窗口或改变首发边界。
    reject_frame = false;
    us_tcp_tick(s, us_now());
    assert(s->snd_nxt - beginning == 3 * s->mss + 17);
    assert(captured_metadata.segmentation && captured_metadata.tcp_checksum);
    assert(captured_metadata.mss == US_MSS && captured_metadata.l4_len == 20);
    assert(captured_len == 54 + 3 * s->mss + 17 && !(captured[47] & US_PSH));
    assert(!memcmp(captured + 54, data, captured_len - 54));
    assert(us_checksum(captured + 14, 20) == 0);
    uint32_t ack = beginning + s->mss + 7;
    tcp(s->rcv_nxt, ack, US_ACK, 65535, NULL, 0);
    assert(s->tx_head == block && block->offset == s->mss + 7);
    assert(block->seq == ack && block->data[0] == data[0]); // ACK 没有搬动原始存储。
    s->rto_started_at = us_now() - s->rto_ms - 1;
    us_tcp_tick(s, us_now());
    assert(s->retransmissions == 1 && s->cwnd == s->mss);
    assert(captured_len == 54 + s->mss && get32(captured + 38) == ack);
    assert(!captured_metadata.segmentation);
    assert(!memcmp(captured + 54, data + s->mss + 7, s->mss));
    // 同一个大块里连续确认不同的丢失段，不能误触发“同一序号重试上限”。
    s->cwnd = US_TX_CAP; s->snd_wnd = US_TX_CAP;
    us_tcp_tick(s, us_now());
    for (unsigned i = 0; i < 20; i++) {
        s->tx_head->retransmit_requested = true;
        us_tcp_tick(s, us_now());
        assert(s->state == US_ESTABLISHED);
        assert(captured_len == 54 + s->mss && get32(captured + 38) == s->snd_una);
        tcp(s->rcv_nxt, s->snd_una + s->mss, US_ACK, 65535, NULL, 0);
        assert(s->tx_head->retries == 0);
    }
    while (s->tx_head) {
        tcp(s->rcv_nxt, s->snd_nxt, US_ACK, 65535, NULL, 0);
        us_tcp_tick(s, us_now());
        assert(s->snd_nxt - s->snd_una <= us_min(s->cwnd, s->snd_wnd));
    }
    assert(!s->tx_bytes && s->snd_una == (uint32_t)(beginning + sizeof(data)));
    emulate_offload = false;
    assert(us_tcp_buffer_write(s, data, US_TX_BLOCK) == US_TX_BLOCK);
    assert(s->tx_head == s->tx_tail); // 软件后端同样只缓存一块，直到 tick 才按 MSS 封包。
    while (s->tx_head) {
        us_tcp_tick(s, us_now());
        assert(captured_len <= 1514 && !captured_metadata.segmentation);
        assert(us_transport_checksum(us.ip, peer_ip, IPPROTO_TCP, captured + 34, captured_len - 34) == 0);
        tcp(s->rcv_nxt, s->snd_nxt, US_ACK, 65535, NULL, 0);
    }
    us_free_socket(s);
    puts("large TX blocks, byte windows, wrap, partial ACK cursors, one-MSS retry, software fallback: PASS");
}

// WS 的 SYN 窗口不扩大，建立后的窗口才按对端因子还原；本端按固定因子编码。
static void test_window_scale(void) {
    struct us_socket *listener = us_alloc_socket(SOCK_STREAM, true);
    assert(listener);
    listener->state = US_LISTEN; listener->local_port = 9997; listener->backlog = 2;
    uint8_t packet[28] = {0};
    put16(packet, 23456); put16(packet + 2, 9997); put32(packet + 4, 100);
    packet[12] = 0x70; packet[13] = US_SYN; put16(packet + 14, 1000);
    packet[20] = 2; packet[21] = 4; put16(packet + 22, US_MSS);
    packet[24] = 1; packet[25] = 3; packet[26] = 3; packet[27] = 7;
    put16(packet + 16, us_transport_checksum(peer_ip, us.ip, IPPROTO_TCP, packet, 28));
    inject(IPPROTO_TCP, packet, 28);
    struct us_socket *s = us.sockets;
    assert(s != listener && s->window_scaling && s->snd_wscale == 7 && s->snd_wnd == 1000);
    us_tcp_tick(s, us_now());
    assert((captured[46] >> 4) == 7 && get16(captured + 48) == 65535);
    assert(captured[59] == 3 && captured[61] == US_WINDOW_SHIFT);
    uint8_t ack[20] = {0};
    put16(ack, 23456); put16(ack + 2, 9997); put32(ack + 4, 101);
    put32(ack + 8, s->snd_nxt); ack[12] = 0x50; ack[13] = US_ACK; put16(ack + 14, 2000);
    put16(ack + 16, us_transport_checksum(peer_ip, us.ip, IPPROTO_TCP, ack, 20));
    inject(IPPROTO_TCP, ack, 20);
    assert(s->state == US_ESTABLISHED && s->snd_wnd == 256000);
    s->rx_limit = 65536;
    assert(us_send_tcp(s, s->snd_nxt, US_ACK, NULL, 0) == 0);
    assert(get16(captured + 48) == 4096);
    s->rx_len = s->rx_limit;
    assert(us_send_tcp(s, s->snd_nxt, US_ACK, NULL, 0) == 0 && get16(captured + 48) == 0);
    s->rx_len = 0;
    puts("window scaling: SYN unscaled, peer scale decoded, local scale encoded, zero window: PASS");
}

// 固定本地 ISN 只为让同一组边界每次都跑到；SYN 的排队和发送仍走正式代码。
static struct us_socket *active_open(uint32_t initial) {
    struct us_socket *s = us_alloc_socket(SOCK_STREAM, true);
    assert(s);
    s->local_port = 9999;
    s->remote_port = 12345;
    s->remote_ip = peer_ip;
    us_arp_learn(peer_ip, peer_mac);
    us_tcp_begin_connect(s);
    assert(s->tx_head && s->tx_head->flags == US_SYN);
    s->tx_head->seq = s->snd_una = s->snd_nxt = initial;
    s->snd_end = initial + 1;
    us_tcp_tick(s, us_protocol_now());
    assert(s->snd_nxt == initial + 1 && s->tx_head->in_flight);
    return s;
}

static void test_first_peer_window(void) {
    struct us_socket *s = active_open(0x90000000u);
    uint32_t ack = s->snd_nxt;
    tcp(UINT32_MAX, ack, US_SYN | US_ACK, 0, NULL, 0);
    assert(s->connected && s->rcv_nxt == 0 && s->snd_una == ack && !s->tx_head);
    assert(s->snd_wnd == 0 && s->snd_wl1 == UINT32_MAX && s->snd_wl2 == ack);
    assert(!s->ts.enabled && !s->window_scaling && s->mss == 536);
    assert(us_tcp_buffer_write(s, (const uint8_t *)"A", 1) == 1);
    us_tcp_tick(s, us_protocol_now());
    assert(s->snd_nxt == ack);
    tcp(0, ack, US_ACK, 400, NULL, 0);
    assert(s->snd_wnd == 400 && s->snd_wl1 == 0 && s->snd_wl2 == ack);
    tcp(0, ack, US_ACK, 800, NULL, 0);
    assert(s->snd_wnd == 800);
    us_tcp_tick(s, us_protocol_now());
    assert(s->snd_nxt == ack + 1);
    us_free_socket(s);
    // SYN 后跟随的数据从对端 ISN+1 开始，此处正好跨过零。
    s = active_open(5000);
    tcp(UINT32_MAX, 5001, US_SYN | US_ACK, 512, "OK", 2);
    assert(s->connected && s->rcv_nxt == 2 && s->rx_len == 2 && !memcmp(s->rx, "OK", 2));
    tcp(2, 5001, US_FIN | US_ACK, 512, NULL, 0);
    assert(s->eof && s->rcv_nxt == 3);
    us_free_socket(s);
    puts("first SYN+ACK window, high initial sequence, wrap, zero window reopening: PASS");
}

static void test_timestamp_progress(void) {
    clock_controlled = true;
    clock_ms = 500;
    struct us_socket *s = active_open(1000);
    assert((captured[46] >> 4) * 4 == 40 && get32(captured + 34 + 36) == 0);
    const uint32_t peer_syn = 0x90000064u;
    uint32_t ack = s->snd_nxt, stamp = UINT32_MAX - 1;
    peer_tcp(peer_syn, ack, US_SYN | US_ACK, 2000, NULL, 0, &stamp);
    assert(s->connected && s->ts.enabled && s->ts.recent == stamp && s->mss == 536 - 12);
    // 第三次握手 ACK 尚未提交，没有 Last.ACK.sent 基准，先保持 SYN 上的 TS.Recent。
    reject_frame = true;
    us_tcp_tick(s, clock_ms);
    reject_frame = false;
    uint32_t later = 1;
    peer_tcp(peer_syn + 1, ack, US_ACK, 2000, NULL, 0, &later);
    assert(!s->ts.ack_sent && s->ts.recent == stamp);
    us_tcp_tick(s, clock_ms);
    assert(s->ts.ack_sent && s->ts.last_ack_sent == peer_syn + 1 && (captured[46] >> 4) * 4 == 32);
    assert(get32(captured + 34 + 28) == stamp);
    // 两帧同一时钟刻度也有效。对端时钟接着回绕到零，接收仍连续。
    peer_tcp(peer_syn + 1, ack, US_ACK, 2000, "A", 1, &stamp);
    us_tcp_tick(s, clock_ms);
    stamp = 0;
    peer_tcp(peer_syn + 2, ack, US_ACK, 2000, "B", 1, &stamp);
    us_tcp_tick(s, clock_ms);
    assert(s->rx_len == 2 && s->ts.recent == 0 && s->ts.last_ack_sent == peer_syn + 3);

    // 乱序到达的 D 时间较新，必须等 C 填洞，基准才可前移。
    stamp = 4;
    peer_tcp(peer_syn + 4, ack, US_ACK, 2000, "D", 1, &stamp);
    assert(s->ts.recent == 0 && s->rx_len == 2);
    stamp = 3;
    peer_tcp(peer_syn + 3, ack, US_ACK, 2000, "C", 1, &stamp);
    us_tcp_tick(s, clock_ms);
    assert(s->rx_len == 4 && !memcmp(s->rx, "ABCD", 4) && s->ts.recent == 3);
    assert(get32(captured + 34 + 28) == 3 && !s->ack_needed);

    // 此时没有在途字节。缺少协商选项时静默忽略，过旧时间戳则安排当前 ACK。
    tcp(peer_syn + 5, ack, US_ACK, 2000, NULL, 0);
    assert(!s->ack_needed);
    stamp = 2;
    peer_tcp(peer_syn + 5, ack, US_ACK, 2000, NULL, 0, &stamp);
    assert(s->ack_needed && s->ts.recent == 3);
    clock_ms += 24ULL * 24 * 60 * 60 * 1000;
    peer_tcp(peer_syn + 5, ack, US_ACK, 2000, NULL, 0, &stamp);
    assert(s->ts.recent == 2 && s->ts.recent_at == clock_ms);
    us_free_socket(s);
    clock_controlled = false;
    puts("timestamps: handshake, echo, equal/wrapped clocks, reordering, PAWS expiry: PASS");
}

int main(void) {
    us.ip = inet_addr("192.168.0.119"); // 测试本栈 IPv4 设置为 192.168.0.119。
    peer_ip = inet_addr("192.168.0.2"); // 模拟对端 IPv4 设置为 192.168.0.2。
    memcpy(us.mac, "\x02\0\0\0\0\x01", 6); // 本栈 MAC 设为 02:00:00:00:00:01，与对端不同。
    us.min_rto_ms = 1000; // RTO 下限设为 1000ms，与生产初始化默认值一致。
    us.connect_timeout_ms = 30000; // 主动连接超时设为 30000ms。
    uint8_t arp[42] = {0}; // arp 是清零的 ARP 帧：14 字节 Ethernet 首部+28 字节 ARP 内容。
    memset(arp, 255, 6); // 目的 MAC 设为全 ff，模拟广播 ARP 请求。
    memcpy(arp + 6, peer_mac, 6); // 源 MAC 写模拟对端地址。
    put16(arp + 12, 0x806); // EtherType=0x0806，表示 ARP。
    put16(arp + 14, 1); // ARP 硬件类型=1，表示 Ethernet。
    put16(arp + 16, 0x800); // ARP 协议类型=0x0800，表示查询 IPv4 地址。
    arp[18] = 6; // 硬件地址长度=6 字节。
    arp[19] = 4; // 协议地址长度=4 字节。
    put16(arp + 20, 1); // 操作码=1，表示 ARP request。
    memcpy(arp + 22, peer_mac, 6); // ARP 发送方硬件地址写 peer_mac。
    memcpy(arp + 28, &peer_ip, 4); // ARP 发送方 IPv4 写 peer_ip。
    memcpy(arp + 38, &us.ip, 4); // ARP 目标 IPv4 写本栈地址，要求本栈回答。
    for (unsigned n = 0; n < sizeof(arp); n++) // n 遍历所有小于完整 ARP 长度的截断帧长度。
        us_network_input(arp, n); // 把每一种截断帧送进解析器，验证边界检查。
    assert(frames == 0); // 所有截断帧均应被丢弃，不能生成回复。
    us_network_input(arp, sizeof(arp)); // 输入完整合法 ARP 请求。
    assert(frames == 1 && get16(captured + 20) == 2 && !memcmp(captured, peer_mac, 6)); // 应发送一条单播 ARP reply：操作码 2，目的 MAC 为对端。
    uint8_t icmp[65] = {8}; // icmp 是 65 字节奇数长度 Echo Request；首字节 type=8，其余清零。
    for (unsigned i = 4; i < sizeof(icmp); i++) // i 遍历校验和字段之后的标识、序号和 payload 区域。
        icmp[i] = (uint8_t)i; // 写入可识别的字节模式，验证回复没有破坏内容。
    put16(icmp + 2, us_checksum(icmp, sizeof(icmp))); // 写入 ICMP 校验和，同时覆盖奇数尾字节的处理。
    inject(IPPROTO_ICMP, icmp, sizeof(icmp)); // 构造 IPv4/ICMP 帧并注入真实解析器。
    assert(frames == 2 && captured[34] == 0 && us_checksum(captured + 34, 65) == 0); // 应多一条 Echo Reply：type=0，整条 ICMP 校验结果为零。
    assert(!memcmp(captured + 38, icmp + 4, 61)); // 回复必须保留请求中校验和字段之后的 61 字节内容。
    icmp[64] ^= 1; // 翻转最后一个数据位，故意使原校验和失效。
    inject(IPPROTO_ICMP, icmp, sizeof(icmp)); // 再次注入校验和错误的 ICMP 请求。
    assert(frames == 2); // 非法 ICMP 不得产生回复，发送帧数仍为二。

    struct us_socket *listener = us_alloc_socket(SOCK_STREAM, true); // listener 是非阻塞 TCP 监听对象，不通过真实网卡初始化。
    assert(listener); // 确认监听对象及通知 fd 分配成功。
    listener->state = US_LISTEN; // 直接置 LISTEN 状态，开始模拟被动握手。
    listener->local_port = 9999; // 本地监听端口为主机序 9999。
    listener->backlog = 8; // 监听容量设为八个待接连接。
    tcp(UINT32_MAX - 5, 0, US_SYN, 65535, NULL, 0); // 发送接近 UINT32_MAX 的 SYN 序号，让后续接收测试跨序号回绕。
    struct us_socket *s = us.sockets; // s 指向新建子连接；分配函数把它插到全局连接链表头。
    assert(s != listener && s->state == US_SYN_RCVD); // 验证 SYN 创建了独立子连接，并进入 SYN_RCVD。
    reject_frame = true;
    us_tcp_tick(s, us_now());
    tcp(s->rcv_nxt, s->snd_end, US_ACK, 65535, NULL, 0);
    assert(s->snd_nxt == s->snd_una && s->state == US_SYN_RCVD && !listener->accept_head);
    reject_frame = false;
    us_tcp_tick(s, us_now()); // 主动调用 TCP tick，模拟 us_step 调度并排入 SYN-ACK。
    assert((captured[47] & (US_SYN | US_ACK)) == (US_SYN | US_ACK)); // 检查捕获帧的 TCP flags 同时包含 SYN 和 ACK。
    tcp(s->rcv_nxt, s->snd_nxt + 10, US_ACK, 65535, NULL, 0); // 发送超出已发送范围的第三次 ACK，验证非法确认被拒绝。
    assert(s->state == US_SYN_RCVD); // 非法 ACK 不能完成握手，状态仍为 SYN_RCVD。
    tcp(s->rcv_nxt, s->snd_nxt, US_ACK, 65535, NULL, 0); // 发送准确确认 SYN-ACK 的第三次 ACK。
    assert(s->state == US_ESTABLISHED); // 合法确认使子连接进入 ESTABLISHED。
    int fd = ustack_accept(listener->fd, NULL, NULL, SOCK_NONBLOCK); // 通过真实 accept API 从完成队列取出子连接 fd。
    assert(fd == s->fd && listener->pending == 0); // 验证返回子 fd，且监听 pending 计数被减为零。
    uint32_t receive_start = s->rcv_nxt; // receive_start 保存这轮接收的起点序号，后面用于制造缺口和重复段。
    tcp(receive_start + 4, s->snd_nxt, US_ACK, 65535, "efgh", 4); // 先送后四字节 efgh，故意留下前四字节缺口。
    assert(s->rx_len == 0 && s->ooo_bytes == 4); // 乱序内容不能交付 recv，应进入 ooo 并占四字节接收窗口。
    tcp(receive_start, s->snd_nxt, US_ACK, 65535, "abcd", 4); // 再送缺失的前四字节 abcd，填补缺口。
    assert(s->rx_len == 8 && !s->ooo && s->rcv_nxt == receive_start + 8); // 应合并为八字节连续数据，清空乱序队列，并推进 rcv_nxt。
    char buffer[5000]; // buffer 是收发测试共用的 5000 字节应用缓冲。
    assert(ustack_recv(fd, buffer, 8, 0) == 8 && !memcmp(buffer, "abcdefgh", 8)); // 真实 recv 应按顺序得到 abcdefgh，而不是到达顺序。
    tcp(receive_start, s->snd_nxt, US_ACK, 65535, "abcd", 4); // 重复发送已经接收的 abcd。
    assert(s->rx_len == 0); // 重复数据不能再次交付应用，rx_len 仍为零。
    memset(buffer, 'x', sizeof(buffer)); // 将整个应用缓冲填成 x，准备批量发送测试。
    assert(ustack_send(fd, buffer, sizeof(buffer), 0) == sizeof(buffer)); // send 接受 5000 字节到发送队列，成功不代表对端已经确认。
    s->snd_wnd = 1000; // 模拟对端只允许 1000 字节接收窗口。
    s->cwnd = 2000; // 本端拥塞窗口设为 2000 字节。
    us_tcp_tick(s, us_now()); // 执行一次 TCP 发送调度。
    assert(s->snd_nxt - s->snd_una == 1000 && s->tx_bytes == 5000); // 在途量只能取较小窗口 1000；发送队列仍保留全部未确认 5000 字节。
    tcp(s->rcv_nxt, s->snd_nxt, US_ACK, 0, NULL, 0); // 确认刚发送的数据，同时通告零窗口，暂停后续首次发送。
    uint32_t next = s->snd_nxt; // next 保存当前首次发送终点，验证探测包不会占新序号。
    s->persist_at = 0; // 清零上次零窗口探测时间，使下一 tick 立即符合探测间隔。
    us_tcp_tick(s, us_now()); // 执行零窗口 persist 探测。
    assert(s->snd_nxt == next && get32(captured + 38) == s->snd_una - 1 && captured_len == 55); // 探测序号应为 snd_una-1，payload 为一字节；snd_nxt 必须不变。
    tcp(s->rcv_nxt, s->snd_nxt, US_ACK, 2000, NULL, 0); // 对端通告窗口恢复为 2000 字节，允许继续发送。
    while (s->tx_head) { // 发送队列非空时循环模拟发送和累计 ACK。
        us_tcp_tick(s, us_now()); // 由真实 tick 按当前窗口发下一批数据。
        assert(s->snd_nxt - s->snd_una <= us_min(s->cwnd, s->snd_wnd)); // 每轮在途量均不得超过 min(cwnd,snd_wnd)。
        assert(s->snd_nxt != s->snd_una); // 窗口已打开时应取得发送进展，不能卡在零在途量。
        tcp(s->rcv_nxt, s->snd_nxt, US_ACK, 2000, NULL, 0); // 模拟对端确认这一轮全部已发送字节，并继续通告 2000 字节窗口。
    }
    assert(s->tx_bytes == 0 && s->snd_nxt == s->snd_end); // 最终所有 payload 已确认，tx_bytes=0，首次发送终点追上应用排队终点。
    assert(ustack_send(fd, buffer, 1000, 0) == 1000); // 再排入 1000 字节，准备验证超时重传。
    us_tcp_tick(s, us_now()); // 首次发送该段并记录发送时间。
    s->rto_started_at = us_now() - s->rto_ms - 1; // 让连接计时器到期，无需真实等待。
    us_tcp_tick(s, us_now()); // 再次 tick 应触发队头重传。
    assert(s->retransmissions == 1 && s->cwnd == s->mss && s->rto_ms == 2000); // 验证重传次数加一、cwnd 降为一 MSS、RTO 翻倍为 2000ms。
    tcp(s->rcv_nxt, s->snd_nxt, US_ACK, 65535, NULL, 0); // 确认重传数据，释放该发送段。
    assert(ustack_shutdown(fd, SHUT_RD) == 0); // 关闭应用读方向，验证真实 shutdown API。
    uint32_t discarded_start = s->rcv_nxt; // discarded_start 保存关闭读方向时的下一个期待序号。
    tcp(discarded_start, s->snd_nxt, US_ACK, 65535, "discard", 7); // 对端仍发七字节数据，检查协议确认能继续推进。
    assert(s->rx_len == 0 && s->rcv_nxt == discarded_start + 7 && // 读关闭后 payload 应丢弃，但 rcv_nxt 必须推进七字节。
           ustack_recv(fd, buffer, 1, 0) == 0); // 应用 recv 返回零，不能再次读到被丢弃数据。
    tcp(s->rcv_nxt, s->snd_nxt, US_ACK | US_FIN, 65535, NULL, 0); // 对端发送 FIN，关闭自己的发送方向。
    assert(s->state == US_CLOSE_WAIT && ustack_recv(fd, buffer, 1, 0) == 0); // 本端进入 CLOSE_WAIT，recv 继续返回 EOF。
    assert(ustack_close(fd) == 0 && s->state == US_LAST_ACK); // 关闭最后应用 fd，使本端排 FIN 并进入 LAST_ACK。
    us_tcp_tick(s, us_now()); // 执行 tick 真正发送本端 FIN。
    tcp(s->rcv_nxt, s->snd_nxt, US_ACK, 65535, NULL, 0); // 模拟对端确认本端 FIN。
    assert(s->state == US_CLOSED); // 收到最后 ACK 后连接进入 CLOSED，可由回收路径释放。

    struct us_socket *udp = us_alloc_socket(SOCK_DGRAM, true); // udp 是非阻塞 UDP 对象；UDP 接收按报文边界保存。
    assert(udp); // 验证 UDP 对象分配成功。
    udp->local_port = 8889; // 设置本地 UDP 端口 8889。
    uint8_t datagram[8] = {0}; // datagram 只有八字节 UDP 首部，表示零长度 payload；校验和零在 IPv4 UDP 合法。
    put16(datagram, 9001); // UDP 源端口写对端 9001。
    put16(datagram + 2, 8889); // UDP 目的端口写本地 8889。
    put16(datagram + 4, 8); // UDP length=8，仅包含首部。
    inject(IPPROTO_UDP, datagram, sizeof(datagram)); // 注入合法零 payload UDP 报文。
    assert(ustack_recv(udp->fd, buffer, 10, 0) == 0); // 非阻塞 recv 返回零证明收到空报文；若队列为空会返回 EAGAIN。
    struct sockaddr_in peer = { // peer 是随后 UDP sendto 使用的对端地址结构。
        .sin_family = AF_INET, .sin_port = htons(9001), .sin_addr.s_addr = peer_ip}; // 填入 IPv4 地址族、网络序端口 9001 和 peer_ip。
    assert(ustack_sendto(udp->fd, buffer, 1472, 0, (void *)&peer, sizeof(peer)) == 1472); // 发送最大无分片 UDP payload 1472 字节，应全部排队成功。
    us_udp_tick(udp, us_now()); // 主动执行 UDP tick，封包并送入捕获设备。
    assert(captured_len == 1514 && get16(captured + 38) == 1480); // 验证 Ethernet 总长 1514，UDP 首部+payload 总长 1480。
    assert(us_transport_checksum(us.ip, peer_ip, IPPROTO_UDP, captured + 34, 1480) == 0); // 用真实伪首部校验函数验证 UDP 校验和为零。
    assert(ustack_sendto(udp->fd, buffer, 1473, 0, (void *)&peer, sizeof(peer)) == -1 && // 超过 MTU 一字节的 UDP payload 不允许排队，应返回失败。
           errno == EMSGSIZE); // 失败原因必须是 EMSGSIZE，明确表示报文太大。
    test_large_transmit();
    test_window_scale();
    test_first_peer_window();
    test_timestamp_progress();
    test_rtt_and_retransmission_timer();
    test_partial_ack_timing();
    test_fast_retransmit_sampling();
    test_overlapping_receive();
    while (us.sockets) // 测试结束时遍历全局连接表，包括监听、关闭子连接和 UDP。
        us_free_socket(us.sockets); // 释放对象、通知 fd 以及残留收发/乱序队列。
    puts("ARP/ICMP checksum and bounds, TCP handshake/wrap/OOO/windows/persist/RTO/FIN, UDP lengths: PASS");
    return 0;
}
