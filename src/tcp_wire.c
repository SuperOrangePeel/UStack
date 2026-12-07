/*
 * ============================================================================
 * UStack - 第 4 层：TCP 报文首部与选项编解码（线上格式 <-> 内存结构）
 * ----------------------------------------------------------------------------
 * 上游谁调我：
 *   • tcp.c ──▶ 收包调 tcp_wire_decode()，发包调 tcp_wire_send()
 * 下游我调谁：
 *   • packet.c ──▶ us_transport_checksum() / us_send_tcp_packet()
 *
 * 线上 TCP 首部格式（固定 20 字节 + 可选 0~40 字节选项，必须是 4 字节对齐）：
 *   0       16      32
 *   +-------+-------+
 *   |  src  |  dst  |   源端口 / 目的端口（网络大端）
 *   +-------+-------+
 *   |      seq      |   本包载荷首字节的序号
 *   +---------------+
 *   |      ack      |   期望对端下次发来的序号（累计确认号）
 *   +---+---+-------+
 *   |off|flg|  win  |   off 高4位=首部长度/4；flg=FIN/SYN/RST/PSH/ACK；win=接收窗口
 *   +---+---+-------+
 *   | cksum |  urg  |   校验和 / 紧急指针
 *   +-------+-------+
 *   |  TLV 选项...  |   本栈支持：MSS(kind=2)、Window Scale(kind=3)、Timestamp(kind=8)
 *   +---------------+
 * ============================================================================
 */

#include "internal.h"
#include "tcp_wire.h"

struct tcp_header {
    uint16_t src, dst;
    uint32_t seq, ack;
    uint8_t offset, flags;
    uint16_t window, checksum, urgent;
} __attribute__((packed));
_Static_assert(sizeof(struct tcp_header) == TCP_BASE_HEADER_BYTES, "TCP fixed header size");

enum { OPT_END = 0, OPT_NOP = 1, OPT_MSS = 2, OPT_WINDOW_SCALE = 3, OPT_TIMESTAMP = 8 };

/*
 * 解析 TCP 选项区（TLV 格式：Type 1B + Length 1B + Value，Length 包含前 2 字节）。
 * 特例：OPT_END(0) 和 OPT_NOP(1) 是单字节填充符，没有 Length 字段。
 */
static bool read_options(struct tcp_packet_view *in, const uint8_t *p, unsigned remaining) {
    while (remaining) {
        if (*p == OPT_END)
            break;
        if (*p == OPT_NOP) {
            p++;
            remaining--;
            continue;
        }
        if (remaining < 2 || p[1] < 2 || p[1] > remaining)
            return false; // 畸形选项长度，丢弃整包

        unsigned size = p[1];
        switch (*p) {
        case OPT_MSS:
            if (size != 4)
                return false;
            in->options.mss = ((uint16_t)p[2] << 8) | p[3];
            break;
        case OPT_WINDOW_SCALE:
            if (size != 3)
                return false;
            in->options.window_scaling = true;
            in->options.window_shift = us_min(p[2], 14); // RFC 7323 规定扩大因子最大 14
            break;
        case OPT_TIMESTAMP: {
            if (size != 10)
                return false;
            uint32_t network_time;
            memcpy(&network_time, p + 2, sizeof(network_time));
            in->options.timestamps = true;
            in->options.tsval = ntohl(network_time);
            break;
        }
        }
        p += size;
        remaining -= size;
    }
    return true;
}

/*
 * 把网卡收上来的原始 TCP 字节流解码成主机序的 tcp_packet_view，供 tcp.c 直接做算术比较。
 * checksum_verified == true 表示网卡硬件卸载已帮我们验过校验和，省掉一次 CPU 遍历。
 */
bool tcp_wire_decode(uint32_t src, const uint8_t *packet, size_t len, bool checksum_verified,
                     struct tcp_packet_view *in) {
    if (len < sizeof(struct tcp_header))
        return false;
    if (!checksum_verified && us_transport_checksum(src, us.ip, IPPROTO_TCP, packet, len))
        return false;

    const struct tcp_header *header = (const void *)packet;
    unsigned header_len = (header->offset >> 4) * 4;
    if (header_len < sizeof(*header) || header_len > len)
        return false;

    *in = (struct tcp_packet_view){
        .peer_ip = src,
        .peer_port = ntohs(header->src),
        .local_port = ntohs(header->dst),
        .seq = ntohl(header->seq),
        .ack = ntohl(header->ack),
        .window = ntohs(header->window),
        .flags = header->flags,
        .data = packet + header_len,
        .data_len = (unsigned)(len - header_len),
    };
    return read_options(in, packet + sizeof(*header), header_len - sizeof(*header));
}

/*
 * 按规则拼装发包时的 TCP 选项（全部补 NOP 凑齐 4 字节对齐）：
 *   - 主动发起的 SYN：主动提出 MSS(1460) + Window Scale(shift=4) + Timestamps；
 *   - 被动回复的 SYN+ACK：总带 MSS，但只在对端也支持时才回应 WS 和 Timestamps；
 *   - 握手后的普通包：若协商开启了时间戳，每个包带 12 字节 (NOP + NOP + TS 10B)。
 */
static unsigned write_options(uint8_t *options, const struct us_socket *s, uint8_t flags) {
    uint8_t *p = options;
    bool is_initial_syn = (flags & (US_SYN | US_ACK)) == US_SYN;

    if (flags & US_SYN) {
        /* 4 字节：MSS 选项 */
        *p++ = OPT_MSS;
        *p++ = 4;
        *p++ = US_MSS >> 8;
        *p++ = US_MSS & 255;

        /* 4 字节：1B NOP 对齐 + 3B Window Scale 选项 */
        if (is_initial_syn || s->window_scaling) {
            *p++ = OPT_NOP;
            *p++ = OPT_WINDOW_SCALE;
            *p++ = 3;
            *p++ = US_WINDOW_SHIFT;
        }
    }

    if (is_initial_syn || s->ts.enabled) {
        /* 12 字节：2B NOP 对齐 + 10B Timestamps（TSval 4B + TSecr 4B） */
        *p++ = OPT_NOP;
        *p++ = OPT_NOP;
        *p++ = OPT_TIMESTAMP;
        *p++ = 10;
        uint32_t stamp = (flags & US_RST) ? 0 : htonl((uint32_t)us_protocol_now() + s->ts.offset);
        uint32_t echo = is_initial_syn ? 0 : htonl(s->ts.recent);
        memcpy(p, &stamp, sizeof(stamp));
        memcpy(p + 4, &echo, sizeof(echo));
        p += 8;
    }
    return (unsigned)(p - options);
}

/* 构造 TCP 首部（自动按窗口扩大因子缩放 window），然后交给 packet.c 封装 IPv4 和以太网头 */
int tcp_wire_send(const struct us_socket *s, uint32_t seq, uint8_t flags, const void *data,
                  unsigned len, void *data_reference) {
    uint8_t bytes[TCP_MAX_HEADER_BYTES] = {0};
    struct tcp_header *header = (void *)bytes;
    unsigned header_len = sizeof(*header) + write_options(bytes + sizeof(*header), s, flags);

    /*
     * 计算线上 16 位 window 字段：
     *   本端接收缓冲是 1 MiB（超过 65535），协商开启窗口扩大后，非 SYN 包右移 4 位写入首部，
     *   对端收到后再左移 4 位还原。SYN 包本身按 RFC 规定永远不移位。
     */
    unsigned window = us_tcp_receive_window(s);
    if (!(flags & US_SYN) && s->window_scaling)
        window >>= US_WINDOW_SHIFT;

    header->src = htons(s->local_port);
    header->dst = htons(s->remote_port);
    header->seq = htonl(seq); // 注意：重传包可以用旧 seq，但下面 ack 仍捎带最新的 rcv_nxt！
    header->ack = (flags & US_ACK) ? htonl(s->rcv_nxt) : 0;
    header->offset = (uint8_t)((header_len / 4) << 4);
    header->flags = flags;
    header->window = htons((uint16_t)us_min(window, UINT16_MAX));

    return us_send_tcp_packet(s->remote_ip, bytes, header_len, data, len, s->mss, data_reference);
}
