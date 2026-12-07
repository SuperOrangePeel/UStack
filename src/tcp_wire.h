#ifndef USTACK_TCP_WIRE_H
#define USTACK_TCP_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct us_socket;
enum { TCP_BASE_HEADER_BYTES = 20, TCP_MAX_HEADER_BYTES = 60, TCP_PADDED_TIMESTAMP_BYTES = 12 };

/* 一份收到的 TCP 段。端口和序号已转为主机序，IPv4 地址沿用网络序。
 * data 借用本轮 RX 内存。window 在 SYN 上是原始值，普通段进入状态机前还原为字节。 */
struct tcp_packet_view {
    uint32_t peer_ip;
    uint16_t peer_port, local_port;
    uint32_t seq, ack, window;
    uint8_t flags;
    const uint8_t *data;
    unsigned data_len;
    struct {
        uint16_t mss;
        bool window_scaling, timestamps;
        uint8_t window_shift;
        uint32_t tsval;
    } options;
};

bool tcp_wire_decode(uint32_t src, const uint8_t *packet, size_t len, bool checksum_verified,
                     struct tcp_packet_view *in);
int tcp_wire_send(const struct us_socket *s, uint32_t seq, uint8_t flags, const void *data,
                  unsigned len, void *data_reference);

#endif
