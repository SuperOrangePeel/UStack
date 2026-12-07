/*
 * ============================================================================
 * UStack - 第 4 层：UDP 报文层（保留报文边界 + 静态报文对象池）
 * ----------------------------------------------------------------------------
 * 上游调用方：
 *   • 收包路径：packet.c ──▶ us_udp_input_checked()
 *   • 发包路径：runtime.c:us_step() ──▶ us_udp_tick()
 *   • 报文池：socket.c / runtime.c ──▶ us_datagram_alloc() / us_datagram_free()
 * 下游依赖：
 *   • packet.c    ──▶ us_arp_resolve / us_arp_request / us_send_ipv4
 *   • readiness.c ──▶ us_event_notify()
 *
 * 性能优化：1024 槽静态报文对象池（热路径零 malloc/free）
 *   通过 .bss 静态空闲链表 dgram_pool[1024] O(1) 弹出/归还 UDP 报文节点，
 *   消除高频 UDP 收发路径上的堆分配开销。
 * ============================================================================
 */

#include "internal.h"

struct udp_header {
    uint16_t src, dst, length, checksum;
} __attribute__((packed));

/* ------------------------- UDP 报文静态对象池（零 malloc 热路径） ------------------------- */

enum { DGRAM_POOL_CAP = 1024 };

static struct us_datagram dgram_pool[DGRAM_POOL_CAP];
static unsigned dgram_pool_used;
static struct us_datagram *dgram_free_head;

/* 判断一个报文节点是否属于静态池，决定归还时进池子还是走 free() */
static inline bool is_pooled_datagram(const struct us_datagram *d) {
    uintptr_t p = (uintptr_t)d;
    return p >= (uintptr_t)dgram_pool && p < (uintptr_t)(dgram_pool + DGRAM_POOL_CAP);
}

/* 从静态报文池 O(1) 弹出一条 UDP 报文节点（池满兜底 malloc，热路径 0 次堆分配） */
struct us_datagram *us_datagram_alloc(void) {
    if (dgram_free_head) {
        struct us_datagram *d = dgram_free_head;
        dgram_free_head = d->next;
        return d;
    }
    if (dgram_pool_used < DGRAM_POOL_CAP)
        return &dgram_pool[dgram_pool_used++];
    return malloc(sizeof(struct us_datagram));
}

/* 归还一条 UDP 报文节点：来自静态池直接头插回空闲链表，否则调 free() */
void us_datagram_free(struct us_datagram *datagram) {
    if (!datagram)
        return;
    if (is_pooled_datagram(datagram)) {
        datagram->next = dgram_free_head;
        dgram_free_head = datagram;
        return;
    }
    free(datagram);
}

/* ============================================================================
 * 收包主线：校验首部 → 找归属 socket（已 connect 优先）→ 整条入队唤醒 epoll
 * ============================================================================
 */

/* 兼容入口：原始 UDP 报文未经过硬件校验，强制走软件校验和 */
void us_udp_input(uint32_t src, const uint8_t *packet, size_t len) {
    us_udp_input_checked(src, packet, len, false);
}

/* UDP 收包核心：验长度和校验和 → 找目标 socket（已 connect 精确匹配优先）→ 整条入队 */
void us_udp_input_checked(uint32_t src, const uint8_t *packet, size_t len, bool verified) {
    if (len < sizeof(struct udp_header))
        return;
    const struct udp_header *header = (const void *)packet;
    unsigned total = ntohs(header->length);
    if (total < 8 || total > len || total - 8 > US_UDP_MAX)
        return;

    /* RFC 768：IPv4 UDP 线上校验和为 0 表示未启用校验；非零则必须验证 */
    if (!verified && header->checksum &&
        us_transport_checksum(src, us.ip, IPPROTO_UDP, packet, total))
        return;

    uint16_t local_port = ntohs(header->dst);
    uint16_t peer_port = ntohs(header->src);

    struct us_socket *target = NULL;
    for (struct us_socket *s = us.sockets; s; s = s->next) {
        if (s->type != SOCK_DGRAM || s->app_closed || s->local_port != local_port)
            continue;
        if (!s->connected) {
            if (!target)
                target = s;
            continue;
        }
        if (s->remote_ip == src && s->remote_port == peer_port) {
            target = s;
            break;
        }
    }
    if (!target || target->udp_rx_count >= US_UDP_QUEUE_CAP)
        return;

    struct us_datagram *datagram = us_datagram_alloc();
    if (!datagram)
        return;
    datagram->next = NULL;
    datagram->ip = src;
    datagram->port = peer_port;
    datagram->len = total - 8;
    if (datagram->len)
        memcpy(datagram->data, packet + 8, datagram->len);

    if (target->udp_rx_tail)
        target->udp_rx_tail->next = datagram;
    else
        target->udp_rx_head = datagram;
    target->udp_rx_tail = datagram;
    target->udp_rx_count++;
    us_event_notify(target);
}

/* ============================================================================
 * 发包主线：每轮每连接最多发 2 条（防瞬间突发灌爆对端），10 秒 ARP 超时报错
 * ============================================================================
 */
void us_udp_tick(struct us_socket *s, uint64_t now) {
    enum { TX_BUDGET = 2, ARP_RETRY_MS = 1000, ARP_TIMEOUT_MS = 10000 };

    for (unsigned budget = 0; budget < TX_BUDGET && s->udp_tx_head; budget++) {
        struct us_datagram *datagram = s->udp_tx_head;
        uint8_t mac[6];

        if (!us_arp_resolve(datagram->ip, mac)) {
            if (now - s->arp_at >= ARP_RETRY_MS) {
                us_arp_request(datagram->ip);
                s->arp_at = now;
            }
            if (now - datagram->created_at < ARP_TIMEOUT_MS)
                return;
            s->error = EHOSTUNREACH;
        } else {
            uint8_t packet[1480];
            struct udp_header *header = (void *)packet;
            header->src = htons(s->local_port);
            header->dst = htons(datagram->port);
            header->length = htons((uint16_t)(8 + datagram->len));
            header->checksum = 0;
            if (datagram->len)
                memcpy(packet + 8, datagram->data, datagram->len);

            uint16_t checksum = us_transport_checksum(s->local_ip, datagram->ip, IPPROTO_UDP,
                                                      packet, 8 + datagram->len);
            /* IPv4 UDP 规范：算出 0 时线上必须写成 0xffff，因为 0x0000 代表“无校验和” */
            header->checksum = htons(checksum ? checksum : 0xffff);
            if (us_send_ipv4(datagram->ip, IPPROTO_UDP, packet, 8 + datagram->len) < 0)
                return;
        }

        s->udp_tx_head = datagram->next;
        if (!datagram->next)
            s->udp_tx_tail = NULL;
        s->udp_tx_count--;
        us_datagram_free(datagram);
        us_event_notify(s);
    }
}
