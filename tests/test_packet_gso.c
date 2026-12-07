/* 私有 PMD 的环所有权与 GSO 元数据回归。使用真实 mbuf，模拟内核 ring。
 * 不依赖网卡；真实内核互通另由 optimize_lab.py 的 functional 验证。 */
#include <assert.h>
#include <stdio.h>
#include <sys/socket.h>
#include <rte_eal.h>
#include <sched.h>

static unsigned kicks;
static int tx_result;
static int fake_sendmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags);
#define sendmmsg fake_sendmmsg
#include "../build/packet_gso_driver.c"
#undef sendmmsg

static int fake_sendmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags) {
    (void)fd; (void)flags;
    ++kicks;
    if (tx_result < 0) { errno = EAGAIN; return -1; }
    assert(count >= (unsigned)tx_result);
    for (int i = 0; i < tx_result; ++i) {
        struct iovec *iov = messages[i].msg_hdr.msg_iov;
        const struct virtio_net_hdr *vh = iov[0].iov_base;
        assert(vh->flags == VIRTIO_NET_HDR_F_NEEDS_CSUM && vh->gso_type == VIRTIO_NET_HDR_GSO_TCPV4);
        assert(rte_le_to_cpu_16(vh->csum_start) == 34 && rte_le_to_cpu_16(vh->csum_offset) == 16);
        assert(rte_le_to_cpu_16(vh->gso_size) == 1460 && rte_le_to_cpu_16(vh->hdr_len) == 54);
        assert(messages[i].msg_hdr.msg_iovlen == 3);
        assert(iov[1].iov_len == 54 && iov[2].iov_len == 800);
        for (unsigned j = 0; j < 54; ++j) assert(((uint8_t *)iov[1].iov_base)[j] == 0x55);
        for (unsigned j = 0; j < 800; ++j) assert(((uint8_t *)iov[2].iov_base)[j] == 0xaa);
    }
    return tx_result;
}

int main(void) {
    char cpu[24]; snprintf(cpu, sizeof(cpu), "%d", sched_getcpu());
    char *args[] = {"test_packet_gso", "-l", cpu, "--no-huge", "--no-pci",
                    "--no-shconf", "--log-level=4"};
    assert(rte_eal_init(7, args) >= 0);
    struct rte_mempool *pool = rte_pktmbuf_pool_create("gso_test", 255, 0, 0, 1024, 0);
    assert(pool);
    unsigned available = rte_mempool_avail_count(pool);
    uint8_t *slot = calloc(1, 70000);
    assert(slot);
    struct tpacket2_hdr *h = (void *)slot;
    struct iovec ring = {.iov_base = slot, .iov_len = 70000};
    struct pkt_rx_queue rx = {.rd = &ring, .framecount = 1, .mb_pool = pool};
    struct rte_mbuf *out[2];
    h->tp_mac = 128; h->tp_len = h->tp_snaplen = 2000;
    struct virtio_net_hdr *vh = (void *)(slot + 128 - sizeof(*vh));
    vh->flags = VIRTIO_NET_HDR_F_NEEDS_CSUM; vh->gso_type = VIRTIO_NET_HDR_GSO_TCPV4;
    for (unsigned i = 0; i < 2000; ++i) slot[128+i] = (uint8_t)(i*7);
    h->tp_status = TP_STATUS_USER;
    assert(eth_packet_gso_rx(&rx, out, 1) == 1);
    assert(h->tp_status == TP_STATUS_KERNEL && out[0]->pkt_len == 2000 && out[0]->nb_segs > 1);
    assert((out[0]->ol_flags & PKT_RX_L4_CKSUM_MASK) == PKT_RX_L4_CKSUM_NONE);
    assert(out[0]->ol_flags & PKT_RX_LRO);
    uint8_t linear[2000];
    const uint8_t *payload = rte_pktmbuf_read(out[0], 0, 2000, linear);
    for (unsigned i = 0; i < 2000; ++i) assert(payload[i] == (uint8_t)(i*7));
    rte_pktmbuf_free(out[0]);
    assert(rte_mempool_avail_count(pool) == available);
    // 截断帧不能传给协议层；没有凭空读取其缺失的尾部。
    h->tp_len = 2100; h->tp_status = TP_STATUS_USER;
    assert(eth_packet_gso_rx(&rx, out, 1) == 0 && h->tp_status == TP_STATUS_KERNEL);

    struct pkt_tx_queue tx = {.sockfd = 42, .if_index = 7};
    struct rte_mbuf *pending[2];
    for (unsigned i = 0; i < 2; ++i) {
        struct rte_mbuf *m = rte_pktmbuf_alloc(pool), *tail = rte_pktmbuf_alloc(pool);
        assert(m && tail);
        memset(rte_pktmbuf_append(m, 54), 0x55, 54);
        memset(rte_pktmbuf_append(tail, 800), 0xaa, 800);
        assert(rte_pktmbuf_chain(m, tail) == 0);
        m->ol_flags = PKT_TX_IPV4 | PKT_TX_TCP_CKSUM | PKT_TX_TCP_SEG;
        m->l2_len = 14; m->l3_len = 20; m->l4_len = 20; m->tso_segsz = 1460;
        pending[i] = m;
    }
    tx_result = -1;
    assert(eth_packet_gso_tx(&tx, pending, 2) == 0);
    assert(rte_mempool_avail_count(pool) == available-4);
    tx_result = 1;
    assert(eth_packet_gso_tx(&tx, pending, 2) == 1);
    assert(rte_mempool_avail_count(pool) == available-2 && pending[1]->pkt_len == 854);
    assert(eth_packet_gso_tx(&tx, pending+1, 1) == 1);
    assert(rte_mempool_avail_count(pool) == available && kicks == 3 && tx.tx_pkts == 2);
    free(slot); rte_mempool_free(pool); rte_eal_cleanup();
    puts("packet GSO: segmented RX, truncation, metadata, partial TX, ownership on EAGAIN: PASS");
    return 0;
}
