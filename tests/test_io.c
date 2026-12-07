/* 设备/配置等替代入口使用 __wrap_ 前缀，链接此测试时由 --wrap 接入。
 * used 保留 LTO 看不到的链接期入口；正式源码中的 us_* 定义保持唯一。
 * 调用点仍写 us_*，替代关系见 Makefile（独立 RDMA 工具见 five_class.mk）。 */
// 真实 DPDK mbuf，模拟设备只接收一部分 TX：验证所有权、顺序及退出清理。
#include "internal.h"
#include <assert.h>
#include <sched.h>
#include <stdio.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
static uint16_t fake_rx(uint16_t port_id, uint16_t queue, struct rte_mbuf **packets, uint16_t count);
static uint16_t fake_tx(uint16_t port_id, uint16_t queue, struct rte_mbuf **packets, uint16_t count);
#define rte_eth_rx_burst fake_rx
#define rte_eth_tx_burst fake_tx
#include "../src/dpdk_io.c"
#undef rte_eth_rx_burst
#undef rte_eth_tx_burst

_Thread_local int us_internal;
static unsigned delivered, rx_calls, accepted, next_tx;
static bool test_offload_rx, test_tso;
__attribute__((used)) void __wrap_us_network_input(const uint8_t *data, size_t len) {
    assert(len == 1 && data[0] == delivered++);
}
__attribute__((used)) void __wrap_us_network_input_checked(const uint8_t *data, size_t len, bool verified) {
    if (test_offload_rx) {
        assert(data[0] == delivered);
        assert(verified == (delivered != 8));
        assert(len == (delivered == 7 ? 2u : 1u));
        if (len == 2) assert(data[1] == 0xaa);
        delivered++;
    } else {
        assert(!verified); us_network_input(data, len);
    }
}
static uint16_t fake_rx(uint16_t port_id, uint16_t queue, struct rte_mbuf **packets, uint16_t count) {
    (void)port_id; (void)queue;
    assert(count >= 6);
    if (test_offload_rx) {
        const uint64_t flags[] = {PKT_RX_L4_CKSUM_GOOD, PKT_RX_L4_CKSUM_BAD,
                                  PKT_RX_L4_CKSUM_NONE, PKT_RX_L4_CKSUM_UNKNOWN};
        const uint8_t values[] = {6,99,7,8};
        for (unsigned i = 0; i < 4; i++) {
            packets[i] = rte_pktmbuf_alloc(pool);
            assert(packets[i]);
            *rte_pktmbuf_append(packets[i], 1) = (char)values[i];
            packets[i]->ol_flags = flags[i];
        }
        struct rte_mbuf *tail = rte_pktmbuf_alloc(pool);
        assert(tail);
        *rte_pktmbuf_append(tail, 1) = (char)0xaa;
        assert(rte_pktmbuf_chain(packets[2], tail) == 0);
        return 4;
    }
    if (rx_calls++) return 0;
    for (unsigned i = 0; i < 6; i++) {
        packets[i] = rte_pktmbuf_alloc(pool);
        assert(packets[i]);
        char *data = rte_pktmbuf_append(packets[i], 1);
        assert(data);
        *data = (char)i;
    }
    return 6;
}
static uint16_t fake_tx(uint16_t port_id, uint16_t queue, struct rte_mbuf **packets, uint16_t count) {
    (void)port_id; (void)queue;
    assert(us_internal && accepted <= count);
    if (test_tso) {
        assert(count == 1 && accepted == 1);
        struct rte_mbuf *m = packets[0];
        assert(m->pkt_len == 1554 && m->l2_len == 14 && m->l3_len == 20 && m->l4_len == 20);
        assert(m->tso_segsz == 512 && (m->ol_flags & PKT_TX_TCP_SEG) && (m->ol_flags & PKT_TX_TCP_CKSUM));
        uint8_t copy[1554];
        const uint8_t *data = rte_pktmbuf_read(m, 0, 1554, copy);
        assert(data);
        for (unsigned i = 0; i < 54; i++) assert(data[i] == 0x11);
        for (unsigned i = 54; i < 1554; i++) assert(data[i] == 0x22);
        rte_pktmbuf_free(m);
        return 1;
    }
    for (unsigned i = 0; i < count; i++)
        assert(*rte_pktmbuf_mtod(packets[i], uint8_t *) == next_tx + i);
    for (unsigned i = 0; i < accepted; i++) rte_pktmbuf_free(packets[i]);
    next_tx += accepted;
    return (uint16_t)accepted;
}
// 普通 pthread 没有 EAL lcore ID，应自动绕过本地缓存，仍可分配/释放 mbuf。
static void *ordinary_thread(void *unused) {
    (void)unused;
    assert(rte_mempool_default_cache(pool, rte_lcore_id()) == NULL);
    for (unsigned i = 0; i < 1000; i++) {
        struct rte_mbuf *packet = rte_pktmbuf_alloc(pool);
        assert(packet);
        rte_pktmbuf_free(packet);
    }
    return NULL;
}
int main(int argc, char **argv) {
    assert(argc == 1 || (argc == 2 && !strcmp(argv[1], "128")));
    unsigned cache_size = argc == 2 ? 128 : 0;
    const unsigned pool_size = 1023; // 留出缓存余量；同一组所有权测试覆盖 cache=0 和 128。
    cpu_set_t allowed;
    assert(sched_getaffinity(0, sizeof(allowed), &allowed) == 0);
    unsigned cpu = 0;
    while (cpu < CPU_SETSIZE && !CPU_ISSET(cpu, &allowed)) cpu++;
    char cpu_text[16];
    snprintf(cpu_text, sizeof(cpu_text), "%u", cpu);
    char *args[] = {"test_io", "-l", cpu_text, "-n", "1", "-m", "64", "--no-huge", "--no-pci",
                    "--no-shconf", "--iova-mode=va", "--log-level=4", NULL};
    assert(rte_eal_init(12, args) >= 0);
    eal_ready = true;
    pool = rte_pktmbuf_pool_create("test_mbufs", pool_size, cache_size, 0, 8192, 0);
    assert(pool);
    assert((rte_mempool_default_cache(pool, rte_lcore_id()) != NULL) == (cache_size != 0));
    pthread_t worker;
    assert(pthread_create(&worker, NULL, ordinary_thread, NULL) == 0);
    assert(pthread_join(worker, NULL) == 0);
    assert(rte_mempool_avail_count(pool) == pool_size);
    assert(us_dpdk_receive() == 6 && delivered == 6);
    assert(us_dpdk_receive() == 0 && rte_mempool_avail_count(pool) == pool_size);
    rx_checksum = true;
    rx_linear = malloc(UINT16_MAX + 14u);
    assert(rx_linear);
    test_offload_rx = true;
    assert(us_dpdk_receive() == 4 && delivered == 9);
    assert(rte_mempool_avail_count(pool) == pool_size);
    test_offload_rx = false;
    rx_checksum = false;
    for (uint8_t i = 0; i < 5; i++) assert(us_frame_send(&i, 1) == 0);
    accepted = 2;
    us_dpdk_flush();
    assert(tx_count == 3 && rte_mempool_avail_count(pool) == pool_size - 3);
    accepted = 0;
    us_dpdk_flush();
    assert(tx_count == 3 && rte_mempool_avail_count(pool) == pool_size - 3);
    accepted = 3;
    us_dpdk_flush();
    assert(tx_count == 0 && rte_mempool_avail_count(pool) == pool_size && !us_internal);
    uint8_t header[54], payload[1500];
    memset(header, 0x11, sizeof(header)); memset(payload, 0x22, sizeof(payload));
    struct us_tx_metadata metadata = {.l2_len=14,.l3_len=20,.l4_len=20,.mss=512,
                                       .tcp_checksum=true,.segmentation=true};
    assert(us_frame_sendv(header,sizeof(header),payload,sizeof(payload),&metadata) == 0);
    test_tso = true; accepted = 1;
    us_dpdk_flush();
    assert(!tx_count && rte_mempool_avail_count(pool) == pool_size);
    test_tso = false;
    // ACK 先释放缓存所有权，TX 描述符仍必须保留原始 payload，直到驱动完成。
    offloads.shared_payload = true;
    void *reference;
    uint8_t *shared = us_tx_data_alloc(4096, &reference);
    assert(shared && reference);
    memset(shared, 0x22, 4096);
    metadata.payload_reference = reference;
    assert(us_frame_sendv(header, sizeof(header), payload, sizeof(payload), &metadata) == -1 &&
           errno == EINVAL);
    assert(us_frame_sendv(header, sizeof(header), shared + 4095, 2, &metadata) == -1 &&
           errno == EINVAL);
    assert(!tx_count && rte_mempool_avail_count(pool) == pool_size - 1);
    assert(us_frame_sendv(header,sizeof(header),shared + 7,sizeof(payload),&metadata) == 0);
    us_tx_data_free(shared, reference);
    assert(rte_mempool_avail_count(pool) == pool_size - 3);
    test_tso = true; accepted = 1;
    us_dpdk_flush();
    assert(!tx_count && rte_mempool_avail_count(pool) == pool_size);
    test_tso = false;
    // 小首部池耗尽时，大数据池仍能保存 TCP 缓存；提交失败不能泄漏引用。
    tx_pool = rte_pktmbuf_pool_create("test_headers", 255, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, 0);
    assert(tx_pool);
    struct rte_mbuf *blocked[255];
    assert(rte_pktmbuf_alloc_bulk(tx_pool, blocked, 255) == 0);
    shared = us_tx_data_alloc(4096, &reference);
    assert(shared && reference);
    memset(shared, 0x22, 4096);
    metadata.payload_reference = reference;
    assert(us_frame_sendv(header,sizeof(header),shared + 7,sizeof(payload),&metadata) == -1);
    assert(!tx_count && rte_mempool_avail_count(pool) == pool_size - 1);
    for (unsigned i = 0; i < 255; i++) rte_pktmbuf_free(blocked[i]);
    assert(us_frame_sendv(header,sizeof(header),shared + 7,sizeof(payload),&metadata) == 0);
    us_tx_data_free(shared, reference);
    assert(rte_mempool_avail_count(pool) == pool_size - 1 && rte_mempool_avail_count(tx_pool) == 253);
    test_tso = true; accepted = 1;
    us_dpdk_flush();
    assert(!tx_count && rte_mempool_avail_count(pool) == pool_size && rte_mempool_avail_count(tx_pool) == 255);
    test_tso = false;
    rte_mempool_free(tx_pool); tx_pool = NULL;
    offloads.shared_payload = false;
    next_tx = 0;
    accepted = 0;
    for (uint8_t i = 0; i < US_IO_BURST; i++) assert(us_frame_send(&i, 1) == 0);
    uint8_t extra = 99;
    assert(us_frame_send(&extra, 1) == -1 && tx_count == US_IO_BURST);
    assert(rte_mempool_avail_count(pool) == pool_size - US_IO_BURST); // 失败不能覆盖旧帧或泄漏越过批量上限的 mbuf。
    us_dpdk_stop(); // 未提交的帧在 mempool 销毁前释放。
    assert(!tx_count && !pool && !eal_ready);
    puts("real mbuf RX release, partial/zero TX, ordering, TX full, shutdown: PASS");
}
