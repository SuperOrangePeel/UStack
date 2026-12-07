/*
 * ============================================================================
 * UStack - 第 5 层：DPDK 网卡收发与零拷贝内存管理层
 * ----------------------------------------------------------------------------
 * 上游谁调我：
 *   • runtime.c   ──▶ us_dpdk_start() / us_dpdk_receive() / us_dpdk_flush() / us_dpdk_stop()
 *   • packet.c    ──▶ us_frame_send() / us_frame_sendv() 提交拼装好的以太网帧
 *   • tcp_buffer.c──▶ us_tx_data_alloc() / us_tx_data_free() 申请可零拷贝共享的大发送块
 * 下游我调谁：
 *   • DPDK EAL / ethdev / mbuf API（rte_eth_rx_burst / rte_eth_tx_burst / rte_pktmbuf_*）
 *   • 收包后同步回调 packet.c:us_network_input_checked()
 *
 * 核心性能机制：
 *   1. 批量收发（Burst = 64）：
 *        收包一次捞最多 64 帧，发包先攒在 tx_pending[64]，满 64 或本轮结束一次 tx_burst 刷给网卡。
 *   2. 零拷贝共享发送载荷（Indirect mbuf，开启 shared_payload 时）：
 *
 *        [header mbuf] (仅放 Eth+IP+TCP 头 ~66B)
 *              │ next (rte_pktmbuf_chain 串联)
 *              ▼
 *        [indirect body mbuf] (rte_pktmbuf_clone 克隆壳，不拷贝数据！)
 *              │ 指向同一块内存 + 偏移量 offset，引用计数 +1
 *              ▼
 *        [storage mbuf] ◄── tcp_buffer.c 的 segment->data_reference 也持有一份引用
 *
 *      结果：发包和重传都【0 次拷贝载荷】！网卡发完减 1 引用，TCP 收到 ACK 减 1 引用，归零才回池。
 * ============================================================================
 */

#include "internal.h"
#include <net/if.h>
#include <net/if_arp.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <sched.h>
#include <stdio.h>
#include <sys/ioctl.h>

static struct rte_mempool *pool;    // 主内存池：RX 帧 + 可共享的大块 TCP 发送载荷存储
static struct rte_mempool *tx_pool; // TX 首部和间接 mbuf 池（大包后端独立分配小块池省内存；普通后端与 pool 共用）
static uint16_t port;
static bool port_started, port_open, eal_ready;
static struct rte_mbuf *tx_pending[US_IO_BURST]; // 本轮待提交发包暂存队列（满 64 自动 flush）
static unsigned tx_count;
static struct us_offload_caps offloads;          // 与当前网卡协商出的实际卸载能力
static bool rx_checksum;
static uint8_t *rx_linear;                       // 多段 RX mbuf 拼接用的临时线性缓冲
static uint64_t tx_shared_packets;
static uint64_t tx_tso_packets, tx_tso_bytes, rx_lro_packets, rx_verified_packets;

/* 返回当前网卡协商启用的硬件/驱动卸载能力（给 tcp.c / packet.c / tcp_buffer.c 查询） */
struct us_offload_caps us_dpdk_offloads(void) { return offloads; }

/*
 * 为 TCP 发送块分配存储：
 *   - 如果当前后端支持零拷贝共享载荷（如 packet_gso / virtio）且块 >= 4KB，
 *     直接从 DPDK mempool 分配一个大 mbuf，把句柄写进 *reference；
 *   - 否则退回普通 malloc（*reference = NULL），发包时拷进发送 mbuf。
 */
uint8_t *us_tx_data_alloc(unsigned capacity, void **reference) {
    *reference = NULL;
    if (!offloads.shared_payload || capacity < 4096)
        return malloc(capacity);

    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    if (!m) {
        errno = ENOMEM;
        return NULL;
    }
    uint8_t *data = (void *)rte_pktmbuf_append(m, (uint16_t)capacity);
    if (!data) {
        rte_pktmbuf_free(m);
        errno = ENOMEM;
        return NULL;
    }
    *reference = m;
    return data;
}

/* 释放 TCP 发送块存储：共享 mbuf 调 rte_pktmbuf_free 减引用计数，普通堆内存调 free */
void us_tx_data_free(uint8_t *data, void *reference) {
    if (reference)
        rte_pktmbuf_free(reference); // 仅减引用计数，网卡若还在发不会提前释放
    else
        free(data);
}

/* 4 种虚拟网卡后端的 DPDK --vdev 参数模板（协议层完全无感知） */
static const char *device_arguments(enum us_backend backend) {
    switch (backend) {
    case US_BACKEND_PACKET_GSO:
        return "--vdev=net_packet_gso0,iface=%s,blocksz=69632,framesz=69632,framecnt=256,qdisc_"
               "bypass=1";
    case US_BACKEND_VIRTIO:
        return "--vdev=net_virtio_user0,path=/dev/vhost-net,iface=%s,queues=1,queue_size=256";
    case US_BACKEND_AF_XDP:
        return "--vdev=net_af_xdp0,iface=%s,queue_count=1,pmd_zero_copy=0";
    default:
        /* AF_PACKET 默认不绕过 qdisc，保留 tc netem 丢包/延迟注入兼容能力 */
        return "--vdev=eth_af_packet0,iface=%s,qdisc_bypass=0";
    }
}

/*
 * 初始化 DPDK EAL、内存池、收发队列，并与设备能力取交集协商硬件/驱动卸载（TSO/LRO/校验和）。
 * 成功时通过 mac_out 返回网卡 6 字节 MAC 地址。
 */
int us_dpdk_start(const char *iface, const char *cpus, enum us_backend backend, bool enable_offload,
                  uint8_t mac_out[6]) {
    if (!iface || !cpus || !mac_out || strlen(iface) >= 16) {
        errno = EINVAL;
        return -1;
    }
    if (backend == US_BACKEND_PACKET_GSO && !enable_offload) {
        errno = EOPNOTSUPP; // PACKET_VNET_HDR 会交付未算校验和的帧，必须启用卸载解析
        return -1;
    }

    char device[256];
    snprintf(device, sizeof(device), device_arguments(backend), iface);
    /* --no-huge --no-pci：适配虚拟网卡后端（af_xdp / af_packet / virtio_user），免大页与 PCI 直通 */
    char *args[] = {"libustack",
                    "-l",
                    (char *)cpus,
                    "-n",
                    "4",
                    "-m",
                    "128",
                    "--no-huge",
                    "--no-pci",
                    "--no-shconf",
                    "--iova-mode=va",
                    device,
                    "--log-level=4",
                    NULL};

    /* 坑点防护：rte_eal_init() 会篡改当前线程的 CPU 亲和性，所以初始化前后保存并恢复绑核！ */
    cpu_set_t affinity;
    if (sched_getaffinity(0, sizeof(affinity), &affinity) < 0)
        return -1;
    int r = rte_eal_init(13, args);
    int restore_error = sched_setaffinity(0, sizeof(affinity), &affinity);
    if (r < 0) {
        errno = EINVAL;
        return -1;
    }
    eal_ready = true;
    if (restore_error < 0) {
        int saved = errno;
        us_dpdk_stop();
        errno = saved;
        return -1;
    }

    if (rte_eth_dev_count_avail() != 1) {
        errno = ENODEV;
        us_dpdk_stop();
        return -1;
    }
    port = 0;
    port_open = true;

    /* virtio / packet_gso 支持 64KB 级别的 GSO/LRO 大帧，需要用大 mbuf 池承载 */
    bool virtio = (backend == US_BACKEND_VIRTIO);
    bool large_frames = virtio || (backend == US_BACKEND_PACKET_GSO);
    pool = rte_pktmbuf_pool_create("ustack_mbufs", large_frames ? 1023 : 8191, 128, 0,
                                   large_frames ? UINT16_MAX : RTE_MBUF_DEFAULT_BUF_SIZE, 0);
    if (!pool) {
        errno = ENOMEM;
        us_dpdk_stop();
        return -1;
    }
    tx_pool = large_frames ? rte_pktmbuf_pool_create("ustack_tx_headers", 4095, 128, 0,
                                                     RTE_MBUF_DEFAULT_BUF_SIZE, 0)
                           : pool;
    if (!tx_pool) {
        errno = ENOMEM;
        us_dpdk_stop();
        return -1;
    }

    /* 协商卸载能力：我们想要的 & 驱动实际支持的 = 最终启用的卸载位 */
    struct rte_eth_conf conf = {0};
    conf.rxmode.max_rx_pkt_len = RTE_ETHER_MAX_LEN;
    struct rte_eth_dev_info info;
    memset(&info, 0, sizeof(info));
    rte_eth_dev_info_get(port, &info);

    conf.txmode.offloads = info.tx_offload_capa & DEV_TX_OFFLOAD_MULTI_SEGS;
    if (enable_offload) {
        uint64_t wanted_tx =
            DEV_TX_OFFLOAD_IPV4_CKSUM | DEV_TX_OFFLOAD_TCP_CKSUM | DEV_TX_OFFLOAD_TCP_TSO;
        conf.txmode.offloads |= info.tx_offload_capa & wanted_tx;
        /* TSO 必须依赖驱动重算每个分段的新 TCP 校验和，缺 TCP_CKSUM 时必须关闭 TSO */
        if (!(conf.txmode.offloads & DEV_TX_OFFLOAD_TCP_CKSUM))
            conf.txmode.offloads &= ~DEV_TX_OFFLOAD_TCP_TSO;

        conf.rxmode.offloads =
            info.rx_offload_capa &
            (DEV_RX_OFFLOAD_TCP_CKSUM | DEV_RX_OFFLOAD_UDP_CKSUM | DEV_RX_OFFLOAD_TCP_LRO);
    }

    offloads = (struct us_offload_caps){
        .ipv4_checksum = !!(conf.txmode.offloads & DEV_TX_OFFLOAD_IPV4_CKSUM),
        .tcp_checksum = !!(conf.txmode.offloads & DEV_TX_OFFLOAD_TCP_CKSUM),
        .tcp_segmentation = !!(conf.txmode.offloads & DEV_TX_OFFLOAD_TCP_TSO),
        .shared_payload = large_frames && !!(conf.txmode.offloads & DEV_TX_OFFLOAD_MULTI_SEGS),
    };
    rx_checksum = !!(conf.rxmode.offloads & DEV_RX_OFFLOAD_TCP_CKSUM);

    rx_linear = malloc(UINT16_MAX + 14u);
    if (!rx_linear) {
        errno = ENOMEM;
        us_dpdk_stop();
        return -1;
    }

    /* 配置单 RX 队列 + 单 TX 队列并启动网卡 */
    uint16_t ring_desc = virtio ? 256 : 1024;
    if (rte_eth_dev_configure(port, 1, 1, &conf) < 0 ||
        rte_eth_rx_queue_setup(port, 0, ring_desc, 0, NULL, pool) < 0 ||
        rte_eth_tx_queue_setup(port, 0, ring_desc, 0, NULL) < 0 ||
        rte_eth_dev_start(port) < 0) {
        errno = EIO;
        us_dpdk_stop();
        return -1;
    }
    port_started = true;

    struct rte_ether_addr mac;
    rte_eth_macaddr_get(port, &mac);
    memcpy(mac_out, mac.addr_bytes, 6);

    if (virtio) {
        /* virtio-user 踩坑修复：内核 TAP 端和用户态端若 MAC 相同，进 Linux bridge 会被当本机包吞掉，
         * 所以把内核侧 TAP 的末字节异或 0x80 错开两个 MAC。 */
        int fd = (int)syscall(SYS_socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        struct ifreq request;
        memset(&request, 0, sizeof(request));
        snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", iface);
        request.ifr_hwaddr.sa_family = ARPHRD_ETHER;
        memcpy(request.ifr_hwaddr.sa_data, mac_out, 6);
        request.ifr_hwaddr.sa_data[5] ^= 0x80;
        int changed = (fd >= 0) ? ioctl(fd, SIOCSIFHWADDR, &request) : -1;
        int error = errno;
        if (fd >= 0)
            syscall(SYS_close, fd);
        if (changed < 0) {
            us_dpdk_stop();
            errno = error;
            return -1;
        }
    }

    fprintf(stderr, "[ustack] offload: tx-ip=%u tx-tcp=%u tso=%u shared=%u rx-l4=%u lro=%u\n",
            offloads.ipv4_checksum, offloads.tcp_checksum, offloads.tcp_segmentation,
            offloads.shared_payload, rx_checksum,
            !!(conf.rxmode.offloads & DEV_RX_OFFLOAD_TCP_LRO));
    return 0;
}

/* 解析单个收到的 mbuf：若是单段则直接零拷贝借指针，多段则拼进 rx_linear，立刻同步交给 packet.c */
static void deliver_rx_frame(const struct rte_mbuf *packet) {
    uint64_t checksum = packet->ol_flags & PKT_RX_L4_CKSUM_MASK;
    if (checksum == PKT_RX_L4_CKSUM_BAD || packet->pkt_len > UINT16_MAX + 14u)
        return;

    const void *frame = rte_pktmbuf_read(packet, 0, packet->pkt_len, rx_linear);
    if (!frame)
        return;

    /* 只有驱动明确标记 GOOD/NONE（如 virtio 虚拟链路保证完整）才信任并跳过软件 L4 校验和 */
    bool verified = rx_checksum &&
                    (checksum == PKT_RX_L4_CKSUM_GOOD || checksum == PKT_RX_L4_CKSUM_NONE);
    rx_lro_packets += !!(packet->ol_flags & PKT_RX_LRO);
    rx_verified_packets += verified;
    us_network_input_checked(frame, packet->pkt_len, verified);
}

/* 每轮收包：一次性从网卡捞最多 64 帧，逐帧同步交给协议栈解析，解析完立刻归还 mbuf 到内存池 */
unsigned us_dpdk_receive(void) {
    struct rte_mbuf *packets[US_IO_BURST];
    unsigned n = rte_eth_rx_burst(port, 0, packets, US_IO_BURST);
    for (unsigned i = 0; i < n; i++) {
        deliver_rx_frame(packets[i]);
        rte_pktmbuf_free(packets[i]);
    }
    return n;
}

/* 批量提交暂存的待发帧：驱动接走前 sent 个（后续由驱动释放 mbuf），没接走的留在数组前面等下轮 */
void us_dpdk_flush(void) {
    if (!tx_count)
        return;
    us_internal++;
    unsigned sent = rte_eth_tx_burst(port, 0, tx_pending, tx_count);
    us_internal--;
    tx_count -= sent;
    memmove(tx_pending, tx_pending + sent, tx_count * sizeof(*tx_pending));
}

/* 简化发帧接口（供 ARP/UDP/ICMP 使用）：把整帧单块拷入 mbuf 暂存等待本轮 flush */
int us_frame_send(const uint8_t *frame, size_t len) {
    return us_frame_sendv(frame, len, NULL, 0, NULL);
}

/*
 * 【零拷贝共享载荷实现】把 TCP 发送队列里的大块 storage mbuf 的某一段切片 [data, data+len)
 * 直接挂在首部 header mbuf 后面，全程不拷贝 payload！
 */
static int attach_shared_payload(struct rte_mbuf *header, struct rte_mempool *frames,
                                 const void *data, size_t len, struct rte_mbuf *storage) {
    /* 先校验 [data, data+len) 确实合法落在 storage 的有效数据范围内 */
    uintptr_t base = (uintptr_t)rte_pktmbuf_mtod(storage, const uint8_t *);
    uintptr_t offset = (uintptr_t)data - base;
    if (offset > storage->data_len || len > storage->data_len - offset) {
        errno = EINVAL;
        return -1;
    }

    /* rte_pktmbuf_clone 建一个间接 mbuf 壳指向 storage，只把 storage 引用计数 +1，不拷贝数据 */
    struct rte_mbuf *body = rte_pktmbuf_clone(storage, frames);
    if (!body)
        return -1;
    body->data_off += (uint16_t)offset;
    body->data_len = (uint16_t)len;
    body->pkt_len = (uint32_t)len;

    /* 把 body 链在 header 后面组成一条多段 mbuf 链 */
    if (rte_pktmbuf_chain(header, body) < 0) {
        rte_pktmbuf_free(body);
        return -1;
    }
    tx_shared_packets++;
    return 0;
}

/* 把 L2/L3/L4 长度和卸载标志写进 mbuf 元数据，告诉底层驱动怎么算校验和、按多大 MSS 做 TSO 切片 */
static void set_tx_metadata(struct rte_mbuf *frame, const struct us_tx_metadata *metadata,
                            size_t payload_len) {
    frame->l2_len = metadata->l2_len;
    frame->l3_len = metadata->l3_len;
    frame->l4_len = metadata->l4_len;
    frame->ol_flags = PKT_TX_IPV4;
    if (metadata->ipv4_checksum)
        frame->ol_flags |= PKT_TX_IP_CKSUM;
    if (metadata->tcp_checksum)
        frame->ol_flags |= PKT_TX_TCP_CKSUM;
    if (metadata->segmentation) {
        frame->ol_flags |= PKT_TX_TCP_SEG;
        frame->tso_segsz = metadata->mss;
        tx_tso_packets++;
        tx_tso_bytes += payload_len;
    }
}

/*
 * 统一发帧入口（支持 header + data 分离传入，避免上层提前拼接）：
 *   1. 如果暂存队列满 64，先刷一次网卡；还满就返回 -1 让上层下轮重试；
 *   2. 申请首部 mbuf，拷入 header；
 *   3. 如果支持 shared_payload 且上层给了 payload_reference → 用 clone+chain 零拷贝挂载；
 *      否则直接把 data 拷进同一个 mbuf；
 *   4. 写入卸载元数据并塞进 tx_pending[] 等待本轮结束批量 flush。
 */
int us_frame_sendv(const void *header, size_t header_len, const void *data, size_t len,
                   const struct us_tx_metadata *metadata) {
    if (header_len > UINT16_MAX || len > UINT16_MAX - header_len) {
        errno = EMSGSIZE;
        return -1;
    }
    if (tx_count == US_IO_BURST)
        us_dpdk_flush();
    if (tx_count == US_IO_BURST)
        return -1;

    bool shared = len && metadata && metadata->payload_reference && offloads.shared_payload;
    struct rte_mempool *frames = tx_pool ? tx_pool : pool;
    /* 非共享大包（如 TSO 但 payload 在普通 malloc 内存）需要从大 mbuf 池分配 */
    if (!shared &&
        header_len + len > (size_t)rte_pktmbuf_data_room_size(frames) - RTE_PKTMBUF_HEADROOM)
        frames = pool;

    struct rte_mbuf *m = rte_pktmbuf_alloc(frames);
    if (!m)
        return -1;
    uint8_t *dst = (void *)rte_pktmbuf_append(m, (uint16_t)(header_len + (shared ? 0 : len)));
    if (!dst) {
        rte_pktmbuf_free(m);
        return -1;
    }

    memcpy(dst, header, header_len);
    if (shared) {
        if (attach_shared_payload(m, frames, data, len, metadata->payload_reference) < 0) {
            rte_pktmbuf_free(m);
            return -1;
        }
    } else if (len) {
        memcpy(dst + header_len, data, len);
    }

    if (metadata)
        set_tx_metadata(m, metadata, len);
    tx_pending[tx_count++] = m;
    return 0;
}

/* 优雅停止 DPDK：释放未发出的帧 → 关端口 → 释放 mempool → 清理 EAL */
void us_dpdk_stop(void) {
    while (tx_count)
        rte_pktmbuf_free(tx_pending[--tx_count]);
    if (port_started) {
        rte_eth_dev_stop(port);
        port_started = false;
    }
    if (port_open) {
        rte_eth_dev_close(port);
        port_open = false;
    }
    if (tx_pool && tx_pool != pool)
        rte_mempool_free(tx_pool);
    tx_pool = NULL;
    if (pool) {
        rte_mempool_free(pool);
        pool = NULL;
    }
    free(rx_linear);
    rx_linear = NULL;

    if (tx_tso_packets || rx_lro_packets || rx_verified_packets)
        fprintf(stderr,
                "[ustack] offload-used: tx-tso=%lu bytes=%lu tx-shared=%lu rx-lro=%lu "
                "rx-verified=%lu\n",
                tx_tso_packets, tx_tso_bytes, tx_shared_packets, rx_lro_packets,
                rx_verified_packets);
    offloads = (struct us_offload_caps){0};
    rx_checksum = false;
    if (eal_ready) {
        rte_eal_cleanup();
        eal_ready = false;
    }
}
