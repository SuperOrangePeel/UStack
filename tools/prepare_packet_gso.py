"""生成独立的 DPDK 19.08 PACKET_MMAP/GSO 驱动，不修改共享 SDK。

Linux PACKET_VNET_HDR 传递校验和及分段元数据，让虚拟链路保留大 GSO 包。
TCP 状态仍由本项目处理；这不是物理网卡内核旁路。普通 AF_PACKET 驱动保留。
"""
from pathlib import Path
import sys


def prepare(source):
    def replace(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise ValueError('Unsupported AF_PACKET source: ' + old[:80])
        source = source.replace(old, new, 1)

    replace('#include <poll.h>', '#include <poll.h>\n#include <linux/virtio_net.h>\n#include <rte_byteorder.h>')
    replace('\tdev_info->min_rx_bufsize = 0;', '''\tdev_info->min_rx_bufsize = 0;
    dev_info->max_rx_pktlen = UINT16_MAX;
    dev_info->tx_offload_capa = DEV_TX_OFFLOAD_MULTI_SEGS |
        DEV_TX_OFFLOAD_TCP_CKSUM | DEV_TX_OFFLOAD_TCP_TSO;
    dev_info->rx_offload_capa = DEV_RX_OFFLOAD_TCP_CKSUM |
        DEV_RX_OFFLOAD_UDP_CKSUM | DEV_RX_OFFLOAD_TCP_LRO;''')
    replace('\t\tdiscard = 1;', '''        int vnet = 1;
        if (setsockopt(qsockfd, SOL_PACKET, PACKET_VNET_HDR, &vnet, sizeof(vnet)) < 0)
            goto error;
        /* 本队列只接收对端帧，不重复解析自己的发送镜像。 */
#ifdef PACKET_IGNORE_OUTGOING
        if (setsockopt(qsockfd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &vnet, sizeof(vnet)) < 0)
            goto error;
#endif
\t\tdiscard = 1;''')
    replace('\t\t/* allocate the next mbuf */', '''        /* 丢弃截断帧；不能把大包直接复制进一个过小的 mbuf。 */
        if (ppd->tp_snaplen != ppd->tp_len || ppd->tp_snaplen > UINT16_MAX + 14u) {
            __atomic_store_n(&ppd->tp_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE);
            if (++framenum >= framecount) framenum = 0;
            continue;
        }
\t\t/* allocate the next mbuf */''')
    replace('\t\t/* packet will fit in the mbuf, go ahead and receive it */', '''        const struct virtio_net_hdr *vh = (const void *)((uint8_t *)ppd + ppd->tp_mac - sizeof(*vh));
        /* NEEDS_CSUM 是本机虚拟链路尚未物化的校验和，不是线上坏包。 */
        if (ppd->tp_status & TP_STATUS_CSUM_VALID)
            mbuf->ol_flags |= PKT_RX_L4_CKSUM_GOOD;
        else if (vh->flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)
            mbuf->ol_flags |= PKT_RX_L4_CKSUM_NONE;
        if ((vh->gso_type & ~VIRTIO_NET_HDR_GSO_ECN) == VIRTIO_NET_HDR_GSO_TCPV4)
            mbuf->ol_flags |= PKT_RX_LRO;
\t\t/* packet will fit in the mbuf, go ahead and receive it */''')
    replace('\tdata_size = internals->req.tp_frame_size;',
            '\tdata_size = RTE_ETHER_MAX_LEN + TPACKET2_HDRLEN - sizeof(struct sockaddr_ll);')
    replace('\t\trte_pktmbuf_pkt_len(mbuf) = rte_pktmbuf_data_len(mbuf) = ppd->tp_snaplen;\n\t\tpbuf = (uint8_t *) ppd + ppd->tp_mac;\n\t\tmemcpy(rte_pktmbuf_mtod(mbuf, void *), pbuf, rte_pktmbuf_data_len(mbuf));', '''
        pbuf = (uint8_t *)ppd + ppd->tp_mac;
        unsigned remaining = ppd->tp_snaplen;
        struct rte_mbuf *part = mbuf;
        while (remaining) {
            unsigned chunk = RTE_MIN(remaining, rte_pktmbuf_tailroom(part));
            memcpy(rte_pktmbuf_append(part, chunk), pbuf, chunk);
            if (part != mbuf) mbuf->pkt_len += chunk;
            pbuf += chunk;
            remaining -= chunk;
            if (!remaining) break;
            part = rte_pktmbuf_alloc(pkt_q->mb_pool);
            if (!part) break;
            if (rte_pktmbuf_chain(mbuf, part) < 0) {
                rte_pktmbuf_free(part);
                break;
            }
        }
        if (remaining) {
            rte_pktmbuf_free(mbuf);
            break;
        }''')
    replace('if ((ppd->tp_status & TP_STATUS_USER) == 0)',
            'if ((__atomic_load_n(&ppd->tp_status, __ATOMIC_ACQUIRE) & TP_STATUS_USER) == 0)')
    replace('\t\tppd->tp_status = TP_STATUS_KERNEL;',
            '\t\t__atomic_store_n(&ppd->tp_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE);')
    # TX 使用独立 raw socket + sendmmsg。TPACKET TX 借出的页在 veth 转发时
    # 会触发 skb_copy_ubufs，再复制一遍；直接散布发送省掉用户态 TX ring 副本。
    replace('struct pkt_tx_queue {\n\tint sockfd;', 'struct pkt_tx_queue {\n\tint sockfd;\n    int if_index;')
    replace('\t\t(*internals)->tx_queue[q].map = MAP_FAILED;',
            '\t\t(*internals)->tx_queue[q].map = MAP_FAILED;\n        (*internals)->tx_queue[q].sockfd = -1;')
    replace('\t\ttx_queue->sockfd = qsockfd;', '''        tx_queue->sockfd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK, 0);
        tx_queue->if_index = (*internals)->if_index;
        if (tx_queue->sockfd < 0 ||
            setsockopt(tx_queue->sockfd, SOL_PACKET, PACKET_VNET_HDR, &vnet, sizeof(vnet)) < 0 ||
            setsockopt(tx_queue->sockfd, SOL_PACKET, PACKET_QDISC_BYPASS, &qdisc_bypass, sizeof(qdisc_bypass)) < 0)
            goto error;
        /* protocol=0 且不 bind：TX socket 不再订阅一份收包副本。 */''')
    replace('\t\trte_free((*internals)->tx_queue[q].rd);', '''        rte_free((*internals)->tx_queue[q].rd);
        if ((*internals)->tx_queue[q].sockfd >= 0)
            close((*internals)->tx_queue[q].sockfd);''')
    # TX 已独立发送，不再建立原 SDK 的 TX mmap ring；退出时只释放 RX 映射。
    begin = source.index('\t\trc = setsockopt(qsockfd, SOL_PACKET, PACKET_TX_RING,')
    end = source.index('\t\trx_queue = ', begin)
    source = source[:begin] + source[end:]
    begin = source.index('\t\ttx_queue->framecount = ')
    end = source.index('        tx_queue->sockfd = socket(', begin)
    source = source[:begin] + source[end:]
    source = source.replace('2 * req->tp_block_size * req->tp_block_nr', 'req->tp_block_size * req->tp_block_nr')
    source = source.replace('2 * internals->req.tp_block_size * internals->req.tp_block_nr', 'internals->req.tp_block_size * internals->req.tp_block_nr')
    begin = source.index('static uint16_t\neth_af_packet_tx(')
    end = source.index('static int\neth_dev_start(', begin)
    source = source[:begin] + '''/* 收发队列仍通过 DPDK burst API 交付；本虚拟 PMD 的 TX 是非阻塞系统调用。
 * sendmmsg 已复制的前缀交给内核；EAGAIN/短发送的尾部仍归设备层持有。 */
static uint16_t
eth_af_packet_tx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts)
{
    enum { BATCH = 64, SEGMENTS = 8 };
    struct pkt_tx_queue *tx = queue;
    struct virtio_net_hdr headers[BATCH];
    struct mmsghdr messages[BATCH];
    struct iovec vectors[BATCH][SEGMENTS + 1];
    struct sockaddr_ll address = {.sll_family = AF_PACKET,
        .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = tx->if_index};
    unsigned count = RTE_MIN(nb_pkts, BATCH);
    memset(headers, 0, count * sizeof(*headers));
    memset(messages, 0, count * sizeof(*messages));
    for (unsigned i = 0; i < count; ++i) {
        struct rte_mbuf *m = bufs[i];
        if (m->nb_segs > SEGMENTS) { count = i; break; }
        struct virtio_net_hdr *vh = &headers[i];
        if ((m->ol_flags & PKT_TX_L4_MASK) == PKT_TX_TCP_CKSUM) {
            vh->flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
            vh->csum_start = rte_cpu_to_le_16(m->l2_len + m->l3_len);
            vh->csum_offset = rte_cpu_to_le_16(16);
            vh->hdr_len = rte_cpu_to_le_16(m->l2_len + m->l3_len + m->l4_len);
        }
        if (m->ol_flags & PKT_TX_TCP_SEG) {
            vh->gso_type = VIRTIO_NET_HDR_GSO_TCPV4;
            vh->gso_size = rte_cpu_to_le_16(m->tso_segsz);
            /* 只声明实际协议首部，让内核自行组织 payload 的存储。
             * 不再把整包要求为连续首部，避免每次强制申请/清零大块连续内存。 */
            vh->hdr_len = rte_cpu_to_le_16(m->l2_len + m->l3_len + m->l4_len);
        }
        vectors[i][0] = (struct iovec){vh, sizeof(*vh)};
        unsigned n = 1;
        for (struct rte_mbuf *part = m; part; part = part->next)
            vectors[i][n++] = (struct iovec){rte_pktmbuf_mtod(part, void *), part->data_len};
        messages[i].msg_hdr = (struct msghdr){.msg_name = &address,
            .msg_namelen = sizeof(address), .msg_iov = vectors[i], .msg_iovlen = n};
    }
    if (!count) return 0;
    int sent = sendmmsg(tx->sockfd, messages, count, MSG_DONTWAIT);
    if (sent < 0) return 0;
    for (int i = 0; i < sent; ++i) {
        tx->tx_bytes += bufs[i]->pkt_len;
        rte_pktmbuf_free(bufs[i]);
    }
    tx->tx_pkts += sent;
    return (uint16_t)sent;
}

''' + source[end:]
    replace('    dev_info->rx_offload_capa = DEV_RX_OFFLOAD_TCP_CKSUM |',
            '    dev_info->tx_desc_lim.nb_seg_max = 8;\n    dev_info->tx_desc_lim.nb_mtu_seg_max = 8;\n    dev_info->rx_offload_capa = DEV_RX_OFFLOAD_TCP_CKSUM |')
    # 退出时记录内核 RX ring 丢包，便于区分队列过载和协议错误；不增加热路径调用。
    replace('\t\tsockfd = internals->rx_queue[i].sockfd;', '''        sockfd = internals->rx_queue[i].sockfd;
        struct tpacket_stats stats;
        socklen_t stats_len = sizeof(stats);
        if (sockfd >= 0 && getsockopt(sockfd, SOL_PACKET, PACKET_STATISTICS, &stats, &stats_len) == 0 && stats.tp_drops)
            PMD_LOG(WARNING, "RX ring dropped %u of %u packets", stats.tp_drops, stats.tp_packets);''')
    # SDK 旧版 remove 只释放索引数组；这里同时关闭 fd、释放实际的 mmap。
    replace('\tinternals = eth_dev->data->dev_private;\n\tfor (q = 0; q < internals->nb_queues; q++) {',
            '\tinternals = eth_dev->data->dev_private;\n    eth_dev_stop(eth_dev);\n\tfor (q = 0; q < internals->nb_queues; q++) {')
    replace('\t\trte_free(internals->rx_queue[q].rd);', '''        if (internals->rx_queue[q].map != MAP_FAILED)
            munmap(internals->rx_queue[q].map,
                   internals->req.tp_block_size * internals->req.tp_block_nr);
        rte_free(internals->rx_queue[q].rd);''')
    # 注册成单独的 PMD，普通 AF_PACKET 的默认行为保持原样。
    return source.replace('net_af_packet', 'net_packet_gso').replace('eth_af_packet', 'eth_packet_gso')


if __name__ == '__main__':
    source, output = map(Path, sys.argv[1:])
    output.write_text(prepare(source.read_text()))
