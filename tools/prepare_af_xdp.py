"""为应用驱动的单线程循环适配 DPDK 19.08 AF_XDP PMD。

只生成 build/ 内的私有副本，共享 SDK 保持原样。改动限于有界轮询、
实际收包后再分配 mbuf，以及与设备层共用批量上限；TCP/UDP 不依赖此工具。
"""
from pathlib import Path
import sys


def prepare(source):
    def replace(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise ValueError('AF_XDP SDK source differs from supported DPDK 19.08.2: '+old[:80])
        source = source.replace(old, new, 1)

    replace('#include <unistd.h>', '#include <unistd.h>\n#include "dpdk_io.h"')
    for direction in ['RX', 'TX']:
        replace('#define ETH_AF_XDP_'+direction+'_BATCH_SIZE\t32',
                '#define ETH_AF_XDP_'+direction+'_BATCH_SIZE\tUS_IO_BURST')
    # 本项目 RX、TX、CQ 回收都由同一所属线程调用，备用 UMEM 队列不需要 MPMC。
    replace('0x0);', 'RING_F_SP_ENQ | RING_F_SC_DEQ);')
    replace('(void)poll(rxq->fds, 1, 1000);', '(void)poll(rxq->fds, 1, 0);')
    replace('\tif (unlikely(rte_pktmbuf_alloc_bulk(rxq->mb_pool, mbufs, nb_pkts) != 0))\n\t\treturn 0;\n\n', '')
    replace('\t\tgoto out;\n\t}\n\n\tif (xsk_prod_nb_free(fq, free_thresh) >= free_thresh)',
            '''        return 0;
    }
    /* A peek reserves the consumer cursor; allocation failure must restore it. */
    if (unlikely(rte_pktmbuf_alloc_bulk(rxq->mb_pool, mbufs, rcvd) != 0)) {
        xsk_ring_cons__cancel(rx, rcvd);
        return 0;
    }

    if (xsk_prod_nb_free(fq, free_thresh) >= free_thresh)''')
    replace('out:\n\tif (rcvd != nb_pkts)\n\t\trte_mempool_put_bulk(rxq->mb_pool, (void **)&mbufs[rcvd],\n\t\t\t\t     nb_pkts - rcvd);\n\n', '')
    return source


if __name__ == '__main__':
    sdk_source, output = map(Path, sys.argv[1:])
    output.write_text(prepare(sdk_source.read_text()))
