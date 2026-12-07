/*
 * ============================================================================
 * UStack - 第 4 层：TCP 收发字节缓冲与乱序重组
 * ----------------------------------------------------------------------------
 * 上游调用方：
 *   • socket.c:send_tcp() / ustack_writev() ──▶ us_tcp_buffer_write() 写发送队列
 *   • tcp.c:us_tcp_begin_connect / accept_syn / us_tcp_request_fin ──▶ us_tcp_queue() 排队 SYN/FIN
 *   • tcp.c:advance_send_una()              ──▶ us_tcp_buffer_ack() 回收已确认字节
 *   • tcp.c:receive_stream_data()           ──▶ us_tcp_buffer_receive() 写入接收环或乱序链表
 * 下游依赖：
 *   • dpdk_io.c (us_tx_data_alloc/free)     ──▶ 大块发送存储（支持共享 mbuf 零拷贝）
 *   • buffer.h  (us_ring_write)             ──▶ 写入 1 MiB 环形接收缓冲 rx
 *   • readiness.c (us_event_notify)         ──▶ 唤醒 epoll
 *
 * 性能优化：静态小发送块对象池（热路径零 malloc/free）
 *   针对 <= 1460B 的小响应与控制块，通过 .bss 静态对象池 seg_pool[512] 复用内嵌
 *   1460B 载荷区的段节点，消除热路径堆分配并提升 L1/L2 Cache 局部性；
 *   大块发送自动走 DPDK 共享 mbuf / 堆分配路径。
 * ============================================================================
 */

#include "buffer.h"
#include "internal.h"

/* ------------------------- 静态小发送块对象池（热路径零 malloc） ------------------------- */

enum { SEG_POOL_CAP = 512 };

/* 静态池里的每个槽位：把元数据 us_segment 和 1460B 小载荷区绑在一起，一次缓存行加载全命中 */
struct us_seg_slot {
    struct us_segment seg;
    uint8_t inline_data[US_MSS]; // 内嵌 1460 字节载荷区，供小块发送直接复用
};

static struct us_seg_slot seg_pool[SEG_POOL_CAP];
static unsigned seg_pool_used;           // 从未分配过的槽位高水位（按需懒初始化，启动零耗时）
static struct us_segment *seg_free_head; // 已归还槽位的 O(1) 空闲单链表（复用 seg->next 串起来）

/* 判断一个 segment 指针是否落在静态池地址区间内，用来决定归还时进池子还是调 free() */
static inline bool is_pooled_segment(const struct us_segment *seg) {
    uintptr_t p = (uintptr_t)seg;
    uintptr_t begin = (uintptr_t)seg_pool;
    uintptr_t end = (uintptr_t)(seg_pool + SEG_POOL_CAP);
    return p >= begin && p < end;
}

/*
 * 申请一个发送块 us_segment 以及容量为 capacity 的载荷缓冲区：
 *   - 路径 1（小块快速路径）：capacity <= 1460B（含 capacity==0 的 SYN/FIN 控制块），
 *     优先从 seg_pool 弹出槽位，0 次 malloc！有载荷时直接把 seg->data 指向内嵌 inline_data。
 *   - 路径 2（大块 / 池满兜底）：capacity > 1460B（例如 60KB 的 TSO 大块）或 512 个槽全被占满，
 *     退回 calloc + us_tx_data_alloc（大包后端会从 DPDK mempool 拿可零拷贝共享的 mbuf）。
 */
static struct us_segment *alloc_segment(unsigned capacity) {
    if (capacity <= US_MSS) {
        struct us_segment *seg = NULL;
        if (seg_free_head) {
            /* 优先复用刚还回来的热缓存槽位（LIFO，CPU Cache 最热） */
            seg = seg_free_head;
            seg_free_head = seg->next;
        } else if (seg_pool_used < SEG_POOL_CAP) {
            /* 空闲链表空了但池子还有从未用过的新槽位，直接切一个出来 */
            seg = &seg_pool[seg_pool_used++].seg;
        }
        if (seg) {
            memset(seg, 0, sizeof(*seg));
            if (capacity) {
                /* 因为 seg 是 us_seg_slot 的第一个成员，直接强转拿到它紧挨着的内嵌载荷区 */
                struct us_seg_slot *slot = (struct us_seg_slot *)seg;
                seg->data = slot->inline_data;
                seg->capacity = US_MSS;
            }
            return seg;
        }
    }

    /* 大块（> 1460B）或静态池暂时用光：走堆分配 / DPDK 共享大 mbuf */
    struct us_segment *seg = calloc(1, sizeof(*seg));
    if (!seg)
        return NULL;
    if (capacity) {
        seg->data = us_tx_data_alloc(capacity, &seg->data_reference);
        if (!seg->data) {
            free(seg);
            return NULL;
        }
        seg->capacity = capacity;
    }
    return seg;
}

/*
 * 回收一个已确认或被丢弃的发送块：
 *   - 来自静态池 → O(1) 头插回 seg_free_head，绝不调 free()；
 *   - 动态分配的 → 释放 data（或给共享 mbuf 减一次引用计数），再 free(segment)。
 */
static void free_segment(struct us_segment *segment) {
    if (is_pooled_segment(segment)) {
        segment->next = seg_free_head;
        seg_free_head = segment;
        return;
    }
    us_tx_data_free(segment->data, segment->data_reference);
    free(segment);
}

/* ------------------------- 内部辅助前置声明 ------------------------- */

static void append_receive(struct us_socket *s, const uint8_t *data, unsigned len);
static void receive_contiguous(struct us_socket *s, uint32_t seq, const uint8_t *data, unsigned len);
static void queue_out_of_order(struct us_socket *s, uint32_t seq, const uint8_t *data, unsigned len);

/* ============================================================================
 * 第一章：发送缓冲主入口（写数据入队 + 收到 ACK 滑动 offset 回收）
 * ============================================================================
 */

/*
 * 【发送数据总入口】应用调用 send()/write()/writev() 时进入这里，把 count 字节拷进发送队列。
 * 返回值：实际成功入队的字节数（内存不足时允许短写返回已入队的部分）。
 *
 * 两个关键优化：
 *   1. 尾块合包：如果队尾是一块“还没发出去、且里面还有空余空间”的普通应用数据块，
 *      直接把新数据接着拷到尾块后面，减少发送块数量（Redis 连续小 write 时特别省开销）；
 *   2. 已发块不可修改：一旦 tail->in_flight == true（已经提交给网卡发过一部分了），
 *      绝不再往里追加，防止改动已提交给 DPDK 的共享切片边界，老老实实新开一块。
 */
unsigned us_tcp_buffer_write(struct us_socket *s, const uint8_t *data, unsigned count) {
    unsigned done = 0;
    while (done < count) {
        struct us_segment *tail = s->tx_tail;
        bool tail_is_app_data = tail && (tail->flags == (US_ACK | US_PSH));
        bool tail_has_room = tail && (tail->offset + tail->len < tail->capacity);

        if (tail_is_app_data && !tail->in_flight && tail_has_room) {
            /* 情况 A：尾块还没发过且还有空位 → 直接往尾块剩余空间里拼 */
            unsigned tail_free = tail->capacity - tail->offset - tail->len;
            unsigned chunk = us_min(count - done, tail_free);
            memcpy(tail->data + tail->offset + tail->len, data + done, chunk);
            tail->len += chunk;
            s->snd_end += chunk; // 应用排队终点往右移
            s->tx_bytes += chunk;
            done += chunk;
        } else {
            /* 情况 B：尾块不能拼了（队列空 / 尾块已发出 / 尾块满了 / 尾块是 SYN 等控制块）→ 新建一块 */
            unsigned chunk = us_min(count - done, US_TX_BLOCK);
            if (us_tcp_queue(s, data + done, chunk, US_ACK | US_PSH) < 0)
                break;
            done += chunk;
        }
    }

    if (done)
        us_event_notify(s); // 发送队列变长了（可能刚满 1MiB 失去 EPOLLOUT），通知 epoll 更新
    return done;
}

/*
 * 【新块入队】在发送链表末尾追加一个全新的 us_segment 块（注意：只是排队，此时还没发上网线！）。
 * 谁调我：
 *   1. us_tcp_buffer_write() ──▶ 排队应用数据块（data!=NULL, len>0, flags=US_ACK|US_PSH）
 *   2. us_tcp_begin_connect / accept_syn / us_tcp_request_fin ──▶ 排队纯控制块（data=NULL, len=0, flags=SYN/SYN|ACK/FIN|ACK）
 *
 * 参数：
 *   s     : 目标 TCP socket
 *   data  : 载荷指针（控制块传 NULL）
 *   len   : 载荷字节数（<= 60KiB；控制块传 0）
 *   flags : 发送该块时携带的 TCP 标志位
 * 返回值：成功返回 0，失败返回 -1 并设 errno。
 *
 * 为什么严禁把 SYN/FIN 和应用数据混在同一个块里？
 *   因为分成“纯数据块”和“纯控制块”后，只要收到“部分 ACK”（确认号落在某块正中间），
 *   这块一定 100% 是纯数据块，处理起来绝不会把 SYN/FIN 的逻辑序号算错！
 */
int us_tcp_queue(struct us_socket *s, const uint8_t *data, uint32_t len, uint8_t flags) {
    /* 1. 长度上限校验：单块最多 US_TX_BLOCK (60 KiB) */
    if (len > US_TX_BLOCK) {
        errno = EMSGSIZE;
        return -1;
    }

    /* 2. 合法性校验：必须严格二选一（纯数据块 OR 纯 SYN/FIN 控制块） */
    uint8_t control_bits = flags & (US_SYN | US_FIN);
    bool is_data_block = (len > 0) && (data != NULL) && (control_bits == 0);
    bool is_control_block = (len == 0) && (control_bits == US_SYN || control_bits == US_FIN);
    if (!is_data_block && !is_control_block) {
        errno = EINVAL;
        return -1;
    }

    /*
     * 3. 决定给这块分配多大容量（capacity）：
     *   - 控制块（len==0）：capacity=0，不需要载荷缓冲区；
     *   - 普通数据块：至少开到 1 个 MSS，方便后续小 write() 直接拼到这块尾部的空位里；
     *   - 大流优化：一次写 >= 4KB 且底层支持 DPDK 共享大 mbuf 时，直接一步到位开满 60KB，
     *     后续连续 write() 填满它后，发包时一次 TSO 零拷贝全推给网卡。
     */
    unsigned capacity = len ? us_max(len, s->mss) : 0;
    if (len >= 4096 && us_dpdk_offloads().shared_payload)
        capacity = US_TX_BLOCK;

    /* 4. 分配发送块与存储（<=1460B 走零 malloc 静态池，大块走堆/DPDK 共享 mbuf） */
    struct us_segment *segment = alloc_segment(capacity);
    if (!segment)
        return -1;

    /*
     * 5. 分配 TCP 序号区间并拷贝应用数据：
     *   - 起点直接接在当前排队终点 s->snd_end 后面；
     *   - 拷贝完之后立刻把 s->snd_end 往右推（数据块推 len，控制块推 1）；
     *   - 注意：此时还没真正发包，所以 s->snd_nxt 不动！等 us_tcp_tick() 真正发包时再推 snd_nxt。
     */
    segment->seq = s->snd_end;
    segment->len = len;
    segment->flags = flags;
    if (len)
        memcpy(segment->data, data, len);

    s->snd_end = us_segment_end(segment);
    s->tx_bytes += len;

    /* 6. 尾插进发送 FIFO 链表 tx_head..tx_tail */
    if (s->tx_tail)
        s->tx_tail->next = segment;
    else
        s->tx_head = segment;
    s->tx_tail = segment;

    /* 7. 通知 epoll（发送队列变满时可能要撤掉 EPOLLOUT） */
    us_event_notify(s);
    return 0;
}

/*
 * 【ACK 回收已确认发送数据】收到对端往前推进的新累计 ACK 后，由 tcp.c:advance_send_una() 调用。
 * 返回值：本次 ACK 一共确认了多少字节有效载荷，以及是否刚刚确认了我方的 FIN 控制块。
 *
 * 【部分确认 O(1) 零搬移示意】
 * 假设队头块有 4000B（seq=1000..5000），已发 1500B（snd_nxt=2500），现收到 ACK=1800：
 *   回收前：data -> [  800B已发  |  700B在途  | 2500B未首发 ] (offset=0,   seq=1000, len=4000)
 *   回收后：data -> [  废弃跳过  |  700B在途  | 2500B未首发 ] (offset=800, seq=1800, len=3200)
 * 只需改 3 个整数，完全不调用 memmove！等以后 ACK 越过 5000 再整块归还池子/释放。
 */
struct us_ack_result us_tcp_buffer_ack(struct us_socket *s, uint32_t ack) {
    struct us_ack_result result = {0};

    while (s->tx_head && us_after(ack, s->tx_head->seq)) {
        struct us_segment *segment = s->tx_head;
        uint32_t segment_end = us_segment_end(segment);

        if (us_before(ack, segment_end)) {
            /* 情况 A：部分确认（ack 落在这块中间）→ 只右移 offset 和 seq，不释放块 */
            unsigned confirmed_prefix = ack - segment->seq;
            result.payload_bytes += confirmed_prefix;
            segment->offset += confirmed_prefix;
            segment->len -= confirmed_prefix;
            segment->seq = ack;
            /* 如果 ack 还没追平 snd_nxt，说明这块后面仍有已发未确认字节在路上 */
            segment->in_flight = us_before(ack, s->snd_nxt);
            /* 旧前缀已经确认了，RTT 样本只用一次，清零重试状态 */
            segment->rtt_sample_pending = false;
            segment->retransmit_requested = false;
            segment->retries = 0;
            break;
        }

        /* 情况 B：整块都被 ack 覆盖确认了 → 统计字节/FIN，出队并归还对象池/释放 */
        result.payload_bytes += segment->len;
        if (segment->flags & US_FIN)
            result.fin_acked = true;
        s->tx_head = segment->next;
        free_segment(segment);
    }

    if (!s->tx_head)
        s->tx_tail = NULL;
    s->tx_bytes -= result.payload_bytes;
    return result;
}

/* 清空整个发送队列（连接收到 RST / 超时中止 / 彻底释放时调用） */
void us_tcp_discard_tx(struct us_socket *s) {
    while (s->tx_head) {
        struct us_segment *first = s->tx_head;
        s->tx_head = first->next;
        free_segment(first);
    }
    s->tx_tail = NULL;
    s->tx_bytes = 0;
}

/* ============================================================================
 * 第二部分：接收缓冲主入口（裁剪重复/越界 → 按序进 rx 顺序合并 / 乱序入 ooo）
 * ============================================================================
 */

/*
 * 计算本端还能接收多少字节（即对外通告的接收窗口 = rx_limit - rx_len）。
 * 注意：这里【不减去 ooo_bytes】！因为乱序段本来就在 [rcv_nxt, rcv_nxt + window) 窗口内，
 * 如果每收一个乱序段就减它，会导致对外通告的窗口右边界往左回缩（违反 RFC）。
 */
unsigned us_tcp_receive_window(const struct us_socket *s) {
    return s->rx_limit - us_min(s->rx_len, s->rx_limit);
}

/*
 * 【接收数据总入口】tcp.c 验完校验和与状态后，把包里的正文载荷 [seq, seq+len) 交给这里：
 *   1. 左裁剪：对端重传包的前半截可能早收过了，切掉重复前缀，保留后面新鲜部分；
 *   2. 右裁剪：不能超出本端接收窗口，也不能越过之前已记录的乱序 FIN 位置；
 *   3. 分流：正好接在 rcv_nxt 上(offset==0) → 写入 rx 环并顺序合并后续连续乱序段；
 *            前面还有缺口(offset>0)        → 存进有序不重叠的乱序链表 ooo。
 */
void us_tcp_buffer_receive(struct us_socket *s, uint32_t seq, const uint8_t *data, unsigned len) {
    if (s->eof)
        return;

    /* 1. 左裁剪：去掉比 rcv_nxt 老的重复字节 */
    if (us_before(seq, s->rcv_nxt)) {
        unsigned already_delivered = s->rcv_nxt - seq;
        if (already_delivered >= len)
            return; // 整段都是老早交付过的旧数据，直接丢弃
        seq += already_delivered;
        data += already_delivered;
        len -= already_delivered;
    }

    /* 2. 右裁剪：限制在当前接收窗口和乱序 FIN 边界之内 */
    unsigned window = us_tcp_receive_window(s);
    if (s->pending_fin)
        window = us_min(window, s->fin_seq - s->rcv_nxt);

    unsigned offset = seq - s->rcv_nxt;
    if (offset >= window)
        return; // 整段落在接收窗口右侧之外，丢弃
    len = us_min(len, window - offset);

    /* 3. 按序直达 rx 环，乱序暂存 ooo 链表 */
    if (offset == 0)
        receive_contiguous(s, seq, data, len);
    else
        queue_out_of_order(s, seq, data, len);
}

/* 清空所有乱序缓存节点（收到按序 FIN 或连接中止/释放时调用） */
void us_tcp_discard_ooo(struct us_socket *s) {
    while (s->ooo) {
        struct us_ooo *first = s->ooo;
        s->ooo = first->next;
        free(first);
    }
    s->ooo_count = 0;
    s->ooo_bytes = 0;
}

/* ------------------------- 接收端内部辅助（连续段合并 + 乱序重叠切割） ------------------------- */

/* 把确认连续的字节真正写入 1 MiB 环形缓冲 s->rx，并推进期望序号 s->rcv_nxt */
static void append_receive(struct us_socket *s, const uint8_t *data, unsigned len) {
    if (s->read_shutdown) {
        /* 应用已 shutdown(SHUT_RD) 放弃读数据：协议层照常推进序号确认，数据直接丢弃 */
        s->rcv_nxt += len;
        return;
    }
    unsigned write_pos = (s->rx_head + s->rx_len) % US_RX_CAP;
    us_ring_write(s->rx, US_RX_CAP, write_pos, data, len);
    s->rx_len += len;
    s->rcv_nxt += len;
}

/*
 * 顺序重组：按序段 [seq, end) 补齐缺口后，顺次合并后续所有连续乱序段写入 rx 环。
 * 示例：当前 rcv_nxt=100，ooo 存在 [110,120) 与 [120,130)；按序段 [100,110) 到达后：
 *   第 1 轮：先写新包 [100,110)，再写并释放 [110,120) → rcv_nxt 跳到 120；
 *   第 2 轮：发现下一个节点 [120,130) 正好接在 120 上 → 直接写并释放 → rcv_nxt 跳到 130！
 */
static void receive_contiguous(struct us_socket *s, uint32_t seq, const uint8_t *data,
                               unsigned len) {
    uint32_t end = seq + len;

    while (s->ooo) {
        struct us_ooo *fragment = s->ooo;
        /* 如果队头乱序段既在新包末尾之后、又没接上刚推进的 rcv_nxt，说明中间还有洞，停！ */
        bool disconnected = us_after(fragment->seq, end) && (fragment->seq != s->rcv_nxt);
        if (disconnected)
            break;

        /* 先用新包填平 [rcv_nxt, fragment->seq) 这段空隙 */
        if (us_before(s->rcv_nxt, fragment->seq))
            append_receive(s, data + (s->rcv_nxt - seq), fragment->seq - s->rcv_nxt);

        /* 再把已经接上的乱序节点交付进 rx（若有待消费的 FIN，绝不越过 fin_seq） */
        unsigned count = fragment->len;
        if (s->pending_fin)
            count = us_min(count, s->fin_seq - s->rcv_nxt);
        append_receive(s, fragment->data, count);

        /* 摘除并释放这个已合并的乱序节点 */
        s->ooo = fragment->next;
        s->ooo_bytes -= fragment->len;
        s->ooo_count--;
        free(fragment);

        if (s->pending_fin && s->rcv_nxt == s->fin_seq)
            break;
    }

    /* 如果新包比刚才合并的所有乱序段还长，把新包剩下的尾巴写进 rx */
    if (us_before(s->rcv_nxt, end))
        append_receive(s, data + (s->rcv_nxt - seq), end - s->rcv_nxt);

    us_event_notify(s); // rx 有新可读字节了，唤醒正在 epoll_wait 的应用
}

/*
 * 【乱序插入与重叠切割】把提前到达的片段 [seq, seq+len) 插进按 seq 升序、互不重叠的链表 s->ooo。
 * 例子：已有节点 [110,120)，新收到跨着它的包 [105,125)：
 *   第 1 轮：105 < 110 → 先在前面插入 [105,110)，剩余新包变成 [110,125)；
 *   第 2 轮：110 落在 [110,120) 内 → 切掉 10 字节重叠，剩余新包变成 [120,125)；
 *   第 3 轮：后面没节点了 → 插入 [120,125)，结束！
 */
static void queue_out_of_order(struct us_socket *s, uint32_t seq, const uint8_t *data,
                               unsigned len) {
    struct us_ooo **link = &s->ooo;
    unsigned room = us_tcp_receive_window(s);
    room -= us_min(room, s->ooo_bytes); // 乱序缓存总字节不得超过剩余窗口容量，防内存打爆

    while (len && room && s->ooo_count < US_MAX_OOO) {
        struct us_ooo *next = *link;

        /* 如果当前已有节点 next 的起点 <= 新包起点 seq：检查并切掉重叠前缀 */
        if (next && !us_before(seq, next->seq)) {
            uint32_t next_end = next->seq + next->len;
            if (us_before(seq, next_end)) {
                unsigned overlap = us_min(len, next_end - seq);
                seq += overlap;
                data += overlap;
                len -= overlap;
            }
            link = &next->next; // 往后继续找合适的空隙
            continue;
        }

        /* 走到这里说明 seq < next->seq（或到了链表尾）：把空隙部分打包成一个新节点插在 next 前面 */
        unsigned gap_before_next = next ? us_min(len, next->seq - seq) : len;
        unsigned count = us_min(gap_before_next, us_min(US_MSS, room));
        struct us_ooo *fragment = malloc(sizeof(*fragment));
        if (!fragment)
            return;
        fragment->seq = seq;
        fragment->len = count;
        memcpy(fragment->data, data, count);
        fragment->next = next;
        *link = fragment;
        link = &fragment->next;

        s->ooo_bytes += count;
        s->ooo_count++;
        seq += count;
        data += count;
        len -= count;
        room -= count;
    }
}
