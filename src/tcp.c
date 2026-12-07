/*
 * ============================================================================
 * UStack - 第 4 层：TCP 协议核心状态机
 * ----------------------------------------------------------------------------
 * 上游调用方：
 *   • 收包路径：packet.c ──▶ us_tcp_input_checked()
 *   • 发包与定时路径：runtime.c:us_step() ──▶ us_tcp_tick()
 *   • 连接控制接口：socket.c ──▶ us_tcp_begin_connect / us_tcp_request_fin / us_tcp_abort
 * 下游依赖：
 *   • tcp_wire.c   : 首部与 MSS / Window Scale / Timestamps 编解码
 *   • tcp_buffer.c : 发送块链表 tx_head、接收环 rx、乱序链表 ooo
 *   • congestion.c : NewReno 拥塞窗口 cwnd 和 RFC 6298 动态 RTO
 *   • packet.c     : 查 ARP MAC，封装 IPv4/Ethernet 帧并提交至 DPDK
 *   • readiness.c  : 状态变化后通知 epoll（us_event_notify）
 *
 * 模块结构：
 *   • 顶部入口：us_tcp_input_checked() 与 us_tcp_tick()
 *   • 第一部分：连接查找（O(1) 四元组缓存）与三次握手
 *   • 第二部分：ACK 确认、窗口更新（wl1/wl2）与 PAWS 保护
 *   • 第三部分：正文数据接收、乱序 FIN 与安全 RST
 *   • 第四部分：发包调度、重传（Karn 规则）与零窗口/保活探测
 *   • 第五部分：连接控制接口（connect / fin / abort）
 * ============================================================================
 */

#include "internal.h"
#include "tcp_wire.h"

/* 控制面处理结果：决定是否继续将报文载荷与 FIN 交付接收缓冲 */
enum tcp_rx_step {
    TCP_RX_STOP,         // 本包已处理完毕或不合法，直接返回，不再交付正文数据
    TCP_RX_DELIVER_DATA, // 控制面校验通过，继续把包里携带的正文载荷和 FIN 交给接收缓冲
};

/* ------------------------- 内部辅助函数前置声明（让主入口能放最前面） ------------------------- */

static struct us_socket *find_tcp_connection(const struct tcp_packet_view *in,
                                             struct us_socket **listener);
static void accept_syn(struct us_socket *listener, const struct tcp_packet_view *in);
static void reply_reset(const struct tcp_packet_view *in);
static void receive_reset(struct us_socket *s, const struct tcp_packet_view *in);
static bool timestamp_allows_segment(struct us_socket *s, const struct tcp_packet_view *in);
static enum tcp_rx_step receive_syn_ack(struct us_socket *s, const struct tcp_packet_view *in);
static enum tcp_rx_step receive_handshake_ack(struct us_socket *s, const struct tcp_packet_view *in);
static enum tcp_rx_step receive_connected_control(struct us_socket *s,
                                                  const struct tcp_packet_view *in);
static void receive_stream_data(struct us_socket *s, const struct tcp_packet_view *in);
static bool expire_connection(struct us_socket *s, uint64_t now);
static bool ensure_peer_mac(struct us_socket *s, uint64_t now);
static bool retransmit_if_needed(struct us_socket *s, uint64_t now);
static void send_queued_segments(struct us_socket *s, uint64_t now);
static void probe_zero_window(struct us_socket *s, uint64_t now);
static void probe_keepalive(struct us_socket *s, uint64_t now);
static int send_tcp_data(struct us_socket *s, uint32_t seq, uint8_t flags, const void *data,
                         size_t len, void *data_reference);

/* 计算控制标志占用的逻辑序号数：SYN 占 1 位，FIN 占 1 位，其余标志不占序号 */
static inline unsigned tcp_flag_seq_len(uint8_t flags) {
    unsigned n = 0;
    if (flags & US_SYN)
        n++;
    if (flags & US_FIN)
        n++;
    return n;
}

/* ============================================================================
 * ★ 总入口 1：TCP 收包主线（packet.c 剥完以太网/IPv4 头后调用这里）
 * ----------------------------------------------------------------------------
 *   第 1 关：解码首部与选项（未硬件校验则软件验校验和）
 *   第 2 关：O(1) 四元组查找连接；无连接若是合法 SYN 则建子连接，否则回 RST
 *   第 3 关：安全检查（RFC 5961 RST 过滤 + RFC 7323 PAWS 防远古旧包）
 *   第 4 关：按握手协商的窗口扩大因子还原真实字节窗口
 *   第 5 关：按状态处理控制面（握手或 ACK/窗口更新）
 *   第 6 关：交付正文载荷与 FIN，标记需要回 ACK
 * ============================================================================
 */
void us_tcp_input_checked(uint32_t src, const uint8_t *packet, size_t len, bool verified) {
    /* 第 1 关：拆信封，解码成主机序结构体 in */
    struct tcp_packet_view in;
    if (!tcp_wire_decode(src, packet, len, verified, &in))
        return;

    /* 第 2 关：找目标连接（找不到时顺便带回同端口的 listener） */
    struct us_socket *listener;
    struct us_socket *s = find_tcp_connection(&in, &listener);
    if (!s) {
        /* 仅接受“只置 SYN、没置 ACK/RST”的首次握手包，且监听队列不能超过 backlog */
        bool is_opening_syn = (in.flags & (US_SYN | US_ACK | US_RST)) == US_SYN;
        if (listener && is_opening_syn && listener->pending < listener->backlog)
            accept_syn(listener, &in);
        else
            reply_reset(&in);
        return;
    }

    /* 第 3 关：已同步连接的 RST 与 PAWS 过滤（SYN_SENT 还没协商时间戳，在下面单独处理 RST） */
    if (s->state != US_SYN_SENT) {
        if (in.flags & US_RST) {
            receive_reset(s, &in);
            return;
        }
        if (!timestamp_allows_segment(s, &in))
            return;
    }

    /* 第 4 关：非 SYN 包按窗口扩大因子还原真实窗口字节数 */
    if (!(in.flags & US_SYN) && s->window_scaling)
        in.window <<= s->snd_wscale;

    /* 第 5 关：按 TCP 当前状态走控制面（握手或 ACK 处理） */
    enum tcp_rx_step next_step;
    switch (s->state) {
    case US_SYN_SENT:
        next_step = receive_syn_ack(s, &in);
        break;
    case US_SYN_RCVD:
        next_step = receive_handshake_ack(s, &in);
        break;
    default:
        next_step = receive_connected_control(s, &in);
        break;
    }
    if (next_step == TCP_RX_STOP)
        return;

    /* 收到合法包：刷新活跃时间、清零保活失败计数 */
    s->last_activity = us_protocol_now();
    s->keep_probes = 0;

    if (s->state == US_TIME_WAIT) {
        /* TIME_WAIT 里对面重发 FIN（说明我方最后的 ACK 丢了）：刷新 2 秒倒计时并重回 ACK */
        if (in.flags & US_FIN) {
            s->state_since = us_protocol_now();
            us_tcp_ack(s);
        }
        return;
    }

    /* 第 6 关：把包里携带的正文数据和 FIN 交付接收缓冲（同包可既 ACK 我方，又带对端新数据） */
    receive_stream_data(s, &in);
}

/* 兼容入口：原始字节流无硬件校验结果，强制走软件校验和 */
void us_tcp_input(uint32_t src, const uint8_t *packet, size_t len) {
    us_tcp_input_checked(src, packet, len, false);
}

/* ============================================================================
 * ★ 总入口 2：TCP 发包与定时主线（runtime.c:us_step 每轮对每个活跃连接调用一次）
 * ----------------------------------------------------------------------------
 *   1. 检查握手超时 / TIME_WAIT 2s / 孤儿 FIN_WAIT_2 60s（已建立连接直接跳过）
 *   2. 确保 ARP 表里有下一跳 MAC（没有就每秒发一次 ARP 请求，本轮暂缓）
 *   3. 优先重传队头（3次重复ACK / 部分ACK / RTO 超时）
 *   4. 按当前窗口把排队的新数据尽量发出去（顺便捎带确认 ACK）
 *   5. 仍欠着对面一个 ACK 时，补发纯 ACK
 *   6. 必要时发零窗口探测 / 保活探测
 * ============================================================================
 */
void us_tcp_tick(struct us_socket *s, uint64_t now) {
    if (s->state == US_CLOSED || s->state == US_LISTEN)
        return;

    /* 99% 热路径都是 ESTABLISHED，直接跳过握手/TIME_WAIT 超时检查 */
    if (s->state != US_ESTABLISHED && expire_connection(s, now))
        return;
    if (!ensure_peer_mac(s, now))
        return;
    if (!retransmit_if_needed(s, now))
        return;

    send_queued_segments(s, now);

    if (s->ack_needed)
        us_send_tcp(s, s->snd_nxt, US_ACK, NULL, 0);

    probe_zero_window(s, now);
    probe_keepalive(s, now);
}

/* ============================================================================
 * 第一章：连接查找（O(1) 四元组缓存）与三次握手
 * ============================================================================
 */

/*
 * 【QPS 优化】256 槽直接映射四元组缓存（仅占 2 KiB，常驻 L1 Cache）：
 *   把每包查找连接从 O(N) 遍历全链表降到 O(1) 一次命中！
 *   命中时严格校验四元组与状态；释放连接时由 us_tcp_cache_invalidate() 清槽，绝不悬空。
 */
enum { TCP_CONN_CACHE_SIZE = 256, TCP_CONN_CACHE_MASK = TCP_CONN_CACHE_SIZE - 1 };
static struct us_socket *tcp_conn_cache[TCP_CONN_CACHE_SIZE];

/* Knuth 乘法哈希：把 (对端IP, 对端端口, 本地端口) 均匀打散到 0..255 */
static inline unsigned tcp_conn_hash(uint32_t peer_ip, uint16_t peer_port, uint16_t local_port) {
    uint32_t key = peer_ip ^ ((uint32_t)peer_port << 16) ^ local_port;
    return (key * 2654435761u) >> 24;
}

/* 连接对象真正 free 之前（runtime.c:us_free_socket）调用，抹掉缓存里指向它的槽位防止野指针 */
void us_tcp_cache_invalidate(const struct us_socket *s) {
    for (unsigned i = 0; i < TCP_CONN_CACHE_SIZE; i++) {
        if (tcp_conn_cache[i] == s)
            tcp_conn_cache[i] = NULL;
    }
}

/*
 * 按四元组查找目标连接：
 *   - 优先查 256 槽直映缓存 O(1) 命中；
 *   - 没命中再遍历全局链表 us.sockets，顺手记下同端口的 LISTEN 监听者填进 *listener。
 */
static struct us_socket *find_tcp_connection(const struct tcp_packet_view *in,
                                             struct us_socket **listener) {
    *listener = NULL;

    /* 快速路径：查 256 槽四元组缓存，O(1) 直接命中活跃连接 */
    unsigned slot = tcp_conn_hash(in->peer_ip, in->peer_port, in->local_port) & TCP_CONN_CACHE_MASK;
    struct us_socket *cached = tcp_conn_cache[slot];
    if (cached && cached->type == SOCK_STREAM && cached->state != US_CLOSED &&
        cached->state != US_LISTEN && cached->local_port == in->local_port &&
        cached->remote_ip == in->peer_ip && cached->remote_port == in->peer_port) {
        return cached;
    }

    /* 慢路径（新连接或哈希碰撞）：线性扫描并顺便记录同端口 LISTEN 对象 */
    for (struct us_socket *candidate = us.sockets; candidate; candidate = candidate->next) {
        if (candidate->type != SOCK_STREAM || candidate->local_port != in->local_port ||
            candidate->state == US_CLOSED)
            continue;
        if (candidate->state == US_LISTEN) {
            if (!candidate->app_closed)
                *listener = candidate;
        } else if (candidate->remote_ip == in->peer_ip && candidate->remote_port == in->peer_port) {
            tcp_conn_cache[slot] = candidate;
            return candidate;
        }
    }
    return NULL;
}

/* 切换 TCP 状态，记录进入时刻（供握手超时/TIME_WAIT 计时）并唤醒 epoll */
static void set_tcp_state(struct us_socket *s, enum us_state next) {
    s->state = next;
    s->state_since = us_protocol_now();
    us_trace(s, "state");
    us_event_notify(s);
}

/* 为新连接生成随机初始序号（ISN）与随机时间戳偏移，防止同四元组旧连接迷路包混入 */
static void start_send_sequence(struct us_socket *s) {
    struct {
        uint32_t sequence, clock_offset;
    } seed;
    if (syscall(SYS_getrandom, &seed, sizeof(seed), 0) != sizeof(seed)) {
        uint32_t now = (uint32_t)us_protocol_now();
        seed.sequence = now * 2654435761u;
        seed.clock_offset = 0u - now;
    }
    s->snd_una = s->snd_nxt = s->snd_end = seed.sequence;
    s->ts.offset = seed.clock_offset;
    s->ts.ack_sent = false;
    s->recovery = US_RECOVERY_NONE;
}

/* 拍下一份对端窗口快照：同时保存窗口宽度 + 发出该通知报文的 (SEQ, ACK) 供后续 wl1/wl2 判新旧 */
static void record_peer_window(struct us_socket *s, const struct tcp_packet_view *in) {
    s->snd_wnd = in->window;
    s->snd_wl1 = in->seq;
    s->snd_wl2 = (in->flags & US_ACK) ? in->ack : 0;
}

/* 握手收到对端 SYN：记下对端初始序号+1、初始窗口，协商 MSS / 窗口扩大 / 时间戳 */
static void receive_peer_syn(struct us_socket *s, const struct tcp_packet_view *in) {
    s->rcv_nxt = in->seq + 1;
    record_peer_window(s, in); // RFC 7323：SYN 包自带窗口永远不左移扩大

    s->window_scaling = in->options.window_scaling;
    s->snd_wscale = in->options.window_shift;
    s->ts.enabled = in->options.timestamps;
    if (s->ts.enabled) {
        s->ts.recent = in->options.tsval;
        s->ts.recent_at = us_protocol_now();
    }

    /* 对端未通告 MSS 默认按 536；若启用时间戳，每段载荷须扣除 12 字节选项空间 */
    unsigned negotiated_mss = in->options.mss ? us_min(in->options.mss, US_MSS) : 536;
    unsigned option_bytes = s->ts.enabled ? TCP_PADDED_TIMESTAMP_BYTES : 0;
    s->mss = negotiated_mss > option_bytes ? negotiated_mss - option_bytes : 1;
    s->cwnd = 2 * s->mss;
}

/* 校验来包是否带 ACK 位，且刚好确认了我方已经发出去的 SYN（ISN+1） */
static bool acknowledges_our_syn(const struct us_socket *s, const struct tcp_packet_view *in) {
    bool has_ack_flag = (in->flags & US_ACK) != 0;
    return has_ack_flag && (in->ack == s->snd_nxt) && us_after(in->ack, s->snd_una);
}

static void advance_send_una(struct us_socket *s, uint32_t ack);
static void remember_peer_timestamp(struct us_socket *s, const struct tcp_packet_view *in);

/* 握手收尾：确认并回收我方 SYN 控制块，正式进入 ESTABLISHED */
static void complete_handshake(struct us_socket *s, uint32_t ack) {
    advance_send_una(s, ack);
    s->connected = true;
    set_tcp_state(s, US_ESTABLISHED);
}

/* 服务端被动握手第 1 步：收到新 SYN → 建子 socket 进 SYN_RCVD → 排队 SYN+ACK 等 tick 发 */
static void accept_syn(struct us_socket *listener, const struct tcp_packet_view *in) {
    struct us_socket *child = us_alloc_socket(SOCK_STREAM, false);
    if (!child)
        return;
    child->local_port = in->local_port;
    child->remote_ip = in->peer_ip;
    child->remote_port = in->peer_port;
    child->listener = listener;
    child->reuseaddr = listener->reuseaddr;
    child->rx_limit = listener->rx_limit;
    listener->pending++;

    start_send_sequence(child);
    receive_peer_syn(child, in);
    set_tcp_state(child, US_SYN_RCVD);
    if (us_tcp_queue(child, NULL, 0, US_SYN | US_ACK) < 0)
        us_tcp_abort(child, ENOMEM);
}

/* 客户端主动握手第 2 步（SYN_SENT）：等有效 SYN+ACK → 进 ESTABLISHED → 安排第三次 ACK */
static enum tcp_rx_step receive_syn_ack(struct us_socket *s, const struct tcp_packet_view *in) {
    if (in->flags & US_RST) {
        if (acknowledges_our_syn(s, in))
            us_tcp_abort(s, ECONNREFUSED); // 端口未监听，立刻报连接被拒
        return TCP_RX_STOP;
    }
    if (!(in->flags & US_SYN) || !acknowledges_our_syn(s, in))
        return TCP_RX_STOP;

    receive_peer_syn(s, in);
    complete_handshake(s, in->ack);
    us_tcp_ack(s);
    return TCP_RX_DELIVER_DATA;
}

/* 服务端被动握手第 3 步（SYN_RCVD）：收到第三次 ACK → 进 ESTABLISHED → 塞进 listener accept 队列 */
static enum tcp_rx_step receive_handshake_ack(struct us_socket *s, const struct tcp_packet_view *in) {
    if (in->flags & US_SYN) {
        /* 我们的 SYN+ACK 丢了，客户端重传原始 SYN → 重发原来的 SYN+ACK，不重复建连接 */
        if (in->seq + 1 == s->rcv_nxt && !(in->flags & US_ACK)) {
            if (s->ts.enabled) {
                s->ts.recent = in->options.tsval;
                s->ts.recent_at = us_protocol_now();
            }
            if (s->tx_head)
                s->tx_head->retransmit_requested = true;
        }
        return TCP_RX_STOP;
    }

    if (in->seq != s->rcv_nxt || !acknowledges_our_syn(s, in))
        return TCP_RX_STOP;

    remember_peer_timestamp(s, in);
    record_peer_window(s, in); // 第三次 ACK 可携带扩大后的真实窗口
    complete_handshake(s, in->ack);

    /* 把握手完成的子连接放进监听者全连接 FIFO 队列，唤醒正在 epoll_wait/accept 的服务端 */
    struct us_socket *listener = s->listener;
    if (listener) {
        if (listener->accept_tail)
            listener->accept_tail->accept_next = s;
        else
            listener->accept_head = s;
        listener->accept_tail = s;
        us_event_notify(listener);
    }
    return TCP_RX_DELIVER_DATA;
}

/* ============================================================================
 * 第二章：ACK 确认、窗口更新（wl1/wl2 防乱序覆盖）与 PAWS
 * ============================================================================
 */

/*
 * 【PAWS 防远古幽灵包（RFC 7323）】
 * 什么场景需要它？
 *   高速网络里 32 位序号几秒就能绕回一圈（4GB）。如果一个半分钟前在路由器里迷路的老包突然冒出来，
 *   它的序号刚好又落进现在的接收窗口，不拦住就会把新数据污染掉！
 * 怎么拦？
 *   每个包都带对端的毫秒时钟 TSval；只要新来包的 TSval 早于已记录的 s->ts.recent，
 *   即判定为过期旧段，回复当前 ACK 后丢弃。
 * 为什么有“24 天过期”判断？
 *   因为 32 位毫秒时间戳 24.8 天自己也会绕回半圈；如果一条连接发呆超过 24 天，旧基准就作废不再拦截。
 */
static bool timestamp_allows_segment(struct us_socket *s, const struct tcp_packet_view *in) {
    if (!s->ts.enabled)
        return true; // 握手没协商开启时间戳，走普通 TCP 路径直接放行
    if (!in->options.timestamps)
        return false; // 连接已协商启用时间戳，缺失时间戳选项的报文判为非法并丢弃

    const uint64_t max_age_ms = 24ULL * 24 * 60 * 60 * 1000;
    bool within_24_days = (us_protocol_now() - s->ts.recent_at < max_age_ms);
    if (within_24_days && us_before(in->options.tsval, s->ts.recent)) {
        us_tcp_ack(s); // 丢弃旧包，并回当前 ACK 帮助对端同步
        return false;
    }
    return true;
}

/*
 * 【更新对端时间戳基准 TS.Recent（RFC 7323 §4.3）】
 * 为什么加了 !us_after(in->seq, s->ts.last_ack_sent) 这个看起来很怪的条件？
 *   举个例子：我们在等 1000（上次发出去的 last_ack_sent=1000）。
 *   结果 1000 丢了，后面的乱序包 2000（TSval=500ms）先到了！
 *   如果此时把 recent 抬高到 500ms，等会儿补洞包 1000（当初发包时 TSval=480ms）重传到达，
 *   就会被上面的 PAWS 误当成旧包杀掉！
 *   所以规定：只有“起点没越过上次确认号”的按序包，才有资格更新 TS.Recent。
 */
static void remember_peer_timestamp(struct us_socket *s, const struct tcp_packet_view *in) {
    if (s->ts.enabled && s->ts.ack_sent && !us_after(in->seq, s->ts.last_ack_sent)) {
        s->ts.recent = in->options.tsval;
        s->ts.recent_at = us_protocol_now();
    }
}

/*
 * 确认号往前走了（snd_una < ack <= snd_nxt），按顺序做 5 件事：
 *   1. Karn 规则采样 RTT → 2. 回收发送队列 → 3. 推进 snd_una 并重启/关闭单连接 RTO 定时器
 *   → 4. 通知拥塞控制涨 cwnd → 5. 若 FIN 刚被确认则推进四次挥手状态。
 */
static void advance_send_una(struct us_socket *s, uint32_t ack) {
    uint64_t now = us_protocol_now();
    const struct us_segment *first = s->tx_head;

    /* 1. 队头未重传过才采 RTT 样本（Karn 规则） */
    if (first && first->rtt_sample_pending)
        us_cc_rtt(s, now - first->first_sent_at);

    /* 2. 释放发送队列已确认前缀 */
    struct us_ack_result acked = us_tcp_buffer_ack(s, ack);

    /* 3. 推进 snd_una，路上还有在途数据则重启 RTO 计时器，全清空则关闭计时器 */
    s->snd_una = ack;
    s->rto_started_at = (s->snd_una != s->snd_nxt) ? now : 0;

    /* 4. 通知拥塞控制模块涨窗口或推进 NewReno 恢复 */
    us_cc_ack(s, ack, acked.payload_bytes);

    /* 5. 若我方 FIN 刚被确认，推进挥手状态 */
    if (acked.fin_acked) {
        if (s->state == US_FIN_WAIT_1)
            set_tcp_state(s, US_FIN_WAIT_2);
        else if (s->state == US_CLOSING)
            set_tcp_state(s, US_TIME_WAIT);
        else if (s->state == US_LAST_ACK)
            set_tcp_state(s, US_CLOSED);
    }
    us_event_notify(s); // 发送队列腾出空间，可能唤醒 EPOLLOUT
}

/* 处理已建立连接的 ACK：按 (wl1, wl2) 判窗口新旧 → 推进 snd_una 或统计重复纯 ACK */
static void acknowledge(struct us_socket *s, const struct tcp_packet_view *in) {
    /* 1. 迟到旧 ACK 直接忽略（外层仍会继续收它携带的新数据） */
    if (us_before(in->ack, s->snd_una))
        return;

    /*
     * 2. 用 (wl1, wl2) 判断这条窗口通知够不够新，防止乱序旧包把大窗口改回 0：
     *    例子：旧包 (seq=100, win=0) 晚于新包 (seq=120, win=65535) 到达，100 < wl1(120) 直接拦下！
     */
    bool same_window = (in->window == s->snd_wnd);
    bool peer_sent_newer_data = us_after(in->seq, s->snd_wl1);
    bool peer_acked_newer_or_same = (in->seq == s->snd_wl1 && !us_before(in->ack, s->snd_wl2));
    bool is_fresh_window_update = peer_sent_newer_data || peer_acked_newer_or_same;
    if (is_fresh_window_update)
        record_peer_window(s, in);

    /* 3. ACK 往前走了：回收数据、更新拥塞窗口 */
    if (in->ack != s->snd_una) {
        advance_send_una(s, in->ack);
        return;
    }

    if (!is_fresh_window_update)
        return;

    /* 4. 窗口变大了（如从 0 打开到 4096）：不是丢包，清零 dupacks 防误触发快速重传 */
    if (!same_window) {
        s->dupacks = 0;
        return;
    }

    /* 5. 合格的重复纯 ACK（无数据、无 FIN、窗口没变、确实有在途数据）：攒够 3 个立刻快速重传 */
    bool is_pure_ack = (in->data_len == 0) && !(in->flags & US_FIN);
    bool has_in_flight_data = (s->snd_nxt != s->snd_una) && s->tx_head && (s->tx_head->len > 0);
    if (is_pure_ack && has_in_flight_data)
        us_cc_duplicate(s);
}

/*
 * 【检查来包序号是否合法：有没有落在当前接收窗口 [rcv_nxt, rcv_nxt + window) 内】
 * 分 3 种情况判断（完全对应 RFC 793 §3.3 接收校验表）：
 *   1. 本端接收缓冲满了（window == 0）：
 *        不能再收新数据，但【必须放行 seq == rcv_nxt 的纯 ACK】——否则我们发出去的数据永远收不到对面的 ACK！
 *   2. 来包是纯 ACK（seg_len == 0，不占序号区间，只是一个点）：
 *        只要点 seq 落在 [rcv_nxt, win_right) 内部就合法。
 *   3. 来包带数据或 FIN（占半开区间 [seq, seq + seg_len)）：
 *        只要这个区间和接收窗口 [rcv_nxt, win_right) 有任意交集就放行（超出部分交给 tcp_buffer 裁剪）。
 */
static bool within_receive_window(const struct us_socket *s, const struct tcp_packet_view *in) {
    unsigned window = us_tcp_receive_window(s);
    unsigned seg_len = in->data_len + ((in->flags & US_FIN) ? 1u : 0u);

    if (window == 0)
        return (seg_len == 0) && (in->seq == s->rcv_nxt);

    uint32_t win_right = s->rcv_nxt + window;
    if (seg_len == 0)
        return !us_before(in->seq, s->rcv_nxt) && us_before(in->seq, win_right);

    /* 两个半开区间 [seq, seq+seg_len) 和 [rcv_nxt, win_right) 有交集 ⇔ 左端点 < 右边界 && 右端点 > 左边界 */
    return us_before(in->seq, win_right) && us_after(in->seq + seg_len, s->rcv_nxt);
}

/*
 * 【已建立及四次挥手中连接的控制面安检门】
 * 适用状态：ESTABLISHED / FIN_WAIT_1 / FIN_WAIT_2 / CLOSE_WAIT / CLOSING / LAST_ACK / TIME_WAIT。
 * 返回值：
 *   - TCP_RX_STOP         : 本包异常或无需继续收正文，调用方立刻返回；
 *   - TCP_RX_DELIVER_DATA : 全部安检通过且已处理 ACK，调用方接着把正文数据和 FIN 交给接收缓冲。
 */
static enum tcp_rx_step receive_connected_control(struct us_socket *s,
                                                  const struct tcp_packet_view *in) {
    /*
     * 第 1 关：为什么已经 ESTABLISHED 了还可能收到带 US_SYN 的包？
     *   典型场景：客户端收到服务端的 SYN+ACK 后立刻进了 ESTABLISHED，但发回的第 3 次 ACK 半路丢了！
     *   服务端还卡在 SYN_RCVD，1 秒后超时重传了一遍 SYN+ACK —— 我们早已在 ESTABLISHED，就会走进这里！
     *   另外按 RFC 5961，即使收到网络上飘来的错乱/伪造 SYN，也不直接杀连接，而是回一个当前 ACK（Challenge ACK）
     *   让真对端同步进度、假包直接作废。
     */
    if (in->flags & US_SYN) {
        us_tcp_ack(s);
        return TCP_RX_STOP;
    }

    /*
     * 第 2 关：序号落在当前接收窗口外面（比如老早收过的重复包，或对端零窗口探测发来的 snd_una-1 旧序号包）。
     *   处理原则：不能收它的数据，但必须回一个 ACK 告诉对面“我现在期望收到 rcv_nxt、窗口多大”。
     *   特别场景（TIME_WAIT 重传 FIN）：
     *     我方已经收过对面的 FIN（rcv_nxt 已经加 1 越过 FIN 了），但我方回的最后一个 ACK 丢了！
     *     对面超时重传旧 FIN，它的 seq 比现在的 rcv_nxt 小 1，所以会落进这个“窗口外”分支——
     *     识别出是重传的旧 FIN 后，刷新 2 秒 TIME_WAIT 倒计时并重回 ACK！
     */
    if (!within_receive_window(s, in)) {
        bool replayed_fin = (s->state == US_TIME_WAIT) && (in->flags & US_FIN) &&
                            (in->seq + in->data_len + 1 == s->rcv_nxt);
        if (replayed_fin)
            s->state_since = us_protocol_now();
        us_tcp_ack(s);
        return TCP_RX_STOP;
    }

    /* 第 3 关：RFC 793 规定，三次握手完成后所有合法包都必须置 ACK 位；没带 ACK 的畸形包静默丢弃 */
    if (!(in->flags & US_ACK))
        return TCP_RX_STOP;

    /* 第 4 关：对面宣称确认了我方还没发出去的未来序号（ack > snd_nxt），说明对端状态错乱，拒收并回 ACK */
    if (us_after(in->ack, s->snd_nxt)) {
        us_tcp_ack(s);
        return TCP_RX_STOP;
    }

    /* 第 5 关：安检全通过！更新对端时间戳基准，处理窗口更新与已发送数据确认，然后放行去收正文数据 */
    remember_peer_timestamp(s, in);
    acknowledge(s, in);
    return TCP_RX_DELIVER_DATA;
}

/* ============================================================================
 * 第三章：正文数据接收、乱序 FIN 与安全 RST
 * ============================================================================
 */

/*
 * 【正式消费对端的 FIN】只有当 rcv_nxt 追平 fin_seq（它前面所有字节全部到齐）时才调用：
 *   1. FIN 逻辑上占 1 个序号，所以 rcv_nxt++（下一轮回的 ACK 就会把 FIN 一起确认掉）；
 *   2. 置 s->eof = true（应用 read() 会先把 rx 里剩余数据读完，读空后再返回 0）；
 *   3. 丢弃 FIN 之后的任何非法乱序段，并按四次挥手状态机切到下一个状态：
 *        - ESTABLISHED（对端先关）──▶ CLOSE_WAIT（等我方应用也 close 发 FIN）
 *        - FIN_WAIT_1（双方同时关）──▶ CLOSING
 *        - FIN_WAIT_2（我方先关完）──▶ TIME_WAIT（等 2 秒收尾）
 */
static void receive_fin(struct us_socket *s) {
    s->rcv_nxt++;
    s->eof = true;
    s->pending_fin = false;
    us_tcp_discard_ooo(s);

    if (s->state == US_ESTABLISHED)
        set_tcp_state(s, US_CLOSE_WAIT);
    else if (s->state == US_FIN_WAIT_1)
        set_tcp_state(s, US_CLOSING);
    else if (s->state == US_FIN_WAIT_2)
        set_tcp_state(s, US_TIME_WAIT);
}

/*
 * 【交付正文载荷并保证 FIN 严格排在所有数据之后】
 * 为什么要分两步记 pending_fin / fin_seq，而不是看到 US_FIN 就立刻报 EOF？
 *   例子：我们在等序号 1000，结果 [1000,1003) 这 3 字节丢了，带 FIN 的尾包 (seq=1003, FIN) 先到了！
 *   如果立刻报 EOF，应用就会少读 3 字节！
 *   正确做法：
 *     1. 先记下 pending_fin=true, fin_seq=1003，但暂不报 EOF；
 *     2. 等重传的 [1000,1003) 到达后，us_tcp_buffer_receive() 把 rcv_nxt 推进到 1003；
 *     3. 紧接着下面判断 s->fin_seq == s->rcv_nxt 终于成立，才调用 receive_fin() 正式报 EOF！
 */
static void receive_stream_data(struct us_socket *s, const struct tcp_packet_view *in) {
    /* 若同包带 SYN（例如 SYN+ACK 顺带载荷），SYN 占第 1 个序号，正文紧跟在 in->seq + 1 后 */
    unsigned syn_seq = (in->flags & US_SYN) ? 1u : 0u;
    uint32_t data_seq = in->seq + syn_seq;

    /* 1. 如果包里带 FIN（且还没记录过），算出它紧跟在数据末尾的序号并暂存 */
    if ((in->flags & US_FIN) && !s->pending_fin && !s->eof) {
        uint32_t fin_seq = data_seq + in->data_len;
        bool fin_at_head = (fin_seq == s->rcv_nxt);
        bool fin_in_window =
            us_after(fin_seq, s->rcv_nxt) &&
            us_before(fin_seq, s->rcv_nxt + us_tcp_receive_window(s));
        if (fin_at_head || fin_in_window) {
            s->fin_seq = fin_seq;
            s->pending_fin = true;
        }
    }

    /* 2. 将正文数据交付接收缓冲层（按序写入 rx 并顺序合并乱序段；乱序段入 ooo 链表） */
    if (in->data_len)
        us_tcp_buffer_receive(s, data_seq, in->data, in->data_len);

    /* 3. 如果 rcv_nxt 刚好追平了待消费的 FIN 位置，立刻消费 FIN 标记 EOF */
    if (s->pending_fin && s->fin_seq == s->rcv_nxt)
        receive_fin(s);

    /* 4. 只要这个包占用了序号（带数据或带 FIN），记账欠对面一个 ACK，由本轮 tick 发出 */
    if (in->data_len || (in->flags & US_FIN))
        us_tcp_ack(s);
}

/*
 * 【无对应连接时回 RST 拒绝（RFC 793 §3.4）】
 * 典型场景：客户端连了一个没在 listen 的端口，或者服务端重启后收到旧连接发来的数据包。
 * 注意两个 RFC 细节：
 *   1. 如果对方发来的本来就是 RST，绝不回复 RST（否则两边互发 RST 会形成死循环风暴）；
 *   2. 怎么填 RST 的 SEQ/ACK 才能让对端认账？
 *        - 来包带 ACK：用它的 ack 当我们 RST 的 seq（发纯 RST，不需要 ACK 位）；
 *        - 来包没带 ACK（比如 SYN 连到了未监听端口）：seq 填 0，发 RST|ACK，且 ack = 来包末尾序号+1。
 */
static void reply_reset(const struct tcp_packet_view *in) {
    if (in->flags & US_RST)
        return;
    struct us_socket reply = {
        .local_ip = us.ip,
        .remote_ip = in->peer_ip,
        .local_port = in->local_port,
        .remote_port = in->peer_port,
    };
    reply.ts.enabled = in->options.timestamps;
    reply.ts.recent = in->options.tsval;
    reply.rcv_nxt = in->seq + in->data_len + tcp_flag_seq_len(in->flags);
    bool received_ack = (in->flags & US_ACK) != 0;
    us_send_tcp(&reply, received_ack ? in->ack : 0, US_RST | (received_ack ? 0 : US_ACK), NULL, 0);
}

/*
 * 【已连接状态收到 RST 的安全校验（RFC 5961 防盲目 RST 断连攻击）】
 * 为什么不能只要看到 US_RST 就直接掐断连接？
 *   因为黑客可以猜一个落在大窗口（1MiB）里的随机序号发伪造 RST，把正常长连接掐断！
 *   按 RFC 5961：
 *     - seq 精确等于我们期待的下一个序号 rcv_nxt：确认是真对端发的，立刻杀连接报 ECONNRESET；
 *     - seq 只是落在窗口内但不精确：先不杀连接，回一个 Challenge ACK！
 *       如果是真对端，它收到我们的 ACK 后会用精确序号再发一次 RST；假攻击包则直接失效。
 */
static void receive_reset(struct us_socket *s, const struct tcp_packet_view *in) {
    if (in->seq == s->rcv_nxt)
        us_tcp_abort(s, ECONNRESET);
    else if (within_receive_window(s, in))
        us_tcp_ack(s);
}

/* ============================================================================
 * 第四章：发包调度、重传（Karn 规则）与零窗口/保活探测
 * ============================================================================
 */

/* 底层统一发包：调 tcp_wire_send 封装首部并提交给网卡；若成功带出 ACK 则销掉 ack_needed */
static int send_tcp_data(struct us_socket *s, uint32_t seq, uint8_t flags, const void *data,
                         size_t len, void *data_reference) {
    if (len > US_TX_BLOCK) {
        errno = EMSGSIZE;
        return -1;
    }
    int result = tcp_wire_send(s, seq, flags, data, (unsigned)len, data_reference);
    if (result == 0 && (flags & US_ACK)) {
        s->ack_needed = false; // 本包已顺路捎带最新 ACK，销账！
        if (s->ts.enabled) {
            s->ts.last_ack_sent = s->rcv_nxt;
            s->ts.ack_sent = true;
        }
    }
    return result;
}

/* 发送不共享 mbuf 载荷的小包（纯 ACK / RST / 零窗口探测 / 保活探测） */
int us_send_tcp(struct us_socket *s, uint32_t seq, uint8_t flags, const void *data, size_t len) {
    return send_tcp_data(s, seq, flags, data, len, NULL);
}

/* 记一笔“欠对端一个累计 ACK”，留到本轮 tick 优先让业务响应捎带，没数据才发纯 ACK */
void us_tcp_ack(struct us_socket *s) { s->ack_needed = true; }

/* 检查连接生命周期是否到期：握手超时(默认30s) / TIME_WAIT(2s) / 孤儿 FIN_WAIT_2(60s) */
static bool expire_connection(struct us_socket *s, uint64_t now) {
    bool is_handshaking = (s->state == US_SYN_SENT || s->state == US_SYN_RCVD);
    if (is_handshaking && now - s->state_since >= us.connect_timeout_ms) {
        us_tcp_abort(s, ETIMEDOUT);
        return true;
    }

    bool time_wait_done = (s->state == US_TIME_WAIT && now - s->state_since >= 2000);
    bool orphan_fin_wait2_done =
        (s->app_closed && s->state == US_FIN_WAIT_2 && now - s->state_since >= 60000);
    if (time_wait_done || orphan_fin_wait2_done) {
        set_tcp_state(s, US_CLOSED);
        return true;
    }
    return false;
}

/* 发包前先确认知道下一跳 MAC；ARP 表里没有就每秒广播一次 ARP 请求，本轮先暂缓发 TCP */
static bool ensure_peer_mac(struct us_socket *s, uint64_t now) {
    uint8_t mac[6];
    if (us_arp_resolve(s->remote_ip, mac))
        return true;
    if (now - s->arp_at >= 1000) {
        us_arp_request(s->remote_ip);
        s->arp_at = now;
    }
    return false;
}

/* 检查并重传最早未确认队头（最多 1 个 MSS）；重传后按 Karn 规则禁止采样 RTT */
static bool retransmit_if_needed(struct us_socket *s, uint64_t now) {
    struct us_segment *first = s->tx_head;
    if (!first || !first->in_flight)
        return true;

    bool requested = first->retransmit_requested;          // 3次重复ACK / 部分ACK / 重复SYN 触发
    bool timed_out = (now - s->rto_started_at >= s->rto_ms); // 单连接 RTO 定时器到期触发
    if (!requested && !timed_out)
        return true;

    if (first->retries >= 11) {
        us_tcp_abort(s, ETIMEDOUT); // 连续重试 11 次仍无回音，判定断网终止连接
        return false;
    }

    /* 队头大块可能只发过前面一部分，重传不能超过已发边界 (snd_nxt - first->seq) 和 1 个 MSS */
    unsigned in_flight_in_block = s->snd_nxt - first->seq;
    unsigned count = us_min(first->len, us_min(s->mss, in_flight_in_block));
    uint8_t flags = first->flags;
    if (count < first->len)
        flags &= ~US_PSH;

    const uint8_t *data = count ? (first->data + first->offset) : NULL;
    if (send_tcp_data(s, first->seq, flags, data, count, first->data_reference) < 0)
        return true; // 网卡暂满：保留重传标记与计时，下一轮再试

    if (!requested)
        us_cc_timeout(s); // 只有真正超时触发 RTO 退避；快速重传已调整过窗口不重复砍
    s->rto_started_at = now;
    first->rtt_sample_pending = false; // Karn 规则：重传后分不清 ACK 回的是哪次发送，禁采 RTT
    first->retransmit_requested = false;
    first->retries++;
    s->retransmissions++;
    us_trace(s, "retransmitted");
    return true;
}

/* 还能新发多少字节 = max(0, min(拥塞窗口 cwnd, 对端窗口 snd_wnd) - 在途字节数) */
static unsigned remaining_send_window(const struct us_socket *s) {
    unsigned effective_window = us_min(s->cwnd, s->snd_wnd);
    unsigned in_flight = s->snd_nxt - s->snd_una;
    return in_flight < effective_window ? effective_window - in_flight : 0;
}

/*
 * 把发送队列里尚未首发（snd_nxt 之后）的数据按窗口尽量发出去：
 *   - 开启 TSO：单次最多给网卡塞 60KB（US_TX_BLOCK）让底层切 MSS；
 *   - 普通路径：每次切 1 个 MSS（1460 或 1448B）。
 */
static void send_queued_segments(struct us_socket *s, uint64_t now) {
    unsigned batch_limit = us_dpdk_offloads().tcp_segmentation ? US_TX_BLOCK : s->mss;

    for (struct us_segment *segment = s->tx_head; segment; segment = segment->next) {
        uint32_t end = us_segment_end(segment);
        while (us_before(s->snd_nxt, end)) {
            unsigned unsent_in_block = end - s->snd_nxt;
            unsigned advance = us_min(unsent_in_block, batch_limit);
            if (!(segment->flags & US_SYN))
                advance = us_min(advance, remaining_send_window(s));
            if (!advance)
                return; // 窗口额度用完了，等对面回 ACK 腾空后再发

            unsigned payload_bytes = segment->len ? advance : 0; // 独立 SYN/FIN 前进 1 号但无载荷
            unsigned sent_offset_in_block = s->snd_nxt - segment->seq;
            uint8_t flags = segment->flags;
            if (advance < unsent_in_block)
                flags &= ~US_PSH;

            /* 指针定位 = 块起始 + 已确认偏移(offset) + 已发未确认偏移(sent_offset_in_block) */
            const uint8_t *data =
                payload_bytes ? (segment->data + segment->offset + sent_offset_in_block) : NULL;
            if (send_tcp_data(s, s->snd_nxt, flags, data, payload_bytes, segment->data_reference) < 0)
                return; // 网卡队列暂满，留着下轮发

            /* 如果发这包之前路上是空的，说明这是首份在途数据，启动连接唯一的 RTO 定时器 */
            if (s->snd_una == s->snd_nxt)
                s->rto_started_at = now;
            if (!segment->in_flight) {
                segment->in_flight = true;
                segment->first_sent_at = now; // 记下首次发出时刻，供收到 ACK 时测 RTT
                segment->rtt_sample_pending = true;
                segment->retransmit_requested = false;
            }
            s->snd_nxt += advance;
        }
    }
}

/* 零窗口探测：发 1 字节旧序号 (snd_una - 1) 逼对面重新汇报最新窗口，防止窗口更新丢包死锁 */
static void probe_zero_window(struct us_socket *s, uint64_t now) {
    if (s->snd_wnd || !s->tx_head || now - s->persist_at < s->rto_ms)
        return;
    uint8_t probe = 0;
    us_send_tcp(s, s->snd_una - 1, US_ACK, &probe, 1);
    s->persist_at = now;
}

/* Keepalive 空闲保活探测：空闲超 keep_idle 秒后每隔 keep_interval 秒用旧序号试探对端存活 */
static void probe_keepalive(struct us_socket *s, uint64_t now) {
    if (!s->keepalive || s->state != US_ESTABLISHED)
        return;
    bool idle_long_enough = (now - s->last_activity >= (uint64_t)s->keep_idle * 1000);
    bool interval_elapsed = (now - s->keepalive_at >= (uint64_t)s->keep_interval * 1000);
    if (!idle_long_enough || !interval_elapsed)
        return;

    if (s->keep_probes++ >= s->keep_count) {
        us_tcp_abort(s, ETIMEDOUT);
        return;
    }
    uint8_t probe = 0;
    us_send_tcp(s, s->snd_una - 1, US_ACK, &probe, 1);
    s->keepalive_at = now;
}

/* ============================================================================
 * 第五章：供上层 socket.c / runtime.c 调用的连接控制接口
 * ============================================================================
 */

/* 客户端发起主动连接：生成随机初始序号 → 进入 SYN_SENT → 排队 SYN 控制块等 tick 发 */
void us_tcp_begin_connect(struct us_socket *s) {
    start_send_sequence(s);
    set_tcp_state(s, US_SYN_SENT);
    if (us_tcp_queue(s, NULL, 0, US_SYN) < 0)
        us_tcp_abort(s, ENOMEM);
}

/*
 * 异常中止连接（收到 RST / 握手超时 / 重传 11 次失败等）：
 *   1. 若还没被 accept 取走，从监听者全连接队列摘除并归还 pending 名额；
 *   2. 丢弃未发完的 TX 和乱序 OOO，但【保留 rx 与 error】供应用读出报错；
 *   3. 切到 US_CLOSED，等应用也 close(fd) 后由 runtime.c 彻底释放内存。
 */
void us_tcp_abort(struct us_socket *s, int error) {
    if (s->listener) {
        struct us_socket *listener = s->listener;
        struct us_socket **link = &listener->accept_head;
        while (*link && *link != s)
            link = &(*link)->accept_next;
        if (*link)
            *link = s->accept_next;
        listener->accept_tail = listener->accept_head;
        while (listener->accept_tail && listener->accept_tail->accept_next)
            listener->accept_tail = listener->accept_tail->accept_next;
        if (listener->pending > 0)
            listener->pending--;
        s->listener = NULL;
        s->accept_next = NULL;
        s->app_closed = true;
        us_event_notify(listener);
    }

    s->error = error;
    s->eof = true;
    us_tcp_discard_tx(s);
    us_tcp_discard_ooo(s);
    s->rto_started_at = 0;
    set_tcp_state(s, US_CLOSED);
}

/* 应用关闭写方向（shutdown(SHUT_WR) 或最后一次 close）：把 FIN 排到数据后并推进关闭状态 */
void us_tcp_request_fin(struct us_socket *s) {
    if (s->fin_requested)
        return;
    s->fin_requested = true;

    if (s->state == US_ESTABLISHED || s->state == US_CLOSE_WAIT) {
        enum us_state next = (s->state == US_CLOSE_WAIT) ? US_LAST_ACK : US_FIN_WAIT_1;
        if (us_tcp_queue(s, NULL, 0, US_FIN | US_ACK) < 0)
            us_tcp_abort(s, ENOMEM);
        else
            set_tcp_state(s, next);
    } else if (s->state != US_CLOSED) {
        us_tcp_abort(s, ECANCELED);
    }
}
