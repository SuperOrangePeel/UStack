#ifndef USTACK_INTERNAL_H
#define USTACK_INTERNAL_H

/*
 * ============================================================================
 * UStack - 协议栈内部数据结构与核心模块接口总览（internal.h）
 * ============================================================================
 * 协议栈 5 层调用关系（全部运行在同一个应用网络线程，无后台线程、无运行时锁）：
 *
 *   [1. 拦截/门卫层] preload.c (LD_PRELOAD 截胡 libc) + owner.c (原子 fd 分类表)
 *          │
 *   [2. 接口/事件层] socket.c (阻塞/EAGAIN/选项)  <──>  readiness.c (混合 epoll)
 *          │                                                   │
 *   [3. 运行时调度]  runtime.c: us_step()  ◄── 每次等待循环推进一轮网络
 *          │             ① 收包(dpdk_io→packet→tcp/udp)
 *          │             ② 定时/发包(tcp_tick/udp_tick)
 *          │             ③ 刷网卡(dpdk_flush)
 *   [4. 协议核心层]  tcp.c / tcp_buffer.c / congestion.c / tcp_wire.c / udp.c / packet.c
 *          │
 *   [5. 网卡设备层]  dpdk_io.c (burst 批量收发、mbuf 共享零拷贝、TSO/校验和卸载)
 *
 * 约定（读任何 .c 文件前先记这 3 条）：
 *   1. IP 地址（ip / local_ip / remote_ip）：始终存【网络字节序】（大端），可直接进报文。
 *   2. 端口、长度、序号（port / len / seq / ack）：结构体内部始终存【主机字节序】，方便加减比较。
 *   3. 缓冲区大小、窗口、cwnd：内部统一按【字节】计；所有时间戳/超时统一按【毫秒】计。
 * ============================================================================
 */

#include "dpdk_io.h" // 第 5 层：DPDK 设备收发与帧所有权契约
#include "owner.h"   // 第 1 层：唯一所属线程校验与无锁 fd 分类
#include "ustack.h"  // 对外公开的 ustack_* 应用 API
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* ------------------------- 核心容量与协议常量 ------------------------- */

#define US_MAX_FD 65536           // 托管 fd 映射表上限（合法 fd 编号 0..65535）
#define US_RX_CAP (1024u * 1024u) // TCP 接收环形缓冲固定 1 MiB（需窗口扩大选项才能通告 >64KB）
#define US_WINDOW_SHIFT 4u        // 本端窗口扩大因子=4（线上 16 位 window 字段左移 4 位还原字节，最大 1MiB）
#define US_TX_CAP (1024u * 1024u) // TCP 发送队列上限 1 MiB（满了则 send 阻塞或返回 EAGAIN）
#define US_MSS 1460u              // 标准以太网最大 TCP 载荷 = MTU(1500) - IP头(20) - TCP基础头(20)
#define US_TX_BLOCK (60u * 1024u) // 单个发送缓存块最大 60 KiB（留出首部空间；大于 MSS，发包时再按 MSS 或 TSO 切）
#define US_UDP_MAX 1472u          // 单条 UDP 最大载荷 = MTU(1500) - IP头(20) - UDP头(8)，本栈不做 IP 分片
#define US_UDP_QUEUE_CAP 256u     // 每个 UDP socket 收/发队列最多攒 256 条完整报文
#define US_MAX_OOO 256u           // TCP 乱序链表最多缓存 256 个片段，防止恶意乱序包打爆内存
#define US_MAX_RTO_MS 60000u      // 重传超时 RTO 指数退避封顶 60 秒
#define US_ARP_SIZE 64            // ARP 缓存表最多存 64 条 (IP -> MAC) 映射

/* TCP 首部控制标志位（与 RFC 793 线上位定义完全一致） */
#define US_FIN 0x01 // 结束发送方向（占用 1 个序号）
#define US_SYN 0x02 // 建立连接握手（占用 1 个序号）
#define US_RST 0x04 // 异常重置连接（不占序号）
#define US_PSH 0x08 // 催促对端尽快交付应用（本栈发应用数据时带上）
#define US_ACK 0x10 // 确认号字段有效

/*
 * 32 位 TCP 序号回绕安全比较（把序号想象成 32 位大时钟）：
 *   例子：a = 4294967290（离 UINT32_MAX 差 6），b = 4（刚绕过 0 走了 4 步）。
 *   虽然数值上 a > b，但实际上 a 在 b 前面 10 步！
 *   无符号减法 (a - b) 借位后，强转有符号 int32_t 刚好是 -10 < 0，所以 us_before(a, b) 为真。
 *   前提：两个序号都在同一个活跃窗口内（真实距离 < 2^31，即半圈）。
 */
static inline bool us_before(uint32_t a, uint32_t b) { return (int32_t)(a - b) < 0; }
static inline bool us_after(uint32_t a, uint32_t b) { return us_before(b, a); }
static inline uint32_t us_min(uint32_t a, uint32_t b) { return a < b ? a : b; }
static inline uint32_t us_max(uint32_t a, uint32_t b) { return a > b ? a : b; }

/* 标准 RFC 793 的 11 种 TCP 状态 */
enum us_state {
    US_CLOSED,      // 初始态或彻底关闭态
    US_LISTEN,      // 服务端监听态（只接新 SYN 创建子 socket，自身不传数据）
    US_SYN_SENT,    // 客户端主动 connect：已排队 SYN，等对面回 SYN+ACK
    US_SYN_RCVD,    // 服务端被动握手：已收到 SYN 并排队 SYN+ACK，等第三次 ACK
    US_ESTABLISHED, // 握手完成，正常全双工收发数据
    US_FIN_WAIT_1,  // 主动关闭第 1 步：我方已排队 FIN，等对面 ACK 我的 FIN
    US_FIN_WAIT_2,  // 主动关闭第 2 步：我的 FIN 已被 ACK，等对面也发 FIN 过来
    US_CLOSE_WAIT,  // 被动关闭第 1 步：收到对面 FIN，但我方应用还没 close（仍可发剩余数据）
    US_LAST_ACK,    // 被动关闭第 2 步：收到对面 FIN 后我方也发了 FIN，等最后那个 ACK
    US_CLOSING,     // 罕见情况：双方几乎同时发 FIN，等双方 FIN 都被 ACK
    US_TIME_WAIT    // 主动关闭收尾：等待 2s 静默期（加速短连接端口回收），防止末次 ACK 丢失后对端重传 FIN
};

/*
 * TCP 发送队列里的一个“数据块”或“控制块”(SYN / FIN)。
 *
 * 为什么不按 MSS(1460) 切成一堆小节点？
 *   因为大块(最大 60KB)既能减少 malloc 次数、方便 TSO 一次发大包，
 *   又能在收到“部分 ACK”时只向右滑动 offset，完全不用 memmove 搬动剩余数据！
 *
 * 内存视图（假设总长 4000 字节，前 800 已确认，接着 1460 在途，剩 1740 待首发）：
 *   data ──▶ [ 已确认废弃(800B) | 已发未确认(1460B) | 尚未首发(1740B) | 空闲容量 ]
 *                               ▲                   ▲
 *                             offset=800          snd_nxt 落在这里
 *                             seq=1800, len=3200
 */
struct us_segment {
    struct us_segment *next; // 发送队列单链表下一块
    uint32_t seq;            // 本块【当前剩余未确认部分】的起始序号
    uint32_t len;            // 本块【当前剩余未确认部分】的 payload 字节数（独立 SYN/FIN 块 len=0）
    uint8_t flags;           // 本块发送时携带的 TCP 标志位（应用数据为 ACK|PSH，控制块为 SYN 或 FIN|ACK）

    bool retransmit_requested; // 标记“请下一轮 tick 立刻重发队头”（3次重复ACK / 部分ACK / 重复SYN 置位）
    bool in_flight;            // true 表示本块开头已经发上网线且在等 ACK（右边界由 socket->snd_nxt 标出）
    bool rtt_sample_pending;   // true 表示本块首字节还没重传过，收到 ACK 时可拿 (now - first_sent_at) 测 RTT（Karn 规则）
    unsigned retries;          // 当前队头连续超时重传次数（>= 11 次判定对端失联，终止连接）
    uint64_t first_sent_at;    // 首次提交给网卡的毫秒时刻（仅用于测 RTT，不用于 RTO 计时）

    uint32_t offset;      // 当前未确认数据相对 data 起点的字节偏移（部分 ACK 时只加 offset，不搬内存）
    uint32_t capacity;    // data 缓冲区总分配容量（字节）
    uint8_t *data;        // 载荷内存（保留到被 TCP ACK 确认后释放）
    void *data_reference; // 可选：DPDK 共享 mbuf 句柄（非 NULL 时发包用 clone+chain 零拷贝；NULL 表示普通 malloc）
};

/* 计算发送块的右边界（不含）：数据块按 len 字节计，独立排队的 SYN/FIN 各占 1 个逻辑序号 */
static inline uint32_t us_segment_end(const struct us_segment *segment) {
    return segment->seq + (segment->len ? segment->len : 1);
}

/* us_tcp_buffer_ack() 的返回值：本次 ACK 确认了多少有效载荷字节，以及是否确认了我方 FIN */
struct us_ack_result {
    unsigned payload_bytes;
    bool fin_acked;
};

/*
 * TCP 乱序接收片段（Out-Of-Order 节点）。
 * 当收到“跳号”的数据（例如正在等 1000，却先收到了 [1500, 2000)）时，先存在这里；
 * 链表按 seq 从小到大严格排序、节点之间保证互不重叠。等缺口 [1000, 1500) 补齐后立刻拼入 rx 环。
 */
struct us_ooo {
    struct us_ooo *next;
    uint32_t seq, len;    // 本片段的起始序号与字节长度
    uint8_t data[US_MSS]; // 保存乱序载荷
};

/* UDP 队列节点：保留每条 UDP 报文的完整边界（允许 0 字节空报文） */
struct us_datagram {
    struct us_datagram *next;
    uint32_t ip;              // 对端 IPv4（网络字节序）
    uint16_t port;            // 对端端口（主机字节序）
    uint32_t len;             // 有效载荷长度（0..US_UDP_MAX）
    uint64_t created_at;      // 入队毫秒时刻（用于 10 秒 ARP 解析超时判断）
    uint8_t data[US_UDP_MAX]; // 原始 UDP 载荷
};

/*
 * ============================================================================
 * 【核心对象】struct us_socket —— 一条 TCP 连接 / 监听者 / UDP socket 的全部状态
 * ============================================================================
 * 谁操作它？全部由唯一的所属线程独占访问（无锁）：
 *   • socket.c    : 消费 rx 环、向 tx 队列写数据、处理阻塞/非阻塞 API
 *   • tcp.c/udp.c : 解析收到的网络包、推进状态机、在 tick 中发包和跑定时器
 *   • readiness.c : 读状态算 EPOLLIN/OUT，维护反向订阅链 event_regs
 *   • runtime.c   : 分配对象、占占位 eventfd、在 app_closed && US_CLOSED 后回收
 */
struct us_socket {
    /* ---------- 1. 对象链表、fd 别名与应用可见状态 ---------- */
    struct us_socket *next;        // 挂在全局 us.sockets 单链表上
    struct us_socket *accept_next; // 挂在监听者的“已完成握手待 accept”队列上
    struct us_socket *listener;    // 还没被 accept 取走时指向监听者；accept 后置 NULL
    struct us_ep_reg *event_regs;  // 反向订阅链：所有正在监听本 socket 的 epoll 注册项
    int fd;                        // 代表本连接的一个有效占位 fd（dup 别名关闭时可能切换成另一个有效别名）
    int refs;                      // 当前打开的 fd 别名引用计数（dup 会 +1，最后一次 close 归零才发 FIN/关闭）
    int type;                      // SOCK_STREAM(TCP) 或 SOCK_DGRAM(UDP)
    int error;                     // 待应用读取的异步错误码（如 ETIMEDOUT/ECONNRESET，读 SO_ERROR 后清零）
    int backlog;                   // 监听 socket 允许的最大未 accept 连接数
    int pending;                   // 监听 socket 当前未 accept 的连接数（含半连接 SYN_RCVD + 全连接）
    bool nonblock;                 // 应用设置的非阻塞标志（无数据/缓冲满时直接返回 EAGAIN）
    bool app_closed;               // 所有应用 fd 都已 close（TCP 可能还要继续完成四次挥手才释放内存）
    bool eof;                      // 收到对端 FIN（或连接终止）：rx 读空后 read() 返回 0
    bool read_shutdown;            // 应用调用了 shutdown(SHUT_RD)，后续新到数据直接丢弃并确认
    bool fin_requested;            // 应用已关闭写方向（shutdown(SHUT_WR) 或 close），禁止继续 send
    bool connected;                // TCP 已完成握手，或 UDP 已通过 connect 绑定默认对端
    bool ack_needed;               // 置 true 表示欠对端一个 ACK（tick 中若没数据捎带，就单独发纯 ACK）
    bool reuseaddr, keepalive;     // SO_REUSEADDR / SO_KEEPALIVE 开关

    /* ---------- 2. 协议状态与四元组 ---------- */
    enum us_state state;           // TCP 11 状态机当前状态（UDP 不用此状态机）
    uint32_t local_ip, remote_ip;  // 本地 / 对端 IPv4（网络字节序）
    uint16_t local_port, remote_port; // 本地 / 对端端口（主机字节序）
    struct us_socket *accept_head, *accept_tail; // 监听者专用：已完成三次握手、等 accept() 取走的 FIFO 队列

    /* ---------- 3. TCP 发送滑动窗口（核心三指针） ----------
     *
     *   已确认可释放  │   在途未确认 (in-flight)   │  应用已 write 但未首发
     * ───────────────┼────────────────────────────┼─────────────────────────
     *                ▲                            ▲                         ▲
     *             snd_una                      snd_nxt                   snd_end
     *
     * 还能新发多少字节 = max(0, min(cwnd, snd_wnd) - (snd_nxt - snd_una))
     */
    uint32_t snd_una; // 最早未确认序号：它之前的字节已收到 ACK 并释放
    uint32_t snd_nxt; // 下一次首发序号：每成功发包就往右移
    uint32_t snd_end; // 应用排队终点：每 write() 入队就往右移
    uint32_t rcv_nxt; // 期望收到对端的下一个连续序号（也是发给对端的累计 ACK 号）

    /* 窗口扩大与防乱序覆盖记录 (wl1/wl2) */
    bool window_scaling; // 双方都在 SYN 里带了 Window Scale 选项才启用
    uint8_t snd_wscale;  // 对端的窗口扩大因子 (0..14)；本端固定为 US_WINDOW_SHIFT(4)
    uint32_t snd_wnd;    // 对端通告的接收窗口（已还原成真实字节数）
    uint32_t snd_wl1;    // 上次更新 snd_wnd 那条报文的 SEQ（用来挡住乱序迟到的旧窗口通知）
    uint32_t snd_wl2;    // 上次更新 snd_wnd 那条报文的 ACK（SEQ 相同时再比 ACK）

    /* RFC 7323 TCP 时间戳选项与 PAWS（防序号回绕后收到远古迷路包） */
    struct {
        bool enabled;           // 双方都在 SYN 里协商成功才开启
        bool ack_sent;          // 是否已发过至少一个带 ACK 的包（开启 last_ack_sent 比较）
        uint32_t offset;        // 每条连接独立的随机时钟偏移（对外隐藏真实开机时间）
        uint32_t recent;        // 对端最近合法报文的 TSval（回包时原样填进 TSecr，并作为 PAWS 基准）
        uint64_t recent_at;     // 更新 recent 时的本地毫秒时间（空闲超 24 天允许基准过期）
        uint32_t last_ack_sent; // 最近一次提交给网卡的 ACK 号（只有 seq <= last_ack_sent 的包才能更新 recent）
    } ts;

    /* ---------- 4. 拥塞控制（NewReno，详见 congestion.c） ---------- */
    uint32_t mss;       // 协商后的单段最大有效载荷（若开启时间戳，已自动扣除 12 字节选项空间）
    uint32_t cwnd;      // 拥塞窗口（字节），初始 2*MSS，与 snd_wnd 取小值限制在途量
    uint32_t ssthresh;  // 慢启动阈值（字节）：cwnd < ssthresh 指数涨，>= 后线性涨
    uint32_t ca_credit; // 拥塞避免字节累加器：累计确认字节满一个 cwnd 时增加 1 个 MSS，避免小包整数截断
    uint32_t dupacks;   // 连续收到的合格重复纯 ACK 计数（攒到 3 个触发快速重传）
    enum { US_RECOVERY_NONE, US_RECOVERY_FAST, US_RECOVERY_RTO } recovery; // 当前是否处于丢包恢复期
    uint32_t recovery_end; // 触发快速重传/超时那一刻的 snd_nxt（NewReno 用它区分“部分 ACK”还是“全恢复”）

    /* ---------- 5. 收发缓冲区（环形 rx + 乱序链表 ooo + 发送块链表 tx） ---------- */
    uint32_t tx_bytes;  // 发送队列里尚未被 ACK 确认的总字节数（含已发在途 + 未首发）
    uint32_t rx_len;    // 接收环形缓冲 rx 中【连续可读】的字节数
    uint32_t rx_head;   // 接收环形缓冲 rx 的读指针下标（0..US_RX_CAP-1）
    uint32_t rx_limit;  // 允许接收的容量上限（默认 1MiB，可被 SO_RCVBUF 调小）
    uint32_t ooo_bytes; // 乱序链表 ooo 当前实际占用的总字节数
    uint32_t ooo_count; // 乱序链表 ooo 当前节点数（上限 US_MAX_OOO）
    uint8_t *rx;        // 1 MiB 环形接收缓冲（仅 TCP 分配；UDP 走下面的 datagram 链表）
    struct us_segment *tx_head, *tx_tail; // TCP 发送块 FIFO 链表
    struct us_ooo *ooo;                   // TCP 乱序接收片段有序链表

    /* 乱序 FIN 处理：如果 FIN 先于它前面的数据到达，先记下位置，等 rcv_nxt 追上它才报 EOF */
    bool pending_fin;
    uint32_t fin_seq;

    /* ---------- 6. RTT / RTO 估算与各类定时器（全部毫秒） ---------- */
    uint32_t srtt_ms;        // 平滑往返时间 SRTT（毫秒）
    uint32_t rttvar_ms;      // RTT 抖动估计 RTTVAR（毫秒）
    uint32_t rto_ms;         // 当前重传超时时间 RTO = srtt + 4*rttvar（不低于 min_rto_ms）
    uint64_t rto_started_at; // 【整条连接共用 1 个重传定时器】起点：首包发出去启动，新 ACK 推进重启，全确认归零
    uint32_t retransmissions;// 累计重传次数（供诊断和 TCP_INFO 查询）
    uint64_t last_activity;  // 最近一次收到有效包的时刻（供 Keepalive 空闲判定）
    uint64_t state_since;    // 进入当前 TCP 状态的时刻（供握手超时 / TIME_WAIT 2s / FIN_WAIT_2 60s）
    uint64_t persist_at;     // 上次零窗口探测时刻
    uint64_t arp_at;         // 上次发送 ARP 请求时刻（每秒最多一次，防 ARP 风暴）
    uint64_t keepalive_at;   // 上次发送 Keepalive 探测时刻
    uint32_t keep_idle;      // Keepalive 空闲触发阈值（秒，默认 7200）
    uint32_t keep_interval;  // Keepalive 探测间隔（秒，默认 75）
    uint32_t keep_count;     // Keepalive 最大无回应探测次数（默认 9）
    uint32_t keep_probes;    // 当前已连续发送且无回应的 Keepalive 探测数
    unsigned recv_timeout_ms;// SO_RCVTIMEO（0 表示无限等待）
    unsigned send_timeout_ms;// SO_SNDTIMEO（0 表示无限等待）

    /* ---------- 7. UDP 专用队列（保留报文边界） ---------- */
    struct us_datagram *udp_rx_head, *udp_rx_tail;
    struct us_datagram *udp_tx_head, *udp_tx_tail;
    unsigned udp_rx_count, udp_tx_count; // 报文条数，上限 US_UDP_QUEUE_CAP
};

/* ARP 邻居缓存项：记录下一跳 IP -> MAC，60 秒过期 */
struct us_arp {
    uint32_t ip;         // 下一跳 IPv4（网络字节序）
    uint8_t mac[6];      // 对应 6 字节单播 MAC
    uint64_t updated_at; // 最近学习/更新的毫秒时刻
};

/*
 * ============================================================================
 * 混合 epoll 数据结构（readiness.c）
 * ============================================================================
 * 一个 us_ep_reg（注册项）同时挂在三条链表上，实现 O(1) 通知和 O(1) 取就绪事件：
 *   1. epoll->regs        : 这个 epoll 监听了哪些 fd？（ADD/MOD/DEL 时查找）
 *   2. socket->event_regs : 哪些 epoll 正在监听这个 socket？（协议层状态一变顺藤摸瓜通知）
 *   3. epoll->ready_head  : 双向 FIFO 就绪队列（epoll_wait 只消费这里，绝不扫全表！）
 */
struct us_ep_reg {
    struct us_ep_reg *next;                   // 链表 1：挂在 epoll->regs 上
    struct us_ep_reg *socket_next;            // 链表 2：挂在 socket->event_regs 反向订阅链上（仅托管 fd）
    struct us_ep_reg *ready_prev, *ready_next;// 链表 3：挂在 epoll->ready_head/tail 双向就绪队列上
    struct us_epoll *epoll;                   // 所属 epoll 实例
    struct us_socket *socket;                 // 托管注册项指向目标 socket（原生 fd 为 NULL）
    int fd;                                   // 注册的 fd 编号（可能是普通文件 fd 或托管 socket 的 dup 别名）
    bool active;                              // 该注册项当前是否有效（DEL 时先标失效，epoll 销毁时统一释放）
    bool managed;                             // true = 本栈托管 socket；false = 内核原生 fd（也注册在真实内核 epoll 里）
    bool queued;                              // 是否已经在就绪队列里（防重复入队）
    uint32_t events;                          // 应用关心的事件掩码（EPOLLIN / EPOLLOUT / EPOLLRDHUP 等）
    epoll_data_t data;                        // 原封不动保存应用传进来的 user data（比如 Redis 的指针/fd）
};

struct us_epoll {
    struct us_epoll *next;     // 全局 epoll 实例链表
    int fd;                    // 对应的真实内核 epoll fd（顺便用来监听那些原生 Linux fd）
    bool managed_first;        // 每次 epoll_wait 翻转一次，托管/原生两类 fd 交替优先，防饥饿
    int managed_count;         // 当前注册了多少个用户态托管 socket（为 0 时无需轮询 DPDK，直接进内核睡）
    int native_count;          // 当前注册了多少个原生内核 fd（为 0 时无需调内核 epoll_wait）
    struct us_ep_reg *regs;    // 注册表链表
    struct us_ep_reg *ready_head, *ready_tail; // 托管 socket 的 FIFO 就绪队列
    unsigned ready_count;      // 就绪队列当前元素个数（epoll_wait 用它做本轮预算，防止 LT 无限循环）
};

/*
 * 进程内唯一全局上下文（定义在 runtime.c），所有内部模块共享。
 * 注意：不是为了藏全局锁，而是整个栈本来就由唯一所属线程独占。
 */
struct us_global {
    /* 生命周期状态（由 runtime.c 维护） */
    int init_error;   // 初始化若失败则记住错误码，避免反复重启 DPDK EAL
    bool initialized; // 配置与 DPDK 设备已启动完成
    bool running;     // 允许 us_step() 推进网络
    bool trace;       // trace=1 时把窗口/拥塞/重传事件打印到 stderr
    bool forked;      // fork 出来的子进程置 true：绝不去动父进程的 DPDK 网卡
    bool stopping;    // 正在退出排空阶段，禁止再初始化

    /* 启动配置快照（从 ustack.conf 读入） */
    uint32_t ip, gateway;                // 本栈 IPv4 和可选网关（网络字节序）
    uint8_t mac[6];                      // 网卡 MAC 地址
    unsigned min_rto_ms;                 // RTO 下限（默认 1000ms）
    unsigned connect_timeout_ms;         // 主动/被动握手总超时（默认 30000ms）

    /* 连接表与 fd 查找表 */
    struct us_socket *sockets;           // 所有尚未回收的连接链表
    struct us_socket *fds[US_MAX_FD];    // O(1) 映射：fd 编号 -> us_socket（dup 别名指向同一对象）

    /* 邻居表、epoll 表与临时端口游标 */
    struct us_arp arp[US_ARP_SIZE];      // 64 项 ARP 表（packet.c 维护）
    struct us_epoll *epolls;             // 所有包装层 epoll 实例链表（readiness.c 维护）
    uint16_t ephemeral;                  // 自动分配临时端口的游标（范围 49152..65535）
};

extern struct us_global us;
extern _Thread_local int us_internal; // 每线程内部递归深度：>0 时 preload 直接走原生 syscall，防自己拦截自己

/* ------------------------- 各模块内部协作接口 ------------------------- */

/* [runtime.c] 栈生命周期、单轮调度、时间与连接分配/回收 */
void us_step(void);                                     // 推进一轮网络（收包 → tick → flush）
int us_wait(unsigned timeout_ms, uint64_t start);       // 阻塞 socket 等待时调它推进一轮并检查超时
uint64_t us_now(void);                                  // 实时单调时钟（毫秒）
uint64_t us_protocol_now(void);                         // 一轮 us_step 内共用时间快照，省掉每包读时钟的开销
void us_trace(const struct us_socket *s, const char *reason);
struct us_socket *us_lookup(int fd);
struct us_socket *us_alloc_socket(int type, bool nonblock);
void us_free_socket(struct us_socket *s);
int us_auto_bind(struct us_socket *s);

/* [readiness.c] 事件就绪计算、反向订阅通知、epoll / poll 实现 */
uint32_t us_ready(const struct us_socket *s);           // 纯只读计算当前 socket 的 EPOLL* 就绪位
void us_event_notify(struct us_socket *s);              // socket 状态变化后调用，O(订阅数) 更新就绪队列
int us_epoll_create(int flags);
void us_epoll_forget(int fd);
void us_epoll_destroy(int epfd);
int us_poll(struct pollfd *fds, nfds_t count, int timeout);

/* [packet.c] L2/L3 拆封包、ARP 学习/查询、ICMP ping、校验和 */
void us_network_input(const uint8_t *frame, size_t len);
void us_network_input_checked(const uint8_t *frame, size_t len, bool l4_verified);
int us_send_tcp_packet(uint32_t dst, const void *header, unsigned header_len, const void *data,
                       unsigned len, unsigned mss, void *data_reference);
int us_send_ipv4(uint32_t dst, uint8_t protocol, const void *payload, size_t len);
bool us_arp_resolve(uint32_t ip, uint8_t mac[6]);
void us_arp_request(uint32_t ip);
void us_arp_learn(uint32_t ip, const uint8_t mac[6]);
uint16_t us_checksum(const void *data, size_t len);
uint16_t us_transport_checksum(uint32_t src, uint32_t dst, uint8_t protocol, const void *data,
                               size_t len);

/* [tcp.c / tcp_buffer.c] TCP 状态机、收发缓冲与乱序重组 */
void us_tcp_input(uint32_t src, const uint8_t *packet, size_t len);
void us_tcp_input_checked(uint32_t src, const uint8_t *packet, size_t len, bool verified);
void us_tcp_tick(struct us_socket *s, uint64_t now);
void us_tcp_cache_invalidate(const struct us_socket *s); // 连接释放时清除 O(1) 查找缓存
int us_tcp_queue(struct us_socket *s, const uint8_t *data, uint32_t len, uint8_t flags);
struct us_ack_result us_tcp_buffer_ack(struct us_socket *s, uint32_t ack);
unsigned us_tcp_buffer_write(struct us_socket *s, const uint8_t *data, unsigned count);
void us_tcp_discard_tx(struct us_socket *s);
void us_tcp_discard_ooo(struct us_socket *s);
unsigned us_tcp_receive_window(const struct us_socket *s);
void us_tcp_buffer_receive(struct us_socket *s, uint32_t seq, const uint8_t *data, unsigned len);
int us_send_tcp(struct us_socket *s, uint32_t seq, uint8_t flags, const void *data, size_t len);
void us_tcp_ack(struct us_socket *s);                   // 记一笔“欠对面一个 ACK”，由 tick 顺路或单独发
void us_tcp_begin_connect(struct us_socket *s);
void us_tcp_abort(struct us_socket *s, int error);
void us_tcp_request_fin(struct us_socket *s);

/* [congestion.c] NewReno 拥塞窗口与 RFC 6298 动态 RTO */
void us_cc_ack(struct us_socket *s, uint32_t ack, uint32_t bytes);
void us_cc_duplicate(struct us_socket *s);
void us_cc_timeout(struct us_socket *s);
void us_cc_rtt(struct us_socket *s, uint64_t measured_ms);

/* [udp.c] UDP 报文收发与静态报文对象池（零 malloc 热路径） */
void us_udp_input(uint32_t src, const uint8_t *packet, size_t len);
void us_udp_input_checked(uint32_t src, const uint8_t *packet, size_t len, bool verified);
void us_udp_tick(struct us_socket *s, uint64_t now);
struct us_datagram *us_datagram_alloc(void);
void us_datagram_free(struct us_datagram *datagram);

/* [socket.c / preload.c] 向量直写（免中间拷贝）与 fd 别名复制辅助 */
struct iovec;
ssize_t ustack_writev(int fd, const struct iovec *iov, int count, int flags);
int us_dup(int oldfd, int newfd, int flags, int operation);

#endif
