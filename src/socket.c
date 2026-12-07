/*
 * ============================================================================
 * UStack - 第 2 层：POSIX Socket 核心语义实现
 * ----------------------------------------------------------------------------
 * 上游谁调我：preload.c（外部应用）或直接链接 libustack.so 的示例程序
 * 下游我调谁：
 *   • runtime.c    ──▶ 分配 socket / 阻塞等待时调 us_wait() 推进网络
 *   • tcp.c / tcp_buffer.c ──▶ 写发送队列、发起握手/关闭、读接收环
 *   • udp.c        ──▶ us_datagram_alloc/free（零 malloc 报文池）
 *   • readiness.c  ──▶ 读写变化后调 us_event_notify() 更新 epoll 就绪态
 *
 * 性能优化设计：
 *   1. ustack_writev() 零中间拷贝直写：将 writev/sendmsg 的 iov[] 直接写入 TCP 发送队列，
 *      消除临时缓冲区的 malloc + 二次 memcpy + free；
 *   2. UDP 收发采用静态报文池 us_datagram_alloc/free，热路径零堆分配；
 *   3. read_tcp_buffer() 采用窗口更新节流策略，避免接收环近空时因小额读取触发冗余纯 ACK。
 * ============================================================================
 */

#include "buffer.h"
#include "internal.h"
#include <sys/uio.h>

/* 校验并解析 IPv4 sockaddr_in，提取网络序 IP 和主机序端口 */
static int parse_socket_address(const struct sockaddr *addr, socklen_t len, uint32_t *ip,
                                uint16_t *port) {
    if (!addr || len < sizeof(struct sockaddr_in)) {
        errno = EINVAL;
        return -1;
    }
    const struct sockaddr_in *in = (const void *)addr;
    if (in->sin_family != AF_INET) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    *ip = in->sin_addr.s_addr;
    *port = ntohs(in->sin_port);
    return 0;
}

/* 把内部 IP/端口写回调用方的 sockaddr_in 缓冲，并按 POSIX 语义把 *len 写成完整结构大小 */
static int copy_socket_address(uint32_t ip, uint16_t port, struct sockaddr *addr, socklen_t *len) {
    if (!addr || !len) {
        errno = EFAULT;
        return -1;
    }
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = ip};
    memcpy(addr, &in, *len < sizeof(in) ? *len : sizeof(in));
    *len = sizeof(in);
    return 0;
}

/* ============================================================================
 * 第一章：创建、绑定、监听、接入与主动连接
 * ============================================================================
 */

/*
 * 创建托管的 IPv4 TCP/UDP socket：
 *   1. 校验协议族与协议号；
 *   2. 首次调用时触发 ustack_init() 启动 DPDK；
 *   3. 分配 us_socket 及占位 eventfd；若应用未传 SOCK_CLOEXEC 则清除内核 CLOEXEC 标记。
 */
int ustack_socket(int domain, int type, int protocol) {
    int base = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (domain != AF_INET || (base != SOCK_STREAM && base != SOCK_DGRAM)) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    if (protocol && protocol != (base == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP)) {
        errno = EPROTONOSUPPORT;
        return -1;
    }
    if (ustack_init() < 0)
        return -1;

    struct us_socket *s = us_alloc_socket(base, type & SOCK_NONBLOCK);
    int fd = s ? s->fd : -1;
    if (s && !(type & SOCK_CLOEXEC))
        syscall(SYS_fcntl, fd, F_SETFD, 0);
    return fd;
}

/*
 * 绑定本地 IP 和端口（端口为 0 时由 us_auto_bind 自动挑临时端口）：
 *   - 只允许绑 INADDR_ANY(0) 或配置文件里的本栈 IP；
 *   - 端口冲突检查支持 SO_REUSEADDR：UDP 双方设 reuseaddr 可共享端口；TCP 允许新 listener 与旧的已连接子连接共存。
 */
int ustack_bind(int fd, const struct sockaddr *addr, socklen_t len) {
    uint32_t ip;
    uint16_t port;
    if (parse_socket_address(addr, len, &ip, &port) < 0)
        return -1;

    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    if (ip && ip != us.ip) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    if (s->local_port || s->state != US_CLOSED) {
        errno = EINVAL;
        return -1;
    }

    for (struct us_socket *p = us.sockets; p; p = p->next) {
        if (!port || p == s || p->type != s->type || p->local_port != port)
            continue;
        bool shared = s->reuseaddr && p->reuseaddr &&
                      (s->type == SOCK_DGRAM || (p->connected && p->state != US_LISTEN));
        if ((p->app_closed && s->reuseaddr) || shared)
            continue;
        errno = EADDRINUSE;
        return -1;
    }
    s->local_ip = us.ip;
    s->local_port = port;
    return us_auto_bind(s);
}

/* 把未连接过的 TCP socket 切换为 LISTEN 监听态，并限制 backlog 在 1..4096 */
int ustack_listen(int fd, int backlog) {
    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    if (s->type != SOCK_STREAM) {
        errno = EOPNOTSUPP;
        return -1;
    }
    if (s->eof || s->connected || (s->state != US_CLOSED && s->state != US_LISTEN)) {
        errno = EINVAL;
        return -1;
    }
    if (us_auto_bind(s) < 0)
        return -1;
    s->backlog = backlog > 0 ? (int)us_min((unsigned)backlog, 4096) : 1;
    s->state = US_LISTEN;
    us_event_notify(s);
    return 0;
}

/*
 * 从监听者的全连接队列 accept_head 取出一条已完成三次握手的子连接：
 *   - 队列空：非阻塞直接返回 EAGAIN；阻塞则循环调 us_wait() 推进网络直到有新连接完成握手；
 *   - 取出后归还 pending 计数、清空 listener 归属，并按 flags 设置子连接的 NONBLOCK / CLOEXEC。
 */
int ustack_accept(int fd, struct sockaddr *addr, socklen_t *len, int flags) {
    if ((flags & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) || (addr && !len)) {
        errno = EINVAL;
        return -1;
    }
    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    if (s->state != US_LISTEN) {
        errno = EINVAL;
        return -1;
    }

    while (!s->accept_head) {
        if (s->app_closed) {
            errno = EBADF;
            return -1;
        }
        if (s->nonblock) {
            errno = EAGAIN;
            return -1;
        }
        if (us_wait(0, 0) < 0)
            return -1;
    }

    struct us_socket *child = s->accept_head;
    s->accept_head = child->accept_next;
    if (!s->accept_head)
        s->accept_tail = NULL;
    us_event_notify(s); // 全连接队列可能刚变空，通知 epoll 撤掉监听者的 EPOLLIN
    s->pending--;
    child->listener = NULL;
    child->accept_next = NULL;
    child->nonblock = (flags & SOCK_NONBLOCK) != 0;
    if (!(flags & SOCK_CLOEXEC))
        syscall(SYS_fcntl, child->fd, F_SETFD, 0);
    if (addr)
        copy_socket_address(child->remote_ip, child->remote_port, addr, len);
    return child->fd;
}

/*
 * 主动连接对端：
 *   - UDP：AF_UNSPEC 解除默认对端；IPv4 只记录默认 remote_ip/port 并置 connected=true，不发握手包；
 *   - TCP：查重防止建立重复四元组 → 调 us_tcp_begin_connect() 排队 SYN：
 *            非阻塞立刻返回 -1 (EINPROGRESS)，应用通过 epoll 等 EPOLLOUT 后查 SO_ERROR；
 *            阻塞则循环 us_wait() 直到握手成功进 ESTABLISHED 或报错失败。
 */
int ustack_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    uint32_t ip;
    uint16_t port;
    if (addr && addr->sa_family == AF_UNSPEC) {
        struct us_socket *s = us_lookup(fd);
        if (s && s->type == SOCK_DGRAM) {
            s->connected = false;
            return 0;
        }
        if (s)
            errno = EAFNOSUPPORT;
        return -1;
    }
    if (parse_socket_address(addr, len, &ip, &port) < 0)
        return -1;
    if (!ip || !port) {
        errno = EINVAL;
        return -1;
    }

    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    if (s->connected) {
        errno = EISCONN;
        return -1;
    }
    if (s->state == US_SYN_SENT) {
        errno = EALREADY;
        return -1;
    }
    if (s->state != US_CLOSED) {
        errno = EINVAL;
        return -1;
    }
    if (us_auto_bind(s) < 0)
        return -1;

    /* TCP 禁止建立四元组完全相同的两条活跃连接，否则收包无法区分 */
    if (s->type == SOCK_STREAM) {
        for (struct us_socket *p = us.sockets; p; p = p->next) {
            if (p != s && p->type == SOCK_STREAM && p->state != US_CLOSED &&
                p->state != US_LISTEN && p->local_port == s->local_port && p->remote_ip == ip &&
                p->remote_port == port) {
                errno = EADDRNOTAVAIL;
                return -1;
            }
        }
    }

    s->remote_ip = ip;
    s->remote_port = port;
    s->error = 0;
    us_event_notify(s);

    if (s->type == SOCK_DGRAM) {
        s->connected = true;
        return 0;
    }

    us_tcp_begin_connect(s);
    if (s->nonblock) {
        errno = EINPROGRESS;
        return -1;
    }
    while (s->state == US_SYN_SENT && !s->app_closed) {
        if (us_wait(0, 0) < 0)
            return -1;
    }
    if (s->app_closed) {
        errno = EBADF;
        return -1;
    }
    if (s->error) {
        errno = s->error;
        return -1;
    }
    if (s->state == US_ESTABLISHED)
        return 0;
    errno = ECONNABORTED;
    return -1;
}

/* ============================================================================
 * 第二章：发送路径（UDP 静态报文池 + TCP 普通写 + TCP writev 零中间拷贝直写）
 * ============================================================================
 */

/* 把一整条 UDP 报文（允许 0 字节空报文）放入发送链表 udp_tx_head，等下轮 us_udp_tick 发出 */
static ssize_t send_udp(struct us_socket *s, const void *data, size_t len, int flags, uint32_t ip,
                        uint16_t port) {
    if (len > US_UDP_MAX) {
        errno = EMSGSIZE;
        return -1;
    }
    if (!ip || !port) {
        errno = EINVAL;
        return -1;
    }
    if (us_auto_bind(s) < 0)
        return -1;

    /* 发送队列满 256 条时：非阻塞报 EAGAIN，阻塞循环推网络等腾出空位 */
    uint64_t started_at = us_now();
    while (s->udp_tx_count >= US_UDP_QUEUE_CAP && !s->app_closed) {
        if (s->nonblock || (flags & MSG_DONTWAIT)) {
            errno = EAGAIN;
            return -1;
        }
        if (us_wait(s->send_timeout_ms, started_at) < 0)
            return -1;
    }
    if (s->app_closed) {
        errno = EBADF;
        return -1;
    }

    /* 从零 malloc 静态报文池取一个节点，拷贝整条载荷并尾插进发送队列 */
    struct us_datagram *datagram = us_datagram_alloc();
    if (!datagram) {
        errno = ENOMEM;
        return -1;
    }
    datagram->next = NULL;
    datagram->ip = ip;
    datagram->port = port;
    datagram->len = (unsigned)len;
    datagram->created_at = us_now();
    if (len)
        memcpy(datagram->data, data, len);

    if (s->udp_tx_tail)
        s->udp_tx_tail->next = datagram;
    else
        s->udp_tx_head = datagram;
    s->udp_tx_tail = datagram;
    s->udp_tx_count++;
    us_event_notify(s);
    return (ssize_t)len;
}

/*
 * 校验 TCP 连接处于可写态（ESTABLISHED 或 CLOSE_WAIT 且未请求 FIN），
 * 并在发送队列满 1MiB 时按非阻塞/阻塞规则等待腾出空间。
 */
static int wait_tcp_tx_space(struct us_socket *s, int flags) {
    if (s->error) {
        errno = s->error;
        return -1;
    }
    if (s->fin_requested || (s->state != US_ESTABLISHED && s->state != US_CLOSE_WAIT)) {
        errno = EPIPE;
        return -1;
    }

    uint64_t started_at = us_now();
    while (s->tx_bytes >= US_TX_CAP) {
        if (s->app_closed) {
            errno = EBADF;
            return -1;
        }
        if (s->error || s->fin_requested) {
            errno = s->error ? s->error : EPIPE;
            return -1;
        }
        if (s->nonblock || (flags & MSG_DONTWAIT)) {
            errno = EAGAIN;
            return -1;
        }
        if (us_wait(s->send_timeout_ms, started_at) < 0)
            return -1;
    }
    return 0;
}

/* TCP 单段发送：等发送队列有空 → 写入最多 available 字节（允许短写）→ 大写入满 256KiB 顺手推一轮网络 */
static ssize_t send_tcp(struct us_socket *s, const void *data, size_t len, int flags) {
    if (wait_tcp_tx_space(s, flags) < 0)
        return -1;
    if (!len)
        return 0;

    unsigned available = US_TX_CAP - s->tx_bytes;
    unsigned count = len < available ? (unsigned)len : available;
    unsigned queued = us_tcp_buffer_write(s, data, count);
    if (!queued)
        return -1;

    /* 连续大写入攒够 256 KiB 时顺手推一轮 us_step()，减少大流攒太满导致的抖动 */
    if (s->snd_end - s->snd_nxt >= 256u * 1024u)
        us_step();
    return queued;
}

/*
 * TCP 向量直写（适用于 writev / sendmsg 批量发送）：
 * 逐段将 iov[i] 直接写入 us_tcp_buffer_write()，避免中间缓冲区的 malloc + memcpy + free。
 * 非 TCP socket 返回 -2，由 preload.c 走 UDP 整包收集路径。
 */
ssize_t ustack_writev(int fd, const struct iovec *iov, int count, int flags) {
    if (count < 0 || count > IOV_MAX || (!iov && count)) {
        errno = EINVAL;
        return -1;
    }
    size_t total = 0;
    for (int i = 0; i < count; i++) {
        if (!iov[i].iov_base && iov[i].iov_len) {
            errno = EFAULT;
            return -1;
        }
        if (iov[i].iov_len > SSIZE_MAX - total) {
            errno = EINVAL;
            return -1;
        }
        total += iov[i].iov_len;
    }

    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    if (s->type != SOCK_STREAM)
        return -2; // UDP 必须拼成一整条报文，交回 preload.c 走通用路径

    if (wait_tcp_tx_space(s, flags) < 0)
        return -1;
    if (!total)
        return 0;

    /* 按剩余发送队列容量，逐个 iov 直接写入 TCP 发送块，自动尾块合包 */
    unsigned available = US_TX_CAP - s->tx_bytes;
    unsigned total_queued = 0;
    for (int i = 0; i < count && available > 0; i++) {
        if (!iov[i].iov_len)
            continue;
        unsigned chunk = iov[i].iov_len < available ? (unsigned)iov[i].iov_len : available;
        unsigned queued = us_tcp_buffer_write(s, iov[i].iov_base, chunk);
        total_queued += queued;
        available -= queued;
        if (queued < chunk)
            break;
    }
    if (!total_queued)
        return -1;

    if (s->snd_end - s->snd_nxt >= 256u * 1024u)
        us_step();
    return (ssize_t)total_queued;
}

/* send/sendto/write 统一入口：先集中校验参数与目标地址，再按 TCP/UDP 分流 */
ssize_t ustack_sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *addr,
                      socklen_t addrlen) {
    if (!data && len) {
        errno = EFAULT;
        return -1;
    }
    if (flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE)) {
        errno = EOPNOTSUPP;
        return -1;
    }
    uint32_t ip = 0;
    uint16_t port = 0;
    if (addr && parse_socket_address(addr, addrlen, &ip, &port) < 0)
        return -1;

    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    if (s->type == SOCK_STREAM) {
        if (addr) {
            errno = EISCONN;
            return -1;
        }
        return send_tcp(s, data, len, flags);
    }

    /* 保持错误优先级：超长 UDP 报文在检查默认对端之前直接拒绝 */
    if (len > US_UDP_MAX) {
        errno = EMSGSIZE;
        return -1;
    }
    if (!addr) {
        if (!s->connected) {
            errno = EDESTADDRREQ;
            return -1;
        }
        ip = s->remote_ip;
        port = s->remote_port;
    }
    return send_udp(s, data, len, flags, ip, port);
}

/* 不带目标地址的发送入口，复用 ustack_sendto */
ssize_t ustack_send(int fd, const void *data, size_t len, int flags) {
    return ustack_sendto(fd, data, len, flags, NULL, 0);
}

/* ============================================================================
 * 第三章：接收路径（UDP 报文出队 + TCP 环形缓冲读取与 EOF/错误优先级）
 * ============================================================================
 */

/* 读取队头一整条 UDP 报文：支持 MSG_PEEK（偷看不出队）和 MSG_TRUNC（返回截断前原始长度） */
static ssize_t recv_udp(struct us_socket *s, void *data, size_t len, int flags,
                        struct sockaddr *addr, socklen_t *addrlen) {
    uint64_t started_at = us_now();
    while (!s->udp_rx_head) {
        if (s->app_closed) {
            errno = EBADF;
            return -1;
        }
        if (s->error) {
            errno = s->error;
            s->error = 0;
            us_event_notify(s);
            return -1;
        }
        if (s->nonblock || (flags & MSG_DONTWAIT)) {
            errno = EAGAIN;
            return -1;
        }
        if (us_wait(s->recv_timeout_ms, started_at) < 0)
            return -1;
    }

    struct us_datagram *datagram = s->udp_rx_head;
    size_t copied = len < datagram->len ? len : datagram->len;
    if (copied)
        memcpy(data, datagram->data, copied);
    if (addr)
        copy_socket_address(datagram->ip, datagram->port, addr, addrlen);
    ssize_t result = (flags & MSG_TRUNC) ? datagram->len : (ssize_t)copied;

    if (!(flags & MSG_PEEK)) {
        s->udp_rx_head = datagram->next;
        if (!datagram->next)
            s->udp_rx_tail = NULL;
        s->udp_rx_count--;
        us_event_notify(s);
        us_datagram_free(datagram); // 归还静态对象池，0 次 free()
    }
    return result;
}

/* 从 TCP 环形缓冲 rx 读出最多 len 字节；非 PEEK 时推进读指针并按节流策略通知对端新窗口 */
static size_t read_tcp_buffer(struct us_socket *s, void *data, size_t len, bool peek) {
    unsigned old_window = us_tcp_receive_window(s);
    size_t copied = len < s->rx_len ? len : s->rx_len;
    us_ring_read(data, s->rx, US_RX_CAP, s->rx_head, copied);
    if (!peek) {
        s->rx_head = (s->rx_head + copied) % US_RX_CAP;
        s->rx_len -= copied;
        us_event_notify(s);
        /*
         * 只有“零窗口重新打开”、“接收环之前已用过半”或“单次腾出 >= 2*MSS”时才主动发窗口更新 ACK，
         * 避免缓冲几乎为空时因为零碎小 read() 滥发多余的纯 ACK 包（类似 RFC 1122 窗口更新节流）。
         */
        if (old_window == 0 || old_window < s->rx_limit / 2 || copied >= 2u * s->mss)
            us_tcp_ack(s);
    }
    return copied;
}

/*
 * TCP 读取严格优先级（与 Linux 内核行为完全一致）：
 *   1. rx 里还有数据 → 先交数据（哪怕对面已发 FIN 或 RST，缓冲里的旧字节也不能丢！）；
 *   2. rx 读空且有 error → 已读过字节则返回字节数，没读过返回 -1 报错误；
 *   3. rx 读空且已 EOF/读关闭 → 返回已读字节数（若为 0 则正好代表标准 EOF）；
 *   4. 暂时没数据 → 非阻塞报 EAGAIN，阻塞调 us_wait() 推进网络后重查（MSG_WAITALL 会循环凑满 len）。
 */
static ssize_t recv_tcp(struct us_socket *s, void *data, size_t len, int flags,
                        struct sockaddr *addr, socklen_t *addrlen) {
    if (!s->connected && !s->error) {
        errno = ENOTCONN;
        return -1;
    }
    if (!len)
        return 0;

    bool peek = (flags & MSG_PEEK) != 0;
    bool nonblocking = s->nonblock || (flags & MSG_DONTWAIT);
    bool wait_all = (flags & MSG_WAITALL) && !peek && !nonblocking;
    uint64_t started_at = us_now();
    size_t copied = 0;

    for (;;) {
        if (s->rx_len) {
            copied += read_tcp_buffer(s, (uint8_t *)data + copied, len - copied, peek);
            if (!wait_all || copied == len)
                break;
            continue;
        }
        if (s->error) {
            errno = s->error;
            return copied ? (ssize_t)copied : -1;
        }
        if (s->eof || s->read_shutdown) {
            if (addr)
                copy_socket_address(s->remote_ip, s->remote_port, addr, addrlen);
            return (ssize_t)copied;
        }
        if (s->app_closed) {
            errno = EBADF;
            return copied ? (ssize_t)copied : -1;
        }
        if (nonblocking) {
            errno = EAGAIN;
            return copied ? (ssize_t)copied : -1;
        }
        if (us_wait(s->recv_timeout_ms, started_at) < 0)
            return copied ? (ssize_t)copied : -1;
    }

    if (addr)
        copy_socket_address(s->remote_ip, s->remote_port, addr, addrlen);
    return (ssize_t)copied;
}

/* recv/recvfrom/read 统一入口：校验参数后分流到 recv_udp 或 recv_tcp */
ssize_t ustack_recvfrom(int fd, void *data, size_t len, int flags, struct sockaddr *addr,
                        socklen_t *addrlen) {
    if ((!data && len) || (addr && !addrlen)) {
        errno = EFAULT;
        return -1;
    }
    if (flags & ~(MSG_DONTWAIT | MSG_PEEK | MSG_TRUNC | MSG_WAITALL)) {
        errno = EOPNOTSUPP;
        return -1;
    }
    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    if (s->type == SOCK_DGRAM)
        return recv_udp(s, data, len, flags, addr, addrlen);
    return recv_tcp(s, data, len, flags, addr, addrlen);
}

/* 不需要输出对端地址的接收入口，复用 ustack_recvfrom */
ssize_t ustack_recv(int fd, void *data, size_t len, int flags) {
    return ustack_recvfrom(fd, data, len, flags, NULL, NULL);
}

/* ============================================================================
 * 第四章：半关闭、关闭（含 dup 引用计数）与地址/标志查询
 * ============================================================================
 */

/* 半关闭：SHUT_RD 丢弃并停收读方向；SHUT_WR 排队 TCP FIN 关闭写方向；SHUT_RDWR 两者全做 */
int ustack_shutdown(int fd, int how) {
    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    if (how < SHUT_RD || how > SHUT_RDWR) {
        errno = EINVAL;
        return -1;
    }
    if (!s->connected) {
        errno = ENOTCONN;
        return -1;
    }
    if (how != SHUT_WR) {
        s->read_shutdown = true;
        s->rx_len = 0;
        us_event_notify(s);
    }
    if (how != SHUT_RD && s->type == SOCK_STREAM)
        us_tcp_request_fin(s);
    return 0;
}

/*
 * 关闭一个托管 fd（支持 dup 产生的多别名引用计数）：
 *   1. 从 epoll 自动注销这个 fd、撤销映射表并关掉内核占位 eventfd；
 *   2. 如果还有其他 dup 别名活着（--s->refs > 0），仅更新代表 fd，连接保持打开；
 *   3. 最后一个引用归零时：监听者中止所有未 accept 子连接；TCP 排队 FIN 启动四次挥手，
 *      socket 内存本身留给 runtime.c 等状态最终进 US_CLOSED 时再释放！
 */
int ustack_close(int fd) {
    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    us_epoll_forget(fd);
    us.fds[fd] = NULL;
    us_fd_unmark(fd, US_FD_SOCKET);
    int result = (int)syscall(SYS_close, fd);

    if (--s->refs) {
        /* 还有其他 dup 别名活着：如果删的正好是代表 fd，改选另一个活着的别名 */
        if (s->fd == fd) {
            for (int i = 0; i < US_MAX_FD; i++) {
                if (us.fds[i] == s) {
                    s->fd = i;
                    break;
                }
            }
        }
    } else {
        /* 最后一个应用 fd 已关闭：标记 app_closed 并触发协议层收尾 */
        s->fd = -1;
        s->app_closed = true;
        s->read_shutdown = true;
        s->rx_len = 0;
        if (s->state == US_LISTEN) {
            for (struct us_socket *p = us.sockets; p; p = p->next) {
                if (p->listener == s) {
                    p->listener = NULL;
                    p->app_closed = true;
                    us_tcp_abort(p, ECANCELED);
                }
            }
            s->state = US_CLOSED;
        } else if (s->type == SOCK_STREAM) {
            us_tcp_request_fin(s);
        } else {
            s->state = US_CLOSED;
        }
    }
    return result;
}

/* 修改本栈用户态非阻塞开关（供 fcntl(F_SETFL) / ioctl(FIONBIO) 调用；占位 eventfd 本身永远非阻塞） */
int ustack_set_nonblock(int fd, int enabled) {
    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    s->nonblock = (enabled != 0);
    return 0;
}

/* 返回应用视角的 O_RDWR | O_NONBLOCK 标志（供 fcntl(F_GETFL) 调用） */
int ustack_get_flags(int fd) {
    struct us_socket *s = us_lookup(fd);
    return s ? (O_RDWR | (s->nonblock ? O_NONBLOCK : 0)) : -1;
}

/* 辅助函数：peer=false 取本地地址，peer=true 取已连接对端地址 */
static int get_name(int fd, struct sockaddr *addr, socklen_t *len, bool peer) {
    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    if (peer && !s->connected) {
        errno = ENOTCONN;
        return -1;
    }
    return copy_socket_address(peer ? s->remote_ip : s->local_ip,
                               peer ? s->remote_port : s->local_port, addr, len);
}

/* 获取托管 socket 绑定的本地 IPv4 与端口 */
int ustack_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    return get_name(fd, addr, len, false);
}

/* 获取托管 socket 已连接的对端 IPv4 与端口 */
int ustack_getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    return get_name(fd, addr, len, true);
}
