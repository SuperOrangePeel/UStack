/*
 * ============================================================================
 * UStack - 第 3 层：单线程运行时核心（生命周期 + us_step 调度 + socket 分配）
 * ----------------------------------------------------------------------------
 * 上游调用方：
 *   • readiness.c (epoll_wait/poll) / socket.c (阻塞读写) ──▶ us_step() / us_wait()
 *   • socket.c (ustack_socket)                            ──▶ ustack_init() / us_alloc_socket()
 * 下游依赖：
 *   • config.c  ──▶ 解析 ustack.conf 配置
 *   • dpdk_io.c ──▶ 网卡初始化、批量收发与释放
 *   • tcp.c / udp.c ──▶ 每轮对活跃连接执行 us_tcp_tick() / us_udp_tick()
 *
 * 核心设计：
 *   1. us_step() —— 单线程驱动模型，在 epoll_wait / 阻塞 I/O 中执行一轮完整收发与定时：
 *        收包(us_dpdk_receive) → 逐连接发包/定时(tick) + 回收已关闭连接 → 刷网卡(us_dpdk_flush)
 *   2. us_alloc_socket() —— 使用真实内核 eventfd 占位分配 fd 编号，避免与原生文件/管道 fd 冲突
 *   3. fork_child() —— 通过 pthread_atfork 在子进程中停用继承的 DPDK 状态，避免与父进程争抢队列
 * ============================================================================
 */

#include "config.h"
#include "internal.h"
#include <stdio.h>

struct us_global us = {.ephemeral = 49152};
_Thread_local int us_internal; // 递归深度：>0 表示正在跑协议栈/DPDK 内部代码，preload 直接走原生 syscall
static uint64_t step_time;     // 一轮 us_step 内共用的毫秒时间戳缓存（省掉每个包都系统调用读时钟）
static bool init_attempted;    // 只尝试初始化一次 EAL，失败后不再反复启动

/* 实时读取单调时钟（毫秒），供外部等待超时、RTT 采样、ARP 老化使用 */
uint64_t us_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* 协议内部取时间：在 us_step 轮次内直接读缓存 step_time；轮次外退回实时 us_now() */
uint64_t us_protocol_now(void) { return step_time ? step_time : us_now(); }

/* 当 ustack.conf 中 trace=1 时，打印一条连接的窗口、在途量、RTO、重传计数，便于丢包实验观察 */
void us_trace(const struct us_socket *s, const char *reason) {
    if (!us.trace)
        return;
    char buf[400];
    int n =
        snprintf(buf, sizeof(buf),
                 "[ustack] %s fd=%d state=%d cwnd=%u ssthresh=%u rwnd=%u "
                 "flight=%u una=%u nxt=%u rto=%u retx=%u\n",
                 reason, s->fd, s->state, s->cwnd, s->ssthresh, s->snd_wnd, s->snd_nxt - s->snd_una,
                 s->snd_una, s->snd_nxt, s->rto_ms, s->retransmissions);
    syscall(SYS_write, STDERR_FILENO, buf, (size_t)n);
}

/*
 * ============================================================================
 * 【协议栈心脏】us_step() —— 推进一整轮网络（只跑一轮就返回，外层循环决定是否继续）
 * ============================================================================
 */
void us_step(void) {
    if (!us.running || us.forked)
        return;
    us_internal++;

    /* 第 1 步：先收包！新收到的 ACK 会立刻扩大窗口、释放发送队列，让第 2 步马上多发新数据 */
    step_time = us_now();
    us_dpdk_receive();

    /* 收包过程中可能刚刚刷新了某条连接的 rto_started_at，所以必须重新拍一张最新时间快照，防止无符号相减倒退 */
    uint64_t now = us_now();
    step_time = now;

    /* 第 2 步：遍历所有活跃连接，消化应用排入的数据、跑重传/超时/保活定时器，并顺手清理已彻底关闭的连接 */
    for (struct us_socket *s = us.sockets, *next; s; s = next) {
        next = s->next; // 先保存 next，因为下面 us_free_socket 可能会释放当前节点 s
        if (s->type == SOCK_STREAM)
            us_tcp_tick(s, now);
        else
            us_udp_tick(s, now);

        /* 只有“应用已 close 所有 fd”且“TCP 四次挥手也已走完进 CLOSED”，才真正释放内存 */
        if (s->app_closed && s->state == US_CLOSED)
            us_free_socket(s);
    }

    /* 第 3 步：把本轮攒在 tx_pending[] 里的 ACK 和数据包批量刷给网卡 */
    us_dpdk_flush();
    step_time = 0;
    us_internal--;
}

/*
 * fork() 子进程回调（如 Redis BGSAVE 落盘）：
 * 子进程绝不能碰父进程的 DPDK 网卡，直接置 forked=true、running=false；子进程普通文件 I/O 照常走内核。
 */
static void fork_child(void) {
    us.forked = true;
    us.running = false;
    us.init_error = ENOTSUP;
}

/* 一次性初始化：读配置 → 启动 DPDK 网卡 → 写全局参数并随机化临时端口起点 → 注册 fork/atexit 清理 */
static void initialize(void) {
    us_internal++;

    /* 1. 加载配置（路径在动态库加载时已锁定，不受 Redis 后续 chdir 影响） */
    struct us_config config;
    const char *path = us_config_default_path();
    if (!path || us_config_load(path, &config) < 0) {
        us.init_error = errno ? errno : EINVAL;
        goto done;
    }

    /* 2. 启动 DPDK 虚拟设备，拿到网卡 MAC */
    uint8_t mac[6];
    if (us_dpdk_start(config.iface, config.cpus, config.backend, config.offload, mac) < 0) {
        us.init_error = errno ? errno : EIO;
        goto done;
    }

    /* 3. 保存全局配置，并随机化客户端临时端口起点（避免进程重启后立刻撞上对端残留的旧四元组 TIME_WAIT） */
    us.ip = config.ip;
    us.gateway = config.gateway;
    us.trace = config.trace;
    us.min_rto_ms = config.min_rto_ms;
    us.connect_timeout_ms = config.connect_timeout_ms;
    memcpy(us.mac, mac, sizeof(us.mac));

    uint16_t port_seed;
    if (syscall(SYS_getrandom, &port_seed, sizeof(port_seed), 0) != sizeof(port_seed))
        port_seed = (uint16_t)(us_now() ^ (uint64_t)getpid());
    us.ephemeral = (uint16_t)(49152u + port_seed % 16384u);

    us.initialized = true;
    us.running = true;
    pthread_atfork(NULL, NULL, fork_child);
    atexit(ustack_stop);

    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &us.ip, ip, sizeof(ip));
    char msg[160];
    int n = snprintf(msg, sizeof(msg),
                     "[ustack] config=ustack.conf, userspace IPv4 %s, backend=%s iface=%s\n", ip,
                     config.backend == US_BACKEND_VIRTIO       ? "virtio_user"
                     : config.backend == US_BACKEND_AF_XDP     ? "af_xdp"
                     : config.backend == US_BACKEND_PACKET_GSO ? "packet_gso"
                                                               : "af_packet",
                     config.iface);
    syscall(SYS_write, 2, msg, n);
done:
    us_internal--;
}

/* 首次调用时通过 CAS 抢占唯一所属线程并初始化协议栈；其他线程误调返回 EPERM */
int ustack_init(void) {
    if (us_require_owner() < 0)
        return -1;
    if (!init_attempted) {
        init_attempted = true;
        initialize();
    }
    if (us.init_error) {
        errno = us.init_error;
        return -1;
    }
    if (us.stopping) {
        errno = ENETDOWN;
        return -1;
    }
    return 0;
}

/* 进程退出清理（atexit 自动调用）：给未发完的数据和 FIN 最多 1 秒时间优雅排空，再释放所有连接与 DPDK */
void ustack_stop(void) {
    if (!us_on_owner_thread()) {
        if (us_owner_exists())
            errno = EPERM;
        return;
    }
    if (!us.initialized)
        return;
    us_internal++;

    if (!us.running || us.stopping) {
        us_internal--;
        return;
    }
    us.stopping = true;

    for (struct us_socket *s = us.sockets; s; s = s->next) {
        if (s->type == SOCK_STREAM && (s->state == US_ESTABLISHED || s->state == US_CLOSE_WAIT))
            us_tcp_request_fin(s);
        else if (s->state == US_LISTEN || s->state == US_SYN_SENT || s->state == US_SYN_RCVD)
            us_tcp_abort(s, ECANCELED);
    }

    uint64_t deadline = us_now() + 1000;
    while (us_now() < deadline) {
        us_step();
        bool pending = false;
        for (struct us_socket *s = us.sockets; s; s = s->next)
            if (s->tx_head || s->udp_tx_head)
                pending = true;
        if (!pending)
            break;

        struct timespec pause = {.tv_nsec = 1000000};
        nanosleep(&pause, NULL);
    }

    us.running = false;
    while (us.sockets)
        us_free_socket(us.sockets);
    us_dpdk_stop();
    us_internal--;
}

/* O(1) 通过 fd 查找到对应的 us_socket（先确认当前在唯一所属线程） */
struct us_socket *us_lookup(int fd) {
    if (us_require_owner() < 0)
        return NULL;
    if (fd < 0 || fd >= US_MAX_FD || !us.fds[fd]) {
        errno = EBADF;
        return NULL;
    }
    return us.fds[fd];
}

/* 给 preload.c 用的快速判断：这个 fd 是不是咱们管的用户态 socket？ */
int ustack_is_socket(int fd) { return !us_internal && (us_fd_roles(fd) & US_FD_SOCKET) != 0; }

/*
 * 创建一个新的用户态 socket 对象：
 *   【巧妙设计：eventfd 占坑】
 *   向 Linux 申请一个真正的 eventfd，只用来“占住这个整数 fd 号”（绝不拿它做通知！）。
 *   这样无论应用怎么 open() 文件、pipe()、dup()，内核分配的 fd 号永远不会跟咱们撞车！
 */
struct us_socket *us_alloc_socket(int type, bool nonblock) {
    struct us_socket *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;

    s->fd = (int)syscall(SYS_eventfd2, 0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (s->fd < 0) {
        free(s);
        return NULL;
    }
    if (s->fd >= US_MAX_FD) {
        syscall(SYS_close, s->fd);
        free(s);
        errno = EMFILE;
        return NULL;
    }

    if (type == SOCK_STREAM) {
        s->rx = malloc(US_RX_CAP); // TCP 分配 1 MiB 连续环形接收缓冲；UDP 按报文动态分配
        if (!s->rx) {
            syscall(SYS_close, s->fd);
            free(s);
            errno = ENOMEM;
            return NULL;
        }
    }

    /* 初始化协议默认参数 */
    s->refs = 1;
    s->type = type;
    s->nonblock = nonblock;
    s->local_ip = us.ip;
    s->mss = US_MSS;
    s->rx_limit = US_RX_CAP;
    s->snd_wnd = UINT16_MAX;
    s->cwnd = 2 * s->mss;
    s->ssthresh = US_RX_CAP;
    s->rto_ms = us.min_rto_ms;
    s->keep_idle = 7200;
    s->keep_interval = 75;
    s->keep_count = 9;
    s->last_activity = s->state_since = us_now();

    /* 全部初始化就绪后，最后才挂入全局表和原子分类表（避免暴露半成品对象） */
    s->next = us.sockets;
    us.sockets = s;
    us.fds[s->fd] = s;
    us_fd_mark(s->fd, US_FD_SOCKET);
    return s;
}

/* 彻底回收一个连接对象及其所有残余 fd 别名、epoll 注册项、收发队列、乱序链表与 rx 缓冲 */
void us_free_socket(struct us_socket *s) {
    struct us_socket **pp = &us.sockets;
    while (*pp && *pp != s)
        pp = &(*pp)->next;
    if (*pp)
        *pp = s->next;

    for (int i = 0; i < US_MAX_FD; i++) {
        if (us.fds[i] == s) {
            us_epoll_forget(i);
            us.fds[i] = NULL;
            us_fd_unmark(i, US_FD_SOCKET);
            syscall(SYS_close, i);
        }
    }
    us_tcp_cache_invalidate(s); // 释放连接前清除 O(1) 四元组查找缓存，绝不留悬空指针
    us_tcp_discard_tx(s);
    us_tcp_discard_ooo(s);
    while (s->udp_rx_head) {
        struct us_datagram *n = s->udp_rx_head->next;
        us_datagram_free(s->udp_rx_head);
        s->udp_rx_head = n;
    }
    while (s->udp_tx_head) {
        struct us_datagram *n = s->udp_tx_head->next;
        us_datagram_free(s->udp_tx_head);
        s->udp_tx_head = n;
    }
    free(s->rx);
    free(s);
}

/* 主动 connect/sendto 未手动 bind 时，从 49152..65535 中挑一个没被占用的本地临时端口 */
int us_auto_bind(struct us_socket *s) {
    if (s->local_port)
        return 0;
    for (unsigned i = 0; i < 16384; i++) {
        uint16_t port = us.ephemeral++;
        if (us.ephemeral < 49152)
            us.ephemeral = 49152;
        bool taken = false;
        for (struct us_socket *p = us.sockets; p; p = p->next) {
            if (p != s && p->type == s->type && p->local_port == port && !p->app_closed)
                taken = true;
        }
        if (!taken) {
            s->local_port = port;
            return 0;
        }
    }
    errno = EADDRINUSE;
    return -1;
}

/* 阻塞型 socket API（accept/connect/send/recv）在等条件满足时调用：检查超时 + 推一轮 us_step() */
int us_wait(unsigned timeout_ms, uint64_t start) {
    if (!us.running) {
        errno = ENETDOWN;
        return -1;
    }
    if (timeout_ms && us_now() - start >= timeout_ms) {
        errno = EAGAIN;
        return -1;
    }
    us_cpu_relax();
    us_step();
    return 0;
}
