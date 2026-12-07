/*
 * ============================================================================
 * UStack - 第 2 层：事件就绪与混合 epoll / poll 引擎
 * ----------------------------------------------------------------------------
 * 上游谁调我：
 *   • preload.c         ──▶ 拦截 epoll_create/ctl/wait、poll/select 后转交这里
 *   • tcp/udp/socket.c  ──▶ 连接状态变化时调 us_event_notify(s)
 * 下游我调谁：
 *   • runtime.c:us_step() ──▶ 等待循环里反复驱动协议栈推进网络
 *   • Linux 内核 syscall   ──▶ 顺带轮询同一个 epoll 里注册的原生文件/管道 fd
 *
 * O(1) 就绪队列结构：
 *   us_epoll
 *     ├── regs            ──▶ [reg1] -> [reg2] -> [reg3]   (注册表，仅 ADD/MOD/DEL 查)
 *     └── ready_head/tail ──▶ [reg2] <-> [reg3]            (双向 FIFO 就绪队列，wait 只取这里！)
 *                               ▲
 *   us_socket->event_regs ──────┘ (反向订阅链：状态一变精准通知，绝不扫全表)
 * ============================================================================
 */

#include "internal.h"

/* ------------------------- 内部辅助前置声明（让主入口放最前面） ------------------------- */

static struct us_epoll *find_epoll(int fd);
static void ready_remove(struct us_ep_reg *registration);
static void ready_append(struct us_ep_reg *registration);
static uint32_t reportable_events(const struct us_ep_reg *registration, uint32_t socket_events);
static void update_registration(struct us_ep_reg *registration, uint32_t socket_events);
static void deactivate_registration(struct us_epoll *epoll, struct us_ep_reg *registration);
static int collect_managed_events(struct us_epoll *epoll, struct epoll_event *events, int count);
static int collect_native_events(struct us_epoll *epoll, struct epoll_event *events, int count,
                                 int wait);

/* ============================================================================
 * ★ 主入口 1：epoll_wait —— 混合事件主循环（协议栈发动机！）
 * ----------------------------------------------------------------------------
 *   • 纯原生 epoll（managed_count == 0）：直接进内核睡，不空转 CPU；
 *   • 含托管 socket：每轮调 us_step() 收包/发包 → 交替优先收集托管和原生事件 → 返回应用！
 * ============================================================================
 */
int ustack_epoll_wait(int epfd, struct epoll_event *events, int count, int timeout) {
    if (us_require_owner() < 0)
        return -1;
    if (!events || count <= 0) {
        errno = EINVAL;
        return -1;
    }

    struct us_epoll *epoll = find_epoll(epfd);
    if (!epoll)
        return (int)syscall(SYS_epoll_wait, epfd, events, count, timeout);

    /* 每次翻转先后顺序：哪怕应用只传了 count=1 的小数组，托管与原生 fd 也能轮流被看到 */
    epoll->managed_first = !epoll->managed_first;
    uint64_t start = us_now();
    int result;

    for (;;) {
        if (!epoll->managed_count) {
            /* 没有任何用户态 socket：直接睡在内核里，零忙轮询 CPU 消耗 */
            result = collect_native_events(epoll, events, count, timeout);
        } else {
            /* 有托管 socket：先推进一轮 DPDK 收包/发包，再合并收集用户态与内核原生事件 */
            us_step();

            int managed_count = 0, native_count;
            if (epoll->managed_first)
                managed_count = collect_managed_events(epoll, events, count);
            /* 原生内核 epoll 必须传 wait=0 非阻塞探测，绝不能睡死在内核里耽误 DPDK 收包 */
            native_count =
                collect_native_events(epoll, events + managed_count, count - managed_count, 0);
            if (native_count < 0) {
                result = -1;
                break;
            }
            if (!epoll->managed_first)
                managed_count =
                    collect_managed_events(epoll, events + native_count, count - native_count);
            result = managed_count + native_count;
        }

        bool timed_out = (timeout == 0) || (timeout > 0 && us_now() - start >= (unsigned)timeout);
        if (result || timed_out)
            break;

        us_cpu_relax(); // x86 pause / arm yield，降低自旋功耗
    }
    return result;
}

/* ============================================================================
 * ★ 主入口 2：us_event_notify() & us_ready() —— 状态变化精准通知
 * ============================================================================
 */

/* 纯只读计算当前 socket 满足哪些水平触发(LT)事件位（供事件层与 poll/select 共用） */
uint32_t us_ready(const struct us_socket *s) {
    uint32_t events = 0;
    if (s->error)
        events |= EPOLLERR;

    if (s->type == SOCK_DGRAM) {
        if (s->udp_rx_head)
            events |= EPOLLIN;
        if (s->udp_tx_count < US_UDP_QUEUE_CAP)
            events |= EPOLLOUT;
    } else if (s->state == US_LISTEN) {
        if (s->accept_head)
            events |= EPOLLIN; // 全连接队列不空，可立刻 accept
    } else {
        /* rx 有数据 / 收到 FIN(eof) / 关闭了读方向，read() 都不会阻塞，全部算 EPOLLIN */
        if (s->rx_len || s->eof || s->read_shutdown)
            events |= EPOLLIN;
        if (s->eof)
            events |= EPOLLRDHUP;
        if (s->error || (s->connected && s->state == US_CLOSED))
            events |= EPOLLHUP;

        /* 非阻塞 connect 靠等 EPOLLOUT 醒来再读 SO_ERROR，所以连接出错时也要报 EPOLLOUT */
        bool can_write_data = (s->state == US_ESTABLISHED || s->state == US_CLOSE_WAIT) &&
                              !s->fin_requested && (s->tx_bytes < US_TX_CAP);
        if (s->error || can_write_data)
            events |= EPOLLOUT;
    }
    return events;
}

/* 顺着 socket->event_regs 反向订阅链，只更新关注【这一条连接】的 epoll，O(订阅数) 绝不扫全表 */
void us_event_notify(struct us_socket *s) {
    if (!s->event_regs)
        return;
    uint32_t ready = us_ready(s);
    for (struct us_ep_reg *registration = s->event_regs; registration;
         registration = registration->socket_next)
        update_registration(registration, ready);
}

/* ============================================================================
 * ★ 主入口 3：epoll_ctl（ADD / MOD / DEL）与创建/销毁
 * ============================================================================
 */

/*
 * 混合 epoll_ctl：
 *   - 托管 socket：纯用户态管理，挂进 socket->event_regs，绝不注册进内核 epoll；
 *   - 原生内核 fd：把内核 data.ptr 设为 registration 指针后注册给真实内核 epoll，等返回时再还原应用 data；
 *   - ADD/MOD 完成后立刻测一次当前就绪态，防止数据早于注册到达导致漏通知。
 */
int ustack_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event) {
    if (us_require_owner() < 0)
        return -1;
    if (epfd < 0 || fd < 0) {
        errno = EBADF;
        return -1;
    }
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) {
        errno = EINVAL;
        return -1;
    }
    if (op != EPOLL_CTL_DEL && !event) {
        errno = EFAULT;
        return -1;
    }

    bool managed = (fd < US_MAX_FD && us.fds[fd] != NULL);
    struct us_epoll *epoll = find_epoll(epfd);
    if (!epoll) {
        /* 未知原生 epoll 实例：拒绝把托管 socket 塞进去；原生 fd 直接透传内核 */
        if (epfd < US_MAX_FD && us.fds[epfd]) {
            errno = EINVAL;
            return -1;
        }
        if (managed) {
            errno = EOPNOTSUPP;
            return -1;
        }
        return (int)syscall(SYS_epoll_ctl, epfd, op, fd, event);
    }
    if (fd >= US_MAX_FD) {
        errno = EMFILE;
        return -1;
    }

    struct us_ep_reg *registration = epoll->regs;
    while (registration && registration->fd != fd)
        registration = registration->next;

    /* 当前托管 fd 仅支持水平触发（LT），遇到 ET/ONESHOT/EXCLUSIVE 返回 EOPNOTSUPP */
    if (managed && op != EPOLL_CTL_DEL &&
        (event->events & (EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE))) {
        errno = EOPNOTSUPP;
        return -1;
    }
    if (op == EPOLL_CTL_ADD && registration && registration->active) {
        errno = EEXIST;
        return -1;
    }
    if (managed && op != EPOLL_CTL_ADD && (!registration || !registration->active)) {
        errno = ENOENT;
        return -1;
    }

    if (op == EPOLL_CTL_DEL) {
        if (!managed && syscall(SYS_epoll_ctl, epfd, op, fd, NULL) < 0)
            return -1;
        if (registration && registration->active)
            deactivate_registration(epoll, registration);
        return 0;
    }

    bool fresh = (registration == NULL);
    if (fresh) {
        registration = calloc(1, sizeof(*registration));
        if (!registration)
            return -1;
        registration->fd = fd;
        registration->epoll = epoll;
    }

    /* 原生 fd 注册给内核 epoll 时，data.ptr 暂存 registration 指针，返回时还原应用的原始 data */
    struct epoll_event kernel = {.events = event->events, .data.ptr = registration};
    if (!managed && syscall(SYS_epoll_ctl, epfd, op, fd, &kernel) < 0) {
        if (fresh)
            free(registration);
        return -1;
    }

    if (fresh) {
        registration->next = epoll->regs;
        epoll->regs = registration;
    }
    if (!registration->active) {
        if (managed) {
            epoll->managed_count++;
            registration->socket = us.fds[fd];
            registration->socket_next = registration->socket->event_regs;
            registration->socket->event_regs = registration;
        } else {
            epoll->native_count++;
            us_fd_watch_native(fd, 1);
        }
    }

    registration->events = event->events;
    registration->data = event->data;
    registration->managed = managed;
    registration->active = true;

    /* 立刻查一次就绪态：数据可能早在 ADD/MOD 之前就已经到达 rx 缓冲了！ */
    if (managed)
        update_registration(registration, us_ready(registration->socket));
    return 0;
}

/* 创建混合 epoll：向内核申请真实 epoll fd（用于监听原生文件/管道 fd），并包装成 us_epoll */
int us_epoll_create(int flags) {
    if (us_require_owner() < 0)
        return -1;
    int fd = (int)syscall(SYS_epoll_create1, flags);
    if (fd < 0)
        return -1;
    if (fd >= US_MAX_FD) {
        syscall(SYS_close, fd);
        errno = EMFILE;
        return -1;
    }
    struct us_epoll *epoll = calloc(1, sizeof(*epoll));
    if (!epoll) {
        syscall(SYS_close, fd);
        errno = ENOMEM;
        return -1;
    }
    epoll->fd = fd;
    epoll->next = us.epolls;
    us.epolls = epoll;
    us_fd_mark(fd, US_FD_EPOLL);
    return fd;
}

/* 某个 fd 被 close() 时自动从所有 epoll 里退订（模拟 Linux 关闭 fd 自动注销行为） */
void us_epoll_forget(int fd) {
    struct us_socket *s = (fd >= 0 && fd < US_MAX_FD) ? us.fds[fd] : NULL;
    if (s) {
        /* 仅注销正在关掉的这一个 fd 别名，不影响同一连接 dup 出来的其他别名 */
        for (struct us_ep_reg *registration = s->event_regs, *next; registration;
             registration = next) {
            next = registration->socket_next;
            if (registration->fd == fd)
                deactivate_registration(registration->epoll, registration);
        }
        return;
    }
    for (struct us_epoll *epoll = us.epolls; epoll; epoll = epoll->next) {
        for (struct us_ep_reg *registration = epoll->regs; registration;
             registration = registration->next) {
            if (registration->active && registration->fd == fd) {
                if (!registration->managed)
                    syscall(SYS_epoll_ctl, epoll->fd, EPOLL_CTL_DEL, fd, NULL);
                deactivate_registration(epoll, registration);
            }
        }
    }
}

/* close(epfd) 时销毁对应包装对象，撤销所有注册项并释放所有节点内存 */
void us_epoll_destroy(int fd) {
    struct us_epoll *epoll = find_epoll(fd);
    if (!epoll)
        return;
    struct us_epoll **link = &us.epolls;
    while (*link && *link != epoll)
        link = &(*link)->next;
    if (*link)
        *link = epoll->next;
    while (epoll->regs) {
        struct us_ep_reg *registration = epoll->regs;
        epoll->regs = registration->next;
        if (registration->active)
            deactivate_registration(epoll, registration);
        free(registration);
    }
    us_fd_unmark(epoll->fd, US_FD_EPOLL);
    free(epoll);
}

/* ============================================================================
 * 第一章：双向就绪队列维护与事件收集（budget 防止水平触发死循环）
 * ============================================================================
 */

/*
 * 【为什么用 budget = epoll->ready_count？】
 * 水平触发(LT)下，仍就绪的 fd 报告完还要排回队尾等待下次 wait（顺便实现轮转公平）。
 * 锁死本轮预算 budget = ready_count，确保队列里每个元素在单次 epoll_wait 中最多只交付一次！
 */
static int collect_managed_events(struct us_epoll *epoll, struct epoll_event *events, int count) {
    int n = 0;
    unsigned budget = epoll->ready_count;
    while (budget && epoll->ready_head && n < count) {
        budget--;
        struct us_ep_reg *registration = epoll->ready_head;
        ready_remove(registration);

        uint32_t ready = reportable_events(registration, us_ready(registration->socket));
        if (ready) {
            events[n].events = ready;
            events[n++].data = registration->data;
            ready_append(registration);
        }
    }
    return n;
}

/* 查询真实内核 epoll，并把内核带回来的 registration 指针还原为应用自己的 registration->data */
static int collect_native_events(struct us_epoll *epoll, struct epoll_event *events, int count,
                                 int wait) {
    if ((!epoll->native_count && !wait) || count <= 0)
        return 0;
    int n = (int)syscall(SYS_epoll_wait, epoll->fd, events, count, wait);
    if (n < 0)
        return -1;
    int result = 0;
    for (int i = 0; i < n; i++) {
        struct us_ep_reg *registration = events[i].data.ptr;
        if (registration && registration->active && !registration->managed) {
            events[result].events = events[i].events;
            events[result++].data = registration->data;
        }
    }
    return result;
}

/* O(1) 从双向就绪队列里摘除注册项 */
static void ready_remove(struct us_ep_reg *registration) {
    if (!registration->queued)
        return;
    struct us_epoll *epoll = registration->epoll;
    if (registration->ready_prev)
        registration->ready_prev->ready_next = registration->ready_next;
    else
        epoll->ready_head = registration->ready_next;
    if (registration->ready_next)
        registration->ready_next->ready_prev = registration->ready_prev;
    else
        epoll->ready_tail = registration->ready_prev;
    registration->ready_prev = registration->ready_next = NULL;
    registration->queued = false;
    epoll->ready_count--;
}

/* O(1) 把注册项追加到双向就绪队列尾部（已在队中则跳过，去重） */
static void ready_append(struct us_ep_reg *registration) {
    if (registration->queued)
        return;
    struct us_epoll *epoll = registration->epoll;
    registration->ready_prev = epoll->ready_tail;
    if (epoll->ready_tail)
        epoll->ready_tail->ready_next = registration;
    else
        epoll->ready_head = registration;
    epoll->ready_tail = registration;
    registration->queued = true;
    epoll->ready_count++;
}

/* 计算交集：应用关心的兴趣位（外加必报的 ERR/HUP） & socket 当前实际就绪位 */
static uint32_t reportable_events(const struct us_ep_reg *registration, uint32_t socket_events) {
    return socket_events & (registration->events | EPOLLERR | EPOLLHUP);
}

/* 有可报告事件就入队，没有就出队 */
static void update_registration(struct us_ep_reg *registration, uint32_t socket_events) {
    if (reportable_events(registration, socket_events))
        ready_append(registration);
    else
        ready_remove(registration);
}

/* 在全局 us.epolls 链表中查找对应的混合 epoll 实例 */
static struct us_epoll *find_epoll(int fd) {
    for (struct us_epoll *epoll = us.epolls; epoll; epoll = epoll->next)
        if (epoll->fd == fd)
            return epoll;
    return NULL;
}

/* 使一个注册项失效：摘除就绪队列与反向订阅链、更新计数；节点内存保留供下次 ADD 复用 */
static void deactivate_registration(struct us_epoll *epoll, struct us_ep_reg *registration) {
    if (registration->managed) {
        ready_remove(registration);
        struct us_ep_reg **link = &registration->socket->event_regs;
        while (*link && *link != registration)
            link = &(*link)->socket_next;
        if (*link)
            *link = registration->socket_next;
        registration->socket = NULL;
        registration->socket_next = NULL;
        epoll->managed_count--;
    } else {
        epoll->native_count--;
        us_fd_watch_native(registration->fd, -1);
    }
    registration->active = false;
}

/* ============================================================================
 * 第二章：混合 poll() 适配（给 iperf3 / Nginx poll 模式 / select() 复用）
 * ============================================================================
 */

/*
 * 混合 poll：
 *   1. 把传入数组拆成两半：托管 fd 直接调 us_ready() 算 revents，并把传给内核副本的 fd 填 -1 跳过；
 *   2. 原生 fd 交给内核 SYS_poll（若混有托管 fd 则内核 wait 强制为 0，绝不阻塞收包）；
 *   3. 合并两边结果，有就绪或超时即返回。
 */
int us_poll(struct pollfd *fds, nfds_t count, int timeout) {
    if (us_require_owner() < 0)
        return -1;
    if (!fds && count) {
        errno = EFAULT;
        return -1;
    }
    struct pollfd *native = calloc(count ? count : 1, sizeof(*native));
    if (!native)
        return -1;

    uint64_t start = us_now();
    int result;
    for (;;) {
        bool has_managed = false, has_native = false;
        result = 0;

        us_step();
        for (nfds_t i = 0; i < count; i++) {
            native[i] = fds[i];
            native[i].revents = 0;
            fds[i].revents = 0;
            struct us_socket *s =
                (fds[i].fd >= 0 && fds[i].fd < US_MAX_FD) ? us.fds[fds[i].fd] : NULL;
            if (!s) {
                has_native |= (fds[i].fd >= 0);
                continue;
            }
            has_managed = true;
            native[i].fd = -1; // 内核 poll 会忽略 fd < 0 的槽位

            uint32_t ready = us_ready(s);
            short revents = 0;
            if (ready & EPOLLIN)
                revents |= POLLIN;
            if (ready & EPOLLOUT)
                revents |= POLLOUT;
            if (ready & EPOLLERR)
                revents |= POLLERR;
            if (ready & EPOLLHUP)
                revents |= POLLHUP;
            if (ready & EPOLLRDHUP)
                revents |= POLLRDHUP;
            fds[i].revents = revents & (fds[i].events | POLLERR | POLLHUP);
        }

        for (nfds_t i = 0; i < count; i++)
            if (fds[i].revents)
                result++;

        unsigned elapsed = (unsigned)(us_now() - start);
        int wait;
        if (result || timeout == 0 || (timeout > 0 && elapsed >= (unsigned)timeout))
            wait = 0;
        else if (timeout < 0)
            wait = -1;
        else
            wait = timeout - (int)elapsed;
        if (has_managed)
            wait = 0; // 有用户态连接要轮询，绝不睡在内核 poll 里

        int n = (has_native || !has_managed) ? (int)syscall(SYS_poll, native, count, wait) : 0;
        if (n < 0) {
            result = -1;
            break;
        }
        for (nfds_t i = 0; i < count; i++) {
            if (native[i].fd >= 0 && native[i].revents) {
                fds[i].revents = native[i].revents;
                result++;
            }
        }

        bool timed_out = (timeout == 0) || (timeout > 0 && us_now() - start >= (unsigned)timeout);
        if (result || timed_out)
            break;
    }
    free(native);
    return result;
}
