/*
 * ============================================================================
 * UStack - 第 1 层：LD_PRELOAD 透明拦截层（POSIX Socket / epoll / poll）
 * ----------------------------------------------------------------------------
 * 上游谁调我：任意外部程序调用标准 libc 的 socket / read / write / epoll_wait / fcntl 等
 * 下游我调谁：
 *   • 托管 IPv4 TCP/UDP fd ──▶ 转交 socket.c / readiness.c（用户态协议栈）
 *   • 普通文件 / 管道 / Unix 域套接字 / DPDK 内部调用 ──▶ 直接走 Linux 原生 syscall(...)
 *
 * 【为什么原生回退直接用 syscall() 而不用 dlsym(RTLD_NEXT)？】
 *   1. 更直接、零动态符号查找开销，也不怕初始化顺序坑；
 *   2. 配合线程局部变量 us_internal（进入协议栈内部就 +1），彻底杜绝 DPDK 初始化自己建
 *      socket 时“自己拦截自己”导致的无限递归！
 *   3. 额外给 fcntl 挂了 fcntl64 别名，因为新版本 glibc 下 Redis 设非阻塞走的是 fcntl64。
 * ============================================================================
 */

#include "internal.h"
#include <stdarg.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/uio.h>

/* 1. 普通 socket API 的分流：托管 fd 进 socket.c，其余全部直接 syscall 回退内核。 */
/* 拦截 socket()：IPv4 的 TCP/UDP 且不在协议栈内部递归时交给本栈，其余走内核 */
int socket(int domain, int type, int protocol) {
    int base = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (!us_internal && domain == AF_INET && (base == SOCK_STREAM || base == SOCK_DGRAM))
        return ustack_socket(domain, type, protocol);
    return (int)syscall(SYS_socket, domain, type, protocol);
}

/* 拦截 bind()：托管 fd 绑定本栈端口，其他 fd 透传内核 */
int bind(int fd, const struct sockaddr *addr, socklen_t len) {
    return ustack_is_socket(fd) ? ustack_bind(fd, addr, len)
                                : (int)syscall(SYS_bind, fd, addr, len);
}

/* 拦截 listen()：托管 TCP fd 进入监听态，其他 fd 透传内核 */
int listen(int fd, int backlog) {
    return ustack_is_socket(fd) ? ustack_listen(fd, backlog)
                                : (int)syscall(SYS_listen, fd, backlog);
}

// 托管 fd 进入主动连接逻辑，其他 fd 使用内核 connect
int connect(int fd, const struct sockaddr *addr, socklen_t len) {
    return ustack_is_socket(fd) ? ustack_connect(fd, addr, len)
                                : (int)syscall(SYS_connect, fd, addr, len);
}

// 托管监听 fd 从已握手队列取子连接，其他 fd 使用内核 accept4
int accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags) {
    return ustack_is_socket(fd) ? ustack_accept(fd, addr, len, flags)
                                : (int)syscall(SYS_accept4, fd, addr, len, flags);
}

// 普通 accept 复用 accept4，但不给子连接额外 NONBLOCK/CLOEXEC 属性。
int accept(int fd, struct sockaddr *addr, socklen_t *len) { return accept4(fd, addr, len, 0); }

/* 拦截 sendto()：托管 fd 写本栈发送队列，其他 fd 透传内核 */
ssize_t sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *addr,
               socklen_t addrlen) {
    return ustack_is_socket(fd) ? ustack_sendto(fd, data, len, flags, addr, addrlen)
                                : syscall(SYS_sendto, fd, data, len, flags, addr, addrlen);
}

/* 拦截 send()：托管 fd 进 ustack_send，其他 fd 透传内核 */
ssize_t send(int fd, const void *data, size_t len, int flags) {
    return ustack_is_socket(fd) ? ustack_send(fd, data, len, flags)
                                : syscall(SYS_sendto, fd, data, len, flags, NULL, 0);
}

/* 拦截 recvfrom()：托管 fd 读本栈接收队列，其他 fd 透传内核 */
ssize_t recvfrom(int fd, void *data, size_t len, int flags, struct sockaddr *addr,
                 socklen_t *addrlen) {
    return ustack_is_socket(fd) ? ustack_recvfrom(fd, data, len, flags, addr, addrlen)
                                : syscall(SYS_recvfrom, fd, data, len, flags, addr, addrlen);
}

/* 拦截 recv()：托管 fd 进 ustack_recv，其他 fd 透传内核 */
ssize_t recv(int fd, void *data, size_t len, int flags) {
    return ustack_is_socket(fd) ? ustack_recv(fd, data, len, flags)
                                : syscall(SYS_recvfrom, fd, data, len, flags, NULL, NULL);
}

/* 拦截 read()：托管 socket 转 ustack_recv，普通文件/管道直接走内核 SYS_read */
ssize_t read(int fd, void *data, size_t len) {
    return ustack_is_socket(fd) ? ustack_recv(fd, data, len, 0) : syscall(SYS_read, fd, data, len);
}

/* 拦截 write()：托管 socket 转 ustack_send(带 MSG_NOSIGNAL)，普通文件/管道走内核 SYS_write */
ssize_t write(int fd, const void *data, size_t len) {
    return ustack_is_socket(fd) ? ustack_send(fd, data, len, MSG_NOSIGNAL)
                                : syscall(SYS_write, fd, data, len);
}

// 托管 fd 关闭协议方向，其他 socket 走内核 shutdown
int shutdown(int fd, int how) {
    return ustack_is_socket(fd) ? ustack_shutdown(fd, how) : (int)syscall(SYS_shutdown, fd, how);
}

/* 拦截 getsockname()：托管 fd 返回本栈本地 IP/端口，其他 fd 透传内核 */
int getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    return ustack_is_socket(fd) ? ustack_getsockname(fd, addr, len)
                                : (int)syscall(SYS_getsockname, fd, addr, len);
}

/* 拦截 getpeername()：托管 fd 返回已连接对端 IP/端口，其他 fd 透传内核 */
int getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    return ustack_is_socket(fd) ? ustack_getpeername(fd, addr, len)
                                : (int)syscall(SYS_getpeername, fd, addr, len);
}

/* 拦截 setsockopt()：托管 fd 在用户态模拟选项（绝不发给占位 eventfd），其他 fd 透传内核 */
int setsockopt(int fd, int level, int name, const void *value, socklen_t len) {
    return ustack_is_socket(fd) ? ustack_setsockopt(fd, level, name, value, len)
                                : (int)syscall(SYS_setsockopt, fd, level, name, value, len);
}

/* 拦截 getsockopt()：托管 fd 在用户态查询选项与 TCP_INFO，其他 fd 透传内核 */
int getsockopt(int fd, int level, int name, void *value, socklen_t *len) {
    return ustack_is_socket(fd) ? ustack_getsockopt(fd, level, name, value, len)
                                : (int)syscall(SYS_getsockopt, fd, level, name, value, len);
}

// 后台线程可以关闭普通文件；本栈 fd（含已注册的 native fd）只允许所属线程关闭。
int close(int fd) {
    if (us.forked) {
        us_fd_unmark(fd, US_FD_SOCKET | US_FD_EPOLL | US_FD_WATCHED);
        return (int)syscall(SYS_close, fd);
    }
    if (ustack_is_socket(fd))
        return ustack_close(fd);
    if (!us_internal && us_fd_roles(fd)) {
        if (us_require_owner() < 0)
            return -1;
        us_epoll_destroy(fd);
        us_epoll_forget(fd);
    }
    return (int)syscall(SYS_close, fd);
}

/* 2. 事件等待入口。所属线程推进用户态网络；后台线程只等待原生 fd。
 * 混合 fd 的事件合并在 readiness.c 完成。 */
int epoll_create1(int flags) {
    if (us_internal || us.forked || (us_owner_exists() && !us_on_owner_thread()))
        return (int)syscall(SYS_epoll_create1, flags);
    return us_epoll_create(flags);
}

// 旧式 epoll 创建入口：检查 size 后复用 epoll_create1。
int epoll_create(int size) {
    if (size <= 0) {
        errno = EINVAL;
        return -1;
    }
    return epoll_create1(0);
}

// 内部 DPDK 调用直接走内核；应用调用进入就绪包装层
int epoll_ctl(int epfd, int op, int fd, struct epoll_event *event) {
    if (us_internal)
        return (int)syscall(SYS_epoll_ctl, epfd, op, fd, event);
    if (!us_on_owner_thread()) {
        if (us_fd_require_owner(epfd) < 0 || us_fd_require_owner(fd) < 0)
            return -1;
        return (int)syscall(SYS_epoll_ctl, epfd, op, fd, event);
    }
    return ustack_epoll_ctl(epfd, op, fd, event);
}

// 所属线程推进协议栈；后台线程只能等待自己的原生 epoll。
int epoll_wait(int epfd, struct epoll_event *events, int count, int timeout) {
    if (us_internal)
        return (int)syscall(SYS_epoll_wait, epfd, events, count, timeout);
    if (!us_on_owner_thread()) {
        if (us_fd_require_owner(epfd) < 0)
            return -1;
        return (int)syscall(SYS_epoll_wait, epfd, events, count, timeout);
    }
    return ustack_epoll_wait(epfd, events, count, timeout);
}

// 无信号掩码时复用 epoll_wait；托管原子掩码等待未实现
int epoll_pwait(int epfd, struct epoll_event *events, int count, int timeout,
                const sigset_t *mask) {
    if (!mask)
        return epoll_wait(epfd, events, count, timeout);
    // 暂未支持托管 fd 的原子信号掩码切换，显式返回 EOPNOTSUPP。
    if (us_fd_require_owner(epfd) < 0)
        return -1;
    if (!us_internal && (us_fd_roles(epfd) & US_FD_EPOLL)) {
        errno = EOPNOTSUPP;
        return -1;
    }
    return (int)syscall(SYS_epoll_pwait, epfd, events, count, timeout, mask, 8);
}

/* 3. fd 别名和属性。dup 复制占位 fd，并增加同一 socket 的 refs。
 * fcntl 修改本栈的非阻塞属性，CLOEXEC 等真实 fd 属性仍交给内核。 */
int us_dup(int oldfd, int newfd, int flags, int operation) {
    if (us_require_owner() < 0)
        return -1;
    if (oldfd == newfd && operation == SYS_dup2)
        return oldfd;
    if (oldfd == newfd && operation == SYS_dup3) {
        errno = EINVAL;
        return -1;
    }
    if (newfd >= 0 && ustack_is_socket(newfd) && ustack_close(newfd) < 0)
        return -1;

    struct us_socket *s = us_lookup(oldfd);
    int result = -1;
    if (!s)
        goto out;
    if (newfd >= 0) {
        us_epoll_destroy(newfd);
        us_epoll_forget(newfd);
    }
    if (operation == SYS_dup)
        result = (int)syscall(SYS_dup, oldfd);
    else if (operation == SYS_dup2)
        result = (int)syscall(SYS_dup2, oldfd, newfd);
    else if (operation == SYS_dup3)
        result = (int)syscall(SYS_dup3, oldfd, newfd, flags);
    else
        result = (int)syscall(SYS_fcntl, oldfd, flags, -newfd - 1);
    if (result >= US_MAX_FD) {
        syscall(SYS_close, result);
        result = -1;
        errno = EMFILE;
    }
    if (result >= 0) {
        us.fds[result] = s;
        us_fd_mark(result, US_FD_SOCKET);
        s->refs++;
    }
out:
    return result;
}

// epoll 的 dup 别名尚未实现；明确拒绝，避免只复制内核对象而丢失用户态注册。
static int check_dup_source(int fd) {
    if (us_fd_require_owner(fd) < 0)
        return -1;
    if (!us_internal && (us_fd_roles(fd) & US_FD_EPOLL)) {
        errno = EOPNOTSUPP;
        return -1;
    }
    return 0;
}

/* 拦截 dup()：托管 socket 复制占位 eventfd 并增加 refs；其他 fd 透传内核 */
int dup(int fd) {
    if (check_dup_source(fd) < 0)
        return -1;
    return ustack_is_socket(fd) ? us_dup(fd, -1, 0, SYS_dup) : (int)syscall(SYS_dup, fd);
}

// 覆盖目标前先检查来源；普通文件的 dup 不触碰协议状态。
static int replace_fd(int oldfd, int newfd, int flags, int operation) {
    if (us_fd_require_owner(newfd) < 0)
        return -1;
    if (oldfd == newfd && operation == SYS_dup2) {
        if (us_fd_require_owner(oldfd) < 0)
            return -1;
        return (int)syscall(SYS_dup2, oldfd, newfd);
    }
    if (check_dup_source(oldfd) < 0)
        return -1;
    if (ustack_is_socket(oldfd))
        return us_dup(oldfd, newfd, flags, operation);
    if (!us_internal && us_fd_roles(newfd)) {
        if (syscall(SYS_fcntl, oldfd, F_GETFD, 0) < 0)
            return -1;
        if (ustack_is_socket(newfd)) {
            if (ustack_close(newfd) < 0)
                return -1;
        } else {
            us_epoll_destroy(newfd);
            us_epoll_forget(newfd);
        }
    }
    return operation == SYS_dup2 ? (int)syscall(SYS_dup2, oldfd, newfd)
                                 : (int)syscall(SYS_dup3, oldfd, newfd, flags);
}

/* 拦截 dup2()：覆盖目标 fd 时自动先清理被覆盖的托管 socket 或 epoll */
int dup2(int oldfd, int newfd) { return replace_fd(oldfd, newfd, 0, SYS_dup2); }

/* 拦截 dup3()：额外校验 O_CLOEXEC 标志及 oldfd != newfd */
int dup3(int oldfd, int newfd, int flags) {
    if ((flags & ~O_CLOEXEC) || oldfd == newfd) {
        errno = EINVAL;
        return -1;
    }
    return replace_fd(oldfd, newfd, flags, SYS_dup3);
}

// 读取变长参数，维护托管 fd 的非阻塞/dup 标记，其余合法操作走内核
int fcntl(int fd, int cmd, ...) {
    if (us_fd_require_owner(fd) < 0)
        return -1;
    if ((cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) && check_dup_source(fd) < 0)
        return -1;
    unsigned long arg = 0;
    switch (cmd) {
    case F_GETFD:
    case F_GETFL:
    case F_GETOWN:
    case F_GETSIG:
    case F_GETLEASE:
    case F_GETPIPE_SZ:
        break;
    default: {
        va_list ap;
        va_start(ap, cmd);
        switch (cmd) {
        case F_DUPFD:
        case F_DUPFD_CLOEXEC:
        case F_SETFD:
        case F_SETFL:
        case F_SETOWN:
        case F_SETSIG:
        case F_SETLEASE:
        case F_SETPIPE_SZ:
            arg = (unsigned long)va_arg(ap, int);
            break;
        default:
            arg = (unsigned long)va_arg(ap, void *);
            break;
        }
        va_end(ap);
    }
    }
    if (ustack_is_socket(fd)) {
        if (cmd == F_GETFL)
            return ustack_get_flags(fd);
        if (cmd == F_SETFL)
            return ustack_set_nonblock(fd, arg & O_NONBLOCK);
        if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC)
            return us_dup(fd, -(int)arg - 1, cmd, 0);
        if (cmd != F_GETFD && cmd != F_SETFD) {
            errno = EOPNOTSUPP;
            return -1;
        }
    }
    return (int)syscall(SYS_fcntl, fd, cmd, arg);
}
extern __typeof(fcntl) fcntl64 __attribute__((alias("fcntl")));

// 托管 fd 实现 FIONBIO/FIONREAD，native fd 原样调用内核
int ioctl(int fd, unsigned long request, ...) {
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    if (!ustack_is_socket(fd))
        return (int)syscall(SYS_ioctl, fd, request, arg);
    if (us_require_owner() < 0)
        return -1;
    if (!arg) {
        errno = EFAULT;
        return -1;
    }
    if (request == FIONBIO)
        return ustack_set_nonblock(fd, *(int *)arg);
    if (request == FIONREAD) {
        struct us_socket *s = us_lookup(fd);
        if (!s)
            return -1;
        if (s->type == SOCK_STREAM)
            *(int *)arg = (int)s->rx_len;
        else
            *(int *)arg = s->udp_rx_head ? (int)s->udp_rx_head->len : 0;
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

/* 4. 向量 I/O 适配。发送先收集 iovec，接收后再分散；中间缓冲有容量上限。
 * 与 TCP/UDP 字节语义有关的行为统一交给 socket.c，避免复制协议逻辑。 */
static ssize_t transfer_iovecs(int fd, const struct iovec *iov, int count, bool receive, int flags,
                               struct msghdr *message) {
    if (count < 0 || count > IOV_MAX || (!iov && count)) {
        errno = EINVAL;
        return -1;
    }
    size_t size = 0;
    for (int i = 0; i < count; i++) {
        if (iov[i].iov_len > SSIZE_MAX - size) {
            errno = EINVAL;
            return -1;
        }
        size += iov[i].iov_len;
    }
    // 中间缓存保持有界；TCP 向量写入可以合法返回短写。
    if (size > US_TX_CAP)
        size = US_TX_CAP;
    uint8_t *buffer = malloc(size ? size : 1);
    if (!buffer)
        return -1;
    size_t offset = 0;
    if (!receive)
        for (int i = 0; i < count && offset < size; i++) {
            size_t n = iov[i].iov_len < size - offset ? iov[i].iov_len : size - offset;
            if (n)
                memcpy(buffer + offset, iov[i].iov_base, n);
            offset += n;
        }
    ssize_t result;
    if (receive) {
        socklen_t addrlen = message ? message->msg_namelen : 0;
        result = ustack_recvfrom(fd, buffer, size, flags, message ? message->msg_name : NULL,
                                 message ? &addrlen : NULL);
        if (message) {
            message->msg_namelen = addrlen;
            message->msg_controllen = 0;
            message->msg_flags = 0;
        }
        if (result > 0) {
            size_t available = (size_t)result < size ? (size_t)result : size;
            for (int i = 0; i < count && offset < available; i++) {
                size_t n =
                    iov[i].iov_len < available - offset ? iov[i].iov_len : available - offset;
                if (n)
                    memcpy(iov[i].iov_base, buffer + offset, n);
                offset += n;
            }
            if (message && (size_t)result > size)
                message->msg_flags |= MSG_TRUNC;
        }
    } else
        result = ustack_sendto(fd, buffer, size, flags, message ? message->msg_name : NULL,
                               message ? message->msg_namelen : 0);
    free(buffer);
    return result;
}

// 托管 TCP 走零中间拷贝直写 ustack_writev；UDP 走收集路径；native fd 直接内核 writev
ssize_t writev(int fd, const struct iovec *iov, int count) {
    if (!ustack_is_socket(fd))
        return syscall(SYS_writev, fd, iov, count);
    ssize_t direct = ustack_writev(fd, iov, count, MSG_NOSIGNAL);
    if (direct != -2)
        return direct;
    return transfer_iovecs(fd, iov, count, false, MSG_NOSIGNAL, NULL);
}

// 托管 fd 读取后分散到 iovec，native fd 直接内核 readv
ssize_t readv(int fd, const struct iovec *iov, int count) {
    return ustack_is_socket(fd) ? transfer_iovecs(fd, iov, count, true, 0, NULL)
                                : syscall(SYS_readv, fd, iov, count);
}

// 托管 fd 收集数据和对端地址后发送（TCP 无目标地址时走零中间拷贝直写），拒绝未实现的辅助控制消息
ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) {
    if (!ustack_is_socket(fd))
        return syscall(SYS_sendmsg, fd, msg, flags);
    if (!msg || msg->msg_iovlen > IOV_MAX) {
        errno = EINVAL;
        return -1;
    }
    if (msg->msg_controllen) {
        errno = EOPNOTSUPP;
        return -1;
    }
    if (!msg->msg_name) {
        if (flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE)) {
            errno = EOPNOTSUPP;
            return -1;
        }
        ssize_t direct = ustack_writev(fd, msg->msg_iov, (int)msg->msg_iovlen, flags);
        if (direct != -2)
            return direct;
    }
    return transfer_iovecs(fd, msg->msg_iov, (int)msg->msg_iovlen, false, flags,
                           (struct msghdr *)msg);
}

// 托管 fd 分散收到的数据，报告 UDP 截断，native fd 原样 recvmsg
ssize_t recvmsg(int fd, struct msghdr *msg, int flags) {
    if (!ustack_is_socket(fd))
        return syscall(SYS_recvmsg, fd, msg, flags);
    if (!msg || msg->msg_iovlen > IOV_MAX) {
        errno = EINVAL;
        return -1;
    }
    int extra = 0;

    struct us_socket *s = us_lookup(fd);
    if (!s)
        return -1;
    if (s->type == SOCK_DGRAM)
        extra = MSG_TRUNC;

    ssize_t result =
        transfer_iovecs(fd, msg->msg_iov, (int)msg->msg_iovlen, true, flags | extra, msg);
    if (result >= 0 && !(flags & MSG_TRUNC) && (msg->msg_flags & MSG_TRUNC)) {
        size_t capacity = 0;
        for (size_t i = 0; i < msg->msg_iovlen; i++)
            capacity += msg->msg_iov[i].iov_len;
        result = (ssize_t)capacity;
    }
    return result;
}

// 应用调用复用用户态/native 混合轮询；内部调用直接走内核
int poll(struct pollfd *fds, nfds_t count, int timeout) {
    if (!us_internal && !us_on_owner_thread()) {
        if (fds)
            for (nfds_t i = 0; i < count; i++)
                if (us_fd_require_owner(fds[i].fd) < 0)
                    return -1;
        return (int)syscall(SYS_poll, fds, count, timeout);
    }
    return us_internal ? (int)syscall(SYS_poll, fds, count, timeout) : us_poll(fds, count, timeout);
}

/* 5. select 适配。fd_set → pollfd → 混合等待 → fd_set，更新剩余超时。 */
int select(int count, fd_set *reads, fd_set *writes, fd_set *errors, struct timeval *timeout) {
    if (us_internal)
        return (int)syscall(SYS_select, count, reads, writes, errors, timeout);
    if (count < 0 || count > FD_SETSIZE ||
        (timeout && (timeout->tv_sec < 0 || timeout->tv_usec < 0 || timeout->tv_usec >= 1000000))) {
        errno = EINVAL;
        return -1;
    }
    if (!us_on_owner_thread()) {
        for (int fd = 0; fd < count; fd++)
            if (((reads && FD_ISSET(fd, reads)) || (writes && FD_ISSET(fd, writes)) ||
                 (errors && FD_ISSET(fd, errors))) &&
                us_fd_require_owner(fd) < 0)
                return -1;
        return (int)syscall(SYS_select, count, reads, writes, errors, timeout);
    }
    struct pollfd fds[FD_SETSIZE];
    int n = 0;
    for (int fd = 0; fd < count; fd++) {
        short events = 0;
        if (reads && FD_ISSET(fd, reads))
            events |= POLLIN;
        if (writes && FD_ISSET(fd, writes))
            events |= POLLOUT;
        if (errors && FD_ISSET(fd, errors))
            events |= POLLPRI;
        if (events)
            fds[n++] = (struct pollfd){.fd = fd, .events = events};
    }
    uint64_t start = us_now();
    int wait = -1;
    if (timeout) {
        if (timeout->tv_sec > INT_MAX / 1000)
            wait = INT_MAX;
        else {
            uint32_t milliseconds =
                (uint32_t)(timeout->tv_sec * 1000 + (timeout->tv_usec + 999) / 1000);
            wait = (int)us_min((uint32_t)INT_MAX, milliseconds);
        }
    }
    int result = us_poll(fds, n, wait);
    if (timeout) {
        uint64_t elapsed = us_now() - start,
                 left = elapsed >= (unsigned)wait ? 0 : (unsigned)wait - elapsed;
        timeout->tv_sec = left / 1000;
        timeout->tv_usec = (left % 1000) * 1000;
    }
    if (result < 0)
        return -1;
    if (reads)
        FD_ZERO(reads);
    if (writes)
        FD_ZERO(writes);
    if (errors)
        FD_ZERO(errors);
    result = 0;
    for (int i = 0; i < n; i++) {
        if (fds[i].revents & POLLNVAL) {
            errno = EBADF;
            return -1;
        }
        if (reads && (fds[i].events & POLLIN) && (fds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
            FD_SET(fds[i].fd, reads);
            result++;
        }
        if (writes && (fds[i].events & POLLOUT) && (fds[i].revents & (POLLOUT | POLLERR))) {
            FD_SET(fds[i].fd, writes);
            result++;
        }
        if (errors && (fds[i].revents & POLLPRI)) {
            FD_SET(fds[i].fd, errors);
            result++;
        }
    }
    return result;
}
