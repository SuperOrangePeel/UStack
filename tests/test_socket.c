#include "ustack.h" // 引入公开 ustack 接口，同时获得 socket/epoll 的标准声明
#include <arpa/inet.h> // 声明 IPv4 地址转换和 htons/htonl 字节序转换
#include <assert.h> // 提供 assert，测试条件不满足时立即报错退出
#include <errno.h> // 声明 errno 和 POSIX 错误码
#include <fcntl.h> // 提供 fd 标志、fcntl 命令和 O_NONBLOCK/O_CLOEXEC
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <poll.h> // 提供 pollfd、nfds_t 和 POLLIN/POLLOUT 等事件
#include <stdio.h> // 声明 printf、snprintf、perror 等输出函数
#include <string.h> // 声明 memcpy/memmove/memset/strcmp 等内存和字符串操作
#include <sys/ioctl.h> // 提供 ioctl、FIONBIO 和 FIONREAD
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h> // 提供 iovec/msghdr 向量 I/O 所需类型
#include <unistd.h> // 声明 read/write/close/syscall 等 Unix 接口

// 运行前在对端 namespace 启动 tests/kernel_echo.py，提供 TCP 9000 和 UDP 9001 回显。
 // 此测试使用标准 POSIX 函数，验证 preload 适配层及其与原生 fd 的混合行为。

// 原生注册失败不能留下假注册；同一编号在两类 fd 间复用时不能保留旧事件。
static void test_epoll_registry(void) {
    int ep = epoll_create1(0), fd = socket(AF_INET, SOCK_DGRAM, 0), pipes[2];
    assert(ep >= 0 && fd >= 0 && pipe(pipes) == 0);
    struct epoll_event event = {.events = EPOLLOUT, .data.u64 = 17}, got;
    assert(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &event) == -1 && errno == ENOENT);
    assert(epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL) == -1 && errno == ENOENT);
    assert(epoll_ctl(-1, EPOLL_CTL_ADD, fd, &event) == -1 && errno == EBADF);
    assert(epoll_ctl(fd, EPOLL_CTL_ADD, pipes[0], &event) == -1 && errno == EINVAL);
    assert(epoll_ctl(ep, -99, fd, NULL) == -1 && errno == EINVAL);
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, fd, NULL) == -1 && errno == EFAULT);
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == 0);
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == -1 && errno == EEXIST);
    event.events |= EPOLLET;
    assert(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &event) == -1 && errno == EOPNOTSUPP);
    assert(epoll_wait(ep, &got, 1, 0) == 1 && got.data.u64 == 17);
    event.events = EPOLLIN;
    assert(epoll_ctl(ep, EPOLL_CTL_MOD, pipes[0], &event) == -1 && errno == ENOENT);
    int file = open("/dev/null", O_RDONLY);
    assert(file >= 0);
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, file, &event) == -1 && errno == EPERM);
    assert(close(file) == 0);

    int reused = fd;
    assert(close(fd) == 0);
    assert(epoll_wait(ep, &got, 1, 0) == 0);
    assert(dup2(pipes[0], reused) == reused);
    event.data.u64 = 23;
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, reused, &event) == 0);
    assert(write(pipes[1], "p", 1) == 1);
    assert(epoll_wait(ep, &got, 1, 0) == 1 && got.data.u64 == 23);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0 && dup2(fd, reused) == reused);
    assert(epoll_wait(ep, &got, 1, 0) == 0);
    event = (struct epoll_event){.events = EPOLLOUT, .data.u64 = 29};
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, reused, &event) == 0);
    assert(epoll_wait(ep, &got, 1, 0) == 1 && got.data.u64 == 29);
    assert(epoll_ctl(ep, EPOLL_CTL_DEL, reused, NULL) == 0);
    assert(epoll_ctl(ep, EPOLL_CTL_DEL, reused, NULL) == -1 && errno == ENOENT);

    // 绕过创建 hook 的 epoll 保持原生；不能收编已有应用 data 或接收托管 socket。
    int raw = (int)syscall(SYS_epoll_create1, 0);
    event = (struct epoll_event){.events = EPOLLIN, .data.u64 = 31};
    assert(raw >= 0 && epoll_ctl(raw, EPOLL_CTL_ADD, pipes[0], &event) == 0);
    assert(epoll_wait(raw, &got, 1, 0) == 1 && got.data.u64 == 31);
    assert(epoll_ctl(raw, EPOLL_CTL_ADD, fd, &event) == -1 && errno == EOPNOTSUPP);
    assert(close(raw) == 0 && close(reused) == 0 && close(fd) == 0);
    assert(close(pipes[0]) == 0 && close(pipes[1]) == 0 && close(ep) == 0);
    puts("epoll errors, failed native ADD, managed/native fd reuse, raw epoll isolation: PASS");
}

// 最后运行：seccomp 让当前线程的真实 epoll 系统调用全部失败，不能撤销过滤器。
// 这直接证明托管 ADD/MOD/DEL、纯托管 wait 和 close 自动注销不依赖内核 epoll。
static void test_no_kernel_epoll(void) {
    int ep = epoll_create1(0), fd = socket(AF_INET, SOCK_DGRAM, 0), pipes[2];
    assert(ep >= 0 && fd >= 0 && pipe(pipes) == 0);
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_epoll_ctl, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_epoll_wait, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_epoll_pwait, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    };
    struct sock_fprog filter = {.len = sizeof(code) / sizeof(code[0]), .filter = code};
    puts("BEGIN USER EPOLL SYSCALL GUARD");
    fflush(stdout);
    assert(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    assert(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) == 0);
    struct epoll_event event = {.events = EPOLLOUT, .data.u64 = 37}, got;
    assert(syscall(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, fd, &event) == -1 && errno == EPERM);
    assert(syscall(SYS_epoll_wait, ep, &got, 1, 0) == -1 && errno == EPERM);
    for (unsigned i = 0; i < 1000; i++) {
        event.data.u64 = i;
        assert(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == 0);
        assert(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &event) == 0);
        assert(epoll_wait(ep, &got, 1, 0) == 1 && got.data.u64 == i);
        assert(epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL) == 0);
    }
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == 0);
    assert(close(fd) == 0);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == 0);
    assert(epoll_wait(ep, &got, 1, 0) == 1);
    event.events = EPOLLIN;
    assert(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &event) == 0);
    assert(epoll_wait(ep, &got, 1, 0) == 0);
    // 原生 fd 仍必须到达内核，过滤器因此拒绝 ADD；失败不能改变托管事件。
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, pipes[0], &event) == -1 && errno == EPERM);
    assert(epoll_wait(ep, &got, 1, 0) == 0);
    assert(close(fd) == 0 && close(ep) == 0);
    assert(close(pipes[0]) == 0 && close(pipes[1]) == 0);
    puts("END USER EPOLL SYSCALL GUARD");
    fflush(stdout);
    puts("seccomp denies real epoll: 1000 managed ADD/MOD/wait/DEL and close/reuse PASS");
}
// 一个 UDP socket 的多个 fd/epoll 兴趣必须正确合并；缓存失效会漏唤醒或空转。
static void test_epoll_interest(void) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0); // UDP 无需对端就可写。
    int alias = dup(fd), reader = epoll_create1(0), writer = epoll_create1(0);
    assert(fd >= 0 && alias >= 0 && reader >= 0 && writer >= 0);
    struct epoll_event in = {.events = EPOLLIN, .data.u64 = 11};
    struct epoll_event out = {.events = EPOLLOUT, .data.u64 = 22}, got;
    assert(epoll_ctl(reader, EPOLL_CTL_ADD, fd, &in) == 0);
    assert(epoll_wait(reader, &got, 1, 0) == 0); // 无数据时不能把可写误报为可读。
    assert(epoll_ctl(writer, EPOLL_CTL_ADD, alias, &out) == 0);
    assert(epoll_wait(writer, &got, 1, 100) == 1 && got.events == EPOLLOUT && got.data.u64 == 22);
    assert(epoll_wait(reader, &got, 1, 0) == 0); // 另一 epoll 可写不能污染 reader。
    assert(epoll_ctl(writer, EPOLL_CTL_MOD, alias, &in) == 0);
    assert(epoll_wait(writer, &got, 1, 0) == 0); // MOD 后必须清掉旧的可写兴趣。
    assert(epoll_ctl(writer, EPOLL_CTL_MOD, alias, &out) == 0);
    assert(epoll_wait(writer, &got, 1, 0) == 1);
    assert(epoll_ctl(writer, EPOLL_CTL_DEL, alias, NULL) == 0);
    assert(epoll_wait(writer, &got, 1, 0) == 0);
    assert(epoll_ctl(writer, EPOLL_CTL_ADD, alias, &out) == 0); // DEL 后同 fd 可以再次注册。
    assert(close(alias) == 0); // 关闭注册的别名，需要撤销它对原连接的兴趣。
    assert(epoll_wait(writer, &got, 1, 0) == 0);
    assert(epoll_wait(reader, &got, 1, 0) == 0);
    assert(epoll_ctl(writer, EPOLL_CTL_ADD, fd, &out) == 0);
    assert(close(writer) == 0); // 销毁一个 epoll 也必须重新合并剩余兴趣。
    assert(epoll_wait(reader, &got, 1, 0) == 0);
    assert(epoll_ctl(reader, EPOLL_CTL_MOD, fd, &out) == 0);
    assert(epoll_wait(reader, &got, 1, 100) == 1 && got.data.u64 == 22);
    assert(close(reader) == 0 && close(fd) == 0);
    puts("epoll interest ADD/MOD/DEL, multiple epolls, dup-close, destroy: PASS");
}
// 小 maxevents 不能让链表后部 socket 或原生管道永远得不到服务。
static void test_epoll_fairness(void) {
    int ep = epoll_create1(0), pipes[2];
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    assert(ep >= 0 && a >= 0 && b >= 0 && pipe(pipes) == 0);
    struct epoll_event ev = {.events = EPOLLOUT, .data.u64 = 1}, got;
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, a, &ev) == 0);
    ev.data.u64 = 2;
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, b, &ev) == 0);
    ev.events = EPOLLIN; ev.data.u64 = 4;
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, pipes[0], &ev) == 0);
    assert(write(pipes[1], "x", 1) == 1);
    unsigned seen = 0;
    for (int i = 0; i < 6; i++) {
        assert(epoll_wait(ep, &got, 1, 0) == 1);
        seen |= got.data.u64;
    }
    assert(seen == 7); // 三项一直就绪，必须都能轮到。
    assert(epoll_ctl(ep, EPOLL_CTL_DEL, pipes[0], NULL) == 0);
    close(pipes[0]); close(pipes[1]); close(a); close(b); close(ep);
    puts("epoll maxevents=1, managed/native fairness: PASS");
}
/* 所属线程之外只能操作普通内核 fd；拒绝访问不能破坏原连接或 epoll。 */
struct owner_test { int fd, epfd, watched, wake; };
static void *foreign_thread(void *arg) {
    struct owner_test *t = arg;
    char byte;
    struct epoll_event event = {.events = EPOLLIN};
    struct pollfd p = {.fd = t->fd, .events = POLLIN};
    struct ustack_tcp_info info;
    assert(ustack_init() == -1 && errno == EPERM);
    assert(socket(AF_INET, SOCK_DGRAM, 0) == -1 && errno == EPERM);
    for (int i = 0; i < 1000; i++)
        assert(read(t->fd, &byte, 1) == -1 && errno == EPERM);
    assert(write(t->fd, "x", 1) == -1 && errno == EPERM);
    assert(close(t->fd) == -1 && errno == EPERM);
    assert(fcntl(t->fd, F_GETFD) == -1 && errno == EPERM);
    assert(dup(t->fd) == -1 && errno == EPERM);
    assert(ustack_tcp_info(t->fd, &info) == -1 && errno == EPERM);
    assert(epoll_wait(t->epfd, &event, 1, 0) == -1 && errno == EPERM);
    assert(epoll_ctl(t->epfd, EPOLL_CTL_DEL, t->fd, NULL) == -1 && errno == EPERM);
    assert(close(t->epfd) == -1 && errno == EPERM);
    assert(close(t->watched) == -1 && errno == EPERM);
    assert(poll(&p, 1, 0) == -1 && errno == EPERM);
    fd_set reads;
    FD_ZERO(&reads); FD_SET(t->fd, &reads);
    struct timeval zero = {0};
    assert(select(t->fd + 1, &reads, NULL, NULL, &zero) == -1 && errno == EPERM);
    errno = 0; ustack_stop(); assert(errno == EPERM);

    char path[] = "/tmp/ustack-owner-XXXXXX";
    int file = mkstemp(path), pipes[2], ep = epoll_create1(0);
    assert(file >= 0 && ep >= 0 && pipe(pipes) == 0);
    assert(unlink(path) == 0);
    assert(write(file, "f", 1) == 1 && lseek(file, 0, SEEK_SET) == 0);
    assert(read(file, &byte, 1) == 1 && byte == 'f');
    assert(dup2(file, t->fd) == -1 && errno == EPERM);
    assert(dup2(file, t->epfd) == -1 && errno == EPERM);
    event = (struct epoll_event){.events = EPOLLIN, .data.u64 = 9876};
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, pipes[0], &event) == 0);
    assert(write(pipes[1], "p", 1) == 1);
    assert(epoll_wait(ep, &event, 1, 100) == 1 && event.data.u64 == 9876);
    assert(close(file) == 0 && close(ep) == 0);
    assert(close(pipes[0]) == 0 && close(pipes[1]) == 0);
    assert(write(t->wake, "w", 1) == 1);
    return NULL;
}
static void test_single_owner(void) {
    int pipes[2], second = epoll_create1(0);
    struct owner_test test = {.fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0),
                              .epfd = epoll_create1(0)};
    assert(test.fd >= 0 && test.epfd >= 0 && second >= 0 && pipe(pipes) == 0);
    test.watched = pipes[0]; test.wake = pipes[1];
    struct epoll_event event = {.events = EPOLLIN, .data.u64 = 12345};
    assert(epoll_ctl(test.epfd, EPOLL_CTL_ADD, pipes[0], &event) == 0);
    assert(epoll_ctl(second, EPOLL_CTL_ADD, pipes[0], &event) == 0);
    assert(epoll_ctl(second, EPOLL_CTL_DEL, pipes[0], NULL) == 0);
    assert(epoll_ctl(test.epfd, EPOLL_CTL_ADD, test.fd, &event) == 0);
    pthread_t thread;
    assert(pthread_create(&thread, NULL, foreign_thread, &test) == 0);
    assert(epoll_wait(test.epfd, &event, 1, 2000) == 1 && event.data.u64 == 12345);
    assert(pthread_join(thread, NULL) == 0);
    char byte;
    assert(read(pipes[0], &byte, 1) == 1 && byte == 'w');
    event = (struct epoll_event){.events = EPOLLOUT, .data.u64 = 42};
    assert(epoll_ctl(test.epfd, EPOLL_CTL_MOD, test.fd, &event) == 0);
    assert(epoll_wait(test.epfd, &event, 1, 0) == 1 && event.data.u64 == 42);

    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        assert(close(test.epfd) == 0 && close(test.fd) == 0);
        assert(socket(AF_INET, SOCK_DGRAM, 0) == -1 && errno == ENOTSUP);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(epoll_wait(test.epfd, &event, 1, 0) == 1 && event.data.u64 == 42);
    close(test.fd); close(test.epfd); close(second); close(pipes[0]); close(pipes[1]);
    puts("single owner, foreign-thread rejection, background file/native epoll, fork isolation: PASS");
}
int main(void) { // 函数入口：应用或测试的 main 入口，从这里初始化资源并执行主循环/断言
    assert(ustack_init() == 0); // 初始化真实 DPDK 协议栈；失败即终止测试。
    test_epoll_registry();
    test_single_owner();
    test_epoll_fairness();
    test_epoll_interest(); // 先验证新加入的兴趣缓存不会改变应用可观察的事件。
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0); // fd 是托管 TCP 通知 fd；应用请求非阻塞和 exec 时自动关闭。
    assert(fd >= 0 && (fcntl(fd, F_GETFL) & O_NONBLOCK)); // 验证创建成功，且应用通过 fcntl 能看到 O_NONBLOCK。
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(9000)}; // peer 是对端 IPv4 地址结构，TCP 服务端口为网络序 9000。
    inet_pton(AF_INET, "192.168.0.2", &peer.sin_addr); // 把对端 namespace 的 IP 写进 peer.sin_addr。
    assert(connect(fd, (void *)&peer, sizeof(peer)) == -1 && errno == EINPROGRESS); // 非阻塞 connect 应返回 EINPROGRESS，握手由当前线程继续推进。
    struct pollfd pollfd = {.fd = fd, .events = POLLOUT}; // pollfd 表示本次等待 fd 的可写事件；不包含业务数据。
    assert(poll(&pollfd, 1, 10000) == 1 && (pollfd.revents & POLLOUT)); // 最多等待十秒，验证握手结束产生可写通知。
    int error = -1; // error 先设哨兵值 -1，防止误把没有写回的输出当作成功。
    socklen_t length = sizeof(error); // length 是 getsockopt 输入/输出缓冲长度。
    assert(getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0); // 可写后必须读取 SO_ERROR；零才表示 connect 真正成功。
    int alias = fcntl(fd, F_DUPFD_CLOEXEC, 100); // alias 是同一连接的新 fd，编号至少 100，并带 CLOEXEC。
    assert(alias >= 100); // 验证 dup 分支返回符合下限的新编号。
    close(fd); // 关闭原编号，验证同一连接仍由 alias 持有。
    fd = alias; // 后续用 alias 操作同一个连接对象。
    int blocking = 0; // blocking=0 是 FIONBIO 的输入，表示恢复阻塞模式。
    assert(ioctl(fd, FIONBIO, &blocking) == 0); // 通过 ioctl 修改应用层非阻塞标记。
    assert(!(fcntl(fd, F_GETFL) & O_NONBLOCK)); // 验证 fcntl 读到的 O_NONBLOCK 已被清除。
    char first[] = "vec", second[] = "tor", data[6]; // first/second 是两个三字节发送片段；data 是六字节回显接收缓冲。
    struct iovec iov[] = {{first, 3}, {second, 3}}; // iov 描述两个缓冲的地址与字节数，合并后是 vector。
    assert(writev(fd, iov, 2) == 6); // 验证 writev 可以把两段排入同一 TCP 字节流。
    assert(recv(fd, data, sizeof(data), MSG_WAITALL) == 6 && !memcmp(data, "vector", 6)); // MSG_WAITALL 等齐六字节，再检查二进制内容是否为 vector。
    int ep = epoll_create1(EPOLL_CLOEXEC), pipes[2]; // ep 是原生 epoll 实例；pipes 保存原生管道的读端和写端。
    assert(ep >= 0 && pipe(pipes) == 0); // 验证 epoll 和管道创建成功。
    struct epoll_event event = {.events = EPOLLIN, .data.u64 = 0x123456789abcdef0ULL}; // event 注册读兴趣，并保存应用自定义 64 位标记；该值必须完整返回。
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == 0); // 把托管 TCP fd 加入 epoll。
    event.data.u64 = 0xfedcba9876543210ULL; // 给原生管道使用另一标记，区分两个事件来源。
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, pipes[0], &event) == 0); // 同一个 epoll 也注册原生管道读端。
    assert(write(pipes[1], "p", 1) == 1); // 向管道写一个字节，制造原生 fd 的可读事件。
    struct epoll_event out[4]; // out 保存最多四个返回事件。
    int count = epoll_wait(ep, out, 4, 1000); // count 是一秒内得到的就绪事件数。
    assert(count == 1 && out[0].data.u64 == event.data.u64); // 此时仅管道应就绪，返回 data 必须是管道原来的标记。
    assert(read(pipes[0], data, 1) == 1); // 消费管道字节，清除该读事件。
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2}; // msg 引用同一组 iov，验证 sendmsg 的向量收集路径。
    assert(sendmsg(fd, &msg, MSG_NOSIGNAL) == 6); // 发送六字节，MSG_NOSIGNAL 防止错误时产生 SIGPIPE。
    count = epoll_wait(ep, out, 4, 1000); // 等待 TCP 回显到达后触发托管 fd 的读事件。
    assert(count == 1 && out[0].data.u64 == 0x123456789abcdef0ULL); // 返回标记必须与 TCP 注册时一致，不能被内部 eventfd 指针覆盖。
    assert(recv(fd, data, 6, MSG_WAITALL) == 6 && !memcmp(data, "vector", 6)); // 消费并核对 TCP 回显内容。
    close(ep); // 关闭 epoll 实例并清理包装注册项。
    close(pipes[0]); // 关闭管道读端。
    close(pipes[1]); // 关闭管道写端。
    assert(shutdown(fd, SHUT_WR) == 0); // 关闭 TCP 发送方向，已排队数据后由后续 us_step 发送 FIN。
    assert(recv(fd, data, sizeof(data), 0) == 0); // 对端也关闭后 recv 应读到 EOF，返回零。
    close(fd); // 关闭最后一个 TCP fd 引用。
    fd = socket(AF_INET, SOCK_DGRAM, 0); // 创建阻塞 UDP socket，fd 改为新的托管通知编号。
    peer.sin_port = htons(9001); // 将对端端口改为 UDP 回显端口 9001。
    assert(connect(fd, (void *)&peer, sizeof(peer)) == 0); // UDP connect 只设置默认对端，不进行 TCP 握手。
    assert(send(fd, "abcdef", 6, 0) == 6); // 向默认对端发送六字节报文。
    assert(recv(fd, data, 2, MSG_PEEK) == 2 && !memcmp(data, "ab", 2)); // MSG_PEEK 只查看前两个字节，整条报文仍保留在接收队列。
    int available = -1; // available 是 FIONREAD 输出的报文长度，先设为 -1 哨兵。
    assert(ioctl(fd, FIONREAD, &available) == 0 && available == 6); // 验证 PEEK 后队头完整报文仍为六字节。
    assert(recv(fd, data, 2, MSG_TRUNC) == 6 && !memcmp(data, "ab", 2)); // MSG_TRUNC 实际复制两个字节，但返回原报文长度六，并消费整条报文。
    assert(send(fd, "", 0, 0) == 0 && recv(fd, data, sizeof(data), 0) == 0); // 验证零字节 UDP 报文能发送和接收；返回零在这里不代表 TCP EOF。
    close(fd); // 关闭 UDP fd 并释放报文队列。
    puts("nonblocking connect, SO_ERROR, dup, read/writev, sendmsg, mixed epoll, UDP " // 打印标准 socket 适配、混合 epoll 和 UDP 特殊语义测试的通过信息。
         "PEEK/TRUNC/empty: PASS"); // 与上一行拼成完整 PASS 提示。
    test_no_kernel_epoll();
} // 结束main 函数
