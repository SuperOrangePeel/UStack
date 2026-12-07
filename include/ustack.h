#ifndef USTACK_H
#define USTACK_H

// TCP/UDP 由本栈处理，fd 由 eventfd 占位；全部托管 socket/epoll 和 stop 归一个线程。
// 首次 init/socket/epoll_create 确定所属线程，其他线程返回 EPERM；后台普通文件 I/O 保持原生。
// fork 子进程禁用继承的栈；信号处理函数只设退出标志，不能重入 API。线程约定见 src/owner.h。

#include <stddef.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/types.h>

// 生命周期：初始化只做一次；停止时由调用线程尝试排空，再释放资源。
int ustack_init(void);
void ustack_stop(void);

// 对象与连接：返回的 fd 对应用户态 us_socket，监听对象与已建立连接是不同对象。
int ustack_socket(int domain, int type, int protocol);
int ustack_bind(int fd, const struct sockaddr *addr,
                socklen_t len); // 检查绑定地址/端口冲突，绑定用户态 IPv4 或分配临时端口
int ustack_listen(int fd, int backlog);
int ustack_accept(int fd, struct sockaddr *addr, socklen_t *len, int flags);
int ustack_connect(int fd, const struct sockaddr *addr, socklen_t len);

// 数据接口：send 排入待发队列；recv 消费接收缓冲；阻塞等待会推进协议栈。
ssize_t ustack_send(int fd, const void *data, size_t len, int flags);
ssize_t ustack_recv(int fd, void *data, size_t len, int flags);
ssize_t ustack_sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *addr,
                      socklen_t addrlen);
// us_step 推进实际发送
ssize_t ustack_recvfrom(int fd, void *data, size_t len, int flags, struct sockaddr *addr,
                        socklen_t *addrlen);

// 关闭：SHUT_WR 把 FIN 排在已有数据后；最后一个 fd 关闭才结束应用引用。
int ustack_shutdown(int fd, int how);
int ustack_close(int fd); // 关闭一个 fd 别名；最后一个引用关闭才开始连接 FIN/回收流程
int ustack_is_socket(int fd); // 判断 fd 是否由本栈托管，供 libc hook 选择用户态或原生路径

// 地址、选项与 fd 属性；具体支持范围见 socket.c 的选项分支。
int ustack_getsockname(int fd, struct sockaddr *addr, socklen_t *len);
int ustack_getpeername(int fd, struct sockaddr *addr, socklen_t *len);
int ustack_setsockopt(int fd, int level, int name, const void *value, socklen_t len);
int ustack_getsockopt(int fd, int level, int name, void *value, socklen_t *len);
int ustack_set_nonblock(int fd, int enabled);
int ustack_get_flags(int fd);

// 事件接口：托管 socket 的注册及就绪检查在用户态完成，普通 fd 仍查询内核。
// epfd 必须由本库包装的 epoll_create/epoll_create1 创建；不接管 syscall 创建的原生实例。
int ustack_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
int ustack_epoll_wait(int epfd, struct epoll_event *events, int count, int timeout);

// 只读 TCP 快照。序号为主机数值，窗口/在途量按字节计，RTO 按毫秒计。
struct ustack_tcp_info {
    uint32_t snd_una, snd_nxt, rcv_nxt, cwnd, ssthresh, peer_window;
    uint32_t in_flight, rto_ms, retransmissions, duplicate_acks;
};
int ustack_tcp_info(int fd, struct ustack_tcp_info *info);
#endif
