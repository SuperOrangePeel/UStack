#ifndef EXAMPLE_COMMON_H
#define EXAMPLE_COMMON_H

/* 示例共用的参数、测试数据和错误处理工具。
 * 各个 main 保留连接和收发流程；这里不实现 epoll 或线程调度。 */
#include <arpa/inet.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define EX_TCP_MAX_BYTES 32768u
#define EX_UDP_MAX_BYTES 1472u

struct ex_options {
    struct sockaddr_in peer;
    unsigned connections, rounds, timeout_ms;
    size_t bytes;
    const char *message;
    bool quiet;
};

/* 每条测试连接独占期望数据、接收缓冲和进度；TCP recv 可以分多次完成。 */
struct ex_connection {
    int fd;
    unsigned id, completed;
    unsigned char *expected, *reply;
    size_t sent, received;
    bool failed, connecting;
    uint32_t interest;
    uint64_t deadline_ms;
    char failure[160];
};

/* 用户态构建初始化 libustack；内核构建是空操作，应用主线完全相同。 */
int ex_stack_start(void);
void ex_stack_stop(void);
const char *ex_backend(void);
uint64_t ex_now_ms(void);

/* 返回 0 表示参数有效，1 表示已显示帮助，-1 表示错误。 */
int ex_client_options(int argc, char **argv, struct ex_options *options,
                      unsigned default_connections, unsigned max_connections, int type);
int ex_server_options(int argc, char **argv, unsigned default_port,
                      unsigned *port, bool *verbose);
int ex_socket_timeouts(int fd, unsigned recv_ms, unsigned send_ms);
int ex_tcp_options(int fd, unsigned timeout_ms);
int ex_tcp_connect(const struct ex_options *options);
int ex_send_all(int fd, const void *data, size_t bytes);
int ex_recv_exact(int fd, void *data, size_t bytes);

struct ex_connection *ex_connections_new(const struct ex_options *options);
void ex_connections_free(struct ex_connection *connections, unsigned count);
void ex_prepare_round(struct ex_connection *connection, const struct ex_options *options);
bool ex_verify_round(struct ex_connection *connection, const struct ex_options *options);
void ex_fail(struct ex_connection *connection, const char *operation);
void ex_fail_text(struct ex_connection *connection, const char *reason);
int ex_summary(const struct ex_options *options, const struct ex_connection *connections);

#endif
