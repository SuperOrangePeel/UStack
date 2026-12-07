/* 入门版：一条 TCP 连接，阻塞发送一份数据，再收齐同样长度的回显。
 * 主线没有 epoll 或线程；短写/分次接收由共用工具累计处理。 */
#include "example_common.h"
#include <stdio.h>

int main(int argc, char **argv) {
    struct ex_options options;
    int parsed = ex_client_options(argc, argv, &options, 1, 1, SOCK_STREAM);
    if (parsed) return parsed < 0 ? 2 : 0;
    if (ex_stack_start()) { perror("stack init"); return 1; }
    struct ex_connection *client = ex_connections_new(&options);
    if (!client) { perror("allocate"); ex_stack_stop(); return 1; }

    client->fd = ex_tcp_connect(&options);
    if (client->fd < 0) ex_fail(client, "connect");
    while (!client->failed && client->completed < options.rounds) {
        ex_prepare_round(client, &options);
        if (ex_send_all(client->fd, client->expected, options.bytes)) ex_fail(client, "send");
        else if (ex_recv_exact(client->fd, client->reply, options.bytes)) ex_fail(client, "recv");
        else ex_verify_round(client, &options);
    }

    int result = ex_summary(&options, client);
    ex_connections_free(client, 1);
    ex_stack_stop();
    return result;
}
