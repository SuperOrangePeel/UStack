/* 多连接阻塞版：先建立并保持 N 条连接，每轮先向全部连接发送，再逐条收齐回显。
 * 同时存在多条连接，但 connect 和等待仍按顺序执行；用于理解连接独立性。
 * 每轮每连接最多 32KiB，避免“大量写入后才读”造成双方缓冲互相堵住。 */
#include "example_common.h"
#include <stdio.h>

int main(int argc, char **argv) {
    struct ex_options options;
    int parsed = ex_client_options(argc, argv, &options, 4, 256, SOCK_STREAM);
    if (parsed) return parsed < 0 ? 2 : 0;
    if (ex_stack_start()) { perror("stack init"); return 1; }
    struct ex_connection *clients = ex_connections_new(&options);
    if (!clients) { perror("allocate"); ex_stack_stop(); return 1; }

    for (unsigned i = 0; i < options.connections; i++) {
        clients[i].fd = ex_tcp_connect(&options);
        if (clients[i].fd < 0) ex_fail(&clients[i], "connect");
    }
    for (unsigned round = 0; round < options.rounds; round++) {
        for (unsigned i = 0; i < options.connections; i++) {
            struct ex_connection *client = &clients[i];
            if (client->failed) continue;
            ex_prepare_round(client, &options);
            if (ex_send_all(client->fd, client->expected, options.bytes)) ex_fail(client, "send");
        }
        for (unsigned i = 0; i < options.connections; i++) {
            struct ex_connection *client = &clients[i];
            if (client->failed) continue;
            if (ex_recv_exact(client->fd, client->reply, options.bytes)) ex_fail(client, "recv");
            else ex_verify_round(client, &options);
        }
    }

    int result = ex_summary(&options, clients);
    ex_connections_free(clients, options.connections);
    ex_stack_stop();
    return result;
}
