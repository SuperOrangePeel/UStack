/* UDP 客户端：发送一条报文，核对来源地址、长度和内容，再进行下一轮。
 * 默认不自动重发：超时就是本次测试失败，避免把 UDP 演示成可靠传输。 */
#include "example_common.h"
#include <errno.h>
#include <stdio.h>

int main(int argc, char **argv) {
    struct ex_options options;
    int parsed = ex_client_options(argc, argv, &options, 1, 1, SOCK_DGRAM);
    if (parsed) return parsed < 0 ? 2 : 0;
    if (ex_stack_start()) { perror("stack init"); return 1; }
    struct ex_connection *client = ex_connections_new(&options);
    if (!client) { perror("allocate"); ex_stack_stop(); return 1; }
    client->fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (client->fd < 0 || ex_socket_timeouts(client->fd, options.timeout_ms, options.timeout_ms))
        ex_fail(client, "UDP setup");

    while (!client->failed && client->completed < options.rounds) {
        ex_prepare_round(client, &options);
        ssize_t n;
        do { n = sendto(client->fd, client->expected, options.bytes, 0,
                        (void *)&options.peer, sizeof(options.peer)); }
        while (n < 0 && errno == EINTR);
        if (n != (ssize_t)options.bytes) { ex_fail(client, "sendto"); break; }
        struct sockaddr_in peer;
        socklen_t peer_size = sizeof(peer);
        do { n = recvfrom(client->fd, client->reply, options.bytes + 1, MSG_TRUNC,
                          (void *)&peer, &peer_size); }
        while (n < 0 && errno == EINTR);
        if (n < 0) ex_fail(client, "recvfrom");
        else if (peer_size != sizeof(peer) || peer.sin_family != AF_INET ||
                 peer.sin_addr.s_addr != options.peer.sin_addr.s_addr ||
                 peer.sin_port != options.peer.sin_port)
            ex_fail_text(client, "unexpected UDP peer");
        else if ((size_t)n != options.bytes) ex_fail_text(client, "UDP echo length mismatch");
        else ex_verify_round(client, &options);
    }
    int result = ex_summary(&options, client);
    ex_connections_free(client, 1);
    ex_stack_stop();
    return result;
}
