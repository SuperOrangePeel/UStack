#ifndef USTACK_DPDK_IO_H
#define USTACK_DPDK_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { US_IO_BURST = 64 }; // 设备暂存、RX 数组和 AF_XDP 驱动共用的一轮批量上限。
enum us_backend {
    US_BACKEND_AF_PACKET,
    US_BACKEND_AF_XDP,
    US_BACKEND_VIRTIO,
    US_BACKEND_PACKET_GSO
};

/* 设备能力不携带 DPDK 类型，协议模块只关心哪些工作可以交给设备。 */
struct us_offload_caps {
    bool ipv4_checksum, tcp_checksum, tcp_segmentation;
    bool shared_payload;
};
struct us_tx_metadata {
    uint16_t l2_len, l3_len, l4_len, mss;
    bool ipv4_checksum, tcp_checksum, segmentation;
    void *payload_reference; // 可选的已注册发送缓存；设备层负责为每次提交增加引用。
};

/* 设备层接口：只处理完整以太网帧，不管理 TCP/UDP socket。
 * port、mbuf 池、TX 暂存数组由 dpdk_io.c 私有持有。
 * 初始化、收发和停止都由唯一所属线程执行，不使用运行时全局锁。
 */

/* iface/cpus 由 runtime.c 选取，只在本次调用中使用。
 * 成功返回 0，并输出六字节 MAC；失败返回 -1，错误码放在 errno。
 * 调用者负责把结果存入协议栈状态，设备层不直接修改全局 us。
 */
int us_dpdk_start(const char *iface, const char *cpus, enum us_backend backend, bool offload,
                  uint8_t mac_out[6]);
struct us_offload_caps us_dpdk_offloads(void);
/* 大缓存可由 mbuf 持有，普通后端回退 malloc。reference 是设备层的透明句柄。
 * TCP ACK 释放一份引用；TX 描述符独立持有引用，二者可以按任意先后顺序完成。 */
uint8_t *us_tx_data_alloc(unsigned capacity, void **reference);
void us_tx_data_free(uint8_t *data, void *reference);
void us_dpdk_stop(void);

/* 取一批帧，同线程调用 us_network_input 解析，最后释放 RX mbuf。 */
unsigned us_dpdk_receive(void);

/* 复制帧到 TX 暂存数组。返回 0 后，帧副本由设备层提交或释放；
 * 返回 -1 则本次没有接收该帧，上层决定是否重试。
 */
int us_frame_send(const uint8_t *frame, size_t len);
/* 首部进入最终 mbuf；有 payload_reference 时引用载荷切片，否则复制载荷。
 * 提交失败不消费调用者的存储引用；成功后设备持有独立引用。 */
int us_frame_sendv(const void *header, size_t header_len, const void *data, size_t len,
                   const struct us_tx_metadata *metadata);
void us_dpdk_flush(void);

#endif
