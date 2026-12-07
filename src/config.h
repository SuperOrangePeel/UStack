#ifndef USTACK_CONFIG_H
#define USTACK_CONFIG_H

#include "dpdk_io.h"
#include <stdbool.h>
#include <stdint.h>

/* 启动配置的值对象：config.c 解析并校验，runtime.c 接收并保存。
 * 不引用全局 us，也不操作网卡；地址为网络字节序，超时单位为毫秒。
 */
struct us_config {
    char iface[16];
    char cpus[128];
    uint32_t ip, gateway;
    bool trace;
    enum us_backend backend;
    bool offload; // 默认按设备能力启用；offload=0 强制软件校验和、MSS 分段。
    unsigned min_rto_ms, connect_timeout_ms;
};

/* 库加载时记录的启动目录/ustack.conf，之后 chdir 不改变它。
 * 返回 NULL 或 load 返回 -1 时，errno 给出失败原因。
 */
const char *us_config_default_path(void);
int us_config_load(const char *path, struct us_config *out);

#endif
