/*
 * ============================================================================
 * UStack - 第 3 层：启动配置文件 ustack.conf 定位与解析
 * ----------------------------------------------------------------------------
 * 上游谁调我：runtime.c:initialize() ──▶ us_config_default_path() / us_config_load()
 * 设计要点：
 *   1. 用 __attribute__((constructor)) 在程序刚加载 libustack.so 时就拍下启动目录路径！
 *      原因：Redis 进 main() 后会 chdir() 到数据目录，如果等到第一次 socket() 才找 ./ustack.conf 会找不到！
 *   2. 纯函数式解析：先在局部结构体里全部校验通过再一次性拷贝给 out，不修改全局 us。
 * ============================================================================
 */

#include "config.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char config_path[PATH_MAX];
static int config_path_error;

enum config_key {
    CONFIG_IFACE,
    CONFIG_CPUS,
    CONFIG_IP,
    CONFIG_GATEWAY,
    CONFIG_TRACE,
    CONFIG_RTO_MS,
    CONFIG_CONNECT_TIMEOUT_MS,
    CONFIG_BACKEND,
    CONFIG_OFFLOAD,
    CONFIG_KEY_COUNT
};

/* 动态库加载瞬间立刻锁定启动目录下的 ustack.conf 绝对路径（早于应用 main() 执行） */
__attribute__((constructor)) static void remember_config_path(void) {
    const char filename[] = "/ustack.conf";
    if (!getcwd(config_path, sizeof(config_path) - sizeof(filename))) {
        config_path_error = errno;
        return;
    }
    strcat(config_path, filename);
}

/* 返回动态库加载时锁定的 ustack.conf 绝对路径（不受 Redis 后续 chdir 影响） */
const char *us_config_default_path(void) {
    if (config_path_error) {
        errno = config_path_error;
        return NULL;
    }
    return config_path;
}

/* 原地去除字符串首尾空白字符，返回指向第一个非空白字符的指针 */
static char *trim(char *text) {
    while (isspace((unsigned char)*text))
        text++;
    char *end = text + strlen(text);
    while (end > text && isspace((unsigned char)end[-1]))
        *--end = '\0';
    return text;
}

/* 严格解析无符号十进制整数并检查范围 [low, high]，拒绝负数、溢出和尾随非法字符 */
static int parse_number(const char *value, unsigned low, unsigned high, unsigned *out) {
    if (!*value)
        return -1;
    for (const char *p = value; *p; p++)
        if (!isdigit((unsigned char)*p))
            return -1;
    errno = 0;
    unsigned long number = strtoul(value, NULL, 10);
    if (errno || number < low || number > high)
        return -1;
    *out = (unsigned)number;
    return 0;
}

/* 解析单个 key=value；用 seen_keys 位图拦截重复配置项，防止后面悄悄覆盖前面 */
static int set_option(struct us_config *config, const char *key, const char *value,
                      unsigned *seen_keys) {
    static const char *keys[CONFIG_KEY_COUNT] = {[CONFIG_IFACE] = "iface",
                                                 [CONFIG_CPUS] = "cpus",
                                                 [CONFIG_IP] = "ip",
                                                 [CONFIG_GATEWAY] = "gateway",
                                                 [CONFIG_TRACE] = "trace",
                                                 [CONFIG_RTO_MS] = "rto_ms",
                                                 [CONFIG_CONNECT_TIMEOUT_MS] = "connect_timeout_ms",
                                                 [CONFIG_BACKEND] = "backend",
                                                 [CONFIG_OFFLOAD] = "offload"};
    unsigned index = 0;
    while (index < sizeof(keys) / sizeof(keys[0]) && strcmp(key, keys[index]))
        index++;
    if (index == sizeof(keys) / sizeof(keys[0]) || (*seen_keys & (1u << index)))
        return -1;

    unsigned number;
    switch (index) {
    case CONFIG_IFACE:
        if (!*value || strlen(value) >= sizeof(config->iface))
            return -1;
        strcpy(config->iface, value);
        break;
    case CONFIG_CPUS:
        if (!*value || strlen(value) >= sizeof(config->cpus) ||
            strspn(value, "0123456789,-") != strlen(value))
            return -1;
        strcpy(config->cpus, value);
        break;
    case CONFIG_IP:
        if (inet_pton(AF_INET, value, &config->ip) != 1)
            return -1;
        break;
    case CONFIG_GATEWAY:
        config->gateway = 0;
        if (*value && inet_pton(AF_INET, value, &config->gateway) != 1)
            return -1;
        break;
    case CONFIG_TRACE:
        if (parse_number(value, 0, 1, &number) < 0)
            return -1;
        config->trace = number != 0;
        break;
    case CONFIG_RTO_MS:
        if (parse_number(value, 100, 60000, &config->min_rto_ms) < 0)
            return -1;
        break;
    case CONFIG_BACKEND:
        if (!strcmp(value, "af_packet"))
            config->backend = US_BACKEND_AF_PACKET;
        else if (!strcmp(value, "af_xdp"))
            config->backend = US_BACKEND_AF_XDP;
        else if (!strcmp(value, "packet_gso"))
            config->backend = US_BACKEND_PACKET_GSO;
        else if (!strcmp(value, "virtio_user"))
            config->backend = US_BACKEND_VIRTIO;
        else
            return -1;
        break;
    case CONFIG_OFFLOAD:
        if (parse_number(value, 0, 1, &number) < 0)
            return -1;
        config->offload = number != 0;
        break;
    case CONFIG_CONNECT_TIMEOUT_MS:
        if (parse_number(value, 100, 300000, &config->connect_timeout_ms) < 0)
            return -1;
        break;
    }
    *seen_keys |= 1u << index;
    return 0;
}

/* 解析完整配置文件：iface / cpus / ip 三项必填，其余项有合理默认值 */
int us_config_load(const char *path, struct us_config *out) {
    if (!path || !out) {
        errno = EINVAL;
        return -1;
    }
    FILE *file = fopen(path, "r");
    if (!file) {
        int error = errno;
        fprintf(stderr, "[ustack] cannot read %s: %s\n", path, strerror(error));
        errno = error;
        return -1;
    }

    struct us_config config = {.min_rto_ms = 1000, .connect_timeout_ms = 30000, .offload = true};
    char line[512];
    unsigned seen_keys = 0, line_number = 0;
    int result = -1, error = EINVAL;

    while (fgets(line, sizeof(line), file)) {
        line_number++;
        if (strlen(line) == sizeof(line) - 1 && !strchr(line, '\n')) {
            fprintf(stderr, "[ustack] %s:%u: line too long\n", path, line_number);
            goto done;
        }
        char *comment = strchr(line, '#');
        if (comment)
            *comment = '\0';
        char *key = trim(line);
        if (!*key)
            continue;
        char *equals = strchr(key, '=');
        if (!equals) {
            fprintf(stderr, "[ustack] %s:%u: expected key=value\n", path, line_number);
            goto done;
        }
        *equals = '\0';
        char *value = trim(equals + 1);
        key = trim(key);
        if (set_option(&config, key, value, &seen_keys) < 0) {
            fprintf(stderr, "[ustack] %s:%u: invalid, unknown or duplicate setting '%s'\n", path,
                    line_number, key);
            goto done;
        }
    }

    if (ferror(file)) {
        error = errno ? errno : EIO;
        goto done;
    }
    unsigned required = (1u << CONFIG_IFACE) | (1u << CONFIG_CPUS) | (1u << CONFIG_IP);
    if ((seen_keys & required) != required) {
        fprintf(stderr, "[ustack] %s: iface, cpus and ip are required\n", path);
        goto done;
    }

    *out = config;
    result = 0;
done:
    fclose(file);
    if (result < 0)
        errno = error;
    return result;
}
