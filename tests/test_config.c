// 配置回归：解析和默认值、失败不修改输出、坏配置拒绝、启动路径不随 chdir 改变。
// 只测试 config.c，不需要 DPDK、网卡或 namespace。
#include "config.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char required[] = "iface=test-s\ncpus=0-3,8\nip=192.168.0.119\n";

// 每个案例独立重写临时配置，避免依赖用户实际编辑的配置文件。
static void write_config(const char *text) {
    FILE *file = fopen("ustack.conf", "w");
    assert(file && fputs(text, file) >= 0);
    assert(fclose(file) == 0);
}

// 解析失败必须保持调用者的旧配置原样，不能发布半份启动参数。
static void reject(const char *text) {
    struct us_config config, before;
    memset(&config, 0xa5, sizeof(config));
    memcpy(&before, &config, sizeof(before));
    write_config(text);
    assert(us_config_load("ustack.conf", &config) == -1 && errno == EINVAL);
    assert(!memcmp(&config, &before, sizeof(config)));
}

// 在临时目录验证配置行为；结束后恢复工作目录，删除本测试创建的文件。
int main(void) {
    int original_directory = open(".", O_RDONLY | O_DIRECTORY);
    assert(original_directory >= 0);
    const char *path = us_config_default_path();
    assert(path && path[0] == '/');
    char startup_path[PATH_MAX];
    strcpy(startup_path, path);
    char directory[] = "/tmp/ustack-config-XXXXXX";
    assert(mkdtemp(directory) && chdir(directory) == 0);
    assert(!strcmp(us_config_default_path(), startup_path));

    struct us_config config;
    assert(us_config_load("missing.conf", &config) == -1 && errno == ENOENT);
    write_config(required);
    assert(us_config_load("ustack.conf", &config) == 0);
    assert(!strcmp(config.iface, "test-s") && !strcmp(config.cpus, "0-3,8"));
    assert(config.ip == inet_addr("192.168.0.119") && !config.gateway && !config.trace);
    assert(config.min_rto_ms == 1000 && config.connect_timeout_ms == 30000 && config.backend == US_BACKEND_AF_PACKET);

    write_config(" # comment\n iface = test-s # link\n cpus = 8\n ip = 192.168.0.119\n"
                 "gateway = 192.168.0.1\ntrace=1\nrto_ms=300\nbackend=af_xdp\nconnect_timeout_ms=20000");
    assert(us_config_load("ustack.conf", &config) == 0);
    assert(config.gateway == inet_addr("192.168.0.1") && config.trace && config.backend == US_BACKEND_AF_XDP);
    assert(config.min_rto_ms == 300 && config.connect_timeout_ms == 20000);

    write_config("iface=test-s\ncpus=0\nip=192.168.0.119\nbackend=virtio_user\noffload=0\n");
    assert(us_config_load("ustack.conf", &config) == 0);
    assert(config.backend == US_BACKEND_VIRTIO && !config.offload);
    const char *bad_options[] = {
        "offload=2\n", "offload=1\noffload=0\n", "typo=1\n", "iface=again\n", "gateway=bad-ip\n", "trace=2\n",
        "rto_ms=-1\n", "rto_ms=99\n", "rto_ms=60001\n", "rto_ms=1x\n",
        "rto_ms=999999999999999999999999999999\n", "connect_timeout_ms=300001\n",
        "trace=0\ntrace=1\n", "missing-equals\n", "backend=bad\n",
        "backend=af_packet\nbackend=af_xdp\n"
    };
    char text[1024];
    for (unsigned i = 0; i < sizeof(bad_options) / sizeof(bad_options[0]); i++) {
        snprintf(text, sizeof(text), "%s%s", required, bad_options[i]);
        reject(text);
    }
    reject("iface=test-s\ncpus=0\n");
    reject("iface=test-s\ncpus=0\nip=bad-ip\n");
    reject("iface=0123456789abcdef\ncpus=0\nip=192.168.0.119\n");
    reject("iface=test-s\ncpus=bad\nip=192.168.0.119\n");
    memset(text, 'a', sizeof(text) - 1);
    text[sizeof(text) - 1] = '\0';
    reject(text);

    assert(unlink("ustack.conf") == 0 && fchdir(original_directory) == 0);
    close(original_directory);
    assert(rmdir(directory) == 0);
    puts("config file values/defaults, whitespace/comments, errors/duplicates/bounds, startup path: PASS");
    return 0;
}
