# 可选测试工具，不改变原来 libustack.so 的目标、源码或导出接口。
# RDMA 程序单独复用设备层，--wrap 把设备收包交给它自己的 RoCE 解析器。
include Makefile

.PHONY: five-class-tools
five-class-tools: build/bench_http build/roce_verbs build/roce_dpdk

build/bench_http: tests/bench_http.c | build
	$(CC) -std=gnu11 -O2 -g -Wall -Wextra -Werror $< -o $@

build/roce_verbs: tests/roce_verbs.c tests/roce_common.h | build
	$(CC) -std=gnu11 -O2 -g -Wall -Wextra -Werror $< -libverbs -o $@

build/roce_dpdk: tests/roce_dpdk.c tests/roce_common.h build/dpdk_io.o build/af_xdp_driver.o build/packet_gso_driver.o | build
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/roce_dpdk.c build/dpdk_io.o build/af_xdp_driver.o build/packet_gso_driver.o -o $@ -L$(DPDK_BUILD)/lib $(DPDK_LIBS) -lbpf -lelf -ldeflate -pthread -ldl -lnuma -lrt -lm -Wl,--wrap=us_network_input_checked
