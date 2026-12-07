# UStack

**基于 C11 与 DPDK 的高性能用户态 TCP/IP 网络协议栈**

[![Language](https://img.shields.io/badge/language-C11-blue.svg)](#)
[![DPDK](https://img.shields.io/badge/DPDK-19.08-orange.svg)](#)
[![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-lightgrey.svg)](#)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

UStack 是一个轻量级、无锁化的用户态 TCP/IP 与 UDP 协议栈实现，编译为标准动态链接库 `libustack.so`。通过 `LD_PRELOAD` 透明劫持 POSIX Socket 与 `epoll / poll / select` 系统调用，UStack 使 **Redis、Nginx、iperf3、QUIC/HTTP3 (aioquic)** 等现有网络服务**无需修改一行源码**即可绕过 Linux 内核协议栈收发数据包；同一套 DPDK 设备抽象层同时可扩展承载用户态 **RoCEv2** 数据面。

---

## 核心特性

- **完整 TCP/UDP 协议栈实现**
  - **TCP 状态机与可靠性**：完整 11 状态生命周期（RFC 793）、滑动窗口与窗口扩大选项（RFC 7323）、`(wl1, wl2)` 乱序窗口防覆盖、PAWS 时间戳防回绕、有序不重叠乱序段重组链表（`ooo`）、乱序 `FIN` 延迟交付、RFC 5961 安全 `RST` 校验、零窗口探测与 Keepalive。
  - **拥塞控制与定时**：RFC 6582 **NewReno**（慢启动、基于字节累加器 `ca_credit` 的拥塞避免、3 次重复 ACK 快速重传、部分 ACK 连环恢复）、RFC 6298 动态 `SRTT / RTTVAR / RTO` 与单连接重传定时器、Karn RTT 采样规则与指数退避。
  - **L2 / L3 与 UDP**：以太网帧封装、IPv4、64 项 ARP 邻居缓存（O(1) 最近命中快路径）、ICMP Echo 应答、保留完整报文边界的 UDP 队列。
- **单线程独占无锁架构（Single-Owner / Run-to-Completion）**
  - 无后台协议线程、无运行时互斥锁，由应用主网络线程在 `epoll_wait / poll` 及阻塞 Socket I/O 中直接驱动 `us_step()` 完成收包、协议状态推进与发包刷新，消除跨核同步与锁竞争开销。
  - 通过真实内核 `eventfd` 占位防止托管 fd 与原生文件 fd 编号冲突；借助 64KB 原子 fd 角色表（`fd_roles[]`）与 `pthread_atfork` 安全隔离应用后台线程（如 Redis bio 线程）与 `fork()` 子进程。
- **热路径零拷贝与低延迟优化**
  - **零堆分配对象池**：512 槽 TCP 小段静态对象池（内嵌 1460B 载荷）+ 1024 槽 UDP 报文静态对象池，消除小包热路径 `malloc/free`。
  - **向量直写与快表查表**：`writev / sendmsg` 零中间拷贝直写发送队列；256 槽直接映射 O(1) 四元组 TCP 连接缓存；64 位宽字软件校验和；接收窗口更新节流。
  - **硬件/驱动卸载协商**：支持 `DEV_TX_OFFLOAD_IPV4_CKSUM` / `TCP_CKSUM` / `TCP_TSO`、`DEV_RX_OFFLOAD_TCP_CKSUM` / `UDP_CKSUM` / `TCP_LRO` 与 `MULTI_SEGS`，大流场景启用 `indirect mbuf`（`rte_pktmbuf_clone + chain`）共享发送载荷零拷贝。
- **多后端设备抽象**
  - 统一 `dpdk_io` 接口支持 **`af_xdp`**、**`packet_gso`**、**`af_packet`**、**`virtio_user`** 四种 DPDK 驱动后端，按环境能力自动协商卸载或优雅回退软件路径。

---

## 系统架构

```text
┌───────────────────────────────────────────────────────────────────────────┐
│  Application Layer: Redis / Nginx / iperf3 / aioquic / Custom C Apps      │
│  Standard POSIX API: socket / accept4 / read / writev / epoll_wait / poll │
└─────────────────────────────────────┬─────────────────────────────────────┘
                                      │ LD_PRELOAD transparent interposition
┌─────────────────────────────────────▼─────────────────────────────────────┐
│  L1: Interposition & Isolation      │  preload.c  |  owner.c              │
│      POSIX hook routing, eventfd reservation, atomic fd_roles[], atfork   │
└─────────────────┬───────────────────────────────────────┬─────────────────┘
                  │ Socket I/O & Options                  │ Readiness / Multiplexing
┌─────────────────▼─────────────────┐   ┌─────────────────▼─────────────────┐
│  L2: POSIX Socket Semantics       │   │  L2: Hybrid Event Engine          │
│      socket.c  |  sockopt.c       │◄──┤      readiness.c                  │
│      Blocking/EAGAIN, writev      │   │      Hybrid epoll/poll/select,    │
│      direct-write, TCP_INFO       │   │      O(1) intrusive ready queue   │
└─────────────────┬─────────────────┘   └─────────────────┬─────────────────┘
                  │ us_wait()                             │ us_step()
┌─────────────────▼───────────────────────────────────────▼─────────────────┐
│  L3: Single-Owner Runtime Scheduler │  runtime.c  |  config.c             │
│      Per-step pipeline: rx_burst(64) -> per-socket tick -> tx_burst(64)   │
└─────────────────────────────────────┬─────────────────────────────────────┘
                                      │
┌─────────────────────────────────────▼─────────────────────────────────────┐
│  L4: Protocol Core                  │  tcp.c | tcp_buffer.c | congestion.c│
│      TCP 11-state, NewReno, OOO     │  tcp_wire.c | udp.c | packet.c      │
│      reassembly, 256-slot flow cache, 64-bit checksum, ARP & ICMP         │
└─────────────────────────────────────┬─────────────────────────────────────┘
                                      │ Complete Ethernet frames / offloads
┌─────────────────────────────────────▼─────────────────────────────────────┐
│  L5: DPDK Device & Memory Layer     │  dpdk_io.c                          │
│      af_xdp / packet_gso / af_packet / virtio_user, TSO/LRO, indirect mbuf│
└───────────────────────────────────────────────────────────────────────────┘
```

详细模块划分、数据结构布局与核心算法说明见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

---

## 性能实测结果（对照 Linux 6.8 内核）

### 测试环境与方法论
- **平台**：Linux `6.8.0` x86_64（Intel Xeon Gold 6454S），无容器额外网络层。
- **隔离与公平性**：服务端与压测端分别独占 1 个隔离逻辑核（单核对比）；同一匿名 network namespace 与 `veth` 链路（MTU 1500）、同一压测客户端程序；所有项目均严格交替运行 **3 轮取中位数**，并执行全量业务载荷/完整性校验（0 错误、0 校验失败）。
- **后端选择**：TCP 大流（`iperf3` TCP）使用 `packet_gso`（启用 TSO/LRO 与共享 `mbuf` 零拷贝）；其余场景使用 `af_xdp`（纯软件校验和路径）；RoCEv2 使用同一 `dpdk_io.c` 构建的用户态响应器对照内核 `rdma_rxe`。

### 五类真实应用全景对照

| 应用分类 | 测试场景 | Linux 6.8 内核 | UStack (DPDK) | 相对倍率 | P99 延迟 / 备注 | 后端 |
| --- | --- | ---: | ---: | ---: | :---: | --- |
| **Redis 6.2** | `GET` C1/P1（64B） | 25,949 QPS | **40,442 QPS** | **1.56× (+55.9%)** | 0.063 → **0.039 ms (-38%)** | `af_xdp` |
| **Redis 6.2** | `SET` C1/P1（64B） | 25,714 QPS | **39,017 QPS** | **1.52× (+51.7%)** | 0.063 → **0.039 ms (-38%)** | `af_xdp` |
| **Redis 6.2** | `GET` C1/P16（64B） | 356,803 QPS | **478,774 QPS** | **1.34× (+34.2%)** | 0.071 → **0.055 ms (-23%)** | `af_xdp` |
| **Redis 6.2** | `SET` C1/P16（64B） | 335,083 QPS | **436,745 QPS** | **1.30× (+30.3%)** | 0.079 → **0.055 ms (-30%)** | `af_xdp` |
| **Redis 6.2** | `GET` C16/P16（64B） | 1,401,869 QPS | **1,454,193 QPS** | **1.04× (+3.7%)** | 0.255 → **0.247 ms (-3%)** | `af_xdp` |
| **Redis 6.2** | `SET` C16/P16（64B） | 1,203,369 QPS | 1,189,532 QPS | 0.99× (-1.1%) | 0.271 → 0.287 ms | `af_xdp` |
| **iperf3 3.14** | TCP Server（单流接收） | 35.91 Gbit/s | **48.27 Gbit/s** | **1.34× (+34.4%)** | 单轮峰值 **49.44 Gbit/s** | `packet_gso` |
| **iperf3 3.14** | TCP Client（单流发送） | 35.64 Gbit/s | 34.88 Gbit/s | 0.98× (-2.1%) | 较无 TSO 基线提升 7.1× | `packet_gso` |
| **iperf3 3.14** | UDP Server（1200B） | 4.14 Gbit/s | **4.57 Gbit/s** | **1.10× (+10.4%)** | 三轮 **0% 丢包**，抖动 0.34 μs | `af_xdp` |
| **iperf3 3.14** | UDP Client（1200B） | 4.17 Gbit/s | **4.74 Gbit/s** | **1.13× (+13.5%)** | 丢包率 ≤ 0.0025% | `af_xdp` |
| **Nginx** | HTTP/1.1 C1（1KB） | 25,074 QPS | **33,851 QPS** | **1.35× (+35.0%)** | 0.049 → **0.036 ms (-27%)**（对照内核 `epoll`） | `af_xdp` |
| **Nginx** | HTTP/1.1 C16（1KB） | 93,893 QPS | **95,930 QPS** | **1.02× (+2.2%)** | 0.189 → **0.173 ms (-8.5%)**（对照内核 `epoll`） | `af_xdp` |
| **QUIC / H3** | 1 连接 / 1 流（TLS 1.3） | 1,999 QPS | 1,989 QPS | 1.00× (-0.5%) | 0.606 → **0.566 ms (-6.6%)** | `af_xdp` |
| **QUIC / H3** | 1 连接 / 16 流（TLS 1.3） | 2,997 QPS | **3,034 QPS** | **1.01× (+1.2%)** | 5.679 → **5.632 ms** | `af_xdp` |
| **Soft-RoCE** | `RDMA_WRITE`（64KiB） | 262.41 MiB/s | **435.37 MiB/s** | **1.66× (+65.9%)** | 1 GiB + 5 项异常校验通过 | `roce_dpdk` |
| **Soft-RoCE** | `RDMA_READ`（64KiB） | 231.10 MiB/s | **323.24 MiB/s** | **1.40× (+39.9%)** | 1 GiB + 5 项异常校验通过 | `roce_dpdk` |

> 此外，在 64B TCP Echo 基准压测（C16/P16，`af_xdp` 单核）下，UStack 吞吐达到 **3,001,355 QPS**（P99 `0.122 ms`）。  
> 完整逐轮原始数据、热路径优化 A/B 对比与瓶颈归因分析见 [docs/BENCHMARKS.md](docs/BENCHMARKS.md)。

---

## 快速开始

### 1. 环境依赖

- **操作系统**：Linux x86_64（内核 ≥ 5.4 推荐，使用 `af_xdp` 需支持 XSK）
- **编译工具**：GCC ≥ 9（支持 `-std=gnu11` 与 `-flto`）、Make、Python 3
- **依赖库**：`dpdk-19.08.2` 源码树、`libbpf-dev`、`libelf-dev`、`libnuma-dev`、`libdeflate-dev`（仅构建 RoCEv2 工具时需要）

Ubuntu / Debian 依赖安装示例：

```bash
sudo apt-get update
sudo apt-get install -y build-essential python3 libbpf-dev libelf-dev libnuma-dev iproute2 ethtool
```

### 2. 编译 PIC 版 DPDK 静态库与 UStack

UStack 会基于指定 `RTE_SDK` 在项目内的 `build-dpdk-pic/` 编译独立 `-fPIC` DPDK 静态库，不修改原始 DPDK 源码目录：

```bash
# 1. 构建 PIC DPDK 静态库（首次执行一次）
make RTE_SDK=/path/to/dpdk-stable-19.08.2 dpdk-pic

# 2. 编译 libustack.so、示例程序与压测工具
make RTE_SDK=/path/to/dpdk-stable-19.08.2 -j4 all
```

编译完成后，根目录将生成 `libustack.so`，`build/` 目录下生成示例程序（`tcp_server`、`tcp_client`、`udp_server`、`udp_client` 等）及压测二进制。

### 3. 运行离线单元测试套件

无需 root 权限或物理网卡，直接验证全部协议状态机、拥塞控制、缓冲区、就绪队列、Socket 兼容与设备层逻辑：

```bash
make RTE_SDK=/path/to/dpdk-stable-19.08.2 check
```

共包含 8 组核心测试套（`test_packet_gso`、`test_config`、`test_congestion`、`test_protocol`、`test_readiness`、`test_socket_compat`、`test_io`、`test_buffer`），支持使用 ASan / UBSan / LSan 进行内存安全回归。

### 4. 配置 `ustack.conf`

`libustack.so` 在动态库加载阶段通过构造函数锁定当前工作目录下的 `ustack.conf`（不受应用 `main()` 后续 `chdir()` 影响）。常用配置项如下：

| 配置项 | 必填 | 默认值 | 说明 |
| --- | :---: | :---: | --- |
| `iface` | 是 | — | 绑定的网络接口名（如 `ustack-s`） |
| `ip` | 是 | — | 协议栈自身 IPv4 地址（**不可**同时配置到 Linux 内核网口） |
| `cpus` | 是 | — | DPDK EAL 绑定的逻辑 CPU 核心列表（如 `0` 或 `28`） |
| `backend` | 否 | `af_packet` | 驱动后端：`af_xdp` / `packet_gso` / `af_packet` / `virtio_user` |
| `offload` | 否 | `1` | `1` 按驱动能力协商 TSO/LRO/校验和卸载；`0` 强制纯软件路径 |
| `gateway` | 否 | 空 | 跨 `/24` 子网通信时的默认网关 IPv4 |
| `rto_ms` | 否 | `1000` | 最小 RTO 下限（毫秒，范围 `100..60000`） |
| `connect_timeout_ms` | 否 | `30000` | 主动建连超时（毫秒，范围 `100..300000`） |
| `trace` | 否 | `0` | `1` 输出 TCP 状态机追踪日志；压测时保持 `0` |

### 5. 启动与真实应用零改源码接入

以下演示在本地 `veth` 对上启动 UStack 并接入真实服务（以 `af_xdp` 为例，需 `root` 或 `CAP_NET_RAW`/`CAP_NET_ADMIN` 权限，并放开锁定内存限制 `ulimit -l unlimited`）：

#### Step A：准备本地 `veth` 测试链路

```bash
# 创建 veth 对：ustack-s 交给用户态协议栈（不配内核 IP），ustack-c 留给对端内核客户端
sudo ip link add ustack-s type veth peer name ustack-c
sudo ip link set ustack-s up
sudo ip addr add 192.168.0.2/24 dev ustack-c
sudo ip link set ustack-c up

# 使用 af_xdp 后端时关闭 veth 硬件校验和/GSO 卸载以匹配纯软件校验和路径
sudo ethtool -K ustack-s tx off rx off tso off gso off gro off
sudo ethtool -K ustack-c tx off rx off tso off gso off gro off
```

#### Step B：通过 `LD_PRELOAD` 启动 Redis（零修改源码）

确保当前目录存在 `ustack.conf`（`backend = af_xdp`、`iface = ustack-s`、`ip = 192.168.0.119`、`cpus = 0`）：

```bash
ulimit -l unlimited
LD_PRELOAD=$PWD/libustack.so \
  redis-server --bind 192.168.0.119 --port 6379 --protected-mode no --save "" --io-threads 1
```

在另一个终端使用标准内核客户端直连压测：

```bash
redis-cli -h 192.168.0.119 -p 6379 PING
redis-benchmark -h 192.168.0.119 -p 6379 -t get,set -c 16 -P 16 -d 64 -n 1000000
```

#### Step C：运行内置示例程序或接入 Nginx / iperf3

```bash
# 1. 内置 TCP Echo 服务端
ulimit -l unlimited
./build/tcp_server 192.168.0.119 9000

# 2. 透明接入 Nginx（nginx.conf 中配置 single worker 与 use poll;）
LD_PRELOAD=$PWD/libustack.so nginx -p /path/to/nginx-runtime -c nginx.conf

# 3. 透明接入 iperf3 服务端（ustack.conf 中配置 backend = packet_gso 以启用 TSO/LRO）
LD_PRELOAD=$PWD/libustack.so iperf3 -s -B 192.168.0.119
```

---

## 目录结构

```text
UStack/
├── include/
│   └── ustack.h              # 公开 POSIX 风格 C API 与 TCP 诊断快照结构
├── src/
│   ├── preload.c             # L1: LD_PRELOAD libc 拦截与分流
│   ├── owner.c / owner.h     # L1: 单线程归属控制与无锁原子 fd_roles[]
│   ├── socket.c              # L2: POSIX Socket 语义、阻塞等待与 writev 直写
│   ├── sockopt.c             # L2: setsockopt / getsockopt / TCP_INFO
│   ├── readiness.c           # L2: 混合 epoll / poll / select 与 O(1) 就绪队列
│   ├── runtime.c             # L3: us_step() 单线程调度、eventfd 占位与 fork 隔离
│   ├── config.c / config.h   # L3: ustack.conf 路径锁定与严格配置解析
│   ├── tcp.c                 # L4: TCP 11 状态机、256 槽流快表、PAWS、重传与探测
│   ├── tcp_buffer.c / buffer.h # L4: 512 槽静态小块池、发送滑动块、rx 环与 ooo 重组
│   ├── congestion.c          # L4: NewReno 拥塞控制与 RFC 6298 动态 RTO
│   ├── tcp_wire.c / tcp_wire.h # L4: TCP 首部与 MSS / Window Scale / Timestamps 编解码
│   ├── udp.c                 # L4: UDP 报文队列与 1024 槽静态对象池
│   ├── packet.c              # L4: Eth/IPv4 封解包、64 位校验和、ARP 快路径与 ICMP
│   └── dpdk_io.c / dpdk_io.h # L5: DPDK 多后端收发、卸载协商与共享 mbuf 零拷贝
├── examples/                 # TCP/UDP 服务端与客户端示例（支持 UStack / 内核双模式编译）
├── tests/                    # 8 组离线单测、5 类应用对照压测框架与用户态 RoCEv2 响应器
├── tools/                    # DPDK PIC 构建、AF_XDP / packet_gso 驱动适配与 compile_commands 工具
├── docs/
│   ├── ARCHITECTURE.md       # 架构设计、数据结构与关键协议机制详解
│   └── BENCHMARKS.md         # 完整性能基准测试报告与优化 A/B 分析
├── Makefile
├── exports.map
├── ustack.conf
└── LICENSE
```

---

## 当前边界与演进方向

- **单核独占模型**：面向单网络线程低延迟场景（如 Redis / 单 Worker Nginx），暂未跨多核共享连接表；多核扩展规划采用 NIC RSS 流分片 + Per-Core 独立协议栈实例（Shared-Nothing）。
- **事件触发与传输特性**：托管 fd 当前提供水平触发（LT）`epoll / poll / select` 支持（`EPOLLET` 返回 `EOPNOTSUPP`）；后续规划扩展 `EPOLLET`、TCP SACK / Tail Loss Probe (TLP)、以及面向 C100K+ 长连接的脏连接链表与分层时间轮定时器。

---

## License

本项目采用 [MIT License](LICENSE) 开源。
