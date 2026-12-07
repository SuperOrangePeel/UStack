/*
 * ============================================================================
 * UStack - 第 2 层：Socket 选项与 TCP_INFO 诊断快照
 * ----------------------------------------------------------------------------
 * 上游谁调我：preload.c (setsockopt / getsockopt) 或外部诊断程序 (ustack_tcp_info)
 * 为什么要从 socket.c 里单独拆出来？
 *   因为这 280 行主要是繁琐的 POSIX 选项 switch-case 适配，拆独立后，
 *   socket.c 只剩最核心的 connect / accept / send / recv / close 主流程，清爽得多！
 * ============================================================================
 */

#include "internal.h"
#include <sys/time.h>

/* 按调用方缓冲大小安全拷贝选项值（截断保护），并把 *len 更新为实际写入字节数 */
static int copy_option(void *value, socklen_t *len, const void *data, socklen_t size) {
    socklen_t copied = *len < size ? *len : size;
    memcpy(value, data, copied);
    *len = copied;
    return 0;
}

/* 毫秒转微秒（饱和防 32 位无符号溢出，供 Linux ABI 的 struct tcp_info 使用） */
static uint32_t tcp_info_microseconds(uint32_t ms) {
    return ms > UINT32_MAX / 1000 ? UINT32_MAX : ms * 1000;
}

/*
 * 构造 Linux 兼容的 struct tcp_info 快照（iperf3 等工具用它统计重传数、cwnd、RTT）：
 * 注意单位转换：Linux ABI 里 cwnd/ssthresh 用“段数(MSS 个数)”、RTT/RTO 用“微秒”，
 * 而本栈内部统一用“字节”和“毫秒”，这里统一换算，绝不把调用透传给占位 eventfd！
 */
static void tcp_info_snapshot(const struct us_socket *s, struct tcp_info *info) {
    static const uint8_t states[] = {
        [US_CLOSED] = TCP_CLOSE,
        [US_LISTEN] = TCP_LISTEN,
        [US_SYN_SENT] = TCP_SYN_SENT,
        [US_SYN_RCVD] = TCP_SYN_RECV,
        [US_ESTABLISHED] = TCP_ESTABLISHED,
        [US_FIN_WAIT_1] = TCP_FIN_WAIT1,
        [US_FIN_WAIT_2] = TCP_FIN_WAIT2,
        [US_CLOSE_WAIT] = TCP_CLOSE_WAIT,
        [US_CLOSING] = TCP_CLOSING,
        [US_LAST_ACK] = TCP_LAST_ACK,
        [US_TIME_WAIT] = TCP_TIME_WAIT,
    };
    *info = (struct tcp_info){0};
    info->tcpi_state = states[s->state];
    if (s->ts.enabled)
        info->tcpi_options |= TCPI_OPT_TIMESTAMPS;
    if (s->window_scaling) {
        info->tcpi_options |= TCPI_OPT_WSCALE;
        info->tcpi_snd_wscale = s->snd_wscale;
        info->tcpi_rcv_wscale = US_WINDOW_SHIFT;
    }
    info->tcpi_rto = s->rto_ms * 1000;
    info->tcpi_snd_mss = s->mss;
    info->tcpi_rcv_mss = US_MSS;
    info->tcpi_snd_cwnd = us_max(1, s->cwnd / s->mss);
    info->tcpi_snd_ssthresh = s->ssthresh / s->mss;
    info->tcpi_rtt = tcp_info_microseconds(s->srtt_ms);
    info->tcpi_rttvar = tcp_info_microseconds(s->rttvar_ms);
    info->tcpi_total_retrans = s->retransmissions;

    /* 按在途字节数向上取整估算未确认段数（不能数发送块节点数，因为大块可能含多段） */
    uint32_t flight = s->snd_nxt - s->snd_una;
    info->tcpi_unacked = (flight + s->mss - 1) / s->mss;
}

/*
 * 设置 socket 选项：
 *   - SOL_SOCKET：支持 SO_RCVTIMEO / SO_SNDTIMEO / SO_REUSEADDR / SO_KEEPALIVE / SO_RCVBUF / SO_SNDBUF；
 *   - IPPROTO_TCP：支持 TCP_NODELAY / TCP_CONGESTION("reno") / TCP_KEEPIDLE / TCP_KEEPINTVL / TCP_KEEPCNT；
 *   - 其余未实现的选项明确返回 ENOPROTOOPT，不静默吞掉。
 */
int ustack_setsockopt(int fd, int level, int name, const void *value, socklen_t len) {
    if (!value) {
        errno = EFAULT;
        return -1;
    }

    struct us_socket *s = us_lookup(fd);
    int option_value = 0;
    if (!s)
        return -1;
    if (len >= sizeof(option_value))
        memcpy(&option_value, value, sizeof(option_value));

    if (level == SOL_SOCKET && (name == SO_RCVTIMEO || name == SO_SNDTIMEO)) {
        /* 读写超时：timeval 向上取整换算成毫秒 */
        if (len < sizeof(struct timeval)) {
            errno = EINVAL;
            return -1;
        }
        const struct timeval *tv = value;
        if (tv->tv_sec < 0 || tv->tv_usec < 0 || tv->tv_usec >= 1000000 ||
            tv->tv_sec > INT_MAX / 1000) {
            errno = EINVAL;
            return -1;
        }
        unsigned ms = (unsigned)(tv->tv_sec * 1000 + (tv->tv_usec + 999) / 1000);
        if (name == SO_RCVTIMEO)
            s->recv_timeout_ms = ms;
        else
            s->send_timeout_ms = ms;
    } else if (level == IPPROTO_TCP && s->type == SOCK_STREAM && name == TCP_CONGESTION) {
        /* 本栈实现的是 Reno/NewReno，只接受显式选择 "reno"，其他算法诚实返回 ENOENT */
        if (!((len == 4 || (len == 5 && ((const char *)value)[4] == '\0')) &&
              memcmp(value, "reno", 4) == 0)) {
            errno = ENOENT;
            return -1;
        }
    } else if (len < sizeof(option_value)) {
        errno = EINVAL;
        return -1;
    } else if (level == SOL_SOCKET) {
        switch (name) {
        case SO_REUSEADDR:
            s->reuseaddr = option_value != 0;
            break;
        case SO_KEEPALIVE:
            s->keepalive = option_value != 0;
            break;
        case SO_RCVBUF:
            /* 调小接收上限时，不能比已经收在 rx + ooo 里的字节还小；调完主动发 ACK 通告新窗口 */
            if (option_value <= 0 || (unsigned)option_value < s->rx_len + s->ooo_bytes) {
                errno = EINVAL;
                return -1;
            }
            s->rx_limit = us_min((unsigned)option_value, US_RX_CAP);
            us_tcp_ack(s);
            break;
        case SO_SNDBUF:
            if (option_value <= 0) {
                errno = EINVAL;
                return -1;
            }
            break; // 接受合法调用，但发送队列上限固定为 US_TX_CAP (1MiB)
        default:
            errno = ENOPROTOOPT;
            return -1;
        }
    } else if (level == IPPROTO_TCP && s->type == SOCK_STREAM) {
        switch (name) {
        case TCP_NODELAY:
            break; // 本栈无 Nagle 延迟，天然等同于 TCP_NODELAY
        case TCP_KEEPIDLE:
            if (option_value <= 0) {
                errno = EINVAL;
                return -1;
            }
            s->keep_idle = option_value;
            break;
        case TCP_KEEPINTVL:
            if (option_value <= 0) {
                errno = EINVAL;
                return -1;
            }
            s->keep_interval = option_value;
            break;
        case TCP_KEEPCNT:
            if (option_value <= 0) {
                errno = EINVAL;
                return -1;
            }
            s->keep_count = option_value;
            break;
        default:
            errno = ENOPROTOOPT;
            return -1;
        }
    } else {
        errno = ENOPROTOOPT;
        return -1;
    }
    return 0;
}

/* 读取 socket / TCP 选项（注意：读取 SO_ERROR 后会按 POSIX 规定清零错误并刷新 epoll 状态） */
int ustack_getsockopt(int fd, int level, int name, void *value, socklen_t *len) {
    if (!value || !len) {
        errno = EFAULT;
        return -1;
    }

    struct us_socket *s = us_lookup(fd);
    int option_value;
    if (!s)
        return -1;

    if (level == SOL_SOCKET) {
        switch (name) {
        case SO_ERROR:
            option_value = s->error;
            s->error = 0; // POSIX 语义：读出 SO_ERROR 后自动清零，常用于非阻塞 connect 查结果
            us_event_notify(s);
            break;
        case SO_TYPE:
            option_value = s->type;
            break;
        case SO_DOMAIN:
            option_value = AF_INET;
            break;
        case SO_PROTOCOL:
            option_value = s->type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
            break;
        case SO_ACCEPTCONN:
            option_value = s->state == US_LISTEN;
            break;
        case SO_REUSEADDR:
            option_value = s->reuseaddr;
            break;
        case SO_KEEPALIVE:
            option_value = s->keepalive;
            break;
        case SO_RCVBUF:
            option_value = (int)s->rx_limit;
            break;
        case SO_SNDBUF:
            option_value = US_TX_CAP;
            break;
        default:
            errno = ENOPROTOOPT;
            return -1;
        }
    } else if (level == IPPROTO_TCP && s->type == SOCK_STREAM) {
        switch (name) {
        case TCP_MAXSEG:
            option_value = (int)s->mss;
            break;
        case TCP_CONGESTION:
            return copy_option(value, len, "reno", sizeof("reno"));
        case TCP_INFO: {
            struct tcp_info info;
            tcp_info_snapshot(s, &info);
            return copy_option(value, len, &info, sizeof(info));
        }
        case TCP_NODELAY:
            option_value = 1;
            break;
        case TCP_KEEPIDLE:
            option_value = (int)s->keep_idle;
            break;
        case TCP_KEEPINTVL:
            option_value = (int)s->keep_interval;
            break;
        case TCP_KEEPCNT:
            option_value = (int)s->keep_count;
            break;
        default:
            errno = ENOPROTOOPT;
            return -1;
        }
    } else {
        errno = ENOPROTOOPT;
        return -1;
    }
    return copy_option(value, len, &option_value, sizeof(option_value));
}

/* 公开诊断 API：直接导出本栈原生单位（字节 / 毫秒）的窗口、在途量、RTO、重传计数，供可观测性与诊断使用 */
int ustack_tcp_info(int fd, struct ustack_tcp_info *info) {
    if (!info) {
        errno = EFAULT;
        return -1;
    }
    struct us_socket *s = us_lookup(fd);
    int result = -1;
    if (s && s->type == SOCK_STREAM) {
        *info = (struct ustack_tcp_info){
            .snd_una = s->snd_una,
            .snd_nxt = s->snd_nxt,
            .rcv_nxt = s->rcv_nxt,
            .cwnd = s->cwnd,
            .ssthresh = s->ssthresh,
            .peer_window = s->snd_wnd,
            .in_flight = s->snd_nxt - s->snd_una,
            .rto_ms = s->rto_ms,
            .retransmissions = s->retransmissions,
            .duplicate_acks = s->dupacks,
        };
        result = 0;
    } else if (s) {
        errno = EOPNOTSUPP;
    }
    return result;
}
