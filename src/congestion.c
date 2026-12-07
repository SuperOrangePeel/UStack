/*
 * ============================================================================
 * UStack - 第 4 层：TCP 拥塞控制与 RTT/RTO 估算（NewReno + RFC 6298）
 * ----------------------------------------------------------------------------
 * 上游谁调我：
 *   • tcp.c:advance_send_una()     ──▶ 收到新 ACK 时调 us_cc_rtt() + us_cc_ack()
 *   • tcp.c:acknowledge()          ──▶ 收到重复纯 ACK 时调 us_cc_duplicate()
 *   • tcp.c:retransmit_if_needed() ──▶ 重传超时 RTO 触发时调 us_cc_timeout()
 * 下游影响谁：
 *   • 本文件不发包，只更新 socket->cwnd / ssthresh / recovery / rto_ms，
 *     下一刻 tcp.c:send_queued_segments() 会用 min(cwnd, snd_wnd) 决定能发多少字节。
 *
 * 状态流转总览：
 *
 *   [正常态 NONE]
 *     • cwnd < ssthresh  ──▶ 慢启动：每收 1 个 ACK，cwnd 最多涨 1 个 MSS（指数增长）
 *     • cwnd >= ssthresh ──▶ 拥塞避免：用 ca_credit 攒满 1 个 cwnd 才涨 1 个 MSS（线性增长）
 *          │                                             │
 *          ├─ 连续收到 3 个重复纯 ACK（轻微丢包）        ├─ RTO 超时（严重拥塞/断网）
 *          ▼                                             ▼
 *   [快速恢复 FAST (NewReno)]                     [超时恢复 RTO]
 *     ssthresh = max(在途量/2, 2*MSS)               ssthresh = max(在途量/2, 2*MSS)
 *     cwnd = ssthresh + 3*MSS                       cwnd = 1*MSS（退回慢启动）
 *     记下 recovery_end = snd_nxt                   rto_ms 翻倍（指数退避）
 *     • 收到部分 ACK：不退出！顺手补发下一个缺口    • ACK 追上 recovery_end 后回正常态
 *     • ACK 追上 recovery_end：退出，cwnd=ssthresh
 * ============================================================================
 */

#include "internal.h"

/*
 * 收到“往前推进”的新累计 ACK 时调用。
 * 参数：
 *   ack   : 对端发来的新确认号（已经验证过确实比旧 snd_una 靠后）
 *   bytes : 本次新确认的有效载荷字节数（纯确认 SYN/FIN 时为 0）
 */
void us_cc_ack(struct us_socket *s, uint32_t ack, uint32_t bytes) {
    /*
     * 场景 1：正处于 RTO 超时后的恢复观察期。
     * 等累计 ACK 终于追平或越过超时那一刻的 recovery_end，才解除 RTO 标记，
     * 避免对同一批旧数据的乱序 ACK 再次误触发快速重传。
     */
    bool reached_recovery_end = !us_before(ack, s->recovery_end);
    if (s->recovery == US_RECOVERY_RTO && reached_recovery_end)
        s->recovery = US_RECOVERY_NONE;

    /*
     * 场景 2：正处于 NewReno 快速恢复期（之前收到 3 个重复 ACK 进了这里）。
     */
    if (s->recovery == US_RECOVERY_FAST) {
        if (!reached_recovery_end) {
            /*
             * 【NewReno 精髓：部分 ACK（Partial ACK）】
             * 举个例子：之前一口气发了 A、B、C、D、E、F 六个包（recovery_end 在 F 后面），
             * 结果路上 B 和 D 都丢了！
             *   1. 收到 3 个重复 ACK（都在催 B）→ 我们进入快速恢复，补发了 B。
             *   2. 对面收到补发的 B 后，因为 C 早就到了，所以直接回一个“越过 C、催 D”的 ACK。
             *   3. 这个 ACK 比 recovery_end(F 后面) 小 → 说明同一窗口里还有别的包(D)丢了！
             *
             * 处理方式（RFC 6582 NewReno）：
             *   - 不退出快速恢复！先把刚确认走的 bytes 从虚高的 cwnd 里减掉；
             *   - 如果这次确认量至少有 1 个 MSS，再补回 1 个 MSS 的发包额度；
             *   - 此时 tcp_buffer_ack 已经把 B、C 移出了队列，tx_head 刚好就是丢掉的 D，
             *     直接给 tx_head 打上重传标记，让下一轮 tick 立刻补发 D，不用苦等 RTO 超时！
             */
            s->cwnd = s->cwnd > bytes ? s->cwnd - bytes : s->mss;
            s->cwnd = us_max(s->cwnd, s->mss);
            if (bytes >= s->mss)
                s->cwnd += s->mss;
            s->dupacks = 0;

            if (s->tx_head && s->tx_head->in_flight)
                s->tx_head->retransmit_requested = true;
            us_trace(s, "partial-ack");
            return;
        }

        /*
         * 完整 ACK（Full ACK）：ACK 终于覆盖了进入恢复时所有在途数据（F 后面的位置）。
         * 说明这一批丢的洞全补齐了！退出快速恢复，撤掉之前重复 ACK 临时加的虚高额度，
         * 把 cwnd 稳稳落回 ssthresh，进入拥塞避免。
         */
        s->recovery = US_RECOVERY_NONE;
        s->cwnd = s->ssthresh;
        s->ca_credit = 0;
    } else if (!bytes) {
        /* 仅确认了 SYN 或 FIN（无应用数据字节）：只清重复 ACK 计数，不增长 cwnd */
        s->dupacks = 0;
        return;
    } else if (s->cwnd < s->ssthresh) {
        /*
         * 场景 3：慢启动阶段（指数增长）
         * 每收到一个有效 ACK，cwnd 增加 min(确认字节数, 1 个 MSS)。
         * 这样即使对面用延迟 ACK 一次确认 2 个包，也最多加 1 个 MSS（防止突发过猛）。
         */
        s->cwnd += us_min(bytes, s->mss);
    } else {
        /*
         * 场景 4：拥塞避免阶段（线性增长：每经过 1 个 RTT 约增加 1 个 MSS）
         * 采用字节累加器 ca_credit 而非直接计算 mss * mss / cwnd，
         * 避免小分段确认场景下整数除法截断导致窗口增长停滞；
         * 累计确认字节达到当前 cwnd 时兑换 +1 个 MSS，保留余量继续累积。
         */
        s->ca_credit += bytes;
        if (s->ca_credit >= s->cwnd) {
            s->ca_credit -= s->cwnd;
            s->cwnd += s->mss;
        }
    }

    s->cwnd = us_min(s->cwnd, US_TX_CAP);
    s->dupacks = 0;
    us_trace(s, "new-ack");
}

/*
 * 收到一个合格的“重复纯 ACK”时调用（ACK 号没变、窗口没变、没带数据、且确实有在途数据）。
 * 连续攒够 3 个重复 ACK，说明大概率是队头那个包丢了（后面的 3 个包都到了，所以对面连续催同一个号）。
 */
void us_cc_duplicate(struct us_socket *s) {
    s->dupacks++;

    /* 已经在快速恢复里了：每多来 1 个重复 ACK，说明又有 1 个包离开网络到了对面，临时多给 1 个 MSS 额度 */
    if (s->recovery == US_RECOVERY_FAST) {
        s->cwnd = us_min(s->cwnd + s->mss, US_TX_CAP);
        return;
    }

    /* 只有在正常态且正好凑齐第 3 个重复 ACK 时，才触发快速重传与快速恢复 */
    if (s->recovery != US_RECOVERY_NONE || s->dupacks != 3)
        return;

    /*
     * 为什么 ssthresh 用实际在途量 (snd_nxt - snd_una) / 2，而不是 cwnd / 2？
     *   因为应用可能写得慢，cwnd 很大但实际路上只跑了一点点数据，按实际在途量减半更准。
     * 为什么 cwnd 设成 ssthresh + 3 * mss？
     *   因为收到 3 个重复 ACK，证明对面已经收到了缺口后面的 3 个包（它们已离开网络腾出管道），
     *   所以把这 3 个 MSS 临时补回 cwnd，让发包方在补洞期间不至于完全停摆。
     */
    uint32_t in_flight = s->snd_nxt - s->snd_una;
    s->ssthresh = us_max(in_flight / 2, 2 * s->mss);
    s->cwnd = s->ssthresh + 3 * s->mss;

    /* 拍一张快照：记住此刻已发数据的右边界。等 ACK 追上这里才算这轮丢包彻底恢复 */
    s->recovery_end = s->snd_nxt;
    s->recovery = US_RECOVERY_FAST;

    /* 标记发送队头需要立刻补发（由下一轮 us_tcp_tick 执行实际发包） */
    if (s->tx_head)
        s->tx_head->retransmit_requested = true;
    us_trace(s, "fast-retransmit");
}

/*
 * 重传定时器 RTO 超时后调用（连重复 ACK 都没凑够就彻底没回音了，说明网络严重拥塞）。
 * 采取最保守策略：阈值降为在途量一半、cwnd 退回 1 个 MSS 重新慢启动、RTO 翻倍（最高 60 秒）。
 */
void us_cc_timeout(struct us_socket *s) {
    uint32_t in_flight = s->snd_nxt - s->snd_una;
    s->ssthresh = us_max(in_flight / 2, 2 * s->mss);
    s->cwnd = s->mss;
    s->ca_credit = 0;
    s->dupacks = 0;
    s->recovery = US_RECOVERY_RTO;
    s->recovery_end = s->snd_nxt;
    s->rto_ms = us_min(s->rto_ms * 2, US_MAX_RTO_MS);
    us_trace(s, "rto-backoff");
}

/*
 * 动态计算平滑往返时间 SRTT 与超时时间 RTO（严格遵循 RFC 6298 §2）。
 *
 * 直觉理解：
 *   - srtt_ms   : 平均 RTT（用 7/8 旧值 + 1/8 新样本做指数滑动平均，平滑毛刺）
 *   - rttvar_ms : RTT 的波动/抖动程度（用 3/4 旧值 + 1/4 本次偏差）
 *   - rto_ms    : 均值 + 4 倍抖动（网络越稳定，RTO 越紧；抖动越大，多留余量防误判丢包）
 */
void us_cc_rtt(struct us_socket *s, uint64_t measured_ms) {
    /* 毫秒级时钟测出的最小样本保底为 1ms（避免局域网 <1ms 导致 srtt 一直为 0） */
    uint32_t sample = measured_ms > UINT32_MAX ? UINT32_MAX : us_max((uint32_t)measured_ms, 1);

    if (!s->srtt_ms) {
        /* 首次拿到样本：均值直接取 sample，波动先估为样本的一半 */
        s->srtt_ms = sample;
        s->rttvar_ms = us_max(sample / 2, 1);
    } else {
        /* 后续更新：必须先用【旧 SRTT】算本次偏差 deviation，再更新 SRTT */
        uint32_t previous = s->srtt_ms;
        uint32_t deviation = previous > sample ? previous - sample : sample - previous;
        s->rttvar_ms = (3ULL * s->rttvar_ms + deviation) / 4;
        s->srtt_ms = (7ULL * previous + sample) / 8;
    }

    uint64_t margin_ms = s->rttvar_ms ? 4ULL * s->rttvar_ms : 1;
    uint64_t estimate_ms = s->srtt_ms + margin_ms;
    s->rto_ms = estimate_ms >= US_MAX_RTO_MS ? US_MAX_RTO_MS
                                             : us_max((uint32_t)estimate_ms, us.min_rto_ms);
}
