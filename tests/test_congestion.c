// 只测窗口、恢复边界与 RTT 数值。报文和重传计时的联动由 test_protocol 覆盖。
#include "internal.h"
#include <assert.h>
#include <stdio.h>

struct us_global us = {.min_rto_ms = 1000};

void __wrap_us_trace(const struct us_socket *s, const char *reason) {
    (void)s;
    (void)reason;
}

static void test_newreno(void) {
    struct us_socket s = {.mss = 1000, .cwnd = 2000, .ssthresh = 8000, .rto_ms = 1000};
    us_cc_ack(&s, 1000, 1000);
    assert(s.cwnd == 3000);

    s.cwnd = s.ssthresh = 8000;
    for (int i = 0; i < 7; i++)
        us_cc_ack(&s, 1000 + i * 1000, 1000);
    assert(s.cwnd == 8000);
    us_cc_ack(&s, 8000, 1000);
    assert(s.cwnd == 9000);

    struct us_segment first = {.in_flight = true, .first_sent_at = 100};
    s.tx_head = &first;
    s.snd_una = 100;
    s.snd_nxt = 12100;
    us_cc_duplicate(&s);
    us_cc_duplicate(&s);
    assert(s.recovery != US_RECOVERY_FAST);
    us_cc_duplicate(&s);
    assert(s.recovery == US_RECOVERY_FAST && s.ssthresh == 6000 && s.cwnd == 9000);
    assert(first.retransmit_requested && first.first_sent_at == 100);

    // 部分 ACK 只修复一个缺口；ACK 越过恢复边界才离开快速恢复。
    us_cc_ack(&s, 4100, 4000);
    assert(s.recovery == US_RECOVERY_FAST && s.cwnd == 6000 && first.retransmit_requested && !s.dupacks);
    us_cc_ack(&s, 12100, 8000);
    assert(s.recovery != US_RECOVERY_FAST && s.cwnd == 6000);
    us_cc_timeout(&s);
    assert(s.cwnd == 1000 && s.rto_ms == 2000);
}

static void test_recovery_boundary_lifetime(void) {
    // 已确认超过半个序号空间，普通传输不应再受握手时那个序号影响。
    struct us_socket s = {.mss = 1000, .cwnd = 8000, .ssthresh = 8000, .rto_ms = 1000};
    s.snd_una = 0x90000000u;
    s.snd_nxt = s.snd_una + 8000;
    for (unsigned i = 0; i < 3; i++)
        us_cc_duplicate(&s);
    assert(s.recovery == US_RECOVERY_FAST && s.recovery_end == s.snd_nxt);

    // RTO 的边界跨过零。未确认完这一批时不重复进入恢复，越过边界后允许下一轮。
    s.snd_una = UINT32_MAX - 1999;
    s.snd_nxt = 2000;
    us_cc_timeout(&s);
    s.snd_una = 0;
    us_cc_ack(&s, s.snd_una, 2000);
    for (unsigned i = 0; i < 3; i++)
        us_cc_duplicate(&s);
    assert(s.recovery == US_RECOVERY_RTO);
    s.snd_una = s.snd_nxt;
    us_cc_ack(&s, s.snd_una, 2000);
    assert(s.recovery == US_RECOVERY_NONE);
    s.snd_nxt += 6000;
    for (unsigned i = 0; i < 3; i++)
        us_cc_duplicate(&s);
    assert(s.recovery == US_RECOVERY_FAST && s.recovery_end == s.snd_nxt);
}

static void test_rtt_estimator(void) {
    struct us_socket s = {0};
    us_cc_rtt(&s, 100);
    assert(s.srtt_ms == 100 && s.rttvar_ms == 50 && s.rto_ms == 1000);
    us.min_rto_ms = 100;
    us_cc_rtt(&s, 140);
    assert(s.srtt_ms == 105 && s.rttvar_ms == 47 && s.rto_ms == 293);

    // 进程长时间暂停后，毫秒转型和加权乘法也不能把 RTO 绕回小值。
    us_cc_rtt(&s, UINT64_MAX);
    assert(s.rto_ms == US_MAX_RTO_MS);
    us_cc_rtt(&s, UINT32_MAX);
    assert(s.rto_ms == US_MAX_RTO_MS);
}

int main(void) {
    assert(us_before(UINT32_MAX - 2, 4) && us_after(4, UINT32_MAX - 2));
    test_newreno();
    test_recovery_boundary_lifetime();
    test_rtt_estimator();
    puts("sequence wrap, slow start, congestion avoidance, NewReno, RTT/RTO bounds: PASS");
}
