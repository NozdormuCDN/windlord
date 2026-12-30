// SPDX-License-Identifier: GPL-2.0-only
// Linux CO-RE BTF struct_ops TCP congestion control implementing the exact
// 104-Byte pure fixed-point Windlord SSCP-PROB state layout inside icsk_ca_priv.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define SSCP_Q_LOW_U16              26214U
#define SSCP_Q_HIGH_U16             39321U
#define SSCP_GAMMA_DEFAULT_Q16      (-39859)
#define SSCP_LOGIT_46_SPAN_Q16      53145U
#define SSCP_BETA_DEFAULT_Q16       2214U
#define SSCP_BETA_P_Q16             352584ULL
#define SSCP_BETA_DEC_Q16           19661ULL
#define SSCP_BETA_DEC_DELAY_Q16     11796ULL
#define SSCP_BETA_DEC_POLICER_Q16   9830ULL
#define SSCP_DP_GATE_SCALE_Q16      51962ULL
#define SSCP_FORM_B_MIN_SAMPLES     10U
#define SSCP_FORM_B_MAX_SAMPLES     65535U
#define SSCP_FORM_B_UPD_RTTS        25U
#define SSCP_MIN_CWND_SEGS          2U
#define SSCP_CWND_WIN_MAX           67108864ULL
#define SSCP_INF_SSTHRESH           0x7FFFFFFFU

#define FLAG_PHASE_DEC              (1U << 0)
#define FLAG_DEC_BY_LOSS            (1U << 1)
#define FLAG_SLOW_START             (1U << 2)
#define FLAG_ENV_INIT               (1U << 3)
#define FLAG_ADAPT_INIT             (1U << 4)
#define FLAG_W_INIT                 (1U << 5)
#define FLAG_P_DIFF_INIT            (1U << 6)
#define FLAG_POLICER_SEEN           (1U << 7)

// Exact 104-Byte layout matching Rust windlord::prob::ProbEngine (ICSK_CA_PRIV_SIZE = 104).
struct sscp_prob_bpf {
	__u64 adapt_sum_f2;
	__u64 adapt_sum_r2;
	__u64 adapt_sum_fr;

	__u32 adapt_sum_f;
	__u32 adapt_sum_r;
	__u32 adapt_sum_r0;
	__u32 cwnd;
	__u32 w_fast;
	__u32 w_slow;
	__u32 win_f_sum_scaled;
	__u32 p_diff2_ema_q32;
	__u32 beta_q16;
	__u32 rtt_env_prev;
	__u32 rtt_env_curr;
	__u32 rtt_env_win_ts32;
	__u32 dec_until_ts32;
	__u32 adapt_next_ts32;

	__u16 p_q16;
	__u16 p_ema_q16;
	__u16 last_p_q16;
	__u16 cong_q;
	__u16 cong_q_ema;
	__u16 cong_q_delay;
	__u16 deliv_acc_segs;
	__u16 lost_acc_segs;
	__u16 loss_wnd_segs;
	__u16 win_f_cnt;
	__u16 adapt_n;

	__u8 flags;
	__u8 tick_shift;
};

_Static_assert(sizeof(struct sscp_prob_bpf) == 104,
	       "sscp_prob_bpf must fit exactly in 104 bytes (ICSK_CA_PRIV_SIZE)");

static const __u16 logistic_lut[65] = {
	32768, 34813, 36842, 38840, 40793, 42687, 44510, 46254, 47910, 49473,
	50940, 52309, 53580, 54753, 55833, 56821, 57723, 58543, 59286, 59958,
	60564, 61108, 61597, 62035, 62427, 62777, 63089, 63367, 63614, 63834,
	64029, 64203, 64356, 64493, 64613, 64720, 64815, 64899, 64973, 65038,
	65096, 65148, 65193, 65233, 65268, 65299, 65327, 65351, 65373, 65392,
	65409, 65424, 65437, 65448, 65458, 65467, 65475, 65482, 65488, 65494,
	65499, 65503, 65507, 65510, 65513
};

static __always_inline struct tcp_sock *prob_tcp_sk(struct sock *sk)
{
	return (struct tcp_sock *)sk;
}

static __always_inline struct sscp_prob_bpf *prob_ca(struct sock *sk)
{
	struct inet_connection_sock *icsk = (struct inet_connection_sock *)sk;

	if (!icsk)
		return NULL;
	return (struct sscp_prob_bpf *)icsk->icsk_ca_priv;
}

static __always_inline __u8 prob_ca_state(const struct tcp_sock *tp)
{
	const struct inet_connection_sock *icsk = (const struct inet_connection_sock *)tp;

	return BPF_CORE_READ_BITFIELD(icsk, icsk_ca_state);
}

static __always_inline __u32 prob_packets_in_flight(const struct tcp_sock *tp)
{
	__u32 out = tp->packets_out + tp->retrans_out;
	__u32 left = tp->sacked_out + tp->lost_out;

	return out > left ? (out - left) : 0U;
}

static __always_inline __u32 prob_min_rtt_us(const struct tcp_sock *tp)
{
	__u32 rmin = tp->rtt_min.s[0].v;

	if (rmin != 0 && rmin != ~0U)
		return rmin;
	return (tp->srtt_us >> 3) ? (tp->srtt_us >> 3) : 1U;
}

static __always_inline __u16 logistic_q16(__s32 z_q16)
{
	bool neg = z_q16 < 0;
	__u32 abs_z = neg ? (__u32)(-(__s64)z_q16) : (__u32)z_q16;
	__u16 pos_val;

	if (abs_z >= (8U << 16)) {
		if (abs_z >= (11U << 16)) {
			pos_val = 65535U;
		} else if (abs_z >= (10U << 16)) {
			__u32 frac = abs_z - (10U << 16);

			pos_val = (__u16)(65532U + ((2U * frac + 32768U) >> 16));
		} else if (abs_z >= (9U << 16)) {
			__u32 frac = abs_z - (9U << 16);

			pos_val = (__u16)(65527U + ((5U * frac + 32768U) >> 16));
		} else {
			__u32 frac = abs_z - (8U << 16);

			pos_val = (__u16)(65513U + ((14U * frac + 32768U) >> 16));
		}
	} else {
		__u32 idx = (abs_z >> 13) & 63U;
		__u32 frac = abs_z & 0x1FFFU;
		__u32 lo;
		__u32 hi;

		asm volatile("" : "+r"(idx));
		idx &= 63U;
		lo = logistic_lut[idx];
		hi = logistic_lut[idx + 1U];

		pos_val = (__u16)(lo + (((hi - lo) * frac + 4096U) >> 13));
	}
	return neg ? (__u16)(65535U - pos_val) : pos_val;
}

static __always_inline __u32 isqrt_u64(__u64 x)
{
	__u64 r;
	int i;

	if (x < 2ULL)
		return (__u32)x;
	r = 1ULL << ((64 - __builtin_clzll(x) + 1) >> 1);
	r = (r >> 1) + ((x / r) >> 1) + ((r & (x / r)) & 1ULL);
	r = (r >> 1) + ((x / r) >> 1) + ((r & (x / r)) & 1ULL);
	r = (r >> 1) + ((x / r) >> 1) + ((r & (x / r)) & 1ULL);
	r = (r >> 1) + ((x / r) >> 1) + ((r & (x / r)) & 1ULL);
	for (i = 0; i < 4 && r > 0 && r > x / r; i++)
		r--;
	return (__u32)r;
}

static __always_inline __u32 prob_now_us(const struct tcp_sock *tp)
{
	return tp->tcp_mstamp ? (__u32)tp->tcp_mstamp : (__u32)(bpf_ktime_get_ns() / 1000ULL);
}

static __always_inline __u32 prob_env_win_us(__u32 rtt_base)
{
	__u32 min_win = rtt_base < 10000U ? (rtt_base * 2U) : 20000U;
	__u32 win;

	if (min_win < 250U)
		min_win = 250U;
	win = rtt_base >> 2;
	if (win < min_win)
		win = min_win;
	if (win > 50000U)
		win = 50000U;
	return win;
}

static __always_inline __u32 prob_inc_mod_q16(__u16 cong_q)
{
	__u32 q0 = logistic_q16(SSCP_GAMMA_DEFAULT_Q16);
	__u32 denom = 65535U - q0;
	__u32 mod_q16 = denom > 655U ? (((__u32)(65535U - cong_q) << 16) / denom) : 65536U;

	return mod_q16 > 65536U ? 65536U : mod_q16;
}

static __always_inline void prob_set_pacing_rate(struct sock *sk,
						 const struct tcp_sock *tp,
						 const struct sscp_prob_bpf *pc,
						 __u32 mss,
						 __u64 pipe_bytes,
						 __u8 ca_state,
						 bool active_dec)
{
	__u32 srtt_us = tp->srtt_us >> 3;
	__u64 w_min = (__u64)SSCP_MIN_CWND_SEGS * mss;
	__u64 w_pace = pc->cwnd ? pc->cwnd : (__u64)tp->snd_cwnd * mss;
	__u64 burst_cap = pipe_bytes * 3ULL;
	__u64 burst_floor = (__u64)32U * mss;
	__u64 gain_q16;
	__u64 rate;

	if (srtt_us == 0)
		srtt_us = 1000U;
	if (burst_cap < burst_floor)
		burst_cap = burst_floor;
	if (pipe_bytes > 0 && w_pace > burst_cap)
		w_pace = burst_cap;
	if (w_pace < w_min)
		w_pace = w_min;

	if (pc->flags & FLAG_PHASE_DEC) {
		if (!active_dec) {
			gain_q16 = 68813ULL; /* 1.05x dead-time hold */
		} else if (pc->flags & FLAG_DEC_BY_LOSS) {
			if (pc->flags & FLAG_POLICER_SEEN) {
				gain_q16 = 55706ULL; /* 0.85x policer trim */
			} else {
				__u64 rate_q16 = (SSCP_BETA_DEC_Q16 * pc->cong_q) / SSCP_Q_HIGH_U16;

				gain_q16 = rate_q16 < 65536ULL ? (65536ULL - rate_q16) : 45875ULL;
				if (gain_q16 < 45875ULL)
					gain_q16 = 45875ULL; /* 0.70x floor */
			}
		} else {
			gain_q16 = 60293ULL; /* 0.92x Stage 1 delay drain */
		}
	} else if (ca_state == TCP_CA_Loss) {
		gain_q16 = 65536ULL;
	} else if (pc->flags & FLAG_SLOW_START) {
		gain_q16 = 81920ULL + (((__u64)prob_inc_mod_q16(pc->cong_q) * 32768ULL) >> 16);
	} else if (pc->flags & FLAG_POLICER_SEEN) {
		/* Zero-burst policer pacing: 0.98x at/above 0.9375*w_slow, 1.00x below. */
		gain_q16 = (pc->w_slow > 0 && w_pace * 16ULL >= (__u64)pc->w_slow * 15ULL)
				   ? 64225ULL
				   : 65536ULL;
	} else if (srtt_us >= 2000U && (pc->p_ema_q16 >= 328U || pc->p_q16 >= 655U)) {
		if (pc->cong_q_delay <= SSCP_Q_LOW_U16)
			gain_q16 = 68813ULL + (((__u64)prob_inc_mod_q16(pc->cong_q) * 4587ULL) >> 16);
		else
			gain_q16 = 65536ULL;
	} else if (ca_state == TCP_CA_Recovery || ca_state == TCP_CA_CWR) {
		gain_q16 = 65536ULL;
	} else if (srtt_us < 1000U) {
		/* Sub-ms DC fastpath: 1.25x..1.40x for full 64KB TSO and low sch_fq overhead. */
		gain_q16 = 81920ULL + (((__u64)prob_inc_mod_q16(pc->cong_q) * 9830ULL) >> 16);
	} else {
		/* Clean WAN CA: 1.15x..1.25x. */
		gain_q16 = 75366ULL + (((__u64)prob_inc_mod_q16(pc->cong_q) * 6554ULL) >> 16);
	}

	rate = ((w_pace * 1000000ULL * (gain_q16 >> 8)) >> 8) / srtt_us;
	if (rate < 1ULL)
		rate = 1ULL;
	sk->sk_pacing_rate = (unsigned long)rate;
}

static __always_inline void prob_adapt_commit(struct sscp_prob_bpf *pc)
{
	__u64 n = pc->adapt_n;
	__u64 sf = pc->adapt_sum_f;
	__u64 sr = pc->adapt_sum_r;
	__u64 sr0 = pc->adapt_sum_r0;
	__u64 sh = pc->tick_shift & 15U;
	__u64 r_mean_ms_q16, r0_ms_q16, excess_q16;
	// 0.35 ms floor (22938 in Q16.16) keeps DEC entry (~474 us RTT) safely below
	// 1024-slot NIC RX ring tail-drop while staying above NAPI coalescing.
	__u64 s_min_q16 = 22938ULL;
	__u64 s_max_q16, s_star_q16, s_old_q16, s_new_q16, beta;

	if (n < SSCP_FORM_B_MIN_SAMPLES || sr0 == 0)
		return;

	__u64 p_k_q16 = 0;
	__u64 n_sf2 = n * pc->adapt_sum_f2;
	__u64 sf_sf = sf * sf;
	__u64 n_sr2 = n * pc->adapt_sum_r2;
	__u64 sr_sr = sr * sr;
	__u64 n_sfr = n * pc->adapt_sum_fr;
	__u64 sf_sr = sf * sr;

	if (n_sf2 > sf_sf && n_sr2 > sr_sr && n_sfr > sf_sr) {
		__u64 s_ff = n_sf2 - sf_sf;
		__u64 s_rr = n_sr2 - sr_sr;
		__u64 s_fr = n_sfr - sf_sr;
		__u64 max_v = s_fr > s_ff ? s_fr : s_ff;
		int shr = 0;

		if (s_rr > max_v)
			max_v = s_rr;
		if (max_v >= (1ULL << 23))
			shr = (64 - __builtin_clzll(max_v)) - 23;
		if (shr < 0)
			shr = 0;
		if (shr > 63)
			shr = 63;
		{
			__u64 sfr_n = s_fr >> shr;
			__u64 sff_n = s_ff >> shr;
			__u64 srr_n = s_rr >> shr;
			__u64 den = sff_n * srr_n;

			if (den > 0) {
				__u64 num = (sfr_n * sfr_n) << 16;
				__u64 pk = num / den;

				p_k_q16 = pk > 65536ULL ? 65536ULL : pk;
			}
		}
	}

	__u64 denom_ms = n * 1000ULL;

	r_mean_ms_q16 = (sr << sh);
	if (r_mean_ms_q16 < (1ULL << 48))
		r_mean_ms_q16 = (r_mean_ms_q16 << 16) / denom_ms;
	else
		r_mean_ms_q16 = (r_mean_ms_q16 / denom_ms) << 16;

	r0_ms_q16 = (sr0 << sh);
	if (r0_ms_q16 < (1ULL << 48))
		r0_ms_q16 = (r0_ms_q16 << 16) / denom_ms;
	else
		r0_ms_q16 = (r0_ms_q16 / denom_ms) << 16;
	if (r0_ms_q16 == 0)
		return;

	excess_q16 = r_mean_ms_q16 > r0_ms_q16 ? r_mean_ms_q16 - r0_ms_q16 : 0;
	s_max_q16 = r0_ms_q16 * 2ULL;
	if (s_max_q16 < 29491ULL)
		s_max_q16 = 29491ULL;

	s_star_q16 = (r0_ms_q16 >> 3) + (((65536ULL - p_k_q16) * excess_q16) >> 16);
	if (s_star_q16 < s_min_q16)
		s_star_q16 = s_min_q16;
	if (s_star_q16 > s_max_q16)
		s_star_q16 = s_max_q16;
	if (s_star_q16 < 1ULL)
		s_star_q16 = 1ULL;

	s_old_q16 = pc->beta_q16 ? (((__u64)SSCP_LOGIT_46_SPAN_Q16 << 16) / pc->beta_q16) : (r0_ms_q16 >> 3);
	s_new_q16 = (s_old_q16 + s_star_q16 + 1ULL) >> 1;
	if (s_new_q16 < s_min_q16)
		s_new_q16 = s_min_q16;

	beta = (((__u64)SSCP_LOGIT_46_SPAN_Q16 << 16) + (s_new_q16 >> 1)) / s_new_q16;
	pc->beta_q16 = beta < 1ULL ? 1U : (beta > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)beta);
}

static __always_inline void prob_observe_rtt_and_sample(struct sscp_prob_bpf *pc,
							__u32 rtt_us,
							__u32 rtt_base,
							__u32 now,
							__u64 tx_inflight_bytes,
							bool is_app_limited)
{
	__u32 win;
	__u32 f_tilde, r_tilde, r0_tilde;
	__u32 f_scaled, r_max;
	int i;

	if (rtt_us == 0)
		return;
	if (rtt_base == 0 || rtt_us < rtt_base)
		rtt_base = rtt_us;

	win = prob_env_win_us(rtt_base);

	if (!(pc->flags & FLAG_ENV_INIT)) {
		pc->rtt_env_prev = rtt_us;
		pc->rtt_env_curr = rtt_us;
		pc->rtt_env_win_ts32 = now;
		pc->flags |= FLAG_ENV_INIT;

		if (rtt_base < 2000U && pc->beta_q16 == SSCP_BETA_DEFAULT_Q16) {
			__u64 r0_ms_q16 = ((__u64)rtt_base << 16) / 1000ULL;
			__u64 s_init_q16 = r0_ms_q16 * 2ULL;
			__u64 beta;

			if (s_init_q16 < 22938ULL)
				s_init_q16 = 22938ULL;
			if (s_init_q16 > (24ULL << 16))
				s_init_q16 = (24ULL << 16);
			beta = (((__u64)SSCP_LOGIT_46_SPAN_Q16 << 16) + (s_init_q16 >> 1)) / s_init_q16;
			pc->beta_q16 = beta < 1ULL ? 1U : (beta > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)beta);
		}
	} else if ((__u32)(now - pc->rtt_env_win_ts32) >= win) {
		pc->rtt_env_prev = pc->rtt_env_curr;
		pc->rtt_env_curr = rtt_us;
		pc->rtt_env_win_ts32 = now;
	} else if (rtt_us < pc->rtt_env_curr) {
		pc->rtt_env_curr = rtt_us;
	}

	if (is_app_limited)
		return;

	if (!(pc->flags & FLAG_ADAPT_INIT)) {
		__u64 span_t = (__u64)rtt_base * SSCP_FORM_B_UPD_RTTS;

		if (span_t < 1000ULL)
			span_t = 1000ULL;
		pc->adapt_next_ts32 = now + (__u32)(span_t > 0x7FFFFFFFULL ? 0x7FFFFFFFULL : span_t);
		pc->flags |= FLAG_ADAPT_INIT;
	}

	f_scaled = (__u32)((tx_inflight_bytes >> 6) > 0xFFFFFFFFULL ? 0xFFFFFFFFULL : (tx_inflight_bytes >> 6));
	if (pc->win_f_cnt < 65535U) {
		pc->win_f_sum_scaled = pc->win_f_sum_scaled > (0xFFFFFFFFU - f_scaled)
					       ? 0xFFFFFFFFU
					       : (pc->win_f_sum_scaled + f_scaled);
		pc->win_f_cnt++;
	}

	r_max = rtt_us > rtt_base ? rtt_us : rtt_base;
	for (i = 0; i < 15; i++) {
		__u32 r_sh = pc->tick_shift & 15U;
		__u32 f_sh = pc->tick_shift >> 4;

		if (r_sh >= 15U || (r_max >> r_sh) < 65536U)
			break;
		pc->adapt_sum_r >>= 1;
		pc->adapt_sum_r0 >>= 1;
		pc->adapt_sum_r2 >>= 2;
		pc->adapt_sum_fr >>= 1;
		pc->tick_shift = (__u8)((f_sh << 4) | (r_sh + 1U));
	}
	for (i = 0; i < 15; i++) {
		__u32 r_sh = pc->tick_shift & 15U;
		__u32 f_sh = pc->tick_shift >> 4;

		if (f_sh >= 15U || (f_scaled >> f_sh) < 65536U)
			break;
		pc->adapt_sum_f >>= 1;
		pc->adapt_sum_f2 >>= 2;
		pc->adapt_sum_fr >>= 1;
		pc->tick_shift = (__u8)(((f_sh + 1U) << 4) | r_sh);
	}
	f_tilde = f_scaled >> (pc->tick_shift >> 4);
	if (f_tilde > 65535U)
		f_tilde = 65535U;
	r_tilde = rtt_us >> (pc->tick_shift & 15U);
	if (r_tilde > 65535U)
		r_tilde = 65535U;
	r0_tilde = rtt_base >> (pc->tick_shift & 15U);
	if (r0_tilde > 65535U)
		r0_tilde = 65535U;

	pc->adapt_sum_f += f_tilde;
	pc->adapt_sum_r += r_tilde;
	pc->adapt_sum_r0 += r0_tilde;
	pc->adapt_sum_f2 += (__u64)f_tilde * f_tilde;
	pc->adapt_sum_r2 += (__u64)r_tilde * r_tilde;
	pc->adapt_sum_fr += (__u64)f_tilde * r_tilde;
	pc->adapt_n++;

	if ((__s32)(now - pc->adapt_next_ts32) >= 0 || pc->adapt_n == SSCP_FORM_B_MAX_SAMPLES) {
		__u64 span_t = (__u64)rtt_base * SSCP_FORM_B_UPD_RTTS;

		if (span_t < 1000ULL)
			span_t = 1000ULL;
		pc->adapt_next_ts32 = now + (__u32)(span_t > 0x7FFFFFFFULL ? 0x7FFFFFFFULL : span_t);
		prob_adapt_commit(pc);
		pc->adapt_n = 0;
		pc->adapt_sum_f = 0;
		pc->adapt_sum_r = 0;
		pc->adapt_sum_r0 = 0;
		pc->adapt_sum_f2 = 0;
		pc->adapt_sum_r2 = 0;
		pc->adapt_sum_fr = 0;
		pc->tick_shift = 0;
	}
}

static __always_inline void prob_update_loss(struct sscp_prob_bpf *pc, __u32 mss)
{
	__u32 total = (__u32)pc->deliv_acc_segs + (__u32)pc->lost_acc_segs;
	__u32 cwnd_segs = mss ? (pc->cwnd / mss) : 10U;
	__u32 wnd = cwnd_segs >> 2;
	__u32 p_sample;
	__u32 w_sample;

	if (wnd < 8U)
		wnd = 8U;
	if (wnd > 512U)
		wnd = 512U;
	if (total < wnd)
		return;

	p_sample = (__u32)((((__u64)pc->lost_acc_segs << 16) / total));
	if (p_sample > 65535U)
		p_sample = 65535U;
	pc->loss_wnd_segs = total > 65535U ? 65535U : (__u16)total;

	w_sample = pc->cwnd > mss ? pc->cwnd : mss;
	if (pc->win_f_cnt > 0) {
		__u32 avg_w = ((__u32)(pc->win_f_sum_scaled / pc->win_f_cnt)) << 6;

		w_sample = avg_w > mss ? avg_w : mss;
	}
	pc->win_f_sum_scaled = 0;
	pc->win_f_cnt = 0;

	bool first_win = !(pc->flags & FLAG_W_INIT);

	if (first_win) {
		pc->w_fast = w_sample;
		pc->w_slow = w_sample;
		pc->flags |= FLAG_W_INIT;
	} else {
		__s64 dp = (__s64)p_sample - (__s64)pc->last_p_q16;
		__u64 dp_abs = dp < 0 ? (__u64)(-dp) : (__u64)dp;
		__u64 half_d2 = (dp_abs * dp_abs) >> 1;

		if (half_d2 > 0xFFFFFFFFULL)
			half_d2 = 0xFFFFFFFFULL;
		if (!(pc->flags & FLAG_P_DIFF_INIT) && half_d2 > 0) {
			pc->p_diff2_ema_q32 = (__u32)half_d2;
			pc->flags |= FLAG_P_DIFF_INIT;
		} else {
			pc->p_diff2_ema_q32 = (__u32)(((__u64)pc->p_diff2_ema_q32 * 15ULL + half_d2) >> 4);
		}
		pc->w_fast = (__u32)(((__u64)pc->w_fast * 3ULL + w_sample) >> 2);
		pc->w_slow = (__u32)(((__u64)pc->w_slow * 15ULL + w_sample) >> 4);
	}

	pc->last_p_q16 = (__u16)p_sample;
	if (first_win && p_sample > 0 && p_sample < 13107U) {
		pc->p_q16 = (__u16)p_sample;
		pc->p_ema_q16 = (__u16)p_sample;
	} else {
		pc->p_q16 = (__u16)(((__u32)pc->p_q16 * 3U + p_sample) >> 2);
		pc->p_ema_q16 = (__u16)(((__u32)pc->p_ema_q16 * 15U + p_sample) >> 4);
	}
	pc->deliv_acc_segs = 0;
	pc->lost_acc_segs = 0;
}

static __always_inline __u16 prob_loss_deriv(const struct sscp_prob_bpf *pc)
{
	__u64 pf, ps, n_wnd, var_iid, var_q32, std_q16, gate_q16;
	__u64 dp_q16, dw_num, one_minus_ps, dw_rel_q16, den, q;

	if (!(pc->flags & FLAG_W_INIT) || pc->w_fast == 0 || pc->w_slow == 0)
		return 0;

	pf = pc->p_q16;
	ps = pc->p_ema_q16;
	n_wnd = pc->loss_wnd_segs >= 8U ? pc->loss_wnd_segs : 8U;
	var_iid = (ps * (65536ULL - ps)) / n_wnd;
	var_q32 = var_iid > pc->p_diff2_ema_q32 ? var_iid : pc->p_diff2_ema_q32;
	std_q16 = isqrt_u64(var_q32);
	gate_q16 = (SSCP_DP_GATE_SCALE_Q16 * std_q16) >> 16;

	if (pc->w_fast > pc->w_slow && pc->p_q16 > pc->p_ema_q16) {
		dp_q16 = pf - ps;
		dw_num = pc->w_fast - pc->w_slow;
	} else if ((pc->flags & FLAG_DEC_BY_LOSS) && pc->last_p_q16 > 0 &&
		   pc->w_fast < pc->w_slow && pc->p_q16 < pc->p_ema_q16) {
		dp_q16 = ps - pf;
		dw_num = pc->w_slow - pc->w_fast;
	} else {
		return 0;
	}
	if (dp_q16 <= gate_q16)
		return 0;

	one_minus_ps = (65536ULL - ps) > 1311ULL ? (65536ULL - ps) : 1311ULL;
	dw_rel_q16 = ((dw_num << 16) / pc->w_fast);
	if (dw_rel_q16 < 7ULL)
		dw_rel_q16 = 7ULL;
	den = one_minus_ps * dw_rel_q16;
	q = den ? (((dp_q16 << 16) * 65535ULL) / den) : 65535ULL;
	return q > 65535ULL ? 65535U : (__u16)q;
}

SEC("struct_ops/sscp_prob_init")
int BPF_PROG(sscp_prob_init, struct sock *sk)
{
	struct tcp_sock *tp = prob_tcp_sk(sk);
	struct sscp_prob_bpf *pc = prob_ca(sk);
	__u16 q0 = logistic_q16(SSCP_GAMMA_DEFAULT_Q16);
	__u32 mss;

	if (!tp || !pc)
		return 0;
	mss = tp->mss_cache ? tp->mss_cache : 1448U;
	pc->adapt_sum_f2 = 0;
	pc->adapt_sum_r2 = 0;
	pc->adapt_sum_fr = 0;
	pc->adapt_sum_f = 0;
	pc->adapt_sum_r = 0;
	pc->adapt_sum_r0 = 0;
	pc->cwnd = tp->snd_cwnd * mss;
	pc->w_fast = 0;
	pc->w_slow = 0;
	pc->win_f_sum_scaled = 0;
	pc->p_diff2_ema_q32 = 0;
	pc->beta_q16 = SSCP_BETA_DEFAULT_Q16;
	pc->rtt_env_prev = 0;
	pc->rtt_env_curr = 0;
	pc->rtt_env_win_ts32 = 0;
	pc->dec_until_ts32 = 0;
	pc->adapt_next_ts32 = 0;
	pc->p_q16 = 0;
	pc->p_ema_q16 = 0;
	pc->last_p_q16 = 0;
	pc->cong_q = q0;
	pc->cong_q_ema = q0;
	pc->cong_q_delay = q0;
	pc->deliv_acc_segs = 0;
	pc->lost_acc_segs = 0;
	pc->loss_wnd_segs = 0;
	pc->win_f_cnt = 0;
	pc->adapt_n = 0;
	pc->flags = FLAG_SLOW_START;
	pc->tick_shift = 0;

	if (sk->sk_pacing_status == SK_PACING_NONE)
		sk->sk_pacing_status = SK_PACING_NEEDED;
	prob_set_pacing_rate(sk, tp, pc, mss, pc->cwnd, TCP_CA_Open, true);
	return 0;
}

SEC("struct_ops/sscp_prob_ssthresh")
__u32 BPF_PROG(sscp_prob_ssthresh, struct sock *sk)
{
	struct tcp_sock *tp = prob_tcp_sk(sk);
	struct sscp_prob_bpf *pc = prob_ca(sk);
	__u32 cwnd;

	if (!tp)
		return SSCP_MIN_CWND_SEGS;
	if (pc && (pc->flags & FLAG_SLOW_START) && tp->lost_out < 8U)
		return SSCP_INF_SSTHRESH;
	cwnd = tp->snd_cwnd;
	return cwnd > SSCP_MIN_CWND_SEGS ? cwnd : SSCP_MIN_CWND_SEGS;
}

SEC("struct_ops/sscp_prob_undo_cwnd")
__u32 BPF_PROG(sscp_prob_undo_cwnd, struct sock *sk)
{
	struct tcp_sock *tp = prob_tcp_sk(sk);

	return tp ? tp->snd_cwnd : SSCP_MIN_CWND_SEGS;
}

SEC("struct_ops/sscp_prob_cong_control")
int BPF_PROG(sscp_prob_cong_control,
	     struct sock *sk,
	     __u32 ack,
	     int flag,
	     const struct rate_sample *rs)
{
	struct tcp_sock *tp = prob_tcp_sk(sk);
	struct sscp_prob_bpf *pc = prob_ca(sk);
	__u32 mss, rtt_filt, rtt_base, srtt, now, rtt_hold;
	__u32 acked_segs, loss_segs, flight_segs, max_flight_segs;
	__u64 d_q_ms_q16 = 0;
	__s64 z_delay, z_loss, z_total;
	__u64 p_eff, p2_over_1mp;
	__u16 q_cap, q_deriv;
	__u32 w_min;
	__u64 w, pipe_bytes;
	__u8 ca_state;
	bool cwnd_limited, may_grow;
	bool active_dec = true;

	(void)ack;
	(void)flag;
	if (!tp || !pc || !rs)
		return 0;

	mss = tp->mss_cache ? tp->mss_cache : 1448U;
	w_min = SSCP_MIN_CWND_SEGS * mss;
	w = pc->cwnd ? pc->cwnd : (__u64)tp->snd_cwnd * mss;
	now = prob_now_us(tp);
	srtt = tp->srtt_us >> 3;
	rtt_base = prob_min_rtt_us(tp);
	ca_state = prob_ca_state(tp);

	flight_segs = prob_packets_in_flight(tp);
	max_flight_segs = rs->prior_in_flight > flight_segs ? rs->prior_in_flight : flight_segs;
	pipe_bytes = (__u64)max_flight_segs * mss;

	if (rs->rtt_us > 0 && !rs->is_retrans) {
		__u32 sample_rtt = (__u32)rs->rtt_us;

		if (sample_rtt < rtt_base)
			rtt_base = sample_rtt;
		prob_observe_rtt_and_sample(pc,
					    sample_rtt,
					    rtt_base,
					    now,
					    (__u64)rs->prior_in_flight * mss,
					    rs->is_app_limited);
	}

	acked_segs = rs->acked_sacked;
	loss_segs = rs->losses > 0 ? (__u32)rs->losses : 0U;
	if (rs->delivered_ce > 0)
		loss_segs += (__u32)rs->delivered_ce;

	if (acked_segs > 0) {
		__u32 d = (__u32)pc->deliv_acc_segs + acked_segs;

		pc->deliv_acc_segs = d > 65535U ? 65535U : (__u16)d;
	}
	if (loss_segs > 0) {
		__u32 l = (__u32)pc->lost_acc_segs + loss_segs;

		pc->lost_acc_segs = l > 65535U ? 65535U : (__u16)l;
	}

	// Exit slow-start cleanly on burst tail-drop/policer overflow while
	// tolerating isolated/stationary random loss on WAN links.
	{
		rtt_hold = srtt ? srtt : (rtt_base ? rtt_base : 1000U);
		if ((pc->flags & FLAG_SLOW_START) && ca_state == TCP_CA_Recovery) {
			if (tp->lost_out >= 8U && tp->lost_out * 4U >= max_flight_segs &&
			    pc->p_ema_q16 < 655U) {
				__u32 survived = max_flight_segs > tp->lost_out
							 ? (max_flight_segs - tp->lost_out)
							 : SSCP_MIN_CWND_SEGS;
				__u64 target = ((__u64)survived * mss * 17ULL) / 20ULL;
				__u64 half_flight = ((__u64)max_flight_segs * mss) >> 1;

				if (target < half_flight)
					target = half_flight;
				if (target < w_min)
					target = w_min;
				pc->flags &= ~FLAG_SLOW_START;
				if (w > target)
					w = target;
				pc->cwnd = (__u32)(w > SSCP_CWND_WIN_MAX ? SSCP_CWND_WIN_MAX : w);
				pc->w_fast = pc->cwnd;
				pc->w_slow = pc->cwnd;
				pc->flags |= FLAG_W_INIT;
				pc->deliv_acc_segs = 0;
				pc->lost_acc_segs = 0;
				tp->snd_cwnd = pc->cwnd / mss;
				if (tp->snd_cwnd < SSCP_MIN_CWND_SEGS)
					tp->snd_cwnd = SSCP_MIN_CWND_SEGS;
				tp->snd_ssthresh = tp->snd_cwnd;
				if (srtt >= 2000U && pc->cong_q_delay < SSCP_Q_HIGH_U16) {
					pc->flags |= FLAG_POLICER_SEEN;
					pc->p_q16 = 1024U;
					pc->p_ema_q16 = 512U;
				}
			} else if (tp->lost_out >= 6U && pc->p_ema_q16 < 655U) {
				__u64 prior_bytes = (__u64)rs->prior_in_flight * mss;

				pc->flags &= ~FLAG_SLOW_START;
				pc->flags |= (FLAG_PHASE_DEC | FLAG_DEC_BY_LOSS);
				pc->dec_until_ts32 = now + rtt_hold;
				if (prior_bytes > 0 && w > prior_bytes)
					w = prior_bytes > w_min ? prior_bytes : w_min;
				pc->cwnd = (__u32)(w > SSCP_CWND_WIN_MAX ? SSCP_CWND_WIN_MAX : w);
			}
		}

		if (acked_segs == 0 && loss_segs == 0) {
			prob_set_pacing_rate(sk, tp, pc, mss, pipe_bytes, ca_state, active_dec);
			return 0;
		}

		prob_update_loss(pc, mss);

		rtt_filt = pc->rtt_env_curr ? pc->rtt_env_curr : srtt;
		if (pc->rtt_env_prev > 0 && pc->rtt_env_prev < rtt_filt)
			rtt_filt = pc->rtt_env_prev;

		if (rtt_filt > rtt_base) {
			__u64 excess_us = (__u64)(rtt_filt - rtt_base);
			__u64 jit_us = srtt >= 4000U ? (((__u64)tp->mdev_us * 3ULL) >> 3) : 0ULL;

			d_q_ms_q16 = excess_us > jit_us ? (((excess_us - jit_us) << 16) / 1000ULL) : 0ULL;
		}
		if (d_q_ms_q16 > (1000000ULL << 16))
			d_q_ms_q16 = 1000000ULL << 16;

		z_delay = (__s64)SSCP_GAMMA_DEFAULT_Q16 + (((__s64)pc->beta_q16 * (__s64)d_q_ms_q16) >> 16);
		p_eff = pc->p_q16 < pc->p_ema_q16 ? pc->p_q16 : pc->p_ema_q16;
		if (p_eff > 64225ULL)
			p_eff = 64225ULL;
		p2_over_1mp = (p_eff * p_eff) / (65536ULL - p_eff);
		z_loss = (__s64)SSCP_GAMMA_DEFAULT_Q16 + ((__s64)((SSCP_BETA_P_Q16 * p2_over_1mp) >> 16));
		z_total = z_delay > z_loss ? z_delay : z_loss;
		if (z_delay > (20 << 16))
			z_delay = 20 << 16;
		if (z_delay < -(20 << 16))
			z_delay = -(20 << 16);
		if (z_total > (20 << 16))
			z_total = 20 << 16;
		if (z_total < -(20 << 16))
			z_total = -(20 << 16);

		pc->cong_q_delay = logistic_q16((__s32)z_delay);
		q_cap = logistic_q16((__s32)z_total);
		q_deriv = prob_loss_deriv(pc);
		pc->cong_q = q_cap > q_deriv ? q_cap : q_deriv;
		pc->cong_q_ema = pc->cong_q_ema == 0
					 ? pc->cong_q
					 : (__u16)(((__u32)pc->cong_q_ema * 7U + pc->cong_q) >> 3);

		if (pc->cong_q_delay >= SSCP_Q_HIGH_U16)
			pc->flags &= ~FLAG_POLICER_SEEN;

		if (!(pc->flags & FLAG_PHASE_DEC)) {
			if (pc->cong_q >= SSCP_Q_HIGH_U16) {
				pc->flags |= FLAG_PHASE_DEC;
				pc->flags &= ~FLAG_SLOW_START;
				pc->dec_until_ts32 = now + rtt_hold;
				if (pc->cong_q_delay < SSCP_Q_HIGH_U16) {
					pc->flags |= FLAG_DEC_BY_LOSS;
					if (srtt >= 2000U && pc->cong_q_delay <= SSCP_Q_LOW_U16)
						pc->flags |= FLAG_POLICER_SEEN;
				} else {
					pc->flags &= ~FLAG_DEC_BY_LOSS;
				}
			} else if ((pc->flags & FLAG_POLICER_SEEN) &&
				   ca_state == TCP_CA_Recovery && loss_segs > 0 &&
				   tp->lost_out >= 4U && tp->lost_out * 16U >= max_flight_segs) {
				pc->flags |= (FLAG_PHASE_DEC | FLAG_DEC_BY_LOSS);
				pc->dec_until_ts32 = now + rtt_hold;
				pc->w_slow = (__u32)(((__u64)pc->w_slow * 3ULL + w) >> 2);
			} else if (srtt > 0 && srtt < 4000U &&
				   ca_state == TCP_CA_Recovery && loss_segs > 0 &&
				   tp->lost_out >= 4U) {
				pc->flags |= (FLAG_PHASE_DEC | FLAG_DEC_BY_LOSS);
				pc->flags &= ~FLAG_SLOW_START;
				pc->dec_until_ts32 = now + rtt_hold;
			}
		} else {
			if (!(pc->flags & FLAG_DEC_BY_LOSS) &&
			    pc->cong_q_delay < SSCP_Q_HIGH_U16 &&
			    pc->cong_q >= SSCP_Q_HIGH_U16) {
				pc->flags |= FLAG_DEC_BY_LOSS;
				pc->dec_until_ts32 = now + rtt_hold;
				if (srtt >= 2000U && pc->cong_q_delay <= SSCP_Q_LOW_U16)
					pc->flags |= FLAG_POLICER_SEEN;
			}
			if (pc->flags & FLAG_DEC_BY_LOSS) {
				if ((__s32)(now - pc->dec_until_ts32) >= 0 &&
				    pc->cong_q < SSCP_Q_HIGH_U16)
					pc->flags &= ~(FLAG_PHASE_DEC | FLAG_DEC_BY_LOSS);
			} else {
				__s32 after_cut = (__s32)(now - pc->dec_until_ts32);
				__u32 env_win = prob_env_win_us(rtt_base);
				__u32 hold_wait = env_win * 2U + (rtt_hold >> 1);

				if ((pc->cong_q_delay <= SSCP_Q_LOW_U16 || w <= (__u64)16U * mss) &&
				    pc->cong_q < SSCP_Q_HIGH_U16) {
					pc->flags &= ~(FLAG_PHASE_DEC | FLAG_DEC_BY_LOSS);
				} else if (after_cut < 0) {
					active_dec = true;
				} else if ((__u32)after_cut < hold_wait) {
					active_dec = false;
				} else if (pc->cong_q >= SSCP_Q_HIGH_U16) {
					pc->dec_until_ts32 = now + rtt_hold;
					active_dec = true;
				} else {
					pc->flags &= ~(FLAG_PHASE_DEC | FLAG_DEC_BY_LOSS);
				}
			}
		}
	}

	cwnd_limited = BPF_CORE_READ_BITFIELD(tp, is_cwnd_limited) ||
		       (max_flight_segs + 4U >= tp->snd_cwnd);
	{
		bool noisy_recovery_ok = (srtt >= 4000U) &&
					 (ca_state == TCP_CA_Recovery) &&
					 !(pc->flags & (FLAG_PHASE_DEC | FLAG_POLICER_SEEN)) &&
					 pc->cong_q_delay < 32768U &&
					 tp->lost_out * 4U < max_flight_segs &&
					 pc->p_ema_q16 >= 328U &&
					 pc->p_q16 <= ((__u32)pc->p_ema_q16 * 5U >> 1) + 1966U &&
					 (cwnd_limited || (tp->packets_out + 4U >= (tp->snd_cwnd >> 1)));

		may_grow = !rs->is_app_limited &&
			   ((cwnd_limited && (ca_state == TCP_CA_Open || ca_state == TCP_CA_Disorder)) ||
			    noisy_recovery_ok);
	}

	if (pc->flags & FLAG_PHASE_DEC) {
		if (active_dec && acked_segs > 0) {
			__u64 base_dec = (pc->flags & FLAG_DEC_BY_LOSS)
						 ? SSCP_BETA_DEC_Q16
						 : SSCP_BETA_DEC_DELAY_Q16;
			__u64 rate_q16 = ((pc->flags & FLAG_DEC_BY_LOSS) &&
					  (pc->flags & FLAG_POLICER_SEEN))
						 ? SSCP_BETA_DEC_POLICER_Q16
						 : (base_dec * pc->cong_q) / SSCP_Q_HIGH_U16;
			__u64 ack_bytes = (__u64)acked_segs * mss;
			__u64 pipe = ((__u64)flight_segs * mss) + ack_bytes;
			__u64 denom = pipe > w ? pipe : w;

			if (pc->flags & FLAG_DEC_BY_LOSS) {
				__u64 one_minus_pf = 65536ULL - pc->p_q16;

				if (one_minus_pf < 16384ULL)
					one_minus_pf = 16384ULL;
				denom = (denom * one_minus_pf) >> 16;
			}
			if (denom > 1ULL) {
				__u64 dec = (((rate_q16 * w) / denom) * ack_bytes) >> 16;

				w = w > dec ? (w - dec) : w_min;
			}
		}
	} else if (may_grow && acked_segs > 0) {
		__u64 ack_bytes = (__u64)acked_segs * mss;
		__u32 mod_q16 = prob_inc_mod_q16(pc->cong_q);
		__u64 head_cap = pipe_bytes * 2ULL + (__u64)32U * mss;

		if ((pc->flags & FLAG_SLOW_START) && ca_state != TCP_CA_Recovery) {
			w += (((__u64)mod_q16 * ack_bytes + 32768ULL) >> 16);
		} else {
			__u64 ratio_q32 = ((__u64)mss << 32) / (w ? w : 1ULL);
			__u64 sqrt_q16 = isqrt_u64(ratio_q32);
			__u64 gain_q16 = (sqrt_q16 * mod_q16) >> 16;

			// Flow-symmetric sub-4ms DC/LAN CA scaling preserves strict sqrt(mss/w)
			// concavity so smaller flows always grow faster than larger flows.
			if (srtt > 0 && srtt < 4000U) {
				gain_q16 = (gain_q16 * srtt + 1000ULL) / 2000ULL;
				if (gain_q16 == 0 && mod_q16 > 0)
					gain_q16 = 1ULL;
			} else if ((pc->flags & FLAG_POLICER_SEEN) && (pc->flags & FLAG_W_INIT) &&
				   w * 10ULL >= (__u64)pc->w_slow * 9ULL) {
				__u64 reno_q16 = ((__u64)mss << 16) / (w ? w : 1ULL);

				if (reno_q16 == 0)
					reno_q16 = 1ULL;
				if (gain_q16 > reno_q16)
					gain_q16 = reno_q16;
			} else if (srtt >= 4000U && !(pc->flags & FLAG_POLICER_SEEN) &&
				   pc->cong_q_delay <= SSCP_Q_LOW_U16 &&
				   pc->cong_q < SSCP_Q_LOW_U16) {
				gain_q16 <<= 1;
			}
			w += ((gain_q16 * ack_bytes + 32768ULL) >> 16);
		}
		if (pipe_bytes > 0 && w > head_cap)
			w = head_cap;
	}

	if (w < w_min)
		w = w_min;
	if (w > SSCP_CWND_WIN_MAX)
		w = SSCP_CWND_WIN_MAX;
	pc->cwnd = (__u32)w;
	tp->snd_cwnd = (__u32)(w / mss);
	if (tp->snd_cwnd < SSCP_MIN_CWND_SEGS)
		tp->snd_cwnd = SSCP_MIN_CWND_SEGS;
	tp->snd_ssthresh = (pc->flags & FLAG_SLOW_START) ? SSCP_INF_SSTHRESH : tp->snd_cwnd;
	prob_set_pacing_rate(sk, tp, pc, mss, pipe_bytes, ca_state, active_dec);
	return 0;
}

SEC("struct_ops/sscp_prob_cwnd_event")
int BPF_PROG(sscp_prob_cwnd_event, struct sock *sk, enum tcp_ca_event ev)
{
	struct tcp_sock *tp = prob_tcp_sk(sk);
	struct sscp_prob_bpf *pc = prob_ca(sk);
	__u32 mss, w_min;
	__u64 pipe_bytes;

	if (!tp || !pc)
		return 0;
	mss = tp->mss_cache ? tp->mss_cache : 1448U;
	w_min = SSCP_MIN_CWND_SEGS * mss;
	pipe_bytes = (__u64)prob_packets_in_flight(tp) * mss;

	if (ev == CA_EVENT_LOSS) {
		__u64 iw_floor = (__u64)10U * mss;
		__u64 rto_cap = (pipe_bytes >> 1) > iw_floor ? (pipe_bytes >> 1) : iw_floor;

		pc->p_q16 = (__u16)(((__u32)pc->p_q16 * 7U + 65535U) >> 3);
		pc->flags &= ~FLAG_SLOW_START;
		if (pc->cwnd > rto_cap) {
			pc->cwnd = (__u32)(rto_cap > w_min ? rto_cap : w_min);
			tp->snd_cwnd = pc->cwnd / mss;
			if (tp->snd_cwnd < SSCP_MIN_CWND_SEGS)
				tp->snd_cwnd = SSCP_MIN_CWND_SEGS;
			tp->snd_ssthresh = tp->snd_cwnd;
		}
		prob_set_pacing_rate(sk, tp, pc, mss, pipe_bytes, TCP_CA_Loss, true);
	} else if (ev == CA_EVENT_CWND_RESTART || ev == CA_EVENT_TX_START) {
		__u64 k_bytes = (__u64)tp->snd_cwnd * mss;

		if (ev == CA_EVENT_CWND_RESTART && k_bytes < pc->cwnd)
			pc->cwnd = (__u32)(k_bytes > w_min ? k_bytes : w_min);
		prob_set_pacing_rate(sk, tp, pc, mss, pipe_bytes, prob_ca_state(tp), true);
	}
	return 0;
}

SEC(".struct_ops.link")
struct tcp_congestion_ops sscp_prob = {
	.init         = (void *)sscp_prob_init,
	.ssthresh     = (void *)sscp_prob_ssthresh,
	.cong_control = (void *)sscp_prob_cong_control,
	.undo_cwnd    = (void *)sscp_prob_undo_cwnd,
	.cwnd_event   = (void *)sscp_prob_cwnd_event,
	.name         = "sscp_prob",
};

char _license[] SEC("license") = "GPL";
