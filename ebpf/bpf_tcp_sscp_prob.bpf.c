// SPDX-License-Identifier: MIT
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
#define SSCP_DP_GATE_SCALE_Q16      51962ULL
#define SSCP_FORM_B_MIN_SAMPLES     10U
#define SSCP_FORM_B_MAX_SAMPLES     65535U
#define SSCP_FORM_B_UPD_RTTS        25U
#define SSCP_MIN_CWND_SEGS          2U
#define SSCP_CWND_WIN_MAX           67108864ULL

#define FLAG_PHASE_DEC              (1U << 0)
#define FLAG_DEC_BY_LOSS            (1U << 1)
#define FLAG_SLOW_START             (1U << 2)
#define FLAG_ENV_INIT               (1U << 3)
#define FLAG_ADAPT_INIT             (1U << 4)
#define FLAG_W_INIT                 (1U << 5)
#define FLAG_P_DIFF_INIT            (1U << 6)
#define FLAG_CONG_EMA_INIT          (1U << 7)

// Exact 104-Byte layout matching Rust windlord_prob::ProbEngine (ICSK_CA_PRIV_SIZE = 104).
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
	return bpf_skc_to_tcp_sock(sk);
}

static __always_inline struct sscp_prob_bpf *prob_ca(struct sock *sk)
{
	struct inet_connection_sock *icsk = (struct inet_connection_sock *)bpf_skc_to_tcp_sock(sk);

	if (!icsk)
		return NULL;
	return (struct sscp_prob_bpf *)icsk->icsk_ca_priv;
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
		__u32 idx = abs_z >> 13;
		__u32 frac = abs_z & 0x1FFFU;
		__u32 lo = logistic_lut[idx & 63U];
		__u32 hi = logistic_lut[(idx & 63U) + 1U];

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

static __always_inline __u32 prob_now_us(void)
{
	return (__u32)(bpf_ktime_get_ns() / 1000ULL);
}

static __always_inline void prob_adapt_commit(struct sscp_prob_bpf *pc)
{
	__u64 n = pc->adapt_n;
	__u64 sf = pc->adapt_sum_f;
	__u64 sr = pc->adapt_sum_r;
	__u64 sr0 = pc->adapt_sum_r0;
	__u64 sh = pc->tick_shift & 15U;
	__u64 r_mean_ms_q16, r0_ms_q16, excess_q16;
	__u64 s_min_q16 = 6554ULL;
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

	if (!(pc->flags & FLAG_W_INIT)) {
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
	pc->p_q16 = (__u16)(((__u32)pc->p_q16 * 3U + p_sample) >> 2);
	pc->p_ema_q16 = (__u16)(((__u32)pc->p_ema_q16 * 15U + p_sample) >> 4);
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
void BPF_PROG(sscp_prob_init, struct sock *sk)
{
	struct tcp_sock *tp = prob_tcp_sk(sk);
	struct sscp_prob_bpf *pc = prob_ca(sk);
	__u16 q0 = logistic_q16(SSCP_GAMMA_DEFAULT_Q16);

	if (!tp || !pc)
		return;
	pc->adapt_sum_f2 = 0;
	pc->adapt_sum_r2 = 0;
	pc->adapt_sum_fr = 0;
	pc->adapt_sum_f = 0;
	pc->adapt_sum_r = 0;
	pc->adapt_sum_r0 = 0;
	pc->cwnd = tp->snd_cwnd * tp->mss_cache;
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
	pc->flags = FLAG_SLOW_START | FLAG_CONG_EMA_INIT;
	pc->tick_shift = 0;
}

SEC("struct_ops/sscp_prob_ssthresh")
__u32 BPF_PROG(sscp_prob_ssthresh, struct sock *sk)
{
	struct tcp_sock *tp = prob_tcp_sk(sk);
	__u32 cwnd;

	if (!tp)
		return SSCP_MIN_CWND_SEGS;
	cwnd = tp->snd_cwnd;
	return cwnd > SSCP_MIN_CWND_SEGS ? cwnd : SSCP_MIN_CWND_SEGS;
}

SEC("struct_ops/sscp_prob_undo_cwnd")
__u32 BPF_PROG(sscp_prob_undo_cwnd, struct sock *sk)
{
	struct tcp_sock *tp = prob_tcp_sk(sk);

	return tp ? tp->snd_cwnd : SSCP_MIN_CWND_SEGS;
}

SEC("struct_ops/sscp_prob_pkts_acked")
void BPF_PROG(sscp_prob_pkts_acked, struct sock *sk, const struct ack_sample *sample)
{
	struct tcp_sock *tp = prob_tcp_sk(sk);
	struct sscp_prob_bpf *pc = prob_ca(sk);
	__u32 rtt_us, rtt_base, now, win;
	__u32 f_tilde, r_tilde, r0_tilde;
	__u32 f_scaled, r_max;
	int i;

	if (!tp || !pc || !sample || sample->rtt_us <= 0)
		return;
	rtt_us = (__u32)sample->rtt_us;
	rtt_base = prob_min_rtt_us(tp);
	if (rtt_us < rtt_base)
		rtt_base = rtt_us;
	now = prob_now_us();

	win = rtt_base >> 2;
	if (win < 20000U)
		win = 20000U;
	if (win > 50000U)
		win = 50000U;
	if (!(pc->flags & FLAG_ENV_INIT)) {
		pc->rtt_env_prev = rtt_us;
		pc->rtt_env_curr = rtt_us;
		pc->rtt_env_win_ts32 = now;
		pc->flags |= FLAG_ENV_INIT;
	} else if ((__u32)(now - pc->rtt_env_win_ts32) >= win) {
		pc->rtt_env_prev = pc->rtt_env_curr;
		pc->rtt_env_curr = rtt_us;
		pc->rtt_env_win_ts32 = now;
	} else if (rtt_us < pc->rtt_env_curr) {
		pc->rtt_env_curr = rtt_us;
	}

	if (!(pc->flags & FLAG_ADAPT_INIT)) {
		__u64 span_t = (__u64)rtt_base * SSCP_FORM_B_UPD_RTTS;

		pc->adapt_next_ts32 = now + (__u32)(span_t > 0x7FFFFFFFULL ? 0x7FFFFFFFULL : span_t);
		pc->flags |= FLAG_ADAPT_INIT;
	}

	f_scaled = (tp->packets_out * tp->mss_cache) >> 6;
	if (pc->win_f_cnt < 65535U) {
		pc->win_f_sum_scaled += f_scaled;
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

SEC("struct_ops/sscp_prob_cong_avoid")
void BPF_PROG(sscp_prob_cong_avoid, struct sock *sk, __u32 ack, __u32 acked)
{
	struct tcp_sock *tp = prob_tcp_sk(sk);
	struct sscp_prob_bpf *pc = prob_ca(sk);
	__u32 mss;
	__u32 rtt_filt, rtt_base, srtt, now;
	__u64 d_q_ms_q16 = 0;
	__s64 z_delay, z_loss, z_total;
	__u64 p_eff, p2_over_1mp;
	__u16 q_cap, q_deriv;
	__u32 w_min;
	__u64 w;

	(void)ack;
	if (!tp || !pc || acked == 0)
		return;

	mss = tp->mss_cache ? tp->mss_cache : 1460U;
	w_min = SSCP_MIN_CWND_SEGS * mss;
	w = pc->cwnd ? pc->cwnd : (__u64)tp->snd_cwnd * mss;

	pc->deliv_acc_segs = (__u32)pc->deliv_acc_segs + acked > 65535U
				     ? 65535U
				     : (__u16)(pc->deliv_acc_segs + acked);
	prob_update_loss(pc, mss);

	srtt = tp->srtt_us >> 3;
	rtt_base = prob_min_rtt_us(tp);
	rtt_filt = pc->rtt_env_curr ? pc->rtt_env_curr : srtt;
	if (pc->rtt_env_prev > 0 && pc->rtt_env_prev < rtt_filt)
		rtt_filt = pc->rtt_env_prev;

	if (rtt_filt > rtt_base)
		d_q_ms_q16 = ((__u64)(rtt_filt - rtt_base) << 16) / 1000ULL;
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
	now = prob_now_us();

	if (!(pc->flags & FLAG_PHASE_DEC)) {
		if (pc->cong_q >= SSCP_Q_HIGH_U16) {
			pc->flags |= FLAG_PHASE_DEC;
			pc->flags &= ~FLAG_SLOW_START;
			pc->dec_until_ts32 = (pc->cong_q_delay < SSCP_Q_HIGH_U16) ? (now + rtt_base) : now;
			if (pc->cong_q_delay < SSCP_Q_HIGH_U16)
				pc->flags |= FLAG_DEC_BY_LOSS;
			else
				pc->flags &= ~FLAG_DEC_BY_LOSS;
		}
	} else if (pc->flags & FLAG_DEC_BY_LOSS) {
		if ((__s32)(now - pc->dec_until_ts32) >= 0 && pc->cong_q < SSCP_Q_HIGH_U16)
			pc->flags &= ~(FLAG_PHASE_DEC | FLAG_DEC_BY_LOSS);
	} else if (pc->cong_q_delay <= SSCP_Q_LOW_U16 && pc->cong_q < SSCP_Q_HIGH_U16 &&
		   (__s32)(now - pc->dec_until_ts32) >= 0) {
		pc->flags &= ~(FLAG_PHASE_DEC | FLAG_DEC_BY_LOSS);
	}

	if (!(pc->flags & FLAG_PHASE_DEC)) {
		__u64 ack_bytes = (__u64)acked * mss;
		__u32 q0 = logistic_q16(SSCP_GAMMA_DEFAULT_Q16);
		__u32 denom = 65535U - q0;
		__u32 mod_q16 = denom > 655U ? (((__u32)(65535U - pc->cong_q) << 16) / denom) : 65536U;

		if (mod_q16 > 65536U)
			mod_q16 = 65536U;
		if (pc->flags & FLAG_SLOW_START) {
			w += (((__u64)mod_q16 * ack_bytes + 32768ULL) >> 16);
		} else {
			__u64 ratio_q32 = ((__u64)mss << 32) / (w ? w : 1ULL);
			__u64 sqrt_q16 = isqrt_u64(ratio_q32);
			__u64 gain_q16 = (sqrt_q16 * mod_q16) >> 16;

			w += ((gain_q16 * ack_bytes + 32768ULL) >> 16);
		}
	} else {
		__u64 rate_q16 = (SSCP_BETA_DEC_Q16 * pc->cong_q) / SSCP_Q_HIGH_U16;
		__u64 ack_bytes = (__u64)acked * mss;
		__u64 pipe = ((__u64)tp->packets_out * mss) + ack_bytes;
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

	if (w < w_min)
		w = w_min;
	if (w > SSCP_CWND_WIN_MAX)
		w = SSCP_CWND_WIN_MAX;
	pc->cwnd = (__u32)w;
	tp->snd_cwnd = (__u32)(w / mss);
	if (tp->snd_cwnd < SSCP_MIN_CWND_SEGS)
		tp->snd_cwnd = SSCP_MIN_CWND_SEGS;
}

SEC("struct_ops/sscp_prob_cwnd_event")
void BPF_PROG(sscp_prob_cwnd_event, struct sock *sk, enum tcp_ca_event ev)
{
	struct sscp_prob_bpf *pc = prob_ca(sk);

	if (!pc)
		return;
	if (ev == CA_EVENT_LOSS) {
		pc->lost_acc_segs = pc->lost_acc_segs < 65535U ? (pc->lost_acc_segs + 1U) : 65535U;
		pc->p_q16 = (__u16)(((__u32)pc->p_q16 * 7U + 65535U) >> 3);
	}
}

SEC(".struct_ops.link")
struct tcp_congestion_ops sscp_prob = {
	.init       = (void *)sscp_prob_init,
	.ssthresh   = (void *)sscp_prob_ssthresh,
	.cong_avoid = (void *)sscp_prob_cong_avoid,
	.undo_cwnd  = (void *)sscp_prob_undo_cwnd,
	.pkts_acked = (void *)sscp_prob_pkts_acked,
	.cwnd_event = (void *)sscp_prob_cwnd_event,
	.name       = "sscp_prob",
};

char _license[] SEC("license") = "GPL";
