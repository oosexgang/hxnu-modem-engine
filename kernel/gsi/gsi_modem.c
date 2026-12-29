/*
 * HackiOS GSI: Android cellular modem bridge (osfmk/gsi/gsi_modem.h)
 * (hacki-oss-distributions).
 *
 * Bridges Android cellular state from darwin-modemd (DT /gsi-modem "fd", SOCK_SEQPACKET)
 * and Android's cellular packet interface (AF_PACKET SOCK_DGRAM raw-IP on rmnet_data* or
 * SOCK_RAW Ethernet) directly into Darwin's cellular sysctls (bsd/dev/board/modem/cellular.c,
 * wds.c) and en1 link layer (bsd/dev/board/modem/cell.c).
 */
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <machine/atomic.h>
#include <pexpert/pexpert.h>
#include <pexpert/device_tree.h>
#include <sys/errno.h>
#include <sys/systm.h>
#include <sys/board/net.h>

#if defined(__has_include) && __has_include("../protocol/gsi_modem.h")
#include "../protocol/gsi_modem.h"
#elif defined(__has_include) && __has_include("gsi_modem.h")
#include "gsi_modem.h"
#else
#include "../../../osfmk/gsi/gsi_modem.h"
#endif

extern long gsi_linux_syscall(long nr, long a, long b, long c, long d, long e, long f);
extern long gsi_clone_thread(void *stack, void (*fn)(void *), void *arg);
extern void gsi_cpu_raise_master(uint32_t bits);

void darwin_gsi_modem_init(void);
void gsi_modem_irq(void);

#define GSI_IRQ_MODEM           0x40    /* osfmk/gsi/gsi_cpu.h */

/* Linux arm64 syscall numbers & constants */
#define LNX_dup3                24
#define LNX_close               57
#define LNX_ppoll               73
#define LNX_nanosleep           101
#define LNX_rt_sigprocmask      135
#define LNX_socket              198
#define LNX_bind                200
#define LNX_sendto              206
#define LNX_recvfrom            207
#define LNX_setsockopt          208

#define LNX_EINTR               4
#define LNX_EAGAIN              11
#define LNX_POLLIN              0x1
#define LNX_POLLERR             0x8
#define LNX_POLLHUP             0x10

#define LNX_AF_PACKET           17
#define LNX_SOCK_DGRAM          2
#define LNX_SOCK_RAW            3
#define LNX_SOCK_NONBLOCK       04000
#define LNX_SOCK_CLOEXEC        02000000
#define LNX_O_CLOEXEC           02000000
#define LNX_ETH_P_ALL_BE        0x0300  /* htons(ETH_P_ALL) */
#define LNX_ETH_P_IP_BE         0x0008  /* htons(ETH_P_IP) */
#define LNX_SOL_SOCKET          1
#define LNX_SO_RCVBUFFORCE      33
#define LNX_SOL_PACKET          263
#define LNX_PACKET_IGNORE_OUTGOING 23
#define LNX_PACKET_OTHERHOST    3
#define LNX_PACKET_OUTGOING     4
#define LNX_MSG_TRUNC           0x20
#define LNX_MSG_DONTWAIT        0x40
#define LNX_MSG_NOSIGNAL        0x4000

struct lnx_sockaddr_ll {
	uint16_t        family, protocol;
	int32_t         ifindex;
	uint16_t        hatype;
	uint8_t         pkttype, halen;
	uint8_t         addr[8];
};

struct lnx_pollfd {
	int32_t         fd;
	int16_t         events, revents;
};

struct lnx_ts {
	int64_t         sec, nsec;
};

#define FRAMES                  256
#define FRAME_ROOM              1536
#define NOTES                   32

struct gsi_modem_frame {
	uint32_t        length;
	uint8_t         raw_ip;
	uint8_t         bytes[FRAME_ROOM];
};

struct gsi_modem_note {
	struct gsi_modem_msg    m;
	uint8_t                 body[GSI_MODEM_BODY_MOST];
};

static struct gsi_modem_frame *frames;
static struct gsi_modem_note *notes;
static volatile uint32_t frame_head, frame_tail, note_head, note_tail;
static int32_t ctl_fd = -1;
static volatile int32_t pkt_fd = -1;
static volatile int32_t pkt_ifindex;
static volatile uint8_t pkt_raw_ip;
static volatile int32_t pkt_error;
static volatile uint32_t linux_dead;
static volatile uint64_t frames_in, frames_full, frames_big, notes_waited;
static uint8_t linux_stack[64 * 1024] __attribute__((aligned(16)));

static LCK_GRP_DECLARE(gsi_modem_group, "gsi-modem");
static LCK_SPIN_DECLARE(gsi_modem_lock, &gsi_modem_group);
static LCK_MTX_DECLARE(gsi_modem_ask_lock, &gsi_modem_group);

static struct gsi_modem_state cur_state;
static bool attached, gone;
static uint32_t next_seq, wait_seq;
static bool answered;
static int32_t answer_status;
static int gsi_modem_kick;

static inline uint32_t
nbo_to_hbo(uint32_t v)
{
	const uint8_t *b = (const uint8_t *)&v;

	return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
}

static uint32_t
prefix_guess_mask(uint32_t netmask_hbo, uint32_t ip_hbo)
{
	if (netmask_hbo != 0) {
		return netmask_hbo;
	}
	return ip_hbo != 0 ? 0xffffff00u : 0;
}

static void
linux_pause_ms(long ms)
{
	struct lnx_ts ts = { .sec = 0, .nsec = ms * 1000000 };

	gsi_linux_syscall(LNX_nanosleep, (long)&ts, 0, 0, 0, 0, 0);
}

static void
linux_packet_socket(int32_t ifindex, uint8_t raw_ip)
{
	uint16_t proto = raw_ip ? LNX_ETH_P_IP_BE : LNX_ETH_P_ALL_BE;
	int sock_type = raw_ip ? LNX_SOCK_DGRAM : LNX_SOCK_RAW;
	struct lnx_sockaddr_ll at = {
		.family = LNX_AF_PACKET,
		.protocol = proto,
		.ifindex = ifindex,
	};
	int32_t one = 1, room = 4 << 20;
	long fd;
	long r;

	if (ifindex <= 0) {
		if (pkt_fd >= 0) {
			int32_t old = os_atomic_load(&pkt_fd, acquire);

			os_atomic_store(&pkt_fd, -1, release);
			os_atomic_store(&pkt_ifindex, 0, release);
			gsi_linux_syscall(LNX_close, old, 0, 0, 0, 0, 0);
		}
		pkt_error = 0;
		return;
	}

	fd = gsi_linux_syscall(LNX_socket, LNX_AF_PACKET, sock_type | LNX_SOCK_NONBLOCK | LNX_SOCK_CLOEXEC, proto, 0, 0, 0);
	if (fd < 0) {
		pkt_error = (int32_t)-fd;
		return;
	}
	if ((r = gsi_linux_syscall(LNX_bind, fd, (long)&at, sizeof(at), 0, 0, 0)) != 0) {
		pkt_error = (int32_t)-r;
		gsi_linux_syscall(LNX_close, fd, 0, 0, 0, 0, 0);
		return;
	}
	gsi_linux_syscall(LNX_setsockopt, fd, LNX_SOL_PACKET, LNX_PACKET_IGNORE_OUTGOING, (long)&one, sizeof(one), 0);
	gsi_linux_syscall(LNX_setsockopt, fd, LNX_SOL_SOCKET, LNX_SO_RCVBUFFORCE, (long)&room, sizeof(room), 0);

	if (pkt_fd >= 0) {
		gsi_linux_syscall(LNX_dup3, fd, pkt_fd, LNX_O_CLOEXEC, 0, 0, 0);
		gsi_linux_syscall(LNX_close, fd, 0, 0, 0, 0, 0);
	} else {
		os_atomic_store(&pkt_fd, (int32_t)fd, release);
	}
	os_atomic_store(&pkt_ifindex, ifindex, release);
	os_atomic_store(&pkt_raw_ip, raw_ip, release);
	pkt_error = 0;
}

static bool
linux_messages(void)
{
	bool any = false;

	for (;;) {
		uint32_t tail = note_tail;

		while (tail - os_atomic_load(&note_head, acquire) == NOTES) {
			notes_waited++;
			if (any) {
				gsi_cpu_raise_master(GSI_IRQ_MODEM);
			}
			linux_pause_ms(2);
		}
		struct gsi_modem_note *n = &notes[tail % NOTES];
		long got = gsi_linux_syscall(LNX_recvfrom, ctl_fd, (long)n, sizeof(*n), LNX_MSG_DONTWAIT, 0, 0);

		if (got == -LNX_EINTR) {
			continue;
		}
		if (got == -LNX_EAGAIN) {
			return any;
		}
		if (got <= 0) {
			os_atomic_store(&linux_dead, 1, release);
			return true;
		}
		if (got < (long)sizeof(n->m) || n->m.magic != GSI_MODEM_MAGIC ||
		    n->m.length > (uint32_t)got - sizeof(n->m) || n->m.length > GSI_MODEM_BODY_MOST) {
			continue;
		}
		if ((n->m.op == GSI_MODEM_READY || n->m.op == GSI_MODEM_STATE) &&
		    n->m.length >= sizeof(struct gsi_modem_state)) {
			const struct gsi_modem_state *st = (const struct gsi_modem_state *)(const void *)n->body;
			const int32_t want_if = st->data_active ? st->ifindex : 0;

			if (want_if != os_atomic_load(&pkt_ifindex, acquire) ||
			    (want_if > 0 && st->raw_ip != os_atomic_load(&pkt_raw_ip, acquire))) {
				linux_packet_socket(want_if, st->raw_ip);
			}
		}
		os_atomic_store(&note_tail, tail + 1, release);
		any = true;
	}
}

static bool
linux_frames(int32_t fd)
{
	static uint8_t drop[FRAME_ROOM];
	const uint8_t raw = os_atomic_load(&pkt_raw_ip, acquire);
	bool any = false;

	for (unsigned i = 0; i < 64; i++) {
		uint32_t tail = frame_tail;
		bool full = tail - os_atomic_load(&frame_head, acquire) == FRAMES;
		struct gsi_modem_frame *f = &frames[tail % FRAMES];
		struct lnx_sockaddr_ll from;
		uint32_t from_len = sizeof(from);
		long got = gsi_linux_syscall(LNX_recvfrom, fd, (long)(full ? drop : f->bytes), FRAME_ROOM,
		    LNX_MSG_DONTWAIT | LNX_MSG_TRUNC, (long)&from, (long)&from_len);

		if (got == -LNX_EINTR) {
			continue;
		}
		if (got < 0) {
			break;
		}
		if (from.pkttype == LNX_PACKET_OUTGOING || from.pkttype == LNX_PACKET_OTHERHOST) {
			continue;
		}
		if ((raw && got < 20) || (!raw && got < 14 + 20)) {
			continue;
		}
		if ((raw && got + 14 > DARWIN_NET_FRAME_MAX) || (!raw && got > DARWIN_NET_FRAME_MAX)) {
			frames_big++;
			continue;
		}
		if (full) {
			frames_full++;
			continue;
		}
		f->raw_ip = raw;
		f->length = (uint32_t)got;
		frames_in++;
		os_atomic_store(&frame_tail, tail + 1, release);
		any = true;
	}
	return any;
}

static void
linux_main(__unused void *arg)
{
	uint64_t all = ~0ULL;

	gsi_linux_syscall(LNX_rt_sigprocmask, 0 /* SIG_BLOCK */, (long)&all, 0, 8, 0, 0);
	for (;;) {
		struct lnx_pollfd pfd[2];
		struct lnx_ts second = { .sec = 1 };
		const int32_t pk = os_atomic_load(&pkt_fd, acquire);
		const bool alive = !os_atomic_load(&linux_dead, acquire);
		unsigned n = 0, ctl_at = 2, pk_at = 2;
		bool any = false;

		if (alive) {
			ctl_at = n;
			pfd[n++] = (struct lnx_pollfd){ .fd = ctl_fd, .events = LNX_POLLIN };
		}
		if (pk >= 0) {
			pk_at = n;
			pfd[n++] = (struct lnx_pollfd){ .fd = pk, .events = LNX_POLLIN };
		}
		long r = gsi_linux_syscall(LNX_ppoll, (long)pfd, n, (long)&second, 0, 0, 0);

		if (r < 0 && r != -LNX_EINTR) {
			linux_pause_ms(10);
			continue;
		}
		if (r <= 0) {
			continue;
		}
		if (ctl_at < n && (pfd[ctl_at].revents & (LNX_POLLIN | LNX_POLLHUP | LNX_POLLERR))) {
			any |= linux_messages();
		}
		if (pk_at < n && (pfd[pk_at].revents & (LNX_POLLIN | LNX_POLLERR | LNX_POLLHUP))) {
			any |= linux_frames(pk);
		}
		if (any) {
			gsi_cpu_raise_master(GSI_IRQ_MODEM);
		}
	}
}

static bool
modem_link_tx(const uint8_t *packet, size_t length, bool is_ethernet)
{
	const int32_t fd = os_atomic_load(&pkt_fd, acquire);
	const uint8_t raw = os_atomic_load(&pkt_raw_ip, acquire);
	const int32_t ifindex = os_atomic_load(&pkt_ifindex, acquire);
	const uint8_t *payload = packet;
	size_t plen = length;
	struct lnx_sockaddr_ll to;
	long r;

	if (fd < 0 || ifindex <= 0) {
		return false;
	}
	if (raw && is_ethernet) {
		if (length <= 14) {
			return false;
		}
		payload = packet + 14;
		plen = length - 14;
	}
	bzero(&to, sizeof(to));
	to.family = LNX_AF_PACKET;
	to.protocol = raw ? LNX_ETH_P_IP_BE : LNX_ETH_P_ALL_BE;
	to.ifindex = ifindex;
	r = gsi_linux_syscall(LNX_sendto, fd, (long)payload, (long)plen,
	    LNX_MSG_DONTWAIT | LNX_MSG_NOSIGNAL, (long)&to, sizeof(to));
	return r == (long)plen;
}

static int
modem_ask(uint32_t op, int32_t a0)
{
	struct gsi_modem_msg m;
	uint32_t seq;
	int err = 0;

	lck_mtx_lock(&gsi_modem_ask_lock);
	lck_spin_lock(&gsi_modem_lock);
	if (ctl_fd < 0 || gone) {
		lck_spin_unlock(&gsi_modem_lock);
		lck_mtx_unlock(&gsi_modem_ask_lock);
		return ENXIO;
	}
	seq = ++next_seq;
	wait_seq = seq;
	answered = false;
	answer_status = 0;
	lck_spin_unlock(&gsi_modem_lock);

	bzero(&m, sizeof(m));
	m.magic = GSI_MODEM_MAGIC;
	m.op = op;
	m.seq = seq;
	m.a[0] = a0;

	long sent = gsi_linux_syscall(LNX_sendto, ctl_fd, (long)&m, sizeof(m), LNX_MSG_NOSIGNAL, 0, 0);
	if (sent != (long)sizeof(m)) {
		lck_spin_lock(&gsi_modem_lock);
		wait_seq = 0;
		lck_spin_unlock(&gsi_modem_lock);
		lck_mtx_unlock(&gsi_modem_ask_lock);
		return EIO;
	}

	uint64_t deadline;
	clock_interval_to_deadline(5000, NSEC_PER_MSEC, &deadline);
	lck_spin_lock(&gsi_modem_lock);
	while (err == 0 && !answered && !gone) {
		wait_result_t w;

		assert_wait_deadline((event_t)&wait_seq, THREAD_UNINT, deadline);
		lck_spin_unlock(&gsi_modem_lock);
		w = thread_block(THREAD_CONTINUE_NULL);
		lck_spin_lock(&gsi_modem_lock);
		if (w == THREAD_TIMED_OUT && !answered) {
			err = ETIMEDOUT;
		}
	}
	if (err == 0) {
		err = answered ? (answer_status < 0 ? -answer_status : 0) : ENXIO;
	}
	wait_seq = 0;
	lck_spin_unlock(&gsi_modem_lock);
	lck_mtx_unlock(&gsi_modem_ask_lock);
	return err;
}

static int
modem_ctrl_cmd(const char *cmd)
{
	if (cmd == NULL) {
		return EINVAL;
	}
	if (strcmp(cmd, "data=1") == 0) {
		return modem_ask(GSI_MODEM_SET_DATA, 1);
	}
	if (strcmp(cmd, "data=0") == 0) {
		return modem_ask(GSI_MODEM_SET_DATA, 0);
	}
	if (strcmp(cmd, "airplane=1") == 0) {
		return modem_ask(GSI_MODEM_SET_AIRPLANE, 1);
	}
	if (strcmp(cmd, "airplane=0") == 0) {
		return modem_ask(GSI_MODEM_SET_AIRPLANE, 0);
	}
	if (strcmp(cmd, "refresh=1") == 0) {
		return modem_ask(GSI_MODEM_REFRESH, 1);
	}
	return EINVAL;
}

static void
apply_state(struct gsi_modem_state *st, bool announce)
{
	st->ifname[sizeof(st->ifname) - 1] = 0;
	st->operator_name[sizeof(st->operator_name) - 1] = 0;
	st->imei[sizeof(st->imei) - 1] = 0;
	st->iccid[sizeof(st->iccid) - 1] = 0;
	st->phone_number[sizeof(st->phone_number) - 1] = 0;

	const uint32_t ip_hbo = nbo_to_hbo(st->ipv4);
	const uint32_t mask_hbo = prefix_guess_mask(nbo_to_hbo(st->netmask), ip_hbo);
	const uint32_t gw_hbo = nbo_to_hbo(st->gateway);
	const uint32_t dns1_hbo = nbo_to_hbo(st->dns1);
	const uint32_t dns2_hbo = nbo_to_hbo(st->dns2);
	const bool data_up = st->up && st->data_active && ip_hbo != 0 && !st->airplane;

	lck_spin_lock(&gsi_modem_lock);
	cur_state = *st;
	lck_spin_unlock(&gsi_modem_lock);

	darwin_cellular_publish_radio(st->up != 0, st->registered != 0, st->sim_ready != 0,
	    st->airplane != 0, st->bars, st->dbm, st->radio, st->mcc, st->mnc, st->operator_name);
	darwin_cellular_publish_identity(st->imei, st->iccid, st->phone_number);
	darwin_cellular_publish_data(data_up, st->mtu, ip_hbo, gw_hbo, dns1_hbo, dns2_hbo);

	if (!attached && st->up) {
		darwin_cell_set_transport(modem_link_tx);
		darwin_cell_attach_unit();
		attached = true;
	}
	if (attached) {
		darwin_cell_session(data_up, ip_hbo, mask_hbo, gw_hbo, dns1_hbo, dns2_hbo, st->mtu ? st->mtu : 1420);
	}
	if (announce) {
		printf("gsi-modem: %s, reg %u, sim %u, radio %u, %u bars, data %s%s\n",
		    st->up ? "UP" : "down", st->registered, st->sim_ready, st->radio, st->bars,
		    data_up ? st->ifname : "off", pkt_error ? " (pkt error)" : "");
	}
}

static void
note(const struct gsi_modem_note *n)
{
	const uint32_t len = n->m.length;

	switch (n->m.op) {
	case GSI_MODEM_READY:
	case GSI_MODEM_STATE:
		if (len >= sizeof(struct gsi_modem_state)) {
			struct gsi_modem_state st;

			memcpy(&st, n->body, sizeof(st));
			apply_state(&st, n->m.op == GSI_MODEM_READY);
		}
		break;
	case GSI_MODEM_GONE: {
		struct gsi_modem_state empty;

		bzero(&empty, sizeof(empty));
		apply_state(&empty, true);
		break;
	}
	case GSI_MODEM_DONE:
		lck_spin_lock(&gsi_modem_lock);
		if (n->m.seq != 0 && n->m.seq == wait_seq) {
			answer_status = n->m.a[0];
			answered = true;
			thread_wakeup((event_t)&wait_seq);
		}
		lck_spin_unlock(&gsi_modem_lock);
		break;
	default:
		break;
	}
}

static void
gsi_modem_runs(__unused void *parameter, __unused wait_result_t result)
{
	bool said_dead = false;

	for (;;) {
		while (frame_head != os_atomic_load(&frame_tail, acquire)) {
			const struct gsi_modem_frame *f = &frames[frame_head % FRAMES];

			if (attached) {
				darwin_cell_deliver(f->bytes, f->length, f->raw_ip == 0);
			}
			os_atomic_store(&frame_head, frame_head + 1, release);
		}
		while (note_head != os_atomic_load(&note_tail, acquire)) {
			struct gsi_modem_note *n = &notes[note_head % NOTES];

			note(n);
			memset_s(n->body, sizeof(n->body), 0, sizeof(n->body));
			os_atomic_store(&note_head, note_head + 1, release);
		}
		if (os_atomic_load(&linux_dead, acquire) && !said_dead) {
			struct gsi_modem_state empty;

			said_dead = true;
			lck_spin_lock(&gsi_modem_lock);
			gone = true;
			thread_wakeup((event_t)&wait_seq);
			lck_spin_unlock(&gsi_modem_lock);
			bzero(&empty, sizeof(empty));
			apply_state(&empty, false);
			printf("gsi-modem: darwin-modemd gone: cellular offline\n");
		}
		assert_wait((event_t)&gsi_modem_kick, THREAD_UNINT);
		if (frame_head != os_atomic_load(&frame_tail, acquire) || note_head != os_atomic_load(&note_tail, acquire) ||
		    (os_atomic_load(&linux_dead, acquire) && !said_dead)) {
			clear_wait(current_thread(), THREAD_AWAKENED);
			continue;
		}
		thread_block(THREAD_CONTINUE_NULL);
	}
}

void
gsi_modem_irq(void)
{
	thread_wakeup((event_t)&gsi_modem_kick);
}

void
darwin_gsi_modem_init(void)
{
	DTEntry node;
	void const *value;
	unsigned int size;
	thread_t thread;

	if (SecureDTLookupEntry(NULL, "/gsi-modem", &node) != kSuccess) {
		printf("gsi-modem: launcher started no darwin-modemd: no cellular\n");
		return;
	}
	if (SecureDTGetProperty(node, "fd", &value, &size) != kSuccess || size < 4) {
		printf("gsi-modem: /gsi-modem has no fd: no cellular\n");
		return;
	}
	ctl_fd = *(const int32_t *)value;
	frames = kalloc_data(FRAMES * sizeof(*frames), Z_WAITOK | Z_ZERO);
	notes = kalloc_data(NOTES * sizeof(*notes), Z_WAITOK | Z_ZERO);
	if (frames == NULL || notes == NULL) {
		printf("gsi-modem: no memory for rings: no cellular\n");
		return;
	}
	darwin_cellular_set_control(modem_ctrl_cmd);
	if (kernel_thread_start(gsi_modem_runs, NULL, &thread) != KERN_SUCCESS) {
		printf("gsi-modem: no thread: no cellular\n");
		return;
	}
	thread_set_thread_name(thread, "gsi-modem");
	thread_deallocate(thread);
	if (gsi_clone_thread(linux_stack + sizeof(linux_stack), linux_main, NULL) < 0) {
		printf("gsi-modem: Linux thread did not start: no cellular\n");
		return;
	}
	printf("gsi-modem: darwin-modemd descriptor %d ready\n", ctl_fd);
}
