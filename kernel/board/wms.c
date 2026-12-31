/*
 * Text messages: the modem's wireless messaging service (QMI WMS, service 5).
 *
 * A message that comes is kept by the modem, in its own memory, and told of (Set Routes: store and notify); it is read from there, given
 * to the program that asks (kern.darwin.sms_in: bsd/sys/board/uapi/phone.h), and deleted once that says it has it. So none is lost while no
 * program is there to take it, nor when more come than there is room for here: those are asked for again (List Messages) when there is.
 * One that is for the SIM (class 2) goes there and stays. A modem that does not keep messages hands them over instead (transfer only) and
 * waits for a word that each arrived, which it gets when there is room for it.
 *
 * What is in a message, and whose number, is never written to the log.
 *
 * Message layouts: libqmi's data/qmi-service-wms.json; the address of the message centre before a stored message, and not before one handed
 * over: ModemManager's mm-broadband-modem-qmi.c.
 */
#include <sys/param.h>
#include <sys/sysctl.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <sys/board/uapi/phone.h>
#include "kernel.h"
#include "mpss.h"
#include "phone_access.h"
#include "qmi_client.h"
#include "time.h"

#define WMS_SERVICE             5
#define WMS_EVENT_REPORT        0x0001          /* asked for, and the indication itself */
#define WMS_RAW_SEND            0x0020
#define WMS_RAW_READ            0x0022
#define WMS_DELETE              0x0024
#define WMS_LIST                0x0031
#define WMS_SET_ROUTES          0x0032
#define WMS_SEND_ACK            0x0037

#define WMS_ON_SIM              0
#define WMS_IN_MODEM            1
#define WMS_NOWHERE             0xff
#define WMS_FORMAT_3GPP         6               /* GSM and WCDMA, point to point */
#define WMS_MODE_3GPP           1
#define WMS_TAGS                2               /* 0: one that came and was read, 1: not read; the others are ours that went */
#define WMS_CLASSES             5               /* 0 to 3, and 4: none */
#define WMS_STORE_AND_NOTIFY    1
#define WMS_TRANSFER_ONLY       2

#define WMS_KEPT                16              /* messages here, read and not yet taken */
#define WMS_ASKED               8               /* requests whose answer is somebody's */
#define WMS_ANSWERS             8
#define WMS_AGAIN_US            10000000ull     /* what the modem refused is asked again: it may not have read the SIM yet */

static LCK_GRP_DECLARE(wms_lock_group, "darwin-wms");
static LCK_MTX_DECLARE(wms_lock, &wms_lock_group);

/* the messages here; sequence 0: a free place */
static struct {
	struct darwin_sms_message message;
	uint8_t storage;
	uint32_t index;                         /* where the modem has it; not for WMS_NOWHERE */
} kept[WMS_KEPT];
static uint32_t kept_sequence;

/* the requests under way that are for something: a message read, one sent */
static struct {
	uint16_t transaction, id;               /* 0: free */
	uint8_t storage;
	uint32_t index;                         /* ... or the program's token */
} asked[WMS_ASKED];

static struct darwin_sms_answer answers[WMS_ANSWERS];
static uint32_t answers_sequence;

static bool told_of, routed;                    /* the modem agreed to each */
static uint16_t listing[WMS_TAGS];              /* the last request for the messages of each tag */
static uint8_t listed;                          /* ... a bit for each that was answered */
#define WMS_ALL_LISTED          ((1u << WMS_TAGS) - 1)
static bool more;                               /* it has some that found no room here */
static uint8_t route;                           /* store, or (it refused that) transfer */
static uint64_t asked_at;

static void wms_answered(struct darwin_qmi_client *client, const struct qmi_message *m);
static void wms_arrived(struct darwin_qmi_client *client);
static void wms_left(struct darwin_qmi_client *client);
static struct darwin_qmi_client wms = { .name = "wms", .service = WMS_SERVICE, .answered = wms_answered, .arrived = wms_arrived,
	                                .left = wms_left };

/* ---- requests; the lock is held ------------------------------------------------------------------------------- */

/* A place for a request's answer, taken before it is sent, as the answer may be here first. NULL: too many are under way. */
static __typeof__(&asked[0])
wms_expect(uint16_t transaction, uint16_t id, uint8_t storage, uint32_t index)
{
	for (unsigned i = 0; i < WMS_ASKED; i++) {
		if (asked[i].transaction == 0) {
			asked[i].transaction = transaction;
			asked[i].id = id;
			asked[i].storage = storage;
			asked[i].index = index;
			return &asked[i];
		}
	}
	return NULL;
}

static bool
wms_free_place(void)
{
	unsigned taken = 0, coming = 0;

	for (unsigned i = 0; i < WMS_KEPT; i++) {
		taken += kept[i].message.sequence != 0;
	}
	for (unsigned i = 0; i < WMS_ASKED; i++) {
		coming += asked[i].transaction != 0 && asked[i].id == WMS_RAW_READ;
	}
	return taken + coming < WMS_KEPT;
}

/* The message the modem has there, asked for, unless it is here or on its way. */
static void
wms_read(uint8_t storage, uint32_t index)
{
	uint8_t packet[32];
	struct qmi_writer w;
	uint16_t transaction;
	__typeof__(&asked[0]) place;

	for (unsigned i = 0; i < WMS_KEPT; i++) {
		if (kept[i].message.sequence != 0 && kept[i].storage == storage && kept[i].index == index) {
			return;
		}
	}
	for (unsigned i = 0; i < WMS_ASKED; i++) {
		if (asked[i].transaction != 0 && asked[i].id == WMS_RAW_READ && asked[i].storage == storage && asked[i].index == index) {
			return;
		}
	}
	transaction = darwin_qmi_request(&wms, &w, packet, sizeof(packet), WMS_RAW_READ);
	place = wms_free_place() ? wms_expect(transaction, WMS_RAW_READ, storage, index) : NULL;
	if (place == NULL) {
		more = true;
		return;
	}
	qmi_write_open(&w, 0x01);
	qmi_write_number(&w, storage, 1);
	qmi_write_number(&w, index, 4);
	qmi_write_close(&w);
	qmi_write_tlv(&w, 0x10, WMS_MODE_3GPP, 1);
	if (darwin_qmi_send(&wms, &w) != 0) {
		place->transaction = 0;
		more = true;
	}
}

/* The messages the modem has, a request for each tag: without one the POCO X5 Pro's says that an argument is missing (error 17). */
static void
wms_ask_list(void)
{
	uint8_t packet[32];
	struct qmi_writer w;

	more = false;
	for (uint8_t tag = 0; tag < WMS_TAGS; tag++) {
		listing[tag] = darwin_qmi_request(&wms, &w, packet, sizeof(packet), WMS_LIST);
		qmi_write_tlv(&w, 0x01, WMS_IN_MODEM, 1);
		qmi_write_tlv(&w, 0x11, tag, 1);
		qmi_write_tlv(&w, 0x12, WMS_MODE_3GPP, 1);
		more |= darwin_qmi_send(&wms, &w) != 0;
	}
}

/* What the modem has not agreed to yet, asked for. */
static void
wms_set_up(void)
{
	uint8_t packet[64];
	struct qmi_writer w;

	asked_at = now_us();
	if (!told_of) {
		(void)darwin_qmi_request(&wms, &w, packet, sizeof(packet), WMS_EVENT_REPORT);
		qmi_write_tlv(&w, 0x10, 1, 1);
		(void)darwin_qmi_send(&wms, &w);
	}
	if (!routed) {
		(void)darwin_qmi_request(&wms, &w, packet, sizeof(packet), WMS_SET_ROUTES);
		qmi_write_open(&w, 0x01);
		qmi_write_number(&w, WMS_CLASSES, 2);
		for (uint8_t class = 0; class < WMS_CLASSES; class++) {
			qmi_write_number(&w, 0, 1);             /* point to point */
			qmi_write_number(&w, class, 1);
			qmi_write_number(&w, class == 2 ? WMS_ON_SIM : route == WMS_TRANSFER_ONLY ? WMS_NOWHERE : WMS_IN_MODEM, 1);
			qmi_write_number(&w, class == 2 ? WMS_STORE_AND_NOTIFY : route, 1);
		}
		qmi_write_close(&w);
		(void)darwin_qmi_send(&wms, &w);
	}
	if (listed != WMS_ALL_LISTED) {
		wms_ask_list();
	}
}

/* A message handed over: whether it arrived, which the network wants to know. */
static void
wms_acknowledge(uint32_t transaction, bool arrived)
{
	uint8_t packet[32];
	struct qmi_writer w;

	(void)darwin_qmi_request(&wms, &w, packet, sizeof(packet), WMS_SEND_ACK);
	qmi_write_open(&w, 0x01);
	qmi_write_number(&w, transaction, 4);
	qmi_write_number(&w, WMS_MODE_3GPP, 1);
	qmi_write_number(&w, arrived, 1);
	qmi_write_close(&w);
	if (!arrived) {
		qmi_write_tlv(&w, 0x11, 0xd3 << 8 | 22, 2);     /* memory capacity exceeded; the SMS store is full: it is sent again */
	}
	(void)darwin_qmi_send(&wms, &w);
}

/* ---- what comes, from the link's thread; the lock is held ------------------------------------------------------ */

/* A message with a place found for it. False: there is none, or it is longer than any is. */
static bool
wms_keep(uint8_t storage, uint32_t index, const uint8_t *tpdu, size_t length)
{
	if (length == 0 || length > DARWIN_SMS_TPDU_MAX) {
		darwin_mpss_say("mpss: wms: a message of %u bytes is left\n", (unsigned)length);
		return false;
	}
	for (unsigned i = 0; i < WMS_KEPT; i++) {
		if (kept[i].message.sequence == 0) {
			kept[i].storage = storage;
			kept[i].index = index;
			kept[i].message.length = (uint32_t)length;
			memcpy(kept[i].message.tpdu, tpdu, length);
			kept[i].message.sequence = ++kept_sequence;
			darwin_mpss_tell("mpss: wms: MESSAGE %u HAS COME (%u bytes)\n", kept_sequence, (unsigned)length);
			return true;
		}
	}
	return false;
}

/* The bytes of a value of a format (one byte), a length (two) and as many bytes, FROM on; NULL: it is not whole, or another format. */
static const uint8_t *
wms_raw(const uint8_t *from, size_t size, size_t *length)
{
	if (size < 3 || from[0] != WMS_FORMAT_3GPP) {
		return NULL;
	}
	*length = (size_t)qmi_number(from + 1, 2);
	return *length <= size - 3 ? from + 3 : NULL;
}

/* A message that was read: a tag, then as above, the message centre's address (its length first) before the TPDU. */
static void
wms_have_read(const struct qmi_message *m, uint8_t storage, uint32_t index)
{
	uint32_t result, error;
	uint16_t size;
	size_t length = 0;
	const uint8_t *value, *raw = NULL;

	if (!darwin_qmi_succeeded(m, &result, &error)) {
		darwin_mpss_say("mpss: wms: a message is NOT READ (error %u)\n", error);
		return;
	}
	value = qmi_message_tlv(m, 0x01, &size);
	if (value != NULL && size > 1) {
		raw = wms_raw(value + 1, size - 1u, &length);
	}
	if (raw == NULL || length == 0 || 1u + raw[0] >= length) {
		darwin_mpss_say("mpss: wms: a message that is none of 3GPP's, or not whole, is left\n");
		return;
	}
	if (!wms_keep(storage, index, raw + 1 + raw[0], length - 1 - raw[0])) {
		more = true;
	}
}

static void
wms_have_list(const struct qmi_message *m)
{
	uint32_t result, error, count;
	uint16_t size;
	const uint8_t *value;

	if (!darwin_qmi_succeeded(m, &result, &error)) {
		return;
	}
	for (unsigned tag = 0; tag < WMS_TAGS; tag++) {
		listed |= listing[tag] == m->transaction ? 1u << tag : 0;
	}
	value = qmi_message_tlv(m, 0x01, &size);
	if (value == NULL || size < 4) {
		return;
	}
	count = (uint32_t)qmi_number(value, 4);
	for (uint32_t i = 0; i < count && 4 + (size_t)(i + 1) * 5 <= size; i++) {
		const uint8_t *const one = value + 4 + (size_t)i * 5;

		if (one[4] < WMS_TAGS) {            /* one that came, read or not; the others are ours that went */
			wms_read(WMS_IN_MODEM, (uint32_t)qmi_number(one, 4));
		}
	}
}

static void
wms_have_sent(const struct qmi_message *m, uint32_t token)
{
	struct darwin_sms_answer *const a = &answers[answers_sequence % WMS_ANSWERS];
	uint32_t result = 0, error = ~0u;
	uint64_t cause = 0;

	*a = (struct darwin_sms_answer){ .token = token };
	if (m != NULL) {
		a->sent = darwin_qmi_succeeded(m, &result, &error);
		(void)qmi_message_number(m, 0x12, 3, &cause);
	}
	a->error = error;
	a->rp_cause = (uint32_t)(cause & 0xffff);
	a->tp_cause = (uint32_t)(cause >> 16);
	a->sequence = ++answers_sequence;
	darwin_mpss_tell("mpss: wms: a message %s (error %u, cause %u and %u)\n", a->sent ? "IS SENT" : "is NOT SENT", a->error, a->rp_cause,
	    a->tp_cause);
}

static void
wms_event(const struct qmi_message *m)
{
	uint16_t size;
	size_t length;
	const uint8_t *value = qmi_message_tlv(m, 0x10, &size), *raw;

	if (value != NULL && size >= 5) {
		wms_read(value[0], (uint32_t)qmi_number(value + 1, 4));
	}
	value = qmi_message_tlv(m, 0x11, &size);
	if (value != NULL && size >= 5 && (raw = wms_raw(value + 5, size - 5u, &length)) != NULL) {
		const bool here = wms_keep(WMS_NOWHERE, 0, raw, length);

		if (value[0] == 0) {
			wms_acknowledge((uint32_t)qmi_number(value + 1, 4), here);
		}
	}
}

static void
wms_answered(__unused struct darwin_qmi_client *client, const struct qmi_message *m)
{
	uint32_t result, error;

	lck_mtx_lock(&wms_lock);
	if (m->kind == QMI_INDICATION) {
		if (m->id == WMS_EVENT_REPORT) {
			wms_event(m);
		}
		lck_mtx_unlock(&wms_lock);
		return;
	}
	for (unsigned i = 0; i < WMS_ASKED; i++) {
		if (asked[i].transaction != 0 && asked[i].transaction == m->transaction && asked[i].id == m->id) {
			asked[i].transaction = 0;
			if (m->id == WMS_RAW_READ) {
				wms_have_read(m, asked[i].storage, asked[i].index);
			} else {
				wms_have_sent(m, asked[i].index);
			}
			lck_mtx_unlock(&wms_lock);
			return;
		}
	}
	(void)darwin_qmi_succeeded(m, &result, &error);
	darwin_mpss_say("mpss: wms: < message %#x: result %u, error %u\n", m->id, result, error);
	if (m->id == WMS_EVENT_REPORT) {
		told_of = result == QMI_RESULT_SUCCESS;
	} else if (m->id == WMS_LIST) {
		wms_have_list(m);
	} else if (m->id == WMS_SET_ROUTES) {
		routed = result == QMI_RESULT_SUCCESS;
		if (routed) {
			darwin_mpss_tell("mpss: wms: text messages are %s\n", route == WMS_STORE_AND_NOTIFY ? "kept by the modem until they are read" :
			    "handed over as they come");
		} else {
			/* the other way next time: some modems do not keep messages, others are only not ready */
			route = route == WMS_STORE_AND_NOTIFY ? WMS_TRANSFER_ONLY : WMS_STORE_AND_NOTIFY;
		}
	}
	lck_mtx_unlock(&wms_lock);
}

/* Nothing the last service was asked is answered, and nothing it agreed to holds. */
static void
wms_forget(void)
{
	for (unsigned i = 0; i < WMS_ASKED; i++) {
		if (asked[i].transaction != 0) {
			asked[i].transaction = 0;
			if (asked[i].id == WMS_RAW_SEND) {
				wms_have_sent(NULL, asked[i].index);
			}
		}
	}
	told_of = routed = more = false;
	listed = 0;
	route = WMS_STORE_AND_NOTIFY;
}

static void
wms_arrived(__unused struct darwin_qmi_client *client)
{
	lck_mtx_lock(&wms_lock);
	wms_forget();
	wms_set_up();
	lck_mtx_unlock(&wms_lock);
}

static void
wms_left(__unused struct darwin_qmi_client *client)
{
	lck_mtx_lock(&wms_lock);
	wms_forget();
	lck_mtx_unlock(&wms_lock);
}

/* ---- for the programs ------------------------------------------------------------------------------------------- */

SYSCTL_DECL(_kern_darwin);

/* The number a program writes with its question. */
static int
wms_question(struct sysctl_req *req, uint32_t *number)
{
	if (!darwin_phone_allowed()) {
		return EPERM;
	}
	if (req->newptr == USER_ADDR_NULL || req->newlen != sizeof(*number)) {
		return EINVAL;
	}
	return SYSCTL_IN(req, number, sizeof(*number));
}

static int
sms_in_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	struct darwin_sms_message next = { 0 };
	uint32_t after;
	const int error = wms_question(req, &after);

	if (error != 0) {
		return error;
	}
	lck_mtx_lock(&wms_lock);
	for (unsigned i = 0; i < WMS_KEPT; i++) {
		const uint32_t sequence = kept[i].message.sequence;

		if (sequence > after && (next.sequence == 0 || sequence < next.sequence)) {
			next = kept[i].message;
		}
	}
	lck_mtx_unlock(&wms_lock);
	return next.sequence != 0 ? SYSCTL_OUT(req, &next, sizeof(next)) : 0;
}
SYSCTL_PROC(_kern_darwin, OID_AUTO, sms_in, CTLTYPE_OPAQUE | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED, NULL, 0, sms_in_sysctl, "S",
    "a text message that has come: the one after the sequence written");

static int
sms_done_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	uint32_t sequence;
	int error = wms_question(req, &sequence);

	if (error != 0) {
		return error;
	}
	error = ENOENT;
	lck_mtx_lock(&wms_lock);
	for (unsigned i = 0; i < WMS_KEPT && sequence != 0; i++) {
		if (kept[i].message.sequence != sequence) {
			continue;
		}
		if (kept[i].storage == WMS_IN_MODEM) {
			uint8_t packet[32];
			struct qmi_writer w;

			(void)darwin_qmi_request(&wms, &w, packet, sizeof(packet), WMS_DELETE);
			qmi_write_tlv(&w, 0x01, WMS_IN_MODEM, 1);
			qmi_write_tlv(&w, 0x10, kept[i].index, 4);
			qmi_write_tlv(&w, 0x12, WMS_MODE_3GPP, 1);
			(void)darwin_qmi_send(&wms, &w);
		}
		bzero(&kept[i], sizeof(kept[i]));
		if (more) {
			wms_ask_list();
		}
		error = 0;
	}
	lck_mtx_unlock(&wms_lock);
	return error;
}
SYSCTL_PROC(_kern_darwin, OID_AUTO, sms_done, CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_ANYBODY | CTLFLAG_LOCKED, NULL, 0, sms_done_sysctl, "S",
    "the sequence of a text message that is kept now: the modem forgets it");

static int
sms_send_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	struct darwin_sms_request request;
	uint8_t packet[DARWIN_SMS_TPDU_MAX + 32];
	struct qmi_writer w;
	uint16_t transaction;
	__typeof__(&asked[0]) place;
	int error;

	if (!darwin_phone_allowed()) {
		return EPERM;
	}
	if (req->newptr == USER_ADDR_NULL || req->newlen != sizeof(request)) {
		return EINVAL;
	}
	if ((error = SYSCTL_IN(req, &request, sizeof(request))) != 0) {
		return error;
	}
	if (request.length == 0 || request.length > DARWIN_SMS_TPDU_MAX) {
		return EINVAL;
	}
	lck_mtx_lock(&wms_lock);
	transaction = darwin_qmi_request(&wms, &w, packet, sizeof(packet), WMS_RAW_SEND);
	place = wms_expect(transaction, WMS_RAW_SEND, 0, request.token);
	if (place == NULL) {
		lck_mtx_unlock(&wms_lock);
		return EBUSY;
	}
	qmi_write_open(&w, 0x01);
	qmi_write_number(&w, WMS_FORMAT_3GPP, 1);
	qmi_write_number(&w, request.length + 1, 2);
	qmi_write_number(&w, 0, 1);             /* the SIM's own message centre */
	qmi_write_bytes(&w, request.tpdu, request.length);
	qmi_write_close(&w);
	error = darwin_qmi_send(&wms, &w);
	if (error != 0) {
		place->transaction = 0;
	}
	lck_mtx_unlock(&wms_lock);
	return error;
}
SYSCTL_PROC(_kern_darwin, OID_AUTO, sms_send, CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_ANYBODY | CTLFLAG_LOCKED, NULL, 0, sms_send_sysctl, "S",
    "a text message to send");

static int
sms_sent_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	struct darwin_sms_answer next = { 0 };
	uint32_t after;
	const int error = wms_question(req, &after);

	if (error != 0) {
		return error;
	}
	lck_mtx_lock(&wms_lock);
	for (unsigned i = 0; i < WMS_ANSWERS; i++) {
		if (answers[i].sequence > after && (next.sequence == 0 || answers[i].sequence < next.sequence)) {
			next = answers[i];
		}
	}
	lck_mtx_unlock(&wms_lock);
	return next.sequence != 0 ? SYSCTL_OUT(req, &next, sizeof(next)) : 0;
}
SYSCTL_PROC(_kern_darwin, OID_AUTO, sms_sent, CTLTYPE_OPAQUE | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED, NULL, 0, sms_sent_sysctl, "S",
    "how a text message went: the answer after the sequence written");

/* ---- for the rest of the modem's driver ------------------------------------------------------------------------ */

void
darwin_wms_advance(void)
{
	lck_mtx_lock(&wms_lock);
	if (wms.there && now_us() - asked_at > WMS_AGAIN_US) {
		if (!told_of || !routed || listed != WMS_ALL_LISTED) {
			wms_set_up();
		} else if (more && wms_free_place()) {
			asked_at = now_us();
			wms_ask_list();
		}
	}
	lck_mtx_unlock(&wms_lock);
}

bool
darwin_wms_start(struct darwin_qrtr_router *router)
{
	return darwin_qmi_open(&wms, &router->ops) == 0;
}

void
darwin_wms_stop(void)
{
	darwin_qmi_close(&wms);
	lck_mtx_lock(&wms_lock);
	wms_forget();
	lck_mtx_unlock(&wms_lock);
}
