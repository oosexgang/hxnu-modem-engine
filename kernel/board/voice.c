/*
 * Calls: the modem's voice service (QMI VOICE, service 9). A number is dialled, a call answered and ended, a key's tone sent; and which
 * calls there are and how each stands is told by the modem whenever it changes (All Call Status). The programs see them as
 * kern.darwin.calls and command them through kern.darwin.call_ctrl (bsd/sys/board/uapi/phone.h).
 *
 * This is the call, not its sound: that goes between the modem and the audio DSP, whose voice services (MVM, CVS, CVP) nothing here sets up
 * yet. A call is made and taken, and both ends are silent.
 *
 * No number is written to the log. Message layouts: libqmi's data/qmi-service-voice.json.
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

#define VOICE_SERVICE           9
#define VOICE_REGISTER          0x0003          /* what is told of without being asked */
#define VOICE_DIAL              0x0020
#define VOICE_END               0x0021
#define VOICE_ANSWER            0x0022
#define VOICE_TONE_START        0x0029
#define VOICE_TONE_STOP         0x002a
#define VOICE_STATUS            0x002e          /* an indication: every call there is */
#define VOICE_GET_ALL           0x002f          /* ... and asked for */
#define VOICE_CALL_SIZE         7               /* id, state, type, direction, mode, multiparty, line */

static LCK_GRP_DECLARE(voice_lock_group, "darwin-voice");
static LCK_MTX_DECLARE(voice_lock, &voice_lock_group);
static struct darwin_calls calls;
static bool registered;

static void voice_answered(struct darwin_qmi_client *client, const struct qmi_message *m);
static void voice_arrived(struct darwin_qmi_client *client);
static void voice_left(struct darwin_qmi_client *client);
static struct darwin_qmi_client voice = { .name = "voice", .service = VOICE_SERVICE, .answered = voice_answered, .arrived = voice_arrived,
	                                  .left = voice_left };

static const char *
voice_state(uint8_t state)
{
	static const char *const states[] = { "?", "DIALLING", "INCOMING", "CONNECTED", "being connected", "RINGING THERE", "held", "WAITING",
		"being ended", "ended", "being set up", "about to ring" };

	return state < countof(states) ? states[state] : "?";
}

/*
 * The calls there are now, from an array of them and an array of their numbers (id, whether it may be shown, length, digits); an array begins
 * with how many it has. The lock is held.
 */
static void
voice_have_calls(const struct qmi_message *m, uint8_t list, uint8_t numbers)
{
	struct darwin_calls now = calls;
	uint16_t size = 0;
	const uint8_t *value = qmi_message_tlv(m, list, &size);

	now.count = 0;
	bzero(now.call, sizeof(now.call));
	for (unsigned i = 0; value != NULL && size > 0 && i < value[0] && 1 + (i + 1u) * VOICE_CALL_SIZE <= size; i++) {
		const uint8_t *const one = value + 1 + i * VOICE_CALL_SIZE;

		if (one[1] == DARWIN_CALL_ENDED || now.count == DARWIN_CALLS_MAX) {
			continue;
		}
		now.call[now.count++] = (struct darwin_call){ .id = one[0], .state = one[1], .outgoing = one[3] == 1 };
	}
	value = qmi_message_tlv(m, numbers, &size);
	for (size_t i = 0, at = 1; value != NULL && size > 0 && i < value[0] && at + 3 <= size; i++) {
		const uint8_t *const one = value + at;

		at += 3u + one[2];
		if (at > size) {
			break;
		}
		for (unsigned c = 0; c < now.count; c++) {
			if (now.call[c].id != one[0]) {
				continue;
			}
			now.call[c].hidden = one[1] != 0;
			for (unsigned n = 0; n < one[2] && n < DARWIN_CALL_NUMBER_MAX - 1; n++) {
				const char digit = (char)one[3 + n];

				now.call[c].number[n] = digit > ' ' && digit < 0x7f ? digit : '?';
			}
		}
	}
	if (now.count == calls.count && memcmp(now.call, calls.call, sizeof(now.call)) == 0) {
		return;
	}
	now.changes++;
	calls = now;
	if (calls.count == 0) {
		darwin_mpss_tell("mpss: voice: NO CALL\n");
	}
	for (unsigned c = 0; c < calls.count; c++) {
		darwin_mpss_tell("mpss: voice: CALL %u (%s) IS %s\n", calls.call[c].id, calls.call[c].outgoing ? "ours" : "theirs",
		    voice_state(calls.call[c].state));
	}
}

/* From the link's thread. */
static void
voice_answered(__unused struct darwin_qmi_client *client, const struct qmi_message *m)
{
	uint32_t result, error;

	lck_mtx_lock(&voice_lock);
	if (m->kind == QMI_INDICATION) {
		if (m->id == VOICE_STATUS) {
			voice_have_calls(m, 0x01, 0x10);
		}
		lck_mtx_unlock(&voice_lock);
		return;
	}
	(void)darwin_qmi_succeeded(m, &result, &error);
	darwin_mpss_say("mpss: voice: < message %#x: result %u, error %u\n", m->id, result, error);
	if (m->id == VOICE_GET_ALL) {
		voice_have_calls(m, 0x10, 0x11);        /* (refused when there is none: no list either) */
	} else if (m->id == VOICE_REGISTER) {
		registered = result == QMI_RESULT_SUCCESS;
	} else if (result != QMI_RESULT_SUCCESS && m->id != VOICE_TONE_STOP) {
		calls.refused++;
		calls.refused_error = error;
		calls.changes++;
		darwin_mpss_tell("mpss: voice: %s IS REFUSED (error %u)\n", m->id == VOICE_DIAL ? "THE CALL" : m->id == VOICE_ANSWER ? "ANSWERING" :
		    m->id == VOICE_END ? "ENDING" : "A TONE", error);
	}
	lck_mtx_unlock(&voice_lock);
}

static void
voice_register(void)
{
	uint8_t packet[16];
	struct qmi_writer w;

	(void)darwin_qmi_request(&voice, &w, packet, sizeof(packet), VOICE_REGISTER);
	qmi_write_tlv(&w, 0x13, 1, 1);          /* the calls' own events */
	(void)darwin_qmi_send(&voice, &w);
}

static void
voice_arrived(__unused struct darwin_qmi_client *client)
{
	lck_mtx_lock(&voice_lock);
	calls.there = 1;
	calls.changes++;
	registered = false;
	lck_mtx_unlock(&voice_lock);
	voice_register();
	(void)darwin_qmi_ask(&voice, VOICE_GET_ALL);
}

/* A modem that went took its calls with it. */
static void
voice_left(__unused struct darwin_qmi_client *client)
{
	lck_mtx_lock(&voice_lock);
	calls = (struct darwin_calls){ .changes = calls.changes + 1, .refused = calls.refused, .refused_error = calls.refused_error };
	registered = false;
	lck_mtx_unlock(&voice_lock);
}

/* ---- for the programs ------------------------------------------------------------------------------------------- */

/* The number TEXT begins with, 0 to 255, and what follows it; NULL: there is none, or a larger one. */
static const char *
voice_read_id(const char *text, uint8_t *id)
{
	unsigned value = 0, digits = 0;

	for (; *text >= '0' && *text <= '9' && digits < 4; text++, digits++) {
		value = value * 10 + (unsigned)(*text - '0');
	}
	*id = (uint8_t)value;
	return digits > 0 && value <= 255 ? text : NULL;
}

static bool
voice_is_key(char c)
{
	return (c >= '0' && c <= '9') || c == '*' || c == '#';
}

static int
voice_request(uint16_t id, const void *value, size_t size)
{
	uint8_t packet[DARWIN_CALL_NUMBER_MAX + 16];
	struct qmi_writer w;

	(void)darwin_qmi_request(&voice, &w, packet, sizeof(packet), id);
	qmi_write_open(&w, 0x01);
	qmi_write_bytes(&w, value, size);
	qmi_write_close(&w);
	return darwin_qmi_send(&voice, &w);
}

static int
voice_command(const char *command)
{
	uint8_t id;
	const char *rest;

	if (strncmp(command, "dial=", 5) == 0) {
		const char *const number = command + 5;
		const size_t length = strlen(number);

		if (length == 0 || length >= DARWIN_CALL_NUMBER_MAX) {
			return EINVAL;
		}
		for (size_t i = 0; i < length; i++) {
			if (!voice_is_key(number[i]) && !(number[i] == '+' && i == 0 && length > 1)) {
				return EINVAL;
			}
		}
		return voice_request(VOICE_DIAL, number, length);
	}
	if (strncmp(command, "answer=", 7) == 0 && (rest = voice_read_id(command + 7, &id)) != NULL && *rest == 0) {
		return voice_request(VOICE_ANSWER, &id, 1);
	}
	if (strncmp(command, "end=", 4) == 0 && (rest = voice_read_id(command + 4, &id)) != NULL && *rest == 0) {
		return voice_request(VOICE_END, &id, 1);
	}
	if (strncmp(command, "tone=", 5) == 0 && (rest = voice_read_id(command + 5, &id)) != NULL && rest[0] == ',' &&
	    voice_is_key(rest[1]) && rest[2] == 0) {
		const uint8_t tone[] = { id, (uint8_t)rest[1] };
		const int error = voice_request(VOICE_TONE_START, tone, sizeof(tone));

		return error != 0 ? error : voice_request(VOICE_TONE_STOP, &id, 1);
	}
	return EINVAL;
}

SYSCTL_DECL(_kern_darwin);

static int
call_ctrl_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char command[DARWIN_CALL_NUMBER_MAX + 16];
	int error;

	if (!darwin_phone_allowed()) {
		return EPERM;
	}
	if (req->newptr == USER_ADDR_NULL || req->newlen == 0 || req->newlen >= sizeof(command)) {
		return EINVAL;
	}
	bzero(command, sizeof(command));
	if ((error = SYSCTL_IN(req, command, req->newlen)) != 0) {
		return error;
	}
	return voice_command(command);
}
SYSCTL_PROC(_kern_darwin, OID_AUTO, call_ctrl, CTLTYPE_STRING | CTLFLAG_WR | CTLFLAG_ANYBODY | CTLFLAG_LOCKED, NULL, 0, call_ctrl_sysctl, "A",
    "calls: dial=NUMBER, answer=ID, end=ID, tone=ID,DIGIT");

static int
calls_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	struct darwin_calls now;

	if (!darwin_phone_allowed()) {
		return EPERM;
	}
	lck_mtx_lock(&voice_lock);
	now = calls;
	lck_mtx_unlock(&voice_lock);
	return SYSCTL_OUT(req, &now, sizeof(now));
}
SYSCTL_PROC(_kern_darwin, OID_AUTO, calls, CTLTYPE_OPAQUE | CTLFLAG_RD | CTLFLAG_ANYBODY | CTLFLAG_LOCKED, NULL, 0, calls_sysctl, "S",
    "the calls there are");

/* ---- for the rest of the modem's driver ------------------------------------------------------------------------ */

void
darwin_voice_advance(void)
{
	bool wanted, ask;

	lck_mtx_lock(&voice_lock);
	wanted = voice.there && !registered;
	ask = voice.there && calls.count > 0;   /* (an end that was not told of would leave a call here for good) */
	lck_mtx_unlock(&voice_lock);
	if (wanted) {
		voice_register();
	}
	if (ask) {
		(void)darwin_qmi_ask(&voice, VOICE_GET_ALL);
	}
}

bool
darwin_voice_start(struct darwin_qrtr_router *router)
{
	return darwin_qmi_open(&voice, &router->ops) == 0;
}

void
darwin_voice_stop(void)
{
	darwin_qmi_close(&voice);
	voice_left(&voice);
}
