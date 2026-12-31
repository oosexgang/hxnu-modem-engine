/*
 * Small QMI NAS parser. Wire IDs and TLVs follow libqmi's qmi-service-nas.json:
 * Serving System (0x24), Get Signal Info (0x4f), Signal Info indication (0x51).
 * It only consumes reports. It never changes modem registration or radio power.
 */
#include <sys/board/nas.h>
#include <sys/systm.h>
#include <sys/board/qrtr.h>
#include "text.h"

static uint16_t
le16(const uint8_t *p)
{
	return (uint16_t)(p[0] | p[1] << 8);
}

static uint8_t
bars_for(int16_t dbm)
{
	if (dbm < -120) return 1;
	if (dbm < -110) return 2;
	if (dbm < -100) return 3;
	return 4;
}

int
darwin_nas_apply(struct darwin_nas_state *state, const void *frame, size_t length)
{
	const uint8_t *data = frame;
	struct darwin_nas_state next;
	uint16_t message, payload_size;
	size_t at;
	bool serving = false, signal = false, success = false, result_seen = false;
	int16_t level = 0;
	uint8_t radio = 0;

	if (state == NULL || data == NULL || length < 7) return -1;
	if (data[0] != 2 && data[0] != 4) return 0;
	message = le16(data + 3);
	if (message != 0x24 && message != 0x4f && message != 0x51) return 0;
	if ((message == 0x4f && data[0] != 2) || (message == 0x51 && data[0] != 4)) return 0;
	payload_size = le16(data + 5);
	if ((size_t)payload_size != length - 7) return -1;
	next = *state;
	for (at = 7; at < length;) {
		uint8_t type;
		uint16_t size;
		const uint8_t *value;
		if (length - at < 3) return -1;
		type = data[at];
		size = le16(data + at + 1);
		at += 3;
		if (size > length - at) return -1;
		value = data + at;
		at += size;
		if (type == 2 && data[0] == 2) {
			if (size != 4) return -1;
			result_seen = true;
			success = le16(value) == 0;
		} else if (message == 0x24 && type == 1) {
			if (size < 5 || size < (size_t)5 + value[4]) return -1;
			next.calls = value[1];
			next.packets = value[2];
			next.serving_radio = value[4] != 0 ? value[5] : 0;
			/*
			 * The modem answers the serving system and the signal strength in separate messages, and
			 * on this phone the two alternate ("registered, no reading" / "not registered, -86 dBm",
			 * cycles 39 to 41). The last reading is kept across a "not registered" sample, so that
			 * the bars come back with the registration instead of waiting for the next reading:
			 * bars only while registered, from the last reading there is.
			 */
			next.registered = value[0] == 1;
			next.bars = next.registered && next.has_signal ? bars_for(next.dbm) : 0;
			serving = true;
		} else if (message == 0x24 && type == 0x12 && size >= 5 && size >= (size_t)5 + value[4]) {
			/*
			 * the current PLMN: MCC, MNC (16 bits each), the description's length and bytes. The name is the
			 * network's, and goes to the log and to a sysctl: up to a zero, and every byte that is not printable
			 * ASCII a '?' (an escape would act on the console that shows it)
			 */
			next.mcc = le16(value);
			next.mnc = le16(value + 2);
			darwin_printable(next.operator_name, sizeof(next.operator_name), value + 5, value[4]);
		} else if (message != 0x24 && type >= 0x12 && type <= 0x17) {
			/*
			 * a radio's signal: the one it is registered on counts, else the newest kind there is. A reading that is none (a radio
			 * that is off says -32768 or 0) does not hide another's.
			 */
			const uint8_t kind = type == 0x17 && size >= 4 ? 12 : type == 0x14 && size >= 6 ? 8 : type == 0x13 && size >= 3 ? 5 :
			    type == 0x12 && size >= 1 ? 4 : 0;
			const int16_t one = kind == 12 ? (int16_t)le16(value) : kind == 8 ? (int16_t)le16(value + 2) : kind != 0 ? (int8_t)value[0] : 0;

			if (one >= -150 && one <= -30 && (radio == 0 || kind == next.serving_radio || (radio != next.serving_radio && kind > radio))) {
				level = one; radio = kind; signal = true;
			}
		}
	}
	if (data[0] == 2 && (!result_seen || !success)) return 0;
	if (signal) {
		next.has_signal = true;
		next.dbm = level;
		next.radio_interface = radio;
		next.bars = next.registered ? bars_for(level) : 0;
	}
	if (!serving && !signal) return 0;
	if (next.registered == state->registered && next.has_signal == state->has_signal && next.mcc == state->mcc && next.mnc == state->mnc &&
	    next.calls == state->calls && next.packets == state->packets && next.serving_radio == state->serving_radio &&
	    strcmp(next.operator_name, state->operator_name) == 0 &&
	    next.radio_interface == state->radio_interface && next.dbm == state->dbm && next.bars == state->bars) return 0;
	*state = next;
	return 1;
}

static void
nas_receive(void *context, uint32_t node, uint32_t port, const void *data, size_t length)
{
	struct darwin_nas_client *client = context;

	if (!client->connected || node != client->peer_node || port != client->peer_port) return;
	client->answers++;
	if (darwin_nas_apply(&client->state, data, length) == 1 && client->changed != NULL)
		client->changed(client->context, &client->state);
}

static void
nas_server(void *context, bool arrived, uint32_t service, uint32_t revision, uint32_t instance,
    uint32_t node, uint32_t port)
{
	struct darwin_nas_client *client = context;
	(void)revision;
	(void)instance;
	if (service != 3) return; /* QMI NAS */
	if (arrived && !client->connected) {
		client->connected = true;
		client->peer_node = node;
		client->peer_port = port;
		if (client->port != NULL) (void)darwin_nas_client_poll(client);
	} else if (!arrived && client->connected && node == client->peer_node && port == client->peer_port) {
		client->connected = false;
		client->state = (struct darwin_nas_state){0};
		if (client->changed != NULL) client->changed(client->context, &client->state);
	}
}

int
darwin_nas_client_open(struct darwin_nas_client *client, const struct darwin_qrtr_ops *transport,
    void (*changed)(void *, const struct darwin_nas_state *), void *context)
{
	int error;
	if (client == NULL || transport == NULL || transport->open == NULL || transport->lookup == NULL ||
	    transport->send == NULL || transport->close == NULL) return -1;
	*client = (struct darwin_nas_client){0};
	client->transport = transport;
	client->changed = changed;
	client->context = context;
	client->port = transport->open(transport, nas_receive, nas_server, client);
	if (client->port == NULL) return -1;
	error = transport->lookup(client->port, 3, 0, 0);
	if (error != 0) {
		darwin_nas_client_close(client);
		return error;
	}
	return 0;
}

int
darwin_nas_client_poll(struct darwin_nas_client *client)
{
	uint8_t request[7] = {0};
	const uint16_t messages[2] = {0x24, 0x4f};
	int error;
	if (client == NULL || client->port == NULL || !client->connected) return -1;
	for (unsigned i = 0; i < 2; i++) {
		client->transaction++;
		if (client->transaction == 0) client->transaction++;
		request[1] = (uint8_t)client->transaction;
		request[2] = (uint8_t)(client->transaction >> 8);
		request[3] = (uint8_t)messages[i];
		request[4] = (uint8_t)(messages[i] >> 8);
		error = client->transport->send(client->port, client->peer_node, client->peer_port, request, sizeof(request));
		if (error != 0) return error;
	}
	return 0;
}

void
darwin_nas_client_close(struct darwin_nas_client *client)
{
	if (client != NULL && client->port != NULL) {
		client->transport->close(client->port);
		client->port = NULL;
		client->connected = false;
	}
}
