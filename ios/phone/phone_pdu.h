/*
 * A text message as the network has it, a TPDU of 3GPP TS 23.040, read and written: SMS-DELIVER, one that comes, and SMS-SUBMIT, one to
 * send. Text is UTF-16, as NSString has it; the alphabets are those of TS 23.038 (the default one and its extension, seven bits a
 * character, and UCS-2, which phones have long read as UTF-16). A message longer than one TPDU goes in parts, each with the same number.
 *
 * Plain C with no system behind it, so that tests/phone_pdu_test.c runs it on the host. Nothing that is read is believed.
 */
#ifndef PHONE_PDU_H
#define PHONE_PDU_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define PHONE_TEXT_MAX          160             /* characters in one TPDU, the extension's counted as one */
#define PHONE_SENDER_MAX        24
#define PHONE_TPDU_MAX          176

struct phone_sms {
	uint16_t sender[PHONE_SENDER_MAX];      /* a number, "+" before an international one, or a name */
	unsigned sender_length;
	uint16_t text[PHONE_TEXT_MAX];
	unsigned text_length;
	bool binary;                            /* data for a program, not text: there is no text here */
	uint8_t protocol;                       /* the protocol identifier (0x40: a silent one, which is thrown away) */
	/* a part of a longer one: its number, how many there are (1: whole), and which this is, from 1 */
	uint16_t reference;
	uint8_t parts, part;
	/* when the message centre had it, its local time, and that time's quarters of an hour ahead of UTC */
	int year, month, day, hour, minute, second, quarters;
};

/* the default alphabet, 0x1b apart: the escape to the extension */
static const uint16_t phone_alphabet[128] = {
	'@', 0xa3, '$', 0xa5, 0xe8, 0xe9, 0xf9, 0xec, 0xf2, 0xc7, '\n', 0xd8, 0xf8, '\r', 0xc5, 0xe5,
	0x394, '_', 0x3a6, 0x393, 0x39b, 0x3a9, 0x3a0, 0x3a8, 0x3a3, 0x398, 0x39e, 0xffff, 0xc6, 0xe6, 0xdf, 0xc9,
	' ', '!', '"', '#', 0xa4, '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/',
	'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':', ';', '<', '=', '>', '?',
	0xa1, 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O',
	'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 0xc4, 0xd6, 0xd1, 0xdc, 0xa7,
	0xbf, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
	'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 0xe4, 0xf6, 0xf1, 0xfc, 0xe0,
};
static const struct { uint8_t septet; uint16_t character; } phone_extension[] = {
	{ 0x0a, '\f' }, { 0x14, '^' }, { 0x28, '{' }, { 0x29, '}' }, { 0x2f, '\\' }, { 0x3c, '[' }, { 0x3d, '~' }, { 0x3e, ']' }, { 0x40, '|' },
	{ 0x65, 0x20ac },
};

/* ---- seven bits a character ------------------------------------------------------------------------------------ */

static inline uint8_t
phone_septet(const uint8_t *from, size_t size, unsigned n)
{
	const size_t bit = (size_t)n * 7, at = bit / 8;
	const unsigned low = at < size ? from[at] : 0, high = at + 1 < size ? from[at + 1] : 0;

	return (uint8_t)((low | high << 8) >> bit % 8 & 0x7f);
}

static inline void
phone_put_septet(uint8_t *to, unsigned n, uint8_t septet)
{
	const size_t bit = (size_t)n * 7;

	to[bit / 8] |= (uint8_t)(septet << bit % 8);
	if (bit % 8 > 1) {
		to[bit / 8 + 1] |= (uint8_t)(septet >> (8 - bit % 8));
	}
}

/* The characters of the septets FIRST to COUNT, into ROOM units at most: how many. */
static inline unsigned
phone_read_septets(const uint8_t *from, size_t size, unsigned first, unsigned count, uint16_t *to, unsigned room)
{
	unsigned n = 0;

	for (unsigned i = first; i < count && n < room; i++) {
		uint8_t septet = phone_septet(from, size, i);
		uint16_t character = phone_alphabet[septet];

		if (septet == 0x1b) {
			if (++i == count) {
				break;
			}
			septet = phone_septet(from, size, i);
			character = phone_alphabet[septet];     /* (one the extension does not have is shown as the default's) */
			for (size_t e = 0; e < sizeof(phone_extension) / sizeof(phone_extension[0]); e++) {
				if (phone_extension[e].septet == septet) {
					character = phone_extension[e].character;
				}
			}
			if (character == 0xffff) {
				character = ' ';
			}
		}
		to[n++] = character;
	}
	return n;
}

/* The septets of CHARACTER, into TO: 1, 2 with the escape, or 0: the alphabet does not have it. */
static inline unsigned
phone_septets_of(uint16_t character, uint8_t to[2])
{
	for (unsigned s = 0; s < 128; s++) {
		if (phone_alphabet[s] == character && s != 0x1b) {
			to[0] = (uint8_t)s;
			return 1;
		}
	}
	for (size_t e = 0; e < sizeof(phone_extension) / sizeof(phone_extension[0]); e++) {
		if (phone_extension[e].character == character) {
			to[0] = 0x1b;
			to[1] = phone_extension[e].septet;
			return 2;
		}
	}
	return 0;
}

/* ---- one that comes -------------------------------------------------------------------------------------------- */

static inline int
phone_swapped(uint8_t byte)
{
	return (byte & 0xf) * 10 + (byte >> 4);
}

/* The parts' number from a user data's header: false, and SMS as it was, when it has none. */
static inline void
phone_read_header(const uint8_t *header, size_t size, struct phone_sms *sms)
{
	for (size_t at = 0; at + 2 <= size;) {
		const uint8_t kind = header[at], length = header[at + 1];
		const uint8_t *const value = header + at + 2;

		at += 2u + length;
		if (at > size) {
			return;
		}
		if ((kind == 0x00 && length == 3) || (kind == 0x08 && length == 4)) {
			const uint8_t *const of = value + length - 2;

			if (of[0] != 0 && of[1] != 0 && of[1] <= of[0]) {
				sms->reference = kind == 0 ? value[0] : (uint16_t)(value[0] << 8 | value[1]);
				sms->parts = of[0];
				sms->part = of[1];
			}
		} else if (kind == 0x04 || kind == 0x05) {
			sms->binary = true;             /* for a port, which is a program's */
		}
	}
}

/* The SMS-DELIVER in SIZE bytes at TPDU. False: it is another kind, or not whole. */
static inline bool
phone_sms_read(const uint8_t *tpdu, size_t size, struct phone_sms *sms)
{
	size_t at = 2, digits, header = 0, bytes;
	unsigned count;
	uint8_t coding;
	const uint8_t *data;

	memset(sms, 0, sizeof(*sms));
	sms->parts = sms->part = 1;
	if (size < 3 || (tpdu[0] & 3) != 0) {
		return false;
	}
	/* the sender: how many half bytes, what kind of number it is, the half bytes */
	digits = tpdu[1];
	bytes = (digits + 1) / 2;
	if (digits > 20 || size < 3 + bytes + 10) {
		return false;
	}
	if ((tpdu[at] & 0x70) == 0x50) {
		sms->sender_length = phone_read_septets(tpdu + 3, bytes, 0, (unsigned)(digits * 4 / 7), sms->sender, PHONE_SENDER_MAX);
	} else {
		if ((tpdu[at] & 0x70) == 0x10 && digits > 0) {
			sms->sender[sms->sender_length++] = '+';
		}
		for (size_t i = 0; i < digits; i++) {
			const uint8_t digit = tpdu[3 + i / 2] >> (i % 2 * 4) & 0xf;

			if (digit != 0xf) {
				sms->sender[sms->sender_length++] = (uint8_t)"0123456789*#abc"[digit];
			}
		}
	}
	at = 3 + bytes;
	sms->protocol = tpdu[at];
	coding = tpdu[at + 1];
	at += 2;
	sms->year = 2000 + phone_swapped(tpdu[at]);
	sms->month = phone_swapped(tpdu[at + 1]);
	sms->day = phone_swapped(tpdu[at + 2]);
	sms->hour = phone_swapped(tpdu[at + 3]);
	sms->minute = phone_swapped(tpdu[at + 4]);
	sms->second = phone_swapped(tpdu[at + 5]);
	sms->quarters = (tpdu[at + 6] & 7) * 10 + (tpdu[at + 6] >> 4);
	if (tpdu[at + 6] & 8) {
		sms->quarters = -sms->quarters;
	}
	count = tpdu[at + 7];
	data = tpdu + at + 8;
	size -= at + 8;
	if (tpdu[0] & 0x40) {
		if (size < 1 || 1u + data[0] > size) {
			return false;
		}
		header = 1u + data[0];
		phone_read_header(data + 1, header - 1, sms);
	}
	/* the alphabet, of 23.038's groups: 0 the default, 1 bytes, 2 UCS-2 */
	{
		unsigned alphabet = 0;

		if ((coding & 0x80) == 0) {
			alphabet = (coding & 0x20) != 0 ? 3 : coding >> 2 & 3;  /* (compressed: nobody sends that, and it is not read) */
		} else if ((coding & 0xf0) == 0xe0) {
			alphabet = 2;
		} else if ((coding & 0xf4) == 0xf4) {
			alphabet = 1;
		}
		if (alphabet == 0) {
			if (count > 160 || ((size_t)count * 7 + 7) / 8 > size) {
				return false;
			}
			if (!sms->binary) {
				sms->text_length = phone_read_septets(data, size, (unsigned)((header * 8 + 6) / 7), count, sms->text, PHONE_TEXT_MAX);
			}
		} else {
			if (count > size || count < header) {
				return false;
			}
			if (alphabet != 2) {
				sms->binary = true;
			}
			for (size_t i = header; !sms->binary && i + 2 <= count && sms->text_length < PHONE_TEXT_MAX; i += 2) {
				sms->text[sms->text_length++] = (uint16_t)(data[i] << 8 | data[i + 1]);
			}
		}
	}
	return true;
}

/* ---- one to send ----------------------------------------------------------------------------------------------- */

/* A text on its way into parts: phone_split_begin(), then phone_sms_write() until it gives no more. */
struct phone_split {
	const uint16_t *text;
	size_t length, at;
	bool wide;                              /* UCS-2: some character is not in the default alphabet */
	uint8_t reference, parts, part;
};

/* How many units from AT on go into one TPDU, where ROOM septets, or bytes when it is wide, are free. Nothing is cut in two. */
static inline size_t
phone_fits(const struct phone_split *s, size_t at, unsigned room)
{
	const size_t from = at;

	if (s->wide) {
		const size_t left = s->length - at, n = room / 2;

		if (left <= n) {
			return left;
		}
		return (s->text[at + n - 1] & 0xfc00) == 0xd800 ? n - 1 : n;
	}
	for (unsigned used = 0; at < s->length; at++) {
		uint8_t septets[2];

		used += phone_septets_of(s->text[at], septets);
		if (used > room) {
			break;
		}
	}
	return at - from;
}

/* False: it needs more than 255 parts. An empty text is one part. */
static inline bool
phone_split_begin(struct phone_split *s, const uint16_t *text, size_t length, uint8_t reference)
{
	size_t at = 0;
	unsigned parts = 0;

	*s = (struct phone_split){ .text = text, .length = length, .reference = reference };
	for (size_t i = 0; i < length && !s->wide; i++) {
		uint8_t septets[2];

		s->wide = phone_septets_of(text[i], septets) == 0;
	}
	if (phone_fits(s, 0, s->wide ? 140 : 160) == length) {
		s->parts = 1;
		return true;
	}
	for (; at < length; parts++) {
		at += phone_fits(s, at, s->wide ? 134 : 153);
		if (parts == 255) {
			return false;
		}
	}
	s->parts = (uint8_t)parts;
	return true;
}

/* The next part, to NUMBER, as an SMS-SUBMIT into TO: its length; 0: there is no more, or it is no number. */
static inline size_t
phone_sms_write(struct phone_split *s, const char *number, uint8_t to[PHONE_TPDU_MAX])
{
	const bool header = s->parts > 1, international = number[0] == '+';
	const char *const digits = number + international;
	const size_t n = strlen(digits);
	size_t at = 0, units;
	uint8_t *data;

	if (s->part == s->parts || n == 0 || n > 20) {
		return 0;
	}
	memset(to, 0, PHONE_TPDU_MAX);
	to[at++] = (uint8_t)(0x01 | (header ? 0x40 : 0));       /* SMS-SUBMIT; no time after which it is given up */
	to[at++] = 0;                                           /* the modem numbers it */
	to[at++] = (uint8_t)n;
	to[at++] = international ? 0x91 : 0x81;
	for (size_t i = 0; i < n; i++) {
		static const char keys[] = "0123456789*#";
		const char *const key = strchr(keys, digits[i]);

		if (key == NULL) {
			return 0;
		}
		to[at + i / 2] |= (uint8_t)((key - keys) << (i % 2 * 4));
	}
	if (n % 2 != 0) {
		to[at + n / 2] |= 0xf0;
	}
	at += (n + 1) / 2;
	to[at++] = 0;
	to[at++] = s->wide ? 0x08 : 0x00;
	data = to + at + 1;
	if (header) {
		const uint8_t parts[] = { 5, 0, 3, s->reference, s->parts, (uint8_t)(s->part + 1) };

		memcpy(data, parts, sizeof(parts));
	}
	if (s->wide) {
		units = phone_fits(s, s->at, header ? 134 : 140);
		for (size_t i = 0; i < units; i++) {
			data[(header ? 6 : 0) + 2 * i] = (uint8_t)(s->text[s->at + i] >> 8);
			data[(header ? 6 : 0) + 2 * i + 1] = (uint8_t)s->text[s->at + i];
		}
		to[at] = (uint8_t)((header ? 6 : 0) + 2 * units);
		at += 1u + to[at];
	} else {
		unsigned septet = header ? 7 : 0;       /* (the header's six bytes, and a bit to the next septet) */

		units = phone_fits(s, s->at, header ? 153 : 160);
		for (size_t i = 0; i < units; i++) {
			uint8_t septets[2];
			const unsigned k = phone_septets_of(s->text[s->at + i], septets);

			for (unsigned j = 0; j < k; j++) {
				phone_put_septet(data, septet++, septets[j]);
			}
		}
		to[at] = (uint8_t)septet;
		at += 1 + (septet * 7 + 7) / 8;
	}
	s->at += units;
	s->part++;
	return at;
}

/* ---- a number to call or write to ------------------------------------------------------------------------------ */

/* The keys of the number a person or a program wrote ("+380 (44) 123-45-67", "tel:..."), into TO; false: it is none. */
static inline bool
phone_number_keys(const char *from, char *to, size_t size)
{
	size_t n = 0;

	if (strncmp(from, "tel:", 4) == 0) {
		from += 4;
	}
	for (; *from != 0; from++) {
		if ((*from >= '0' && *from <= '9') || *from == '*' || *from == '#' || (*from == '+' && n == 0)) {
			if (n + 1 >= size) {
				return false;
			}
			to[n++] = *from;
		} else if (strchr(" ()-./\t", *from) == NULL && (unsigned char)*from < 0x80) {
			return false;           /* (what is not ASCII is a space of Unicode's, or a mark of direction) */
		}
	}
	to[n] = 0;
	return n > (to[0] == '+');
}

#endif /* PHONE_PDU_H */
