/*
 * libdarwin-phone.dylib: text messages and calls through this phone's modem, for iOS's own applications.
 *
 * On an iPhone they go by CommCenter to Apple's baseband; here the kernel's driver talks to the modem and has both as sysctls
 * (bsd/sys/board/uapi/phone.h). What stands between is replaced in the programs that ask CommCenter:
 *
 *   imagent       Messages' daemon. Its SMS plug-in (SMS.imservice) sends with -[CTMessageCenter send:], fetches a message with
 *                 incomingMessageWithId: once smsMessageReceived:msgID: has told it of one, and says acknowledgeIncomingMessageWithId: when
 *                 it has it. Those are answered here, so that a message is in Messages like any other, and the modem forgets it only then.
 *                 It also watches the calls, as it runs all the time: an alert for one that comes (Answer, Decline) and for one that is on
 *                 (End).
 *   MobileSMS     is told of a SIM, like imagent, while the modem has a network and CommCenter knows none.
 *   MobilePhone, SpringBoard, Contacts, InCallService
 *                 a number that is dialled (-[TUCallCenter dialWithRequest:] and its like) goes to the modem.
 *
 * iOS's own call screen is not used, and a call has no sound yet (bsd/dev/board/modem/voice.c). A method is replaced only if it is there
 * with the types this was written for (24B119's); the console says which was not. Nobody's number or text is written there.
 */
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdarg.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include "board/uapi/phone.h"
#include "phone_pdu.h"

/* what is called of the system's */
struct ct_error { int domain, error; };
@interface CTPhoneNumber : NSObject
+ (instancetype)phoneNumberWithDigits:(NSString *)digits countryCode:(NSString *)code;
- (NSString *)canonicalFormat;
@end
@interface CTMessagePart : NSObject
- (NSData *)data;
- (NSString *)contentType;
@end
@interface CTMessage : NSObject
- (instancetype)initWithDate:(NSDate *)date;
- (CTMessagePart *)addText:(NSString *)text;
- (NSArray *)items;
- (NSArray *)recipients;
- (int)messageType;
- (void)setMessageType:(int)type;
- (unsigned int)messageId;
- (void)setMessageId:(unsigned int)number;
- (CTPhoneNumber *)sender;
- (void)setSender:(CTPhoneNumber *)sender;
- (void)setContext:(id)context;
- (void)setReplyEnabled:(BOOL)enabled;
@end
@interface CTXPCServiceSubscriptionContext : NSObject
- (instancetype)initWithUUID:(NSUUID *)uuid andSlot:(long long)slot;
- (void)setPhoneNumber:(NSString *)number;
- (void)setLabel:(NSString *)label;
- (void)setLabelID:(NSString *)label;
- (void)setIsSimPresent:(BOOL)present;
- (void)setIsSimGood:(BOOL)good;
- (void)setUserDefaultVoice:(NSNumber *)yes;
- (void)setUserDataPreferred:(NSNumber *)yes;
@end
@interface CTXPCServiceSubscriptionInfo : NSObject
- (NSArray *)subscriptions;
- (void)setSubscriptions:(NSArray *)subscriptions;
@end
@interface NSObject (darwin_phone)
- (void)smsMessageReceived:(id)context msgID:(long long)number;
- (void)postSMSMessageSent:(id)context success:(BOOL)success messageID:(long long)number err1:(long long)first err2:(long long)second;
- (void)subscriptionInfoDidChange;
- (id)handle;
- (id)provider;
- (NSString *)value;
- (BOOL)isTelephonyProvider;
- (BOOL)isVideo;
@end

#define SMS_TYPE                1               /* a CTMessage's: 2 is MMS */
#define SMS_READY_S             30              /* so long the plug-in is waited for before a message is shown in an alert */
#define PART_WAIT_S             600             /* ... and the rest of a message in parts, before it is given with a gap */
#define PARTS_HELD              8               /* parts the modem keeps while the rest is waited for: the kernel has room for 16 */
#define ANSWER_WAIT_S           180

static void
say(const char *format, ...)
{
	char line[200];
	va_list list;
	int fd, n = snprintf(line, sizeof(line), "darwin: phone: %s[%d]: ", getprogname(), getpid());

	va_start(list, format);
	n += vsnprintf(line + n, sizeof(line) - (size_t)n - 1, format, list);
	va_end(list);
	n = MIN(n, (int)sizeof(line) - 2);
	line[n++] = '\n';
	fd = open("/dev/console", O_WRONLY | O_NOCTTY);
	if (fd >= 0) {
		write(fd, line, (size_t)n);
		close(fd);
	}
}

/* ---- the kernel ------------------------------------------------------------------------------------------------- */

/* The struct a sysctl gives for the number written: whether it gave one. */
static bool
kernel_next(const char *name, uint32_t after, void *to, size_t size)
{
	size_t got = size;

	return sysctlbyname(name, to, &got, &after, sizeof(after)) == 0 && got == size;
}

static bool
kernel_calls(struct darwin_calls *calls)
{
	size_t got = sizeof(*calls);

	return sysctlbyname("kern.darwin.calls", calls, &got, NULL, 0) == 0 && got == sizeof(*calls) && calls->there;
}

static int
kernel_call(const char *command)
{
	return sysctlbyname("kern.darwin.call_ctrl", NULL, NULL, (void *)(uintptr_t)command, strlen(command)) == 0 ? 0 : errno;
}

static bool
kernel_has_network(void)
{
	int registered = 0;
	size_t size = sizeof(registered);

	return sysctlbyname("kern.darwin.cellular_registered", &registered, &size, NULL, 0) == 0 && registered != 0;
}

/* ---- a method replaced ------------------------------------------------------------------------------------------- */

/* The one there was; NULL: it is not there, or is another one, and stays. TYPES: its encoding without offsets and names of classes. */
static IMP
replace(const char *class_name, const char *selector, const char *types, IMP with)
{
	const Class class = objc_getClass(class_name);
	const Method method = class != Nil ? class_getInstanceMethod(class, sel_registerName(selector)) : NULL;
	char found[64];
	size_t n = 0;
	IMP before;

	if (method == NULL) {
		say("no -[%s %s]", class_name, selector);
		return NULL;
	}
	for (const char *t = method_getTypeEncoding(method); *t != 0 && n + 1 < sizeof(found); t++) {
		if (*t == '"') {
			for (t++; *t != 0 && *t != '"'; t++) {
			}
			if (*t == 0) {
				break;
			}
		} else if (*t < '0' || *t > '9') {
			found[n++] = *t;
		}
	}
	found[n] = 0;
	if (strcmp(found, types) != 0) {
		say("-[%s %s] is %s, not %s: left", class_name, selector, found, types);
		return NULL;
	}
	/* (its class's own even where it is inherited: another subclass keeps what it had) */
	before = method_getImplementation(method);
	class_replaceMethod(class, sel_registerName(selector), with, method_getTypeEncoding(method));
	return before;
}

/* ---- a SIM, where CommCenter knows of none ------------------------------------------------------------------------ */

static CTXPCServiceSubscriptionContext *
our_context(void)
{
	static CTXPCServiceSubscriptionContext *context;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		char number[24] = "";
		size_t size = sizeof(number) - 1;

		/* (the same one in every program, and after each start) */
		context = [[NSClassFromString(@"CTXPCServiceSubscriptionContext") alloc]
		    initWithUUID:[[NSUUID alloc] initWithUUIDString:@"00000000-0000-0000-0000-000000000001"] andSlot:1];
		(void)sysctlbyname("kern.darwin.cellular_number", number, &size, NULL, 0);
		if (number[0] != 0) {
			[context setPhoneNumber:@(number)];
		}
		[context setLabel:@"SIM"];
		[context setLabelID:@"00000000-0000-0000-0000-000000000001"];
		[context setIsSimPresent:YES];
		[context setIsSimGood:YES];
		[context setUserDefaultVoice:@YES];
		[context setUserDataPreferred:@YES];
	});
	return context;
}

static id
with_our_sim(CTXPCServiceSubscriptionInfo *info)
{
	if (info.subscriptions.count > 0 || !kernel_has_network() || our_context() == nil) {
		return info;
	}
	info = [[NSClassFromString(@"CTXPCServiceSubscriptionInfo") alloc] init];
	[info setSubscriptions:@[ our_context() ]];
	return info;
}

static id (*before_info)(id, SEL, NSError *__autoreleasing *);
static id
our_info(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	CTXPCServiceSubscriptionInfo *const info = before_info(self, _cmd, error);
	CTXPCServiceSubscriptionInfo *const ours = with_our_sim(info);

	if (ours != info && error != NULL) {
		*error = nil;
	}
	return ours;
}

static void (*before_info_later)(id, SEL, void (^)(id, NSError *));
static void
our_info_later(id self, SEL _cmd, void (^done)(id, NSError *))
{
	before_info_later(self, _cmd, ^(id info, NSError *error) {
		const id ours = with_our_sim(info);

		if (done != nil) {
			done(ours, ours != info ? nil : error);
		}
	});
}

/* who is told when there is another SIM: our network's coming is that for them */
static NSHashTable *listeners;
static void (*before_set_delegate)(id, SEL, id);
static void
our_set_delegate(id self, SEL _cmd, id delegate)
{
	before_set_delegate(self, _cmd, delegate);
	@synchronized (listeners) {
		if (delegate != nil) {
			[listeners addObject:delegate];
		}
	}
}

static void
tell_listeners(__unused void *unused)
{
	NSArray *all;

	@synchronized (listeners) {
		all = listeners.allObjects;
	}
	for (id one in all) {
		if ([one respondsToSelector:@selector(subscriptionInfoDidChange)]) {
			[one subscriptionInfoDidChange];
		}
	}
}

/* ---- text messages, in imagent ------------------------------------------------------------------------------------ */

/* all of it under this lock */
static NSObject *sms_lock;
static __weak id sms_session;                   /* the SMS plug-in's SMSServiceSession */
static bool sms_ready;                          /* it has asked for what came before it, and takes what comes */
static unsigned sms_number = 0x40000000;        /* the last message's, as CommCenter would number it */
static NSMutableDictionary<NSNumber *, CTMessage *> *sms_come;             /* by that number: not fetched yet */
static NSMutableDictionary<NSNumber *, NSArray<NSNumber *> *> *sms_kernels; /* ... the kernel's sequences: not acknowledged yet */
static NSMutableArray<NSNumber *> *sms_untold;                             /* ... the plug-in has not been told of */
static NSMutableDictionary<NSString *, NSMutableDictionary *> *sms_parts;   /* messages of which only parts have come */
static NSMutableArray<NSMutableDictionary *> *sms_going;                   /* to send, in their order */

static void
sms_done(NSArray<NSNumber *> *sequences)
{
	for (NSNumber *one in sequences) {
		const uint32_t sequence = one.unsignedIntValue;

		(void)sysctlbyname("kern.darwin.sms_done", NULL, NULL, (void *)(uintptr_t)&sequence, sizeof(sequence));
	}
}

/* (an init method: it takes over the object it is called on and gives one that is the caller's, which ARC has to be told) */
typedef __attribute__((ns_returns_retained)) id (*session_t)(__attribute__((ns_consumed)) id, SEL, id, id, id);
static session_t before_session;
static __attribute__((ns_returns_retained)) id
our_session(__attribute__((ns_consumed)) id self, SEL _cmd, id account, id service, id other)
{
	self = before_session(self, _cmd, account, service, other);
	if (self != nil && strcmp(object_getClassName(self), "SMSServiceSession") == 0) {
		@synchronized (sms_lock) {
			sms_session = self;
		}
		say("Messages' SMS service is there");
	}
	return self;
}

static id
our_all_incoming(__unused id self, __unused SEL _cmd)
{
	@synchronized (sms_lock) {
		if (!sms_ready) {
			say("Messages takes text messages now");
		}
		sms_ready = true;
	}
	return @[];                             /* (it is told of each instead) */
}

static id
our_incoming(__unused id self, __unused SEL _cmd, unsigned int number)
{
	@synchronized (sms_lock) {
		return sms_come[@(number)];
	}
}

static void
our_acknowledge(__unused id self, __unused SEL _cmd, unsigned int number)
{
	NSArray *sequences;

	@synchronized (sms_lock) {
		sequences = sms_kernels[@(number)];
		[sms_kernels removeObjectForKey:@(number)];
		[sms_come removeObjectForKey:@(number)];
	}
	sms_done(sequences);
}

/* A whole message, for the plug-in. The lock is held. */
static void
sms_whole(NSString *sender, NSString *text, NSDate *date, NSArray<NSNumber *> *sequences)
{
	CTMessage *const message = [[NSClassFromString(@"CTMessage") alloc] initWithDate:date];
	NSNumber *const number = @(++sms_number);

	[message setMessageType:SMS_TYPE];
	[message setMessageId:sms_number];
	[message setSender:[NSClassFromString(@"CTPhoneNumber") phoneNumberWithDigits:sender countryCode:nil]];
	[message setContext:our_context()];
	[message setReplyEnabled:YES];
	(void)[message addText:text];
	sms_come[number] = message;
	sms_kernels[number] = sequences;
	[sms_untold addObject:number];
}

/* The parts there are, in their order, a gap for one that is not. The lock is held. */
static void
sms_join(NSString *key)
{
	NSMutableDictionary *const all = sms_parts[key];
	NSMutableString *const text = [NSMutableString string];

	for (unsigned part = 1; part <= [all[@"parts"] unsignedIntValue]; part++) {
		[text appendString:all[@(part)] ?: @"[…]"];
	}
	sms_whole(all[@"sender"], text, all[@"date"], all[@"sequences"]);
	[sms_parts removeObjectForKey:key];
}

static NSDate *
sms_date(const struct phone_sms *sms)
{
	NSDateComponents *const c = [[NSDateComponents alloc] init];
	NSCalendar *const calendar = [NSCalendar calendarWithIdentifier:NSCalendarIdentifierGregorian];

	c.year = sms->year;
	c.month = sms->month;
	c.day = sms->day;
	c.hour = sms->hour;
	c.minute = sms->minute;
	c.second = sms->second;
	calendar.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:sms->quarters * 900];
	return [calendar dateFromComponents:c] ?: [NSDate date];
}

/* What the kernel has, taken: each message once, whether or not the plug-in is there yet. */
static void
sms_take(void)
{
	static uint32_t seen;
	struct darwin_sms_message m;

	while (kernel_next("kern.darwin.sms_in", seen, &m, sizeof(m))) {
		struct phone_sms sms;
		NSString *sender, *text, *key;
		NSMutableDictionary *all;

		seen = m.sequence;
		if (!phone_sms_read(m.tpdu, MIN(m.length, sizeof(m.tpdu)), &sms) || sms.binary || sms.protocol == 0x40) {
			say("a message that is no text for a person (a program's data, or a silent one) is dropped");
			sms_done(@[ @(m.sequence) ]);
			continue;
		}
		sender = [NSString stringWithCharacters:sms.sender length:sms.sender_length];
		text = [NSString stringWithCharacters:sms.text length:sms.text_length];
		@synchronized (sms_lock) {
			if (sms.parts == 1) {
				sms_whole(sender, text, sms_date(&sms), @[ @(m.sequence) ]);
				continue;
			}
			key = [NSString stringWithFormat:@"%@/%u/%u", sender, sms.reference, sms.parts];
			all = sms_parts[key];
			if (all == nil) {
				all = [@{ @"sender": sender, @"parts": @(sms.parts), @"date": sms_date(&sms), @"since": [NSDate date],
					  @"sequences": [NSMutableArray array] } mutableCopy];
				sms_parts[key] = all;
			}
			if (all[@(sms.part)] != nil) {
				sms_done(@[ @(m.sequence) ]);   /* (the network sends one again whose word it lost) */
				continue;
			}
			all[@(sms.part)] = text;
			all[@"have"] = @([all[@"have"] unsignedIntValue] + 1);
			if ([all[@"sequences"] count] < PARTS_HELD) {
				[all[@"sequences"] addObject:@(m.sequence)];
			} else {
				sms_done(@[ @(m.sequence) ]);   /* a long one: room for its other parts */
			}
			if ([all[@"have"] unsignedIntValue] == sms.parts) {
				sms_join(key);
			}
		}
	}
	@synchronized (sms_lock) {
		for (NSString *key in sms_parts.allKeys) {
			if (-[sms_parts[key][@"since"] timeIntervalSinceNow] > PART_WAIT_S) {
				say("a part of a message has not come: it is given with a gap");
				sms_join(key);
			}
		}
	}
}

/* On the main queue, as CommCenter's news are. */
static void
sms_tell(void *number)
{
	id session;

	@synchronized (sms_lock) {
		session = sms_session;
	}
	[session smsMessageReceived:our_context() msgID:(long long)(uintptr_t)number];
}

/* Ours to send: each to each of its numbers, in as many TPDUs as it takes, by the pump. */
static struct ct_error
our_send(__unused id self, __unused SEL _cmd, CTMessage *message)
{
	static uint8_t reference;
	NSMutableString *const text = [NSMutableString string];
	NSMutableArray *const tpdus = [NSMutableArray array];

	if (message.messageType != SMS_TYPE) {
		say("a message with a picture (MMS) is not sent: there is no way for it yet");
		return (struct ct_error){ 1, ENOTSUP };
	}
	for (CTMessagePart *part in message.items) {
		NSString *const piece = [part.contentType hasPrefix:@"text/"] ? [[NSString alloc] initWithData:part.data encoding:NSUTF8StringEncoding] : nil;

		if (piece == nil) {
			return (struct ct_error){ 1, EINVAL };
		}
		[text appendString:piece];
	}
	for (CTPhoneNumber *to in message.recipients) {
		const NSUInteger length = text.length;
		NSMutableData *const units = [NSMutableData dataWithLength:MAX(length, 1u) * sizeof(unichar)];
		NSString *const written = to.canonicalFormat;
		struct phone_split split;
		uint8_t tpdu[PHONE_TPDU_MAX];
		char number[32];
		size_t n;

		[text getCharacters:units.mutableBytes range:NSMakeRange(0, length)];
		if (written == nil || !phone_number_keys(written.UTF8String, number, sizeof(number)) ||
		    !phone_split_begin(&split, units.bytes, length, ++reference)) {
			return (struct ct_error){ 1, EINVAL };
		}
		while ((n = phone_sms_write(&split, number, tpdu)) != 0) {
			[tpdus addObject:[NSData dataWithBytes:tpdu length:n]];
		}
		if (split.part != split.parts) {
			return (struct ct_error){ 1, EINVAL };
		}
	}
	if (tpdus.count == 0) {
		return (struct ct_error){ 1, EINVAL };
	}
	@synchronized (sms_lock) {
		[sms_going addObject:[@{ @"id": @(message.messageId), @"tpdus": tpdus } mutableCopy]];
	}
	return (struct ct_error){ 0, 0 };
}

/* The first one to send, a step further: its next TPDU, or the answer to the last. One is under way at a time, so they arrive in order. */
static void
sms_push(void)
{
	static uint32_t token, seen;
	static NSDate *since;                   /* the TPDU under way was sent; nil: none is */
	struct darwin_sms_answer answer;
	NSMutableDictionary *first;
	NSMutableArray<NSData *> *tpdus;
	bool over = false, sent = false;
	uint32_t error = 0;

	if (token == 0) {
		token = arc4random() | 1;       /* (an answer to the imagent before this one is not ours) */
	}
	@synchronized (sms_lock) {
		first = sms_going.firstObject;
	}
	while (kernel_next("kern.darwin.sms_sent", seen, &answer, sizeof(answer))) {
		seen = answer.sequence;
		if (since == nil || first == nil || answer.token != token) {
			continue;
		}
		since = nil;
		[first[@"tpdus"] removeObjectAtIndex:0];
		over = !answer.sent || [first[@"tpdus"] count] == 0;
		sent = answer.sent;
		error = answer.error;
	}
	if (first == nil) {
		return;
	}
	if (since != nil && -since.timeIntervalSinceNow > ANSWER_WAIT_S) {
		since = nil;
		over = true;
		error = ETIMEDOUT;
	}
	tpdus = first[@"tpdus"];
	if (!over && since == nil) {
		struct darwin_sms_request request = { .token = ++token, .length = (uint32_t)tpdus[0].length };

		memcpy(request.tpdu, tpdus[0].bytes, request.length);
		if (sysctlbyname("kern.darwin.sms_send", NULL, NULL, &request, sizeof(request)) == 0) {
			since = [NSDate date];
		} else if (errno != EBUSY) {
			error = (uint32_t)errno;
			over = true;
		}
	}
	if (over) {
		const long long number = [first[@"id"] longLongValue];

		@synchronized (sms_lock) {
			[sms_going removeObjectAtIndex:0];
		}
		say("a message is %s (error %u)", sent ? "sent" : "NOT SENT", error);
		dispatch_async(dispatch_get_main_queue(), ^{
			id session;

			@synchronized (sms_lock) {
				session = sms_session;
			}
			[session postSMSMessageSent:our_context() success:sent messageID:number err1:sent ? 0 : 1 err2:error];
		});
	}
}

/* ---- alerts ------------------------------------------------------------------------------------------------------- */

/* (CoreFoundation has them on iOS; its headers there say that it does not: by names of our own) */
#ifndef PHONE_ALERTS_OF_A_TEST               /* (tests/phone_inject_test.m has its own) */
typedef struct __CFUserNotification *alert_t;
extern alert_t alert_create(CFAllocatorRef, CFTimeInterval timeout, CFOptionFlags, SInt32 *error, CFDictionaryRef) __asm("_CFUserNotificationCreate");
extern SInt32 alert_receive(alert_t, CFTimeInterval timeout, CFOptionFlags *answer) __asm("_CFUserNotificationReceiveResponse");
extern SInt32 alert_update(alert_t, CFTimeInterval timeout, CFOptionFlags, CFDictionaryRef) __asm("_CFUserNotificationUpdate");
extern SInt32 alert_cancel(alert_t) __asm("_CFUserNotificationCancel");
#endif
#define ALERT_DEFAULT           0u
#define ALERT_ALTERNATE         1u

static NSDictionary *
alert_words(NSString *title, NSString *text, NSString *button, NSString *other)
{
	NSMutableDictionary *const words = [@{ @"AlertHeader": title, @"AlertMessage": text, @"DefaultButtonTitle": button,
		                               @"SBUserNotificationDontDismissOnUnlock": @YES, @"SBUserNotificationDismissOnLock": @NO } mutableCopy];

	if (other != nil) {
		words[@"AlternateButtonTitle"] = other;
	}
	return words;
}

/* a message that Messages is not there to take: shown, and left with the modem */
static void
sms_alert(void)
{
	static unsigned shown;
	static NSDate *since;
	CTMessage *message;
	NSString *text;
	SInt32 error;

	@synchronized (sms_lock) {
		message = sms_ready ? nil : sms_come[@(MAX(shown, 0x40000000u) + 1)];
	}
	if (message == nil) {
		since = nil;
		return;
	}
	since = since ?: [NSDate date];
	if (-since.timeIntervalSinceNow < SMS_READY_S) {
		return;
	}
	shown = message.messageId;
	text = [[NSString alloc] initWithData:((CTMessagePart *)message.items.firstObject).data encoding:NSUTF8StringEncoding];
	(void)alert_create(NULL, 0, 0, &error, (__bridge CFDictionaryRef)alert_words(message.sender.canonicalFormat ?: @"SMS", text ?: @"", @"OK", nil));
}

static const char *
call_words(uint8_t state)
{
	switch (state) {
	case DARWIN_CALL_ALERTING: return "Ringing…";
	case DARWIN_CALL_TALKING: return "Connected";
	case DARWIN_CALL_HELD: return "On hold";
	case DARWIN_CALL_ENDING: return "Ending…";
	default: return "Calling…";
	}
}

static bool
call_rings(const struct darwin_call *call)
{
	return !call->outgoing && (call->state == DARWIN_CALL_INCOMING || call->state == DARWIN_CALL_WAITING);
}

/* The sound of a call that comes, once in two seconds. */
static void
ring(void)
{
	static void (*play)(uint32_t);
	static uint64_t last;
	const uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);

	if (now - last < 2 * NSEC_PER_SEC) {
		return;
	}
	last = now;
	if (play == NULL) {
		play = (void (*)(uint32_t))dlsym(dlopen("/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox", RTLD_NOW),
		    "AudioServicesPlayAlertSound");
	}
	if (play != NULL) {
		play(1005);
	}
}

/* The calls there are, and the alert for the one that wants a word, or else the first. It waits half a second for an answer. */
static void
calls_watch(void)
{
	static alert_t alert;
	static struct darwin_call shown;
	static uint32_t refused;
	static bool begun;
	struct darwin_calls calls;
	const struct darwin_call *call = NULL;
	CFOptionFlags answer = 0;
	char command[32];
	SInt32 error;

	if (!kernel_calls(&calls)) {
		calls = (struct darwin_calls){ .refused = refused };
	}
	if (!begun) {
		begun = true;
		refused = calls.refused;
	}
	for (unsigned i = 0; i < calls.count && i < DARWIN_CALLS_MAX; i++) {
		if (call == NULL || (call_rings(&calls.call[i]) && !call_rings(call))) {
			call = &calls.call[i];
		}
	}
	if (calls.refused != refused) {
		refused = calls.refused;
		if (call == NULL) {
			(void)alert_create(NULL, 0, 0, &error, (__bridge CFDictionaryRef)alert_words(@"Call Failed",
			    [NSString stringWithFormat:@"The modem refused it (error %u).", calls.refused_error], @"OK", nil));
		}
	}
	if (alert != NULL && (call == NULL || call->id != shown.id || call_rings(call) != call_rings(&shown))) {
		(void)alert_cancel(alert);
		CFRelease(alert);
		alert = NULL;
	}
	if (call == NULL) {
		usleep(500000);
		return;
	}
	if (call_rings(call)) {
		ring();
	}
	if (alert == NULL || memcmp(call, &shown, sizeof(shown)) != 0) {
		NSString *const who = call->number[0] != 0 && !call->hidden ? @(call->number) : @"No Caller ID";
		NSDictionary *const words = call_rings(call) ? alert_words(who, @"Incoming call", @"Answer", @"Decline") :
		    alert_words(who, @(call_words(call->state)), @"End", nil);

		if (alert == NULL) {
			alert = alert_create(NULL, 0, 0, &error, (__bridge CFDictionaryRef)words);
		} else {
			(void)alert_update(alert, 0, 0, (__bridge CFDictionaryRef)words);
		}
		shown = *call;
	}
	if (alert == NULL) {
		usleep(500000);
		return;
	}
	if (alert_receive(alert, 0.5, &answer) != 0) {
		return;                         /* none yet */
	}
	CFRelease(alert);
	alert = NULL;
	answer &= 3;
	if (answer != ALERT_DEFAULT && answer != ALERT_ALTERNATE) {
		return;                         /* it was taken away, not answered: shown again */
	}
	snprintf(command, sizeof(command), "%s=%u", call_rings(call) && answer == ALERT_DEFAULT ? "answer" : "end", call->id);
	(void)kernel_call(command);
	/* (time for the modem to say so, or the same alert would be there again at once) */
	usleep(700000);
}

/* Everything looked at once; about half a second. */
static void
pump_once(void)
{
	static bool network;
	const bool now = kernel_has_network();
	NSArray *untold = nil;

	if (now != network) {
		network = now;
		say("the modem %s", now ? "has a network" : "has no network any more");
		dispatch_async_f(dispatch_get_main_queue(), NULL, tell_listeners);
	}
	sms_take();
	sms_push();
	@synchronized (sms_lock) {
		if (sms_ready && sms_session != nil && sms_untold.count > 0) {
			untold = sms_untold;
			sms_untold = [NSMutableArray array];
		}
	}
	for (NSNumber *number in untold) {
		dispatch_async_f(dispatch_get_main_queue(), (void *)(uintptr_t)number.unsignedIntValue, sms_tell);
	}
	sms_alert();
	calls_watch();
}

static void *
pump(__unused void *unused)
{
	pthread_setname_np("darwin-phone");
	for (;;) {
		@autoreleasepool {
			pump_once();
		}
	}
	return NULL;
}

/* ---- a number dialled ---------------------------------------------------------------------------------------------- */

/* Whether it is the modem's to call, and then called. */
static bool
dialled(id request)
{
	struct darwin_calls calls;
	char number[DARWIN_CALL_NUMBER_MAX], command[DARWIN_CALL_NUMBER_MAX + 8];
	NSString *const value = [[request handle] value];
	int error;

	if (value == nil || !kernel_calls(&calls) || ![[request provider] isTelephonyProvider] || [request isVideo] ||
	    !phone_number_keys(value.UTF8String, number, sizeof(number))) {
		return false;
	}
	snprintf(command, sizeof(command), "dial=%s", number);
	error = kernel_call(command);
	say("a number is dialled: %s", error == 0 ? "the modem has it" : strerror(error));
	return error == 0;
}

static id (*before_dial)(id, SEL, id);
static id
our_dial(id self, SEL _cmd, id request)
{
	return dialled(request) ? nil : before_dial(self, _cmd, request);
}

/* (what the blocks are given differs, an object or an error: none of either is a zero for all of them) */
typedef void (*dial_later_t)(id, SEL, id, void (^)(id, id));
static dial_later_t before_dial_later[3];
#define DIAL_LATER(n) \
static void \
our_dial_later_##n(id self, SEL _cmd, id request, void (^done)(id, id)) \
{ \
	if (!dialled(request)) { \
		before_dial_later[n](self, _cmd, request, done); \
	} else if (done != nil) { \
		done(nil, nil); \
	} \
}
DIAL_LATER(0)
DIAL_LATER(1)
DIAL_LATER(2)

/* ---- which program this is ------------------------------------------------------------------------------------------- */

static void
replace_sim(void)
{
	listeners = [NSHashTable weakObjectsHashTable];
	before_info = (id (*)(id, SEL, NSError *__autoreleasing *))replace("CoreTelephonyClient", "getSubscriptionInfoWithError:", "@@:^@", (IMP)our_info);
	before_info_later = (void (*)(id, SEL, void (^)(id, NSError *)))replace("CoreTelephonyClient", "getSubscriptionInfo:", "v@:@?", (IMP)our_info_later);
	before_set_delegate = (void (*)(id, SEL, id))replace("CoreTelephonyClient", "setDelegate:", "v@:@", (IMP)our_set_delegate);
}

__attribute__((constructor))
static void
darwin_phone_init(void)
{
	const char *const name = getprogname();
	struct darwin_calls calls;
	size_t size = sizeof(calls);
	pthread_t thread;

	if (sysctlbyname("kern.darwin.calls", &calls, &size, NULL, 0) != 0) {
		if (errno != ENOENT) {          /* (that is a kernel without them) */
			say("the kernel does not give the calls: %s", strerror(errno));
		}
		return;
	}
	if (dlopen("/System/Library/Frameworks/CoreTelephony.framework/CoreTelephony", RTLD_NOW) == NULL) {
		say("no CoreTelephony");
		return;
	}
	if (strcmp(name, "MobileSMS") == 0) {
		replace_sim();
	} else if (strcmp(name, "imagent") == 0) {
		sms_lock = [[NSObject alloc] init];
		sms_come = [NSMutableDictionary dictionary];
		sms_kernels = [NSMutableDictionary dictionary];
		sms_untold = [NSMutableArray array];
		sms_parts = [NSMutableDictionary dictionary];
		sms_going = [NSMutableArray array];
		replace_sim();
		(void)dlopen("/System/Library/PrivateFrameworks/IMDaemonCore.framework/IMDaemonCore", RTLD_NOW);
		before_session = (session_t)replace("IMDServiceSession", "initWithAccount:service:replicatingForSession:", "@@:@@@",
		    (IMP)our_session);
		(void)replace("CTMessageCenter", "allIncomingMessages", "@@:", (IMP)our_all_incoming);
		(void)replace("CTMessageCenter", "incomingMessageWithId:", "@@:I", (IMP)our_incoming);
		(void)replace("CTMessageCenter", "acknowledgeIncomingMessageWithId:", "v@:I", (IMP)our_acknowledge);
		(void)replace("CTMessageCenter", "send:", "{?=ii}@:@", (IMP)our_send);
		if (pthread_create(&thread, NULL, pump, NULL) == 0) {
			pthread_detach(thread);
		}
	} else {
		static const char *const later[] = { "dialWithRequest:completion:", "dialWithRequest:completionWithError:", "launchAppForDialRequest:completion:" };
		static const IMP with[] = { (IMP)our_dial_later_0, (IMP)our_dial_later_1, (IMP)our_dial_later_2 };

		if (dlopen("/System/Library/PrivateFrameworks/TelephonyUtilities.framework/TelephonyUtilities", RTLD_NOW) == NULL) {
			return;
		}
		before_dial = (id (*)(id, SEL, id))replace("TUCallCenter", "dialWithRequest:", "@@:@", (IMP)our_dial);
		for (unsigned i = 0; i < 3; i++) {
			before_dial_later[i] = (dial_later_t)replace("TUCallCenter", later[i], "v@:@@?", with[i]);
		}
	}
	say("text messages and calls go through the modem");
}
