/*
 * HackiOS cellular userland bridge library (libdarwin-cellular.dylib)
 * (hacki-oss-distributions).
 *
 * Loaded into CommCenter, SpringBoard, Preferences, AppStore, and Setup via
 * /darwin/etc/inject.conf. Reads live cellular state from libhakios_cellular.a
 * (kern.darwin.cellular_* sysctls) using plain C struct/integer FFI (arm64e
 * PAC-safe), patches MobileGestalt cellular capability lookups when baseband
 * hardware or GSI modem is present, bridges CoreTelephony / SpringBoard /
 * Settings methods, and posts com.darwin.cellular.changed notifications.
 */
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <notify.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <ptrauth.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cellular_logic.h"

typedef CFTypeRef (*mg_copy_err_fn)(CFStringRef key, void *unused, int *error);
static mg_copy_err_fn orig_mg_copy_err;

static void
cell_log(const char *msg)
{
	int fd = open("/dev/console", O_WRONLY | O_NOCTTY);

	if (fd >= 0) {
		write(fd, msg, strlen(msg));
		close(fd);
	}
}

static bool
dt_has_baseband(bool *out_capable)
{
	bool has_bb = false, capable = false;
	io_registry_entry_t bb = IORegistryEntryFromPath(MACH_PORT_NULL, "IODeviceTree:/baseband");

	if (bb != MACH_PORT_NULL) {
		has_bb = true;
		IOObjectRelease(bb);
	}
	io_registry_entry_t chosen = IORegistryEntryFromPath(MACH_PORT_NULL, "IODeviceTree:/chosen");
	if (chosen != MACH_PORT_NULL) {
		CFTypeRef prop = IORegistryEntryCreateCFProperty(chosen, CFSTR("cellular-capable"), kCFAllocatorDefault, 0);
		if (prop != NULL) {
			if (CFGetTypeID(prop) == CFDataGetTypeID() && CFDataGetLength((CFDataRef)prop) >= 4) {
				uint32_t v = 0;
				memcpy(&v, CFDataGetBytePtr((CFDataRef)prop), sizeof(v));
				capable = v != 0;
			} else if (CFGetTypeID(prop) == CFBooleanGetTypeID()) {
				capable = prop == kCFBooleanTrue;
			}
			CFRelease(prop);
		}
		IOObjectRelease(chosen);
	}
	if (out_capable != NULL) {
		*out_capable = capable;
	}
	return has_bb;
}

static CFTypeRef
resolve_cf_answer(CFStringRef key, bool *handled)
{
	char kbuf[128] = "";
	char vbuf[64] = "";
	struct hakios_cellular_snapshot snap;

	*handled = false;
	if (key == NULL || CFGetTypeID(key) != CFStringGetTypeID()) {
		return NULL;
	}
	if (!CFStringGetCString(key, kbuf, sizeof(kbuf), kCFStringEncodingUTF8)) {
		return NULL;
	}
	(void)hakios_cellular_snapshot(&snap);
	enum darwin_mg_kind kind = darwin_cellular_resolve_mg(kbuf, &snap, vbuf, sizeof(vbuf));
	if (kind == DARWIN_MG_PASSTHROUGH) {
		return NULL;
	}
	*handled = true;
	if (kind == DARWIN_MG_BOOL_TRUE) {
		return kCFBooleanTrue;
	}
	if (kind == DARWIN_MG_BOOL_FALSE) {
		return kCFBooleanFalse;
	}
	if (kind == DARWIN_MG_STRING && vbuf[0] != '\0') {
		return CFStringCreateWithCString(kCFAllocatorDefault, vbuf, kCFStringEncodingUTF8);
	}
	*handled = false;
	return NULL;
}

static CFTypeRef
our_MGCopyAnswer(CFStringRef key)
{
	bool handled = false;
	CFTypeRef ans = resolve_cf_answer(key, &handled);

	if (handled) {
		return ans;
	}
	return orig_mg_copy_err != NULL ? orig_mg_copy_err(key, NULL, NULL) : NULL;
}

static bool
our_MGGetBoolAnswer(CFStringRef key)
{
	bool handled = false;
	CFTypeRef ans = resolve_cf_answer(key, &handled);

	if (handled) {
		bool yes = ans == kCFBooleanTrue;
		if (ans != NULL && ans != kCFBooleanTrue && ans != kCFBooleanFalse) {
			CFRelease(ans);
		}
		return yes;
	}
	CFTypeRef fallback = orig_mg_copy_err != NULL ? orig_mg_copy_err(key, NULL, NULL) : NULL;
	bool yes = fallback == kCFBooleanTrue;
	if (fallback != NULL) {
		CFRelease(fallback);
	}
	return yes;
}

static bool
branch_mg(const char *name, const void *to)
{
	void *at = dlsym(RTLD_DEFAULT, name);
	if (at == NULL) {
		return false;
	}
	uint64_t target = (uint64_t)(uintptr_t)ptrauth_strip(to, ptrauth_key_function_pointer);
	uint32_t words[4] = { 0x58000050, 0xd61f0200, (uint32_t)target, (uint32_t)(target >> 32) };
	uint64_t where = (uint64_t)(uintptr_t)ptrauth_strip(at, ptrauth_key_function_pointer);
	vm_address_t page = (vm_address_t)(where & ~(uint64_t)(vm_page_size - 1));
	vm_size_t len = (vm_size_t)(((where + sizeof(words) + vm_page_size - 1) & ~(uint64_t)(vm_page_size - 1)) - page);

	if (vm_protect(mach_task_self(), page, len, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
		return false;
	}
	memcpy((void *)(uintptr_t)where, words, sizeof(words));
	vm_protect(mach_task_self(), page, len, 0, VM_PROT_READ | VM_PROT_EXECUTE);
	sys_icache_invalidate((void *)(uintptr_t)where, sizeof(words));
	return true;
}

/* ---- Objective-C Runtime Hooks (arm64e PAC-safe) ------------------------------------------------- */

static IMP orig_sb_data_enabled;
static IMP orig_sb_cell_enabled;
static IMP orig_sb_reg_enabled;
static IMP orig_sb_signal_bars;
static IMP orig_sb_operator_name;
static IMP orig_sb_set_cell_enabled;

static IMP orig_radios_airplane;
static IMP orig_radios_set_airplane;

static IMP orig_ct_service_rat;
static IMP orig_ct_current_rat;
static IMP orig_carrier_name;
static IMP orig_carrier_mcc;
static IMP orig_carrier_mnc;
static IMP orig_carrier_voip;

static BOOL
hook_sb_data_enabled(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.valid) {
		return s.data_active != 0 || (s.registered != 0 && s.airplane == 0);
	}
	return orig_sb_data_enabled ? ((BOOL (*)(id, SEL))orig_sb_data_enabled)(self, _cmd) : NO;
}

static BOOL
hook_sb_cell_enabled(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.valid) {
		return s.airplane == 0;
	}
	return orig_sb_cell_enabled ? ((BOOL (*)(id, SEL))orig_sb_cell_enabled)(self, _cmd) : NO;
}

static BOOL
hook_sb_reg_enabled(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.valid) {
		return s.registered != 0;
	}
	return orig_sb_reg_enabled ? ((BOOL (*)(id, SEL))orig_sb_reg_enabled)(self, _cmd) : NO;
}

static long long
hook_sb_signal_bars(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.valid) {
		return (long long)s.bars;
	}
	return orig_sb_signal_bars ? ((long long (*)(id, SEL))orig_sb_signal_bars)(self, _cmd) : 0;
}

static id
hook_sb_operator_name(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.registered && s.operator_name[0] != '\0') {
		return @(s.operator_name);
	}
	return orig_sb_operator_name ? ((id (*)(id, SEL))orig_sb_operator_name)(self, _cmd) : nil;
}

static void
hook_sb_set_cell_enabled(id self, SEL _cmd, BOOL enabled)
{
	(void)hakios_cellular_control(darwin_cellular_ctrl_for_data(enabled));
	if (orig_sb_set_cell_enabled) {
		((void (*)(id, SEL, BOOL))orig_sb_set_cell_enabled)(self, _cmd, enabled);
	}
}

static BOOL
hook_radios_airplane(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.valid) {
		return s.airplane != 0;
	}
	return orig_radios_airplane ? ((BOOL (*)(id, SEL))orig_radios_airplane)(self, _cmd) : NO;
}

static void
hook_radios_set_airplane(id self, SEL _cmd, BOOL on)
{
	(void)hakios_cellular_control(darwin_cellular_ctrl_for_airplane(on));
	if (orig_radios_set_airplane) {
		((void (*)(id, SEL, BOOL))orig_radios_set_airplane)(self, _cmd, on);
	}
}

static id
hook_ct_service_rat(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.registered && s.ct_rat[0] != '\0') {
		return @{ @"0000000100000001": @(s.ct_rat) };
	}
	return orig_ct_service_rat ? ((id (*)(id, SEL))orig_ct_service_rat)(self, _cmd) : nil;
}

static id
hook_ct_current_rat(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.registered && s.ct_rat[0] != '\0') {
		return @(s.ct_rat);
	}
	return orig_ct_current_rat ? ((id (*)(id, SEL))orig_ct_current_rat)(self, _cmd) : nil;
}

static id
hook_carrier_name(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.registered && s.operator_name[0] != '\0') {
		return @(s.operator_name);
	}
	return orig_carrier_name ? ((id (*)(id, SEL))orig_carrier_name)(self, _cmd) : nil;
}

static id
hook_carrier_mcc(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.mcc > 0) {
		return [NSString stringWithFormat:@"%03u", s.mcc];
	}
	return orig_carrier_mcc ? ((id (*)(id, SEL))orig_carrier_mcc)(self, _cmd) : nil;
}

static id
hook_carrier_mnc(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.mnc > 0) {
		return [NSString stringWithFormat:@"%02u", s.mnc];
	}
	return orig_carrier_mnc ? ((id (*)(id, SEL))orig_carrier_mnc)(self, _cmd) : nil;
}

static BOOL
hook_carrier_voip(id self, SEL _cmd)
{
	struct hakios_cellular_snapshot s;
	if (hakios_cellular_snapshot(&s) && s.valid) {
		return YES;
	}
	return orig_carrier_voip ? ((BOOL (*)(id, SEL))orig_carrier_voip)(self, _cmd) : NO;
}

static IMP
hook_method(const char *cls_name, const char *sel_name, IMP replacement)
{
	Class cls = objc_getClass(cls_name);
	if (cls == Nil) {
		return NULL;
	}
	SEL sel = sel_registerName(sel_name);
	Method m = class_getInstanceMethod(cls, sel);
	if (m == NULL) {
		return NULL;
	}
	return method_setImplementation(m, replacement);
}

static void
start_notify_watcher(void)
{
	static struct hakios_cellular_snapshot prev_snap;
	static bool have_prev = false;
	static dispatch_source_t timer;

	dispatch_queue_t q = dispatch_queue_create("org.hackios.cellular.watch", DISPATCH_QUEUE_SERIAL);
	timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
	dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), 2 * NSEC_PER_SEC, 500 * NSEC_PER_MSEC);
	dispatch_source_set_event_handler(timer, ^{
		struct hakios_cellular_snapshot cur;
		(void)hakios_cellular_snapshot(&cur);
		if (!have_prev || darwin_cellular_snapshot_changed(&prev_snap, &cur)) {
			bool link_changed = !have_prev || prev_snap.data_active != cur.data_active ||
			    strncmp(prev_snap.ip, cur.ip, sizeof(cur.ip)) != 0;
			prev_snap = cur;
			have_prev = true;
			notify_post("com.darwin.cellular.changed");
			if (link_changed) {
				notify_post("com.apple.system.config.network_change");
			}
		}
	});
	dispatch_resume(timer);
}

__attribute__((constructor))
static void
darwin_cellular_init(void)
{
	bool capable = false;
	bool has_bb = dt_has_baseband(&capable);
	struct hakios_cellular_snapshot snap;

	(void)hakios_cellular_snapshot(&snap);
	if (!darwin_cellular_active(has_bb, capable, &snap)) {
		return;
	}

	unsigned patched_mg = 0;
	orig_mg_copy_err = (mg_copy_err_fn)dlsym(RTLD_DEFAULT, "MGCopyAnswerWithError");
	if (orig_mg_copy_err != NULL) {
		if (branch_mg("MGCopyAnswer", (const void *)our_MGCopyAnswer)) {
			patched_mg++;
		}
		if (branch_mg("MGGetBoolAnswer", (const void *)our_MGGetBoolAnswer)) {
			patched_mg++;
		}
	}

	orig_sb_data_enabled = hook_method("SBTelephonyManager", "dataConnectionIsEnabled", (IMP)hook_sb_data_enabled);
	orig_sb_cell_enabled = hook_method("SBTelephonyManager", "cellularDataIsEnabled", (IMP)hook_sb_cell_enabled);
	orig_sb_reg_enabled = hook_method("SBTelephonyManager", "isNetworkRegistrationEnabled", (IMP)hook_sb_reg_enabled);
	orig_sb_signal_bars = hook_method("SBTelephonyManager", "signalStrengthBars", (IMP)hook_sb_signal_bars);
	orig_sb_operator_name = hook_method("SBTelephonyManager", "operatorName", (IMP)hook_sb_operator_name);
	orig_sb_set_cell_enabled = hook_method("SBTelephonyManager", "setCellDataEnabled:", (IMP)hook_sb_set_cell_enabled);

	orig_radios_airplane = hook_method("RadiosPreferences", "airplaneMode", (IMP)hook_radios_airplane);
	orig_radios_set_airplane = hook_method("RadiosPreferences", "setAirplaneMode:", (IMP)hook_radios_set_airplane);

	orig_ct_service_rat = hook_method("CTTelephonyNetworkInfo", "serviceCurrentRadioAccessTechnology", (IMP)hook_ct_service_rat);
	orig_ct_current_rat = hook_method("CTTelephonyNetworkInfo", "currentRadioAccessTechnology", (IMP)hook_ct_current_rat);
	orig_carrier_name = hook_method("CTCarrier", "carrierName", (IMP)hook_carrier_name);
	orig_carrier_mcc = hook_method("CTCarrier", "mobileCountryCode", (IMP)hook_carrier_mcc);
	orig_carrier_mnc = hook_method("CTCarrier", "mobileNetworkCode", (IMP)hook_carrier_mnc);
	orig_carrier_voip = hook_method("CTCarrier", "allowsVOIP", (IMP)hook_carrier_voip);

	const char *prog = getprogname();
	if (prog != NULL &&
	    (strcmp(prog, "CommCenter") == 0 || strcmp(prog, "SpringBoard") == 0 || strcmp(prog, "Preferences") == 0)) {
		start_notify_watcher();
	}

	char msg[192];
	snprintf(msg, sizeof(msg),
	    "darwin: cellular %s[%d]: active (bb=%d cap=%d up=%d reg=%d mg=%u)\n",
	    prog ? prog : "?", getpid(), has_bb ? 1 : 0, capable ? 1 : 0,
	    snap.valid ? 1 : 0, snap.registered ? 1 : 0, patched_mg);
	cell_log(msg);
}
