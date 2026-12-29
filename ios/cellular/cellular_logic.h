/*
 * HackiOS userland cellular policy and MobileGestalt resolution helpers
 * (hacki-oss-distributions).
 *
 * Pure C helpers shared between libdarwin-cellular.dylib (inject_cellular.m)
 * and host verification tests (userland/tests/cellular_inject_test.c).
 */
#ifndef _HACKIOS_CELLULAR_LOGIC_H_
#define _HACKIOS_CELLULAR_LOGIC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

struct hakios_cellular_snapshot {
	uint8_t         valid;
	uint8_t         registered;
	uint8_t         sim_ready;
	uint8_t         airplane;
	uint8_t         data_active;
	uint8_t         bars;
	uint8_t         radio;
	uint8_t         _pad;
	int32_t         dbm;
	uint32_t        mcc;
	uint32_t        mnc;
	uint32_t        mtu;
	char            operator_name[40];
	char            radio_badge[16];
	char            ct_rat[40];
	char            ip[24];
	char            gateway[24];
	char            dns[48];
	char            imei[24];
	char            iccid[24];
	char            phone_number[24];
};

extern int hakios_cellular_snapshot(struct hakios_cellular_snapshot *out);
extern int hakios_cellular_control(const char *cmd);

enum darwin_mg_kind {
	DARWIN_MG_PASSTHROUGH   = 0,
	DARWIN_MG_BOOL_TRUE     = 1,
	DARWIN_MG_BOOL_FALSE    = 2,
	DARWIN_MG_STRING        = 3,
};

static inline void
darwin_cellular_copy_cstr(char *dst, size_t dst_cap, const char *src)
{
	if (dst == NULL || dst_cap == 0) {
		return;
	}
	if (src == NULL) {
		dst[0] = '\0';
		return;
	}
	snprintf(dst, dst_cap, "%s", src);
}

static inline bool
darwin_cellular_active(bool has_dt_baseband, bool has_dt_capable, const struct hakios_cellular_snapshot *snap)
{
	return has_dt_baseband || has_dt_capable || (snap != NULL && snap->valid != 0);
}

static inline enum darwin_mg_kind
darwin_cellular_resolve_mg(const char *key, const struct hakios_cellular_snapshot *snap, char *out_str, size_t out_cap)
{
	if (key == NULL) {
		return DARWIN_MG_PASSTHROUGH;
	}
	if (out_str != NULL && out_cap > 0) {
		out_str[0] = '\0';
	}
	if (strcmp(key, "HasBaseband") == 0 || strcmp(key, "cellular-data") == 0 ||
	    strcmp(key, "telephony") == 0 || strcmp(key, "mobile-equipment-identifier") == 0 ||
	    strcmp(key, "sms") == 0 || strcmp(key, "any-telephony") == 0) {
		return DARWIN_MG_BOOL_TRUE;
	}
	if (strcmp(key, "baseband-chipset") == 0) {
		darwin_cellular_copy_cstr(out_str, out_cap, "Mav20-1.0");
		return DARWIN_MG_STRING;
	}
	if (strcmp(key, "InternationalMobileEquipmentIdentity") == 0) {
		if (snap != NULL && snap->imei[0] != '\0') {
			darwin_cellular_copy_cstr(out_str, out_cap, snap->imei);
			return DARWIN_MG_STRING;
		}
		return DARWIN_MG_PASSTHROUGH;
	}
	if (strcmp(key, "IntegratedCircuitCardIdentifier") == 0) {
		if (snap != NULL && snap->iccid[0] != '\0') {
			darwin_cellular_copy_cstr(out_str, out_cap, snap->iccid);
			return DARWIN_MG_STRING;
		}
		return DARWIN_MG_PASSTHROUGH;
	}
	if (strcmp(key, "MobileSubscriberCountryCode") == 0) {
		if (snap != NULL && snap->mcc > 0 && out_str != NULL && out_cap > 0) {
			snprintf(out_str, out_cap, "%03u", snap->mcc);
			return DARWIN_MG_STRING;
		}
		return DARWIN_MG_PASSTHROUGH;
	}
	if (strcmp(key, "MobileSubscriberNetworkCode") == 0) {
		if (snap != NULL && snap->mnc > 0 && out_str != NULL && out_cap > 0) {
			snprintf(out_str, out_cap, "%02u", snap->mnc);
			return DARWIN_MG_STRING;
		}
		return DARWIN_MG_PASSTHROUGH;
	}
	return DARWIN_MG_PASSTHROUGH;
}

static inline const char *
darwin_cellular_ctrl_for_data(bool enabled)
{
	return enabled ? "data=1" : "data=0";
}

static inline const char *
darwin_cellular_ctrl_for_airplane(bool on)
{
	return on ? "airplane=1" : "airplane=0";
}

static inline bool
darwin_cellular_snapshot_changed(const struct hakios_cellular_snapshot *a, const struct hakios_cellular_snapshot *b)
{
	if (a == NULL || b == NULL) {
		return a != b;
	}
	if (a->valid != b->valid || a->registered != b->registered || a->sim_ready != b->sim_ready ||
	    a->airplane != b->airplane || a->data_active != b->data_active || a->bars != b->bars ||
	    a->radio != b->radio || a->mcc != b->mcc || a->mnc != b->mnc) {
		return true;
	}
	if (strncmp(a->operator_name, b->operator_name, sizeof(a->operator_name)) != 0 ||
	    strncmp(a->ip, b->ip, sizeof(a->ip)) != 0) {
		return true;
	}
	return false;
}

#ifdef __cplusplus
}
#endif

#endif /* _HACKIOS_CELLULAR_LOGIC_H_ */
