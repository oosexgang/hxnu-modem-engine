/*
 * Host unit tests for HackiOS cellular userland logic and Rust cellular FFI
 * (hacki-oss-distributions).
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#if defined(__has_include) && __has_include("cellular/cellular_logic.h")
#include "cellular/cellular_logic.h"
#elif defined(__has_include) && __has_include("cellular_logic.h")
#include "cellular_logic.h"
#else
#include "components/cellular/cellular_logic.h"
#endif

int
main(void)
{
	struct hakios_cellular_snapshot empty = { 0 };
	assert(!darwin_cellular_active(false, false, &empty));
	assert(darwin_cellular_active(true, false, &empty));
	assert(darwin_cellular_active(false, true, &empty));

	struct hakios_cellular_snapshot snap = { 0 };
	assert(hakios_cellular_snapshot(&snap) == 0);
	assert(hakios_cellular_control(NULL) == -1);
	int ctrl_rc = hakios_cellular_control("refresh=1");
	assert(ctrl_rc == 0 || ctrl_rc == -1);

	snap.valid = 1;
	snap.registered = 1;
	snap.sim_ready = 1;
	snap.data_active = 1;
	snap.bars = 4;
	snap.radio = 12;
	snap.mcc = 255;
	snap.mnc = 1;
	snprintf(snap.operator_name, sizeof(snap.operator_name), "HackiTel");
	snprintf(snap.imei, sizeof(snap.imei), "359012345678901");
	snprintf(snap.iccid, sizeof(snap.iccid), "8938001000000000123");
	assert(darwin_cellular_active(false, false, &snap));

	char out[64];
	assert(darwin_cellular_resolve_mg("HasBaseband", &snap, out, sizeof(out)) == DARWIN_MG_BOOL_TRUE);
	assert(darwin_cellular_resolve_mg("cellular-data", &snap, out, sizeof(out)) == DARWIN_MG_BOOL_TRUE);
	assert(darwin_cellular_resolve_mg("telephony", &snap, out, sizeof(out)) == DARWIN_MG_BOOL_TRUE);
	assert(darwin_cellular_resolve_mg("baseband-chipset", &snap, out, sizeof(out)) == DARWIN_MG_STRING);
	assert(strcmp(out, "Mav20-1.0") == 0);
	assert(darwin_cellular_resolve_mg("InternationalMobileEquipmentIdentity", &snap, out, sizeof(out)) == DARWIN_MG_STRING);
	assert(strcmp(out, "359012345678901") == 0);
	assert(darwin_cellular_resolve_mg("IntegratedCircuitCardIdentifier", &snap, out, sizeof(out)) == DARWIN_MG_STRING);
	assert(strcmp(out, "8938001000000000123") == 0);
	assert(darwin_cellular_resolve_mg("MobileSubscriberCountryCode", &snap, out, sizeof(out)) == DARWIN_MG_STRING);
	assert(strcmp(out, "255") == 0);
	assert(darwin_cellular_resolve_mg("MobileSubscriberNetworkCode", &snap, out, sizeof(out)) == DARWIN_MG_STRING);
	assert(strcmp(out, "01") == 0);
	assert(darwin_cellular_resolve_mg("ProductType", &snap, out, sizeof(out)) == DARWIN_MG_PASSTHROUGH);

	assert(strcmp(darwin_cellular_ctrl_for_data(true), "data=1") == 0);
	assert(strcmp(darwin_cellular_ctrl_for_data(false), "data=0") == 0);
	assert(strcmp(darwin_cellular_ctrl_for_airplane(true), "airplane=1") == 0);
	assert(strcmp(darwin_cellular_ctrl_for_airplane(false), "airplane=0") == 0);

	struct hakios_cellular_snapshot b = snap;
	assert(!darwin_cellular_snapshot_changed(&snap, &b));
	b.bars = 2;
	assert(darwin_cellular_snapshot_changed(&snap, &b));

	puts("cellular_inject_test: ok");
	return 0;
}
