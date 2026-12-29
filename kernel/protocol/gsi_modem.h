/*
 * HackiOS GSI: Android's cellular modem bridged into Darwin (osfmk/gsi/gsi_modem.h)
 * (hacki-oss-distributions).
 *
 * One SOCK_SEQPACKET socket pair connects darwin-modemd (GSI_MODEM_FD in the daemon,
 * DT /gsi-modem "fd" in XNU). Messages are struct gsi_modem_msg followed by an optional
 * body (struct gsi_modem_state on READY / STATE). Data-plane packets flow either directly
 * over a Linux AF_PACKET socket bound to Android's cellular netdev (rmnet_data* / ccmni*,
 * L3 raw IP or L2 Ethernet) using cell.c's en1 interface.
 */
#ifndef _GSI_MODEM_H_
#define _GSI_MODEM_H_

#include <stdint.h>

#define GSI_MODEM_MAGIC         0x314d5347u             /* "GSM1" */
#define GSI_MODEM_FD            3                       /* darwin-modemd's end of the socket */
#define GSI_MODEM_BODY_MOST     1024

enum {
	/* kernel -> darwin-modemd (each answered by GSI_MODEM_DONE with same seq) */
	GSI_MODEM_SET_DATA      = 1,    /* a[0]: 1 enable mobile data, 0 disable */
	GSI_MODEM_SET_AIRPLANE  = 2,    /* a[0]: 1 airplane on, 0 off */
	GSI_MODEM_REFRESH       = 3,    /* re-query telephony state immediately */

	/* darwin-modemd -> kernel */
	GSI_MODEM_READY         = 16,   /* body: struct gsi_modem_state (daemon online) */
	GSI_MODEM_STATE         = 17,   /* body: struct gsi_modem_state (state/link delta) */
	GSI_MODEM_GONE          = 18,   /* radio / RIL offline */
	GSI_MODEM_DONE          = 19,   /* a[0]: 0 ok or -errno */
};

struct gsi_modem_msg {
	uint32_t        magic;
	uint32_t        op;
	uint32_t        seq;
	uint32_t        length;
	int32_t         a[4];
};

struct gsi_modem_state {
	uint8_t         up;             /* daemon + telephony backend alive */
	uint8_t         registered;     /* registered on cellular voice/data network */
	uint8_t         sim_ready;      /* SIM present and ready */
	uint8_t         airplane;       /* airplane mode active */
	uint8_t         data_active;    /* cellular packet session active */
	uint8_t         bars;           /* 0..4 signal bars */
	uint8_t         radio;          /* QMI NAS radio: 4 GSM, 5 UMTS, 8 LTE, 12 NR */
	uint8_t         raw_ip;         /* 1 when Linux netdev carries raw IPv4/IPv6 without Ethernet hdr */
	int32_t         dbm;            /* RSSI/RSRP dBm; 0 if unknown */
	uint16_t        mcc;            /* numeric MCC */
	uint16_t        mnc;            /* numeric MNC */
	uint32_t        mtu;            /* interface MTU */
	int32_t         ifindex;        /* Linux netdev ifindex (<= 0 when no data iface) */
	uint32_t        ipv4;           /* IPv4 address (network byte order) */
	uint32_t        netmask;        /* IPv4 netmask (network byte order) */
	uint32_t        gateway;        /* IPv4 gateway (network byte order) */
	uint32_t        dns1;           /* Primary DNS (network byte order) */
	uint32_t        dns2;           /* Secondary DNS (network byte order) */
	char            ifname[16];     /* Linux netdev name (e.g. rmnet_data0) */
	char            operator_name[40];
	char            imei[24];
	char            iccid[24];
	char            phone_number[24];
};

_Static_assert(sizeof(struct gsi_modem_msg) == 32, "gsi_modem_msg layout mismatch");
_Static_assert(sizeof(struct gsi_modem_state) == 172, "gsi_modem_state layout mismatch");

#endif /* _GSI_MODEM_H_ */
