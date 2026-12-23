/* SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
 *
 * aunet - the C layer of the AuRecon engine.
 *
 * Its only job is talking to the operating system: interfaces, the neighbour
 * table, ICMP echo, raw TCP and the Wi-Fi scan list. It never interprets data
 * that arrives from the network beyond fixed-size headers. Anything variable
 * and attacker-controlled (802.11 information elements, banners, DNS, HTTP)
 * is handed to the Rust side as an opaque buffer and parsed there.
 */
#ifndef AUNET_H
#define AUNET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return values: 0 on success, one of these, or a negated OS error code. */
#define AU_OK 0
#define AU_E_UNSUPPORTED (-10001)
#define AU_E_PERMISSION (-10002)
#define AU_E_NODEV (-10003)
#define AU_E_TIMEOUT (-10004)
#define AU_E_NOMEM (-10005)
#define AU_E_PROTOCOL (-10006)

#define AU_NAME_MAX 64

/* ---- interfaces: one callback per address ------------------------------ */
#define AU_IF_UP 1u
#define AU_IF_LOOPBACK 2u
#define AU_IF_RUNNING 4u

typedef struct au_iface {
  char name[AU_NAME_MAX];
  uint32_t index;
  uint32_t mtu;
  uint32_t flags;
  uint8_t family; /* 4 or 6 */
  uint8_t prefix;
  uint8_t has_mac;
  uint8_t mac[6];
  uint8_t addr[16]; /* network byte order, IPv4 uses the first four bytes */
} au_iface;
typedef void (*au_iface_cb)(void *ctx, const au_iface *item);
int au_iface_list(au_iface_cb cb, void *ctx);

/* IPv4 default gateway, network byte order. */
int au_default_gateway(uint8_t out_addr[4], char out_iface[AU_NAME_MAX]);

/* ---- neighbour (ARP/NDP) table ----------------------------------------- */
typedef struct au_neigh {
  char iface[AU_NAME_MAX];
  uint8_t family;
  uint8_t mac[6];
  uint8_t addr[16];
} au_neigh;
typedef void (*au_neigh_cb)(void *ctx, const au_neigh *item);
int au_neigh_list(au_neigh_cb cb, void *ctx);

/* ---- ICMP echo sweep (IPv4) -------------------------------------------- */
typedef struct au_echo {
  uint32_t ip_be;
  int32_t rtt_us; /* -1 while no reply was seen */
  int32_t ttl;    /* -1 when the OS does not report it */
} au_echo;
/* items[].ip_be is read, the other members are written. n <= 65535. */
int au_ping_sweep(au_echo *items, size_t n, int rounds, int timeout_ms, int gap_us);

/* ---- half-open TCP scan (Linux, needs CAP_NET_RAW) --------------------- */
typedef struct au_syn au_syn;
#define AU_SYN_OPEN 1
#define AU_SYN_CLOSED 2
typedef struct au_syn_reply {
  uint32_t ip_be;
  uint16_t port;
  uint8_t state;
  uint8_t ttl;
} au_syn_reply;
int au_syn_open(au_syn **out);
int au_syn_send(au_syn *s, uint32_t ip_be, uint16_t port);
/* Returns the number of replies stored, 0 on timeout, or a negative error. */
int au_syn_recv(au_syn *s, int timeout_ms, au_syn_reply *out, int max);
void au_syn_close(au_syn *s);

/* ---- UDP traceroute without root (Linux) ------------------------------- */
typedef struct au_hop {
  int32_t ttl;
  int32_t rtt_us; /* -1 when nobody answered */
  uint32_t ip_be; /* 0 when nobody answered */
  int32_t reached;
} au_hop;
int au_trace_probe(uint32_t ip_be, int ttl, int timeout_ms, au_hop *out);

/* ---- Wi-Fi scan list --------------------------------------------------- */
#define AU_SIGNAL_UNKNOWN INT32_MIN
typedef struct au_bss {
  char iface[AU_NAME_MAX];
  uint8_t bssid[6];
  uint8_t associated;
  uint32_t freq_mhz;
  int32_t signal_mbm; /* 1/100 dBm */
  uint16_t capability;
  uint16_t beacon_interval;
  uint32_t seen_ms_ago;
  const uint8_t *ies; /* raw information elements, valid during the callback */
  size_t ies_len;
} au_bss;
typedef void (*au_bss_cb)(void *ctx, const au_bss *item);
/* iface may be NULL (all wireless interfaces). With active != 0 a fresh scan
 * is requested first; if that is not permitted the cached list is returned
 * and *out_cached is set to 1. */
int au_wifi_scan(const char *iface, int active, int timeout_ms, au_bss_cb cb, void *ctx,
                 int *out_cached);

#ifdef __cplusplus
}
#endif
#endif /* AUNET_H */
