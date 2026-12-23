/* SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
 * Wi-Fi scan list: nl80211 on Linux, the Native Wifi API on Windows.
 *
 * Receive only. This file asks the driver which access points it can hear and
 * passes their beacons on. It never injects frames, deauthenticates clients or
 * captures handshakes. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "util.h"

#if defined(__linux__)

#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <net/if.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#define AU_NL_BUF (256 * 1024)
#define AU_MAX_WLAN 16

typedef struct au_nl {
  int fd;
  uint32_t seq;
  uint8_t *buf;
} au_nl;

typedef struct au_msg {
  struct nlmsghdr nh;
  struct genlmsghdr gh;
  uint8_t attrs[256];
} au_msg;

static int au_nl_open(au_nl *nl) {
  memset(nl, 0, sizeof *nl);
  nl->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
  if (nl->fd < 0) return au_errno();
  int size = 1 << 20;
  setsockopt(nl->fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
  struct sockaddr_nl me;
  memset(&me, 0, sizeof me);
  me.nl_family = AF_NETLINK;
  if (bind(nl->fd, (struct sockaddr *)&me, sizeof me) != 0) {
    int rc = au_errno();
    close(nl->fd);
    return rc;
  }
  nl->buf = (uint8_t *)malloc(AU_NL_BUF);
  if (nl->buf == NULL) {
    close(nl->fd);
    return AU_E_NOMEM;
  }
  return AU_OK;
}
static void au_nl_close(au_nl *nl) {
  free(nl->buf);
  close(nl->fd);
}

static void au_msg_init(au_msg *m, uint16_t family, uint8_t cmd, uint16_t flags, uint32_t seq) {
  memset(m, 0, sizeof *m);
  m->nh.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
  m->nh.nlmsg_type = family;
  m->nh.nlmsg_flags = (uint16_t)(NLM_F_REQUEST | flags);
  m->nh.nlmsg_seq = seq;
  m->gh.cmd = cmd;
  m->gh.version = 1;
}
static int au_msg_put(au_msg *m, uint16_t type, const void *data, size_t len) {
  size_t at = NLMSG_ALIGN(m->nh.nlmsg_len);
  size_t need = NLA_ALIGN(NLA_HDRLEN + len);
  if (at + need > sizeof *m) return AU_E_NOMEM;
  struct nlattr *a = (struct nlattr *)(void *)((uint8_t *)m + at);
  a->nla_type = type;
  a->nla_len = (uint16_t)(NLA_HDRLEN + len);
  if (len > 0) memcpy((uint8_t *)a + NLA_HDRLEN, data, len);
  m->nh.nlmsg_len = (uint32_t)(at + need);
  return AU_OK;
}

/* Bounds-checked attribute walk. */
typedef struct au_attr {
  uint16_t type;
  const uint8_t *data;
  size_t len;
} au_attr;
static int au_attr_next(const uint8_t **p, size_t *left, au_attr *out) {
  if (*left < NLA_HDRLEN) return 0;
  struct nlattr a;
  memcpy(&a, *p, sizeof a);
  if (a.nla_len < NLA_HDRLEN || a.nla_len > *left) return 0;
  out->type = a.nla_type & NLA_TYPE_MASK;
  out->data = *p + NLA_HDRLEN;
  out->len = (size_t)a.nla_len - NLA_HDRLEN;
  size_t step = NLA_ALIGN((size_t)a.nla_len);
  if (step > *left) step = *left;
  *p += step;
  *left -= step;
  return 1;
}
static uint32_t au_u32(const au_attr *a) {
  uint32_t v = 0;
  if (a->len >= 4) memcpy(&v, a->data, 4);
  return v;
}
static uint16_t au_u16(const au_attr *a) {
  uint16_t v = 0;
  if (a->len >= 2) memcpy(&v, a->data, 2);
  return v;
}

typedef int (*au_genl_cb)(void *ctx, uint8_t cmd, const uint8_t *attrs, size_t len);

/* Sends a request and feeds every answer to cb until DONE, ACK or an error. */
static int au_nl_run(au_nl *nl, au_msg *m, au_genl_cb cb, void *ctx, int timeout_ms) {
  uint32_t seq = m->nh.nlmsg_seq;
  if (send(nl->fd, m, m->nh.nlmsg_len, 0) < 0) return au_errno();
  int64_t deadline = au_now_us() + (int64_t)timeout_ms * 1000;
  for (;;) {
    int64_t left_us = deadline - au_now_us();
    if (left_us <= 0) return AU_E_TIMEOUT;
    struct pollfd p = {.fd = nl->fd, .events = POLLIN, .revents = 0};
    int rc = poll(&p, 1, (int)(left_us / 1000) + 1);
    if (rc < 0 && errno != EINTR) return au_errno();
    if (rc <= 0) continue;
    ssize_t got = recv(nl->fd, nl->buf, AU_NL_BUF, MSG_DONTWAIT);
    if (got < 0) {
      if (errno == EINTR || errno == EAGAIN) continue;
      return au_errno();
    }
    int left = (int)got;
    for (struct nlmsghdr *nh = (struct nlmsghdr *)(void *)nl->buf; NLMSG_OK(nh, left); nh = NLMSG_NEXT(nh, left)) {
      if (nh->nlmsg_seq != seq) continue;
      if (nh->nlmsg_type == NLMSG_DONE) return AU_OK;
      if (nh->nlmsg_type == NLMSG_ERROR) {
        if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) return AU_E_PROTOCOL;
        const struct nlmsgerr *e = (const struct nlmsgerr *)NLMSG_DATA(nh);
        if (e->error == 0) return AU_OK;
        errno = -e->error;
        return au_errno();
      }
      if (nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN)) continue;
      const struct genlmsghdr *gh = (const struct genlmsghdr *)NLMSG_DATA(nh);
      if (cb != NULL) {
        int stop = cb(ctx, gh->cmd, (const uint8_t *)gh + GENL_HDRLEN, nh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN));
        if (stop < 0) return stop;
      }
    }
  }
}

/* ---- family lookup ---- */
typedef struct au_family {
  uint16_t id;
  uint32_t scan_group;
} au_family;
static int au_on_family(void *ctx, uint8_t cmd, const uint8_t *p, size_t left) {
  au_family *f = (au_family *)ctx;
  au_attr a;
  (void)cmd;
  while (au_attr_next(&p, &left, &a)) {
    if (a.type == CTRL_ATTR_FAMILY_ID) f->id = au_u16(&a);
    if (a.type != CTRL_ATTR_MCAST_GROUPS) continue;
    const uint8_t *gp = a.data;
    size_t gl = a.len;
    au_attr grp;
    while (au_attr_next(&gp, &gl, &grp)) {
      const uint8_t *ip = grp.data;
      size_t il = grp.len;
      au_attr it;
      uint32_t id = 0;
      int is_scan = 0;
      while (au_attr_next(&ip, &il, &it)) {
        if (it.type == CTRL_ATTR_MCAST_GRP_ID) id = au_u32(&it);
        if (it.type == CTRL_ATTR_MCAST_GRP_NAME && it.len >= 5 && memcmp(it.data, "scan", 5) == 0) is_scan = 1;
      }
      if (is_scan) f->scan_group = id;
    }
  }
  return 0;
}
static int au_find_family(au_nl *nl, au_family *f) {
  au_msg m;
  memset(f, 0, sizeof *f);
  au_msg_init(&m, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, NLM_F_ACK, ++nl->seq);
  au_msg_put(&m, CTRL_ATTR_FAMILY_NAME, "nl80211", 8);
  int rc = au_nl_run(nl, &m, au_on_family, f, 2000);
  if (rc == -ENOENT) return AU_E_NODEV; /* no 802.11 support loaded */
  if (rc != AU_OK) return rc;
  return f->id != 0 ? AU_OK : AU_E_NODEV;
}

/* ---- interfaces ---- */
typedef struct au_wlans {
  uint32_t index[AU_MAX_WLAN];
  char name[AU_MAX_WLAN][AU_NAME_MAX];
  size_t n;
} au_wlans;
static int au_on_wlan(void *ctx, uint8_t cmd, const uint8_t *p, size_t left) {
  au_wlans *w = (au_wlans *)ctx;
  au_attr a;
  uint32_t index = 0, type = 0;
  char name[AU_NAME_MAX] = {0};
  if (cmd != NL80211_CMD_NEW_INTERFACE) return 0;
  while (au_attr_next(&p, &left, &a)) {
    if (a.type == NL80211_ATTR_IFINDEX) index = au_u32(&a);
    if (a.type == NL80211_ATTR_IFTYPE) type = au_u32(&a);
    if (a.type == NL80211_ATTR_IFNAME && a.len > 0) {
      size_t n = a.len < AU_NAME_MAX - 1 ? a.len : AU_NAME_MAX - 1;
      memcpy(name, a.data, n);
    }
  }
  if (index == 0 || w->n >= AU_MAX_WLAN) return 0;
  if (type != NL80211_IFTYPE_STATION && type != NL80211_IFTYPE_ADHOC && type != NL80211_IFTYPE_UNSPECIFIED) return 0;
  w->index[w->n] = index;
  memcpy(w->name[w->n], name, AU_NAME_MAX);
  w->n++;
  return 0;
}

/* ---- results ---- */
typedef struct au_dump {
  au_bss_cb cb;
  void *ctx;
  const char *iface;
} au_dump;
static int au_on_bss(void *ctx, uint8_t cmd, const uint8_t *p, size_t left) {
  const au_dump *d = (const au_dump *)ctx;
  au_attr a;
  if (cmd != NL80211_CMD_NEW_SCAN_RESULTS) return 0;
  while (au_attr_next(&p, &left, &a)) {
    if (a.type != NL80211_ATTR_BSS) continue;
    au_bss b;
    memset(&b, 0, sizeof b);
    b.signal_mbm = AU_SIGNAL_UNKNOWN;
    au_copy_name(b.iface, d->iface);
    const uint8_t *bp = a.data;
    size_t bl = a.len;
    au_attr it;
    const uint8_t *beacon = NULL;
    size_t beacon_len = 0;
    int have_bssid = 0;
    while (au_attr_next(&bp, &bl, &it)) {
      switch (it.type) {
        case NL80211_BSS_BSSID:
          if (it.len == 6) {
            memcpy(b.bssid, it.data, 6);
            have_bssid = 1;
          }
          break;
        case NL80211_BSS_FREQUENCY: b.freq_mhz = au_u32(&it); break;
        case NL80211_BSS_BEACON_INTERVAL: b.beacon_interval = au_u16(&it); break;
        case NL80211_BSS_CAPABILITY: b.capability = au_u16(&it); break;
        case NL80211_BSS_SIGNAL_MBM: b.signal_mbm = (int32_t)au_u32(&it); break;
        case NL80211_BSS_SIGNAL_UNSPEC: /* 0..100, mapped to a rough dBm value */
          if (it.len >= 1 && b.signal_mbm == AU_SIGNAL_UNKNOWN) b.signal_mbm = -10000 + it.data[0] * 50;
          break;
        case NL80211_BSS_SEEN_MS_AGO: b.seen_ms_ago = au_u32(&it); break;
        case NL80211_BSS_STATUS: b.associated = au_u32(&it) == NL80211_BSS_STATUS_ASSOCIATED; break;
        case NL80211_BSS_INFORMATION_ELEMENTS:
          b.ies = it.data;
          b.ies_len = it.len;
          break;
        case NL80211_BSS_BEACON_IES:
          beacon = it.data;
          beacon_len = it.len;
          break;
        default: break;
      }
    }
    if (b.ies == NULL) {
      b.ies = beacon;
      b.ies_len = beacon_len;
    }
    if (have_bssid) d->cb(d->ctx, &b);
  }
  return 0;
}

/* Waits on the multicast group until the scan on this interface finishes. */
static int au_wait_scan(int fd, uint8_t *buf, uint16_t family, uint32_t ifindex, int timeout_ms) {
  int64_t deadline = au_now_us() + (int64_t)timeout_ms * 1000;
  for (;;) {
    int64_t left_us = deadline - au_now_us();
    if (left_us <= 0) return AU_E_TIMEOUT;
    struct pollfd p = {.fd = fd, .events = POLLIN, .revents = 0};
    int rc = poll(&p, 1, (int)(left_us / 1000) + 1);
    if (rc < 0 && errno != EINTR) return au_errno();
    if (rc <= 0) continue;
    ssize_t got = recv(fd, buf, AU_NL_BUF, MSG_DONTWAIT);
    if (got <= 0) continue;
    int left = (int)got;
    for (struct nlmsghdr *nh = (struct nlmsghdr *)(void *)buf; NLMSG_OK(nh, left); nh = NLMSG_NEXT(nh, left)) {
      if (nh->nlmsg_type != family || nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN)) continue;
      const struct genlmsghdr *gh = (const struct genlmsghdr *)NLMSG_DATA(nh);
      if (gh->cmd != NL80211_CMD_NEW_SCAN_RESULTS && gh->cmd != NL80211_CMD_SCAN_ABORTED) continue;
      const uint8_t *ap = (const uint8_t *)gh + GENL_HDRLEN;
      size_t al = nh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
      au_attr a;
      while (au_attr_next(&ap, &al, &a))
        if (a.type == NL80211_ATTR_IFINDEX && au_u32(&a) == ifindex)
          return gh->cmd == NL80211_CMD_SCAN_ABORTED ? AU_E_TIMEOUT : AU_OK;
    }
  }
}

static int au_trigger(au_nl *nl, const au_family *f, uint32_t ifindex, int active, int timeout_ms) {
  int mc = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
  if (mc < 0) return au_errno();
  struct sockaddr_nl me;
  memset(&me, 0, sizeof me);
  me.nl_family = AF_NETLINK;
  int rc = AU_OK;
  if (bind(mc, (struct sockaddr *)&me, sizeof me) != 0 ||
      (f->scan_group != 0 && setsockopt(mc, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &f->scan_group, sizeof f->scan_group) != 0))
    rc = au_errno();
  if (rc == AU_OK) {
    au_msg m;
    au_msg_init(&m, f->id, NL80211_CMD_TRIGGER_SCAN, NLM_F_ACK, ++nl->seq);
    au_msg_put(&m, NL80211_ATTR_IFINDEX, &ifindex, sizeof ifindex);
    if (active > 1) {
      /* A nested list holding one empty SSID: a wildcard probe request, the
       * same thing every phone sends. Without it the scan only listens. */
      struct nlattr empty = {.nla_len = NLA_HDRLEN, .nla_type = 1};
      au_msg_put(&m, NL80211_ATTR_SCAN_SSIDS | NLA_F_NESTED, &empty, sizeof empty);
    }
    rc = au_nl_run(nl, &m, NULL, NULL, 3000);
    if (rc == AU_OK || rc == -EBUSY) rc = au_wait_scan(mc, nl->buf, f->id, ifindex, timeout_ms);
  }
  close(mc);
  return rc;
}

int au_wifi_scan(const char *iface, int active, int timeout_ms, au_bss_cb cb, void *ctx, int *out_cached) {
  au_nl nl;
  au_family fam;
  au_wlans wlans;
  *out_cached = active == 0;
  int rc = au_nl_open(&nl);
  if (rc != AU_OK) return rc;
  rc = au_find_family(&nl, &fam);
  if (rc != AU_OK) goto out;
  memset(&wlans, 0, sizeof wlans);
  au_msg m;
  au_msg_init(&m, fam.id, NL80211_CMD_GET_INTERFACE, NLM_F_DUMP, ++nl.seq);
  rc = au_nl_run(&nl, &m, au_on_wlan, &wlans, 3000);
  if (rc != AU_OK) goto out;
  int matched = 0;
  for (size_t i = 0; i < wlans.n; i++) {
    if (iface != NULL && iface[0] != '\0' && strcmp(iface, wlans.name[i]) != 0) continue;
    matched = 1;
    if (active > 0 && au_trigger(&nl, &fam, wlans.index[i], active, timeout_ms) != AU_OK) *out_cached = 1;
    au_dump d = {.cb = cb, .ctx = ctx, .iface = wlans.name[i]};
    au_msg_init(&m, fam.id, NL80211_CMD_GET_SCAN, NLM_F_DUMP, ++nl.seq);
    au_msg_put(&m, NL80211_ATTR_IFINDEX, &wlans.index[i], sizeof wlans.index[i]);
    rc = au_nl_run(&nl, &m, au_on_bss, &d, 5000);
    if (rc != AU_OK) break;
  }
  if (!matched) rc = AU_E_NODEV;
out:
  au_nl_close(&nl);
  return rc;
}

#elif defined(_WIN32)

#include <winsock2.h>
#include <windows.h>
#include <wlanapi.h>

/* wlanapi.dll does not exist on Windows Server without the WLAN feature, so it
 * is resolved at run time instead of being linked. */
typedef DWORD(WINAPI *au_open_fn)(DWORD, PVOID, PDWORD, PHANDLE);
typedef DWORD(WINAPI *au_close_fn)(HANDLE, PVOID);
typedef DWORD(WINAPI *au_enum_fn)(HANDLE, PVOID, PWLAN_INTERFACE_INFO_LIST *);
typedef DWORD(WINAPI *au_scan_fn)(HANDLE, CONST GUID *, CONST PDOT11_SSID, CONST PWLAN_RAW_DATA, PVOID);
typedef DWORD(WINAPI *au_bss_fn)(HANDLE, CONST GUID *, CONST PDOT11_SSID, DOT11_BSS_TYPE, BOOL, PVOID, PWLAN_BSS_LIST *);
typedef DWORD(WINAPI *au_query_fn)(HANDLE, CONST GUID *, WLAN_INTF_OPCODE, PVOID, PDWORD, PVOID *, PWLAN_OPCODE_VALUE_TYPE);
typedef VOID(WINAPI *au_free_fn)(PVOID);

static FARPROC au_sym(HMODULE dll, const char *name) { return GetProcAddress(dll, name); }

int au_wifi_scan(const char *iface, int active, int timeout_ms, au_bss_cb cb, void *ctx, int *out_cached) {
  *out_cached = active == 0;
  HMODULE dll = LoadLibraryExA("wlanapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (dll == NULL) return AU_E_NODEV;
  union { FARPROC raw; au_open_fn fn; } p_open = {au_sym(dll, "WlanOpenHandle")};
  union { FARPROC raw; au_close_fn fn; } p_close = {au_sym(dll, "WlanCloseHandle")};
  union { FARPROC raw; au_enum_fn fn; } p_enum = {au_sym(dll, "WlanEnumInterfaces")};
  union { FARPROC raw; au_scan_fn fn; } p_scan = {au_sym(dll, "WlanScan")};
  union { FARPROC raw; au_bss_fn fn; } p_bss = {au_sym(dll, "WlanGetNetworkBssList")};
  union { FARPROC raw; au_query_fn fn; } p_query = {au_sym(dll, "WlanQueryInterface")};
  union { FARPROC raw; au_free_fn fn; } p_free = {au_sym(dll, "WlanFreeMemory")};
  int rc = AU_E_UNSUPPORTED;
  HANDLE h = NULL;
  PWLAN_INTERFACE_INFO_LIST list = NULL;
  if (!p_open.raw || !p_close.raw || !p_enum.raw || !p_scan.raw || !p_bss.raw || !p_query.raw || !p_free.raw) goto unload;
  DWORD ver = 0;
  DWORD err = p_open.fn(2, NULL, &ver, &h);
  if (err != ERROR_SUCCESS) {
    rc = err == ERROR_SERVICE_NOT_ACTIVE ? AU_E_NODEV : err == ERROR_ACCESS_DENIED ? AU_E_PERMISSION : -(int)err;
    goto unload;
  }
  err = p_enum.fn(h, NULL, &list);
  if (err != ERROR_SUCCESS || list->dwNumberOfItems == 0) {
    rc = err == ERROR_SUCCESS ? AU_E_NODEV : -(int)err;
    goto done;
  }
  if (active > 0) {
    int ok = 0;
    for (DWORD i = 0; i < list->dwNumberOfItems; i++)
      if (p_scan.fn(h, &list->InterfaceInfo[i].InterfaceGuid, NULL, NULL, NULL) == ERROR_SUCCESS) ok = 1;
    if (ok)
      Sleep((DWORD)(timeout_ms < 4000 ? timeout_ms : 4000)); /* drivers must finish within 4 s */
    else
      *out_cached = 1;
  }
  rc = AU_E_NODEV;
  for (DWORD i = 0; i < list->dwNumberOfItems; i++) {
    const WLAN_INTERFACE_INFO *info = &list->InterfaceInfo[i];
    char desc[AU_NAME_MAX * 4] = {0};
    WideCharToMultiByte(CP_UTF8, 0, info->strInterfaceDescription, -1, desc, (int)sizeof desc - 1, NULL, NULL);
    if (iface != NULL && iface[0] != '\0' && strcmp(iface, desc) != 0) continue;
    uint8_t current[6] = {0};
    PWLAN_CONNECTION_ATTRIBUTES conn = NULL;
    DWORD size = 0;
    if (p_query.fn(h, &info->InterfaceGuid, wlan_intf_opcode_current_connection, NULL, &size, (PVOID *)&conn, NULL) == ERROR_SUCCESS && conn != NULL) {
      memcpy(current, conn->wlanAssociationAttributes.dot11Bssid, 6);
      p_free.fn(conn);
    }
    PWLAN_BSS_LIST bss = NULL;
    err = p_bss.fn(h, &info->InterfaceGuid, NULL, dot11_BSS_type_any, FALSE, NULL, &bss);
    if (err != ERROR_SUCCESS) {
      rc = err == ERROR_ACCESS_DENIED ? AU_E_PERMISSION : -(int)err;
      continue;
    }
    rc = AU_OK;
    for (DWORD k = 0; k < bss->dwNumberOfItems; k++) {
      const WLAN_BSS_ENTRY *e = &bss->wlanBssEntries[k];
      const uint8_t *end = (const uint8_t *)bss + bss->dwTotalSize;
      au_bss b;
      memset(&b, 0, sizeof b);
      au_copy_name(b.iface, desc);
      memcpy(b.bssid, e->dot11Bssid, 6);
      b.associated = memcmp(b.bssid, current, 6) == 0;
      b.freq_mhz = e->ulChCenterFrequency / 1000;
      b.signal_mbm = (int32_t)e->lRssi * 100;
      b.capability = e->usCapabilityInformation;
      b.beacon_interval = e->usBeaconPeriod;
      const uint8_t *ies = (const uint8_t *)e + e->ulIeOffset;
      if (ies <= end && e->ulIeSize <= (size_t)(end - ies)) {
        b.ies = ies;
        b.ies_len = e->ulIeSize;
      }
      cb(ctx, &b);
    }
    p_free.fn(bss);
  }
done:
  if (list != NULL) p_free.fn(list);
  p_close.fn(h, NULL);
unload:
  FreeLibrary(dll);
  return rc;
}

#else

int au_wifi_scan(const char *iface, int active, int timeout_ms, au_bss_cb cb, void *ctx, int *out_cached) {
  (void)iface;
  (void)active;
  (void)timeout_ms;
  (void)cb;
  (void)ctx;
  *out_cached = 1;
  return AU_E_UNSUPPORTED;
}

#endif
