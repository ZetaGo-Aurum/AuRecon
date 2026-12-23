/* SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
 * Network interfaces and the IPv4 default gateway. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "util.h"

#if defined(_WIN32)

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <stdlib.h>

static IP_ADAPTER_ADDRESSES *au_adapters(int *err) {
  ULONG size = 32 * 1024;
  IP_ADAPTER_ADDRESSES *list = NULL;
  *err = AU_OK;
  for (int attempt = 0; attempt < 4; attempt++) {
    list = (IP_ADAPTER_ADDRESSES *)malloc(size);
    if (list == NULL) {
      *err = AU_E_NOMEM;
      return NULL;
    }
    ULONG rc = GetAdaptersAddresses(
        AF_UNSPEC,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER |
            GAA_FLAG_INCLUDE_GATEWAYS,
        NULL, list, &size);
    if (rc == NO_ERROR) return list;
    free(list);
    if (rc != ERROR_BUFFER_OVERFLOW) {
      *err = -(int)rc;
      return NULL;
    }
  }
  *err = AU_E_NOMEM;
  return NULL;
}

int au_iface_list(au_iface_cb cb, void *ctx) {
  int err;
  IP_ADAPTER_ADDRESSES *list = au_adapters(&err);
  if (list == NULL) return err;
  for (IP_ADAPTER_ADDRESSES *a = list; a != NULL; a = a->Next) {
    for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u != NULL; u = u->Next) {
      const struct sockaddr *sa = u->Address.lpSockaddr;
      au_iface item;
      memset(&item, 0, sizeof item);
      char name[AU_NAME_MAX * 4] = {0};
      WideCharToMultiByte(CP_UTF8, 0, a->FriendlyName, -1, name, (int)sizeof name - 1, NULL, NULL);
      au_copy_name(item.name, name);
      item.index = a->IfIndex ? a->IfIndex : a->Ipv6IfIndex;
      item.mtu = (uint32_t)a->Mtu;
      if (a->OperStatus == IfOperStatusUp) item.flags |= AU_IF_UP | AU_IF_RUNNING;
      if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) item.flags |= AU_IF_LOOPBACK;
      if (a->PhysicalAddressLength == 6) {
        memcpy(item.mac, a->PhysicalAddress, 6);
        item.has_mac = 1;
      }
      item.prefix = u->OnLinkPrefixLength;
      if (sa->sa_family == AF_INET) {
        item.family = 4;
        memcpy(item.addr, &((const struct sockaddr_in *)sa)->sin_addr, 4);
      } else if (sa->sa_family == AF_INET6) {
        item.family = 6;
        memcpy(item.addr, &((const struct sockaddr_in6 *)sa)->sin6_addr, 16);
      } else {
        continue;
      }
      cb(ctx, &item);
    }
  }
  free(list);
  return AU_OK;
}

int au_default_gateway(uint8_t out_addr[4], char out_iface[AU_NAME_MAX]) {
  int err;
  int found = AU_E_NODEV;
  ULONG best_metric = (ULONG)-1;
  IP_ADAPTER_ADDRESSES *list = au_adapters(&err);
  if (list == NULL) return err;
  for (IP_ADAPTER_ADDRESSES *a = list; a != NULL; a = a->Next) {
    if (a->OperStatus != IfOperStatusUp) continue;
    for (IP_ADAPTER_GATEWAY_ADDRESS *g = a->FirstGatewayAddress; g != NULL; g = g->Next) {
      const struct sockaddr *sa = g->Address.lpSockaddr;
      if (sa->sa_family != AF_INET || a->Ipv4Metric >= best_metric) continue;
      char name[AU_NAME_MAX * 4] = {0};
      best_metric = a->Ipv4Metric;
      memcpy(out_addr, &((const struct sockaddr_in *)sa)->sin_addr, 4);
      WideCharToMultiByte(CP_UTF8, 0, a->FriendlyName, -1, name, (int)sizeof name - 1, NULL, NULL);
      au_copy_name(out_iface, name);
      found = AU_OK;
    }
  }
  free(list);
  return found;
}

#else /* POSIX */

#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/if_packet.h>
#define AU_LINK_FAMILY AF_PACKET
#else
#include <net/if_dl.h>
#include <net/route.h>
#include <sys/sysctl.h>
#define AU_LINK_FAMILY AF_LINK
#endif

/* Hardware address of an interface from the same getifaddrs() list. */
static int au_find_mac(const struct ifaddrs *list, const char *name, uint8_t mac[6]) {
  for (const struct ifaddrs *i = list; i != NULL; i = i->ifa_next) {
    if (i->ifa_addr == NULL || i->ifa_addr->sa_family != AU_LINK_FAMILY) continue;
    if (strcmp(i->ifa_name, name) != 0) continue;
#if defined(__linux__)
    const struct sockaddr_ll *ll = (const struct sockaddr_ll *)(const void *)i->ifa_addr;
    if (ll->sll_halen != 6) return 0;
    memcpy(mac, ll->sll_addr, 6);
#else
    const struct sockaddr_dl *dl = (const struct sockaddr_dl *)(const void *)i->ifa_addr;
    if (dl->sdl_alen != 6) return 0;
    memcpy(mac, LLADDR(dl), 6);
#endif
    static const uint8_t zero[6] = {0};
    return memcmp(mac, zero, 6) != 0;
  }
  return 0;
}

int au_iface_list(au_iface_cb cb, void *ctx) {
  struct ifaddrs *list = NULL;
  if (getifaddrs(&list) != 0) return au_errno();
  int sock = socket(AF_INET, SOCK_DGRAM, 0);
  for (const struct ifaddrs *i = list; i != NULL; i = i->ifa_next) {
    if (i->ifa_addr == NULL) continue;
    int family = i->ifa_addr->sa_family;
    if (family != AF_INET && family != AF_INET6) continue;
    au_iface item;
    memset(&item, 0, sizeof item);
    au_copy_name(item.name, i->ifa_name);
    item.index = if_nametoindex(i->ifa_name);
    if (i->ifa_flags & IFF_UP) item.flags |= AU_IF_UP;
    if (i->ifa_flags & IFF_LOOPBACK) item.flags |= AU_IF_LOOPBACK;
    if (i->ifa_flags & IFF_RUNNING) item.flags |= AU_IF_RUNNING;
    item.has_mac = (uint8_t)au_find_mac(list, i->ifa_name, item.mac);
    if (sock >= 0) {
      struct ifreq req;
      memset(&req, 0, sizeof req);
      snprintf(req.ifr_name, sizeof req.ifr_name, "%s", i->ifa_name);
      if (ioctl(sock, SIOCGIFMTU, &req) == 0) item.mtu = (uint32_t)req.ifr_mtu;
    }
    if (family == AF_INET) {
      item.family = 4;
      memcpy(item.addr, &((const struct sockaddr_in *)(const void *)i->ifa_addr)->sin_addr, 4);
      if (i->ifa_netmask != NULL)
        item.prefix = au_prefix_len(
            (const uint8_t *)&((const struct sockaddr_in *)(const void *)i->ifa_netmask)->sin_addr, 4);
    } else {
      item.family = 6;
      memcpy(item.addr, &((const struct sockaddr_in6 *)(const void *)i->ifa_addr)->sin6_addr, 16);
      if (i->ifa_netmask != NULL)
        item.prefix = au_prefix_len(
            (const uint8_t *)&((const struct sockaddr_in6 *)(const void *)i->ifa_netmask)->sin6_addr, 16);
    }
    cb(ctx, &item);
  }
  if (sock >= 0) close(sock);
  freeifaddrs(list);
  return AU_OK;
}

#if defined(__linux__)

int au_default_gateway(uint8_t out_addr[4], char out_iface[AU_NAME_MAX]) {
  FILE *f = fopen("/proc/net/route", "re");
  if (f == NULL) return au_errno();
  char line[512];
  int rc = AU_E_NODEV;
  unsigned best = 0xffffffffu;
  while (fgets(line, sizeof line, f) != NULL) {
    char name[AU_NAME_MAX];
    unsigned dst, gw, flags, metric, mask;
    int refcnt, use;
    if (sscanf(line, "%63s %x %x %x %d %d %u %x", name, &dst, &gw, &flags, &refcnt, &use, &metric,
               &mask) != 8)
      continue;
    if (dst != 0 || mask != 0 || !(flags & 0x2u) || metric >= best) continue;
    best = metric;
    uint32_t raw = (uint32_t)gw; /* printed in host order of a big-endian value */
    memcpy(out_addr, &raw, 4);
    au_copy_name(out_iface, name);
    rc = AU_OK;
  }
  fclose(f);
  return rc;
}

#else /* BSD family, including macOS */

#define AU_SA_ROUND(len) ((len) > 0 ? (1 + (((size_t)(len) - 1) | (sizeof(uint32_t) - 1))) : sizeof(uint32_t))

int au_default_gateway(uint8_t out_addr[4], char out_iface[AU_NAME_MAX]) {
  int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_GATEWAY};
  size_t len = 0;
  if (sysctl(mib, 6, NULL, &len, NULL, 0) != 0) return au_errno();
  if (len == 0) return AU_E_NODEV;
  len += len / 4 + 512;
  char *buf = (char *)malloc(len);
  if (buf == NULL) return AU_E_NOMEM;
  if (sysctl(mib, 6, buf, &len, NULL, 0) != 0) {
    int rc = au_errno();
    free(buf);
    return rc;
  }
  int rc = AU_E_NODEV;
  for (char *p = buf; p + sizeof(struct rt_msghdr) <= buf + len;) {
    struct rt_msghdr *rt = (struct rt_msghdr *)(void *)p;
    if (rt->rtm_msglen == 0) break;
    char *end = p + rt->rtm_msglen;
    if (end > buf + len) break;
    char *sa_ptr = (char *)(rt + 1);
    const struct sockaddr *dst = NULL, *gw = NULL;
    for (int i = 0; i < RTAX_MAX && sa_ptr + 2 <= end; i++) {
      if (!(rt->rtm_addrs & (1 << i))) continue;
      const struct sockaddr *sa = (const struct sockaddr *)(void *)sa_ptr;
      if (i == RTAX_DST) dst = sa;
      if (i == RTAX_GATEWAY) gw = sa;
      sa_ptr += AU_SA_ROUND(sa->sa_len);
    }
    if (dst != NULL && gw != NULL && gw->sa_family == AF_INET &&
        (const char *)gw + sizeof(struct sockaddr_in) <= end &&
        (dst->sa_len == 0 ||
         ((const char *)dst + sizeof(struct sockaddr_in) <= end &&
          ((const struct sockaddr_in *)(const void *)dst)->sin_addr.s_addr == 0))) {
      char name[IF_NAMESIZE] = {0};
      memcpy(out_addr, &((const struct sockaddr_in *)(const void *)gw)->sin_addr, 4);
      if_indextoname(rt->rtm_index, name);
      au_copy_name(out_iface, name);
      rc = AU_OK;
      break;
    }
    p = end;
  }
  free(buf);
  return rc;
}

#endif
#endif /* POSIX */
