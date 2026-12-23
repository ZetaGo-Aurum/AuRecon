/* SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
 * The kernel's neighbour table: which MAC address answered for which IP. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "util.h"

static int au_mac_usable(const uint8_t mac[6]) {
  static const uint8_t zero[6] = {0};
  static const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  return memcmp(mac, zero, 6) != 0 && memcmp(mac, bcast, 6) != 0;
}

#if defined(__linux__)

#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <arpa/inet.h>

/* Older kernels and Android refuse the netlink dump; /proc may still work. */
static int au_neigh_proc(au_neigh_cb cb, void *ctx) {
  FILE *f = fopen("/proc/net/arp", "re");
  if (f == NULL) return au_errno();
  char line[512];
  if (fgets(line, sizeof line, f) == NULL) {
    fclose(f);
    return AU_OK;
  }
  while (fgets(line, sizeof line, f) != NULL) {
    char ip[64], mac[32], mask[64], dev[AU_NAME_MAX];
    unsigned type, flags, m[6];
    if (sscanf(line, "%63s 0x%x 0x%x %31s %63s %63s", ip, &type, &flags, mac, mask, dev) != 6) continue;
    if (!(flags & 0x2u)) continue; /* ATF_COM: entry is complete */
    if (sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) continue;
    au_neigh item;
    memset(&item, 0, sizeof item);
    item.family = 4;
    if (inet_pton(AF_INET, ip, item.addr) != 1) continue;
    for (int i = 0; i < 6; i++) item.mac[i] = (uint8_t)m[i];
    if (!au_mac_usable(item.mac)) continue;
    au_copy_name(item.iface, dev);
    cb(ctx, &item);
  }
  fclose(f);
  return AU_OK;
}

int au_neigh_list(au_neigh_cb cb, void *ctx) {
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) return au_neigh_proc(cb, ctx);
  struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  struct {
    struct nlmsghdr nh;
    struct ndmsg nd;
  } req;
  memset(&req, 0, sizeof req);
  req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
  req.nh.nlmsg_type = RTM_GETNEIGH;
  req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  req.nh.nlmsg_seq = 1;
  if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
    close(fd);
    return au_neigh_proc(cb, ctx);
  }
  const size_t cap = 64 * 1024;
  char *buf = (char *)malloc(cap);
  if (buf == NULL) {
    close(fd);
    return AU_E_NOMEM;
  }
  int rc = AU_OK, done = 0;
  while (!done) {
    ssize_t got = recv(fd, buf, cap, 0);
    if (got <= 0) {
      rc = au_neigh_proc(cb, ctx);
      break;
    }
    int left = (int)got;
    for (struct nlmsghdr *nh = (struct nlmsghdr *)(void *)buf; NLMSG_OK(nh, left); nh = NLMSG_NEXT(nh, left)) {
      if (nh->nlmsg_type == NLMSG_DONE) {
        done = 1;
        break;
      }
      if (nh->nlmsg_type == NLMSG_ERROR) {
        rc = au_neigh_proc(cb, ctx);
        done = 1;
        break;
      }
      if (nh->nlmsg_type != RTM_NEWNEIGH || nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ndmsg))) continue;
      const struct ndmsg *nd = (const struct ndmsg *)NLMSG_DATA(nh);
      if (nd->ndm_state & (NUD_FAILED | NUD_INCOMPLETE | NUD_NOARP | NUD_NONE)) continue;
      au_neigh item;
      memset(&item, 0, sizeof item);
      int have_ip = 0, have_mac = 0;
      int alen = (int)(nh->nlmsg_len - NLMSG_LENGTH(sizeof(struct ndmsg)));
      const struct rtattr *a = (const struct rtattr *)(const void *)((const char *)nd + NLMSG_ALIGN(sizeof(struct ndmsg)));
      for (; RTA_OK(a, alen); a = RTA_NEXT(a, alen)) {
        size_t plen = RTA_PAYLOAD(a);
        if (a->rta_type == NDA_DST && (plen == 4 || plen == 16)) {
          item.family = plen == 4 ? 4 : 6;
          memcpy(item.addr, RTA_DATA(a), plen);
          have_ip = 1;
        } else if (a->rta_type == NDA_LLADDR && plen == 6) {
          memcpy(item.mac, RTA_DATA(a), 6);
          have_mac = 1;
        }
      }
      if (!have_ip || !have_mac || !au_mac_usable(item.mac)) continue;
      char name[IF_NAMESIZE] = {0};
      if (if_indextoname((unsigned)nd->ndm_ifindex, name) != NULL) au_copy_name(item.iface, name);
      cb(ctx, &item);
    }
  }
  free(buf);
  close(fd);
  return rc;
}

#elif defined(_WIN32)

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <stdio.h>

int au_neigh_list(au_neigh_cb cb, void *ctx) {
  MIB_IPNET_TABLE2 *table = NULL;
  DWORD rc = GetIpNetTable2(AF_UNSPEC, &table);
  if (rc != NO_ERROR) return -(int)rc;
  for (ULONG i = 0; i < table->NumEntries; i++) {
    const MIB_IPNET_ROW2 *row = &table->Table[i];
    if (row->PhysicalAddressLength != 6 || row->State == NlnsUnreachable || row->State == NlnsIncomplete) continue;
    au_neigh item;
    memset(&item, 0, sizeof item);
    memcpy(item.mac, row->PhysicalAddress, 6);
    if (!au_mac_usable(item.mac) || (item.mac[0] & 1)) continue; /* skip multicast */
    if (row->Address.si_family == AF_INET) {
      item.family = 4;
      memcpy(item.addr, &row->Address.Ipv4.sin_addr, 4);
    } else if (row->Address.si_family == AF_INET6) {
      item.family = 6;
      memcpy(item.addr, &row->Address.Ipv6.sin6_addr, 16);
    } else {
      continue;
    }
    snprintf(item.iface, sizeof item.iface, "if%lu", (unsigned long)row->InterfaceIndex);
    cb(ctx, &item);
  }
  FreeMibTable(table);
  return AU_OK;
}

#elif defined(__APPLE__)

#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/types.h>

#define AU_SA_ROUND(len) ((len) > 0 ? (1 + (((size_t)(len) - 1) | (sizeof(uint32_t) - 1))) : sizeof(uint32_t))

int au_neigh_list(au_neigh_cb cb, void *ctx) {
  int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO};
  size_t len = 0;
  if (sysctl(mib, 6, NULL, &len, NULL, 0) != 0) return au_errno();
  if (len == 0) return AU_OK;
  len += len / 4 + 512;
  char *buf = (char *)malloc(len);
  if (buf == NULL) return AU_E_NOMEM;
  if (sysctl(mib, 6, buf, &len, NULL, 0) != 0) {
    int rc = au_errno();
    free(buf);
    return rc;
  }
  for (char *p = buf; p + sizeof(struct rt_msghdr) <= buf + len;) {
    const struct rt_msghdr *rt = (const struct rt_msghdr *)(void *)p;
    if (rt->rtm_msglen == 0) break;
    char *end = p + rt->rtm_msglen;
    if (end > buf + len) break;
    const char *sa_ptr = (const char *)(rt + 1);
    if (sa_ptr + sizeof(struct sockaddr_in) <= end) {
      const struct sockaddr_in *sin = (const struct sockaddr_in *)(const void *)sa_ptr;
      const char *dl_ptr = sa_ptr + AU_SA_ROUND(sin->sin_len);
      if (sin->sin_family == AF_INET && dl_ptr + offsetof(struct sockaddr_dl, sdl_data) <= end) {
        const struct sockaddr_dl *dl = (const struct sockaddr_dl *)(const void *)dl_ptr;
        const char *mac = dl->sdl_data + dl->sdl_nlen;
        if (dl->sdl_family == AF_LINK && dl->sdl_alen == 6 && mac + 6 <= end) {
          au_neigh item;
          char name[IF_NAMESIZE] = {0};
          memset(&item, 0, sizeof item);
          item.family = 4;
          memcpy(item.addr, &sin->sin_addr, 4);
          memcpy(item.mac, mac, 6);
          if (if_indextoname(dl->sdl_index, name) != NULL) au_copy_name(item.iface, name);
          if (au_mac_usable(item.mac) && !(item.mac[0] & 1)) cb(ctx, &item);
        }
      }
    }
    p = end;
  }
  free(buf);
  return AU_OK;
}

#else

int au_neigh_list(au_neigh_cb cb, void *ctx) {
  (void)cb;
  (void)ctx;
  return AU_E_UNSUPPORTED;
}

#endif
