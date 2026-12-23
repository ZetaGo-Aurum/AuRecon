/* SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
 * ICMP echo sweep. On Linux, Android and macOS an unprivileged datagram ICMP
 * socket is tried first, so no root is needed where the OS allows it. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__APPLE__)
#define __APPLE_USE_RFC_3542 1
#endif
#include "util.h"

#if defined(_WIN32)

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <windows.h>

/* Sequential on purpose: the Rust side calls this from several threads. */
int au_ping_sweep(au_echo *items, size_t n, int rounds, int timeout_ms, int gap_us) {
  (void)gap_us;
  HANDLE h = IcmpCreateFile();
  if (h == INVALID_HANDLE_VALUE) return -(int)GetLastError();
  char payload[16] = "aurecon-echo";
  unsigned char reply[sizeof(ICMP_ECHO_REPLY) + sizeof payload + 64];
  for (size_t i = 0; i < n; i++) {
    items[i].rtt_us = -1;
    items[i].ttl = -1;
    for (int r = 0; r < rounds && items[i].rtt_us < 0; r++) {
      DWORD got = IcmpSendEcho(h, items[i].ip_be, payload, (WORD)sizeof payload, NULL, reply,
                               (DWORD)sizeof reply, (DWORD)timeout_ms);
      if (got == 0) continue;
      const ICMP_ECHO_REPLY *er = (const ICMP_ECHO_REPLY *)(const void *)reply;
      if (er->Status != IP_SUCCESS || er->Address != items[i].ip_be) continue;
      items[i].rtt_us = er->RoundTripTime == 0 ? 500 : (int32_t)er->RoundTripTime * 1000;
      items[i].ttl = er->Options.Ttl;
    }
  }
  IcmpCloseHandle(h);
  return AU_OK;
}

#else

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#define AU_ICMP_ECHO 8
#define AU_ICMP_ECHOREPLY 0
#define AU_PING_LEN 32
static const uint8_t au_magic[8] = {'A', 'u', '7', '9', 'e', 'c', 'h', 'o'};

static void au_put64(uint8_t *p, uint64_t v) {
  for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}
static uint64_t au_get64(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
  return v;
}

/* Reads every reply that is already queued. Returns how many were new. */
static size_t au_ping_drain(int fd, au_echo *items, size_t n, uint64_t token) {
  size_t fresh = 0;
  for (;;) {
    uint8_t buf[1500];
    uint8_t control[128];
    struct sockaddr_in from;
    struct iovec iov = {.iov_base = buf, .iov_len = sizeof buf};
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    memset(&from, 0, sizeof from);
    msg.msg_name = &from;
    msg.msg_namelen = sizeof from;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    ssize_t got = recvmsg(fd, &msg, MSG_DONTWAIT);
    if (got < 0) {
      if (errno == EINTR) continue;
      return fresh;
    }
    const uint8_t *p = buf;
    size_t len = (size_t)got;
    int ttl = -1;
    /* Raw sockets, and macOS datagram sockets, prepend the IP header. An ICMP
     * echo reply starts with a zero byte, an IPv4 header with 0x4X. */
    if (len >= 20 && (p[0] >> 4) == 4) {
      size_t ihl = (size_t)(p[0] & 0x0f) * 4;
      if (ihl < 20 || ihl > len) continue;
      ttl = p[8];
      p += ihl;
      len -= ihl;
    }
    if (len < AU_PING_LEN || p[0] != AU_ICMP_ECHOREPLY) continue;
    if (memcmp(p + 8, au_magic, 8) != 0 || au_get64(p + 24) != token) continue;
    size_t idx = ((size_t)p[6] << 8) | p[7];
    if (idx >= n || items[idx].rtt_us >= 0 || items[idx].ip_be != from.sin_addr.s_addr) continue;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL && ttl < 0; c = CMSG_NXTHDR(&msg, c)) {
      if (c->cmsg_level != IPPROTO_IP) continue;
#if defined(IP_RECVTTL)
      if (c->cmsg_type == IP_TTL || c->cmsg_type == IP_RECVTTL) {
        if (c->cmsg_len >= CMSG_LEN(sizeof(int))) {
          int v;
          memcpy(&v, CMSG_DATA(c), sizeof v);
          ttl = v;
        } else {
          ttl = *(const uint8_t *)CMSG_DATA(c);
        }
      }
#endif
    }
    int64_t rtt = au_now_us() - (int64_t)au_get64(p + 16);
    items[idx].rtt_us = rtt < 1 ? 1 : (int32_t)(rtt > INT32_MAX ? INT32_MAX : rtt);
    items[idx].ttl = ttl;
    fresh++;
  }
}

int au_ping_sweep(au_echo *items, size_t n, int rounds, int timeout_ms, int gap_us) {
  if (n == 0) return AU_OK;
  if (n > 65535) return AU_E_PROTOCOL;
  int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
  if (fd < 0) fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
  if (fd < 0) return au_errno();
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  int size = 1 << 20;
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
#if defined(IP_RECVTTL)
  int on = 1;
  setsockopt(fd, IPPROTO_IP, IP_RECVTTL, &on, sizeof on);
#endif
  const uint16_t id = (uint16_t)(getpid() & 0xffff);
  const uint64_t token = ((uint64_t)getpid() << 32) ^ (uint64_t)au_now_us();
  for (size_t i = 0; i < n; i++) {
    items[i].rtt_us = -1;
    items[i].ttl = -1;
  }
  size_t alive = 0;
  int sent_any = 0, last_err = AU_OK;
  for (int round = 0; round < rounds && alive < n; round++) {
    for (size_t i = 0; i < n; i++) {
      if (items[i].rtt_us >= 0) continue;
      uint8_t pkt[AU_PING_LEN];
      memset(pkt, 0, sizeof pkt);
      pkt[0] = AU_ICMP_ECHO;
      pkt[4] = (uint8_t)(id >> 8);
      pkt[5] = (uint8_t)id;
      pkt[6] = (uint8_t)(i >> 8);
      pkt[7] = (uint8_t)i;
      memcpy(pkt + 8, au_magic, 8);
      au_put64(pkt + 16, (uint64_t)au_now_us());
      au_put64(pkt + 24, token);
      uint16_t sum = au_fold16(au_sum16(pkt, sizeof pkt, 0));
      pkt[2] = (uint8_t)(sum >> 8);
      pkt[3] = (uint8_t)sum;
      struct sockaddr_in to;
      memset(&to, 0, sizeof to);
      to.sin_family = AF_INET;
      to.sin_addr.s_addr = items[i].ip_be;
      if (sendto(fd, pkt, sizeof pkt, 0, (struct sockaddr *)&to, sizeof to) < 0) {
        if (errno == ENOBUFS || errno == EAGAIN) {
          struct pollfd w = {.fd = fd, .events = POLLOUT, .revents = 0};
          poll(&w, 1, 20);
          if (sendto(fd, pkt, sizeof pkt, 0, (struct sockaddr *)&to, sizeof to) >= 0) sent_any = 1;
        } else {
          last_err = au_errno();
        }
      } else {
        sent_any = 1;
      }
      if (gap_us > 0) {
        struct timespec ts = {.tv_sec = gap_us / 1000000, .tv_nsec = (long)(gap_us % 1000000) * 1000};
        nanosleep(&ts, NULL);
      }
      if ((i & 15u) == 0) alive += au_ping_drain(fd, items, n, token);
    }
    int64_t deadline = au_now_us() + (int64_t)timeout_ms * 1000;
    while (alive < n) {
      int64_t left = deadline - au_now_us();
      if (left <= 0) break;
      struct pollfd r = {.fd = fd, .events = POLLIN, .revents = 0};
      int rc = poll(&r, 1, (int)(left / 1000) + 1);
      if (rc < 0 && errno != EINTR) break;
      if (rc > 0) alive += au_ping_drain(fd, items, n, token);
    }
  }
  close(fd);
  return sent_any ? AU_OK : last_err;
}

#endif
