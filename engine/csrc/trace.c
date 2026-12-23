/* SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
 * One traceroute probe through the socket error queue (no root needed). */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "util.h"

#if defined(__linux__)

#include <linux/types.h>
#include <linux/errqueue.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include <arpa/inet.h>

int au_trace_probe(uint32_t ip_be, int ttl, int timeout_ms, au_hop *out) {
  memset(out, 0, sizeof *out);
  out->ttl = ttl;
  out->rtt_us = -1;
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
  if (fd < 0) return au_errno();
  int on = 1;
  if (setsockopt(fd, IPPROTO_IP, IP_RECVERR, &on, sizeof on) != 0 ||
      setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) != 0) {
    int rc = au_errno();
    close(fd);
    return rc;
  }
  struct sockaddr_in to;
  memset(&to, 0, sizeof to);
  to.sin_family = AF_INET;
  to.sin_port = htons((uint16_t)(33434 + ttl));
  to.sin_addr.s_addr = ip_be;
  static const char payload[] = "aurecon-trace";
  int64_t start = au_now_us();
  if (sendto(fd, payload, sizeof payload, 0, (struct sockaddr *)&to, sizeof to) < 0) {
    int rc = au_errno();
    close(fd);
    return rc;
  }
  int64_t deadline = start + (int64_t)timeout_ms * 1000;
  for (;;) {
    int64_t left = deadline - au_now_us();
    if (left <= 0) break;
    struct pollfd p = {.fd = fd, .events = POLLIN, .revents = 0};
    int rc = poll(&p, 1, (int)(left / 1000) + 1);
    if (rc < 0 && errno != EINTR) break;
    if (rc <= 0) continue;
    if (p.revents & POLLIN) { /* the target's UDP service answered */
      out->rtt_us = (int32_t)(au_now_us() - start);
      out->ip_be = ip_be;
      out->reached = 1;
      break;
    }
    uint8_t data[256], control[512];
    struct iovec iov = {.iov_base = data, .iov_len = sizeof data};
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    if (recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT) < 0) {
      if (errno == EAGAIN || errno == EINTR) continue;
      break;
    }
    int64_t now = au_now_us();
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c)) {
      if (c->cmsg_level != IPPROTO_IP || c->cmsg_type != IP_RECVERR) continue;
      struct sock_extended_err err;
      if (c->cmsg_len < CMSG_LEN(sizeof err + sizeof(struct sockaddr_in))) continue;
      memcpy(&err, CMSG_DATA(c), sizeof err);
      if (err.ee_origin != SO_EE_ORIGIN_ICMP) continue;
      struct sockaddr_in who;
      memcpy(&who, CMSG_DATA(c) + sizeof err, sizeof who);
      out->ip_be = who.sin_addr.s_addr;
      out->rtt_us = (int32_t)(now - start);
      out->reached = err.ee_type == 3 && who.sin_addr.s_addr == ip_be; /* port unreachable */
      close(fd);
      return AU_OK;
    }
  }
  close(fd);
  return AU_OK;
}

#else

int au_trace_probe(uint32_t ip_be, int ttl, int timeout_ms, au_hop *out) {
  (void)ip_be;
  (void)timeout_ms;
  memset(out, 0, sizeof *out);
  out->ttl = ttl;
  out->rtt_us = -1;
  return AU_E_UNSUPPORTED;
}

#endif
