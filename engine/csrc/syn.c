/* SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
 * Half-open TCP scan on Linux. The sequence number is a keyed hash of the
 * destination, so replies are matched without storing any per-probe state. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "util.h"

#if defined(__linux__)

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define AU_TCP_FIN 0x01
#define AU_TCP_SYN 0x02
#define AU_TCP_RST 0x04
#define AU_TCP_ACK 0x10

struct au_syn {
  int fd;
  uint16_t sport;
  uint64_t key[2];
  uint32_t last_dst;
  uint32_t last_src;
};

static uint64_t au_mix(uint64_t x) {
  x ^= x >> 33;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33;
  x *= 0xc4ceb9fe1a85ec53ULL;
  x ^= x >> 33;
  return x;
}
static uint32_t au_cookie(const au_syn *s, uint32_t ip_be, uint16_t port) {
  return (uint32_t)au_mix(au_mix(((uint64_t)ip_be << 16 | port) ^ s->key[0]) + s->key[1]);
}

/* The source address the kernel would pick, needed for the TCP checksum. */
static uint32_t au_source_for(uint32_t dst_be) {
  struct sockaddr_in to, me;
  socklen_t len = sizeof me;
  uint32_t src = 0;
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return 0;
  memset(&to, 0, sizeof to);
  to.sin_family = AF_INET;
  to.sin_port = htons(9);
  to.sin_addr.s_addr = dst_be;
  if (connect(fd, (struct sockaddr *)&to, sizeof to) == 0 &&
      getsockname(fd, (struct sockaddr *)&me, &len) == 0)
    src = me.sin_addr.s_addr;
  close(fd);
  return src;
}

int au_syn_open(au_syn **out) {
  *out = NULL;
  int fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_TCP);
  if (fd < 0) return au_errno();
  int size = 4 << 20;
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
  au_syn *s = (au_syn *)calloc(1, sizeof *s);
  if (s == NULL) {
    close(fd);
    return AU_E_NOMEM;
  }
  s->fd = fd;
  uint16_t r = 0;
  /* The kernel has getrandom() long before Android's C library does. */
  if (syscall(SYS_getrandom, s->key, sizeof s->key, 0) != (long)sizeof s->key || syscall(SYS_getrandom, &r, sizeof r, 0) != (long)sizeof r) {
    s->key[0] = (uint64_t)au_now_us();
    s->key[1] = (uint64_t)getpid() * 0x9e3779b97f4a7c15ULL;
    r = (uint16_t)s->key[0];
  }
  s->sport = (uint16_t)(61000 + r % 4000); /* above the default ephemeral range */
  *out = s;
  return AU_OK;
}

int au_syn_send(au_syn *s, uint32_t ip_be, uint16_t port) {
  if (s->last_dst != ip_be || s->last_src == 0) {
    s->last_src = au_source_for(ip_be);
    s->last_dst = ip_be;
    if (s->last_src == 0) return au_errno();
  }
  uint8_t tcp[24];
  memset(tcp, 0, sizeof tcp);
  uint32_t seq = au_cookie(s, ip_be, port);
  tcp[0] = (uint8_t)(s->sport >> 8);
  tcp[1] = (uint8_t)s->sport;
  tcp[2] = (uint8_t)(port >> 8);
  tcp[3] = (uint8_t)port;
  tcp[4] = (uint8_t)(seq >> 24);
  tcp[5] = (uint8_t)(seq >> 16);
  tcp[6] = (uint8_t)(seq >> 8);
  tcp[7] = (uint8_t)seq;
  tcp[12] = 6 << 4; /* data offset: 24 bytes */
  tcp[13] = AU_TCP_SYN;
  tcp[14] = 0xfa; /* window 64240 */
  tcp[15] = 0xf0;
  tcp[20] = 2; /* MSS option */
  tcp[21] = 4;
  tcp[22] = 0x05; /* 1460 */
  tcp[23] = 0xb4;
  uint8_t pseudo[12];
  memcpy(pseudo, &s->last_src, 4);
  memcpy(pseudo + 4, &ip_be, 4);
  pseudo[8] = 0;
  pseudo[9] = IPPROTO_TCP;
  pseudo[10] = 0;
  pseudo[11] = sizeof tcp;
  uint16_t sum = au_fold16(au_sum16(tcp, sizeof tcp, au_sum16(pseudo, sizeof pseudo, 0)));
  tcp[16] = (uint8_t)(sum >> 8);
  tcp[17] = (uint8_t)sum;
  struct sockaddr_in to;
  memset(&to, 0, sizeof to);
  to.sin_family = AF_INET;
  to.sin_addr.s_addr = ip_be;
  for (int attempt = 0; attempt < 50; attempt++) {
    if (sendto(s->fd, tcp, sizeof tcp, 0, (struct sockaddr *)&to, sizeof to) >= 0) return AU_OK;
    if (errno != EAGAIN && errno != ENOBUFS && errno != EINTR) return au_errno();
    struct pollfd w = {.fd = s->fd, .events = POLLOUT, .revents = 0};
    poll(&w, 1, 10);
  }
  return AU_E_TIMEOUT;
}

int au_syn_recv(au_syn *s, int timeout_ms, au_syn_reply *out, int max) {
  int64_t deadline = au_now_us() + (int64_t)timeout_ms * 1000;
  int count = 0;
  while (count < max) {
    uint8_t buf[256];
    ssize_t got = recv(s->fd, buf, sizeof buf, 0);
    if (got < 0) {
      if (errno == EINTR) continue;
      if (errno != EAGAIN && errno != EWOULDBLOCK) return au_errno();
      if (count > 0) return count;
      int64_t left = deadline - au_now_us();
      if (left <= 0) return 0;
      struct pollfd r = {.fd = s->fd, .events = POLLIN, .revents = 0};
      if (poll(&r, 1, (int)(left / 1000) + 1) < 0 && errno != EINTR) return au_errno();
      continue;
    }
    size_t len = (size_t)got;
    if (len < 40 || (buf[0] >> 4) != 4) continue;
    size_t ihl = (size_t)(buf[0] & 0x0f) * 4;
    if (ihl < 20 || len < ihl + 20) continue;
    const uint8_t *t = buf + ihl;
    if ((uint16_t)((t[2] << 8) | t[3]) != s->sport) continue;
    uint8_t flags = t[13];
    if (!(flags & AU_TCP_ACK)) continue;
    uint32_t src;
    memcpy(&src, buf + 12, 4);
    uint16_t port = (uint16_t)((t[0] << 8) | t[1]);
    uint32_t ack = ((uint32_t)t[8] << 24) | ((uint32_t)t[9] << 16) | ((uint32_t)t[10] << 8) | t[11];
    if (ack != au_cookie(s, src, port) + 1) continue; /* not an answer to our probe */
    out[count].ip_be = src;
    out[count].port = port;
    out[count].ttl = buf[8];
    if (flags & AU_TCP_RST)
      out[count].state = AU_SYN_CLOSED;
    else if (flags & AU_TCP_SYN)
      out[count].state = AU_SYN_OPEN;
    else
      continue;
    count++;
  }
  return count;
}

void au_syn_close(au_syn *s) {
  if (s == NULL) return;
  close(s->fd);
  free(s);
}

#else

int au_syn_open(au_syn **out) {
  *out = NULL;
  return AU_E_UNSUPPORTED;
}
int au_syn_send(au_syn *s, uint32_t ip_be, uint16_t port) {
  (void)s;
  (void)ip_be;
  (void)port;
  return AU_E_UNSUPPORTED;
}
int au_syn_recv(au_syn *s, int timeout_ms, au_syn_reply *out, int max) {
  (void)s;
  (void)timeout_ms;
  (void)out;
  (void)max;
  return AU_E_UNSUPPORTED;
}
void au_syn_close(au_syn *s) { (void)s; }

#endif
