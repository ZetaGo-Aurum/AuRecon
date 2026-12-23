/* SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0 */
#ifndef AU_UTIL_H
#define AU_UTIL_H

#include <stdint.h>
#include <string.h>

#include "aunet.h"

static inline void au_copy_name(char dst[AU_NAME_MAX], const char *src) {
  size_t n = 0;
  if (src != NULL) {
    while (n < AU_NAME_MAX - 1 && src[n] != '\0') {
      dst[n] = src[n];
      n++;
    }
  }
  memset(dst + n, 0, AU_NAME_MAX - n);
}

static inline uint8_t au_prefix_len(const uint8_t *mask, size_t len) {
  uint8_t bits = 0;
  for (size_t i = 0; i < len; i++) {
    uint8_t b = mask[i];
    while (b & 0x80u) {
      bits++;
      b = (uint8_t)(b << 1);
    }
    if (mask[i] != 0xffu) break;
  }
  return bits;
}

/* RFC 1071 checksum over a byte buffer, returned in host order. */
static inline uint32_t au_sum16(const uint8_t *data, size_t len, uint32_t sum) {
  while (len > 1) {
    sum += ((uint32_t)data[0] << 8) | data[1];
    data += 2;
    len -= 2;
  }
  if (len == 1) sum += (uint32_t)data[0] << 8;
  return sum;
}
static inline uint16_t au_fold16(uint32_t sum) {
  while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
  return (uint16_t)~sum;
}

#ifndef _WIN32
#include <errno.h>
#include <time.h>
static inline int64_t au_now_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}
static inline int au_errno(void) {
  int e = errno;
  if (e == EPERM || e == EACCES) return AU_E_PERMISSION;
  if (e == ENOMEM) return AU_E_NOMEM;
  return e > 0 ? -e : -1;
}
#endif

#endif /* AU_UTIL_H */
