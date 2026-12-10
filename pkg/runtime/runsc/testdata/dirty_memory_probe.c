// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#define _GNU_SOURCE
#include <assert.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static uint64_t nanos(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000000ull + t.tv_nsec;
}
static int cmp(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return (x > y) - (x < y);
}
static void *region(size_t n, int flag) {
  void *p = mmap(0, n, PROT_READ | PROT_WRITE, flag | MAP_ANONYMOUS, -1, 0);
  assert(p != MAP_FAILED);
  return p;
}
int main(int argc, char **argv) {
  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  strcpy(addr.sun_path + 1, "page-track-test");
  socklen_t len =
      offsetof(struct sockaddr_un, sun_path) + 1 + strlen(addr.sun_path + 1);
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  assert(s >= 0);
  if (argc > 1) {
    char out[256];
    assert(connect(s, (void *)&addr, len) == 0);
    assert(write(s, argv[1], 1) == 1);
    int n = read(s, out, sizeof(out));
    assert(n > 0);
    assert(write(1, out, n) == n);
    return 0;
  }
  size_t n = (size_t)1 << 30;
  volatile unsigned char *p = region(n, MAP_PRIVATE),
                         *sh = region(4096, MAP_SHARED),
                         *cow = region(4096, MAP_PRIVATE);
  int in[2], out[2];
  assert(pipe(in) == 0 && pipe(out) == 0);
  *cow = 7;
  if (fork() == 0) {
    char c;
    while (read(in[0], &c, 1) == 1) {
      if (c != '?') {
        *sh = c;
        *cow = c + 1;
      }
      unsigned char v[] = {*sh, *cow};
      assert(write(out[1], v, 2) == 2);
    }
    return 0;
  }
  for (size_t i = 0; i < n / 4096; i++) {
    uint32_t *v = (void *)(p + i * 4096);
    *v = (uint32_t)(i + 1);
  }
  assert(bind(s, (void *)&addr, len) == 0 && listen(s, 4) == 0);
  int sparse = 0;
  for (;;) {
    int fd = accept(s, 0, 0);
    assert(fd >= 0);
    char cmd;
    assert(read(fd, &cmd, 1) == 1);
    uint64_t p99 = 0;
    if (cmd == '1' || cmd == '2') {
      volatile unsigned char read_first = p[8192];
      (void)read_first;
      p[8192] = cmd;
      int stream[2];
      assert(pipe(stream) == 0);
      assert(write(stream[1], &cmd, 1) == 1);
      assert(read(stream[0], (void *)(p + 12288), 1) == 1);
      close(stream[0]);
      close(stream[1]);
      assert(madvise((void *)(p + 16384), 4096, MADV_DONTNEED) == 0);
    }
    if (cmd == 'w') {
      uint64_t t[2048];
      for (int i = 0; i < 2048; i++) {
        size_t at = ((uint64_t)i * 104729 % (n / 4096)) * 4096 + 13;
        uint64_t start = nanos();
        p[at]++;
        t[i] = nanos() - start;
      }
      qsort(t, 2048, sizeof(*t), cmp);
      p99 = t[2027];
    }
    if (cmd == 's') {
      memset((void *)(p + 5 * 4096), 0xa5, 4096);
      sparse = 1;
    }
    char childCmd = (cmd == '1' || cmd == '2') ? cmd : '?';
    assert(write(in[1], &childCmd, 1) == 1);
    unsigned char child[2];
    assert(read(out[0], child, 2) == 2);
    assert(child[0] == *sh && *cow == 7);
    if (cmd != 'w') {
      unsigned char expected[4096] = {0};
      for (size_t i = 0; i < n / 4096; i++) {
        uint32_t first = (uint32_t)(i + 1);
        if (*sh && (i == 2 || i == 3))
          first = *sh;
        if (*sh && i == 4)
          first = 0;
        memcpy(expected, &first, sizeof(first));
        if (i == 5 && sparse)
          memset(expected, 0xa5, sizeof(expected));
        assert(memcmp((const void *)(p + i * 4096), expected,
                      sizeof(expected)) == 0);
        if (i == 5 && sparse)
          memset(expected, 0, sizeof(expected));
      }
    }
    uint64_t hash = 0;
    for (size_t i = 0; i < n; i += 8) {
      uint64_t w = *(const volatile uint64_t *)(p + i);
      hash = (hash ^ w) * UINT64_C(1099511628211);
    }
    dprintf(fd, "%" PRIu64 " %u %u %u %u %u %" PRIu64 "\n", hash, *sh, child[1],
            p[8192], p[12288], p[16384], p99);
    close(fd);
  }
}
