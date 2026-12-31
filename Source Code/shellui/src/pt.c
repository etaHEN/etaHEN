/* Copyright (C) 2024 John Törnblom

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include <errno.h>
#include <stdarg.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>

#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/mman.h>

#include <ps5/kernel.h>
#include <ps5/klog.h>

#include <hen/pt.h>

long pt_call3(pid_t pid, intptr_t addr,
              uint64_t a1, uint64_t a2, uint64_t a3,
              uint64_t a4, uint64_t a5, uint64_t a6)
{
  struct reg bak, cur;
  intptr_t tramp = 0;
  uint8_t int3 = 0xCC;
  int status = 0;

  if (pt_getregs(pid, &bak))
    return -1;

  tramp = pt_mmap(pid, 0, 0x1000,
                  PROT_READ | PROT_WRITE | PROT_EXEC,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

  if (tramp <= 0)
    goto fail;

  if (pt_copyin(pid, &int3, tramp, 1))
    goto fail;

  cur = bak;
  cur.r_rip = addr;

  cur.r_rdi = a1;
  cur.r_rsi = a2;
  cur.r_rdx = a3;
  cur.r_rcx = a4;
  cur.r_r8 = a5;
  cur.r_r9 = a6;

  cur.r_rsp -= 8;
  if (pt_copyin(pid, &tramp, cur.r_rsp, sizeof(tramp)))
    goto fail;

  if (pt_setregs(pid, &cur))
    goto fail;

  if (pt_continue(pid, SIGCONT))
    goto fail;

  if (waitpid(pid, &status, 0) < 0)
    goto fail;

  if (!WIFSTOPPED(status))
    goto fail;

  if (pt_getregs(pid, &cur))
    goto fail;

  long ret = cur.r_rax;

  pt_setregs(pid, &bak);
  pt_munmap(pid, tramp, 0x1000);

  return ret;

fail:
  if (tramp > 0)
    pt_munmap(pid, tramp, 0x1000);

  pt_setregs(pid, &bak);
  return -1;
}
