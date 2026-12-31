/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods */

#include "kstuff_probe.h"

#include <stddef.h>
#include <string.h>

int sceKernelMprotect(void *addr, size_t len, int prot);

bool kstuff_already_running(void) {
  char probe[100];
  memset(probe, 0, sizeof(probe));
  return sceKernelMprotect(probe, sizeof(probe), 0x7) == 0;
}
