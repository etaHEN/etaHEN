/*
 * One lock around the SDK's kernel read/write calls. See ../CMakeLists.txt.
 *
 * The linker's --wrap option sends every call to __wrap_<name> below, which
 * holds the lock while __real_<name> runs. SDK calls use each other, so the
 * thread holding the lock may take it again.
 *
 * It also cleans up after them. The SDK moves data by pointing the buffer of a
 * pipe at kernel memory, with a size of 1 GB, and leaves it like that. When the
 * process ends the kernel releases that "buffer", which can take away memory
 * that belongs to others. So the pointer is removed after every call.
 */
#include <errno.h>
#include <netinet/in.h>
#include <ps5/payload.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>

static atomic_uintptr_t g_owner; /* 0 while free */
static unsigned g_depth;         /* only touched by the owner */

/*
 * Sets the pipe's buffer address to zero; the kernel then has nothing to release.
 * kpipe_addr points to the kernel's struct pipe, which starts with:
 *   0x00 cnt, 0x04 in, 0x08 out, 0x0c size, 0x10 buffer (8 bytes)
 * This is the second of the two writes the SDK does before each transfer, and it
 * covers the same 20 bytes. The SDK sets all fields again on the next call.
 *
 * NEVER write 20 zero bytes this way. The kernel takes that as "remove this
 * option" and frees the stored address, here the live pipe: instant panic. See
 * IPV6_PKTINFO in ip6_setpktopt(). So size gets a normal, unused value.
 */
#define PIPE_SIZE_OFFSET 0x0c
#define PIPE_IDLE_SIZE 0x4000

static void pipe_forget_buffer(void) {
  const payload_args_t *args = payload_get_args();
  if (!args || !args->rwpair || !args->kpipe_addr)
    return;
  const struct {
    intptr_t kaddr;
    uint32_t zero[3];
  } __attribute__((packed)) target = {args->kpipe_addr + PIPE_SIZE_OFFSET,
                                      {0, 0, 0}};
  static const uint32_t value[5] = {PIPE_IDLE_SIZE, 0, 0, 0, 0};
  _Static_assert(sizeof(target) == 20 && sizeof(value) == 20, "in6_pktinfo");
  const int saved_errno = errno;
  if (setsockopt(args->rwpair[0], IPPROTO_IPV6, IPV6_PKTINFO, &target,
                 sizeof(target)) == 0)
    (void)setsockopt(args->rwpair[1], IPPROTO_IPV6, IPV6_PKTINFO, value,
                     sizeof(value));
  errno = saved_errno;
}

static void lock_enter(uintptr_t self) {
  if (atomic_load_explicit(&g_owner, memory_order_relaxed) != self) {
    uintptr_t none = 0;
    unsigned tries = 0;
    while (!atomic_compare_exchange_weak_explicit(&g_owner, &none, self,
                                                  memory_order_acquire,
                                                  memory_order_relaxed)) {
      none = 0;
      /* Yielding does not let a lower-priority owner run, so sleep instead when
       * the lock is not free soon. SceShellUI has such threads. */
      if (++tries < 16)
        sched_yield();
      else
        usleep(50);
    }
  }
  ++g_depth;
}

static void lock_leave(void) {
  if (g_depth == 1)
    pipe_forget_buffer();
  if (--g_depth == 0)
    atomic_store_explicit(&g_owner, 0, memory_order_release);
}

/*
 * Every wrapped call takes at most six integer or pointer arguments, so they can
 * be passed on without knowing their types.
 *
 * The SDK's startup code calls some of them before any system library is loaded.
 * Even pthread_self() is a null pointer then, so the lock must stay out of the
 * way until g_started is set.
 */
#define HEN_LOCKED_CALL(name)                                                  \
  long __real_##name(long, long, long, long, long, long);                      \
  long __wrap_##name(long a, long b, long c, long d, long e, long f) {         \
    const uintptr_t self = started() ? (uintptr_t)pthread_self() : 0;          \
    if (self == 0)                                                             \
      return __real_##name(a, b, c, d, e, f);                                  \
    lock_enter(self);                                                          \
    const long result = __real_##name(a, b, c, d, e, f);                       \
    lock_leave();                                                              \
    return result;                                                             \
  }

/* volatile is required: without it the compiler runs the constructor below at
 * build time, stores the flag as already set and removes the check. */
static volatile atomic_bool g_started;

/* Constructors run once the SDK has finished setting up the process. */
__attribute__((constructor)) static void mark_started(void) {
  if (pthread_self()) {
    pipe_forget_buffer(); /* the SDK's own start-up used the pipe already */
    atomic_store_explicit(&g_started, 1, memory_order_release);
  }
}

static int started(void) {
  return atomic_load_explicit(&g_started, memory_order_acquire);
}

#include "kernel_lock_calls.inc"
