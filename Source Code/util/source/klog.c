/* Copyright (C) 2025 etaHEN / LightningMods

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

/* Streams /dev/klog to one TCP client at a time. Every wait has a short
 * timeout, so stopping never depends on waking a blocked thread. */

#include "klog_server.h"

#include <hen/platform.h>

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef KLOG_DEVICE
#define KLOG_DEVICE "/dev/klog"
#endif
#define KLOG_WAIT_MS 500

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t g_thread;
static bool g_started = false; /* guarded by g_lock */
static atomic_bool g_stop = false;
static int g_listener = -1;

static bool send_all(int client, const char *data, size_t size) {
  while (size > 0) {
    const ssize_t n = send(client, data, size, MSG_NOSIGNAL);
    if (n <= 0)
      return false;
    data += n;
    size -= (size_t)n;
  }
  return true;
}

/* Do not log per message here: our own log lines also end up in klog. */
static void serve_client(int client) {
  const int device = open(KLOG_DEVICE, O_RDONLY | O_NONBLOCK);
  if (device < 0) {
    static const char kMessage[] =
        "etaHEN: the kernel log is in use by another program\n";
    LOG_ERROR("klog: cannot open %s: %s", KLOG_DEVICE, strerror(errno));
    (void)send_all(client, kMessage, sizeof(kMessage) - 1);
    return;
  }

  char buffer[4096];
  while (!atomic_load(&g_stop)) {
    struct pollfd fds[2] = {{.fd = device, .events = POLLIN},
                            {.fd = client, .events = POLLIN}};
    const int ready = poll(fds, 2, KLOG_WAIT_MS);
    if (ready < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (ready == 0)
      continue;

    if (fds[1].revents) {
      /* Input is ignored; an empty read means the client has gone. */
      char ignored[64];
      if (recv(client, ignored, sizeof(ignored), 0) <= 0)
        break;
    }
    if (fds[0].revents) {
      const ssize_t n = read(device, buffer, sizeof(buffer));
      if (n < 0 && (errno == EAGAIN || errno == EINTR))
        continue;
      if (n <= 0 || !send_all(client, buffer, (size_t)n))
        break;
    }
  }
  close(device);
}

static void *klog_main(void *arg) {
  (void)arg;
  while (!atomic_load(&g_stop)) {
    struct pollfd fd = {.fd = g_listener, .events = POLLIN};
    const int ready = poll(&fd, 1, KLOG_WAIT_MS);
    if (ready == 0 || (ready < 0 && errno == EINTR))
      continue;
    if (ready < 0)
      break;

    const int client = accept(g_listener, NULL, NULL);
    if (client < 0) {
      usleep(KLOG_WAIT_MS * 1000);
      continue;
    }
    /* A client that stops reading must not block shutdown. */
    const struct timeval timeout = {.tv_sec = 2};
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    serve_client(client);
    close(client);
  }
  return NULL;
}

bool klog_server_start(uint16_t port) {
  pthread_mutex_lock(&g_lock);
  if (g_started) {
    pthread_mutex_unlock(&g_lock);
    return true;
  }

  bool ok = false;
  const int listener = socket(AF_INET, SOCK_STREAM, 0);
  if (listener >= 0) {
    const int on = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
        listen(listener, 1) == 0) {
      g_listener = listener;
      atomic_store(&g_stop, false);
      ok = pthread_create(&g_thread, NULL, klog_main, NULL) == 0;
    }
    if (!ok) {
      LOG_ERROR("klog: cannot listen on TCP %u: %s", (unsigned)port,
                strerror(errno));
      close(listener);
      g_listener = -1;
    }
  }
  g_started = ok;
  pthread_mutex_unlock(&g_lock);
  if (ok)
    LOG_INFO("klog server started on TCP %u", (unsigned)port);
  return ok;
}

void klog_server_stop(void) {
  pthread_mutex_lock(&g_lock);
  if (g_started) {
    atomic_store(&g_stop, true);
    pthread_join(g_thread, NULL);
    close(g_listener);
    g_listener = -1;
    g_started = false;
  }
  pthread_mutex_unlock(&g_lock);
}
