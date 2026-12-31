/* Copyright (C) 2025 John Törnblom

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

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <ifaddrs.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "cmd.h"
#include "io.h"
#include "kstuff_autopause.h"
#include "log.h"
#include "notify.h"
#include "srv.h"

/* ftp_serve is run by the etaHEN service facade on a dedicated thread.  The
 * original standalone binary exited only when its process was killed, so the
 * module needs an explicit stop signal for UI toggles and port changes. */
static _Atomic bool ftp_stop_requested = false;
static _Atomic int ftp_server_fd = -1;

#ifndef FTP_MAX_LINE
#define FTP_MAX_LINE 8192
#endif

/**
 * Map names of commands to function entry points.
 **/
typedef struct ftp_command {
  const char       *name;
  ftp_command_fn_t *func;
  int requires_kstuff;
} ftp_command_t;

/**
 * Buffered reader state.
 **/
typedef struct ftp_reader {
  int fd;
  char buf[4096];
  size_t pos;
  size_t len;
  int line_too_long;
  int timed_out;
} ftp_reader_t;

/**
 * Lookup table for FTP commands.
 **/
static ftp_command_t commands[] = {
  {"APPE", ftp_cmd_APPE, 0},
  {"CDUP", ftp_cmd_CDUP, 0},
  {"CWD",  ftp_cmd_CWD, 0},
  {"DELE", ftp_cmd_DELE, 0},
  {"EPRT", ftp_cmd_EPRT, 0},
  {"EPSV", ftp_cmd_EPSV, 0},
  {"LIST", ftp_cmd_LIST, 0},
  {"MKD",  ftp_cmd_MKD, 0},
  {"MLSD", ftp_cmd_MLSD, 0},
  {"MLST", ftp_cmd_MLST, 0},
  {"NLST", ftp_cmd_NLST, 0},
  {"NOOP", ftp_cmd_NOOP, 0},
  {"PASS", ftp_cmd_PASS, 0},
  {"PASV", ftp_cmd_PASV, 0},
  {"PORT", ftp_cmd_PORT, 0},
  {"PWD",  ftp_cmd_PWD, 0},
  {"QUIT", ftp_cmd_QUIT, 0},
  {"REST", ftp_cmd_REST, 0},
  {"RETR", ftp_cmd_RETR, 0},
  {"RMD",  ftp_cmd_RMD, 0},
  {"RMDA", ftp_cmd_RMDA, 0},
  {"RNFR", ftp_cmd_RNFR, 0},
  {"RNTO", ftp_cmd_RNTO, 0},
  {"SIZE", ftp_cmd_SIZE, 0},
  {"DSIZ", ftp_cmd_DSIZ, 0},
  {"STOR", ftp_cmd_STOR, 0},
  {"SYST", ftp_cmd_SYST, 0},
  {"TYPE", ftp_cmd_TYPE, 0},
  {"USER", ftp_cmd_USER, 0},
  {"ABOR", ftp_cmd_ABOR, 0},
  {"ALLO", ftp_cmd_ALLO, 0},
  {"AVBL", ftp_cmd_AVBL, 0},
  {"FEAT", ftp_cmd_FEAT, 0},
  {"HELP", ftp_cmd_HELP, 0},
  {"MDTM", ftp_cmd_MDTM, 0},
  {"MODE", ftp_cmd_MODE, 0},
  {"OPTS", ftp_cmd_OPTS, 0},
  {"STAT", ftp_cmd_STAT, 0},
  {"STRU", ftp_cmd_STRU, 0},

  // custom commands
  {"KILL", ftp_cmd_KILL, 0},
  {"MTRW", ftp_cmd_MTRW, 1},
  {"AUTHID", ftp_cmd_AUTHID, 1},
  {"COMP", ftp_cmd_COMP, 0},
  {"SELF", ftp_cmd_SELF, 0},
  {"SCHK", ftp_cmd_SELFCHK, 0},
  {"CHMOD", ftp_cmd_CHMOD, 0},
  {"UMASK", ftp_cmd_UMASK, 0},
  {"SYMLINK", ftp_cmd_SYMLINK, 0},
  {"RMDIR", ftp_cmd_RMDA, 0},
  {"CPFR", ftp_cmd_CPFR, 0},
  {"CPTO", ftp_cmd_CPTO, 0},
  {"COPY", ftp_cmd_COPY, 0},
  {"MOVE", ftp_cmd_MOVE, 0},
  {"LOWER", ftp_cmd_LOWER, 0},
  {"UPPER", ftp_cmd_UPPER, 0},
  {"STOP", ftp_cmd_STOP, 0},
  {"XQUOTA", ftp_cmd_XQUOTA, 0},

  // duplicates that ensure commands are 4 bytes long
  {"XCUP", ftp_cmd_CDUP, 0},
  {"XMKD", ftp_cmd_MKD, 0},
  {"XPWD", ftp_cmd_PWD, 0},
  {"XRMD", ftp_cmd_RMD, 0},

  // not yet implemnted
  {"XRCP", ftp_cmd_unavailable, 0},
  {"XRSQ", ftp_cmd_unavailable, 0},
  {"XSEM", ftp_cmd_unavailable, 0},
  {"XSEN", ftp_cmd_unavailable, 0},
};


/**
 * Number of FTP commands in the lookup table.
 **/
static int nb_ftp_commands = (sizeof(commands)/sizeof(ftp_command_t));


/**
 * Read a line from a file descriptor.
 **/
static int
ftp_reader_fill(ftp_reader_t *reader) {
  ssize_t len;

  reader->timed_out = 0;

  do {
    len = read(reader->fd, reader->buf, sizeof(reader->buf));
  } while(len == -1 && errno == EINTR);

  if(len <= 0) {
    if(len < 0 && (errno == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                   || errno == EWOULDBLOCK
#endif
#ifdef ETIMEDOUT
                   || errno == ETIMEDOUT
#endif
                   )) {
      reader->timed_out = 1;
    }
    return -1;
  }

  reader->pos = 0;
  reader->len = (size_t)len;

  return 0;
}

/**
 * Read a CRLF-terminated line from the control socket.
 **/
static char*
ftp_readline(ftp_reader_t *reader) {
  size_t bufsize = 1024;
  size_t position = 0;
  int line_ready = 0;
  int overflow = 0;
  char *buffer_backup;
  char *buffer = malloc(bufsize);

  if(!buffer) {
    FTP_LOG_PERROR("malloc");
    return NULL;
  }

  reader->line_too_long = 0;
  reader->timed_out = 0;

  while(1) {
    if(reader->pos >= reader->len) {
      if(ftp_reader_fill(reader)) {
        free(buffer);
        return NULL;
      }
    }

    char c = reader->buf[reader->pos++];

    if(c == '\r') {
      if(!overflow) {
        buffer[position] = '\0';
      }
      line_ready = 1;
      position = 0;
      continue;
    }

    if(c == '\n') {
      if(!line_ready && !overflow) {
        buffer[position] = '\0';
      }
      if(overflow) {
        buffer[0] = '\0';
      }
      return buffer;
    }

    if(line_ready) {
      line_ready = 0;
    }

    if(!overflow) {
      buffer[position++] = c;
    }

    if(position + 1 >= bufsize) {
      if(bufsize >= FTP_MAX_LINE) {
        overflow = 1;
        reader->line_too_long = 1;
        continue;
      }

      bufsize += 1024;
      if(bufsize > FTP_MAX_LINE) {
        bufsize = FTP_MAX_LINE;
      }
      buffer_backup = buffer;
      buffer = realloc(buffer, bufsize);
      if(!buffer) {
        FTP_LOG_PERROR("realloc");
        free(buffer_backup);
        return NULL;
      }
    }
  }
}

/**
 * Execute an FTP command.
 **/
static int
ftp_execute(ftp_env_t *env, char *line) {
  line += strspn(line, " ");
  if(!*line) {
    return 0;
  }

  char *sep = strchr(line, ' ');
  char *arg = strchr(line, 0);

  if(sep) {
    sep[0] = 0;
    arg = sep + 1;
  }

  arg += strspn(arg, " ");
  if(*arg) {
    char *end = arg + strlen(arg);
    while(end > arg && end[-1] == ' ') {
      end--;
    }
    *end = '\0';
  }

  for(char *p = line; *p; p++) {
    *p = (char)toupper((unsigned char)*p);
  }

  for(int i=0; i<nb_ftp_commands; i++) {
    if(strcmp(line, commands[i].name)) {
      continue;
    }

    if(commands[i].requires_kstuff) {
      kstuff_autopause_command_received_required();
    } else {
      kstuff_autopause_command_received();
    }
    return commands[i].func(env, arg);
  }

  kstuff_autopause_command_received();
  return ftp_cmd_unknown(env, arg);
}


/**
 * Greet a new FTP connection.
 **/
static int
ftp_greet(ftp_env_t *env) {
  char msg[0x200];
  size_t len;

  snprintf(msg, sizeof(msg),
           "220-Welcome to ftpsrv.elf running on pid %d\r\n"
           "220-Version: %s (built %s %s)\r\n"
           "220 Service is ready\r\n",
           getpid(), VERSION_TAG, __DATE__, __TIME__);

  len = strlen(msg);
  if(io_nwrite(env->active_fd, msg, len)) {
    return -1;
  }

  return 0;
}


/**
 * Entry point for new FTP connections.
 **/
static void*
ftp_thread(void *args) {
  ftp_env_t env;
  ftp_reader_t reader;
  bool running;
  char *line;
  char *cmd;

  env.data_fd     = -1;
  env.passive_fd  = -1;
  env.active_fd   = (int)(long)args;

  env.type        = 'I';
  env.data_offset = 0;
  env.data_offset_is_rest = 0;
  env.self2elf    = 0;
  env.self_verify = 1;
  env.rename_ready = 0;
  env.copy_ready = 0;
  env.copy_in_progress = 0;
  env.copy_thread_valid = 0;
  env.delete_in_progress = 0;
  env.delete_thread_valid = 0;

  pthread_mutex_init(&env.ctrl_mutex, NULL);
  pthread_mutex_init(&env.copy_mutex, NULL);
  pthread_mutex_init(&env.delete_mutex, NULL);

  strcpy(env.cwd, "/");
  memset(env.rename_path, 0, sizeof(env.rename_path));
  memset(env.copy_path, 0, sizeof(env.copy_path));
  memset(&env.data_addr, 0, sizeof(env.data_addr));
  env.xfer_buf_size = IO_COPY_BUFSIZE;
  env.xfer_buf = malloc(env.xfer_buf_size);
  if(!env.xfer_buf) {
    env.xfer_buf_size = 0;
  }
  memset(&reader, 0, sizeof(reader));
  reader.fd = env.active_fd;

  io_set_socket_opts(env.active_fd, 0);

  running = !ftp_greet(&env);

  while(running) {
    if(!(line = ftp_readline(&reader))) {
      if(reader.timed_out) {
        ftp_active_printf(&env, "421 Control connection timed out\r\n");
      }
      break;
    }

    if(reader.line_too_long) {
      ftp_active_printf(&env, "500 Line too long\r\n");
      free(line);
      continue;
    }

    cmd = line;
    if(strncasecmp(line, "SITE ", 5) == 0) {
      cmd += 5;
    }

    if(ftp_execute(&env, cmd)) {
      running = false;
    }

    free(line);
  }

  if(env.copy_thread_valid) {
    pthread_join(env.copy_thread, NULL);
  }
  if(env.delete_thread_valid) {
    pthread_join(env.delete_thread, NULL);
  }

  if(env.active_fd >= 0) {
    close(env.active_fd);
  }

  if(env.passive_fd >= 0) {
    close(env.passive_fd);
  }

  if(env.data_fd >= 0) {
    close(env.data_fd);
  }

  if(env.xfer_buf) {
    free(env.xfer_buf);
  }

  pthread_mutex_destroy(&env.copy_mutex);
  pthread_mutex_destroy(&env.delete_mutex);
  pthread_mutex_destroy(&env.ctrl_mutex);

  pthread_exit(NULL);

  return NULL;
}


/**
 * Serve FTP on a given port.
 **/
int
ftp_serve(uint16_t port, int notify_user) {
  struct sockaddr_in server_addr;
  struct sockaddr_in client_addr;
  char ip[INET_ADDRSTRLEN];
  struct ifaddrs *ifaddr;
  int ifaddr_wait = 1;
  socklen_t addr_len;
  pthread_t trd;
  int connfd;
  int srvfd;

  if(notify_user) {
    puts(".-------------------------------------------------------------.");
    puts("|  __   _                                             _    __ |");
    puts("| / _| | |_   _ __    ___   _ __  __   __       ___  | |  / _||");
    puts("|| |_  | __| | '_ \\  / __| | '__| \\ \\ / /      / _ \\ | | | |_ |");
    puts("||  _| | |_  | |_) | \\__ \\ | |     \\ V /   _  |  __/ | | |  _||");
    puts("||_|    \\__| | .__/  |___/ |_|      \\_/   (_)  \\___| |_| |_|  |");
    puts("|            |_|                                              |");
    printf("| %-26s Copyright (C) 2025 John Törnblom |\n", VERSION_TAG);
    puts("|                                                   & drakmor |\n");
    puts("'-------------------------------------------------------------'");
  }

  if(getifaddrs(&ifaddr) == -1) {
    FTP_LOG_PERROR("getifaddrs");
    return 0;
  }

  if(atomic_load_explicit(&ftp_stop_requested, memory_order_acquire)) {
    freeifaddrs(ifaddr);
    return 0;
  }

  // Enumerate all AF_INET IPs
  for(struct ifaddrs *ifa=ifaddr; ifa!=NULL; ifa=ifa->ifa_next) {
    if(ifa->ifa_addr == NULL) {
      continue;
    }

    if(ifa->ifa_addr->sa_family != AF_INET) {
      continue;
    }

    // skip localhost
    if(!strncmp("lo", ifa->ifa_name, 2)) {
      continue;
    }

    struct sockaddr_in *in = (struct sockaddr_in*)ifa->ifa_addr;
    inet_ntop(AF_INET, &(in->sin_addr), ip, sizeof(ip));

    // skip interfaces without an ip
    if(!strncmp("0.", ip, 2)) {
      continue;
    }

    if(notify_user) {
      notify("Serving FTP on %s:%d (%s)", ip, port, ifa->ifa_name);
    }

    ifaddr_wait = 0;
  }

  freeifaddrs(ifaddr);

  if(ifaddr_wait) {
    return 0;
  }

  if((srvfd=socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    FTP_LOG_PERROR("socket");
    return -1;
  }

  if(setsockopt(srvfd, SOL_SOCKET, SO_REUSEADDR, &(int){1}, sizeof(int)) < 0) {
    FTP_LOG_PERROR("setsockopt");
    close(srvfd);
    return -1;
  }

  memset(&server_addr, 0, sizeof(server_addr));
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
  server_addr.sin_port = htons(port);

  if(bind(srvfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) != 0) {
    int saved_errno = errno;
    FTP_LOG_PERROR("bind");
    notify("Unable to bind FTP server to port %u: %s", port,
           strerror(saved_errno));
    close(srvfd);
    errno = saved_errno;
    return FTP_SERVE_BIND_FAILED;
  }

  if(listen(srvfd, FTP_LISTEN_BACKLOG) != 0) {
    FTP_LOG_PERROR("listen");
    close(srvfd);
    return -1;
  }

  atomic_store_explicit(&ftp_server_fd, srvfd, memory_order_release);

  while(!atomic_load_explicit(&ftp_stop_requested, memory_order_acquire)) {
    addr_len = sizeof(client_addr);
    if((connfd=accept(srvfd, (struct sockaddr*)&client_addr, &addr_len)) < 0) {
      if(errno == EINTR) {
        continue;
      }
      if(atomic_load_explicit(&ftp_stop_requested, memory_order_acquire)) {
        break;
      }
      FTP_LOG_PERROR("accept");
      break;
    }

    if(pthread_create(&trd, NULL, ftp_thread,
                      (void *)(long)connfd)) {
      FTP_LOG_PERROR("pthread_create");
      close(connfd);
      continue;
    }
    pthread_detach(trd);
  }

  atomic_store_explicit(&ftp_server_fd, -1, memory_order_release);
  return close(srvfd);
}

void
ftp_server_prepare(void) {
  atomic_store_explicit(&ftp_server_fd, -1, memory_order_release);
  atomic_store_explicit(&ftp_stop_requested, false, memory_order_release);
}

void
ftp_server_stop(void) {
  const int fd = atomic_load_explicit(&ftp_server_fd, memory_order_acquire);
  atomic_store_explicit(&ftp_stop_requested, true, memory_order_release);
  if(fd >= 0) {
    /* shutdown wakes accept() without closing a descriptor that the serving
     * thread may still be using.  ftp_serve performs the final close. */
    (void)shutdown(fd, SHUT_RDWR);
  }
}

int
ftp_server_is_listening(void) {
  return atomic_load_explicit(&ftp_server_fd, memory_order_acquire) >= 0;
}


/*
  Local Variables:
  c-file-style: "gnu"
  End:
*/
