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

#include <stdio.h>
#include <string.h>
#include <stdarg.h>

#define HEN_NOTIFY_NO_LEGACY_MACRO 1
#include <hen/notify.h>


void
notify(const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  hen_notify_v(/*show_watermark=*/0, fmt, args);
  va_end(args);
}
