// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2022-2026 Rong Tao. All rights reserved. */
#include <sys/types.h>
#include <unistd.h>
#include "utils/log.h"
#include "utils/utils.h"
#include "tests/test-api.h"


static void bar(void)
{
	do_backtrace(stdout);
}

static void foo(void)
{
	bar();
}

TEST(Utils_backtrace, base, 0)
{
	foo();
	return 0;
}
