// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2022-2026 Rong Tao. All rights reserved. */
#include <sys/types.h>
#include <unistd.h>

#include "init.h"
#include "version.h"
#include "utils/log.h"
#include "utils/utils.h"
#include "utils/list.h"
#include "tests/test-api.h"


TEST(Init, dry_run, 0)
{
	int ret = 0;

	if (is_dry_run())
		ret = EINVAL;

	return ret;
}

TEST(Init, verbose, 0)
{
	int ret = 0;

	if (is_verbose())
		ret = EINVAL;

	return ret;
}
