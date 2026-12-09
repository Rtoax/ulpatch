// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2022-2026 Rong Tao. All rights reserved. */
#include <sys/types.h>
#include <unistd.h>

#include "init.h"
#include "version.h"
#include "utils/log.h"
#include "utils/list.h"
#include "utils/utils.h"
#include "tests/test-api.h"


TEST(Utils_version, ulpatch_version, 0)
{
	int ret = 0;

	ret += ulpatch_version_major() != ULPATCH_VERSION_MAJOR;
	ret += ulpatch_version_minor() != ULPATCH_VERSION_MINOR;
	ret += ulpatch_version_patch() != ULPATCH_VERSION_PATCH;

	printf("%s\n", ulpatch_version());
	return ret;
}
