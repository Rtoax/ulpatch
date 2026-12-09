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


TEST(Utils, page, 0)
{
	int ret = 0;

	printf("PAGE_SIZE = %x, %lx\n", ulp_page_size(), PAGE_SIZE);
	printf("PAGE_SHIFT = %d, %d\n", ulp_page_shift(), PAGE_SHIFT);

	ret += ulp_page_size() != PAGE_SIZE;
	ret += ulp_page_shift() != PAGE_SHIFT;

	return ret;
}
