// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2024-2026 Rong Tao. All rights reserved. */
#include <errno.h>
#include "utils/log.h"
#include "utils/list.h"
#include "utils/utils.h"
#include "utils/compiler.h"
#include "elf/elf-api.h"
#include "tests/test-api.h"


TEST(Elf_Reloc, rela, 0)
{
	rela_type_string(0);
	return errno;
}
