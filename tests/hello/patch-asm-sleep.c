// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2022-2026 Rong Tao. All rights reserved. */
#include <stdio.h>
#include <ulpatch/asm.h>
#include <ulpatch/meta.h>


void ulp_asm_sleep(unsigned long ul)
{
#ifndef __ulp_builtin_sleep
#error "Not found __ulp_builtin_sleep() macro"
#endif
	__ulp_builtin_sleep(1);
}
ULPATCH_INFO(ulp_asm_sleep, print_hello);
ULPATCH_AUTHOR("Rong Tao");
ULPATCH_LICENSE("GPL-2.0");
