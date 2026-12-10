/* Userspace shim so the kernel's lib/lzo/lzo1x_compress.c builds as a test-vector generator. */
#pragma once
#define EXPORT_SYMBOL_GPL(x)
#define MODULE_LICENSE(x)
#define MODULE_DESCRIPTION(x)
