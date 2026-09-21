/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Permit legitimate packet growth without unpoisoning arbitrary writes.
 * Separate archive member: selftests use pkt_buffer without the proxy.
 */
#include <sanitizer/asan_interface.h>

#include "pkt_buffer.h"

int __real_pkt_buffer_put_zero(struct pkt_buffer *, unsigned int);
int __real_pkt_buffer_pad(struct pkt_buffer *, unsigned int);

int
__wrap_pkt_buffer_put_zero(struct pkt_buffer *b, unsigned int size)
{
	if (size <= pkt_buffer_tailroom(b))
		__asan_unpoison_memory_region(pkt_buffer_end(b), size);
	return __real_pkt_buffer_put_zero(b, size);
}

int
__wrap_pkt_buffer_pad(struct pkt_buffer *b, unsigned int size)
{
	unsigned int len = pkt_buffer_len(b);

	/* pad's same-object call to put_zero is not intercepted by --wrap. */
	if (size > len && size - len <= pkt_buffer_tailroom(b))
		__asan_unpoison_memory_region(pkt_buffer_end(b), size - len);
	return __real_pkt_buffer_pad(b, size);
}
