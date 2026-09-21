/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Linked only into the ASan security build. --wrap also redirects the
 * callback address registered by gtp_proxy_vty.c for both GTP-C endpoints.
 */
#include <sanitizer/asan_interface.h>

#include "inet_server.h"

int __real_gtp_proxy_ingress_process(struct inet_server *, struct sockaddr_storage *);

int
__wrap_gtp_proxy_ingress_process(struct inet_server *srv, struct sockaddr_storage *addr)
{
	int ret;

	/* ASan otherwise sees the allocation boundary, not the datagram end. */
	__asan_poison_memory_region(pkt_buffer_end(srv->pbuff),
				   pkt_buffer_tailroom(srv->pbuff));
	ret = __real_gtp_proxy_ingress_process(srv, addr);
	/* The next recv must be able to overwrite the entire receive buffer. */
	__asan_unpoison_memory_region(srv->pbuff->head, pkt_buffer_size(srv->pbuff));
	return ret;
}
