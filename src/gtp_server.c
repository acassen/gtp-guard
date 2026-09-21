/* SPDX-License-Identifier: AGPL-3.0-or-later */
/*
 * Soft:        The main goal of gtp-guard is to provide robust and secure
 *              extensions to GTP protocol (GPRS Tunneling Procol). GTP is
 *              widely used for data-plane in mobile core-network. gtp-guard
 *              implements a set of 3 main frameworks:
 *              A Proxy feature for data-plane tweaking, a Routing facility
 *              to inter-connect and a Firewall feature for filtering,
 *              rewriting and redirecting.
 *
 * Authors:     Alexandre Cassen, <acassen@gmail.com>
 *
 *              This program is free software; you can redistribute it and/or
 *              modify it under the terms of the GNU Affero General Public
 *              License Version 3.0 as published by the Free Software Foundation;
 *              either version 3.0 of the License, or (at your option) any later
 *              version.
 *
 * Copyright (C) 2023-2026 Alexandre Cassen, <acassen@gmail.com>
 */

#include "gtp_server.h"
#include "gtp.h"
#include "inet_server.h"
#include "inet_utils.h"
#include "logger.h"
#include "bitops.h"


/* Extern data */
extern struct thread_master *master;


/*
 *	Worker
 */
static int
gtp_server_snd(struct inet_server *srv, struct pkt_buffer *pbuff, ssize_t nbytes)
{
	struct gtp_server *s = srv->ctx;
	struct gtp_hdr *h = (struct gtp_hdr *) pbuff->head;

	/* metrics */
	gtp_metrics_pkt_update(&s->tx_metrics, nbytes);
	gtp_metrics_tx(&s->msg_metrics, h->type);
	gtp_metrics_cause_update(&s->cause_tx_metrics, pbuff);
	return 0;
}

static int
gtp_server_rcv(struct inet_server *srv, ssize_t nbytes)
{
	struct gtp_server *s = srv->ctx;

	gtp_metrics_pkt_update(&s->rx_metrics, nbytes);
	return 0;
}


/*
 *	GTP Server related
 */
int
gtp_server_init(struct gtp_server *s, void *ctx,
		int (*init) (struct inet_server *),
		int (*process) (struct inet_server *, struct sockaddr_storage *))
{
	struct inet_server *srv = &s->s;
	struct sockaddr_storage *addr = &srv->addr;
	int err;

	/* Init inet server */
	s->ctx = ctx;
	srv->ctx = s;
	srv->init = init;
	srv->process = process;
	srv->snd = gtp_server_snd;
	srv->rcv = gtp_server_rcv;

	/* Create UDP Listener */
	err = inet_server_init(&s->s, SOCK_DGRAM);
	if (err) {
		log_message(LOG_INFO, "%s(): Error creating GTP on [%s]:%d"
				    , __FUNCTION__
				    , inet_sockaddrtos(addr)
				    , ntohs(inet_sockaddrport(addr)));
		return -1;
	}

	/* So far so good */
	inet_server_start(srv, master);
	__set_bit(GTP_FL_RUNNING_BIT, &srv->flags);
	return 0;
}

int
gtp_server_destroy(struct gtp_server *s)
{
	/* INET_FL_RUNNING_BIT is cleared by inet_server_destroy() itself */
	return inet_server_destroy(&s->s);
}
