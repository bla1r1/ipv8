/* SPDX-License-Identifier: GPL-2.0 */
/* Generic Netlink client helpers for IPv8 userspace daemons. */
#ifndef IPV8_NL8_H
#define IPV8_NL8_H

#include "ipv8_core.h"
#include <stdbool.h>
#include <stdint.h>

struct nl8_ctx {
	int		fd;
	uint16_t	family_id;
	uint32_t	events_mcgrp_id;
	uint32_t	seq;
};

struct nl8_rn_miss_event {
	uint32_t	dst_rn;		/* host byte order */
	uint32_t	dst_la;		/* host byte order */
	uint32_t	src_rn;		/* host byte order */
	uint32_t	src_la;		/* host byte order */
	uint32_t	ifindex;	/* host byte order */
};

/* Open Generic Netlink socket and resolve the "ipv8" family and "events" mcgrp. */
int nl8_open(struct nl8_ctx *ctx);
void nl8_close(struct nl8_ctx *ctx);

/* Join the "events" multicast group to receive IPV8_CMD_RN_MISS upcalls. */
int nl8_subscribe_events(struct nl8_ctx *ctx);

/* Wait for and parse one IPV8_CMD_RN_MISS event (timeout_ms < 0 blocks). */
int nl8_recv_rn_miss(struct nl8_ctx *ctx, struct nl8_rn_miss_event *ev,
		     int timeout_ms);

/* Install or delete an IPv8 route in ipv8.ko FIB via Generic Netlink. */
int nl8_route_add(struct nl8_ctx *ctx, uint32_t rn, uint32_t rn_mask,
		  uint32_t la, uint32_t prefix_len, uint32_t ifindex,
		  uint32_t fwd_mode, uint32_t gw_la, uint32_t tunnel_v4,
		  uint32_t flags);
int nl8_route_del(struct nl8_ctx *ctx, uint32_t rn, uint32_t rn_mask,
		  uint32_t la, uint32_t prefix_len);

/* Set/clear IPV8_IF_F_OUTSIDE on an interface. */
int nl8_dev_set_outside(struct nl8_ctx *ctx, uint32_t ifindex, bool outside);

#endif /* IPV8_NL8_H */
