// SPDX-License-Identifier: GPL-2.0
/*
 * bgp8d - BGP8 Route Control Daemon (draft-thain-ipv8-04 section 8.6).
 *
 * Exchanges IPv8 <RN>-<LA> reachability over TCP with a peer bgp8d instance
 * (VPNv4 <RN>:65535 default, native MP-BGP, or asn-ibgp-path large community)
 * and installs received best routes into ipv8.ko via Generic Netlink.
 */
#define _POSIX_C_SOURCE 200809L
#include "bgp8_core.h"
#include "nl8.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>

#define MAX_EXPORTS	32

static void usage(void)
{
	fprintf(stderr,
		"usage: bgp8d (--listen <ip>:<port> | --connect <ip>:<port>) "
		"--asn <asn> --nh4 <ip> --dev <ifname> "
		"[--export <RN-LA/len>]... [--mode native|vpnv4|large-comm] "
		"[--rfc4271]\n");
}

static bool parse_host_port(const char *s, char *ip, size_t cap, uint16_t *port)
{
	const char *colon = strrchr(s, ':');
	size_t len;

	if (!colon || colon == s)
		return false;
	len = (size_t)(colon - s);
	if (len >= cap)
		return false;
	memcpy(ip, s, len);
	ip[len] = '\0';
	*port = (uint16_t)strtoul(colon + 1, NULL, 10);
	return *port != 0;
}

static int tcp_listen_accept(const char *ip, uint16_t port)
{
	struct sockaddr_in sa;
	int srv, cli, opt = 1;

	srv = socket(AF_INET, SOCK_STREAM, 0);
	if (srv < 0)
		return -1;
	setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1 ||
	    bind(srv, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
	    listen(srv, 4) < 0) {
		close(srv);
		return -1;
	}
	cli = accept(srv, NULL, NULL);
	close(srv);
	return cli;
}

static int tcp_connect_retry(const char *ip, uint16_t port)
{
	struct sockaddr_in sa;
	int i;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1)
		return -1;

	for (i = 0; i < 40; i++) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);

		if (fd < 0)
			return -1;
		if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0)
			return fd;
		close(fd);
		nanosleep(&(struct timespec){ .tv_sec = 0, .tv_nsec = 50000000L },
			  NULL);
	}
	return -1;
}

int main(int argc, char **argv)
{
	const char *listen_arg = NULL, *connect_arg = NULL, *dev_name = NULL;
	uint32_t asn = 64500, nh4 = 0;
	enum bgp8_encap_mode mode = BGP8_MODE_VPNV4;
	bool rfc4271 = false;
	struct bgp8_route exports[MAX_EXPORTS];
	size_t nexp = 0, i;
	struct bgp8_rib rib;
	struct nl8_ctx nl;
	uint32_t ifindex;
	char ip[64];
	uint16_t port = 0;
	int peer_fd, argi;
	FILE *rx;
	char line[512];

	bgp8_rib_init(&rib);
	for (argi = 1; argi < argc; argi++) {
		if (strcmp(argv[argi], "--listen") == 0 && argi + 1 < argc) {
			listen_arg = argv[++argi];
		} else if (strcmp(argv[argi], "--connect") == 0 &&
			   argi + 1 < argc) {
			connect_arg = argv[++argi];
		} else if (strcmp(argv[argi], "--asn") == 0 &&
			   argi + 1 < argc) {
			asn = (uint32_t)strtoul(argv[++argi], NULL, 10);
		} else if (strcmp(argv[argi], "--nh4") == 0 &&
			   argi + 1 < argc) {
			if (!ipv8_la_parse(argv[++argi], &nh4)) {
				usage();
				return 2;
			}
		} else if (strcmp(argv[argi], "--dev") == 0 &&
			   argi + 1 < argc) {
			dev_name = argv[++argi];
		} else if (strcmp(argv[argi], "--export") == 0 &&
			   argi + 1 < argc) {
			if (nexp >= MAX_EXPORTS ||
			    !ipv8_route_prefix_parse(argv[++argi],
						     &exports[nexp].pfx)) {
				fprintf(stderr, "bgp8d: bad export %s\n",
					argv[argi]);
				return 2;
			}
			exports[nexp].active = true;
			exports[nexp].withdraw = false;
			exports[nexp].as_path_len = 1;
			exports[nexp].med = 10;
			nexp++;
		} else if (strcmp(argv[argi], "--mode") == 0 &&
			   argi + 1 < argc) {
			const char *m = argv[++argi];

			if (strcmp(m, "native") == 0)
				mode = BGP8_MODE_NATIVE;
			else if (strcmp(m, "vpnv4") == 0)
				mode = BGP8_MODE_VPNV4;
			else if (strcmp(m, "large-comm") == 0)
				mode = BGP8_MODE_LARGE_COMM;
			else {
				usage();
				return 2;
			}
		} else if (strcmp(argv[argi], "--rfc4271") == 0) {
			rfc4271 = true;
		} else {
			usage();
			return 2;
		}
	}

	if ((!listen_arg && !connect_arg) || !dev_name || nh4 == 0) {
		usage();
		return 2;
	}
	ifindex = if_nametoindex(dev_name);
	if (ifindex == 0) {
		fprintf(stderr, "bgp8d: unknown dev %s\n", dev_name);
		return 1;
	}
	if (nl8_open(&nl) < 0) {
		fprintf(stderr, "bgp8d: failed to open ipv8 genetlink\n");
		return 1;
	}

	if (listen_arg) {
		if (!parse_host_port(listen_arg, ip, sizeof(ip), &port)) {
			nl8_close(&nl);
			return 2;
		}
		peer_fd = tcp_listen_accept(ip, port);
	} else {
		if (!parse_host_port(connect_arg, ip, sizeof(ip), &port)) {
			nl8_close(&nl);
			return 2;
		}
		peer_fd = tcp_connect_retry(ip, port);
	}
	if (peer_fd < 0) {
		perror("bgp8d: peer connection");
		nl8_close(&nl);
		return 1;
	}

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (rfc4271) {
		uint8_t tx[512], rxbuf[2048];
		size_t tlen, off = 0, used = 0;

		tlen = bgp8_rfc_encode_open(tx, sizeof(tx), (uint16_t)asn,
					    nh4, true, true);
		if (tlen > 0)
			(void)send(peer_fd, tx, tlen, 0);
		for (i = 0; i < nexp; i++) {
			exports[i].mode = mode;
			exports[i].next_hop_v4 = nh4;
			exports[i].asn = asn;
			tlen = bgp8_rfc_encode_update(tx, sizeof(tx),
						      &exports[i]);
			if (tlen > 0)
				(void)send(peer_fd, tx, tlen, 0);
		}
		tlen = bgp8_rfc_encode_keepalive(tx, sizeof(tx));
		if (tlen > 0)
			(void)send(peer_fd, tx, tlen, 0);
		shutdown(peer_fd, SHUT_WR);

		for (;;) {
			ssize_t r = recv(peer_fd, rxbuf + used,
					 sizeof(rxbuf) - used, 0);
			if (r <= 0)
				break;
			used += (size_t)r;
			while (used - off >= BGP8_RFC_HDR_LEN) {
				uint16_t mlen = (uint16_t)(((uint16_t)rxbuf[off + 16] << 8) |
							   rxbuf[off + 17]);
				uint8_t mtype = rxbuf[off + 18];

				if (mlen < BGP8_RFC_HDR_LEN ||
				    off + mlen > used)
					break;
				if (mtype == BGP8_RFC_OPEN) {
					uint16_t pasn = 0;
					bool mp = false, b8x = false;

					if (bgp8_rfc_decode_open(rxbuf + off,
								 mlen, &pasn,
								 NULL, &mp,
								 &b8x)) {
						printf("bgp8d: rfc4271 OPEN asn=%u mp=%d bgp8x=%d\n",
						       pasn, mp ? 1 : 0,
						       b8x ? 1 : 0);
					}
				} else if (mtype == BGP8_RFC_UPDATE) {
					struct bgp8_route msg;

					if (bgp8_rfc_decode_update(rxbuf + off,
								   mlen, &msg)) {
						char pfx_buf[IPV8_ADDR_STR_MAX];
						int rc;

						bgp8_rib_apply(&rib, &msg);
						ipv8_route_prefix_format(pfx_buf,
									 sizeof(pfx_buf),
									 msg.pfx.rn,
									 msg.pfx.rn_mask,
									 msg.pfx.la,
									 msg.pfx.prefix_len);
						rc = nl8_route_add(&nl,
								   msg.pfx.rn,
								   msg.pfx.rn_mask,
								   msg.pfx.la,
								   msg.pfx.prefix_len,
								   ifindex,
								   IPV8_FWD_NATIVE,
								   0,
								   msg.next_hop_v4,
								   0);
						printf("bgp8d: rfc4271 install %s via4=0x%08x (rc=%d)\n",
						       pfx_buf, msg.next_hop_v4,
						       rc);
					}
				}
				off += mlen;
			}
			if (off > 0) {
				memmove(rxbuf, rxbuf + off, used - off);
				used -= off;
				off = 0;
			}
		}
		close(peer_fd);
		nl8_close(&nl);
		return 0;
	}

	for (i = 0; i < nexp; i++) {
		char msg[512];
		size_t mlen;

		exports[i].mode = mode;
		exports[i].next_hop_v4 = nh4;
		exports[i].asn = asn;
		mlen = bgp8_msg_format(msg, sizeof(msg), &exports[i]);
		if (mlen > 0)
			(void)send(peer_fd, msg, mlen, 0);
	}
	shutdown(peer_fd, SHUT_WR);

	rx = fdopen(peer_fd, "r");
	if (!rx) {
		close(peer_fd);
		nl8_close(&nl);
		return 1;
	}
	while (fgets(line, sizeof(line), rx)) {
		struct bgp8_route msg;
		const struct bgp8_route *best;
		char pfx_buf[IPV8_ADDR_STR_MAX];
		int rc;

		if (!bgp8_msg_parse(line, &msg))
			continue;
		bgp8_rib_apply(&rib, &msg);
		ipv8_route_prefix_format(pfx_buf, sizeof(pfx_buf),
					 msg.pfx.rn, msg.pfx.rn_mask,
					 msg.pfx.la, msg.pfx.prefix_len);
		if (msg.withdraw) {
			rc = nl8_route_del(&nl, msg.pfx.rn, msg.pfx.rn_mask,
					   msg.pfx.la, msg.pfx.prefix_len);
			printf("bgp8d: withdraw %s (rc=%d)\n", pfx_buf, rc);
			continue;
		}
		best = bgp8_rib_best(&rib, msg.pfx.rn, msg.pfx.rn_mask,
				     msg.pfx.la, msg.pfx.prefix_len);
		if (best) {
			rc = nl8_route_add(&nl, best->pfx.rn,
					   best->pfx.rn_mask, best->pfx.la,
					   best->pfx.prefix_len, ifindex,
					   IPV8_FWD_NATIVE, 0,
					   best->next_hop_v4, 0);
			printf("bgp8d: install %s via4=0x%08x (rc=%d)\n",
			       pfx_buf, best->next_hop_v4, rc);
		}
	}

	fclose(rx);
	nl8_close(&nl);
	return 0;
}
