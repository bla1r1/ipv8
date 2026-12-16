// SPDX-License-Identifier: GPL-2.0
/*
 * dhcp8d - DHCP8 Lease & Route Number Assignment Daemon (draft-thain-ipv8-04).
 */
#include "dhcp8_core.h"
#include "ipv8_core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: dhcp8d --rn <RN> --start <ip> --end <ip> --gw <ip> "
		"--dns8 <ip> [--listen <ip>] [--port <port>] [--max <n>]\n");
}

int main(int argc, char **argv)
{
	uint32_t rn = 0, la_s = 0, la_e = 0, gw = 0, dns = 0, dummy = 0;
	const char *rn_s = NULL, *listen_ip = "127.0.0.1";
	uint16_t port = 6767;
	long max_pkts = -1, handled = 0;
	struct dhcp8_pool pool;
	struct sockaddr_in sa;
	int fd, opt = 1, i;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--rn") == 0 && i + 1 < argc) {
			rn_s = argv[++i];
		} else if (strcmp(argv[i], "--start") == 0 && i + 1 < argc) {
			if (!ipv8_la_parse(argv[++i], &la_s))
				return 2;
		} else if (strcmp(argv[i], "--end") == 0 && i + 1 < argc) {
			if (!ipv8_la_parse(argv[++i], &la_e))
				return 2;
		} else if (strcmp(argv[i], "--gw") == 0 && i + 1 < argc) {
			if (!ipv8_la_parse(argv[++i], &gw))
				return 2;
		} else if (strcmp(argv[i], "--dns8") == 0 && i + 1 < argc) {
			if (!ipv8_la_parse(argv[++i], &dns))
				return 2;
		} else if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
			listen_ip = argv[++i];
		} else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
			port = (uint16_t)strtoul(argv[++i], NULL, 10);
		} else if (strcmp(argv[i], "--max") == 0 && i + 1 < argc) {
			max_pkts = strtol(argv[++i], NULL, 10);
		} else {
			usage();
			return 2;
		}
	}

	if (rn_s) {
		char tmp[64];

		snprintf(tmp, sizeof(tmp), "%s-0.0.0.0", rn_s);
		if (!ipv8_addr_parse(tmp, &rn, &dummy))
			return 2;
	}
	if (!rn_s || !la_s || !la_e || !gw || !dns) {
		usage();
		return 2;
	}

	dhcp8_pool_init(&pool, rn, la_s, la_e, gw, dns, 3600);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (inet_pton(AF_INET, listen_ip, &sa.sin_addr) != 1 ||
	    bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return 1;
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("dhcp8d: listening %s:%u rn=%s\n", listen_ip, port, rn_s);

	while (!g_stop && (max_pkts < 0 || handled < max_pkts)) {
		uint8_t req[548], rsp[548];
		struct sockaddr_in cli;
		socklen_t clen = sizeof(cli);
		ssize_t n = recvfrom(fd, req, sizeof(req), 0,
				     (struct sockaddr *)&cli, &clen);
		size_t rlen;

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		rlen = dhcp8_handle_packet(&pool, req, (size_t)n, rsp,
					   sizeof(rsp), (uint64_t)time(NULL));
		if (rlen > 0) {
			sendto(fd, rsp, rlen, 0, (struct sockaddr *)&cli, clen);
			printf("dhcp8d: replied %zu bytes\n", rlen);
			handled++;
		}
	}

	close(fd);
	return 0;
}
