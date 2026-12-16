// SPDX-License-Identifier: GPL-2.0
/*
 * dns8d - DNS8 Handle Resolver Daemon (draft-thain-ipv8-04 section 8.2).
 *
 * Serves UDP DNS A queries and returns:
 *  - real LA for names in the client's own RN or RN 0 (public Internet)
 *  - sticky RFC 2544 handles (198.18.0.0/15) for cross-RN names
 *  - REFUSED for scoped RNs (222.x) without an agreed session
 */
#include "dns8_core.h"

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

static bool parse_rn_only(const char *s, uint32_t *rn)
{
	char tmp[64];
	uint32_t la;

	snprintf(tmp, sizeof(tmp), "%s-0.0.0.0", s);
	return ipv8_addr_parse(tmp, rn, &la);
}

static bool load_zone_file(struct dns8_table *tbl, const char *path)
{
	FILE *f = fopen(path, "r");
	char line[512];

	if (!f) {
		fprintf(stderr, "dns8d: open %s: %s\n", path, strerror(errno));
		return false;
	}
	while (fgets(line, sizeof(line), f)) {
		char col1[256], col2[256];
		uint32_t rn, la;

		if (line[0] == '#' || line[0] == '\n' || line[0] == '\r')
			continue;
		if (sscanf(line, "%255s %255s", col1, col2) != 2)
			continue;
		if (strcmp(col1, "allow-scoped") == 0) {
			if (!parse_rn_only(col2, &rn) ||
			    !dns8_table_allow_scoped(tbl, rn)) {
				fclose(f);
				return false;
			}
			continue;
		}
		if (!ipv8_addr_parse(col2, &rn, &la) ||
		    !dns8_table_add_record(tbl, col1, rn, la)) {
			fprintf(stderr, "dns8d: invalid record: %s %s\n",
				col1, col2);
			fclose(f);
			return false;
		}
	}
	fclose(f);
	return true;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: dns8d --client-rn <RN> --zone <file> "
		"[--listen <ip>] [--port <port>] [--max-queries <n>]\n");
}

int main(int argc, char **argv)
{
	const char *client_rn_str = NULL;
	const char *zone_path = NULL;
	const char *listen_ip = "127.0.0.1";
	uint16_t port = 5353;
	long max_queries = -1;
	long handled = 0;
	uint32_t client_rn = 0;
	struct dns8_table tbl;
	struct sockaddr_in sa;
	int fd, opt = 1, i;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--client-rn") == 0 && i + 1 < argc) {
			client_rn_str = argv[++i];
		} else if (strcmp(argv[i], "--zone") == 0 && i + 1 < argc) {
			zone_path = argv[++i];
		} else if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
			listen_ip = argv[++i];
		} else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
			port = (uint16_t)strtoul(argv[++i], NULL, 10);
		} else if (strcmp(argv[i], "--max-queries") == 0 && i + 1 < argc) {
			max_queries = strtol(argv[++i], NULL, 10);
		} else {
			usage();
			return 2;
		}
	}

	if (!client_rn_str || !zone_path ||
	    !parse_rn_only(client_rn_str, &client_rn)) {
		usage();
		return 2;
	}

	dns8_table_init(&tbl, client_rn);
	if (!load_zone_file(&tbl, zone_path))
		return 1;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("dns8d: socket");
		return 1;
	}
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (inet_pton(AF_INET, listen_ip, &sa.sin_addr) != 1) {
		fprintf(stderr, "dns8d: invalid listen ip: %s\n", listen_ip);
		close(fd);
		return 1;
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		perror("dns8d: bind");
		close(fd);
		return 1;
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("dns8d: listening %s:%u client_rn=%s records=%zu\n",
	       listen_ip, port, client_rn_str, tbl.num_records);

	while (!g_stop && (max_queries < 0 || handled < max_queries)) {
		uint8_t req[512], rsp[512];
		struct sockaddr_in cli;
		socklen_t clen = sizeof(cli);
		ssize_t n = recvfrom(fd, req, sizeof(req), 0,
				     (struct sockaddr *)&cli, &clen);
		uint16_t txid, qtype, qclass;
		size_t q_end = 0, rlen;
		char qname[DNS8_NAME_MAX];
		struct dns8_result res;
		uint8_t rcode = 0;
		char addr_buf[IPV8_ADDR_STR_MAX];
		char ip_buf[INET_ADDRSTRLEN];

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (dns8_parse_query(req, (size_t)n, &txid, qname, sizeof(qname),
				     &qtype, &qclass, &q_end) < 0)
			continue;

		if (qtype != 1u || qclass != 1u) {
			rcode = 4; /* NOTIMP */
			rlen = dns8_build_reply(rsp, sizeof(rsp), req, (size_t)n,
						q_end, rcode, 0, 0);
		} else {
			uint32_t cli_ip = ntohl(cli.sin_addr.s_addr);

			res = dns8_resolve(&tbl, cli_ip, qname,
					   (uint64_t)time(NULL));
			if (res.status == DNS8_RES_NXDOMAIN)
				rcode = 3;
			else if (res.status == DNS8_RES_REFUSED)
				rcode = 5;
			else if (res.status == DNS8_RES_EXHAUSTED)
				rcode = 2;

			rlen = dns8_build_reply(rsp, sizeof(rsp), req, (size_t)n,
						q_end, rcode, res.answer_ip,
						DNS8_HANDLE_TTL);
			if (rcode == 0) {
				ipv8_addr_format(addr_buf, sizeof(addr_buf),
						 res.target_rn, res.target_la);
				ipv8_la_format(ip_buf, sizeof(ip_buf),
					       res.answer_ip);
				printf("dns8d: %s -> %s (%s %s)\n",
				       qname, ip_buf, addr_buf,
				       res.status == DNS8_RES_OK_HANDLE ?
				       "handle" : "direct");
			}
		}
		if (rlen > 0)
			sendto(fd, rsp, rlen, 0,
			       (struct sockaddr *)&cli, clen);
		handled++;
	}

	close(fd);
	return 0;
}
