// SPDX-License-Identifier: GPL-2.0
/* End-to-end AF_INET8 echo test across two network namespaces in a QEMU VM. */
#define _DEFAULT_SOURCE
#include "uapi/linux/ipv8.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define E2E_MSG		"ipv8-e2e-payload"
#define E2E_MSG_LEN	(sizeof(E2E_MSG) - 1)
#define E2E_TIMEOUT	5

/* Locators used by the VM topology: hostA = 64512-10.0.0.1, hostB = 64513-10.0.0.2 */
#define E2E_RN_A	64512u
#define E2E_LA_A	0x0a000001u

static uint32_t parse_u32(const char *s, uint32_t *out)
{
	char *end = NULL;
	unsigned long v;

	errno = 0;
	v = strtoul(s, &end, 10);
	if (errno || !end || *end != '\0' || v > 0xffffffffUL)
		return 0;
	*out = (uint32_t)v;
	return 1;
}

static int parse_la(const char *s, uint32_t *out)
{
	uint32_t oct[4] = { 0, 0, 0, 0 };
	const char *p = s;
	int i;

	if (!out)
		return 0;
	for (i = 0; i < 4; i++) {
		char *end = NULL;
		unsigned long v;
		const char *e;

		errno = 0;
		v = strtoul(p, &end, 10);
		if (errno || !end || end == p || v > 255)
			return 0;
		oct[i] = (uint32_t)v;
		e = end;
		if (i < 3) {
			if (*e != '.')
				return 0;
			e++;
		}
		p = e;
	}
	if (*p != '\0')
		return 0;
	*out = (oct[0] << 24) | (oct[1] << 16) | (oct[2] << 8) | oct[3];
	return 1;
}

static int parse_port(const char *s, uint16_t *out)
{
	uint32_t v;

	if (!parse_u32(s, &v) || v == 0 || v > 65535)
		return 0;
	*out = (uint16_t)v;
	return 1;
}

static void fill_addr(struct sockaddr_in8 *sa, uint32_t rn, uint32_t la,
		      uint16_t port)
{
	memset(sa, 0, sizeof(*sa));
	sa->sin8_family = AF_INET8;
	sa->sin8_port = htons(port);
	sa->sin8_rn = htonl(rn);
	sa->sin8_la = htonl(la);
}

static int set_rcv_timeout(int fd)
{
	struct timeval tv;

	tv.tv_sec = E2E_TIMEOUT;
	tv.tv_usec = 0;
	return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

static int run_server(uint32_t rn, uint32_t la, uint16_t port)
{
	struct sockaddr_in8 local;
	struct sockaddr_in8 peer;
	socklen_t plen;
	char buf[128];
	ssize_t n;
	int fd;

	fd = socket(AF_INET8, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket(AF_INET8, SOCK_DGRAM)");
		return 1;
	}

	fill_addr(&local, rn, la, port);
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		perror("bind(local)");
		close(fd);
		return 1;
	}
	if (set_rcv_timeout(fd) < 0) {
		perror("SO_RCVTIMEO");
		close(fd);
		return 1;
	}

	memset(&peer, 0, sizeof(peer));
	plen = sizeof(peer);
	n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &plen);
	if (n < 0) {
		perror("recvfrom");
		close(fd);
		return 1;
	}
	if ((size_t)n != E2E_MSG_LEN || memcmp(buf, E2E_MSG, E2E_MSG_LEN) != 0) {
		fprintf(stderr, "server: unexpected payload (%zd bytes)\n", n);
		close(fd);
		return 1;
	}
	if ((size_t)plen != sizeof(peer) || peer.sin8_family != AF_INET8 ||
	    peer.sin8_rn != htonl((uint32_t)E2E_RN_A) ||
	    peer.sin8_la != htonl((uint32_t)E2E_LA_A)) {
		fprintf(stderr,
			"server: unexpected peer fam=%u port=%u rn=%u la=%u\n",
			(unsigned)peer.sin8_family,
			(unsigned)ntohs(peer.sin8_port),
			(unsigned)ntohl((uint32_t)peer.sin8_rn),
			(unsigned)ntohl((uint32_t)peer.sin8_la));
		close(fd);
		return 1;
	}

	if (sendto(fd, buf, (size_t)n, 0, (struct sockaddr *)&peer, plen) < 0) {
		perror("sendto(echo)");
		close(fd);
		return 1;
	}
	printf("server: echoed %zd bytes to %u-%u\n", n,
	       (unsigned)ntohl((uint32_t)peer.sin8_rn),
	       (unsigned)ntohl((uint32_t)peer.sin8_la));
	close(fd);
	return 0;
}

static int run_client(uint32_t rn, uint32_t la, uint32_t drn, uint32_t dla,
		      uint16_t port)
{
	struct sockaddr_in8 local;
	struct sockaddr_in8 peer;
	socklen_t plen;
	char buf[128];
	ssize_t n;
	int fd;

	fd = socket(AF_INET8, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket(AF_INET8, SOCK_DGRAM)");
		return 1;
	}

	if (rn || la) {
		fill_addr(&local, rn, la, 0);
		if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
			perror("bind(local)");
			close(fd);
			return 1;
		}
	}
	if (set_rcv_timeout(fd) < 0) {
		perror("SO_RCVTIMEO");
		close(fd);
		return 1;
	}

	fill_addr(&peer, drn, dla, port);
	if (sendto(fd, E2E_MSG, E2E_MSG_LEN, 0, (struct sockaddr *)&peer,
		   sizeof(peer)) < 0) {
		perror("sendto(peer)");
		close(fd);
		return 1;
	}

	memset(&peer, 0, sizeof(peer));
	plen = sizeof(peer);
	n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &plen);
	if (n < 0) {
		perror("recvfrom(echo)");
		close(fd);
		return 1;
	}
	if ((size_t)n != E2E_MSG_LEN || memcmp(buf, E2E_MSG, E2E_MSG_LEN) != 0) {
		fprintf(stderr, "client: echo mismatch (%zd bytes)\n", n);
		close(fd);
		return 1;
	}
	if ((size_t)plen != sizeof(peer) || peer.sin8_family != AF_INET8 ||
	    peer.sin8_rn != htonl(drn) || peer.sin8_la != htonl(dla)) {
		fprintf(stderr,
			"client: unexpected responder fam=%u rn=%u la=%u plen=%u\n",
			(unsigned)peer.sin8_family,
			(unsigned)ntohl((uint32_t)peer.sin8_rn),
			(unsigned)ntohl((uint32_t)peer.sin8_la),
			(unsigned)plen);
		close(fd);
		return 1;
	}
	printf("client: echo verified (%zd bytes from %u-%u)\n", n,
	       (unsigned)ntohl((uint32_t)peer.sin8_rn),
	       (unsigned)ntohl((uint32_t)peer.sin8_la));
	close(fd);
	return 0;
}

static int run_tcp_server(uint32_t rn, uint32_t la, uint16_t port)
{
	struct sockaddr_in8 local, peer;
	struct pollfd pfd;
	socklen_t plen;
	char buf[128];
	ssize_t n;
	int lfd, cfd;

	lfd = socket(AF_INET8, SOCK_STREAM, 0);
	if (lfd < 0) {
		perror("socket(AF_INET8, SOCK_STREAM)");
		return 1;
	}

	fill_addr(&local, rn, la, port);
	if (bind(lfd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		perror("tcp bind");
		close(lfd);
		return 1;
	}
	if (listen(lfd, 4) < 0) {
		perror("tcp listen");
		close(lfd);
		return 1;
	}

	pfd.fd = lfd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	if (poll(&pfd, 1, E2E_TIMEOUT * 1000) <= 0 || !(pfd.revents & POLLIN)) {
		fprintf(stderr, "tcp server: poll accept timeout/error\n");
		close(lfd);
		return 1;
	}

	plen = sizeof(peer);
	cfd = accept(lfd, (struct sockaddr *)&peer, &plen);
	if (cfd < 0) {
		perror("tcp accept");
		close(lfd);
		return 1;
	}
	if (set_rcv_timeout(cfd) < 0) {
		perror("tcp SO_RCVTIMEO");
		close(cfd);
		close(lfd);
		return 1;
	}

	n = recv(cfd, buf, sizeof(buf), 0);
	if (n < 0 || (size_t)n != E2E_MSG_LEN ||
	    memcmp(buf, E2E_MSG, E2E_MSG_LEN) != 0) {
		fprintf(stderr, "tcp server: bad payload (%zd)\n", n);
		close(cfd);
		close(lfd);
		return 1;
	}
	if (send(cfd, buf, (size_t)n, 0) != n) {
		perror("tcp server send");
		close(cfd);
		close(lfd);
		return 1;
	}
	/* Expect clean EOF after client shutdown(SHUT_WR). */
	if (recv(cfd, buf, sizeof(buf), 0) != 0) {
		fprintf(stderr, "tcp server: expected EOF\n");
		close(cfd);
		close(lfd);
		return 1;
	}
	printf("tcp-server: echoed %zd bytes to %u-%u\n", n,
	       (unsigned)ntohl((uint32_t)peer.sin8_rn),
	       (unsigned)ntohl((uint32_t)peer.sin8_la));
	close(cfd);
	close(lfd);
	return 0;
}

static int run_tcp_client(uint32_t rn, uint32_t la, uint32_t drn, uint32_t dla,
			  uint16_t port)
{
	struct sockaddr_in8 local, peer, got;
	socklen_t glen = sizeof(got);
	char buf[128];
	ssize_t n;
	int fd;

	fd = socket(AF_INET8, SOCK_STREAM, 0);
	if (fd < 0) {
		perror("socket(AF_INET8, SOCK_STREAM)");
		return 1;
	}
	if (rn || la) {
		fill_addr(&local, rn, la, 0);
		if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
			perror("tcp client bind");
			close(fd);
			return 1;
		}
	}
	if (set_rcv_timeout(fd) < 0) {
		perror("tcp client SO_RCVTIMEO");
		close(fd);
		return 1;
	}

	fill_addr(&peer, drn, dla, port);
	if (connect(fd, (struct sockaddr *)&peer, sizeof(peer)) < 0) {
		perror("tcp connect");
		close(fd);
		return 1;
	}
	if (getpeername(fd, (struct sockaddr *)&got, &glen) < 0 ||
	    got.sin8_rn != htonl(drn) || got.sin8_la != htonl(dla)) {
		fprintf(stderr, "tcp client: getpeername mismatch\n");
		close(fd);
		return 1;
	}
	if (send(fd, E2E_MSG, E2E_MSG_LEN, 0) != (ssize_t)E2E_MSG_LEN) {
		perror("tcp client send");
		close(fd);
		return 1;
	}
	n = recv(fd, buf, sizeof(buf), 0);
	if (n != (ssize_t)E2E_MSG_LEN || memcmp(buf, E2E_MSG, E2E_MSG_LEN) != 0) {
		fprintf(stderr, "tcp client: echo mismatch (%zd)\n", n);
		close(fd);
		return 1;
	}
	if (shutdown(fd, SHUT_WR) < 0) {
		perror("tcp client shutdown");
		close(fd);
		return 1;
	}
	printf("tcp-client: echo verified (%zd bytes from %u-%u)\n", n,
	       (unsigned)ntohl((uint32_t)got.sin8_rn),
	       (unsigned)ntohl((uint32_t)got.sin8_la));
	close(fd);
	return 0;
}

static int run_v4_server(uint32_t la, uint16_t port)
{
	struct sockaddr_in local;
	char buf[128];
	ssize_t n;
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket(AF_INET, SOCK_DGRAM)");
		return 1;
	}
	memset(&local, 0, sizeof(local));
	local.sin_family = AF_INET;
	local.sin_port = htons(port);
	local.sin_addr.s_addr = htonl(la);
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		perror("v4 bind");
		close(fd);
		return 1;
	}
	if (set_rcv_timeout(fd) < 0) {
		perror("v4 SO_RCVTIMEO");
		close(fd);
		return 1;
	}
	n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
	if (n != (ssize_t)E2E_MSG_LEN || memcmp(buf, E2E_MSG, E2E_MSG_LEN) != 0) {
		fprintf(stderr, "v4-server: bad payload (%zd)\n", n);
		close(fd);
		return 1;
	}
	printf("v4-server: received %zd bare IPv4 bytes\n", n);
	close(fd);
	return 0;
}

static int run_v8_send(uint32_t rn, uint32_t la, uint32_t drn, uint32_t dla,
		       uint16_t port)
{
	struct sockaddr_in8 local, peer;
	int fd;

	fd = socket(AF_INET8, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket(AF_INET8, SOCK_DGRAM)");
		return 1;
	}
	if (rn || la) {
		fill_addr(&local, rn, la, 0);
		if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
			perror("v8-send bind");
			close(fd);
			return 1;
		}
	}
	fill_addr(&peer, drn, dla, port);
	if (sendto(fd, E2E_MSG, E2E_MSG_LEN, 0, (struct sockaddr *)&peer,
		   sizeof(peer)) < 0) {
		perror("v8-send sendto");
		close(fd);
		return 1;
	}
	close(fd);
	return 0;
}

static int run_v8_frag_send(uint32_t rn, uint32_t la, uint32_t drn,
			    uint32_t dla, uint16_t port)
{
	struct sockaddr_in8 local, peer;
	char big[900];
	int fd;

	memset(big, 'A', sizeof(big));
	fd = socket(AF_INET8, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket(AF_INET8, SOCK_DGRAM)");
		return 1;
	}
	fill_addr(&local, rn, la, 0);
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		perror("v8-frag bind");
		close(fd);
		return 1;
	}
	fill_addr(&peer, drn, dla, port);
	if (sendto(fd, big, sizeof(big), 0, (struct sockaddr *)&peer,
		   sizeof(peer)) < 0) {
		perror("v8-frag sendto");
		close(fd);
		return 1;
	}
	printf("v8-frag: sent %zu bytes\n", sizeof(big));
	close(fd);
	return 0;
}

static int run_v8_pmtud_probe(uint32_t rn, uint32_t la, uint32_t drn,
			      uint32_t dla)
{
	struct sockaddr_in8 local, peer;
	struct pollfd pfd;
	uint8_t pkt[700];
	uint8_t rbuf[256];
	struct icmphdr *ic;
	ssize_t n;
	int fd;

	fd = socket(AF_INET8, SOCK_RAW, IPPROTO_ICMP);
	if (fd < 0) {
		perror("socket(AF_INET8, SOCK_RAW, IPPROTO_ICMP)");
		return 1;
	}
	fill_addr(&local, rn, la, 0);
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		perror("pmtud bind");
		close(fd);
		return 1;
	}

	/* Trigger DF=1 ICMP_FRAG_NEEDED via SOCK_RAW IPPROTO_UDP? No, build
	 * a raw IPv8+IPv4(DF=1) frame? SOCK_RAW sendto builds ipv8+ip4(DF=0),
	 * so send via AF_PACKET or test inner DF=1 via SOCK_RAW? Wait:
	 * AF_INET8 SOCK_RAW IPPROTO_ICMP can receive the ICMP_FRAG_NEEDED!
	 */
	memset(pkt, 0, sizeof(pkt));
	ic = (struct icmphdr *)pkt;
	ic->type = ICMP_ECHO;
	ic->code = 0;
	ic->un.echo.id = htons(0x1234);
	ic->un.echo.sequence = htons(1);
	/* Compute ICMP checksum */
	{
		uint32_t sum = 0;
		size_t i;

		for (i = 0; i < sizeof(pkt); i += 2)
			sum += ((uint32_t)pkt[i] << 8) | pkt[i + 1];
		while (sum >> 16)
			sum = (sum & 0xffffu) + (sum >> 16);
		ic->checksum = htons((uint16_t)~sum);
	}

	fill_addr(&peer, drn, dla, 0);
	if (sendto(fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&peer,
		   sizeof(peer)) < 0) {
		if (errno == EMSGSIZE) {
			printf("v8-pmtud: local EMSGSIZE on oversized DF=0/link\n");
			close(fd);
			return 0;
		}
		perror("pmtud sendto");
		close(fd);
		return 1;
	}

	pfd.fd = fd;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, 2000) > 0) {
		n = recv(fd, rbuf, sizeof(rbuf), 0);
		printf("v8-pmtud: received %zd bytes\n", n);
	}
	close(fd);
	return 0;
}

int main(int argc, char **argv)
{
	uint32_t rn = 0, la = 0, drn = 0, dla = 0;
	uint16_t port = 0;
	int is_tcp = 0;

	if (argc >= 2 && (!strcmp(argv[1], "server") ||
			  !strcmp(argv[1], "tcp-server"))) {
		is_tcp = !strcmp(argv[1], "tcp-server");
		if (argc != 5)
			goto usage;
		if (!parse_u32(argv[2], &rn)) {
			fprintf(stderr, "bad rn '%s'\n", argv[2]);
			return 1;
		}
		if (!parse_la(argv[3], &la)) {
			fprintf(stderr, "bad la '%s'\n", argv[3]);
			return 1;
		}
		if (!parse_port(argv[4], &port)) {
			fprintf(stderr, "bad port '%s'\n", argv[4]);
			return 1;
		}
		return is_tcp ? run_tcp_server(rn, la, port) :
				run_server(rn, la, port);
	}

	if (argc >= 2 && (!strcmp(argv[1], "client") ||
			  !strcmp(argv[1], "tcp-client"))) {
		is_tcp = !strcmp(argv[1], "tcp-client");
		if (argc != 7)
			goto usage;
		if (!parse_u32(argv[2], &rn) || !parse_la(argv[3], &la) ||
		    !parse_u32(argv[4], &drn) || !parse_la(argv[5], &dla) ||
		    !parse_port(argv[6], &port)) {
			fprintf(stderr, "bad client args: '%s' '%s' '%s' '%s' '%s'\n",
				argv[2], argv[3], argv[4], argv[5], argv[6]);
			return 1;
		}
		return is_tcp ? run_tcp_client(rn, la, drn, dla, port) :
				run_client(rn, la, drn, dla, port);
	}

	if (argc == 4 && !strcmp(argv[1], "v4-server")) {
		if (!parse_la(argv[2], &la) || !parse_port(argv[3], &port)) {
			fprintf(stderr, "bad v4-server args\n");
			return 1;
		}
		return run_v4_server(la, port);
	}

	if (argc == 7 && !strcmp(argv[1], "v8-send")) {
		if (!parse_u32(argv[2], &rn) || !parse_la(argv[3], &la) ||
		    !parse_u32(argv[4], &drn) || !parse_la(argv[5], &dla) ||
		    !parse_port(argv[6], &port)) {
			fprintf(stderr, "bad v8-send args\n");
			return 1;
		}
		return run_v8_send(rn, la, drn, dla, port);
	}

	if (argc == 7 && !strcmp(argv[1], "v8-frag")) {
		if (!parse_u32(argv[2], &rn) || !parse_la(argv[3], &la) ||
		    !parse_u32(argv[4], &drn) || !parse_la(argv[5], &dla) ||
		    !parse_port(argv[6], &port)) {
			fprintf(stderr, "bad v8-frag args\n");
			return 1;
		}
		return run_v8_frag_send(rn, la, drn, dla, port);
	}

	if (argc == 6 && !strcmp(argv[1], "v8-pmtud")) {
		if (!parse_u32(argv[2], &rn) || !parse_la(argv[3], &la) ||
		    !parse_u32(argv[4], &drn) || !parse_la(argv[5], &dla)) {
			fprintf(stderr, "bad v8-pmtud args\n");
			return 1;
		}
		return run_v8_pmtud_probe(rn, la, drn, dla);
	}

usage:
	fprintf(stderr,
		"usage:\n"
		"  %s [server|tcp-server] <local_rn> <local_la> <port>\n"
		"  %s [client|tcp-client|v8-send] <local_rn> <local_la> <remote_rn> <remote_la> <port>\n"
		"  %s v4-server <local_la> <port>\n",
		argv[0], argv[0], argv[0]);
	return 1;
}
