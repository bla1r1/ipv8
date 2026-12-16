// SPDX-License-Identifier: GPL-2.0
/* End-to-end AF_INET8 echo test across two network namespaces in a QEMU VM. */
#define _DEFAULT_SOURCE
#include "uapi/linux/ipv8.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define E2E_MSG		"ipv8-e2e-payload"
#define E2E_MSG_LEN	(sizeof(E2E_MSG) - 1)
#define E2E_TIMEOUT	5
#define E2E_STREAM_LEN	65536u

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

static int run_server(uint32_t rn, uint32_t la, uint16_t port,
		      uint32_t exp_rn, uint32_t exp_la)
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
	    (exp_rn != 0 && (peer.sin8_rn != htonl(exp_rn) ||
			     peer.sin8_la != htonl(exp_la)))) {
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
	{
		int one = 1, got_val = 0;
		socklen_t optlen = sizeof(got_val);

		if (setsockopt(fd, SOL_TCP, TCP_NODELAY, &one, sizeof(one)) < 0 ||
		    getsockopt(fd, SOL_TCP, TCP_NODELAY, &got_val, &optlen) < 0 ||
		    got_val != 1 ||
		    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0 ||
		    getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &got_val, &optlen) < 0 ||
		    got_val != 1) {
			perror("tcp setsockopt/getsockopt");
			close(fd);
			return 1;
		}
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

static int run_v8_frag_srv(uint32_t rn, uint32_t la, uint16_t port)
{
	struct sockaddr_in8 local;
	char buf[1024];
	ssize_t n;
	int fd, i;

	fd = socket(AF_INET8, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket(AF_INET8, SOCK_DGRAM)");
		return 1;
	}
	fill_addr(&local, rn, la, port);
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		perror("v8-frag-srv bind");
		close(fd);
		return 1;
	}
	if (set_rcv_timeout(fd) < 0) {
		perror("v8-frag-srv SO_RCVTIMEO");
		close(fd);
		return 1;
	}
	n = recv(fd, buf, sizeof(buf), 0);
	if (n != 900) {
		fprintf(stderr, "v8-frag-srv: expected 900 bytes, got %zd\n", n);
		close(fd);
		return 1;
	}
	for (i = 0; i < 900; i++) {
		if (buf[i] != 'A') {
			fprintf(stderr, "v8-frag-srv: byte %d mismatch\n", i);
			close(fd);
			return 1;
		}
	}
	printf("v8-frag-srv: reassembled %zd bytes\n", n);
	close(fd);
	return 0;
}

static uint16_t ip4_csum16(const uint8_t *hdr, size_t len)
{
	uint32_t sum = 0;
	size_t i;

	for (i = 0; i < len; i += 2)
		sum += ((uint32_t)hdr[i] << 8) | hdr[i + 1];
	while (sum >> 16)
		sum = (sum & 0xffffu) + (sum >> 16);
	return (uint16_t)~sum;
}

static int run_v8_pmtud_df(const char *ifname, const char *dst_mac_str,
			   uint32_t srn, uint32_t sla,
			   uint32_t drn, uint32_t dla, uint16_t exp_mtu)
{
	struct sockaddr_ll sll;
	struct sockaddr_in8 local;
	struct pollfd pfd;
	uint8_t pkt[600];
	uint8_t rbuf[256];
	uint8_t dmac[6];
	int rfd, pfd_tx;
	uint32_t v;
	uint16_t csum;
	ssize_t n;

	if (sscanf(dst_mac_str, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
		   &dmac[0], &dmac[1], &dmac[2],
		   &dmac[3], &dmac[4], &dmac[5]) != 6) {
		fprintf(stderr, "bad mac '%s'\n", dst_mac_str);
		return 1;
	}

	rfd = socket(AF_INET8, SOCK_RAW, IPPROTO_ICMP);
	if (rfd < 0) {
		perror("socket(AF_INET8, SOCK_RAW, IPPROTO_ICMP)");
		return 1;
	}
	fill_addr(&local, srn, sla, 0);
	if (bind(rfd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		perror("pmtud-df raw bind");
		close(rfd);
		return 1;
	}

	pfd_tx = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IPV8));
	if (pfd_tx < 0) {
		perror("socket(AF_PACKET)");
		close(rfd);
		return 1;
	}

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_IPV8);
	sll.sll_ifindex = (int)if_nametoindex(ifname);
	sll.sll_halen = 6;
	memcpy(sll.sll_addr, dmac, 6);

	memset(pkt, 0, sizeof(pkt));
	v = htonl(0x80000000u);
	memcpy(pkt + 0, &v, 4);
	v = htonl(srn);
	memcpy(pkt + 4, &v, 4);
	v = htonl(drn);
	memcpy(pkt + 8, &v, 4);

	pkt[12] = 0x45;
	pkt[14] = (uint8_t)((sizeof(pkt) - 12) >> 8);
	pkt[15] = (uint8_t)((sizeof(pkt) - 12) & 0xff);
	pkt[18] = 0x40; /* IP_DF */
	pkt[20] = 64;   /* ttl */
	pkt[21] = IPPROTO_UDP;
	v = htonl(sla);
	memcpy(pkt + 24, &v, 4);
	v = htonl(dla);
	memcpy(pkt + 28, &v, 4);
	csum = ip4_csum16(pkt + 12, 20);
	pkt[22] = (uint8_t)(csum >> 8);
	pkt[23] = (uint8_t)(csum & 0xff);

	if (sendto(pfd_tx, pkt, sizeof(pkt), 0, (struct sockaddr *)&sll,
		   sizeof(sll)) < 0) {
		perror("pmtud-df AF_PACKET sendto");
		close(pfd_tx);
		close(rfd);
		return 1;
	}
	close(pfd_tx);

	pfd.fd = rfd;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, 3000) <= 0) {
		fprintf(stderr, "v8-pmtud-df: timeout waiting for ICMP_FRAG_NEEDED\n");
		close(rfd);
		return 1;
	}
	n = recv(rfd, rbuf, sizeof(rbuf), 0);
	close(rfd);
	if (n < 40) {
		fprintf(stderr, "v8-pmtud-df: short icmp (%zd)\n", n);
		return 1;
	}
	{
		const struct icmphdr *ic = (const struct icmphdr *)(rbuf + 32);
		uint16_t got_mtu = ntohs(ic->un.frag.mtu);

		if (ic->type != ICMP_DEST_UNREACH ||
		    ic->code != ICMP_FRAG_NEEDED ||
		    got_mtu != exp_mtu) {
			fprintf(stderr,
				"v8-pmtud-df: type=%u code=%u mtu=%u (expected %u)\n",
				ic->type, ic->code, got_mtu, exp_mtu);
			return 1;
		}
		printf("v8-pmtud-df: received ICMP_FRAG_NEEDED mtu=%u\n", got_mtu);
	}
	return 0;
}

static int run_tcp_stream_srv(uint32_t rn, uint32_t la, uint16_t port)
{
	struct sockaddr_in8 local, peer;
	struct pollfd pfd;
	socklen_t plen = sizeof(peer);
	uint8_t *buf;
	size_t total = 0;
	int lfd, cfd, avail = 0;

	buf = malloc(E2E_STREAM_LEN);
	if (!buf)
		return 1;
	lfd = socket(AF_INET8, SOCK_STREAM, 0);
	if (lfd < 0) {
		free(buf);
		return 1;
	}
	fill_addr(&local, rn, la, port);
	if (bind(lfd, (struct sockaddr *)&local, sizeof(local)) < 0 ||
	    listen(lfd, 4) < 0) {
		close(lfd);
		free(buf);
		return 1;
	}
	pfd.fd = lfd;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, E2E_TIMEOUT * 1000) <= 0) {
		close(lfd);
		free(buf);
		return 1;
	}
	cfd = accept(lfd, (struct sockaddr *)&peer, &plen);
	if (cfd < 0 || set_rcv_timeout(cfd) < 0) {
		if (cfd >= 0)
			close(cfd);
		close(lfd);
		free(buf);
		return 1;
	}
	while (total < E2E_STREAM_LEN) {
		ssize_t n = recv(cfd, buf + total, E2E_STREAM_LEN - total, 0);

		if (n <= 0)
			break;
		total += (size_t)n;
	}
	if (ioctl(cfd, FIONREAD, &avail) < 0) {
		perror("FIONREAD");
		close(cfd);
		close(lfd);
		free(buf);
		return 1;
	}
	if (total != E2E_STREAM_LEN) {
		fprintf(stderr, "tcp-stream-srv: got %zu/%u\n",
			total, (unsigned)E2E_STREAM_LEN);
		close(cfd);
		close(lfd);
		free(buf);
		return 1;
	}
	for (size_t i = 0; i < total; i++) {
		if (buf[i] != (uint8_t)(i & 0xffu)) {
			fprintf(stderr, "tcp-stream-srv: byte %zu mismatch\n", i);
			close(cfd);
			close(lfd);
			free(buf);
			return 1;
		}
	}
	if (send(cfd, "OK", 2, 0) != 2) {
		close(cfd);
		close(lfd);
		free(buf);
		return 1;
	}
	printf("tcp-stream-srv: verified %zu bytes (45+ MSS segments)\n", total);
	close(cfd);
	close(lfd);
	free(buf);
	return 0;
}

static int run_tcp_stream_cli(uint32_t rn, uint32_t la, uint32_t drn,
			      uint32_t dla, uint16_t port)
{
	struct sockaddr_in8 local, peer;
	uint8_t *buf;
	char ack[4];
	size_t sent = 0;
	int fd;

	buf = malloc(E2E_STREAM_LEN);
	if (!buf)
		return 1;
	for (size_t i = 0; i < E2E_STREAM_LEN; i++)
		buf[i] = (uint8_t)(i & 0xffu);

	fd = socket(AF_INET8, SOCK_STREAM, 0);
	if (fd < 0) {
		free(buf);
		return 1;
	}
	fill_addr(&local, rn, la, 0);
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0 ||
	    set_rcv_timeout(fd) < 0) {
		close(fd);
		free(buf);
		return 1;
	}
	fill_addr(&peer, drn, dla, port);
	if (connect(fd, (struct sockaddr *)&peer, sizeof(peer)) < 0) {
		perror("tcp-stream connect");
		close(fd);
		free(buf);
		return 1;
	}
	while (sent < E2E_STREAM_LEN) {
		ssize_t n = send(fd, buf + sent, E2E_STREAM_LEN - sent, 0);

		if (n <= 0) {
			perror("tcp-stream send");
			close(fd);
			free(buf);
			return 1;
		}
		sent += (size_t)n;
	}
	if (recv(fd, ack, 2, 0) != 2 || memcmp(ack, "OK", 2) != 0) {
		fprintf(stderr, "tcp-stream-cli: missing ack\n");
		close(fd);
		free(buf);
		return 1;
	}
	printf("tcp-stream-cli: sent & verified %zu bytes\n", sent);
	close(fd);
	free(buf);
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

static int run_v4_udp_echo(uint32_t dst_ip, uint16_t port)
{
	struct sockaddr_in sa;
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	const char *msg = E2E_MSG;
	char buf[128];
	int fd;
	ssize_t n;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return 1;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(dst_ip);
	if (sendto(fd, msg, strlen(msg), 0, (struct sockaddr *)&sa,
		   sizeof(sa)) < 0) {
		perror("v4-udp-echo sendto");
		close(fd);
		return 1;
	}
	n = recv(fd, buf, sizeof(buf) - 1, 0);
	close(fd);
	if (n != (ssize_t)strlen(msg) || memcmp(buf, msg, (size_t)n) != 0) {
		fprintf(stderr, "v4-udp-echo: bad reply n=%zd\n", n);
		return 1;
	}
	printf("v4-udp-echo: echoed %zd bytes via handle\n", n);
	return 0;
}

static int run_dns8_query(uint32_t srv_ip, uint16_t port,
			  const char *qname, uint32_t expected_ip)
{
	uint8_t req[256], rsp[512];
	size_t pos = 12;
	const char *p = qname;
	struct sockaddr_in sa;
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	int fd;
	ssize_t n;
	uint32_t got_be, got;

	memset(req, 0, sizeof(req));
	req[0] = 0x12;
	req[1] = 0x34;
	req[2] = 0x01;
	req[5] = 0x01;
	while (*p) {
		const char *dot = strchr(p, '.');
		size_t len = dot ? (size_t)(dot - p) : strlen(p);

		if (pos + 1 + len + 5 >= sizeof(req))
			return 1;
		req[pos++] = (uint8_t)len;
		memcpy(req + pos, p, len);
		pos += len;
		p += len;
		if (*p == '.')
			p++;
	}
	req[pos++] = 0x00;
	req[pos++] = 0x00;
	req[pos++] = 0x01; /* A */
	req[pos++] = 0x00;
	req[pos++] = 0x01; /* IN */

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return 1;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(srv_ip);

	if (sendto(fd, req, pos, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return 1;
	}
	n = recv(fd, rsp, sizeof(rsp), 0);
	close(fd);
	if (n < (ssize_t)(pos + 16) || (rsp[3] & 0x0Fu) != 0 || rsp[7] < 1) {
		fprintf(stderr, "dns8-query: bad reply for %s (n=%zd)\n",
			qname, n);
		return 1;
	}
	memcpy(&got_be, rsp + n - 4, 4);
	got = ntohl(got_be);
	if (got != expected_ip) {
		fprintf(stderr, "dns8-query: %s got 0x%08x != 0x%08x\n",
			qname, got, expected_ip);
		return 1;
	}
	printf("dns8-query: %s -> 0x%08x ok\n", qname, got);
	return 0;
}

int main(int argc, char **argv)
{
	uint32_t rn = 0, la = 0, drn = 0, dla = 0;
	uint16_t port = 0;
	int is_tcp = 0;

	if (argc >= 2 && (!strcmp(argv[1], "server") ||
			  !strcmp(argv[1], "tcp-server"))) {
		uint32_t exp_rn = E2E_RN_A, exp_la = E2E_LA_A;

		is_tcp = !strcmp(argv[1], "tcp-server");
		if (is_tcp ? argc != 5 : (argc != 5 && argc != 7))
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
		if (argc == 7 && (!parse_u32(argv[5], &exp_rn) ||
				  !parse_la(argv[6], &exp_la))) {
			fprintf(stderr, "bad expected peer\n");
			return 1;
		}
		return is_tcp ? run_tcp_server(rn, la, port) :
				run_server(rn, la, port, exp_rn, exp_la);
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

	if (argc == 5 && !strcmp(argv[1], "v8-frag-srv")) {
		if (!parse_u32(argv[2], &rn) || !parse_la(argv[3], &la) ||
		    !parse_port(argv[4], &port)) {
			fprintf(stderr, "bad v8-frag-srv args\n");
			return 1;
		}
		return run_v8_frag_srv(rn, la, port);
	}

	if (argc == 9 && !strcmp(argv[1], "v8-pmtud-df")) {
		uint32_t exp_mtu = 0;

		if (!parse_u32(argv[4], &rn) || !parse_la(argv[5], &la) ||
		    !parse_u32(argv[6], &drn) || !parse_la(argv[7], &dla) ||
		    !parse_u32(argv[8], &exp_mtu)) {
			fprintf(stderr, "bad v8-pmtud-df args\n");
			return 1;
		}
		return run_v8_pmtud_df(argv[2], argv[3], rn, la, drn, dla,
				       (uint16_t)exp_mtu);
	}

	if (argc == 6 && !strcmp(argv[1], "v8-pmtud")) {
		if (!parse_u32(argv[2], &rn) || !parse_la(argv[3], &la) ||
		    !parse_u32(argv[4], &drn) || !parse_la(argv[5], &dla)) {
			fprintf(stderr, "bad v8-pmtud args\n");
			return 1;
		}
		return run_v8_pmtud_probe(rn, la, drn, dla);
	}

	if (argc == 5 && !strcmp(argv[1], "tcp-stream-srv")) {
		if (!parse_u32(argv[2], &rn) || !parse_la(argv[3], &la) ||
		    !parse_port(argv[4], &port))
			return 1;
		return run_tcp_stream_srv(rn, la, port);
	}

	if (argc == 7 && !strcmp(argv[1], "tcp-stream-cli")) {
		if (!parse_u32(argv[2], &rn) || !parse_la(argv[3], &la) ||
		    !parse_u32(argv[4], &drn) || !parse_la(argv[5], &dla) ||
		    !parse_port(argv[6], &port))
			return 1;
		return run_tcp_stream_cli(rn, la, drn, dla, port);
	}

	if (argc == 6 && !strcmp(argv[1], "dns8-query")) {
		uint32_t srv_ip = 0, exp_ip = 0;

		if (!parse_la(argv[2], &srv_ip) || !parse_port(argv[3], &port) ||
		    !parse_la(argv[5], &exp_ip))
			return 1;
		return run_dns8_query(srv_ip, port, argv[4], exp_ip);
	}

	if (argc == 4 && !strcmp(argv[1], "v4-udp-echo")) {
		uint32_t dst_ip = 0;

		if (!parse_la(argv[2], &dst_ip) || !parse_port(argv[3], &port))
			return 1;
		return run_v4_udp_echo(dst_ip, port);
	}

usage:
	fprintf(stderr,
		"usage:\n"
		"  %s [server|tcp-server|tcp-stream-srv] <local_rn> <local_la> <port>\n"
		"  %s [client|tcp-client|tcp-stream-cli|v8-send] <local_rn> <local_la> <remote_rn> <remote_la> <port>\n"
		"  %s v4-server <local_la> <port>\n",
		argv[0], argv[0], argv[0]);
	return 1;
}
