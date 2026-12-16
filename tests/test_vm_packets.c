// SPDX-License-Identifier: GPL-2.0
/* Live packet injector for QEMU VM testing of ipv8.ko. */
#define _DEFAULT_SOURCE
#include "ipv8_core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint16_t csum16(const uint8_t *buf, size_t len)
{
	uint32_t sum = 0;
	size_t i;

	for (i = 0; i + 1 < len; i += 2)
		sum += (uint32_t)((buf[i] << 8) | buf[i + 1]);
	if (len & 1)
		sum += (uint32_t)(buf[len - 1] << 8);
	while (sum >> 16)
		sum = (sum & 0xffffu) + (sum >> 16);
	return (uint16_t)(~sum & 0xffffu);
}

static size_t build_ipv8(uint8_t *out, uint32_t srn, uint32_t sla,
			 uint32_t drn, uint32_t dla, uint8_t proto, uint8_t ttl,
			 const void *payload, size_t plen)
{
	struct ipv8hdr hdr;
	uint16_t chk;

	memset(&hdr, 0, sizeof(hdr));
	hdr.version_ihl = (IPV8_VERSION << 4) | IPV8_MIN_IHL;
	hdr.tot_len = htons((uint16_t)(IPV8_MIN_HDR_LEN + plen));
	hdr.id = htons(0x1234);
	hdr.ttl = ttl;
	hdr.protocol = proto;
	hdr.saddr_rn = htonl(srn);
	hdr.saddr_la = htonl(sla);
	hdr.daddr_rn = htonl(drn);
	hdr.daddr_la = htonl(dla);
	chk = ipv8_hdr_checksum(&hdr);
	hdr.check = htons(chk);

	memcpy(out, &hdr, sizeof(hdr));
	if (plen)
		memcpy(out + sizeof(hdr), payload, plen);
	return sizeof(hdr) + plen;
}

/* Build an ICMPv8 echo request (type 8) with a valid ICMP checksum. */
static size_t build_echo(uint8_t *out, uint16_t id, uint16_t seq,
			 const char *text)
{
	uint8_t buf[64];
	size_t plen = strlen(text);
	uint16_t ic;

	if (plen > sizeof(buf) - 8)
		return 0;

	memset(buf, 0, 8);
	buf[0] = 8;		/* ICMP_ECHO */
	buf[1] = 0;		/* code */
	buf[4] = (uint8_t)(id >> 8);
	buf[5] = (uint8_t)id;
	buf[6] = (uint8_t)(seq >> 8);
	buf[7] = (uint8_t)seq;
	memcpy(buf + 8, text, plen);

	ic = htons(csum16(buf, 8 + plen));
	memcpy(buf + 2, &ic, 2);

	memcpy(out, buf, 8 + plen);
	return 8 + plen;
}

/* Send @pkt as a native ETH_P_IPV8 frame on the loopback interface. */
static int send_eth_ipv8(const uint8_t *pkt, size_t len)
{
	uint8_t eth[512];
	struct sockaddr_ll sll;
	int fd;

	if (14 + len > sizeof(eth))
		return -1;

	memset(eth, 0, 14);
	eth[12] = (uint8_t)(ETH_P_IPV8 >> 8);
	eth[13] = (uint8_t)(ETH_P_IPV8 & 0xff);
	memcpy(eth + 14, pkt, len);

	fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IPV8));
	if (fd < 0) {
		perror("socket(AF_PACKET, ETH_P_IPV8)");
		return -1;
	}
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_IPV8);
	sll.sll_ifindex = (int)if_nametoindex("lo");
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		perror("bind(lo)");
		close(fd);
		return -1;
	}
	if (send(fd, eth, 14 + len, 0) < 0) {
		perror("send(ETH_P_IPV8)");
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

int main(void)
{
	uint8_t pkt[256];
	uint8_t icmp[16];
	struct sockaddr_in sin;
	size_t len;
	int fd;
	int rx_fd;
	int tx_fd;

	/* Build ICMP Echo Request payload for Test A */
	memset(icmp, 0, sizeof(icmp));
	icmp[0] = 8; /* Echo Request */
	icmp[4] = 0x42;
	icmp[5] = 0x42;
	icmp[7] = 1;
	memcpy(icmp + 8, "ipv8test", 8);
	{
		uint16_t ic = htons(csum16(icmp, sizeof(icmp)));

		memcpy(icmp + 2, &ic, 2);
	}

	/* Test A: IPv8-in-IPv4 (proto 253) with RN=0 -> decap -> IPv4 fallback */
	len = build_ipv8(pkt, 0, 0x7f000001u, 0, 0x7f000001u,
			 1, 64, icmp, sizeof(icmp));
	fd = socket(AF_INET, SOCK_RAW, IPPROTO_IPV8);
	if (fd < 0) {
		perror("socket(AF_INET, IPPROTO_IPV8)");
		return 1;
	}
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(0x7f000001u);
	if (sendto(fd, pkt, len, 0, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
		perror("sendto(IPPROTO_IPV8)");
		close(fd);
		return 1;
	}
	close(fd);
	printf("Test A sent (%zu bytes IPv8-in-IPv4 RN=0)\n", len);

	/* Test B: Native ETH_P_IPV8 (0x8080) -> FIB match -> 8-in-4 encap -> decap */
	len = build_ipv8(pkt, 64512u, 0x0a000002u, 64512u, 0x0a000001u,
			 17, 2, "hello-ipv8", 10);
	if (send_eth_ipv8(pkt, len) < 0)
		return 1;
	printf("Test B sent (%zu bytes ETH_P_IPV8 -> 8-in-4 tunnel)\n",
	       14 + len);

	/* Test C: AF_INET8 SOCK_DGRAM send/recv over the 8-in-4 tunnel */
	{
		struct sockaddr_in8 rx_addr;
		struct sockaddr_in8 tx_addr;
		struct sockaddr_in8 peer;
		struct pollfd pfd;
		static const char msg[] = "ping-ipv8-sock";
		char buf[128];
		socklen_t plen;
		ssize_t n;
		int rc;

		rx_fd = socket(AF_INET8, SOCK_DGRAM, 0);
		if (rx_fd < 0) {
			perror("socket(AF_INET8, SOCK_DGRAM) rx");
			return 1;
		}
		tx_fd = socket(AF_INET8, SOCK_DGRAM, 0);
		if (tx_fd < 0) {
			perror("socket(AF_INET8, SOCK_DGRAM) tx");
			close(rx_fd);
			return 1;
		}

		memset(&rx_addr, 0, sizeof(rx_addr));
		rx_addr.sin8_family = AF_INET8;
		rx_addr.sin8_port = htons(12345);
		rx_addr.sin8_rn = htonl(64512u);
		rx_addr.sin8_la = htonl(0x0a000001u);
		if (bind(rx_fd, (struct sockaddr *)&rx_addr, sizeof(rx_addr)) < 0) {
			perror("bind(rx 12345)");
			close(rx_fd);
			close(tx_fd);
			return 1;
		}

		memset(&tx_addr, 0, sizeof(tx_addr));
		tx_addr.sin8_family = AF_INET8;
		tx_addr.sin8_port = htons(12346);
		tx_addr.sin8_rn = htonl(64512u);
		tx_addr.sin8_la = htonl(0x0a000002u);
		if (bind(tx_fd, (struct sockaddr *)&tx_addr, sizeof(tx_addr)) < 0) {
			perror("bind(tx 12346)");
			close(rx_fd);
			close(tx_fd);
			return 1;
		}

		memset(&tx_addr, 0, sizeof(tx_addr));
		tx_addr.sin8_family = AF_INET8;
		tx_addr.sin8_port = htons(12345);
		tx_addr.sin8_rn = htonl(64512u);
		tx_addr.sin8_la = htonl(0x0a000001u);
		if (sendto(tx_fd, msg, sizeof(msg) - 1, 0,
			   (struct sockaddr *)&tx_addr, sizeof(tx_addr)) < 0) {
			perror("sendto(AF_INET8)");
			close(rx_fd);
			close(tx_fd);
			return 1;
		}

		memset(&pfd, 0, sizeof(pfd));
		pfd.fd = rx_fd;
		pfd.events = POLLIN;
		rc = poll(&pfd, 1, 2000);
		if (rc <= 0) {
			fprintf(stderr, "poll(rx) rc=%d errno=%d (%s)\n",
				rc, errno, strerror(errno));
			close(rx_fd);
			close(tx_fd);
			return 1;
		}

		memset(&peer, 0, sizeof(peer));
		plen = sizeof(peer);
		n = recvfrom(rx_fd, buf, sizeof(buf), 0,
			     (struct sockaddr *)&peer, &plen);
		if (n != (ssize_t)(sizeof(msg) - 1) ||
		    memcmp(buf, msg, sizeof(msg) - 1) != 0 ||
		    (size_t)plen != sizeof(peer) ||
		    peer.sin8_family != AF_INET8 ||
		    peer.sin8_port != htons(12346) ||
		    peer.sin8_rn != htonl(64512u) ||
		    peer.sin8_la != htonl(0x0a000002u)) {
			fprintf(stderr,
				"Test C mismatch: n=%zd plen=%u fam=%u port=%u rn=%08x la=%08x\n",
				n, (unsigned)plen, (unsigned)peer.sin8_family,
				(unsigned)ntohs(peer.sin8_port),
				(unsigned)ntohl(peer.sin8_rn),
				(unsigned)ntohl(peer.sin8_la));
			close(rx_fd);
			close(tx_fd);
			return 1;
		}

		close(rx_fd);
		close(tx_fd);
	}
	printf("Test C passed (AF_INET8 SOCK_DGRAM via 8-in-4 tunnel)\n");

	/*
	 * Test D: ICMPv8.  D1 is an echo request to a locally configured IPv8
	 * address (answered with an echo reply routed back over the 8-in-4
	 * tunnel); D2 has ttl=1 so the RX path answers with ICMP_TIME_EXCEEDED.
	 */
	len = build_echo(icmp, 0x1337, 1, "icmpv8-echo");
	if (!len)
		return 1;
	len = build_ipv8(pkt, 64512u, 0x0a000002u, 64512u, 0x0a000001u,
			 IPPROTO_ICMP, 64, icmp, len);
	if (send_eth_ipv8(pkt, len) < 0)
		return 1;
	printf("Test D1 sent (%zu bytes ICMPv8 echo request -> local addr)\n",
	       len);

	len = build_echo(icmp, 0x1338, 2, "icmpv8-ttl");
	if (!len)
		return 1;
	len = build_ipv8(pkt, 64512u, 0x0a000002u, 64512u, 0x0a000001u,
			 IPPROTO_ICMP, 1, icmp, len);
	if (send_eth_ipv8(pkt, len) < 0)
		return 1;
	printf("Test D2 sent (%zu bytes ICMPv8 echo request with ttl=1)\n", len);

	/* Test E: AF_INET8 SOCK_RAW send/recv (IPPROTO_ICMP via 8-in-4 tunnel) */
	{
		struct sockaddr_in8 raw_rx, raw_tx, rpeer;
		struct pollfd pfd;
		uint8_t rbuf[256];
		socklen_t rplen;
		ssize_t rn_got;
		size_t ilen;
		int rfd;

		rfd = socket(AF_INET8, SOCK_RAW, IPPROTO_ICMP);
		if (rfd < 0) {
			perror("socket(AF_INET8, SOCK_RAW, IPPROTO_ICMP)");
			return 1;
		}
		memset(&raw_rx, 0, sizeof(raw_rx));
		raw_rx.sin8_family = AF_INET8;
		raw_rx.sin8_rn = htonl(64512u);
		raw_rx.sin8_la = htonl(0x0a000003u);
		if (bind(rfd, (struct sockaddr *)&raw_rx, sizeof(raw_rx)) < 0) {
			perror("bind(SOCK_RAW)");
			close(rfd);
			return 1;
		}
		ilen = build_echo(icmp, 0x4242, 7, "raw-ping");
		if (!ilen) {
			close(rfd);
			return 1;
		}
		memset(&raw_tx, 0, sizeof(raw_tx));
		raw_tx.sin8_family = AF_INET8;
		raw_tx.sin8_rn = htonl(64512u);
		raw_tx.sin8_la = htonl(0x0a000003u);
		if (sendto(rfd, icmp, ilen, 0, (struct sockaddr *)&raw_tx,
			   sizeof(raw_tx)) != (ssize_t)ilen) {
			perror("sendto(SOCK_RAW)");
			close(rfd);
			return 1;
		}
		memset(&pfd, 0, sizeof(pfd));
		pfd.fd = rfd;
		pfd.events = POLLIN;
		if (poll(&pfd, 1, 2000) <= 0) {
			perror("poll(SOCK_RAW)");
			close(rfd);
			return 1;
		}
		rplen = sizeof(rpeer);
		rn_got = recvfrom(rfd, rbuf, sizeof(rbuf), 0,
				  (struct sockaddr *)&rpeer, &rplen);
		if (rn_got != (ssize_t)(IPV8_MIN_HDR_LEN + ilen) ||
		    ((const struct ipv8hdr *)rbuf)->protocol != IPPROTO_ICMP ||
		    rpeer.sin8_family != AF_INET8) {
			fprintf(stderr, "Test E mismatch: got=%zd exp=%zu\n",
				rn_got, IPV8_MIN_HDR_LEN + ilen);
			close(rfd);
			return 1;
		}
		close(rfd);
		printf("Test E passed (AF_INET8 SOCK_RAW IPPROTO_ICMP, %zd bytes)\n",
		       rn_got);
	}

	return 0;
}
