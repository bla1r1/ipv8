// SPDX-License-Identifier: GPL-2.0
/* Live packet injector for QEMU VM testing of ipv8.ko. */
#define _DEFAULT_SOURCE
#include "ipv8_core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/if.h>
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

int main(void)
{
	uint8_t pkt[256];
	uint8_t eth[256];
	uint8_t icmp[16];
	struct sockaddr_in sin;
	struct sockaddr_ll sll;
	size_t len;
	int fd;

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
	memset(eth, 0, 14);
	eth[12] = (uint8_t)(ETH_P_IPV8 >> 8);
	eth[13] = (uint8_t)(ETH_P_IPV8 & 0xff);
	memcpy(eth + 14, pkt, len);

	fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IPV8));
	if (fd < 0) {
		perror("socket(AF_PACKET, ETH_P_IPV8)");
		return 1;
	}
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_IPV8);
	sll.sll_ifindex = (int)if_nametoindex("lo");
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		perror("bind(lo)");
		close(fd);
		return 1;
	}
	if (send(fd, eth, 14 + len, 0) < 0) {
		perror("send(ETH_P_IPV8)");
		close(fd);
		return 1;
	}
	close(fd);
	printf("Test B sent (%zu bytes ETH_P_IPV8 -> 8-in-4 tunnel)\n", 14 + len);
	return 0;
}
