// SPDX-License-Identifier: GPL-2.0
/* Unit tests for IPv8 core helpers (draft-thain-ipv8-04). */
#include "ipv8_core.h"

#include <stdio.h>
#include <string.h>

static int failures;
static int checks;

#define CHECK(cond)							      \
	do {								      \
		checks++;						      \
		if (!(cond)) {					      \
			failures++;					      \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		}							      \
	} while (0)

#define CHECK_STR(got, want)						      \
	do {								      \
		checks++;						      \
		if (strcmp((got), (want)) != 0) {				      \
			failures++;					      \
			printf("FAIL %s:%d: got \"%s\" want \"%s\"\n",	      \
			       __FILE__, __LINE__, (got), (want));	      \
		}							      \
	} while (0)

static uint32_t be32(uint32_t x) { return __builtin_bswap32(x); }

static void test_layout(void)
{
	CHECK(sizeof(struct ipv8_shim) == 12);
	CHECK(IPV8_SHIM_LEN == 12);
	CHECK(IPV8_MIN_IP4_LEN == 20);
	CHECK(IPV8_MIN_HDR_LEN == 32);
	CHECK(IPV8_VERSION == 8);
	CHECK(ETH_P_IPV8 == 0x88B5);
	CHECK(AF_INET8 == 19);
	CHECK(sizeof(struct sockaddr_in8) == 16);
	CHECK(IPV8_FWD_NATIVE == 0);
	CHECK(IPV8_FWD_VRF == 1);
	CHECK(offsetof(struct ipv8_shim, ver_cf) == 0);
	CHECK(offsetof(struct ipv8_shim, saddr_rn) == 4);
	CHECK(offsetof(struct ipv8_shim, daddr_rn) == 8);
	CHECK(sizeof(struct ipv8_addr) == 8);
	CHECK(strcmp(IPV8_GENL_NAME, "ipv8") == 0);
	CHECK(IPV8_GENL_VERSION == 1);
}

static void test_format(void)
{
	char buf[64];

	CHECK(ipv8_addr_format(buf, sizeof(buf), 0, 0xc0000201u) > 0);
	CHECK_STR(buf, "0-192.0.2.1");
	CHECK(ipv8_addr_format(buf, sizeof(buf), 64512, 0x0a000001u) > 0);
	CHECK_STR(buf, "64512-10.0.0.1");
	CHECK(ipv8_addr_format(buf, sizeof(buf), 16777215, 0x0a000001u) > 0);
	CHECK_STR(buf, "16777215-10.0.0.1");
	CHECK(ipv8_addr_format(buf, sizeof(buf), 0x7f000001u,
			       0x0a000001u) > 0);
	CHECK_STR(buf, "127.0.0.1-10.0.0.1");
	CHECK(ipv8_addr_format(buf, sizeof(buf), 0x64400001u,
			       0xc6336402u) > 0);
	CHECK_STR(buf, "100.64.0.1-198.51.100.2");
	CHECK(ipv8_addr_format(buf, sizeof(buf), 0xde000001u,
			       0x0a000001u) > 0);
	CHECK_STR(buf, "222.0.0.1-10.0.0.1");
	CHECK(ipv8_prefix_format(buf, sizeof(buf), 0, 0xc0000201u, 24) > 0);
	CHECK_STR(buf, "0-192.0.2.1/24");
	CHECK(ipv8_prefix_format(buf, sizeof(buf), 0, 0xc0000201u, 0) > 0);
	CHECK_STR(buf, "0-192.0.2.1/0");
	CHECK(ipv8_prefix_format(buf, sizeof(buf), 0, 0xc0000201u, 32) > 0);
	CHECK_STR(buf, "0-192.0.2.1/32");
	CHECK(ipv8_prefix_format(buf, sizeof(buf), 0, 0xc0000201u, 33) == 0);
	CHECK(ipv8_addr_format(buf, 5, 0, 0xc0000201u) == 0);
}
static void test_parse(void)
{
	uint32_t rn = 1, la = 1;
	struct ipv8_parsed p;

	CHECK(ipv8_addr_parse("0-192.0.2.1", &rn, &la));
	CHECK(rn == 0 && la == 0xc0000201u);
	CHECK(ipv8_addr_parse("64512-10.0.0.1", &rn, &la));
	CHECK(rn == 64512 && la == 0x0a000001u);
	CHECK(ipv8_addr_parse("16777215-10.0.0.1", &rn, &la));
	CHECK(rn == 16777215);
	CHECK(ipv8_addr_parse("127.0.0.1-10.0.0.1", &rn, &la));
	CHECK(rn == 0x7f000001u);
	CHECK(ipv8_addr_parse("100.64.0.1-198.51.100.2", &rn, &la));
	CHECK(rn == 0x64400001u && la == 0xc6336402u);
	CHECK(ipv8_addr_parse("255.255.255.255-255.255.255.255", &rn, &la));
	CHECK(rn == 0xffffffffu && la == 0xffffffffu);

	CHECK(!ipv8_addr_parse("", &rn, &la));
	CHECK(!ipv8_addr_parse("-", &rn, &la));
	CHECK(!ipv8_addr_parse("0", &rn, &la));
	CHECK(!ipv8_addr_parse("0-192.0.2", &rn, &la));
	CHECK(!ipv8_addr_parse("0-192.0.2.1.2", &rn, &la));
	CHECK(!ipv8_addr_parse("0-256.0.2.1", &rn, &la));
	CHECK(!ipv8_addr_parse("0-192.0.2.-1", &rn, &la));
	CHECK(!ipv8_addr_parse("192.0.2.1", &rn, &la));
	CHECK(!ipv8_addr_parse("0.0.0.1-10.0.0.1", &rn, &la));
	CHECK(!ipv8_addr_parse("00-10.0.0.1", &rn, &la));
	CHECK(!ipv8_addr_parse("16777216-10.0.0.1", &rn, &la));
	CHECK(!ipv8_addr_parse("4294967296-10.0.0.1", &rn, &la));
	CHECK(!ipv8_addr_parse("0-10.0.0.1 ", &rn, &la));
	CHECK(!ipv8_addr_parse(" 0-10.0.0.1", &rn, &la));
	CHECK(!ipv8_addr_parse("0-10.0.0.1/33", &rn, &la));
	CHECK(!ipv8_addr_parse("0-10.0.0.1/x", &rn, &la));

	CHECK(ipv8_prefix_parse("0-192.0.2.0/24", &p));
	CHECK(p.has_prefix && p.prefix_len == 24 && p.rn == 0);
	CHECK(ipv8_prefix_parse("0-192.0.2.1/0", &p));
	CHECK(p.has_prefix && p.prefix_len == 0);
	CHECK(ipv8_prefix_parse("0-192.0.2.1/32", &p));
	CHECK(p.has_prefix && p.prefix_len == 32);
	CHECK(ipv8_prefix_parse("127.0.0.1-10.0.0.1/16", &p));
	CHECK(p.rn == 0x7f000001u && p.prefix_len == 16);
	CHECK(!ipv8_prefix_parse("0-192.0.2.1/33", &p));
	CHECK(!ipv8_prefix_parse("0-192.0.2.1/032", &p));
	CHECK(!ipv8_prefix_parse("0-192.0.2.1/", &p));
	CHECK(!ipv8_prefix_parse("0-192.0.2.1/24/8", &p));
	CHECK(!ipv8_prefix_parse("0-192.0.2.1/-1", &p));
}

static void test_reserved(void)
{
	CHECK(ipv8_rn_is_reserved(0x7f000001u));
	CHECK(ipv8_rn_is_reserved(0xc8400001u));
	CHECK(ipv8_rn_is_reserved(0xc9000001u));
	CHECK(ipv8_rn_is_reserved(0xde000001u));
	CHECK(ipv8_rn_is_reserved(0xdf000001u));
	CHECK(ipv8_rn_is_reserved(0xe0000001u));
	CHECK(ipv8_rn_is_reserved(0xffffffffu));
	CHECK(!ipv8_rn_is_reserved(0));
	CHECK(!ipv8_rn_is_reserved(0x0a000001u));
	CHECK(!ipv8_rn_is_reserved(0x7e000001u));
	CHECK_STR(ipv8_rn_reserved_name(0x7f000001u), "private");
	CHECK_STR(ipv8_rn_reserved_name(0xc8400001u), "rine-peering");
	CHECK_STR(ipv8_rn_reserved_name(0xc9000001u), "route-connect");
	CHECK_STR(ipv8_rn_reserved_name(0xde000001u), "scoped");
	CHECK_STR(ipv8_rn_reserved_name(0xdf000001u), "experimental");
	CHECK_STR(ipv8_rn_reserved_name(0xe0000001u), "system-mask");
	CHECK_STR(ipv8_rn_reserved_name(0xffffffffu), "system");
	CHECK(ipv8_rn_reserved_name(0x0a000001u) == NULL);
	CHECK(ipv8_rn_is_decimal(be32(0)) == 1);
	CHECK(ipv8_rn_is_decimal(be32(0x00ffffff)) == 1);
	CHECK(ipv8_rn_is_decimal(be32(0x01000000)) == 0);
	CHECK(ipv8_rn_reserved(be32(0x7f000001)) == 1);
}
struct test_pkt {
	struct ipv8_shim shim;
	uint8_t ip4[20];
};

static struct test_pkt mkpkt(void)
{
	struct test_pkt p;
	uint16_t sum;

	memset(&p, 0, sizeof(p));
	p.shim.ver_cf = ipv8_shim_mk_ver_cf(IPV8_VERSION, 0);
	p.shim.saddr_rn = 0;
	p.shim.daddr_rn = be32(0x7f000001);

	p.ip4[0] = 0x45; /* version=4, ihl=5 */
	p.ip4[2] = 0;
	p.ip4[3] = 20;   /* tot_len=20 */
	p.ip4[4] = 0x12;
	p.ip4[5] = 0x34;
	p.ip4[8] = 64;   /* ttl=64 */
	p.ip4[9] = 17;   /* protocol=UDP */
	/* saddr=10.0.0.1, daddr=192.0.2.1 */
	p.ip4[12] = 10; p.ip4[15] = 1;
	p.ip4[16] = 192; p.ip4[18] = 2; p.ip4[19] = 1;
	sum = ipv8_ip4_checksum(p.ip4, 20);
	p.ip4[10] = (uint8_t)(sum >> 8);
	p.ip4[11] = (uint8_t)(sum & 0xff);
	return p;
}

static void test_checksum(void)
{
	struct test_pkt p = mkpkt();
	uint16_t sum;

	CHECK(ipv8_ip4_checksum(NULL, 20) == 0);
	CHECK(ipv8_pkt_validate(NULL, 32) == false);
	CHECK(ipv8_is_ipv4_compatible(NULL) == false);

	sum = (uint16_t)((p.ip4[10] << 8) | p.ip4[11]);
	CHECK(sum != 0);
	CHECK(ipv8_ip4_checksum(p.ip4, 20) == sum);
	CHECK(ipv8_pkt_validate(&p, sizeof(p)) == true);

	p.ip4[11] ^= 0x01;
	CHECK(ipv8_pkt_validate(&p, sizeof(p)) == false);

	p = mkpkt();
	p.shim.ver_cf = ipv8_shim_mk_ver_cf(7, 0);
	CHECK(ipv8_pkt_validate(&p, sizeof(p)) == false);

	p = mkpkt();
	p.ip4[0] = 0x44; /* ihl=4 (<5) */
	CHECK(ipv8_pkt_validate(&p, sizeof(p)) == false);

	p = mkpkt();
	p.ip4[3] = 19; /* tot_len=19 (<20) */
	CHECK(ipv8_pkt_validate(&p, sizeof(p)) == false);

	p = mkpkt();
	CHECK(ipv8_pkt_validate(&p, sizeof(p) - 1) == false);
}

static void test_v4compat(void)
{
	struct test_pkt p = mkpkt();

	CHECK(ipv8_is_ipv4_compatible(&p.shim) == false);
	p.shim.daddr_rn = 0;
	CHECK(ipv8_is_ipv4_compatible(&p.shim) == true);
	p.shim.saddr_rn = be32(0x00000001);
	CHECK(ipv8_is_ipv4_compatible(&p.shim) == true);
	p.shim.daddr_rn = be32(0x7f000001);
	CHECK(ipv8_is_ipv4_compatible(&p.shim) == false);
}

static void test_route_wildcard(void)
{
	struct ipv8_parsed p;
	char buf[64];

	/* Private 127.x, Scoped 222.x, and RINE 200.x allow per-octet '*'. */
	CHECK(ipv8_route_prefix_parse("127.10.*.*-10.20.0.0/16", &p) == true);
	CHECK(p.rn == 0x7f0a0000u && p.rn_mask == 0xffff0000u);
	CHECK(p.la == 0x0a140000u && p.prefix_len == 16);
	CHECK(ipv8_route_prefix_format(buf, sizeof(buf), p.rn, p.rn_mask,
				       p.la, p.prefix_len) > 0);
	CHECK(strcmp(buf, "127.10.*.*-10.20.0.0/16") == 0);

	CHECK(ipv8_route_prefix_parse("222.0.*.1-10.0.0.0/8", &p) == true);
	CHECK(p.rn == 0xde000001u && p.rn_mask == 0xffff00ffu);

	CHECK(ipv8_route_prefix_parse("200.*.*.*-198.51.100.0/24", &p) == true);
	CHECK(p.rn == 0xc8000000u && p.rn_mask == 0xff000000u);

	/* Route Connect 201.x, public, and leading-octet '*' must fail. */
	CHECK(ipv8_route_prefix_parse("201.0.*.*-100.64.0.0/30", &p) == false);
	CHECK(ipv8_route_prefix_parse("192.0.*.*-10.0.0.0/8", &p) == false);
	CHECK(ipv8_route_prefix_parse("*.10.0.1-10.0.0.0/8", &p) == false);
	CHECK(ipv8_prefix_parse("127.10.*.*-10.0.0.0/8", &p) == false);

	/* Legacy 8-octet dotted input (R.R.R.R.n.n.n.n) -> canonical <RN>-<LA>. */
	CHECK(ipv8_prefix_parse("127.10.60.10.10.0.0.1", &p) == true);
	CHECK(p.rn == 0x7f0a3c0au && p.la == 0x0a000001u && !p.has_prefix);
	CHECK(ipv8_addr_format(buf, sizeof(buf), p.rn, p.la) > 0);
	CHECK(strcmp(buf, "127.10.60.10-10.0.0.1") == 0);
	CHECK(ipv8_prefix_parse("0.0.252.0.10.20.30.0/24", &p) == true);
	CHECK(p.rn == 64512u && p.la == 0x0a141e00u && p.prefix_len == 24);
}

int main(void)
{
	test_layout();
	test_format();
	test_parse();
	test_reserved();
	test_checksum();
	test_v4compat();
	test_route_wildcard();
	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
