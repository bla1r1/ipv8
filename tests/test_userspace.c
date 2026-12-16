// SPDX-License-Identifier: GPL-2.0
/* Unit & integration tests for IPv8 userspace daemons (dns8d, xlate8d, bgp8d). */
#include "bgp8_core.h"
#include "dns8_core.h"
#include "xlate8_core.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, msg) do {						\
	g_checks++;							\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL: %s (%s:%d)\n",			\
			(msg), __FILE__, __LINE__);			\
		g_fails++;						\
	}								\
} while (0)

static size_t build_dns_a_query(uint8_t *buf, uint16_t txid, const char *name)
{
	size_t pos = 12;
	const char *p = name;

	memset(buf, 0, 12);
	buf[0] = (uint8_t)(txid >> 8);
	buf[1] = (uint8_t)(txid & 0xFFu);
	buf[2] = 0x01u; /* RD=1 */
	buf[5] = 0x01u; /* QDCOUNT=1 */

	while (*p) {
		const char *dot = strchr(p, '.');
		size_t len = dot ? (size_t)(dot - p) : strlen(p);

		buf[pos++] = (uint8_t)len;
		memcpy(buf + pos, p, len);
		pos += len;
		p += len;
		if (*p == '.')
			p++;
	}
	buf[pos++] = 0x00u;
	/* QTYPE=A (1), QCLASS=IN (1) */
	buf[pos++] = 0x00u;
	buf[pos++] = 0x01u;
	buf[pos++] = 0x00u;
	buf[pos++] = 0x01u;
	return pos;
}

static void test_dns8(void)
{
	struct dns8_table tbl;
	struct dns8_result r1, r2, r3, r_scoped, r_pub, r_own;
	const struct dns8_binding *b;
	uint32_t cli1 = 0x0A000001u; /* 10.0.0.1 */
	uint32_t cli2 = 0x0A000002u; /* 10.0.0.2 */
	uint32_t scoped_rn = 0xDE010203u; /* 222.1.2.3 */
	uint8_t q[128], rsp[256];
	size_t qlen, q_end = 0, rlen;
	uint16_t txid = 0, qtype = 0, qclass = 0;
	char qname[DNS8_NAME_MAX];

	dns8_table_init(&tbl, 64512u);
	CHECK(dns8_table_add_record(&tbl, "app.local", 64512u, 0x0A00000Au),
	      "add own-rn record");
	CHECK(dns8_table_add_record(&tbl, "dns.google", 0u, 0x08080808u),
	      "add rn0 public record");
	CHECK(dns8_table_add_record(&tbl, "svc.peer", 64513u, 0x0A00000Au),
	      "add cross-rn overlapping LA record");
	CHECK(dns8_table_add_record(&tbl, "secret.scoped", scoped_rn,
				    0x0A010101u),
	      "add scoped-rn record");

	/* Own RN -> real LA, no handle */
	r_own = dns8_resolve(&tbl, cli1, "app.local", 100);
	CHECK(r_own.status == DNS8_RES_OK_DIRECT, "own-rn direct status");
	CHECK(r_own.answer_ip == 0x0A00000Au, "own-rn real LA");

	/* RN 0 -> real public IP, no handle */
	r_pub = dns8_resolve(&tbl, cli1, "dns.google", 100);
	CHECK(r_pub.status == DNS8_RES_OK_DIRECT, "rn0 direct status");
	CHECK(r_pub.answer_ip == 0x08080808u, "rn0 real public IP");

	/* Scoped RN without session -> REFUSED */
	r_scoped = dns8_resolve(&tbl, cli1, "secret.scoped", 100);
	CHECK(r_scoped.status == DNS8_RES_REFUSED, "scoped without session refused");

	/* Allow scoped RN -> mints handle */
	CHECK(dns8_table_allow_scoped(&tbl, scoped_rn), "allow scoped rn");
	r_scoped = dns8_resolve(&tbl, cli1, "secret.scoped", 100);
	CHECK(r_scoped.status == DNS8_RES_OK_HANDLE, "scoped with session ok");
	CHECK((r_scoped.answer_ip & DNS8_HANDLE_MASK) == DNS8_HANDLE_BASE,
	      "scoped handle in 198.18.0.0/15");

	/* Cross-RN -> sticky handle */
	r1 = dns8_resolve(&tbl, cli1, "svc.peer", 100);
	CHECK(r1.status == DNS8_RES_OK_HANDLE && r1.new_binding,
	      "cross-rn mints new handle");
	CHECK((r1.answer_ip & DNS8_HANDLE_MASK) == DNS8_HANDLE_BASE,
	      "handle in 198.18.0.0/15");

	r2 = dns8_resolve(&tbl, cli1, "svc.peer.", 150);
	CHECK(r2.status == DNS8_RES_OK_HANDLE && !r2.new_binding,
	      "repeat lookup reuses binding");
	CHECK(r2.answer_ip == r1.answer_ip, "handle is sticky for same client");

	r3 = dns8_resolve(&tbl, cli2, "svc.peer", 150);
	CHECK(r3.status == DNS8_RES_OK_HANDLE && r3.new_binding,
	      "second client gets its own binding");

	b = dns8_lookup_handle(&tbl, cli1, r1.answer_ip);
	CHECK(b != NULL && b->target_rn == 64513u && b->target_la == 0x0A00000Au,
	      "lookup handle recovers target <RN>-<LA>");

	/* Expiry */
	CHECK(dns8_expire_bindings(&tbl, 500, 300) == 3u,
	      "expire all 3 idle bindings");
	CHECK(dns8_lookup_handle(&tbl, cli1, r1.answer_ip) == NULL,
	      "expired binding removed");

	/* Wire parser & builder */
	qlen = build_dns_a_query(q, 0xBEEFu, "svc.peer");
	CHECK(dns8_parse_query(q, qlen, &txid, qname, sizeof(qname),
			       &qtype, &qclass, &q_end) == 0,
	      "parse DNS A query");
	CHECK(txid == 0xBEEFu && strcmp(qname, "svc.peer") == 0 &&
	      qtype == 1u && qclass == 1u,
	      "parsed DNS query fields match");
	rlen = dns8_build_reply(rsp, sizeof(rsp), q, qlen, q_end, 0,
				0xC6120001u, 300);
	CHECK(rlen == q_end + 16u, "built DNS A reply length");
	CHECK(rsp[0] == 0xBE && rsp[1] == 0xEF && (rsp[2] & 0x80u) != 0 &&
	      rsp[7] == 1u, "DNS reply header flags and ANCOUNT=1");
	CHECK(rsp[rlen - 4] == 198 && rsp[rlen - 3] == 18 &&
	      rsp[rlen - 2] == 0 && rsp[rlen - 1] == 1,
	      "DNS reply RDATA equals 198.18.0.1");
}

static void test_xlate8(void)
{
	struct xlate8_table tbl;
	uint32_t out_rn = 0, out_la = 0, out_ip = 0, out_src = 0;

	xlate8_table_init(&tbl, 0xCB007101u); /* 203.0.113.1 */
	CHECK(xlate8_bind_4to8(&tbl, 0x0A000001u, 0xC6120005u,
			       64513u, 0x0A000002u),
	      "bind 4-to-8 handle");
	CHECK(!xlate8_bind_4to8(&tbl, 0x0A000001u, 0x08080808u,
				64513u, 0x0A000002u),
	      "reject non-198.18/15 handle");

	CHECK(xlate8_translate_4to8(&tbl, 0x0A000001u, 0xC6120005u, 64512u,
				    &out_rn, &out_la),
	      "translate 4-to-8 handle match");
	CHECK(out_rn == 64513u && out_la == 0x0A000002u,
	      "4-to-8 recovered target RN/LA");

	CHECK(!xlate8_translate_4to8(&tbl, 0x0A000001u, 0x08080808u, 64512u,
				     &out_rn, &out_la),
	      "public IPv4 is not a handle");
	CHECK(out_rn == 0u && out_la == 0x08080808u,
	      "public IPv4 maps to RN 0");

	CHECK(!xlate8_translate_4to8(&tbl, 0x0A000001u, 0x0A000009u, 64512u,
				     &out_rn, &out_la),
	      "RFC1918 direct is not a handle");
	CHECK(out_rn == 64512u && out_la == 0x0A000009u,
	      "RFC1918 direct maps to own_rn");

	CHECK(!xlate8_egress_8to4(&tbl, true, 0x7F0A0001u, 0x0A000001u,
				  &out_ip, &out_src),
	      "outside blocks 127.x private RN");
	CHECK(!xlate8_egress_8to4(&tbl, true, 0xDE010203u, 0x0A000001u,
				  &out_ip, &out_src),
	      "outside blocks 222.x scoped RN");
	CHECK(xlate8_egress_8to4(&tbl, true, 0u, 0x08080808u,
				 &out_ip, &out_src),
	      "outside allows RN 0 egress");
	CHECK(out_ip == 0x08080808u && out_src == 0xCB007101u,
	      "RN 0 egress sets dst LA and SNAT src");
}

static void test_bgp8(void)
{
	struct bgp8_rib rib;
	struct bgp8_route r1, r2, w;
	const struct bgp8_route *best;
	char buf[256];

	bgp8_rib_init(&rib);

	CHECK(bgp8_format_vpnv4_rd(buf, sizeof(buf), 64500u) > 0 &&
	      strcmp(buf, "64500:65535") == 0,
	      "VPNv4 RD/RT format");
	CHECK(bgp8_format_large_comm(buf, sizeof(buf), 64500u, 64501u) > 0 &&
	      strcmp(buf, "64500:8:64501") == 0,
	      "asn-ibgp-path large community format");

	memset(&r1, 0, sizeof(r1));
	CHECK(ipv8_route_prefix_parse("64513-10.2.0.0/24", &r1.pfx),
	      "parse bgp8 prefix");
	r1.mode = BGP8_MODE_VPNV4;
	r1.next_hop_v4 = 0xAC100201u; /* 172.16.2.1 */
	r1.asn = 64513u;
	r1.as_path_len = 2;
	r1.med = 20;

	CHECK(bgp8_msg_format(buf, sizeof(buf), &r1) > 0, "format bgp8 update");
	CHECK(bgp8_msg_parse(buf, &r2), "parse bgp8 update");
	CHECK(r2.mode == BGP8_MODE_VPNV4 && r2.pfx.rn == 64513u &&
	      r2.next_hop_v4 == 0xAC100201u && r2.as_path_len == 2,
	      "bgp8 update round-trip");

	CHECK(bgp8_rib_apply(&rib, &r2), "apply r1 to RIB");
	r2.next_hop_v4 = 0xAC100301u; /* 172.16.3.1 */
	r2.as_path_len = 1;           /* shorter AS path wins */
	CHECK(bgp8_rib_apply(&rib, &r2), "apply shorter r2 to RIB");

	best = bgp8_rib_best(&rib, 64513u, 0xFFFFFFFFu, 0x0A020000u, 24);
	CHECK(best != NULL && best->next_hop_v4 == 0xAC100301u,
	      "RIB selects shortest AS path");

	w = r2;
	w.withdraw = true;
	CHECK(bgp8_msg_format(buf, sizeof(buf), &w) > 0,
	      "format bgp8 withdraw");
	CHECK(bgp8_msg_parse(buf, &r2) && r2.withdraw,
	      "parse bgp8 withdraw");
	CHECK(bgp8_rib_apply(&rib, &r2), "withdraw r2 from RIB");

	best = bgp8_rib_best(&rib, 64513u, 0xFFFFFFFFu, 0x0A020000u, 24);
	CHECK(best != NULL && best->next_hop_v4 == 0xAC100201u,
	      "RIB falls back to r1 after withdraw");
}

int main(void)
{
	test_dns8();
	test_xlate8();
	test_bgp8();
	printf("test_userspace: %d checks, %d failures\n", g_checks, g_fails);
	return g_fails == 0 ? 0 : 1;
}
