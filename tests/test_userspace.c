// SPDX-License-Identifier: GPL-2.0
/* Unit & integration tests for IPv8 userspace daemons (dns8d, xlate8d, bgp8d). */
#include "bgp8_core.h"
#include "dhcp8_core.h"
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

	/* Full IPv4 -> IPv8 -> IPv4 wire packet rewrite with L4 checksums */
	{
		uint8_t ip4[32], v8[64], back[64];
		size_t v8_len = 0, back_len = 0;

		memset(ip4, 0, sizeof(ip4));
		ip4[0] = 0x45; /* v4, ihl=5 */
		ip4[3] = 32;   /* tot_len=32 (20 IPv4 + 8 UDP + 4 data) */
		ip4[8] = 64;   /* TTL */
		ip4[9] = 17;   /* UDP */
		/* src 10.0.0.1 -> dst 198.18.0.5 */
		ip4[12] = 10; ip4[13] = 0; ip4[14] = 0; ip4[15] = 1;
		ip4[16] = 198; ip4[17] = 18; ip4[18] = 0; ip4[19] = 5;
		/* UDP sport=1234, dport=7000, len=12, data="test" */
		ip4[20] = 0x04; ip4[21] = 0xD2;
		ip4[22] = 0x1B; ip4[23] = 0x58;
		ip4[24] = 0x00; ip4[25] = 12;
		memcpy(ip4 + 28, "test", 4);

		CHECK(xlate8_rewrite_4to8(&tbl, 64512u, ip4, sizeof(ip4),
					  v8, sizeof(v8), &v8_len) == 0,
		      "rewrite 4-to-8 succeeds");
		CHECK(v8_len == 44u && (v8[0] >> 4) == 8u,
		      "4-to-8 adds 12-byte shim");
		CHECK(v8[28] == 10 && v8[29] == 0 && v8[30] == 0 && v8[31] == 2,
		      "4-to-8 rewrites dst LA to 10.0.0.2");

		/* Swap src/dst in v8 to simulate reply from 64513-10.0.0.2 -> 64512-10.0.0.1 */
		{
			uint8_t tmp[4];

			memcpy(tmp, v8 + 4, 4);
			memcpy(v8 + 4, v8 + 8, 4);
			memcpy(v8 + 8, tmp, 4);
			memcpy(tmp, v8 + 24, 4);
			memcpy(v8 + 24, v8 + 28, 4);
			memcpy(v8 + 28, tmp, 4);
		}
		CHECK(xlate8_rewrite_8to4(&tbl, false, v8, v8_len,
					  back, sizeof(back), &back_len) == 0,
		      "rewrite 8-to-4 reply succeeds");
		CHECK(back_len == 32u &&
		      back[12] == 198 && back[13] == 18 &&
		      back[14] == 0 && back[15] == 5,
		      "8-to-4 restores handle 198.18.0.5 as src");
	}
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

	/* RFC 4271 / RFC 4760 / RFC 8092 binary wire framing */
	{
		uint8_t wire[256];
		size_t wlen;
		uint16_t pasn = 0;
		uint32_t bid = 0;
		bool mp = false, b8x = false;
		struct bgp8_route dec;

		wlen = bgp8_rfc_encode_open(wire, sizeof(wire), 64512u,
					    0xC0A80A01u, true, true);
		CHECK(wlen > BGP8_RFC_HDR_LEN, "encode RFC4271 OPEN");
		CHECK(bgp8_rfc_decode_open(wire, wlen, &pasn, &bid, &mp, &b8x) &&
		      pasn == 64512u && bid == 0xC0A80A01u && mp && b8x,
		      "decode RFC4271 OPEN + MP-BGP + BGP8x");

		r1.cost_factor = 42u;
		wlen = bgp8_rfc_encode_update(wire, sizeof(wire), &r1);
		CHECK(wlen > BGP8_RFC_HDR_LEN, "encode RFC4271 UPDATE");
		CHECK(bgp8_rfc_decode_update(wire, wlen, &dec) &&
		      dec.pfx.rn == 64513u && dec.pfx.la == 0x0A020000u &&
		      dec.pfx.prefix_len == 24 && dec.cost_factor == 42u &&
		      dec.next_hop_v4 == 0xAC100201u,
		      "decode RFC4271 UPDATE + RFC8092 large comm + CF");
	}
}

static void test_dhcp8(void)
{
	struct dhcp8_pool pool;
	uint8_t req[300], rsp[300];
	uint8_t mac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
	size_t rlen;

	dhcp8_pool_init(&pool, 64512u, 0x0A00000Au, 0x0A000064u,
			0x0A0000FEu, 0x0A0000FDu, 3600u);
	memset(req, 0, sizeof(req));
	req[0] = 1;
	req[1] = 1;
	req[2] = 6;
	memcpy(req + 28, mac, 6);
	req[236] = 0x63; req[237] = 0x82; req[238] = 0x53; req[239] = 0x63;
	req[240] = 53; req[241] = 1; req[242] = DHCP8_DISCOVER;
	req[243] = 0xFF;

	rlen = dhcp8_handle_packet(&pool, req, 244, rsp, sizeof(rsp), 100);
	CHECK(rlen > 240 && rsp[0] == 2 && rsp[16] == 10 && rsp[19] == 10,
	      "DHCP8 DISCOVER -> OFFER 10.0.0.10");

	req[242] = DHCP8_REQUEST;
	rlen = dhcp8_handle_packet(&pool, req, 244, rsp, sizeof(rsp), 101);
	CHECK(rlen > 240 && rsp[16] == 10 && rsp[19] == 10,
	      "DHCP8 REQUEST -> sticky ACK 10.0.0.10");
}

int main(void)
{
	test_dns8();
	test_xlate8();
	test_bgp8();
	test_dhcp8();
	printf("test_userspace: %d checks, %d failures\n", g_checks, g_fails);
	return g_fails == 0 ? 0 : 1;
}
