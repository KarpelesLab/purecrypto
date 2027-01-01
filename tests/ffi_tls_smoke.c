/*
 * In-process TLS 1.3 loopback test, driven entirely through the purecrypto
 * C ABI. Builds an ECDSA P-256 self-signed server cert, configures a
 * server + client, pumps the handshake to completion, exchanges application
 * data both directions, and closes.
 *
 * Build:
 *   cargo rustc --lib --release --features ffi --crate-type staticlib
 *   cc tests/ffi_tls_smoke.c -I include target/release/libpurecrypto.a \
 *      -lpthread -ldl -lm -o /tmp/ffi_tls_smoke && /tmp/ffi_tls_smoke
 */
#include "purecrypto.h"
#include <stdio.h>
#include <string.h>

static int fail(const char *msg) {
  fprintf(stderr, "FAIL: %s\n", msg);
  return 1;
}

/* Pump one side: drain whatever bytes the engine wants to send, feed them
 * to the peer. Returns the number of bytes pushed (so the caller knows
 * when both sides are idle).
 */
static size_t pump(PcTls *src, PcTls *dst) {
  uint8_t buf[16384];
  size_t n = sizeof(buf);
  if (pc_tls_pop(src, buf, &n) != PC_OK) return (size_t)-1;
  if (n == 0) return 0;
  if (pc_tls_feed(dst, buf, n, NULL) != PC_OK) return (size_t)-1;
  return n;
}

int main(void) {
  int rc;

  /* 1. Generate an ECDSA P-256 server key. */
  PcEcKey *server_key = pc_ec_generate(PC_P256);
  if (!server_key) return fail("pc_ec_generate");

  uint8_t key_pem[1024];
  size_t key_pem_len = sizeof(key_pem);
  if (pc_ec_private_to_pem(server_key, key_pem, &key_pem_len) != PC_OK)
    return fail("pc_ec_private_to_pem");

  /* 2. Self-sign a P-256 leaf certificate (CN = "ffi-tls.test"). */
  uint8_t cert_pem[2048];
  size_t cert_pem_len = sizeof(cert_pem);
  if (pc_ec_self_signed_pem(server_key, "ffi-tls.test", 30,
                            cert_pem, &cert_pem_len) != PC_OK)
    return fail("pc_ec_self_signed_pem");
  pc_ec_free(server_key);

  PcCert *cert = pc_cert_from_pem(cert_pem, cert_pem_len);
  if (!cert) return fail("pc_cert_from_pem");
  if (pc_cert_check_host(cert, "ffi-tls.test", 12) != PC_OK ||
      pc_cert_check_host(cert, "other.test", 10) != PC_VERIFICATION ||
      pc_cert_check_host(cert, "ffi-tls.test", 13) != PC_BAD_ENCODING)
    return fail("pc_cert_check_host");
  uint8_t roundtrip[2048];
  size_t roundtrip_len = 0;
  if (pc_cert_to_pem(cert, NULL, &roundtrip_len) != PC_BUFFER_TOO_SMALL ||
      roundtrip_len != cert_pem_len || roundtrip_len > sizeof(roundtrip) ||
      pc_cert_to_pem(cert, roundtrip, &roundtrip_len) != PC_OK ||
      memcmp(roundtrip, cert_pem, roundtrip_len) != 0)
    return fail("pc_cert_to_pem round trip");
  pc_cert_free(cert);

  /* 3. Server config: TLS 1.3, present (cert, key). A key from a different
   * pair must be refused up front with PC_KEY_MISMATCH. */
  PcTlsCfg *scfg = pc_tls_cfg_new(PC_TLS_SERVER, PC_TLS_1_3);
  if (!scfg) return fail("pc_tls_cfg_new server");
  {
    PcEcKey *other_key = pc_ec_generate(PC_P256);
    if (!other_key) return fail("pc_ec_generate (other)");
    uint8_t other_pem[1024];
    size_t other_pem_len = sizeof(other_pem);
    if (pc_ec_private_to_pem(other_key, other_pem, &other_pem_len) != PC_OK)
      return fail("pc_ec_private_to_pem (other)");
    pc_ec_free(other_key);
    if (pc_tls_cfg_set_certificate(scfg, cert_pem, cert_pem_len,
                                   other_pem, other_pem_len) != PC_KEY_MISMATCH)
      return fail("pc_tls_cfg_set_certificate accepted a mismatched key");
  }
  if (pc_tls_cfg_set_certificate(scfg, cert_pem, cert_pem_len,
                                 key_pem, key_pem_len) != PC_OK)
    return fail("pc_tls_cfg_set_certificate");

  /* 4. Client config: TLS 1.3, trust the server cert as a root + SNI. */
  PcTlsCfg *ccfg = pc_tls_cfg_new(PC_TLS_CLIENT, PC_TLS_1_3);
  if (!ccfg) return fail("pc_tls_cfg_new client");
  if (pc_tls_cfg_add_root_pem(ccfg, cert_pem, cert_pem_len) != PC_OK)
    return fail("pc_tls_cfg_add_root_pem");
  if (pc_tls_cfg_set_server_name(ccfg, "ffi-tls.test") != PC_OK)
    return fail("pc_tls_cfg_set_server_name");
  /* Pin the RFC 10024 SecP256r1MLKEM768 hybrid (with X25519 behind it),
   * so the negotiated-group accessors have something specific to report. */
  const uint16_t groups[2] = { PC_GROUP_SECP256R1MLKEM768, PC_GROUP_X25519 };
  if (pc_tls_cfg_set_groups(ccfg, groups, 2) != PC_OK)
    return fail("pc_tls_cfg_set_groups");
  const uint16_t x448 = 0x001e;
  if (pc_tls_cfg_set_groups(ccfg, &x448, 1) != PC_UNSUPPORTED)
    return fail("pc_tls_cfg_set_groups accepted an unimplemented group");
  /* The server selects in ITS preference order (RFC 8446 §4.2.8), and its
   * default order ranks X25519 above this hybrid: give it the same list so
   * the hybrid wins on both sides. */
  if (pc_tls_cfg_set_groups(scfg, groups, 2) != PC_OK)
    return fail("pc_tls_cfg_set_groups (server)");

  /* 5. Materialise both connections. */
  PcTls *server = pc_tls_new(scfg);
  PcTls *client = pc_tls_new(ccfg);
  if (!server || !client) return fail("pc_tls_new");

  /* 6. Drive the handshake by pumping until both sides report complete. */
  for (int iter = 0; iter < 32; iter++) {
    /* Advance each side. */
    pc_tls_handshake(client);
    pc_tls_handshake(server);

    size_t c_to_s = pump(client, server);
    if (c_to_s == (size_t)-1) return fail("pump c->s");
    size_t s_to_c = pump(server, client);
    if (s_to_c == (size_t)-1) return fail("pump s->c");

    if (pc_tls_is_handshake_complete(client)
        && pc_tls_is_handshake_complete(server)
        && c_to_s == 0 && s_to_c == 0)
      break;

    if (c_to_s == 0 && s_to_c == 0
        && (!pc_tls_is_handshake_complete(client)
            || !pc_tls_is_handshake_complete(server))) {
      fprintf(stderr, "stalled iter=%d ch=%d sh=%d\n",
              iter,
              pc_tls_is_handshake_complete(client),
              pc_tls_is_handshake_complete(server));
      return fail("handshake stalled");
    }
  }
  if (!pc_tls_is_handshake_complete(client)) return fail("client handshake");
  if (!pc_tls_is_handshake_complete(server)) return fail("server handshake");

  /* 7. Negotiated version should be 0x0304. */
  uint16_t ver = 0;
  if (pc_tls_negotiated_version(client, &ver) != PC_OK || ver != 0x0304)
    return fail("negotiated version");

  /* 7a. Cipher suite must be a TLS 1.3 code (0x1301 / 0x1302 / 0x1303). */
  uint16_t cs = 0;
  if (pc_tls_negotiated_cipher_suite(client, &cs) != PC_OK)
    return fail("pc_tls_negotiated_cipher_suite");
  if (cs != 0x1301 && cs != 0x1302 && cs != 0x1303)
    return fail("unexpected cipher suite");
  uint8_t cs_name[64];
  size_t cs_name_len = sizeof(cs_name);
  if (pc_tls_negotiated_cipher_suite_name(client, cs_name, &cs_name_len) != PC_OK)
    return fail("pc_tls_negotiated_cipher_suite_name");
  if (cs_name_len == 0) return fail("cipher suite name empty");

  /* 7a'. The key-exchange group: the hybrid both sides list first. */
  uint16_t group = 0;
  if (pc_tls_negotiated_group(client, &group) != PC_OK)
    return fail("pc_tls_negotiated_group");
  if (group != PC_GROUP_SECP256R1MLKEM768) return fail("unexpected group");
  if (pc_tls_negotiated_group(server, &group) != PC_OK
      || group != PC_GROUP_SECP256R1MLKEM768)
    return fail("server group");
  uint8_t group_name[32];
  size_t group_name_len = sizeof(group_name);
  if (pc_tls_negotiated_group_name(client, group_name, &group_name_len) != PC_OK)
    return fail("pc_tls_negotiated_group_name");
  if (group_name_len != strlen("SecP256r1MLKEM768")
      || memcmp(group_name, "SecP256r1MLKEM768", group_name_len) != 0)
    return fail("unexpected group name");

  /* 7b. Server-side SNI: the client set "ffi-tls.test"; the server should see it. */
  uint8_t sni[64];
  size_t sni_len = sizeof(sni);
  if (pc_tls_peer_server_name(server, sni, &sni_len) != PC_OK)
    return fail("pc_tls_peer_server_name");
  if (sni_len != strlen("ffi-tls.test")
      || memcmp(sni, "ffi-tls.test", sni_len) != 0)
    return fail("server didn't see expected SNI");
  /* Client-side: no SNI to surface (only servers see peer SNI). */
  sni_len = sizeof(sni);
  if (pc_tls_peer_server_name(client, sni, &sni_len) != PC_OK)
    return fail("pc_tls_peer_server_name client");
  if (sni_len != 0) return fail("client should not surface SNI");

  /* 8. Application data: client -> server. */
  const uint8_t hello[] = "hello from ffi-tls C";
  if (pc_tls_send(client, hello, sizeof(hello) - 1) != PC_OK)
    return fail("pc_tls_send client");

  /* Drain the client's wire bytes and feed them to the server. */
  uint8_t buf[16384];
  size_t n = sizeof(buf);
  if (pc_tls_pop(client, buf, &n) != PC_OK) return fail("pop client");
  if (n == 0) return fail("client emitted nothing");
  if (pc_tls_feed(server, buf, n, NULL) != PC_OK) return fail("feed server");

  uint8_t app[1024];
  size_t app_len = sizeof(app);
  rc = pc_tls_recv(server, app, &app_len);
  if (rc != PC_OK) return fail("pc_tls_recv server");
  if (app_len != sizeof(hello) - 1 || memcmp(app, hello, app_len) != 0)
    return fail("server received wrong app data");

  /* 9. Reverse direction: server -> client. */
  const uint8_t hi[] = "hi from server";
  if (pc_tls_send(server, hi, sizeof(hi) - 1) != PC_OK)
    return fail("pc_tls_send server");
  n = sizeof(buf);
  if (pc_tls_pop(server, buf, &n) != PC_OK) return fail("pop server");
  if (n == 0) return fail("server emitted nothing");
  if (pc_tls_feed(client, buf, n, NULL) != PC_OK) return fail("feed client");

  app_len = sizeof(app);
  rc = pc_tls_recv(client, app, &app_len);
  if (rc != PC_OK) return fail("pc_tls_recv client");
  if (app_len != sizeof(hi) - 1 || memcmp(app, hi, app_len) != 0)
    return fail("client received wrong app data");

  /* A new send can follow a size query before the retry. The two wire
   * chunks and the two plaintext chunks must remain in their original order.
   * Repeat after recycling both engine buffers. */
  for (int i = 0; i < 3; i++) {
    if (pc_tls_send(client, hello, sizeof(hello) - 1) != PC_OK) return fail("queue first");
    size_t need = 0;
    if (pc_tls_pop(client, NULL, &need) != PC_BUFFER_TOO_SMALL || !need || need > sizeof(buf))
      return fail("query first wire chunk");
    if (pc_tls_send(client, hi, sizeof(hi) - 1) != PC_OK) return fail("queue second");
    n = need;
    if (pc_tls_pop(client, buf, &n) != PC_OK || n != need ||
        pc_tls_feed(server, buf, n, NULL) != PC_OK) return fail("retry first wire chunk");

    app_len = 1;
    if (pc_tls_recv(server, app, &app_len) != PC_BUFFER_TOO_SMALL || app_len != sizeof(hello) - 1)
      return fail("query first message");
    n = sizeof(buf);
    if (pc_tls_pop(client, buf, &n) != PC_OK || n == 0 ||
        pc_tls_feed(server, buf, n, NULL) != PC_OK) return fail("deliver second wire chunk");
    if (pc_tls_recv(server, app, &app_len) != PC_OK || app_len != sizeof(hello) - 1 ||
        memcmp(app, hello, app_len) != 0) return fail("retry first message");
    app_len = sizeof(app);
    if (pc_tls_recv(server, app, &app_len) != PC_OK || app_len != sizeof(hi) - 1 ||
        memcmp(app, hi, app_len) != 0) return fail("deliver second message");
    app_len = sizeof(app);
    if (pc_tls_recv(server, app, &app_len) != PC_OK || app_len != 0)
      return fail("empty receive queue");
  }

  /* 10. ALPN was not configured; expect an empty selected protocol. */
  uint8_t alpn[64];
  size_t alpn_len = sizeof(alpn);
  if (pc_tls_alpn_selected(client, alpn, &alpn_len) != PC_OK)
    return fail("pc_tls_alpn_selected");
  if (alpn_len != 0) return fail("alpn should be empty");

  /* 11. Peer leaf certificate is available to the client. */
  uint8_t peer_der[2048];
  size_t peer_der_len = sizeof(peer_der);
  if (pc_tls_peer_certificate(client, peer_der, &peer_der_len) != PC_OK)
    return fail("pc_tls_peer_certificate");
  if (peer_der_len == 0) return fail("peer cert empty");

  /* 12. close_notify visibility: before the server closes, the client
   * reports an open connection; once the server's close_notify is fed,
   * pc_tls_recv reports the TLS-level EOF (PC_CLOSED), the query flips to
   * 1, and writes are refused by name. A caller that sees TCP EOF without
   * this is looking at a truncated stream. */
  if (pc_tls_received_close_notify(client) != 0)
    return fail("close_notify reported before any close");
  if (pc_tls_close(server) != PC_OK) return fail("pc_tls_close server");
  /* The closing side's own sends are refused by name from now on. */
  if (pc_tls_send(server, hi, sizeof(hi) - 1) != PC_CLOSED)
    return fail("pc_tls_send after a local close should report PC_CLOSED");
  n = sizeof(buf);
  if (pc_tls_pop(server, buf, &n) != PC_OK) return fail("pop close_notify");
  if (n == 0) return fail("server emitted no close_notify");
  if (pc_tls_feed(client, buf, n, NULL) != PC_OK) return fail("feed close_notify");
  if (pc_tls_received_close_notify(client) != 1)
    return fail("client did not see close_notify");
  app_len = sizeof(app);
  if (pc_tls_recv(client, app, &app_len) != PC_CLOSED || app_len != 0)
    return fail("pc_tls_recv should report PC_CLOSED");
  if (pc_tls_send(client, hi, sizeof(hi) - 1) != PC_CLOSED)
    return fail("pc_tls_send should report PC_CLOSED");
  if (pc_tls_received_close_notify(server) != 0)
    return fail("server should not report a received close_notify");

  /* 13. Clean shutdown. */
  pc_tls_close(client);

  pc_tls_free(client);
  pc_tls_free(server);
  pc_tls_cfg_free(ccfg);
  pc_tls_cfg_free(scfg);

  printf("ffi_tls_smoke: OK\n");
  return 0;
}
