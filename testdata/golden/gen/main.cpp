// goldengen — emits protocol golden vectors as NDJSON on stdout, by
// driving the MeshCore reference sources directly (Packet, Identity,
// Utils, AdvertDataHelpers + the vendored orlp ed25519 and the
// rweather/Crypto primitives the firmware links).
//
// Verdicts are never assumed: every `valid` field records what the
// reference code actually returned, including for tampered inputs.
// Output is fully deterministic for a given seed (first argv, default 42).

#include <Packet.h>
#include <Identity.h>
#include <Mesh.h>
#include <Utils.h>
#include <helpers/AdvertDataHelpers.h>

// Releases without UTF8Helpers truncate advert names bytewise; their
// builder output is not canonical for us, so only newer trees get the
// re-encode check (canon=true) on builder-produced app data.
#if __has_include(<helpers/UTF8Helpers.h>)
#define BUILDER_APPDATA_IS_CANONICAL true
#else
#define BUILDER_APPDATA_IS_CANONICAL false
#endif

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <map>
#include <random>
#include <string>
#include <vector>

using mesh::Packet;
using mesh::Identity;
using mesh::LocalIdentity;
using mesh::Utils;

static std::mt19937 g_rng;
static std::map<std::string, unsigned long> g_record_counts;
static const char* g_manifest_path = NULL;

#ifndef GENERATOR_SCHEMA
#define GENERATOR_SCHEMA 1
#endif
#ifndef MESHCORE_VERSION
#define MESHCORE_VERSION "unknown"
#endif
#ifndef REFERENCE_SOURCE_SHA256
#define REFERENCE_SOURCE_SHA256 "unknown"
#endif
#ifndef GENERATOR_SOURCE_SHA256
#define GENERATOR_SOURCE_SHA256 "unknown"
#endif
#ifndef CRYPTO_SOURCE_SHA256
#define CRYPTO_SOURCE_SHA256 "unknown"
#endif
#ifndef ARDUINOLIBS_COMMIT
#define ARDUINOLIBS_COMMIT "unknown"
#endif
#ifndef GENERATOR_CXXFLAGS
#define GENERATOR_CXXFLAGS "unknown"
#endif
#ifndef GENERATOR_CXX
#define GENERATOR_CXX "unknown"
#endif

static uint8_t rnd_byte() { return (uint8_t)(g_rng() & 0xFF); }
static void rnd_bytes(uint8_t* dest, size_t n) {
  for (size_t i = 0; i < n; i++) dest[i] = rnd_byte();
}

struct DetRNG : mesh::RNG {
  void random(uint8_t* dest, size_t sz) override { rnd_bytes(dest, sz); }
};

static void put_hex(const uint8_t* b, int n) {
  for (int i = 0; i < n; i++) printf("%02x", b[i]);
}
static void field_hex(const char* name, const uint8_t* b, int n) {
  printf(",\"%s\":\"", name); put_hex(b, n); printf("\"");
}
static void open_rec(const char* test) {
  g_record_counts[test]++;
  printf("{\"test\":\"%s\"", test);
}
static void close_rec() { printf("}\n"); }

static void put_json_string(FILE* f, const char* value) {
  fputc('"', f);
  for (const unsigned char* p = (const unsigned char*)value; *p != 0; p++) {
    switch (*p) {
      case '"': fputs("\\\"", f); break;
      case '\\': fputs("\\\\", f); break;
      case '\n': fputs("\\n", f); break;
      case '\r': fputs("\\r", f); break;
      case '\t': fputs("\\t", f); break;
      default:
        if (*p < 0x20) fprintf(f, "\\u%04x", *p);
        else fputc(*p, f);
    }
  }
  fputc('"', f);
}

// The manifest is deliberately separate from NDJSON: the Go consumer treats
// every NDJSON line as a protocol assertion.  A sidecar lets reviewers audit
// the provenance and shape of a corpus without weakening that strict schema.
static void write_manifest(unsigned seed) {
  if (g_manifest_path == NULL) return;
  FILE* f = fopen(g_manifest_path, "w");
  if (f == NULL) {
    fprintf(stderr, "goldengen: cannot write manifest %s\n", g_manifest_path);
    exit(2);
  }
  fprintf(f, "{\n");
  fprintf(f, "  \"schema\": %d,\n", GENERATOR_SCHEMA);
  fprintf(f, "  \"meshcore_version\": "); put_json_string(f, MESHCORE_VERSION); fprintf(f, ",\n");
  fprintf(f, "  \"seed\": %u,\n", seed);
  fprintf(f, "  \"reference_source_sha256\": "); put_json_string(f, REFERENCE_SOURCE_SHA256); fprintf(f, ",\n");
  fprintf(f, "  \"generator_source_sha256\": "); put_json_string(f, GENERATOR_SOURCE_SHA256); fprintf(f, ",\n");
  fprintf(f, "  \"crypto_source_sha256\": "); put_json_string(f, CRYPTO_SOURCE_SHA256); fprintf(f, ",\n");
  fprintf(f, "  \"arduinolibs_commit\": "); put_json_string(f, ARDUINOLIBS_COMMIT); fprintf(f, ",\n");
  fprintf(f, "  \"compiler\": "); put_json_string(f, GENERATOR_CXX); fprintf(f, ",\n");
  fprintf(f, "  \"cxxflags\": "); put_json_string(f, GENERATOR_CXXFLAGS); fprintf(f, ",\n");
  fprintf(f, "  \"record_counts\": {");
  bool first = true;
  for (const auto& entry : g_record_counts) {
    fprintf(f, "%s\n    \"%s\": %lu", first ? "" : ",", entry.first.c_str(), entry.second);
    first = false;
  }
  fprintf(f, "\n  }\n}\n");
  fclose(f);
}

// ---- packets ---------------------------------------------------------

static void emit_packet_records(const Packet& p) {
  uint8_t frame[MAX_TRANS_UNIT];
  uint8_t len = p.writeTo(frame);

  open_rec("packet_roundtrip");
  field_hex("frame", frame, len);
  close_rec();

  uint8_t hash[MAX_HASH_SIZE];
  p.calculatePacketHash(hash);
  open_rec("packet_hash");
  field_hex("frame", frame, len);
  field_hex("hash", hash, MAX_HASH_SIZE);
  close_rec();
}

// Feeds a raw frame to the reference parser and emits its verdict; for
// accepted frames also emits roundtrip + hash records.
static void emit_parse_verdict(const uint8_t* frame, int len) {
  uint8_t padded[512];  // readFrom may read past `len` before rejecting
  memset(padded, 0, sizeof(padded));
  memcpy(padded, frame, len);

  Packet p;
  bool ok = p.readFrom(padded, (uint8_t)len);

  open_rec("packet_parse");
  field_hex("frame", frame, len);
  printf(",\"valid\":%s", ok ? "true" : "false");
  close_rec();

  if (ok) emit_packet_records(p);
}

static void gen_packets_structural() {
  // Path descriptor variants: {hash size, hash count}. 63×1, 32×2 and
  // 21×3 are the per-size maxima under MAX_PATH_SIZE.
  static const int PATHV[][2] = {
    {1, 0}, {1, 1}, {1, 4}, {1, 63}, {2, 1}, {2, 32}, {3, 1}, {3, 21},
  };
  static const int PAYLEN[] = {1, 2, 5, 47, 120, MAX_PACKET_PAYLOAD};

  int n = 0;
  for (int route = 0; route <= 3; route++) {
    for (int type = 0; type <= 15; type++) {
      for (int ver = 0; ver <= 3; ver++, n++) {
        Packet p;
        p.header = (uint8_t)(route | (type << PH_TYPE_SHIFT) | (ver << PH_VER_SHIFT));
        const int* pv = PATHV[n % 8];
        p.path_len = (uint8_t)(((pv[0] - 1) << 6) | pv[1]);
        rnd_bytes(p.path, (size_t)(pv[0] * pv[1]));
        switch (n % 3) {
          case 0: p.transport_codes[0] = 0; p.transport_codes[1] = 0; break;
          case 1: p.transport_codes[0] = 0xFFFF; p.transport_codes[1] = 0xFFFF; break;
          default:
            p.transport_codes[0] = (uint16_t)g_rng();
            p.transport_codes[1] = (uint16_t)g_rng();
        }
        if (!p.hasTransportCodes()) p.transport_codes[0] = p.transport_codes[1] = 0;
        p.payload_len = (uint8_t)PAYLEN[n % 6];
        rnd_bytes(p.payload, p.payload_len);
        emit_packet_records(p);
      }
    }
  }

  // The TRACE hash preimage includes path_len: same payload under
  // different path descriptors must yield different hashes.
  Packet t;
  t.header = (uint8_t)(ROUTE_TYPE_FLOOD | (PAYLOAD_TYPE_TRACE << PH_TYPE_SHIFT));
  t.payload_len = 9;
  rnd_bytes(t.payload, t.payload_len);
  static const uint8_t TRACE_PL[] = {0, 2, (uint8_t)((1 << 6) | 3)};
  for (uint8_t pl : TRACE_PL) {
    t.path_len = pl;
    rnd_bytes(t.path, (size_t)((pl >> 6) + 1) * (pl & 63));
    emit_packet_records(t);
  }
}

static void gen_packets_negative() {
  uint8_t f[MAX_TRANS_UNIT];

  emit_parse_verdict(f, 0);                       // empty frame
  f[0] = 0x11; emit_parse_verdict(f, 1);          // header only
  f[0] = 0x11; f[1] = 0x00; emit_parse_verdict(f, 2);  // no payload
  f[0] = 0x10; f[1] = 0x00; f[2] = 0x00; emit_parse_verdict(f, 3);  // transport codes cut short

  f[0] = 0x11; f[1] = 0xC1; f[2] = 0xAB; f[3] = 0x01;
  emit_parse_verdict(f, 4);                       // reserved hash-size code (4 bytes)

  f[0] = 0x11; f[1] = (uint8_t)((1 << 6) | 33);   // 33×2 = 66 > MAX_PATH_SIZE
  rnd_bytes(f + 2, 70);
  emit_parse_verdict(f, 72);

  f[0] = 0x11; f[1] = 10;                         // 10 path hashes declared,
  rnd_bytes(f + 2, 6);                            // frame ends inside the path
  emit_parse_verdict(f, 8);

  f[0] = 0x11; f[1] = 0x00;                       // payload longer than MAX_PACKET_PAYLOAD
  rnd_bytes(f + 2, 253);
  emit_parse_verdict(f, 255);
}

// Covers every accepted path-count encoding, independently of the header
// cross-product above.  Random generation tends to revisit short paths; this
// compact sweep pins each exact boundary (including 0, and 63/32/21 entries).
static void gen_packets_path_boundaries() {
  int n = 0;
  for (int hash_size = 1; hash_size <= 3; hash_size++) {
    const int max_count = MAX_PATH_SIZE / hash_size;
    for (int hash_count = 0; hash_count <= max_count; hash_count++, n++) {
      Packet p;
      p.header = (uint8_t)((n & 3) | (((n >> 2) & 15) << PH_TYPE_SHIFT) |
                           (((n >> 6) & 3) << PH_VER_SHIFT));
      p.path_len = (uint8_t)(((hash_size - 1) << 6) | hash_count);
      rnd_bytes(p.path, (size_t)hash_size * hash_count);
      if (p.hasTransportCodes()) {
        p.transport_codes[0] = (uint16_t)g_rng();
        p.transport_codes[1] = (uint16_t)g_rng();
      }
      p.payload_len = (uint8_t)(1 + (n % 5));
      rnd_bytes(p.payload, p.payload_len);
      emit_packet_records(p);
    }
  }
}

// Mutate representative, known-valid frames one byte at a time.  Unlike the
// seeded raw-frame sweep, these cases retain a clear cause: a failing vector
// identifies whether a header, transport code, path descriptor, path byte or
// payload byte changed the reference verdict/canonical form.
static void emit_packet_mutations(const Packet& packet) {
  uint8_t frame[MAX_TRANS_UNIT];
  const int len = packet.writeTo(frame);

  // Every prefix catches off-by-one parsing mistakes at all field boundaries.
  for (int cut = 0; cut < len; cut++) emit_parse_verdict(frame, cut);

  const int descriptor_offset = packet.hasTransportCodes() ? 5 : 1;
  for (int bit = 0; bit < 8; bit++) {
    uint8_t mutated[MAX_TRANS_UNIT];
    memcpy(mutated, frame, len);
    mutated[0] ^= (uint8_t)(1 << bit);
    emit_parse_verdict(mutated, len);
  }
  // Every descriptor bit, plus both reserved four-byte encodings.
  for (int bit = 0; bit < 8; bit++) {
    uint8_t mutated[MAX_TRANS_UNIT];
    memcpy(mutated, frame, len);
    mutated[descriptor_offset] ^= (uint8_t)(1 << bit);
    emit_parse_verdict(mutated, len);
  }
  for (uint8_t reserved : {uint8_t(0xC0), uint8_t(0xC1), uint8_t(0xFF)}) {
    uint8_t mutated[MAX_TRANS_UNIT];
    memcpy(mutated, frame, len);
    mutated[descriptor_offset] = reserved;
    emit_parse_verdict(mutated, len);
  }

  // Walk every remaining byte once.  Accepted payload mutations also produce
  // round-trip and hash assertions through emit_parse_verdict().
  for (int off = 1; off < len; off++) {
    if (off == descriptor_offset) continue;
    uint8_t mutated[MAX_TRANS_UNIT];
    memcpy(mutated, frame, len);
    mutated[off] ^= (uint8_t)(1 << (off & 7));
    emit_parse_verdict(mutated, len);
  }
}

static void gen_packets_mutation_matrix() {
  static const uint8_t PATH_LENS[] = {0x00, 0x03, 0x42, 0x82, 0x3F, 0x60, 0x95};
  static const int PAYLOAD_LENS[] = {1, 15, 16, 17, MAX_PACKET_PAYLOAD};

  int n = 0;
  for (uint8_t path_len : PATH_LENS) {
    for (int route = 0; route <= 3; route++) {
      Packet p;
      p.header = (uint8_t)(route | (((n * 5) & 15) << PH_TYPE_SHIFT) |
                           (((n >> 1) & 3) << PH_VER_SHIFT));
      p.path_len = path_len;
      rnd_bytes(p.path, (size_t)((path_len >> 6) + 1) * (path_len & 63));
      if (p.hasTransportCodes()) {
        p.transport_codes[0] = (uint16_t)g_rng();
        p.transport_codes[1] = (uint16_t)g_rng();
      }
      p.payload_len = (uint8_t)PAYLOAD_LENS[n % (sizeof(PAYLOAD_LENS) / sizeof(PAYLOAD_LENS[0]))];
      rnd_bytes(p.payload, p.payload_len);
      emit_packet_mutations(p);
      n++;
    }
  }
}

static void gen_packets_fuzz(int count) {
  uint8_t f[MAX_TRANS_UNIT];
  for (int i = 0; i < count; i++) {
    int len = 1 + (int)(g_rng() % MAX_TRANS_UNIT);
    rnd_bytes(f, (size_t)len);
    emit_parse_verdict(f, len);
  }
}

// ---- identities & symmetric crypto -----------------------------------

// prv_key is private; the public buffer serializer hands it out.
static void get_prv(const LocalIdentity& li, uint8_t out[PRV_KEY_SIZE]) {
  uint8_t buf[PRV_KEY_SIZE + PUB_KEY_SIZE];
  const_cast<LocalIdentity&>(li).writeTo(buf, sizeof(buf));
  memcpy(out, buf, PRV_KEY_SIZE);
}

static void gen_crypto(const std::vector<LocalIdentity>& ids) {
  static const int MSGLEN[] = {0, 1, 15, 16, 17, 32, 33, 183, 300};
  uint8_t msg[300], sig[SIGNATURE_SIZE];

  // sign + verify (true, then tampered with the actual verdict recorded)
  for (size_t k = 0; k < 4; k++) {
    const LocalIdentity& li = ids[k];
    uint8_t prv[PRV_KEY_SIZE];
    get_prv(li, prv);
    for (int ml : MSGLEN) {
      rnd_bytes(msg, (size_t)ml);
      li.sign(sig, msg, ml);

      open_rec("sign");
      field_hex("prv", prv, PRV_KEY_SIZE);
      field_hex("message", msg, ml);
      field_hex("signature", sig, SIGNATURE_SIZE);
      close_rec();

      auto emit_verify = [&](const uint8_t* pub, const uint8_t* s, const uint8_t* m, int mlen) {
        Identity id;
        memcpy(id.pub_key, pub, PUB_KEY_SIZE);
        open_rec("verify");
        field_hex("pub", pub, PUB_KEY_SIZE);
        field_hex("message", m, mlen);
        field_hex("signature", s, SIGNATURE_SIZE);
        printf(",\"valid\":%s", id.verify(s, m, mlen) ? "true" : "false");
        close_rec();
      };
      emit_verify(li.pub_key, sig, msg, ml);
      if (ml % 3 == 0) {  // subsample the negatives
        uint8_t bad[SIGNATURE_SIZE];
        memcpy(bad, sig, SIGNATURE_SIZE);
        bad[(size_t)ml % SIGNATURE_SIZE] ^= 0x01;
        emit_verify(li.pub_key, bad, msg, ml);            // corrupted signature
        emit_verify(ids[(k + 1) % 4].pub_key, sig, msg, ml);  // wrong key
        if (ml > 0) {
          msg[0] ^= 0x80;
          emit_verify(li.pub_key, sig, msg, ml);          // corrupted message
          msg[0] ^= 0x80;
        }
      }
    }
  }

  // shared secrets, both directions of every pair
  for (size_t a = 0; a < 4; a++) {
    for (size_t b = 0; b < 4; b++) {
      if (a == b) continue;
      uint8_t secret[PUB_KEY_SIZE], prv_a[PRV_KEY_SIZE];
      ids[a].calcSharedSecret(secret, ids[b].pub_key);
      get_prv(ids[a], prv_a);
      open_rec("shared_secret");
      field_hex("prv_a", prv_a, PRV_KEY_SIZE);
      field_hex("pub_b", ids[b].pub_key, PUB_KEY_SIZE);
      field_hex("secret", secret, PUB_KEY_SIZE);
      close_rec();
    }
  }

  // encrypt-then-MAC, and MAC-then-decrypt with recorded verdicts
  static const int PLAINLEN[] = {0, 1, 15, 16, 17, 31, 32, 33, 167, 168};
  for (int s = 0; s < 3; s++) {
    uint8_t secret[PUB_KEY_SIZE];
    rnd_bytes(secret, sizeof(secret));
    for (int pl : PLAINLEN) {
      uint8_t plain[168], sealed[2 + 176];
      rnd_bytes(plain, (size_t)pl);
      int sealed_len = Utils::encryptThenMAC(secret, sealed, plain, pl);

      open_rec("encrypt_then_mac");
      field_hex("secret", secret, PUB_KEY_SIZE);
      field_hex("plain", plain, pl);
      field_hex("out", sealed, sealed_len);
      close_rec();

      auto emit_mtd = [&](const uint8_t* key, const uint8_t* in, int in_len) {
        uint8_t out[192];
        int out_len = Utils::MACThenDecrypt(key, out, in, in_len);
        open_rec("mac_then_decrypt");
        field_hex("secret", key, PUB_KEY_SIZE);
        field_hex("in", in, in_len);
        printf(",\"valid\":%s", out_len > 0 ? "true" : "false");
        if (out_len > 0) field_hex("plain", out, out_len);
        close_rec();
      };
      emit_mtd(secret, sealed, sealed_len);
      // Mutate every MAC/cipher byte rather than sampling one of each.  The
      // full loop pins boundaries at every block and makes an accidentally
      // unauthenticated byte immediately visible in the corpus.
      for (int off = 0; off < sealed_len; off++) {
        uint8_t bad[2 + 176];
        memcpy(bad, sealed, (size_t)sealed_len);
        bad[off] ^= (uint8_t)(1 << (off & 7));
        emit_mtd(secret, bad, sealed_len);
      }
      for (int short_len = 0; short_len <= CIPHER_MAC_SIZE; short_len++) {
        emit_mtd(secret, sealed, short_len);
      }
      uint8_t wrong[PUB_KEY_SIZE];
      memcpy(wrong, secret, sizeof(wrong));
      wrong[0] ^= 0xFF;                       // cipher and MAC key material
      emit_mtd(wrong, sealed, sealed_len);
      memcpy(wrong, secret, sizeof(wrong));
      wrong[17] ^= 0xFF;                      // MAC keyed beyond CIPHER_KEY_SIZE
      emit_mtd(wrong, sealed, sealed_len);
    }
  }
}

// ---- host-side Mesh probe --------------------------------------------

// The earlier generator copied the PATH receiver logic from Mesh.cpp.  That
// was useful to bootstrap this corpus, but a copied policy can drift in the
// same direction as the Go code it is meant to validate.  The probe below
// links Mesh.cpp and Dispatcher.cpp unmodified, giving their constructors the
// smallest possible host doubles.  It exercises both the real builders and
// the real receiver callbacks without pretending to emulate a radio.
struct ProbeMillis final : mesh::MillisecondClock {
  unsigned long now = 1000;
  unsigned long getMillis() override { return now; }
};

struct ProbeRTC final : mesh::RTCClock {
  uint32_t now = 1765000000u;
  uint32_t getCurrentTime() override { return now; }
  void setCurrentTime(uint32_t value) override { now = value; }
};

struct ProbeRadio final : mesh::Radio {
  int recvRaw(uint8_t*, int) override { return 0; }
  uint32_t getEstAirtimeFor(int) override { return 1; }
  float packetScore(float, int) override { return 0; }
  bool startSendRaw(const uint8_t*, int) override { return true; }
  bool isSendComplete() override { return true; }
  void onSendFinished() override { }
  bool isInRecvMode() const override { return true; }
};

struct ProbePackets final : mesh::PacketManager {
  std::vector<Packet*> owned;
  ~ProbePackets() {
    for (Packet* p : owned) delete p;
  }
  Packet* allocNew() override {
    Packet* p = new Packet();
    owned.push_back(p);
    return p;
  }
  void free(Packet* p) override {
    for (auto it = owned.begin(); it != owned.end(); ++it) {
      if (*it == p) {
        delete p;
        owned.erase(it);
        return;
      }
    }
  }
  void queueOutbound(Packet*, uint8_t, uint32_t) override { }
  Packet* getNextOutbound(uint32_t) override { return NULL; }
  int getOutboundCount(uint32_t) const override { return 0; }
  int getOutboundTotal() const override { return 0; }
  int getFreeCount() const override { return 99; }
  Packet* getOutboundByIdx(int) override { return NULL; }
  Packet* removeOutboundByIdx(int) override { return NULL; }
  void queueInbound(Packet*, uint32_t) override { }
  Packet* getNextInbound(uint32_t) override { return NULL; }
};

struct ProbeTables final : mesh::MeshTables {
  bool seen = false;
#if MESHCORE_MINOR >= 17
  bool wasSeen(const Packet*) override { return seen; }
  void markSeen(const Packet*) override { seen = true; }
#else
  // Before 1.17 MeshTables exposed a combined hasSeen() hook.  The old
  // receiver does not mark ordinary inbound packets itself, so returning
  // false is the host equivalent of a first observation.
  bool hasSeen(const Packet*) override { return false; }
#endif
  void clear(const Packet*) override { seen = false; }
  void reset() { seen = false; }
};

struct ProbeRuntime {
  ProbeMillis millis;
  ProbeRTC rtc;
  ProbeRadio radio;
  ProbePackets packets;
  ProbeTables tables;
};

class ProbeMesh final : public mesh::Mesh {
 public:
  struct PathEvent {
    bool received = false;
    uint8_t path_len = 0;
    uint8_t extra_type = 0;
    std::vector<uint8_t> path;
    std::vector<uint8_t> extra;
  } path_event;
  bool advert_received = false;

  ProbeMesh(ProbeRuntime& runtime, mesh::RNG& rng)
      : Mesh(runtime.radio, runtime.millis, rng, runtime.rtc, runtime.packets, runtime.tables),
        runtime_(&runtime) { }

  void setSelf(const LocalIdentity& id) { self_id = id; }
  void setPeer(const LocalIdentity& id, const uint8_t* secret) {
    peer_hash_ = id.pub_key[0];
    memcpy(peer_secret_, secret, PUB_KEY_SIZE);
    has_peer_ = true;
  }
  void resetReceive() {
    runtime_->tables.reset();
    path_event = PathEvent{};
    advert_received = false;
  }
  mesh::DispatcherAction receive(Packet* packet) { return onRecvPacket(packet); }

 protected:
  int searchPeersByHash(const uint8_t* hash) override {
    return has_peer_ && hash[0] == peer_hash_ ? 1 : 0;
  }
  void getPeerSharedSecret(uint8_t* dest_secret, int) override {
    memcpy(dest_secret, peer_secret_, PUB_KEY_SIZE);
  }
  bool onPeerPathRecv(Packet*, int, const uint8_t*, uint8_t* path, uint8_t path_len,
                      uint8_t extra_type, uint8_t* extra, uint8_t extra_len) override {
    const int path_bytes = ((path_len >> 6) + 1) * (path_len & 63);
    path_event.received = true;
    path_event.path_len = path_len;
    path_event.extra_type = extra_type;
    path_event.path.assign(path, path + path_bytes);
    path_event.extra.assign(extra, extra + extra_len);
    return false;
  }
  void onAdvertRecv(Packet*, const Identity&, uint32_t, const uint8_t*, size_t) override {
    advert_received = true;
  }

 private:
  ProbeRuntime* runtime_;
  bool has_peer_ = false;
  uint8_t peer_hash_ = 0;
  uint8_t peer_secret_[PUB_KEY_SIZE] = {};
};

// ---- path returns ----------------------------------------------------

// Emits a path_return record by passing the encrypted payload through the
// reference Mesh::onRecvPacket implementation.  The extracted callback data
// therefore follows the exact receiver policy of the tagged firmware.
static void emit_path_return(ProbeMesh& receiver, const uint8_t* secret, Packet* packet) {
  open_rec("path_return");
  field_hex("secret", secret, PUB_KEY_SIZE);
  field_hex("payload", packet->payload, packet->payload_len);

  receiver.resetReceive();
  receiver.receive(packet);
  const ProbeMesh::PathEvent& event = receiver.path_event;
  printf(",\"valid\":%s", event.received ? "true" : "false");
  if (event.received) {
    printf(",\"path_len\":%u,\"extra_type\":%u", event.path_len, event.extra_type);
    field_hex("path", event.path.data(), (int)event.path.size());
    field_hex("extra", event.extra.data(), (int)event.extra.size());
  }
  close_rec();
}

static void gen_path_returns(const std::vector<LocalIdentity>& ids) {
  struct Variant { uint8_t path_len; int extra_len; };
  static const Variant V[] = {
    {0, 10},                    // empty path, with extra
    {3, 0},                     // 3×1-byte hashes, filler branch
    {3, 25},
    {(uint8_t)((1 << 6) | 2), 7},  // 2×2-byte hashes
    {(uint8_t)((2 << 6) | 2), 7},  // 2×3-byte hashes
    {40, 0},                    // long path, filler
    {63, 1},                    // maximum 1-byte path
    {(uint8_t)((1 << 6) | 32), 1},  // maximum 2-byte path
    {(uint8_t)((2 << 6) | 21), 1},  // maximum 3-byte path
  };

  ProbeRuntime sender_runtime, receiver_runtime;
  DetRNG sender_rng, receiver_rng;
  ProbeMesh sender(sender_runtime, sender_rng);
  ProbeMesh receiver(receiver_runtime, receiver_rng);
  sender.setSelf(ids[1]);
  receiver.setSelf(ids[0]);

  int n = 0;
  for (const Variant& v : V) {
    uint8_t secret[PUB_KEY_SIZE];
    ids[0].calcSharedSecret(secret, ids[1].pub_key);
    n++;
    receiver.setPeer(ids[1], secret);

    uint8_t hash_size = (v.path_len >> 6) + 1;
    uint8_t hash_count = v.path_len & 63;
    uint8_t path[MAX_PATH_SIZE];
    rnd_bytes(path, (size_t)hash_size * hash_count);

    uint8_t extra[MAX_PACKET_PAYLOAD];
    rnd_bytes(extra, (size_t)v.extra_len);
    Packet* built = sender.createPathReturn(receiver.self_id.pub_key, secret, path, v.path_len,
                                             (uint8_t)(0x01 + (n % 3)), extra, v.extra_len);
    if (built == NULL) {
      fprintf(stderr, "goldengen: Mesh::createPathReturn unexpectedly refused a boundary case\n");
      exit(2);
    }
    built->header &= ~PH_ROUTE_MASK;
    built->header |= ROUTE_TYPE_FLOOD;
    // Mesh marks a successfully decrypted packet as do-not-retransmit by
    // changing its header to 0xFF. Preserve the original before reception so
    // the tampered vector still reaches the PATH/MAC branch for the intended
    // reason.
    Packet bad = *built;
    bad.payload[2] ^= 0x01;
    emit_path_return(receiver, secret, built);

    // Tampered MAC must fail.
    emit_path_return(receiver, secret, &bad);
    sender.releasePacket(built);
  }

  // A well-sealed PATH whose inner descriptor is the reserved hash
  // size. The receiver rejects it only from firmware 1.17, which added
  // the Packet::isValidPathLen guard (Mesh.cpp); earlier receivers read
  // straight through it. Emit this adversarial vector only for versions
  // that actually reject — otherwise the corpus would certify a verdict
  // the older firmware it names does not produce.
#if MESHCORE_MINOR >= 17
  {
    uint8_t secret[PUB_KEY_SIZE];
    ids[0].calcSharedSecret(secret, ids[1].pub_key);
    receiver.setPeer(ids[1], secret);
    uint8_t path[4] = {1, 2, 3, 4};
    uint8_t extra[1] = {5};
    Packet* built = sender.createPathReturn(receiver.self_id.pub_key, secret, path, 0xC1, 1, extra, 1);
    if (built == NULL) {
      fprintf(stderr, "goldengen: Mesh::createPathReturn unexpectedly refused reserved path descriptor\n");
      exit(2);
    }
    built->header &= ~PH_ROUTE_MASK;
    built->header |= ROUTE_TYPE_FLOOD;
    emit_path_return(receiver, secret, built);
    sender.releasePacket(built);
  }
#endif
}

// ---- Mesh builders ---------------------------------------------------

// These records come from Mesh's public builders rather than a local layout
// transcription.  They deliberately compare payloads, not route bits: Mesh
// leaves a freshly built packet in transport-flood mode until sendFlood or
// sendDirect assigns the route, while the Go API makes FLOOD its safe default.
static void open_mesh_builder(const char* kind, uint8_t input_type, const Packet* packet) {
  open_rec("mesh_builder");
  printf(",\"kind\":\"%s\",\"input_type\":%u,\"ptype\":%u",
         kind, input_type, packet->getPayloadType());
  field_hex("payload", packet->payload, packet->payload_len);
}

static void gen_mesh_builders(const std::vector<LocalIdentity>& ids) {
  ProbeRuntime runtime;
  DetRNG rng;
  ProbeMesh mesh(runtime, rng);
  mesh.setSelf(ids[0]);

  const Identity dest(ids[1].pub_key);
  uint8_t secret[PUB_KEY_SIZE];
  ids[0].calcSharedSecret(secret, ids[1].pub_key);

  // Addressed datagrams at every AES boundary and the largest accepted clear
  // payload.  All three legal payload types share a layout but are recorded
  // independently so a future type-specific branch cannot hide here.
  static const uint8_t DATA_TYPES[] = {
    PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_RESPONSE, PAYLOAD_TYPE_TXT_MSG,
  };
  static const int DATA_LENS[] = {0, 1, 15, 16, 17, 167};
  for (uint8_t type : DATA_TYPES) {
    for (int len : DATA_LENS) {
      uint8_t data[167];
      rnd_bytes(data, (size_t)len);
      Packet* p = mesh.createDatagram(type, dest, secret, data, len);
      if (p == NULL) {
        fprintf(stderr, "goldengen: Mesh::createDatagram refused valid input\n");
        exit(2);
      }
      open_mesh_builder("datagram", type, p);
      field_hex("dest", dest.pub_key, PATH_HASH_SIZE);
      field_hex("src", ids[0].pub_key, PATH_HASH_SIZE);
      field_hex("secret", secret, PUB_KEY_SIZE);
      field_hex("data", data, len);
      close_rec();
      mesh.releasePacket(p);
    }
  }

  // Anonymous requests do not depend on Mesh::self_id; their clear sender
  // key comes from the explicit LocalIdentity argument.
  {
    const Identity anon_dest(ids[3].pub_key);
    uint8_t anon_secret[PUB_KEY_SIZE];
    ids[2].calcSharedSecret(anon_secret, ids[3].pub_key);
    static const int ANON_LENS[] = {0, 1, 15, 16, 17, 136};
    for (int len : ANON_LENS) {
      uint8_t data[136];
      rnd_bytes(data, (size_t)len);
      Packet* p = mesh.createAnonDatagram(PAYLOAD_TYPE_ANON_REQ, ids[2], anon_dest,
                                          anon_secret, data, len);
      if (p == NULL) {
        fprintf(stderr, "goldengen: Mesh::createAnonDatagram refused valid input\n");
        exit(2);
      }
      open_mesh_builder("anon", PAYLOAD_TYPE_ANON_REQ, p);
      field_hex("dest", anon_dest.pub_key, PATH_HASH_SIZE);
      field_hex("sender_pub", ids[2].pub_key, PUB_KEY_SIZE);
      field_hex("secret", anon_secret, PUB_KEY_SIZE);
      field_hex("data", data, len);
      close_rec();
      mesh.releasePacket(p);
    }
  }

  // Group channels exercise the real one-byte channel hash and both legal
  // group types.  16-byte and 32-byte PSKs differ only in the MAC key tail.
  static const int PSK_LENS[] = {16, 32};
  static const uint8_t GROUP_TYPES[] = {PAYLOAD_TYPE_GRP_TXT, PAYLOAD_TYPE_GRP_DATA};
  static const int GROUP_LENS[] = {0, 1, 15, 16, 17, 168};
  for (int psk_len : PSK_LENS) {
    uint8_t psk[32];
    rnd_bytes(psk, (size_t)psk_len);
    mesh::GroupChannel channel{};
    Utils::sha256(channel.hash, PATH_HASH_SIZE, psk, psk_len);
    memcpy(channel.secret, psk, psk_len);
    for (uint8_t type : GROUP_TYPES) {
      for (int len : GROUP_LENS) {
        uint8_t data[168];
        rnd_bytes(data, (size_t)len);
        Packet* p = mesh.createGroupDatagram(type, channel, data, len);
        if (p == NULL) {
          fprintf(stderr, "goldengen: Mesh::createGroupDatagram refused valid input\n");
          exit(2);
        }
        open_mesh_builder("group", type, p);
        field_hex("psk", psk, psk_len);
        field_hex("data", data, len);
        close_rec();
        mesh.releasePacket(p);
      }
    }
  }

  // PATH records avoid the random filler branch; that branch is covered by
  // the receiver vectors above, while these vectors can assert byte equality
  // for the Go builder.
  static const uint8_t PATH_LENS[] = {0x00, 0x03, 0x42, 0x82, 0x3F, 0x60, 0x95};
  for (uint8_t path_len : PATH_LENS) {
    const int path_bytes = ((path_len >> 6) + 1) * (path_len & 63);
    uint8_t path[MAX_PATH_SIZE], extra[8];
    rnd_bytes(path, path_bytes);
    rnd_bytes(extra, sizeof(extra));
    Packet* p = mesh.createPathReturn(dest.pub_key, secret, path, path_len, 0xA2, extra, sizeof(extra));
    if (p == NULL) {
      fprintf(stderr, "goldengen: Mesh::createPathReturn refused valid input\n");
      exit(2);
    }
    open_mesh_builder("path", PAYLOAD_TYPE_PATH, p);
    field_hex("dest", dest.pub_key, PATH_HASH_SIZE);
    field_hex("src", ids[0].pub_key, PATH_HASH_SIZE);
    field_hex("secret", secret, PUB_KEY_SIZE);
    printf(",\"path_len\":%u,\"extra_type\":%u", path_len, 0xA2);
    field_hex("path", path, path_bytes);
    field_hex("extra", extra, sizeof(extra));
    close_rec();
    mesh.releasePacket(p);
  }

  // Exact PATH payload ceiling with an empty observed route. This is the
  // largest non-random PATH builder vector: one descriptor byte, one extra
  // type byte and 161 extra bytes fit MAX_COMBINED_PATH exactly.
  {
    uint8_t empty_path = 0;
    uint8_t extra[161];
    rnd_bytes(extra, sizeof(extra));
    Packet* p = mesh.createPathReturn(dest.pub_key, secret, &empty_path, 0, 0x03, extra, sizeof(extra));
    if (p == NULL) {
      fprintf(stderr, "goldengen: Mesh::createPathReturn refused exact payload ceiling\n");
      exit(2);
    }
    open_mesh_builder("path", PAYLOAD_TYPE_PATH, p);
    field_hex("dest", dest.pub_key, PATH_HASH_SIZE);
    field_hex("src", ids[0].pub_key, PATH_HASH_SIZE);
    field_hex("secret", secret, PUB_KEY_SIZE);
    printf(",\"path_len\":0,\"extra_type\":3");
    field_hex("path", &empty_path, 0);
    field_hex("extra", extra, sizeof(extra));
    close_rec();
    mesh.releasePacket(p);
  }

  // createAdvert used to be the one public Mesh builder still represented by
  // a local transcription. Keep the app data ASCII and structured so every
  // supported release has the same canonical input and Go can call its own
  // high-level BuildAdvert API for an exact payload comparison.
  {
    AdvertDataBuilder app(ADV_TYPE_SENSOR, "edge", -33.868820, 151.209290);
    app.setFeat1(0x1234);
    app.setFeat2(0x8000);
    uint8_t app_data[MAX_ADVERT_DATA_SIZE];
    const uint8_t app_len = app.encodeTo(app_data);
    runtime.rtc.now = 1765000000u;
    Packet* p = mesh.createAdvert(ids[2], app_data, app_len);
    if (p == NULL) {
      fprintf(stderr, "goldengen: Mesh::createAdvert refused valid input\n");
      exit(2);
    }
    uint8_t prv[PRV_KEY_SIZE];
    get_prv(ids[2], prv);
    open_mesh_builder("advert", PAYLOAD_TYPE_ADVERT, p);
    field_hex("prv", prv, PRV_KEY_SIZE);
    printf(",\"timestamp\":%u,\"adv_type\":%u,\"has_loc\":true,"
           "\"lat\":-33868820,\"lon\":151209290,\"feat1\":4660,\"feat2\":32768",
           runtime.rtc.now, ADV_TYPE_SENSOR);
    field_hex("name_hex", (const uint8_t*)"edge", 4);
    close_rec();
    mesh.releasePacket(p);
  }

  static const int OPAQUE_LENS[] = {1, 4, 6, MAX_PACKET_PAYLOAD};
  for (int len : OPAQUE_LENS) {
    uint8_t data[MAX_PACKET_PAYLOAD];
    rnd_bytes(data, (size_t)len);

#if MESHCORE_MINOR >= 16
    Packet* ack = mesh.createAck(data, len);
    open_mesh_builder("ack", PAYLOAD_TYPE_ACK, ack);
    field_hex("data", data, len);
    close_rec();
    mesh.releasePacket(ack);

    // MULTIPART prepends one byte.  MeshCore's current implementation does
    // not guard this addition, so keep the differential vector within the
    // transmittable limit instead of normalising an oversized firmware Packet.
    const int multi_len = len == MAX_PACKET_PAYLOAD ? MAX_PACKET_PAYLOAD - 1 : len;
    Packet* multi = mesh.createMultiAck(data, multi_len, (uint8_t)(multi_len & 0x0F));
    open_mesh_builder("multi_ack", PAYLOAD_TYPE_MULTIPART, multi);
    field_hex("data", data, multi_len);
    printf(",\"remaining\":%u", (unsigned)(multi_len & 0x0F));
    close_rec();
    mesh.releasePacket(multi);
#else
    if (len == 4) {
      uint32_t ack_crc;
      memcpy(&ack_crc, data, sizeof(ack_crc));
      Packet* ack = mesh.createAck(ack_crc);
      open_mesh_builder("ack", PAYLOAD_TYPE_ACK, ack);
      field_hex("data", data, len);
      close_rec();
      mesh.releasePacket(ack);

      Packet* multi = mesh.createMultiAck(ack_crc, 4);
      open_mesh_builder("multi_ack", PAYLOAD_TYPE_MULTIPART, multi);
      field_hex("data", data, len);
      printf(",\"remaining\":4");
      close_rec();
      mesh.releasePacket(multi);
    }
#endif

    Packet* raw = mesh.createRawData(data, len);
    open_mesh_builder("raw", PAYLOAD_TYPE_RAW_CUSTOM, raw);
    field_hex("data", data, len);
    close_rec();
    mesh.releasePacket(raw);

    Packet* control = mesh.createControlData(data, len);
    open_mesh_builder("control", PAYLOAD_TYPE_CONTROL, control);
    field_hex("data", data, len);
    close_rec();
    mesh.releasePacket(control);
  }

  static const uint8_t TRACE_FLAGS[] = {0, 1, 2, 3, 0xFF};
  for (uint8_t flags : TRACE_FLAGS) {
    const uint32_t tag = (uint32_t)g_rng();
    const uint32_t auth = (uint32_t)g_rng();
    Packet* trace = mesh.createTrace(tag, auth, flags);
    open_mesh_builder("trace", PAYLOAD_TYPE_TRACE, trace);
    printf(",\"tag\":%u,\"auth_code\":%u,\"flags\":%u", tag, auth, flags);
    close_rec();
    mesh.releasePacket(trace);
  }
}

// ---- group channels --------------------------------------------------

// Emits channel records pinning the PSK semantics: hash over the PSK's
// real length (16 or 32), crypto keyed by the zero-padded 32-byte
// array — as BaseChatMesh::addChannel + Mesh::createGroupDatagram do.
static void gen_channels() {
  static const int PSKLEN[] = {16, 16, 32};
  int n = 0;
  for (int psk_len : PSKLEN) {
    uint8_t psk[32];
    rnd_bytes(psk, (size_t)psk_len);

    uint8_t secret[PUB_KEY_SIZE];
    memset(secret, 0, sizeof(secret));
    memcpy(secret, psk, psk_len);

    uint8_t hash[PATH_HASH_SIZE];
    Utils::sha256(hash, PATH_HASH_SIZE, psk, psk_len);

    uint8_t plain[40];
    int plain_len = 11 + n++;
    rnd_bytes(plain, (size_t)plain_len);

    uint8_t sealed[2 + 48];
    int sealed_len = Utils::encryptThenMAC(secret, sealed, plain, plain_len);

    // The receiver sees the block-padded plaintext.
    uint8_t padded[48];
    int padded_len = Utils::MACThenDecrypt(secret, padded, sealed, sealed_len);

    open_rec("channel");
    field_hex("psk", psk, psk_len);
    field_hex("hash", hash, PATH_HASH_SIZE);
    field_hex("in", sealed, sealed_len);
    field_hex("plain", padded, padded_len);
    close_rec();
  }
}

// ---- adverts ---------------------------------------------------------

static void emit_advert_verify(ProbeMesh& receiver, const uint8_t* payload, int len) {
  Packet packet;
  packet.header = (uint8_t)(ROUTE_TYPE_FLOOD | (PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT));
  packet.path_len = 0;
  packet.payload_len = (uint16_t)len;
  memset(packet.payload, 0, sizeof(packet.payload));
  memcpy(packet.payload, payload, (size_t)len);

  receiver.resetReceive();
  receiver.receive(&packet);
  open_rec("advert_verify");
  field_hex("payload", payload, len);
  printf(",\"valid\":%s", receiver.advert_received ? "true" : "false");
  close_rec();
}

// Emits the app_data blob plus the reference parser's own reading of
// it. canon=true marks builder-produced (canonically encoded) blobs.
static void emit_advert_appdata(const uint8_t* app_data, int len, bool canon) {
  uint8_t padded[MAX_ADVERT_DATA_SIZE + 8];
  memset(padded, 0, sizeof(padded));  // parser may read past len before rejecting
  memcpy(padded, app_data, len);
  AdvertDataParser parser(padded, (uint8_t)len);

  open_rec("advert_appdata");
  field_hex("appdata", app_data, len);
  printf(",\"canon\":%s,\"valid\":%s", canon ? "true" : "false",
         parser.isValid() ? "true" : "false");
  if (parser.isValid()) {
    printf(",\"adv_type\":%u,\"has_loc\":%s,\"lat\":%d,\"lon\":%d,\"feat1\":%u,\"feat2\":%u",
           parser.getType(), parser.hasLatLon() ? "true" : "false",
           parser.getIntLat(), parser.getIntLon(),
           parser.getFeat1(), parser.getFeat2());
    field_hex("name_hex", (const uint8_t*)parser.getName(), (int)strlen(parser.getName()));
  }
  close_rec();
}

static void gen_adverts(const std::vector<LocalIdentity>& ids) {
  ProbeRuntime receiver_runtime;
  DetRNG receiver_rng;
  ProbeMesh receiver(receiver_runtime, receiver_rng);

  std::vector<AdvertDataBuilder> builders;
  builders.push_back(AdvertDataBuilder(ADV_TYPE_NONE));
  builders.push_back(AdvertDataBuilder(ADV_TYPE_CHAT, "Alice"));
  builders.push_back(AdvertDataBuilder(ADV_TYPE_REPEATER, "FR78_Trouspinette\xF0\x9F\x8D\xBE", 48.858370, 2.294481));
  builders.push_back(AdvertDataBuilder(ADV_TYPE_ROOM, "\xF0\x9F\x8D\xBE\xF0\x9F\x8D\xBE\xF0\x9F\x8D\xBE\xF0\x9F\x8D\xBE\xF0\x9F\x8D\xBE\xF0\x9F\x8D\xBE\xF0\x9F\x8D\xBE", 48.0, 2.0));  // truncation lands mid-emoji
  builders.push_back(AdvertDataBuilder(ADV_TYPE_SENSOR, "abcdefghijklmnopqrstuvwxyz01234"));  // 31 bytes, no loc
  builders.push_back(AdvertDataBuilder(ADV_TYPE_CHAT, "\xFF" "abc"));  // invalid UTF-8 head
  builders.push_back(AdvertDataBuilder(ADV_TYPE_ROOM, "caf\xC3\xA9 \xF0\x9F\x87\xAB\xF0\x9F\x87\xB7", -33.868820, 151.209290));
  {
    AdvertDataBuilder b(ADV_TYPE_REPEATER, "feat");
    b.setFeat1(0x1234);
    b.setFeat2(0xFFFF);
    builders.push_back(b);
  }
  {
    AdvertDataBuilder b(ADV_TYPE_SENSOR, "edge", -90.0, 180.0);
    b.setFeat1(0x0001);
    b.setFeat2(0x8000);
    builders.push_back(b);
  }
  {
    AdvertDataBuilder b(ADV_TYPE_SENSOR, "edge", 90.0, -180.0);
    b.setFeat1(0xFFFF);
    b.setFeat2(0x0001);
    builders.push_back(b);
  }
  // Types 5..15 are reserved today, yet the low nibble is deliberately
  // carried through by both builder and parser.  Pin that forwards-compatible
  // behaviour instead of assuming only the currently named node types exist.
  for (uint8_t type = 0; type <= 15; type++) {
    builders.push_back(AdvertDataBuilder(type, "t"));
  }

  static const uint32_t TS[] = {0, 1, 0x7FFFFFFFu, 0xFFFFFFFFu, 1765000000u};

  int n = 0;
  for (AdvertDataBuilder& b : builders) {
    uint8_t app_data[MAX_ADVERT_DATA_SIZE];
    uint8_t app_len = b.encodeTo(app_data);
    emit_advert_appdata(app_data, app_len, BUILDER_APPDATA_IS_CANONICAL);

    // Build the advert payload exactly as Mesh::createAdvert does.
    const LocalIdentity& li = ids[n % ids.size()];
    uint32_t ts = TS[n % 5];
    n++;

    uint8_t payload[MAX_PACKET_PAYLOAD];
    int len = 0;
    memcpy(&payload[len], li.pub_key, PUB_KEY_SIZE); len += PUB_KEY_SIZE;
    memcpy(&payload[len], &ts, 4); len += 4;
    uint8_t* signature = &payload[len]; len += SIGNATURE_SIZE;
    memcpy(&payload[len], app_data, app_len); len += app_len;
    {
      uint8_t message[PUB_KEY_SIZE + 4 + MAX_ADVERT_DATA_SIZE];
      int msg_len = 0;
      memcpy(&message[msg_len], li.pub_key, PUB_KEY_SIZE); msg_len += PUB_KEY_SIZE;
      memcpy(&message[msg_len], &ts, 4); msg_len += 4;
      memcpy(&message[msg_len], app_data, app_len); msg_len += app_len;
      li.sign(signature, message, msg_len);
    }

    emit_advert_verify(receiver, payload, len);

    uint8_t bad[MAX_PACKET_PAYLOAD];
    static const int TAMPER[] = {0, PUB_KEY_SIZE + 1, PUB_KEY_SIZE + 4};
    for (int off : TAMPER) {  // pub_key, timestamp, signature
      memcpy(bad, payload, (size_t)len);
      bad[off] ^= 0x01;
      emit_advert_verify(receiver, bad, len);
    }
    if (app_len > 0) {  // app data
      memcpy(bad, payload, (size_t)len);
      bad[len - 1] ^= 0x01;
      emit_advert_verify(receiver, bad, len);
    }
    emit_advert_verify(receiver, payload, len - 1);              // truncated tail
    emit_advert_verify(receiver, payload, PUB_KEY_SIZE + 4 + SIGNATURE_SIZE - 1);  // below fixed size
  }

  // Oversized advert: 32 signed bytes, then padding no signer covered.
  // Mesh::onRecvPacket clamps to MAX_ADVERT_DATA_SIZE before verifying,
  // so the exact and the padded forms must BOTH verify true — a relay
  // appending bytes to a valid advert must not flip the verdict.
  {
    const LocalIdentity& li = ids[0];
    uint32_t ts = 1765000000u;
    uint8_t app_data[MAX_ADVERT_DATA_SIZE];
    app_data[0] = ADV_TYPE_CHAT | ADV_NAME_MASK;
    rnd_bytes(&app_data[1], MAX_ADVERT_DATA_SIZE - 1);

    uint8_t payload[MAX_PACKET_PAYLOAD];
    int len = 0;
    memcpy(&payload[len], li.pub_key, PUB_KEY_SIZE); len += PUB_KEY_SIZE;
    memcpy(&payload[len], &ts, 4); len += 4;
    uint8_t* signature = &payload[len]; len += SIGNATURE_SIZE;
    memcpy(&payload[len], app_data, MAX_ADVERT_DATA_SIZE); len += MAX_ADVERT_DATA_SIZE;
    {
      uint8_t message[PUB_KEY_SIZE + 4 + MAX_ADVERT_DATA_SIZE];
      int msg_len = 0;
      memcpy(&message[msg_len], li.pub_key, PUB_KEY_SIZE); msg_len += PUB_KEY_SIZE;
      memcpy(&message[msg_len], &ts, 4); msg_len += 4;
      memcpy(&message[msg_len], app_data, MAX_ADVERT_DATA_SIZE); msg_len += MAX_ADVERT_DATA_SIZE;
      li.sign(signature, message, msg_len);
    }
    emit_advert_verify(receiver, payload, len);     // exactly 32 bytes: valid

    rnd_bytes(&payload[len], 8);           // append 8 bytes of padding
    emit_advert_verify(receiver, payload, len + 8);  // clamped away: still valid
  }

  // Crafted app_data blobs straight to the parser (non-canonical).
  {
    uint8_t d[MAX_ADVERT_DATA_SIZE];
    d[0] = ADV_TYPE_CHAT | ADV_LATLON_MASK;            // loc flag, truncated loc
    d[1] = 0xAA; d[2] = 0xBB;
    emit_advert_appdata(d, 3, false);
    d[0] = ADV_TYPE_CHAT | ADV_NAME_MASK;              // name flag, no name bytes
    emit_advert_appdata(d, 1, false);
    d[0] = ADV_TYPE_SENSOR | ADV_FEAT1_MASK | ADV_FEAT2_MASK;  // features, cut inside feat2
    d[1] = 0x34; d[2] = 0x12; d[3] = 0xFF;
    emit_advert_appdata(d, 4, false);
    d[0] = ADV_TYPE_NONE;                              // flags byte alone
    emit_advert_appdata(d, 1, false);
    d[0] = ADV_TYPE_CHAT | ADV_NAME_MASK;              // name with an embedded NUL:
    d[1] = 'a'; d[2] = 'b'; d[3] = 0x00; d[4] = 'c';   // the C-string parser stops at the NUL
    d[5] = 'd';
    emit_advert_appdata(d, 6, false);
  }

  // Every optional-field bitmap, at every structural truncation point.  The
  // bytes are deliberately arbitrary: the parser's job is framing and
  // little-endian extraction, not deciding whether coordinates or feature
  // values look plausible.  Name-bearing variants also include a one-byte
  // name, so both the empty-name and non-empty-name paths are represented.
  for (uint8_t bitmap = 0; bitmap < 16; bitmap++) {
    uint8_t d[MAX_ADVERT_DATA_SIZE];
    d[0] = (uint8_t)(ADV_TYPE_CHAT | (bitmap << 4));
    const int fixed_len = 1 + ((bitmap & 1) ? 8 : 0) + ((bitmap & 2) ? 2 : 0) +
                          ((bitmap & 4) ? 2 : 0);
    const int complete_len = fixed_len + ((bitmap & 8) ? 1 : 0);
    for (int i = 1; i < complete_len; i++) d[i] = (uint8_t)(0x11 + bitmap * 13 + i);
    if (bitmap & 8) d[complete_len - 1] = (uint8_t)('a' + bitmap);
    for (int len = 0; len <= complete_len; len++) {
      emit_advert_appdata(d, len, false);
    }
  }
}

// ----------------------------------------------------------------------

// ---- ack CRC --------------------------------------------------------

// The expected-ACK hash a text message carries, exactly as
// BaseChatMesh::composeMsgPacket computes it: sha256 over the message
// head (timestamp, flags, text) concatenated with the sender's public
// key, truncated to 4 bytes. No chat-app dependency — just the same
// Utils::sha256 the firmware calls.
static void gen_ack_crc(const std::vector<LocalIdentity>& ids) {
  struct AckCase { uint32_t ts; uint8_t flags; const char* text; };
  static const AckCase CASES[] = {
    {0x11223344u, 0x00, "hello"},
    {1700000000u, (uint8_t)(1 << 2), "get status"},
    {1700000001u, 0x01, "retry"},
    {7u, 0x00, ""},
  };
  size_t i = 0;
  for (const AckCase& c : CASES) {
    const LocalIdentity& id = ids[(i++) % ids.size()];
    uint8_t temp[5 + 160];
    memcpy(temp, &c.ts, 4);
    temp[4] = c.flags;
    int text_len = (int)strlen(c.text);
    memcpy(&temp[5], c.text, (size_t)text_len);
    int msg_len = 5 + text_len;
    uint8_t crc[4];
    Utils::sha256(crc, 4, temp, msg_len, (const uint8_t*)id.pub_key, PUB_KEY_SIZE);
    open_rec("ack_crc");
    field_hex("message", temp, msg_len);
    field_hex("pub", id.pub_key, PUB_KEY_SIZE);
    field_hex("crc", crc, 4);
    close_rec();
  }
}

int main(int argc, char** argv) {
  unsigned seed = 42;
  if (argc > 1) seed = (unsigned)strtoul(argv[1], nullptr, 10);
  if (argc == 4 && strcmp(argv[2], "--manifest") == 0) {
    g_manifest_path = argv[3];
  } else if (argc != 1 && argc != 2) {
    fprintf(stderr, "usage: %s [seed] [--manifest path]\n", argv[0]);
    return 2;
  }
  g_rng.seed(seed);

  DetRNG det;
  std::vector<LocalIdentity> ids;
  for (int i = 0; i < 4; i++) ids.push_back(LocalIdentity(&det));

  gen_packets_structural();
  gen_packets_negative();
  gen_packets_path_boundaries();
  gen_packets_mutation_matrix();
  gen_packets_fuzz(400);
  gen_crypto(ids);
  gen_adverts(ids);
  gen_path_returns(ids);
  gen_mesh_builders(ids);
  gen_channels();
  gen_ack_crc(ids);
  write_manifest(seed);
  return 0;
}
