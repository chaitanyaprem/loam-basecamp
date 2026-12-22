// lan_wire.hpp — the lan_mesh wire formats (TCP frames + UDP discovery beacon), the LAN address
// policy, the peer table and the beacon rate limiter. Qt-free so a test can include it; the module
// (lan_mesh_impl.cpp) does the sockets.
//
// A connection carries frames, each:
//   u32 big-endian  length L (of what follows; 3 <= L <= kMaxFrame)
//   u8              version (1)
//   u16 big-endian  topic length T (1 <= T <= kMaxTopic)
//   T bytes         topic
//   L-3-T bytes     payload: the app's sealed bytes, opaque here
// Byte-identical to shrooms_mesh's codec, so the same frame dedups across bearers.
#pragma once
#include <openssl/sha.h>

#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace lan_mesh {

constexpr uint8_t kVersion = 1;
constexpr uint32_t kMaxFrame = 8u * 1024 * 1024;   // a catch-up reply is tens of KB; 8 MB is a hard ceiling
constexpr uint16_t kMaxTopic = 1024;

struct Frame {
    std::string topic, payload;
};

inline std::string encode(const std::string& topic, const std::string& payload) {
    const uint32_t len = 3 + (uint32_t)topic.size() + (uint32_t)payload.size();
    std::string out;
    out.reserve(4 + len);
    out.push_back(char(len >> 24)); out.push_back(char(len >> 16)); out.push_back(char(len >> 8)); out.push_back(char(len));
    out.push_back(char(kVersion));
    out.push_back(char(topic.size() >> 8)); out.push_back(char(topic.size()));
    out += topic;
    out += payload;
    return out;
}

// Incremental reader for one connection: feed() whatever arrived, take whole frames out.
class Reader {
public:
    // Returns false (and stays failed) on a protocol violation.
    bool feed(const char* data, size_t n, std::vector<Frame>& out) {
        if (m_failed) return false;
        m_buf.append(data, n);
        size_t pos = 0;
        while (m_buf.size() - pos >= 4) {
            const auto* p = reinterpret_cast<const unsigned char*>(m_buf.data() + pos);
            const uint32_t len = (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
            if (len < 3 || len > kMaxFrame) { m_failed = true; return false; }
            if (m_buf.size() - pos - 4 < len) break;             // wait for the rest
            const auto* b = p + 4;
            const uint16_t tlen = uint16_t((b[1] << 8) | b[2]);
            if (b[0] != kVersion || tlen == 0 || tlen > kMaxTopic || 3u + tlen > len) { m_failed = true; return false; }
            Frame f;
            f.topic.assign(reinterpret_cast<const char*>(b + 3), tlen);
            f.payload.assign(reinterpret_cast<const char*>(b + 3 + tlen), len - 3 - tlen);
            out.push_back(std::move(f));
            pos += 4 + len;
        }
        m_buf.erase(0, pos);
        return true;
    }
    bool failed() const { return m_failed; }
    size_t buffered() const { return m_buf.size(); }
private:
    std::string m_buf;
    bool m_failed = false;
};

// The same frame identity loam_core's MultiBearer uses: sha256(topic ‖ 0x00 ‖ bytes)[:16], hex.
inline std::string frameId(const std::string& topic, const std::string& bytes) {
    std::string buf = topic;
    buf.push_back('\0');
    buf += bytes;
    unsigned char d[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(buf.data()), buf.size(), d);
    static const char* hex = "0123456789abcdef";
    std::string out;
    for (int i = 0; i < 16; ++i) { out.push_back(hex[d[i] >> 4]); out.push_back(hex[d[i] & 15]); }
    return out;
}

inline std::string hexBytes(const std::string& b) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (unsigned char c : b) { out.push_back(hex[c >> 4]); out.push_back(hex[c & 15]); }
    return out;
}

// ── discovery beacon ──────────────────────────────────────────────────────────
// Exactly 28 bytes, no app name, topic, user identity or hostname. The node id is random and
// regenerated on every start(), so a listener can't link a node across restarts (privacy).
constexpr char kBeaconMagic[7] = {'L', 'O', 'A', 'M', 'L', 'A', 'N'};
constexpr uint8_t kBeaconVersion = 1;
constexpr size_t kBeaconSize = 28;
constexpr uint16_t kDiscoveryPort = 7393;
constexpr uint16_t kTcpPort = 7394;

struct Beacon {
    std::string nodeId;   // 16 random bytes
    uint16_t port = 0;    // the sender's TCP port
};

inline std::string encodeBeacon(const std::string& nodeId, uint16_t port) {
    if (nodeId.size() != 16) return std::string();
    std::string out;
    out.reserve(kBeaconSize);
    out.append(kBeaconMagic, sizeof(kBeaconMagic));
    out.push_back(char(kBeaconVersion));
    out += nodeId;
    out.push_back(char(port >> 8)); out.push_back(char(port));
    out.push_back(0); out.push_back(0);                 // reserved flags
    return out;
}

inline std::optional<Beacon> parseBeacon(const char* data, size_t n) {
    if (n != kBeaconSize) return std::nullopt;
    const auto* p = reinterpret_cast<const unsigned char*>(data);
    if (std::memcmp(p, kBeaconMagic, sizeof(kBeaconMagic)) != 0) return std::nullopt;
    if (p[7] != kBeaconVersion) return std::nullopt;
    const uint16_t port = uint16_t((p[24] << 8) | p[25]);
    const uint16_t flags = uint16_t((p[26] << 8) | p[27]);
    if (port == 0 || flags != 0) return std::nullopt;
    Beacon b;
    b.nodeId.assign(reinterpret_cast<const char*>(p + 8), 16);
    b.port = port;
    return b;
}

// ── address policy ────────────────────────────────────────────────────────────
// Only the RFC1918 ranges and IPv4 link-local are LAN. CGNAT/Tailscale (100.64/10), loopback,
// multicast and public addresses are not: a beacon must not steer us into connecting to them.
// allowLoopback is the test-only LAN_MESH_ALLOW_LOOPBACK=1 override, read once at start().
inline bool isEligibleLanIPv4(uint32_t hostOrderAddr, bool allowLoopback = false) {
    if ((hostOrderAddr & 0xFF000000u) == 0x0A000000u) return true;   // 10.0.0.0/8
    if ((hostOrderAddr & 0xFFF00000u) == 0xAC100000u) return true;   // 172.16.0.0/12
    if ((hostOrderAddr & 0xFFFF0000u) == 0xC0A80000u) return true;   // 192.168.0.0/16
    if ((hostOrderAddr & 0xFFFF0000u) == 0xA9FE0000u) return true;   // 169.254.0.0/16
    if (allowLoopback && (hostOrderAddr & 0xFF000000u) == 0x7F000000u) return true;   // 127.0.0.0/8
    return false;
}

inline bool sameSubnet(uint32_t a, uint32_t b, uint32_t netmask) {
    return (a & netmask) == (b & netmask);
}

// The subnet's directed broadcast address, or 0 when the subnet has none (/31, /32).
inline uint32_t broadcastAddress(uint32_t ip, uint32_t netmask) {
    if (netmask >= 0xFFFFFFFEu) return 0;
    return (ip & netmask) | ~netmask;
}

// ── peer table ────────────────────────────────────────────────────────────────
// Keyed by the node id in hex. Two caps keep one host from filling it with fake ids: 64 peers in
// total, and at most 4 node ids per source IP.
//
// A multi-homed peer (wired + Wi-Fi on one LAN, or a host with bridges) sends the same beacon from
// several source addresses. Its address is sticky: it moves only after the current one has gone
// quiet for kRoamAfterMs, otherwise every beacon copy would tear the connection down.
class PeerTable {
public:
    enum class Result { Added, Updated, Rejected };
    static constexpr size_t kMaxPeers = 64;
    static constexpr int kMaxPerIp = 4;
    static constexpr long long kExpiryMs = 35000;
    static constexpr long long kRoamAfterMs = 25000;   // > two 10 s beacon intervals

    Result upsert(const std::string& idHex, uint32_t ip, uint16_t port, long long nowMs) {
        auto it = m_peers.find(idHex);
        if (it != m_peers.end()) {
            Peer& p = it->second;
            if (p.ip != ip) {
                if (nowMs - p.ipSeenMs < kRoamAfterMs) {   // the current address is still live: stay
                    p.lastSeenMs = nowMs;
                    return Result::Updated;
                }
                if (perIp(ip) >= kMaxPerIp) return Result::Rejected;   // a roamed peer into a full address
                decrement(p.ip);
                p.ip = ip;
                increment(ip);
            }
            p.port = port;
            p.lastSeenMs = nowMs;
            p.ipSeenMs = nowMs;
            return Result::Updated;
        }
        if (m_peers.size() >= kMaxPeers) return Result::Rejected;
        if (perIp(ip) >= kMaxPerIp) return Result::Rejected;
        m_peers[idHex] = Peer{ip, port, nowMs, nowMs};
        increment(ip);
        return Result::Added;
    }

    std::vector<std::string> expire(long long nowMs) {
        std::vector<std::string> gone;
        for (auto it = m_peers.begin(); it != m_peers.end();) {
            if (nowMs - it->second.lastSeenMs >= kExpiryMs) {
                gone.push_back(it->first);
                decrement(it->second.ip);
                it = m_peers.erase(it);
            } else {
                ++it;
            }
        }
        return gone;
    }

    struct Peer {
        uint32_t ip = 0;
        uint16_t port = 0;
        long long lastSeenMs = 0;   // any beacon from this node
        long long ipSeenMs = 0;     // the last beacon from its current address
    };

    const std::map<std::string, Peer>& peers() const { return m_peers; }
    size_t size() const { return m_peers.size(); }
    void clear() { m_peers.clear(); m_perIp.clear(); }

private:
    int perIp(uint32_t ip) const {
        const auto it = m_perIp.find(ip);
        return it == m_perIp.end() ? 0 : it->second;
    }
    void increment(uint32_t ip) { ++m_perIp[ip]; }
    void decrement(uint32_t ip) {
        const auto it = m_perIp.find(ip);
        if (it == m_perIp.end()) return;
        if (--it->second <= 0) m_perIp.erase(it);
    }

    std::map<std::string, Peer> m_peers;
    std::map<uint32_t, int> m_perIp;
};

// ── beacon rate limiter ───────────────────────────────────────────────────────
// At most 50 beacons per (non-overlapping) second, in total across interfaces.
class BeaconLimiter {
public:
    static constexpr int kPerSecond = 50;

    bool allow(long long nowMs) {
        if (!m_started || nowMs - m_windowStartMs >= 1000) {
            m_started = true;
            m_windowStartMs = nowMs;
            m_count = 0;
        }
        if (m_count >= kPerSecond) return false;
        ++m_count;
        return true;
    }

private:
    bool m_started = false;
    long long m_windowStartMs = 0;
    int m_count = 0;
};

} // namespace lan_mesh
