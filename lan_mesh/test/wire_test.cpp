// Unit test for src/lan_wire.hpp: frame codec (split reads, garbage), beacon and hello codecs,
// inbound slot eviction, LAN address policy, peer table and the beacon rate limiter. Checks the frame identity against loam_core's.
//   bash test/wire-test.sh
#include "lan_wire.hpp"
#include "multibearer.hpp"
#include <cstdio>

int main() {
    int fails = 0;
    auto check = [&](bool c, const char* what) { printf("  %s %s\n", c ? "ok  " : "FAIL", what); if (!c) ++fails; };
    auto ip = [](int a, int b, int c, int d) {
        return (uint32_t(a) << 24) | (uint32_t(b) << 16) | (uint32_t(c) << 8) | uint32_t(d);
    };

    // 1. frame round trip, two frames in one feed, byte-by-byte feeding
    const std::string payload = std::string("\x00\x01sealed\xff", 9);
    const std::string a = lan_mesh::encode("/scala/1/cal/json", payload);
    const std::string b = lan_mesh::encode("t", "");
    {
        lan_mesh::Reader r; std::vector<lan_mesh::Frame> out;
        check(r.feed((a + b).data(), (a + b).size(), out), "feed two frames");
        check(out.size() == 2 && out[0].topic == "/scala/1/cal/json" && out[0].payload == payload
              && out[1].topic == "t" && out[1].payload.empty(), "two frames decode");
    }
    {
        lan_mesh::Reader r; std::vector<lan_mesh::Frame> out; const std::string all = a + b;
        bool ok = true;
        for (char c : all) ok = ok && r.feed(&c, 1, out);
        check(ok && out.size() == 2 && r.buffered() == 0, "byte-by-byte feed yields the same frames");
    }

    // 2. frame rejects; the reader stays failed after a violation
    {
        lan_mesh::Reader r; std::vector<lan_mesh::Frame> out;
        const std::string hdr = std::string("\x00\x00\x00\x02", 4);
        check(!r.feed(hdr.data(), hdr.size(), out) && r.failed(), "length < 3 rejected");
    }
    {
        lan_mesh::Reader r; std::vector<lan_mesh::Frame> out;
        const std::string hdr = std::string("\x00\x80\x00\x01", 4);   // kMaxFrame + 1
        check(!r.feed(hdr.data(), hdr.size(), out), "length > kMaxFrame rejected");
    }
    {
        std::string f = a; f[4] = 2;
        lan_mesh::Reader r; std::vector<lan_mesh::Frame> out;
        check(!r.feed(f.data(), f.size(), out), "version != 1 rejected");
    }
    {
        const std::string f = lan_mesh::encode("", "x");
        lan_mesh::Reader r; std::vector<lan_mesh::Frame> out;
        check(!r.feed(f.data(), f.size(), out), "topic length 0 rejected");
    }
    {
        // L = 3 + 1025: topic length 1025 > kMaxTopic (built by hand; encode would accept it)
        std::string f = std::string("\x00\x00\x04\x04", 4) + std::string("\x01\x04\x01", 3) + std::string(1025, 'x');
        lan_mesh::Reader r; std::vector<lan_mesh::Frame> out;
        check(!r.feed(f.data(), f.size(), out), "topic length > kMaxTopic rejected");
    }
    {
        // L = 4, T = 2: 3 + T > L
        std::string f = std::string("\x00\x00\x00\x04", 4) + std::string("\x01\x00\x02", 3) + std::string("z", 1);
        lan_mesh::Reader r; std::vector<lan_mesh::Frame> out;
        check(!r.feed(f.data(), f.size(), out), "3 + T > L rejected");
    }
    {
        lan_mesh::Reader r; std::vector<lan_mesh::Frame> out;
        const std::string bad = "GET / HTTP/1.1\r\n\r\n";
        check(!r.feed(bad.data(), bad.size(), out) && r.failed(), "garbage fails");
        check(!r.feed(a.data(), a.size(), out), "reader stays failed after a violation");
    }

    // 3. frameId == loam::frameId (3 vectors, one with a 0x00 byte in the payload)
    {
        const std::pair<std::string, std::string> vecs[] = {
            {"t", "x"},
            {"/scala/1/cal/json", std::string("\x00\x01sealed\xff", 9)},
            {"topic/with/nul", std::string("a\0b", 3)},
        };
        for (const auto& v : vecs)
            check(lan_mesh::frameId(v.first, v.second) == loam::frameId(v.first, v.second), "frameId matches loam_core");
    }

    // 4. beacon round trip and rejects
    {
        std::string node(16, '\0'); for (int i = 0; i < 16; ++i) node[i] = char(i);
        const std::string enc = lan_mesh::encodeBeacon(node, 7394);
        check(enc.size() == 28, "beacon is 28 bytes");
        const auto ok = lan_mesh::parseBeacon(enc.data(), enc.size());
        check(ok && ok->nodeId == node && ok->port == 7394, "beacon round-trips");
        check(!lan_mesh::parseBeacon(enc.data(), 27), "beacon size 27 rejected");
        check(!lan_mesh::parseBeacon(enc.data(), 29), "beacon size 29 rejected");
        { std::string bad = enc; bad[0] = 'X'; check(!lan_mesh::parseBeacon(bad.data(), bad.size()), "bad magic rejected"); }
        { std::string bad = enc; bad[7] = 2; check(!lan_mesh::parseBeacon(bad.data(), bad.size()), "version 2 rejected"); }
        { std::string bad = enc; bad[24] = 0; bad[25] = 0; check(!lan_mesh::parseBeacon(bad.data(), bad.size()), "port 0 rejected"); }
        { std::string bad = enc; bad[27] = 1; check(!lan_mesh::parseBeacon(bad.data(), bad.size()), "non-zero flags rejected"); }
    }

    // 5. isEligibleLanIPv4
    check(lan_mesh::isEligibleLanIPv4(ip(10, 1, 2, 3)), "10.1.2.3 eligible");
    check(lan_mesh::isEligibleLanIPv4(ip(172, 16, 0, 1)), "172.16.0.1 eligible");
    check(lan_mesh::isEligibleLanIPv4(ip(172, 31, 255, 255)), "172.31.255.255 eligible");
    check(lan_mesh::isEligibleLanIPv4(ip(192, 168, 1, 1)), "192.168.1.1 eligible");
    check(lan_mesh::isEligibleLanIPv4(ip(169, 254, 10, 10)), "169.254.10.10 eligible");
    check(!lan_mesh::isEligibleLanIPv4(ip(172, 32, 0, 1)), "172.32.0.1 not eligible");
    check(!lan_mesh::isEligibleLanIPv4(ip(100, 64, 0, 1)), "100.64.0.1 (CGNAT) not eligible");
    check(!lan_mesh::isEligibleLanIPv4(ip(127, 0, 0, 1)), "127.0.0.1 not eligible without the override");
    check(!lan_mesh::isEligibleLanIPv4(ip(8, 8, 8, 8)), "8.8.8.8 not eligible");
    check(!lan_mesh::isEligibleLanIPv4(ip(224, 0, 0, 1)), "224.0.0.1 not eligible");
    check(!lan_mesh::isEligibleLanIPv4(ip(255, 255, 255, 255)), "255.255.255.255 not eligible");
    check(lan_mesh::isEligibleLanIPv4(ip(127, 0, 0, 1), true), "127.0.0.1 eligible with the override");

    // 6. sameSubnet
    check(lan_mesh::sameSubnet(ip(192, 168, 1, 10), ip(192, 168, 1, 20), ip(255, 255, 255, 0)), "same /24");
    check(!lan_mesh::sameSubnet(ip(192, 168, 1, 10), ip(192, 168, 2, 20), ip(255, 255, 255, 0)), "different /24");
    check(lan_mesh::broadcastAddress(ip(192, 168, 68, 82), ip(255, 255, 255, 0)) == ip(192, 168, 68, 255), "broadcast /24");
    check(lan_mesh::broadcastAddress(ip(10, 1, 2, 3), ip(255, 255, 240, 0)) == ip(10, 1, 15, 255), "broadcast /20");
    check(lan_mesh::broadcastAddress(ip(10, 1, 2, 3), ip(255, 255, 255, 254)) == 0, "no broadcast on /31");
    check(lan_mesh::broadcastAddress(ip(10, 1, 2, 3), ip(255, 255, 255, 255)) == 0, "no broadcast on /32");
    check(lan_mesh::sameSubnet(ip(10, 1, 2, 3), ip(10, 1, 9, 9), ip(255, 255, 0, 0)), "same /16");
    check(!lan_mesh::sameSubnet(ip(10, 1, 2, 3), ip(10, 2, 9, 9), ip(255, 255, 0, 0)), "different /16");

    // 7. PeerTable
    {
        lan_mesh::PeerTable t;
        check(t.upsert("aa", ip(192, 168, 1, 5), 7394, 0) == lan_mesh::PeerTable::Result::Added, "add");
        check(t.upsert("aa", ip(192, 168, 1, 5), 8000, 100) == lan_mesh::PeerTable::Result::Updated, "same ip updates port");
        check(t.peers().at("aa").port == 8000 && t.peers().at("aa").lastSeenMs == 100, "update applied");
        // A second address while the first is still live (multi-homed peer): the address stays.
        check(t.upsert("aa", ip(192, 168, 1, 9), 8000, 200) == lan_mesh::PeerTable::Result::Updated, "second address refreshes");
        check(t.peers().at("aa").ip == ip(192, 168, 1, 5) && t.peers().at("aa").lastSeenMs == 200, "address sticky while live");
        // Keep hearing only the new address; the old one has gone quiet for 25 s at t=25100.
        t.upsert("aa", ip(192, 168, 1, 9), 8000, 25000);
        check(t.peers().at("aa").ip == ip(192, 168, 1, 5), "no roam at 24.9 s");
        check(t.upsert("aa", ip(192, 168, 1, 9), 8000, 25100) == lan_mesh::PeerTable::Result::Updated, "roam updates ip");
        check(t.peers().at("aa").ip == ip(192, 168, 1, 9), "roam applied after the old address went quiet");
    }
    {
        lan_mesh::PeerTable t;
        t.upsert("aa", ip(192, 168, 1, 5), 7394, 0);
        auto k = t.expire(34900);
        check(k.empty() && t.size() == 1, "not expired at 34.9 s");
        k = t.expire(35000);
        check(k.size() == 1 && k[0] == "aa" && t.size() == 0, "expired at 35 s");
    }
    {
        lan_mesh::PeerTable t;
        bool added = true;
        for (int i = 0; i < 64; ++i)
            added = added && t.upsert("id" + std::to_string(i), ip(10, 0, (i / 256) % 256, i % 256), 7394, 0)
                                  == lan_mesh::PeerTable::Result::Added;
        check(added && t.size() == 64, "64 peers accepted");
        check(t.upsert("id64", ip(10, 9, 0, 0), 7394, 0) == lan_mesh::PeerTable::Result::Rejected, "65th peer rejected");
    }
    {
        lan_mesh::PeerTable t;
        const uint32_t addr = ip(192, 168, 1, 5);
        check(t.upsert("a", addr, 1, 0) == lan_mesh::PeerTable::Result::Added, "ip cap: first id");
        check(t.upsert("b", addr, 1, 0) == lan_mesh::PeerTable::Result::Added, "ip cap: second id");
        check(t.upsert("c", addr, 1, 0) == lan_mesh::PeerTable::Result::Added, "ip cap: third id");
        check(t.upsert("d", addr, 1, 0) == lan_mesh::PeerTable::Result::Added, "ip cap: fourth id");
        check(t.upsert("e", addr, 1, 0) == lan_mesh::PeerTable::Result::Rejected, "ip cap: fifth id rejected");
        check(t.upsert("a", addr, 2, 10) == lan_mesh::PeerTable::Result::Updated, "existing id on a full ip still updates");
        check(t.upsert("e", ip(192, 168, 1, 6), 1, 20) == lan_mesh::PeerTable::Result::Added, "another ip has room");
    }

    // 8. beacon rate limiter
    {
        lan_mesh::BeaconLimiter lim;
        int allowed = 0;
        for (int i = 0; i < 50; ++i) if (lim.allow(0)) ++allowed;
        check(allowed == 50, "50 beacons allowed in a second");
        check(!lim.allow(0), "the 51st is refused");
        check(lim.allow(1000), "allowed again in the next second");
    }

    // 9. hello
    {
        using HR = lan_mesh::HelloReader;
        std::string node(16, '\0'); for (int i = 0; i < 16; ++i) node[i] = char(0xF0 + i);
        const std::string id = lan_mesh::hexBytes(node), h = lan_mesh::encodeHello(node);
        check(h.size() == 24 && lan_mesh::encodeHello("short").empty(), "hello is 24 bytes");
        { HR r(id); check(r.feed(h.data(), h.size()) == HR::State::Ok, "matching hello accepted"); }
        { HR r(id); bool pending = true;
          for (size_t i = 0; i + 1 < h.size(); ++i) pending = pending && r.feed(&h[i], 1) == HR::State::Pending;
          check(pending && r.feed(&h.back(), 1) == HR::State::Ok, "byte-by-byte hello accepted only when complete");
          check(r.feed("junk", 4) == HR::State::Ok, "bytes after the hello are ignored"); }
        { HR r(id); std::string bad = h; bad.back() ^= 1;
          check(r.feed(bad.data(), bad.size()) == HR::State::Bad, "another node id rejected");
          check(r.feed(h.data(), h.size()) == HR::State::Bad, "stays rejected"); }
        { HR r(id); std::string bad = h; bad[7] = 2; check(r.feed(bad.data(), 8) == HR::State::Bad, "hello version 2 rejected"); }
        { HR r(id); check(r.feed("S", 1) == HR::State::Bad, "another service's banner rejected at once"); }
        { HR r; check(r.feed(h.data(), h.size()) == HR::State::Bad, "no expected id rejects"); }
    }

    // 10. inbound slots
    {
        using Slot = lan_mesh::InboundSlot;
        const size_t none = lan_mesh::kNoSlot;
        std::vector<Slot> s;
        check(lan_mesh::slotToEvict(s, 1) == none && lan_mesh::largestSlot(s) == none, "no slots, nothing to pick");
        s = {{1, 50, 0}, {1, 20, 0}, {2, 10, 0}, {1, 30, 0}};
        check(lan_mesh::slotToEvict(s, 1) == none, "a fourth connection from one ip fits");
        s.push_back({1, 40, 0});
        check(lan_mesh::slotToEvict(s, 1) == 1, "a fifth replaces that ip's own idlest, not an older peer's");
        check(lan_mesh::slotToEvict(s, 3) == none, "another ip still has room");
        // 28 quiet peers and one ip with 4 busy connections: the greedy ip makes room.
        s.clear();
        for (uint32_t i = 0; i < 28; ++i) s.push_back({100 + i, 0, 0});
        for (int i = 0; i < 4; ++i) s.push_back({1, 1000 + i, 0});
        check(lan_mesh::slotToEvict(s, 3) == 28, "full table: the ip holding the most loses its idlest");
        s.clear();
        for (uint32_t i = 0; i < 32; ++i) s.push_back({100 + i, i == 7 ? 1 : 5, 0});
        check(lan_mesh::slotToEvict(s, 3) == 7, "full table, one each: the idlest overall");
        s = {{1, 0, 10}, {2, 0, 30}, {3, 0, 20}};
        check(lan_mesh::largestSlot(s) == 1, "largest partial frame picked");
    }

    printf(fails ? "LAN wire: %d FAILED\n" : "LAN wire GREEN\n", fails);
    return fails ? 1 : 0;
}
