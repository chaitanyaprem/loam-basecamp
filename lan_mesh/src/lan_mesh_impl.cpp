// lan_mesh_impl.cpp — the sockets around lan_wire.hpp.
#include "lan_mesh_impl.h"

#include <QByteArray>
#include <QHostAddress>
#include <QNetworkInterface>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>
#include <QUdpSocket>

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <string>

#include <nlohmann/json.hpp>
#include <openssl/rand.h>

#include "logos_sdk.h"   // umbrella (parity with other modules; lan_mesh has no deps)

using lan_mesh::Frame;

namespace {

// base64 (standard alphabet out; standard or URL-safe in), as loam_core and ble_mesh use for IPC.
const char* kB64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
std::string b64encode(const std::string& in) {
    std::string out; int val = 0, bits = -6;
    for (unsigned char c : in) { val = (val << 8) + c; bits += 8; while (bits >= 0) { out.push_back(kB64[(val >> bits) & 0x3F]); bits -= 6; } }
    if (bits > -6) out.push_back(kB64[((val << 8) >> (bits + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    return out;
}
std::string b64decode(const std::string& in) {
    int T[256]; for (int& t : T) t = -1;
    for (int i = 0; i < 64; i++) T[(unsigned char)kB64[i]] = i;
    T[(unsigned char)'-'] = 62; T[(unsigned char)'_'] = 63;
    std::string out; int val = 0, bits = -8;
    for (unsigned char c : in) { if (c == '=' || T[c] == -1) break; val = (val << 6) + T[c]; bits += 6; if (bits >= 0) { out.push_back(char((val >> bits) & 0xFF)); bits -= 8; } }
    return out;
}

// Monotonic, so a wall-clock jump never expires a live peer.
long long nowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

// Wall clock, for the ts handed to apps (loam_core passes it on as the message's network time).
int64_t wallMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

// All inbound connections together may buffer at most this many bytes of partial frames, so
// 32 connections each holding a half-sent 8 MB frame can't pin 256 MB.
constexpr size_t kMaxInboundBuffered = 3 * lan_mesh::kMaxFrame;

// Bytes queued to one peer before we start dropping frames for it; catch-up repairs the gap. Checked
// before a write, so a single larger frame still goes out on a short queue.
constexpr qint64 kMaxOutQueue = 4 * 1024 * 1024;

// An outgoing connection must be up and have sent a valid hello within this long.
constexpr long long kHelloTimeoutMs = 10000;

const QHostAddress& groupAddress() {
    static const QHostAddress g(QString::fromLatin1("239.255.76.77"));
    return g;
}

// Host-local bridges for containers and VMs (Docker, Podman, libvirt, LXC, VirtualBox, VMware).
// They look like ordinary private Ethernet, but no other household device is behind them: beacons
// there are noise, and a listener there is reachable from every container.
bool isVirtualBridge(const std::string& name) {
    for (const char* p : {"docker", "br-", "veth", "virbr", "vnet", "podman", "cni", "flannel",
                          "lxcbr", "lxdbr", "vboxnet", "vmnet"})
        if (name.rfind(p, 0) == 0) return true;
    return false;
}

std::string addrString(uint32_t ip, uint16_t port) {
    return QHostAddress(ip).toString().toStdString() + ":" + std::to_string(port);
}

} // namespace

LanMeshImpl::~LanMeshImpl() {
    m_alive.reset();
    for (auto* t : {m_rescanTimer, m_beaconTimer, m_tickTimer}) if (t) { t->stop(); t->deleteLater(); }
    for (auto& kv : m_out) if (kv.second.sock) { kv.second.sock->abort(); kv.second.sock->deleteLater(); }
    for (auto& kv : m_in) {
        if (kv.second.idle) kv.second.idle->deleteLater();
        if (kv.second.sock) { kv.second.sock->abort(); kv.second.sock->deleteLater(); }
    }
    for (auto& kv : m_servers) { kv.second->close(); kv.second->deleteLater(); }
    if (m_udp) { m_udp->close(); m_udp->deleteLater(); }
}

void LanMeshImpl::onContextReady() {}

std::string LanMeshImpl::start() {
    if (m_started) return "";

    // A fresh random node id on every start; regenerating it makes the node unlinkable across
    // restarts (privacy). Without randomness two nodes could share an id and ignore each other.
    unsigned char rnd[16];
    if (RAND_bytes(rnd, sizeof rnd) != 1) return "no randomness for a node id";
    m_nodeId.assign(reinterpret_cast<char*>(rnd), sizeof rnd);

    m_started = true;
    m_alive = std::make_shared<bool>(true);

    // Test-only override, read once here.
    const char* env = std::getenv("LAN_MESH_ALLOW_LOOPBACK");
    m_allowLoopback = env && std::strcmp(env, "1") == 0;

    // UDP discovery: bound once to AnyIPv4:7393, shared so several sessions on one host coexist,
    // with multicast loopback so two processes on one host can find each other (tests).
    m_udp = new QUdpSocket();
    m_udp->setSocketOption(QAbstractSocket::MulticastLoopbackOption, 1);
    m_udpError.clear();
    if (!m_udp->bind(QHostAddress::AnyIPv4, lan_mesh::kDiscoveryPort,
                     QAbstractSocket::ShareAddress | QAbstractSocket::ReuseAddressHint)) {
        m_udpError = m_udp->errorString().toStdString();
    }
    QObject::connect(m_udp, &QUdpSocket::readyRead, m_udp, [this] { readBeacons(); });

    m_rescanTimer = new QTimer();
    QObject::connect(m_rescanTimer, &QTimer::timeout, m_rescanTimer, [this] { rescan(); });
    m_rescanTimer->start(30 * 1000);
    m_beaconTimer = new QTimer();
    QObject::connect(m_beaconTimer, &QTimer::timeout, m_beaconTimer, [this] { sendBeacon(); });
    m_beaconTimer->start(10 * 1000);
    m_tickTimer = new QTimer();
    QObject::connect(m_tickTimer, &QTimer::timeout, m_tickTimer, [this] {
        const long long now = nowMs();
        for (const auto& id : m_peers.expire(now)) closeOut(id);
        ensureConnections(now);
    });
    m_tickTimer->start(5 * 1000);

    rescan();
    sendBeacon();   // right after start, so peers learn about us without waiting 10 s
    return "";
}

std::string LanMeshImpl::stop() {
    if (!m_started) return "";
    m_started = false;
    m_alive.reset();   // any deferred callback sees this and bails
    for (auto* t : {m_rescanTimer, m_beaconTimer, m_tickTimer}) if (t) { t->stop(); t->deleteLater(); }
    m_rescanTimer = m_beaconTimer = m_tickTimer = nullptr;
    for (auto& kv : m_out) if (kv.second.sock) { QObject::disconnect(kv.second.sock, nullptr, nullptr, nullptr); kv.second.sock->abort(); kv.second.sock->deleteLater(); }
    m_out.clear();
    for (auto& kv : m_in) {
        if (kv.second.idle) { kv.second.idle->stop(); kv.second.idle->deleteLater(); }
        if (kv.second.sock) { QObject::disconnect(kv.second.sock, nullptr, nullptr, nullptr); kv.second.sock->abort(); kv.second.sock->deleteLater(); }
    }
    m_in.clear();
    for (auto& kv : m_servers) { QObject::disconnect(kv.second, nullptr, nullptr, nullptr); kv.second->close(); kv.second->deleteLater(); }
    m_servers.clear();
    if (m_udp) {
        for (int idx : m_joinedIfaces) m_udp->leaveMulticastGroup(groupAddress(), QNetworkInterface::interfaceFromIndex(idx));
        QObject::disconnect(m_udp, nullptr, nullptr, nullptr);
        m_udp->close();
        m_udp->deleteLater();
        m_udp = nullptr;
    }
    m_joinedIfaces.clear();
    m_peers.clear();
    m_addrs.clear();
    m_port = 0;
    m_nodeId.clear();
    m_udpError.clear();
    return "";
}

// ── interfaces and listening ──────────────────────────────────────────────────

// Re-enumerate every 30 s (Wi-Fi changes) and add or drop listeners, multicast groups and
// addresses accordingly.
void LanMeshImpl::rescan() {
    std::vector<Addr> next;
    std::set<int> ifaces;
    for (const QNetworkInterface& iface : QNetworkInterface::allInterfaces()) {
        const auto flags = iface.flags();
        if (!flags.testFlag(QNetworkInterface::IsUp) || !flags.testFlag(QNetworkInterface::IsRunning)) continue;
        const bool loop = flags.testFlag(QNetworkInterface::IsLoopBack);
        if (loop && !m_allowLoopback) continue;
        // Loopback often can't multicast on Linux; the test override still allows it.
        if (!flags.testFlag(QNetworkInterface::CanMulticast) && !(loop && m_allowLoopback)) continue;
        if (flags.testFlag(QNetworkInterface::IsPointToPoint)) continue;   // VPN/tun: not our LAN
        if (isVirtualBridge(iface.name().toStdString())) continue;
        for (const QNetworkAddressEntry& e : iface.addressEntries()) {
            const QHostAddress a = e.ip();
            if (a.protocol() != QAbstractSocket::IPv4Protocol) continue;
            const uint32_t ip = a.toIPv4Address();
            if (!lan_mesh::isEligibleLanIPv4(ip, m_allowLoopback)) continue;
            next.push_back(Addr{ip, e.netmask().toIPv4Address(), iface.index()});
            ifaces.insert(iface.index());
        }
    }
    m_addrs = next;

    // TCP: listen on each eligible address, never on QHostAddress::Any. One port for all of them.
    std::set<uint32_t> wantIps;
    for (const auto& a : m_addrs) wantIps.insert(a.ip);
    for (auto it = m_servers.begin(); it != m_servers.end();) {
        if (!wantIps.count(it->first)) {
            QObject::disconnect(it->second, nullptr, nullptr, nullptr);
            it->second->close();
            it->second->deleteLater();
            it = m_servers.erase(it);
        } else {
            ++it;
        }
    }
    if (m_servers.empty()) m_port = 0;
    for (const auto& a : m_addrs) {
        if (m_servers.count(a.ip)) continue;
        auto* srv = new QTcpServer();
        const uint16_t want = m_port ? m_port : lan_mesh::kTcpPort;
        bool ok = srv->listen(QHostAddress(a.ip), want);
        // Only the first bind may fall back to an ephemeral port; later ones must reuse it.
        if (!ok && m_port == 0 && want == lan_mesh::kTcpPort) ok = srv->listen(QHostAddress(a.ip), 0);
        if (!ok) { srv->deleteLater(); continue; }
        if (m_port == 0) m_port = srv->serverPort();
        QObject::connect(srv, &QTcpServer::newConnection, srv, [this, srv] { accept(srv); });
        m_servers[a.ip] = srv;
    }

    // UDP: drop groups whose interface went away, join new ones.
    if (m_udp && m_udp->state() == QAbstractSocket::BoundState) {
        for (auto it = m_joinedIfaces.begin(); it != m_joinedIfaces.end();) {
            if (!ifaces.count(*it)) {
                m_udp->leaveMulticastGroup(groupAddress(), QNetworkInterface::interfaceFromIndex(*it));
                it = m_joinedIfaces.erase(it);
            } else {
                ++it;
            }
        }
        for (int idx : ifaces) {
            if (m_joinedIfaces.count(idx)) continue;
            if (m_udp->joinMulticastGroup(groupAddress(), QNetworkInterface::interfaceFromIndex(idx))) m_joinedIfaces.insert(idx);
        }
    }
}

// ── beacons ───────────────────────────────────────────────────────────────────

void LanMeshImpl::sendBeacon() {
    if (!m_udp || m_udp->state() != QAbstractSocket::BoundState || m_port == 0) return;
    const std::string beacon = lan_mesh::encodeBeacon(m_nodeId, m_port);
    if (beacon.empty()) return;
    const QByteArray data = QByteArray::fromStdString(beacon);
    // Multicast once per interface, plus the subnet broadcast of each address. Switches with IGMP
    // snooping and no querier on the LAN stop forwarding the group after a few minutes (seen live:
    // ~260 s on home Wi-Fi), because nothing re-asks hosts for membership; broadcast doesn't depend
    // on that. A node hearing both copies just refreshes the same peer entry.
    std::set<int> done;
    for (const auto& a : m_addrs) {
        if (done.insert(a.ifaceIndex).second) {
            m_udp->setMulticastInterface(QNetworkInterface::interfaceFromIndex(a.ifaceIndex));
            m_udp->writeDatagram(data, groupAddress(), lan_mesh::kDiscoveryPort);
        }
        if (const uint32_t bcast = lan_mesh::broadcastAddress(a.ip, a.netmask))
            m_udp->writeDatagram(data, QHostAddress(bcast), lan_mesh::kDiscoveryPort);
    }
}

void LanMeshImpl::maybeExtraBeacon(long long now) {
    if (now - m_lastExtraBeaconMs < 1000) return;   // at most one extra beacon per second
    m_lastExtraBeaconMs = now;
    sendBeacon();
}

void LanMeshImpl::readBeacons() {
    if (!m_udp) return;
    while (m_udp->hasPendingDatagrams()) {
        char buf[64];   // a beacon is 28 bytes; anything longer is truncated and rejected
        QHostAddress src;
        quint16 srcPort = 0;
        const qint64 n = m_udp->readDatagram(buf, sizeof(buf), &src, &srcPort);
        if (n <= 0) continue;
        const auto b = lan_mesh::parseBeacon(buf, (size_t)n);
        if (!b) { ++m_dropped; continue; }
        if (b->nodeId == m_nodeId) continue;   // our own beacon (loopback is on)
        if (src.protocol() != QAbstractSocket::IPv4Protocol) { ++m_dropped; continue; }
        const uint32_t sip = src.toIPv4Address();
        bool same = false;
        for (const auto& a : m_addrs) if (lan_mesh::sameSubnet(sip, a.ip, a.netmask)) { same = true; break; }
        // Always dial the datagram's source ip, never an address the payload claims. The source can
        // still be forged, so nothing is sent until the other end proves the node id (readHello).
        if (!same || !lan_mesh::isEligibleLanIPv4(sip, m_allowLoopback)) { ++m_dropped; continue; }
        const long long now = nowMs();
        if (!m_beaconLimiter.allow(now)) { ++m_dropped; continue; }
        const auto r = m_peers.upsert(lan_mesh::hexBytes(b->nodeId), sip, b->port, now);
        if (r == lan_mesh::PeerTable::Result::Rejected) { ++m_dropped; continue; }
        if (r == lan_mesh::PeerTable::Result::Added) maybeExtraBeacon(now);
        ensureConnections(now);
    }
}

// ── outgoing connections ──────────────────────────────────────────────────────

void LanMeshImpl::closeOut(const std::string& id) {
    auto it = m_out.find(id);
    if (it == m_out.end()) return;
    if (it->second.sock) {
        QObject::disconnect(it->second.sock, nullptr, nullptr, nullptr);
        it->second.sock->abort();
        it->second.sock->deleteLater();
    }
    m_out.erase(it);
}

void LanMeshImpl::ensureConnections(long long now) {
    std::set<std::string> live;
    for (const auto& kv : m_peers.peers()) {
        const std::string& id = kv.first;
        const lan_mesh::PeerTable::Peer& p = kv.second;
        live.insert(id);
        Out& o = m_out[id];
        if (o.sock && (o.ip != p.ip || o.port != p.port)) {   // the peer roamed: reconnect to the new address
            QObject::disconnect(o.sock, nullptr, nullptr, nullptr);
            o.sock->abort();
            o.sock->deleteLater();
            o.sock = nullptr;
            o.connected = false;
        }
        if (!o.sock) {
            o.sock = new QTcpSocket();
            o.ip = p.ip; o.port = p.port; o.lastConnectMs = 0;
            std::weak_ptr<bool> alive = m_alive;
            QObject::connect(o.sock, &QTcpSocket::disconnected, o.sock, [this, alive, id] {
                if (alive.expired()) return;
                const auto it = m_out.find(id);
                if (it != m_out.end()) it->second.connected = false;
            });
            QObject::connect(o.sock, &QTcpSocket::errorOccurred, o.sock, [this, alive, id](QAbstractSocket::SocketError) {
                if (alive.expired()) return;
                const auto it = m_out.find(id);
                if (it != m_out.end()) it->second.connected = false;
            });
            QObject::connect(o.sock, &QTcpSocket::readyRead, o.sock, [this, alive, id] {
                if (alive.expired()) return;
                readHello(id);
            });
        } else if (o.sock->state() != QAbstractSocket::UnconnectedState) {
            if (o.connected || now - o.lastConnectMs < kHelloTimeoutMs) continue;
            ++m_dropped;       // no hello: not a lan_mesh node, or a dead address
            o.sock->abort();   // retried below
        }
        if (now - o.lastConnectMs < 5000) continue;   // reconnect at most once per 5 s per peer
        o.lastConnectMs = now;
        o.connected = false;
        o.hello = lan_mesh::HelloReader(id);
        o.sock->connectToHost(QHostAddress(p.ip), p.port);
    }
    for (auto it = m_out.begin(); it != m_out.end();) {
        if (!live.count(it->first)) {
            if (it->second.sock) {
                QObject::disconnect(it->second.sock, nullptr, nullptr, nullptr);
                it->second.sock->abort();
                it->second.sock->deleteLater();
            }
            it = m_out.erase(it);
        } else {
            ++it;
        }
    }
}

// The only thing a peer writes back is its hello. Anything after a valid one is discarded.
void LanMeshImpl::readHello(const std::string& id) {
    const auto it = m_out.find(id);
    if (it == m_out.end() || !it->second.sock) return;
    Out& o = it->second;
    const QByteArray data = o.sock->readAll();
    if (o.connected) return;
    switch (o.hello.feed(data.constData(), (size_t)data.size())) {
    case lan_mesh::HelloReader::State::Ok: o.connected = true; break;
    case lan_mesh::HelloReader::State::Bad: ++m_dropped; o.sock->abort(); break;
    case lan_mesh::HelloReader::State::Pending: break;
    }
}

// ── inbound connections (anyone on the LAN can connect) ───────────────────────

void LanMeshImpl::abortInbound(QTcpSocket* sock) {
    ++m_dropped;
    sock->abort();       // emits disconnected → dropInbound
    dropInbound(sock);
}

void LanMeshImpl::dropInbound(QTcpSocket* sock) {
    const auto it = m_in.find(sock);
    if (it == m_in.end()) return;
    if (it->second.idle) { it->second.idle->stop(); it->second.idle->deleteLater(); }
    it->second.sock->deleteLater();
    m_in.erase(it);
}

std::vector<lan_mesh::InboundSlot> LanMeshImpl::inboundSlots(std::vector<QTcpSocket*>& socks) const {
    std::vector<lan_mesh::InboundSlot> conns;
    for (const auto& kv : m_in) {
        conns.push_back({kv.second.ip, kv.second.lastFrameMs, kv.second.reader->buffered()});
        socks.push_back(kv.first);
    }
    return conns;
}

size_t LanMeshImpl::inboundBuffered() const {
    size_t total = 0;
    for (const auto& kv : m_in) total += kv.second.reader->buffered();
    return total;
}

bool LanMeshImpl::eligiblePeer(uint32_t ip) const {
    if (!lan_mesh::isEligibleLanIPv4(ip, m_allowLoopback)) return false;
    for (const auto& a : m_addrs) if (lan_mesh::sameSubnet(ip, a.ip, a.netmask)) return true;
    return false;
}

void LanMeshImpl::accept(QTcpServer* srv) {
    while (QTcpSocket* c = srv->nextPendingConnection()) {
        const QHostAddress from = c->peerAddress();
        const uint32_t ip = from.protocol() == QAbstractSocket::IPv4Protocol ? from.toIPv4Address() : 0;
        if (from.protocol() != QAbstractSocket::IPv4Protocol || !eligiblePeer(ip)) {
            ++m_dropped;
            c->abort();
            c->deleteLater();
            continue;
        }
        // Make room if this ip, or the whole table, is full. A healthy peer with nothing to say
        // keeps its slot until someone needs it.
        std::vector<QTcpSocket*> socks;
        const size_t victim = lan_mesh::slotToEvict(inboundSlots(socks), ip);
        if (victim != lan_mesh::kNoSlot) abortInbound(socks[victim]);
        In in;
        in.sock = c;
        in.ip = ip;
        in.reader = std::make_shared<lan_mesh::Reader>();
        in.idle = new QTimer();
        in.idle->setSingleShot(true);
        in.lastFrameMs = nowMs();
        std::weak_ptr<bool> alive = m_alive;
        QObject::connect(in.idle, &QTimer::timeout, in.idle, [this, alive, c, reader = in.reader, idle = in.idle] {
            if (alive.expired()) return;
            // A partial frame that hasn't completed in 120 s is a stalled (or slow-loris) sender:
            // free the slot. An idle connection with nothing buffered is a healthy quiet peer.
            if (reader->buffered() > 0) abortInbound(c);
            else idle->start(120000);
        });
        QObject::connect(c, &QTcpSocket::readyRead, c, [this, alive, c, reader = in.reader, idle = in.idle] {
            if (alive.expired()) return;
            const QByteArray data = c->readAll();
            std::vector<Frame> frames;
            if (!reader->feed(data.constData(), (size_t)data.size(), frames)
                || reader->buffered() > lan_mesh::kMaxFrame + 4) {   // belt and braces over the reader's cap
                abortInbound(c);
                return;
            }
            // Over the total cap: drop whoever holds the most, not whoever happened to send last.
            while (inboundBuffered() > kMaxInboundBuffered) {
                std::vector<QTcpSocket*> socks;
                const size_t i = lan_mesh::largestSlot(inboundSlots(socks));
                QTcpSocket* largest = socks[i];
                abortInbound(largest);
                if (largest == c) return;
            }
            if (!frames.empty()) {   // reset on each frame
                idle->start(120000);
                const auto it = m_in.find(c);
                if (it != m_in.end()) it->second.lastFrameMs = nowMs();
            }
            for (const auto& f : frames) received(f);
        });
        QObject::connect(c, &QTcpSocket::disconnected, c, [this, alive, c] {
            if (alive.expired()) return;
            dropInbound(c);
        });
        in.idle->start(120000);
        m_in.emplace(c, std::move(in));
        c->write(QByteArray::fromStdString(lan_mesh::encodeHello(m_nodeId)));   // the dialer waits for this
    }
}

void LanMeshImpl::received(const Frame& f) {
    const std::string id = lan_mesh::frameId(f.topic, f.payload);
    if (!m_seen.insert(id).second) return;   // already seen (e.g. two paths to the same peer)
    m_seenOrder.push_back(id);
    while (m_seenOrder.size() > 4096) { m_seen.erase(m_seenOrder.front()); m_seenOrder.pop_front(); }
    ++m_rx;
    frameReceived(f.topic, std::string(), b64encode(f.payload), wallMs());
}

// ── send ──────────────────────────────────────────────────────────────────────

std::string LanMeshImpl::flood(std::string topic, std::string payloadB64) {
    if (topic.empty() || topic.size() > lan_mesh::kMaxTopic) return "bad topic";
    const std::string payload = b64decode(payloadB64);
    if (payload.size() + topic.size() + 3 > lan_mesh::kMaxFrame) return "frame too large";
    const QByteArray frame = QByteArray::fromStdString(lan_mesh::encode(topic, payload));
    size_t sent = 0;
    for (auto& kv : m_out) {
        Out& o = kv.second;
        if (!o.connected || !o.sock) continue;
        if (o.sock->bytesToWrite() > kMaxOutQueue) { ++m_dropped; continue; }   // a stuck peer: drop, catch-up repairs
        o.sock->write(frame);
        ++sent;
    }
    if (sent) ++m_tx;
    return "";
}

// ── status ────────────────────────────────────────────────────────────────────

std::string LanMeshImpl::reachablePeers() {
    size_t up = 0;
    for (const auto& kv : m_out) if (kv.second.connected) ++up;
    return std::to_string(up);
}

std::string LanMeshImpl::status() {
    if (!m_started) return "stopped";
    if (!m_udpError.empty()) return "UDP discovery unavailable: " + m_udpError;
    if (m_addrs.empty()) return "no LAN: not on a private network";
    return "running: " + std::to_string(m_addrs.size()) + " LAN address(es), port " + std::to_string(m_port)
         + ", " + std::to_string(m_peers.size()) + " peer(s)";
}

std::string LanMeshImpl::peers() {
    const long long now = nowMs();
    nlohmann::json j = {{"listening", nlohmann::json::array()}, {"port", m_port},
                        {"peers", nlohmann::json::array()}, {"rx", m_rx}, {"tx", m_tx},
                        {"dropped", m_dropped}, {"status", status()}};
    for (const auto& kv : m_servers) j["listening"].push_back(addrString(kv.first, kv.second->serverPort()));
    for (const auto& kv : m_peers.peers()) {
        bool connected = false;
        const auto it = m_out.find(kv.first);
        if (it != m_out.end()) connected = it->second.connected;
        j["peers"].push_back({{"id", kv.first.substr(0, 8)},                     // only an 8-hex prefix
                              {"addr", addrString(kv.second.ip, kv.second.port)},
                              {"connected", connected},
                              {"ageMs", now - kv.second.lastSeenMs}});
    }
    return j.dump();
}
