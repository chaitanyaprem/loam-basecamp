#pragma once
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "logos_module_context.h"   // LogosModuleContext + logos_events:
#include "lan_wire.hpp"

class QTcpServer;
class QTcpSocket;
class QUdpSocket;
class QTimer;

/**
 * LanMeshImpl — a Loam bearer over the local network, as a standalone Logos CORE module beside
 * shrooms_mesh and ble_mesh. Two devices on the same home Wi-Fi sync even when no Logos Delivery
 * (Waku) node can send: nodes find each other with a small UDP multicast beacon, then move opaque
 * sealed frames over one outgoing TCP connection per discovered peer.
 *
 * The beacon carries only a random per-start node id, a version and the TCP port. The frames are
 * sealed by the app, so a LAN observer sees the content topic and the frame sizes but never the
 * contents — no more than a Waku relay already sees. No ordering, store, ack or retry: the app's
 * own catch-up (RBSR) repairs what a peer missed.
 *
 * loam_core adds it to its MultiBearer with useLan:true; with useDelivery:false it can be the only
 * bearer and no Logos Delivery node exists on the machine. Universal authoring: public methods are
 * the API (std::string), no Q_OBJECT; keep declaration lines free of trailing comments.
 */
class LanMeshImpl : public LogosModuleContext {
public:
  ~LanMeshImpl() override;

  // --- bearer API (same shape as shrooms_mesh / ble_mesh) ---
  std::string start();
  std::string stop();
  std::string flood(std::string topic, std::string payloadB64);
  std::string reachablePeers();
  std::string status();
  // --- diagnostics: {listening:[addr], port, peers:[{id,addr,connected,ageMs}], rx, tx, dropped, status}
  std::string peers();

protected:
  void onContextReady() override;

logos_events:
  // A frame received from a LAN peer, re-base64'd for IPC. senderId is empty: the author is in the
  // sealed content, as on every Loam bearer.
  void frameReceived(const std::string& topic, const std::string& senderId,
                     const std::string& payloadB64, int64_t ts);

private:
  // One eligible IPv4 address: the address, its netmask, and the interface it lives on (by index).
  struct Addr {
    uint32_t ip = 0;
    uint32_t netmask = 0;
    int ifaceIndex = -1;
  };
  // One outgoing connection, keyed by peer node id; used only for sending.
  struct Out {
    QTcpSocket* sock = nullptr;
    uint32_t ip = 0;
    uint16_t port = 0;
    bool connected = false;       // the peer's hello has been verified; only then do we send
    lan_mesh::HelloReader hello;
    long long lastConnectMs = 0;
  };
  // One inbound connection, with its own frame reader and idle timer.
  struct In {
    QTcpSocket* sock = nullptr;
    std::shared_ptr<lan_mesh::Reader> reader;
    QTimer* idle = nullptr;
    uint32_t ip = 0;
    long long lastFrameMs = 0;
  };

  void rescan();
  void sendBeacon();
  void readBeacons();
  void maybeExtraBeacon(long long nowMs);
  void ensureConnections(long long nowMs);
  void closeOut(const std::string& id);
  void accept(QTcpServer* srv);
  void abortInbound(QTcpSocket* sock);
  void dropInbound(QTcpSocket* sock);
  void received(const lan_mesh::Frame& f);
  bool eligiblePeer(uint32_t ip) const;
  void readHello(const std::string& id);
  std::vector<lan_mesh::InboundSlot> inboundSlots(std::vector<QTcpSocket*>& socks) const;
  size_t inboundBuffered() const;

  bool m_started = false;
  bool m_allowLoopback = false;
  std::string m_nodeId;
  uint16_t m_port = 0;
  std::string m_udpError;
  std::vector<Addr> m_addrs;
  std::map<uint32_t, QTcpServer*> m_servers;
  std::set<int> m_joinedIfaces;
  QUdpSocket* m_udp = nullptr;
  std::map<std::string, Out> m_out;
  std::map<QTcpSocket*, In> m_in;
  lan_mesh::PeerTable m_peers;
  lan_mesh::BeaconLimiter m_beaconLimiter;
  long long m_lastExtraBeaconMs = -1000000;
  std::set<std::string> m_seen;
  std::deque<std::string> m_seenOrder;
  QTimer* m_rescanTimer = nullptr;
  QTimer* m_beaconTimer = nullptr;
  QTimer* m_tickTimer = nullptr;
  uint64_t m_rx = 0, m_tx = 0, m_dropped = 0;
  std::shared_ptr<bool> m_alive = std::make_shared<bool>(true);
};
