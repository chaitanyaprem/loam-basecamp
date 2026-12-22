// loam_core_impl.cpp — the facade wiring. Builds the delivery bearer's Ops from
// modules().delivery_module.* (where the generated type is complete), funnels receives
// through the MultiBearer dedup into the `received` event, and polls delivery metrics.
#include <cctype>
#include <chrono>
#include "loam_core_impl.h"
#include "logos_sdk.h"          // umbrella: complete LogosModules + LogosMap (nlohmann::json)
#include "delivery_bearer.hpp"  // DeliveryBearer<LogosMap> (needs LogosMap → after logos_sdk.h)
#include "ble_module_bearer.hpp"// BleModuleBearer — fronts a flood-mesh module (shrooms_mesh, bound below)
#include "logos_result.h"      // StdLogosResult {success, value, error}
#include <QTimer>
#include <QDir>
#include <QFile>
#include <fstream>
#include <sstream>
#include "loam_identity.hpp"    // loam ADR 0004 identity service (crypto + key/binding store)
#include "loam_hd.hpp"          // ADR 0001 deterministic identities (BIP39 + hardened BIP32)
#include "loam_vault.hpp"       // encrypted root (scrypt + AES-128-CTR)
#include <cstdio>

using DB = loam::DeliveryBearer<LogosMap>;

LoamCoreImpl::~LoamCoreImpl() {
    if (m_metricsTimer) { m_metricsTimer->stop(); m_metricsTimer->deleteLater(); m_metricsTimer = nullptr; }
    delete m_idStore; m_idStore = nullptr;
}

void LoamCoreImpl::setStatus(const std::string& s) { m_status = s; statusChanged(s); }

void LoamCoreImpl::onContextReady() {
    // Receive path: MultiBearer dedups, then we emit `received` (b64 for IPC safety).
    m_bearers.onReceived = [this](const std::string& topic, const std::string& sender,
                                  const std::string& sealed, int64_t ts) {
        const std::string b64 = loam::b64::encode(sealed);
        received(topic, sender, b64, ts);          // the QRO event (for GUI/app cores)
        if (topic == kSponsorTopic) {
            std::lock_guard<std::recursive_mutex> lk(m_mtx);
            if (m_sponsorServe) sponsorOnFrame(sealed);
        }
        // ALSO tee into a drainable ring, so a headless collector can pull frames via
        // recentReceived() even where the event stream isn't observable (loam-telemetry).
        std::lock_guard<std::recursive_mutex> lk(m_mtx);
        LogosMap e; e["topic"] = topic; e["sender"] = sender; e["payloadB64"] = b64; e["ts"] = ts;
        m_rxLog.push_back(e.dump());
        while (m_rxLog.size() > 256) m_rxLog.pop_front();
    };
    // Peer-count poll on this module's thread (getNodeInfo is async; never blocks).
    m_metricsTimer = new QTimer();
    QObject::connect(m_metricsTimer, &QTimer::timeout, m_metricsTimer, [this] { refreshMetrics(); });
    m_metricsTimer->start(3000);
    setStatus("Ready");
}

// Build the delivery bearer once, from the (optional) cfg overrides + senderId/mode.
void LoamCoreImpl::ensureBearers(const std::string& cfgJson) {
    if (m_built) return;
    // Which bearers. The app's cfg decides (loam-only keys, stripped before createNode):
    //   useDelivery (default true): the Logos Delivery (Waku) node. false = no node on this machine
    //     at all (delivery_module may be installed and loaded, but nothing is created).
    //   useMesh (default false): shrooms_mesh — frames between your own devices over the Shrooms
    //     mesh. With useDelivery:false it is the only bearer.
    //   useLan (default false): lan_mesh — frames between your own devices over the local network
    //     (UDP multicast discovery + TCP). With useDelivery:false it can be the only bearer.
    //   (useBle is gone: the ble_mesh bearer was dropped in 0.7.5, it never worked on desktop.)
    bool useDelivery = true, useMesh = false, useLan = false;
    {
        const LogosMap f = cfgJson.empty() ? LogosMap::object() : LogosMap::parse(cfgJson, nullptr, false);
        auto flag = [&f](const char* k, bool d) { return (f.is_object() && f.contains(k) && f[k].is_boolean()) ? f[k].get<bool>() : d; };
        useDelivery = flag("useDelivery", true);
        useMesh = flag("useMesh", false);
        useLan = flag("useLan", false);
    }
    if (useDelivery) {
        DB::Ops ops;
        // createNode picks the node config at the moment the node is made (see m_rlnCfg below): RLN on
        // when rln_module already holds an active membership in the logos.test relay registry, RLN off
        // otherwise. A v0.4 node can't be made again with another config, so a membership that arrives
        // later takes effect at the next Basecamp start (metrics' "rln" says so).
        ops.createNode = [this](const std::string& cfg, DB::Cb cb) {
            // Through the raw client with a long timeout, not the generated createNodeAsync: that waits the
            // protocol default, and making a node with RLN on (the plugin loads the membership and the tree)
            // takes longer, so the reply came back null while delivery_module went on making the node.
            auto create = [this, cb](const std::string& c) {
                if (!m_rawDelivery) m_rawDelivery = std::make_unique<logos::LpClient>("delivery_module", "loam_core");
                m_rawDelivery->invokeAsync("createNode", nlohmann::json::array({c}),
                    [cb](nlohmann::json j) {
                        if (!j.is_object()) { cb(false, "delivery_module didn't answer createNode within 3 minutes"); return; }
                        cb(j.value("success", false), j.contains("error") && j["error"].is_string() ? j["error"].get<std::string>() : std::string());
                    }, kCreateNodeTimeoutMs);
            };
            if (m_rlnCfg.empty()) { create(cfg); return; }
            if (!m_rlnClient) m_rlnClient = std::make_unique<logos::LpClient>("rln_module", "loam_core");
            const std::string rlnCfg = m_rlnCfg;
            m_rlnClient->invokeAsync("get_memberships", nlohmann::json::array({kLogosTestRegistry}),
                [this, create, cfg, rlnCfg](nlohmann::json r) {
                    const bool active = hasActiveMembership(r);
                    {
                        std::lock_guard<std::recursive_mutex> lk(m_mtx);
                        m_rlnMode = active ? "on" : "off: no active RLN membership yet (sending without proofs; the network does not require them yet)";
                    }
                    std::fprintf(stderr, "loam_core: RLN %s\n", active ? "on (active membership)" : "off (no active membership in the logos.test registry)");
                    {
                        std::lock_guard<std::recursive_mutex> lk(m_mtx);
                        m_rlnNodeOn = active;
                        m_rlnInfo["nodeRln"] = active;
                        m_rlnInfo["membership"] = active ? "active" : "none";
                    }
                    create(active ? rlnCfg : cfg);
                    if (!active) rlnClaim();   // takes effect at the next start (a v0.4 node can't be made again)
                }, 8000);
        };
        ops.start = [this](DB::Cb cb) {
            modules().delivery_module.startAsync([cb](StdLogosResult r) { cb(r.success, r.error); });
        };
        ops.stop = [this](DB::Cb cb) {
            modules().delivery_module.stopAsync([cb](StdLogosResult r) { cb(r.success, r.error); });
        };
        ops.subscribe = [this](const std::string& t, DB::Cb cb) {
            modules().delivery_module.subscribeAsync(t, [cb](StdLogosResult r) { cb(r.success, r.error); });
        };
        ops.channelCreate = [this](const std::string& id, const std::string& ct, const std::string& sender, DB::Cb cb) {
            modules().delivery_module.channelCreateAsync(id, ct, sender, [cb](StdLogosResult r) { cb(r.success, r.error); });
        };
        ops.channelSend = [this](const std::string& id, const LogosMap& p, DB::Cb cb) {
            modules().delivery_module.channelSendAsync(id, p, [cb](StdLogosResult r) { cb(r.success, r.error); });
        };
        ops.sendRaw = [this](const std::string& t, const LogosMap& p, DB::Cb cb) {
            modules().delivery_module.sendAsync(t, p, [cb](StdLogosResult r) { cb(r.success, r.error); });
        };
        // RAW subscribe (see loam_core_impl.h): the generated onMessageReceived/onChannelMessageReceived
        // run logos::jsonToBytes on the payload, which yields EMPTY unless it is a {"_bytes":…} object —
        // but the delivery emits a base64 string (channel) / byte array (raw), so the binding zeroed every
        // payload. We take _a.at(2) untouched (a LogosMap) and let the bearer's toWire peel it. THIS is the
        // real "phone→hub receives nothing" fix — the SDS peel and the subscription timing were downstream.
        if (!m_rawDelivery) m_rawDelivery = std::make_unique<logos::LpClient>("delivery_module", "loam_core");
        auto rawEvent = [this](const char* evt, bool isChannel, DB::RecvCb rcb) {
            auto sub = m_rawDelivery->subscribe(evt, [rcb, isChannel](nlohmann::json a) {
                if (!a.is_array() || a.size() < 4) return;
                // messageReceived:        [messageHash, contentTopic, payload, ts]          (delivery 0.1.x)
                //                         [messageHash, contentTopic, payload, source, ts]  (delivery >= 0.3.0;
                //                          source = "live" | "history")
                // channelMessageReceived: [channelId,   senderId,     payload, ts]
                // The timestamp is the LAST argument in every shape.
                // The bearer uses this as the TOPIC for frames that are not SDS-framed (plain relay, e.g. kym
                // with useChannels:false): the channelId for a channel event, but the CONTENT TOPIC — not the
                // message hash in arg 0 — for messageReceived. (Passing the hash made kym drop every
                // plain-relay frame as "not a topic we hold".)
                const size_t topicArg  = isChannel ? 0 : 1;
                const std::string arg0 = a.at(topicArg).is_string() ? a.at(topicArg).get<std::string>() : std::string();
                const std::string snd  = (isChannel && a.at(1).is_string()) ? a.at(1).get<std::string>() : std::string();
                const int64_t ts       = a.back().is_number() ? (int64_t)a.back().get<double>() : 0;
                rcb(arg0, snd, a.at(2), ts);   // a.at(2): raw payload JSON — bearer's toWire handles all shapes
            });
            if (sub.valid()) m_rawSubs.push_back(std::move(sub));
        };
        // nodeStarted(success, message, ts) — the real outcome of start() on delivery >= 0.3.0.
        ops.onNodeStarted = [this](std::function<void(bool, const std::string&)> cb) {
            auto sub = m_rawDelivery->subscribe("nodeStarted", [cb](nlohmann::json a) {
                if (!a.is_array() || a.empty()) return;
                const bool ok = a.at(0).is_boolean() ? a.at(0).get<bool>() : false;
                const std::string msg = (a.size() > 1 && a.at(1).is_string()) ? a.at(1).get<std::string>() : std::string();
                cb(ok, msg);
            });
            if (sub.valid()) m_rawSubs.push_back(std::move(sub));
        };
        ops.metrics = [this](std::function<void(bool, const std::string&)> cb) {
            modules().delivery_module.getNodeInfoAsync("Metrics", [cb](StdLogosResult r) {
                cb(r.success, r.value.is_string() ? r.value.get<std::string>() : r.value.dump());
            });
        };
        ops.connectionStatus = [this](std::function<void(bool, const std::string&)> cb) {
            modules().delivery_module.getConnectionStatusAsync([cb](StdLogosResult r) {
                cb(r.success, r.value.is_string() ? r.value.get<std::string>() : r.value.dump());
            });
        };
        ops.onMessage        = [this, rawEvent](DB::RecvCb rcb) { rawEvent("messageReceived", false, rcb); };
        ops.onChannelMessage = [this, rawEvent](DB::RecvCb rcb) { rawEvent("channelMessageReceived", true, rcb); };

        DB::Config cfg;
        cfg.useChannels = true;
        cfg.senderId = m_senderId;
        // Plain relay for every topic unless an app asked for SDS channels (2026-11-03). SDS added a ~19 KB
        // bloom filter to every message, and every app on Loam repairs gaps with its own catch-up
        // (loam-sync RBSR) or needs none (Backpack: the newest signed note wins).
        cfg.channelFor = [this](const std::string& topic) {
            std::lock_guard<std::recursive_mutex> lk(m_mtx);
            for (const auto& p : m_channelPrefixes) if (topic.compare(0, p.size(), p) == 0) return true;
            return false;
        };
        // Same derivation as the phone (loam-transport real-node.ts senderFor), keyed by a random
        // per-install secret, never by what apps pass to setSenderId (Scala/Kith pass their signing identity).
        {
            const std::string secret = senderSecret();
            cfg.senderFor = [secret](const std::string& topic) {
                const std::string in = "loam-sds-sender-v1|" + secret + "|" + topic;
                unsigned char h[32]; SHA256(reinterpret_cast<const unsigned char*>(in.data()), in.size(), h);
                static const char* hx = "0123456789abcdef"; std::string out;
                for (int i = 0; i < 12; ++i) { out.push_back(hx[h[i] >> 4]); out.push_back(hx[h[i] & 15]); }
                return out;
            };
        }
        // Parse the app's cfg. loam-only keys are pulled OUT; everything else is the delivery node
        // config, completed by loam::delivery::nodeConfig (include/loam/delivery_transport.hpp, shared
        // with apps that talk to delivery_module directly): layered shape flattened, mode, random ports,
        // and logos.test WITH RLN unless rln:false. 0.8.0 (delivery_module 0.4, the v0.4 testnet): the
        // network runs RLN, sends need a membership, and rln_module gets one from the network's
        // allocators by itself. rln:false is for a private/test network only.
        LogosMap j = cfgJson.empty() ? LogosMap::object() : LogosMap::parse(cfgJson, nullptr, false);
        if (!j.is_object()) j = LogosMap::object();
        // useChannels: SDS Reliable Channels allowed for topics an app asked for (see channelFor).
        if (j.contains("useChannels") && j["useChannels"].is_boolean()) cfg.useChannels = j["useChannels"].get<bool>();
        // useBle is ignored since 0.7.5 (no ble_mesh bearer); it is still stripped so old configs stay valid.
        // RLN: "rln": false = always off (a private network); otherwise ON only when rln_module already
        // has an active membership (picked in ops.createNode), so a node without one still connects and
        // sends while the network doesn't enforce proofs. Mix is off unless the app asks for it: the
        // logos.test preset turns it on and its RLN plugin needs the LEZ chain to START the node at all,
        // and sends don't use Mix at the default anonymityLevel.
        const bool rlnOff = j.contains("rln") && j["rln"].is_boolean() && !j["rln"].get<bool>();
        for (const char* k : {"hubMode", "useChannels", "useBle", "rln", "useDelivery", "useMesh", "useLan"}) j.erase(k);  // not node keys
        cfg.rln = false;
        cfg.nodeConfigJson = loam::delivery::nodeConfig<LogosMap>(j, false, m_mode).dump();
        m_rlnCfg.clear();
        m_rlnMode = rlnOff ? "off (rln:false)" : "checking";
        const bool logosTest = !j.contains("preset") || (j["preset"].is_string() && j["preset"].get<std::string>() == "logos.test");
        if (!rlnOff && logosTest) {
            LogosMap r = j;
            if (!r.contains("mix")) r["mix"] = false;
            m_rlnCfg = loam::delivery::nodeConfig<LogosMap>(r, true, m_mode).dump();
        } else if (!rlnOff) {
            m_rlnMode = "set by the app's preset";
            cfg.nodeConfigJson = loam::delivery::nodeConfig<LogosMap>(j, true, m_mode).dump();
        }
        // loam_core polls metrics itself (refreshMetrics, with stall detection) and reports peers.
        cfg.pollMetrics = false;
        // Exactly as loam_core <= 0.7.3: every decoded frame goes to `received` (apps filter), and the
        // channel receive handler is always registered.
        cfg.onlyJoinedTopics = false;
        cfg.alwaysListenChannels = true;

        auto db = std::make_unique<DB>(ops, cfg);
        // Turn the bearer's readiness into a statusChanged("Connected") event: start() returns
        // early (async node bringup), so apps learn the node is up by subscribing to statusChanged,
        // not from the start() callback.
        db->onReady = [this] { setStatus("Connected"); };
        db->onError = [this](const std::string& msg) { setStatus("Delivery error: " + msg); };
        db->onWarning = [](const std::string&) {};   // logged to stderr by the transport
        m_delivery = db.get();
        m_bearers.add(std::move(db));
    }

    // shrooms_mesh: a mesh module (BleModuleBearer shape), over the Shrooms mesh (TCP 7392 between your
    // own devices). Ready as soon as it starts; with no delivery bearer it is what makes us Connected.
    if (useMesh) {
        loam::BleModuleBearer::Ops mops;
        mops.start = [this] { modules().shrooms_mesh.startAsync([](std::string) {}); };
        mops.flood = [this](const std::string& topic, const std::string& payloadB64) {
          modules().shrooms_mesh.floodAsync(topic, payloadB64, [](std::string) {});
        };
        mops.onFrame = [this](loam::BleModuleBearer::FrameRecvCb cb) {
          modules().shrooms_mesh.onFrameReceived(
            [cb](const std::string& topic, const std::string& sender, const std::string& payloadB64, int64_t ts) {
              cb(topic, sender, payloadB64, ts);
            });
        };
        auto mb = std::make_unique<loam::BleModuleBearer>(mops, "mesh");
        m_mesh = mb.get();
        m_bearers.add(std::move(mb));
    }

    // lan_mesh: the local-network module (BleModuleBearer shape) — UDP multicast discovery plus TCP
    // frames on the same subnet. Ready as soon as it starts; with no delivery bearer it can make us
    // Connected.
    if (useLan) {
        loam::BleModuleBearer::Ops lops;
        lops.start = [this] { modules().lan_mesh.startAsync([](std::string) {}); };
        lops.flood = [this](const std::string& topic, const std::string& payloadB64) {
          modules().lan_mesh.floodAsync(topic, payloadB64, [](std::string) {});
        };
        lops.onFrame = [this](loam::BleModuleBearer::FrameRecvCb cb) {
          modules().lan_mesh.onFrameReceived(
            [cb](const std::string& topic, const std::string& sender, const std::string& payloadB64, int64_t ts) {
              cb(topic, sender, payloadB64, ts);
            });
        };
        auto lb = std::make_unique<loam::BleModuleBearer>(lops, "lan");
        m_lan = lb.get();
        m_bearers.add(std::move(lb));
    }

    m_built = true;
}

std::string LoamCoreImpl::start(std::string cfgJson) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    // Several apps share this node (qaku, kith, scala… each calls start()). A later caller must not
    // reset the shared status to "Connecting..." and re-start already-running bearers: nothing would
    // report ready again, so the status stuck at "Connecting..." for every app and the late app never
    // saw the "Connected" it waits for (scala started after kith/qaku synced nothing until a restart).
    // Re-announce the current state instead, so the late caller gets its signal.
    if (m_started) {
        if (m_stalled) statusChanged(m_status);
        else if ((m_delivery && m_delivery->ready()) || meshOnlyReady()) setStatus("Connected");
        else statusChanged(m_status);
        return "";
    }
    ensureBearers(cfgJson);
    m_started = true;
    setStatus("Connecting...");
    m_bearers.startAll();
    // Mesh-only (useDelivery:false): nothing will report a node coming up, so a mesh/LAN bearer
    // having started is "Connected" — apps wait for that before they join and send.
    if (meshOnlyReady()) setStatus("Connected");
    return "";
}

std::string LoamCoreImpl::stop() {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    m_started = false;
    setStatus("Stopped");
    return "";   // delivery node teardown is a Phase-2 concern; bearers idle when unused
}

std::string LoamCoreImpl::setSenderId(std::string id) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (!id.empty()) m_senderId = id;
    return "";   // call before start(); the senderId is baked into the reliable channel
}

std::string LoamCoreImpl::setTopicMode(std::string prefix, std::string mode) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (prefix.empty()) return "empty prefix";
    if (mode == "relay") m_channelPrefixes.erase(prefix);
    else if (mode == "channels") m_channelPrefixes.insert(prefix);
    else return "mode must be relay or channels";
    return "";
}

std::string LoamCoreImpl::join(std::string topic) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (topic.empty()) return "empty topic";
    ensureBearers("");
    m_bearers.joinAll(topic);
    return "";
}

std::string LoamCoreImpl::sendSealed(std::string topic, std::string sealedB64) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (topic.empty()) return "empty topic";
    m_bearers.sendSealed(topic, loam::b64::decode(sealedB64));
    return "";
}

std::string LoamCoreImpl::setBearerEnabled(std::string name, std::string on) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    auto* b = m_bearers.byName(name);
    if (!b) return "unknown bearer: " + name;
    b->setEnabled(on == "1" || on == "true");
    if (m_built) metricsChanged(m_bearers.metricsJson());
    return "";
}

std::string LoamCoreImpl::setBearerPriority(std::string orderCsv) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    std::vector<std::string> order; std::string cur; std::istringstream ss(orderCsv);
    while (std::getline(ss, cur, ',')) {
        size_t a = cur.find_first_not_of(" \t"), z = cur.find_last_not_of(" \t");
        if (a != std::string::npos) order.push_back(cur.substr(a, z - a + 1));
    }
    m_bearers.setPriorityOrder(order);
    if (m_built) metricsChanged(m_bearers.metricsJson());
    return "";
}

std::string LoamCoreImpl::forceMesh(std::string on) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    m_forceMesh = (on == "1" || on == "true");
    return "";   // no-op (there is no Bluetooth bearer on desktop); stored for a future mesh bearer
}

std::string LoamCoreImpl::setNodeMode(std::string mode) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    m_mode = (mode == "Edge") ? "Edge" : "Core";
    return m_built ? "applied on next start" : "";
}

// rln_module.get_memberships' reply ({"memberships":[{state…}]}, maybe wrapped or as a string): any active one?
bool LoamCoreImpl::hasActiveMembership(const nlohmann::json& reply) {
    nlohmann::json r = reply;
    for (int i = 0; i < 3 && r.is_string(); i++) r = nlohmann::json::parse(r.get<std::string>(), nullptr, false);
    if (r.is_object() && !r.contains("memberships") && r.contains("value")) return hasActiveMembership(r["value"]);
    if (!r.is_object() || !r.contains("memberships") || !r["memberships"].is_array()) return false;
    for (const auto& m : r["memberships"])
        if (m.is_object() && m.contains("state") && m["state"].is_string() && m["state"].get<std::string>() == "active") return true;
    return false;
}

// ── RLN membership (loam-transport ADR 0024) ────────────────────────────────
// Loam owns the device's membership: it claims one from the network's allocator when there is none
// and reports state + this epoch's quota in metrics' "rlnInfo". Apps never touch RLN.
nlohmann::json LoamCoreImpl::rlnUnwrap(const nlohmann::json& reply) {
    nlohmann::json r = reply;
    for (int i = 0; i < 3; i++) {
        if (r.is_string()) { r = nlohmann::json::parse(r.get<std::string>(), nullptr, false); continue; }
        if (r.is_object() && r.contains("value") && r.size() <= 3 && !r.contains("state") && !r.contains("remaining")) { r = r["value"]; continue; }
        break;
    }
    return r.is_discarded() ? nlohmann::json() : r;
}

void LoamCoreImpl::rlnNoteState(const nlohmann::json& reply) {
    // {"state":…, "rate_limit"?, "provisioning"?:{"step","detail"}, "failed_reason"?, "retryable"?}
    const nlohmann::json r = rlnUnwrap(reply);
    if (!r.is_object()) return;
    auto str = [&r](const char* k) { return r.contains(k) && r[k].is_string() ? r[k].get<std::string>() : std::string(); };
    std::string state = str("state");
    if (state.empty()) return;
    if (state == "unknown" && r.contains("provisioning")) state = "claiming";
    m_rlnInfo["membership"] = state;
    if (r.contains("rate_limit")) {
        const auto& rl = r["rate_limit"];
        m_rlnInfo["rateLimit"] = rl.is_number() ? rl.get<long long>() : (rl.is_string() ? std::atoll(rl.get<std::string>().c_str()) : 0LL);
    }
    m_rlnInfo.erase("step"); m_rlnInfo.erase("detail");
    if (r.contains("provisioning") && r["provisioning"].is_object()) {
        const auto& p = r["provisioning"];
        if (p.contains("step") && p["step"].is_string()) m_rlnInfo["step"] = p["step"];
        if (p.contains("detail") && p["detail"].is_string()) m_rlnInfo["detail"] = p["detail"];
    }
    if (state == "failed" || state == "erased") m_rlnInfo["detail"] = str("failed_reason");
    // A membership that became active after the node was made applies at the next start.
    m_rlnInfo["appliesAtNextStart"] = (state == "active" || state == "grace_period") && !m_rlnNodeOn;
}

void LoamCoreImpl::rlnClaim() {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (m_rlnCfg.empty()) return;
    if (!m_rlnClient) m_rlnClient = std::make_unique<logos::LpClient>("rln_module", "loam_core");
    m_rlnLastClaimMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    m_rlnInfo["membership"] = "claiming";
    std::fprintf(stderr, "loam_core: RLN: no membership, claiming one from the network's allocator\n");
    // Options: a JSON array (rate_limit only; default 100). The allocator is asked first; a pass
    // already running is reported, never duplicated.
    m_rlnClient->invokeAsync("ensure_membership", nlohmann::json::array({kLogosTestRegistry, "[]"}),
        [this](nlohmann::json r) {
            std::lock_guard<std::recursive_mutex> lk(m_mtx);
            if (r.is_null()) { m_rlnInfo["membership"] = "unavailable"; m_rlnInfo["detail"] = "rln_module didn't answer (is it installed?)"; return; }
            rlnNoteState(r);
        }, 15000);
}

void LoamCoreImpl::rlnPoll(long long nowMs) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (m_rlnCfg.empty() || m_rlnPollInFlight) return;
    if (!m_rlnInfo.contains("membership")) return;           // createNode hasn't asked yet
    // The membership state changes rarely: every 30 s. The quota is a local read in rln_module and is what
    // the card's bar shows, so while a membership is live it's read on every metrics tick (3 s).
    if (nowMs >= m_rlnNextPollMs) {
        m_rlnNextPollMs = nowMs + 30000;
    } else {
        const std::string st = m_rlnInfo.value("membership", std::string());
        if (st == "active" || st == "grace_period") rlnQuota();
        return;
    }
    if (!m_rlnClient) m_rlnClient = std::make_unique<logos::LpClient>("rln_module", "loam_core");
    m_rlnPollInFlight = true;
    m_rlnClient->invokeAsync("get_membership_state", nlohmann::json::array({kLogosTestRegistry, kDeliveryRlnId}),
        [this, nowMs](nlohmann::json r) {
            std::lock_guard<std::recursive_mutex> lk(m_mtx);
            m_rlnPollInFlight = false;
            if (r.is_null()) return;
            rlnNoteState(r);
            const std::string st = m_rlnInfo.value("membership", std::string());
            // Nothing live and no pass running: claim again, at most once an hour.
            if ((st == "none" || st == "unknown" || st == "failed" || st == "expired" || st == "erased")
                && nowMs - m_rlnLastClaimMs > 3600000) { rlnClaim(); return; }
            if (st != "active" && st != "grace_period") { m_rlnInfo.erase("epoch"); return; }
            rlnQuota();
        }, 8000);
}

void LoamCoreImpl::rlnQuota() {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (m_rlnQuotaInFlight) return;
    if (!m_rlnClient) m_rlnClient = std::make_unique<logos::LpClient>("rln_module", "loam_core");
    m_rlnQuotaInFlight = true;
    {
            const long long unixS = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            m_rlnClient->invokeAsync("get_epoch_quota",
                nlohmann::json::array({kLogosTestRegistry, kDeliveryRlnId, std::to_string(unixS)}),
                [this, unixS](nlohmann::json q) {
                    std::lock_guard<std::recursive_mutex> lk(m_mtx);
                    m_rlnQuotaInFlight = false;
                    q = rlnUnwrap(q);
                    if (!q.is_object() || !q.contains("remaining")) return;
                    auto num = [&q](const char* k) -> long long {
                        if (!q.contains(k)) return 0; const auto& v = q[k];
                        return v.is_number() ? v.get<long long>() : (v.is_string() ? std::atoll(v.get<std::string>().c_str()) : 0LL);
                    };
                    const long long limit = num("rate_limit"), remaining = num("remaining");
                    m_rlnInfo["epoch"] = {{"index", num("epoch_index")}, {"limit", limit}, {"remaining", remaining},
                                          {"used", limit > remaining ? limit - remaining : 0},
                                          {"endsInSec", 600 - (unixS % 600)},
                                          {"endsAtUnix", unixS - (unixS % 600) + 600}};   // the view counts down to it every second
                }, 8000);
    }
}

std::string LoamCoreImpl::metricsJson() {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (!m_built) return "{\"bearers\":[],\"peers\":-1,\"connected\":false}";
    LogosMap m = LogosMap::parse(m_bearers.metricsJson(), nullptr, false);
    if (!m.is_object()) return m_bearers.metricsJson();
    m["rln"] = m_rlnMode;
    if (!m_rlnCfg.empty()) {
        m["rlnInfo"] = m_rlnInfo;
        m["rlnInfo"]["nodeUp"] = (bool)(m_delivery && m_delivery->ready());   // proofs only go out on a running node
    }
    return m.dump();
}

// Drain the receive ring: returns [{topic,sender,payloadB64,ts}, …] and clears it. A headless
// collector polls this (a plain `call`, unlike the `received` event) — e.g. loam-telemetry capture.
std::string LoamCoreImpl::recentReceived() {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    LogosMap arr = LogosMap::array();
    for (const auto& s : m_rxLog) { try { arr.push_back(LogosMap::parse(s)); } catch (...) {} }
    m_rxLog.clear();
    return arr.dump();
}

// ---- RLN sponsor (loam-transport ADR 0025) ----------------------------------------------------------
// A phone has no rln_module and no libp2p of its own to reach the network's membership allocator, so a
// desktop or hub asks for it: membership_allocation_client_module.request with the PHONE's commitment.
// The allocator registers it and pays; the phone then reads its leaf, Merkle path and the valid roots
// from the chain itself, and proves on the device. The secret never leaves the phone.

namespace {
// The logos.test fleet's DHT (kad, port 30304): the allocators advertise there.
const char* const kFleetKad[] = {
    "/dns4/node-01.do-ams3.logos.test.status.im/tcp/30304/p2p/16Uiu2HAmPRGrrnz7MuSedbQhyPcSq3WhcEU8UoEL4i3F2P1n2zah",
    "/dns4/node-02.do-ams3.logos.test.status.im/tcp/30304/p2p/16Uiu2HAkx5NJcdztNbY9PXzkebJczz5hPLMzKxwEPUFT6Qzzxsxt",
    "/dns4/node-01.gc-us-central1-a.logos.test.status.im/tcp/30304/p2p/16Uiu2HAmPWyVUVYcMQkfUfUvUf1p41k1juvennoTBdRbYnoRUuPS",
    "/dns4/node-02.gc-us-central1-a.logos.test.status.im/tcp/30304/p2p/16Uiu2HAmNc1nzAbk5kDRXXUMYNDsJmrHampys3c85VxeCCGn7wLL",
    "/dns4/node-01.ac-cn-hongkong-c.logos.test.status.im/tcp/30304/p2p/16Uiu2HAmUPTW6pFsYi77gtaVEcSgnt9YGbFnWveGVoek2F1dXRe1",
    "/dns4/node-02.ac-cn-hongkong-c.logos.test.status.im/tcp/30304/p2p/16Uiu2HAm7fSsQ1Vhp9zyoGgJtiU4HfD8ciLtKiUV7C8W6asHucwq",
};
long long sponsorNowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}
// 32 bytes of lowercase hex, not all zero (the allocator refuses zero; it's not a commitment).
bool isCommitmentHex(const std::string& h) {
    if (h.size() != 64) return false;
    bool nonzero = false;
    for (char c : h) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        if (c != '0') nonzero = true;
    }
    return nonzero;
}
}  // namespace

std::string LoamCoreImpl::rlnSponsor(std::string commitmentHex) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    return sponsorStart(commitmentHex, false);
}

std::string LoamCoreImpl::sponsorStart(const std::string& commitmentIn, bool served) {
    std::string c = commitmentIn;
    for (auto& ch : c) ch = (char)std::tolower((unsigned char)ch);
    if (!isCommitmentHex(c)) return nlohmann::json({{"error", "commitment: expected 32 bytes of hex, not zero"}}).dump();
    const long long now = sponsorNowMs();
    if (m_sponsor.contains(c)) {
        const auto& e = m_sponsor[c];
        const std::string st = e.value("state", std::string());
        // one request at a time per commitment; a grant is final; a failure may be asked again after 10 min
        if (st == "pending" || st == "granted" || (st == "failed" && now - e.value("doneMs", 0LL) < 600000)) {
            if (served) sponsorAnnounce(c);
            return e.dump();
        }
    }
    if (served) {
        // A served hub is open to anyone on the topic; the allocator is the network's, so keep our share small.
        while (!m_sponsorTimes.empty() && now - m_sponsorTimes.front() > 3600000) m_sponsorTimes.pop_front();
        if (m_sponsorTimes.size() >= 20) {
            m_sponsor[c] = {{"state", "failed"}, {"kind", "busy"}, {"error", "this hub sponsored 20 memberships in the last hour; ask again later"},
                            {"startedMs", now}, {"doneMs", now}};
            sponsorAnnounce(c);
            return m_sponsor[c].dump();
        }
        m_sponsorTimes.push_back(now);
    }
    if (!m_allocClient) m_allocClient = std::make_unique<logos::LpClient>("membership_allocation_client_module", "loam_core");
    m_sponsor[c] = {{"state", "pending"}, {"startedMs", now}, {"served", served}};
    // auth "peer-any": what the network's allocators serve (rln_module asks the same way). It grants ONE
    // membership per asking libp2p peer id and registry: the client module's key (allocation_node.key).
    nlohmann::json args = {{"config", kRegistryConfig}, {"identityCommitment", c}, {"rate", 100},
                           {"authType", "peer-any"}, {"bootstrapPeers", nlohmann::json::array()}};
    for (const char* p : kFleetKad) args["bootstrapPeers"].push_back(p);
    std::fprintf(stderr, "loam_core: RLN sponsor: asking the allocator for %.16s…%s\n", c.c_str(), served ? " (served)" : "");
    // The client looks allocators up on the DHT and waits for the registration: minutes, not the IPC default.
    m_allocClient->invokeAsync("request", nlohmann::json::array({args.dump()}),
        [this, c](nlohmann::json r) {
            std::lock_guard<std::recursive_mutex> lk(m_mtx);
            auto& e = m_sponsor[c];
            e["doneMs"] = sponsorNowMs();
            const nlohmann::json v = rlnUnwrap(r);
            if (r.is_null()) {
                e["state"] = "failed"; e["kind"] = "unavailable";
                e["error"] = "membership_allocation_client_module didn't answer (installed? loaded?)";
            } else if (v.is_object() && v.contains("leaf_index")) {
                e["state"] = "granted"; e["leafIndex"] = v["leaf_index"];
                if (v.contains("tx_hash")) e["tx"] = v["tx_hash"];
                if (v.contains("allocatorPeerId")) e["allocator"] = v["allocatorPeerId"];
            } else {
                e["state"] = "failed";
                if (v.is_object()) {
                    e["kind"] = v.value("kind", std::string("failed"));
                    e["error"] = v.contains("error") && v["error"].is_string() ? v["error"].get<std::string>() : v.dump().substr(0, 300);
                    if (v.contains("reason")) e["reason"] = v["reason"];
                    if (v.contains("discovery")) e["discovery"] = v["discovery"];
                    if (v.value("unconfirmed", false)) e["state"] = "unconfirmed";
                } else {
                    e["kind"] = "failed"; e["error"] = r.dump().substr(0, 300);
                }
            }
            std::fprintf(stderr, "loam_core: RLN sponsor %.16s…: %s\n", c.c_str(), e.dump().c_str());
            if (e.value("served", false)) sponsorAnnounce(c);
        }, 240000);
    if (served) sponsorAnnounce(c);
    return m_sponsor[c].dump();
}

std::string LoamCoreImpl::rlnSponsorStatus() {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    nlohmann::json out = m_sponsor;
    out["_serving"] = m_sponsorServe;
    return out.dump();
}

std::string LoamCoreImpl::rlnSponsorServe(std::string on) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    m_sponsorServe = on == "1" || on == "true";
    if (m_sponsorServe) { ensureBearers(""); m_bearers.joinAll(kSponsorTopic); }
    std::fprintf(stderr, "loam_core: RLN sponsor: %s %s\n", m_sponsorServe ? "serving" : "not serving", kSponsorTopic);
    return "";
}

// A phone asks: {"v":1,"op":"sponsor","commitment":"<64 hex>"}. Plain JSON; it holds nothing secret.
void LoamCoreImpl::sponsorOnFrame(const std::string& payload) {
    const auto j = nlohmann::json::parse(payload, nullptr, false);
    if (!j.is_object() || j.value("op", std::string()) != "sponsor") return;   // our own answers come back too
    if (!j.contains("commitment") || !j["commitment"].is_string()) return;
    sponsorStart(j["commitment"].get<std::string>(), true);
}

// The answer on the topic: {"v":1,"op":"sponsored","commitment",state,leafIndex?,kind?,error?}. The phone
// trusts the chain, not this; the answer is for showing progress and errors.
void LoamCoreImpl::sponsorAnnounce(const std::string& c) {
    if (!m_sponsorServe || !m_sponsor.contains(c)) return;
    const auto& e = m_sponsor[c];
    nlohmann::json a = {{"v", 1}, {"op", "sponsored"}, {"commitment", c}, {"state", e.value("state", std::string())}};
    for (const char* k : {"leafIndex", "kind", "error", "reason"}) if (e.contains(k)) a[k] = e[k];
    m_bearers.sendSealed(kSponsorTopic, a.dump());
}

// Transport stall: the delivery node stopped answering (its FFI wedged with "request queue full", or the
// host hung) while everything above it still said "Connected" — a hub ran 11 days like that. After 30 s
// without a successful metrics answer, say so on statusChanged; back to "Connected" on the next answer.
// No restart from here: a wedged FFI doesn't take the stop/start calls either, and after a mere hang the
// queued stop→start left delivery 0.3.0 peerless for good (tested). Restarting is for a watchdog outside.
void LoamCoreImpl::noteMetricsFailure(const std::string& err, long long now) {
    ++m_metricsFailStreak;
    m_lastMetricsErr = err;
    checkStall(now);
}
void LoamCoreImpl::checkStall(long long now) {
    if (now - m_lastMetricsOkMs < 30000) return;
    if (!m_stalled) {
        m_stalled = true;
        fprintf(stderr, "loam: transport stalled — no answer from delivery for %llds (%d failed): %s\n",
                (now - m_lastMetricsOkMs) / 1000, m_metricsFailStreak,
                m_lastMetricsErr.empty() ? "no answer" : m_lastMetricsErr.c_str());
        fflush(stderr);
        setStatus("Transport stalled: " + (m_lastMetricsErr.empty() ? std::string("delivery isn't answering") : m_lastMetricsErr));
    }
}
void LoamCoreImpl::noteMetricsOk(long long now) {
    m_lastMetricsOkMs = now;
    m_metricsFailStreak = 0;
    if (m_stalled) {
        m_stalled = false;
        fprintf(stderr, "loam: transport answering again\n"); fflush(stderr);
        setStatus("Connected");
    }
}

std::string LoamCoreImpl::status() {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    return m_status;
}

// No delivery bearer, but a mesh/LAN bearer is up — used as "Connected" in start().
bool LoamCoreImpl::meshOnlyReady() const {
    return !m_delivery && ((m_mesh && m_mesh->ready()) || (m_lan && m_lan->ready()));
}

void LoamCoreImpl::refreshMetrics() {
    if (m_built && m_mesh && m_mesh->ready())
        modules().shrooms_mesh.reachablePeersAsync([this](std::string n) {
            std::lock_guard<std::recursive_mutex> lk(m_mtx);
            char* end = nullptr; const long v = std::strtol(n.c_str(), &end, 10);
            if (m_mesh && end && end != n.c_str()) m_mesh->setPeers(v);
        });
    if (m_built && m_lan && m_lan->ready())
        modules().lan_mesh.reachablePeersAsync([this](std::string n) {
            std::lock_guard<std::recursive_mutex> lk(m_mtx);
            char* end = nullptr; const long v = std::strtol(n.c_str(), &end, 10);
            if (m_lan && end && end != n.c_str()) m_lan->setPeers(v);
            // No peers may mean lan_mesh was reloaded and sits stopped (the bearer
            // only start()s it once). start() is a no-op on a running module.
            if (m_lan && v <= 0) modules().lan_mesh.startAsync([](std::string) {});
        });
    if (!m_built || !m_delivery) return;
    const long long now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    static_cast<DB*>(m_delivery)->tick(now);   // adopting a node another module created: probe it, start it if nobody does
    rlnPoll(now);
    if (!m_delivery->ready()) return;
    if (m_lastMetricsOkMs == 0) m_lastMetricsOkMs = now;
    // One metrics call at a time: a wedged delivery node ("request queue full") would otherwise get a
    // new call every 3 s on top of the unanswered ones. A call unanswered for 20 s counts as a failure.
    if (m_metricsInFlight) {
        if (now - m_metricsSentMs < 20000) { checkStall(now); return; }
        m_metricsInFlight = false;
        noteMetricsFailure("delivery didn't answer for 20 s", now);
    }
    m_metricsInFlight = true; m_metricsSentMs = now;
    const unsigned gen = ++m_metricsGen;
    modules().delivery_module.getNodeInfoAsync("Metrics", [this, gen](StdLogosResult r) {
        std::lock_guard<std::recursive_mutex> lk(m_mtx);
        if (gen != m_metricsGen) return;           // a late answer to a call already counted as failed
        m_metricsInFlight = false;
        const long long t = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        if (!r.success) { noteMetricsFailure(r.error.empty() ? std::string("getNodeInfo failed") : r.error, t); return; }
        noteMetricsOk(t);
        const std::string metrics = r.value.is_string() ? r.value.get<std::string>() : r.value.dump();
        long peers = -1;
        std::istringstream ms(metrics); std::string ln;
        while (std::getline(ms, ln)) {
            if (!ln.empty() && ln.back() == '\r') ln.pop_back();
            if (ln.rfind("libp2p_peers ", 0) == 0) {
                auto sp = ln.rfind(' ');
                if (sp != std::string::npos) try { peers = (long)std::stod(ln.substr(sp + 1)); } catch (...) {}
            }
        }
        if (peers >= 0) m_bearers.overallPeers = peers;
        // Peerless watchdog (in the transport): peer exchange can't bootstrap from 0, so a node that had
        // peers and sits at 0 for ~30 s is stopped and started to re-dial the entry nodes (45 s cooldown).
        if (m_delivery) static_cast<DB*>(m_delivery)->notePeers(peers, t);
        metricsChanged(m_bearers.metricsJson());
    });
}

// ── identity service (loam ADR 0004) ─────────────────────────────────────────
// Apps sign through loam; keys never leave. All JSON in/out (universal authoring). The identity UI
// lives in each app's view and drives these over module IPC.
loamid::IdentityStore* LoamCoreImpl::idStore() {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (!m_idStore) { m_idStore = new loamid::IdentityStore(); m_idStore->load(); }
    return m_idStore;
}
std::string LoamCoreImpl::listIdentities() { std::lock_guard<std::recursive_mutex> lk(m_mtx); return idStore()->listIdentities().dump(); }
std::string LoamCoreImpl::addSoftIdentity(std::string label) { std::lock_guard<std::recursive_mutex> lk(m_mtx); return idStore()->addSoftIdentity(label).dump(); }
std::string LoamCoreImpl::renameSoftIdentity(std::string id, std::string label) { std::lock_guard<std::recursive_mutex> lk(m_mtx); idStore()->renameSoftIdentity(id, label); return "{\"ok\":true}"; }
std::string LoamCoreImpl::removeSoftIdentity(std::string id) { std::lock_guard<std::recursive_mutex> lk(m_mtx); idStore()->removeSoftIdentity(id); return "{\"ok\":true}"; }
std::string LoamCoreImpl::getDefaultIdentityId() { std::lock_guard<std::recursive_mutex> lk(m_mtx); return nlohmann::json(idStore()->getDefaultIdentityId()).dump(); }
std::string LoamCoreImpl::setDefaultIdentityId(std::string id) { std::lock_guard<std::recursive_mutex> lk(m_mtx); idStore()->setDefaultIdentityId(id); return "{\"ok\":true}"; }
std::string LoamCoreImpl::bindingFor(std::string containerId) { std::lock_guard<std::recursive_mutex> lk(m_mtx); std::string b = idStore()->bindingFor(containerId); return b.empty() ? std::string("null") : nlohmann::json(b).dump(); }
std::string LoamCoreImpl::bindContainer(std::string containerId, std::string identityId) { std::lock_guard<std::recursive_mutex> lk(m_mtx); idStore()->bindContainer(containerId, identityId); return "{\"ok\":true}"; }
std::string LoamCoreImpl::identityForContainer(std::string containerId) { std::lock_guard<std::recursive_mutex> lk(m_mtx); return idStore()->identityForContainer(containerId).dump(); }
std::string LoamCoreImpl::signDigest(std::string containerId, std::string digestHex) { std::lock_guard<std::recursive_mutex> lk(m_mtx); return idStore()->signDigest(containerId, digestHex).dump(); }
std::string LoamCoreImpl::removeKeycardIdentity(std::string id) { std::lock_guard<std::recursive_mutex> lk(m_mtx); idStore()->removeKeycardIdentity(id); return "{\"ok\":true}"; }

// ── HD identities (loam-keycard ADR 0001) ─────────────────────────────────────
// One root (a BIP39 phrase) → hardened per-(app, space) keys + one shared main identity. The phrase
// is stored ONLY encrypted (loam_vault.hpp); the derived seed lives in memory while unlocked. The
// vault also records the main identity's public key so a locked loam can still say who "main" is.
namespace {
nlohmann::json hdErr(const std::string& e) { return nlohmann::json{{"error", e}}; }
nlohmann::json readJsonFile(const std::string& path) {
    std::ifstream f(path); if (!f) return nullptr;
    std::stringstream ss; ss << f.rdbuf();
    try { return nlohmann::json::parse(ss.str()); } catch (...) { return nullptr; }
}
bool writeJsonFile(const std::string& path, const nlohmann::json& j) {
    const std::string tmp = path + ".tmp";
    { std::ofstream f(tmp, std::ios::trunc); if (!f) return false; f << j.dump(2); if (!f) return false; }
    return std::rename(tmp.c_str(), path.c_str()) == 0;
}
}
// Random per-install secret for the per-topic SDS sender ids (created on first use, kept in the data dir).
std::string LoamCoreImpl::senderSecret() const {
    const char* env = std::getenv("LOAM_CORE_DATA");
    std::string d = env ? env : (std::string(std::getenv("HOME") ? std::getenv("HOME") : "/tmp") + "/.loam-core");
    QDir().mkpath(QString::fromStdString(d));
    const std::string path = d + "/sender-secret";
    { std::ifstream f(path); std::string v; if (f && std::getline(f, v) && v.size() >= 32) return v; }
    unsigned char b[32];
    if (RAND_bytes(b, sizeof b) != 1) return m_senderId;
    static const char* hx = "0123456789abcdef"; std::string v;
    for (unsigned char c : b) { v.push_back(hx[c >> 4]); v.push_back(hx[c & 15]); }
    { std::ofstream f(path, std::ios::trunc); f << v << "\n"; }
    QFile::setPermissions(QString::fromStdString(path), QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    return v;
}
std::string LoamCoreImpl::hdVaultPath() const {
    const char* env = std::getenv("LOAM_CORE_DATA");
    std::string d = env ? env : (std::string(std::getenv("HOME") ? std::getenv("HOME") : "/tmp") + "/.loam-core");
    QDir().mkpath(QString::fromStdString(d));
    return d + "/hd-root.json";
}
nlohmann::json LoamCoreImpl::hdStatusJson() {
    nlohmann::json v = readJsonFile(hdVaultPath());
    nlohmann::json st{{"exists", !v.is_null()}, {"unlocked", !m_hdSeed.empty()}};
    if (!v.is_null() && v.contains("main")) { st["mainAddress"] = v["main"].value("address", ""); st["mainPubHex"] = v["main"].value("pubHex", ""); }
    return st;
}
std::string LoamCoreImpl::hdStatus() { std::lock_guard<std::recursive_mutex> lk(m_mtx); return hdStatusJson().dump(); }

static std::string hdSaveRoot(const std::string& path, const std::string& mnemonic, const std::string& password,
                              std::vector<unsigned char>& seedOut, nlohmann::json& mainOut) {
    if (password.size() < 6) return "password must be at least 6 characters";
    nlohmann::json v = loamhd::sealMnemonic(mnemonic, password);
    if (v.is_null()) return "could not encrypt the root";
    seedOut = loamhd::seedFromMnemonic(mnemonic);
    loamhd::Derived m = loamhd::derive(seedOut, "", "");
    if (!m.ok) { seedOut.clear(); return "derivation failed"; }
    mainOut = {{"address", m.address}, {"pubHex", m.pubHex}};
    v["main"] = mainOut;
    if (!writeJsonFile(path, v)) { seedOut.clear(); return "could not write the root file"; }
    return "";
}
std::string LoamCoreImpl::hdCreate(std::string password) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (!readJsonFile(hdVaultPath()).is_null()) return hdErr("a root already exists").dump();
    const std::string m = loamhd::newMnemonic();
    if (m.empty()) return hdErr("no randomness").dump();
    nlohmann::json main;
    std::string e = hdSaveRoot(hdVaultPath(), m, password, m_hdSeed, main);
    if (!e.empty()) return hdErr(e).dump();
    hdStatusChanged(hdStatusJson().dump());
    return nlohmann::json{{"mnemonic", m}, {"mainAddress", main["address"]}}.dump();
}
std::string LoamCoreImpl::hdImport(std::string mnemonic, std::string password) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (!readJsonFile(hdVaultPath()).is_null()) return hdErr("a root already exists").dump();
    const std::string m = loamhd::normalizeMnemonic(mnemonic);
    if (!loamhd::validMnemonic(m)) return hdErr("invalid recovery phrase").dump();
    nlohmann::json main;
    std::string e = hdSaveRoot(hdVaultPath(), m, password, m_hdSeed, main);
    if (!e.empty()) return hdErr(e).dump();
    hdStatusChanged(hdStatusJson().dump());
    return nlohmann::json{{"mainAddress", main["address"]}}.dump();
}
std::string LoamCoreImpl::hdUnlock(std::string password) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    nlohmann::json v = readJsonFile(hdVaultPath());
    if (v.is_null()) return hdErr("no root").dump();
    std::string err; std::string m = loamhd::openMnemonic(v, password, err);
    if (m.empty()) return hdErr(err.empty() ? "could not open" : err).dump();
    m_hdSeed = loamhd::seedFromMnemonic(m);
    OPENSSL_cleanse(&m[0], m.size());
    hdStatusChanged(hdStatusJson().dump());
    return hdStatusJson().dump();
}
std::string LoamCoreImpl::hdLock() {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (!m_hdSeed.empty()) OPENSSL_cleanse(m_hdSeed.data(), m_hdSeed.size());
    m_hdSeed.clear();
    hdStatusChanged(hdStatusJson().dump());
    return "{\"ok\":true}";
}
std::string LoamCoreImpl::hdExport(std::string password) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    nlohmann::json v = readJsonFile(hdVaultPath());
    if (v.is_null()) return hdErr("no root").dump();
    std::string err; std::string m = loamhd::openMnemonic(v, password, err);
    if (m.empty()) return hdErr(err.empty() ? "could not open" : err).dump();
    return nlohmann::json{{"mnemonic", m}}.dump();
}
std::string LoamCoreImpl::hdForget(std::string password) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    nlohmann::json v = readJsonFile(hdVaultPath());
    if (v.is_null()) return hdErr("no root").dump();
    std::string err;
    if (loamhd::openMnemonic(v, password, err).empty()) return hdErr(err.empty() ? "could not open" : err).dump();
    std::remove(hdVaultPath().c_str());
    if (!m_hdSeed.empty()) OPENSSL_cleanse(m_hdSeed.data(), m_hdSeed.size());
    m_hdSeed.clear();
    hdStatusChanged(hdStatusJson().dump());
    return "{\"ok\":true}";
}
std::string LoamCoreImpl::hdIdentity(std::string appId, std::string contextId) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (m_hdSeed.empty()) return hdErr(readJsonFile(hdVaultPath()).is_null() ? "no root" : "locked").dump();
    if (contextId.empty()) appId.clear();          // "" context = the main identity
    else if (appId.empty()) return hdErr("appId required").dump();
    loamhd::Derived d = loamhd::derive(m_hdSeed, appId, contextId);
    if (!d.ok) return hdErr("derivation failed").dump();
    return nlohmann::json{{"address", d.address}, {"pubHex", d.pubHex}, {"path", d.path}}.dump();
}
std::string LoamCoreImpl::hdSign(std::string appId, std::string contextId, std::string digestHex) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (m_hdSeed.empty()) return hdErr(readJsonFile(hdVaultPath()).is_null() ? "no root" : "locked").dump();
    if (contextId.empty()) appId.clear();
    else if (appId.empty()) return hdErr("appId required").dump();
    loamid::Bytes digest = loamid::fromHexB(digestHex);
    if (digest.size() != 32 || digestHex.size() != 64) return hdErr("digest must be 32 bytes hex").dump();
    loamhd::Derived d = loamhd::derive(m_hdSeed, appId, contextId);
    if (!d.ok) return hdErr("derivation failed").dump();
    loamid::Bytes sig = loamid::ecdsaSignLowS(d.priv, digest);
    OPENSSL_cleanse(d.priv.data(), d.priv.size());
    if (sig.size() != 64) return hdErr("sign failed").dump();
    return nlohmann::json{{"sig", loamid::toHexS(sig.data(), sig.size())}, {"pub", d.pubHex}, {"address", d.address}}.dump();
}

// ── keycard identity delegation (scala ADR 0016) ──────────────────────────────
// A keycard identity's private key lives on the card; loam delegates signing to Alisher's keycard
// module (a declared dependency): requestSign at the domain's 1582' non-exportable path (== mobile's
// domainToSignPath) → keycard-ui shows the approval panel (PIN + tap) → checkSignStatus returns a
// 65-byte R‖S‖V once (one-read-and-drop). We NEVER block: requestSignAsync + a self-rescheduling
// checkSignStatusAsync poll, result delivered on the keycardSignResult event (like refreshMetrics).
struct KcPending {
    std::string mode;      // "sign" | "enroll"
    std::string ref;       // caller-chosen correlation id (echoed on keycardSignResult)
    std::string domain;    // Keycard sign domain (e.g. "scala")
    std::string digestHex; // 32-byte hex payload actually signed
    std::string pubHex;    // (sign) expected card pubkey — guards against a wrong card
    std::string address;   // (sign) expected card address
    std::string label;     // (enroll) label for the new identity
    std::vector<unsigned char> enrollDigest;  // (enroll) raw digest, for pubkey recovery
    std::string signId;    // filled once requestSign returns
    int polls = 0;
};

void LoamCoreImpl::startKeycardSign(std::shared_ptr<KcPending> p) {
    nlohmann::json args{{"domain", p->domain}, {"payloadHash", p->digestHex},
                        {"caller", "loam"}, {"scheme", "ecdsa"}};
    modules().keycard.requestSignAsync(args.dump(), [this, p](std::string res) {
        nlohmann::json r = nlohmann::json::parse(res, nullptr, false);
        // keycard is an optional dependency: when it isn't installed or can't load (no
        // libpcsclite on this desktop), the call comes back empty and signing fails here.
        if (!r.is_object() || !r.contains("signId") || !r["signId"].is_string()) {
            keycardSignResult(p->ref, nlohmann::json{{"error", "Keycard isn't available on this computer"}, {"detail", res}}.dump());
            return;
        }
        p->signId = r["signId"].get<std::string>();
        pollKeycard(p);
    });
}

void LoamCoreImpl::pollKeycard(std::shared_ptr<KcPending> p) {
    modules().keycard.checkSignStatusAsync(p->signId, [this, p](std::string res) {
        nlohmann::json r = nlohmann::json::parse(res, nullptr, false);
        auto str = [&](const char* k) { return (r.is_object() && r.contains(k) && r[k].is_string()) ? r[k].get<std::string>() : std::string(); };
        const std::string status = str("status");
        if (status == "complete" && !str("signature").empty()) { finalizeKeycard(p, str("signature")); return; }
        if (status == "failed" || (r.is_object() && r.contains("error"))) {
            // {error:"Sign request not found"} (expired) or an on-card failure — stop.
            const std::string err = str("error");
            keycardSignResult(p->ref, nlohmann::json{{"error", !err.empty() ? err : status.empty() ? std::string("keycard sign failed") : status}}.dump());
            return;
        }
        // still pending (incl. wrong-PIN retries, which stay pending) — poll again, with a cap.
        if (++p->polls > 180) { keycardSignResult(p->ref, nlohmann::json{{"error", "keycard sign timeout"}}.dump()); return; }
        QTimer::singleShot(1000, [this, p] { pollKeycard(p); });
    });
}

void LoamCoreImpl::finalizeKeycard(std::shared_ptr<KcPending> p, const std::string& sigHex) {
    std::vector<unsigned char> sig = loamid::fromHexB(sigHex);
    std::vector<unsigned char> compact = loamid::compact64LowS(sig);   // 65B R‖S‖V → 64B low-S r‖s
    if (compact.size() != 64) { keycardSignResult(p->ref, nlohmann::json{{"error", "keycard bad signature"}}.dump()); return; }

    // enrol no longer reaches finalizeKeycard — it retrieves the card pubkey via the auth flow
    // (startKeycardAuth/pollKeycardAuth/finalizeEnroll). Only the SIGN path lands here.
    // sign: guard that the signing card IS the enrolled identity (compare its pubkey), then return.
    // The card's pubkey comes either embedded in a full response (>65B) or by recovering from a
    // 65B R‖S‖V; either way, a mismatch means the wrong card tapped.
    if (!p->pubHex.empty()) {
        loamid::SignId rec;
        if (sig.size() > 65) rec = loamid::pubFromUncompressedBlob(sig);
        if (!rec.ok && sig.size() == 65) rec = loamid::ecdsaRecover(loamid::fromHexB(p->digestHex), sig);
        if (rec.ok && rec.pubHex != p->pubHex) {
            keycardSignResult(p->ref, nlohmann::json{{"error", "wrong card — signed by " + rec.address + ", expected " + p->address}}.dump());
            return;
        }
    }
    keycardSignResult(p->ref, nlohmann::json{{"sig", loamid::toHexS(compact.data(), 64)}, {"pub", p->pubHex}, {"address", p->address}}.dump());
}

// One async "sign a raw 32B digest, hand back the DER signature hex" primitive: requestSign →
// self-rescheduling checkSignStatus poll → done(sigHex, "") or done("", err). Shared by the two-sign
// enrol flow. State is a heap struct kept alive by the capturing lambdas + a self-referencing poller.
struct RawSignState { std::string signId; int polls = 0; std::function<void(std::string, std::string)> done; };

void LoamCoreImpl::signDigestRaw(const std::string& domain, const std::string& digestHex,
                                 std::function<void(std::string, std::string)> done) {
    auto st = std::make_shared<RawSignState>(); st->done = std::move(done);
    auto poll = std::make_shared<std::function<void()>>();
    *poll = [this, st, poll]() {
        modules().keycard.checkSignStatusAsync(st->signId, [st, poll](std::string res) {
            nlohmann::json r = nlohmann::json::parse(res, nullptr, false);
            auto str = [&](const char* k) { return (r.is_object() && r.contains(k) && r[k].is_string()) ? r[k].get<std::string>() : std::string(); };
            const std::string status = str("status");
            if (status == "complete" && !str("signature").empty()) { st->done(str("signature"), ""); return; }
            if (status == "failed" || (r.is_object() && r.contains("error"))) { const std::string err = str("error"); st->done("", err.empty() ? status : err); return; }
            if (++st->polls > 180) { st->done("", "keycard sign timeout"); return; }
            QTimer::singleShot(1000, [poll] { (*poll)(); });
        });
    };
    nlohmann::json args{{"domain", domain}, {"payloadHash", digestHex}, {"caller", "loam"}, {"scheme", "ecdsa"}};
    modules().keycard.requestSignAsync(args.dump(), [st, poll](std::string res) {
        nlohmann::json r = nlohmann::json::parse(res, nullptr, false);
        if (!r.is_object() || !r.contains("signId") || !r["signId"].is_string()) { st->done("", "Keycard isn't available on this computer: " + res); return; }
        st->signId = r["signId"].get<std::string>();
        (*poll)();
    });
}

// Enrol needs the card's PUBLIC KEY at the domain's SIGN path. The module returns only a bare DER
// signature (no recovery id, no pubkey), and its key-export paths give a bare X-coordinate or need a
// PIN session we don't hold. So determine the key purely from SIGN — the exact path events use: sign
// TWO distinct enrol digests, recover the ≤2 candidate pubkeys from each, and take the ONE common to
// both. That intersection is uniquely the card's signing key, so enrolled key == future signing key.
std::string LoamCoreImpl::enrollKeycard(std::string label, std::string domain, std::string ref) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    if (domain.empty()) return "{\"error\":\"domain required\"}";
    std::string lbl = label.empty() ? domain : label;
    loamid::Bytes dA = loamid::sha256b(loamid::strBytes("loam-keycard-enroll-v1:" + domain));
    loamid::Bytes dB = loamid::sha256b(loamid::strBytes("loam-keycard-enroll-v2:" + domain));
    std::string hexA = loamid::toHexS(dA.data(), 32), hexB = loamid::toHexS(dB.data(), 32);

    signDigestRaw(domain, hexA, [this, ref, domain, lbl, dA, dB, hexB](std::string sigA, std::string errA) {
        if (sigA.empty() || !errA.empty()) { keycardSignResult(ref, nlohmann::json{{"error", "keycard enrol sign 1 failed: " + errA}}.dump()); return; }
        loamid::Bytes rA, sA;
        if (!loamid::derToRS(loamid::fromHexB(sigA), rA, sA)) { keycardSignResult(ref, nlohmann::json{{"error", "keycard enrol: could not parse sig 1"}}.dump()); return; }
        auto candA = std::make_shared<std::vector<loamid::SignId>>(loamid::recoverCandidates(dA, rA, sA));

        signDigestRaw(domain, hexB, [this, ref, domain, lbl, dB, candA](std::string sigB, std::string errB) {
            if (sigB.empty() || !errB.empty()) { keycardSignResult(ref, nlohmann::json{{"error", "keycard enrol sign 2 failed: " + errB}}.dump()); return; }
            loamid::Bytes rB, sB;
            if (!loamid::derToRS(loamid::fromHexB(sigB), rB, sB)) { keycardSignResult(ref, nlohmann::json{{"error", "keycard enrol: could not parse sig 2"}}.dump()); return; }
            std::vector<loamid::SignId> candB = loamid::recoverCandidates(dB, rB, sB);
            loamid::SignId match; int n = 0;
            for (const auto& a : *candA) for (const auto& b : candB)
                if (a.ok && !a.pubHex.empty() && a.pubHex == b.pubHex) { match = a; n++; }
            if (n != 1 || !match.ok) {
                keycardSignResult(ref, nlohmann::json{{"error", "keycard enrol: could not determine a unique pubkey (matches=" + std::to_string(n) + ")"}}.dump());
                return;
            }
            nlohmann::json meta; { std::lock_guard<std::recursive_mutex> lk(m_mtx); meta = idStore()->addKeycardIdentity(lbl, domain, match.address, match.pubHex); }
            keycardSignResult(ref, meta.dump());
        });
    });
    return nlohmann::json{{"status", "pending"}, {"ref", ref}}.dump();
}

std::string LoamCoreImpl::keycardSign(std::string containerId, std::string digestHex, std::string ref) {
    std::lock_guard<std::recursive_mutex> lk(m_mtx);
    nlohmann::json meta = idStore()->identityForContainer(containerId);
    if (!meta.is_object() || meta.value("kind", std::string()) != "keycard")
        return "{\"error\":\"container is not bound to a keycard identity\"}";
    if (digestHex.size() != 64) return "{\"error\":\"digest must be 32 bytes hex\"}";
    auto p = std::make_shared<KcPending>();
    p->mode = "sign"; p->ref = ref; p->domain = meta.value("domain", std::string());
    p->digestHex = digestHex; p->pubHex = meta.value("pubHex", std::string());
    p->address = meta.value("address", std::string());
    startKeycardSign(p);
    return nlohmann::json{{"status", "pending"}, {"ref", ref}}.dump();
}
