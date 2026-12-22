#pragma once
#include <set>
#include <functional>
#include <string>
#include <memory>
#include <mutex>
#include <deque>

class QTimer;
struct KcPending;                            // a pending keycard sign/enrol op — defined in the .cpp
namespace loamid { class IdentityStore; }   // loam ADR 0004 identity service — defined in loam_identity.hpp (.cpp only)
#include "logos_module_context.h"   // LogosModuleContext base + logos_events: + modules()
#include "logos_lp_client.h"         // logos::LpClient/LpSubscription — RAW delivery event subscribe
#include <vector>
#include <nlohmann/json.hpp>
#include "multibearer.hpp"          // IBearer + MultiBearer (std::string only, no LogosMap)
// NOTE: the generated modules() type + LogosMap live in the umbrella "logos_sdk.h", which
// is included only in the .cpp (it can't appear in this generator-read header). The delivery
// bearer is therefore held as the non-templated IBearer* base and built in the .cpp.

/**
 * LoamCoreImpl — the desktop Loam transport FACADE as a Logos CORE module (ADR 0015).
 *
 * Apps depend ONLY on loam_core and program against this one stable, bearer-agnostic
 * API: start()/join()/sendSealed() to move OPAQUE sealed bytes, `received` to consume
 * them. Internally it holds a MultiBearer that fans each write to every bearer and
 * dedups receives by frameId — so a write arriving over Waku AND BLE folds once. Today
 * the only bearer is `delivery` (delivery_module); ble_mesh / lora slot in behind the
 * same facade with ZERO app edits.
 *
 * It also exposes a control + metrics surface (setBearerEnabled/priority, forceMesh,
 * setNodeMode, metricsJson) that the loam_ui QML view drives — generalising the Android
 * Loam app's controls to N bearers.
 *
 * Universal authoring: public methods are the API (JSON-serializable std::string), no
 * Q_OBJECT/QML; the plugin glue is generated from this header. Keep method declaration
 * lines free of trailing // comments — the glue generator skips any method with one.
 */
class LoamCoreImpl : public LogosModuleContext {
public:
    ~LoamCoreImpl() override;

    // --- transport API (apps call these) ---
    std::string start(std::string cfgJson);
    std::string stop();
    std::string setSenderId(std::string id);
    std::string join(std::string topic);
    // Every topic goes over plain relay unless its prefix was set to "channels" (SDS reliable channels,
    // opt-in since 0.7.3); "relay" undoes that. Per topic, so apps sharing this node keep their own
    // choice. Call before join(); a topic already joined keeps its mode until the node restarts.
    std::string setTopicMode(std::string prefix, std::string mode);
    std::string sendSealed(std::string topic, std::string sealedB64);

    // --- control API (loam_ui drives these) ---
    std::string setBearerEnabled(std::string name, std::string on);
    std::string setBearerPriority(std::string orderCsv);
    std::string forceMesh(std::string on);
    std::string setNodeMode(std::string mode);

    // --- identity API (loam ADR 0004) — apps sign through loam; the identity UI stays in each app.
    // Keys never leave loam. Returns are JSON strings (a meta = {id,kind,label,address,pubHex}).
    std::string listIdentities();
    std::string addSoftIdentity(std::string label);
    std::string renameSoftIdentity(std::string id, std::string label);
    std::string removeSoftIdentity(std::string id);
    std::string getDefaultIdentityId();
    std::string setDefaultIdentityId(std::string id);
    std::string bindingFor(std::string containerId);
    std::string bindContainer(std::string containerId, std::string identityId);
    std::string identityForContainer(std::string containerId);
    // Sign a 32-byte hex digest with the container's bound identity → {sig,pub,address} | {error}.
    // For a device/soft identity this returns the signature synchronously; for a KEYCARD identity it
    // returns {status:"keycard",...} and the app must instead call keycardSign (async, card tap).
    std::string signDigest(std::string containerId, std::string digestHex);

    // --- keycard identity (loam ADR 0004 + scala ADR 0016) — async, card tap + PIN via keycard-ui.
    // Enrol a physical Keycard as a loam identity: signs an enrol digest at the domain's 1582' path,
    // recovers the card's public address (key never leaves the card), and records it. `domain` MUST
    // match the mobile sign domain (e.g. "scala") so one card is one identity across phone + desktop.
    // Returns {status:"pending",ref} immediately; the result arrives on keycardSignResult(ref, …).
    std::string enrollKeycard(std::string label, std::string domain, std::string ref);
    // Sign a 32-byte hex digest with a keycard-bound container's card (requestSign at 1582' + poll).
    // Returns {status:"pending",ref}; the {sig,pub,address}|{error} arrives on keycardSignResult(ref).
    std::string keycardSign(std::string containerId, std::string digestHex, std::string ref);
    std::string removeKeycardIdentity(std::string id);

    // --- HD identities (loam-keycard ADR 0001): one root (12 words) → unlinkable per-app/per-space keys.
    // The root is kept encrypted (scrypt + AES-128-CTR) and unlocked once per session with a password.
    // contextId "" = the shared main identity. All return JSON; failures are {"error": "..."}.
    // hdStatus → {exists, unlocked, mainAddress, mainPubHex}.
    std::string hdStatus();
    // Create a new root; returns {mnemonic, mainAddress} ONCE so the user can write the 12 words down.
    std::string hdCreate(std::string password);
    std::string hdImport(std::string mnemonic, std::string password);
    std::string hdUnlock(std::string password);
    std::string hdLock();
    // Show the 12 words again (password required). Removing the root also requires the password.
    std::string hdExport(std::string password);
    std::string hdForget(std::string password);
    // The identity for (app, space) → {address, pubHex, path}; requires the root to be unlocked.
    std::string hdIdentity(std::string appId, std::string contextId);
    // Sign a 32-byte hex digest with that identity → {sig (64-byte r||s, low-S), pub, address}.
    std::string hdSign(std::string appId, std::string contextId, std::string digestHex);

    // --- metrics API (loam_ui polls these) ---
    std::string metricsJson();
    std::string status();
    // Pull-based receive log: drains + returns recently received frames as a JSON array of
    // {topic, sender, payloadB64, ts}. Complements the `received` EVENT for headless collectors
    // (the hub can `call` this even where it can't stream the event) — e.g. loam-telemetry capture.
    std::string recentReceived();

    // --- RLN sponsor (loam-transport ADR 0025): register ANOTHER device's RLN identity (a phone's) in the
    // logos.test registry through the network's membership allocator, which pays. The phone keeps its
    // secret; only the public commitment (32-byte little-endian hex) travels. Needs the optional
    // membership_allocation_client_module. rlnSponsor answers at once; the allocator takes minutes.
    std::string rlnSponsor(std::string commitmentHex);
    // {commitment: {state: pending|granted|failed, leafIndex?, error?, kind?, startedMs, doneMs?}}
    std::string rlnSponsorStatus();
    // "1": serve requests that phones publish on the sponsor topic (a hub); "0": stop.
    std::string rlnSponsorServe(std::string on);

protected:
    void onContextReady() override;

logos_events:
    // A received frame, once-decoded and re-base64'd for IPC safety. App cores subscribe
    // via modules().loam_core.onReceived(...) and open the bytes with their own key.
    void received(const std::string& topic, const std::string& senderId,
                  const std::string& payloadB64, int64_t ts);
    void metricsChanged(const std::string& metricsJson);
    void statusChanged(const std::string& status);
    // Result of an async enrollKeycard / keycardSign, matched by the caller-chosen `ref`.
    // resultJson = {sig,pub,address} | (enrol) {id,kind,label,address,pubHex,domain} | {error}.
    void keycardSignResult(const std::string& ref, const std::string& resultJson);
    // The HD root was created, imported, unlocked, locked or removed (statusJson = hdStatus()).
    void hdStatusChanged(const std::string& statusJson);

private:
    void ensureBearers(const std::string& cfgJson);   // build the delivery bearer (once)
    loamid::IdentityStore* idStore();                 // lazy-init the identity service on first use
    void setStatus(const std::string& s);
    void refreshMetrics();         // async getNodeInfo("Metrics") → peer count → metricsChanged
    bool meshOnlyReady() const;    // no delivery bearer, but the mesh and/or LAN bearer is up
    void startKeycardSign(std::shared_ptr<KcPending> p);   // requestSignAsync → begin polling
    void pollKeycard(std::shared_ptr<KcPending> p);        // checkSignStatusAsync, self-reschedule
    void finalizeKeycard(std::shared_ptr<KcPending> p, const std::string& sigHex);
    // enrol: sign a raw digest and hand back the DER sig hex (requestSign + self-scheduling poll).
    void signDigestRaw(const std::string& domain, const std::string& digestHex,
                       std::function<void(std::string, std::string)> done);

    loam::MultiBearer m_bearers;
    loam::IBearer* m_delivery = nullptr;   // the delivery bearer, owned by m_bearers
    loam::IBearer* m_mesh = nullptr;              // the shrooms_mesh bearer (useMesh), owned by m_bearers
    loam::IBearer* m_lan = nullptr;               // the lan_mesh bearer (useLan), owned by m_bearers
    std::set<std::string> m_channelPrefixes;      // setTopicMode(prefix, "channels"): SDS is opt-in; every other topic is plain relay
    // RAW delivery event subscription. The generated delivery_module.onChannelMessageReceived /
    // onMessageReceived wrappers pre-decode the payload with logos::jsonToBytes, which returns
    // EMPTY for anything that is not a {"_bytes":"…"} object — but the delivery emits the payload
    // as a base64 string (channel) or a byte array (raw). So the generated binding silently zeroed
    // every received payload (the phone→hub "receives nothing" bug). We subscribe to the raw event
    // ourselves and hand _a.at(2) (the untouched payload JSON) straight to the bearer, whose toWire
    // already understands {"_bytes"} / string / array. Members outlive the subscription callbacks.
    std::unique_ptr<logos::LpClient> m_rawDelivery;
    std::unique_ptr<logos::LpClient> m_rlnClient;   // rln_module: is there an active membership (createNode)
    std::string m_rlnCfg;                          // the RLN-on node config ("" = never RLN)
    std::string m_rlnMode = "off";                 // metrics' "rln"
    static constexpr const char* kLogosTestRegistry = "logos:testnet:e72240617cdefc92c4f7ec302bbc0127e74ea426ec5680fcea4ba3058071c834";
    static bool hasActiveMembership(const nlohmann::json& reply);
    // RLN membership (loam-transport ADR 0024): Loam claims one itself and reports it in metrics' "rlnInfo".
    static constexpr int kCreateNodeTimeoutMs = 180000;   // a node made with RLN on takes longer than the IPC default
    static constexpr const char* kDeliveryRlnId = "5e269b6a19fce081f5808b13442dcbc3522197638dd38df5a28bc4e55236b977";
    nlohmann::json m_rlnInfo = nlohmann::json::object();   // membership, step, detail, rateLimit, nodeRln, epoch…
    bool m_rlnNodeOn = false;            // the node was created with RLN on
    bool m_rlnPollInFlight = false;
    long long m_rlnNextPollMs = 0, m_rlnLastClaimMs = 0;
    void rlnQuota();                     // rln_module.get_epoch_quota → rlnInfo.epoch
    bool m_rlnQuotaInFlight = false;
    void rlnClaim();                     // rln_module.ensure_membership (public allocator); no-op while one is live
    void rlnPoll(long long nowMs);       // every 30 s: membership state, then this epoch's quota
    void rlnNoteState(const nlohmann::json& reply);
    static nlohmann::json rlnUnwrap(const nlohmann::json& reply);
    std::unique_ptr<logos::LpClient> m_allocClient;   // membership_allocation_client_module (rlnSponsor)
    nlohmann::json m_sponsor = nlohmann::json::object();
    bool m_sponsorServe = false;
    std::deque<long long> m_sponsorTimes;            // starts in the last hour (served requests are capped)
    static constexpr const char* kSponsorTopic = "/loam/1/rln-sponsor/json";
    static constexpr const char* kRegistryConfig = "e72240617cdefc92c4f7ec302bbc0127e74ea426ec5680fcea4ba3058071c834";
    std::string sponsorStart(const std::string& commitment, bool served);
    void sponsorAnnounce(const std::string& commitment);
    void sponsorOnFrame(const std::string& payload);
    std::vector<logos::LpSubscription> m_rawSubs;
    loamid::IdentityStore* m_idStore = nullptr; // loam ADR 0004 identity service (lazy-init; new/delete in .cpp)
    bool m_built = false, m_started = false, m_forceMesh = false;
    // Peerless watchdog: peer-exchange can't recover from 0 peers (no one to ask), so if the node was
    // connected and stays at 0 peers for a sustained window, re-dial the entryNodes (bearer reconnect).
    // (peerless watchdog state lives in loam::delivery::DeliveryTransport)
    // Transport-stall detection (refreshMetrics): see noteMetricsFailure in the .cpp.
    bool m_metricsInFlight = false, m_stalled = false;
    unsigned m_metricsGen = 0;
    long long m_metricsSentMs = 0, m_lastMetricsOkMs = 0;
    int m_metricsFailStreak = 0;
    std::string m_lastMetricsErr;
    void noteMetricsFailure(const std::string& err, long long now);
    void noteMetricsOk(long long now);
    void checkStall(long long now);
    std::string m_senderId = "loam-core";
    std::string senderSecret() const;
    std::string m_mode = "Core";     // delivery bearer node mode (Core|Edge)
    std::string m_status = "Starting...";
    std::recursive_mutex m_mtx;
    QTimer* m_metricsTimer = nullptr;
    std::deque<std::string> m_rxLog;
    // HD root (ADR 0001): the unlocked BIP39 seed lives only in memory; empty = locked.
    std::vector<unsigned char> m_hdSeed;
    std::string hdVaultPath() const;
    nlohmann::json hdStatusJson();   // recent received frames (JSON strings); drained by recentReceived()
};
