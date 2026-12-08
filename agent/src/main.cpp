// Veloce Agent (spec 3, 5, 7, 8): owns the wolfCrypt FIPS module lifecycle,
// entropy, keys, policy profiles, self-tests, CBOM records and diagnostics.
// Python SDK and CLI are thin clients on the authenticated local IPC
// channel (ipc/protocol.md).
#include "fips_core.hpp"
#include "ems_client.hpp"
#include "json.hpp"
#include "keystore.hpp"
#include "pqc_core.hpp"

#include <signal.h>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#include <io.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>
#endif

#include <atomic>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <chrono>
#include <vector>

using vjson::Value;

namespace {

constexpr const char* kAgentVersion = "1.4.0";
constexpr int kProtocolVersion = 1;
constexpr uint32_t kMaxFrame = 1u << 20;

const char* kBanner =
    "  _   _  ____  __     ___    ____  ____\n"
    " | | | || ___| | |   / _ \\  / ___|| ___|\n"
    " | | | || |_   | |  | | | || |    | |_\n"
    " | |_| || __|  | |__| |_| || |___ | __|\n"
    "  \\___/ |____| |____|\\___/  \\____||____|\n";

struct EmsState {
    // Configuration (agent.json "ems"); mode and mix-in are also runtime
    // switchable over the authenticated IPC (set_ems_mode, set_entropy_mixin).
    std::string mode = "disabled"; // "disabled" | "enabled"
    std::atomic<bool> enabled{false};
    std::string endpoint;           // https://ems.lightriderinc.com
    std::string apiKey;             // optional Bearer key (Free tier keyless)
    std::string policy = "fastest_available";
    std::string pubkeyHex;          // pinned receipt verification key
    std::string caFile;             // optional PEM bundle (default: ISRG Root X1)
    std::string applicationId = "veloce-agent";
    int intervalS = 60;
    int bytes = 64;
    int maxAgeS = 300;
    int minQuality = 0;
    std::atomic<bool> entropyMixin{false};
    std::atomic<bool> fetchNow{false};
    // Runtime status (strings guarded by statusMutex).
    std::mutex statusMutex;
    std::string lastMixin = "never";
    std::string lastError;
    std::string lastPool;
    std::string lastRequestId;
    std::string lastVerification;
    std::atomic<int64_t> lastMixinUnix{0};
    std::atomic<int64_t> lastAttemptUnix{0};
    std::atomic<int64_t> packetsMixed{0};
    std::atomic<int64_t> packetsRejected{0};
    std::atomic<int> lastQuality{0};

    std::string verificationAlg() const {
        if (pubkeyHex.size() == 64) return "Ed25519";
        if (pubkeyHex.size() == 1952 * 2) return "ML-DSA-65";
        return pubkeyHex.empty() ? "none (no pinned key)" : "unknown key size";
    }
    std::string endpointHost() const {
        std::string rest = endpoint;
        const std::string scheme = "https://";
        if (rest.compare(0, scheme.size(), scheme) == 0) rest = rest.substr(scheme.size());
        size_t slash = rest.find('/');
        return slash == std::string::npos ? rest : rest.substr(0, slash);
    }
};

struct StartupStatus {
    bool fipsLoaded = false;
    bool castsPassed = false;
    bool entropyOk = false;
    bool drbgOk = false;
    bool pqcLoaded = false;
    bool pqcSelfTestPassed = false;
    std::string detail;
};

struct Agent {
    veloce::FipsCore fips;
    veloce::PqcCore pqc;
    veloce::KeyStore keys;
    StartupStatus startup;
    EmsState ems;
    Value fipsRecord = Value::object();
    Value pqcRecord = Value::object();
    std::string socketPath;
    std::string activePolicy = "LIGHTRIDER_PQC_TRANSITION";
    time_t startedAt = 0;
    std::atomic<bool> stopping{false};
#ifdef _WIN32
    HANDLE listenHandle = INVALID_HANDLE_VALUE;
#else
    int listenFd = -1;
#endif

    std::mutex errMutex;
    std::deque<std::string> recentErrors;

    void recordError(const std::string& e) {
        std::lock_guard<std::mutex> lk(errMutex);
        recentErrors.push_back(e);
        if (recentErrors.size() > 64) recentErrors.pop_front();
#ifdef _WIN32
        std::string line = "veloce-agent warning: " + e + "\n";
        OutputDebugStringA(line.c_str());
#else
        syslog(LOG_WARNING, "veloce-agent: %s", e.c_str());
#endif
    }
    bool approvedMode() {
        return fips.ok() && startup.castsPassed && startup.drbgOk &&
               startup.pqcLoaded && startup.pqcSelfTestPassed;
    }
    veloce::RandFn randFn() {
        return [this](uint8_t* b, size_t n) {
            return fips.randomBytes(b, n);
        };
    }
};

Agent g_agent;

void onSignal(int) {
    g_agent.stopping = true;
#ifdef _WIN32
    if (g_agent.listenHandle != INVALID_HANDLE_VALUE) {
        CancelIoEx(g_agent.listenHandle, nullptr);
        CloseHandle(g_agent.listenHandle);
        g_agent.listenHandle = INVALID_HANDLE_VALUE;
    }
#else
    if (g_agent.listenFd >= 0) close(g_agent.listenFd);
#endif
}

std::string defaultSocketPath() {
#ifdef _WIN32
    const char* pipe = getenv("VELOCE_PIPE");
    return pipe && *pipe ? pipe : R"(\\.\pipe\LightRider.PQC.v1)";
#else
    const char* env = getenv("VELOCE_SOCKET");
    if (env && *env) return env;
    if (geteuid() == 0) return "/run/veloce/agent.sock";
    const char* home = getenv("HOME");
    return std::string(home ? home : "/tmp") + "/.veloce/agent.sock";
#endif
}

bool readFile(const std::string& path, std::string& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    return true;
}

Value loadJsonFile(const std::string& path) {
    std::string text;
    if (!readFile(path, text)) return Value::object();
    try {
        return vjson::Parser::parse(text);
    } catch (...) {
        return Value::object();
    }
}

void mkdirParents(const std::string& path) {
#ifdef _WIN32
    std::error_code ec;
    std::filesystem::create_directories(
        std::filesystem::path(path).parent_path(), ec);
#else
    size_t separator = path.find_last_of('/');
    if (separator == std::string::npos) return;
    std::string dir = path.substr(0, separator);
    std::string cur;
    std::istringstream ss(dir);
    std::string part;
    while (std::getline(ss, part, '/')) {
        if (part.empty()) { cur = "/"; continue; }
        cur += (cur == "/" || cur.empty()) ? part : "/" + part;
        mkdir(cur.c_str(), 0700);
    }
#endif
}

std::string defaultDiagnosticPath() {
    std::filesystem::path directory;
#ifdef _WIN32
    const char* localAppData = getenv("LOCALAPPDATA");
    if (localAppData && *localAppData) {
        directory = std::filesystem::u8path(localAppData) /
                    "Lightrider" / "Veloce";
    } else {
        std::error_code ec;
        directory = std::filesystem::temp_directory_path(ec) / "Veloce";
        if (ec) directory = std::filesystem::path(".") / "Veloce";
    }
#else
    directory = std::filesystem::path(g_agent.socketPath).parent_path();
#endif
    std::filesystem::path path =
        directory / ("diag-" + std::to_string(time(nullptr)) + ".json");
    return path.string();
}

bool writePrivateFile(const std::string& path, const std::string& text,
                      std::string& error) {
    mkdirParents(path);
#ifdef _WIN32
    std::ofstream file(std::filesystem::u8path(path),
                       std::ios::binary | std::ios::trunc);
    if (!file) {
        error = "cannot write bundle";
        return false;
    }
    file.write(text.data(), static_cast<std::streamsize>(text.size()));
    file.flush();
    if (!file) {
        error = "short write to bundle";
        return false;
    }
#else
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        error = "cannot write bundle: " + std::string(strerror(errno));
        return false;
    }
    size_t offset = 0;
    while (offset < text.size()) {
        ssize_t written = write(fd, text.data() + offset,
                                text.size() - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) {
            error = "short write to bundle";
            close(fd);
            return false;
        }
        offset += static_cast<size_t>(written);
    }
    if (close(fd) != 0) {
        error = "cannot close diagnostic bundle: " +
                std::string(strerror(errno));
        return false;
    }
#endif
    return true;
}

// ---------------------------------------------------------------- policies

Value policyProfiles() {
    Value arr = Value::array();
    auto add = [&](const char* name, const char* group, bool fallback,
                   const char* desc) {
        Value p = Value::object();
        p.set("name", name);
        p.set("tls_version", "1.3");
        p.set("group", group);
        p.set("classical_fallback", fallback);
        p.set("description", desc);
        arr.push(std::move(p));
    };
    add("LIGHTRIDER_PQC_TRANSITION", "X25519MLKEM768", true,
        "Hybrid TLS 1.3; classical fallback permitted during migration");
    add("LIGHTRIDER_PQC_STRICT", "X25519MLKEM768", false,
        "Hybrid TLS 1.3 only; no classical-only fallback");
    add("LIGHTRIDER_CLASSICAL_COMPAT", "X25519", true,
        "Classical TLS 1.3 for legacy interop; flagged quantum-vulnerable");
    return arr;
}

// ---------------------------------------------------------- status builders

Value healthValue() {
    Value v = Value::object();
    bool approved = g_agent.approvedMode();
    v.set("state", approved ? "ok" : "degraded");
    v.set("approved_mode", approved);
    v.set("fips_module_status", g_agent.fips.moduleStatus());
    Value entropy = Value::object();
    entropy.set("source", g_agent.fips.seedSourceDescription());
    entropy.set("source_kind", g_agent.fips.seedSourceKind());
    entropy.set("hardware_source", g_agent.fips.seedSourceIsHardware());
    entropy.set("rbg_construction", g_agent.fips.rbgConstruction());
    entropy.set("security_strength_claim",
                g_agent.fips.securityStrengthClaim());
    entropy.set("healthy", g_agent.startup.entropyOk && g_agent.fips.ok());
    entropy.set("fail_mode", "fail-closed (seed callback)");
    entropy.set("seed_blocks_verified",
                static_cast<int64_t>(veloce::FipsCore::seedBlocksVerified()));
    entropy.set("seed_health_failures",
                static_cast<int64_t>(veloce::FipsCore::seedHealthFailures()));
    entropy.set("last_seed_unix", veloce::FipsCore::lastSeedUnix());
    v.set("entropy", std::move(entropy));
    v.set("drbg", g_agent.startup.drbgOk && g_agent.fips.ok()
                      ? "instantiated (SP 800-90A Hash_DRBG, 256-bit)"
                      : "unavailable");
    v.set("pqc_provider",
          g_agent.startup.pqcSelfTestPassed ? "self-test passed" : "unavailable");
    Value ems = Value::object();
    ems.set("mode", g_agent.ems.mode);
    ems.set("entropy_mixin", g_agent.ems.entropyMixin ? "on" : "off");
    {
        std::lock_guard<std::mutex> lk(g_agent.ems.statusMutex);
        ems.set("last_mixin", g_agent.ems.lastMixin);
        ems.set("last_error", g_agent.ems.lastError);
    }
    ems.set("packets_mixed", static_cast<int64_t>(g_agent.ems.packetsMixed.load()));
    ems.set("packets_rejected", static_cast<int64_t>(g_agent.ems.packetsRejected.load()));
    ems.set("last_mixin_unix", g_agent.ems.lastMixinUnix.load());
    v.set("ems", std::move(ems));
    v.set("uptime_s", static_cast<int64_t>(time(nullptr) - g_agent.startedAt));
    v.set("keys_held", static_cast<int64_t>(g_agent.keys.size()));
    if (!g_agent.fips.lastError().empty())
        v.set("last_error", g_agent.fips.lastError());
    return v;
}

Value versionValue() {
    Value v = Value::object();
    v.set("agent", kAgentVersion);
    v.set("protocol", kProtocolVersion);
    v.set("product", "Veloce PQC SDK");
    v.set("vendor", "Lightrider Inc");
    v.set("fips_module_version",
          g_agent.fipsRecord.getString("fips_module_version", "5.2.1"));
    v.set("fips_certificate",
          g_agent.fipsRecord.getString("fips_certificate", "#4718"));
    std::string wolf = g_agent.fips.libVersion();
    if (!wolf.empty()) v.set("wolfssl_version", wolf);
    v.set("pqc_source_version",
          g_agent.pqcRecord.getString("source_version", ""));
    return v;
}

Value validationStatusValue() {
    Value items = Value::array();

    Value mod = Value::object();
    mod.set("item", "fips_module");
    mod.set("name", "wolfCrypt FIPS 140-3 module");
    mod.set("module_version",
            g_agent.fipsRecord.getString("fips_module_version", "5.2.1"));
    mod.set("certificate",
            g_agent.fipsRecord.getString("fips_certificate", "#4718"));
    mod.set("library", g_agent.fips.path());
    mod.set("sha256", g_agent.fips.sha256());
    mod.set("sha256_verified_before_load", g_agent.startup.fipsLoaded);
    mod.set("status_code", g_agent.fips.moduleStatus());
    mod.set("self_tests",
            g_agent.startup.castsPassed ? "power-on + CASTs passed"
                                        : "failed or not run");
    items.push(std::move(mod));

    Value ent = Value::object();
    ent.set("item", "entropy_source");
    ent.set("name", "lightrider-local");
    ent.set("source_kind", g_agent.fips.seedSourceKind());
    ent.set("hardware_source", g_agent.fips.seedSourceIsHardware());
    ent.set("rbg_construction", g_agent.fips.rbgConstruction());
    ent.set("esv_certified", false);
    ent.set("security_strength_claim",
            g_agent.fips.securityStrengthClaim());
    ent.set("health_tests_passing",
            g_agent.startup.entropyOk && g_agent.fips.ok());
    ent.set("health_tests", veloce::FipsCore::healthTestSpec());
    ent.set("note", "External seed source registered with wc_SetSeed_Cb as "
                    "the #4718 security policy requires; the module makes "
                    "no entropy claim (SP section 2.8) and legacy IG 9.3.A "
                    "applies (wolfSSL 2026-08-27). No ESV certificate is "
                    "claimed for any source; health tests are engineering "
                    "assurance, not an ESV credit");
    ent.set("health", g_agent.startup.entropyOk && g_agent.fips.ok()
                          ? "RCT + APT passing (" +
                                g_agent.fips.seedSourceKind() + ")"
                          : "failed (fail-closed)");
    items.push(std::move(ent));

    Value pqc = Value::object();
    pqc.set("item", "pqc_provider");
    pqc.set("pqc_inside_fips_boundary", false);
    Value algs = Value::array();
    algs.push("ML-KEM-768 (FIPS 203)");
    algs.push("ML-DSA-65 (FIPS 204)");
    pqc.set("algorithms", std::move(algs));
    pqc.set("validation", "provider startup self-test (PCT + negative tests); "
                          "CAVP/ACVTS algorithm testing planned; migrates "
                          "in-boundary at wolfSSL FIPS v7");
    pqc.set("library", g_agent.pqc.path());
    pqc.set("sha256", g_agent.pqc.sha256());
    pqc.set("self_test",
            g_agent.startup.pqcSelfTestPassed ? "passed" : "failed");
    items.push(std::move(pqc));

    Value mix = Value::object();
    mix.set("item", "cloud_entropy_mixin");
    mix.set("state", g_agent.ems.entropyMixin ? "on" : "off");
    mix.set("credited", false);
    mix.set("note", "verified EMS packet mixed as the SP 800-90A "
                    "instantiation nonce at DRBG re-instantiation; zero "
                    "credited entropy; the local seed source remains the "
                    "sole credit");
    items.push(std::move(mix));

    Value oe = Value::object();
    oe.set("item", "operational_environment");
    oe.set("environment",
           g_agent.fipsRecord.getString("operating_environment", ""));
    oe.set("note", "cert #4718 tested OEs are Linux/Android/RTOS per the "
                   "published SP; Windows 11 Pro/i7-1260P and Azure Linux "
                   "OEs are tested and awaiting publication (wolfSSL "
                   "2026-08-27); exact-OE claims follow the published SP");
    items.push(std::move(oe));

    Value v = Value::object();
    v.set("approved_mode", g_agent.approvedMode());
    v.set("items", std::move(items));
    return v;
}

Value cbomRecords() {
    Value v = Value::object();
    v.set("format", "veloce-cbom-records/1");
    v.set("product", "Veloce PQC SDK");
    v.set("product_version", kAgentVersion);
    v.set("generated_unix", static_cast<int64_t>(time(nullptr)));
    Value records = Value::array();
    records.push(g_agent.fipsRecord);
    records.push(g_agent.pqcRecord);
    Value runtime = Value::object();
    runtime.set("component", "veloce-agent-runtime");
    runtime.set("agent_version", kAgentVersion);
    runtime.set("approved_mode", g_agent.approvedMode());
    runtime.set("fips_library_sha256", g_agent.fips.sha256());
    runtime.set("pqc_library_sha256", g_agent.pqc.sha256());
    runtime.set("ems_enabled", g_agent.ems.mode == "enabled");
    runtime.set("cloud_entropy_mixin",
                g_agent.ems.entropyMixin ? "on" : "off");
    runtime.set("active_policy_profile", g_agent.activePolicy);
    records.push(std::move(runtime));
    v.set("records", std::move(records));
    return v;
}

// CycloneDX 1.6 export of the agent's own cryptography. Every field is one
// the bom-1.6 schema defines; Lightrider facts ride in `properties`.
Value cbomProperty(const char* name, const std::string& value) {
    Value p = Value::object();
    p.set("name", name);
    p.set("value", value);
    return p;
}

Value cbomSha256(const std::string& hex) {
    Value hashes = Value::array();
    Value h = Value::object();
    h.set("alg", "SHA-256");
    h.set("content", hex);
    hashes.push(std::move(h));
    return hashes;
}

// A version 4 UUID for the BOM serial number (an identifier, not a secret).
std::string cbomSerialNumber() {
    std::random_device rd;
    unsigned char b[16];
    for (auto& byte : b) byte = static_cast<unsigned char>(rd() & 0xff);
    b[6] = static_cast<unsigned char>((b[6] & 0x0f) | 0x40);
    b[8] = static_cast<unsigned char>((b[8] & 0x3f) | 0x80);
    char text[46];
    snprintf(text, sizeof(text),
             "urn:uuid:%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
             "%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9],
             b[10], b[11], b[12], b[13], b[14], b[15]);
    return text;
}

Value cbomCycloneDx() {
    Value bom = Value::object();
    bom.set("bomFormat", "CycloneDX");
    bom.set("specVersion", "1.6");
    bom.set("serialNumber", cbomSerialNumber());
    bom.set("version", 1);

    Value metadata = Value::object();
    char stamp[32] = "";
    time_t now = time(nullptr);
    struct tm utc {};
#ifdef _WIN32
    gmtime_s(&utc, &now);
#else
    gmtime_r(&now, &utc);
#endif
    strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &utc);
    metadata.set("timestamp", stamp);
    Value tool = Value::object();
    tool.set("type", "application");
    tool.set("name", "Veloce Agent");
    tool.set("version", kAgentVersion);
    Value supplier = Value::object();
    supplier.set("name", "Lightrider Inc");
    tool.set("supplier", std::move(supplier));
    Value toolComponents = Value::array();
    toolComponents.push(std::move(tool));
    Value tools = Value::object();
    tools.set("components", std::move(toolComponents));
    metadata.set("tools", std::move(tools));
    bom.set("metadata", std::move(metadata));

    Value comps = Value::array();
    Value dependencies = Value::array();
    auto dependencyNode = [&](const char* ref, std::vector<const char*> provides) {
        Value node = Value::object();
        node.set("ref", ref);
        if (!provides.empty()) {
            Value list = Value::array();
            for (const char* r : provides) list.push(r);
            node.set("provides", std::move(list));
        }
        dependencies.push(std::move(node));
    };

    // The FIPS module: a library, identified by its hash. The certificate is
    // a Lightrider property; the schema has no certificate field for modules.
    Value mod = Value::object();
    mod.set("type", "library");
    mod.set("bom-ref", "veloce-fips-module");
    mod.set("name", "wolfCrypt FIPS 140-3 module");
    mod.set("version",
            g_agent.fipsRecord.getString("fips_module_version", "5.2.1"));
    mod.set("hashes", cbomSha256(g_agent.fips.sha256()));
    Value modProps = Value::array();
    modProps.push(cbomProperty(
        "veloce:fips-certificate",
        g_agent.fipsRecord.getString("fips_certificate", "#4718")));
    modProps.push(cbomProperty(
        "veloce:validation-claim",
        g_agent.fipsRecord.getString("validation_claim", "")));
    mod.set("properties", std::move(modProps));
    comps.push(std::move(mod));
    dependencyNode("veloce-fips-module", {});

    // The PQC provider runs beside the FIPS boundary and provides the two
    // post-quantum algorithms.
    Value provider = Value::object();
    provider.set("type", "library");
    provider.set("bom-ref", "veloce-pqc-provider");
    provider.set("name", "Veloce PQC provider");
    provider.set("version", g_agent.pqcRecord.getString("source_version", ""));
    provider.set("hashes", cbomSha256(g_agent.pqc.sha256()));
    Value providerProps = Value::array();
    providerProps.push(cbomProperty("veloce:pqc-inside-fips-boundary", "false"));
    provider.set("properties", std::move(providerProps));
    comps.push(std::move(provider));
    dependencyNode("veloce-pqc-provider", {"veloce-ml-kem-768", "veloce-ml-dsa-65"});

    auto algoComp = [&](const char* ref, const char* name, const char* primitive,
                        const char* param, const char* oid,
                        std::vector<const char*> functions) {
        Value c = Value::object();
        c.set("type", "cryptographic-asset");
        c.set("bom-ref", ref);
        c.set("name", name);
        Value cp = Value::object();
        cp.set("assetType", "algorithm");
        Value ap = Value::object();
        ap.set("primitive", primitive);
        ap.set("parameterSetIdentifier", param);
        ap.set("executionEnvironment", "software-plain-ram");
        Value levels = Value::array();
        levels.push("none");  // outside the boundary of the FIPS certificate
        ap.set("certificationLevel", std::move(levels));
        Value fns = Value::array();
        for (const char* f : functions) fns.push(f);
        ap.set("cryptoFunctions", std::move(fns));
        ap.set("nistQuantumSecurityLevel", 3);
        cp.set("algorithmProperties", std::move(ap));
        cp.set("oid", oid);
        c.set("cryptoProperties", std::move(cp));
        comps.push(std::move(c));
        dependencyNode(ref, {});
    };
    algoComp("veloce-ml-kem-768", "ML-KEM-768", "kem", "768",
             "2.16.840.1.101.3.4.4.2", {"keygen", "encapsulate", "decapsulate"});
    algoComp("veloce-ml-dsa-65", "ML-DSA-65", "signature", "65",
             "2.16.840.1.101.3.4.3.18", {"keygen", "sign", "verify"});

    Value ent = Value::object();
    ent.set("type", "cryptographic-asset");
    ent.set("bom-ref", "veloce-drbg-seed");
    ent.set("name", "DRBG seed: Lightrider local entropy provider (" +
                        g_agent.fips.seedSourceKind() +
                        " + SP 800-90B RCT/APT health tests)");
    Value entProps = Value::object();
    entProps.set("assetType", "related-crypto-material");
    Value seed = Value::object();
    seed.set("type", "seed");
    entProps.set("relatedCryptoMaterialProperties", std::move(seed));
    ent.set("cryptoProperties", std::move(entProps));
    comps.push(std::move(ent));
    dependencyNode("veloce-drbg-seed", {});

    bom.set("components", std::move(comps));
    bom.set("dependencies", std::move(dependencies));
    return bom;
}

// ------------------------------------------------------------------ server

// A byte-stream abstraction shared by UNIX sockets and Windows named pipes.
#ifdef _WIN32
using ConnectionHandle = HANDLE;
#else
using ConnectionHandle = int;
#endif

bool writeExact(ConnectionHandle connection, const void* data, size_t len) {
    size_t off = 0;
    while (off < len) {
#ifdef _WIN32
        DWORD written = 0;
        DWORD remaining = static_cast<DWORD>(
            std::min(len - off, static_cast<size_t>(0xffffffffu)));
        BOOL ok = WriteFile(connection,
                            static_cast<const char*>(data) + off,
                            remaining, &written, nullptr);
        if (!ok || written == 0) return false;
        size_t n = written;
#else
        ssize_t n = write(connection, static_cast<const char*>(data) + off,
                          len - off);
        if (n <= 0) return false;
#endif
        off += static_cast<size_t>(n);
    }
    return true;
}

bool recvExact(ConnectionHandle connection, void* buf, size_t len) {
    size_t off = 0;
    while (off < len) {
#ifdef _WIN32
        DWORD received = 0;
        DWORD remaining = static_cast<DWORD>(
            std::min(len - off, static_cast<size_t>(0xffffffffu)));
        BOOL ok = ReadFile(connection, static_cast<char*>(buf) + off,
                           remaining, &received, nullptr);
        if (!ok || received == 0) return false;
        size_t n = received;
#else
        ssize_t n = read(connection, static_cast<char*>(buf) + off, len - off);
        if (n <= 0) return false;
#endif
        off += static_cast<size_t>(n);
    }
    return true;
}

bool sendFrame(ConnectionHandle connection, const std::string& payload) {
    uint32_t len = static_cast<uint32_t>(payload.size());
    unsigned char header[4] = {
        static_cast<unsigned char>((len >> 24) & 0xff),
        static_cast<unsigned char>((len >> 16) & 0xff),
        static_cast<unsigned char>((len >> 8) & 0xff),
        static_cast<unsigned char>(len & 0xff),
    };
    return writeExact(connection, header, sizeof(header)) &&
           writeExact(connection, payload.data(), payload.size());
}

void closeConnection(ConnectionHandle connection) {
#ifdef _WIN32
    FlushFileBuffers(connection);
    DisconnectNamedPipe(connection);
    CloseHandle(connection);
#else
    close(connection);
#endif
}

Value errorValue(const std::string& code, const std::string& message) {
    Value e = Value::object();
    e.set("code", code);
    e.set("message", message);
    return e;
}

// Returns ok flag; fills result or error.
bool dispatch(const std::string& op, const Value& params, Value& result,
              Value& error) {
    auto needApproved = [&]() -> bool {
        if (g_agent.approvedMode()) return true;
        error = errorValue("degraded",
                           "agent is fail-closed (entropy, self-test or "
                           "module failure); crypto services refused");
        return false;
    };
    auto getB64 = [&](const char* key, std::vector<uint8_t>& out) -> bool {
        const Value* v = params.find(key);
        if (!v || !v->isString() || !vjson::b64decode(v->asString(), out)) {
            error = errorValue("bad_request",
                               std::string("missing or invalid base64 "
                                           "parameter: ") + key);
            return false;
        }
        return true;
    };

    if (op == "initialize" || op == "health") {
        result = healthValue();
        if (op == "initialize") result.set("initialized", true);
        return true;
    }
    if (op == "version") {
        result = versionValue();
        return true;
    }
    if (op == "list_policy_profiles") {
        result = Value::object();
        result.set("active", g_agent.activePolicy);
        result.set("profiles", policyProfiles());
        return true;
    }
    if (op == "list_crypto_providers") {
        result = Value::object();
        Value arr = Value::array();
        Value m = Value::object();
        m.set("name", "wolfCrypt FIPS 140-3 module");
        m.set("kind", "fips_module");
        m.set("certificate",
              g_agent.fipsRecord.getString("fips_certificate", "#4718"));
        m.set("library", g_agent.fips.path());
        m.set("sha256", g_agent.fips.sha256());
        arr.push(std::move(m));
        Value p = Value::object();
        p.set("name", "Veloce PQC provider");
        p.set("kind", "pqc_provider");
        p.set("pqc_inside_fips_boundary", false);
        p.set("library", g_agent.pqc.path());
        p.set("sha256", g_agent.pqc.sha256());
        arr.push(std::move(p));
        result.set("providers", std::move(arr));
        return true;
    }
    if (op == "list_entropy_providers") {
        result = Value::object();
        Value arr = Value::array();
        Value w = Value::object();
        w.set("name", "lightrider-local");
        w.set("type", g_agent.fips.seedSourceIsHardware()
                          ? "CPU RDSEED hardware entropy + SP 800-90B "
                            "RCT/APT health tests"
                          : "OS DRBG output (SP 800-90C RBGC chain, "
                            "unvalidated) + RCT/APT sanity check");
        w.set("source_kind", g_agent.fips.seedSourceKind());
        w.set("hardware_source", g_agent.fips.seedSourceIsHardware());
        w.set("rbg_construction", g_agent.fips.rbgConstruction());
        w.set("esv_certified", false);
        w.set("security_strength_claim",
              g_agent.fips.securityStrengthClaim());
        w.set("health_tests_passing",
              g_agent.startup.entropyOk && g_agent.fips.ok());
        w.set("credited", true);
        w.set("drbg", "SP 800-90A Hash_DRBG (SHA-256), 256-bit strength");
        w.set("health_tests", veloce::FipsCore::healthTestSpec());
        w.set("seed_blocks_verified",
              static_cast<int64_t>(veloce::FipsCore::seedBlocksVerified()));
        w.set("seed_bytes_verified",
              static_cast<int64_t>(veloce::FipsCore::seedBytesVerified()));
        w.set("seed_health_failures",
              static_cast<int64_t>(veloce::FipsCore::seedHealthFailures()));
        w.set("last_seed_unix", veloce::FipsCore::lastSeedUnix());
        w.set("health", g_agent.startup.entropyOk && g_agent.fips.ok()
                            ? "ok" : "failed");
        arr.push(std::move(w));
        Value c = Value::object();
        c.set("name", "cloud-entropy-mixin");
        c.set("type", "EMS-delivered entropy packet, verified and mixed as "
                      "the SP 800-90A instantiation nonce");
        c.set("esv_certified", false);
        c.set("credited", false);
        c.set("ems_mode", g_agent.ems.mode);
        c.set("state", g_agent.ems.entropyMixin ? "on" : "off");
        c.set("endpoint", g_agent.ems.endpointHost());
        c.set("policy", g_agent.ems.policy);
        c.set("verification_alg", g_agent.ems.verificationAlg());
        c.set("mixing_method", "DRBG re-instantiation with fresh seed-source "
                               "entropy plus the packet as nonce (wc_InitRngNonce); "
                               "zero credited entropy");
        c.set("interval_s", static_cast<int64_t>(g_agent.ems.intervalS));
        c.set("packet_bytes", static_cast<int64_t>(g_agent.ems.bytes));
        c.set("packets_mixed", static_cast<int64_t>(g_agent.ems.packetsMixed.load()));
        c.set("packets_rejected", static_cast<int64_t>(g_agent.ems.packetsRejected.load()));
        c.set("last_mixin_unix", g_agent.ems.lastMixinUnix.load());
        c.set("last_attempt_unix", g_agent.ems.lastAttemptUnix.load());
        c.set("last_quality_score", static_cast<int64_t>(g_agent.ems.lastQuality.load()));
        {
            std::lock_guard<std::mutex> lk(g_agent.ems.statusMutex);
            c.set("last_mixin", g_agent.ems.lastMixin);
            c.set("last_error", g_agent.ems.lastError);
            c.set("last_pool", g_agent.ems.lastPool);
            c.set("last_request_id", g_agent.ems.lastRequestId);
            c.set("last_verification", g_agent.ems.lastVerification);
        }
        arr.push(std::move(c));
        result.set("providers", std::move(arr));
        return true;
    }
    if (op == "validation_status") {
        result = validationStatusValue();
        return true;
    }
    if (op == "approved_mode_status") {
        result = Value::object();
        result.set("approved", g_agent.approvedMode());
        result.set("fips_module_status", g_agent.fips.moduleStatus());
        result.set("detail", g_agent.approvedMode()
                                 ? "module, entropy, DRBG and PQC self-tests "
                                   "all passing"
                                 : g_agent.fips.lastError().empty()
                                       ? g_agent.startup.detail
                                       : g_agent.fips.lastError());
        return true;
    }
    if (op == "run_fips_self_tests") {
        result = Value::object();
        std::string err;
        bool casts = g_agent.fips.runCasts(err);
        result.set("casts", casts ? "pass" : "fail: " + err);
        if (casts) g_agent.startup.castsPassed = true;
        std::string edetail;
        bool eok = g_agent.fips.entropySelfTest(edetail);
        result.set("entropy_health", eok ? "pass: " + edetail
                                         : "fail: " + edetail);
        std::string perr;
        bool pqc = g_agent.approvedMode()
                       ? g_agent.pqc.selfTest(g_agent.randFn(), perr)
                       : false;
        result.set("pqc_self_test",
                   pqc ? "pass" : "fail: " + (perr.empty() ? "skipped "
                       "(degraded)" : perr));
        result.set("module_status", g_agent.fips.moduleStatus());
        if (!casts || !eok) {
            g_agent.recordError("self-test failure: " + err + " " + edetail);
        }
        return true;
    }
    if (op == "mlkem_generate_keypair") {
        if (!needApproved()) return false;
        int64_t ps = params.getInt("parameter_set", 768);
        if (ps != 768) {
            error = errorValue("bad_request",
                               "V1 supports ML-KEM-768 only (default)");
            return false;
        }
        std::vector<uint8_t> pub, priv;
        std::string err;
        if (!g_agent.pqc.mlkemKeygen(g_agent.randFn(), pub, priv, err)) {
            g_agent.recordError(err);
            error = errorValue("crypto_error", err);
            return false;
        }
        uint8_t hr[16];
        if (!g_agent.fips.randomBytes(hr, sizeof(hr))) {
            error = errorValue("degraded", "DRBG unavailable");
            return false;
        }
        veloce::KeyEntry e;
        e.algorithm = "ML-KEM";
        e.parameterSet = 768;
        e.pub = pub;
        e.priv = std::move(priv);
        std::string handle = g_agent.keys.put(std::move(e), hr);
        result = Value::object();
        result.set("public_key", vjson::b64encode(pub));
        result.set("private_key_handle", handle);
        result.set("parameter_set", 768);
        return true;
    }
    if (op == "mlkem_encapsulate") {
        if (!needApproved()) return false;
        std::vector<uint8_t> pub;
        if (!getB64("public_key", pub)) return false;
        std::vector<uint8_t> ct, ss;
        std::string err;
        if (!g_agent.pqc.mlkemEncapsulate(g_agent.randFn(), pub, ct, ss,
                                          err)) {
            g_agent.recordError(err);
            error = errorValue("crypto_error", err);
            return false;
        }
        result = Value::object();
        result.set("ciphertext", vjson::b64encode(ct));
        result.set("shared_secret", vjson::b64encode(ss));
        veloce::zeroize(ss);
        return true;
    }
    if (op == "mlkem_decapsulate") {
        if (!needApproved()) return false;
        std::string handle = params.getString("private_key_handle");
        veloce::KeyEntry e;
        if (!g_agent.keys.get(handle, e) || e.algorithm != "ML-KEM") {
            error = errorValue("invalid_handle", "unknown ML-KEM key handle");
            return false;
        }
        std::vector<uint8_t> ct;
        if (!getB64("ciphertext", ct)) return false;
        std::vector<uint8_t> ss;
        std::string err;
        bool ok = g_agent.pqc.mlkemDecapsulate(e.priv, ct, ss, err);
        veloce::zeroize(e.priv);
        if (!ok) {
            g_agent.recordError(err);
            error = errorValue("crypto_error", err);
            return false;
        }
        result = Value::object();
        result.set("shared_secret", vjson::b64encode(ss));
        veloce::zeroize(ss);
        return true;
    }
    if (op == "mldsa_generate_keypair") {
        if (!needApproved()) return false;
        int64_t ps = params.getInt("parameter_set", 65);
        if (ps != 65) {
            error = errorValue("bad_request",
                               "V1 supports ML-DSA-65 only (default)");
            return false;
        }
        std::vector<uint8_t> pub, priv;
        std::string err;
        if (!g_agent.pqc.mldsaKeygen(g_agent.randFn(), pub, priv, err)) {
            g_agent.recordError(err);
            error = errorValue("crypto_error", err);
            return false;
        }
        uint8_t hr[16];
        if (!g_agent.fips.randomBytes(hr, sizeof(hr))) {
            error = errorValue("degraded", "DRBG unavailable");
            return false;
        }
        veloce::KeyEntry e;
        e.algorithm = "ML-DSA";
        e.parameterSet = 65;
        e.pub = pub;
        e.priv = std::move(priv);
        std::string handle = g_agent.keys.put(std::move(e), hr);
        result = Value::object();
        result.set("public_key", vjson::b64encode(pub));
        result.set("private_key_handle", handle);
        result.set("parameter_set", 65);
        return true;
    }
    if (op == "mldsa_sign") {
        if (!needApproved()) return false;
        std::string handle = params.getString("private_key_handle");
        veloce::KeyEntry e;
        if (!g_agent.keys.get(handle, e) || e.algorithm != "ML-DSA") {
            error = errorValue("invalid_handle", "unknown ML-DSA key handle");
            return false;
        }
        std::vector<uint8_t> msg;
        if (!getB64("message", msg)) return false;
        std::vector<uint8_t> sig;
        std::string err;
        bool ok = g_agent.pqc.mldsaSign(g_agent.randFn(), e.priv, e.pub, msg,
                                        sig, err);
        veloce::zeroize(e.priv);
        if (!ok) {
            g_agent.recordError(err);
            error = errorValue("crypto_error", err);
            return false;
        }
        result = Value::object();
        result.set("signature", vjson::b64encode(sig));
        return true;
    }
    if (op == "mldsa_verify") {
        if (!needApproved()) return false;
        std::vector<uint8_t> pub, msg, sig;
        if (!getB64("public_key", pub) || !getB64("message", msg) ||
            !getB64("signature", sig))
            return false;
        bool valid = false;
        std::string err;
        if (!g_agent.pqc.mldsaVerify(pub, msg, sig, valid, err)) {
            error = errorValue("crypto_error", err);
            return false;
        }
        result = Value::object();
        result.set("valid", valid);
        return true;
    }
    if (op == "configure_hybrid_tls") {
        std::string policy =
            params.getString("policy", "LIGHTRIDER_PQC_TRANSITION");
        Value profiles = policyProfiles();
        const Value* found = nullptr;
        for (const auto& p : profiles.items()) {
            if (p.getString("name") == policy) { found = &p; break; }
        }
        if (!found) {
            error = errorValue("bad_request", "unknown policy profile: " +
                                                  policy);
            return false;
        }
        g_agent.activePolicy = policy;
        result = Value::object();
        result.set("policy", policy);
        result.set("tls_version", found->getString("tls_version"));
        result.set("group", found->getString("group"));
        result.set("classical_fallback", found->getBool("classical_fallback"));
        result.set("note", "policy stored for the agent TLS data plane and "
                           "sample client/server (examples/)");
        return true;
    }
    if (op == "export_cbom") {
        std::string format = params.getString("format", "records");
        if (format == "records") {
            result = cbomRecords();
        } else if (format == "cyclonedx") {
            result = cbomCycloneDx();
        } else {
            error = errorValue("bad_request",
                               "format must be records or cyclonedx");
            return false;
        }
        return true;
    }
    if (op == "generate_diagnostic_bundle") {
        std::string path = params.getString("path");
        if (path.empty()) path = defaultDiagnosticPath();
        Value bundle = Value::object();
        bundle.set("product", "Veloce PQC SDK diagnostic bundle");
        bundle.set("generated_unix", static_cast<int64_t>(time(nullptr)));
        bundle.set("version", versionValue());
        bundle.set("health", healthValue());
        bundle.set("validation_status", validationStatusValue());
        Value errs = Value::array();
        {
            std::lock_guard<std::mutex> lk(g_agent.errMutex);
            for (const auto& e : g_agent.recentErrors) errs.push(e);
        }
        bundle.set("recent_errors", std::move(errs));
        bundle.set("redaction",
                   "bundle contains metadata only: no keys, seeds, "
                   "passwords, tokens or customer plaintext");
        std::string text = bundle.dump();
        std::string writeError;
        if (!writePrivateFile(path, text, writeError)) {
            error = errorValue("internal", writeError);
            return false;
        }
        result = Value::object();
        result.set("path", path);
        result.set("bytes", static_cast<int64_t>(text.size()));
        return true;
    }
    if (op == "set_entropy_mixin") {
        if (g_agent.ems.mode != "enabled") {
            error = errorValue("ems_disabled",
                               "EMS is disabled; enable ems.mode in the "
                               "agent configuration first (default off, "
                               "zero network traffic)");
            return false;
        }
        const Value* en = params.find("enabled");
        if (!en || !en->isBool()) {
            error = errorValue("bad_request", "enabled (bool) required");
            return false;
        }
        g_agent.ems.entropyMixin = en->asBool();
        if (g_agent.ems.entropyMixin) {
            std::lock_guard<std::mutex> lk(g_agent.ems.statusMutex);
            g_agent.ems.lastMixin =
                "pending: fetching the first packet; local operation "
                "unaffected (fail-safe)";
            g_agent.ems.fetchNow = true;
        }
        result = Value::object();
        result.set("entropy_mixin", g_agent.ems.entropyMixin ? "on" : "off");
        {
            std::lock_guard<std::mutex> lk(g_agent.ems.statusMutex);
            result.set("last_mixin", g_agent.ems.lastMixin);
        }
        return true;
    }
    if (op == "set_ems_mode") {
        const Value* en = params.find("enabled");
        if (!en || !en->isBool()) {
            error = errorValue("bad_request", "enabled (bool) required");
            return false;
        }
        if (en->asBool()) {
            if (g_agent.ems.endpoint.empty() || g_agent.ems.pubkeyHex.empty()) {
                error = errorValue("ems_unconfigured",
                                   "ems.endpoint and ems.pubkey_hex must be "
                                   "set in the agent configuration before "
                                   "EMS can be enabled");
                return false;
            }
            g_agent.ems.mode = "enabled";
            g_agent.ems.enabled = true;
        } else {
            g_agent.ems.mode = "disabled";
            g_agent.ems.enabled = false;
            g_agent.ems.entropyMixin = false;
        }
        result = Value::object();
        result.set("ems_mode", g_agent.ems.mode);
        result.set("entropy_mixin", g_agent.ems.entropyMixin ? "on" : "off");
        result.set("endpoint", g_agent.ems.endpointHost());
        return true;
    }
    if (op == "release_key") {
        std::string handle = params.getString("private_key_handle");
        if (!g_agent.keys.release(handle)) {
            error = errorValue("invalid_handle", "unknown key handle");
            return false;
        }
        result = Value::object();
        result.set("released", true);
        return true;
    }
    if (op == "shutdown") {
        result = Value::object();
        result.set("stopping", true);
        g_agent.stopping = true;
#ifdef _WIN32
        // Wake a possibly blocked ConnectNamedPipe. Retry covers the short
        // interval between handing one client to a worker and creating the
        // next listening instance.
        for (int attempt = 0; attempt < 50; ++attempt) {
            HANDLE wake = CreateFileA(
                g_agent.socketPath.c_str(), GENERIC_READ | GENERIC_WRITE,
                0, nullptr, OPEN_EXISTING, 0, nullptr);
            if (wake != INVALID_HANDLE_VALUE) {
                CloseHandle(wake);
                break;
            }
            Sleep(10);
        }
#else
        if (g_agent.listenFd >= 0) shutdown(g_agent.listenFd, SHUT_RDWR);
#endif
        return true;
    }
    error = errorValue("unknown_op", "unsupported operation: " + op);
    return false;
}

void serveConnection(ConnectionHandle fd) {
    while (!g_agent.stopping) {
        unsigned char header[4] = {};
        if (!recvExact(fd, header, sizeof(header))) break;
        uint32_t len = (static_cast<uint32_t>(header[0]) << 24) |
                       (static_cast<uint32_t>(header[1]) << 16) |
                       (static_cast<uint32_t>(header[2]) << 8) |
                       static_cast<uint32_t>(header[3]);
        if (len == 0 || len > kMaxFrame) break;
        std::string payload(len, '\0');
        if (!recvExact(fd, payload.data(), len)) break;

        Value resp = Value::object();
        resp.set("v", kProtocolVersion);
        try {
            Value req = vjson::Parser::parse(payload);
            resp.set("id", req.getInt("id", 0));
            if (req.getInt("v", 0) != kProtocolVersion) {
                resp.set("ok", false);
                resp.set("error",
                         errorValue("bad_request", "unsupported protocol "
                                                   "version"));
                sendFrame(fd, resp.dump());
                break;
            }
            std::string op = req.getString("op");
            const Value* params = req.find("params");
            Value empty = Value::object();
            Value result, errv;
            bool ok = dispatch(op, params ? *params : empty, result, errv);
            resp.set("ok", ok);
            if (ok) resp.set("result", std::move(result));
            else resp.set("error", std::move(errv));
            if (!sendFrame(fd, resp.dump())) break;
        } catch (const std::exception& ex) {
            resp.set("ok", false);
            resp.set("error", errorValue("bad_request",
                                         std::string("parse error: ") +
                                             ex.what()));
            sendFrame(fd, resp.dump());
            break;
        }
    }
    closeConnection(fd);
}

bool peerAuthorized(ConnectionHandle fd) {
#ifdef _WIN32
    // The named pipe is created with a protected ACL for the agent identity,
    // SYSTEM, and local administrators. Authorization is therefore decided by
    // the kernel before ConnectNamedPipe succeeds.
    return fd != INVALID_HANDLE_VALUE;
#elif defined(__APPLE__)
    uid_t uid = 0;
    gid_t gid = 0;
    if (getpeereid(fd, &uid, &gid) != 0) return false;
    (void)gid;
    return uid == geteuid() || uid == 0;
#else
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0)
        return false;
    return cred.uid == geteuid() || cred.uid == 0;
#endif
}

// ---------------------------------------------------------- cloud mix-in
// Background worker (spec 6): while EMS is enabled and the mix-in is on,
// fetch a signed packet at the configured interval, verify the receipt
// (pinned key, freshness, health flags), and re-instantiate the DRBG with
// fresh seed-source entropy plus the packet as nonce. Any failure records
// the reason and leaves local operation untouched (fail-safe). While EMS is
// disabled the worker holds no network socket.
void setEmsStatus(const std::string& lastMixin, const std::string& lastError) {
    std::lock_guard<std::mutex> lk(g_agent.ems.statusMutex);
    if (!lastMixin.empty()) g_agent.ems.lastMixin = lastMixin;
    g_agent.ems.lastError = lastError;
}

void rejectPacket(const std::string& reason) {
    g_agent.ems.packetsRejected.fetch_add(1);
    setEmsStatus("", reason);
    g_agent.recordError("EMS packet rejected: " + reason);
}

void performEmsMixin(veloce::EmsClient& client) {
    g_agent.ems.lastAttemptUnix = static_cast<int64_t>(time(nullptr));
    std::string nonce = std::to_string(time(nullptr)) + "-" +
                        std::to_string(g_agent.ems.packetsMixed.load() +
                                       g_agent.ems.packetsRejected.load());
    veloce::EmsFetch fetch = client.requestEntropy(
        static_cast<uint32_t>(g_agent.ems.bytes), g_agent.ems.policy,
        g_agent.ems.apiKey, g_agent.ems.applicationId, nonce, 15);
    if (!fetch.ok) {
        rejectPacket(fetch.error);
        return;
    }
    const veloce::EmsReceipt& r = fetch.receipt;
    if (r.outputBytes != fetch.bytes.size() ||
        fetch.bytes.size() != static_cast<size_t>(g_agent.ems.bytes)) {
        rejectPacket("packet length does not match the receipt");
        return;
    }
    if (!r.rctPass || !r.aptPass) {
        rejectPacket("receipt reports failed source health tests");
        return;
    }
    if (r.rawEntropyStored) {
        rejectPacket("receipt claims raw entropy was stored");
        return;
    }
    if (r.qualityScore < g_agent.ems.minQuality) {
        rejectPacket("quality score below the configured minimum");
        return;
    }
    int64_t nowNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count();
    int64_t ageNs = nowNs - static_cast<int64_t>(r.timestampNs);
    if (ageNs < 0) ageNs = -ageNs;
    if (r.timestampNs == 0 || ageNs > static_cast<int64_t>(g_agent.ems.maxAgeS) * 1000000000LL) {
        rejectPacket("receipt timestamp outside the freshness window");
        return;
    }
    std::vector<uint8_t> pubkey;
    if (!veloce::EmsClient::hexDecode(g_agent.ems.pubkeyHex, pubkey)) {
        rejectPacket("pinned EMS public key is not valid hex");
        return;
    }
    std::vector<uint8_t> canonical(r.canonical.begin(), r.canonical.end());
    bool valid = false;
    std::string verr;
    if (r.signatureAlg == "Ed25519") {
        if (!g_agent.pqc.ed25519Verify(pubkey, canonical, r.signature, valid, verr)) {
            rejectPacket("Ed25519 verification error: " + verr);
            return;
        }
    } else if (r.signatureAlg == "ML-DSA-65") {
        if (!g_agent.pqc.mldsaVerify(pubkey, canonical, r.signature, valid, verr)) {
            rejectPacket("ML-DSA-65 verification error: " + verr);
            return;
        }
    } else {
        rejectPacket("unsupported receipt signature algorithm " + r.signatureAlg);
        return;
    }
    if (!valid) {
        rejectPacket("receipt signature does not verify against the pinned key");
        return;
    }
    std::string mixErr;
    if (!g_agent.fips.reinstantiateWithNonce(fetch.bytes, mixErr)) {
        std::memset(fetch.bytes.data(), 0, fetch.bytes.size());
        rejectPacket("DRBG mix-in failed: " + mixErr);
        return;
    }
    std::memset(fetch.bytes.data(), 0, fetch.bytes.size());
    g_agent.ems.packetsMixed.fetch_add(1);
    g_agent.ems.lastMixinUnix = static_cast<int64_t>(time(nullptr));
    g_agent.ems.lastQuality = r.qualityScore;
    {
        std::lock_guard<std::mutex> lk(g_agent.ems.statusMutex);
        g_agent.ems.lastPool = r.poolId;
        g_agent.ems.lastRequestId = r.requestId;
        g_agent.ems.lastVerification = r.signatureAlg + " receipt signature verified "
                                       "against the pinned key; freshness and "
                                       "health flags checked";
        g_agent.ems.lastMixin = "verified packet " + r.requestId + " mixed as DRBG nonce";
        g_agent.ems.lastError.clear();
    }
}

void emsMixinLoop() {
    veloce::EmsClient client(g_agent.fips);
    bool configured = false;
    int64_t nextDue = 0;
    while (!g_agent.stopping) {
        bool active = g_agent.ems.enabled && g_agent.ems.entropyMixin &&
                      g_agent.approvedMode();
        int64_t now = static_cast<int64_t>(time(nullptr));
        if (active && (g_agent.ems.fetchNow.exchange(false) || now >= nextDue)) {
            if (!configured) {
                std::string cerr;
                configured = client.configure(g_agent.ems.endpoint,
                                              g_agent.ems.caFile, cerr);
                if (!configured) rejectPacket("EMS client configuration failed: " + cerr);
            }
            if (configured) performEmsMixin(client);
            nextDue = now + g_agent.ems.intervalS;
        }
        for (int i = 0; i < 4 && !g_agent.stopping; i++)
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
}

void printBanner(bool quiet) {
    std::string status = std::string("FIPS 140-3 ") +
        g_agent.fipsRecord.getString("fips_certificate", "#4718") +
        " | entropy: " +
        (g_agent.startup.entropyOk && g_agent.fips.ok()
             ? (g_agent.fips.seedSourceIsHardware()
                    ? std::string("RDSEED (health-tested)")
                    : std::string("OS DRBG (unvalidated chain)"))
             : std::string("FAILED")) +
        " | approved mode: " + (g_agent.approvedMode() ? "on" : "off");
    std::string line1 = std::string("Lightrider Inc -- Veloce PQC SDK v") +
                        kAgentVersion;
#ifdef _WIN32
    OutputDebugStringA((line1 + "\n" + status + "\n").c_str());
#else
    syslog(LOG_INFO, "%s", line1.c_str());
    syslog(LOG_INFO, "%s", status.c_str());
#endif
    bool noBanner = getenv("VELOCE_NO_BANNER") &&
                    std::string(getenv("VELOCE_NO_BANNER")) == "1";
#ifdef _WIN32
    bool terminal = _isatty(_fileno(stdout)) != 0;
#else
    bool terminal = isatty(STDOUT_FILENO) != 0;
#endif
    if (quiet || noBanner || !terminal) return;
    printf("%s%s\n%s\n", kBanner, line1.c_str(), status.c_str());
    fflush(stdout);
}

} // namespace

int main(int argc, char** argv) {
    std::string configPath;
    bool quiet = false;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--config" && i + 1 < argc) configPath = argv[++i];
        else if (a == "--quiet") quiet = true;
    }
    if (configPath.empty()) {
        const char* env = getenv("VELOCE_CONFIG");
        if (env) configPath = env;
    }
#ifndef _WIN32
    openlog("veloce-agent", LOG_PID, LOG_DAEMON);
#endif

    Value cfg = configPath.empty() ? Value::object()
                                   : loadJsonFile(configPath);
#ifdef _WIN32
    g_agent.socketPath = cfg.getString("pipe", defaultSocketPath());
#else
    g_agent.socketPath = cfg.getString("socket", defaultSocketPath());
#endif
    std::string fipsLib = cfg.getString("fips_lib");
    std::string fipsRecordPath = cfg.getString("fips_record");
    std::string pqcLib = cfg.getString("pqc_lib");
    std::string pqcRecordPath = cfg.getString("pqc_record");
    if (const Value* ems = cfg.find("ems")) {
        g_agent.ems.mode = ems->getString("mode", "disabled");
        g_agent.ems.enabled = (g_agent.ems.mode == "enabled");
        g_agent.ems.endpoint = ems->getString("endpoint", "");
        g_agent.ems.apiKey = ems->getString("api_key", "");
        g_agent.ems.policy = ems->getString("policy", "fastest_available");
        g_agent.ems.pubkeyHex = ems->getString("pubkey_hex", "");
        g_agent.ems.caFile = ems->getString("ca_file", "");
        g_agent.ems.applicationId =
            ems->getString("application_id", "veloce-agent");
        g_agent.ems.intervalS = static_cast<int>(ems->getInt("interval_s", 60));
        g_agent.ems.bytes = static_cast<int>(ems->getInt("bytes", 64));
        g_agent.ems.maxAgeS = static_cast<int>(ems->getInt("max_age_s", 300));
        g_agent.ems.minQuality = static_cast<int>(ems->getInt("min_quality", 0));
        if (g_agent.ems.intervalS < 1) g_agent.ems.intervalS = 1;
        if (g_agent.ems.bytes < 16 || g_agent.ems.bytes > 4096) g_agent.ems.bytes = 64;
        g_agent.ems.entropyMixin =
            ems->getString("entropy_mixin", "off") == "on";
        if (g_agent.ems.entropyMixin) g_agent.ems.fetchNow = true;
    }
    // Seed source (spec 5.1): "rdseed" (default, hardware) or "os-drbg"
    // (explicit opt-in, unvalidated SP 800-90C chain). No fallback.
    std::string entropySource = "rdseed";
    if (const Value* ent = cfg.find("entropy"))
        entropySource = ent->getString("source", "rdseed");
    g_agent.startedAt = time(nullptr);

    if (!fipsRecordPath.empty())
        g_agent.fipsRecord = loadJsonFile(fipsRecordPath);
    if (!pqcRecordPath.empty())
        g_agent.pqcRecord = loadJsonFile(pqcRecordPath);

    // Startup sequence (spec 5): every failure leaves the agent serving
    // status ops in a fail-closed degraded state.
    std::string err;
    if (fipsLib.empty()) {
        g_agent.startup.detail = "no fips_lib configured";
        g_agent.recordError(g_agent.startup.detail);
    } else if (!g_agent.fips.load(fipsLib,
                                  g_agent.fipsRecord.getString("sha256"),
                                  err)) {
        g_agent.startup.detail = err;
        g_agent.recordError(err);
    } else {
        g_agent.startup.fipsLoaded = true;
        if (!g_agent.fips.setSeedSource(entropySource, err)) {
            g_agent.startup.detail = err;
            g_agent.recordError(err);
        } else if (!g_agent.fips.start(err)) {
            g_agent.startup.detail = err;
            g_agent.recordError(err);
        } else {
            g_agent.startup.entropyOk = true;
            g_agent.startup.drbgOk = true;
            if (!g_agent.fips.runCasts(err)) {
                g_agent.startup.detail = err;
                g_agent.recordError(err);
            } else {
                g_agent.startup.castsPassed = true;
            }
        }
    }
    if (g_agent.startup.castsPassed) {
        if (pqcLib.empty()) {
            g_agent.startup.detail = "no pqc_lib configured";
            g_agent.recordError(g_agent.startup.detail);
        } else if (!g_agent.pqc.load(pqcLib,
                                     g_agent.pqcRecord.getString("sha256"),
                                     err)) {
            g_agent.startup.detail = err;
            g_agent.recordError(err);
        } else {
            g_agent.startup.pqcLoaded = true;
            if (!g_agent.pqc.selfTest(g_agent.randFn(), err)) {
                g_agent.startup.pqcSelfTestPassed = false;
                g_agent.startup.detail = err;
                g_agent.recordError(err);
            } else {
                g_agent.startup.pqcSelfTestPassed = true;
            }
        }
    }

    printBanner(quiet);

    // Cloud mix-in worker (spec 6): idle while EMS is disabled, so it holds
    // no network socket in the default configuration.
    std::thread emsWorker(emsMixinLoop);

#ifdef _WIN32
    int wideSize = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                       g_agent.socketPath.c_str(), -1,
                                       nullptr, 0);
    if (wideSize <= 0) {
        fprintf(stderr, "veloce-agent: invalid UTF-8 named-pipe path\n");
        return 1;
    }
    std::wstring pipePath(static_cast<size_t>(wideSize), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                        g_agent.socketPath.c_str(), -1,
                        pipePath.data(), wideSize);

    HANDLE processToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &processToken)) {
        fprintf(stderr, "veloce-agent: cannot read process token (%lu)\n",
                static_cast<unsigned long>(GetLastError()));
        return 1;
    }
    DWORD tokenBytes = 0;
    GetTokenInformation(processToken, TokenUser, nullptr, 0, &tokenBytes);
    std::vector<unsigned char> tokenBuffer(tokenBytes);
    if (tokenBytes == 0 || !GetTokenInformation(
            processToken, TokenUser, tokenBuffer.data(), tokenBytes,
            &tokenBytes)) {
        fprintf(stderr, "veloce-agent: cannot read process user SID (%lu)\n",
                static_cast<unsigned long>(GetLastError()));
        CloseHandle(processToken);
        return 1;
    }
    CloseHandle(processToken);
    auto* tokenUser = reinterpret_cast<TOKEN_USER*>(tokenBuffer.data());
    LPWSTR sidText = nullptr;
    if (!ConvertSidToStringSidW(tokenUser->User.Sid, &sidText)) {
        fprintf(stderr, "veloce-agent: cannot format process user SID (%lu)\n",
                static_cast<unsigned long>(GetLastError()));
        return 1;
    }

    // Protected DACL: the agent identity, SYSTEM, and local administrators.
    // No other interactive, network, or anonymous principal receives access.
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    std::wstring sddl = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;";
    sddl += sidText;
    sddl += L")";
    LocalFree(sidText);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
        fprintf(stderr, "veloce-agent: cannot create named-pipe ACL (%lu)\n",
                static_cast<unsigned long>(GetLastError()));
        return 1;
    }
    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.lpSecurityDescriptor = descriptor;
    security.bInheritHandle = FALSE;

    signal(SIGINT, onSignal);
    signal(SIGTERM, onSignal);
    std::vector<std::thread> workers;
    while (!g_agent.stopping) {
        HANDLE pipe = CreateNamedPipeW(
            pipePath.c_str(), PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES, kMaxFrame + 4, kMaxFrame + 4,
            0, &security);
        if (pipe == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "veloce-agent: CreateNamedPipeW failed (%lu)\n",
                    static_cast<unsigned long>(GetLastError()));
            LocalFree(descriptor);
            return 1;
        }
        g_agent.listenHandle = pipe;
        BOOL connected = ConnectNamedPipe(pipe, nullptr);
        if (!connected && GetLastError() != ERROR_PIPE_CONNECTED) {
            CloseHandle(pipe);
            if (g_agent.stopping) break;
            continue;
        }
        g_agent.listenHandle = INVALID_HANDLE_VALUE;
        if (g_agent.stopping) {
            closeConnection(pipe);
            break;
        }
        if (!peerAuthorized(pipe)) {
            g_agent.recordError("rejected unauthorized local peer");
            closeConnection(pipe);
            continue;
        }
        workers.emplace_back(serveConnection, pipe);
    }
    LocalFree(descriptor);
#else
    mkdirParents(g_agent.socketPath);
    unlink(g_agent.socketPath.c_str());
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "veloce-agent: socket: %s\n", strerror(errno));
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (g_agent.socketPath.size() >= sizeof(addr.sun_path)) {
        fprintf(stderr, "veloce-agent: socket path too long\n");
        return 1;
    }
    strncpy(addr.sun_path, g_agent.socketPath.c_str(),
            sizeof(addr.sun_path) - 1);
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr),
             sizeof(addr)) != 0) {
        fprintf(stderr, "veloce-agent: bind %s: %s\n",
                g_agent.socketPath.c_str(), strerror(errno));
        return 1;
    }
    chmod(g_agent.socketPath.c_str(), 0660);
    if (listen(fd, 16) != 0) {
        fprintf(stderr, "veloce-agent: listen: %s\n", strerror(errno));
        return 1;
    }
    g_agent.listenFd = fd;
    signal(SIGINT, onSignal);
    signal(SIGTERM, onSignal);
    signal(SIGPIPE, SIG_IGN);
    syslog(LOG_INFO, "veloce-agent listening on %s (approved_mode=%s)",
           g_agent.socketPath.c_str(),
           g_agent.approvedMode() ? "on" : "off");

    std::vector<std::thread> workers;
    while (!g_agent.stopping) {
        int cfd = accept(fd, nullptr, nullptr);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (!peerAuthorized(cfd)) {
            g_agent.recordError("rejected unauthorized local peer");
            close(cfd);
            continue;
        }
        workers.emplace_back(serveConnection, cfd);
    }
#endif

    for (auto& t : workers)
        if (t.joinable()) t.join();
    if (emsWorker.joinable()) emsWorker.join();
    g_agent.keys.releaseAll(); // zeroization on shutdown (spec 8)
#ifdef _WIN32
    OutputDebugStringA("veloce-agent stopped\n");
#else
    unlink(g_agent.socketPath.c_str());
    syslog(LOG_INFO, "veloce-agent stopped");
    closelog();
#endif
    return 0;
}
