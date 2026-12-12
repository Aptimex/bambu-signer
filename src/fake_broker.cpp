#include "fake_broker.h"
#include "daemon.h"   // g_tmp_root
#include <openssl/x509v3.h>
#include "connect_redirect_embed.h"     // connect_redirect_embed_so + _len
#include "watchdog_defeat_v2_embed.h"   // watchdog_defeat_v2_embed_so + _len
#include "allow_ptrace_embed.h"         // allow_ptrace_embed_so + _len
#include "rdtsc_fake_embed.h"           // rdtsc_fake_embed_so + _len
#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include <chrono>
#include <algorithm>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/err.h>

std::string write_connect_redirect_memfd(int* out_fd) {
    *out_fd = -1;
    if (connect_redirect_embed_so_len == 0) return {};
    int fd = memfd_create("bambu_cr", 0);  // no MFD_CLOEXEC — daemon must inherit
    if (fd < 0) return {};
    size_t total = 0;
    while (total < connect_redirect_embed_so_len) {
        ssize_t n = write(fd,
            (const char*)connect_redirect_embed_so + total,
            connect_redirect_embed_so_len - total);
        if (n <= 0) { close(fd); return {}; }
        total += (size_t)n;
    }
    *out_fd = fd;
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return std::string(path);
}

// Write an embedded shim to a REAL, recognisably-named temp file. Unlike
// connect_redirect (memfd is fine), the v2/allow_ptrace shims self-identify by
// their pathname in /proc/self/maps and re-inject into children by path, so a
// memfd ("/memfd:... (deleted)") breaks them. Caller unlinks by path on stop().
static std::string write_embedded_temp(const char* tag,
                                       const unsigned char* data, size_t len) {
    if (len == 0) return {};
    // Keep these under the run's temp root (falls back to /tmp) so they are
    // removed with everything else on exit; stop() still unlinks them eagerly.
    char path[256];
    const std::string base = g_tmp_root.empty() ? std::string("/tmp") : g_tmp_root;
    snprintf(path, sizeof(path), "%s/%s.%d.so", base.c_str(), tag, (int)getpid());
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) return {};
    size_t total = 0;
    while (total < len) {
        ssize_t n = write(fd, data + total, len - total);
        if (n <= 0) { close(fd); unlink(path); return {}; }
        total += (size_t)n;
    }
    close(fd);
    return std::string(path);
}

// ---------------------------------------------------------------------------
// FakePrinterBroker implementation
// ---------------------------------------------------------------------------

bool FakePrinterBroker::start(const std::string& target_dev_id) {
    dev_id = target_dev_id;
    if (!gen_ctx()) return false;

    connect_redirect_so_path = write_connect_redirect_memfd(&connect_redirect_fd);
    if (connect_redirect_so_path.empty())
        LOG_W("connect_redirect shim unavailable (stub embed?) — TLS may fail");

    rdtsc_so_path        = write_embedded_temp("rdtsc_fake",
        rdtsc_fake_embed_so, rdtsc_fake_embed_so_len);
    watchdog_v2_so_path  = write_embedded_temp("watchdog_defeat_v2",
        watchdog_defeat_v2_embed_so, watchdog_defeat_v2_embed_so_len);
    allow_ptrace_so_path = write_embedded_temp("allow_ptrace",
        allow_ptrace_embed_so, allow_ptrace_embed_so_len);
    if (watchdog_v2_so_path.empty() || allow_ptrace_so_path.empty())
        LOG_W("watchdog/allow_ptrace shim unavailable — newer plugins may abort");

    if (!try_bind(8883)) {
        int free_port = find_free_port();
        if (free_port <= 0) return false;
        if (!try_bind(free_port)) return false;
        std::fprintf(stderr,
            "[fake-printer] port 8883 busy — redirecting via LD_PRELOAD shim to %d\n",
            free_port);
    }
    if (listen(srv_fd, 4) < 0) {
        close(srv_fd); srv_fd = -1; return false;
    }
    thr = std::thread([this]{ accept_loop(); });
    {
        std::unique_lock<std::mutex> lk(mu);
        cv.wait_for(lk, std::chrono::seconds(1), [this]{ return ready; });
    }
    return ready;
}

void FakePrinterBroker::stop() {
    if (srv_fd >= 0) { shutdown(srv_fd, SHUT_RDWR); close(srv_fd); srv_fd = -1; }
    if (thr.joinable()) thr.join();
    if (ctx) { SSL_CTX_free(ctx); ctx = nullptr; }
    if (connect_redirect_fd >= 0) {
        close(connect_redirect_fd);
        connect_redirect_fd = -1;
    }
    for (std::string* p : {&watchdog_v2_so_path, &allow_ptrace_so_path, &rdtsc_so_path}) {
        if (!p->empty() && p->rfind("/tmp/", 0) == 0) unlink(p->c_str());
        p->clear();
    }
}

FakePrinterBroker::~FakePrinterBroker() { stop(); }

int FakePrinterBroker::find_free_port() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = inet_addr("127.0.0.1");
    sa.sin_port = 0;
    if (bind(fd, (sockaddr*)&sa, sizeof(sa)) < 0) { close(fd); return -1; }
    socklen_t len = sizeof(sa);
    getsockname(fd, (sockaddr*)&sa, &len);
    int p = ntohs(sa.sin_port);
    close(fd);
    return p;
}

bool FakePrinterBroker::try_bind(int p) {
    if (srv_fd >= 0) { close(srv_fd); srv_fd = -1; }
    srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv_fd < 0) return false;
    int yes = 1;
    setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = inet_addr("127.0.0.1");
    sa.sin_port = htons((uint16_t)p);
    if (bind(srv_fd, (sockaddr*)&sa, sizeof(sa)) < 0) {
        close(srv_fd); srv_fd = -1; return false;
    }
    port = p;
    return true;
}

// Dump handshake messages (esp. the ClientHello) to diagnose what the plugin's
// TLS stack offers: TLS version, cipher suites, SNI, ALPN.
static void fb_msg_cb(int write_p, int version, int content_type,
                      const void* buf, size_t len, SSL* /*ssl*/, void* /*arg*/) {
    const unsigned char* p = (const unsigned char*)buf;
    if (content_type == 22 /* handshake */ && len >= 1) {
        std::fprintf(stderr, "[fake-printer][tls] %s hs msg type=%u ver=0x%04x len=%zu:",
                     write_p ? "->" : "<-", p[0], version, len);
        for (size_t i = 0; i < len && i < 64; i++) std::fprintf(stderr, " %02x", p[i]);
        std::fprintf(stderr, "%s\n", len > 64 ? " ..." : "");
        std::fflush(stderr);
    } else if (content_type == 21 /* alert */) {
        std::fprintf(stderr, "[fake-printer][tls] %s ALERT ver=0x%04x len=%zu:",
                     write_p ? "->" : "<-", version, len);
        for (size_t i = 0; i < len; i++) std::fprintf(stderr, " %02x", p[i]);
        std::fprintf(stderr, "\n"); std::fflush(stderr);
    }
}

bool FakePrinterBroker::gen_ctx() {
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return false;

    // Maximal compatibility for an older/stricter client TLS stack:
    // allow TLS 1.0+, drop OpenSSL's modern security floor, offer legacy ciphers.
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
    SSL_CTX_set_security_level(ctx, 0);
    SSL_CTX_set_cipher_list(ctx, "ALL:@SECLEVEL=0");
    SSL_CTX_set_msg_callback(ctx, fb_msg_cb);

    EVP_PKEY* pkey = EVP_RSA_gen(2048);
    if (!pkey) return false;

    X509* cert = X509_new();
    if (!cert) { EVP_PKEY_free(pkey); return false; }
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), 365 * 24 * 3600);
    X509_set_version(cert, 2);   // X509 v3 — REQUIRED for the SAN extension to be valid (else plugin rejects)
    X509_set_pubkey(cert, pkey);
    X509_NAME* name = X509_get_subject_name(cert);
    // P2S/02.09 LAN TLS: the plugin requires the printer leaf CN=<serial> (SNI=serial). Use dev_id.
    const std::string cn = dev_id.empty() ? std::string("bambu-fake-printer") : dev_id;
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        (const unsigned char*)cn.c_str(), -1, -1, 0);
    X509_set_issuer_name(cert, name);
    // SAN: serial + 127.0.0.1 + localhost (per fake_broker2).
    {
        std::string san = "DNS:" + cn + ",DNS:localhost,IP:127.0.0.1";
        X509V3_CTX c3; X509V3_set_ctx_nodb(&c3); X509V3_set_ctx(&c3, cert, cert, nullptr, nullptr, 0);
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &c3, NID_subject_alt_name, san.c_str());
        if (ext) { X509_add_ext(cert, ext, -1); X509_EXTENSION_free(ext); }
    }
    X509_sign(cert, pkey, EVP_sha256());

    BIO* bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, cert);
    char* data = nullptr;
    long data_len = BIO_get_mem_data(bio, &data);
    printer_cert_pem = std::string(data, (size_t)data_len);
    BIO_free(bio);

    if (SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
        X509_free(cert); EVP_PKEY_free(pkey); return false;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return true;
}

std::vector<uint8_t> FakePrinterBroker::encode_remaining(uint32_t n) {
    std::vector<uint8_t> out;
    do {
        uint8_t b = n & 0x7f; n >>= 7;
        out.push_back(n ? (b | 0x80) : b);
    } while (n);
    return out;
}

bool FakePrinterBroker::ssl_write_all(SSL* ssl, const void* buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        int w = SSL_write(ssl, (const char*)buf + off, (int)(n - off));
        if (w <= 0) return false;
        off += (size_t)w;
    }
    return true;
}

bool FakePrinterBroker::ssl_read_exact(SSL* ssl, void* buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        int r = SSL_read(ssl, (char*)buf + off, (int)(n - off));
        if (r <= 0) return false;
        off += (size_t)r;
    }
    return true;
}

uint8_t FakePrinterBroker::read_packet(SSL* ssl, std::vector<uint8_t>& body) {
    uint8_t hdr;
    if (!ssl_read_exact(ssl, &hdr, 1)) return 0;
    uint32_t rem = 0; int shift = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t b;
        if (!ssl_read_exact(ssl, &b, 1)) return 0;
        rem |= (uint32_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) break;
    }
    body.resize(rem);
    if (rem > 0 && !ssl_read_exact(ssl, body.data(), rem)) return 0;
    return hdr;
}

bool FakePrinterBroker::mqtt_publish(SSL* ssl, const std::string& topic,
                                     const std::string& payload) {
    uint16_t tlen = (uint16_t)topic.size();
    uint32_t rem = 2 + tlen + payload.size();
    std::vector<uint8_t> pkt;
    pkt.push_back(0x30);
    for (uint8_t b : encode_remaining(rem)) pkt.push_back(b);
    pkt.push_back((uint8_t)(tlen >> 8));
    pkt.push_back((uint8_t)(tlen & 0xff));
    for (char c : topic) pkt.push_back((uint8_t)c);
    for (char c : payload) pkt.push_back((uint8_t)c);
    return ssl_write_all(ssl, pkt.data(), pkt.size());
}

// JSON-escape a PEM (for embedding in a report payload).
static std::string fb_json_escape(const std::string& pem) {
    std::string out; out.reserve(pem.size() + 64);
    for (char c : pem) {
        if (c == '\n') out += "\\n";
        else if (c == '\r') { /* drop */ }
        else if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else out += c;
    }
    return out;
}

// Load a file into a string (empty on failure).
static std::string fb_load_file(const char* path) {
    if (!path || !*path) return {};
    FILE* f = fopen(path, "rb");
    if (!f) return {};
    std::string out;
    char buf[4096]; size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) out.append(buf, n);
    fclose(f);
    return out;
}

// Replace the value of the first "sequence_id":"..." in a JSON string.
static std::string fb_set_seq(std::string j, const std::string& seq) {
    const std::string key = "\"sequence_id\":\"";
    size_t p = j.find(key);
    if (p == std::string::npos) return j;
    size_t vs = p + key.size();
    size_t ve = j.find('"', vs);
    if (ve == std::string::npos) return j;
    return j.substr(0, vs) + seq + j.substr(ve);
}

// Extract "sequence_id":"<seq>" from a plugin publish so we can echo it.
static std::string fb_extract_seq(const std::string& pl) {
    const std::string key = "\"sequence_id\":\"";
    size_t p = pl.find(key);
    if (p == std::string::npos) return {};
    p += key.size();
    size_t e = pl.find('"', p);
    if (e == std::string::npos) return {};
    return pl.substr(p, e - p);
}

void FakePrinterBroker::handle_client(SSL* ssl) {
    // MITM mode: bridge the plugin's TLS/MQTT session to a REAL printer and log
    // every MQTT packet in plaintext. Env BAMBU_MITM_UPSTREAM="ip:port" enables
    // it; BAMBU_MITM_LOG names the capture file. Dev-only (needs the printer).
    if (const char* up = std::getenv("BAMBU_MITM_UPSTREAM")) {
        mitm_bridge(ssl, up);
        return;
    }
    // The 02.09 plugin publishes commands on device/<dev>/request and listens
    // for printer state on device/<dev>/report. A push_status report with the
    // capability flags (fun/sec_link/online) flips it into enc_msg mode; an
    // app_cert_install reply on /report (echoing the plugin's sequence_id)
    // services the secure channel so send_message_to_printer stops returning -2.
    const std::string report_topic = "device/" + dev_id + "/report";
    bool conn_sent = false;
    bool report_pushed = false;
    int  cert_reports_sent = 0;

    // Real captured P2S replies (verbatim) if provided via env — far more
    // faithful than synthetic ones. Each is replayed with the plugin's
    // sequence_id substituted in. BAMBU_REAL_DIR points at a dir holding
    // push_status.json / get_version.json / app_cert_list.json /
    // app_cert_install.json (see captures/real_p2s).
    std::string real_dir = []{ const char* d = std::getenv("BAMBU_REAL_DIR"); return d ? std::string(d) : std::string(); }();
    auto real_tpl = [&](const char* name) -> std::string {
        if (real_dir.empty()) return {};
        return fb_load_file((real_dir + "/" + name).c_str());
    };
    const std::string real_push    = real_tpl("push_status.json");
    const std::string real_version = real_tpl("get_version.json");
    const std::string real_list    = real_tpl("app_cert_list.json");
    const std::string real_install = real_tpl("app_cert_install.json");

    auto make_report = [&]() -> std::string {
        if (!real_push.empty()) return real_push;
        return
            "{\"print\":{\"command\":\"push_status\",\"sequence_id\":\"0\","
            "\"result\":\"success\",\"fun\":\"4035FF1AFFF9CB7\",\"fun2\":\"1177\","
            "\"cfg\":\"401C5FC298\",\"aux\":\"2001004\",\"stat\":\"600248000\","
            "\"sec_link\":1,"
            "\"online\":{\"ahb\":true,\"rfid\":true,\"version\":7},"
            "\"home_flag\":0,\"mc_print_stage\":\"1\"}}";
    };
    // Reply to info.get_version: a module inventory (no "result"). The plugin
    // stays in "wait_info" until it sees this, which gates send_message_to_printer.
    auto make_version_reply = [&](const std::string& echo_seq) -> std::string {
        std::string seq = echo_seq.empty() ? std::string("0") : echo_seq;
        if (!real_version.empty()) return fb_set_seq(real_version, seq);
        return
            "{\"info\":{\"command\":\"get_version\",\"sequence_id\":\"" + seq + "\","
            "\"module\":["
            "{\"name\":\"ota\",\"product_name\":\"Bambu Lab H2S\",\"sw_ver\":\"01.03.00.00\","
            "\"hw_ver\":\"OTA\",\"sn\":\"" + dev_id + "\"},"
            "{\"name\":\"esp32\",\"product_name\":\"ESP32\",\"sw_ver\":\"01.03.00.00\",\"hw_ver\":\"AP5\",\"sn\":\"" + dev_id + "\"},"
            "{\"name\":\"mc\",\"product_name\":\"MC\",\"sw_ver\":\"01.03.00.00\",\"hw_ver\":\"MC01\",\"sn\":\"" + dev_id + "\"}"
            "]}}";
    };
    // Reply to system.get_access_code.
    auto make_access_code_reply = [&](const std::string& echo_seq) -> std::string {
        std::string seq = echo_seq.empty() ? std::string("0") : echo_seq;
        return
            "{\"system\":{\"command\":\"get_access_code\",\"sequence_id\":\"" + seq + "\","
            "\"result\":\"success\",\"access_code\":\"12345678\"}}";
    };
    // Reply to security.app_cert_list: report the trusted cert_ids. Empty list
    // => printer trusts nothing yet, so the plugin proceeds to app_cert_install.
    // Shape per research/10.02 §provisioning: must echo sequence_id + "type":"app".
    auto make_cert_list_reply = [&](const std::string& echo_seq) -> std::string {
        std::string seq = echo_seq.empty() ? std::string("0") : echo_seq;
        if (!real_list.empty()) return fb_set_seq(real_list, seq);
        return
            "{\"security\":{\"command\":\"app_cert_list\","
            "\"result\":\"SUCCESS\",\"sequence_id\":\"" + seq + "\","
            "\"type\":\"app\",\"cert_ids\":[]}}";
    };
    // printer_cert for the app_cert_install ack. No real/printer-specific device
    // cert is needed: we ECHO BACK the app_cert chain the plugin sent in its own
    // request (already escaped, captured below). The plugin parses it (it chains
    // to a trusted BBL root, so validation passes) and extracts a public key for
    // field encryption — exactly what opens the device_cert_installed gate. Works
    // for any (made-up) serial. Falls back to a captured real template or the
    // broker TLS leaf only if no app_cert was seen.
    std::string plugin_app_cert;  // escaped PEM value from the plugin's request
    auto make_cert_install_reply = [&](const std::string& echo_seq) -> std::string {
        std::string seq = echo_seq.empty() ? std::string("0") : echo_seq;
        if (!real_install.empty()) return fb_set_seq(real_install, seq);
        std::string pc = !plugin_app_cert.empty() ? plugin_app_cert
                                                   : fb_json_escape(printer_cert_pem);
        return
            "{\"security\":{\"command\":\"app_cert_install\","
            "\"printer_cert\":\"" + pc + "\","
            "\"result\":\"SUCCESS\",\"sequence_id\":\"" + seq + "\","
            "\"c_type\":\"studio\",\"c_capability\":1}}";
    };

    while (true) {
        std::vector<uint8_t> body;
        uint8_t hdr = read_packet(ssl, body);
        if (!hdr) break;
        uint8_t type = hdr >> 4;
        if (type == 1) {  // CONNECT
            uint8_t connack[4] = {0x20, 0x02, 0x00, 0x00};
            ssl_write_all(ssl, connack, 4);
            conn_sent = true;
            std::fprintf(stderr, "[fake-printer] MQTT CONNECT accepted\n");
            std::fflush(stderr);
        } else if (type == 8 && conn_sent) {  // SUBSCRIBE
            if (body.size() >= 2) {
                uint16_t pid = ((uint16_t)body[0] << 8) | body[1];
                uint8_t suback[5] = {0x90, 0x03,
                    (uint8_t)(pid >> 8), (uint8_t)(pid & 0xff), 0x00};
                ssl_write_all(ssl, suback, 5);
            }
            // Parse the first subscribed topic: body = pid(2) + [tlen(2)+topic+qos(1)]...
            std::string sub_topic;
            if (body.size() >= 5) {
                uint16_t tl = ((uint16_t)body[2] << 8) | body[3];
                if ((size_t)(4 + tl) <= body.size())
                    sub_topic.assign(body.begin() + 4, body.begin() + 4 + tl);
            }
            std::fprintf(stderr, "[fake-printer] SUBSCRIBE topic='%s'\n", sub_topic.c_str());
            std::fflush(stderr);
            // Flip the plugin into enc_msg mode by pushing a push_status report.
            if (!report_pushed && sub_topic.find("/report") != std::string::npos) {
                std::string rep = make_report();
                mqtt_publish(ssl, report_topic, rep);
                report_pushed = true;
                std::fprintf(stderr, "[fake-printer] pushed push_status report (%zu bytes) to %s\n",
                             rep.size(), report_topic.c_str());
                std::fflush(stderr);
            }
        } else if (type == 3 && conn_sent) {  // PUBLISH from plugin
            if (body.size() < 2) continue;
            uint16_t tlen = ((uint16_t)body[0] << 8) | body[1];
            if ((size_t)(2 + tlen) > body.size()) continue;
            std::string topic(body.begin() + 2, body.begin() + 2 + tlen);
            // Payload begins after topic (+2 packet-id bytes if QoS>0).
            size_t poff = 2 + tlen;
            uint16_t pub_pid = 0;
            bool qos_gt0 = (hdr & 0x06) != 0;
            if (qos_gt0 && body.size() >= poff + 2) {
                pub_pid = ((uint16_t)body[poff] << 8) | body[poff + 1];
                poff += 2;
            }
            std::string pl(body.begin() + poff, body.end());
            // Optional: dump every full plugin PUBLISH payload (one JSON per line).
            if (const char* dp = std::getenv("BAMBU_DUMP_PUBLISHES")) {
                if (FILE* df = fopen(dp, "ab")) {
                    fprintf(df, "%s\t%s\n", topic.c_str(), pl.c_str());
                    fclose(df);
                }
            }
            std::fprintf(stderr, "[fake-printer] PUBLISH topic='%s' payload[%zu]: %.*s\n",
                         topic.c_str(), pl.size(), (int)std::min<size_t>(pl.size(), 200), pl.data());
            std::fflush(stderr);

            // Signer mode: capture the first SIGNED publish. The signed byte
            // string (preimage) is '{' + the on-wire bytes from the "print" key
            // to the end (per research/10.4); the signature is base64 in
            // header.sign_string.
            if (!got_signed) {
                size_t sp = pl.find("\"sign_string\":\"");
                size_t pk = pl.find("\"print\"");
                if (sp != std::string::npos && pk != std::string::npos) {
                    size_t vs = sp + std::string("\"sign_string\":\"").size();
                    size_t ve = pl.find('"', vs);
                    std::string sig = (ve != std::string::npos) ? pl.substr(vs, ve - vs) : std::string();
                    std::string preimage = "{" + pl.substr(pk);
                    std::lock_guard<std::mutex> lk(mu);
                    signed_preimage = preimage;
                    signed_sig = sig;
                    signed_fullmsg = pl;
                    got_signed = true;
                    cv.notify_all();
                }
            }

            // Service the secure channel, dispatching on the security command.
            std::string echo = fb_extract_seq(pl);
            if (pl.find("\"app_cert_list\"") != std::string::npos) {
                std::string r = make_cert_list_reply(echo);
                mqtt_publish(ssl, report_topic, r);
                std::fprintf(stderr, "[fake-printer] app_cert_list reply (echo_seq=%s)\n",
                             echo.empty() ? "(none)" : echo.c_str());
                std::fflush(stderr);
            } else if (pl.find("\"app_cert_install\"") != std::string::npos ||
                       pl.find("cert_request") != std::string::npos ||
                       (pl.find("\"security\"") != std::string::npos &&
                        pl.find("\"command\"") != std::string::npos)) {
                // Capture the app_cert chain the plugin sent, to echo it back as
                // printer_cert (no printer-specific device cert needed). PEM
                // bodies contain no '"', so the value ends at the next quote.
                {
                    const std::string k = "\"app_cert\":\"";
                    size_t a = pl.find(k);
                    if (a != std::string::npos) {
                        a += k.size();
                        size_t e = pl.find('"', a);
                        if (e != std::string::npos) plugin_app_cert = pl.substr(a, e - a);
                    }
                }
                std::string r = make_cert_install_reply(echo);
                mqtt_publish(ssl, report_topic, r);
                cert_reports_sent++;
                std::fprintf(stderr, "[fake-printer] app_cert_install reply #%d (%zu bytes echo_seq=%s)\n",
                             cert_reports_sent, r.size(), echo.empty() ? "(none)" : echo.c_str());
                std::fflush(stderr);
                if (!cert_sent) {
                    cert_sent = true;
                    std::lock_guard<std::mutex> lk(mu);
                    cv.notify_all();
                }
            }
            // Clear the plugin's "wait_info" state: answer version / status / access code.
            if (pl.find("\"get_version\"") != std::string::npos) {
                mqtt_publish(ssl, report_topic, make_version_reply(echo));
                std::fprintf(stderr, "[fake-printer] get_version reply (echo_seq=%s)\n",
                             echo.empty() ? "(none)" : echo.c_str());
                std::fflush(stderr);
            }
            if (pl.find("\"get_access_code\"") != std::string::npos) {
                mqtt_publish(ssl, report_topic, make_access_code_reply(echo));
            }
            if (pl.find("\"pushall\"") != std::string::npos && report_pushed) {
                mqtt_publish(ssl, report_topic, make_report());
            }
            // PUBACK for QoS1.
            if ((hdr & 0x06) == 0x02 && qos_gt0) {
                uint8_t puback[4] = {0x40, 0x02,
                    (uint8_t)(pub_pid >> 8), (uint8_t)(pub_pid & 0xff)};
                ssl_write_all(ssl, puback, 4);
            }
        } else if (type == 12) {  // PINGREQ
            uint8_t pingresp[2] = {0xd0, 0x00};
            ssl_write_all(ssl, pingresp, 2);
        } else if (type == 10) {  // UNSUBSCRIBE -> UNSUBACK (keepalive)
            if (body.size() >= 2) {
                uint8_t unsuback[4] = {0xb0, 0x02, body[0], body[1]};
                ssl_write_all(ssl, unsuback, 4);
            }
        } else if (type == 14) {  // DISCONNECT
            break;
        }
    }
}

// Read one complete MQTT packet (fixed header + varint remaining length + body)
// from an SSL, appending all raw bytes to `raw`. Returns the packet type nibble,
// or 0 on EOF/error. Also fills topic/payload for PUBLISH (type 3).
static uint8_t fb_read_mqtt(SSL* ssl, std::vector<uint8_t>& raw,
                            std::string* topic, std::string* payload) {
    raw.clear();
    uint8_t hdr;
    int n = SSL_read(ssl, &hdr, 1);
    if (n <= 0) return 0;
    raw.push_back(hdr);
    uint32_t rem = 0; int shift = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t b;
        if (SSL_read(ssl, &b, 1) != 1) return 0;
        raw.push_back(b);
        rem |= (uint32_t)(b & 0x7f) << shift; shift += 7;
        if (!(b & 0x80)) break;
    }
    size_t base = raw.size();
    raw.resize(base + rem);
    size_t got = 0;
    while (got < rem) {
        int r = SSL_read(ssl, raw.data() + base + got, (int)(rem - got));
        if (r <= 0) return 0;
        got += (size_t)r;
    }
    uint8_t type = hdr >> 4;
    if (type == 3 && topic && payload && rem >= 2) {
        const uint8_t* b = raw.data() + base;
        uint16_t tlen = ((uint16_t)b[0] << 8) | b[1];
        if ((size_t)(2 + tlen) <= rem) {
            topic->assign((const char*)b + 2, tlen);
            size_t poff = 2 + tlen;
            if ((hdr & 0x06) != 0 && rem >= poff + 2) poff += 2;  // skip pkt-id for QoS>0
            payload->assign((const char*)b + poff, rem - poff);
        }
    }
    return type;
}

void FakePrinterBroker::mitm_bridge(SSL* client_ssl, const std::string& upstream) {
    // Parse "ip:port".
    std::string host = upstream; int port = 8883;
    size_t c = upstream.find(':');
    if (c != std::string::npos) { host = upstream.substr(0, c); port = atoi(upstream.c_str() + c + 1); }

    const char* logp = std::getenv("BAMBU_MITM_LOG");
    FILE* log = logp ? fopen(logp, "ab") : stderr;
    if (!log) log = stderr;

    // Connect TLS to the real printer (SNI = serial; accept any cert).
    int ufd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host.c_str(), &a.sin_addr) != 1 ||
        connect(ufd, (sockaddr*)&a, sizeof a) != 0) {
        fprintf(log, "[mitm] upstream connect FAILED %s:%d\n", host.c_str(), port);
        fflush(log); if (ufd >= 0) close(ufd); return;
    }
    SSL_CTX* uctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(uctx, TLS1_VERSION);
    SSL_CTX_set_security_level(uctx, 0);
    SSL_CTX_set_cipher_list(uctx, "ALL:@SECLEVEL=0");
    SSL_CTX_set_verify(uctx, SSL_VERIFY_NONE, nullptr);
    SSL* ussl = SSL_new(uctx);
    SSL_set_fd(ussl, ufd);
    SSL_set_tlsext_host_name(ussl, dev_id.c_str());
    if (SSL_connect(ussl) != 1) {
        fprintf(log, "[mitm] upstream TLS handshake FAILED\n"); fflush(log);
        SSL_free(ussl); SSL_CTX_free(uctx); close(ufd); return;
    }
    fprintf(log, "[mitm] bridged plugin <-> %s:%d (serial=%s)\n", host.c_str(), port, dev_id.c_str());
    fflush(log);

    int cfd = SSL_get_fd(client_ssl);
    const char* names[2] = {"C->P", "P->C"};  // client->printer, printer->client
    while (true) {
        // Drain any SSL-buffered packets first, then select on raw fds.
        for (int dir = 0; dir < 2; dir++) {
            SSL* from = dir == 0 ? client_ssl : ussl;
            SSL* to   = dir == 0 ? ussl : client_ssl;
            while (SSL_pending(from) > 0) {
                std::vector<uint8_t> raw; std::string tp, pl;
                uint8_t ty = fb_read_mqtt(from, raw, &tp, &pl);
                if (!ty) { fprintf(log, "[mitm] %s closed\n", names[dir]); fflush(log);
                           goto done; }
                if (ty == 3) fprintf(log, "[%s] PUBLISH topic=%s payload[%zu]=%s\n",
                                     names[dir], tp.c_str(), pl.size(), pl.c_str());
                else fprintf(log, "[%s] mqtt type=%u len=%zu\n", names[dir], ty, raw.size());
                fflush(log);
                ssl_write_all(to, raw.data(), raw.size());
            }
        }
        fd_set rf; FD_ZERO(&rf); FD_SET(cfd, &rf); FD_SET(ufd, &rf);
        int mx = cfd > ufd ? cfd : ufd;
        timeval tv{60, 0};
        int s = select(mx + 1, &rf, nullptr, nullptr, &tv);
        if (s <= 0) { fprintf(log, "[mitm] idle/exit (select=%d)\n", s); fflush(log); break; }
        for (int dir = 0; dir < 2; dir++) {
            int rfd = dir == 0 ? cfd : ufd;
            if (!FD_ISSET(rfd, &rf)) continue;
            SSL* from = dir == 0 ? client_ssl : ussl;
            SSL* to   = dir == 0 ? ussl : client_ssl;
            std::vector<uint8_t> raw; std::string tp, pl;
            uint8_t ty = fb_read_mqtt(from, raw, &tp, &pl);
            if (!ty) { fprintf(log, "[mitm] %s closed\n", names[dir]); fflush(log); goto done; }
            if (ty == 3) fprintf(log, "[%s] PUBLISH topic=%s payload[%zu]=%s\n",
                                 names[dir], tp.c_str(), pl.size(), pl.c_str());
            else fprintf(log, "[%s] mqtt type=%u len=%zu\n", names[dir], ty, raw.size());
            fflush(log);
            ssl_write_all(to, raw.data(), raw.size());
        }
    }
done:
    SSL_shutdown(ussl); SSL_free(ussl); SSL_CTX_free(uctx); close(ufd);
    if (log != stderr) fclose(log);
}

void FakePrinterBroker::accept_loop() {
    {
        std::lock_guard<std::mutex> lk(mu);
        ready = true;
    }
    cv.notify_all();
    while (srv_fd >= 0) {
        struct sockaddr_in peer{};
        socklen_t plen = sizeof(peer);
        int fd = accept(srv_fd, (sockaddr*)&peer, &plen);
        if (fd < 0) break;
        SSL* ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        if (SSL_accept(ssl) == 1) {
            std::fprintf(stderr, "[fake-printer] TLS accepted from %s\n",
                         inet_ntoa(peer.sin_addr));
            std::fflush(stderr);
            handle_client(ssl);
        } else {
            unsigned long e = ERR_get_error();
            char ebuf[256];
            ERR_error_string_n(e, ebuf, sizeof(ebuf));
            std::fprintf(stderr, "[fake-printer] TLS handshake failed: %s\n", ebuf);
            std::fflush(stderr);
        }
        SSL_free(ssl);
        close(fd);
    }
}

bool fake_broker_wait_cert(FakePrinterBroker& b, int timeout_ms) {
    std::unique_lock<std::mutex> lk(b.mu);
    return b.cv.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                         [&b]{ return b.cert_sent; });
}

bool fake_broker_wait_signed(FakePrinterBroker& b, int timeout_ms) {
    std::unique_lock<std::mutex> lk(b.mu);
    return b.cv.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                         [&b]{ return b.got_signed; });
}

void fake_broker_reset_signed(FakePrinterBroker& b) {
    std::lock_guard<std::mutex> lk(b.mu);
    b.got_signed = false;
    b.signed_preimage.clear();
    b.signed_sig.clear();
    b.signed_fullmsg.clear();
}
