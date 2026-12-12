// main.cpp — Self-contained RSA-d key saver for libbambu_networking
// Phase 0: if _SELF_PRELOADED not set, write watchdog shim to memfd and re-exec with LD_PRELOAD.

// ---- Embedded assets ----
#include "watchdog_defeat_embed.h"   // watchdog_defeat_embed_so[] + _len

// ---- Phase 0: self-re-exec bootstrap ----
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern char** environ;

static void bootstrap_if_needed(int argc, char** argv) {
    if (getenv("_SELF_PRELOADED")) return;

    // Client / help modes never load the plugin, so skip the whole watchdog
    // self-re-exec + shim preload (pure overhead that made --connect slower than
    // a raw socket client). Leave stderr alone so the client/help output shows.
    for (int i = 1; i < argc; i++)
        if (strcmp(argv[i], "--connect") == 0 ||
            strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0)
            return;

    // Suppress ALL diagnostics by default — including the preloaded shim's own
    // startup line, which prints before main() can redirect anything. Done here,
    // before the re-exec, so the child inherits a silent stderr. --debug keeps
    // diagnostics. The real stderr is saved and its fd passed via SIGNER_ERRFD so
    // main() can still emit user-facing fatal errors.
    bool debug = false;
    for (int i = 1; i < argc; i++)
        if (strcmp(argv[i], "--debug") == 0 || strcmp(argv[i], "--help") == 0 ||
            strcmp(argv[i], "-h") == 0)
            debug = true;  // keep stderr for --debug and --help
    if (!debug) {
        int saved = dup(2);
        if (saved >= 0) {
            char buf[16]; snprintf(buf, sizeof buf, "%d", saved);
            setenv("SIGNER_ERRFD", buf, 1);
        }
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 2); close(dn); }
    }

    int fd = memfd_create("bambu_wd", 0);
    if (fd < 0) { perror("memfd_create"); _exit(1); }

    size_t total = 0;
    while (total < watchdog_defeat_embed_so_len) {
        ssize_t n = write(fd,
            (const char*)watchdog_defeat_embed_so + total,
            watchdog_defeat_embed_so_len - total);
        if (n <= 0) { perror("write shim"); _exit(1); }
        total += (size_t)n;
    }

    char preload_path[64];
    snprintf(preload_path, sizeof(preload_path), "/proc/self/fd/%d", fd);
    setenv("LD_PRELOAD", preload_path, 1);
    setenv("_SELF_PRELOADED", "1", 1);

    execve("/proc/self/exe", argv, environ);
    perror("execve"); _exit(1);
}

#include <arpa/inet.h>
#include <dirent.h>
#include <ftw.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <sys/prctl.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/limits.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <map>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "vendored/Sha256Portable.hpp"
#include "vendored/BigIntModExp.hpp"
#include "bambu_config.h"

#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/rsa.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/err.h>

// Declaration headers (no definitions).
#include "logging.h"
#include "version.h"
#include "bigint.h"
#include "envelope.h"
#include "capture.h"
#include "reconstruct.h"
#include "output.h"
#include "fake_broker.h"
#include "daemon.h"

// ===========================================================================
// Logging globals (definitions; declared extern in logging.h)
// ===========================================================================
double g_t0 = 0;
bool g_verbose = false;

// ===========================================================================
// CLI parsing
// ===========================================================================
// Resolve the OS-specific BambuStudio user config directory (shared with the
// Windows host, see src/bambu_config.h).
static std::string bambustudio_config_dir() {
    return bbl_config::config_dir();
}

// Best-effort `mkdir -p` of the parent directory of a file path.
static void ensure_parent_dir(const std::string& file_path) {
    auto slash = file_path.rfind('/');
    if (slash == std::string::npos || slash == 0) return;
    const std::string dir = file_path.substr(0, slash);
    std::string acc;
    for (size_t i = 0; i < dir.size(); ++i) {
        acc += dir[i];
        if (dir[i] == '/' && acc.size() > 1) mkdir(acc.c_str(), 0700);
    }
    mkdir(dir.c_str(), 0700);
}

// ======================================================================
//  WRAPPER SIGNER CONFIG  —  edit here if needed
// ----------------------------------------------------------------------
//  Standalone offline MQTT signer: drives the real networking plugin against
//  an in-process fake printer (no network, no real printer) to produce a valid
//  RSA signature over a {"print":{...}} payload.
//
//  Every identity value below is a MADE-UP placeholder, not tied to any real
//  printer: the fake printer accepts any credentials, and the device-cert step
//  echoes the plugin's own app certificate back, so no real serial or device
//  certificate is ever used.
// ======================================================================
namespace cfg {
    // Made-up printer serial (any plausible ~15-char Bambu-style serial works).
    static const char* kDevSerial  = "00M00A000000000";
    // Made-up LAN access code (the fake printer accepts anything).
    static const char* kAccessCode = "00000000";
    // The plugin is looked up next to this executable, by this name. (No cloud
    // cert is used: the plugin signs without one.)
    static const char* kPluginName = "libbambu_networking.so";
    // Seconds to wait for a signature before giving up.
    static const int   kTimeoutSec = 60;
    // Default TCP port for --serve-tcp (the resident signing service).
    static const int   kServePort  = 4253;
}

// Directory containing this executable (for locating the plugin / cert next to it).
static std::string exe_dir() {
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return ".";
    buf[n] = 0;
    std::string p(buf);
    size_t s = p.rfind('/');
    return (s == std::string::npos) ? std::string(".") : p.substr(0, s);
}

struct Args {
    std::string plugin_path;
    std::string envelopes_path;
    std::string modulus_n_hex;
    std::string dev_id;
    std::string access_code;
    std::string access_code_opt;
    std::string sign_payload;   // positional: a single {"print":{...}} JSON to sign
    std::string out_path;   // empty => default to the BambuStudio config dir
    bool verbose              = false;
    bool debug                = false;   // --debug: keep diagnostics on stderr
    bool serve                = false;   // --serve: stream payloads from stdin
    int  serve_tcp_port       = -1;      // --serve-tcp [port]: resident TCP service
    std::string connect_to;              // --connect [host:port]: thin client mode
    int timeout_s             = 60;
    bool  no_envelopes        = false;
};

static void usage_simple(const char* prog) {
    std::fprintf(stderr,
        "Offline Bambu MQTT signer. Signs a top-level \"print\" JSON payload with\n"
        "no printer and no network (the plugin only talks to an in-process fake\n"
        "printer, and is blocked from all non-loopback network by default).\n"
        "\n"
        "Output: three stdout lines (all diagnostics go to stderr):\n"
        "  NORMALIZED: <re-serialized signed payload = the exact signed bytes>\n"
        "  SIGNATURE:  <base64 RSA-SHA256 signature>\n"
        "  SIGNED:     <full JSON frame sent to the printer, signature embedded>\n"
        "\n"
        "Modes:\n"
        "  %s '<json>'                        one-shot (~3s: plugin inits each run)\n"
        "  %s --serve                         sign one payload per stdin line (warm)\n"
        "  %s --serve-tcp [port]              resident service, default port %d;\n"
        "                                     warms once, then ~0.3s per signature\n"
        "  %s --connect [host:port] '<json>'  thin client to a --serve-tcp service\n"
        "\n"
        "TCP protocol (any external program): send one JSON payload + '\\n'; read\n"
        "back the three lines above (or an 'ERROR: ...' line), then a line 'DONE'.\n"
        "\n"
        "The plugin is loaded from next to the binary (override: --plugin PATH).\n"
        "Identity values are made-up placeholders (cfg block, main.cpp).\n"
        "Other options: --dev-id ID, --timeout N (default %d), --debug, --verbose.\n"
        "\n"
        "Example:\n"
        "  %s '{\"print\":{\"command\":\"gcode_line\",\"param\":\"M105\\n\"}}'\n",
        prog, prog, prog, cfg::kServePort, prog, cfg::kTimeoutSec, prog);
}

// Global daemon PID for signal handler cleanup.
static int g_cleanup_pipe[2] = {-1, -1};
static pid_t g_daemon_pid_atomic = 0;

// Recursively delete the run's temp root (g_tmp_root). Best-effort: used from
// normal exit (atexit), the signal handler, and before every _exit() path, so
// nothing is left behind in /tmp.
static int rm_tree_cb(const char* p, const struct stat*, int, struct FTW*) {
    remove(p);   // unlink files / rmdir now-empty dirs (FTW_DEPTH = children first)
    return 0;
}
static void cleanup_tmp_root() {
    if (!g_tmp_root.empty())
        nftw(g_tmp_root.c_str(), rm_tree_cb, 16, FTW_DEPTH | FTW_PHYS);
}

static void cleanup_signal_handler(int /*sig*/) {
    pid_t dpid = g_daemon_pid_atomic;
    if (dpid > 0) {
        kill(dpid, SIGKILL);
        kill(-dpid, SIGKILL);
    }
    cleanup_tmp_root();
    _exit(1);
}

int main(int argc, char** argv) {
    // Phase 0: re-exec with LD_PRELOAD shim if not already done.
    bootstrap_if_needed(argc, argv);

    // Phase 1 from here.
    g_t0 = now_s();

    // Install signal handler to clean up on SIGTERM/SIGINT.
    {
        struct sigaction sa{};
        sa.sa_handler = cleanup_signal_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESETHAND;
        sigaction(SIGTERM, &sa, nullptr);
        sigaction(SIGINT,  &sa, nullptr);
    }

    prctl(PR_SET_NAME, "bambustu_main", 0, 0, 0);

    {
        struct rlimit rl{0, 0};
        setrlimit(RLIMIT_CORE, &rl);
    }

    // ---- Parse simplified CLI ----
    Args args;
    args.no_envelopes = true;
    args.timeout_s    = 120;

    bool show_help = false;

    for (int i = 1; i < argc; ++i) {
        std::string s = argv[i];
        auto need = [&](std::string& slot) -> bool {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "missing value for %s\n", s.c_str());
                return false;
            }
            slot = argv[++i];
            return true;
        };
        if      (s == "--plugin")      { if (!need(args.plugin_path)) return 2; }
        else if (s == "--out")         { if (!need(args.out_path)) return 2; }
        else if (s == "--envelopes")   {
            if (!need(args.envelopes_path)) return 2;
            args.no_envelopes = false;
        }
        else if (s == "--timeout")     {
            std::string t; if (!need(t)) return 2;
            args.timeout_s = std::atoi(t.c_str());
        }
        else if (s == "--dev-id")      { if (!need(args.dev_id)) return 2; }
        else if (s == "--access-code") { if (!need(args.access_code_opt)) return 2; }
        else if (s == "--verbose")     { args.verbose = true; }
        else if (s == "--debug")       { args.debug = true; }
        else if (s == "--serve")       { args.serve = true; }
        else if (s == "--connect")     {
            args.connect_to = "127.0.0.1:" + std::to_string(cfg::kServePort);
            // Optionally consume a following host:port — but NOT the JSON payload
            // (which also contains ':'). Require no '{' and a numeric port.
            if (i + 1 < argc) {
                std::string nx = argv[i + 1];
                size_t cc = nx.rfind(':');
                bool is_hp = nx[0] != '-' && nx.find('{') == std::string::npos &&
                             cc != std::string::npos && cc + 1 < nx.size();
                for (size_t q = cc + 1; is_hp && q < nx.size(); q++)
                    if (nx[q] < '0' || nx[q] > '9') is_hp = false;
                if (is_hp) args.connect_to = argv[++i];
            }
        }
        else if (s == "--serve-tcp")   {
            args.serve_tcp_port = cfg::kServePort;
            // Optional following numeric arg overrides the port.
            if (i + 1 < argc) {
                const char* n = argv[i + 1];
                bool num = *n != 0;
                for (const char* q = n; *q; q++) if (*q < '0' || *q > '9') num = false;
                if (num) { args.serve_tcp_port = std::atoi(n); i++; }
            }
        }
        else if (s == "--help" || s == "-h") { show_help = true; }
        else if (!s.empty() && s[0] != '-' && args.sign_payload.empty()) {
            // First positional argument: the JSON payload to sign.
            args.sign_payload = s;
        }
        else {
            std::fprintf(stderr, "unknown argument: %s\n", s.c_str());
            show_help = true;
        }
    }

    // Made-up identity (no real printer involved). --access-code only matters in
    // dev MITM mode; by default the fake printer accepts the placeholder code.
    args.access_code = !args.access_code_opt.empty() ? args.access_code_opt
                                                     : cfg::kAccessCode;
    std::string lan_ip = "127.0.0.1";

    if (show_help) {
        usage_simple(argv[0]);
        return 2;
    }

    // Diagnostics were redirected to /dev/null in the Phase-0 bootstrap (unless
    // --debug/--help). The saved real-stderr fd is in SIGNER_ERRFD; use it for
    // user-facing errors so they are visible even in the quiet default mode.
    int err_fd = 2;
    if (const char* e = getenv("SIGNER_ERRFD")) err_fd = atoi(e);

    // ---- Thin client: talk to a running --serve-tcp service, no plugin here ----
    // Sends the payload (positional arg, or each stdin line) to host:port and
    // prints the service's response. This is the fast path (~0.3s/sign) once a
    // service is warm. External programs can speak the same trivial line protocol
    // directly instead of using this client.
    if (!args.connect_to.empty()) {
        std::string host = args.connect_to; int port = cfg::kServePort;
        size_t c = host.find(':');
        if (c != std::string::npos) { port = std::atoi(host.c_str() + c + 1); host = host.substr(0, c); }
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_port = htons((uint16_t)port);
        if (inet_pton(AF_INET, host.c_str(), &sa.sin_addr) != 1 ||
            connect(fd, (sockaddr*)&sa, sizeof sa) != 0) {
            dprintf(err_fd, "error: cannot connect to signer service at %s:%d\n",
                    host.c_str(), port);
            return 7;
        }
        FILE* nin = fdopen(fd, "r");
        FILE* nout = fdopen(dup(fd), "w");
        auto one = [&](const std::string& payload) {
            fprintf(nout, "%s\n", payload.c_str()); fflush(nout);
            char* lp = nullptr; size_t cap = 0; ssize_t ln;
            while ((ln = getline(&lp, &cap, nin)) > 0) {
                // A line "DONE" terminates the response (see the TCP protocol
                // in the README). Don't print the terminator itself.
                if (!strncmp(lp, "DONE", 4) && (ln == 4 || lp[4] == '\n')) break;
                fwrite(lp, 1, ln, stdout);
            }
            free(lp); fflush(stdout);
        };
        if (!args.sign_payload.empty()) {
            one(args.sign_payload);
        } else {
            std::string line;
            while (std::getline(std::cin, line)) {
                if (line.empty() || line[0] == '#') continue;
                one(line);
            }
        }
        fclose(nin); fclose(nout);
        return 0;
    }

    // A single JSON payload is required, except in --serve / --serve-tcp.
    if (args.sign_payload.empty() && !args.serve && args.serve_tcp_port < 0) {
        dprintf(err_fd,
            "error: no JSON payload given (use --help).\n"
            "  %s '{\"print\":{\"command\":\"gcode_line\",\"param\":\"M105\\n\"}}'\n",
            argv[0]);
        return 2;
    }

    // The plugin only ever signs a frame with a top-level "print" object. Reject
    // obviously-invalid input up front with a clear message — otherwise a bad
    // payload is simply never signed and the caller waits out the full timeout.
    auto has_print = [](const std::string& p) {
        return p.find("\"print\"") != std::string::npos;
    };
    if (!args.sign_payload.empty() && !has_print(args.sign_payload)) {
        dprintf(err_fd,
            "error: payload has no top-level \"print\" object; nothing to sign\n");
        return 2;
    }

    // Device serial: made-up placeholder from the config block unless overridden.
    if (args.dev_id.empty())
        args.dev_id = cfg::kDevSerial;

    g_verbose = args.verbose;

    // Default output location: the OS BambuStudio user config directory.
    if (args.out_path.empty())
        args.out_path = bambustudio_config_dir() + "/slicer_key.pem";

    // Plugin: it must sit next to this executable (or be given with --plugin).
    // Use `make plugin` to fetch + hash-check it; the signer never downloads.
    if (args.plugin_path.empty()) {
        std::string local = exe_dir() + "/" + cfg::kPluginName;
        if (access(local.c_str(), R_OK) == 0) {
            args.plugin_path = local;
        } else {
            dprintf(err_fd, "signer: plugin not found next to the binary (%s);\n"
                    "  place %s beside this executable (run 'make plugin'), "
                    "or pass --plugin PATH\n", local.c_str(), cfg::kPluginName);
            return 2;
        }
        LOG_I("plugin: %s", args.plugin_path.c_str());
    }
    g_plugin_path_for_home = args.plugin_path;

    // ---- Identify plugin version from file size ----
    const VersionProfile* ver = identify_version(args.plugin_path);
    double warmup_s = 4.0;
    if (ver) {
        warmup_s = ver->warmup_s;
    }

    LOG_I("bambu_slicer_key_saver");
    LOG_I("mode      : no-printer (fake broker on 127.0.0.1:8883)");
    LOG_I("plugin    : %s", args.plugin_path.c_str());
    LOG_I("out       : %s", args.out_path.c_str());
    LOG_I("timeout   : %ds", args.timeout_s);
    if (ver) {
        LOG_I("version   : %s (size=%lu)", ver->tag, (unsigned long)ver->so_size);
    } else {
        struct stat vst{};
        stat(args.plugin_path.c_str(), &vst);
        LOG_W("version   : UNKNOWN (size=%lu) — using default profile", (unsigned long)(uint64_t)vst.st_size);
    }

    // ---- Locate slicer cert and copy to tmpdir ----
    std::string cert_dir = make_run_tmpdir();
    if (cert_dir.empty()) {
        LOG_E("failed to create temp working directory");
        return 3;
    }
    // The run's temp root (g_tmp_root, = cert_dir) now exists; remove it on any
    // normal exit. _exit() paths and the signal handler call cleanup_tmp_root()
    // explicitly (atexit does not run on _exit).
    atexit(cleanup_tmp_root);
    LOG_I("cert dir  : %s", cert_dir.c_str());

    // ---- Serve mode: create a FIFO the daemon reads payloads from ----
    std::string serve_fifo;
    if (args.serve || args.serve_tcp_port >= 0) {
        serve_fifo = cert_dir + "/sign.fifo";
        unlink(serve_fifo.c_str());
        if (mkfifo(serve_fifo.c_str(), 0600) != 0) {
            dprintf(err_fd, "signer: cannot create FIFO %s\n", serve_fifo.c_str());
            return 3;
        }
        setenv("BAMBU_SIGN_FIFO", serve_fifo.c_str(), 1);
    }

    // ---- Signer mode: stage the payload for the daemon's injection thread ----
    if (!args.sign_payload.empty()) {
        std::string pf = cert_dir + "/sign_payload.jsonl";
        FILE* f = fopen(pf.c_str(), "wb");
        if (!f) { LOG_E("cannot write sign payload file %s", pf.c_str()); return 3; }
        fwrite(args.sign_payload.data(), 1, args.sign_payload.size(), f);
        fputc('\n', f);
        fclose(f);
        setenv("BAMBU_SIGN_PAYLOADS", pf.c_str(), 1);
        // NOT once: the first send races the device_cert_installed gate (rc=-2);
        // the daemon retries (fresh sequence_id each time) until one gets signed,
        // then the broker captures it and the host exits.
        LOG_I("signer mode: payload staged (%zu bytes)", args.sign_payload.size());
    }

    bn::BigInt N;
    if (!args.modulus_n_hex.empty()) {
        N = bn::from_hex(args.modulus_n_hex);
        if (!N.is_zero())
            LOG_I("--modulus cross-check provided (%d bits)", N.bit_length());
    }

    // ---- Load envelopes if given ----
    std::vector<Envelope> envs;
    if (!args.no_envelopes) {
        std::string body = slurp(args.envelopes_path);
        if (body.empty()) {
            LOG_E("envelopes file empty/missing: %s", args.envelopes_path.c_str());
            return 3;
        }
        if (!mini_json::parse_envelopes(body, envs)) {
            LOG_E("could not parse envelopes JSON");
            return 3;
        }
        LOG_I("envelopes: %zu", envs.size());
    } else {
        LOG_I("envelopes: none (validation skipped)");
    }

    // Containment: block the plugin from reaching anything but loopback (the
    // fake printer). The plugin otherwise attempts one cloud HTTPS connection.
    // Default on; set BAMBU_BLOCK_EXTERNAL=0 to allow (dev/MITM only).
    setenv("BAMBU_BLOCK_EXTERNAL", "1", 0);

    // ---- Start fake printer broker ----
    LOG_I("starting fake TLS MQTT broker on 127.0.0.1:8883");
    FakePrinterBroker fake_broker;
    if (!fake_broker.start(args.dev_id)) {
        LOG_E("failed to start fake printer broker on port 8883");
        return 4;
    }
    g_connect_redirect_so_path = fake_broker.connect_redirect_so_path;
    g_watchdog_v2_so_path      = fake_broker.watchdog_v2_so_path;
    g_allow_ptrace_so_path     = fake_broker.allow_ptrace_so_path;
    g_rdtsc_so_path            = fake_broker.rdtsc_so_path;
    g_fake_printer_port = fake_broker.port;

    // ---- Seed the pinned device cert (02.09 LAN TLS) ----
    // The 02.09 plugin, on connect_printer(ssl=1), opens <cert_dir>/printer.cer
    // as the trust anchor it verifies the printer's TLS cert against, and aborts
    // the connection *before* the TLS ClientHello if the file is missing. The
    // broker presents a self-signed leaf, so pinning printer.cer to that same
    // cert makes verification self-consistent. (Observed: w/o this the plugin
    // connects TCP then immediately FINs; openat shows it reading printer.cer.)
    if (!fake_broker.printer_cert_pem.empty()) {
        std::string pc = cert_dir + "/printer.cer";
        FILE* pcf = fopen(pc.c_str(), "wb");
        if (pcf) {
            fwrite(fake_broker.printer_cert_pem.data(), 1,
                   fake_broker.printer_cert_pem.size(), pcf);
            fclose(pcf);
            LOG_I("seeded pinned device cert: %s (%zu bytes)",
                  pc.c_str(), fake_broker.printer_cert_pem.size());
        } else {
            LOG_W("could not write printer.cer to %s", pc.c_str());
        }
    }

    // ---- Write daemon binary to memfd ----
    std::string daemon_exe = write_daemon_memfd();
    if (daemon_exe.empty()) {
        LOG_E("failed to write daemon binary to memfd");
        return 4;
    }
    LOG_I("daemon exe: %s", daemon_exe.c_str());

    // ---- Set up H2S home directory ----
    std::string h2s_home = setup_h2s_home(args.dev_id);
    if (h2s_home.empty()) {
        LOG_E("failed to set up H2S home directory");
        return 4;
    }

    // ---- Launch daemon ----
    double daemon_start_ts = now_s();
    std::string daemon_log = cert_dir + "/daemon.log";
    pid_t daemon_pid = launch_daemon(daemon_exe, h2s_home, args.plugin_path,
                                     args.dev_id, args.access_code, lan_ip,
                                     cert_dir, daemon_log);
    if (daemon_pid < 0) {
        LOG_E("failed to launch daemon");
        return 4;
    }
    g_daemon_pid_atomic = daemon_pid;
    LOG_I("daemon launched: PID %d", (int)daemon_pid);
    LOG_I("daemon log: %s", daemon_log.c_str());

    // ---- Read seccomp notif_fd from daemon constructor ----
    if (g_openat_notif_pipe_rd >= 0) {
        struct pollfd pf = { g_openat_notif_pipe_rd, POLLIN, 0 };
#ifdef USE_SECCOMP_UNOTIFY
        int pr = poll(&pf, 1, 3000);
#else
        int pr = poll(&pf, 1, 0);
#endif
        if (pr > 0 && (pf.revents & POLLIN)) {
            int daemon_notif_fd = -1;
            ssize_t nr = read(g_openat_notif_pipe_rd, &daemon_notif_fd, sizeof(int));
            if (nr == sizeof(int) && daemon_notif_fd >= 0) {
                LOG_I("openat: daemon notif_fd=%d (in daemon pid=%d)", daemon_notif_fd, daemon_pid);
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
                long pidfd = syscall(SYS_pidfd_open, (pid_t)daemon_pid, 0);
                if (pidfd < 0) {
                    LOG_W("pidfd_open(daemon=%d) failed: %s — openat supervisor disabled",
                          daemon_pid, strerror(errno));
                } else {
                    long local_fd = syscall(SYS_pidfd_getfd, (int)pidfd, daemon_notif_fd, 0);
                    close((int)pidfd);
                    if (local_fd < 0) {
                        LOG_W("pidfd_getfd(notif_fd=%d) failed: %s — openat supervisor disabled",
                              daemon_notif_fd, strerror(errno));
                    } else {
                        g_openat_notif_fd = (int)local_fd;
                        LOG_I("openat notif_fd=%d stolen via pidfd_getfd (daemon fd was %d)",
                              (int)local_fd, daemon_notif_fd);
                    }
                }
            } else {
                LOG_W("notif pipe read failed nr=%zd daemon_notif_fd=%d", nr, daemon_notif_fd);
            }
        } else if (pr == 0) {
            LOG_W("notif pipe timeout — openat supervisor disabled");
        } else {
            LOG_W("notif pipe poll failed: %s — openat supervisor disabled", strerror(errno));
        }
        close(g_openat_notif_pipe_rd);
        g_openat_notif_pipe_rd = -1;
    }

    // ---- Start openat supervisor thread ----
    if (g_openat_notif_fd >= 0) {
        LOG_I("starting openat supervisor thread (notif_fd=%d)", g_openat_notif_fd);
        g_notif_stop_flag.store(false, std::memory_order_relaxed);
        int nfd = g_openat_notif_fd;
        g_notif_thread = std::thread([nfd]() {
            openat_supervisor_thread(nfd, &g_notif_stop_flag);
        });
    } else {
        LOG_I("openat supervisor not started (no notif_fd)");
    }

    // ---- Wait for plugin to be loaded ----
    LOG_I("waiting for libbambu_networking to map (max 90s)...");
    pid_t target_pid = wait_for_libbambu(daemon_pid, args.plugin_path, 90);
    if (target_pid == 0) {
        LOG_E("libbambu_networking never mapped in daemon — bailing");
        LOG_I("daemon log tail:");
        {
            FILE* f = fopen(daemon_log.c_str(), "r");
            if (f) {
                fseek(f, 0, SEEK_END);
                long sz = ftell(f);
                long off = std::max(0L, sz - 4096L);
                fseek(f, off, SEEK_SET);
                char buf[4097];
                size_t n = fread(buf, 1, 4096, f);
                buf[n] = 0;
                fclose(f);
                std::fprintf(stderr, "%s\n", buf);
            }
        }
        kill(daemon_pid, SIGKILL);
        waitpid(daemon_pid, nullptr, 0);
        return 5;
    }
    LOG_I("libbambu mapped in PID %d", (int)target_pid);

    // ---- Serve-TCP: resident warm signing service ----
    // Warms the plugin once, then answers TCP clients: send one JSON payload
    // per line, get back the three NORMALIZED/SIGNATURE/SIGNED lines followed by
    // a blank line. Requests are serialized (one signature at a time). Designed
    // for Docker: run as the container entrypoint and publish the port.
    if (args.serve_tcp_port >= 0) {
        FILE* ff = fopen(serve_fifo.c_str(), "w");
        if (!ff) { dprintf(err_fd, "signer: cannot open FIFO\n");
                   kill(daemon_pid, SIGKILL); kill(-daemon_pid, SIGKILL);
                   cleanup_tmp_root(); _exit(6); }
        setvbuf(ff, nullptr, _IONBF, 0);

        // Pre-warm: sign one throwaway payload so the first real client is fast.
        auto sign_one = [&](const std::string& payload, std::string& n,
                            std::string& s, std::string& f, int wait_ms) -> bool {
            fake_broker_reset_signed(fake_broker);
            fprintf(ff, "%s\n", payload.c_str()); fflush(ff);
            if (!fake_broker_wait_signed(fake_broker, wait_ms)) return false;
            n = fake_broker.signed_preimage; s = fake_broker.signed_sig;
            f = fake_broker.signed_fullmsg; return true;
        };
        { std::string n, s, f;
          int w = (args.timeout_s > 0 ? args.timeout_s : 60) * 1000;
          bool ok = sign_one("{\"print\":{\"command\":\"gcode_line\",\"param\":\"M400\\n\"}}",
                             n, s, f, w);
          LOG_I("serve-tcp: warmup %s", ok ? "ok" : "FAILED"); }

        int lsock = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1; setsockopt(lsock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        struct sockaddr_in sa{}; sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
        sa.sin_port = htons((uint16_t)args.serve_tcp_port);
        if (bind(lsock, (sockaddr*)&sa, sizeof sa) != 0 || listen(lsock, 16) != 0) {
            dprintf(err_fd, "signer: cannot bind/listen on port %d\n", args.serve_tcp_port);
            kill(daemon_pid, SIGKILL); kill(-daemon_pid, SIGKILL);
            cleanup_tmp_root(); _exit(6);
        }
        dprintf(err_fd, "bambu-signer: listening on 0.0.0.0:%d (ready)\n", args.serve_tcp_port);
        LOG_I("serve-tcp: listening on port %d", args.serve_tcp_port);

        signal(SIGPIPE, SIG_IGN);
        for (;;) {
            int c = accept(lsock, nullptr, nullptr);
            if (c < 0) continue;
            FILE* in  = fdopen(c, "r");
            FILE* out = fdopen(dup(c), "w");
            if (!in || !out) { if (in) fclose(in); if (out) fclose(out); close(c); continue; }
            char* linep = nullptr; size_t cap = 0; ssize_t ln;
            while ((ln = getline(&linep, &cap, in)) > 0) {
                // strip trailing CR/LF
                while (ln > 0 && (linep[ln-1] == '\n' || linep[ln-1] == '\r')) linep[--ln] = 0;
                if (ln == 0 || linep[0] == '#') continue;
                // Every response — success or error — ends with a line "DONE",
                // so clients read until the terminator instead of counting lines.
                std::string n, s, f;
                if (!has_print(linep)) {
                    fprintf(out, "ERROR: payload has no \"print\" object\nDONE\n");
                } else if (sign_one(linep, n, s, f, 15000)) {
                    fprintf(out, "NORMALIZED: %s\nSIGNATURE: %s\nSIGNED: %s\nDONE\n",
                            n.c_str(), s.c_str(), f.c_str());
                } else {
                    fprintf(out, "ERROR: signing timed out\nDONE\n");
                }
                fflush(out);
            }
            free(linep);
            fclose(in); fclose(out);
        }
    }

    // ---- Serve mode: one-time warmup, then sign a stream of stdin payloads ----
    if (args.serve) {
        // Open the FIFO for writing (unblocks the daemon's reader).
        FILE* ff = fopen(serve_fifo.c_str(), "w");
        if (!ff) { dprintf(err_fd, "signer: cannot open FIFO for writing\n");
                   kill(daemon_pid, SIGKILL); kill(-daemon_pid, SIGKILL);
                   cleanup_tmp_root(); _exit(6); }
        setvbuf(ff, nullptr, _IONBF, 0);  // unbuffered: deliver each line at once
        int first_ms = (args.timeout_s > 0 ? args.timeout_s : 60) * 1000;
        std::string line;
        bool any = false;
        while (std::getline(std::cin, line)) {
            if (line.empty() || line[0] == '#') continue;
            // Each response ends with a line "DONE" (matches the TCP protocol).
            if (!has_print(line)) {
                fputs("ERROR: payload has no \"print\" object\nDONE\n", stdout);
                fflush(stdout);
                continue;
            }
            fake_broker_reset_signed(fake_broker);
            fprintf(ff, "%s\n", line.c_str());
            fflush(ff);
            // First signature absorbs the warmup; later ones are quick.
            int wait_ms = any ? 15000 : first_ms;
            if (!fake_broker_wait_signed(fake_broker, wait_ms)) {
                fputs("ERROR: signing timed out\nDONE\n", stdout);
                fflush(stdout);
                continue;
            }
            any = true;
            fputs("NORMALIZED: ", stdout);
            fwrite(fake_broker.signed_preimage.data(), 1, fake_broker.signed_preimage.size(), stdout);
            fputc('\n', stdout);
            fputs("SIGNATURE: ", stdout);
            fwrite(fake_broker.signed_sig.data(), 1, fake_broker.signed_sig.size(), stdout);
            fputc('\n', stdout);
            fputs("SIGNED: ", stdout);
            fwrite(fake_broker.signed_fullmsg.data(), 1, fake_broker.signed_fullmsg.size(), stdout);
            fputc('\n', stdout);
            fputs("DONE\n", stdout);
            fflush(stdout);
        }
        fclose(ff);
        kill(daemon_pid, SIGKILL);
        kill(-daemon_pid, SIGKILL);
        cleanup_tmp_root();
        _exit(0);
    }

    // ---- Signer mode: wait for the plugin to sign, print result, exit ----
    if (!args.sign_payload.empty()) {
        int wait_ms = (args.timeout_s > 0 ? args.timeout_s : 60) * 1000;
        LOG_I("signer mode: waiting up to %ds for a signed publish...", wait_ms / 1000);
        bool ok = fake_broker_wait_signed(fake_broker, wait_ms);
        if (ok) {
            // NORMALIZED: the re-serialized signed payload (the exact signed bytes).
            // SIGNATURE:  its base64 RSA signature.
            // SIGNED:     the full JSON frame as sent to the printer (header+print,
            //             with the signature embedded in header.sign_string).
            fputs("NORMALIZED: ", stdout);
            fwrite(fake_broker.signed_preimage.data(), 1,
                   fake_broker.signed_preimage.size(), stdout);
            fputc('\n', stdout);
            fputs("SIGNATURE: ", stdout);
            fwrite(fake_broker.signed_sig.data(), 1,
                   fake_broker.signed_sig.size(), stdout);
            fputc('\n', stdout);
            fputs("SIGNED: ", stdout);
            fwrite(fake_broker.signed_fullmsg.data(), 1,
                   fake_broker.signed_fullmsg.size(), stdout);
            fputc('\n', stdout);
            fflush(stdout);
        } else {
            dprintf(err_fd, "signer: timed out waiting for a signature (try --debug)\n");
        }
        // Kill the daemon/plugin and exit hard: a blocking broker thread would
        // otherwise hang a normal return. The result is already on stdout.
        kill(daemon_pid, SIGKILL);
        kill(-daemon_pid, SIGKILL);
        fflush(stdout);
        fflush(stderr);
        cleanup_tmp_root();
        _exit(ok ? 0 : 6);
    }

    // ---- VMP warm-up ----
    {
        const char* env_delay = std::getenv("BBL_SEIZE_DELAY");
        if (env_delay) {
            double extra_delay = std::atof(env_delay);
            if (extra_delay > 0) {
                LOG_I("BBL_SEIZE_DELAY=%.1fs: letting VMP run untraced (self-test window)...", extra_delay);
                double deadline = now_s() + extra_delay;
                while (now_s() < deadline) {
                    usleep(500 * 1000);
                    if (kill(daemon_pid, 0) != 0) {
                        LOG_E("daemon died during seize delay");
                        return 7;
                    }
                }
                LOG_I("BBL_SEIZE_DELAY elapsed — attaching now");
            }
        } else {
            double elapsed = now_s() - daemon_start_ts;
            if (elapsed < warmup_s) {
                double wait_s = warmup_s - elapsed;
                LOG_I("VMP warm-up: waiting %.1fs (until %.0fs from daemon start)", wait_s, warmup_s);
                while (wait_s > 0.0) {
                    double slice = std::min(wait_s, 2.0);
                    usleep((useconds_t)(slice * 1e6));
                    wait_s -= slice;
                    if (kill(daemon_pid, 0) != 0) {
                        LOG_E("daemon died during warm-up wait");
                        return 7;
                    }
                }
                LOG_I("VMP warm-up complete");
            }
        }
    }

    // ---- Arm DR0 and capture ----
    LOG_I("attaching to PID %d for d-capture (timeout=%ds)...",
          (int)target_pid, args.timeout_s);

    bool require_bytes = true;
    CaptureResult cap = drive_capture_attach(target_pid, args.plugin_path,
                                             args.timeout_s, require_bytes, ver);

    // Write any recovered BambuNetworkEngine.conf plaintext candidates next to
    // the key output (independent of whether the RSA capture succeeded).
    if (!cap.conf_candidates.empty()) {
        std::string dir = args.out_path;
        auto sl = dir.rfind('/');
        dir = (sl == std::string::npos) ? std::string(".") : dir.substr(0, sl);
        ensure_parent_dir(args.out_path);
        for (size_t i = 0; i < cap.conf_candidates.size(); ++i) {
            std::string p = dir + "/network_engine_conf_" + std::to_string(i) + ".json";
            int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (fd >= 0) {
                (void)!write(fd, cap.conf_candidates[i].data(), cap.conf_candidates[i].size());
                close(fd);
                LOG_I("network-engine conf candidate: %s (%zu bytes)",
                      p.c_str(), cap.conf_candidates[i].size());
            }
        }
    }

    // Write the recovered conf AES key (independent of the RSA capture outcome).
    if (!cap.conf_key.empty()) {
        std::string kp = args.out_path;
        auto sl = kp.rfind('/');
        kp = (sl == std::string::npos ? std::string(".") : kp.substr(0, sl))
             + "/network_engine.key";
        ensure_parent_dir(args.out_path);
        int kfd = open(kp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (kfd >= 0) {
            (void)!write(kfd, cap.conf_key.data(), cap.conf_key.size());
            close(kfd);
            LOG_I("network-engine conf key (%zu-bit) written: %s",
                  cap.conf_key.size() * 8, kp.c_str());
        }
    } else {
        LOG_W("network-engine conf key not recovered from plugin memory");
    }

    // Write the recovered log AES key (independent of the RSA capture outcome).
    if (!cap.log_key.empty()) {
        std::string lk = args.out_path;
        auto sl = lk.rfind('/');
        lk = (sl == std::string::npos ? std::string(".") : lk.substr(0, sl))
             + "/debug_log.key";
        ensure_parent_dir(args.out_path);
        int lkfd = open(lk.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (lkfd >= 0) {
            (void)!write(lkfd, cap.log_key.data(), cap.log_key.size());
            close(lkfd);
            LOG_I("debug-log key (%zu-bit) written: %s",
                  cap.log_key.size() * 8, lk.c_str());
        }
    } else {
        LOG_W("debug-log key not recovered from plugin memory");
    }

    // Shut down daemon.
    LOG_I("shutting down daemon...");
    kill(daemon_pid, SIGTERM);
    {
        int st = 0;
        for (int i = 0; i < 20; ++i) {
            pid_t r = waitpid(daemon_pid, &st, WNOHANG);
            if (r == daemon_pid || r < 0) break;
            usleep(100 * 1000);
        }
        kill(daemon_pid, SIGKILL);
        waitpid(daemon_pid, nullptr, 0);
    }

    if (!cap.ok) {
        LOG_E("capture failed: only %zu bytes (need %d)",
              cap.stream.size(), version_02_05_03_63::TOTAL_BYTES);
        if (cap.total_traps > 0)
            LOG_W("trap count = %d (expected multiples of 256)", cap.total_traps);
        LOG_I("daemon log tail:");
        {
            FILE* f = fopen(daemon_log.c_str(), "r");
            if (f) {
                fseek(f, 0, SEEK_END);
                long sz = ftell(f);
                long off = std::max(0L, sz - 4096L);
                fseek(f, off, SEEK_SET);
                char buf[4097];
                size_t n = fread(buf, 1, 4096, f);
                buf[n] = 0;
                fclose(f);
                std::fprintf(stderr, "%s\n", buf);
            }
        }
        return 5;
    }
    LOG_I("byte stream complete (%zu bytes), traps=%d sign_cycles=%d",
          cap.stream.size(), cap.total_traps, cap.sign_cycles);

    // ---- Reconstruct ----
    int min_matches = args.no_envelopes ? 0 : 3;

    DRecon R = reconstruct_no_N(cap.stream, version_02_05_03_63::E_PUB,
                                version_02_05_03_63::MAX_K);
    bn::BigInt N_used;
    if (R.ok) {
        N_used = bn::mul(R.p, R.q);
        LOG_I("recovered N from captured CRT factors (%d bits)", N_used.bit_length());
        if (!N.is_zero()) {
            if (bn::BigInt::cmp(N_used, N) == 0)
                LOG_I("recovered N matches --modulus cross-check");
            else
                LOG_W("recovered N DIFFERS from --modulus — using recovered N");
        }
    }
    if (!R.ok) {
        LOG_E("reconstruction failed (factor recovery produced no valid mode)");
        std::string hex;
        char buf[3];
        for (size_t i = 0; i < std::min<size_t>(64, cap.stream.size()); ++i) {
            snprintf(buf, 3, "%02x", cap.stream[i]);
            hex += buf;
        }
        LOG_W("stream[0..63]: %s", hex.c_str());
        return 6;
    }
    LOG_I("factor recovery: k=%d mode=%s", R.k_found, R.mode.c_str());

    // ---- Envelope validation ----
    int env_pass = 0;
    if (!args.no_envelopes) {
        env_pass = validate_envelopes(R.d, N_used, envs);
        LOG_I("envelope validation: %d/%zu", env_pass, envs.size());
        if (env_pass < min_matches) {
            LOG_E("only %d envelopes matched (need >= %d)", env_pass, min_matches);
            return 7;
        }
    } else {
        LOG_I("envelope validation: skipped");
    }

    // ---- Print d to stdout ----
    std::string d_hex = bn::to_hex_str(R.d, false);
    std::printf("d=%s\n", d_hex.c_str());
    std::fflush(stdout);

    // ---- Write output ----
    ensure_parent_dir(args.out_path);
    if (!write_pem_output(args.out_path, R, N_used)) {
        return 8;
    }
    LOG_I("%s written", args.out_path.c_str());
    LOG_I("wall time: %.2f s", now_s() - g_t0);

    // Temp-root removal happens in cleanup_tmp_root() via atexit (registered
    // once the root exists), so it runs on this return path too.
    (void)g_cleanup_pipe;  // suppress unused warning

    return 0;
}
