#pragma once
#include <string>
#include <sys/types.h>

// Globals set by main(), used in daemon grandchild and setup_h2s_home.
// Defined in daemon.cpp.
// Per-run temp root (mkdtemp'd by make_run_tmpdir). Everything the signer
// writes to /tmp lives under here so it can be removed in one shot on exit.
extern std::string g_tmp_root;

extern std::string g_connect_redirect_so_path;
extern std::string g_watchdog_v2_so_path;
extern std::string g_allow_ptrace_so_path;
extern std::string g_rdtsc_so_path;
extern int g_fake_printer_port;
extern std::string g_plugin_path_for_home;

// Create the per-run temp root (sets g_tmp_root); returns its path or empty.
std::string make_run_tmpdir();

// Write daemon binary to a memfd; returns "/proc/self/fd/<n>" or empty.
std::string write_daemon_memfd();

// Set up the H2S home directory; returns home path or empty.
std::string setup_h2s_home(const std::string& dev_id);

// Launch the net daemon; returns PID or -1.
pid_t launch_daemon(const std::string& daemon_exe,
                    const std::string& h2s_home,
                    const std::string& plugin_path,
                    const std::string& dev_id,
                    const std::string& access_code,
                    const std::string& lan_ip,
                    const std::string& cert_dir,
                    const std::string& log_path);

// Wait until libbambu_networking.so is mapped; returns PID or 0.
pid_t wait_for_libbambu(pid_t daemon_pid,
                         const std::string& plugin_path,
                         int timeout_s);
