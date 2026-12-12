# bambu-signer

Standalone tool that produces a valid RSA-SHA256 signature over a Bambu MQTT `print` payload with no printer and no network. It loads the real networking plugin and drives it against an in-process fake printer; the plugin performs its normal obfuscated internal signing and this program extracts the result. 

The plugin is by blocked from making any non-loopback TCP connections by default (since it doesn't need to for this).

Tested against the 02.09.02.50 plugin version, but others may work.

## Docker Quickstart

Build and start (will automatically download the required network plugin):
```bash
docker compose up -d --build
```

By default, its ports listen on 127.0.0.1 on the host, so it's not exposed to your network.

Once it's up, request a signature:
```bash
curl -d '{"print": {"sequence_id": "21166","ams_id": 0,"tray_id": 2,"slot_id": 2,"tray_info_idx": "GFA00","setting_id": "","tray_color": "000000FF","nozzle_temp_min": 190,"nozzle_temp_max": 240,"tray_type": "PLA","command": "ams_filament_setting"}}' http://127.0.0.1:8253/sign
```

To access the signer from another Docker project, modify that project's `docker-compose` stack to join the external `bambu-signer` network that this project creates:
```yaml
services:
  other-app:
    networks: [default, bambu-signer]

networks:
  bambu-signer:
    external: true
```

That app can then reach the signer's REST interface at `http://bambu-signer:8253`. 

## Native Build

Prerequisites (Debian/Ubuntu):
```bash
sudo apt-get install build-essential cmake ninja-build xxd curl unzip libssl-dev libcurl4-openssl-dev zlib1g-dev
```

Build the `bambu-signer` binary in this directory:
```bash
make                 # -> ./bambu-signer
make static          # portable binary (static libstdc++/OpenSSL/zlib)
```

## Setup the networking plugin

Signing is handled by the Bambu Studio networking plugin (`libbambu_networking.so`). Fetch and verify the known-working version into this directory, it needs to be next to the built binary:
```bash
make plugin          # only runs if ./libbambu_networking.so is absent
```

This downloads build `02.09.02.50` from https://public-cdn.bblmw.com/upgrade/studio/plugins/02.09.02.50/8c6a3bef27/linux_02.09.02.50.zip. If a plugin file is already present, `make plugin` leaves it alone. You can also drop your own `libbambu_networking.so` next to the binary, or point the binary at one with `--plugin PATH`. Other plugin versions may or may not work with this.

## Usage

### Single signature

```bash
./bambu-signer '<json-payload>'
```
- Note the single quotes, to avoid shell expansion of the JSON.
- One-off signatures take ~3-4s to complete because the plugin spends ~2.5s on CPU-bound self-initialization at load.

The payload must be a JSON object with a top-level `"print"` object; for best results, it should resemble a real MQTT payload a printer would receive. The plugin sanitizes and re-serializes it, so this won't sign arbitrary bytes, and might modify what you send it before signing it.

Example payload (G28 is the toolhead homing command):
```json
{"print":{"command":"gcode_line","param":"G28\n"}}
```

Output is three prefixed lines on stdout:
- `NORMALIZED: ` the re-serialized signed payload (the exact bytes that the plugin actually signed)
- `SIGNATURE: `  the base64 RSA signature
- `SIGNED: `     the full JSON frame as sent to the printer (signature embedded in `header.sign_string`)

Diagnostics are suppressed by default; pass `--debug` to show them on stderr.

**Errors.** On failure the tool prints `error: <reason>` to stderr and exits non-zero — it does not print a signature. Exit codes:

| code | meaning |
|------|---------|
| 0 | signed OK |
| 2 | bad usage or an invalid payload (e.g. no top-level `"print"` object) |
| 3 | could not locate/stage the cert or working files |
| 4 | fake broker or plugin daemon failed to start |
| 5 | the plugin never loaded |
| 6 | timed out waiting for a signature (try `--debug`) |
| 7 | `--connect`: could not reach the signer service |

### Multiple signatures (resident service)

A one-shot call delays for the plugin init every time. Run a resident service that starts once, then signs each request in under a second:

```bash
./bambu-signer --serve-tcp            # warms up, then listens on 0.0.0.0:4253
```

Send requests from the same binary as a thin client:
```bash
./bambu-signer --connect '<json>'                 # localhost:4253
./bambu-signer --connect 127.0.0.1:4253 '<json>'  # explicit host:port
cat payloads.txt | ./bambu-signer --connect       # one payload per stdin line
```

Or run a one-off sign against multiple payloads at once, with only one startup delay:
```bash
cat payloads.txt | ./bambu-signer --serve
```

**Line protocol.** Any program can talk to the TCP service listener directly: send one JSON payload terminated by a newline, then read lines until a line that is exactly `DONE`. A successful response is:
```
NORMALIZED: {"print":{...}}
SIGNATURE: <base64>
SIGNED: {"header":{...},"print":{...}}
DONE
```
A failure is a single `ERROR: <reason>` line followed by `DONE`. Reading until `DONE` (rather than counting lines) keeps clients working if fields are added later. The connection stays open for more payloads.

With `nc`, pass `-N` so it closes the socket on stdin EOF and exits once the response arrives (otherwise it stays connected waiting for more input):
```bash
echo '{"print":{"command":"gcode_line","param":"G28\n"}}' | nc -N 127.0.0.1 4253
```

### REST interface

`integrations/rest_server.py` (Python 3, stdlib only) puts an HTTP front end on top of a running `--serve-tcp` service:
```bash
./integrations/rest_server.py                      # http://127.0.0.1:8253 -> signer at 127.0.0.1:4253
./integrations/rest_server.py --host 0.0.0.0 --port 8253 --signer 127.0.0.1:4253
curl -d '{"print":{"command":"gcode_line","param":"G28\n"}}' http://127.0.0.1:8253/sign
```

`POST /sign` takes the payload as the request body. `?format=` selects the response:
- `signed` (default): the signed frame as JSON, ready to publish to the printer.
- `full`: `{"signature": "...", "normalized": "...", "signed": {...}}`. `normalized` is kept as a string because it is the exact byte sequence the signature covers. This is mainly for clients that want to build the signature envelope themselves by combining the normalized payload with the signature.
- `plain`: the same `NORMALIZED:`/`SIGNATURE:`/`SIGNED:` lines as the CLI, as `text/plain`.

Errors return `{"error": "<reason>"}` with status 400 (bad payload), 503 (signer unreachable) or 504 (signing timed out). `GET /health` returns 200 when the signer service is reachable.

### Docker

The service runs well in a container. Docker Compose builds the image from source, fetches and verifies the plugin, applies the privileges the plugin's anti-debug checks need to run, and publishes the ports on `127.0.0.1` (see [Host access](#host-access)):

```bash
docker compose up -d --build
echo '{"print":{"command":"gcode_line","param":"G28\n"}}' | nc -N 127.0.0.1 4253
docker compose down
```

The container also runs the [REST interface](#rest-interface) on port 8253:
```bash
curl -d '{"print":{"command":"gcode_line","param":"G28\n"}}' http://127.0.0.1:8253/sign
```
The ports can be changed with the `SIGNER_PORT` and `REST_PORT` environment variables (update the port mappings to match). Set `REST_ENABLED=0` to run only the TCP service. If either process exits, the container stops and the restart policy restarts it. The container healthcheck reports healthy once the signer has warmed up.

(`make docker` is a shortcut for that first `up` command)

#### Host access

By default both ports are published on `127.0.0.1` only, so the service can be used from the host but not from other machines. To listen on all interfaces, set `SIGNER_BIND` in a `.env` file next to `docker-compose.yml` (or in the environment when running `docker compose`):
```bash
echo 'SIGNER_BIND=0.0.0.0' > .env
docker compose up -d
```

#### Using it from other containers

The service joins a Docker network named `bambu-signer`. Other Compose projects can join that network and reach the service by name, at `http://bambu-signer:8253` (REST) or `bambu-signer:4253` (line protocol), without going through the host:
```yaml
services:
  other-app:
    networks: [default, bambu-signer]

networks:
  bambu-signer:
    external: true
```

Alternatively you can merge this project's `docker-compose` into the other project as a dependency to fully integrate it.

## Network containment

By default, the plugin is blocked from communicating with any IP except loopback (127.0.0.1), enforced in the TCP `connect()` shim. Set `BAMBU_BLOCK_EXTERNAL=0` to allow it; set `BAMBU_CONNECT_LOG=/path` to log every connection attempt. 

Currently the one request it makes seems be an attempt to obtain the latest cert for its internal private key, which it won't ever need since it's communicating with a fake printer (that doesn't care about its cert validity) to generate the signatures.

## Other Notes
- `url` / `param` fields are field-encrypted automatically (`*_enc`) by the plugin before signing. Other fields (and arbitrary extra keys) are signed verbatim, at least based on limited testing.
- You can manually specify `sequence_id` values in the JSON payload; if omitted the plugin will generate and include one based on its internal counter.

### Plugin download links

You can ask Bambu's API for the current/latest plugin bundle for a given OS (`linux` / `windows` / `macos`) and Bambu Studio version. The version must be specified as 2-digit 0-padded values, with the last pair being `00`. For example, v2.9.2.65 becomes `02.09.02.00`. This endpoints returns JSON containing a `url` field pointing at the appropriate URL to download the `.zip` that contains the correct plugin:
```bash
curl -s -H 'X-BBL-OS-Type: linux' 'https://api.bambulab.com/v1/iot-service/api/slicer/resource?slicer/plugins/cloud=02.09.02.00' | jq .
```

### Bootstrapping

Before the printer will trust a signature, it must be bootstrapped with a Bambu-signed certificate for the associated key, plus a CRL. You can obtain that info for this plugin with this command:
```bash
curl https://api.bambulab.com/v1/iot-service/api/user/applications/GLOF3813734089-c0cf542a0000/status | jq .
```

The data returned by that endpoint may be specific to the plugin that was tested; if other plugins have a different embedded key then they will have a different cert available at a different endpoint. The returned data should be valid until the returned certificate expires.

The actual bootstrapping process is outside the scope of this project. See https://github.com/ClusterM/open-bamboo-networking/tree/master/research for information about that process.

### Attribution

This repo is a fork of https://github.com/danielwoz/BambuSlicerKeySaver. Thanks to him for building and sharing a working harness for running the plugins.
