# bambu-signer

Standalone tool that produces a valid RSA-SHA256 signature over a Bambu MQTT `print` payload. It loads Bambu Studio's networking plugin (`libbambu_networking.so`) and connects it to an in-process emulated printer. The plugin performs its normal signing and this program extracts the result.

The plugin is by blocked from making any non-loopback TCP connections (can be re-enabled if you want), ensuring it runs fully offline.

Tested against the `02.09.02.50` plugin version, but others may work.

## Docker Quickstart

Build and start (will automatically download the required network plugin):
```bash
docker compose up -d --build
```

By default, a simple line-protocol interface listens on 127.0.0.1:4253 on the host, and the HTTP REST interface is on  127.0.0.1:8253. See the [host access section](#host-access) if you want to expose these to your network instead.

Once it's up, request a signature:
```bash
# Change filament settings
curl -d '{"print": {"sequence_id": "21166","ams_id": 0,"tray_id": 2,"slot_id": 2,"tray_info_idx": "GFA00","setting_id": "","tray_color": "000000FF","nozzle_temp_min": 190,"nozzle_temp_max": 240,"tray_type": "PLA","command": "ams_filament_setting"}}' http://127.0.0.1:8253/sign

# Home the toolhead
curl -d '{"print":{"command":"gcode_line","param":"G28\n"}}' http://127.0.0.1:8253/sign
```

The REST interface expects a POST with the JSON payload to sign as the body. It must contains a top-level `"print"` object, and for best results should resemble a real MQTT payload that Bambu Studio would send to a printer. The plugin sanitizes and re-serializes the JSON payload before signing it, so allow for a different output payload than what you put in. Parameters that printers expect to be encrypted will also be automatically encrypted appropriately by the plugin.

The response will either contain the signed and normalized JSON payload, or a JSON response with an `error` key if there was a problem.

To access the signer from another Docker project, modify that project's `docker-compose` stack to join the external `bambu-signer` network that this project creates:
```yaml
services:
  other-app:
    ...
    networks: [default, bambu-signer] # add this line

# add this block
networks:
  bambu-signer:
    external: true
```

That app can then reach the signer's REST interface at `http://bambu-signer:8253/sign`.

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

### Setup the networking plugin

Signing is handled by the Bambu Studio networking plugin (`libbambu_networking.so`). Fetch and verify the known-working version into this directory, it needs to be next to the built binary:
```bash
make plugin
```

This downloads build `02.09.02.50` from https://public-cdn.bblmw.com/upgrade/studio/plugins/02.09.02.50/8c6a3bef27/linux_02.09.02.50.zip. If a `libbambu_networking.so` file is already present (because you've grabbed one separately and put it there), `make plugin` leaves it alone and does nothing. You can also point the compiled binary at a plugin file somewhere else with `--plugin PATH`. Other plugin versions may or may not work with this project.

## Native Usage

If you did the Native Build steps, this section describes how to use the resulting `bambu-signer` binary, which provides a slow one-off signature or a persistent TCP listener for multiple faster signatures.

### Single signature

```bash
./bambu-signer '<json-payload>'
```
- Note the single quotes, to avoid both shell expansion of the JSON and escaping the double-quotes JSON uses.
- One-off signatures take ~3-4s to complete because the plugin spends ~3s on CPU-bound self-initialization at load.

Diagnostics are suppressed by default; pass `--debug` to show them on stderr.

### Multiple signatures

For faster signatures over time, this runs a TCP listener that starts once (~3s), then signs each request in under a second:

```bash
./bambu-signer --serve-tcp            # warms up, then listens on 0.0.0.0:4253
```

Send requests to the listener using the same binary as a thin client:
```bash
./bambu-signer --connect '<json>'                 # localhost:4253
./bambu-signer --connect 127.0.0.1:4253 '<json>'  # explicit host:port to connect to
cat payloads.txt | ./bambu-signer --connect       # one payload per stdin line
```

You can also run a one-off sign against multiple payloads at once, with only one startup delay:
```bash
cat payloads.txt | ./bambu-signer --serve
```

### Line protocol 

Output is three prefixed lines on stdout:
- `NORMALIZED: ` the re-serialized signed payload (the exact bytes that the plugin actually signed)
- `SIGNATURE: `  the base64 RSA signature
- `SIGNED: `     the full JSON frame as sent to the printer (signature embedded in `header.sign_string`)

A final `DONE` line after those three indicates there's no more output (in case this gets expanded in the future). Either close the connection or send another signature request over that one.

A successful response looks something like this:
```text
NORMALIZED: {"print":{...}}
SIGNATURE: <base64>
SIGNED: {"header":{...},"print":{...}}
DONE
```

With `nc`, pass `-N` so it closes the socket on stdin EOF and exits once the response arrives (otherwise it stays connected waiting for more input):
```bash
echo '{"print":{"command":"gcode_line","param":"G28\n"}}' | nc -N 127.0.0.1 4253
```

### Errors

Errors are returned as an `error: <reason>` line (followed by the `DONE` line), which replaces the normal output. If a code is printed, this is the translation:

| code | meaning |
|------|---------|
| 0 | signed OK |
| 2 | bad usage or an invalid payload (e.g. no top-level `"print"` object) |
| 3 | could not locate/stage the cert or working files |
| 4 | fake broker or plugin daemon failed to start |
| 5 | the plugin never loaded |
| 6 | timed out waiting for a signature (try `--debug`) |
| 7 | `--connect`: could not reach the signer service |

## REST Interface

`integrations/rest_server.py` puts an HTTP front end on top of a running `--serve-tcp` service:
```bash
./integrations/rest_server.py                      # http://127.0.0.1:8253 -> signer at 127.0.0.1:4253
./integrations/rest_server.py --host 0.0.0.0 --port 8253 --signer 127.0.0.1:4253
curl -d '{"print":{"command":"gcode_line","param":"G28\n"}}' http://127.0.0.1:8253/sign
```

`POST /sign` takes the payload as the request body. `?format=` can optionally be used to select the response format:
- `signed` (default): the signed frame as JSON, ready to publish to the printer.
- `full`: `{"signature": "...", "normalized": "...", "signed": {...}}`. `normalized` is kept as a string because it is the exact byte sequence the signature covers. This is mainly for clients that want to separately build the signature envelope themselves by combining the normalized payload with the signature.
- `plain`: the same `NORMALIZED:`/`SIGNATURE:`/`SIGNED:` lines as the CLI, as returned as `text/plain` Content-Type.

Errors return `{"error": "<reason>"}` with status 400 (bad payload), 503 (signer unreachable) or 504 (signing timed out). `GET /health` returns 200 when the signer service is reachable.

### Certs and CRL

`GET /certs` and `GET /crl` return the certificate chain and CRL for the plugin's key, as PEM (see [Bootstrapping](#bootstrapping)). They're read from `chain.pem` and `crl.pem` in `--certs-dir` (default `./certs`, env `CERTS_DIR`), and return 404 if the file isn't there. The Docker image fetches them at build time; for a native install, run `make certs` first:
```bash
make certs

# Query them over REST interface
curl http://127.0.0.1:8253/certs
curl http://127.0.0.1:8253/crl
```

## Docker

Docker Compose builds the image from source, fetches and verifies the plugin, fetches the plugin key's certificate chain and CRL, applies the privileges the plugin's anti-debug checks need to run, and publishes both service ports on `127.0.0.1` on your host:

```bash
docker compose up -d --build
echo '{"print":{"command":"gcode_line","param":"G28\n"}}' | nc -N 127.0.0.1 4253
curl -d '{"print":{"command":"gcode_line","param":"G28\n"}}' http://127.0.0.1:8253/sign
docker compose down
```

The ports can be changed with the `SIGNER_PORT` and `REST_PORT` environment variables (update the port mappings to match). Set `REST_ENABLED=0` to run only the TCP service. If either process exits, the container stops and the restart policy restarts it. The container healthcheck reports healthy once the plugin has warmed up and the program is ready to process requests.

### Host access

By default both ports are published on `127.0.0.1` only, so the service can be used from the host but not from other machines. To listen on all interfaces, set `SIGNER_BIND` in a `.env` file next to `docker-compose.yml` (or in the environment when running `docker compose`):
```bash
echo 'SIGNER_BIND=0.0.0.0' > .env
docker compose up -d
```

### Cross-container usage

The service that wants to use the signer should join a Docker network named `bambu-signer`. Other Compose projects can join that network and reach the service by name, at `http://bambu-signer:8253` (REST) or `bambu-signer:4253` (line protocol), without having to go through the host:
```yaml
services:
  other-app:
    ...
    networks: [default, bambu-signer] # add this line

# add this block
networks:
  bambu-signer:
    external: true
```

Alternatively you can merge this project's `docker-compose` into the other project as a dependency to fully integrate it.

## Other Notes

- `url` / `param` fields are field-encrypted automatically (`*_enc`) by the plugin before signing. Other fields (and arbitrary extra keys) are signed verbatim, at least based on limited testing.
- You can manually specify `sequence_id` values in the JSON payload; if omitted the plugin will generate and include one based on its internal counter.

### Network containment

By default, the plugin is blocked from communicating with any IP except loopback (127.0.0.1), enforced in the TCP `connect()` shim. Set `BAMBU_BLOCK_EXTERNAL=0` to allow it; set `BAMBU_CONNECT_LOG=/path` to log every connection attempt. 

Currently the one request it makes seems be an attempt to obtain the latest cert for its internal private key, which it won't ever need since it's communicating with a fake printer (that doesn't care about its cert validity) to generate the signatures.

### Plugin download links

You can ask Bambu's API for the current/latest plugin bundle for a given OS (`linux` / `windows` / `macos`) and Bambu Studio version. The version must be specified as 2-digit 0-padded values, with the last pair being `00`. For example, v2.9.2.65 becomes `02.09.02.00`. This endpoints returns JSON containing a `url` field pointing at the appropriate URL to download the `.zip` that contains the correct plugin:
```bash
curl -s -H 'X-BBL-OS-Type: linux' 'https://api.bambulab.com/v1/iot-service/api/slicer/resource?slicer/plugins/cloud=02.09.02.00' | jq .
```

### Bootstrapping

Other projects that incorporate this one may require you to provide a copy of the public certificate and CRL associated with key contained in the plugin. The REST interface serves them at `GET /certs` (the full chain: leaf, intermediate and root) and `GET /crl`.

They come from Bambu's API. The Docker build and `make certs` both fetch them from this URL, which is set as `CERTS_URL` in the `Dockerfile` and `Makefile`:
```bash
curl https://api.bambulab.com/v1/iot-service/api/user/applications/GLOF3813734089-c0cf542a0000/status | jq .
```
The response's `cert` field is the chain, and `crl` is a list of CRLs.

The data returned by that endpoint may be specific to the plugin that was tested; if other plugins have a different embedded key then they will have a different cert available at a different endpoint, and `CERTS_URL` must be changed to match. The certificate should be valid until it expires (CRL expiration currently isn't checked by printers), so you should only need to get a copy of it once and then just replay it for bootstrapping until a newer cert is needed. The Docker image keeps the copy fetched when it was built; rebuild with `docker compose build --no-cache` to fetch a new one.

These files are required because printers won't trust signatures until they have been "bootstrapped" with a Bambu-signed certificate for the associated key, plus a signed CRL. The actual bootstrapping process is outside the scope of this project. You can find more information about bootstrapping at https://github.com/ClusterM/open-bamboo-networking/tree/master/research if you're curious.

### Attribution

This repo is a fork of https://github.com/danielwoz/BambuSlicerKeySaver. Thanks to him for building and sharing a working harness for running the plugins.
