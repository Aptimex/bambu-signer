# Top-level build for bambu-signer.
#
#   make            build ./bambu-signer from src/
#   make static     build a portable binary (static libstdc++/OpenSSL/zlib)
#   make plugin     download + verify ./libbambu_networking.so from the Bambu CDN
#   make certs      download the plugin key's cert chain + CRL into ./certs/
#   make docker     build and start the resident signer via docker compose
#   make clean      remove build artifacts
#   make distclean  also remove the downloaded plugin and certs
#
# Build prerequisites (Debian/Ubuntu):
#   sudo apt-get install build-essential cmake ninja-build xxd curl unzip \
#                        libssl-dev libcurl4-openssl-dev zlib1g-dev
# At runtime the binary needs libbambu_networking.so next to it (see `make plugin`);
# the Studio cert is compiled in.

BINARY        := bambu-signer
PLUGIN        := libbambu_networking.so
SRC_BINARY    := src/bambu_slicer_key_saver
NPROC         := $(shell nproc 2>/dev/null || echo 2)

# Pinned networking plugin (linux build 02.09.02.50). PLUGIN_SHA256 is the
# sha256 of the extracted libbambu_networking.so, not of the zip.
PLUGIN_URL    ?= https://public-cdn.bblmw.com/upgrade/studio/plugins/02.09.02.50/8c6a3bef27/linux_02.09.02.50.zip
PLUGIN_SHA256 ?= 45321484b612e493296c92236062fec2326c3d4a92cc3d089df26a685fe0eadb

# Cert chain + CRL for the key embedded in that plugin (served by the REST
# interface at GET /certs and GET /crl). Keep in step with the Dockerfile.
CERTS_URL     ?= https://api.bambulab.com/v1/iot-service/api/user/applications/GLOF3813734089-c0cf542a0000/status
CERTS_DIR     := certs

.PHONY: all static plugin certs docker clean distclean

all: $(BINARY)

$(BINARY): FORCE
	$(MAKE) -C src -j$(NPROC)
	cp -f $(SRC_BINARY) $(BINARY)
	@echo "built ./$(BINARY)  (run: ./$(BINARY) '<json>'; needs ./$(PLUGIN) — see 'make plugin')"

static: FORCE
	$(MAKE) -C src -j$(NPROC) STATIC=1
	cp -f $(SRC_BINARY) $(BINARY)
	@echo "built ./$(BINARY) (static)"

# If the plugin is already next to the binary, do nothing; otherwise download
# it from the CDN and verify its sha256. (The signer itself never downloads.)
plugin:
	@if [ -f ./$(PLUGIN) ]; then \
	  echo "plugin already present: ./$(PLUGIN)"; \
	else \
	  set -e; tmp=$$(mktemp -d); \
	  echo "downloading plugin from $(PLUGIN_URL)"; \
	  curl -fSL -o $$tmp/plugin.zip "$(PLUGIN_URL)"; \
	  unzip -o -q $$tmp/plugin.zip $(PLUGIN) -d $$tmp; \
	  echo "$(PLUGIN_SHA256)  $$tmp/$(PLUGIN)" | sha256sum -c -; \
	  mv -f $$tmp/$(PLUGIN) ./$(PLUGIN); \
	  rm -rf $$tmp; \
	  echo "fetched ./$(PLUGIN)"; \
	fi

# Always re-downloads, so this also refreshes a renewed cert. Needs jq.
certs:
	@set -e; tmp=$$(mktemp -d); \
	echo "downloading cert chain + CRL from $(CERTS_URL)"; \
	curl -fsS -o $$tmp/status.json "$(CERTS_URL)"; \
	jq -er '.cert' $$tmp/status.json > $$tmp/chain.pem; \
	jq -er '.crl | join("\n")' $$tmp/status.json > $$tmp/crl.pem; \
	grep -q 'BEGIN CERTIFICATE' $$tmp/chain.pem; \
	grep -q 'BEGIN X509 CRL' $$tmp/crl.pem; \
	mkdir -p $(CERTS_DIR); \
	mv -f $$tmp/chain.pem $$tmp/crl.pem $(CERTS_DIR)/; \
	rm -rf $$tmp; \
	echo "fetched $(CERTS_DIR)/chain.pem and $(CERTS_DIR)/crl.pem"

docker:
	docker compose up -d --build

clean:
	$(MAKE) -C src clean
	rm -f $(BINARY)

distclean: clean
	rm -f $(PLUGIN)
	rm -rf $(CERTS_DIR)

FORCE:
