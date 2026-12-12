# Top-level build for bambu-signer.
#
#   make            build ./bambu-signer from src/
#   make static     build a portable binary (static libstdc++/OpenSSL/zlib)
#   make plugin     download + verify ./libbambu_networking.so from the Bambu CDN
#   make docker     build and start the resident signer via docker compose
#   make clean      remove build artifacts
#   make distclean  also remove the downloaded plugin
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

.PHONY: all static plugin docker clean distclean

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

docker:
	docker compose up -d --build

clean:
	$(MAKE) -C src clean
	rm -f $(BINARY)

distclean: clean
	rm -f $(PLUGIN)

FORCE:
