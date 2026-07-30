BINARY := ip.8080.li
PLATFORMS := x86_64-unknown-linux-gnu i686-unknown-linux-gnu aarch64-unknown-linux-gnu arm-unknown-linux-gnueabihf armv7-unknown-linux-gnueabihf riscv64gc-unknown-linux-gnu x86_64-pc-windows-gnu i686-pc-windows-gnu x86_64-apple-darwin aarch64-apple-darwin
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build build-all clean

build:
	IP8080LI_VERSION="$(VERSION)" cargo build --release --bin ip_8080_li
	cp target/release/ip_8080_li $(BINARY)
	-strip $(BINARY) 2>/dev/null

build-all:
	@echo "Building for: $(PLATFORMS)"
	@mkdir -p dist
	@for target in $(PLATFORMS); do \
		ext=; case $$target in *windows*) ext=.exe;; esac; \
		echo "  $$target"; \
		IP8080LI_VERSION="$(VERSION)" cargo build --release --target=$$target --bin ip_8080_li 2>&1 | tail -3; \
		if [ -f "target/$$target/release/ip_8080_li$$ext" ]; then \
			cp "target/$$target/release/ip_8080_li$$ext" "dist/$(BINARY)-$$target$$ext"; \
		fi; \
	done
	@ls -lh dist/

clean:
	rm -rf dist $(BINARY) target/release target/debug
