BINARY := ip.8080.li
# flat list, no dynamic target generation
PLATFORMS := x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-apple-darwin aarch64-apple-darwin x86_64-pc-windows-msvc aarch64-pc-windows-msvc
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
RUSTFLAGS :=
CARGO_TARGET_DIR := target

.PHONY: build build-all clean

build:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --release
	cp target/release/ip_8080_li $(BINARY)
	strip $(BINARY) 2>/dev/null; true

build-all:
	@mkdir -p dist
	@set -e; \
	for target in $(PLATFORMS); do \
		ext=; \
		case $$target in *windows*) ext=.exe;; esac; \
		echo "  $$target"; \
		CARGO_TARGET_DIR="target-$$target" \
		IP8080LI_VERSION="$(VERSION)" \
		RUSTFLAGS="-C target-feature=+crt-static" \
		cargo build --release --target=$$target 2>/dev/null || \
		cargo build --release --target=$$target 2>&1 | tail -5; \
		if [ -f "target-$$target/$$target/release/ip_8080_li$$ext" ]; then \
			cp "target-$$target/$$target/release/ip_8080_li$$ext" "dist/$(BINARY)-$$target$$ext"; \
		fi; \
	done
	@ls -lh dist/

clean:
	rm -rf dist $(BINARY) target*/
