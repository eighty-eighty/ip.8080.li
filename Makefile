BINARY := ip.8080.li
# ponytail: flat list, no dynamic target generation
PLATFORMS := linux/amd64 linux/arm64 linux/arm darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

.PHONY: build build-all clean

build:
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BINARY) .

build-all:
	@mkdir -p dist
	@set -e; \
	for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		ext=; [ $$os = windows ] && ext=.exe; \
		echo "  $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -ldflags="-s -w" -o "dist/$(BINARY)-$$os-$$arch$$ext" .; \
	done
	@ls -lh dist/

clean:
	rm -rf dist $(BINARY)
