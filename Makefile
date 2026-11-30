BINARY=airgapvault
DIST=dist

.PHONY: all test clippy build clean

all: test build

test:
	cargo test

clippy:
	cargo clippy --all-targets -- -D warnings

build:
	cargo build --release
	cp target/release/$(BINARY) $(BINARY)

clean:
	cargo clean
	rm -rf $(BINARY) $(DIST)
