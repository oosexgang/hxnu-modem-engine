RUSTC := $(shell if [ -x ../rust/bin/rustc ]; then cd ../rust/bin && pwd | sed 's|$$|/rustc|'; elif [ -x ../../rust/bin/rustc ]; then cd ../../rust/bin && pwd | sed 's|$$|/rustc|'; else command -v rustc; fi)
CARGO := $(shell dirname "$(RUSTC)")/cargo
CC ?= cc

.PHONY: test test-rust test-c clean

test: test-rust test-c

test-rust:
	RUSTC="$(RUSTC)" "$(CARGO)" test --offline --tests --manifest-path rust/Cargo.toml

test-c:
	mkdir -p build
	RUSTC="$(RUSTC)" "$(CARGO)" build --offline --release --manifest-path rust/Cargo.toml --target-dir build/rust-target -p hakios-cellular
	$(CC) -std=gnu11 -Wall -Wextra -Werror -O2 -Iios tests/cellular_inject_test.c build/rust-target/release/libhakios_cellular.a -o build/cellular_inject_test
	./build/cellular_inject_test

clean:
	rm -rf build rust/target
