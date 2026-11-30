.PHONY: build release fmt lint test clean

build:
	cargo build --workspace

release:
	cargo build --workspace --release

fmt:
	cargo fmt --all

lint:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

clean:
	cargo clean
