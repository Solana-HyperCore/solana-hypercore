# Solana Hypercore — local build and verification gate.
#
# One entry point for the checks every change must pass:
#
#   make check        fmt + clippy + test + release (the gate)
#   make doctor       release binary self-check
#   make bench-smoke  small signed bench (correctness smoke, not TPS proof)
#
# Rules baked in here:
#   * --locked on every cargo command that resolves dependencies, so a
#     build can never silently move a transitive crate. (`cargo fmt`
#     does not resolve dependencies and has no --locked flag.)
#   * CARGO_BUILD_JOBS=2 by default: sized for a small (4 vCPU) machine
#     so parallel linking does not exhaust memory. Override on the
#     command line when the machine allows it, e.g.
#     `make check CARGO_BUILD_JOBS=4`.
#   * Nothing here pushes, deploys, fetches keys, or touches the
#     network beyond cargo's normal dependency resolution (which
#     --locked keeps to the committed Cargo.lock).

export CARGO_BUILD_JOBS = 2

CARGO ?= cargo
BIN := target/release/hypercore

.DEFAULT_GOAL := help

.PHONY: help fmt clippy test release check doctor bench-smoke

help: ## Show available targets
	@echo "Solana Hypercore — make targets"
	@echo ""
	@echo "  make check        Full gate: fmt + clippy + test + release"
	@echo "  make fmt          Check formatting (cargo fmt --all -- --check)"
	@echo "  make clippy       Clippy, workspace + all targets, warnings denied"
	@echo "  make test         Workspace tests"
	@echo "  make release      Release build (target/release/hypercore)"
	@echo "  make doctor       Build release, then run hypercore doctor"
	@echo "  make bench-smoke  Build release, then run a small signed bench"
	@echo "  make help         Show this help"
	@echo ""
	@echo "CARGO_BUILD_JOBS=$(CARGO_BUILD_JOBS) (override: make check CARGO_BUILD_JOBS=4)"

fmt: ## Check formatting
	$(CARGO) fmt --all -- --check

clippy: ## Clippy with warnings denied
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings

test: ## Workspace tests
	$(CARGO) test --workspace --locked

release: ## Release build
	$(CARGO) build --workspace --release --locked

check: fmt clippy test release ## Full gate: fmt + clippy + test + release
	@echo "==> make check passed (fmt, clippy, test, release)"

doctor: release ## Release binary self-check
	./$(BIN) doctor

bench-smoke: release ## Small signed bench (correctness smoke, not a TPS claim)
	./$(BIN) bench --signed --txs 2000 --accounts 2000 --workers 2
