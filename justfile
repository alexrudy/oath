#!/usr/bin/env just --justfile

msrv := `awk -F'"' '/^rust-version/{print $2}' Cargo.toml`
pinned-stable := `awk -F'"' '/^channel/{print $2}' rust-toolchain.toml`
rust := env("RUSTUP_TOOLCHAIN", pinned-stable)

# TLS crypto backend to select when *running* tests. Many crates pull in rustls
# via hyperdriver, which needs exactly one backend: with none selected chateau
# fails to compile, and with both (as `--all-features` enables) rustls panics at
# runtime because it cannot pick a CryptoProvider. Override per run, e.g.
# `just tls=tls-aws-lc test`.

tls := env("OATH_TLS", "tls-ring")

# Features for test runs: the TLS backend, plus the optional `oath` features
# that gate its server tests (`server_login` has `required-features`, so it is
# silently skipped without them).

features := tls + ",oath/server,oath/json-file-user-store"

# Run all checks
all: fmt check-all deny clippy examples docs test msrv
    @echo "All checks passed 🍻"

lint: fmt clippy
    @echo "Linting passed 🧹"

alias c := check

# Check compilation
check:
    cargo +{{ rust }} check --all-targets --all-features

# Check compilation across all features
check-all:
    cargo +{{ rust }} check --all --all-targets --all-features
    cargo +{{ rust }} hack check --all --target-dir target/hack/ --no-private --each-feature --no-dev-deps

# Run clippy
clippy *args:
    cargo +{{ rust }} clippy --all-targets --all-features {{ args }}

# Check examples
examples:
    cargo +{{ rust }} check --examples --all-features

alias d := docs
alias doc := docs

# Build documentation
docs:
    cargo +{{ rust }} doc --all-features --document-private-items --no-deps

# Build and read documentation
read: docs
    cargo +{{ rust }} doc --all-features --document-private-items --no-deps --open

# Check support for MSRV
msrv:
    cargo +{{ msrv }} check --target-dir target/msrv/ --all-targets --all-features
    cargo +{{ msrv }} doc --target-dir target/msrv/ --all-features --no-deps

# Run Bastion and ott as real processes for a browser demo (Ctrl-C stops both). See oath-e2e.
e2e:
    cargo +{{ rust }} build -p bastion -p ott -p oath-e2e
    target/debug/oath-e2e up

# As `e2e`, but restart Bastion whenever it is rebuilt. Run `cargo build -p bastion` (or
# `cargo watch -x 'build -p bastion'`) in another terminal to pick up a change.
e2e-watch:
    cargo +{{ rust }} build -p bastion -p ott -p oath-e2e
    target/debug/oath-e2e up --watch

# As `e2e`, but sign in over HTTP and exit; non-zero if the login fails.
e2e-smoke:
    cargo +{{ rust }} build -p bastion -p ott -p oath-e2e
    target/debug/oath-e2e smoke

alias t := test

# Run the test suite with one TLS backend (see `tls`); args filter by test name.
test:
    just test-keys
    just test-build
    just test-run --no-fail-fast

# Generate the RSA keys which tests load from disk. This is optional: without
# openssl, the tests generate their own keys.
test-keys:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! command -v openssl >/dev/null; then
        echo "openssl not found; tests will generate their own keys"
        exit 0
    fi
    for name in shared other previous next; do
        # Show openssl's progress output only on failure. LibreSSL has no -quiet.
        log=$(openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
            -out "{{ justfile_directory() }}/oath-testing/keys/$name.pem" 2>&1) \
            || { echo "$log" >&2; exit 1; }
    done

test-run *args:
    cargo +{{ rust }} nextest run --workspace --features {{ features }} {{ args }}

test-build *args:
    cargo +{{ rust }} nextest run --workspace --features {{ features }} --no-run {{ args }}

test-doc:
    cargo +{{ rust }} test --doc --workspace --features {{ features }}

# Test a single TLS-dependent crate, e.g. `just test-crate oath`.
test-crate crate *args:
    cargo +{{ rust }} test -p {{ crate }} --features {{ features }} {{ args }}

[env("RUST_LOG", "axum=trace,oath_redirect=trace,toasty=info,oath=trace,bastion=trace,debug")]
test-interop *args:
    cargo +{{ rust }} nextest run -p oath-interop {{ args }}

[env("RUST_LOG", "axum=trace,oath_redirect=trace,toasty=info,oath=trace,bastion=trace,debug")]
test-bastion *args:
    cargo +{{ rust }} nextest run -p bastion --features tls-ring,testing {{ args }}

# Run coverage tests (single TLS backend, see `tls`)
coverage:
    cargo +{{ rust }} tarpaulin -o html --workspace --features {{ features }}

alias timing := timings

# Compile with timing checks
timings:
    cargo +{{ rust }} build --all-features --timings

# Run deny checks
deny:
    cargo +{{ rust }} deny check

# Run fmt checks
fmt:
    cargo +{{ rust }} fmt --all --check
