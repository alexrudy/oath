#!/usr/bin/env just --justfile

pinned-stable := `awk -F'"' '/^channel/{print $2}' rust-toolchain.toml`
rust := env("RUSTUP_TOOLCHAIN", pinned-stable)

# Features for test runs: the optional `oath` features that gate its server tests
# (`server_login` has `required-features`, so it is silently skipped without them).
# TLS needs no selection: `ring` is on by default.

features := "oath/server,oath/json-file-user-store"

# Run all checks
all: fmt check-all deny clippy examples docs test
    @echo "All checks passed 🍻"

lint: fmt clippy
    @echo "Linting passed 🧹"

alias c := check

# Check compilation
check:
    cargo +{{ rust }} check --all-targets --all-features

# Check compilation with all features, and of each crate on its own
check-all: check-crates
    cargo +{{ rust }} check --all --all-targets --all-features

# Check each crate on its own, since a workspace build unifies features and hides
# what a crate is missing. Crates with TLS features are checked with their
# defaults, then with `aws-lc-rs` in place of them. Each crate is also checked
# with all its features, so an optional feature missing a dependency is caught.
check-crates:
    #!/usr/bin/env bash
    set -euo pipefail
    # One line per crate: its name, then if it has TLS features, the features to
    # use with `aws-lc-rs`: that backend and everything unrelated to TLS.
    crates=$(cargo +{{ rust }} metadata --no-deps --format-version=1 | jq -r '
        .packages[]
        | [.name] + (
            if .features["tls-aws-lc"] then
                [[.features | keys[] | select(. != "default" and . != "tls-ring")] | join(",")]
            else [] end)
        | join(" ")')
    while read -r crate aws_lc; do
        defaults=()
        # `oath-tls` has no default backend, so one has to be picked.
        if [ "$crate" = oath-tls ]; then defaults=(--features tls-ring); fi
        echo "==> $crate"
        cargo +{{ rust }} check -p "$crate" ${defaults[@]+"${defaults[@]}"}
        if [ -n "$aws_lc" ]; then
            echo "==> $crate (aws-lc-rs)"
            cargo +{{ rust }} check -p "$crate" --no-default-features --features "$aws_lc"
        fi
        echo "==> $crate (all features)"
        cargo +{{ rust }} check -p "$crate" --all-features
    done <<< "$crates"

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

# Run the test suite with the default TLS backend; args filter by test name.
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

# Run the tests with both TLS backends compiled in, which uses `aws-lc-rs`.
test-aws-lc *args:
    just test-run --features oath-tls/tls-aws-lc {{ args }}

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
    cargo +{{ rust }} nextest run -p bastion -p bastion-web -p bastion-publishing -p bastion-people -p bastion-store -p tailscale-whois --features tls-ring,testing {{ args }}

# Run the tests which drive a real browser. Needs Chromium or Chrome.
test-browser *args:
    cargo +{{ rust }} nextest run -p bastion --features tls-ring,testing --run-ignored only -E 'test(e2e::browser::)' {{ args }}

# Run coverage tests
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
