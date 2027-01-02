//! Checks which rustls crypto providers each workspace crate depends on, so that
//! one can't be added by accident.
//!
//! This only resolves dependency graphs with `cargo tree`; it compiles nothing.
//! Each crate is resolved on its own, because a workspace build unifies features
//! across members and would hide where a provider comes from.

use std::collections::BTreeSet;
use std::process::Command;

use serde_json::Value;

const PROVIDERS: [&str; 2] = ["ring", "aws-lc-rs"];

/// Test tooling, which is free to pick a provider.
const EXEMPT_PACKAGES: [&str; 3] = ["oath-e2e", "oath-interop", "oath-testing"];

/// Features which enable test tooling, and so may bring a provider with them.
const EXEMPT_FEATURES: [&str; 1] = ["testing"];

/// Crates which have TLS features but leave the choice to their dependents.
const NO_DEFAULT_PROVIDER: [&str; 1] = ["oath-tls"];

struct Package {
    name: String,
    features: Vec<String>,
}

impl Package {
    fn has_feature(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    fn has_tls_features(&self) -> bool {
        self.has_feature("tls-ring")
    }

    /// Every feature which should have no say in the choice of provider.
    fn other_features(&self) -> impl Iterator<Item = &str> {
        self.features
            .iter()
            .map(String::as_str)
            .filter(|f| *f != "default" && !f.starts_with("tls-") && !EXEMPT_FEATURES.contains(f))
    }
}

fn cargo(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO"))
        .args(args)
        .arg("--locked")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo runs");

    assert!(
        output.status.success(),
        "cargo {args:?} failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("cargo output is UTF-8")
}

fn packages() -> Vec<Package> {
    let metadata: Value =
        serde_json::from_str(&cargo(&["metadata", "--no-deps", "--format-version=1"]))
            .expect("cargo metadata is JSON");

    metadata["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .map(|package| Package {
            name: package["name"].as_str().expect("name").to_owned(),
            features: package["features"]
                .as_object()
                .expect("features")
                .keys()
                .cloned()
                .collect(),
        })
        .filter(|package| !EXEMPT_PACKAGES.contains(&package.name.as_str()))
        .collect()
}

/// The providers in the non-dev dependencies of `package`, on any platform.
fn providers(package: &Package, default_features: bool, features: &[&str]) -> BTreeSet<String> {
    let features = features.join(",");
    let mut args = vec![
        "tree",
        "--package",
        &package.name,
        "--edges=normal,build",
        "--target=all",
        "--prefix=none",
        "--format={p}",
        "--features",
        &features,
    ];
    if !default_features {
        args.push("--no-default-features");
    }

    cargo(&args)
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| PROVIDERS.contains(name))
        .map(str::to_owned)
        .collect()
}

/// Asserts that every package for which `expected` returns a value depends on
/// exactly those providers.
fn check(
    default_features: bool,
    tls_feature: Option<&str>,
    expected: impl Fn(&Package) -> Option<Option<&'static str>>,
) {
    let mut failures = Vec::new();

    for package in packages() {
        let Some(expected) = expected(&package) else {
            continue;
        };
        let expected: BTreeSet<String> = expected.into_iter().map(str::to_owned).collect();

        let mut features: Vec<&str> = package.other_features().collect();
        features.extend(tls_feature);

        let actual = providers(&package, default_features, &features);
        if actual != expected {
            failures.push(format!(
                "{}: expected {expected:?}, found {actual:?} (default features: \
                 {default_features}, features: {features:?})",
                package.name
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "unexpected crypto providers:\n{}\nTo find the source, run \
         `cargo tree -p <package> -e features,normal,build -i <provider>` with the \
         same features.",
        failures.join("\n")
    );
}

#[test]
fn no_provider_without_a_tls_feature() {
    check(false, None, |_| Some(None));
}

#[test]
fn tls_ring_brings_only_ring() {
    check(false, Some("tls-ring"), |package| {
        package.has_tls_features().then_some(Some("ring"))
    });
}

#[test]
fn tls_aws_lc_brings_only_aws_lc() {
    check(false, Some("tls-aws-lc"), |package| {
        package.has_tls_features().then_some(Some("aws-lc-rs"))
    });
}

#[test]
fn default_features_bring_at_most_aws_lc() {
    check(true, None, |package| {
        let uses_aws_lc =
            package.has_tls_features() && !NO_DEFAULT_PROVIDER.contains(&package.name.as_str());
        Some(uses_aws_lc.then_some("aws-lc-rs"))
    });
}
