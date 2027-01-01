//! Registrar ceilings read from files. See `reference/REGISTRARS.md`.
//!
//! In a namespace the configuration names, the ceiling on a registrar's clients is not the one
//! stored with the registrar: it is the union of the entries which the files of a directory
//! hold for that namespace and for those it is inside. The files are read each time a ceiling
//! is needed, so a change takes effect without a restart.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::RegistrarCeilingsConfig;
use crate::models::{Ceiling, Namespaces, is_namespace, is_within};

/// What is wrong with the configuration or with one of the files.
#[derive(Debug, Clone, thiserror::Error)]
pub enum CeilingError {
    /// The configuration cannot be used.
    #[error("registrar_ceilings: {0}")]
    Config(String),
    /// A file, or the directory, cannot be used.
    #[error("{}: {problem}", path.display())]
    File {
        /// The file or directory.
        path: PathBuf,
        /// What is wrong with it.
        problem: String,
    },
}

/// One ceiling a file holds.
#[derive(Debug, Clone)]
pub struct FileCeiling {
    /// The namespace it is for, with everything inside it.
    pub namespace: String,
    /// The file it is in.
    pub file: PathBuf,
    /// What it allows.
    pub ceiling: Ceiling,
}

/// The ceilings held in files. The default manages no namespace.
#[derive(Debug, Clone, Default)]
pub struct CeilingFiles(Option<Arc<Managed>>);

#[derive(Debug)]
struct Managed {
    directory: PathBuf,
    namespaces: BTreeSet<String>,
}

impl CeilingFiles {
    /// Take the configuration. The files are not read here: one which is wrong must not stop
    /// Bastion from starting.
    pub fn new(config: &RegistrarCeilingsConfig) -> Result<Self, CeilingError> {
        let refuse = |problem: &str| Err(CeilingError::Config(problem.to_owned()));
        match (&config.directory, config.namespaces.is_empty()) {
            (None, true) => Ok(Self::default()),
            (None, false) => refuse("namespaces need a directory to read their ceilings from"),
            (Some(_), true) => refuse("a directory needs the namespaces its files are for"),
            (Some(directory), false) => {
                if let Some(name) = config.namespaces.iter().find(|name| !is_namespace(name)) {
                    return Err(CeilingError::Config(format!("{name:?} is not a namespace")));
                }
                Ok(Self(Some(Arc::new(Managed {
                    directory: directory.clone(),
                    namespaces: config.namespaces.iter().cloned().collect(),
                }))))
            }
        }
    }

    /// The namespaces the configuration names, separated by spaces.
    pub fn namespaces(&self) -> String {
        self.0.as_ref().map_or_else(String::new, |managed| {
            managed
                .namespaces
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
        })
    }

    /// Whether the ceiling of `namespace` comes from the files.
    pub fn manages(&self, namespace: &str) -> bool {
        self.0.as_ref().is_some_and(|managed| {
            managed
                .namespaces
                .iter()
                .any(|held| is_within(namespace, held))
        })
    }

    /// Whether every namespace a registrar holds takes its ceiling from the files, which
    /// leaves the registrar's stored ceiling unused.
    pub fn manages_all(&self, namespaces: &Namespaces) -> bool {
        match namespaces {
            Namespaces::Any => false,
            Namespaces::Only(names) => names.iter().all(|name| self.manages(name)),
        }
    }

    /// The ceiling on a client in `namespace`, for a registrar whose stored ceiling is
    /// `stored`. A managed namespace which no file names is allowed nothing.
    pub fn ceiling(&self, namespace: &str, stored: &Ceiling) -> Result<Ceiling, CeilingError> {
        if !self.manages(namespace) {
            return Ok(stored.clone());
        }
        let mut ceiling = Ceiling::default();
        for entry in self.entries()? {
            if is_within(namespace, &entry.namespace) {
                ceiling.merge(&entry.ceiling);
            }
        }
        Ok(ceiling)
    }

    /// The entries which bear on a namespace in `held`: those for a managed namespace inside
    /// one of them, or which one of them is inside.
    pub fn entries_for(&self, held: &Namespaces) -> Result<Vec<FileCeiling>, CeilingError> {
        let mut entries = self.entries()?;
        entries.retain(|entry| {
            self.manages(&entry.namespace)
                && match held {
                    Namespaces::Any => true,
                    Namespaces::Only(names) => names.iter().any(|name| {
                        is_within(&entry.namespace, name) || is_within(name, &entry.namespace)
                    }),
                }
        });
        Ok(entries)
    }

    /// Every entry of every file, in the order of the files' names.
    pub fn entries(&self) -> Result<Vec<FileCeiling>, CeilingError> {
        let Some(managed) = &self.0 else {
            return Ok(Vec::new());
        };
        let failed = |path: &Path, problem: String| CeilingError::File {
            path: path.to_owned(),
            problem,
        };
        let mut files = Vec::new();
        for item in std::fs::read_dir(&managed.directory)
            .map_err(|e| failed(&managed.directory, e.to_string()))?
        {
            let path = item
                .map_err(|e| failed(&managed.directory, e.to_string()))?
                .path();
            if path
                .extension()
                .is_some_and(|extension| extension == "toml")
            {
                files.push(path);
            }
        }
        files.sort();

        let mut entries = Vec::new();
        for path in files {
            let text = std::fs::read_to_string(&path).map_err(|e| failed(&path, e.to_string()))?;
            for (namespace, ceiling) in parse(&text).map_err(|problem| failed(&path, problem))? {
                if !self.manages(&namespace) {
                    tracing::warn!(
                        %namespace,
                        file = %path.display(),
                        "A ceiling for a namespace which is not read from files does nothing"
                    );
                }
                entries.push(FileCeiling {
                    namespace,
                    file: path.clone(),
                    ceiling,
                });
            }
        }
        Ok(entries)
    }
}

/// The entries of one file: `[[ceiling]]` tables, each a `namespace` and the fields of a
/// [`Ceiling`]. Anything else is refused, since a misspelled field would otherwise be a
/// ceiling which quietly lacks it.
fn parse(text: &str) -> Result<Vec<(String, Ceiling)>, String> {
    let mut document: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let entries = match document.remove("ceiling") {
        Some(toml::Value::Array(entries)) => entries,
        Some(_) => return Err("ceilings are written as [[ceiling]] tables".to_owned()),
        None => Vec::new(),
    };
    if let Some(key) = document.keys().next() {
        return Err(format!("unknown key {key:?}"));
    }
    let known = serde_json::to_value(Ceiling::default()).map_err(|e| e.to_string())?;

    entries
        .into_iter()
        .map(|entry| {
            let toml::Value::Table(mut entry) = entry else {
                return Err("ceilings are written as [[ceiling]] tables".to_owned());
            };
            let Some(toml::Value::String(namespace)) = entry.remove("namespace") else {
                return Err("each [[ceiling]] needs a namespace".to_owned());
            };
            if !is_namespace(&namespace) {
                return Err(format!("{namespace:?} is not a namespace"));
            }
            if let Some(key) = entry.keys().find(|key| known.get(key.as_str()).is_none()) {
                return Err(format!("unknown key {key:?} for namespace {namespace}"));
            }
            let ceiling: Ceiling = entry
                .try_into()
                .map_err(|e: toml::de::Error| format!("namespace {namespace}: {e}"))?;
            ceiling
                .validate()
                .map_err(|problem| format!("namespace {namespace}: {problem}"))?;
            Ok((namespace, ceiling))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn managed(files: &[(&str, &str)]) -> (tempfile::TempDir, CeilingFiles) {
        let directory = tempfile::tempdir().expect("a directory");
        for (name, text) in files {
            std::fs::write(directory.path().join(name), text).expect("a file");
        }
        let ceilings = CeilingFiles::new(&RegistrarCeilingsConfig {
            directory: Some(directory.path().to_owned()),
            namespaces: vec!["prd".into()],
        })
        .expect("a configuration");
        (directory, ceilings)
    }

    fn stored() -> Ceiling {
        Ceiling {
            resources: vec!["https://stored.example.com".into()],
            ..Default::default()
        }
    }

    #[test]
    fn a_namespace_gets_its_own_entries_and_those_above_it() {
        let (_directory, ceilings) = managed(&[
            (
                "host.toml",
                r#"
                [[ceiling]]
                namespace = "prd"
                redirect_hosts = ["*.example.com"]
                confidential = true
                "#,
            ),
            (
                "app.toml",
                r#"
                [[ceiling]]
                namespace = "prd.app"
                resources = ["https://api.example.com"]
                service_scopes = "read write"
                public = true
                "#,
            ),
            ("notes.txt", "not a ceiling"),
        ]);

        let app = ceilings.ceiling("prd.app.worker", &stored()).unwrap();
        assert_eq!(app.resources, ["https://api.example.com"]);
        assert_eq!(app.redirect_hosts, ["*.example.com"]);
        assert_eq!(app.service_scopes.to_string(), "read write");
        assert!(app.confidential && app.public && !app.service_secret);

        let other = ceilings.ceiling("prd.other", &stored()).unwrap();
        assert!(other.resources.is_empty());
        assert!(other.confidential && !other.public);
    }

    #[test]
    fn only_a_managed_namespace_loses_its_stored_ceiling() {
        let (_directory, ceilings) = managed(&[]);

        assert_eq!(
            ceilings.ceiling("prd.app", &stored()).unwrap(),
            Ceiling::default()
        );
        assert_eq!(ceilings.ceiling("prdx", &stored()).unwrap(), stored());
        assert!(ceilings.manages_all(&"prd prd.app".parse().unwrap()));
        assert!(!ceilings.manages_all(&"prd other".parse().unwrap()));
        assert!(!ceilings.manages_all(&Namespaces::Any));
    }

    #[test]
    fn a_wrong_file_refuses_every_managed_namespace() {
        for wrong in [
            "not toml",
            "[prd]",
            "[[ceiling]]\nresources = []",
            "[[ceiling]]\nnamespace = \"Prd\"",
            "[[ceiling]]\nnamespace = \"prd\"\nresource = []",
            "[[ceiling]]\nnamespace = \"prd\"\nresources = [\"api\"]",
            "[[ceiling]]\nnamespace = \"prd\"\nservice_scopes = \"bastion:admin:clients\"",
        ] {
            let (_directory, ceilings) = managed(&[("wrong.toml", wrong)]);
            let error = ceilings.ceiling("prd", &stored()).unwrap_err();
            assert!(error.to_string().contains("wrong.toml"), "{wrong}: {error}");
            assert_eq!(ceilings.ceiling("other", &stored()).unwrap(), stored());
        }
    }

    #[test]
    fn a_directory_which_is_missing_is_an_error() {
        let (directory, ceilings) = managed(&[]);
        drop(directory);
        assert!(ceilings.ceiling("prd", &stored()).is_err());
    }

    #[test]
    fn a_configuration_needs_both_halves() {
        for config in [
            RegistrarCeilingsConfig {
                directory: Some("ceilings".into()),
                namespaces: vec![],
            },
            RegistrarCeilingsConfig {
                directory: None,
                namespaces: vec!["prd".into()],
            },
            RegistrarCeilingsConfig {
                directory: Some("ceilings".into()),
                namespaces: vec!["*".into()],
            },
        ] {
            assert!(CeilingFiles::new(&config).is_err(), "{config:?}");
        }
    }
}
