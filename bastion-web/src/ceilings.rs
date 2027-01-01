//! Registrar ceilings read from files. See `reference/REGISTRARS.md`.
//!
//! In a namespace the configuration names, the ceiling on a registrar's clients is not the one
//! stored with the registrar: it is the union of the entries which the files of that
//! namespace's directory hold for the client's namespace and for those it is inside. The files
//! are read each time a ceiling is needed, so a change takes effect without a restart.

use std::collections::BTreeMap;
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
pub struct CeilingFiles(Arc<BTreeMap<String, PathBuf>>);

impl CeilingFiles {
    /// Take the configuration. The files are not read here: one which is wrong must not stop
    /// Bastion from starting.
    ///
    /// No namespace may be inside another, so that one directory answers for any namespace.
    pub fn new(config: &RegistrarCeilingsConfig) -> Result<Self, CeilingError> {
        let directories = &config.directories;
        for name in directories.keys() {
            if !is_namespace(name) {
                return Err(CeilingError::Config(format!("{name:?} is not a namespace")));
            }
            if let Some(outer) = directories
                .keys()
                .find(|outer| *outer != name && is_within(name, outer))
            {
                return Err(CeilingError::Config(format!(
                    "{name} is inside {outer}, which has a directory already"
                )));
            }
        }
        Ok(Self(Arc::new(directories.clone())))
    }

    /// The namespaces the configuration names, separated by spaces.
    pub fn namespaces(&self) -> String {
        self.0.keys().cloned().collect::<Vec<_>>().join(" ")
    }

    /// The configured namespace which `namespace` is in, and its directory.
    fn directory(&self, namespace: &str) -> Option<(&str, &Path)> {
        self.0
            .iter()
            .find(|(held, _)| is_within(namespace, held))
            .map(|(held, directory)| (held.as_str(), directory.as_path()))
    }

    /// Whether the ceiling of `namespace` comes from the files.
    pub fn manages(&self, namespace: &str) -> bool {
        self.directory(namespace).is_some()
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
        let Some((held, directory)) = self.directory(namespace) else {
            return Ok(stored.clone());
        };
        let mut ceiling = Ceiling::default();
        for entry in read(held, directory)? {
            if is_within(namespace, &entry.namespace) {
                ceiling.merge(&entry.ceiling);
            }
        }
        Ok(ceiling)
    }

    /// The entries which bear on a namespace in `held`, those for a namespace inside one of
    /// them or which one of them is inside, and what is wrong with the directories which
    /// cannot be read.
    pub fn entries_for(&self, held: &Namespaces) -> (Vec<FileCeiling>, Vec<CeilingError>) {
        let overlaps = |namespace: &str| match held {
            Namespaces::Any => true,
            Namespaces::Only(names) => names
                .iter()
                .any(|name| is_within(namespace, name) || is_within(name, namespace)),
        };
        let mut entries = Vec::new();
        let mut errors = Vec::new();
        for (namespace, directory) in self.0.iter().filter(|(name, _)| overlaps(name)) {
            match read(namespace, directory) {
                Ok(found) => entries.extend(found.into_iter().filter(|e| overlaps(&e.namespace))),
                Err(error) => errors.push(error),
            }
        }
        (entries, errors)
    }

    /// What is wrong with each directory which cannot be read.
    pub fn problems(&self) -> Vec<CeilingError> {
        self.entries_for(&Namespaces::Any).1
    }
}

/// Every entry of the files in `directory`, in the order of their names. Each must be for
/// `held` or a namespace inside it.
fn read(held: &str, directory: &Path) -> Result<Vec<FileCeiling>, CeilingError> {
    let failed = |path: &Path, problem: String| CeilingError::File {
        path: path.to_owned(),
        problem,
    };
    let mut files = Vec::new();
    for item in std::fs::read_dir(directory).map_err(|e| failed(directory, e.to_string()))? {
        let path = item.map_err(|e| failed(directory, e.to_string()))?.path();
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
            if !is_within(&namespace, held) {
                return Err(failed(
                    &path,
                    format!("namespace {namespace} is not in {held}, whose directory this is"),
                ));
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

    fn config(directories: &[(&str, &Path)]) -> RegistrarCeilingsConfig {
        RegistrarCeilingsConfig {
            directories: directories
                .iter()
                .map(|(name, directory)| ((*name).to_owned(), directory.to_path_buf()))
                .collect(),
        }
    }

    fn managed(files: &[(&str, &str)]) -> (tempfile::TempDir, CeilingFiles) {
        let directory = tempfile::tempdir().expect("a directory");
        for (name, text) in files {
            std::fs::write(directory.path().join(name), text).expect("a file");
        }
        let ceilings =
            CeilingFiles::new(&config(&[("prd", directory.path())])).expect("a configuration");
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
            "[[ceiling]]\nnamespace = \"stg\"",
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
    fn a_wrong_directory_leaves_the_others_alone() {
        let (prd, _) = managed(&[(
            "host.toml",
            "[[ceiling]]\nnamespace = \"prd\"\nconfidential = true",
        )]);
        let (stg, _) = managed(&[("wrong.toml", "not toml")]);
        let ceilings =
            CeilingFiles::new(&config(&[("prd", prd.path()), ("stg", stg.path())])).unwrap();

        assert!(ceilings.ceiling("prd", &stored()).unwrap().confidential);
        assert!(ceilings.ceiling("stg", &stored()).is_err());
        let (entries, errors) = ceilings.entries_for(&Namespaces::Any);
        assert_eq!((entries.len(), errors.len()), (1, 1));
        let (_, errors) = ceilings.entries_for(&"prd.app".parse().unwrap());
        assert!(errors.is_empty());
    }

    #[test]
    fn a_configuration_names_namespaces_which_do_not_overlap() {
        let here = Path::new("ceilings");
        for names in [&["*"][..], &["Prd"], &["prd", "prd.app"]] {
            let directories: Vec<_> = names.iter().map(|name| (*name, here)).collect();
            assert!(
                CeilingFiles::new(&config(&directories)).is_err(),
                "{names:?}"
            );
        }
        assert!(CeilingFiles::new(&config(&[("prd", here), ("prdx", here)])).is_ok());
    }
}
