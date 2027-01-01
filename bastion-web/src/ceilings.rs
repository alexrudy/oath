//! Registrar ceilings and keys read from files. See `reference/REGISTRARS.md`.
//!
//! In a namespace the configuration names, the ceiling on a registrar's clients is not the one
//! stored with the registrar: it is the union of the entries which the files of that
//! namespace's directory hold for the client's namespace and for those it is inside. The files
//! are read each time a ceiling is needed, so a change takes effect without a restart.
//!
//! Entries only ever add to a ceiling, so a file which cannot be used is left out: that takes
//! away what it allowed and gives nothing. The keys in it stop working with it.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bastion_api::registrar_key::RegistrarPublicKey;

use crate::config::RegistrarConfig;
use crate::models::{
    Ceiling, Namespaces, OAuthClient, Operation, Operations, Registrar, is_namespace, is_within,
};

/// What is wrong with the configuration or with one of the files.
#[derive(Debug, Clone, thiserror::Error)]
pub enum CeilingError {
    /// The configuration cannot be used.
    #[error("registrar.files: {0}")]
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

/// The ceiling on the clients of a namespace, and what was left out of it.
#[derive(Debug, Clone)]
pub struct Resolved {
    /// What the clients may have.
    pub ceiling: Ceiling,
    /// What is wrong with each file, or the directory, which was left out.
    pub skipped: Vec<CeilingError>,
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

/// One registrar key a file holds: whoever has its private half may act as the registrar, for
/// the clients of one namespace.
#[derive(Debug, Clone)]
pub struct FileKey {
    /// The name of the registrar it acts as.
    pub registrar: String,
    /// The namespace it may act in, with everything inside it. It also reaches the client
    /// which has this name as its id.
    pub namespace: String,
    /// What it may do, if the registrar may.
    pub operations: Operations,
    /// The file it is in.
    pub file: PathBuf,
    /// The key.
    pub key: RegistrarPublicKey,
}

impl FileKey {
    /// `registrar` as this key acts as it: in the key's namespace alone, and with the
    /// operations which both have.
    pub fn narrow(&self, registrar: Registrar) -> Registrar {
        let operations = registrar
            .operations
            .iter()
            .filter(|operation| self.operations.allows(*operation));
        Registrar {
            operations: Operations::new(operations.collect::<Vec<_>>()),
            namespaces: Namespaces::Only([self.namespace.clone()].into()),
            ..registrar
        }
    }

    /// The namespace which the client named after this key's own is in, if it has one:
    /// `prd` for a key for `prd.bintainer`.
    pub fn outer(&self) -> Option<&str> {
        self.namespace.rsplit_once('.').map(|(outer, _)| outer)
    }
}

/// What the files of a directory hold.
#[derive(Debug, Default)]
struct Contents {
    ceilings: Vec<FileCeiling>,
    keys: Vec<FileKey>,
    /// What is wrong with what was left out.
    skipped: Vec<CeilingError>,
}

/// The ceilings held in files. The default manages no namespace.
#[derive(Debug, Clone, Default)]
pub struct CeilingFiles(Arc<BTreeMap<String, PathBuf>>);

impl CeilingFiles {
    /// Take the configuration. The files are not read here: one which is wrong must not stop
    /// Bastion from starting.
    ///
    /// No namespace may be inside another, so that one directory answers for any namespace.
    pub fn new(config: &RegistrarConfig) -> Result<Self, CeilingError> {
        let directories = &config.files;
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
    /// `stored`. A managed namespace which no usable file names is allowed nothing.
    pub fn ceiling(&self, namespace: &str, stored: &Ceiling) -> Resolved {
        let Some((held, directory)) = self.directory(namespace) else {
            return Resolved {
                ceiling: stored.clone(),
                skipped: Vec::new(),
            };
        };
        let Contents {
            ceilings, skipped, ..
        } = read(held, directory);
        let mut ceiling = Ceiling::default();
        for entry in ceilings {
            if is_within(namespace, &entry.namespace) {
                ceiling.merge(&entry.ceiling);
            }
        }
        Resolved { ceiling, skipped }
    }

    /// The entries which bear on a namespace in `held`, those for a namespace inside one of
    /// them or which one of them is inside, and what is wrong with what was left out of their
    /// directories.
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
            let found = read(namespace, directory);
            entries.extend(
                found
                    .ceilings
                    .into_iter()
                    .filter(|e| overlaps(&e.namespace)),
            );
            errors.extend(found.skipped);
        }
        (entries, errors)
    }

    /// Every usable key, and with each which two entries hold, what is wrong with it. Neither entry is
    /// used then: otherwise the order of the files would say which applied.
    fn keys(&self) -> (Vec<FileKey>, Vec<(FileKey, CeilingError)>) {
        let mut keys: Vec<FileKey> = Vec::new();
        for (namespace, directory) in self.0.iter() {
            keys.extend(read(namespace, directory).keys);
        }
        let mut files: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for key in &keys {
            files
                .entry(key.key.thumbprint().to_owned())
                .or_default()
                .push(key.file.clone());
        }
        let mut errors = Vec::new();
        keys.retain(|key| {
            let held = &files[key.key.thumbprint()];
            if held.len() == 1 {
                return true;
            }
            let others: Vec<_> = held.iter().map(|file| file.display().to_string()).collect();
            let error = CeilingError::File {
                path: key.file.clone(),
                problem: format!(
                    "the key {} for {} is not used, because more than one entry has it: {}",
                    key.key.thumbprint(),
                    key.namespace,
                    others.join(", ")
                ),
            };
            errors.push((key.clone(), error));
            false
        });
        (keys, errors)
    }

    /// The key with this thumbprint.
    pub fn key(&self, thumbprint: &str) -> Option<FileKey> {
        self.keys()
            .0
            .into_iter()
            .find(|key| key.key.thumbprint() == thumbprint)
    }

    /// The keys which act as the registrar called `name`, and what is wrong with any of them
    /// which are left out because two entries hold them.
    pub fn keys_of(&self, name: &str) -> (Vec<FileKey>, Vec<CeilingError>) {
        let (mut keys, errors) = self.keys();
        keys.retain(|key| key.registrar == name);
        let errors = errors
            .into_iter()
            .filter(|(key, _)| key.registrar == name)
            .map(|(_, error)| error)
            .collect();
        (keys, errors)
    }

    /// The ceiling on `client`, with what one of `keys`, the registrar's own, may give it
    /// besides: a key for the client's id takes the entries for that as a namespace.
    pub fn client_ceiling(
        &self,
        client: &OAuthClient,
        registrar: &Registrar,
        keys: &[FileKey],
    ) -> Ceiling {
        let namespace = if keys.iter().any(|key| key.namespace == client.client_id) {
            &client.client_id
        } else {
            &client.namespace
        };
        self.ceiling(namespace, &registrar.ceiling_for(namespace))
            .ceiling
    }

    /// What is wrong with each file, directory or key which is left out.
    pub fn problems(&self) -> Vec<CeilingError> {
        let mut problems = self.entries_for(&Namespaces::Any).1;
        problems.extend(self.keys().1.into_iter().map(|(_, error)| error));
        problems
    }
}

/// Every entry of the usable files in `directory`, in the order of their names, and what is
/// wrong with the rest. A file is usable if all of it parses and each entry is for `held` or a
/// namespace inside it.
fn read(held: &str, directory: &Path) -> Contents {
    let failed = |path: &Path, problem: String| CeilingError::File {
        path: path.to_owned(),
        problem,
    };
    let listing = std::fs::read_dir(directory).and_then(|items| {
        items
            .map(|item| item.map(|item| item.path()))
            .collect::<std::io::Result<Vec<_>>>()
    });
    let mut files = match listing {
        Ok(files) => files,
        Err(error) => {
            return Contents {
                skipped: vec![failed(directory, error.to_string())],
                ..Default::default()
            };
        }
    };
    files.retain(|path| {
        path.extension()
            .is_some_and(|extension| extension == "toml")
    });
    files.sort();

    let mut contents = Contents::default();
    for path in files {
        match read_file(held, &path) {
            Ok((ceilings, keys)) => {
                contents.ceilings.extend(ceilings);
                contents.keys.extend(keys);
            }
            Err(problem) => contents.skipped.push(failed(&path, problem)),
        }
    }
    contents
}

/// The entries of the file at `path`, in the directory of `held`.
fn read_file(held: &str, path: &Path) -> Result<(Vec<FileCeiling>, Vec<FileKey>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let (ceilings, keys) = parse(&text, path)?;
    if let Some(namespace) = ceilings
        .iter()
        .map(|entry| &entry.namespace)
        .chain(keys.iter().map(|key| &key.namespace))
        .find(|namespace| !is_within(namespace, held))
    {
        return Err(format!(
            "namespace {namespace} is not in {held}, whose directory this is"
        ));
    }
    Ok((ceilings, keys))
}

/// The entries of one file: `[[ceiling]]` tables, each a `namespace` and the fields of a
/// [`Ceiling`], and `[[key]]` tables, each a [`KeyEntry`]. Anything else is refused, since a misspelled field would otherwise be a
/// ceiling which quietly lacks it.
fn parse(text: &str, path: &Path) -> Result<(Vec<FileCeiling>, Vec<FileKey>), String> {
    let mut document: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let entries = match document.remove("ceiling") {
        Some(toml::Value::Array(entries)) => entries,
        Some(_) => return Err("ceilings are written as [[ceiling]] tables".to_owned()),
        None => Vec::new(),
    };
    let keys = match document.remove("key") {
        Some(toml::Value::Array(entries)) => entries,
        Some(_) => return Err("keys are written as [[key]] tables".to_owned()),
        None => Vec::new(),
    };
    if let Some(key) = document.keys().next() {
        return Err(format!("unknown key {key:?}"));
    }
    let known = serde_json::to_value(Ceiling::default()).map_err(|e| e.to_string())?;

    let ceilings = entries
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
            Ok(FileCeiling {
                namespace,
                file: path.to_owned(),
                ceiling,
            })
        })
        .collect::<Result<_, String>>()?;
    let keys = keys
        .into_iter()
        .map(|entry| parse_key(entry, path))
        .collect::<Result<_, String>>()?;
    Ok((ceilings, keys))
}

/// A `[[key]]` table.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyEntry {
    registrar: String,
    namespace: String,
    #[serde(default)]
    operations: Vec<Operation>,
    public_key: String,
}

fn parse_key(entry: toml::Value, path: &Path) -> Result<FileKey, String> {
    let entry: KeyEntry = entry
        .try_into()
        .map_err(|e: toml::de::Error| format!("[[key]]: {e}"))?;
    if !is_namespace(&entry.namespace) {
        return Err(format!("{:?} is not a namespace", entry.namespace));
    }
    let key = RegistrarPublicKey::from_pem(&entry.public_key)
        .map_err(|problem| format!("the key for {}: {problem}", entry.namespace))?;
    Ok(FileKey {
        registrar: entry.registrar,
        namespace: entry.namespace,
        operations: Operations::new(entry.operations),
        file: path.to_owned(),
        key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(directories: &[(&str, &Path)]) -> RegistrarConfig {
        RegistrarConfig {
            files: directories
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

    fn public_pem() -> String {
        let (key, _) = bastion_api::registrar_key::RegistrarKey::generate().expect("a key");
        key.public().to_pem().expect("PEM")
    }

    fn key_entry(namespace: &str, pem: &str) -> String {
        format!(
            "[[key]]\nregistrar = \"host\"\nnamespace = \"{namespace}\"\n\
             public_key = '''\n{pem}'''\n"
        )
    }

    #[test]
    fn a_file_may_hold_keys_beside_ceilings() {
        let text = key_entry("prd.app", &public_pem())
            + "operations = [\"delete\"]\n[[ceiling]]\nnamespace = \"prd.app\"\npublic = true\n";
        let (_directory, ceilings) = managed(&[("app.toml", &text)]);
        assert!(ceilings.problems().is_empty(), "{:?}", ceilings.problems());
        assert!(ceilings.ceiling("prd.app", &stored()).ceiling.public);

        let (keys, _) = ceilings.keys_of("host");
        let [key] = &keys[..] else {
            panic!("{keys:?}");
        };
        assert_eq!(key.namespace, "prd.app");
        assert_eq!(key.outer(), Some("prd"));
        assert!(key.operations.allows(Operation::Register));
        assert!(key.operations.allows(Operation::Delete));
        assert!(!key.operations.allows(Operation::Publishers));
        assert!(ceilings.key(key.key.thumbprint()).is_some());
        assert!(ceilings.key("other").is_none());
        assert!(ceilings.keys_of("another").0.is_empty());
    }

    #[test]
    fn a_wrong_key_leaves_out_its_file() {
        let pem = public_pem();
        let good = key_entry("prd.app", &pem);
        for wrong in [
            key_entry("stg.app", &pem),
            key_entry("Prd", &pem),
            key_entry("prd.app", "nothing"),
            format!("{good}operations = [\"everything\"]\n"),
            format!("{good}scope = \"x\"\n"),
            good.replace("registrar", "host"),
            good.replace("[[key]]", "[key]"),
        ] {
            let (_directory, ceilings) = managed(&[(
                "wrong.toml",
                &format!("{wrong}[[ceiling]]\nnamespace = \"prd\"\npublic = true\n"),
            )]);
            assert!(ceilings.keys_of("host").0.is_empty(), "{wrong}");
            assert!(
                !ceilings.ceiling("prd", &stored()).ceiling.public,
                "{wrong}"
            );
            assert_eq!(ceilings.problems().len(), 1, "{wrong}");
        }
    }

    #[test]
    fn a_key_in_two_entries_is_used_for_neither() {
        let pem = public_pem();
        let (_directory, ceilings) = managed(&[
            ("a.toml", &key_entry("prd.a", &pem)),
            ("b.toml", &key_entry("prd.b", &pem)),
            ("c.toml", &key_entry("prd.c", &public_pem())),
        ]);
        let (keys, errors) = ceilings.keys_of("host");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].namespace, "prd.c");
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].to_string().contains("b.toml"), "{}", errors[0]);
        assert_eq!(ceilings.problems().len(), 2);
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

        let app = ceilings.ceiling("prd.app.worker", &stored()).ceiling;
        assert_eq!(app.resources, ["https://api.example.com"]);
        assert_eq!(app.redirect_hosts, ["*.example.com"]);
        assert_eq!(app.service_scopes.to_string(), "read write");
        assert!(app.confidential && app.public && !app.service_secret);

        let other = ceilings.ceiling("prd.other", &stored()).ceiling;
        assert!(other.resources.is_empty());
        assert!(other.confidential && !other.public);
    }

    #[test]
    fn only_a_managed_namespace_loses_its_stored_ceiling() {
        let (_directory, ceilings) = managed(&[]);

        assert_eq!(
            ceilings.ceiling("prd.app", &stored()).ceiling,
            Ceiling::default()
        );
        assert_eq!(ceilings.ceiling("prdx", &stored()).ceiling, stored());
        assert!(ceilings.manages_all(&"prd prd.app".parse().unwrap()));
        assert!(!ceilings.manages_all(&"prd other".parse().unwrap()));
        assert!(!ceilings.manages_all(&Namespaces::Any));
    }

    #[test]
    fn a_wrong_file_is_left_out_and_the_rest_are_used() {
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
            let (_directory, ceilings) = managed(&[
                ("wrong.toml", wrong),
                (
                    "good.toml",
                    "[[ceiling]]\nnamespace = \"prd\"\nconfidential = true",
                ),
            ]);
            let resolved = ceilings.ceiling("prd", &stored());
            let only_the_good = Ceiling {
                confidential: true,
                ..Default::default()
            };
            assert_eq!(resolved.ceiling, only_the_good, "{wrong}");
            let [error] = &resolved.skipped[..] else {
                panic!("{wrong}: {:?}", resolved.skipped);
            };
            assert!(error.to_string().contains("wrong.toml"), "{wrong}: {error}");
            assert_eq!(ceilings.ceiling("other", &stored()).ceiling, stored());
        }
    }

    #[test]
    fn a_directory_which_is_missing_allows_nothing() {
        let (directory, ceilings) = managed(&[]);
        drop(directory);
        let resolved = ceilings.ceiling("prd", &stored());
        assert_eq!(resolved.ceiling, Ceiling::default());
        assert_eq!(resolved.skipped.len(), 1);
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
