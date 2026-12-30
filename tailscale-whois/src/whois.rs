//! What Tailscale's `whois` says about an address, and which answers we accept.
//!
//! The LocalAPI is not a stable interface, so this reads only the few fields it needs,
//! and ignores the rest. The fields are those of `tailcfg.Node` and `tailcfg.UserProfile`
//! (the `WhoIsResponse` of Tailscale's `apitype`).

use serde::Deserialize;

/// The body of `GET /localapi/v0/whois`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct WhoIsResponse {
    node: Option<Node>,
    user_profile: Option<UserProfile>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    /// Stays the same when the node's key is renewed, and names no other node.
    #[serde(rename = "StableID", default)]
    stable_id: String,

    /// The node's MagicDNS name, with a trailing dot: `laptop.example.ts.net.`
    #[serde(default)]
    name: String,

    /// The first label of `name`, for a node of the tailnet's own. Empty for a node shared in
    /// from another tailnet.
    #[serde(default)]
    computed_name: String,

    /// `tag:...` for a node owned by the tailnet rather than by a person.
    #[serde(default)]
    tags: Option<Vec<String>>,

    /// The node's key has expired: its person has to sign in to Tailscale again.
    #[serde(default)]
    expired: bool,

    #[serde(default)]
    hostinfo: Hostinfo,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Hostinfo {
    /// The node is in this tailnet's map because it was shared in.
    #[serde(default)]
    sharee_node: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct UserProfile {
    /// Stable for a user, unlike their login name.
    #[serde(rename = "ID")]
    id: i64,

    login_name: String,

    #[serde(default)]
    display_name: String,
}

/// A person, as Tailscale names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The tailnet the person's node is in, such as `example.ts.net`.
    pub tailnet: String,

    /// Tailscale's id for the person. It is what an account is linked to.
    pub user: i64,

    /// For display and logs only: it can change, and is not checked.
    pub login_name: String,

    /// For display only.
    pub display_name: String,

    /// Tailscale's id for the machine, which stays the same when its key is renewed.
    pub node: String,

    /// The machine's name in the tailnet, such as `laptop`. For display only: it can change,
    /// and is not checked.
    pub node_name: String,
}

/// Why an answer is not a person of a tailnet. For logs: the caller is only told it is
/// unauthorized.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("the answer names no node or no user")]
    Incomplete,

    /// Owned by the tailnet, not by a person.
    #[error("the node is tagged")]
    Tagged,

    #[error("the node's key has expired")]
    Expired,

    /// From another tailnet. Its user is not one of this tailnet's.
    #[error("the node was shared in from another tailnet")]
    SharedIn,

    #[error("the node's name {0:?} is not in a tailnet")]
    NoTailnet(String),
}

impl WhoIsResponse {
    /// The person behind the address, if there is exactly one that we may trust.
    pub(super) fn identity(self) -> Result<Identity, Refused> {
        let (Some(node), Some(user)) = (self.node, self.user_profile) else {
            return Err(Refused::Incomplete);
        };
        if node.stable_id.is_empty() {
            return Err(Refused::Incomplete);
        }
        if node.tags.is_some_and(|tags| !tags.is_empty()) {
            return Err(Refused::Tagged);
        }
        if node.expired {
            return Err(Refused::Expired);
        }
        if node.hostinfo.sharee_node {
            return Err(Refused::SharedIn);
        }

        // `laptop.example.ts.net.` is the node `laptop` of the tailnet `example.ts.net`.
        let tailnet = node
            .name
            .strip_suffix('.')
            .unwrap_or(&node.name)
            .strip_prefix(node.computed_name.as_str())
            .and_then(|rest| rest.strip_prefix('.'))
            .filter(|tailnet| !node.computed_name.is_empty() && tailnet.contains('.'))
            .ok_or_else(|| Refused::NoTailnet(node.name.clone()))?;

        Ok(Identity {
            tailnet: tailnet.to_ascii_lowercase(),
            user: user.id,
            login_name: user.login_name,
            display_name: user.display_name,
            node: node.stable_id,
            node_name: node.computed_name,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn identity(body: serde_json::Value) -> Result<Identity, Refused> {
        serde_json::from_value::<WhoIsResponse>(body)
            .expect("a response")
            .identity()
    }

    fn person() -> serde_json::Value {
        json!({
            "Node": {
                "ID": 12345,
                "StableID": "nLaptop1CNTRL",
                "Name": "laptop.Example.ts.net.",
                "ComputedName": "laptop",
                "User": 42,
                "Hostinfo": {"OS": "linux", "Hostname": "laptop"},
            },
            "UserProfile": {
                "ID": 42,
                "LoginName": "alice@example.com",
                "DisplayName": "Alice Smith",
                "ProfilePicURL": "https://example.com/alice.png",
            },
            "CapMap": {},
        })
    }

    #[test]
    fn a_person_on_a_node_of_the_tailnet() {
        assert_eq!(
            identity(person()),
            Ok(Identity {
                tailnet: "example.ts.net".into(),
                user: 42,
                login_name: "alice@example.com".into(),
                display_name: "Alice Smith".into(),
                node: "nLaptop1CNTRL".into(),
                node_name: "laptop".into(),
            })
        );
    }

    #[test]
    fn a_tagged_node_is_nobodys() {
        let mut body = person();
        body["Node"]["Tags"] = json!(["tag:server"]);

        assert_eq!(identity(body), Err(Refused::Tagged));
    }

    #[test]
    fn an_untagged_node_may_say_so_in_any_way() {
        for tags in [json!(null), json!([])] {
            let mut body = person();
            body["Node"]["Tags"] = tags;
            assert!(identity(body).is_ok());
        }
    }

    #[test]
    fn a_node_whose_key_has_expired_is_refused() {
        let mut body = person();
        body["Node"]["Expired"] = json!(true);

        assert_eq!(identity(body), Err(Refused::Expired));
    }

    #[test]
    fn a_node_with_no_id_is_refused() {
        let mut body = person();
        body["Node"].as_object_mut().unwrap().remove("StableID");

        assert_eq!(identity(body), Err(Refused::Incomplete));
    }

    #[test]
    fn a_shared_in_node_is_refused() {
        let mut body = person();
        body["Node"]["Hostinfo"]["ShareeNode"] = json!(true);

        assert_eq!(identity(body), Err(Refused::SharedIn));
    }

    #[test]
    fn an_answer_missing_the_node_or_the_user_is_refused() {
        for field in ["Node", "UserProfile"] {
            let mut body = person();
            body[field] = json!(null);
            assert_eq!(identity(body), Err(Refused::Incomplete), "{field}");
        }
    }

    #[test]
    fn a_name_outside_a_tailnet_is_refused() {
        for (name, computed) in [
            ("laptop", "laptop"),
            ("laptop.", "laptop"),
            ("other.example.ts.net.", "laptop"),
            ("laptop.example.ts.net.", ""),
            ("laptopexample.ts.net.", "laptop"),
        ] {
            let mut body = person();
            body["Node"]["Name"] = json!(name);
            body["Node"]["ComputedName"] = json!(computed);
            assert!(
                matches!(identity(body), Err(Refused::NoTailnet(_))),
                "{name} {computed}"
            );
        }
    }
}
