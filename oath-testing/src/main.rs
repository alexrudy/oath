//! Mini-CLI tool to generate RSA keys before testing

use oath_testing::jwt::KeySet;

fn main() {
    for name in ["shared", "other", "previous", "next"] {
        let keyset = KeySet::generate();
        let path = keyset.save(name);
        println!("saved key set {} to {}", keyset.kid(), path.display());
    }
}
