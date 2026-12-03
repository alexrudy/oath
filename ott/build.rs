//! Records the git commit being built, for the version string.

use vergen_gitcl::{Emitter, Gitcl};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The short hash of the latest commit.
    let git = Gitcl::builder().sha(true).build();

    // `default_on_error` keeps builds without a git checkout working.
    Emitter::default()
        .default_on_error()
        .add_instructions(&git)?
        .emit()?;
    Ok(())
}
