//! `git-amaga diff` (plan 7, ADR-0020).

use std::path::Path;

use similar::TextDiff;

use crate::Error;
use crate::context::Context;
use crate::files::{read_plaintext, read_repo_file};
use crate::outcome::{Diffs, SecretDiff};
use crate::paths::relative_to;
use crate::selection::secret_paths_for;

/// `git-amaga diff [<path>…]` (plan 7): from each `.amaga` file's contents to the local plaintext.
/// Compared in memory, so no decrypted copy is written anywhere.
pub fn cmd_diff(dir: &Path, args: &[String]) -> Result<Diffs, Error> {
    let ctx = Context::load(dir)?;
    let mut diffs = Diffs::default();
    for sp in secret_paths_for(&ctx, args, true, &mut diffs.warnings)? {
        let Some(local) = read_plaintext(&ctx.root, &sp.plaintext)? else {
            continue;
        };
        let ciphertext = read_repo_file(&ctx.root, &sp.ciphertext)?;
        let sealed = ctx.decrypt(&sp.ciphertext, &ciphertext)?.body;
        if sealed == local {
            continue;
        }
        let path = relative_to(&ctx.prefix, &sp.plaintext);
        diffs.changed.push(SecretDiff {
            unified: unified(&path, &sealed, &local),
            path,
        });
    }
    Ok(diffs)
}

fn unified(path: &str, sealed: &[u8], local: &[u8]) -> Option<String> {
    let (Ok(sealed), Ok(local)) = (str::from_utf8(sealed), str::from_utf8(local)) else {
        return None;
    };
    let diff = TextDiff::from_lines(sealed, local);
    Some(
        diff.unified_diff()
            .header(&format!("{path}.amaga"), path)
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_goes_from_the_sealed_to_the_local_contents() {
        assert_eq!(
            unified("a.env", b"x=1\ny=1\n", b"x=2\ny=1\n").unwrap(),
            "--- a.env.amaga\n+++ a.env\n@@ -1,2 +1,2 @@\n-x=1\n+x=2\n y=1\n"
        );
    }

    #[test]
    fn unified_is_none_for_binary_contents() {
        assert!(unified("a.key", b"\xff\x00", b"text").is_none());
    }
}
