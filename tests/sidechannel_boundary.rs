//! The ratchet on the SIDECHANNEL pack.
//!
//! The engine and one project's rules share a crate today. Moving the rules into
//! their own crate needs the CLI to move out first, because the engine's own
//! modules call into the pack. Until then the boundary is a number that may only
//! go down: files outside `src/sidechannel/` that still mention Hermes.
//!
//! Adding a Hermes reference to the engine now fails this test, which is the
//! point. Lowering the baseline is the reward for moving one out.

use std::fs;
use std::path::{Path, PathBuf};

/// Files outside `src/sidechannel/` that mentioned Hermes when the pack was
/// created. The assertion is `<=`, so this can only shrink.
const HERMES_MENTIONS_OUTSIDE_PACK: usize = 57;

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("sidechannel") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            // This test names Hermes on purpose; it is not part of the count.
            if path.file_name().and_then(|n| n.to_str()) == Some("sidechannel_boundary.rs") {
                continue;
            }
            out.push(path);
        }
    }
}

fn mentions_hermes(path: &Path) -> bool {
    fs::read_to_string(path).map(|s| s.to_ascii_lowercase().contains("hermes")).unwrap_or(false)
}

#[test]
fn the_engine_does_not_grow_new_hermes_references() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("tests"), &mut files);
    let mut offenders: Vec<String> = files
        .iter()
        .filter(|p| mentions_hermes(p))
        .map(|p| p.strip_prefix(root).unwrap_or(p).display().to_string())
        .collect();
    offenders.sort();
    assert!(
        offenders.len() <= HERMES_MENTIONS_OUTSIDE_PACK,
        "{} files outside src/sidechannel/ mention Hermes, the ratchet allows {}.\n\
         Move the rule into src/sidechannel/ instead of adding it to the engine:\n{}",
        offenders.len(),
        HERMES_MENTIONS_OUTSIDE_PACK,
        offenders.join("\n")
    );
}

#[test]
fn hermes_modules_are_declared_only_by_the_pack() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut bad = Vec::new();
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else { continue };
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with("pub mod hermes_") || line.starts_with("mod hermes_") {
                bad.push(format!("{}: {}", path.strip_prefix(root).unwrap_or(&path).display(), line));
            }
        }
    }
    assert!(bad.is_empty(), "Hermes modules must be declared by src/sidechannel/mod.rs only:\n{}", bad.join("\n"));
}
