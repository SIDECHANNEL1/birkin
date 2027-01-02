//! Unit tests for glob and fnmatch matching helpers.

use birkin::glob::{fnmatch, fnmatch_ci, glob_intersects_dir_prefix, match_glob, matches_any, CompiledFnmatchSet, CompiledGlobSet};

#[test]
fn test_glob_recursive() {
    assert!(match_glob("src/birkin/cli.rs", "src/**/*.rs"));
    assert!(match_glob("src/cli.rs", "src/**/*.rs"));
    assert!(!match_glob("tests/cli.rs", "src/**/*.rs"));
    assert!(match_glob(".git/HEAD", ".git/**"));
    assert!(fnmatch_ci("anthropic/claude-opus-4", "*opus*"));
}

#[test]
fn test_glob_intersects_dir_prefix() {
    assert!(glob_intersects_dir_prefix("tests/unit/", "tests/*/fixtures/expected*.json"));
    assert!(glob_intersects_dir_prefix("tests/unit/", "tests/*/fixtures/**/expected*.json"));
    assert!(!glob_intersects_dir_prefix("tests/unit/other/", "tests/*/fixtures/**/expected*.json"));
    assert!(!glob_intersects_dir_prefix("tests/unit/", "tests/unit_extra/expected.json"));
    assert!(glob_intersects_dir_prefix("tests/abc/", "tests/[a-z]*/fixtures/expected*.json"));
    assert!(!glob_intersects_dir_prefix("tests/123/", "tests/[a-z]*/fixtures/expected*.json"));
    assert!(!glob_intersects_dir_prefix("tests/a/", "tests/[z-a]/expected.json"));
    assert!(glob_intersects_dir_prefix(".birkin/", ".birkin/config.yaml"));
    assert!(glob_intersects_dir_prefix(".github/workflows/sub/", ".github/workflows/**"));
    assert!(!glob_intersects_dir_prefix("src/", "tests/**/expected*.json"));
}

#[test]
fn test_compiled_sets_match_legacy_functions() {
    let glob_patterns: Vec<String> = ["", "./src/constants.rs", "src/**/*.rs", "tests/*/fixtures/[a-z]*.json", "docs/[!0-9]?.md", "broken/[unclosed"]
        .into_iter().map(String::from).collect();
    let glob_set = CompiledGlobSet::new(&glob_patterns);
    for candidate in ["", "src/constants.rs", "src/deep/mod.rs", "tests/a/fixtures/alpha.json", "tests/a/fixtures/1.json", "docs/a1.md", "docs/9a.md", "broken/[unclosed", "other/file.txt"] {
        assert_eq!(glob_set.is_match(candidate), matches_any(candidate, &glob_patterns), "glob mismatch for {candidate}");
    }
    let fn_patterns: Vec<String> = ["ureq*", "exact::mod", "./leading", "foo?bar", "pkg/[a-z]*", "pkg/[!0-9]*", "bad["]
        .into_iter().map(String::from).collect();
    let fn_set = CompiledFnmatchSet::new(&fn_patterns);
    for candidate in ["ureq", "ureq::get", "exact::mod", "./leading", "leading", "fooXbar", "foobar", "pkg/abc", "pkg/9bc", "bad[", "serde_json"] {
        assert_eq!(fn_set.is_match(candidate), fn_patterns.iter().any(|p| fnmatch(candidate, p)), "fnmatch mismatch for {candidate}");
    }
}

#[test]
fn test_compiled_sets_preserve_valid_patterns_alongside_invalid_char_class() {
    let glob_patterns: Vec<String> = vec!["tests/[z-a]/*.rs".into(), "src/**/*.rs".into()];
    let glob_set = CompiledGlobSet::new(&glob_patterns);
    assert_eq!(glob_set.is_match("src/lib.rs"), matches_any("src/lib.rs", &glob_patterns));
    assert!(glob_set.is_match("src/lib.rs"));
    assert!(!glob_set.is_match("tests/a/lib.rs"));

    let fn_patterns: Vec<String> = vec!["bad[z-a]*".into(), "ureq*".into()];
    let fn_set = CompiledFnmatchSet::new(&fn_patterns);
    assert!(fn_set.is_match("ureq::get"));
    assert!(!fn_set.is_match("serde_json"));
}
