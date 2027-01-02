//! Deterministic POSIX glob and fnmatch utilities supporting recursive `**` segments.

use regex::{Regex, RegexSet, RegexSetBuilder};
use std::collections::HashSet;

fn is_literal_glob(pattern: &str) -> bool {
    !pattern.contains(['*', '?', '['])
}

fn char_class_regex(inner: &str, exclude_slash: bool) -> String {
    let prefix = if exclude_slash { "/" } else { "" };
    if let Some(neg) = inner.strip_prefix('!').or_else(|| exclude_slash.then(|| inner.strip_prefix('^')).flatten()) {
        format!("[^{prefix}{}]", escape_char_class(neg))
    } else {
        format!("[{}]", escape_char_class(inner))
    }
}

fn fnmatch_to_regex_str(pattern: &str) -> String {
    let mut regex_str = String::from("^");
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => regex_str.push_str(".*"),
            '?' => regex_str.push('.'),
            '[' => {
                if let Some(end) = chars[i + 1..].iter().position(|&c| c == ']') {
                    let inner: String = chars[i + 1..i + 1 + end].iter().collect();
                    regex_str.push_str(&char_class_regex(&inner, false));
                    i += end + 2;
                    continue;
                } else {
                    regex_str.push_str("\\[");
                }
            }
            c => regex_str.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    regex_str.push('$');
    regex_str
}

fn glob_to_regex_str(pat: &str) -> String { path_glob_to_regex_str(pat, false) }

fn path_glob_to_regex_str(pat: &str, segment_exact: bool) -> String {
    if !segment_exact && !pat.contains("**") { return fnmatch_to_regex_str(pat); }
    let (mut out, mut i, n) = (String::from("^"), 0usize, pat.len());
    while i < n {
        if pat[i..].starts_with("**/") {
            out.push_str("(?:.*/)?");
            i += 3;
        } else if pat[i..].starts_with("**") {
            out.push_str(".*");
            i += 2;
        } else {
            let ch = pat[i..].chars().next().unwrap();
            match ch {
                '*' => out.push_str("[^/]*"),
                '?' => out.push_str("[^/]"),
                '[' => {
                    if let Some(end) = pat[i + 1..].find(']') {
                        out.push_str(&char_class_regex(&pat[i + 1..i + 1 + end], true));
                        i += end + 2;
                        continue;
                    }
                    out.push_str("\\[");
                }
                c => out.push_str(&regex::escape(&c.to_string())),
            }
            i += ch.len_utf8();
        }
    }
    out.push('$');
    out
}

enum CompiledRegexes {
    Empty,
    Set(RegexSet),
    Individual(Vec<Regex>),
}

impl CompiledRegexes {
    fn is_match(&self, text: &str) -> bool {
        match self {
            Self::Empty => false,
            Self::Set(rs) => rs.is_match(text),
            Self::Individual(res) => res.iter().any(|re| re.is_match(text)),
        }
    }
}

fn compile_regex_set(patterns: &[String], size_limit: Option<usize>) -> Result<RegexSet, regex::Error> {
    let mut builder = RegexSetBuilder::new(patterns);
    if let Some(limit) = size_limit {
        builder.size_limit(limit);
    }
    builder.build()
}

fn build_compiled_regexes(patterns: Vec<String>, size_limit: Option<usize>) -> CompiledRegexes {
    if patterns.is_empty() {
        return CompiledRegexes::Empty;
    }
    if let Ok(set) = compile_regex_set(&patterns, size_limit) {
        return CompiledRegexes::Set(set);
    }
    let mut valid_strs = Vec::new();
    let mut valid_res = Vec::new();
    for pat in patterns {
        if let Ok(re) = Regex::new(&pat) {
            valid_strs.push(pat);
            valid_res.push(re);
        }
    }
    if valid_res.is_empty() {
        return CompiledRegexes::Empty;
    }
    match compile_regex_set(&valid_strs, size_limit) {
        Ok(set) => CompiledRegexes::Set(set),
        Err(_) => CompiledRegexes::Individual(valid_res),
    }
}

/// Match a single string against an fnmatch-style wildcard pattern (`*`, `?`, `[...]`).
pub fn fnmatch(text: &str, pattern: &str) -> bool {
    if is_literal_glob(pattern) {
        return text == pattern;
    }
    let regex_str = fnmatch_to_regex_str(pattern);
    Regex::new(&regex_str)
        .map(|re| re.is_match(text))
        .unwrap_or(false)
}

/// Case-insensitive fnmatch helper used for policy pattern matching.
pub fn fnmatch_ci(text: &str, pattern: &str) -> bool {
    fnmatch(&text.to_lowercase(), &pattern.to_lowercase())
}

/// Match a repo-relative POSIX path against a glob supporting `**` recursive segments.
pub fn match_glob(rel_posix: &str, pattern: &str) -> bool {
    let pat = pattern.trim().trim_start_matches("./");
    if pat.is_empty() {
        return false;
    }
    if is_literal_glob(pat) {
        return rel_posix == pat;
    }
    let regex_parts = glob_to_regex_str(pat);
    Regex::new(&regex_parts)
        .map(|re| re.is_match(rel_posix))
        .unwrap_or(false)
}

/// Return true if `rel_posix` matches any glob in `patterns`.
pub fn matches_any(rel_posix: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pat| match_glob(rel_posix, pat))
}

fn is_whole_dir_or_ext_leaf(leaf: &str) -> bool {
    matches!(leaf, "*" | "**")
        || leaf.strip_prefix("*.").is_some_and(|ext| !ext.is_empty() && !ext.contains(['*', '?', '[', '.']))
}

fn derive_dir_pattern(pat: &str) -> Option<String> {
    if pat.is_empty() || is_literal_glob(pat) { return None; }
    let segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() || !is_whole_dir_or_ext_leaf(segs.last()?) { return None; }
    let mut end = segs.len() - 1;
    while end > 0 && segs[end - 1] == "**" { end -= 1; }
    let last = (end > 0).then(|| segs[end - 1])?;
    if matches!(last, "." | ".." | "*" | "**" | "?") || !last.chars().any(|c| !matches!(c, '*' | '?')) {
        return None;
    }
    let prefix = if pat.starts_with('/') { "/" } else { "" };
    Some(format!("{prefix}{}", segs[..end].join("/")))
}

/// Derive a directory-level pattern when a layer glob selects files under a directory
/// (e.g. `Sources/Foo/**`, `**/Motor/**`, `Sources/Mo*/**`, `Sources/Foo/*.swift` -> `Sources/Foo`,
/// `**/Motor`, `Sources/Mo*`), without deriving parent directories of wildcard segments
/// (`Sources/Lib*/**` does not match `Sources`) or catch-alls (`**/*.test.ts`, `*/*.py`, `**/*.swift`, `*.ts`).
pub fn derive_layer_dir_pattern(raw: &str) -> Option<String> {
    derive_dir_pattern(raw.trim().trim_start_matches("./"))
}

/// Expand raw globs with any derived directory-level patterns (preserving original globs).
pub fn expand_layer_dir_patterns(patterns: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(patterns.len() * 2);
    for raw in patterns {
        let pat = raw.trim().trim_start_matches("./");
        if pat.is_empty() { continue; }
        out.push(pat.to_string());
        if let Some(dir_pat) = derive_dir_pattern(pat) { out.push(dir_pat); }
    }
    out
}

/// Expand `forbid_patterns` without stripping leading `./`, preserving TS/JS relative imports.
pub fn expand_forbid_patterns(patterns: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(patterns.len() * 2);
    for pat in patterns {
        if pat.is_empty() { continue; }
        out.push(pat.clone());
        if let Some(dir_pat) = derive_dir_pattern(pat) { out.push(dir_pat); }
    }
    out
}

fn parse_forbid_char_class(inner: &[char]) -> Option<(bool, Vec<(char, char)>)> {
    if inner.is_empty() { return None; }
    let (neg, rest) = if matches!(inner[0], '!' | '^') { (true, &inner[1..]) } else { (false, inner) };
    if rest.is_empty() { return None; }
    let (mut ranges, mut i) = (Vec::new(), 0);
    while i < rest.len() {
        if i + 2 < rest.len() && rest[i + 1] == '-' {
            if rest[i] > rest[i + 2] { return None; }
            ranges.push((rest[i], rest[i + 2]));
            i += 3;
        } else {
            ranges.push((rest[i], rest[i]));
            i += 1;
        }
    }
    Some((neg, ranges))
}

fn esc_cc_char(c: char) -> String {
    match c {
        '\\' => "\\\\".into(),
        ']' => "\\]".into(),
        '[' => "\\[".into(),
        '-' => "\\-".into(),
        '^' => "\\^".into(),
        '&' => "\\&".into(),
        '~' => "\\~".into(),
        _ => c.to_string(),
    }
}

fn forbid_class_to_regex(neg: bool, ranges: &[(char, char)]) -> String {
    let mut body = String::new();
    for &(lo, hi) in ranges {
        if neg {
            if lo == hi { body.push_str(&esc_cc_char(lo)); }
            else { body.push_str(&format!("{}-{}", esc_cc_char(lo), esc_cc_char(hi))); }
        } else if lo == '/' && hi == '/' {
            continue;
        } else if lo <= '/' && hi >= '/' {
            if lo < '/' {
                let prev = char::from_u32('/' as u32 - 1).unwrap();
                body.push_str(&if lo == prev { esc_cc_char(lo) } else { format!("{}-{}", esc_cc_char(lo), esc_cc_char(prev)) });
            }
            if hi > '/' {
                let next = char::from_u32('/' as u32 + 1).unwrap();
                body.push_str(&if hi == next { esc_cc_char(hi) } else { format!("{}-{}", esc_cc_char(next), esc_cc_char(hi)) });
            }
        } else if lo == hi {
            body.push_str(&esc_cc_char(lo));
        } else {
            body.push_str(&format!("{}-{}", esc_cc_char(lo), esc_cc_char(hi)));
        }
    }
    if neg { format!("[^/{body}]") } else if body.is_empty() { "a^".into() } else { format!("[{body}]") }
}

/// Compile a `forbid_patterns` glob using the exact same language as Lean's `forbidGlobMatchChars`.
pub fn forbid_glob_to_regex_str(pat: &str) -> String {
    let chars: Vec<char> = pat.chars().collect();
    let (mut out, mut i) = (String::from("^"), 0usize);
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' && chars[i + 2] == '/' {
            out.push_str("(?:.*/)?");
            i += 3;
        } else if i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' {
            out.push_str(".*");
            i += 2;
        } else {
            match chars[i] {
                '*' => out.push_str("[^/]*"),
                '?' => out.push_str("[^/]"),
                '[' => {
                    if let Some(end) = chars[i + 1..].iter().position(|&c| c == ']') {
                        let Some((neg, ranges)) = parse_forbid_char_class(&chars[i + 1..i + 1 + end]) else {
                            return String::from("^a^$");
                        };
                        out.push_str(&forbid_class_to_regex(neg, &ranges));
                        i += end + 2;
                        continue;
                    }
                    out.push_str("\\[");
                }
                c => out.push_str(&regex::escape(&c.to_string())),
            }
            i += 1;
        }
    }
    out.push('$');
    out
}

/// Precompiled set of repo-relative POSIX globs matching `matches_any` semantics.
pub struct CompiledGlobSet {
    literals: HashSet<String>,
    regexes: CompiledRegexes,
}

impl CompiledGlobSet {
    fn build(patterns: &[String], derive_dirs: bool) -> Self {
        let (mut literals, mut regexes) = (HashSet::new(), Vec::new());
        for raw in patterns {
            let pat = raw.trim().trim_start_matches("./");
            if pat.is_empty() { continue; }
            if is_literal_glob(pat) { literals.insert(pat.to_string()); } else { regexes.push(glob_to_regex_str(pat)); }
            if derive_dirs {
                if let Some(dir_pat) = derive_layer_dir_pattern(pat) {
                    if is_literal_glob(&dir_pat) { literals.insert(dir_pat); } else { regexes.push(path_glob_to_regex_str(&dir_pat, true)); }
                }
            }
        }
        Self { literals, regexes: build_compiled_regexes(regexes, None) }
    }

    pub fn new(patterns: &[String]) -> Self { Self::build(patterns, false) }

    /// Compile layer path globs along with segment-exact derived directory patterns
    /// so directory-level module targets (SwiftPM, Go) match even when a wildcard precedes the
    /// target directory (`**/Motor/**`, `Sources/Mo*/**`) without hijacking parent directories.
    pub fn for_layer_paths(patterns: &[String]) -> Self { Self::build(patterns, true) }

    /// Compile `forbid_patterns` without stripping `./` and with exact Lean `forbidGlobMatchChars` parity.
    pub fn for_forbid_patterns(patterns: &[String]) -> Self {
        let (mut literals, mut regexes) = (HashSet::new(), Vec::new());
        for pat in expand_forbid_patterns(patterns) {
            if is_literal_glob(&pat) { literals.insert(pat); } else { regexes.push(forbid_glob_to_regex_str(&pat)); }
        }
        Self { literals, regexes: build_compiled_regexes(regexes, None) }
    }

    pub fn is_match(&self, rel_posix: &str) -> bool {
        self.literals.contains(rel_posix) || self.regexes.is_match(rel_posix)
    }
}

/// Precompiled set of fnmatch patterns matching `fnmatch` semantics.
pub struct CompiledFnmatchSet {
    literals: HashSet<String>,
    regexes: CompiledRegexes,
}

impl CompiledFnmatchSet {
    pub fn new(patterns: &[String]) -> Self {
        let mut literals = HashSet::new();
        let mut regexes = Vec::new();
        for pattern in patterns {
            if is_literal_glob(pattern) {
                literals.insert(pattern.clone());
            } else {
                regexes.push(fnmatch_to_regex_str(pattern));
            }
        }
        Self {
            literals,
            regexes: build_compiled_regexes(regexes, None),
        }
    }

    pub fn is_match(&self, text: &str) -> bool {
        self.literals.contains(text) || self.regexes.is_match(text)
    }
}

enum GlobToken {
    Literal(char),
    AnyChar,
    NonSlashChar,
    CharClass(Regex),
    AnySeq,
    NonSlashSeq,
    ZeroOrMoreDirPrefix,
}

fn compile_glob_tokens(pat: &str) -> Option<Vec<GlobToken>> {
    let mut tokens = Vec::new();
    if !pat.contains("**") {
        let chars: Vec<char> = pat.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '*' => tokens.push(GlobToken::AnySeq),
                '?' => tokens.push(GlobToken::AnyChar),
                '[' => {
                    if let Some(end) = chars[i + 1..].iter().position(|&c| c == ']') {
                        let inner: String = chars[i + 1..i + 1 + end].iter().collect();
                        let re = Regex::new(&format!("^{}$", char_class_regex(&inner, false))).ok()?;
                        tokens.push(GlobToken::CharClass(re));
                        i += end + 2;
                        continue;
                    }
                    tokens.push(GlobToken::Literal('['));
                }
                c => tokens.push(GlobToken::Literal(c)),
            }
            i += 1;
        }
        return Some(tokens);
    }

    let mut i = 0;
    let n = pat.len();
    while i < n {
        if pat[i..].starts_with("**/") {
            tokens.push(GlobToken::ZeroOrMoreDirPrefix);
            i += 3;
        } else if pat[i..].starts_with("**") {
            tokens.push(GlobToken::AnySeq);
            i += 2;
        } else {
            let ch = pat[i..].chars().next()?;
            match ch {
                '*' => tokens.push(GlobToken::NonSlashSeq),
                '?' => tokens.push(GlobToken::NonSlashChar),
                '[' => {
                    if let Some(end) = pat[i + 1..].find(']') {
                        let re = Regex::new(&format!("^{}$", char_class_regex(&pat[i + 1..i + 1 + end], true))).ok()?;
                        tokens.push(GlobToken::CharClass(re));
                        i += end + 2;
                        continue;
                    }
                    tokens.push(GlobToken::Literal('['));
                }
                c => tokens.push(GlobToken::Literal(c)),
            }
            i += ch.len_utf8();
        }
    }
    Some(tokens)
}

fn epsilon_closure(tokens: &[GlobToken], at: &mut [bool], in_dir: &mut [bool]) {
    for (i, tok) in tokens.iter().enumerate() {
        if !at[i] {
            continue;
        }
        match tok {
            GlobToken::AnySeq | GlobToken::NonSlashSeq => {
                at[i + 1] = true;
            }
            GlobToken::ZeroOrMoreDirPrefix => {
                at[i + 1] = true;
                in_dir[i] = true;
            }
            _ => {}
        }
    }
}

/// Return true if any path matched by directory scope `dir_prefix` (i.e. `dir` or `dir/<nonempty>`)
/// also matches `pattern` under the exact semantics of `match_glob`.
pub fn glob_intersects_dir_prefix(dir_prefix: &str, pattern: &str) -> bool {
    let mut pat = pattern.trim();
    while let Some(rest) = pat.strip_prefix("./") {
        pat = rest;
    }
    if pat.is_empty() {
        return false;
    }
    let mut prefix = dir_prefix.trim();
    while let Some(rest) = prefix.strip_prefix("./") {
        prefix = rest;
    }
    let dir = prefix.trim_end_matches('/');
    if dir.is_empty() {
        return false;
    }
    if match_glob(dir, pat) {
        return true;
    }
    let Some(tokens) = compile_glob_tokens(pat) else {
        return false;
    };
    let n = tokens.len();
    let mut at = vec![false; n + 1];
    let mut in_dir = vec![false; n];
    at[0] = true;
    epsilon_closure(&tokens, &mut at, &mut in_dir);

    let prefix_slash = format!("{dir}/");
    let mut ch_buf = [0u8; 4];
    for ch in prefix_slash.chars() {
        let mut next_at = vec![false; n + 1];
        let mut next_in_dir = vec![false; n];
        for (i, tok) in tokens.iter().enumerate() {
            if at[i] {
                match tok {
                    GlobToken::Literal(c) if ch == *c => next_at[i + 1] = true,
                    GlobToken::AnyChar => next_at[i + 1] = true,
                    GlobToken::NonSlashChar if ch != '/' => next_at[i + 1] = true,
                    GlobToken::CharClass(re) if re.is_match(ch.encode_utf8(&mut ch_buf)) => {
                        next_at[i + 1] = true;
                    }
                    GlobToken::AnySeq => next_at[i] = true,
                    GlobToken::NonSlashSeq if ch != '/' => next_at[i] = true,
                    _ => {}
                }
            }
            if in_dir[i] {
                next_in_dir[i] = true;
                if ch == '/' {
                    next_at[i + 1] = true;
                }
            }
        }
        epsilon_closure(&tokens, &mut next_at, &mut next_in_dir);
        at = next_at;
        in_dir = next_in_dir;
    }

    let mut can_empty = vec![false; n + 1];
    let mut can_nonempty = vec![false; n + 1];
    let mut can_in_dir = vec![false; n];
    can_empty[n] = true;
    for i in (0..n).rev() {
        match &tokens[i] {
            GlobToken::Literal(_)
            | GlobToken::AnyChar
            | GlobToken::NonSlashChar
            | GlobToken::CharClass(_) => {
                can_empty[i] = false;
                can_nonempty[i] = can_empty[i + 1] || can_nonempty[i + 1];
            }
            GlobToken::AnySeq | GlobToken::NonSlashSeq => {
                can_empty[i] = can_empty[i + 1];
                can_nonempty[i] = can_empty[i + 1] || can_nonempty[i + 1];
            }
            GlobToken::ZeroOrMoreDirPrefix => {
                can_in_dir[i] = can_empty[i + 1] || can_nonempty[i + 1];
                can_empty[i] = can_empty[i + 1];
                can_nonempty[i] = can_nonempty[i + 1] || can_in_dir[i];
            }
        }
    }

    (0..=n).any(|i| at[i] && can_nonempty[i]) || (0..n).any(|i| in_dir[i] && can_in_dir[i])
}

fn escape_char_class(inner: &str) -> String {
    let mut out = String::new();
    for ch in inner.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ']' => out.push_str("\\]"),
            '[' => out.push_str("\\["),
            '&' => out.push_str("\\&"),
            '~' => out.push_str("\\~"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compiled_regexes_fail_closed_fallback_when_set_too_big() {
        let patterns: Vec<String> = vec![
            glob_to_regex_str("alpha/*/one/*.rs"),
            glob_to_regex_str("beta/*/two/*.rs"),
            glob_to_regex_str("gamma/*/three/*.rs"),
            glob_to_regex_str("delta/*/four/*.rs"),
        ];
        assert!(compile_regex_set(&patterns, Some(64)).is_err());
        let compiled = build_compiled_regexes(patterns, Some(64));
        assert!(matches!(compiled, CompiledRegexes::Individual(_)));
        assert!(compiled.is_match("alpha/x/one/a.rs"));
        assert!(compiled.is_match("beta/y/two/b.rs"));
        assert!(compiled.is_match("gamma/z/three/c.rs"));
        assert!(compiled.is_match("delta/w/four/d.rs"));
        assert!(!compiled.is_match("other/file.rs"));
    }
}
