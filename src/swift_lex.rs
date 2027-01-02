//! Stack-based Swift lexical scanner and statement-level import parser (Layer 2: `utils`).

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident { text: String, backticked: bool }, HashIdent(String),
    StringLiteral(String), InterpolatedString,
    LParen, RParen, LBracket, RBracket, LBrace, RBrace,
    Comma, Colon, Semi, Dot, Plus, PlusEq, Eq, At, Newline,
    LexError(&'static str), Other,
}

#[derive(Debug, Clone)]
pub struct Token { pub kind: TokenKind, pub line: usize }

enum LexMode {
    Code,
    String { multiline: bool, hashes: usize, has_interp: bool, buf: String, start_line: usize },
    InterpCode { paren_depth: usize },
}

fn is_ident_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}

fn is_ident_cont(c: char) -> bool {
    c.is_alphanumeric()
        || c == '_'
        || matches!(
            c as u32,
            0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F
        )
}

fn is_division_dot_member(chars: &[char], idx: usize) -> bool {
    let Some(&c) = chars.get(idx) else { return false; };
    if !is_ident_start(c) {
        return false;
    }
    let mut end = idx + 1;
    while chars.get(end).is_some_and(|&ch| is_ident_cont(ch)) {
        end += 1;
    }
    if chars[idx..end] == ['i', 'n', 'i', 't'] {
        return true;
    }
    while matches!(chars.get(end), Some(' ' | '\t')) {
        end += 1;
    }
    chars.get(end) != Some(&'(')
}

fn bare_regex_end(chars: &[char], start: usize) -> Option<usize> {
    let prev_ok = start == 0
        || chars[start - 1].is_whitespace()
        || matches!(
            chars[start - 1],
            '(' | '[' | '{' | ',' | ':' | ';' | '=' | '?' | '&' | '|' | '+' | '-' | '*' | '<' | '>' | '~' | '^'
        );
    let next = *chars.get(start + 1)?;
    if !prev_ok || next.is_whitespace() || next == '/' || next == '*' {
        return None;
    }
    let (mut j, mut class_depth, mut paren_depth, mut prev_unescaped_ws, mut quote_count) =
        (start + 1, 0usize, 0usize, false, 0usize);
    let (mut raw_hashes, mut in_triple_quote) = (0usize, false);
    while j < chars.len() {
        let ch = chars[j];
        if ch == '\n' || ch == '\r' {
            return None;
        }
        if ch == '\\' {
            let closes_raw = raw_hashes > 0
                && chars.get(j + 1) == Some(&'"')
                && (0..raw_hashes).all(|k| chars.get(j + 2 + k) == Some(&'#'));
            if !closes_raw {
                if chars.get(j + 1).is_some_and(|&c| c != '\n' && c != '\r') {
                    prev_unescaped_ws = false;
                    j += 2;
                    continue;
                }
                return None;
            }
        }
        if class_depth == 0
            && raw_hashes > 0
            && ch == '"'
            && (0..raw_hashes).all(|k| chars.get(j + 1 + k) == Some(&'#'))
        {
            j += 1 + raw_hashes;
            raw_hashes = 0;
            prev_unescaped_ws = false;
            continue;
        } else if class_depth == 0
            && in_triple_quote
            && ch == '"'
            && chars.get(j + 1) == Some(&'"')
            && chars.get(j + 2) == Some(&'"')
        {
            in_triple_quote = false;
            quote_count += 3;
            j += 3;
            prev_unescaped_ws = false;
            continue;
        } else if class_depth == 0 && raw_hashes == 0 && !in_triple_quote && ch == '#' {
            let mut h = 0usize;
            while chars.get(j + h) == Some(&'#') { h += 1; }
            if chars.get(j + h) == Some(&'"') {
                raw_hashes = h;
                j += h + 1;
                prev_unescaped_ws = false;
                continue;
            }
        } else if ch == '"' && class_depth == 0 && raw_hashes == 0 && !in_triple_quote {
            if chars.get(j + 1) == Some(&'"') && chars.get(j + 2) == Some(&'"') {
                in_triple_quote = true;
                quote_count += 3;
                j += 3;
                prev_unescaped_ws = false;
                continue;
            }
            quote_count += 1;
        } else if ch == '[' {
            class_depth += 1;
        } else if ch == ']' {
            if class_depth == 0 {
                return None;
            }
            class_depth -= 1;
        } else if ch == '(' && class_depth == 0 {
            paren_depth += 1;
        } else if ch == ')' && class_depth == 0 {
            if paren_depth == 0 {
                return None;
            }
            paren_depth -= 1;
        } else if ch == '/' && class_depth == 0 {
            if chars.get(j + 1).is_some_and(|&c| is_ident_cont(c) || c == '(') {
                return None;
            }
            if prev_unescaped_ws && chars.get(j + 1).is_some_and(|&c| c == '/' || c == '*') {
                return None;
            }
            if chars.get(j + 1).is_some_and(|&c| c == '$' || c == '`')
                || (chars.get(j + 1) == Some(&'.') && is_division_dot_member(chars, j + 2))
                || (!prev_unescaped_ws && chars.get(j + 1) == Some(&'*') && quote_count % 2 == 0)
            {
                return None;
            }
            if prev_unescaped_ws && chars.get(j + 1).is_some_and(|c| c.is_whitespace()) {
                prev_unescaped_ws = false;
                j += 1;
                continue;
            }
            if quote_count % 2 == 1
                && chars[j + 1..].iter().take_while(|&&c| c != '\n' && c != '\r').any(|&c| c == '"')
            {
                return None;
            }
            if raw_hashes > 0
                && chars[j + 1..]
                    .iter()
                    .take_while(|&&c| c != '\n' && c != '\r')
                    .enumerate()
                    .any(|(o, &c)| c == '"' && (0..raw_hashes).all(|k| chars.get(j + 2 + o + k) == Some(&'#')))
            {
                return None;
            }
            if in_triple_quote
                && chars[j + 1..]
                    .windows(3)
                    .take_while(|w| w[0] != '\n' && w[0] != '\r')
                    .any(|w| w == ['"', '"', '"'])
            {
                return None;
            }
            return Some(j + 1);
        }
        prev_unescaped_ws = ch.is_whitespace();
        j += 1;
    }
    None
}

pub fn step_depth(kind: &TokenKind, p: &mut usize, b: &mut usize, c: &mut usize) {
    match kind {
        TokenKind::LParen => *p += 1,
        TokenKind::RParen => *p = p.saturating_sub(1),
        TokenKind::LBracket => *b += 1,
        TokenKind::RBracket => *b = b.saturating_sub(1),
        TokenKind::LBrace => *c += 1,
        TokenKind::RBrace => *c = c.saturating_sub(1),
        _ => {}
    }
}

pub fn lex_swift(source: &str) -> Vec<Token> {
    let chars: Vec<char> = source.chars().collect();
    let (n, mut i, mut line, mut tokens, mut stack) =
        (chars.len(), 0usize, 1usize, Vec::new(), vec![LexMode::Code]);
    while i < n {
        let in_interp = matches!(stack.last(), Some(LexMode::InterpCode { .. }));
        match stack.last_mut().unwrap() {
            LexMode::String { multiline, hashes, has_interp, buf, start_line } => {
                let (q_len, h) = (if *multiline { 3 } else { 1 }, *hashes);
                if !*multiline && (chars[i] == '\n' || chars[i] == '\r') {
                    let sl = *start_line;
                    stack.pop();
                    if matches!(stack.last(), Some(LexMode::Code)) { tokens.push(Token { kind: TokenKind::InterpolatedString, line: sl }); }
                    continue;
                }
                if chars[i] == '\\' && (0..h).all(|k| chars.get(i + 1 + k) == Some(&'#')) {
                    let mut after = i + 1 + h;
                    if chars.get(after) == Some(&'(') {
                        *has_interp = true;
                        i = after + 1;
                        stack.push(LexMode::InterpCode { paren_depth: 1 });
                        continue;
                    }
                    if let Some(&esc) = chars.get(after) {
                        if !*multiline && (esc == '\n' || esc == '\r') {
                            let sl = *start_line;
                            stack.pop();
                            if matches!(stack.last(), Some(LexMode::Code)) { tokens.push(Token { kind: TokenKind::InterpolatedString, line: sl }); }
                            i = after;
                            continue;
                        }
                        match esc {
                            'n' => buf.push('\n'), 'r' => buf.push('\r'), 't' => buf.push('\t'), '0' => buf.push('\0'),
                            '\n' => line += 1,
                            '\r' => { if chars.get(after + 1) == Some(&'\n') { after += 1; } line += 1; }
                            other => buf.push(other),
                        }
                        i = after + 1;
                        continue;
                    }
                }
                if (0..q_len).all(|k| chars.get(i + k) == Some(&'"')) && (0..h).all(|k| chars.get(i + q_len + k) == Some(&'#')) {
                    let kind = if *has_interp { TokenKind::InterpolatedString } else { TokenKind::StringLiteral(std::mem::take(buf)) };
                    let sl = *start_line;
                    i += q_len + h;
                    stack.pop();
                    if matches!(stack.last(), Some(LexMode::Code)) { tokens.push(Token { kind, line: sl }); }
                    continue;
                }
                let ch = chars[i];
                if ch == '\n' || (*multiline && ch == '\r') { line += 1; }
                buf.push(ch);
                i += 1;
            }
            LexMode::Code | LexMode::InterpCode { .. } => {
                let ch = chars[i];
                if ch == '\n' || ch == '\r' {
                    if in_interp {
                        let enclosed_single = stack.iter().rev().any(|m| {
                            matches!(m, LexMode::String { multiline: false, .. })
                        });
                        if enclosed_single {
                            while matches!(stack.last(), Some(LexMode::InterpCode { .. } | LexMode::String { multiline: false, .. })) {
                                if let Some(LexMode::String { start_line, .. }) = stack.pop() {
                                    if matches!(stack.last(), Some(LexMode::Code)) {
                                        tokens.push(Token { kind: TokenKind::InterpolatedString, line: start_line });
                                    }
                                }
                            }
                            continue;
                        }
                    }
                    if ch == '\r' && chars.get(i + 1) == Some(&'\n') {
                        i += 1;
                    }
                    line += 1;
                    if !in_interp {
                        tokens.push(Token { kind: TokenKind::Newline, line: line - 1 });
                    }
                    i += 1;
                } else if ch.is_whitespace() {
                    i += 1;
                } else if ch == '/' && chars.get(i + 1) == Some(&'/') {
                    i += 2;
                    while i < n && chars[i] != '\n' && chars[i] != '\r' {
                        i += 1;
                    }
                } else if ch == '/' && chars.get(i + 1) == Some(&'*') {
                    i += 2;
                    let (mut depth, mut saw_nl) = (1usize, false);
                    while i < n && depth > 0 {
                        if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                            depth += 1;
                            i += 2;
                        } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                            depth -= 1;
                            i += 2;
                        } else {
                            if chars[i] == '\n' {
                                line += 1;
                                saw_nl = true;
                            }
                            i += 1;
                        }
                    }
                    if saw_nl && !in_interp {
                        tokens.push(Token { kind: TokenKind::Newline, line });
                    }
                } else if ch == '/' {
                    if let Some(end) = bare_regex_end(&chars, i) {
                        if !in_interp {
                            tokens.push(Token { kind: TokenKind::Other, line });
                        }
                        i = end;
                    } else {
                        if !in_interp {
                            tokens.push(Token { kind: TokenKind::Other, line });
                        }
                        i += 1;
                    }
                } else if ch == '#' {
                    let mut h = 0usize;
                    while chars.get(i + h) == Some(&'#') {
                        h += 1;
                    }
                    let after = i + h;
                    if chars.get(after) == Some(&'"') {
                        let multiline = (0..3).all(|k| chars.get(after + k) == Some(&'"'));
                        i = after + if multiline { 3 } else { 1 };
                        stack.push(LexMode::String {
                            multiline,
                            hashes: h,
                            has_interp: false,
                            buf: String::new(),
                            start_line: line,
                        });
                    } else if chars.get(after) == Some(&'/') {
                        let mut ws = after + 1;
                        while matches!(chars.get(ws), Some(' ' | '\t')) { ws += 1; }
                        let (start_line, is_multiline_ext) = (line, matches!(chars.get(ws), Some('\n' | '\r')));
                        i = after + 1;
                        let (mut class_depth, mut closed) = (0usize, false);
                        while i < n {
                            if chars[i] == '\\' && chars.get(i + 1).is_some_and(|&c| c != '\n' && c != '\r') {
                                i += 2;
                                continue;
                            }
                            if chars[i] == '\n' {
                                line += 1;
                            } else if chars[i] == '[' {
                                class_depth += 1;
                            } else if chars[i] == ']' {
                                class_depth = class_depth.saturating_sub(1);
                            } else if is_multiline_ext && class_depth == 0 && chars[i] == '#' {
                                while i < n && chars[i] != '\n' && chars[i] != '\r' { i += 1; }
                                continue;
                            } else if class_depth == 0 && chars[i] == '/' && (0..h).all(|k| chars.get(i + 1 + k) == Some(&'#')) {
                                i += 1 + h;
                                closed = true;
                                break;
                            }
                            i += 1;
                        }
                        if !closed && !in_interp {
                            tokens.push(Token { kind: TokenKind::LexError("unterminated extended regex literal"), line: start_line });
                        }
                    } else if h == 1 && chars.get(after).is_some_and(|&c| is_ident_start(c)) {
                        let mut end = after + 1;
                        while end < n && is_ident_cont(chars[end]) {
                            end += 1;
                        }
                        if !in_interp {
                            tokens.push(Token {
                                kind: TokenKind::HashIdent(chars[i..end].iter().collect()),
                                line,
                            });
                        }
                        i = end;
                    } else {
                        if !in_interp {
                            tokens.push(Token { kind: TokenKind::Other, line });
                        }
                        i += 1;
                    }
                } else if ch == '"' {
                    let multiline = (0..3).all(|k| chars.get(i + k) == Some(&'"'));
                    i += if multiline { 3 } else { 1 };
                    stack.push(LexMode::String {
                        multiline,
                        hashes: 0,
                        has_interp: false,
                        buf: String::new(),
                        start_line: line,
                    });
                } else if ch == '`' {
                    let mut end = i + 1;
                    while end < n && !matches!(chars[end], '`' | '\n' | '\r') {
                        end += 1;
                    }
                    if end > i + 1 && chars.get(end) == Some(&'`') {
                        if !in_interp { tokens.push(Token { kind: TokenKind::Ident { text: chars[i + 1..end].iter().collect(), backticked: true }, line }); }
                        i = end + 1;
                    } else {
                        if !in_interp { tokens.push(Token { kind: TokenKind::Other, line }); }
                        i += 1;
                    }
                } else if is_ident_start(ch) {
                    let mut end = i + 1;
                    while end < n && is_ident_cont(chars[end]) { end += 1; }
                    if !in_interp { tokens.push(Token { kind: TokenKind::Ident { text: chars[i..end].iter().collect(), backticked: false }, line }); }
                    i = end;
                } else if in_interp {
                    if let Some(LexMode::InterpCode { paren_depth }) = stack.last_mut() {
                        if ch == '(' { *paren_depth += 1; } else if ch == ')' { *paren_depth -= 1; if *paren_depth == 0 { stack.pop(); } }
                    }
                    i += 1;
                } else {
                    let kind = match ch {
                        '(' => TokenKind::LParen, ')' => TokenKind::RParen, '[' => TokenKind::LBracket, ']' => TokenKind::RBracket,
                        '{' => TokenKind::LBrace, '}' => TokenKind::RBrace, ',' => TokenKind::Comma, ':' => TokenKind::Colon,
                        ';' => TokenKind::Semi, '.' => TokenKind::Dot, '=' => TokenKind::Eq, '@' => TokenKind::At,
                        '+' if chars.get(i + 1) == Some(&'=') => { i += 1; TokenKind::PlusEq }
                        '+' => TokenKind::Plus,
                        '\0' => TokenKind::LexError("binary NUL byte in Swift source"),
                        _ => TokenKind::Other,
                    };
                    tokens.push(Token { kind, line });
                    i += 1;
                }
            }
        }
    }
    if let Some(LexMode::String { start_line, .. }) =
        stack.into_iter().find(|m| matches!(m, LexMode::String { .. }))
    {
        tokens.push(Token { kind: TokenKind::InterpolatedString, line: start_line });
    }
    tokens
}

pub fn swift_lex_errors(text: &str) -> Vec<(usize, &'static str)> {
    lex_swift(text).into_iter().filter_map(|t| match t.kind {
        TokenKind::LexError(msg) => Some((t.line, msg)),
        _ => None,
    }).collect()
}

pub fn is_kw(tok: &Token, words: &[&str]) -> bool {
    matches!(&tok.kind, TokenKind::Ident { text, backticked: false } if words.contains(&text.as_str()))
}

pub fn find_matching(tokens: &[Token], open_idx: usize, open: &TokenKind, close: &TokenKind) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        if &tok.kind == open { depth += 1; } else if &tok.kind == close {
            depth -= 1;
            if depth == 0 { return Some(idx); }
        }
    }
    None
}

pub fn split_top_level<'a>(tokens: &'a [Token], sep: &TokenKind) -> Vec<&'a [Token]> {
    let (mut parts, mut p, mut b, mut c, mut start) = (Vec::new(), 0usize, 0usize, 0usize, 0usize);
    for (idx, tok) in tokens.iter().enumerate() {
        if p == 0 && b == 0 && c == 0 && &tok.kind == sep {
            parts.push(&tokens[start..idx]);
            start = idx + 1;
            continue;
        }
        step_depth(&tok.kind, &mut p, &mut b, &mut c);
    }
    parts.push(&tokens[start..]);
    parts
}

pub fn parse_labeled_args(tokens: &[Token]) -> Vec<(Option<&str>, &[Token])> {
    split_top_level(tokens, &TokenKind::Comma).into_iter().filter(|p| !p.is_empty()).map(|part| {
        if part.len() >= 2 && part[1].kind == TokenKind::Colon {
            if let TokenKind::Ident { text, .. } = &part[0].kind { return (Some(text.as_str()), &part[2..]); }
        }
        (None, part)
    }).collect()
}

pub fn single_string(tokens: &[Token]) -> Option<&str> {
    match tokens { [Token { kind: TokenKind::StringLiteral(s), .. }] => Some(s.as_str()), _ => None }
}

/// Extract unresolved `(line, raw_module_path)` pairs from `.swift` source text.
pub fn parse_swift_raw_imports(text: &str) -> Vec<(usize, String)> {
    let tokens = lex_swift(text);
    let (mut out, mut i, n) = (Vec::new(), 0usize, tokens.len());
    while i < n {
        while i < n
            && matches!(
                tokens[i].kind,
                TokenKind::Newline | TokenKind::Semi | TokenKind::LBrace | TokenKind::RBrace
            )
        {
            i += 1;
        }
        if i >= n {
            break;
        }
        if matches!(tokens[i].kind, TokenKind::HashIdent(_)) {
            while i < n && !matches!(tokens[i].kind, TokenKind::Newline | TokenKind::Semi) {
                i += 1;
            }
            continue;
        }
        let mut broken = false;
        loop {
            if i < n && tokens[i].kind == TokenKind::At {
                i += 1;
                if i < n && matches!(tokens[i].kind, TokenKind::Ident { .. }) {
                    i += 1;
                    while i + 1 < n && tokens[i].kind == TokenKind::Dot && matches!(tokens[i + 1].kind, TokenKind::Ident { .. }) {
                        i += 2;
                    }
                    if i < n && tokens[i].kind == TokenKind::LParen {
                        if let Some(close) = find_matching(&tokens, i, &TokenKind::LParen, &TokenKind::RParen) { i = close + 1; } else { i = n; }
                    }
                    while i < n && tokens[i].kind == TokenKind::Newline { i += 1; }
                    continue;
                }
                broken = true;
                break;
            }
            if i < n && is_kw(&tokens[i], &["public", "package", "internal", "fileprivate", "private"]) {
                i += 1;
                while i < n && tokens[i].kind == TokenKind::Newline { i += 1; }
                continue;
            }
            break;
        }
        if !broken && i < n && is_kw(&tokens[i], &["import"]) {
            let import_line = tokens[i].line;
            i += 1;
            while i < n && tokens[i].kind == TokenKind::Newline { i += 1; }
            if i < n && is_kw(&tokens[i], &["typealias", "struct", "class", "enum", "protocol", "actor", "func", "var", "let"]) {
                let mut k = i + 1;
                while k < n && tokens[k].kind == TokenKind::Newline { k += 1; }
                if k < n && matches!(tokens[k].kind, TokenKind::Ident { .. }) { i = k; }
            }
            if let Some(TokenKind::Ident { text: first, .. }) = tokens.get(i).map(|t| &t.kind) {
                let mut path = first.clone();
                i += 1;
                while i + 1 < n && tokens[i].kind == TokenKind::Dot {
                    if let TokenKind::Ident { text: seg, .. } = &tokens[i + 1].kind {
                        path.push('.');
                        path.push_str(seg);
                        i += 2;
                    } else {
                        break;
                    }
                }
                out.push((import_line, path));
            }
        }
        let (mut p, mut b, mut c) = (0usize, 0usize, 0usize);
        while i < n {
            if tokens[i].kind == TokenKind::Newline
                || (c == 0 && tokens[i].kind == TokenKind::Semi)
                || (p == 0
                    && b == 0
                    && c == 0
                    && matches!(tokens[i].kind, TokenKind::LBrace | TokenKind::RBrace))
            {
                i += 1;
                break;
            }
            step_depth(&tokens[i].kind, &mut p, &mut b, &mut c);
            i += 1;
        }
    }
    out
}
