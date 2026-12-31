use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Num(u64),
    Alpha(String),
}

fn pre_rank(s: &str) -> Option<u8> {
    match s.to_ascii_lowercase().as_str() {
        "snapshot" | "dev" | "git" => Some(0),
        "alpha" | "a" => Some(1),
        "beta" | "b" => Some(2),
        "pre" | "pre1" | "pre2" | "pre3" | "pre4" | "pre5" | "pre6" | "pre7" | "pre8" | "pre9" => Some(3),
        "rc" => Some(4),
        "release" | "final" | "ga" => Some(5),
        _ => None,
    }
}

fn tokenize(input: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut cur_num = String::new();
    let mut cur_alpha = String::new();
    let flush_num = |cur_num: &mut String, out: &mut Vec<Token>| {
        if !cur_num.is_empty() {
            if let Ok(n) = cur_num.parse::<u64>() {
                out.push(Token::Num(n));
            } else {
                out.push(Token::Alpha(std::mem::take(cur_num)));
            }
            cur_num.clear();
        }
    };
    let flush_alpha = |cur_alpha: &mut String, out: &mut Vec<Token>| {
        if !cur_alpha.is_empty() {
            out.push(Token::Alpha(std::mem::take(cur_alpha)));
            cur_alpha.clear();
        }
    };
    for c in input.chars() {
        if c.is_ascii_digit() {
            flush_alpha(&mut cur_alpha, &mut out);
            cur_num.push(c);
        } else if c.is_ascii_alphabetic() {
            flush_num(&mut cur_num, &mut out);
            cur_alpha.push(c);
        } else {
            flush_num(&mut cur_num, &mut out);
            flush_alpha(&mut cur_alpha, &mut out);
        }
    }
    flush_num(&mut cur_num, &mut out);
    flush_alpha(&mut cur_alpha, &mut out);
    out
}

fn compare_alpha(a: &str, b: &str) -> Ordering {
    match (pre_rank(a), pre_rank(b)) {
        (Some(ra), Some(rb)) => ra.cmp(&rb).then_with(|| a.cmp(b)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()),
    }
}

/// Compare two version strings using numeric segments and pre-release ranking.
/// SemVer build metadata (`+...`) is ignored for precedence (so
/// `1.10.7+mc1.21.11` equals `1.10.7` and satisfies `>=1.5.0-beta` for
/// `1.5.0-beta+fabric-1.21.11`, matching Fabric Loader's SemanticVersion).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let a = a.split('+').next().unwrap_or(a);
    let b = b.split('+').next().unwrap_or(b);
    let ta = tokenize(a);
    let tb = tokenize(b);
    let common = ta.len().min(tb.len());
    for i in 0..common {
        let ord = match (&ta[i], &tb[i]) {
            (Token::Num(x), Token::Num(y)) => x.cmp(y),
            (Token::Num(_), Token::Alpha(_)) => Ordering::Greater,
            (Token::Alpha(_), Token::Num(_)) => Ordering::Less,
            (Token::Alpha(x), Token::Alpha(y)) => compare_alpha(x, y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    if ta.len() == tb.len() {
        return Ordering::Equal;
    }
    // Longer version wins if it continues with a numeric segment, loses if it
    // adds a pre-release qualifier (e.g. 1.0.0 vs 1.0.0-rc1).
    let longer = if ta.len() > tb.len() { &ta[common] } else { &tb[common] };
    let longer_is_greater = matches!(longer, Token::Num(_));
    if ta.len() > tb.len() {
        if longer_is_greater { Ordering::Greater } else { Ordering::Less }
    } else if longer_is_greater {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

fn next_bump(base: &str, index: usize, increment: bool) -> Vec<u64> {
    // Parse leading numeric dot-separated components.
    let mut nums: Vec<u64> = Vec::new();
    for part in base.split(['.', '-', '+']) {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        nums.push(digits.parse().unwrap_or(0));
    }
    if nums.is_empty() {
        nums.push(0);
    }
    while nums.len() <= index {
        nums.push(0);
    }
    if increment {
        nums[index] += 1;
        for v in nums.iter_mut().skip(index + 1) {
            *v = 0;
        }
    }
    nums
}

fn cmp_numeric_prefix(version: &str, nums: &[u64]) -> Ordering {
    let vt = tokenize(version);
    for (i, want) in nums.iter().enumerate() {
        match vt.get(i) {
            Some(Token::Num(n)) => {
                if n != want {
                    return n.cmp(want);
                }
            }
            Some(Token::Alpha(_)) => return Ordering::Less,
            None => return Ordering::Less,
        }
    }
    // All requested numeric components equal: if version has pre-release
    // qualifiers after them, it is less than the release.
    match vt.get(nums.len()) {
        Some(Token::Alpha(a)) => {
            if pre_rank(a).map(|r| r < 5).unwrap_or(false) {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        }
        _ => Ordering::Equal,
    }
}

fn matches_wildcard(version: &str, pattern: &str) -> bool {
    let pat_parts: Vec<&str> = pattern.split('.').collect();
    let ver_parts: Vec<&str> = version.split(['.', '-', '+']).collect();
    let mut vi = 0;
    let mut numeric_wildcard = false;
    for (pi, p) in pat_parts.iter().enumerate() {
        let p_lower = p.to_ascii_lowercase();
        if p_lower == "x" || p_lower == "*" {
            numeric_wildcard = true;
            continue;
        }
        // Pattern segment may contain trailing wildcard like "1.x".
        if p.contains('x') || p.contains('X') || p.contains('*') {
            numeric_wildcard = true;
            break;
        }
        let Some(v) = ver_parts.get(vi) else {
            return false;
        };
        let p_digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
        let v_digits: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !p_digits.is_empty() && !v_digits.is_empty() {
            if p_digits.parse::<u64>().ok() != v_digits.parse::<u64>().ok() {
                return false;
            }
        } else if !p.eq_ignore_ascii_case(v) {
            return false;
        }
        vi += 1;
        let _ = pi;
    }
    if numeric_wildcard {
        // Every concrete pattern segment matched and version has enough segments.
        return vi < ver_parts.len() || ver_parts.len() == vi;
    }
    // No wildcard: exact segment count must match (allow trailing -suffix on pattern).
    vi == ver_parts.len()
}

fn matches_single(version: &str, token: &str) -> bool {
    let token = token.trim();
    if token.is_empty() || token == "*" || token.eq_ignore_ascii_case("x") {
        return true;
    }
    let operators = [">=", "<=", ">", "<", "=", "~", "^"];
    let mut op = "";
    let mut rest = token;
    for candidate in operators {
        if let Some(r) = token.strip_prefix(candidate) {
            op = candidate;
            rest = r.trim();
            break;
        }
    }
    if rest.is_empty() {
        return false;
    }
    let lower = rest.to_ascii_lowercase();
    let has_wildcard = lower.contains('x') && rest.split('.').any(|s| s.eq_ignore_ascii_case("x"))
        || rest.contains('*');
    if op.is_empty() {
        if rest.ends_with('-') {
            // Prefix constraint: "1.20-" matches 1.20, 1.20.1, 1.20.1-rc1 ...
            let prefix = rest.trim_end_matches('-');
            let vt = tokenize(version);
            let pt = tokenize(prefix);
            for i in 0..pt.len() {
                match (pt.get(i), vt.get(i)) {
                    (Some(Token::Num(a)), Some(Token::Num(b))) if a == b => {}
                    (Some(Token::Alpha(a)), Some(Token::Alpha(b))) if a.eq_ignore_ascii_case(b) => {}
                    _ => return false,
                }
            }
            return true;
        }
        if has_wildcard {
            return matches_wildcard(version, rest);
        }
        return compare_versions(version, rest) == Ordering::Equal;
    }
    let ord = compare_versions(version, rest);
    match op {
        ">=" => ord != Ordering::Less,
        "<=" => ord != Ordering::Greater,
        ">" => ord == Ordering::Greater,
        "<" => ord == Ordering::Less,
        "=" => ord == Ordering::Equal,
        "~" => {
            // Fabric Loader SAME_TO_NEXT_MINOR: >= rest and same major + minor
            // (missing components count as 0): ~1.21.9 -> >=1.21.9 <1.22; ~1 -> 1.0.x.
            let upper_nums = next_bump(rest, 1, true);
            let upper = upper_nums.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".");
            ord != Ordering::Less && compare_versions(version, &upper) == Ordering::Less
        }
        "^" => {
            // Fabric Loader SAME_TO_NEXT_MAJOR: >= rest and same major component.
            // Unlike npm's caret, the 0.x minor is NOT pinned: ^0.18.1 accepts
            // 0.19.5 (real mods in Vanilla Finest rely on this).
            let upper_nums = next_bump(rest, 0, true);
            let upper = upper_nums.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".");
            ord != Ordering::Less && compare_versions(version, &upper) == Ordering::Less
        }
        _ => false,
    }
}

/// Evaluate a Fabric-style version predicate (space = AND, `||` = OR).
pub fn matches_predicate(version: &str, predicate: &str) -> bool {
    let predicate = predicate.trim();
    if predicate.is_empty() || predicate == "*" {
        return true;
    }
    for alternative in predicate.split("||") {
        let alt = alternative.trim();
        if alt.is_empty() {
            return true;
        }
        // Normalise tokens like "> = 1.0"? Fabric uses ">= 1.0" rarely; join
        // standalone operators with the following token.
        let raw_tokens: Vec<&str> = alt.split_whitespace().collect();
        let mut tokens: Vec<String> = Vec::new();
        let mut i = 0;
        while i < raw_tokens.len() {
            let t = raw_tokens[i];
            if matches!(t, ">=" | "<=" | ">" | "<" | "=" | "~" | "^") && i + 1 < raw_tokens.len() {
                tokens.push(format!("{}{}", t, raw_tokens[i + 1]));
                i += 2;
            } else {
                tokens.push(t.to_string());
                i += 1;
            }
        }
        if tokens.iter().all(|t| matches_single(version, t)) {
            return true;
        }
    }
    false
}
