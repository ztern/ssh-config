pub(crate) fn wildcard(pattern: &str, value: &str) -> bool {
    matches_wildcard(pattern, value, false)
}

fn matches_wildcard(pattern: &str, value: &str, ignore_case: bool) -> bool {
    let pattern = pattern.as_bytes();
    let value = value.as_bytes();
    let (mut p, mut v) = (0, 0);
    let mut star = None;
    while v < value.len() {
        match pattern.get(p) {
            Some(b'*') => {
                p += 1;
                star = Some((p, v));
            }
            Some(&byte)
                if byte == b'?'
                    || byte == value[v]
                    || (ignore_case && byte.eq_ignore_ascii_case(&value[v])) =>
            {
                p += 1;
                v += 1;
            }
            _ => {
                let Some((resume, start)) = star else {
                    return false;
                };
                p = resume;
                v = start + 1;
                star = Some((resume, v));
            }
        }
    }
    pattern[p..].iter().all(|&byte| byte == b'*')
}

pub(crate) fn patterns<'a>(
    patterns: impl IntoIterator<Item = &'a str>,
    value: &str,
    ignore_case: bool,
) -> bool {
    let mut matched = false;
    for pattern in patterns {
        if let Some(exclusion) = pattern.strip_prefix('!') {
            if matches_wildcard(exclusion, value, ignore_case) {
                return false;
            }
        } else if !matched {
            matched = matches_wildcard(pattern, value, ignore_case);
        }
    }
    matched
}

pub(crate) fn list(pattern: &str, value: &str) -> bool {
    patterns(pattern.split_terminator(','), value, false)
}

pub(crate) fn list_ignore_ascii_case(pattern: &str, value: &str) -> bool {
    patterns(pattern.split_terminator(','), value, true)
}
