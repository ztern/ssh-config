mod condition;
pub(crate) use condition::{Condition, Criterion};
mod keyword;
pub(crate) use keyword::Keyword;
mod value;
pub(crate) use value::{
    Endpoint, Parsed, is_flag, is_yes, parse_endpoint, parse_jump_host, validate_args,
    validate_user,
};

use crate::{
    Error, ErrorKind, Location, Result,
    document::{Directive, KeywordStatus},
};
use value::parse_args;

pub(crate) fn parse_line(body: &str, location: Location) -> Result<Directive> {
    let (name, tail) = split_line(body).map_err(|e| e.at(&location))?;
    let mut keyword = name.to_ascii_lowercase();
    let kind = keyword.parse().unwrap_or(Keyword::Unknown);
    if kind != Keyword::Unknown && keyword != kind.as_str() {
        kind.as_str().clone_into(&mut keyword);
    }
    if tail.is_empty() {
        return Err(Error::new(
            ErrorKind::MissingArgument,
            format!("missing argument for {keyword}"),
        )
        .at(&location));
    }
    let mut args = split_args(tail).map_err(|e| e.at(&location))?;
    let status = kind.status();
    let parsed = if status == KeywordStatus::Active {
        parse_value(kind, tail, &mut args).map_err(|e| e.at(&location))?
    } else {
        Parsed::Other
    };
    Ok(Directive {
        keyword,
        kind,
        status,
        args,
        location,
        parsed,
    })
}

fn split_line(body: &str) -> Result<(&str, &str)> {
    if body.contains('\0') {
        return Err(Error::new(ErrorKind::Syntax, "unexpected NUL byte"));
    }
    let body = body.trim_end_matches([' ', '\t', '\r', '\x0c']);
    let (name, tail) = if let Some(rest) = body.strip_prefix('"') {
        rest.split_once('"')
            .ok_or_else(|| Error::new(ErrorKind::Syntax, "unterminated keyword quote"))?
    } else {
        body.split_at(body.find([' ', '\t', '\r', '=']).unwrap_or(body.len()))
    };
    if name.is_empty() || name.contains('"') {
        return Err(Error::new(ErrorKind::Syntax, "invalid keyword"));
    }
    let tail = tail.trim_start_matches([' ', '\t', '\r']);
    let tail = tail
        .strip_prefix('=')
        .unwrap_or(tail)
        .trim_start_matches([' ', '\t', '\r']);
    Ok((name, tail))
}

fn parse_value(keyword: Keyword, tail: &str, args: &mut Vec<String>) -> Result<Parsed> {
    let command = match keyword {
        Keyword::ProxyCommand
        | Keyword::LocalCommand
        | Keyword::RemoteCommand
        | Keyword::KnownHostsCommand
        | Keyword::ProxyJump => tail.trim_start_matches([' ', '\t', '\r', '=']),
        Keyword::VersionAddendum => {
            if tail.contains('\r') {
                return Err(Error::new(
                    ErrorKind::InvalidValue,
                    "invalid VersionAddendum",
                ));
            }
            tail
        }
        _ => {
            if keyword == Keyword::RemoteForward && args.len() == 2 && args[1].is_empty() {
                args.pop();
            }
            return parse_args(keyword, args);
        }
    };
    args.clear();
    args.push(command.to_owned());
    Ok(Parsed::Other)
}

fn split_args(tail: &str) -> Result<Vec<String>> {
    let mut chars = tail.chars().peekable();
    let mut args = Vec::new();
    while let Some(&first) = chars.peek() {
        if first == '#' {
            break;
        }
        if matches!(first, ' ' | '\t') {
            chars.next();
            continue;
        }
        let mut arg = String::new();
        let mut quote = None;
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next_if(|&next| {
                    matches!(next, '\'' | '"' | '\\') || (quote.is_none() && next == ' ')
                }) {
                    Some(escaped) => arg.push(escaped),
                    None => arg.push(c),
                },
                ' ' | '\t' if quote.is_none() => break,
                '\'' | '"' if quote.is_none() => quote = Some(c),
                _ if quote == Some(c) => quote = None,
                _ => arg.push(c),
            }
        }
        if quote.is_some() {
            return Err(Error::new(ErrorKind::Syntax, "unterminated quote"));
        }
        args.push(arg);
    }
    Ok(args)
}
