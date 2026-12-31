use super::{Condition, Keyword, condition::parse_conditions};
use crate::{
    Error, ErrorKind, Result, algorithms,
    options::{Confirmation, JumpHost, StrictHostKeyChecking, TcpKeepAlive},
};
use std::{sync::OnceLock, time::Duration};

#[derive(Clone, Debug)]
pub(crate) enum Parsed {
    Match(Box<[Condition]>),
    Algorithms(OnceLock<Option<algorithms::AlgorithmList>>),
    Port(u16),
    VerifyHostKeyDns(Confirmation),
    UpdateHostKeys(Confirmation),
    StrictHostKeyChecking(StrictHostKeyChecking),
    TcpKeepAlive(TcpKeepAlive),
    ConnectTimeout(Option<Duration>),
    ServerAliveInterval(Option<Duration>),
    Invalid,
    Other,
}

pub(super) fn parse_args(keyword: Keyword, args: &[String]) -> Result<Parsed> {
    let (min, max) = keyword.arity();
    if args.len() < min || (keyword != Keyword::Match && args.iter().any(String::is_empty)) {
        return Err(Error::new(
            ErrorKind::MissingArgument,
            format!("missing argument for {}", keyword.as_str()),
        ));
    }
    if args.len() > max {
        return Err(Error::new(
            ErrorKind::Syntax,
            format!("extra arguments for {}", keyword.as_str()),
        ));
    }
    let Some(value) = args.first() else {
        return Ok(Parsed::Other);
    };
    Ok(match keyword {
        Keyword::Match => Parsed::Match(parse_conditions(args)?),
        Keyword::Port => Parsed::Port(port(value).ok_or_else(|| {
            Error::new(ErrorKind::InvalidPort, format!("invalid port {value:?}"))
        })?),
        Keyword::VerifyHostKeyDns => value
            .parse()
            .map_or(Parsed::Invalid, Parsed::VerifyHostKeyDns),
        Keyword::UpdateHostKeys => value
            .parse()
            .map_or(Parsed::Invalid, Parsed::UpdateHostKeys),
        Keyword::StrictHostKeyChecking => value
            .parse()
            .map_or(Parsed::Invalid, Parsed::StrictHostKeyChecking),
        Keyword::TcpKeepAlive => value.parse().map_or(Parsed::Invalid, Parsed::TcpKeepAlive),
        Keyword::ConnectTimeout | Keyword::ServerAliveInterval => {
            let timeout = if value == "none" {
                None
            } else if let Some(value) = duration(value) {
                Some(value)
            } else {
                return Ok(Parsed::Invalid);
            };
            if keyword == Keyword::ConnectTimeout {
                Parsed::ConnectTimeout(timeout)
            } else {
                Parsed::ServerAliveInterval(timeout)
            }
        }
        Keyword::Ciphers
        | Keyword::Macs
        | Keyword::KexAlgorithms
        | Keyword::HostKeyAlgorithms
        | Keyword::CaSignatureAlgorithms
        | Keyword::HostbasedAcceptedAlgorithms
        | Keyword::PubkeyAcceptedAlgorithms => Parsed::Algorithms(OnceLock::new()),
        _ => Parsed::Other,
    })
}

pub(crate) fn is_flag(value: &str) -> bool {
    is_yes(value) || value.eq_ignore_ascii_case("no") || value.eq_ignore_ascii_case("false")
}

pub(crate) fn is_yes(value: &str) -> bool {
    value.eq_ignore_ascii_case("yes") || value.eq_ignore_ascii_case("true")
}

fn port(value: &str) -> Option<u16> {
    match value {
        "ssh" => Some(22),
        "http" => Some(80),
        "https" => Some(443),
        _ => value.parse().ok().filter(|p| *p > 0),
    }
}

fn duration(mut text: &str) -> Option<Duration> {
    let mut total = 0.0;
    let mut seconds = false;
    if text.is_empty() {
        return None;
    }
    while !text.is_empty() {
        let end = text
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(text.len());
        let (number, rest) = text.split_at(end);
        let unit = match rest.as_bytes().first().map(u8::to_ascii_lowercase) {
            None | Some(b's') if !seconds => {
                seconds = true;
                1.0
            }
            Some(b'm') => 60.0,
            Some(b'h') => 3600.0,
            Some(b'd') => 86400.0,
            Some(b'w') => 604800.0,
            _ => return None,
        };
        if number.ends_with('.') || (unit > 1.0 && number.contains('.')) {
            return None;
        }
        total += number.parse::<f64>().ok()? * unit;
        text = rest.get(1..).unwrap_or_default();
    }
    (total <= f64::from(i32::MAX)).then(|| Duration::from_secs(total as u64))
}

#[derive(strum::EnumString)]
#[strum(ascii_case_insensitive)]
enum AddressFamilyValue {
    Any,
    Inet,
    Inet6,
}

pub(crate) fn validate_args(key: Keyword, args: &[String]) -> Result<()> {
    use Keyword::*;

    let first = args[0].as_str();
    let one_of = |values: &[&str]| values.iter().any(|value| first.eq_ignore_ascii_case(value));
    let flag = is_flag(first);
    let single = args.len() == 1;
    let none = |s: &String| s.eq_ignore_ascii_case("none");
    let valid = match key {
        SendEnv => args.iter().all(|s| !s.contains('=')),
        SetEnv => args.iter().all(|s| s.contains('=')),
        LogVerbose => single || !args.iter().any(none),
        UserKnownHostsFile
        | GlobalKnownHostsFile
        | RevokedHostKeys
        | CanonicalDomains
        | CanonicalizePermittedCnames
        | ChannelTimeout
        | PermitRemoteOpen => args.iter().all(|s| {
            if none(s) {
                return single;
            }
            match key {
                UserKnownHostsFile | GlobalKnownHostsFile => args.len() <= 32,
                CanonicalDomains => {
                    !s.starts_with(['.', '-'])
                        && !s.contains("..")
                        && s.bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
                }
                CanonicalizePermittedCnames => {
                    s == "*"
                        || s.split_once(':')
                            .is_some_and(|(_, target)| !target.is_empty())
                }
                ChannelTimeout => s
                    .split_once('=')
                    .is_some_and(|(name, time)| !name.is_empty() && duration(time).is_some()),
                PermitRemoteOpen if s.eq_ignore_ascii_case("any") => single,
                PermitRemoteOpen => {
                    host_port(s).is_some_and(|(_, p)| p == "*" || port(p).is_some())
                }
                _ => true,
            }
        }),
        AddKeysToAgent => match args.get(1) {
            None => flag || one_of(&["confirm", "ask"]) || duration(first).is_some(),
            Some(time) => first.eq_ignore_ascii_case("confirm") && duration(time).is_some(),
        },
        IpQos => args.iter().all(|q| qos(q)),
        RekeyLimit => {
            (first == "default" || scaled(first))
                && args
                    .get(1)
                    .is_none_or(|s| s == "none" || duration(s).is_some())
        }
        RefuseConnection
        | HostName
        | HostKeyAlias
        | User
        | IdentityFile
        | CertificateFile
        | XAuthLocation
        | KbdInteractiveDevices
        | ProxyCommand
        | Tag
        | PreferredAuthentications
        | BindAddress
        | BindInterface
        | ControlPath
        | RemoteCommand
        | LocalCommand
        | IgnoreUnknown
        | SecurityKeyProvider
        | Pkcs11Provider
        | KnownHostsCommand => true,
        IdentityAgent | ForwardAgent => agent_path(first),
        VersionAddendum => true,
        ForwardX11Timeout => first == "none" || duration(first).is_some(),
        ServerAliveCountMax
        | ConnectionAttempts
        | CanonicalizeMaxDots
        | NumberOfPasswordPrompts
        | RequiredRsaSize => first.parse::<i32>().is_ok_and(|n| n >= 0),
        ForwardX11
        | ForwardX11Trusted
        | ExitOnForwardFailure
        | GatewayPorts
        | PasswordAuthentication
        | KbdInteractiveAuthentication
        | HostbasedAuthentication
        | IdentitiesOnly
        | BatchMode
        | CheckHostIp
        | ClearAllForwardings
        | EnableSshKeysign
        | NoHostAuthenticationForLocalhost
        | HashKnownHosts
        | PermitLocalCommand
        | VisualHostKey
        | StdinNull
        | ForkAfterAuthentication
        | ProxyUseFdpass
        | CanonicalizeFallbackLocal
        | StreamLocalBindUnlink
        | EnableEscapeCommandline
        | GssapiAuthentication
        | GssapiDelegateCredentials => flag,
        Compression => one_of(&["yes", "no"]),
        PubkeyAuthentication => flag || one_of(&["unbound", "host-bound"]),
        CanonicalizeHostname => flag || first.eq_ignore_ascii_case("always"),
        ControlMaster => flag || one_of(&["auto", "ask", "autoask"]),
        ControlPersist => flag || duration(first).is_some(),
        Tunnel => flag || one_of(&["ethernet", "point-to-point"]),
        TunnelDevice => {
            first.split(':').count() <= 2
                && first.split(':').all(|v| {
                    v.eq_ignore_ascii_case("any") || v.parse::<u32>().is_ok_and(|n| n < 0x7fffffff)
                })
        }
        RequestTty => flag || one_of(&["force", "auto"]),
        SessionType => one_of(&["none", "subsystem", "default"]),
        AddressFamily => first.parse::<AddressFamilyValue>().is_ok(),
        WarnWeakCrypto => flag || first.eq_ignore_ascii_case("no-pq-kex"),
        ObscureKeystrokeTiming => {
            matches!(first, "yes" | "true" | "no" | "false")
                || first
                    .strip_prefix("interval:")
                    .is_some_and(|n| n.parse::<u16>().is_ok_and(|v| (1..=1000).contains(&v)))
        }
        StreamLocalBindMask => u16::from_str_radix(first, 8).is_ok_and(|n| n <= 0o777),
        EscapeChar => {
            first.len() == 1 || first == "none" || matches!(first.as_bytes(), [b'^', b'@'..=127])
        }
        FingerprintHash => one_of(&["md5", "sha1", "sha256", "sha384", "sha512"]),
        LogLevel => one_of(&[
            "quiet", "fatal", "error", "info", "verbose", "debug", "debug1", "debug2", "debug3",
        ]),
        SyslogFacility => {
            one_of(&["daemon", "user", "auth", "authpriv"])
                || matches!(
                    first.as_bytes(),
                    [prefix @ .., b'0'..=b'7'] if prefix.eq_ignore_ascii_case(b"local")
                )
        }
        _ => {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!("unsupported option: {}", key.as_str()),
            ));
        }
    };
    if !valid {
        return Err(Error::new(
            ErrorKind::InvalidValue,
            format!("invalid {} argument: {}", key.as_str(), args.join(" ")),
        ));
    }
    Ok(())
}

pub(crate) fn validate_user(user: &str) -> Result<()> {
    if user.is_empty()
        || user.starts_with('-')
        || user.contains(" -")
        || user
            .chars()
            .any(|c| c.is_ascii_control() || "'`\";&<>|(){}$\\".contains(c))
    {
        return Err(Error::new(
            ErrorKind::InvalidValue,
            "invalid remote username",
        ));
    }
    Ok(())
}

fn agent_path(mut path: &str) -> bool {
    if let Some(name) = path.strip_prefix('$')
        && !name.starts_with('{')
    {
        return !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
    }
    while let Some((_, rest)) = path.split_once("${") {
        let Some((name, tail)) = rest.split_once('}') else {
            return false;
        };
        if name.is_empty() || name.contains("${") {
            return false;
        }
        path = tail;
    }
    true
}

fn host_port(s: &str) -> Option<(&str, &str)> {
    let (host, p) = s.rsplit_once(':')?;
    if host.is_empty()
        || (host.contains([':', '[', ']']) && !(host.starts_with('[') && host.ends_with(']')))
    {
        return None;
    }
    Some((host, p))
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(crate) enum Endpoint<T> {
    Socket(T),
    Tcp(Option<T>, u16),
}

impl Endpoint<&str> {
    pub(crate) fn into_owned(self) -> Endpoint<Box<str>> {
        match self {
            Self::Socket(path) => Endpoint::Socket(path.into()),
            Self::Tcp(host, port) => Endpoint::Tcp(host.map(Into::into), port),
        }
    }
}

pub(crate) fn parse_endpoint(value: &str) -> Option<Endpoint<&str>> {
    if value.contains('/') {
        let path = if let Some(rest) = value.strip_prefix('[') {
            rest.strip_suffix(']')?
        } else {
            let mut chars = value.chars();
            while let Some(c) = chars.next() {
                match c {
                    ':' => return None,
                    '\\' => {
                        chars.next()?;
                    }
                    _ => (),
                }
            }
            value
        };
        return Some(Endpoint::Socket(path));
    }
    let (host, number) = if let Some(number) = value.strip_prefix(':') {
        (Some(""), number)
    } else if value.contains(':') {
        let (host, number) = host_port(value)?;
        (
            Some(
                host.strip_prefix('[')
                    .and_then(|h| h.strip_suffix(']'))
                    .unwrap_or(host),
            ),
            number,
        )
    } else {
        (None, value)
    };
    let number = port(number).or_else(|| number.parse::<u16>().ok())?;
    Some(Endpoint::Tcp(host, number))
}

fn uri_user(user: &str) -> Option<String> {
    let mut bytes = user.bytes();
    let mut decoded = Vec::with_capacity(user.len());
    while let Some(byte) = bytes.next() {
        let byte = match byte {
            b'+' => b' ',
            b'%' => {
                let high = char::from(bytes.next()?).to_digit(16)?;
                let low = char::from(bytes.next()?).to_digit(16)?;
                ((high << 4) | low) as u8
            }
            _ => byte,
        };
        if byte == 0 {
            return None;
        }
        decoded.push(byte);
    }
    String::from_utf8(decoded).ok()
}

pub(crate) fn parse_jump_host(s: &str) -> Option<JumpHost> {
    let uri = s.strip_prefix("ssh://");
    let address = uri.map(|v| v.strip_suffix('/').unwrap_or(v)).unwrap_or(s);
    if address.contains('/') || address.contains(char::is_whitespace) {
        return None;
    }
    let parts = if uri.is_some() {
        address.split_once('@')
    } else {
        address.rsplit_once('@')
    };
    let (user, address) = match parts {
        Some((user, host)) => {
            let user = if uri.is_some() {
                uri_user(user.split(';').next()?)?
            } else {
                user.to_owned()
            };
            if user.is_empty() {
                return None;
            }
            (Some(user), host)
        }
        None => (None, address),
    };
    let (hostname, suffix) = if let Some(host) = address.strip_prefix('[') {
        host.split_once(']')?
    } else {
        address.split_at(address.find(':').unwrap_or(address.len()))
    };
    if hostname.is_empty()
        || hostname.contains(['[', ']'])
        || (uri.is_some() && hostname.contains('@'))
    {
        return None;
    }
    let port = match suffix {
        "" | ":" => None,
        _ => Some(port(suffix.strip_prefix(':')?)?),
    };
    Some(JumpHost {
        user,
        hostname: hostname.to_owned(),
        port,
    })
}

fn scaled(s: &str) -> bool {
    let (number, shift) = match s.as_bytes().last().map(u8::to_ascii_uppercase) {
        Some(c) if c.is_ascii_alphabetic() => {
            let Some(index) = b"BKMGTPE".iter().position(|b| *b == c) else {
                return false;
            };
            (&s[..s.len() - 1], index * 10)
        }
        _ => (s, 0),
    };
    let number = number
        .trim_start()
        .strip_prefix('+')
        .unwrap_or(number.trim_start());
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    if (whole.is_empty() && fraction.is_empty())
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|c| c.is_ascii_digit())
    {
        return false;
    }
    let Ok(whole) = if whole.is_empty() { "0" } else { whole }.parse::<u64>() else {
        return false;
    };
    let digits = fraction.len().min(18);
    let part = fraction[..digits].parse::<u128>().unwrap_or_default();
    let bytes = (u128::from(whole) << shift) + (part << shift) / 10_u128.pow(digits as u32);
    bytes == 0 || (16..=i64::MAX as u128).contains(&bytes)
}

fn qos(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let value = lower.as_str();
    matches!(
        value,
        "none" | "ef" | "le" | "va" | "lowdelay" | "throughput" | "reliability"
    ) || matches!(
        value.as_bytes(),
        [b'a', b'f', b'1'..=b'4', b'1'..=b'3'] | [b'c', b's', b'0'..=b'7']
    ) || value.parse::<u8>().is_ok()
}
