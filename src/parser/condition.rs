use crate::{Error, ErrorKind, Result, expand::Expansion};
use cidr::IpCidr;

#[derive(strum::EnumString, strum::AsRefStr, Clone, Debug)]
#[strum(serialize_all = "lowercase", ascii_case_insensitive)]
pub(crate) enum Criterion {
    All,
    Canonical,
    Final,
    Host,
    OriginalHost,
    User,
    LocalUser,
    LocalNetwork(Vec<IpCidr>),
    Version,
    Tagged,
    Command,
    Exec,
    SessionType,
}

fn parse_cidr(item: &str) -> Result<IpCidr> {
    const MAX_CIDR_LEN: usize = 49;
    if item.len() <= MAX_CIDR_LEN
        && item
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/'))
        && let Ok(cidr) = item.parse()
    {
        return Ok(cidr);
    }
    Err(Error::new(
        ErrorKind::InvalidValue,
        format!("invalid Match localnetwork CIDR {item}"),
    ))
}

#[derive(Clone, Debug)]
pub(crate) struct Condition {
    pub(crate) kind: Criterion,
    pub(crate) negated: bool,
    argument: Option<(usize, usize)>,
}

impl Condition {
    pub(crate) fn argument<'a>(&self, args: &'a [String]) -> &'a str {
        self.argument
            .map_or("", |(index, offset)| &args[index][offset..])
    }
}

pub(super) fn parse_conditions(args: &[String]) -> Result<Box<[Condition]>> {
    let mut criteria = Vec::new();
    let mut args = args.iter().enumerate();
    while let Some((index, raw)) = args.next() {
        let negated = raw.starts_with('!');
        let raw = raw.strip_prefix('!').unwrap_or(raw);
        let (name, inline) = raw
            .split_once('=')
            .map_or((raw, None), |(name, arg)| (name, Some(arg)));
        let mut criterion = name
            .parse::<Criterion>()
            .ok()
            .filter(|criterion| {
                inline.is_none()
                    || !matches!(
                        criterion,
                        Criterion::All
                            | Criterion::Canonical
                            | Criterion::Final
                            | Criterion::SessionType
                    )
            })
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Unsupported,
                    format!("unknown Match criterion {}", name.to_ascii_lowercase()),
                )
            })?;
        let argument = match criterion {
            Criterion::All => {
                if args.len() != 0 || criteria.len() > 1 {
                    return Err(Error::new(
                        ErrorKind::Syntax,
                        "Match all must be last and may follow at most one criterion",
                    ));
                }
                None
            }
            Criterion::Final | Criterion::Canonical => None,
            _ => {
                let (index, offset, arg) = inline
                    .map(|arg| (index, name.len() + 1 + usize::from(negated), arg))
                    .or_else(|| args.next().map(|(i, arg)| (i, 0, arg.as_str())))
                    .filter(|(_, _, arg)| {
                        !arg.starts_with('#')
                            && (!arg.is_empty()
                                || matches!(criterion, Criterion::Tagged | Criterion::Command))
                    })
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::MissingArgument,
                            format!("missing Match {} argument", criterion.as_ref()),
                        )
                    })?;
                match &mut criterion {
                    Criterion::LocalNetwork(networks) => {
                        *networks = arg.split(',').map(parse_cidr).collect::<Result<_>>()?;
                    }
                    Criterion::Exec => Expansion::MatchExec.validate_tokens(arg)?,
                    _ => {}
                }
                Some((index, offset))
            }
        };
        criteria.push(Condition {
            kind: criterion,
            negated,
            argument,
        });
    }
    Ok(criteria.into_boxed_slice())
}
