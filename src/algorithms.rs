use crate::{options::AlgorithmOptions, parser::Keyword, pattern};
use std::sync::Arc;

pub(crate) type AlgorithmList = Arc<Vec<&'static str>>;

const CIPHERS: &[&str] = &[
    "chacha20-poly1305@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
];

const MACS: &[&str] = &[
    "umac-64-etm@openssh.com",
    "umac-128-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha1-etm@openssh.com",
    "umac-64@openssh.com",
    "umac-128@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
    "hmac-sha1",
];

const KEX: &[&str] = &[
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
];

const KEYS: &[&str] = &[
    "ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "rsa-sha2-256-cert-v01@openssh.com",
    "ssh-mldsa44-ed25519-cert",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ssh-mldsa44-ed25519",
];

const CA: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
    "rsa-sha2-512",
    "rsa-sha2-256",
];

pub(crate) fn parse(key: Keyword, value: &str) -> Option<AlgorithmList> {
    let (defaults, extra, wildcards): (_, &[&str], _) = match key {
        Keyword::Ciphers => (
            CIPHERS,
            &["3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc"],
            false,
        ),
        Keyword::Macs => (
            MACS,
            &[
                "hmac-sha1-96",
                "hmac-md5",
                "hmac-md5-96",
                "hmac-sha1-96-etm@openssh.com",
                "hmac-md5-etm@openssh.com",
                "hmac-md5-96-etm@openssh.com",
            ],
            false,
        ),
        Keyword::KexAlgorithms => (
            KEX,
            &[
                "diffie-hellman-group1-sha1",
                "diffie-hellman-group14-sha1",
                "diffie-hellman-group-exchange-sha1",
            ],
            false,
        ),
        Keyword::CaSignatureAlgorithms => (CA, &["ssh-rsa", "ssh-mldsa44-ed25519"], true),
        Keyword::HostKeyAlgorithms
        | Keyword::HostbasedAcceptedAlgorithms
        | Keyword::PubkeyAcceptedAlgorithms => {
            (KEYS, &["ssh-rsa", "ssh-rsa-cert-v01@openssh.com"], true)
        }
        _ => return None,
    };
    let (items, mut names, prepend) = match value.as_bytes().first() {
        Some(b'-') => {
            return Some(Arc::new(
                defaults
                    .iter()
                    .copied()
                    .filter(|name| !pattern::list(&value[1..], name))
                    .collect(),
            ));
        }
        Some(b'+') => (&value[1..], defaults.to_vec(), false),
        Some(b'^') => (&value[1..], Vec::new(), true),
        _ => (value, Vec::new(), false),
    };
    let mut add = |name: &'static str| {
        if !names.contains(&name) {
            names.push(name);
        }
    };
    for item in items.split(',') {
        let mut supported = defaults.iter().chain(extra).copied();
        if wildcards && item.contains(['*', '?']) {
            let mut matches = supported.filter(|name| pattern::wildcard(item, name));
            add(matches.next()?);
            matches.for_each(&mut add);
        } else {
            add(supported.find(|&name| name == item)?);
        }
    }
    if prepend {
        defaults.iter().copied().for_each(add);
    }
    Some(Arc::new(names))
}

pub(crate) fn finish(selected: &[(Keyword, AlgorithmList)]) -> AlgorithmOptions {
    let names = |key, defaults: &[&str]| {
        selected
            .iter()
            .find(|(k, _)| *k == key)
            .map_or(defaults, |(_, list)| list.as_slice())
            .iter()
            .copied()
            .map(str::to_owned)
            .collect()
    };
    AlgorithmOptions {
        ciphers: names(Keyword::Ciphers, CIPHERS),
        macs: names(Keyword::Macs, MACS),
        kex_algorithms: names(Keyword::KexAlgorithms, KEX),
        host_key_algorithms: names(Keyword::HostKeyAlgorithms, KEYS),
        pubkey_accepted_algorithms: names(Keyword::PubkeyAcceptedAlgorithms, KEYS),
        hostbased_accepted_algorithms: names(Keyword::HostbasedAcceptedAlgorithms, KEYS),
        ca_signature_algorithms: names(Keyword::CaSignatureAlgorithms, CA),
    }
}
