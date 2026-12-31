use crate::document::KeywordStatus;

#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::EnumString, strum::IntoStaticStr)]
#[strum(serialize_all = "lowercase")]
pub(crate) enum Keyword {
    Unknown,
    AfsTokenPassing,
    Cipher,
    CompressionLevel,
    FallBackToRsh,
    GlobalKnownHostsFile2,
    KerberosAuthentication,
    KerberosTgtPassing,
    Protocol,
    RhostsAuthentication,
    RhostsRsaAuthentication,
    RsaAuthentication,
    UsePrivilegedPort,
    UserKnownHostsFile2,
    UseRoaming,
    UseRsh,
    AddKeysToAgent,
    AddressFamily,
    BatchMode,
    BindAddress,
    BindInterface,
    CanonicalDomains,
    CanonicalizeFallbackLocal,
    CanonicalizeHostname,
    CanonicalizeMaxDots,
    CanonicalizePermittedCnames,
    CaSignatureAlgorithms,
    CertificateFile,
    ChannelTimeout,
    CheckHostIp,
    Ciphers,
    ClearAllForwardings,
    Compression,
    ConnectionAttempts,
    ConnectTimeout,
    ControlMaster,
    ControlPath,
    ControlPersist,
    DynamicForward,
    EnableEscapeCommandline,
    EnableSshKeysign,
    EscapeChar,
    ExitOnForwardFailure,
    FingerprintHash,
    ForkAfterAuthentication,
    ForwardAgent,
    ForwardX11,
    ForwardX11Timeout,
    ForwardX11Trusted,
    GatewayPorts,
    GlobalKnownHostsFile,
    GssapiAuthentication,
    GssapiDelegateCredentials,
    HashKnownHosts,
    Host,
    #[strum(
        to_string = "hostbasedacceptedalgorithms",
        serialize = "hostbasedkeytypes"
    )]
    HostbasedAcceptedAlgorithms,
    HostbasedAuthentication,
    HostKeyAlgorithms,
    HostKeyAlias,
    HostName,
    IdentitiesOnly,
    IdentityAgent,
    #[strum(to_string = "identityfile", serialize = "identityfile2")]
    IdentityFile,
    IgnoreUnknown,
    Include,
    IpQos,
    #[strum(
        to_string = "kbdinteractiveauthentication",
        serialize = "challengeresponseauthentication",
        serialize = "skeyauthentication",
        serialize = "tisauthentication"
    )]
    KbdInteractiveAuthentication,
    KbdInteractiveDevices,
    KexAlgorithms,
    KnownHostsCommand,
    LocalCommand,
    LocalForward,
    LogLevel,
    LogVerbose,
    Macs,
    Match,
    NoHostAuthenticationForLocalhost,
    NumberOfPasswordPrompts,
    ObscureKeystrokeTiming,
    PasswordAuthentication,
    PermitLocalCommand,
    PermitRemoteOpen,
    #[strum(to_string = "pkcs11provider", serialize = "smartcarddevice")]
    Pkcs11Provider,
    Port,
    PreferredAuthentications,
    ProxyCommand,
    ProxyJump,
    ProxyUseFdpass,
    #[strum(
        to_string = "pubkeyacceptedalgorithms",
        serialize = "pubkeyacceptedkeytypes"
    )]
    PubkeyAcceptedAlgorithms,
    #[strum(to_string = "pubkeyauthentication", serialize = "dsaauthentication")]
    PubkeyAuthentication,
    RefuseConnection,
    RekeyLimit,
    RemoteCommand,
    RemoteForward,
    RequestTty,
    RequiredRsaSize,
    RevokedHostKeys,
    SecurityKeyProvider,
    SendEnv,
    ServerAliveCountMax,
    ServerAliveInterval,
    SessionType,
    SetEnv,
    StdinNull,
    StreamLocalBindMask,
    StreamLocalBindUnlink,
    StrictHostKeyChecking,
    SyslogFacility,
    Tag,
    #[strum(to_string = "tcpkeepalive", serialize = "keepalive")]
    TcpKeepAlive,
    Tunnel,
    TunnelDevice,
    UpdateHostKeys,
    User,
    UserKnownHostsFile,
    VerifyHostKeyDns,
    VersionAddendum,
    VisualHostKey,
    WarnWeakCrypto,
    XAuthLocation,
    UseKeychain,
}

impl Keyword {
    pub(crate) fn as_str(self) -> &'static str {
        self.into()
    }

    pub(super) fn status(self) -> KeywordStatus {
        match self {
            Self::AfsTokenPassing
            | Self::Cipher
            | Self::CompressionLevel
            | Self::FallBackToRsh
            | Self::GlobalKnownHostsFile2
            | Self::KerberosAuthentication
            | Self::KerberosTgtPassing
            | Self::Protocol
            | Self::RhostsAuthentication
            | Self::RhostsRsaAuthentication
            | Self::RsaAuthentication
            | Self::UsePrivilegedPort
            | Self::UserKnownHostsFile2
            | Self::UseRoaming
            | Self::UseRsh => KeywordStatus::Ignored,
            Self::Unknown => KeywordStatus::Unknown,
            Self::UseKeychain => KeywordStatus::Unsupported,
            _ => KeywordStatus::Active,
        }
    }

    pub(super) fn arity(self) -> (usize, usize) {
        match self {
            Self::Host | Self::Include => (0, usize::MAX),
            Self::Match
            | Self::SendEnv
            | Self::SetEnv
            | Self::GlobalKnownHostsFile
            | Self::UserKnownHostsFile
            | Self::LogVerbose
            | Self::PermitRemoteOpen
            | Self::CanonicalDomains
            | Self::CanonicalizePermittedCnames
            | Self::RevokedHostKeys
            | Self::ChannelTimeout => (1, usize::MAX),
            Self::LocalForward => (2, 2),
            Self::RemoteForward | Self::RekeyLimit | Self::IpQos | Self::AddKeysToAgent => (1, 2),
            _ => (1, 1),
        }
    }
}
