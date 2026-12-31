# OpenSSH 客户端配置兼容性

基准为 OpenSSH Portable **V_10_6_P1** 的 [readconf.c 关键字表](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c#L178-L323)、[参数处理](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c#L1143-L2616)、[默认值](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c#L2845)和 [ssh_config.5](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/ssh_config.5)。范围限于客户端配置。库不建立连接，不执行命令，不读取密钥，也不检查密钥或配置文件权限。

## 如何读取结果

- [document::Document::parse](src/document.rs) 解析 UTF-8 文本，遇到含 NUL 字节的指令会返回 `ErrorKind::Syntax`。解析成功后保留原文、注释、空白和换行，`to_string()` 可原样输出。文档保存解析后的 `Directive`，段通过切片借用这些指令。公开字段可读取位置、规范小写名、解码参数和 `KeywordStatus`。编译后的元数据为私有字段，外部无法用结构体字面量构造指令。
- [解析器](src/parser/condition.rs) 用 `strum` 识别 `Match` 条件，用 `cidr` 校验 `localnetwork`。`Document::parse` 同时校验 `Port`，端口、条件语法和网段错误在查询前报告，包含文件在实际读取时解析。其他选项仍可能在求值时出错。
- `Document::sections()` 和 `SshConfig::sections()` 借用文档中的段，段首与正文分开，保留空段和重复段。`host_sections` 只按区分大小写的正向字面名称筛选入口文档中的 `Host` 段，不展开 `Include` 或求值。
- [SshConfig::query](src/config.rs) 先应用查询覆盖，再[按配置顺序求值](src/evaluate.rs)。参见上游[配置处理与重读](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/ssh.c#L1186-L1268)。`load` 先读用户文件再读系统文件。未命中的块仍检查语法。未生效的 Include 子文件中的 `Match final` 仍可请求重读，其中的条件不会调用外部判断回调。`Match final` 或启用规范化可触发第二遍，已选值继续有效。`resolve_with_trace` 返回的 `options::Trace` 记录端口、用户、身份文件和证书的来源。
- [ResolvedHost](src/options.rs) 在顶层提供 `original_host`、`hostname`、`user`、`port`、`identity_files`、`certificate_files` 和 `proxy: Option<Proxy>`。其他字段按 `auth`、`connection`、`host_key`、`forwarding`、`algorithms`、`session` 分组，类型见 `options` 模块。`ResolvedHost` 包含部分默认值。`values("规范名")` 按大小写无关的规范名返回选中的参数，含显式 `none` 和查询覆盖，省略隐式默认值。`Directive::args` 保留端口服务名和前导零，`values("Port")` 返回选中端口的十进制文本。部分枚举会统一大小写。需要原始拼写时读 `Document`。

## 逐项覆盖

按大小写无关的拼写去重共 128 项。104 个主名和 9 个别名为 `Active`，其中 4 个拼写受上游构建选项影响。其余 15 项在库中归为 `Ignored`。

表中“首”指首个生效值，列表取首条指令的一整组参数。“模板”指 `resolve` 保留模板，显式调用 `query.expand_paths()` 才展开。“无”指库不做模板展开。各行规则适用于该行所有名称，别名沿用主名规则。

### 控制求值的指令

| 指令 | 参数与适用范围 | 合并与展开 |
| --- | --- | --- |
| Host | 主机模式列表，支持否定 | 每次重设块状态，按本遍主机匹配，无 |
| Match | 条件组合 | 每次重设块状态，按需展开 `exec` 参数并调用回调 |
| Include | 文件模式列表 | 逐项在当前位置展开并读取，返回后恢复外层块状态 |
| IgnoreUnknown | 逗号分隔的模式 | 首，仅影响后续未知或平台选项，无 |
| RefuseConnection | 拒绝原因 | 命中即返回 `Refused`，无 |
| Tag | `session.tag` 为 `Option<String>` | 首，供 `Match tagged` 使用，非空的初始标签优先，空标签回退到配置值，无 |
| SessionType | `session.session_type` 为 `SessionType` | 首，参与 `Match sessiontype`，无 |
| CanonicalizeHostname | 开关或 `always` | 首，首遍后判断是否规范化，经代理时需要 `always`，无 |
| CanonicalDomains | 后缀列表 | 首，按顺序尝试，去末尾点并转小写，无 |
| CanonicalizeMaxDots | 非负整数 | 首，限制尝试后缀时的点数，无 |
| CanonicalizeFallbackLocal | 开关 | 首，控制候选失败后的回退，无 |
| CanonicalizePermittedCNAMEs | 来源与目标模式对、`*` 或 `none` | 首，直连时即使关闭后缀规范化也可触发别名查询，无 |

[Match](src/evaluate.rs) 支持 `all`、`canonical`、`final`、`host`、`originalhost`、`user`、`localuser`、`tagged`、`command`、`sessiontype`、`version`、`localnetwork`、`exec`。用 `Query::command`、`session`、`tag` 指定当次查询的命令、会话类型和标签。[版本条件](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c#L837-L840)默认使用基准版本 `SSH_RELEASE`（`OpenSSH_10.6p1`），可用 `source::Local` 的 `version` 覆盖。隔离时若未提供版本，求值该条件会返回 `MissingContext`。用 `networks` 指定接口地址，用 `exec_predicate` 提供命令判断回调。条件需要的数据缺失时可返回 `MissingContext`，否定条件也会传播错误。[规范化](src/evaluate.rs) 只用调用方提供的 `resolver`，需要查询时缺少回调会报错。回调返回查无结果时才应用相应回退规则。

`Match localnetwork` 用 `cidr::IpCidr` 严格解析标准 IPv4 和 IPv6 地址，可省略前缀长度。按 [OpenSSH 的限制](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/addrmatch.c#L119-L155)，每项最多 49 字节，前缀长度不能带前导 `+`，前缀无效或掩码外的主机位非零时会报错。本库有意拒绝依赖平台的 IPv4 缩写，请将 `10.0/8` 写成 `10.0.0.0/8`。测试使用指定地址，未在真实网络接口上验证。

[文件加载](src/config.rs) 支持 `from_path` 指定单个入口，也可用构建器的 `file_source` 注入 [source::FileSource](src/source.rs) 实现，如 `source::LocalFiles`。相对 Include 按用户 SSH 目录或系统 SSH 目录定位，可用 `source::Paths` 的 `user_dir` 和 `system_dir` 指定目录。传入 `paths` 后，`user` 和 `system` 指定入口，`None` 跳过对应文件。用户配置的 `~`、`~name` 分别取 `source::Local` 的 `home`、`named_homes` 设置的目录，系统配置遇到波浪号路径会报 `InvalidValue`。单独写 `Host` 或 `Include` 会报缺少参数。`Host # disabled` 开始一个不匹配任何主机的块，`Include # empty` 不读取文件。纯文本 `parse` 未附文件源时，需要读取文件的 Include 会在求值时报 `MissingContext`。Unix 上，[本地文件源](src/source.rs)按原生 glob 的反斜杠规则处理路径，`\#`、`\*`、`\?` 和 `\[` 匹配字面字符，双引号内也可用反斜杠转义通配符。未闭合的字符类（如 `[abc`）仍会报错，原生 glob 可能按字面匹配。`config.aliases()?.complete` 保守判断枚举是否完整，动态路径和模式会限制结果。

### 有专用结果字段的指令

| 指令 | 结果类型与用途 | 合并与展开 |
| --- | --- | --- |
| HostName | 目标主机字符串 | 首，自动展开 `%h`、`%%` 后规范化 |
| User | 远端用户名 | 首，求值末尾自动展开配置值，查询覆盖按字面使用 |
| Port | `u16` | 首，正整数或内置服务名，无 |
| IdentityFile, CertificateFile | `Vec<String>` | 按序追加，相同路径且同属用户或系统配置时去重，各限 100 项，模板 |
| IdentitiesOnly, BatchMode, PasswordAuthentication, KbdInteractiveAuthentication, HostbasedAuthentication | 认证开关 | 首，无 |
| ForwardAgent | `forwarding.forward_agent_socket` 为 `Option<String>`，开关值不提供路径 | 首，路径自动展开 |
| IdentityAgent, ControlPath | `auth.identity_agent`、`connection.control_path` 均为 `Option<String>` | 首，自动展开 |
| RemoteCommand, VersionAddendum | `session.remote_command`、`connection.version_addendum` 可选文本 | 首，自动展开 |
| LocalCommand | `session.local_command` 为 `Option<String>` | 首，模板 |
| PermitLocalCommand | `session.permit_local_command` 开关 | 首，无 |
| ProxyJump | `Proxy::Jump(Vec<options::JumpHost>)` | 首，与代理命令互斥，模板 |
| ProxyCommand | `Proxy::Command(String)` | 首，与跳转链互斥，模板 |
| SendEnv | 环境变量名模式列表 | 顺序追加，`-模式` 删除先前匹配项，无 |
| SetEnv | 赋值字符串列表 | 首条内同名取首，自动展开首个 `=` 右侧，`values` 保留模板 |
| ConnectTimeout, ServerAliveInterval | 可选连接时长、保活间隔 | 首，`none` 可由后值补上，无 |
| ConnectionAttempts, ServerAliveCountMax | 尝试次数、保活次数 `u32` | 首，无 |
| TCPKeepAlive | 保活枚举 | 首，无 |
| StrictHostKeyChecking | 主机密钥检查枚举 | 首，无 |
| VerifyHostKeyDNS, UpdateHostKeys | 确认策略枚举 | 首，无，仅返回策略 |
| CheckHostIP, HashKnownHosts | 主机记录开关 | 首，无 |
| HostKeyAlias | 可选别名 | 首，参与 `%k`，自身无展开 |
| KnownHostsCommand | `host_key.known_hosts_command` 为 `Option<String>` | 首，模板 |
| RevokedHostKeys, UserKnownHostsFile | 各自的路径列表 | 首，逐个自动展开 |
| GlobalKnownHostsFile | 系统路径列表 | 首，无 |
| LocalForward, RemoteForward | 监听端与可选目标 | 按方向追加去重，先展开环境变量，选定后展开套接字路径中的 `%` 令牌 |
| DynamicForward | 动态监听端 | 追加到本地转发并去重，展开阶段同上 |
| ClearAllForwardings | 清除开关 | 首，合并后清空转发字段，`values` 仍留规则，无 |
| ExitOnForwardFailure, GatewayPorts | 转发开关 | 首，无 |
| Ciphers, MACs, KexAlgorithms, HostKeyAlgorithms, PubkeyAcceptedAlgorithms, HostbasedAcceptedAlgorithms, CASignatureAlgorithms | 各自的有序算法列表 | 首，按内置表处理 `+`、`-`、`^`，`values` 保留表达式，无模板展开 |

代理选择有两个边界。已选 `ProxyCommand none` 会挡住后续有效跳转，`ProxyJump none` 允许后续代理命令。`Proxy::Jump` 中的 `JumpHost` 解码 URI 用户名，`values("proxyjump")` 保留原串。仅检查最后一跳的自环，主机、端口相同且跳转用户相同或省略时拒绝。转发结果保留端点字符串，未绑定端口。[算法列表](src/algorithms.rs) 来自库内数据，实际客户端可用算法还取决于编译选项与系统策略。

### 仅通过 `values` 读取的选项

下表给出[参数校验](src/parser/value.rs)和选值范围。调用方可读取选中的文本参数，库不实施相应的认证、日志、隧道或会话行为。

| 指令 | 参数与适用范围 | 合并与展开 |
| --- | --- | --- |
| GSSAPIAuthentication, GSSAPIDelegateCredentials | GSSAPI 认证与委派开关 | 首，无，上游需 `GSSAPI` |
| PKCS11Provider | 提供程序路径或 `none` | 首，无，上游需 `ENABLE_PKCS11` |
| ForwardX11, ForwardX11Trusted | X11 开关 | 首，无 |
| ForwardX11Timeout | X11 时长 | 首，`none` 可由后值补上，无 |
| XAuthLocation, SecurityKeyProvider | 程序路径或提供程序名 | 首，无 |
| EnableSSHKeysign, NoHostAuthenticationForLocalhost | 认证开关 | 首，无 |
| PubkeyAuthentication | 公钥认证模式 | 首，无 |
| KbdInteractiveDevices, PreferredAuthentications | 设备或认证方式列表文本 | 首，无 |
| AddKeysToAgent | 添加策略与可选时长 | 首，无 |
| PermitRemoteOpen | 目标列表或策略 | 首，无 |
| EscapeChar | 转义字符、控制字符或 `none` | 首，无 |
| Compression, VisualHostKey, StdinNull, ForkAfterAuthentication, ProxyUseFdpass, EnableEscapeCommandline | 传输或会话开关 | 首，无 |
| NumberOfPasswordPrompts, RequiredRSASize | 非负整数 | 首，无 |
| SyslogFacility, LogLevel | 日志设施与级别枚举 | 首，无 |
| LogVerbose | 日志位置模式 | 仅保留首个参数，无 |
| BindAddress, BindInterface | 地址或接口文本 | 首，无 |
| RekeyLimit | 数据量和可选时长 | 数据量取首，缺失或 `none` 的时长可后补，无 |
| AddressFamily | 地址族枚举 | 首，无 |
| ControlMaster, ControlPersist | 复用模式、开关或时长 | 首，无 |
| Tunnel, TunnelDevice | 隧道模式与设备号 | 首，无 |
| IPQoS | 一或两个服务质量值 | 首，无 |
| RequestTTY | 终端分配模式 | 首，无 |
| StreamLocalBindMask, StreamLocalBindUnlink | 八进制掩码、删除开关 | 首，无 |
| FingerprintHash | 摘要名称 | 首，无 |
| ObscureKeystrokeTiming | 开关或间隔 | 首，无 |
| ChannelTimeout | 通道类型与时长对列表 | 首，无 |
| WarnWeakCrypto | 警告模式 | 首，无 |

### 别名与未启用项

| 拼写 | 规范名或上游状态 | 库的处理 |
| --- | --- | --- |
| SmartcardDevice | PKCS11Provider | 同一提供程序路径，受上游 PKCS#11 构建条件影响 |
| ChallengeResponseAuthentication, SkeyAuthentication, TISAuthentication | KbdInteractiveAuthentication | 共用首值 |
| DSAAuthentication | PubkeyAuthentication | 共用首值 |
| IdentityFile2 | IdentityFile | 共用追加列表 |
| KeepAlive | TCPKeepAlive | 共用首值 |
| HostbasedKeyTypes | HostbasedAcceptedAlgorithms | 共用首值 |
| PubkeyAcceptedKeyTypes | PubkeyAcceptedAlgorithms | 共用首值 |
| Protocol | `oIgnore` | 保留原文，跳过求值 |
| Cipher, FallBackToRsh, GlobalKnownHostsFile2, RhostsAuthentication, UserKnownHostsFile2, UseRoaming, UseRsh, UsePrivilegedPort | `oDeprecated` | 保留原文，跳过求值 |
| AFSTokenPassing, KerberosAuthentication, KerberosTgtPassing, RSAAuthentication, RhostsRSAAuthentication, CompressionLevel | `oUnsupported` | 保留原文，跳过求值 |

上游缺少可选构建功能时，相关拼写进入 `oUnsupported`。库固定识别这四个拼写并保存参数，不探测系统模块。上游对弃用和不支持项的[诊断级别不同](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c#L2579-L2589)，库不输出这些日志。

Apple 平台扩展 `UseKeychain` 在上述 128 项之外。库将它标为 `Unsupported`，其他未识别拼写标为 `Unknown`。默认严格求值分别返回 `Unsupported` 和 `UnknownKeyword`。可在前面写 `IgnoreUnknown UseKeychain,FutureOption` 屏蔽匹配项。后置掩码不能消除先前错误。

## 展开阶段与边界

[上游占位符与环境变量](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/ssh_config.5#L2333-L2480)随指令而异。参见上游[匹配时的主机名](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c#L700)和[连接信息](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/sshconnect.h#L35-L71)。库按[各指令的展开规则](src/expand.rs) 单遍替换，不递归，也不为 shell 引用参数。`%j` 取最后一跳的主机名。`User` 展开时不可引用 `%r`、`%C`。

1. 读取指令时，三类转发先展开 `${变量}`，再判断端点类型。选中规则后，库只在套接字路径中展开百分号令牌。`values` 返回的转发规则已替换环境变量，其他指令的模板保留到展开前。
2. [查询收尾](src/evaluate.rs)先展开配置的用户名，再按表自动展开路径、远端命令、版本附加文本及 `SetEnv` 右值。隐式用户 known_hosts 路径在缺少主目录时保留 `~`，显式路径需要的上下文缺失会报错。参见上游 [ssh.c 用户与显示前展开](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/ssh.c#L1428-L1611)。
3. 显式调用 [Query::expand_paths](src/query.rs) 后，查询还会展开身份文件、证书、代理、`LocalCommand` 和 `KnownHostsCommand`，并解析代理套接字变量。`Query::command` 指定的命令按字面保留。身份文件和证书路径在展开前后均为 `Vec<String>`，旧版连接参数转换方法已移除。展开时跳过字面值 `none`，来源列表同步过滤。此阶段需要远端用户名，默认身份文件还需要主目录。缺少必需信息时在相应阶段返回 `MissingContext`，有对应指令时错误附带来源位置。

`ProxyCommand` 和 `ProxyJump` 仅支持 `%%`、`%h`、`%n`、`%p`、`%r`。跳转链展开主机名和非 URI 用户名，再检查最后一跳的自环。URI 用户名只做解码。`KnownHostsCommand` 和 `LocalCommand` 在通用令牌之外还支持 `%f`、`%H`、`%I`、`%K`、`%t`，后者另支持 `%T`。这些额外值需通过 `source::Local` 的 `tokens` 提供。两者中只有 `KnownHostsCommand` 展开 `${VAR}`。命令仅作为文本返回。

启用 `expand_paths()` 后， `IdentityAgent $NAME` 和 `ForwardAgent $NAME` 按名称查找套接字。变量缺失时，前者设为 `Some("none")`，后者返回 `None`。`IdentityAgent SSH_AUTH_SOCK` 也读取同名变量。`ForwardAgent $SSH_AUTH_SOCK` 优先沿用 `IdentityAgent` 的路径或禁用状态。

默认查询按需获取本地用户名、主目录、主机名、UID 和网络接口地址。[本地账户查询](src/source.rs)在 Unix 上优先通过 `nix` 调用 [`getpwuid(getuid())`](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/ssh.c#L664)，从[账户记录](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/ssh.c#L581)获取主目录。非 Unix 平台回退到 `std::env::home_dir()`，Windows 上部分信息需要显式提供。可用构建器的 `local` 传入 `source::Local` 指定本地信息。缺少远端用户和本地回退用户名时，需要远端用户的 `%r`、`%C` 返回 `MissingContext`。

`${VAR}` 依次查找 `Query::env`、构建器的 `env` 和进程环境，不受信任的配置可能通过展开结果泄露变量值。构建器的 `isolated()` 从加载起关闭本机信息回退，`Query::isolated()` 只影响当次求值，均保留显式设置。文件访问需单独限制。`parse` 默认没有文件源。库不会自行查询 DNS 或执行 `Match exec`。

## 复现与证据

实测环境为 macOS 27.3、Darwin arm64、OpenSSH_10.6p1、LibreSSL 3.3.6。2026-12-31 差分测试共 45 例，41 例成功解析，825 个字段全部匹配，另 4 例双方均拒绝。表中“差分”来自该客户端的隔离配置测试。“源码”按固定版本及本库实现推导，未在该平台运行这些差异输入。多行配置按顺序写入，目标为 `macmini`。

| 证据 | 输入及前提 | 上游 | 本库 |
| --- | --- | --- | --- |
| 差分 | `Host *`<br>`Port 2200`<br>`Host macmini`<br>`Port 2222` | 端口 2200 | 端口 2200 |
| 差分 | `Host macmini`<br>`Port 70000` | 退出 255，`Bad port '70000'` | 拒绝配置 |
| 差分 | `LocalForward 8080` | 退出 255，`Missing target argument` | 拒绝配置 |
| 源码 | `Port smtp`，系统 TCP 服务表提供 smtp | [a2port](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/misc.c#L592-L607) 查询服务表 | 仅支持数字、`ssh`（22）、`http`（80）、`https`（443），报 `InvalidPort` |
| 源码 | `Include ${MISSING}/conf`，变量未定义，已提供文件源 | [记录展开错误并继续](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c#L2085-L2092) | 未提供该变量，返回 `MissingContext` |
| 源码 | `Include /example/absent.conf`，路径无匹配 | [按 glob 查找](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c#L2086-L2145)，无匹配时继续 | 纯文本查询没有文件源，报 `MissingContext` |
| 源码 | `Match localnetwork 192.0.2.0/24`，`isolated()` 且未提供接口地址 | [按平台枚举接口](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c#L592-L635) | 条件需要网络信息时返回 `MissingContext` |
| 源码 | `UseKeychain yes`，未加掩码 | 固定版 Portable 表中无此项，按[未知关键字](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c#L950-L972)处理，发行版可另加补丁 | `Unsupported` |
| 源码 | 用户配置包含 `Port 2222`，文件允许其他用户写入 | 启用 [SSHCONF_CHECKPERM](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c#L2647-L2659) 时拒绝 | 文件源可读时继续，权限策略由调用方负责 |

### 回归检查

- [tests/keywords.rs](tests/keywords.rs) 的 `openssh_10_6_p1_keywords_round_trip` 对 128 个拼写逐一检查原写法和全大写写法的规范名、状态及原文往返。`active_keywords_resolve_offline` 检查 109 个拼写在命中时的选值和未命中时的缺席，另检查 `Host`、`Match`、`Include` 和 `RefuseConnection` 的行为。`inactive_keywords_are_ignored` 和 `aliases_share_the_canonical_option` 检查忽略与别名合并。这些用例未穷举取值、非法组合和平台默认值。
- [tests/fixtures.rs](tests/fixtures.rs) 的 `openssh_config_cases` 读取[离线样例](tests/fixtures/openssh-config-cases.json)。[tests/config.rs](tests/config.rs) 的 `repeated_includes_and_overrides` 检查重复包含。[tests/options.rs](tests/options.rs) 的 `trust_and_keepalive_aliases` 检查主机密钥策略和 TCP 保活枚举的别名，`modifiers_preserve_raw_lists_and_order` 检查算法列表的原文和顺序。[tests/context.rs](tests/context.rs) 的 `unresolved_user_and_named_homes`、`inactive_include_requests_final_pass` 检查缺失用户、目录映射和重读。
- [tests/differential.rs](tests/differential.rs) 的 `differential` 默认跳过。手动运行 `cargo test --test differential -- --ignored --nocapture` 会调用本机 `ssh -V` 和 [`ssh -G -T -F`](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/ssh.1#L236-L280)，使用临时配置。当前 `compare` 对照主机、用户、端口、身份文件、证书、代理、连接超时与重试、保活、主机密钥检查策略、批处理、身份限制、环境变量和转发。显式配置时还对照 `Ciphers`、`MACs` 和 `UserKnownHostsFile`。拒绝用例检查双方是否报错，不要求诊断文本相同。其他字段需单独验证。
