# ssh-config

用 Rust 读取 OpenSSH 客户端配置。用 `host_sections` 查看 `Host` 段的声明，用 `resolve` 查询生效选项，用 `resolve_with_trace` 追踪来源。

## 声明与生效值

`Host macmini mini` 声明了端口 `2222`。查询 `macmini` 时，前面的 `Host *` 已选中 `2200`，后续的 `Port` 不再生效。

```rust
use ssh_config::{Origin, SshConfig};

fn main() -> ssh_config::Result<()> {
    let config = SshConfig::parse(
        "Host *
    Port 2200
Host macmini mini
    User demo
    Port 2222
    IdentityFile /keys/%r
",
    )?;
    for section in config.host_sections("macmini") {
        for directive in section.directives {
            if directive.keyword == "port" {
                assert_eq!(directive.args, ["2222"]);
                println!("Declared at {}", directive.location);
            }
        }
    }

    let (host, trace) = config.query("macmini").expand_paths().resolve_with_trace()?;
    assert_eq!(host.port, 2200);
    if let Origin::File(location) = trace.port {
        assert_eq!(location.line, 2);
        println!("Port from {location}");
    }

    println!("Identity templates: {:?}", host.values("IdentityFile"));
    println!("Identity files: {:?}", host.identity_files);
    assert_eq!(host.identity_files, ["/keys/demo"]);
    assert_eq!(host.values("IdentityFile"), ["/keys/%r"]);
    Ok(())
}
```

`config.host_sections("macmini")` 按原文顺序返回入口文件中所有明确列出 `macmini` 的段，包括多名称和重复声明。名称区分大小写，通配符和否定项不算明确声明。此操作不读取 `Include`，也不判断条件。

`config.documents()` 返回入口文档。`config.sections()` 依次遍历这些文档的段，`document.sections()` 只遍历一份。每个 `Section` 借用原文档，`kind` 为 `SectionKind::Global`、`Host(&[String])` 或 `Match(&[String])`。`header` 保存段首指令，全局段为 `None`。`directives` 只含正文，空段和重复段都保留。

只看生效值可用 `config.resolve("macmini")?`。`IdentityFile` 可累积多个值，默认保留模板。`expand_paths()` 还会展开证书路径、代理和部分命令文本，缺少所需信息时返回错误。`values` 保留选中的身份文件模板。库不执行命令。

## 本地使用

使用支持 Rust 2024 的工具链。假设本仓库与应用目录同级，在应用的 `Cargo.toml` 中加入依赖。

```toml
[dependencies]
ssh-config = { path = "../ssh-config", version = "0.1.0" }
```

`SshConfig::parse(text)` 在内存中解析文本。遇到需要读取的 `Include` 时，用 `SshConfig::builder().file_source(source).parse(text)` 提供 `source::FileSource` 实现。

`SshConfig::from_path(path)` 对应 `ssh -F`，只加载指定入口，枚举或求值时才按需读取包含文件。`SshConfig::load()` 依次读取用户和系统配置，跳过缺失的默认文件。用构建器的 `paths` 传入 `source::Paths` 时，`user` 或 `system` 为 `None` 表示跳过对应文件。

`config.aliases()?` 会读取文件源允许访问的静态 `Include`。返回的 `names` 按首次出现顺序列出明确写出的主机名，排除通配符和否定模式。可用 `for name in &aliases` 遍历。`aliases.complete` 保守判断枚举是否完整，遇到动态条件或缺少文件源时可能返回 `false`。仍可用 `resolve(host)` 查询未列出的主机。

## 覆盖与隔离

`config.query("macmini").user("guest").port(2300).resolve()?` 只覆盖当次查询。需要指定本机信息时，用构建器的 `local` 传入 `source::Local`。

默认查询按需获取本地用户名、主目录、主机名、UID 和接口地址。Unix 上优先从当前 UID 的账户记录获取主目录。`Match version` 默认匹配 `OpenSSH_10.6p1`，可用 `source::Local` 的 `version` 覆盖。隔离时若未提供版本，求值该条件会返回 `MissingContext`。`${VAR}` 依次查找 `query.env`、构建器的 `env` 和进程环境。不受信任的配置可能通过展开结果泄露变量值。构建器的 `isolated()` 从加载阶段起关闭本机信息回退，`query.isolated()` 只影响当次查询。两者都保留显式提供的值。

隔离不限制文件访问。用自定义 `FileSource` 限制配置和 `Include` 的可读路径。DNS 查询和 `Match exec` 判断需要显式提供 `resolver` 和 `exec_predicate` 回调。库不读取密钥、执行命令或建立连接。详见[兼容性说明](COMPATIBILITY.md)。

## 运行示例和测试

在仓库根目录运行[示例](examples/resolve.rs)。无参数时使用内存中的 `macmini` 配置。只传文件路径时，示例显示入口文件的指令数、别名列表和枚举是否完整，不求值。再传主机名时，还会显示`Host` 和 `Port` 的声明位置、端口原值、别名对应的 `用户@主机:端口`、端口的文件来源、身份文件模板和跳板主机名。只有内存示例调用 `expand_paths()` 并显示展开后的身份文件路径。

```sh
cargo run --example resolve
cargo run --example resolve -- /path/to/config
cargo run --example resolve -- /path/to/config macmini
cargo test
```

差分测试默认跳过。显式运行以下命令会调用本机的 `ssh -V` 和 `ssh -G`，使用临时目录中的固定配置比较解析结果。

```sh
cargo test --test differential -- --ignored --nocapture
```

## 许可证

[MIT](LICENSE)
