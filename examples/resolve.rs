use ssh_config::{Origin, Proxy, SshConfig};

fn main() -> Result<(), String> {
    run().map_err(|error| error.to_string())
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let (config, selected, demo) = if let Some(path) = args.next() {
        let selected = args
            .next()
            .map(|host| host.into_string().map_err(|_| "host must be UTF-8"))
            .transpose()?;
        if args.next().is_some() {
            return Err("usage: resolve [config [host]]".into());
        }
        (SshConfig::from_path(path)?, selected, false)
    } else {
        let config = SshConfig::parse(
            "Host *
    Port 2200
Host macmini mini
    HostName mini.example.test
    User demo
    Port 2222
    IdentityFile /keys/%r
    ProxyJump bastion.example.test
",
        )?;
        (config, Some(String::from("macmini")), true)
    };
    for document in config.documents() {
        println!(
            "{}: {} directives",
            document.path.display(),
            document.directives.len()
        );
    }
    let aliases = config.aliases()?;
    println!(
        "Aliases: {:?} (complete: {})",
        aliases.names, aliases.complete
    );

    let Some(selected) = selected else {
        return Ok(());
    };
    for section in config.host_sections(&selected) {
        if let Some(header) = section.header {
            println!("Host declared at {}", header.location);
        }
        for directive in section.directives {
            if directive.keyword == "port"
                && let [port] = directive.args.as_slice()
            {
                println!("Declared Port {port} at {}", directive.location);
            }
        }
    }

    let query = config.query(&selected);
    let query = if demo { query.expand_paths() } else { query };
    let (host, trace) = query.resolve_with_trace()?;
    println!(
        "{} -> {}@{}:{}",
        host.original_host, host.user, host.hostname, host.port
    );
    if let Origin::File(location) = trace.port {
        println!("Port from {}:{}", location.path.display(), location.line);
    }
    println!("Identity templates: {:?}", host.values("IdentityFile"));
    if demo {
        println!("Identity files: {:?}", host.identity_files);
    }
    if let Some(Proxy::Jump(hops)) = host.proxy {
        for hop in hops {
            println!("Jump via {}", hop.hostname);
        }
    }

    Ok(())
}
