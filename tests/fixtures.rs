use std::{error::Error, fs};

use serde_json::{Value, json};
use ssh_config::{ErrorKind, Proxy, SshConfig};

#[test]
fn openssh_config_cases() {
    let fixtures: Value =
        serde_json::from_str(include_str!("fixtures/openssh-config-cases.json")).unwrap();
    for case in fixtures["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        eprintln!("Running {id}");
        run_case(id, case).unwrap_or_else(|error| panic!("{id}: {error}"));
    }
}

fn run_case(id: &str, case: &Value) -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let root = directory.path().canonicalize()?;
    let prefix = root.to_str().ok_or("non-UTF-8 fixture path")?;
    assert!(!prefix.contains(' '), "{id}: {prefix}");
    for (name, content) in case["files"].as_object().ok_or("missing files")? {
        let path = root.join(name);
        fs::create_dir_all(path.parent().ok_or("missing parent")?)?;
        fs::write(
            path,
            content
                .as_str()
                .ok_or("invalid content")?
                .replace("@ROOT@", prefix),
        )?;
    }

    let path = root.join("config");
    let host = case["host"].as_str().ok_or("missing host")?;
    let args = case["args"].as_array().ok_or("missing args")?;
    let result = SshConfig::from_path(&path).and_then(|config| {
        let mut query = config.query(host);
        for pair in args.chunks(2) {
            let Some(value) = pair.get(1).and_then(Value::as_str) else {
                panic!("{id}: missing value for {}", pair[0]);
            };
            query = match pair[0].as_str() {
                Some("-p") => {
                    query.port(value.parse::<u16>().unwrap_or_else(|e| panic!("{id}: {e}")))
                }
                Some("-l") => query.user(value),
                _ => panic!("{id}: unsupported argument {}", pair[0]),
            };
        }
        query.resolve()
    });

    if case["expected_error"] == true {
        let Err(error) = result else {
            panic!("{id}: expected an error");
        };
        let source = fs::read_to_string(&path)?;
        let (directive, kind) = if source.starts_with("ExampleOption unused\n") {
            ("ExampleOption unused", ErrorKind::UnknownKeyword)
        } else if source.contains("Port 70000") {
            ("Port 70000", ErrorKind::InvalidPort)
        } else {
            panic!("{id}: unrecognized invalid directive");
        };
        let start = source.find(directive).ok_or("missing directive")?;
        let before = &source[..start];
        let location = error.location.ok_or("missing error location")?;
        assert_eq!(error.kind, kind, "{id}");
        assert_eq!(location.path, path, "{id}");
        assert_eq!(location.line, before.matches('\n').count() + 1, "{id}");
        assert_eq!(
            location.column,
            before.rsplit('\n').next().unwrap().len() + 1,
            "{id}"
        );
        assert_eq!(location.span, start..start + directive.len(), "{id}");
        return Ok(());
    }

    let resolved = result?;
    for (key, expected) in case["expected"]
        .as_object()
        .ok_or("missing expected fields")?
    {
        let actual = match key.as_str() {
            "hostname" => json!([resolved.hostname]),
            "user" => json!([resolved.user]),
            "port" => json!([resolved.port.to_string()]),
            "identityfile" => json!(resolved.identity_files),
            "proxyjump" => match &resolved.proxy {
                Some(Proxy::Jump(_)) => json!(resolved.values("proxyjump")),
                _ => json!([]),
            },
            _ => panic!("{id}: unsupported field {key}"),
        };
        assert_eq!(&actual, expected, "{id}: {key}");
    }
    Ok(())
}
