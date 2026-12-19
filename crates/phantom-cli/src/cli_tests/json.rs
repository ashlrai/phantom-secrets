use crate::Cli;
use clap::{CommandFactory, Parser};
/// Every visible command path, with placeholder values for its required
/// arguments, so `--json` routing can be checked command by command.
fn command_paths() -> Vec<(String, Vec<String>)> {
    fn required_args(command: &clap::Command) -> Vec<String> {
        let mut argv = Vec::new();
        for arg in command.get_arguments() {
            if !arg.is_required_set() || arg.is_global_set() {
                continue;
            }
            let value = arg
                .get_possible_values()
                .first()
                .map(|value| value.get_name().to_string())
                // "1" parses as both a string and a number.
                .unwrap_or_else(|| "1".to_string());
            if let Some(long) = arg.get_long() {
                argv.push(format!("--{long}"));
            }
            // Required switches such as `redact --stream` have no value.
            if arg.get_action().takes_values() {
                argv.push(value);
            }
        }
        argv
    }
    fn walk(command: &clap::Command, prefix: Vec<String>, out: &mut Vec<(String, Vec<String>)>) {
        let subs: Vec<&clap::Command> = command
            .get_subcommands()
            .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
            .collect();
        if subs.is_empty() || !command.is_subcommand_required_set() {
            let mut argv = prefix.clone();
            argv.extend(required_args(command));
            out.push((prefix.join(" "), argv));
        }
        for sub in subs {
            let mut next = prefix.clone();
            next.push(sub.get_name().to_string());
            walk(sub, next, out);
        }
    }
    let mut command = Cli::command();
    command.build();
    let mut out = Vec::new();
    for sub in command.get_subcommands().filter(|sub| !sub.is_hide_set()) {
        if sub.get_name() == "help" {
            continue;
        }
        walk(sub, vec![sub.get_name().to_string()], &mut out);
    }
    out
}

/// Classify every command for the global `--json` flag. A new command, or
/// one that gains or loses JSON output, must update this list on purpose.
#[test]
fn global_json_is_routed_or_rejected_for_every_command() {
    let supported: &[&str] = &[
        "agent doctor",
        "agent report",
        "agent status",
        "audit alerts",
        "audit analytics",
        "audit anomalies",
        "audit export",
        "audit export-range",
        "audit feed",
        "audit hotspots",
        "audit incidents",
        "audit path",
        "audit report",
        "audit show",
        "audit stats",
        "audit verify",
        "check",
        "cloud status",
        "crypto inventory",
        "doctor",
        "env",
        "expiry enforce",
        "fleet-status",
        // Not JSON output: its hidden legacy `--json` fails closed with
        // "Plaintext JSON export is disabled".
        "export",
        "grant add",
        "grant list",
        "grant revoke",
        "grant status",
        "leaks plan",
        "list",
        "secrets-expiring-soon",
        "status",
        "sync",
        "team list",
        "validate",
        "validate history",
        "validate schedule",
        "vault doctor",
        "vault gc",
        "vault migrate-linux",
        "workspace plan",
        "why",
        "workspace status",
    ];
    let mut seen = Vec::new();
    for (name, path) in command_paths() {
        let mut argv = vec!["phantom".to_string(), "--json".to_string()];
        argv.extend(path.iter().cloned());
        // Conditionally required positionals (`import <FILE>`) are not
        // marked required; supply one when the bare form does not parse.
        let mut cli = crate::Cli::try_parse_from(&argv)
            .or_else(|_| {
                argv.push("1".to_string());
                crate::Cli::try_parse_from(&argv)
            })
            .unwrap_or_else(|error| panic!("{argv:?} must parse: {error}"));
        assert!(cli.json, "{argv:?}");
        let routed = crate::cli_json::apply_global_json(&mut cli.command);
        assert_eq!(
            routed.is_ok(),
            supported.contains(&name.as_str()),
            "`phantom {name} --json` classification changed: {routed:?}"
        );
        if let Err(message) = routed {
            assert!(
                message.starts_with(&format!("phantom {name}")),
                "rejection must name the command: {message}"
            );
        }
        seen.push(name);
    }
    for name in supported {
        assert!(seen.iter().any(|s| s == name), "unknown command `{name}`");
    }
    assert!(seen.iter().any(|s| s == "why"), "walk must reach `why`");
}

#[test]
fn global_json_sets_a_commands_own_json_flag() {
    let mut cli = crate::Cli::try_parse_from(["phantom", "--json", "list"]).unwrap();
    crate::cli_json::apply_global_json(&mut cli.command).unwrap();
    assert!(matches!(
        cli.command,
        crate::Commands::List { json: true, .. }
    ));
}

fn route(args: &[&str]) -> Result<(), &'static str> {
    let mut argv = vec!["phantom", "--json"];
    argv.extend_from_slice(args);
    let mut cli = crate::Cli::try_parse_from(&argv)
        .unwrap_or_else(|error| panic!("{argv:?} must parse: {error}"));
    crate::cli_json::apply_global_json(&mut cli.command)
}

/// The command walk above uses each command's default flags. These forms
/// change classification through a flag value, so a script asking for
/// `--json` gets JSON or a refusal that names the form, never human text.
#[test]
fn global_json_routing_follows_the_flags_that_change_output() {
    // Audit exports are JSON unless another format is chosen.
    for command in ["export", "analytics", "export-range"] {
        let refusal = format!("phantom audit {command} --format csv");
        let mut args = vec!["audit", command];
        if command == "export-range" {
            args.extend(["--from", "1", "--to", "2"]);
        }
        let mut csv = args.clone();
        csv.extend(["--format", "csv"]);
        assert_eq!(route(&csv), Err(refusal.as_str()), "{csv:?}");
        let mut json = args.clone();
        json.extend(["--format", "json"]);
        assert_eq!(route(&json), Ok(()), "{json:?}");
    }

    // Rotate emits JSON for batch and named-provider forms only.
    assert_eq!(route(&["rotate", "--batch"]), Ok(()));
    assert_eq!(route(&["rotate", "--name", "OPENAI_API_KEY"]), Ok(()));
    assert_eq!(route(&["rotate", "--provider", "openai"]), Ok(()));
    let bare = Err("phantom rotate (without --batch or --name)");
    assert_eq!(route(&["rotate"]), bare);
    assert_eq!(
        route(&["rotate", "--shadow", "--name", "OPENAI_API_KEY"]),
        bare
    );

    // `validate --promote` has no JSON output; plain validate does.
    assert_eq!(route(&["validate"]), Ok(()));
    assert_eq!(
        route(&["validate", "--promote", "OPENAI_API_KEY"]),
        Err("phantom validate --promote")
    );

    // `add --generate` reports JSON; storing a typed value does not.
    assert_eq!(route(&["add", "OPENAI_API_KEY", "--generate"]), Ok(()));
    assert_eq!(route(&["add", "OPENAI_API_KEY"]), Err("phantom add"));
}

/// clap hands the global flag to the hidden legacy `export --json`, which
/// only fails closed ("Plaintext JSON export is disabled"). It must never
/// also acknowledge plaintext.
#[test]
fn global_json_reaches_only_the_fail_closed_legacy_export_flag() {
    let mut cli = crate::Cli::try_parse_from(["phantom", "--json", "export"]).unwrap();
    assert_eq!(crate::cli_json::apply_global_json(&mut cli.command), Ok(()));
    assert!(matches!(
        cli.command,
        crate::Commands::Export {
            json: true,
            allow_plaintext: false,
            ..
        }
    ));
    assert_eq!(route(&["export", "--json"]), Ok(()));
}

/// The failure envelope is fixed text: a parseable `error.v1` object with no
/// slot for input or provider text.
#[test]
fn json_command_error_is_a_fixed_parseable_envelope() {
    let text = crate::cli_json::JsonCommandError.to_string();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["schema"], "error.v1");
    assert_eq!(value["code"], "command_failed");
    assert_eq!(
        value.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["code", "message", "schema"]
    );
}
