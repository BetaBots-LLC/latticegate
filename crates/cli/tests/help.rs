//! Every command has a full help page: a description, examples where the
//! command does something, and its exit statuses.

mod common;

use common::Dir;

const COMMANDS: &[&[&str]] = &[
    &[],
    &["info"],
    &["keygen"],
    &["sign"],
    &["verify"],
    &["kem"],
    &["kem", "encapsulate"],
    &["kem", "decapsulate"],
    &["jwt"],
    &["jwt", "sign"],
    &["jwt", "verify"],
    &["jwt", "inspect"],
    &["jwk"],
    &["jwk", "thumbprint"],
    &["jwk", "public"],
    &["policy"],
    &["policy", "list"],
    &["policy", "show"],
    &["policy", "check"],
    &["doctor"],
    &["scan"],
    &["scan", "code"],
    &["scan", "tls"],
];

/// Groups of subcommands list their members; leaf commands have the full
/// page.
const GROUPS: &[&[&str]] = &[&["kem"], &["jwt"], &["jwk"], &["policy"], &["scan"]];

#[test]
fn every_command_has_a_full_help_page() {
    let dir = Dir::new();
    for command in COMMANDS {
        let mut args = command.to_vec();
        args.push("--help");
        let run = dir.run(&args);
        run.expect(0);
        let page = run.out();
        assert!(page.contains("Usage: latticegate"), "{command:?}");
        if GROUPS.contains(command) {
            assert!(page.contains("Commands:"), "{command:?}");
            continue;
        }
        assert!(
            page.contains("EXIT STATUS"),
            "{command:?} has no EXIT STATUS"
        );
        if !command.is_empty() && !matches!(command, ["policy", "list"] | ["info"]) {
            assert!(page.contains("EXAMPLES"), "{command:?} has no EXAMPLES");
        }
        // Lines fit a terminal.
        for line in page.lines() {
            assert!(
                line.chars().count() <= 120,
                "{command:?}: line too long: {line}"
            );
        }
    }
    // The top-level page states the status plainly.
    let top = dir.run(&["--help"]).out();
    assert!(top.contains("not been independently audited"));
    assert!(top.contains("not a FIPS 140-3 validated module"));
}

#[test]
fn readme_mentions_every_command() {
    let readme =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md")).unwrap();
    for command in COMMANDS
        .iter()
        .filter(|c| !c.is_empty() && !GROUPS.contains(c))
    {
        let text = format!("latticegate {}", command.join(" "));
        assert!(readme.contains(&text), "README does not show `{text}`");
    }
}
