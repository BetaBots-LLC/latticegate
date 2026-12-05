//! `docs/profiles.md` embeds tables generated from the profile data. This
//! test fails when they are stale. To regenerate them, run
//! `LATTICEGATE_BLESS_DOCS=1 cargo test -p latticegate-policy --test docs`.

#![allow(missing_docs)]

mod common;

use latticegate_policy::{builtins, table};

const DOC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/profiles.md");
const DOCS_DATE: &str = "2026-12-04";

fn replace_between(doc: &str, name: &str, content: &str) -> String {
    let start = format!("<!-- generated:{name}:start -->\n");
    let end = format!("<!-- generated:{name}:end -->");
    let from = doc
        .find(&start)
        .unwrap_or_else(|| panic!("docs/profiles.md lacks the {name} start marker"))
        + start.len();
    let to = doc[from..]
        .find(&end)
        .unwrap_or_else(|| panic!("docs/profiles.md lacks the {name} end marker"))
        + from;
    format!("{}{}{}", &doc[..from], content, &doc[to..])
}

#[test]
fn generated_tables_are_current() {
    let profiles = builtins().unwrap();
    let doc = std::fs::read_to_string(DOC).unwrap();
    let mut expected = replace_between(&doc, "comparison", &table::comparison_table(&profiles));
    expected = replace_between(
        &expected,
        "decisions",
        &table::decision_table(&profiles, common::date(DOCS_DATE)),
    );
    if std::env::var_os("LATTICEGATE_BLESS_DOCS").is_some() {
        std::fs::write(DOC, &expected).unwrap();
        return;
    }
    assert!(
        doc == expected,
        "docs/profiles.md tables are stale; run LATTICEGATE_BLESS_DOCS=1 cargo test -p \
         latticegate-policy --test docs"
    );
}
