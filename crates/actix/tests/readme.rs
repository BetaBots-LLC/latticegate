//! The README shows `tests/example_testing.rs` verbatim, so that what a
//! reader copies is the file that runs; its other Rust blocks are doctests
//! (`src/lib.rs`).

#[test]
fn the_readme_example_is_the_tested_file() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let readme = std::fs::read_to_string(format!("{dir}/README.md")).expect("README");
    let file = std::fs::read_to_string(format!("{dir}/tests/example_testing.rs")).expect("file");
    let marker = "<!-- tested: tests/example_testing.rs -->\n```rust,ignore\n";
    let start = readme.find(marker).expect("the marker in the README") + marker.len();
    let end = start
        + readme[start..]
            .find("\n```\n")
            .expect("the end of the block")
        + 1;
    assert_eq!(&readme[start..end], file);
}
