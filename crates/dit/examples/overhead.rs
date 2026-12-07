//! Measures what one guard costs on this machine: the time to set the bit and
//! restore it, with nothing in between.
//!
//! ```sh
//! cargo run --release -p latticegate-dit --features std --example overhead
//! ```
//!
//! The figures quoted in the decision record (docs/decisions/0007) come from
//! this program. They describe one processor and one operating system.

use std::hint::black_box;
use std::time::Instant;

use latticegate_dit::{Guard, is_enabled, is_supported};

const ROUNDS: u32 = 20_000_000;

fn main() {
    println!("FEAT_DIT available to the guard: {}", is_supported());
    println!("DIT set before the first guard:  {}", is_enabled());

    let outermost = time(|| {
        let dit = Guard::enable();
        black_box(&dit);
    });
    println!(
        "outermost guard (sets and clears the bit): {} ns",
        tenths(outermost)
    );

    let _outer = Guard::enable();
    let nested = time(|| {
        let dit = Guard::enable();
        black_box(&dit);
    });
    println!(
        "nested guard (finds the bit set):          {} ns",
        tenths(nested)
    );
}

/// Tenths of a nanosecond per call of `operation`, averaged over [`ROUNDS`]
/// calls.
fn time(mut operation: impl FnMut()) -> u128 {
    let start = Instant::now();
    for _ in 0..ROUNDS {
        operation();
    }
    start.elapsed().as_nanos() * 10 / u128::from(ROUNDS)
}

/// A count of tenths as a decimal number: `123` is `12.3`.
fn tenths(value: u128) -> String {
    format!("{}.{}", value / 10, value % 10)
}
