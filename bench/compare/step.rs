// Shared deterministic workload for cross-language comparison (native Rust, -O).
// Usage: step_rust single | <iterations>
fn step(x: u64) -> u64 {
    let y = (x * 48271 + 1) % 1000003;
    if y % 7 == 0 { y + 1 } else { y }
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_else(|| "single".into());
    let mut x: u64 = 12345;
    if arg != "single" {
        let iterations: u64 = arg.parse().expect("iterations");
        for _ in 0..iterations {
            x = step(x);
        }
    } else {
        x = step(x);
    }
    println!("{x}");
}
