#![no_main]
// Non-normative 0.2 prototype byte-boundary target; not part of the ADR-023
// 72-hour TCB release gate. Shares the deterministic `check_input` invariants
// with `lbm-capval fuzz`.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(error) = lbm_capval::fuzz::check_input(data) {
        panic!("capval_codec invariant violated: {error}");
    }
});
