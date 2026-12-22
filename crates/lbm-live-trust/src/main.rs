//! CLI for live release trust evidence capture.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use lbm_live_trust::{
    CHECK_RESULT_SCHEMA, CheckResult, DEFAULT_COSIGN, DEFAULT_GH, RecordOptions, check_report_file,
    record_release, report_json, write_report,
};

fn usage() {
    println!(
        "Live release trust evidence capture (cosign verify-blob + gh attestation verify)\n\n\
         Usage:\n\
         \x20 lbm-live-trust record --tag TAG --commit SHA --repo OWNER/NAME --dir RELEASE_DIR --out REPORT_PATH [--cosign PATH] [--gh PATH] [--json]\n\
         \x20 lbm-live-trust check --report FILE [--json]\n\
         \x20 lbm-live-trust --help\n\n\
         Commands:\n\
         \x20 record   Verify every signed file in a downloaded GitHub Release directory with the\n\
         \x20          real cosign and gh binaries and write one lbm-live-release-trust/1 report.\n\
         \x20 check    Parse an existing report, validate the schema and invariants, and recompute\n\
         \x20          all_verified and gate_eligible. Exit 0 when valid, 1 otherwise.\n\n\
         record options:\n\
         \x20 --tag TAG          Release tag; must start with 'v' (for example v0.1.1)\n\
         \x20 --commit SHA       Tagged commit; exactly 40 lowercase hex characters\n\
         \x20 --repo OWNER/NAME  GitHub repository that owns the release (for example chy3xyz/lbm)\n\
         \x20 --dir DIR          Directory with the downloaded release assets (archives,\n\
         \x20                    sbom.cdx.json, SHA256SUMS and one .bundle per signed file)\n\
         \x20 --out PATH         Where to write the JSON report (parent directories are created)\n\
         \x20 --cosign PATH      cosign binary to run (default: cosign)\n\
         \x20 --gh PATH          GitHub CLI binary to run (default: gh)\n\
         \x20 --json             Print the full report as JSON to stdout (the report is still written)\n\n\
         check options:\n\
         \x20 --report FILE      Report written by `record`\n\
         \x20 --json             Print the check result as JSON to stdout\n\n\
         Exit codes:\n\
         \x20 0  record: all files verified (all_verified). check: report is valid.\n\
         \x20 1  record: report written but not all_verified, or invalid input. check: report is\n\
         \x20    invalid, unreadable, or invalid usage.\n\n\
         The report is evidence captured around the official tools; it does not make the\n\
         release trusted by itself. See docs/guide/LIVE-RELEASE-TRUST.md."
    );
}

fn fail(message: &str) -> ExitCode {
    eprintln!("lbm-live-trust: {message}");
    ExitCode::FAILURE
}

fn next_value(args: &[String], index: &mut usize, option: &str) -> Result<String, String> {
    if *index < args.len() {
        let value = args[*index].clone();
        *index += 1;
        Ok(value)
    } else {
        Err(format!("{option} needs a value"))
    }
}

fn run_record(args: &[String]) -> ExitCode {
    let mut tag: Option<String> = None;
    let mut commit: Option<String> = None;
    let mut repo: Option<String> = None;
    let mut dir: Option<String> = None;
    let mut out: Option<String> = None;
    let mut cosign: Option<String> = None;
    let mut gh: Option<String> = None;
    let mut json = false;

    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        index += 1;
        match arg {
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--tag" => match next_value(args, &mut index, "--tag") {
                Ok(value) => tag = Some(value),
                Err(message) => return fail(&message),
            },
            "--commit" => match next_value(args, &mut index, "--commit") {
                Ok(value) => commit = Some(value),
                Err(message) => return fail(&message),
            },
            "--repo" => match next_value(args, &mut index, "--repo") {
                Ok(value) => repo = Some(value),
                Err(message) => return fail(&message),
            },
            "--dir" => match next_value(args, &mut index, "--dir") {
                Ok(value) => dir = Some(value),
                Err(message) => return fail(&message),
            },
            "--out" => match next_value(args, &mut index, "--out") {
                Ok(value) => out = Some(value),
                Err(message) => return fail(&message),
            },
            "--cosign" => match next_value(args, &mut index, "--cosign") {
                Ok(value) => cosign = Some(value),
                Err(message) => return fail(&message),
            },
            "--gh" => match next_value(args, &mut index, "--gh") {
                Ok(value) => gh = Some(value),
                Err(message) => return fail(&message),
            },
            "--json" => json = true,
            other => return fail(&format!("unknown record option: {other}")),
        }
    }

    let (Some(tag), Some(commit), Some(repo), Some(dir), Some(out)) = (tag, commit, repo, dir, out)
    else {
        return fail(
            "record requires --tag TAG --commit SHA --repo OWNER/NAME --dir RELEASE_DIR --out REPORT_PATH",
        );
    };

    let options = RecordOptions {
        tag,
        commit,
        repo,
        dir: PathBuf::from(dir),
        cosign: cosign.unwrap_or_else(|| DEFAULT_COSIGN.to_string()),
        gh: gh.unwrap_or_else(|| DEFAULT_GH.to_string()),
    };

    let report = match record_release(&options) {
        Ok(report) => report,
        Err(error) => return fail(&error.to_string()),
    };

    let out_path = PathBuf::from(&out);
    if let Err(error) = write_report(&out_path, &report) {
        return fail(&format!(
            "cannot write report {}: {error}",
            out_path.display()
        ));
    }

    if json {
        match report_json(&report) {
            Ok(text) => print!("{text}"),
            Err(error) => return fail(&error.to_string()),
        }
    } else {
        println!(
            "live release trust: tag={} repo={} commit={}",
            report.tag, report.repo, report.commit
        );
        println!(
            "  tools: cosign={} gh={}",
            report.tool_versions.cosign, report.tool_versions.gh
        );
        println!(
            "  artifacts={} archives={} checksums_verified={} sbom_present={}",
            report.artifacts.len(),
            report.archive_count,
            report.checksums_verified,
            report.sbom_present
        );
        println!(
            "  all_verified={} gate_eligible={} failures={}",
            report.all_verified,
            report.gate_eligible,
            report.failures.len()
        );
        println!("  report: {out}");
        for failure in &report.failures {
            eprintln!("  failure: {failure}");
        }
    }

    if report.all_verified {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_check(args: &[String]) -> ExitCode {
    let mut report_path: Option<String> = None;
    let mut json = false;

    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        index += 1;
        match arg {
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--report" => match next_value(args, &mut index, "--report") {
                Ok(value) => report_path = Some(value),
                Err(message) => return fail(&message),
            },
            "--json" => json = true,
            other => return fail(&format!("unknown check option: {other}")),
        }
    }

    let Some(report_path) = report_path else {
        return fail("check requires --report FILE");
    };
    let path = PathBuf::from(&report_path);
    let result = match check_report_file(&path) {
        Ok(result) => result,
        Err(error) => CheckResult {
            schema: CHECK_RESULT_SCHEMA.to_string(),
            valid: false,
            problems: vec![format!("cannot read report: {error}")],
        },
    };

    if json {
        match serde_json::to_string_pretty(&result) {
            Ok(text) => println!("{text}"),
            Err(error) => return fail(&format!("cannot serialize check result: {error}")),
        }
    } else if result.valid {
        println!("report valid: {report_path}");
    } else {
        eprintln!("report invalid: {report_path}");
        for problem in &result.problems {
            eprintln!("  problem: {problem}");
        }
    }

    if result.valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first() else {
        usage();
        return ExitCode::FAILURE;
    };
    let rest = &args[1..];
    match command.as_str() {
        "-h" | "--help" | "help" => {
            usage();
            ExitCode::SUCCESS
        }
        "record" => run_record(rest),
        "check" => run_check(rest),
        other => fail(&format!("unknown command: {other} (try --help)")),
    }
}
