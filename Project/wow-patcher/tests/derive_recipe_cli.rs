#![cfg(feature = "cli")]

mod common;

use common::*;
use std::process::{Command, Output};
use tempfile::TempDir;
use wow_patcher::retail_recipe::{RecipeSpec, Sweep, derive::DeriveOptions};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wow-patcher"))
        .env_remove("WOW_BGS_PORTAL_DOMAIN")
        .args(args)
        .output()
        .unwrap()
}

fn fixture(dir: &TempDir, url0_full: bool) -> (std::path::PathBuf, std::path::PathBuf) {
    let exe = synthetic_retail_client(dir.path(), "12.1.7.71423", url0_full);
    let dump = dir.path().join("text.bin");
    std::fs::write(&dump, synthetic_text_dump()).unwrap();
    (exe, dump)
}

fn library_derive(exe: &std::path::Path, dump: &std::path::Path) -> RecipeSpec {
    wow_patcher::retail_recipe::derive::derive(&DeriveOptions {
        executable: exe.to_path_buf(),
        text_dump: dump.to_path_buf(),
        loader: None,
        overrides: Default::default(),
    })
    .unwrap()
}

#[test]
fn derive_recovers_every_site_and_slot_from_a_synthetic_client() {
    let dir = TempDir::new().unwrap();
    let (exe, dump) = fixture(&dir, true);
    let spec = library_derive(&exe, &dump);
    assert_eq!(spec.version.to_string(), "12.1.7.71423");
    assert_eq!(spec.text_size, TEXT_SIZE);
    assert_eq!(
        spec.sites,
        [
            RESOLVER_RVA,
            GATE_RVA,
            HELPER_RVA,
            RESULT_BL_RVA,
            RESULT_EDI_RVA
        ]
    );
    assert_eq!(spec.ed25519, ED25519_RVA);
    assert_eq!(spec.portal, PORTAL_RVA);
    assert_eq!(spec.urls[0].rva, URL0_RVA);
    assert_eq!((spec.urls[0].anchor_len, spec.urls[0].capacity), (53, 54));
    assert_eq!(spec.urls[1].rva, URL1_RVA);
    assert_eq!((spec.urls[1].anchor_len, spec.urls[1].capacity), (47, 48));
    assert_eq!(
        spec.sweep,
        Sweep::EntryHold {
            entry_rva: ENTRY_RVA,
            rdata_size: RDATA_SIZE,
            stub_rva: 0x4000,
        }
    );
    assert_eq!(
        spec.image_hash,
        wow_patcher::retail_recipe::sha256_hex(&std::fs::read(&exe).unwrap())
    );
    assert_eq!(
        spec.loader_hash,
        wow_patcher::retail_recipe::sha256_hex(b"synthetic loader bytes")
    );
    // Derived signatures are the concrete decrypted bytes, not wildcards.
    assert!(!spec.signatures.iter().any(|s| s.contains("??")));
    assert!(spec.signatures[0].starts_with("48 89 5C 24 08 57 48 83 EC 20 48 8B F9"));
    spec.validate().unwrap();
}

#[test]
fn cli_derive_writes_a_recipe_that_round_trips() {
    let dir = TempDir::new().unwrap();
    let (exe, dump) = fixture(&dir, true);
    let out = dir.path().join("recipe.txt");
    let result = cli(&[
        "derive-recipe",
        "-l",
        exe.to_str().unwrap(),
        "--text-dump",
        dump.to_str().unwrap(),
        "--recipe-output",
        out.to_str().unwrap(),
    ]);
    assert!(result.status.success(), "{result:?}");
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(stdout.contains("Derived retail recipe for 12.1.7.71423"));
    assert!(stdout.contains("UNVERIFIED"));
    let parsed = RecipeSpec::parse(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(parsed, library_derive(&exe, &dump));
}

#[test]
fn cli_derive_defaults_to_stdout_recipe_and_stderr_report() {
    let dir = TempDir::new().unwrap();
    let (exe, dump) = fixture(&dir, true);
    let result = cli(&[
        "derive-recipe",
        "-l",
        exe.to_str().unwrap(),
        "--text-dump",
        dump.to_str().unwrap(),
    ]);
    assert!(result.status.success());
    let stdout = String::from_utf8(result.stdout).unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(stdout.contains("format = 1"));
    assert!(stderr.contains("UNVERIFIED"));
    assert_eq!(
        RecipeSpec::parse(&stdout).unwrap(),
        library_derive(&exe, &dump)
    );
}

#[test]
fn derive_measures_the_truncated_70961_style_url_slot() {
    let dir = TempDir::new().unwrap();
    let (exe, dump) = fixture(&dir, false);
    let spec = library_derive(&exe, &dump);
    assert_eq!((spec.urls[0].anchor_len, spec.urls[0].capacity), (48, 48));
}

#[test]
fn derive_rejects_a_truncated_text_dump() {
    let dir = TempDir::new().unwrap();
    let (exe, _) = fixture(&dir, true);
    let dump = dir.path().join("short.bin");
    std::fs::write(&dump, vec![0x90u8; 0x100]).unwrap();
    let result = cli(&[
        "derive-recipe",
        "-l",
        exe.to_str().unwrap(),
        "--text-dump",
        dump.to_str().unwrap(),
    ]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("dump the full section"));
}

#[test]
fn ambiguous_sites_fail_closed_and_overrides_still_check_signatures() {
    let dir = TempDir::new().unwrap();
    let (exe, dump_path) = fixture(&dir, true);
    let mut dump = synthetic_text_dump();
    // Duplicate the gate site elsewhere in .text.
    let gate = hex::decode("41F6C501745C85ED7416488B0D3C7101018BD5E8").unwrap();
    dump[0x2100..0x2100 + gate.len()].copy_from_slice(&gate);
    std::fs::write(&dump_path, &dump).unwrap();
    let result = cli(&[
        "derive-recipe",
        "-l",
        exe.to_str().unwrap(),
        "--text-dump",
        dump_path.to_str().unwrap(),
    ]);
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("--set gate"), "{stderr}");
    // The correct override succeeds.
    let result = cli(&[
        "derive-recipe",
        "-l",
        exe.to_str().unwrap(),
        "--text-dump",
        dump_path.to_str().unwrap(),
        "--set",
        "gate=0x1500",
    ]);
    assert!(result.status.success(), "{result:?}");
    // A wrong override is refused even though the operator chose it.
    let result = cli(&[
        "derive-recipe",
        "-l",
        exe.to_str().unwrap(),
        "--text-dump",
        dump_path.to_str().unwrap(),
        "--set",
        "gate=0x1600",
    ]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("refusing"));
}

#[test]
fn missing_data_anchors_fail_closed() {
    let dir = TempDir::new().unwrap();
    let (exe, dump) = fixture(&dir, true);
    let mut bytes = std::fs::read(&exe).unwrap();
    // Wipe the portal string from .rdata (file offset 0x3400 + 0x200).
    for byte in &mut bytes[0x3600..0x3600 + 19] {
        *byte = 0;
    }
    std::fs::write(&exe, &bytes).unwrap();
    let result = cli(&[
        "derive-recipe",
        "-l",
        exe.to_str().unwrap(),
        "--text-dump",
        dump.to_str().unwrap(),
    ]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("portal"));
}

#[test]
fn classic_versions_are_rejected_by_derive() {
    let dir = TempDir::new().unwrap();
    let exe = synthetic_retail_client(dir.path(), "3.4.4.60000", true);
    let dump = dir.path().join("text.bin");
    std::fs::write(&dump, synthetic_text_dump()).unwrap();
    let result = cli(&[
        "derive-recipe",
        "-l",
        exe.to_str().unwrap(),
        "--text-dump",
        dump.to_str().unwrap(),
    ]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("not a retail 12.x+ build"));
}

#[test]
fn bad_set_entries_are_rejected() {
    let dir = TempDir::new().unwrap();
    let (exe, dump) = fixture(&dir, true);
    for (entry, expected) in [
        ("gate", "expected 'name=0xRVA'"),
        ("bogus=0x1000", "unknown --set key"),
        ("gate=zzz", "not a valid"),
    ] {
        let result = cli(&[
            "derive-recipe",
            "-l",
            exe.to_str().unwrap(),
            "--text-dump",
            dump.to_str().unwrap(),
            "--set",
            entry,
        ]);
        assert!(!result.status.success(), "{entry}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(expected),
            "{entry}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[test]
fn launch_without_a_recipe_points_newer_builds_at_derive_recipe() {
    let dir = TempDir::new().unwrap();
    let (exe, _) = fixture(&dir, true);
    let result = cli(&["launch", "-l", exe.to_str().unwrap(), "--dry-run", "-v"]);
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("No verified retail recipe"), "{stderr}");
    assert!(stderr.contains("derive-recipe"), "{stderr}");
    assert!(stderr.contains("--recipe-file"), "{stderr}");
}

/// End-to-end derived-recipe dry run on the Windows target (native or Wine).
/// The synthetic client's identity hashes match its own derived recipe, so
/// every input check in the retail prepare() path must pass without starting
/// a process.
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
#[test]
fn derived_recipe_passes_the_full_dry_run_validation() {
    let dir = TempDir::new().unwrap();
    let (exe, dump) = fixture(&dir, true);
    let recipe = dir.path().join("recipe.txt");
    let result = cli(&[
        "derive-recipe",
        "-l",
        exe.to_str().unwrap(),
        "--text-dump",
        dump.to_str().unwrap(),
        "--recipe-output",
        recipe.to_str().unwrap(),
    ]);
    assert!(result.status.success(), "{result:?}");
    std::fs::create_dir(dir.path().join("WTF")).unwrap();
    std::fs::write(
        dir.path().join("WTF/Config.wtf"),
        b"SET portal \"localhost\"\n",
    )
    .unwrap();
    let cert = dir.path().join("public.pem");
    std::fs::write(
        &cert,
        b"-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----",
    )
    .unwrap();
    let result = cli(&[
        "launch",
        "-l",
        exe.to_str().unwrap(),
        "--server-cert",
        cert.to_str().unwrap(),
        "--recipe-file",
        recipe.to_str().unwrap(),
        "--portal-suffix",
        "",
        "--version-url",
        "http://localhost/v2/products/%s/%s",
        "--dry-run",
        "-v",
    ]);
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        result.status.success(),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("WARNING: using a derived recipe"));
    assert!(stdout.contains("Retail runtime recipe: 12.1.7.71423"));
    assert!(stdout.contains("Dry run: input checks passed"));
    assert!(!stdout.contains("Created client PID"));
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
#[test]
fn derived_recipe_cannot_launch_a_modified_executable() {
    let dir = TempDir::new().unwrap();
    let (exe, dump) = fixture(&dir, true);
    let recipe = dir.path().join("recipe.txt");
    let result = cli(&[
        "derive-recipe",
        "-l",
        exe.to_str().unwrap(),
        "--text-dump",
        dump.to_str().unwrap(),
        "--recipe-output",
        recipe.to_str().unwrap(),
    ]);
    assert!(result.status.success());
    std::fs::create_dir(dir.path().join("WTF")).unwrap();
    std::fs::write(dir.path().join("WTF/Config.wtf"), b"").unwrap();
    let cert = dir.path().join("public.pem");
    std::fs::write(
        &cert,
        b"-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----",
    )
    .unwrap();
    // Tamper with the executable after derivation.
    let mut bytes = std::fs::read(&exe).unwrap();
    bytes[0x500] ^= 0xFF;
    std::fs::write(&exe, bytes).unwrap();
    let result = cli(&[
        "launch",
        "-l",
        exe.to_str().unwrap(),
        "--server-cert",
        cert.to_str().unwrap(),
        "--recipe-file",
        recipe.to_str().unwrap(),
    ]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("Unverified executable: SHA-256"));
    assert!(!String::from_utf8_lossy(&result.stdout).contains("Created client PID"));
}

#[test]
fn legacy_launches_reject_recipe_files() {
    let dir = TempDir::new().unwrap();
    let exe = synthetic_retail_client(dir.path(), "1.13.2.31650", true);
    let result = cli(&[
        "launch",
        "-l",
        exe.to_str().unwrap(),
        "--recipe-file",
        "unused.txt",
    ]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("require the retail strategy"));
}
