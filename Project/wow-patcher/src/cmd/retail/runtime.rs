use std::{
    thread,
    time::{Duration, Instant},
};

use windows_sys::Win32::System::Memory::{
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_READONLY,
};

use super::{process::Process, *};
use crate::retail_recipe::{RecipeSpec, parse_signature, signature_matches};

struct CodeSite {
    rva: usize,
    signature: String,
}

fn code_sites(recipe: &RecipeSpec) -> [CodeSite; 5] {
    std::array::from_fn(|index| CodeSite {
        rva: recipe.sites[index],
        signature: recipe.signatures[index].clone(),
    })
}

fn matches(actual: &[u8], signature: &str) -> bool {
    parse_signature(signature).is_ok_and(|pattern| signature_matches(actual, &pattern))
}

fn validate_code(process: &Process, recipe: &RecipeSpec) -> Result<()> {
    for site in code_sites(recipe) {
        let bytes = process.read(
            process.base + site.rva,
            site.signature.split_whitespace().count(),
        )?;
        if !matches(&bytes, &site.signature) {
            return Err(format!("Decrypted code mismatch at RVA 0x{:X}", site.rva).into());
        }
    }
    Ok(())
}

fn wait_until<T>(
    process: &Process,
    timeout: Duration,
    description: &str,
    mut check: impl FnMut() -> Result<Option<T>>,
) -> Result<T> {
    let deadline = Instant::now() + timeout;
    loop {
        process.ensure_running()?;
        if let Some(value) = check()? {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(format!("Timed out waiting for {description}").into());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

pub(super) fn launch(opts: &Options, plan: &Plan) -> Result<()> {
    let recipe = &plan.recipe;
    let process = Process::create(&plan.executable, &opts.config)?;
    println!("Created client PID {}", process.pid);
    for patch in &plan.data {
        let address = process.base + patch.rva;
        if process.read(address, patch.original.len())? != patch.original {
            return Err(format!("{} changed before patching", patch.name).into());
        }
        process.write(address, &patch.replacement)?;
    }
    if recipe.holds_entry() {
        let entry = process.base + plan.entry_rva;
        if process.read(entry, plan.entry_original.len())? != plan.entry_original {
            return Err("Suspended entry does not match the verified executable".into());
        }
        process.write(entry, &[0xeb, 0xfe])?;
    }
    process.resume()?;
    let loader = wait_until(
        &process,
        opts.timeout,
        "the protected entry point and loader",
        || {
            // Module snapshots can fail while the loader changes the module list.
            if let Ok(Some(loader)) = process.loader_module()
                && process.protection(process.base + plan.entry_rva)? == PAGE_NOACCESS
            {
                return Ok(Some(loader));
            }
            Ok(None)
        },
    )?;
    thread::sleep(Duration::from_millis(2200));
    let workers = wait_until(&process, opts.timeout, "seven loader workers", || {
        let workers = process.loader_workers(loader)?;
        match workers.len() {
            7 => Ok(Some(workers)),
            0..7 => Ok(None),
            _ => Err("Unexpected loader worker count; refusing this startup layout".into()),
        }
    })?;
    process.stop_workers(&workers)?;
    println!("Stopped seven loader workers; preparing code pages");
    process.suspend()?;

    if recipe.holds_entry() {
        process.write(process.base + plan.entry_rva, &plan.entry_original)?;
        println!("Restored and verified 64 entry bytes");
    }
    let cave = process.base + recipe.stub_rva();
    let saved = process.read(cave, read_stub(0, 0).len())?;
    if !recipe.holds_entry() && saved.iter().any(|&byte| byte != 0) {
        return Err("The temporary code space after .text is not empty".into());
    }
    let original_protection = if recipe.holds_entry() {
        Some(process.protect(cave, saved.len(), PAGE_EXECUTE_READWRITE)?)
    } else {
        None
    };
    let deadline = Instant::now() + opts.timeout;
    let ranges = sweep_ranges(recipe);
    for (start, end) in &ranges {
        if Instant::now() >= deadline {
            return Err("Code-page preparation timed out".into());
        }
        process.write(cave, &read_stub(process.base + start, process.base + end))?;
        process.run_reader(cave)?;
    }
    process.write(cave, &saved)?;
    if let Some(protection) = original_protection {
        process.protect(cave, saved.len(), protection)?;
        if process.protection(cave)? != protection {
            return Err("Temporary data-page protection was not restored".into());
        }
        println!("Restored and verified temporary data-page protection");
    }
    process.resume()?;
    println!(
        "Prepared {} code ranges; temporary bytes restored",
        ranges.len()
    );

    wait_until(
        &process,
        opts.timeout,
        "the five plaintext code signatures",
        || Ok(validate_code(&process, recipe).ok()),
    )?;
    process.suspend()?;
    // Recheck after suspension so no detour is installed against stale bytes.
    validate_code(&process, recipe)?;
    let path = plan
        .certificate
        .to_str()
        .ok_or("Invalid certificate path")?;
    let mut path_bytes = path.as_bytes().to_vec();
    path_bytes.push(0);
    let path_address = process.allocate(path_bytes.len(), PAGE_READONLY)?;
    process.write(path_address, &path_bytes)?;

    let handler_len = certificate_handler(0, 0).len();
    let handler = process.allocate(handler_len + PROLOGUE.len() + 12, PAGE_EXECUTE_READ)?;
    let trampoline = handler + handler_len;
    let mut trampoline_code = PROLOGUE.to_vec();
    trampoline_code.extend_from_slice(&absolute_jump(
        process.base + recipe.sites[0] + PROLOGUE.len(),
    ));
    process.write(trampoline, &trampoline_code)?;
    process.write(handler, &certificate_handler(path_address, trampoline))?;
    let mut detour = absolute_jump(handler);
    detour.resize(PROLOGUE.len(), 0x90);

    // The seven-byte EDI patch leaves B6 F0 as mov dh,0xF0. Preserve this
    // measured instruction boundary; it is not a whole-instruction replacement.
    let code_patches = [
        (recipe.sites[0], detour),
        (recipe.sites[1] + 4, vec![0x90, 0x90]),
        (recipe.sites[2], vec![0x33, 0xc0, 0xc3]),
        (recipe.sites[3], vec![0xb3, 0x01]),
        (recipe.sites[4], vec![0xbf, 0x01, 0, 0, 0, 0x90, 0x90]),
    ];
    for (rva, bytes) in &code_patches {
        process.write(process.base + rva, bytes)?;
        if opts.verbose {
            println!("Verified code patch: RVA 0x{rva:X}, {} bytes", bytes.len());
        }
    }
    for patch in &plan.data {
        if process.read(process.base + patch.rva, patch.replacement.len())? != patch.replacement {
            return Err(format!("{} did not survive startup", patch.name).into());
        }
    }
    process.resume()?;
    println!(
        "Retail patches installed and verified; client PID {} resumed",
        process.pid
    );
    process.release()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer_signatures_reject_wrong_original_bytes_and_other_builds() {
        let sites = code_sites(&recipe::RECIPES[1].spec());
        for (index, bytes) in [
            (1, "41F6C501745C85ED7416488B0D3C7101018BD5E8"),
            (3, "32DBEB02B301488BCEFF158B4DF800"),
            (4, "E84A3C0000440FB6F084C00F85E5020000"),
        ] {
            let mut bytes = hex::decode(bytes).unwrap();
            assert!(matches(&bytes, &sites[index].signature));
            bytes[0] ^= 1;
            assert!(!matches(&bytes, &sites[index].signature));
        }
        assert!(!matches(
            &hex::decode("32DBEB02B301488BCEFF15FB102500").unwrap(),
            &sites[3].signature
        ));
    }

    #[test]
    fn signatures_require_full_windows_and_reject_changed_instructions() {
        assert!(matches(&[0x48, 0xff, 0xc3], "48 ?? C3"));
        assert!(!matches(&[0x49, 0xff, 0xc3], "48 ?? C3"));
        assert!(!matches(&[0x48, 0xff], "48 ?? C3"));
        assert!(!matches(&[0x48, 0xff, 0xc3, 0], "48 ?? C3"));
        assert!(
            code_sites(&recipe::RECIPES[0].spec())[0]
                .signature
                .starts_with("48 89 5C 24 08 57 48 83 EC 20 48 8B F9")
        );
    }

    #[test]
    fn recipe_70961_signatures_match_expected_runtime_bytes() {
        let sites = code_sites(&recipe::RECIPES[2].spec());
        for (index, bytes) in [
            (0, "48895C2408574883EC20488BF9"),
            (1, "41F6C501745C"),
            (2, "48895C"),
            (3, "32DB"),
            (4, "E84A3C0000440F"),
        ] {
            let bytes = hex::decode(bytes).unwrap();
            assert!(matches(&bytes, &sites[index].signature));
        }
    }

    #[test]
    fn derived_exact_signatures_validate_like_builtin_ones() {
        let mut spec = recipe::RECIPES[2].spec();
        // A derived recipe pins the concrete decrypted bytes, not wildcards.
        spec.signatures[1] = "41 F6 C5 01 74 5C 85 ED 74 16".into();
        let sites = code_sites(&spec);
        assert!(matches(
            &hex::decode("41F6C501745C85ED7416").unwrap(),
            &sites[1].signature
        ));
        assert!(!matches(
            &hex::decode("41F6C501745D85ED7416").unwrap(),
            &sites[1].signature
        ));
    }
}
