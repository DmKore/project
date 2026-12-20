//! Derive a retail recipe from a client the operator owns.
//!
//! Inputs are the on-disk `Wow.exe` (version resource, data slots, identity
//! hash), its `Wow_loader.dll` (identity hash), and a raw dump of the
//! Arxan-decrypted `.text` section produced by `wow-patcher dump-text` on
//! Windows or Wine. Every code site and data slot must be located
//! unambiguously and match its known signature or anchor; anything else is
//! a hard error, never a guess. The result still has to pass the runtime's
//! identity and live-byte checks at launch.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use super::*;
use crate::platform::extract_version;

/// Operator inputs for [`derive`].
pub struct DeriveOptions {
    /// Path to the on-disk `Wow.exe`.
    pub executable: PathBuf,
    /// Raw decrypted `.text` dump (from `dump-text`), covering the section
    /// from RVA 0x1000.
    pub text_dump: PathBuf,
    /// `Wow_loader.dll`; defaults to the file beside the executable.
    pub loader: Option<PathBuf>,
    /// Manual RVA selections (`--set name=0x...`) for sites or slots whose
    /// signatures are ambiguous. Overrides never waive signature checks.
    pub overrides: BTreeMap<String, usize>,
}

/// File-backed data region used for slot scanning.
struct DataRegion {
    rva: usize,
    start: usize,
    end: usize,
}

fn data_regions(pe: &goblin::pe::PE, bytes: &[u8]) -> Vec<DataRegion> {
    pe.sections
        .iter()
        .filter(|s| matches!(s.name().ok(), Some(".rdata" | ".data")) && s.size_of_raw_data > 0)
        .filter_map(|s| {
            let start = s.pointer_to_raw_data as usize;
            let end = start + s.size_of_raw_data as usize;
            (end <= bytes.len()).then_some(DataRegion {
                rva: s.virtual_address as usize,
                start,
                end,
            })
        })
        .collect()
}

fn scan_regions(regions: &[DataRegion], bytes: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut hits = Vec::new();
    for region in regions {
        let data = &bytes[region.start..region.end];
        let mut offset = 0;
        while let Some(found) = data[offset..]
            .windows(needle.len())
            .position(|window| window == needle)
        {
            let at = offset + found;
            hits.push(region.rva + at);
            offset = at + 1;
        }
    }
    hits
}

fn region_for(regions: &[DataRegion], rva: usize, size: usize) -> Result<&DataRegion, String> {
    regions
        .iter()
        .find(|r| rva >= r.rva && rva + size <= r.rva + (r.end - r.start))
        .ok_or_else(|| format!("RVA 0x{rva:X} (+{size}) lies outside a file-backed data section"))
}

fn slot_bytes<'a>(
    regions: &[DataRegion],
    bytes: &'a [u8],
    rva: usize,
    size: usize,
) -> Result<&'a [u8], String> {
    let region = region_for(regions, rva, size)?;
    let offset = region.start + rva - region.rva;
    Ok(&bytes[offset..offset + size])
}

fn describe_hits(hits: &[usize]) -> String {
    hits.iter()
        .map(|h| format!("0x{h:X}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Locate the resolver: prefer a unique long-signature match; otherwise walk
/// back from the stable `cmp edx, 7725530` file-ID comparison to the function
/// prologue. Returns (dump offset, signature length).
fn find_resolver(dump: &[u8]) -> Result<(usize, usize), String> {
    let long_len = parse_signature(RESOLVER_LONG)?.len();
    let long_hits = scan_all(dump, RESOLVER_LONG)?;
    if long_hits.len() == 1 {
        return Ok((long_hits[0], long_len));
    }
    let prologue: Vec<u8> = parse_signature(RESOLVER_PROLOGUE)?
        .into_iter()
        .map(|b| b.expect("prologue is literal"))
        .collect();
    let mut starts = BTreeSet::new();
    for cmp in scan_all(dump, RESOLVER_FILE_ID_CMP)? {
        let lo = cmp.saturating_sub(0x400);
        if let Some(found) = dump[lo..cmp]
            .windows(prologue.len())
            .rposition(|window| window == prologue)
        {
            starts.insert(lo + found);
        }
    }
    if starts.len() == 1 {
        let site = *starts.iter().next().expect("one element");
        let len = if long_hits.contains(&site) {
            long_len
        } else {
            prologue.len()
        };
        return Ok((site, len));
    }
    let intersection: Vec<_> = long_hits.iter().filter(|h| starts.contains(h)).collect();
    if intersection.len() == 1 {
        return Ok((*intersection[0], long_len));
    }
    Err(format!(
        "resolver: cannot locate the certificate file-path resolver unambiguously \
         ({} long-signature hits, {} prologues before the file-ID comparison: {}); \
         inspect the dump and pass --set resolver=0xRVA",
        long_hits.len(),
        starts.len(),
        describe_hits(&starts.iter().copied().collect::<Vec<_>>())
    ))
}

/// Measure the first NGDP URL slot extent: the 48-byte prefix, the optional
/// `%s/%s` tail, and an optional NUL. Mirrors the verified 68887/69587 (53+1)
/// and 70961 (48, no NUL) layouts.
fn url0_extent(bytes: &[u8]) -> (usize, usize) {
    let mut anchor_len = URL0_PREFIX.len();
    if bytes[anchor_len..].starts_with(URL0_SUFFIX.as_bytes()) {
        anchor_len += URL0_SUFFIX.len();
    }
    let capacity = anchor_len + usize::from(bytes.get(anchor_len) == Some(&0));
    (anchor_len, capacity)
}

fn resolve_site(
    index: usize,
    dump: &[u8],
    overrides: &BTreeMap<String, usize>,
    previous: &[usize; 5],
) -> Result<usize, String> {
    let name = SITE_NAMES[index];
    if let Some(&rva) = overrides.get(name) {
        if rva < TEXT_START || rva >= TEXT_START + dump.len() {
            return Err(format!(
                "{name}: override RVA 0x{rva:X} lies outside the dumped .text"
            ));
        }
        let offset = rva - TEXT_START;
        let template = if index == 0 {
            RESOLVER_PROLOGUE
        } else {
            DISCOVERY_TEMPLATES[index]
        };
        let pattern = parse_signature(template)?;
        let window = dump
            .get(offset..offset + pattern.len())
            .ok_or_else(|| format!("{name}: override RVA 0x{rva:X} has too few dumped bytes"))?;
        if !signature_matches(window, &pattern) {
            return Err(format!(
                "{name}: override RVA 0x{rva:X} does not match the site signature; refusing"
            ));
        }
        return Ok(offset);
    }
    if index == 0 {
        return find_resolver(dump).map(|(offset, _)| offset);
    }
    let hits = scan_all(dump, DISCOVERY_TEMPLATES[index])?;
    match hits.len() {
        1 => Ok(hits[0]),
        0 => Err(format!(
            "{name}: signature not found in the decrypted .text; this build needs manual \
             reverse engineering (see docs/src/howto-new-retail-build.md)"
        )),
        _ if name == "result_edi" => {
            // The EDI site sits in the same function region, shortly before
            // the BL site (measured deltas ~0x2900 on verified builds).
            let bl = previous[3] - TEXT_START;
            let lo = bl.saturating_sub(0x4000);
            let near: Vec<_> = hits
                .iter()
                .copied()
                .filter(|&h| h >= lo && h < bl)
                .collect();
            if near.len() == 1 {
                Ok(near[0])
            } else {
                Err(format!(
                    "{name}: signature matches {} locations ({}); {} lie before result_bl; \
                     pass --set result_edi=0xRVA",
                    hits.len(),
                    describe_hits(&hits.iter().map(|h| TEXT_START + h).collect::<Vec<_>>()),
                    near.len()
                ))
            }
        }
        _ => Err(format!(
            "{name}: signature matches {} locations ({}); pass --set {name}=0xRVA",
            hits.len(),
            describe_hits(&hits.iter().map(|h| TEXT_START + h).collect::<Vec<_>>())
        )),
    }
}

fn resolve_data_slot(
    name: &str,
    needle: &[u8],
    min_room: usize,
    regions: &[DataRegion],
    bytes: &[u8],
    overrides: &BTreeMap<String, usize>,
) -> Result<usize, String> {
    if let Some(&rva) = overrides.get(name) {
        let actual =
            slot_bytes(regions, bytes, rva, needle.len()).map_err(|e| format!("{name}: {e}"))?;
        if actual != needle {
            return Err(format!(
                "{name}: override RVA 0x{rva:X} does not hold the original anchor bytes; refusing"
            ));
        }
        region_for(regions, rva, min_room).map_err(|e| format!("{name}: {e}"))?;
        return Ok(rva);
    }
    let hits = scan_regions(regions, bytes, needle);
    match hits.len() {
        1 => {
            region_for(regions, hits[0], min_room).map_err(|e| format!("{name}: {e}"))?;
            Ok(hits[0])
        }
        0 => Err(format!(
            "{name}: original bytes not found in .rdata/.data; this build needs manual \
             reverse engineering (see docs/src/howto-new-retail-build.md)"
        )),
        _ => Err(format!(
            "{name}: original bytes match {} locations ({}); pass --set {name}=0xRVA",
            hits.len(),
            describe_hits(&hits)
        )),
    }
}

/// Human-readable derivation report for the CLI.
pub fn report(spec: &RecipeSpec) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(out, "Derived retail recipe for {}", spec.version);
    let _ = writeln!(out, "  .text size: 0x{:X}", spec.text_size);
    if let Sweep::EntryHold {
        entry_rva,
        rdata_size,
        stub_rva,
    } = spec.sweep
    {
        let _ = writeln!(
            out,
            "  sweep: entry-hold (entry 0x{entry_rva:X}, .rdata 0x{rdata_size:X} bytes, storage 0x{stub_rva:X})"
        );
    }
    for (index, &name) in SITE_NAMES.iter().enumerate() {
        let _ = writeln!(out, "  {name}: RVA 0x{:X}", spec.sites[index]);
        let _ = writeln!(out, "    {}", spec.signatures[index]);
    }
    let _ = writeln!(out, "  ed25519: RVA 0x{:X}", spec.ed25519);
    let _ = writeln!(out, "  portal: RVA 0x{:X}", spec.portal);
    for (index, slot) in spec.urls.iter().enumerate() {
        let _ = writeln!(
            out,
            "  url{index}: RVA 0x{:X} (anchor {} bytes, capacity {})",
            slot.rva, slot.anchor_len, slot.capacity
        );
    }
    let _ = writeln!(out, "  image SHA-256: {}", spec.image_hash);
    let _ = writeln!(out, "  loader SHA-256: {}", spec.loader_hash);
    let _ = writeln!(
        out,
        "WARNING: this recipe is UNVERIFIED. Validate it with a dry run, then a live\n\
         launch on Windows x64 (or Wine): wow-patcher launch -l Wow.exe \\\n\
         --server-cert server.pem --recipe-file <recipe> -v"
    );
    out
}

/// Derive a complete recipe. Fails closed on any ambiguity or mismatch.
pub fn derive(opts: &DeriveOptions) -> Result<RecipeSpec, String> {
    for key in opts.overrides.keys() {
        if !SITE_NAMES.contains(&key.as_str())
            && !["ed25519", "portal", "url0", "url1"].contains(&key.as_str())
        {
            return Err(format!(
                "unknown --set key '{key}'; expected one of resolver, gate, helper, \
                 result_bl, result_edi, ed25519, portal, url0, url1"
            ));
        }
    }
    let bytes = std::fs::read(&opts.executable)
        .map_err(|e| format!("Cannot read {}: {e}", opts.executable.display()))?;
    let pe = goblin::pe::PE::parse(&bytes).map_err(|e| format!("Not a PE image: {e}"))?;
    if !pe.is_64 || pe.header.coff_header.machine != 0x8664 {
        return Err("Recipe derivation requires an x64 PE image".into());
    }
    let version =
        extract_version(&opts.executable).ok_or("Cannot read the executable's file version")?;
    if version.major < 12 {
        return Err(format!(
            "{version} is not a retail 12.x+ build; use the static patcher or the legacy \
             launch strategy instead"
        ));
    }
    let text = pe
        .sections
        .iter()
        .find(|s| s.name().ok() == Some(".text"))
        .ok_or("Missing .text section")?;
    if text.virtual_address as usize != TEXT_START {
        return Err(format!(
            "Unexpected .text virtual address 0x{:X}; retail recipes require 0x1000",
            text.virtual_address
        ));
    }
    let text_size = text.virtual_size as usize;
    let rdata = pe
        .sections
        .iter()
        .find(|s| s.name().ok() == Some(".rdata"))
        .ok_or("Missing .rdata section")?;
    let stub_rva = rdata.virtual_address as usize;
    let expected_stub = (TEXT_START + text_size).next_multiple_of(0x1000);
    if stub_rva != expected_stub {
        return Err(format!(
            "Unsupported startup layout: .rdata starts at 0x{stub_rva:X}, expected the \
             page-aligned end of .text (0x{expected_stub:X}). Entry-hold builds (12.1.0+) \
             place borrowed sweep storage there; this image needs manual reverse \
             engineering (see docs/src/howto-new-retail-build.md)"
        ));
    }
    let entry_rva = pe.entry as usize;
    if entry_rva < TEXT_START || entry_rva + 64 > TEXT_START + text_size {
        return Err("Entry point must lie inside .text with 64 readable bytes".into());
    }
    let dump = std::fs::read(&opts.text_dump)
        .map_err(|e| format!("Cannot read {}: {e}", opts.text_dump.display()))?;
    if dump.len() < text_size {
        return Err(format!(
            "Text dump covers {} bytes but .text is 0x{text_size:X}; dump the full section \
             with dump-text after Arxan decryption",
            dump.len()
        ));
    }
    let dump = &dump[..text_size];

    let mut sites = [0usize; 5];
    let mut signatures = [const { String::new() }; 5];
    for index in 0..5 {
        let offset = resolve_site(index, dump, &opts.overrides, &sites)?;
        sites[index] = TEXT_START + offset;
        let len = if index == 0 {
            let long = parse_signature(RESOLVER_LONG)?;
            if dump
                .get(offset..offset + long.len())
                .is_some_and(|w| signature_matches(w, &long))
            {
                long.len()
            } else {
                parse_signature(RESOLVER_PROLOGUE)?.len()
            }
        } else {
            parse_signature(DISCOVERY_TEMPLATES[index])?.len()
        };
        signatures[index] = concrete_signature(dump, offset, len)?;
    }
    if sites.iter().collect::<BTreeSet<_>>().len() != sites.len() {
        return Err("Code sites overlap; refusing to derive a recipe".into());
    }

    let regions = data_regions(&pe, &bytes);
    if regions.is_empty() {
        return Err("No file-backed .rdata/.data sections to scan".into());
    }
    let ed25519 = resolve_data_slot(
        "ed25519",
        ED25519_ANCHOR,
        32,
        &regions,
        &bytes,
        &opts.overrides,
    )?;
    let portal = resolve_data_slot(
        "portal",
        PORTAL_ANCHOR,
        19,
        &regions,
        &bytes,
        &opts.overrides,
    )?;
    let url0_rva = resolve_data_slot(
        "url0",
        URL0_PREFIX.as_bytes(),
        URL0_PREFIX.len(),
        &regions,
        &bytes,
        &opts.overrides,
    )?;
    let (anchor_len, capacity) = url0_extent(slot_bytes(
        &regions,
        &bytes,
        url0_rva,
        UrlSlot::template(0).len() + 1,
    )?);
    region_for(&regions, url0_rva, capacity).map_err(|e| format!("url0: {e}"))?;
    let url1_rva = resolve_data_slot(
        "url1",
        URL1_TEMPLATE.as_bytes(),
        URL1_TEMPLATE.len(),
        &regions,
        &bytes,
        &opts.overrides,
    )?;
    let url1_room = slot_bytes(&regions, &bytes, url1_rva, URL1_TEMPLATE.len() + 1)?;
    let url1_capacity = URL1_TEMPLATE.len() + usize::from(url1_room[URL1_TEMPLATE.len()] == 0);

    let loader_path = match &opts.loader {
        Some(path) => path.clone(),
        None => opts
            .executable
            .parent()
            .unwrap_or(Path::new("."))
            .join("Wow_loader.dll"),
    };
    let loader_bytes = std::fs::read(&loader_path)
        .map_err(|e| format!("Cannot read {}: {e}", loader_path.display()))?;

    let spec = RecipeSpec {
        version,
        text_size,
        sites,
        signatures,
        ed25519,
        portal,
        urls: [
            UrlSlot {
                rva: url0_rva,
                anchor_len,
                capacity,
            },
            UrlSlot {
                rva: url1_rva,
                anchor_len: URL1_TEMPLATE.len(),
                capacity: url1_capacity,
            },
        ],
        image_hash: sha256_hex(&bytes),
        loader_hash: sha256_hex(&loader_bytes),
        sweep: Sweep::EntryHold {
            entry_rva,
            rdata_size: rdata.virtual_size as usize,
            stub_rva,
        },
    };
    spec.validate()?;
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dump_with_sites() -> Vec<u8> {
        let mut dump = vec![0x90u8; 0x3000];
        // Build a valid long-template instance directly from the pattern,
        // filling wildcard bytes arbitrarily.
        let pattern = parse_signature(RESOLVER_LONG).unwrap();
        let mut resolver = vec![0x11u8; pattern.len()];
        for (byte, want) in resolver.iter_mut().zip(&pattern) {
            if let Some(want) = want {
                *byte = *want;
            }
        }
        dump[0x100..0x100 + resolver.len()].copy_from_slice(&resolver);
        // File-ID comparison inside the resolver body.
        let cmp = parse_signature(RESOLVER_FILE_ID_CMP).unwrap();
        for (i, byte) in cmp.iter().enumerate() {
            dump[0x140 + i] = byte.unwrap();
        }
        // Gate.
        let gate = hex::decode("41F6C501745C85ED7416488B0D3C7101018BD5E8").unwrap();
        dump[0x500..0x500 + gate.len()].copy_from_slice(&gate);
        // Helper.
        let helper = hex::decode("48895C2418574883EC4080795D00488BF9").unwrap();
        dump[0x900..0x900 + helper.len()].copy_from_slice(&helper);
        // BL and EDI sites, 0x900 apart.
        let bl = hex::decode("32DBEB02B301488BCEFF158B4DF800").unwrap();
        dump[0x2500..0x2500 + bl.len()].copy_from_slice(&bl);
        let edi = hex::decode("E84A3C0000440FB6F084C00F85E5020000").unwrap();
        dump[0x1C00..0x1C00 + edi.len()].copy_from_slice(&edi);
        dump
    }

    #[test]
    fn resolver_is_found_by_long_signature_or_file_id_walkback() {
        let dump = dump_with_sites();
        assert_eq!(find_resolver(&dump).unwrap().0, 0x100);
        // Break a literal template byte (E8 at token 23); the file-ID
        // walkback must still find the function.
        let mut broken = dump.clone();
        broken[0x100 + 23] ^= 0xFF;
        let (offset, len) = find_resolver(&broken).unwrap();
        assert_eq!(offset, 0x100);
        assert_eq!(len, 13);
    }

    #[test]
    fn resolver_ambiguity_is_an_error() {
        let mut dump = dump_with_sites();
        // Duplicate the whole resolver including the file-ID comparison.
        let copy = dump[0x100..0x180].to_vec();
        dump[0x1800..0x1880].copy_from_slice(&copy);
        // Corrupt both long-template bodies so only walkback candidates remain.
        dump[0x100 + 23] ^= 0xFF;
        dump[0x1800 + 23] ^= 0xFF;
        let err = find_resolver(&dump).unwrap_err();
        assert!(err.contains("--set resolver"));
    }

    #[test]
    fn edi_ambiguity_resolves_by_proximity_to_bl() {
        let mut dump = dump_with_sites();
        let edi = hex::decode("E84A3C0000440FB6F084C00F85E5020000").unwrap();
        // A second EDI-like site outside the proximity window (after BL).
        dump[0x2800..0x2800 + edi.len()].copy_from_slice(&edi);
        let mut sites = [0usize; 5];
        let overrides = BTreeMap::new();
        sites[3] = TEXT_START + 0x2500;
        assert_eq!(resolve_site(4, &dump, &overrides, &sites).unwrap(), 0x1C00);
        // A second nearby candidate makes it ambiguous again.
        dump[0x2000..0x2000 + edi.len()].copy_from_slice(&edi);
        assert!(resolve_site(4, &dump, &overrides, &sites).is_err());
    }

    #[test]
    fn overrides_still_require_matching_site_bytes() {
        let dump = dump_with_sites();
        let mut overrides = BTreeMap::new();
        overrides.insert("gate".to_string(), TEXT_START + 0x500);
        let sites = [0usize; 5];
        assert_eq!(resolve_site(1, &dump, &overrides, &sites).unwrap(), 0x500);
        overrides.insert("gate".to_string(), TEXT_START + 0x600);
        assert!(
            resolve_site(1, &dump, &overrides, &sites)
                .unwrap_err()
                .contains("refusing")
        );
    }

    #[test]
    fn url0_extent_covers_verified_layouts() {
        let mut full = UrlSlot::template(0).as_bytes().to_vec();
        full.push(0);
        assert_eq!(url0_extent(&full), (53, 54));
        let mut truncated = URL0_PREFIX.as_bytes().to_vec();
        truncated.extend_from_slice(b"NEXT");
        assert_eq!(url0_extent(&truncated), (48, 48));
        let mut short_nul = URL0_PREFIX.as_bytes().to_vec();
        short_nul.push(0);
        assert_eq!(url0_extent(&short_nul), (48, 49));
    }

    #[test]
    fn data_slot_scanning_requires_uniqueness_and_room() {
        // One region: RVA 0x4000 backed by file bytes 0..0x200.
        let mut bytes = vec![0u8; 0x200];
        bytes[0x10..0x10 + ED25519_ANCHOR.len()].copy_from_slice(ED25519_ANCHOR);
        let regions = vec![DataRegion {
            rva: 0x4000,
            start: 0,
            end: 0x200,
        }];
        let overrides = BTreeMap::new();
        assert_eq!(
            resolve_data_slot("ed25519", ED25519_ANCHOR, 32, &regions, &bytes, &overrides).unwrap(),
            0x4010
        );
        bytes[0x80..0x80 + ED25519_ANCHOR.len()].copy_from_slice(ED25519_ANCHOR);
        assert!(
            resolve_data_slot("ed25519", ED25519_ANCHOR, 32, &regions, &bytes, &overrides)
                .unwrap_err()
                .contains("2 locations")
        );
        let mut overrides = BTreeMap::new();
        overrides.insert("ed25519".to_string(), 0x4080);
        assert_eq!(
            resolve_data_slot("ed25519", ED25519_ANCHOR, 32, &regions, &bytes, &overrides).unwrap(),
            0x4080
        );
        overrides.insert("ed25519".to_string(), 0x4000);
        assert!(
            resolve_data_slot("ed25519", ED25519_ANCHOR, 32, &regions, &bytes, &overrides)
                .unwrap_err()
                .contains("refusing")
        );
    }
}
