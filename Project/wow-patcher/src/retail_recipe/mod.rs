//! Retail runtime recipe specifications: the shared, cross-platform half of
//! the retail launch strategy.
//!
//! A recipe pins one exact client build: its version, SHA-256 identities,
//! `.text` layout, five code-site RVAs with their expected decrypted bytes,
//! and the data-slot RVAs rewritten before the process resumes. Built-in
//! recipes are verified by maintainers on real hardware; derived recipes are
//! produced by [`derive`] from a client the operator owns and remain
//! unverified until a live launch succeeds, but pass through the same
//! fail-closed validation chain at runtime.
//!
//! This module deliberately avoids Win32 APIs so recipe derivation and
//! parsing work (and are tested) on every host.

pub mod derive;

use crate::platform::Version;

/// RVA where `.text` starts in every supported retail image.
pub const TEXT_START: usize = 0x1000;

/// Original bytes anchoring the Blizzard Ed25519 public-key slot.
pub const ED25519_ANCHOR: &[u8] = &[0x15, 0xd6, 0x18, 0xbd, 0x7d, 0xb5, 0x77, 0xbd];
/// Original portal-suffix slot, NUL included (19 bytes).
pub const PORTAL_ANCHOR: &[u8] = b".actual.battle.net\0";
/// Stable prefix of the first NGDP version URL (48 bytes).
pub const URL0_PREFIX: &str = "https://cn.version.battlenet.com.cn/v2/products/";
/// Optional tail of the first NGDP version URL on builds that keep it.
pub const URL0_SUFFIX: &str = "%s/%s";
/// Second NGDP version URL template (47 bytes).
pub const URL1_TEMPLATE: &str = "https://%s.version.battle.net/v2/products/%s/%s";

/// The five patched code sites, in canonical order.
pub const SITE_NAMES: [&str; 5] = ["resolver", "gate", "helper", "result_bl", "result_edi"];
/// Minimum signature lengths: each site's runtime patch must be fully
/// covered by validated bytes (detour 13, gate+4 NOP 2, helper 3, BL 2, EDI 7).
pub const SITE_MIN_SIG: [usize; 5] = [13, 6, 3, 2, 7];

/// Certificate file-path resolver prologue (13 bytes). Also the detour size.
pub const RESOLVER_PROLOGUE: &str = "48 89 5C 24 08 57 48 83 EC 20 48 8B F9";
/// Long resolver signature shared by the 68887/69587 verified recipes.
pub const RESOLVER_LONG: &str = "48 89 5C 24 08 57 48 83 EC 20 48 8B F9 48 ?? ?? 48 ?? ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 ?? ?? ?? ?? ?? ?? 48 ?? ?? 74 ?? 48 ?? CD";
/// `cmp edx, 7725530` — the stable certificate file ID comparison inside the
/// resolver. Used to relocate the function when the long signature drifts.
pub const RESOLVER_FILE_ID_CMP: &str = "81 FA DA E2 75 00";
/// Gate signature with build-specific branch and RIP displacements wildcarded.
pub const GATE_DISCOVERY: &str = "41 F6 C5 01 74 ?? 85 ED 74 ?? 48 8B 0D ?? ?? ?? ?? 8B D5 E8";
/// Zero-return helper prologue (16 bytes, fixed across verified builds).
pub const HELPER_DISCOVERY: &str = "48 89 5C 24 18 57 48 83 EC 40 80 79 5D 00 48 8B F9";
/// BL result site with the IAT-call displacement wildcarded.
pub const RESULT_BL_DISCOVERY: &str = "?? ?? EB 02 B3 01 48 8B CE FF 15 ?? ?? ?? ??";
/// EDI result site with call and branch displacements wildcarded. The
/// `B6 F0 84 C0 0F 85` tail pins the measured instruction boundary the
/// seven-byte patch relies on.
pub const RESULT_EDI_DISCOVERY: &str = "?? ?? ?? ?? ?? ?? ?? B6 F0 84 C0 0F 85 ?? ?? ?? ??";

/// Discovery templates in canonical site order.
pub const DISCOVERY_TEMPLATES: [&str; 5] = [
    RESOLVER_LONG,
    GATE_DISCOVERY,
    HELPER_DISCOVERY,
    RESULT_BL_DISCOVERY,
    RESULT_EDI_DISCOVERY,
];

/// How the code-page preparation sweep handles the Arxan-encrypted `.text`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sweep {
    /// Newer builds (12.1.0+): hold the entry point with `EB FE`, sweep the
    /// whole `.text` from borrowed `.rdata` storage, then restore everything.
    EntryHold {
        entry_rva: usize,
        rdata_size: usize,
        stub_rva: usize,
    },
    /// The 12.0.7.68887 layout: a split sweep skipping 100 fixed pages.
    /// Only the built-in recipe carries the verified skip table; derived
    /// recipes cannot use this layout.
    Split,
}

/// One NGDP version-URL slot: where it lives, how many original template
/// bytes anchor it, and the total writable capacity including any NUL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UrlSlot {
    pub rva: usize,
    pub anchor_len: usize,
    pub capacity: usize,
}

impl UrlSlot {
    /// The original template this slot anchors against.
    pub fn template(index: usize) -> &'static str {
        match index {
            0 => "https://cn.version.battlenet.com.cn/v2/products/%s/%s",
            _ => URL1_TEMPLATE,
        }
    }

    /// Original anchor bytes for this slot.
    pub fn anchor(&self, index: usize) -> &'static [u8] {
        &Self::template(index).as_bytes()[..self.anchor_len]
    }
}

/// A complete, owned recipe for one exact client build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipeSpec {
    pub version: Version,
    pub text_size: usize,
    /// Code-site RVAs in canonical order (see [`SITE_NAMES`]).
    pub sites: [usize; 5],
    /// Expected decrypted bytes at each site, hex with `??` wildcards allowed.
    pub signatures: [String; 5],
    pub ed25519: usize,
    pub portal: usize,
    pub urls: [UrlSlot; 2],
    pub image_hash: String,
    pub loader_hash: String,
    pub sweep: Sweep,
}

impl RecipeSpec {
    pub fn site(&self, name: &str) -> Option<usize> {
        SITE_NAMES
            .iter()
            .position(|&n| n == name)
            .map(|i| self.sites[i])
    }

    pub fn holds_entry(&self) -> bool {
        matches!(self.sweep, Sweep::EntryHold { .. })
    }

    pub fn stub_rva(&self) -> usize {
        match self.sweep {
            Sweep::EntryHold { stub_rva, .. } => stub_rva,
            // Split-sweep builds run the reader from the exact virtual end
            // of .text, not the next page boundary (verified on 68887).
            Sweep::Split => TEXT_START + self.text_size,
        }
    }

    /// Structural validation. Identity (hash) and live-byte checks happen at
    /// launch; this catches malformed or internally inconsistent specs early.
    pub fn validate(&self) -> Result<(), String> {
        if self.version.major < 12 || self.version.build == 0 {
            return Err(format!(
                "Recipe version {} is not a retail 12.x+ build",
                self.version
            ));
        }
        if self.text_size == 0 {
            return Err("text_size must be non-zero".into());
        }
        let text_end = TEXT_START + self.text_size;
        for (i, &rva) in self.sites.iter().enumerate() {
            if rva < TEXT_START || rva >= text_end {
                return Err(format!(
                    "{} RVA 0x{rva:X} lies outside .text",
                    SITE_NAMES[i]
                ));
            }
            let sig = parse_signature(&self.signatures[i])
                .map_err(|e| format!("{} signature: {e}", SITE_NAMES[i]))?;
            if sig.len() < SITE_MIN_SIG[i] {
                return Err(format!(
                    "{} signature covers {} bytes; the runtime patch needs at least {}",
                    SITE_NAMES[i],
                    sig.len(),
                    SITE_MIN_SIG[i]
                ));
            }
            if rva + sig.len() > text_end {
                return Err(format!(
                    "{} signature extends past the end of .text",
                    SITE_NAMES[i]
                ));
            }
        }
        for (index, slot) in self.urls.iter().enumerate() {
            let template_len = UrlSlot::template(index).len();
            let valid_anchor = if index == 0 {
                slot.anchor_len == URL0_PREFIX.len() || slot.anchor_len == template_len
            } else {
                slot.anchor_len == template_len
            };
            if !valid_anchor {
                return Err(format!(
                    "url{index} anchor_len {} does not match a known template extent",
                    slot.anchor_len
                ));
            }
            if slot.capacity < slot.anchor_len || slot.capacity > slot.anchor_len + 1 {
                return Err(format!(
                    "url{index} capacity {} must equal anchor_len or anchor_len + 1",
                    slot.capacity
                ));
            }
        }
        for (name, hash) in [
            ("image_hash", &self.image_hash),
            ("loader_hash", &self.loader_hash),
        ] {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("{name} must be 64 hex characters"));
            }
        }
        match self.sweep {
            Sweep::EntryHold {
                entry_rva,
                rdata_size,
                stub_rva,
            } => {
                if stub_rva != text_end.next_multiple_of(0x1000) {
                    return Err(format!(
                        "stub_rva 0x{stub_rva:X} must be the page-aligned end of .text (0x{:X})",
                        text_end.next_multiple_of(0x1000)
                    ));
                }
                if entry_rva < TEXT_START || entry_rva + 64 > text_end {
                    return Err("entry_rva must lie inside .text with 64 readable bytes".into());
                }
                if rdata_size == 0 {
                    return Err("rdata_size must be non-zero".into());
                }
            }
            Sweep::Split => {
                return Err(
                    "Split-sweep recipes require the verified 68887 skip table; \
                     derive-recipe only produces entry-hold recipes"
                        .into(),
                );
            }
        }
        Ok(())
    }

    /// Serialize to the plain-text recipe format (format 1).
    pub fn serialize(&self) -> String {
        let mut out = String::from(
            "# wow-patcher retail recipe (format 1)\n\
             # Derived recipes are UNVERIFIED until a live launch succeeds.\n\
             # Identity hashes and decrypted-code signatures are still enforced.\n\
             format = 1\n",
        );
        let mut line = |key: &str, value: String| {
            out.push_str(key);
            out.push_str(" = ");
            out.push_str(&value);
            out.push('\n');
        };
        line("version", self.version.to_string());
        line("text_size", format!("0x{:X}", self.text_size));
        for (i, &name) in SITE_NAMES.iter().enumerate() {
            line(name, format!("0x{:X}", self.sites[i]));
        }
        line("ed25519", format!("0x{:X}", self.ed25519));
        line("portal", format!("0x{:X}", self.portal));
        for (index, slot) in self.urls.iter().enumerate() {
            line(&format!("url{index}_rva"), format!("0x{:X}", slot.rva));
            line(
                &format!("url{index}_anchor_len"),
                slot.anchor_len.to_string(),
            );
            line(&format!("url{index}_capacity"), slot.capacity.to_string());
        }
        match self.sweep {
            Sweep::EntryHold {
                entry_rva,
                rdata_size,
                stub_rva,
            } => {
                line("sweep", "entry-hold".into());
                line("entry_rva", format!("0x{entry_rva:X}"));
                line("rdata_size", format!("0x{rdata_size:X}"));
                line("stub_rva", format!("0x{stub_rva:X}"));
            }
            Sweep::Split => line("sweep", "split".into()),
        }
        line("image_hash", self.image_hash.clone());
        line("loader_hash", self.loader_hash.clone());
        for (i, &name) in SITE_NAMES.iter().enumerate() {
            line(&format!("{name}_sig"), self.signatures[i].clone());
        }
        out
    }

    /// Parse the plain-text recipe format. Strict: unknown keys, duplicate
    /// keys, missing keys, and malformed values are all errors.
    pub fn parse(text: &str) -> Result<Self, String> {
        use std::collections::BTreeMap;
        let mut fields: BTreeMap<String, (usize, String)> = BTreeMap::new();
        for (index, raw) in text.lines().enumerate() {
            let number = index + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("line {number}: expected 'key = value'"))?;
            let key = key.trim();
            let value = value.trim();
            if fields
                .insert(key.to_string(), (number, value.to_string()))
                .is_some()
            {
                return Err(format!("line {number}: duplicate key '{key}'"));
            }
        }
        fn usize_value(key: &str, entry: (usize, String)) -> Result<usize, String> {
            let (number, value) = entry;
            parse_usize(&value).map_err(|e| format!("line {number}: {key}: {e}"))
        }
        let mut take = |key: &str| -> Result<(usize, String), String> {
            fields
                .remove(key)
                .ok_or_else(|| format!("missing required key '{key}'"))
        };
        let format_version = usize_value("format", take("format")?)?;
        if format_version != 1 {
            return Err(format!("unsupported recipe format {format_version}"));
        }
        let version_text = take("version")?.1;
        let version = parse_version(&version_text)
            .ok_or_else(|| format!("version '{version_text}' must be major.minor.patch.build"))?;
        let text_size = usize_value("text_size", take("text_size")?)?;
        let mut sites = [0usize; 5];
        for (i, &name) in SITE_NAMES.iter().enumerate() {
            sites[i] = usize_value(name, take(name)?)?;
        }
        let ed25519 = usize_value("ed25519", take("ed25519")?)?;
        let portal = usize_value("portal", take("portal")?)?;
        let mut urls = [UrlSlot {
            rva: 0,
            anchor_len: 0,
            capacity: 0,
        }; 2];
        for (index, slot) in urls.iter_mut().enumerate() {
            let key = format!("url{index}_rva");
            slot.rva = usize_value(&key, take(&key)?)?;
            let key = format!("url{index}_anchor_len");
            slot.anchor_len = usize_value(&key, take(&key)?)?;
            let key = format!("url{index}_capacity");
            slot.capacity = usize_value(&key, take(&key)?)?;
        }
        let sweep_kind = take("sweep")?.1;
        let sweep = match sweep_kind.as_str() {
            "entry-hold" => {
                let entry_rva = usize_value("entry_rva", take("entry_rva")?)?;
                let rdata_size = usize_value("rdata_size", take("rdata_size")?)?;
                let stub_rva = usize_value("stub_rva", take("stub_rva")?)?;
                Sweep::EntryHold {
                    entry_rva,
                    rdata_size,
                    stub_rva,
                }
            }
            other => {
                return Err(format!(
                    "unsupported sweep '{other}'; format 1 recipes must use 'entry-hold'"
                ));
            }
        };
        let image_hash = take("image_hash")?.1.to_ascii_uppercase();
        let loader_hash = take("loader_hash")?.1.to_ascii_uppercase();
        let mut signatures = [const { String::new() }; 5];
        for (i, &name) in SITE_NAMES.iter().enumerate() {
            let sig = take(&format!("{name}_sig"))?.1;
            parse_signature(&sig).map_err(|e| format!("{name}_sig: {e}"))?;
            signatures[i] = normalize_signature(&sig);
        }
        if let Some((key, (number, _))) = fields.iter().next() {
            return Err(format!("line {number}: unknown key '{key}'"));
        }
        let spec = Self {
            version,
            text_size,
            sites,
            signatures,
            ed25519,
            portal,
            urls,
            image_hash,
            loader_hash,
            sweep,
        };
        spec.validate()?;
        Ok(spec)
    }
}

/// Parse a dotted four-component version string.
pub fn parse_version(text: &str) -> Option<Version> {
    let mut parts = text.split('.');
    let major = parts.next()?.trim().parse().ok()?;
    let minor = parts.next()?.trim().parse().ok()?;
    let patch = parts.next()?.trim().parse().ok()?;
    let build = parts.next()?.trim().parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Version::new(major, minor, patch, build))
}

/// Parse `0x`-prefixed hex or decimal into usize.
pub fn parse_usize(text: &str) -> Result<usize, String> {
    let value = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16)
    } else {
        text.parse::<usize>()
    };
    value.map_err(|_| format!("'{text}' is not a valid non-negative integer"))
}

/// Parse a hex signature with `??` wildcards into byte options.
pub fn parse_signature(signature: &str) -> Result<Vec<Option<u8>>, String> {
    let mut pattern = Vec::new();
    for token in signature.split_whitespace() {
        if token == "??" {
            pattern.push(None);
        } else {
            let byte = u8::from_str_radix(token, 16)
                .map_err(|_| format!("'{token}' is not a hex byte or '??'"))?;
            pattern.push(Some(byte));
        }
    }
    if pattern.is_empty() {
        return Err("signature is empty".into());
    }
    Ok(pattern)
}

/// Uppercase, single-spaced signature text.
pub fn normalize_signature(signature: &str) -> String {
    signature
        .split_whitespace()
        .map(str::to_ascii_uppercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether `bytes` matches a parsed signature exactly (length and literals).
pub fn signature_matches(bytes: &[u8], pattern: &[Option<u8>]) -> bool {
    bytes.len() == pattern.len()
        && bytes
            .iter()
            .zip(pattern)
            .all(|(&byte, expected)| expected.is_none_or(|want| want == byte))
}

/// All offsets in `haystack` where the signature matches.
pub fn scan_all(haystack: &[u8], signature: &str) -> Result<Vec<usize>, String> {
    let pattern = parse_signature(signature)?;
    if pattern.len() > haystack.len() {
        return Ok(Vec::new());
    }
    Ok(haystack
        .windows(pattern.len())
        .enumerate()
        .filter(|(_, window)| signature_matches(window, &pattern))
        .map(|(offset, _)| offset)
        .collect())
}

/// The single offset where the signature matches; ambiguity is an error.
pub fn scan_unique(haystack: &[u8], signature: &str, what: &str) -> Result<usize, String> {
    let hits = scan_all(haystack, signature)?;
    match hits.len() {
        1 => Ok(hits[0]),
        0 => Err(format!(
            "{what}: signature not found; the build needs manual reverse engineering \
             (see docs/src/howto-new-retail-build.md)"
        )),
        _ => Err(format!(
            "{what}: signature matches {} locations ({}); pass --set to pick the verified one",
            hits.len(),
            hits.iter()
                .map(|h| format!("0x{:X}", TEXT_START + h))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// Concrete signature bytes at a dump offset, as uppercase hex.
pub fn concrete_signature(dump: &[u8], offset: usize, len: usize) -> Result<String, String> {
    let bytes = dump
        .get(offset..offset + len)
        .ok_or_else(|| format!("signature at offset 0x{offset:X} extends past the dump"))?;
    Ok(bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" "))
}

/// SHA-256 as uppercase hex, portable across hosts (also used by the runtime
/// identity check so derivation and verification share one implementation).
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(bytes);
    hash.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join("")
}

/// Runtime signature table for the built-in verified recipes, preserved
/// byte-for-byte from the original retail runtime.
pub fn builtin_signatures(version: Version, sweep: Sweep) -> [String; 5] {
    let holds_entry = matches!(sweep, Sweep::EntryHold { .. });
    if version.build == 70961 {
        return [
            RESOLVER_PROLOGUE.into(),
            "41 F6 C5 01 74 5C".into(),
            "48 89 5C".into(),
            "32 DB".into(),
            "E8 4A 3C 00 00 44 0F".into(),
        ];
    }
    [
        RESOLVER_LONG.into(),
        if holds_entry {
            "41 F6 C5 01 74 5C 85 ED 74 16 48 8B 0D 3C 71 01 01 8B D5 E8".into()
        } else {
            GATE_DISCOVERY.into()
        },
        HELPER_DISCOVERY.into(),
        if holds_entry {
            "32 DB EB 02 B3 01 48 8B CE FF 15 8B 4D F8 00".into()
        } else {
            "?? ?? EB 02 B3 01 48 8B CE FF 15 FB 10 25 00".into()
        },
        if holds_entry {
            "E8 4A 3C 00 00 44 0F B6 F0 84 C0 0F 85 E5 02 00 00".into()
        } else {
            "?? ?? ?? ?? ?? ?? ?? B6 F0 84 C0 0F 85 ED 02 00 00".into()
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> RecipeSpec {
        RecipeSpec {
            version: Version::new(12, 1, 7, 71423),
            text_size: 0x4000,
            sites: [0x1100, 0x1200, 0x1300, 0x1400, 0x1500],
            signatures: [
                concrete_signature(&[0x48; 64], 0, 13).unwrap(),
                concrete_signature(&[0x41; 64], 0, 20).unwrap(),
                concrete_signature(&[0x48; 64], 0, 16).unwrap(),
                concrete_signature(&[0x32; 64], 0, 15).unwrap(),
                concrete_signature(&[0xE8; 64], 0, 17).unwrap(),
            ],
            ed25519: 0x6000,
            portal: 0x6100,
            urls: [
                UrlSlot {
                    rva: 0x6200,
                    anchor_len: 53,
                    capacity: 54,
                },
                UrlSlot {
                    rva: 0x6300,
                    anchor_len: 47,
                    capacity: 48,
                },
            ],
            image_hash: "A".repeat(64),
            loader_hash: "B".repeat(64),
            sweep: Sweep::EntryHold {
                entry_rva: 0x2000,
                rdata_size: 0x1000,
                stub_rva: 0x5000,
            },
        }
    }

    #[test]
    fn recipe_text_round_trips() {
        let spec = sample();
        spec.validate().unwrap();
        let text = spec.serialize();
        assert_eq!(RecipeSpec::parse(&text).unwrap(), spec);
    }

    #[test]
    fn parser_rejects_malformed_files() {
        let spec = sample();
        let good = spec.serialize();
        assert!(RecipeSpec::parse("").is_err());
        assert!(RecipeSpec::parse(&good.replace("format = 1", "format = 2")).is_err());
        assert!(RecipeSpec::parse(&good.replace("sweep = entry-hold", "sweep = split")).is_err());
        assert!(RecipeSpec::parse(&format!("{good}extra_key = 1\n")).is_err());
        assert!(RecipeSpec::parse(&format!("{good}portal = 0x1\n")).is_err());
        assert!(
            RecipeSpec::parse(&good.replace("version = 12.1.7.71423", "version = 12.1.7")).is_err()
        );
        assert!(RecipeSpec::parse(&good.replace("image_hash = ", "image_hash = ZZ")).is_err());
        assert!(RecipeSpec::parse(&good.replace("resolver_sig = ", "resolver_sig = QQ ")).is_err());
        let mut missing = good.clone();
        let line = good.lines().find(|l| l.starts_with("gate = ")).unwrap();
        missing = missing.replace(&format!("{line}\n"), "");
        assert!(RecipeSpec::parse(&missing).unwrap_err().contains("gate"));
    }

    #[test]
    fn validation_enforces_layout_and_patch_coverage() {
        let mut spec = sample();
        spec.sweep = Sweep::Split;
        assert!(spec.validate().is_err());
        let mut spec = sample();
        spec.sites[0] = 0x500; // below .text
        assert!(spec.validate().is_err());
        let mut spec = sample();
        spec.signatures[0] = "48 89".into(); // shorter than the 13-byte detour
        assert!(spec.validate().is_err());
        let mut spec = sample();
        spec.sweep = Sweep::EntryHold {
            entry_rva: 0x2000,
            rdata_size: 0x1000,
            stub_rva: 0x6000, // not the page-aligned end of .text
        };
        assert!(spec.validate().is_err());
        let mut spec = sample();
        spec.urls[0].anchor_len = 40; // not a known extent
        assert!(spec.validate().is_err());
        let mut spec = sample();
        spec.version = Version::new(11, 2, 7, 65299);
        assert!(spec.validate().is_err());
    }

    #[test]
    fn scanner_finds_unique_matches_and_rejects_ambiguity() {
        let mut haystack = vec![0u8; 0x100];
        haystack[0x40..0x44].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(scan_unique(&haystack, "DE AD ?? EF", "test").unwrap(), 0x40);
        haystack[0x80..0x84].copy_from_slice(&[0xDE, 0xAD, 0x00, 0xEF]);
        let err = scan_unique(&haystack, "DE AD ?? EF", "test").unwrap_err();
        assert!(err.contains("2 locations"));
        assert!(err.contains("0x1040"));
        assert!(
            scan_unique(&haystack, "01 02 03", "test")
                .unwrap_err()
                .contains("not found")
        );
    }

    #[test]
    fn signatures_require_full_length_and_literal_bytes() {
        let pattern = parse_signature("48 ?? C3").unwrap();
        assert!(signature_matches(&[0x48, 0xFF, 0xC3], &pattern));
        assert!(!signature_matches(&[0x49, 0xFF, 0xC3], &pattern));
        assert!(!signature_matches(&[0x48, 0xFF], &pattern));
        assert!(!signature_matches(&[0x48, 0xFF, 0xC3, 0x90], &pattern));
        assert!(parse_signature("").is_err());
        assert!(parse_signature("48 ZZ").is_err());
    }

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b"abc"),
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        );
        assert_eq!(
            sha256_hex(b""),
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        );
    }

    #[test]
    fn url_templates_have_the_measured_lengths() {
        assert_eq!(URL0_PREFIX.len(), 48);
        assert_eq!(UrlSlot::template(0).len(), 53);
        assert_eq!(URL1_TEMPLATE.len(), 47);
        assert_eq!(PORTAL_ANCHOR.len(), 19);
    }

    #[test]
    fn builtin_signature_table_preserves_the_verified_styles() {
        let old = builtin_signatures(Version::new(12, 0, 7, 68887), Sweep::Split);
        assert!(old[1].contains("74 ??"));
        assert!(old[3].ends_with("FB 10 25 00"));
        let mid = builtin_signatures(
            Version::new(12, 1, 0, 69587),
            Sweep::EntryHold {
                entry_rva: 0x1d9e10,
                rdata_size: 0xb5081c,
                stub_rva: 0x3785000,
            },
        );
        assert!(mid[1].contains("3C 71 01 01"));
        assert!(mid[3].ends_with("8B 4D F8 00"));
        let new = builtin_signatures(
            Version::new(12, 1, 5, 70961),
            Sweep::EntryHold {
                entry_rva: 0x1da9d0,
                rdata_size: 0xc1f6f2,
                stub_rva: 0x3ac3000,
            },
        );
        assert_eq!(new[1], "41 F6 C5 01 74 5C");
        assert_eq!(new[2], "48 89 5C");
        assert_eq!(new[4], "E8 4A 3C 00 00 44 0F");
    }
}
