//! Shared synthetic-client fixtures for CLI integration tests.
//!
//! Fixtures contain no client code and must never be launched. They mirror
//! the structural layout the retail recipes expect: `.text` at RVA 0x1000,
//! `.rdata` at the page-aligned end of `.text`, data slots with the original
//! Blizzard anchors, and a VS_VERSIONINFO resource.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

pub const TEXT_SIZE: usize = 0x3000;
pub const RDATA_SIZE: usize = 0x2000;
pub const ENTRY_RVA: usize = 0x1800;
pub const RESOLVER_RVA: usize = 0x1100;
pub const GATE_RVA: usize = 0x1500;
pub const HELPER_RVA: usize = 0x1900;
pub const RESULT_BL_RVA: usize = 0x3500;
pub const RESULT_EDI_RVA: usize = 0x2C00;
pub const ED25519_RVA: usize = 0x4100;
pub const PORTAL_RVA: usize = 0x4200;
pub const URL0_RVA: usize = 0x4300;
pub const URL1_RVA: usize = 0x4400;

fn resource_record(key: &str, value: &[u8], text: bool, child: &[u8]) -> Vec<u8> {
    let mut record = vec![0; 6];
    for unit in key.encode_utf16().chain(Some(0)) {
        record.extend_from_slice(&unit.to_le_bytes());
    }
    record.resize(record.len().next_multiple_of(4), 0);
    record.extend_from_slice(value);
    record.resize(record.len().next_multiple_of(4), 0);
    record.extend_from_slice(child);
    let len = record.len() as u16;
    record[..2].copy_from_slice(&len.to_le_bytes());
    let value_len = if text { value.len() / 2 } else { value.len() } as u16;
    record[2..4].copy_from_slice(&value_len.to_le_bytes());
    record[4..6].copy_from_slice(&u16::from(text).to_le_bytes());
    record
}

fn version_resource(version: &str) -> Vec<u8> {
    let value: Vec<_> = version
        .encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    let value = resource_record("FileVersion", &value, true, &[]);
    let table = resource_record("040904b0", &[], true, &value);
    let strings = resource_record("StringFileInfo", &[], true, &table);
    let mut fixed = vec![0; 52];
    fixed[..4].copy_from_slice(&0xfeef04bdu32.to_le_bytes());
    fixed[4..8].copy_from_slice(&0x10000u32.to_le_bytes());
    let info = resource_record("VS_VERSION_INFO", &fixed, false, &strings);
    let raw_size = (0x60 + info.len()).next_multiple_of(0x200);
    let mut resource = vec![0u8; raw_size];
    for (offset, id, child) in [
        (0, 16u32, 0x80000018u32),
        (0x18, 1, 0x80000030),
        (0x30, 1033, 0x48),
    ] {
        resource[offset + 14..offset + 16].copy_from_slice(&1u16.to_le_bytes());
        resource[offset + 16..offset + 20].copy_from_slice(&id.to_le_bytes());
        resource[offset + 20..offset + 24].copy_from_slice(&child.to_le_bytes());
    }
    resource[0x48..0x4c].copy_from_slice(&(0x7060u32).to_le_bytes());
    resource[0x4c..0x50].copy_from_slice(&(info.len() as u32).to_le_bytes());
    resource[0x60..0x60 + info.len()].copy_from_slice(&info);
    resource
}

/// Write a synthetic retail client (`Wow.exe` + `Wow_loader.dll`) into `dir`.
/// `url0_full` selects the 53-byte+NUL first URL template (68887/69587 style)
/// versus the truncated 48-byte slot without NUL (70961 style).
pub fn synthetic_retail_client(dir: &Path, version: &str, url0_full: bool) -> PathBuf {
    let resource = version_resource(version);
    let rsrc_raw = resource.len();
    let mut bytes = vec![0u8; 0x6400 + rsrc_raw];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[0x86..0x88].copy_from_slice(&4u16.to_le_bytes());
    bytes[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    let optional = &mut bytes[0x98..0x188];
    optional[..2].copy_from_slice(&0x20bu16.to_le_bytes());
    optional[16..20].copy_from_slice(&(ENTRY_RVA as u32).to_le_bytes());
    optional[24..32].copy_from_slice(&0x140000000u64.to_le_bytes());
    optional[32..36].copy_from_slice(&0x1000u32.to_le_bytes());
    optional[36..40].copy_from_slice(&0x200u32.to_le_bytes());
    optional[56..60]
        .copy_from_slice(&((0x7000 + rsrc_raw).next_multiple_of(0x1000) as u32).to_le_bytes());
    optional[60..64].copy_from_slice(&0x400u32.to_le_bytes());
    optional[108..112].copy_from_slice(&16u32.to_le_bytes());
    optional[128..132].copy_from_slice(&0x7000u32.to_le_bytes());
    optional[132..136].copy_from_slice(&(rsrc_raw as u32).to_le_bytes());
    // Section headers: .text, .rdata, .data, .rsrc.
    for (index, (name, vsize, va, rsize, rptr, flags)) in [
        (
            b".text\0\0\0",
            TEXT_SIZE,
            0x1000u32,
            TEXT_SIZE,
            0x400u32,
            0x60000020u32,
        ),
        (
            b".rdata\0\0",
            RDATA_SIZE,
            0x4000,
            RDATA_SIZE,
            0x3400,
            0x40000040,
        ),
        (
            b".data\0\0\0",
            0x1000usize,
            0x6000,
            0x1000usize,
            0x5400,
            0xC0000040,
        ),
        (
            b".rsrc\0\0\0",
            rsrc_raw,
            0x7000,
            rsrc_raw,
            0x6400,
            0x40000040,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x188 + index * 40;
        let section = &mut bytes[at..at + 40];
        section[..8].copy_from_slice(name);
        section[8..12].copy_from_slice(&(vsize as u32).to_le_bytes());
        section[12..16].copy_from_slice(&va.to_le_bytes());
        section[16..20].copy_from_slice(&(rsize as u32).to_le_bytes());
        section[20..24].copy_from_slice(&rptr.to_le_bytes());
        section[36..40].copy_from_slice(&flags.to_le_bytes());
    }
    // On-disk .text is Arxan-encrypted junk; the decrypted dump is separate.
    for byte in &mut bytes[0x400..0x400 + TEXT_SIZE] {
        *byte = 0xCC;
    }
    // .rdata data slots with the original Blizzard anchors.
    let rdata = 0x3400usize;
    bytes[rdata + 0x100..rdata + 0x108]
        .copy_from_slice(&[0x15, 0xd6, 0x18, 0xbd, 0x7d, 0xb5, 0x77, 0xbd]);
    for (byte, index) in bytes[rdata + 0x108..rdata + 0x120].iter_mut().zip(0..) {
        *byte = index;
    }
    bytes[rdata + 0x200..rdata + 0x200 + 19].copy_from_slice(b".actual.battle.net\0");
    let url0 = "https://cn.version.battlenet.com.cn/v2/products/%s/%s";
    if url0_full {
        bytes[rdata + 0x300..rdata + 0x300 + url0.len()].copy_from_slice(url0.as_bytes());
        bytes[rdata + 0x300 + url0.len()] = 0;
    } else {
        bytes[rdata + 0x300..rdata + 0x300 + 48].copy_from_slice(&url0.as_bytes()[..48]);
        bytes[rdata + 0x300 + 48..rdata + 0x300 + 52].copy_from_slice(b"NEXT");
    }
    let url1 = "https://%s.version.battle.net/v2/products/%s/%s";
    bytes[rdata + 0x400..rdata + 0x400 + url1.len()].copy_from_slice(url1.as_bytes());
    bytes[rdata + 0x400 + url1.len()] = 0;
    // .data holds unrelated bytes.
    for byte in &mut bytes[0x5400..0x6400] {
        *byte = 0x55;
    }
    bytes[0x6400..0x6400 + rsrc_raw].copy_from_slice(&resource);
    let path = dir.join("Wow.exe");
    std::fs::write(&path, &bytes).unwrap();
    std::fs::write(dir.join("Wow_loader.dll"), b"synthetic loader bytes").unwrap();
    assert_eq!(
        wow_patcher::platform::extract_version(&path)
            .unwrap()
            .to_string(),
        version
    );
    path
}

/// Decrypted `.text` dump with all five code sites planted once.
pub fn synthetic_text_dump() -> Vec<u8> {
    let mut dump = vec![0x90u8; TEXT_SIZE];
    let pattern =
        wow_patcher::retail_recipe::parse_signature(wow_patcher::retail_recipe::RESOLVER_LONG)
            .unwrap();
    let mut resolver = vec![0x11u8; pattern.len()];
    for (byte, want) in resolver.iter_mut().zip(&pattern) {
        if let Some(want) = want {
            *byte = *want;
        }
    }
    let at = RESOLVER_RVA - 0x1000;
    dump[at..at + resolver.len()].copy_from_slice(&resolver);
    let cmp = [0x81, 0xFA, 0xDA, 0xE2, 0x75, 0x00];
    dump[at + 0x40..at + 0x40 + cmp.len()].copy_from_slice(&cmp);
    let gate = hex::decode("41F6C501745C85ED7416488B0D3C7101018BD5E8").unwrap();
    let at = GATE_RVA - 0x1000;
    dump[at..at + gate.len()].copy_from_slice(&gate);
    let helper = hex::decode("48895C2418574883EC4080795D00488BF9").unwrap();
    let at = HELPER_RVA - 0x1000;
    dump[at..at + helper.len()].copy_from_slice(&helper);
    let bl = hex::decode("32DBEB02B301488BCEFF158B4DF800").unwrap();
    let at = RESULT_BL_RVA - 0x1000;
    dump[at..at + bl.len()].copy_from_slice(&bl);
    let edi = hex::decode("E84A3C0000440FB6F084C00F85E5020000").unwrap();
    let at = RESULT_EDI_RVA - 0x1000;
    dump[at..at + edi.len()].copy_from_slice(&edi);
    dump
}
