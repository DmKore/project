use super::Result;
use crate::platform::Version;
use crate::retail_recipe::{RecipeSpec, Sweep, UrlSlot, builtin_signatures, sha256_hex};

pub(super) struct Recipe {
    pub version: Version,
    pub text_size: usize,
    pub resolver: usize,
    pub gate: usize,
    pub helper: usize,
    pub result_bl: usize,
    pub result_edi: usize,
    pub ed25519: usize,
    pub portal: usize,
    pub urls: [usize; 2],
    pub image_hash: &'static str,
    pub loader_hash: &'static str,
}

pub(super) const RECIPES: [Recipe; 3] = [
    Recipe {
        version: Version {
            major: 12,
            minor: 0,
            patch: 7,
            build: 68887,
        },
        text_size: 0x35c0b4c,
        resolver: 0x33ff200,
        gate: 0x33f5543,
        helper: 0x265fc80,
        result_bl: 0x337105e,
        result_edi: 0x336e721,
        ed25519: 0x35ebf30,
        portal: 0x37cdaa0,
        urls: [0x3993770, 0x39937b0],
        image_hash: "F8F4FDEE3C6FA291FC77F661B0C3F47B633332894223A4997AC167441FBF95FA",
        loader_hash: "D739A6C4B55CBE2960123120358DA82D7AB561DD017D9598C1A262AB6FF567C7",
    },
    Recipe {
        version: Version {
            major: 12,
            minor: 1,
            patch: 0,
            build: 69587,
        },
        text_size: 0x3783b4c,
        resolver: 0x35c1ab0,
        gate: 0x35b7f83,
        helper: 0x27f0380,
        result_bl: 0x28003d6,
        result_edi: 0x27fdac1,
        ed25519: 0x37af250,
        portal: 0x3989578,
        urls: [0x3b4b100, 0x3b4b140],
        image_hash: "B773093EDF986C8085FDC990649BFCB33DF5F692C244BE7FDDF46C49B413923E",
        loader_hash: "BC06969951614D168081F7EBEC9513BBCEFEFFDC483BF0AFCD65915DBB29FFC4",
    },
    Recipe {
        version: Version {
            major: 12,
            minor: 1,
            patch: 5,
            build: 70961,
        },
        text_size: 0x3ac1e7c,
        resolver: 0x38fd4e0,
        gate: 0x38f37b3,
        helper: 0x28b8e20,
        result_bl: 0x28c8e76,
        result_edi: 0x28c6561,
        ed25519: 0x3aed970,
        portal: 0x3ccf2b0,
        urls: [0x3efc098, 0x3efc0d8],
        image_hash: "75EAA7D66A4B02019D120CD9DE4F6ED441A137A3289D49DB95610C0349B4A11C",
        loader_hash: "72F7DACD10F936FBC225624FBBE8B9DADC6B8B4E4A8B32B410C22AD01FFE2E13",
    },
];

impl Recipe {
    pub fn from_version(version: Version) -> Result<&'static Self> {
        RECIPES
            .iter()
            .find(|recipe| recipe.version == version)
            .ok_or_else(|| format!("No verified retail recipe for {version}").into())
    }

    pub fn holds_entry(&self) -> bool {
        matches!(self.version.build, 69587 | 70961)
    }

    pub fn stub_rva(&self) -> usize {
        match self.version.build {
            69587 => 0x3785000,
            70961 => 0x3ac3000,
            _ => super::TEXT_START + self.text_size,
        }
    }

    /// Expand into the shared recipe specification consumed by the runtime.
    /// Values reproduce the verified per-build tables exactly.
    pub fn spec(&self) -> RecipeSpec {
        let sweep = if self.holds_entry() {
            let (entry_rva, rdata_size) = match self.version.build {
                69587 => (0x1d9e10, 0xb5081c),
                70961 => (0x1da9d0, 0xc1f6f2),
                _ => unreachable!("holds_entry covers exactly these builds"),
            };
            Sweep::EntryHold {
                entry_rva,
                rdata_size,
                stub_rva: self.stub_rva(),
            }
        } else {
            Sweep::Split
        };
        // The 70961 first URL slot lost its `%s/%s` tail and NUL (48 bytes);
        // the other verified builds keep the full 53-byte template plus NUL.
        let url0 = if self.version.build == 70961 {
            UrlSlot {
                rva: self.urls[0],
                anchor_len: 48,
                capacity: 48,
            }
        } else {
            UrlSlot {
                rva: self.urls[0],
                anchor_len: 53,
                capacity: 54,
            }
        };
        RecipeSpec {
            version: self.version,
            text_size: self.text_size,
            sites: [
                self.resolver,
                self.gate,
                self.helper,
                self.result_bl,
                self.result_edi,
            ],
            signatures: builtin_signatures(self.version, sweep),
            ed25519: self.ed25519,
            portal: self.portal,
            urls: [
                url0,
                UrlSlot {
                    rva: self.urls[1],
                    anchor_len: 47,
                    capacity: 48,
                },
            ],
            image_hash: self.image_hash.to_string(),
            loader_hash: self.loader_hash.to_string(),
            sweep,
        }
    }
}

pub(super) fn verify_identity(bytes: &[u8], expected: &str, name: &str) -> Result<()> {
    if sha256_hex(bytes) != expected {
        return Err(format!("Unverified {name}: SHA-256 does not match the selected retail recipe; no process started").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_validation_rejects_changed_bytes() {
        let expected = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        assert!(verify_identity(b"abc", expected, "test input").is_ok());
        assert!(verify_identity(b"abd", expected, "test input").is_err());
    }

    #[test]
    fn available_recipes_match_version_dispatch() {
        for recipe in &RECIPES {
            assert!(crate::cmd::launch_strategy::validate_retail_recipe(recipe.version).is_ok());
            assert_eq!(
                Recipe::from_version(recipe.version).unwrap().resolver,
                recipe.resolver
            );
        }
        assert!(Recipe::from_version(Version::new(12, 1, 0, 69588)).is_err());
    }

    #[test]
    fn builtin_specs_reproduce_the_verified_tables() {
        for recipe in &RECIPES {
            let spec = recipe.spec();
            assert_eq!(spec.version, recipe.version);
            assert_eq!(spec.text_size, recipe.text_size);
            assert_eq!(spec.holds_entry(), recipe.holds_entry());
            assert_eq!(spec.stub_rva(), recipe.stub_rva());
            assert_eq!(spec.site("resolver"), Some(recipe.resolver));
            assert_eq!(spec.urls[0].rva, recipe.urls[0]);
            assert_eq!(spec.urls[1].rva, recipe.urls[1]);
            assert_eq!(spec.image_hash, recipe.image_hash);
            assert_eq!(spec.loader_hash, recipe.loader_hash);
            // Split specs cannot pass generic validation (the skip table is
            // build-specific); entry-hold specs must.
            if recipe.holds_entry() {
                spec.validate().unwrap();
            }
        }
        let old = RECIPES[0].spec();
        assert_eq!(old.urls[0].anchor_len, 53);
        assert_eq!(old.urls[0].capacity, 54);
        let new = RECIPES[2].spec();
        assert_eq!(new.urls[0].anchor_len, 48);
        assert_eq!(new.urls[0].capacity, 48);
    }
}
