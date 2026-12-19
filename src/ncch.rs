//! NCCH container: header, extended header (code layout), ExeFS and RomFS regions.

use crate::{blz, rd16, rd32, romfs};

const UNIT: usize = 0x200;

/// One code section described by the extended header.
#[derive(Debug, Clone, Copy)]
pub struct CodeSection {
    pub addr: u32,
    pub pages: u32,
    pub size: u32,
}

/// Parsed NCCH content.
pub struct Ncch<'a> {
    data: &'a [u8],
    pub title_id: u64,
    pub product_code: String,
    pub name: String,
    pub version: u16,
    pub exheader: &'a [u8],
    pub code_compressed: bool,
    pub text: CodeSection,
    pub ro: CodeSection,
    pub data_sec: CodeSection,
    pub bss_size: u32,
    exefs: &'a [u8],
    romfs: &'a [u8],
}

impl<'a> Ncch<'a> {
    pub fn parse(d: &'a [u8]) -> Result<Ncch<'a>, String> {
        if d.get(0x100..0x104) != Some(b"NCCH") {
            return Err("content is not an NCCH".into());
        }
        let flags = d.get(0x188..0x190).ok_or("NCCH header truncated")?;
        if flags[7] & 4 == 0 {
            return Err("NCCH is encrypted; decrypt it first".into());
        }
        let title_id = u64::from_le_bytes(d[0x108..0x110].try_into().unwrap());
        let product_code = String::from_utf8_lossy(&d[0x150..0x160]).trim_end_matches('\0').to_string();
        let version = rd16(d, 0x112, "version")?;
        let ex_size = rd32(d, 0x180, "exheader size")? as usize;
        let exheader = d.get(0x200..0x200 + 0x400).ok_or("extended header truncated")?;
        let _ = ex_size;
        let section = |o: usize| -> Result<CodeSection, String> {
            Ok(CodeSection {
                addr: rd32(exheader, o, "code section")?,
                pages: rd32(exheader, o + 4, "code section")?,
                size: rd32(exheader, o + 8, "code section")?,
            })
        };
        let name = String::from_utf8_lossy(&exheader[0..8]).trim_end_matches('\0').to_string();
        let region = |off_at: usize, size_at: usize| -> Result<&'a [u8], String> {
            let off = rd32(d, off_at, "region offset")? as usize * UNIT;
            let size = rd32(d, size_at, "region size")? as usize * UNIT;
            if size == 0 {
                return Ok(&d[0..0]);
            }
            d.get(off..off + size).ok_or_else(|| "NCCH region is truncated".to_string())
        };
        Ok(Ncch {
            data: d,
            title_id,
            product_code,
            name,
            version,
            exheader,
            code_compressed: exheader[0x0D] & 1 != 0,
            text: section(0x10)?,
            ro: section(0x20)?,
            data_sec: section(0x30)?,
            bss_size: rd32(exheader, 0x3C, "bss size")?,
            exefs: region(0x1A0, 0x1A4)?,
            romfs: region(0x1B0, 0x1B4)?,
        })
    }

    /// Files of the ExeFS as (name, bytes).
    pub fn exefs_files(&self) -> Result<Vec<(String, &'a [u8])>, String> {
        let e = self.exefs;
        if e.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for i in 0..10 {
            let o = i * 16;
            let raw = e.get(o..o + 8).ok_or("ExeFS header truncated")?;
            if raw[0] == 0 {
                continue;
            }
            let name = String::from_utf8_lossy(raw).trim_end_matches('\0').to_string();
            let off = rd32(e, o + 8, "ExeFS entry")? as usize;
            let size = rd32(e, o + 12, "ExeFS entry")? as usize;
            let bytes = e
                .get(0x200 + off..0x200 + off + size)
                .ok_or_else(|| format!("ExeFS file {} is truncated", name))?;
            out.push((name, bytes));
        }
        Ok(out)
    }

    /// The decompressed `.code` file: text, read-only data and data sections, page aligned.
    pub fn code(&self) -> Result<Vec<u8>, String> {
        let files = self.exefs_files()?;
        let (_, raw) = files.iter().find(|(n, _)| n == ".code").ok_or("ExeFS has no .code file")?;
        if self.code_compressed {
            blz::decompress(raw)
        } else {
            Ok(raw.to_vec())
        }
    }

    /// The RomFS level 3 file system.
    pub fn romfs(&self) -> Result<romfs::RomFs<'a>, String> {
        if self.romfs.is_empty() {
            return Err("this NCCH has no RomFS".into());
        }
        romfs::RomFs::parse(self.romfs)
    }

    pub fn raw(&self) -> &'a [u8] {
        self.data
    }
}
