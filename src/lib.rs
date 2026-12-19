//! ctrscope: from a 3DS CIA to an IDA-ready view of the main code and of every CRO module.
//!
//! Pipeline: `cia` -> `ncch` (header, extended header, ExeFS, RomFS) -> `blz` (code
//! decompression) -> `cro` (module parsing and relocation) -> `analysis` (functions and
//! virtual tables) -> `ida` (mapped images, text maps and IDAPython scripts).

pub mod analysis;
pub mod blz;
pub mod boot;
pub mod build;
pub mod cia;
pub mod cro;
pub mod ctru_table;
pub mod game;
pub mod ida;
pub mod ncch;
pub mod romfs;
pub mod syscalls;

/// Little-endian `u32` at `off`, or an error naming `what` when out of range.
pub fn rd32(d: &[u8], off: usize, what: &str) -> Result<u32, String> {
    d.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| format!("{}: read past end at 0x{:X}", what, off))
}

/// Little-endian `u16` at `off`.
pub fn rd16(d: &[u8], off: usize, what: &str) -> Result<u16, String> {
    d.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| format!("{}: read past end at 0x{:X}", what, off))
}

/// Little-endian `u64` at `off`.
pub fn rd64(d: &[u8], off: usize, what: &str) -> Result<u64, String> {
    d.get(off..off + 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
        .ok_or_else(|| format!("{}: read past end at 0x{:X}", what, off))
}

/// Rounds `v` up to a multiple of `a` (a power of two).
pub fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

/// NUL-terminated string at `off`.
pub fn cstr(d: &[u8], off: usize) -> Result<String, String> {
    let s = d.get(off..).ok_or_else(|| format!("string offset 0x{:X} out of range", off))?;
    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    Ok(String::from_utf8_lossy(&s[..end]).into_owned())
}
