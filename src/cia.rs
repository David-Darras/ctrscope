//! CIA container: finds the content chunks. Only already-decrypted contents are supported.

use crate::{align_up, rd16, rd32, rd64};

/// One content chunk of the CIA.
#[derive(Debug, Clone)]
pub struct Content {
    pub id: u32,
    pub index: u16,
    pub kind: u16,
    pub size: u64,
    /// Offset of the chunk inside the CIA file.
    pub offset: usize,
}

/// A parsed CIA: title id plus the list of contents.
#[derive(Debug)]
pub struct Cia {
    pub title_id: u64,
    pub contents: Vec<Content>,
}

fn be32(d: &[u8], off: usize) -> Result<u32, String> {
    d.get(off..off + 4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| "CIA: truncated TMD".to_string())
}

fn be16(d: &[u8], off: usize) -> Result<u16, String> {
    d.get(off..off + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .ok_or_else(|| "CIA: truncated TMD".to_string())
}

/// Parses the CIA header and the title metadata (TMD).
pub fn parse(d: &[u8]) -> Result<Cia, String> {
    let hdr = rd32(d, 0, "CIA header size")? as usize;
    if hdr != 0x2020 {
        return Err(format!("not a CIA file (header size 0x{:X})", hdr));
    }
    let cert = rd32(d, 8, "cert size")? as usize;
    let ticket = rd32(d, 12, "ticket size")? as usize;
    let tmd = rd32(d, 16, "tmd size")? as usize;
    let off_cert = align_up(hdr, 64);
    let off_ticket = align_up(off_cert + cert, 64);
    let off_tmd = align_up(off_ticket + ticket, 64);
    let off_content = align_up(off_tmd + tmd, 64);

    // TMD: signature block depends on the signature type.
    let sig_type = be32(d, off_tmd)?;
    let sig_len = match sig_type {
        0x10000 | 0x10003 => 0x200 + 0x3C,
        0x10001 | 0x10004 => 0x100 + 0x3C,
        0x10002 | 0x10005 => 0x3C + 0x40,
        other => return Err(format!("unknown TMD signature type 0x{:X}", other)),
    };
    let t = off_tmd + 4 + sig_len; // TMD header
    let title_id = {
        let hi = be32(d, t + 0x4C)? as u64;
        let lo = be32(d, t + 0x50)? as u64;
        (hi << 32) | lo
    };
    let count = be16(d, t + 0x9E)? as usize;
    let chunks = t + 0xC4 + 0x900;
    let mut contents = Vec::new();
    let mut offset = off_content;
    for i in 0..count {
        let c = chunks + i * 0x30;
        let size = d
            .get(c + 8..c + 16)
            .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
            .ok_or("CIA: truncated content records")?;
        contents.push(Content {
            id: be32(d, c)?,
            index: be16(d, c + 4)?,
            kind: be16(d, c + 6)?,
            size,
            offset,
        });
        offset += align_up(size as usize, 0x10);
    }
    let _ = (rd16, rd64); // helpers kept for symmetry with other modules
    Ok(Cia { title_id, contents })
}

impl Cia {
    /// Bytes of the content with the given index; fails when it is encrypted or truncated.
    pub fn content<'a>(&self, d: &'a [u8], index: u16) -> Result<&'a [u8], String> {
        let c = self
            .contents
            .iter()
            .find(|c| c.index == index)
            .ok_or_else(|| format!("CIA has no content with index {}", index))?;
        if c.kind & 1 != 0 {
            return Err("this CIA content is encrypted; decrypt it first (only decrypted CIA files are supported)".into());
        }
        d.get(c.offset..c.offset + c.size as usize)
            .ok_or_else(|| "CIA content is truncated".to_string())
    }
}
