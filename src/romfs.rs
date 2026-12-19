//! RomFS: IVFC wrapper and the level 3 directory/file tables.

use crate::{align_up, rd32, rd64};

/// A file inside the RomFS.
#[derive(Debug, Clone)]
pub struct RomFile {
    /// Full path, `/`-separated, without leading slash.
    pub path: String,
    pub offset: usize,
    pub size: usize,
}

pub struct RomFs<'a> {
    l3: &'a [u8],
    data_off: usize,
    pub files: Vec<RomFile>,
}

fn utf16(d: &[u8], off: usize, bytes: usize) -> Result<String, String> {
    let s = d.get(off..off + bytes).ok_or("RomFS name out of range")?;
    let units: Vec<u16> = s.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Ok(String::from_utf16_lossy(&units))
}

impl<'a> RomFs<'a> {
    pub fn parse(d: &'a [u8]) -> Result<RomFs<'a>, String> {
        if d.get(0..4) != Some(b"IVFC") {
            return Err("RomFS has no IVFC header".into());
        }
        let master = rd32(d, 8, "IVFC master hash size")? as usize;
        let l3_size = rd64(d, 0x44, "IVFC level 3 size")? as usize;
        let l3_block = 1usize << rd32(d, 0x4C, "IVFC level 3 block")?;
        let l3_off = align_up(0x60 + master, l3_block);
        let l3 = d
            .get(l3_off..l3_off + l3_size)
            .ok_or("RomFS level 3 is truncated")?;
        if rd32(l3, 0, "level 3 header")? != 0x28 {
            return Err("unexpected RomFS level 3 header".into());
        }
        let dir_meta = rd32(l3, 0x0C, "dir meta")? as usize;
        let file_meta = rd32(l3, 0x1C, "file meta")? as usize;
        let data_off = rd32(l3, 0x24, "file data")? as usize;
        let mut files = Vec::new();
        Self::walk_dir(l3, dir_meta, file_meta, data_off, 0, String::new(), &mut files, 0)?;
        Ok(RomFs { l3, data_off, files })
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_dir(
        l3: &[u8],
        dir_meta: usize,
        file_meta: usize,
        data_off: usize,
        dir: usize,
        prefix: String,
        out: &mut Vec<RomFile>,
        depth: usize,
    ) -> Result<(), String> {
        if depth > 64 {
            return Err("RomFS directory nesting is too deep".into());
        }
        let d = dir_meta + dir;
        let child_dir = rd32(l3, d + 8, "dir entry")?;
        let child_file = rd32(l3, d + 12, "dir entry")?;
        // files of this directory
        let mut f = child_file;
        while f != 0xFFFF_FFFF {
            let e = file_meta + f as usize;
            let sibling = rd32(l3, e + 4, "file entry")?;
            let off = rd64(l3, e + 8, "file entry")? as usize;
            let size = rd64(l3, e + 16, "file entry")? as usize;
            let nlen = rd32(l3, e + 0x1C, "file entry")? as usize;
            let name = utf16(l3, e + 0x20, nlen)?;
            out.push(RomFile { path: format!("{}{}", prefix, name), offset: data_off + off, size });
            f = sibling;
        }
        // sub directories
        let mut c = child_dir;
        while c != 0xFFFF_FFFF {
            let e = dir_meta + c as usize;
            let sibling = rd32(l3, e + 4, "dir entry")?;
            let nlen = rd32(l3, e + 0x14, "dir entry")? as usize;
            let name = utf16(l3, e + 0x18, nlen)?;
            Self::walk_dir(l3, dir_meta, file_meta, data_off, c as usize, format!("{}{}/", prefix, name), out, depth + 1)?;
            c = sibling;
        }
        Ok(())
    }

    /// Bytes of a file.
    pub fn read(&self, f: &RomFile) -> Result<&'a [u8], String> {
        let _ = self.data_off;
        self.l3.get(f.offset..f.offset + f.size).ok_or_else(|| format!("RomFS file {} is truncated", f.path))
    }

    /// Finds a file by exact path.
    pub fn find(&self, path: &str) -> Option<&RomFile> {
        self.files.iter().find(|f| f.path == path)
    }
}
