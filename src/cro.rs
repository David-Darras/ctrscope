//! CRO / CRS module parsing and relocation.
//!
//! A CRO is a relocatable dynamic module. At load time the system copies the file to a base
//! address, copies the data segment right behind it (after a 0x20-byte gap), puts the bss
//! behind the data, then applies the relocation tables. This module reproduces that so the
//! result can be mapped in a disassembler. The CRS (`static.crs`) has the same layout but
//! describes the already-loaded main program: its segment table holds absolute addresses.

use crate::{cstr, rd32};
use std::collections::{HashMap, HashSet};

/// Number of 32-bit fields in the header after the `CRO0` magic.
pub const HEADER_WORDS: usize = 45;
const MAGIC_OFF: usize = 0x80;
/// Gap between the end of the file and the relocated data segment.
pub const DATA_GAP: u32 = 0x20;

// Indexes into the header words (offset 0x84 + 4 * index).
const H_FILE_SIZE: usize = 3;
const H_BSS_SIZE: usize = 4;
const H_ON_LOAD: usize = 7;
const H_ON_EXIT: usize = 8;
const H_ON_UNRESOLVED: usize = 9;
const H_DATA_SIZE: usize = 14;
const H_MODULE_NAME_OFF: usize = 15;
const H_MODULE_NAME_SIZE: usize = 16;
const H_SEG_TABLE: usize = 17;
const H_SEG_NUM: usize = 18;
const H_NAMED_EXPORT: usize = 19;
const H_NAMED_EXPORT_NUM: usize = 20;
const H_INDEXED_EXPORT: usize = 21;
const H_INDEXED_EXPORT_NUM: usize = 22;
const H_IMPORT_MODULE: usize = 27;
const H_IMPORT_MODULE_NUM: usize = 28;
const H_EXTERNAL_PATCH_NUM: usize = 30;
const H_NAMED_IMPORT: usize = 31;
const H_NAMED_IMPORT_NUM: usize = 32;
const H_INTERNAL_PATCH: usize = 41;
const H_INTERNAL_PATCH_NUM: usize = 42;
const H_STATIC_PATCH_NUM: usize = 44;

/// Kind of a segment in the segment table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Ro,
    Data,
    Bss,
}

impl Kind {
    fn from_u32(v: u32) -> Result<Kind, String> {
        Ok(match v {
            0 => Kind::Text,
            1 => Kind::Ro,
            2 => Kind::Data,
            3 => Kind::Bss,
            _ => return Err(format!("unknown segment type {}", v)),
        })
    }
}

/// One entry of the segment table.
#[derive(Debug, Clone, Copy)]
pub struct SegDesc {
    pub off: u32,
    pub size: u32,
    pub kind: Kind,
}

/// A parsed, not yet relocated, module file.
pub struct Cro {
    pub name: String,
    pub file: Vec<u8>,
    pub h: [u32; HEADER_WORDS],
    pub segs: Vec<SegDesc>,
}

/// Virtual addresses of the segments of a module once placed.
#[derive(Debug, Clone)]
pub struct Layout {
    pub seg_va: Vec<u32>,
}

impl Layout {
    /// Address designated by a tag: segment index in the low 4 bits, offset in the rest.
    pub fn tag_va(&self, tag: u32) -> Option<u32> {
        self.seg_va.get((tag & 0xF) as usize).map(|b| b.wrapping_add(tag >> 4))
    }
}

/// What other modules offer to a module being relocated.
pub struct Exports {
    pub layout: Layout,
    pub named: HashMap<String, u32>,
    pub indexed: Vec<u32>,
}

/// A named address found while loading a module.
#[derive(Debug, Clone)]
pub struct Symbol {
    pub addr: u32,
    pub name: String,
}

/// One segment of a relocated module.
#[derive(Debug, Clone)]
pub struct Seg {
    pub name: String,
    pub kind: Kind,
    pub va: u32,
    pub size: u32,
    /// Initialised bytes; empty for bss.
    pub data: Vec<u8>,
}

/// Counters that tell how complete a relocation was.
#[derive(Debug, Default, Clone)]
pub struct RelocStats {
    pub internal: usize,
    pub imports_resolved: usize,
    pub imports_unresolved: usize,
    pub unsupported: usize,
    pub out_of_range: usize,
    pub static_patches_skipped: usize,
}

/// A relocated module, ready to be mapped.
pub struct Image {
    pub name: String,
    pub base: u32,
    pub segs: Vec<Seg>,
    pub symbols: Vec<Symbol>,
    pub comments: Vec<(u32, String)>,
    /// Slots that stay empty because their import could not be resolved.
    pub unresolved_slots: HashSet<u32>,
    pub stats: RelocStats,
}

impl Image {
    /// Segment containing `va`.
    pub fn seg_at(&self, va: u32) -> Option<&Seg> {
        self.segs.iter().find(|s| va >= s.va && (va - s.va) < s.size)
    }

    /// 32-bit word at `va`, if it lies in initialised data.
    pub fn word(&self, va: u32) -> Option<u32> {
        let s = self.seg_at(va)?;
        let o = (va - s.va) as usize;
        s.data.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

fn align8(v: u32) -> u32 {
    (v + 7) & !7
}

impl Cro {
    /// Parses the header and the segment table of a CRO or CRS file.
    pub fn parse(file: Vec<u8>) -> Result<Cro, String> {
        if file.get(MAGIC_OFF..MAGIC_OFF + 4) != Some(b"CRO0") {
            return Err("missing CRO0 magic".into());
        }
        let mut h = [0u32; HEADER_WORDS];
        for (i, w) in h.iter_mut().enumerate() {
            *w = rd32(&file, MAGIC_OFF + 4 + i * 4, "CRO header")?;
        }
        let mut segs = Vec::new();
        for i in 0..h[H_SEG_NUM] as usize {
            let o = h[H_SEG_TABLE] as usize + i * 12;
            segs.push(SegDesc {
                off: rd32(&file, o, "segment table")?,
                size: rd32(&file, o + 4, "segment table")?,
                kind: Kind::from_u32(rd32(&file, o + 8, "segment table")?)?,
            });
        }
        let no = h[H_MODULE_NAME_OFF] as usize;
        let ns = h[H_MODULE_NAME_SIZE] as usize;
        let name = file
            .get(no..no + ns)
            .map(|b| String::from_utf8_lossy(b).trim_end_matches('\0').to_string())
            .ok_or("module name out of range")?;
        Ok(Cro { name, file, h, segs })
    }

    /// Addresses of the segments when the module is loaded at `base`.
    pub fn layout(&self, base: u32) -> Layout {
        let data_va = base.wrapping_add(self.h[H_FILE_SIZE]).wrapping_add(DATA_GAP);
        let bss_va = align8(data_va.wrapping_add(self.h[H_DATA_SIZE]));
        let seg_va = self
            .segs
            .iter()
            .map(|s| match s.kind {
                Kind::Text | Kind::Ro => base.wrapping_add(s.off),
                Kind::Data => data_va,
                Kind::Bss => bss_va,
            })
            .collect();
        Layout { seg_va }
    }

    /// Layout of the static module (CRS): segment offsets already are addresses.
    pub fn static_layout(&self) -> Layout {
        Layout { seg_va: self.segs.iter().map(|s| s.off).collect() }
    }

    /// Size of the module in memory, as the loader accounts for it on the module heap.
    pub fn memory_size(&self) -> u32 {
        self.h[H_FILE_SIZE] + DATA_GAP + self.h[H_DATA_SIZE] + self.h[H_BSS_SIZE] + DATA_GAP
    }

    /// Named exports as (name, tag).
    pub fn named_exports(&self) -> Result<Vec<(String, u32)>, String> {
        let mut out = Vec::new();
        for i in 0..self.h[H_NAMED_EXPORT_NUM] as usize {
            let o = self.h[H_NAMED_EXPORT] as usize + i * 8;
            let name = cstr(&self.file, rd32(&self.file, o, "named export")? as usize)?;
            out.push((name, rd32(&self.file, o + 4, "named export")?));
        }
        Ok(out)
    }

    /// Indexed exports (tags).
    pub fn indexed_exports(&self) -> Result<Vec<u32>, String> {
        (0..self.h[H_INDEXED_EXPORT_NUM] as usize)
            .map(|i| rd32(&self.file, self.h[H_INDEXED_EXPORT] as usize + i * 4, "indexed export"))
            .collect()
    }

    /// What this module offers to others when placed with `layout`.
    pub fn exports(&self, layout: Layout) -> Result<Exports, String> {
        let mut named = HashMap::new();
        for (n, tag) in self.named_exports()? {
            if let Some(va) = layout.tag_va(tag) {
                named.insert(n, va);
            }
        }
        let indexed = self.indexed_exports()?.iter().filter_map(|&t| layout.tag_va(t)).collect();
        Ok(Exports { layout, named, indexed })
    }

    /// Loads the module at `base`: builds its segments and applies the relocation tables.
    ///
    /// `static_exports` describes the main program (`|static|`), `others` the sibling modules
    /// whose base is known. Imports from unknown modules stay unresolved and are reported as
    /// comments on the patched slots.
    pub fn relocate(
        &self,
        base: u32,
        static_exports: Option<&Exports>,
        others: &HashMap<String, Exports>,
    ) -> Result<Image, String> {
        let layout = self.layout(base);
        let mut segs: Vec<Seg> = Vec::new();
        for (i, s) in self.segs.iter().enumerate() {
            let (name, data) = match s.kind {
                Kind::Text => (".text", self.slice(s)?),
                Kind::Ro => (".rodata", self.slice(s)?),
                Kind::Data => (".data", self.slice(s)?),
                Kind::Bss => (".bss", Vec::new()),
            };
            if s.size == 0 {
                continue;
            }
            segs.push(Seg { name: name.to_string(), kind: s.kind, va: layout.seg_va[i], size: s.size, data });
        }
        let mut img = Image {
            name: self.name.clone(),
            base,
            segs,
            symbols: Vec::new(),
            comments: Vec::new(),
            unresolved_slots: HashSet::new(),
            stats: RelocStats::default(),
        };

        // Internal patches: pointers to this module's own segments.
        for i in 0..self.h[H_INTERNAL_PATCH_NUM] as usize {
            let po = self.h[H_INTERNAL_PATCH] as usize + i * 12;
            let tag = rd32(&self.file, po, "internal patch")?;
            let ty = self.file[po + 4];
            let seg_idx = self.file[po + 5] as usize;
            let addend = rd32(&self.file, po + 8, "internal patch")?;
            let target = match layout.tag_va(tag) {
                Some(t) => t,
                None => {
                    img.stats.out_of_range += 1;
                    continue;
                }
            };
            let seg_base = match layout.seg_va.get(seg_idx) {
                Some(b) => *b,
                None => {
                    img.stats.out_of_range += 1;
                    continue;
                }
            };
            img.apply(ty, target, seg_base, addend, true);
        }

        // Imports.
        for i in 0..self.h[H_IMPORT_MODULE_NUM] as usize {
            let o = self.h[H_IMPORT_MODULE] as usize + i * 20;
            let mname = cstr(&self.file, rd32(&self.file, o, "import module")? as usize)?;
            let idx_off = rd32(&self.file, o + 4, "import module")? as usize;
            let idx_num = rd32(&self.file, o + 8, "import module")? as usize;
            let ano_off = rd32(&self.file, o + 12, "import module")? as usize;
            let ano_num = rd32(&self.file, o + 16, "import module")? as usize;
            let src: Option<&Exports> = if mname == "|static|" { static_exports } else { others.get(&mname) };
            for j in 0..ano_num {
                let tag = rd32(&self.file, ano_off + j * 8, "anonymous import")?;
                let po = rd32(&self.file, ano_off + j * 8 + 4, "anonymous import")? as usize;
                let value = src.and_then(|s| s.layout.tag_va(tag));
                let label = format!("import {}:0x{:X}", mname, tag);
                self.apply_chain(&mut img, po, value, &label)?;
            }
            for j in 0..idx_num {
                let index = rd32(&self.file, idx_off + j * 8, "indexed import")? as usize;
                let po = rd32(&self.file, idx_off + j * 8 + 4, "indexed import")? as usize;
                let value = src.and_then(|s| s.indexed.get(index).copied());
                let label = format!("import {}:#{}", mname, index);
                self.apply_chain(&mut img, po, value, &label)?;
            }
        }
        for j in 0..self.h[H_NAMED_IMPORT_NUM] as usize {
            let o = self.h[H_NAMED_IMPORT] as usize + j * 8;
            let name = cstr(&self.file, rd32(&self.file, o, "named import")? as usize)?;
            let po = rd32(&self.file, o + 4, "named import")? as usize;
            let value = static_exports
                .and_then(|s| s.named.get(&name).copied())
                .or_else(|| others.values().find_map(|m| m.named.get(&name).copied()));
            let label = format!("import {}", name);
            self.apply_chain(&mut img, po, value, &label)?;
        }
        img.stats.static_patches_skipped = self.h[H_STATIC_PATCH_NUM] as usize;
        let _ = H_EXTERNAL_PATCH_NUM;

        // Exported names and the three module entry points.
        for (name, tag) in self.named_exports()? {
            if let Some(va) = layout.tag_va(tag) {
                img.symbols.push(Symbol { addr: va, name });
            }
        }
        for (idx, suffix) in [(H_ON_LOAD, "prolog"), (H_ON_EXIT, "epilog"), (H_ON_UNRESOLVED, "unresolved")] {
            let tag = self.h[idx];
            if tag != 0xFFFF_FFFF {
                if let Some(va) = layout.tag_va(tag) {
                    img.symbols.push(Symbol { addr: va, name: format!("{}_{}", self.name, suffix) });
                }
            }
        }
        Ok(img)
    }

    fn slice(&self, s: &SegDesc) -> Result<Vec<u8>, String> {
        let o = s.off as usize;
        self.file
            .get(o..o + s.size as usize)
            .map(|b| b.to_vec())
            .ok_or_else(|| format!("segment at 0x{:X} runs past the end of the file", o))
    }

    /// Follows a chain of external patch entries starting at file offset `po`.
    fn apply_chain(&self, img: &mut Image, mut po: usize, value: Option<u32>, label: &str) -> Result<(), String> {
        let layout = self.layout(img.base);
        loop {
            let tag = rd32(&self.file, po, "patch entry")?;
            let ty = *self.file.get(po + 4).ok_or("patch entry truncated")?;
            let last = *self.file.get(po + 5).ok_or("patch entry truncated")?;
            let addend = rd32(&self.file, po + 8, "patch entry")?;
            match layout.tag_va(tag) {
                None => img.stats.out_of_range += 1,
                Some(target) => match value {
                    Some(v) => {
                        img.apply(ty, target, v, addend, false);
                        img.stats.imports_resolved += 1;
                    }
                    None => {
                        img.stats.imports_unresolved += 1;
                        img.unresolved_slots.insert(target);
                        img.comments.push((target, label.to_string()));
                    }
                },
            }
            if last != 0 {
                break;
            }
            po += 12;
        }
        Ok(())
    }
}

impl Image {
    /// Writes one relocation. `value` is the resolved address, `addend` the entry addend.
    fn apply(&mut self, ty: u8, target: u32, value: u32, addend: u32, internal: bool) {
        let wanted = value.wrapping_add(addend);
        let new = match ty {
            0 => return,
            2 => wanted,
            3 => wanted.wrapping_sub(target),
            10 => {
                // ARM B / BL: keep condition and opcode, rewrite the 24-bit word offset.
                let cur = match self.word(target) {
                    Some(c) => c,
                    None => {
                        self.stats.out_of_range += 1;
                        return;
                    }
                };
                let delta = wanted.wrapping_sub(target).wrapping_sub(8);
                (cur & 0xFF00_0000) | ((delta >> 2) & 0x00FF_FFFF)
            }
            _ => {
                self.stats.unsupported += 1;
                return;
            }
        };
        let ok = match self.segs.iter_mut().find(|s| target >= s.va && (target - s.va) < s.size) {
            Some(s) => {
                let o = (target - s.va) as usize;
                match s.data.get_mut(o..o + 4) {
                    Some(b) => {
                        b.copy_from_slice(&new.to_le_bytes());
                        true
                    }
                    None => false,
                }
            }
            None => false,
        };
        if !ok {
            self.stats.out_of_range += 1;
        } else if internal {
            self.stats.internal += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_cro() -> Vec<u8> {
        // A hand-made module: one text segment (16 bytes at 0x200) with one internal
        // absolute pointer to its own start, and one anonymous import resolved against the
        // static module.
        let mut f = vec![0u8; 0x400];
        f[0x80..0x84].copy_from_slice(b"CRO0");
        let set = |idx: usize, v: u32, f: &mut Vec<u8>| {
            f[0x84 + idx * 4..0x84 + idx * 4 + 4].copy_from_slice(&v.to_le_bytes());
        };
        set(H_FILE_SIZE, 0x400, &mut f);
        set(H_MODULE_NAME_OFF, 0x180, &mut f);
        set(H_MODULE_NAME_SIZE, 4, &mut f);
        f[0x180..0x184].copy_from_slice(b"Tiny");
        set(H_SEG_TABLE, 0x190, &mut f);
        set(H_SEG_NUM, 1, &mut f);
        // segment 0: offset 0x200, size 0x10, type text
        f[0x190..0x194].copy_from_slice(&0x200u32.to_le_bytes());
        f[0x194..0x198].copy_from_slice(&0x10u32.to_le_bytes());
        // internal patch: target tag (0x4 << 4 | 0), type 2, segment 0, addend 0
        set(H_INTERNAL_PATCH, 0x1A0, &mut f);
        set(H_INTERNAL_PATCH_NUM, 1, &mut f);
        f[0x1A0..0x1A4].copy_from_slice(&((4u32 << 4) | 0).to_le_bytes());
        f[0x1A4] = 2;
        f[0x1A5] = 0;
        // import module "|static|" with one anonymous import: tag 0x1230 -> static seg 0 + 0x123
        set(H_IMPORT_MODULE, 0x1C0, &mut f);
        set(H_IMPORT_MODULE_NUM, 1, &mut f);
        f[0x1E0..0x1E9].copy_from_slice(b"|static|\0");
        f[0x1C0..0x1C4].copy_from_slice(&0x1E0u32.to_le_bytes()); // name
        f[0x1CC..0x1D0].copy_from_slice(&0x1F0u32.to_le_bytes()); // anonymous list offset
        f[0x1D0..0x1D4].copy_from_slice(&1u32.to_le_bytes());
        f[0x1F0..0x1F4].copy_from_slice(&0x1230u32.to_le_bytes()); // tag
        f[0x1F4..0x1F8].copy_from_slice(&0x210u32.to_le_bytes()); // patch entry offset
        // patch entry: target (0x8 << 4), type 2, last = 1, addend 4
        f[0x210..0x214].copy_from_slice(&((8u32 << 4) | 0).to_le_bytes());
        f[0x214] = 2;
        f[0x215] = 1;
        f[0x218..0x21C].copy_from_slice(&4u32.to_le_bytes());
        f
    }

    #[test]
    fn parses_header_and_segments() {
        let c = Cro::parse(tiny_cro()).unwrap();
        assert_eq!(c.name, "Tiny");
        assert_eq!(c.segs.len(), 1);
        assert_eq!(c.segs[0].kind, Kind::Text);
    }

    #[test]
    fn relocation_writes_internal_and_import_values() {
        let c = Cro::parse(tiny_cro()).unwrap();
        let stat = Exports {
            layout: Layout { seg_va: vec![0x100000] },
            named: HashMap::new(),
            indexed: vec![],
        };
        let img = c.relocate(0x6F3000, Some(&stat), &HashMap::new()).unwrap();
        // internal: slot at +4 holds base + 0x200 (segment start)
        assert_eq!(img.word(0x6F3000 + 0x204), Some(0x6F3000 + 0x200));
        // import: slot at +8 holds static + 0x123 + addend 4
        assert_eq!(img.word(0x6F3000 + 0x208), Some(0x100000 + 0x123 + 4));
        assert_eq!(img.stats.imports_resolved, 1);
    }

    #[test]
    fn unresolved_import_is_reported() {
        let c = Cro::parse(tiny_cro()).unwrap();
        let img = c.relocate(0x6F3000, None, &HashMap::new()).unwrap();
        assert_eq!(img.stats.imports_unresolved, 1);
        assert!(img.unresolved_slots.contains(&(0x6F3000 + 0x208)));
    }
}
