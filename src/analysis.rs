//! Code and data discovery on relocated images: function entries and C++ virtual tables.

use crate::cro::{Kind, Seg};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Read-only view over the segments of one module plus the code ranges it may call into.
pub struct View<'a> {
    pub segs: &'a [Seg],
    /// Address ranges (start, end) that count as code, own text and the main program text.
    pub code: &'a [(u32, u32)],
    /// Slots that are meant to hold an import but stayed empty.
    pub unresolved: &'a HashSet<u32>,
}

impl<'a> View<'a> {
    fn word(&self, va: u32) -> Option<u32> {
        let s = self.segs.iter().find(|s| va >= s.va && (va - s.va) < s.size)?;
        let o = (va - s.va) as usize;
        s.data.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn is_code(&self, va: u32) -> bool {
        self.code.iter().any(|&(a, b)| va >= a && va < b)
    }
}

/// A virtual table found through its run-time type information.
#[derive(Debug, Clone)]
pub struct VTable {
    /// Address of the first function pointer.
    pub addr: u32,
    /// Number of function pointers.
    pub count: u32,
    /// Readable class name, `ns::Class`.
    pub class: String,
    /// Mangled class name as stored in the type information.
    pub mangled: String,
    /// Address of the type information object.
    pub typeinfo: u32,
}

impl VTable {
    /// Name given to the table in the database.
    pub fn label(&self) -> String {
        format!("vtable_{}", self.class.replace("::", "_"))
    }
}

/// Splits a mangled class name (`N3btl14BattleMainProcE` or `4Proc`) into its parts.
pub fn parse_class_name(s: &str) -> Option<Vec<String>> {
    let b = s.as_bytes();
    let (mut i, nested) = if b.first() == Some(&b'N') { (1, true) } else { (0, false) };
    let mut parts = Vec::new();
    loop {
        if nested && b.get(i) == Some(&b'E') && i + 1 == b.len() {
            break;
        }
        if i >= b.len() {
            if nested {
                return None;
            }
            break;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if start == i {
            return None;
        }
        let len: usize = s[start..i].parse().ok()?;
        if len == 0 || i + len > b.len() {
            return None;
        }
        let ident = &b[i..i + len];
        if !ident.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
            return None;
        }
        parts.push(String::from_utf8_lossy(ident).into_owned());
        i += len;
        if !nested {
            break;
        }
    }
    if parts.is_empty() || (!nested && i != b.len()) {
        return None;
    }
    Some(parts)
}

/// Finds every virtual table that has an Itanium-ABI type information object.
pub fn find_vtables(v: &View) -> Vec<VTable> {
    // 1. Candidate type-info name strings in read-only data.
    let mut names: HashMap<u32, (String, String)> = HashMap::new();
    for s in v.segs.iter().filter(|s| s.kind == Kind::Ro) {
        let d = &s.data;
        let mut i = 0;
        while i < d.len() {
            if (i == 0 || d[i - 1] == 0) && (d[i] == b'N' || d[i].is_ascii_digit()) {
                let end = d[i..].iter().position(|&c| c == 0).map(|p| i + p).unwrap_or(d.len());
                if end - i >= 2 && end - i <= 256 {
                    if let Ok(t) = std::str::from_utf8(&d[i..end]) {
                        if let Some(parts) = parse_class_name(t) {
                            names.insert(s.va + i as u32, (parts.join("::"), t.to_string()));
                        }
                    }
                }
                i = end + 1;
            } else {
                i += 1;
            }
        }
    }
    // 2. Type-info objects: [vptr, name pointer, ...].
    let mut typeinfos: HashMap<u32, (String, String)> = HashMap::new();
    for s in v.segs.iter().filter(|s| s.kind == Kind::Ro || s.kind == Kind::Data) {
        for (k, c) in s.data.chunks_exact(4).enumerate() {
            let w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
            if k >= 1 {
                if let Some(n) = names.get(&w) {
                    typeinfos.insert(s.va + (k as u32) * 4 - 4, n.clone());
                }
            }
        }
    }
    // 3. Tables: a zero offset-to-top, then the type-info pointer, then the functions.
    let mut out = Vec::new();
    for s in v.segs.iter().filter(|s| s.kind == Kind::Ro || s.kind == Kind::Data) {
        for (k, c) in s.data.chunks_exact(4).enumerate() {
            let w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
            let Some((class, mangled)) = typeinfos.get(&w) else { continue };
            if k == 0 {
                continue;
            }
            let here = s.va + (k as u32) * 4;
            if v.word(here - 4) != Some(0) {
                continue;
            }
            let start = here + 4;
            let mut n = 0u32;
            loop {
                let a = start + n * 4;
                match v.word(a) {
                    Some(0) if v.unresolved.contains(&a) => n += 1,
                    Some(p) if p != 0 && v.is_code(p & !1) => n += 1,
                    _ => break,
                }
            }
            if n > 0 {
                out.push(VTable { addr: start, count: n, class: class.clone(), mangled: mangled.clone(), typeinfo: w });
            }
        }
    }
    out.sort_by_key(|t| t.addr);
    out
}

/// Type-info objects and name strings, for labelling.
pub fn typeinfo_labels(vt: &[VTable]) -> Vec<(u32, String)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for t in vt {
        if seen.insert(t.typeinfo) {
            out.push((t.typeinfo, format!("_ZTI{}", t.mangled)));
        }
    }
    out
}

fn sext24(w: u32) -> i32 {
    ((w << 8) as i32) >> 8
}

/// Function entry points found by instruction patterns: ARM prologues and branch targets.
/// The flag tells whether the entry is Thumb code.
pub fn scan_functions(v: &View) -> BTreeMap<u32, bool> {
    let mut out: BTreeMap<u32, bool> = BTreeMap::new();
    for s in v.segs.iter().filter(|s| s.kind == Kind::Text) {
        for (k, c) in s.data.chunks_exact(4).enumerate() {
            let w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
            let a = s.va + (k as u32) * 4;
            // push {..., lr} and str lr, [sp, #-4]!
            if (w & 0xFFFF_0000) == 0xE92D_0000 && (w & 0x4000) != 0 || w == 0xE52D_E004 {
                out.entry(a).or_insert(false);
                continue;
            }
            let top = w >> 24;
            if top == 0xEB {
                let t = (a as i64 + 8 + ((sext24(w) as i64) << 2)) as u32;
                if v.is_code(t) {
                    out.entry(t).or_insert(false);
                }
            } else if (w >> 25) == 0x7D {
                // BLX immediate: always switches to Thumb.
                let h = (w >> 24) & 1;
                let t = (a as i64 + 8 + ((sext24(w) as i64) << 2) + (h as i64) * 2) as u32;
                if v.is_code(t) {
                    out.insert(t, true);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_names_are_split() {
        assert_eq!(parse_class_name("N3btl14BattleMainProcE").unwrap(), vec!["btl", "BattleMainProc"]);
        assert_eq!(parse_class_name("4Proc").unwrap(), vec!["Proc"]);
        assert!(parse_class_name("N3btl14BattleMainProc").is_none());
        assert!(parse_class_name("hello").is_none());
        // a length that cuts a multi-byte character must not panic
        assert!(parse_class_name("N2\u{4B0}xE").is_none());
    }

    fn seg(kind: Kind, va: u32, words: &[u32]) -> Seg {
        let mut data = Vec::new();
        for w in words {
            data.extend_from_slice(&w.to_le_bytes());
        }
        Seg { name: String::new(), kind, va, size: data.len() as u32, data }
    }

    #[test]
    fn vtable_found_through_type_info() {
        // text: 8 bytes of code. ro: name string at 0x2000, type info at 0x2010 [vptr, name].
        let mut name = b"N1a1BE\0\0".to_vec();
        name.resize(16, 0);
        let mut ro = Seg { name: String::new(), kind: Kind::Ro, va: 0x2000, size: 16, data: name };
        // type info: vptr=0, name ptr = 0x2000 ; table: top=0, typeinfo=0x2010, f0, f1
        let words = [0u32, 0x2000, 0, 0x2010, 0x1001, 0x1004, 0];
        let ti = seg(Kind::Ro, 0x2010, &words);
        let text = seg(Kind::Text, 0x1000, &[0xE12FFF1E, 0xE12FFF1E]);
        ro.size = 16;
        let segs = vec![text, ro, ti];
        let code = vec![(0x1000u32, 0x1008u32)];
        let un = HashSet::new();
        let v = View { segs: &segs, code: &code, unresolved: &un };
        let t = find_vtables(&v);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].class, "a::B");
        assert_eq!(t[0].addr, 0x2020);
        assert_eq!(t[0].count, 2);
        assert_eq!(t[0].label(), "vtable_a_B");
    }

    #[test]
    fn functions_from_prologues_and_branches() {
        // 0x1000: push {r4, lr} ; 0x1004: bl 0x100C ; 0x1008: bx lr ; 0x100C: push {lr}-like
        let bl = 0xEB00_0000u32 | (((0x100C - (0x1004 + 8)) >> 2) as u32 & 0xFFFFFF);
        let segs = vec![seg(Kind::Text, 0x1000, &[0xE92D_4010, bl, 0xE12FFF1E, 0xE52DE004])];
        let code = vec![(0x1000u32, 0x1010u32)];
        let un = HashSet::new();
        let v = View { segs: &segs, code: &code, unresolved: &un };
        let f = scan_functions(&v);
        assert!(f.contains_key(&0x1000));
        assert!(f.contains_key(&0x100C));
    }
}
