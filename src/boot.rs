//! Plain names for the start-up code at the beginning of the main program.
//!
//! The program starts with a function that only calls nine others, one after the other, then
//! exits. The order never changes, so each call gets a name that says what it does. The names
//! follow the usual C library names where one exists (`_start`, `main`, `exit`, `__libc_init_array`, `__cpp_initialize_aeabi`) and are plain words elsewhere. None comes from the console SDK.

use crate::cro::Kind;
use crate::ida::Module;

/// What the nine calls do, in order. The last one (a plain branch) ends the program.
const ROLES: [&str; 9] = [
    "_clear_bss",
    "_init_locale",
    "_init_platform",
    "_init_heap",
    "__cpp_initialize_aeabi",
    "__libc_init_array",
    "_init_runtime",
    "main",
    "exit",
];

fn sext24(w: u32) -> i32 {
    ((w << 8) as i32) >> 8
}

/// Names the entry function and its nine callees. Returns how many names were added.
/// Nothing is named when the first nine words do not have the expected shape.
pub fn name_start_up(m: &mut Module) -> usize {
    let Some(seg) = m.segs.iter().find(|s| s.kind == Kind::Text) else { return 0 };
    let word = |i: usize| seg.data.get(i * 4..i * 4 + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let mut targets: Vec<(u32, bool)> = Vec::new();
    for i in 0..9 {
        let Some(w) = word(i) else { return 0 };
        let a = seg.va + (i as u32) * 4;
        let rel = ((sext24(w) as i64) << 2) + 8;
        let ok = match (i, w >> 24) {
            (8, 0xEA) => true,                    // B exit
            (_, 0xEB) => true,                    // BL
            (_, t) if t >> 1 == 0x7D => true,     // BLX immediate: the target is Thumb code
            _ => false,
        };
        if !ok {
            return 0;
        }
        let thumb = w >> 25 == 0x7D;
        let h = if thumb { ((w >> 24) & 1) as i64 * 2 } else { 0 };
        targets.push(((a as i64 + rel + h) as u32, thumb));
    }
    let mut added = 0;
    let entry = seg.va;
    let mut add = |m: &mut Module, a: u32, thumb: bool, n: &str| {
        if !m.names.iter().any(|x| x.0 & !1 == a) {
            m.names.push((if thumb { a | 1 } else { a }, n.to_string()));
            m.comments.push((a, format!("ctrscope boot: {}", n)));
            added += 1;
        }
    };
    add(m, entry, false, "_start");
    for (k, (a, thumb)) in targets.iter().enumerate() {
        add(m, *a, *thumb, ROLES[k]);
    }
    added
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cro::Seg;
    use std::collections::BTreeMap;

    #[test]
    fn nine_calls_are_named() {
        let mut w: Vec<u32> = vec![0xEB00_0010; 8];
        w.push(0xEA00_0010);
        w.extend(std::iter::repeat(0).take(20));
        let data: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
        let mut m = Module {
            name: "main".into(),
            base: 0,
            segs: vec![Seg { name: "t".into(), kind: Kind::Text, va: 0x100000, size: data.len() as u32, data }],
            names: vec![],
            funcs: BTreeMap::new(),
            vtables: vec![],
            typeinfos: vec![],
            comments: vec![],
        };
        assert_eq!(name_start_up(&mut m), 10); // the entry and its nine callees
        assert!(m.names.iter().any(|n| n.1 == "_start"));
    }

    #[test]
    fn other_code_is_left_alone() {
        let data = vec![0u8; 64];
        let mut m = Module {
            name: "main".into(),
            base: 0,
            segs: vec![Seg { name: "t".into(), kind: Kind::Text, va: 0x100000, size: 64, data }],
            names: vec![],
            funcs: BTreeMap::new(),
            vtables: vec![],
            typeinfos: vec![],
            comments: vec![],
        };
        assert_eq!(name_start_up(&mut m), 0);
    }
}
