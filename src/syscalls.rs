//! Names for system call stubs and for functions that send a service request.
//!
//! The names and numbers come from libctru, the open-source library of devkitPro (see
//! `tools/gen_ctru_table.py`). Two things are recognised:
//!
//! * a system call stub: a short ARM function with one `svc N` instruction;
//! * a service request function: it puts a command header word in the thread command buffer
//!   and sends it with `svcSendSyncRequest` (a call to the stub, or the `svc` written inline). The header word is kept in the literal pool,
//!   so it is found as a plain 32-bit word inside the function.
//!
//! A request function is named only when it holds one known header, the header belongs to one
//! libctru function and the function is small. Other cases only get a comment with the
//! candidates.

use crate::cro::Kind;
use crate::ctru_table::{IPC, SVC};
use crate::ida::Module;
use std::collections::{HashMap, HashSet};

const BX_LR: u32 = 0xE12F_FF1E;
/// `svc 0x32`, the system call that sends a request to a service.
const SVC_SEND_SYNC: u32 = 0xEF00_0032;
/// Longest function that is still named from its command header.
const MAX_REQUEST_SIZE: u32 = 0x200;
/// Longest system call stub.
const MAX_STUB_SIZE: u32 = 0x20;

/// Words of the text segments by address.
fn words(m: &Module) -> HashMap<u32, u32> {
    let mut w = HashMap::new();
    for s in m.segs.iter().filter(|s| s.kind == Kind::Text) {
        for (k, c) in s.data.chunks_exact(4).enumerate() {
            w.insert(s.va + (k as u32) * 4, u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        }
    }
    w
}

fn sext24(w: u32) -> i32 {
    ((w << 8) as i32) >> 8
}

/// Adds names and comments to `m.names` and `m.comments`. Returns (stubs, named, commented).
pub fn name_system_calls(m: &mut Module) -> (usize, usize, usize) {
    let w = words(m);
    let starts: Vec<(u32, bool)> = m.funcs.iter().map(|(a, t)| (*a, *t)).collect();
    // A function ends where the next one starts or where its segment ends.
    let seg_end = |a: u32| {
        m.segs.iter().filter(|s| s.kind == Kind::Text && a >= s.va && a - s.va < s.size).map(|s| s.va + s.size).next().unwrap_or(a)
    };
    let end_of = |i: usize| {
        let e = seg_end(starts[i].0);
        starts.get(i + 1).map(|s| s.0.min(e)).unwrap_or(e)
    };
    let svc: HashMap<u32, &str> = SVC.iter().cloned().collect();
    let ipc: HashMap<u32, &[&str]> = IPC.iter().cloned().collect();

    // System call stubs.
    let mut stubs = 0;
    let mut send_sync: HashSet<u32> = HashSet::new();
    let mut named: HashSet<u32> = m.names.iter().map(|n| n.0 & !1).collect();
    for (i, &(a, thumb)) in starts.iter().enumerate() {
        if thumb || end_of(i) - a > MAX_STUB_SIZE {
            continue;
        }
        let mut n = 0;
        let mut number = None;
        let mut k = a;
        let mut closed = false;
        while k < end_of(i) {
            let Some(&x) = w.get(&k) else { break };
            if x & 0x0F00_0000 == 0x0F00_0000 && x >> 28 == 0xE {
                n += 1;
                number = Some(x & 0x00FF_FFFF);
            }
            if x == BX_LR || (x & 0xFFFF_0000 == 0xE8BD_0000 && x & 0x8000 != 0) {
                closed = true;
                break;
            }
            k += 4;
        }
        if n != 1 || !closed {
            continue;
        }
        if let Some(name) = number.and_then(|v| svc.get(&v)) {
            stubs += 1;
            if number == Some(0x32) {
                send_sync.insert(a);
            }
            if named.insert(a) {
                m.names.push((a, name.to_string()));
                m.comments.push((a, format!("ctrscope svc: system call 0x{:X}", number.unwrap())));
            }
        }
    }

    // Functions that send a service request. A header word alone is weak: several services
    // use the same one. The library of one service lies in one block of the program, so the
    // service is chosen from the request functions next to each other.
    struct Req {
        addr: u32,
        size: u32,
        header: Vec<u32>,
    }
    let mut reqs: Vec<Req> = Vec::new();
    for (i, &(a, thumb)) in starts.iter().enumerate() {
        let end = end_of(i);
        if thumb || end - a > 0x1000 {
            continue;
        }
        let mut sends = false;
        let mut found: Vec<u32> = Vec::new();
        let mut k = a;
        while k < end {
            let Some(&x) = w.get(&k) else { break };
            if x == SVC_SEND_SYNC {
                sends = true; // the system call is written inline
            }
            if x >> 24 == 0xEB {
                let t = (k as i64 + 8 + ((sext24(x) as i64) << 2)) as u32;
                if send_sync.contains(&t) {
                    sends = true;
                }
            }
            if ipc.contains_key(&x) && !found.contains(&x) {
                found.push(x);
            }
            k += 4;
        }
        if sends && !found.is_empty() {
            reqs.push(Req { addr: a, size: end - a, header: found });
        }
    }
    let prefix = |n: &str| -> String { n.split('_').next().unwrap_or(n).to_string() };
    let prefixes: Vec<HashSet<String>> = reqs
        .iter()
        .map(|r| r.header.iter().flat_map(|h| ipc[h].iter().map(|n| prefix(n))).collect())
        .collect();
    let (mut named_n, mut commented) = (0, 0);
    for (i, r) in reqs.iter().enumerate() {
        let text = r.header.iter().map(|h| format!("0x{:08X} {}", h, ipc[h].join(", "))).collect::<Vec<_>>().join(" | ");
        let mut chosen: Option<&str> = None;
        if r.header.len() == 1 && r.size <= MAX_REQUEST_SIZE && !named.contains(&r.addr) {
            // Votes: neighbours (three before and after, at most 0x800 bytes away) that can
            // belong to the same service.
            let mut best: Vec<(usize, &str)> = Vec::new();
            for n in ipc[&r.header[0]] {
                let p = prefix(n);
                let votes = (i.saturating_sub(3)..(i + 4).min(reqs.len()))
                    .filter(|&j| j != i && reqs[j].addr.abs_diff(r.addr) <= 0x800 && prefixes[j].contains(&p))
                    .count();
                best.push((votes, n));
            }
            best.sort_by(|a, b| b.0.cmp(&a.0));
            // At least two neighbours agree, and no other candidate does as well.
            if best[0].0 >= 2 && best.get(1).map(|b| b.0 < best[0].0).unwrap_or(true) {
                chosen = Some(best[0].1);
            }
        }
        match chosen {
            Some(n) => {
                named.insert(r.addr);
                m.names.push((r.addr, n.to_string()));
                m.comments.push((r.addr, format!("ctrscope ipc: libctru {} sends the same command header 0x{:08X}", n, r.header[0])));
                named_n += 1;
            }
            None => {
                m.comments.push((r.addr, format!("ctrscope ipc candidates: {}", text)));
                commented += 1;
            }
        }
    }
    (stubs, named_n, commented)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cro::Seg;
    use std::collections::BTreeMap;

    fn module(words: &[u32], funcs: &[u32]) -> Module {
        let data: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        Module {
            name: "main".into(),
            base: 0,
            segs: vec![Seg { name: "t".into(), kind: Kind::Text, va: 0x1000, size: data.len() as u32, data }],
            names: vec![],
            funcs: funcs.iter().map(|a| (*a, false)).collect::<BTreeMap<_, _>>(),
            vtables: vec![],
            typeinfos: vec![],
            comments: vec![],
        }
    }

    #[test]
    fn stub_and_request_function_are_named() {
        // 0x1000: svcSendSyncRequest stub; 0x1008: request function with header in its pool.
        let mut m = module(
            &[
                0xEF00_0032, BX_LR,
                0xE92D_4010, 0xE59F_0008, 0xE5801080, 0xEB00_0000 | 0x00FF_FFFA, 0xE8BD_8010, 0x0000_0000, 0x0802_01C2,
            ],
            &[0x1000, 0x1008],
        );
        // BL at 0x1014 -> 0x1000: offset (0x1000 - 0x1014 - 8) / 4 = -7 -> 0xFFFFF9
        m.segs[0].data[0x14..0x18].copy_from_slice(&(0xEB00_0000u32 | 0x00FF_FFF9).to_le_bytes());
        let (stubs, named, _) = name_system_calls(&mut m);
        assert_eq!(stubs, 1);
        // Alone in its block, the function is not named but gets its candidates as a comment.
        assert_eq!(named, 0);
        assert!(m.names.iter().any(|n| n.1 == "svcSendSyncRequest"));
        assert!(m.comments.iter().any(|c| c.1.contains("FSUSER_OpenFile")));
    }
}
