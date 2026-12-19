//! The whole conversion: CIA in, output folder out.

use crate::{align_up, boot, syscalls};
use crate::analysis::{self, View};
use crate::cia;
use crate::cro::{Cro, Exports, Kind, Seg};
use crate::game;
use crate::ida::{self, Module};
use crate::ncch::Ncch;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

/// Command-line options.
pub struct Options {
    pub input: PathBuf,
    pub out: PathBuf,
}

/// Facts about one module, for the summary.
#[derive(Debug, Clone)]
pub struct ModuleReport {
    pub name: String,
    pub base: u32,
    pub names: usize,
    pub funcs: usize,
    pub vtables: usize,
    pub vtable_slots: u32,
    pub unresolved: usize,
    pub resolved: usize,
    pub unsupported: usize,
}

/// Result of a run.
pub struct Report {
    pub title: String,
    pub modules: Vec<ModuleReport>,
    pub failed: Vec<(String, String)>,
    pub text: String,
}

/// Main program as a module, plus the static exports used to resolve CRO imports.
pub fn main_module(n: &Ncch, code: &[u8], crs: Option<&Cro>) -> Result<(Module, Option<Exports>, u32, (u32, u32)), String> {
    let t = n.text;
    let r = n.ro;
    let d = n.data_sec;
    let (tl, rl, dl) = (t.pages as usize * 0x1000, r.pages as usize * 0x1000, d.pages as usize * 0x1000);
    if code.len() < tl + rl + dl {
        return Err(format!("code is 0x{:X} bytes, layout needs 0x{:X}", code.len(), tl + rl + dl));
    }
    let seg = |name: &str, kind, va, o: usize, l: usize| Seg {
        name: name.to_string(),
        kind,
        va,
        size: l as u32,
        data: code[o..o + l].to_vec(),
    };
    let bss_va = d.addr + dl as u32;
    let mut segs = vec![
        seg(".text", Kind::Text, t.addr, 0, tl),
        seg(".rodata", Kind::Ro, r.addr, tl, rl),
        seg(".data", Kind::Data, d.addr, tl + rl, dl),
    ];
    segs.push(Seg { name: ".bss".into(), kind: Kind::Bss, va: bss_va, size: n.bss_size, data: Vec::new() });
    let heap = game::page_up(bss_va + n.bss_size) + game::MODULE_HEAP_GAP;
    let mut names = Vec::new();
    let mut exports = None;
    if let Some(c) = crs {
        let e = c.exports(c.static_layout())?;
        for (name, tag) in c.named_exports()? {
            if let Some(va) = e.layout.tag_va(tag) {
                names.push((va, name));
            }
        }
        exports = Some(e);
    }
    let text_range = (t.addr, t.addr + tl as u32);
    let m = Module {
        name: "main".into(),
        base: t.addr,
        segs,
        names,
        funcs: BTreeMap::new(),
        vtables: Vec::new(),
        typeinfos: Vec::new(),
        comments: Vec::new(),
    };
    Ok((m, exports, heap, text_range))
}

/// Fills in functions, virtual tables and type info labels.
pub fn analyse(m: &mut Module, code: &[(u32, u32)], unresolved: &HashSet<u32>) {
    let (vt, funcs) = {
        let v = View { segs: &m.segs, code, unresolved };
        let vt = analysis::find_vtables(&v);
        let mut funcs = analysis::scan_functions(&v);
        // Function pointers in virtual tables and named code addresses are certain entries.
        for t in &vt {
            for i in 0..t.count {
                if let Some(w) = word(&m.segs, t.addr + i * 4) {
                    if w != 0 {
                        funcs.insert(w & !1, w & 1 == 1);
                    }
                }
            }
        }
        (vt, funcs)
    };
    m.typeinfos = analysis::typeinfo_labels(&vt);
    m.vtables = vt;
    m.funcs = funcs;
    for (a, _) in m.names.clone() {
        let t = a & 1 == 1;
        let ea = a & !1;
        if m.segs.iter().any(|s| s.kind == Kind::Text && ea >= s.va && ea - s.va < s.size) {
            m.funcs.insert(ea, t);
        }
    }
}

fn word(segs: &[Seg], va: u32) -> Option<u32> {
    let s = segs.iter().find(|s| va >= s.va && (va - s.va) < s.size)?;
    let o = (va - s.va) as usize;
    s.data.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn summarize(m: &Module, base: u32) -> ModuleReport {
    ModuleReport {
        name: m.name.clone(),
        base,
        names: m.names.len(),
        funcs: m.funcs.len(),
        vtables: m.vtables.len(),
        vtable_slots: m.vtables.iter().map(|v| v.count).sum(),
        unresolved: 0,
        resolved: 0,
        unsupported: 0,
    }
}

/// Runs the conversion.
///
/// Everything goes into one database layout: the main program at its own address and every
/// CRO placed behind the previous one, the way the module heap does, starting where the first
/// module goes on an empty heap. All bases are known, so imports between modules are resolved.
pub fn run(o: &Options) -> Result<Report, String> {
    let bytes = fs::read(&o.input).map_err(|e| format!("cannot read {}: {}", o.input.display(), e))?;
    let cia = cia::parse(&bytes)?;
    let content = cia.content(&bytes, 0)?;
    let ncch = Ncch::parse(content)?;
    let code = ncch.code()?;
    let rom = ncch.romfs()?;

    let out = &o.out;
    let io = |e: std::io::Error| e.to_string();
    for sub in ["exefs", "romfs/cro", "ida"] {
        fs::create_dir_all(out.join(sub)).map_err(io)?;
    }

    // ExeFS and extended header.
    fs::write(out.join("exefs/exheader.bin"), ncch.exheader).map_err(io)?;
    fs::write(out.join("exefs/code.bin"), &code).map_err(io)?;
    for (name, data) in ncch.exefs_files()? {
        if name != ".code" {
            fs::write(out.join("exefs").join(name.trim_start_matches('.')), data).map_err(io)?;
        }
    }

    // RomFS: static module and CRO files.
    let mut listing = String::new();
    let mut cros: Vec<(String, Vec<u8>)> = Vec::new();
    let mut crs_bytes = None;
    for f in &rom.files {
        let _ = writeln!(listing, "{:10} {}", f.size, f.path);
        let lower = f.path.to_ascii_lowercase();
        if lower == "static.crs" {
            let b = rom.read(f)?.to_vec();
            fs::write(out.join("romfs/static.crs"), &b).map_err(io)?;
            crs_bytes = Some(b);
        } else if lower.ends_with(".cro") && !f.path.contains('/') {
            let b = rom.read(f)?.to_vec();
            fs::write(out.join("romfs/cro").join(&f.path), &b).map_err(io)?;
            cros.push((f.path.clone(), b));
        }
    }
    fs::write(out.join("romfs/files.txt"), listing).map_err(io)?;
    let crs = match crs_bytes {
        Some(b) => Some(Cro::parse(b)?),
        None => None,
    };

    // Main program.
    let (mut main, static_exports, heap, text_range) = main_module(&ncch, &code, crs.as_ref())?;
    analyse(&mut main, &[text_range], &HashSet::new());
    let boot_named = boot::name_start_up(&mut main);
    let (svc_stubs, svc_named, svc_cmt) = syscalls::name_system_calls(&mut main);
    let ida_dir = out.join("ida");
    main.write(&ida_dir, true).map_err(io)?;
    let mut written = vec!["main".to_string()];
    let mut modules = vec![summarize(&main, text_range.0)];

    // Parse every CRO and give each one its own address range.
    let mut parsed: Vec<Cro> = Vec::new();
    let mut failed = Vec::new();
    for (file, b) in cros {
        match Cro::parse(b) {
            Ok(c) => parsed.push(c),
            Err(e) => failed.push((file, e)),
        }
    }
    parsed.sort_by(|a, b| a.name.cmp(&b.name));
    let mut bases = Vec::new();
    let mut cursor = heap;
    for c in &parsed {
        bases.push(cursor);
        cursor += align_up(c.memory_size() as usize, 0x1000) as u32;
    }
    let mut others: HashMap<String, Exports> = HashMap::new();
    for (c, b) in parsed.iter().zip(&bases) {
        others.insert(c.name.clone(), c.exports(c.layout(*b))?);
    }
    // Code ranges of every module, so that pointers between modules count as code.
    let mut all_code: Vec<(u32, u32)> = vec![text_range];
    for (c, b) in parsed.iter().zip(&bases) {
        let l = c.layout(*b);
        for (i, sd) in c.segs.iter().enumerate() {
            if sd.kind == Kind::Text && sd.size > 0 {
                all_code.push((l.seg_va[i], l.seg_va[i] + sd.size));
            }
        }
    }
    for (c, b) in parsed.iter().zip(&bases) {
        let img = match c.relocate(*b, static_exports.as_ref(), &others) {
            Ok(i) => i,
            Err(e) => {
                failed.push((c.name.clone(), e));
                continue;
            }
        };
        let mut m = Module {
            name: c.name.clone(),
            base: *b,
            segs: img.segs.clone(),
            names: img.symbols.iter().map(|s| (s.addr, s.name.clone())).collect(),
            funcs: BTreeMap::new(),
            vtables: Vec::new(),
            typeinfos: Vec::new(),
            comments: img.comments.clone(),
        };
        analyse(&mut m, &all_code, &img.unresolved_slots);
        m.write(&ida_dir, false).map_err(io)?;
        written.push(m.name.clone());
        let mut r = summarize(&m, *b);
        r.unresolved = img.stats.imports_unresolved;
        r.resolved = img.stats.imports_resolved;
        r.unsupported = img.stats.unsupported;
        modules.push(r);
    }
    ida::write_driver(&ida_dir, &written).map_err(io)?;

    let title = format!("{} ({}, version {})", game::label(cia.title_id), ncch.product_code, ncch.version);
    let mut text = String::new();
    let _ = writeln!(text, "{}", title);
    let _ = writeln!(text, "start-up: {} names; system calls: {} stubs named, {} request functions named, {} with candidates only", boot_named, svc_stubs, svc_named, svc_cmt);
    let _ = writeln!(text, "title id 0x{:016X}, code 0x{:X} bytes, modules from 0x{:X} to 0x{:X}", cia.title_id, code.len(), heap, cursor);
    let _ = writeln!(text, "{:<34} {:>9} {:>7} {:>7} {:>7} {:>8} {:>8}", "module", "base", "names", "funcs", "vtables", "imp ok", "imp open");
    for m in &modules {
        let _ = writeln!(
            text,
            "{:<34} {:>9X} {:>7} {:>7} {:>7} {:>8} {:>8}",
            m.name, m.base, m.names, m.funcs, m.vtables, m.resolved, m.unresolved
        );
    }
    let tot = |f: fn(&ModuleReport) -> usize| modules.iter().map(f).sum::<usize>();
    let _ = writeln!(
        text,
        "total: {} modules, {} names, {} functions, {} vtables ({} slots)",
        modules.len(),
        tot(|m| m.names),
        tot(|m| m.funcs),
        tot(|m| m.vtables),
        modules.iter().map(|m| m.vtable_slots as usize).sum::<usize>()
    );
    for (n, e) in &failed {
        let _ = writeln!(text, "FAILED {}: {}", n, e);
    }
    fs::write(out.join("info.txt"), &text).map_err(io)?;
    Ok(Report { title, modules, failed, text })
}
