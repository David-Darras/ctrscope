//! End-to-end checks on real CIA files. They run only when the paths are given in environment variables:
//! CTRSCOPE_CIA_OR (Omega Ruby), CTRSCOPE_CIA_AS (Alpha Sapphire) and CTRSCOPE_AS_DUMP (a clean
//! runtime dump of the Alpha Sapphire main program). Otherwise they are skipped.

use ctrscope::build::{run, Options};
use std::path::PathBuf;

fn path(var: &str) -> Option<PathBuf> {
    let Ok(v) = std::env::var(var) else {
        eprintln!("skipped: {} is not set", var);
        return None;
    };
    let p = PathBuf::from(v);
    if p.exists() {
        Some(p)
    } else {
        eprintln!("skipped: {} not found", p.display());
        None
    }
}

fn convert(cia: PathBuf, tag: &str) -> PathBuf {
    let out = std::env::temp_dir().join(format!("ctrscope-test-{}", tag));
    let _ = std::fs::remove_dir_all(&out);
    let o = Options { input: cia, out: out.clone() };
    let r = run(&o).expect("conversion failed");
    assert!(r.failed.is_empty(), "failed modules: {:?}", r.failed);
    out
}

fn map_lines(out: &PathBuf, module: &str, kind: &str) -> Vec<Vec<String>> {
    let t = std::fs::read_to_string(out.join("ida").join(format!("{}.map", module))).unwrap();
    t.lines()
        .map(|l| l.split('\t').map(|s| s.to_string()).collect::<Vec<_>>())
        .filter(|r| r[0] == kind)
        .collect()
}

#[test]
fn alpha_sapphire_code_matches_the_clean_runtime_dump() {
    let Some(cia) = path("CTRSCOPE_CIA_AS") else { return };
    let Some(dump) = path("CTRSCOPE_AS_DUMP") else {
        return;
    };
    let out = convert(cia, "as");
    let code = std::fs::read(out.join("exefs/code.bin")).unwrap();
    assert_eq!(code.len(), 0x530000);
    let dump = std::fs::read(dump).unwrap();
    // The dump holds the running program (file offset = address); only a few hundred words
    // were rewritten at run time.
    let text = &code[..0x47A000];
    let live = &dump[0x100000..0x57A000];
    let diff = text.iter().zip(live).filter(|(a, b)| a != b).count();
    assert!(diff < 2000, "{} differing bytes in .text", diff);
    // The static module names the main program.
    let names = map_lines(&out, "main", "name");
    assert!(names.len() > 400, "only {} names", names.len());
    assert!(names.iter().any(|r| r[1] == "0x100788" && r[4] == "_ZNSt14__rw_exceptionC1Ev"));
    assert_eq!(map_lines(&out, "main", "seg").len(), 4);
}

#[test]
fn omega_ruby_modules_have_names_and_vtables() {
    let Some(cia) = path("CTRSCOPE_CIA_OR") else { return };
    let out = convert(cia, "or");
    let info = std::fs::read_to_string(out.join("info.txt")).unwrap();
    assert!(info.contains("146 modules"), "{}", info);
    // The battle process table found through its type information (address depends on the
    // placement, the size does not).
    let vt = map_lines(&out, "DllBattle", "vtable");
    let main = vt.iter().find(|r| r[3] == "vtable_btl_BattleMainProc").expect("no BattleMainProc vtable");
    assert_eq!(main[2], "9");
    // Segments sit where the loader puts them: data 0x20 after the end of the file.
    let segs = map_lines(&out, "DllBattle", "seg");
    let text = segs.iter().find(|r| r[1] == "DllBattle.text").unwrap();
    let data = segs.iter().find(|r| r[1] == "DllBattle.data").unwrap();
    let hex = |s: &str| u32::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    assert_eq!(hex(&data[2]) - hex(&text[2]), 0x10A020 - 0x180);
    // No two modules overlap: every segment of every map is disjoint.
    let mut all: Vec<(u32, u32)> = Vec::new();
    for e in std::fs::read_dir(out.join("ida")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().map(|x| x == "map").unwrap_or(false) {
            let t = std::fs::read_to_string(&p).unwrap();
            for l in t.lines().filter(|l| l.starts_with("seg\t")) {
                let f: Vec<&str> = l.split('\t').collect();
                all.push((hex(f[2]), hex(f[3])));
            }
        }
    }
    all.sort();
    for w in all.windows(2) {
        assert!(w[0].1 <= w[1].0, "overlap {:X?}", w);
    }
    assert!(out.join("ida/load_all.py").exists());
}
