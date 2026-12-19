use ctrscope::build::{run, Options};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
ctrscope <file.cia> -o <folder>

Extracts a decrypted 3DS CIA (game or update) and writes into <folder>:
  exefs/, romfs/   the extracted code, extended header, static module and CRO files
  ida/             the main program and every CRO in ONE database layout, plus load_all.py
                   (IDAPython, tested on IDA 7.6) and the notes scripts
  info.txt         what was found in each module";

fn parse() -> Result<Options, String> {
    let mut input = None;
    let mut out = None;
    let mut a = std::env::args().skip(1);
    while let Some(arg) = a.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(String::new()),
            "-o" => out = Some(PathBuf::from(a.next().ok_or("-o needs a folder")?)),
            s if s.starts_with('-') => return Err(format!("unknown option {}", s)),
            _ => input = Some(PathBuf::from(arg)),
        }
    }
    Ok(Options { input: input.ok_or("no CIA file given")?, out: out.ok_or("no output folder given (-o)")? })
}

fn main() -> ExitCode {
    let o = match parse() {
        Ok(o) => o,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("error: {}\n", e);
            }
            eprintln!("{}", USAGE);
            return if e.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(2) };
        }
    };
    match run(&o) {
        Ok(r) => {
            print!("{}", r.text);
            if r.failed.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::from(1)
        }
    }
}
