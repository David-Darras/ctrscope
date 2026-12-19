# ctrscope

Turns a decrypted 3DS **CIA** (game or update) into something IDA Pro can open: the main
program (`code.bin`) and every **CRO** module in one database layout, with function names,
C++ virtual tables, segments and import comments.

```
ctrscope <file.cia> -o <folder>
```

## Video

Presentation and demo: [https://youtu.be/G0RR49Eno7A](https://youtu.be/G0RR49Eno7A)

## Story

Today I am sharing a tool I built to reverse engineer 3DS games such as Pokémon X and Alpha
Sapphire, the games I make the Kujira and Sango plugins for. Every time I started a new
analysis I lost hours on the same chores: unpacking the CIA, decompressing the code, placing the
CRO modules, finding the virtual tables, naming what the game already tells you. I wrote
ctrscope to do all of it in one command and to give me a database where I can start reading code
right away.

The tool has existed for a long time. I cleaned up my old code and refactored all of it with
Claude, so that I can share a clean code base.

## Why "ctrscope"

*CTR* is the internal codename of the Nintendo 3DS, and it is the prefix used all over its file
formats and tools. A *scope* is an instrument to look inside
something. So: a tool to look inside 3DS programs.

Written for Pokémon Omega Ruby / Alpha Sapphire, but nothing in it is game specific: it only
needs an NCCH with an ExeFS `.code` file, a RomFS, and optionally `static.crs` and `*.cro` files.
The only dependency is the Rust standard library.

## Build

You need [Rust](https://rustup.rs) (stable, edition 2021). There are no other dependencies.

```
cargo build --release
```

The program is `target/release/ctrscope` (`ctrscope.exe` on Windows). It is one file: the IDA
scripts are embedded in it and written next to the output.

```
cargo test --release
```

## Run

```
ctrscope game.cia -o out
```

The CIA must be decrypted. Then follow "Open it in IDA" below.

## What it writes

```
<folder>/
  info.txt                   one line per module: base, names, functions, vtables, imports
  exefs/code.bin             decompressed .code (text, rodata, data, page aligned)
  exefs/exheader.bin, icon.bin, banner.bnr
  romfs/static.crs, romfs/cro/*.cro, romfs/files.txt
  ida/main.bin + main.map            main program, mapped at 0x100000
  ida/<Module>.bin + <Module>.map    each CRO, relocated at its own address
  ida/ctrscope_loader.py, load_all.py
  ida/export_notes.py, import_notes.py
```

## Open it in IDA

1. Open `ida/main.bin` as **Binary file**, processor **ARM little-endian**, and wait for the
   analysis to finish.
2. `File > Script file...` on `ida/load_all.py`.

The loader deletes the segments created by the binary loader, creates the real ones from the
`.map` files, loads the bytes, then adds functions, names, virtual tables (as arrays of function
pointers) and comments. It refuses to run when the processor is not ARM. Environment variables:
`CTRSCOPE_NO_FUNCS=1` skips function creation, `CTRSCOPE_QUIT=1` saves and exits (batch use).

Requires IDAPython. Tested on IDA 7.6 with Python 3 only; other versions are untested.

### Why a script and not an `.idb`

An `.idb` is IDA's private, version-bound format; one written by a third party would not open
reliably. The script builds the database inside the IDA you run.

## Layout of the modules

The main program stays at its real address. The CROs are placed one behind the other, sorted by
name, from where the first module goes on an empty module heap (`page_up(bss end) + 0x44000`,
0x6F3000 on Omega Ruby / Alpha Sapphire), each advancing by
`roundup(FileSize + 0x20 + DataSize + BssSize + 0x20, 0x1000)`. At run time the game loads
modules on demand and their addresses depend on load order, so a CRO address in the database is
not an address you will see in the game. All bases are known, so imports between modules are
resolved and there is one set of names for the main program.

## How it works

* **CIA**: header, certificate, ticket and TMD sizes give the content chunk offsets. Only
  decrypted content is supported (the NCCH "no crypto" flag must be set).
* **NCCH**: the extended header gives the text/rodata/data addresses and page counts and the
  bss size. `.code` is decompressed with the backwards LZ77 ("BLZ") footer format.
* **RomFS**: IVFC level 3 directory and file tables; `static.crs` and `*.cro` are extracted.
* **Main program**: `.text 0x100000`, `.rodata`, `.data` as the extended header says and `.bss`
  right after the page-rounded data.
* **CRS names**: `static.crs` has the same layout as a CRO, but its segment table holds absolute
  addresses; its named exports are the symbol names of the main program.
* **CRO relocation** follows the loader: file at the base, data segment at
  `base + FileSize + 0x20`, bss behind it (8-byte aligned). Internal patches write
  `segment + addend`; import patches write the resolved address (`|static|` is the CRS: segment
  address + `tag >> 4`); named imports are looked up in the CRS exports and in the other
  modules. Patch types: 2 absolute, 3 relative, 10 ARM `B`/`BL`. Imports that cannot be
  resolved stay empty and get a comment on the slot.
* **Virtual tables**: Itanium ABI. Type-info name strings (`N3btl14BattleMainProcE`) are found in
  rodata, type-info objects are the words that point at them, tables start after a zero
  offset-to-top followed by a type-info pointer, and run while words are code pointers. They
  are named `vtable_<ns>_<Class>`; the type info is named `_ZTI<mangled>`. Find them in the
  Names window (Shift+F4), filter `vtable_`.
* **Functions**: named code addresses (exports, CRS names, `_prolog`/`_epilog`/`_unresolved`),
  virtual table entries, ARM `push {..., lr}` prologues, and `BL`/`BLX` targets. A set low bit
  means Thumb; the loader sets IDA's `T` register around those functions.

## Start-up code

The main program begins with a function that calls nine others in a fixed order and then exits.
They are named with plain words, not with the names of any library, after what their code does:

| call | name | what the code does |
|---|---|---|
| entry | `_start` | calls the others |
| 1 | `_clear_bss` | writes zero over a range of memory |
| 2 | `_init_locale` | fills the language and character tables of the C library |
| 3 | `_init_platform` | starts the operating system and service interfaces |
| 4 | `_init_heap` | the game's own code: reads the free memory and builds the heap |
| 5 | `__cpp_initialize_aeabi` | runs the C++ constructors of global objects |
| 6 | `__libc_init_array` | calls every function of a pointer table (empty in the game) |
| 7 | `_init_runtime` | last library set-up before the game |
| 8 | `main` | the game |
| 9 | `exit` | ends the program |

Nothing is named if the first nine words do not have that shape. The comment on each address
starts with `ctrscope boot:`.

## System calls and service requests

The main program also gets names from libctru, the open-source library of devkitPro (names and
numbers only, listed in `src/ctru_table.rs`, generated by `tools/gen_ctru_table.py`):

* **System calls**: a short function with one `svc N` instruction is named `svcXxx`
  (`svcSleepThread`, `svcCreateEvent`, ...). Most calls are written inline in the game and have
  no function to name.
* **Service requests**: to ask a service for something (file system, GPU, camera...), a function
  writes a command header word into the thread command buffer and executes `svc 0x32`. The
  header word is a number, so it identifies the command. The function is named like the libctru
  function that sends the same header (`FSUSER_OpenFile`...).

A header can belong to several services, so a request function is named only when it holds one
known header, is small, and at least two request functions next to it can belong to the same
service (same name prefix, `FSUSER_`, `GSPGPU_`...). Every other one only gets a comment with
the candidates. These names are **probable**, not proven: the comment on the address says where
the name comes from (`ctrscope svc:` or `ctrscope ipc:`). Check one before you rely on it. libctru is under the zlib license; only function names and
numbers are taken from it.

## Notes between databases

`ida/export_notes.py` writes your names, comments and function comments on the main program to
`notes_main.tsv` in the game folder (names and comments made by the loader or by IDA's RTTI
plugins are left out). `ida/import_notes.py` applies them in another database. Existing user
names are kept unless `CTRSCOPE_OVERWRITE=1`.

## Tests

`cargo test --release`. Unit tests cover decompression, header parsing, relocation and RTTI
scanning on hand-made data. Two end-to-end tests run on real CIAs and are skipped when the
unless you give the paths in `CTRSCOPE_CIA_OR`, `CTRSCOPE_CIA_AS` and
`CTRSCOPE_AS_DUMP`: the Alpha Sapphire `.code` must match a clean runtime dump of the main
program (all but a few hundred rewritten words), and Omega Ruby must give all 146 modules with
the `btl::BattleMainProc` table, correct data placement and no overlapping segments.

## Known limits

* Encrypted CIAs are rejected.
* Static patch tables ("fix" step) are not applied; they are only counted.
* Relocation types other than 0, 2, 3 and 10 are counted as unsupported and left untouched.
* Thumb code is found only through exports, tables and `BLX`; Thumb-only helpers reached by
  `BL` from Thumb code are left to IDA's analysis.
