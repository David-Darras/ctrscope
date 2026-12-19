# -*- coding: utf-8 -*-
# Exports what you typed in the main program (names, comments, function comments) to
# notes_main.tsv in the game folder (one level above this script), so other databases can import it (import_notes.py).
# Run inside IDA: File > Script file...  Needs IDAPython; tested on IDA 7.6 only.
import os
import idc
import idautils
import ida_bytes
import ida_funcs
import ida_name
import ida_kernwin

MAIN_SEGMENTS = (".text", ".rodata", ".data", ".bss")
try:
    HERE = os.path.dirname(os.path.abspath(__file__))
except NameError:
    HERE = r"@DIR@"  # filled in by ctrscope when it writes this script
# One notes file per game folder, shared by ida/ and ida_all/.
NOTES_DEFAULT = os.path.join(os.path.dirname(HERE), "notes_main.tsv")
OUT = os.environ.get("CTRSCOPE_NOTES") or NOTES_DEFAULT


def _clean(t):
    return t.replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "").replace("\n", "\\n")


# Names and comments made by the loader (and by IDA itself on RTTI) are not your notes.
loader_names = set()
loader_cmts = set()
_map = os.path.join(HERE, "main.map")
if os.path.exists(_map):
    with open(_map, "r") as fh:
        for line in fh:
            r = line.rstrip("\n").split("\t")
            if r[0] == "name":
                loader_names.add((int(r[1], 16), r[4]))
            elif r[0] == "typeinfo":
                loader_names.add((int(r[1], 16), r[2]))
            elif r[0] == "vtable":
                loader_names.add((int(r[1], 16), r[3]))
            elif r[0] == "cmt":
                loader_cmts.add((int(r[1], 16), r[2]))
AUTO_PREFIXES = ("vtable of ", "reference to ", "type descriptor", "same address:", "attribute",
                 "count of base classes", "base class'", "offset to ", "flags", "type info")
AUTO_NAME_PREFIXES = ("vtable_", "_ZTI", "_ZTS", "_ZTV")


def _mine(ea, text):
    return (ea, text) not in loader_cmts and not text.startswith(AUTO_PREFIXES)


rows = []
for seg in idautils.Segments():
    if idc.get_segm_name(seg) not in MAIN_SEGMENTS:
        continue
    ea = seg
    end = idc.get_segm_end(seg)
    while ea != idc.BADADDR and ea < end:
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.has_user_name(flags):
            n = ida_name.get_name(ea)
            if (ea, n) not in loader_names and not n.startswith(AUTO_NAME_PREFIXES):
                rows.append(("name", ea, n))
        c = idc.get_cmt(ea, 0)
        if c and _mine(ea, c):
            rows.append(("cmt", ea, c))
        c = idc.get_cmt(ea, 1)
        if c and _mine(ea, c):
            rows.append(("rcmt", ea, c))
        ea = ida_bytes.next_head(ea, end)
for f in idautils.Functions():
    c = idc.get_func_cmt(f, 0)
    if c and _mine(f, c):
        rows.append(("fcmt", f, c))
    c = idc.get_func_cmt(f, 1)
    if c and _mine(f, c):
        rows.append(("frcmt", f, c))
with open(OUT, "w") as fh:
    for kind, ea, text in rows:
        fh.write("%s\t0x%X\t%s\n" % (kind, ea, _clean(text)))
msg = "ctrscope: %d notes written to %s" % (len(rows), OUT)
print(msg)
try:
    ida_kernwin.info(msg)
except Exception:
    pass
if os.environ.get("CTRSCOPE_QUIT"):
    idc.qexit(0)
