# -*- coding: utf-8 -*-
# Imports notes_main.tsv (written by export_notes.py in another database) into this one:
# names are applied to the main program, comments are added. Existing user names are kept
# unless CTRSCOPE_OVERWRITE=1. Needs IDAPython; tested on IDA 7.6 only.
import os
import idc
import ida_bytes
import ida_name
import ida_kernwin

try:
    HERE = os.path.dirname(os.path.abspath(__file__))
except NameError:
    HERE = r"@DIR@"  # filled in by ctrscope when it writes this script
# One notes file per game folder, shared by ida/ and ida_all/.
NOTES_DEFAULT = os.path.join(os.path.dirname(HERE), "notes_main.tsv")
SRC = os.environ.get("CTRSCOPE_NOTES") or NOTES_DEFAULT
OVERWRITE = bool(os.environ.get("CTRSCOPE_OVERWRITE"))


def _unclean(t):
    out = []
    i = 0
    while i < len(t):
        if t[i] == "\\" and i + 1 < len(t):
            n = t[i + 1]
            out.append({"t": "\t", "n": "\n", "\\": "\\"}.get(n, n))
            i += 2
        else:
            out.append(t[i])
            i += 1
    return "".join(out)


counts = {"name": 0, "cmt": 0, "rcmt": 0, "fcmt": 0, "frcmt": 0, "skipped": 0}
with open(SRC, "r") as fh:
    for line in fh:
        line = line.rstrip("\n")
        if not line:
            continue
        kind, addr, text = line.split("\t", 2)
        ea = int(addr, 16)
        text = _unclean(text)
        if idc.get_segm_name(ea) == "":
            counts["skipped"] += 1
            continue
        if kind == "name":
            if ida_bytes.has_user_name(ida_bytes.get_flags(ea)) and not OVERWRITE:
                counts["skipped"] += 1
                continue
            if ida_name.set_name(ea, text, ida_name.SN_NOWARN | ida_name.SN_NOCHECK):
                counts["name"] += 1
        elif kind == "cmt":
            idc.set_cmt(ea, text, 0)
            counts["cmt"] += 1
        elif kind == "rcmt":
            idc.set_cmt(ea, text, 1)
            counts["rcmt"] += 1
        elif kind == "fcmt":
            idc.set_func_cmt(ea, text, 0)
            counts["fcmt"] += 1
        elif kind == "frcmt":
            idc.set_func_cmt(ea, text, 1)
            counts["frcmt"] += 1
msg = "ctrscope: imported " + ", ".join("%s=%d" % (k, counts[k]) for k in sorted(counts))
print(msg)
try:
    ida_kernwin.info(msg)
except Exception:
    pass
if os.environ.get("CTRSCOPE_QUIT"):
    idc.qexit(0)
