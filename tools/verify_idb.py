# Counts what a ctrscope database holds; run with idat -S on a finished .idb.
import idautils, idc, ida_segment, ida_bytes, ida_funcs
segs = [(idc.get_segm_name(s), s, idc.get_segm_end(s)) for s in idautils.Segments()]
names = list(idautils.Names())
vt = [(a, n) for a, n in names if n.startswith("vtable_")]
typed = 0
for a, n in vt:
    t = idc.get_type(a)
    if t and "(*" in t:
        typed += 1
funcs = list(idautils.Functions())
named_funcs = sum(1 for f in funcs if not idc.get_func_name(f).startswith("sub_"))
out = ["segments=%d" % len(segs)]
for n, s, e in segs:
    out.append("  %s %08X-%08X" % (n, s, e))
out.append("names=%d" % len(names))
out.append("functions=%d named_functions=%d" % (len(funcs), named_funcs))
out.append("vtables=%d typed_as_function_pointer_arrays=%d" % (len(vt), typed))
if vt:
    out.append("example: %08X %s type=%s" % (vt[0][0], vt[0][1], idc.get_type(vt[0][0])))
open(r"verify_result.txt", "w").write("\n".join(out) + "\n")
idc.qexit(0)
