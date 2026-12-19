# -*- coding: utf-8 -*-
# ctrscope loader for IDA Pro (IDAPython). Tested on IDA 7.6 with Python 3 only.
#
# Driven by a generated load_<module>.py that defines CTRSCOPE_DIR and CTRSCOPE_MODULES.
# Open any file in IDA first (File type "Binary file", processor "ARM"), then run the driver.
# The loader removes the segments created by the binary loader, recreates the real ones from
# the .map files, and adds names, functions, virtual tables and comments.
#
# Environment variables:
#   CTRSCOPE_NO_FUNCS=1   skip function creation (fast, for tests)
#   CTRSCOPE_QUIT=1       save and exit IDA when done (batch use)
import os
import idc
import idaapi
import idautils
import ida_segment
import ida_bytes
import ida_name
import ida_funcs
import ida_idp
import ida_segregs
import ida_idaapi
import ida_auto
import ida_kernwin

try:
    import ida_typeinf  # noqa: F401
except ImportError:
    pass

_BADADDR = ida_idaapi.BADADDR
_first_seg = [None]
_stats = {"segments": 0, "names": 0, "name_fail": 0, "functions": 0, "thumb_functions": 0,
          "func_fail": 0, "vtables": 0, "vtable_slots": 0, "typed_vtables": 0, "comments": 0}


def _say(msg):
    print("[ctrscope] " + msg)


def _read_map(path):
    recs = []
    with open(path, "r") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if line:
                recs.append(line.split("\t"))
    return recs


def _t_reg():
    try:
        return ida_idp.str2reg("T")
    except Exception:
        return -1


def _set_t(ea, value):
    rg = _t_reg()
    if rg < 0:
        return
    try:
        ida_segregs.split_sreg_range(ea, rg, value, ida_segregs.SR_user)
    except Exception:
        pass


def _add_segment(name, start, end, cls, perm):
    s = ida_segment.segment_t()
    s.start_ea = start
    s.end_ea = end
    s.bitness = 1  # 32-bit
    s.perm = perm
    ok = ida_segment.add_segm_ex(s, name, cls, ida_segment.ADDSEG_NOSREG)
    if not ok:
        _say("cannot create segment %s %08X-%08X" % (name, start, end))
        return False
    seg = ida_segment.getseg(start)
    if seg is not None:
        seg.perm = perm
        seg.update()
    _stats["segments"] += 1
    return True


def _load_bytes(path, off, ea, size):
    if size <= 0:
        return
    loadfile = getattr(idc, "loadfile", None)
    if loadfile is not None:
        loadfile(path, off, ea, size)
        return
    with open(path, "rb") as f:
        f.seek(off)
        data = f.read(size)
    ida_bytes.put_bytes(ea, data)


def _set_name(ea, name):
    flags = ida_name.SN_NOWARN | ida_name.SN_NOCHECK
    if ida_name.set_name(ea, name, flags):
        _stats["names"] += 1
        return True
    if ida_name.set_name(ea, "%s_%X" % (name, ea), flags):
        _stats["names"] += 1
        return True
    _stats["name_fail"] += 1
    return False


def _make_function(ea, thumb):
    if thumb:
        _set_t(ea, 1)
    ok = ida_funcs.add_func(ea)
    if thumb:
        f = ida_funcs.get_func(ea)
        if f is not None:
            _set_t(f.end_ea, 0)
        else:
            _set_t(ea, 0)
    if ok:
        _stats["functions"] += 1
        if thumb:
            _stats["thumb_functions"] += 1
    else:
        _stats["func_fail"] += 1
    return ok


def _apply_vtable(ea, count, label, cls, mangled):
    size = count * 4
    ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, size)
    ida_bytes.create_data(ea, ida_bytes.FF_DWORD, size, _BADADDR)
    try:
        ida_bytes.op_plain_offset(ea, 0, 0)
    except Exception:
        try:
            idc.op_plain_offset(ea, 0, 0)
        except Exception:
            pass
    _set_name(ea, label)
    ida_bytes.set_cmt(ea, "vtable of %s (%d entries), type info %s" % (cls, count, mangled), 1)
    # Type the table as an array of function pointers.
    decl = "void (*%s[%d])(void);" % (label, count)
    for fn in ("SetType", "set_type"):
        f = getattr(idc, fn, None)
        if f is not None:
            try:
                if f(ea, decl):
                    _stats["typed_vtables"] += 1
            except Exception:
                pass
            break
    _stats["vtables"] += 1
    _stats["vtable_slots"] += count


def load_module(d, mod):
    path = os.path.join(d, mod + ".map")
    recs = _read_map(path)
    no_funcs = os.environ.get("CTRSCOPE_NO_FUNCS")
    # 1. segments and bytes
    for r in recs:
        if r[0] != "seg":
            continue
        name, start, end, cls, perm, fname, off, size = r[1:9]
        start = int(start, 16)
        end = int(end, 16)
        if _add_segment(name, start, end, cls, int(perm)):
            if _first_seg[0] is None:
                _first_seg[0] = start
            _load_bytes(os.path.join(d, fname), int(off), start, int(size))
    # 2. type info objects and names
    for r in recs:
        if r[0] == "typeinfo":
            _set_name(int(r[1], 16), r[2])
    # 3. functions first (so that names are attached to real functions)
    funcs = []
    if not no_funcs:
        for r in recs:
            if r[0] == "func":
                funcs.append((int(r[1], 16), r[2] == "1"))
        for r in recs:
            if r[0] == "name" and r[3] == "f":
                funcs.append((int(r[1], 16), r[2] == "1"))
        for ea, thumb in sorted(set(funcs)):
            if ida_funcs.get_func(ea) is None:
                _make_function(ea, thumb)
    # 4. names
    for r in recs:
        if r[0] == "name":
            _set_name(int(r[1], 16), r[4])
    # 5. vtables
    for r in recs:
        if r[0] == "vtable":
            _apply_vtable(int(r[1], 16), int(r[2]), r[3], r[4], r[5])
    # 6. comments
    for r in recs:
        if r[0] == "cmt":
            ida_bytes.set_cmt(int(r[1], 16), r[2], 0)
            _stats["comments"] += 1


def _processor_is_arm():
    try:
        import ida_ida
        name = ida_ida.inf_get_procname()
    except Exception:
        name = idaapi.get_inf_structure().procname
    return str(name).lower().startswith("arm")


def run(d, modules):
    # Changing the processor of an open database crashes IDA, so refuse instead.
    if not _processor_is_arm():
        msg = ("ctrscope: this database uses the wrong processor.\n"
               "Close it, open the .bin file again with Processor type = ARM "
               "(ARM little-endian), then run this script.")
        _say(msg)
        try:
            ida_kernwin.warning(msg)
        except Exception:
            pass
        return
    # Let the analysis of the placeholder binary finish before its segments are removed.
    try:
        ida_auto.auto_cancel(0, _BADADDR)
    except Exception:
        pass
    ida_auto.auto_wait()
    for ea in list(idautils.Segments()):
        ida_segment.del_segm(ea, ida_segment.SEGMOD_KILL)
    for m in modules:
        _say("loading " + m)
        _first_seg[0] = None
        load_module(d, m)
    _say("result: " + ", ".join("%s=%d" % (k, _stats[k]) for k in sorted(_stats)))
    # Show the last module loaded (the CRO in a CRO driver, the main program otherwise).
    if _first_seg[0] is not None:
        try:
            ida_kernwin.jumpto(_first_seg[0])
        except Exception:
            pass
    if os.environ.get("CTRSCOPE_QUIT"):
        idc.qexit(0)


run(CTRSCOPE_DIR, CTRSCOPE_MODULES)  # noqa: F821
