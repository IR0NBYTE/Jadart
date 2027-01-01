"""Frida hooks that log a Dart function's arguments and return value, at its real entry.

From Dart 3.4 most functions get their fixed parameters in x1, x2, x3, x5, x6 and x7 (x4
holds the arguments descriptor), so the Dart stack at [x15 + 8*i] holds none of them.
Where arguments are on the stack, [x15+0] is the last one.

What the hook claims is what the snapshot proves:
- The entry. A Code object with a monomorphic entry opens on the miss handler. Calls
  land disasm.aot_entry_offset bytes in, and the hook goes there.
- The convention, in part. Before 3.4 everything is on the stack, and so it is in every
  version for the kinds in STACK_KINDS. For every other function 3.4 passes fixed
  parameters in registers unless the function is generic or the global type flow
  analysis kept it on the stack. Neither fact is in the snapshot, so the hook shows
  both places and says why.
- Not the type of a value. An even word may be a Smi or an unboxed int, and the hook
  prints it both ways. An odd word is named as an object only when it lies inside the
  compressed heap (its upper half equals the heap base in x28) and its header gives a
  class id the snapshot has a class for.

The hooks only observe: onEnter and onLeave log, and nothing writes to the process.
"""
from __future__ import annotations

import json
import re

from .disasm import bare_hex
from .errors import InputError
from .interop import binary_info, called, visible, _shown, _shown_name, _checks

#: Function kinds MaxNumberOfParametersInRegisters returns 0 for (object.cc, 3.4.0 to
#: 3.13.0): the VM calls them through the stack whatever their signature.
STACK_KINDS = frozenset({
    "ClosureFunction", "ImplicitClosureFunction", "FieldInitializer", "MethodExtractor",
    "NoSuchMethodDispatcher", "InvokeFieldDispatcher", "IrregexpFunction",
    "DynamicInvocationForwarder", "FfiTrampoline"})

#: DartCallingConvention::kCpuRegistersForArgs on arm64, 3.4.0 to 3.13.0.
ARG_REGISTERS = ("x1", "x2", "x3", "x5", "x6", "x7")

#: Where an object header keeps the class id: UntaggedObject::ClassIdTag is bits 12 to 31
#: (SizeTag is 4 bits from bit 8) in raw_object.h for 2.19.6, 3.0.6, 3.3.4, 3.4.4, 3.8.1,
#: 3.12.2 and 3.13.0. That is the layout in memory, not the snapshot stream's. 2.18 keeps
#: it in bits 16 to 31, and the script is given the release's own
#: (Epoch.cid_tag_shift).
HEADER_CID_SHIFT, HEADER_CID_BITS = 12, 20


def _register_cc(dart: str) -> bool:
    """Whether this Dart version has the register convention, which 3.4.0 introduced."""
    m = re.match(r"(\d+)\.(\d+)", dart or "")
    return bool(m) and (int(m.group(1)), int(m.group(2))) >= (3, 4)


def convention(sym, dart: str) -> str:
    """`stack`, `registers` (fixed parameters in registers unless the function is
    generic or type flow analysis kept it on the stack) or `unknown` (the range has no
    Function, so its kind is not known)."""
    if not _register_cc(dart):
        return "stack"
    if not sym.kind:
        return "unknown"
    return "stack" if sym.kind in STACK_KINDS else "registers"


def check_target(image, hdr) -> None:
    """Raise InputError for anything but Android arm64. The calling convention and the
    heap checks are written for arm64, and the module and export names for Android's
    loader."""
    arch = hdr.arch.name if hdr.arch is not None else ""
    if arch != "arm64":
        raise InputError(f"hook supports Android arm64 builds only; this one is "
                         f"{arch or 'an unknown target'}")
    tokens = (hdr.features or "").split()
    if image.container == "elf" and "arm64-sysv" in tokens:
        # Through 2.18 the features name an ABI and no OS (dart.cc:1144-1149 at 2.18.6),
        # and Linux shares this one with Android.
        raise InputError("hook supports Android arm64 builds only, and this snapshot "
                         "does not say which OS it was built for: its Dart release "
                         "names the ABI alone, `arm64-sysv`")
    if image.container != "elf" or "android" not in tokens:
        raise InputError("hook supports Android arm64 builds only; this one was built "
                         "for another OS")
    if not hdr.arch.compressed:
        # Android arm64 always has them; the heap check in the script depends on it.
        raise InputError("hook expects compressed pointers on Android arm64, and this "
                         "build has none")


_PRIVATE_KEY = re.compile(r"@\d+")


def _typed(target: str) -> str:
    """A target as a message repeats it: escaped, but for the mark of a given name."""
    return _shown(target[:-1]) + "^" if target.endswith("^") else _shown(target)


def select(syms: list, targets: list, all_matches: bool = False, notes=None):
    """Resolve names, `Owner.name` or 0x addresses to ranges. Returns (chosen, problems).

    Hex digits without `0x` are a name first. Where no function has that name they are
    read as an address, as `lift` and `disasm` read them, and a line saying so is
    added to `notes` when a list is given.

    An address has to be a range start or its entry, since anything else is in the middle
    of a function. A name that matches several ranges is a problem that lists them, unless
    all_matches is set.

    Every piece of a problem that came out of the binary is escaped where it is put
    into the text. A newline in a name or a library url would otherwise add a line that
    reads like a real candidate."""
    chosen, problems, seen = [], [], set()
    for t in targets:
        # A range with no name is labelled by its address (disasm.sub_label), and the
        # label is accepted as that address.
        a = t[len("sub_"):] if t[:6].lower() == "sub_0x" else t
        a = a[len("shared_"):] if a[:9].lower() == "shared_0x" else a
        def at(addr, said):
            hit = [s for s in syms if addr in (s.va, s.entry_va)]
            if not hit:
                inside = next((s for s in syms if s.va <= addr < s.va + s.size), None)
                where = (f"; it is inside "
                         f"{called(inside) or 'an anonymous range'} "
                         f"at 0x{inside.va:x} (+0x{addr - inside.va:x})" if inside else "")
                problems.append(f"{said} is not the start or the entry of a code "
                                f"range{where}")
            return hit

        if re.fullmatch(r"0x[0-9a-fA-F]+", a):
            hit = at(int(a, 16), t)
        else:
            # A private name carries its library key (_State@1234.build), which is
            # optional in the target. A name is matched as written and as it is printed,
            # escaped (fill.visible, #74) and cut when it is long (#94), so a name copied
            # out of the output finds its function.
            bare = _PRIVATE_KEY.sub("", t)

            def spelled(s):
                # A body several functions share answers to each of their names.
                names = (s.name, s.qualified) + s.shared_by
                return (names + tuple(visible(n) for n in names)
                        + tuple(_shown(n) for n in names) + (_shown_name(s),))

            hit = [s for s in syms if s.name and (t in spelled(s) or
                   bare in {_PRIVATE_KEY.sub("", n) for n in spelled(s)})]
            # A name a reader gave, as notes.Given.find takes one: with its mark it is
            # asked for first, without it only where the binary has no such name.
            if not hit or t.endswith("^"):
                hit = [s for s in syms if s.given and s.given in (t, t + "^")] or hit
            number = bare_hex(t) if not hit else None
            if number is not None:
                # A pasted address often lacks its 0x. No function has this name, so
                # it is the number, and what was done with it is said.
                read = f"no function is named {t.strip()!r}: read as 0x{number:x}"
                hit = at(number, f"{read}, which")
                if hit and notes is not None:
                    notes.append(read)
            elif not hit:
                problems.append(f"no function named {_typed(t)}")
            elif len(hit) > 1 and not all_matches:
                lines = [f"  0x{s.va:x}  {called(s)}  "
                         f"{_shown(s.library)}" for s in hit[:20]]
                more = [f"  ... {len(hit) - 20} more"] if len(hit) > 20 else []
                problems.append("\n".join(
                    [f"{_typed(t)} names {len(hit)} functions; give Owner.name, an "
                     f"address, or --all:"] + lines + more))
                hit = []
        for s in hit:
            if s.pc_offset not in seen:
                seen.add(s.pc_offset)
                chosen.append(s)
    return chosen, problems


#: Bytes of the entry the generated script compares before it attaches.
GUARD_BYTES = 8


def plan(image, hdr, fr, chosen: list) -> list:
    """What to hook, with the bytes the script checks first. Raises InputError when an
    entry is not known, or when the entry and its guard window do not lie inside the
    instructions image.

    The offsets come from the snapshot, so a crafted one can put them anywhere. Past
    the end of the image the slice below would be empty, the script would compare no
    bytes with no bytes, and it would attach to a live process at an address nothing
    verified."""
    dart = hdr.epoch.dart if hdr.epoch is not None else ""
    out = []
    for s in chosen:
        # Escaped before it goes into a message: a newline in the name would add lines
        # that read like jadart's own output.
        who = called(s) or hex(s.va)
        if s.entry_offset is None:
            if s.entry_error:
                raise InputError(f"{who} cannot be hooked: {s.entry_error}")
            raise InputError(f"the entry of {who} is not known for this target")
        at = s.pc_offset + s.entry_offset
        # code_symbols already refuses these. They are checked again for a CodeSymbol
        # built by hand, since a script attaches to this address in a live process.
        if s.entry_offset >= s.size:
            raise InputError(
                f"{who} declares an entry 0x{s.entry_offset:x} into a range of "
                f"{s.size} bytes, so the entry is outside its own code")
        if at < 0 or at + GUARD_BYTES > len(image.text):
            raise InputError(
                f"the entry of {who} is at 0x{at:x}, which leaves no {GUARD_BYTES} bytes "
                f"inside the {len(image.text)}-byte instructions image to check before "
                f"hooking")
        anon = f"anon_{s.va:x}"
        out.append({"name": _shown_name(s) or anon, "called": called(s) or anon,
                     **({"given": s.given} if s.given else {}), "va": s.va,
                     "entry_va": s.entry_va, "off": at, "size": s.size,
                     "bytes": image.text[at:at + GUARD_BYTES].hex(), "kind": s.kind,
                     "convention": convention(s, dart), "static": s.static,
                     "library": _shown(s.library)})
    return out


def _classes(fr, hdr) -> dict:
    """Class id -> name, from the snapshot's Class objects. The VM's predefined classes
    the snapshot leaves unnamed (strings, doubles, lists) are named from the epoch's
    cid table, which is class_id.h for that release."""
    names = {}
    table = hdr.epoch.cid_table if hdr.epoch is not None else None
    if table is not None:
        for cid, nm in table.names.items():
            if cid < table.num_predefined:
                names[str(cid)] = nm[:-3] if nm.endswith("Cid") else nm
    for _ref, name_ref, cid, _sup in fr.classes:
        nm = fr.strings.get(name_ref, "")
        if nm:
            names[str(cid & 0xFFFFFFFF)] = _shown(nm)
    return names


def render_frida(image, hdr, fr, syms: list, hooks: list, label: str, version: str) -> str:
    """The script. `syms` is every range, for the check of the whole binary, and
    `hooks` is what plan() returned."""
    info = binary_info(image, hdr, label)
    data = {
        # The symbol this binary exports, which the script resolves at run time: a Dart
        # 3.13 library has no _kDartIsolateSnapshotInstructions.
        "anchor": image.anchor_symbol,
        "checks": _checks(image, syms),
        "cid": {"shift": hdr.epoch.cid_tag_shift,
                "mask": (1 << hdr.epoch.cid_tag_bits) - 1},
        "classes": _classes(fr, hdr),
        "registers": list(ARG_REGISTERS),
        "hooks": [{"name": h["called"],
                   **{k: h[k] for k in ("off", "bytes", "convention", "kind", "static")}}
                  for h in hooks],
    }
    header = [
        f"Jadart {version} Frida hooks: {len(hooks)} function(s) in {info['file']}, "
        f"Dart {info['dart']} ({info['epoch']}), {info['arch']}.",
        "Run: frida -U -f <package> -l <this file>  (Frida 16.7 or later, or 17)",
        "The hooks only log. Each one is placed at the address calls land on, found from "
        f"{image.anchor_symbol} in libapp.so, after its bytes are checked.",
    ]
    header = ["// " + re.sub(r"[^\x20-\x7e]", "?", line) for line in header]
    body = _FRIDA.replace("{data}", json.dumps(data, ensure_ascii=True,
                                               separators=(",", ":")))
    return "\n".join(header) + "\n" + body


_FRIDA = r"""'use strict';

const MODULE = 'libapp.so';  // the engine's default; an app can rename it in its manifest
const STACK_SLOTS = 4;       // Dart stack words shown on entry; [x15+0] is the LAST stack argument
const SHOW_DOUBLES = true;   // d0-d5, where unboxed double arguments arrive. On by
                             // default: the snapshot does not record which parameters
                             // are unboxed, so leaving these out hides an argument
                             // entirely rather than merely showing less.
const LOG_LIMIT = 200;       // calls logged per function before it goes quiet

const J = {data};

function hex(bytes) {
  return Array.prototype.map.call(new Uint8Array(bytes),
    b => ('0' + b.toString(16)).slice(-2)).join('');
}

function smi(p) {
  // A Smi is the value shifted left once. With compressed pointers the VM keeps
  // 31 bits and reads the low half sign-extended, as done here.
  if (typeof BigInt !== 'function') return '?';
  return (BigInt.asIntN(32, BigInt(p.toString())) >> BigInt(1)).toString();
}

function objectClass(p, ctx) {
  // Every heap object lies in the 4 GB cage whose upper half x28 holds in its low half.
  if (p.shr(32).and(0xffffffff).toUInt32() !== ctx.x28.and(0xffffffff).toUInt32())
    return null;
  try {
    const cid = (p.sub(1).readU32() >>> J.cid.shift) & J.cid.mask;
    const name = J.classes[String(cid)];
    return name === undefined ? null : name + ', cid ' + cid;
  } catch (e) {
    return null;
  }
}

function show(p, ctx) {
  const raw = p.toString();
  if (p.equals(ctx.x22)) return raw + '  null';
  if (p.and(1).isNull()) return raw + '  Smi ' + smi(p) + ' if tagged, or an unboxed int';
  const cls = objectClass(p, ctx);
  return raw + (cls ? '  ' + cls : '  odd, not an object this snapshot has a class for');
}

function enter(h, ctx) {
  const lines = ['[jadart] ' + h.name + ' called'];
  if (h.convention !== 'stack') {
    // Only an instance function takes a receiver. The snapshot records the static bit,
    // so say which it is rather than calling x1 the receiver for a static function.
    const who = h.static === true ? '  fixed parameters'
      : h.static === false ? '  fixed parameters, receiver first'
      : '  fixed parameters, receiver first if this is an instance function';
    lines.push(h.convention === 'registers'
      ? who + ', unless the function is generic or was kept on the stack:'
      : '  kind unknown, so parameters may be in registers or on the stack:');
    for (const r of J.registers) lines.push('    ' + r + ' = ' + show(ctx[r], ctx));
    if (SHOW_DOUBLES) {
      // The snapshot does not record which parameters are unboxed doubles, so these are
      // whatever the registers happen to hold. For a function that takes none they are
      // leftovers, and saying so beats listing them as if they were arguments.
      const ds = [];
      for (let i = 0; i < 6; i++)
        if (ctx['d' + i] !== undefined) ds.push('d' + i + '=' + ctx['d' + i]);
      if (ds.length)
        lines.push('  d0-d5, where an unboxed double argument would arrive; leftovers if '
                   + 'this function takes none:\n    ' + ds.join('  '));
    }
  }
  lines.push('  Dart stack, last stack argument first:');
  for (let i = 0; i < STACK_SLOTS; i++) {
    let v;
    try {
      v = show(ctx.x15.add(8 * i).readPointer(), ctx);
    } catch (e) {
      v = 'unreadable';
    }
    lines.push('    [x15+0x' + (8 * i).toString(16) + '] = ' + v);
  }
  console.log(lines.join('\n'));
}

function install(mod) {
  const base = mod.findExportByName(J.anchor);
  if (base === null) {
    console.log('[jadart] ' + mod.name + ' does not export ' + J.anchor + ', nothing hooked');
    return;
  }
  for (const c of J.checks) {
    const got = hex(base.add(c.off).readByteArray(c.hex.length / 2));
    if (got !== c.hex) {
      console.log('[jadart] bytes at ' + J.anchor + '+0x' + c.off.toString(16) + ' are ' + got +
                  ', expected ' + c.hex + ': not the binary these hooks were made for, nothing hooked');
      return;
    }
  }
  let n = 0;
  for (const h of J.hooks) {
    const at = base.add(h.off);
    const got = hex(at.readByteArray(h.bytes.length / 2));
    if (got !== h.bytes) {
      console.log('[jadart] ' + h.name + ': bytes at ' + at + ' are ' + got + ', expected ' +
                  h.bytes + ' (hooked already?), skipped');
      continue;
    }
    let calls = 0;
    Interceptor.attach(at, {
      onEnter() {
        this.log = ++calls <= LOG_LIMIT;
        if (this.log) enter(h, this.context);
        else if (calls === LOG_LIMIT + 1) console.log('[jadart] ' + h.name + ': ' + LOG_LIMIT + ' calls logged, quiet from now on');
      },
      onLeave() {
        if (!this.log) return;
        let line = '[jadart] ' + h.name + ' returned x0 = ' + show(this.context.x0, this.context);
        if (SHOW_DOUBLES && this.context.d0 !== undefined)
          line += ' (d0 = ' + this.context.d0 + ', the return only if it is an unboxed double)';
        console.log(line);
      }
    });
    n++;
  }
  console.log('[jadart] ' + n + ' of ' + J.hooks.length + ' hooks installed, ' +
              J.anchor + ' at ' + base);
}

let installed = false;
function onModule(mod) {
  if (installed || mod.name !== MODULE) return;
  installed = true;
  install(mod);
}

if (typeof Process.attachModuleObserver === 'function') {
  // Called for every module already loaded, then for each new one before it runs.
  Process.attachModuleObserver({ onAdded: onModule });
} else {
  const mod = Process.findModuleByName(MODULE);
  if (mod !== null) onModule(mod);
  else console.log('[jadart] ' + MODULE + ' is not loaded, and this Frida (before 16.7) cannot ' +
                   'wait for it: attach once the app is running');
}
"""
