"""One function's lift, put together as `export` puts it together.

This is what the engine is entered at: the tables are handed to it once for an image
and each call names a code range. It is Python like the rest, and runs as Python
wherever there is no engine, so the two can be held to the same text.
"""
from __future__ import annotations

from ..branches import row_kinds
from ..disasm import (annotate, cut_end, disassemble_range, monomorphic_entry,
                      rebaser, truncated_by)
from ..expr import lift_function


class Tables:
    """What a lift reads beside the code itself: built once for an image."""

    __slots__ = ("image", "names", "pool", "arity", "entry", "returns", "selectors",
                 "layout", "allocs", "casts", "thread", "show")

    def __init__(self, image, names, pool, arity, entry, returns, selectors, layout,
                 allocs, casts, thread, show=None):
        self.image = image
        self.names = names
        self.pool = pool
        self.arity = arity
        self.entry = entry
        self.returns = returns
        self.selectors = selectors
        self.layout = layout
        self.allocs = allocs
        self.casts = casts
        self.thread = thread
        #: How a code address is written (disasm.Printer). export's knows the class of
        #: each callee; it reads only, so one serves every function.
        self.show = show if show is not None else rebaser(image)


def lift(t, cr):
    """The lines of the body of the code range `cr`, or None where it has no code."""
    image = t.image
    dis = disassemble_range(image, cr)
    if not dis:
        return None
    ann = annotate(dis, t.names, t.pool, kinds=row_kinds(image, dis))
    return lift_function(ann, t.pool, receiver=t.entry.names(cr), arity=t.arity,
                         selectors=t.selectors, arch=image.arch,
                         fields=t.layout.for_function(cr.owner_ref), allocs=t.allocs,
                         casts=t.casts, show=rebaser(image), cut_end=cut_end(cr, dis),
                         returns=t.returns, mono=monomorphic_entry(image, cr),
                         stack=t.entry.stack(cr), thread=t.thread)


def body(t, cr, ref, lone, most, depth):
    """What `export` prints of the code at `cr`, for the function `ref` printed alone
    or as a member of its class and read up to `most` instructions: (the instructions
    read, how many more there are, where the rows end if they say it, the names
    between the brackets of the signature, the lines of the body), or None where
    there is no code. It asks of the lifter what export's render asks, argument for
    argument, and the tests hold the two to the same tree."""
    image = t.image
    dis = disassemble_range(image, cr, most)
    if not dis:
        return None
    ann = annotate(dis, t.names, t.pool, kinds=row_kinds(image, dis))
    body = lift_function(ann, t.pool, receiver=t.entry.names(cr), arity=t.arity,
                         indent="  ", depth=depth, selectors=t.selectors,
                         arch=image.arch,
                         fields=(t.layout.for_function(ref) if lone
                                 else t.layout.for_member(ref)),
                         allocs=t.allocs, casts=t.casts, show=t.show,
                         cut_end=cut_end(cr, dis, most), returns=t.returns,
                         mono=monomorphic_entry(image, cr), stack=t.entry.stack(cr),
                         thread=t.thread)
    return (len(dis), truncated_by(cr, dis, most), getattr(dis, "end", None),
            t.entry.params(cr, body), list(body))


def ready(t):
    """Have the tables work out in Python what they work out once, at the first
    question, before they are handed to the engine: the calls of the image by callee
    (expr._bl_sites reads the whole image at once, in a way the engine does not
    follow), the tables of the pool's objects and of the functions at each entry, and
    what a first lift leaves on the image. Every process that lifts would else work
    them out again, or give its functions up. An answer does not depend on what was
    asked before it, so this changes none."""
    try:
        held = getattr(t.pool, "held", None)
        if held is not None:
            held.ready()
        t.entry.ready()
    except Exception:       # the body that needs one builds it, and says what stops it
        pass
    for cr in t.image.all_ranges:
        if cr.size:
            t.returns(cr.pc_offset)
            try:
                body(t, cr, cr.owner_ref, True, cr.size + 1, 1)
            except Exception:       # the export meets it again, and says so there
                pass
            break
