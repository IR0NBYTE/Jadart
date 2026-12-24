"""Names for the stubs a program calls that its own roots do not name, found through the
vm snapshot beside it.

Through Dart 3.12 an AOT library has every runtime stub twice. The vm snapshot holds the
VM isolate's, one Code for each entry of VM_STUB_CODE_LIST, and its roots end with one ref
for each of them in that list's order (VMSerializationRoots::WriteRoots,
`StubCode::EntryAt(i)`). The isolate snapshot holds the copies generated code calls, the
ObjectStore's, and its roots name them only as far as `slow_tts_stub`, where the AOT root
run ends (objstore.py). The stubs an async or a sync* function calls come after that in
object_store.h: InitAsync, Await, ReturnAsync and the suspend stubs (#462).

One generator makes both copies from one description, so they are the same bytes, except
for the pool slot a `ldr xN, [x27, #off]` names where the two pools number an object
differently. A stub of the isolate snapshot that its roots do not name is given the name
of the vm snapshot's stub it is a copy of.

All of these must hold before a stub is named, and one that fails leaves it as
`sub_0x...`:

- The release has a list here (VM_STUBS), and the vm snapshot has exactly as many
  Code objects as the list has names, each with instructions of its own.
- Every stub that both the isolate roots and the list name is the same code as the
  vm snapshot's stub at that name's position in the list, and there are at least
  MIN_ANCHORS of them. The roots and the list are written by different code from
  different files, so a list that is one entry out anywhere before the last of them
  fails here.
- The range is a Code object nothing owns, which is what a stub is. It is at least
  MIN_SIZE bytes (MIN_SIZE_X64 on x86_64), its bytes are those of one stub of the
  list and of no other, and no other range has them.

The names were checked against the symbols of builds that keep a symbol table, from 2.19.6
to 3.12.0, on arm64 and arm32. The 3.12.2 builds read keep no symbol; they use the same
list as 3.12.0, which stub_code_list.h says it is.

arm32 compares whole bytes only, so a stub whose pool slot differs there (InitAsync,
AwaitWithTypeCheck and InitSyncStar before 3.9) stays unnamed. Dart 3.13 has one snapshot
and names every stub from its roots.
"""
from __future__ import annotations

import re
import struct
from bisect import bisect_right

from .errors import JadartError

#: null, the owner of a stub's Code: the first base object of every snapshot before
#: 3.13 (Serializer::AddBaseObject(Object::null()), and baseobjects._check_roots).
NULL_REF = 1
#: The shortest stub that is named by its bytes. Some of the list are one instruction, and
#: two of those are the same bytes (FrameAwaitingMaterialization and
#: AsynchronousGapMarker). Eight instructions is longer than every one of that kind and
#: shorter than the stubs this is for, which start at 40 bytes.
MIN_SIZE = 32
#: The same floor on x86_64, whose instructions are shorter. The async entry and return
#: stubs are 28 bytes there, which MIN_SIZE would leave out, and the stubs that share
#: bytes are four `int3`. Pool reads are the same slots in both snapshots, so the stubs
#: match exactly (#448).
MIN_SIZE_X64 = 24
#: How many of the stubs the isolate roots name have to be found in the vm snapshot at
#: their list positions. A real build has about 70.
MIN_ANCHORS = 32
#: The longest stub that is named by its bytes, ten times the longest a real build has. It
#: bounds the words `_pool_blind` walks one by one, which a crafted table could otherwise
#: make as many as the file has.
MAX_SIZE = 4096

_ROOTED = re.compile(r"_iso_stub_(\w+)Stub")
VM_INSTRUCTIONS = "_kDartVmSnapshotInstructions"


def read_stub_code(container, blob: bytes, end: int, vm, codes, stub_refs,
                   offsets=None) -> tuple:
    """The instructions of each stub of the vm snapshot, in the order its roots list them,
    or () where they are not what the release's list says.

    `blob` is the vm snapshot's data and `end` where its stream ends, `codes` its Code
    objects as the fill read them, (ref, owner, code index), and `stub_refs` the refs
    its roots end with. `offsets` is where each Code's instructions start, for a
    release that writes that with the Code and has no table of it
    (Epoch.code_text_inline). Nothing here is fatal: with no stub code, the isolate's
    stubs keep only the names the roots give them."""
    from .disasm import parse_instructions_table
    from .snapshot import VM_DATA

    names = VM_STUBS.get(getattr(vm.epoch, "dart", None))
    if names is None or len(names) != len(stub_refs):
        return ()
    try:
        text = container.symbol_bytes(VM_INSTRUCTIONS)
        if offsets is not None:
            pcs, first = offsets, 0
        else:
            pcs, first = parse_instructions_table(
                blob, end, vm.instr_table_rodata_offset, vm.arch, symbol=VM_DATA,
                align=vm.epoch.data_image_align)
    except JadartError:
        return ()
    index = {ref: ci for ref, _owner, ci in codes}
    starts = []
    for ref in stub_refs:
        slot = first + index.get(ref, -1 - first)
        if not 0 <= slot < len(pcs):
            return ()
        starts.append(pcs[slot])
    # Each stub must have its own instructions, as in every real build. The ranges are
    # then disjoint, which bounds the copies below to the image's own size.
    if len(set(starts)) != len(starts):
        return ()
    bounds = sorted(set(pcs))
    out = []
    for pc in starts:
        i = bisect_right(bounds, pc)
        stop = bounds[i] if i < len(bounds) else len(text)
        if not 0 <= pc < stop <= len(text):
            return ()
        out.append(bytes(text[pc:stop]))
    return tuple(out)


def _pool_blind(code: bytes) -> bytes:
    """arm64 `code` with the offset of every `ldr Xt, [x27, #off]` cleared: the same
    stub generated against another object pool."""
    n = len(code) // 4
    words = list(struct.unpack_from(f"<{n}I", code))
    for i, w in enumerate(words):
        # 1111 1001 01 imm12 Rn Rt, Rn = x27 (PP)
        if w & 0xFFC003E0 == 0xF9400360:
            words[i] = w & ~0x003FFC00
    return struct.pack(f"<{n}I", *words) + code[n * 4:]


def _anchored(image, rooted: dict):
    """(the release's stub names, the vm snapshot's code for each, the names both the
    isolate's roots and the list have) where the list is proved to be the vm snapshot's
    order, or None: the conditions of the module docstring up to MIN_ANCHORS."""
    code = getattr(image, "vm_stubs", None) or ()
    epoch = getattr(image, "epoch", None)
    names = VM_STUBS.get(getattr(epoch, "dart", None)) if code and rooted else None
    if names is None or len(names) != len(code):
        return None
    text = image.text
    blinder = _blinder(image)
    size = {cr.pc_offset: cr.size for cr in image.all_ranges if cr.pc_offset in rooted}
    at = {name: i for i, name in enumerate(names)}
    anchored = set()
    for pc, label in rooted.items():
        m = _ROOTED.fullmatch(label)
        i = at.get(m.group(1)) if m else None
        if i is None:
            continue                    # a stub the VM isolate has no copy of
        # The length is compared first, so what is copied is never longer than the vm
        # snapshot's own stub, whatever size the table gives the range.
        n = size.get(pc, 0)
        own = bytes(text[pc:pc + n])
        if n != len(code[i]) or not (own == code[i] or (
                blinder is not None and n <= MAX_SIZE
                and blinder(own) == blinder(code[i]))):
            return None
        anchored.add(m.group(1))
    if len(anchored) < MIN_ANCHORS:
        return None
    return names, code, anchored


def _blinder(image):
    arch = getattr(getattr(image, "arch", None), "name", None)
    return _pool_blind if arch == "arm64" else None


def vm_stub_refs(image, rooted: dict) -> dict:
    """ref -> the stub's name for each Code of the vm snapshot, where the release's list
    is proved to be in the order of its roots (`_anchored`), else empty.

    The vm snapshot's roots end with one ref for each stub in the list's order
    (the module docstring), and `image.vm_stub_refs` is those refs. Generated code calls
    some stubs through the vm isolate's own Code, held in the object pool, and this
    says which stub such a slot is."""
    got = _anchored(image, rooted)
    refs = getattr(image, "vm_stub_refs", None) or ()
    if got is None or len(refs) != len(got[0]):
        return {}
    return dict(zip(refs, got[0]))


def vm_stub_names(image, rooted: dict) -> dict:
    """pc_offset -> `_iso_stub_<Name>Stub` for the isolate's stubs that `rooted`, the
    names its own roots give (objstore.stub_names), leaves out. Empty when the release,
    the list or the anchors fail the conditions in the module docstring."""
    got = _anchored(image, rooted)
    if got is None:
        return {}
    names, code, anchored = got
    text = image.text
    blinder = _blinder(image)
    arch = getattr(getattr(image, "arch", None), "name", None)
    floor = MIN_SIZE_X64 if arch == "x64" else MIN_SIZE
    free = [cr for cr in image.all_ranges
            if cr.pc_offset not in rooted and cr.owner_ref == NULL_REF
            and floor <= cr.size <= MAX_SIZE]
    exact, blind = {}, {}
    for name, c in zip(names, code):
        if name in anchored or not floor <= len(c) <= MAX_SIZE:
            continue
        exact.setdefault(c, []).append(name)
        if blinder is not None:
            blind.setdefault(blinder(c), []).append(name)
    lengths = {len(c) for c in exact}
    found = {}
    for cr in free:
        if cr.size not in lengths:
            continue
        own = bytes(text[cr.pc_offset:cr.pc_offset + cr.size])
        hit = exact.get(own) or (blind.get(blinder(own)) if blinder else None)
        if hit and len(hit) == 1:
            found.setdefault(hit[0], []).append(cr.pc_offset)
    return {pcs[0]: f"_iso_stub_{name}Stub" for name, pcs in found.items()
            if len(pcs) == 1}


# --------------------------------------------------------------------------------------
# Generated by tools/gen_objstore.py --emit-vm-stubs. Do not hand-edit; regenerate.
#: Dart 3.12.2 and 3.12.0. 173 stubs.
_VM_3_12_2 = tuple("""
JumpToFrame RunExceptionHandler RunExceptionHandlerUnbox DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocationProbePoint AllocateArray AllocateMint
AllocateDouble AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array
AllocateUint8Array AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array
AllocateInt32Array AllocateUint32Array AllocateInt64Array AllocateUint64Array
AllocateFloat32Array AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array
AllocateFloat64x2Array AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs
AllocateClosure AllocateClosureGeneric AllocateClosureTA AllocateClosureTAGeneric
AllocateContext AllocateGrowableArray AllocateObject AllocateObjectParameterized
AllocateObjectSlow AllocateRecord AllocateRecord2 AllocateRecord2Named AllocateRecord3
AllocateRecord3Named AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2
CloneContext CallToRuntime LazyCompile InterpretCall ResumeInterpreter
CallBootstrapNative CallNoScopeNative CallAutoScopeNative FixCallersTarget
CallStaticFunction OptimizeFunction InvokeDartCode InvokeDartCodeFromBytecode
DebugStepCheck SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall
ICCallThroughCode MegamorphicCall FixAllocationStubTarget
FixParameterizedAllocationStubTarget Deoptimize DeoptimizeLazyFromReturn
DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping NullIsAssignableToType Subtype1TestCache Subtype2TestCache
Subtype3TestCache Subtype4TestCache Subtype6TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs FieldAccessErrorSharedWithFPURegs
FieldAccessErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
CallNativeThroughSafepoint FfiCallTrampoline FfiCallbackTrampoline InitStaticField
InitLateStaticField InitLateFinalStaticField InitInstanceField InitLateInstanceField
InitLateFinalInstanceField InitSharedLateStaticField Throw ReThrow InstanceOf
InstantiateType InstantiateTypeNonNullableClassTypeParameter
InstantiateTypeNullableClassTypeParameter
InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeArguments
InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await
AwaitWithTypeCheck InitAsync Resume ReturnAsync ReturnAsyncNotFuture InitAsyncStar
YieldAsyncStar ReturnAsyncStar InitSyncStar SuspendSyncStarAtStart
SuspendSyncStarAtYield AsyncExceptionHandler CloneSuspendState FfiAsyncCallbackSend
CheckIsolateFieldAccess CheckedStoreIntoShared EnsureDeeplyImmutable UnknownDartCode
""".split())

#: Dart 3.11.5. 173 stubs.
_VM_3_11_5 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler RunExceptionHandlerUnbox DeoptForRewind
WriteBarrier WriteBarrierWrappers ArrayWriteBarrier AllocationProbePoint AllocateArray
AllocateMint AllocateDouble AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4
AllocateInt8Array AllocateUint8Array AllocateUint8ClampedArray AllocateInt16Array
AllocateUint16Array AllocateInt32Array AllocateUint32Array AllocateInt64Array
AllocateUint64Array AllocateFloat32Array AllocateFloat64Array AllocateFloat32x4Array
AllocateInt32x4Array AllocateFloat64x2Array AllocateMintSharedWithFPURegs
AllocateMintSharedWithoutFPURegs AllocateClosure AllocateClosureGeneric
AllocateClosureTA AllocateClosureTAGeneric AllocateContext AllocateGrowableArray
AllocateObject AllocateObjectParameterized AllocateObjectSlow AllocateRecord
AllocateRecord2 AllocateRecord2Named AllocateRecord3 AllocateRecord3Named
AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2 CloneContext
CallToRuntime LazyCompile InterpretCall ResumeInterpreter CallBootstrapNative
CallNoScopeNative CallAutoScopeNative FixCallersTarget CallStaticFunction
OptimizeFunction InvokeDartCode InvokeDartCodeFromBytecode DebugStepCheck
SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode
MegamorphicCall FixAllocationStubTarget FixParameterizedAllocationStubTarget Deoptimize
DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping NullIsAssignableToType Subtype1TestCache Subtype2TestCache
Subtype3TestCache Subtype4TestCache Subtype6TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs FieldAccessErrorSharedWithFPURegs
FieldAccessErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
CallNativeThroughSafepoint FfiCallTrampoline FfiCallbackTrampoline InitStaticField
InitLateStaticField InitLateFinalStaticField InitInstanceField InitLateInstanceField
InitLateFinalInstanceField InitSharedLateStaticField Throw ReThrow InstanceOf
InstantiateType InstantiateTypeNonNullableClassTypeParameter
InstantiateTypeNullableClassTypeParameter
InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeArguments
InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await
AwaitWithTypeCheck InitAsync Resume ReturnAsync ReturnAsyncNotFuture InitAsyncStar
YieldAsyncStar ReturnAsyncStar InitSyncStar SuspendSyncStarAtStart
SuspendSyncStarAtYield AsyncExceptionHandler CloneSuspendState FfiAsyncCallbackSend
CheckIsolateFieldAccess CheckedStoreIntoShared UnknownDartCode
""".split())

#: Dart 3.10.9. 172 stubs.
_VM_3_10_9 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler RunExceptionHandlerUnbox DeoptForRewind
WriteBarrier WriteBarrierWrappers ArrayWriteBarrier AllocationProbePoint AllocateArray
AllocateMint AllocateDouble AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4
AllocateInt8Array AllocateUint8Array AllocateUint8ClampedArray AllocateInt16Array
AllocateUint16Array AllocateInt32Array AllocateUint32Array AllocateInt64Array
AllocateUint64Array AllocateFloat32Array AllocateFloat64Array AllocateFloat32x4Array
AllocateInt32x4Array AllocateFloat64x2Array AllocateMintSharedWithFPURegs
AllocateMintSharedWithoutFPURegs AllocateClosure AllocateClosureGeneric
AllocateClosureTA AllocateClosureTAGeneric AllocateContext AllocateGrowableArray
AllocateObject AllocateObjectParameterized AllocateObjectSlow AllocateRecord
AllocateRecord2 AllocateRecord2Named AllocateRecord3 AllocateRecord3Named
AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2 CloneContext
CallToRuntime LazyCompile InterpretCall ResumeInterpreter CallBootstrapNative
CallNoScopeNative CallAutoScopeNative FixCallersTarget CallStaticFunction
OptimizeFunction InvokeDartCode InvokeDartCodeFromBytecode DebugStepCheck
SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode
MegamorphicCall FixAllocationStubTarget FixParameterizedAllocationStubTarget Deoptimize
DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping NullIsAssignableToType Subtype1TestCache Subtype2TestCache
Subtype3TestCache Subtype4TestCache Subtype6TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs FieldAccessErrorSharedWithFPURegs
FieldAccessErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
CallNativeThroughSafepoint FfiCallTrampoline FfiCallbackTrampoline InitStaticField
InitLateStaticField InitLateFinalStaticField InitInstanceField InitLateInstanceField
InitLateFinalInstanceField InitSharedLateStaticField Throw ReThrow InstanceOf
InstantiateType InstantiateTypeNonNullableClassTypeParameter
InstantiateTypeNullableClassTypeParameter
InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeArguments
InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await
AwaitWithTypeCheck InitAsync Resume ReturnAsync ReturnAsyncNotFuture InitAsyncStar
YieldAsyncStar ReturnAsyncStar InitSyncStar SuspendSyncStarAtStart
SuspendSyncStarAtYield AsyncExceptionHandler CloneSuspendState FfiAsyncCallbackSend
CheckIsolateFieldAccess UnknownDartCode
""".split())

#: Dart 3.9.2. 171 stubs.
_VM_3_9_2 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler RunExceptionHandlerUnbox DeoptForRewind
WriteBarrier WriteBarrierWrappers ArrayWriteBarrier AllocationProbePoint AllocateArray
AllocateMint AllocateDouble AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4
AllocateInt8Array AllocateUint8Array AllocateUint8ClampedArray AllocateInt16Array
AllocateUint16Array AllocateInt32Array AllocateUint32Array AllocateInt64Array
AllocateUint64Array AllocateFloat32Array AllocateFloat64Array AllocateFloat32x4Array
AllocateInt32x4Array AllocateFloat64x2Array AllocateMintSharedWithFPURegs
AllocateMintSharedWithoutFPURegs AllocateClosure AllocateClosureGeneric
AllocateClosureTA AllocateClosureTAGeneric AllocateContext AllocateGrowableArray
AllocateObject AllocateObjectParameterized AllocateObjectSlow AllocateRecord
AllocateRecord2 AllocateRecord2Named AllocateRecord3 AllocateRecord3Named
AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2 CloneContext
CallToRuntime LazyCompile InterpretCall ResumeInterpreter CallBootstrapNative
CallNoScopeNative CallAutoScopeNative FixCallersTarget CallStaticFunction
OptimizeFunction InvokeDartCode InvokeDartCodeFromBytecode DebugStepCheck
SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode
MegamorphicCall FixAllocationStubTarget FixParameterizedAllocationStubTarget Deoptimize
DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping NullIsAssignableToType Subtype1TestCache Subtype2TestCache
Subtype3TestCache Subtype4TestCache Subtype6TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs FieldAccessErrorSharedWithFPURegs
FieldAccessErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
CallNativeThroughSafepoint FfiCallbackTrampoline InitStaticField InitLateStaticField
InitLateFinalStaticField InitInstanceField InitLateInstanceField
InitLateFinalInstanceField InitSharedLateStaticField Throw ReThrow InstanceOf
InstantiateType InstantiateTypeNonNullableClassTypeParameter
InstantiateTypeNullableClassTypeParameter
InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeArguments
InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await
AwaitWithTypeCheck InitAsync Resume ReturnAsync ReturnAsyncNotFuture InitAsyncStar
YieldAsyncStar ReturnAsyncStar InitSyncStar SuspendSyncStarAtStart
SuspendSyncStarAtYield AsyncExceptionHandler CloneSuspendState FfiAsyncCallbackSend
CheckIsolateFieldAccess UnknownDartCode
""".split())

#: Dart 3.7.2. 169 stubs.
_VM_3_7_2 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocationProbePoint AllocateArray AllocateMint
AllocateDouble AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array
AllocateUint8Array AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array
AllocateInt32Array AllocateUint32Array AllocateInt64Array AllocateUint64Array
AllocateFloat32Array AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array
AllocateFloat64x2Array AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs
AllocateClosure AllocateClosureGeneric AllocateClosureTA AllocateClosureTAGeneric
AllocateContext AllocateGrowableArray AllocateObject AllocateObjectParameterized
AllocateObjectSlow AllocateRecord AllocateRecord2 AllocateRecord2Named AllocateRecord3
AllocateRecord3Named AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2
CloneContext CallToRuntime LazyCompile InterpretCall ResumeInterpreter
CallBootstrapNative CallNoScopeNative CallAutoScopeNative FixCallersTarget
CallStaticFunction OptimizeFunction InvokeDartCode InvokeDartCodeFromBytecode
DebugStepCheck SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall
ICCallThroughCode MegamorphicCall FixAllocationStubTarget
FixParameterizedAllocationStubTarget Deoptimize DeoptimizeLazyFromReturn
DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping NullIsAssignableToType Subtype1TestCache Subtype2TestCache
Subtype3TestCache Subtype4TestCache Subtype6TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
ExitSafepointIgnoreUnwindInProgress CallNativeThroughSafepoint FfiCallbackTrampoline
InitStaticField InitLateStaticField InitLateFinalStaticField InitInstanceField
InitLateInstanceField InitLateFinalInstanceField InitSharedLateStaticField
InitSharedLateFinalStaticField Throw ReThrow InstanceOf InstantiateType
InstantiateTypeNonNullableClassTypeParameter InstantiateTypeNullableClassTypeParameter
InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeArguments
InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await
AwaitWithTypeCheck InitAsync Resume ReturnAsync ReturnAsyncNotFuture InitAsyncStar
YieldAsyncStar ReturnAsyncStar InitSyncStar SuspendSyncStarAtStart
SuspendSyncStarAtYield AsyncExceptionHandler CloneSuspendState FfiAsyncCallbackSend
UnknownDartCode
""".split())

#: Dart 3.6.2. 168 stubs.
_VM_3_6_2 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateClosureGeneric AllocateClosureTA AllocateClosureTAGeneric AllocateContext
AllocateGrowableArray AllocateObject AllocateObjectParameterized AllocateObjectSlow
AllocateRecord AllocateRecord2 AllocateRecord2Named AllocateRecord3 AllocateRecord3Named
AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2 CloneContext
CallToRuntime LazyCompile InterpretCall ResumeInterpreter CallBootstrapNative
CallNoScopeNative CallAutoScopeNative FixCallersTarget CallStaticFunction
OptimizeFunction InvokeDartCode InvokeDartCodeFromBytecode DebugStepCheck
SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode
MegamorphicCall FixAllocationStubTarget FixParameterizedAllocationStubTarget Deoptimize
DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping NullIsAssignableToType Subtype1TestCache Subtype2TestCache
Subtype3TestCache Subtype4TestCache Subtype6TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
ExitSafepointIgnoreUnwindInProgress CallNativeThroughSafepoint FfiCallbackTrampoline
InitStaticField InitLateStaticField InitLateFinalStaticField InitInstanceField
InitLateInstanceField InitLateFinalInstanceField InitSharedLateStaticField
InitSharedLateFinalStaticField Throw ReThrow InstanceOf InstantiateType
InstantiateTypeNonNullableClassTypeParameter InstantiateTypeNullableClassTypeParameter
InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeArguments
InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await
AwaitWithTypeCheck InitAsync Resume ReturnAsync ReturnAsyncNotFuture InitAsyncStar
YieldAsyncStar ReturnAsyncStar InitSyncStar SuspendSyncStarAtStart
SuspendSyncStarAtYield AsyncExceptionHandler CloneSuspendState FfiAsyncCallbackSend
UnknownDartCode
""".split())

#: Dart 3.5.4. 166 stubs.
_VM_3_5_4 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateClosureGeneric AllocateClosureTA AllocateClosureTAGeneric AllocateContext
AllocateGrowableArray AllocateObject AllocateObjectParameterized AllocateObjectSlow
AllocateRecord AllocateRecord2 AllocateRecord2Named AllocateRecord3 AllocateRecord3Named
AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2 CloneContext
CallToRuntime LazyCompile CallBootstrapNative CallNoScopeNative CallAutoScopeNative
FixCallersTarget CallStaticFunction OptimizeFunction InvokeDartCode DebugStepCheck
SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode
MegamorphicCall FixAllocationStubTarget FixParameterizedAllocationStubTarget Deoptimize
DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping NullIsAssignableToType Subtype1TestCache Subtype2TestCache
Subtype3TestCache Subtype4TestCache Subtype6TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
ExitSafepointIgnoreUnwindInProgress CallNativeThroughSafepoint FfiCallbackTrampoline
InitStaticField InitLateStaticField InitLateFinalStaticField InitInstanceField
InitLateInstanceField InitLateFinalInstanceField InitSharedLateStaticField
InitSharedLateFinalStaticField Throw ReThrow AssertBoolean InstanceOf InstantiateType
InstantiateTypeNonNullableClassTypeParameter InstantiateTypeNullableClassTypeParameter
InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeArguments
InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await
AwaitWithTypeCheck InitAsync Resume ReturnAsync ReturnAsyncNotFuture InitAsyncStar
YieldAsyncStar ReturnAsyncStar InitSyncStar SuspendSyncStarAtStart
SuspendSyncStarAtYield AsyncExceptionHandler CloneSuspendState FfiAsyncCallbackSend
UnknownDartCode
""".split())

#: Dart 3.4.4. 168 stubs.
_VM_3_4_4 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateClosureGeneric AllocateClosureTA AllocateClosureTAGeneric AllocateContext
AllocateGrowableArray AllocateObject AllocateObjectParameterized AllocateObjectSlow
AllocateRecord AllocateRecord2 AllocateRecord2Named AllocateRecord3 AllocateRecord3Named
AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2 CloneContext
CallToRuntime LazyCompile CallBootstrapNative CallNoScopeNative CallAutoScopeNative
FixCallersTarget CallStaticFunction OptimizeFunction InvokeDartCode DebugStepCheck
SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode
MegamorphicCall FixAllocationStubTarget FixParameterizedAllocationStubTarget Deoptimize
DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping TypeIsTopTypeForSubtypingNullSafe NullIsAssignableToType
NullIsAssignableToTypeNullSafe Subtype1TestCache Subtype2TestCache Subtype3TestCache
Subtype4TestCache Subtype6TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
ExitSafepointIgnoreUnwindInProgress CallNativeThroughSafepoint FfiCallbackTrampoline
InitStaticField InitLateStaticField InitLateFinalStaticField InitInstanceField
InitLateInstanceField InitLateFinalInstanceField Throw ReThrow AssertBoolean InstanceOf
InstantiateType InstantiateTypeNonNullableClassTypeParameter
InstantiateTypeNullableClassTypeParameter InstantiateTypeLegacyClassTypeParameter
InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeLegacyFunctionTypeParameter
InstantiateTypeArguments InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await
AwaitWithTypeCheck InitAsync Resume ReturnAsync ReturnAsyncNotFuture InitAsyncStar
YieldAsyncStar ReturnAsyncStar InitSyncStar SuspendSyncStarAtStart
SuspendSyncStarAtYield AsyncExceptionHandler CloneSuspendState FfiAsyncCallbackSend
UnknownDartCode
""".split())

#: Dart 3.3.4 and 3.2.6. 165 stubs.
_VM_3_3_4 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateContext AllocateGrowableArray AllocateObject AllocateObjectParameterized
AllocateObjectSlow AllocateRecord AllocateRecord2 AllocateRecord2Named AllocateRecord3
AllocateRecord3Named AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2
CloneContext CallToRuntime LazyCompile CallBootstrapNative CallNoScopeNative
CallAutoScopeNative FixCallersTarget CallStaticFunction OptimizeFunction InvokeDartCode
DebugStepCheck SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall
ICCallThroughCode MegamorphicCall FixAllocationStubTarget
FixParameterizedAllocationStubTarget Deoptimize DeoptimizeLazyFromReturn
DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping TypeIsTopTypeForSubtypingNullSafe NullIsAssignableToType
NullIsAssignableToTypeNullSafe Subtype1TestCache Subtype2TestCache Subtype3TestCache
Subtype4TestCache Subtype6TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
ExitSafepointIgnoreUnwindInProgress CallNativeThroughSafepoint FfiCallbackTrampoline
InitStaticField InitLateStaticField InitLateFinalStaticField InitInstanceField
InitLateInstanceField InitLateFinalInstanceField Throw ReThrow AssertBoolean InstanceOf
InstantiateType InstantiateTypeNonNullableClassTypeParameter
InstantiateTypeNullableClassTypeParameter InstantiateTypeLegacyClassTypeParameter
InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeLegacyFunctionTypeParameter
InstantiateTypeArguments InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await
AwaitWithTypeCheck InitAsync Resume ReturnAsync ReturnAsyncNotFuture InitAsyncStar
YieldAsyncStar ReturnAsyncStar InitSyncStar SuspendSyncStarAtStart
SuspendSyncStarAtYield AsyncExceptionHandler CloneSuspendState FfiAsyncCallbackSend
UnknownDartCode
""".split())

#: Dart 3.1.5. 164 stubs.
_VM_3_1_5 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateContext AllocateGrowableArray AllocateObject AllocateObjectParameterized
AllocateObjectSlow AllocateRecord AllocateRecord2 AllocateRecord2Named AllocateRecord3
AllocateRecord3Named AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2
CloneContext CallToRuntime LazyCompile CallBootstrapNative CallNoScopeNative
CallAutoScopeNative FixCallersTarget CallStaticFunction OptimizeFunction InvokeDartCode
DebugStepCheck SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall
ICCallThroughCode MegamorphicCall FixAllocationStubTarget
FixParameterizedAllocationStubTarget Deoptimize DeoptimizeLazyFromReturn
DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping TypeIsTopTypeForSubtypingNullSafe NullIsAssignableToType
NullIsAssignableToTypeNullSafe Subtype1TestCache Subtype2TestCache Subtype4TestCache
Subtype6TestCache Subtype7TestCache DefaultTypeTest DefaultNullableTypeTest
TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest NullableTypeParameterTypeTest
SlowTypeTest LazySpecializeTypeTest LazySpecializeNullableTypeTest
CallClosureNoSuchMethod FrameAwaitingMaterialization AsynchronousGapMarker NotLoaded
DispatchTableNullError LateInitializationErrorSharedWithFPURegs
LateInitializationErrorSharedWithoutFPURegs NullErrorSharedWithFPURegs
NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
ExitSafepointIgnoreUnwindInProgress CallNativeThroughSafepoint FfiCallbackTrampoline
InitStaticField InitLateStaticField InitLateFinalStaticField InitInstanceField
InitLateInstanceField InitLateFinalInstanceField Throw ReThrow AssertBoolean InstanceOf
InstantiateType InstantiateTypeNonNullableClassTypeParameter
InstantiateTypeNullableClassTypeParameter InstantiateTypeLegacyClassTypeParameter
InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeLegacyFunctionTypeParameter
InstantiateTypeArguments InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await
AwaitWithTypeCheck InitAsync Resume ReturnAsync ReturnAsyncNotFuture InitAsyncStar
YieldAsyncStar ReturnAsyncStar InitSyncStar SuspendSyncStarAtStart
SuspendSyncStarAtYield AsyncExceptionHandler CloneSuspendState FfiAsyncCallbackSend
UnknownDartCode
""".split())

#: Dart 3.0.6. 161 stubs.
_VM_3_0_6 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateContext AllocateGrowableArray AllocateObject AllocateObjectParameterized
AllocateObjectSlow AllocateRecord AllocateRecord2 AllocateRecord2Named AllocateRecord3
AllocateRecord3Named AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2
CloneContext CallToRuntime LazyCompile CallBootstrapNative CallNoScopeNative
CallAutoScopeNative FixCallersTarget CallStaticFunction OptimizeFunction InvokeDartCode
DebugStepCheck SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall
ICCallThroughCode MegamorphicCall FixAllocationStubTarget
FixParameterizedAllocationStubTarget Deoptimize DeoptimizeLazyFromReturn
DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping TypeIsTopTypeForSubtypingNullSafe NullIsAssignableToType
NullIsAssignableToTypeNullSafe Subtype1TestCache Subtype3TestCache Subtype5TestCache
Subtype7TestCache DefaultTypeTest DefaultNullableTypeTest TopTypeTypeTest
UnreachableTypeTest TypeParameterTypeTest NullableTypeParameterTypeTest SlowTypeTest
LazySpecializeTypeTest LazySpecializeNullableTypeTest CallClosureNoSuchMethod
FrameAwaitingMaterialization AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
ExitSafepointIgnoreUnwindInProgress CallNativeThroughSafepoint InitStaticField
InitLateStaticField InitLateFinalStaticField InitInstanceField InitLateInstanceField
InitLateFinalInstanceField Throw ReThrow AssertBoolean InstanceOf InstantiateType
InstantiateTypeNonNullableClassTypeParameter InstantiateTypeNullableClassTypeParameter
InstantiateTypeLegacyClassTypeParameter InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeLegacyFunctionTypeParameter
InstantiateTypeArguments InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await
AwaitWithTypeCheck InitAsync Resume ReturnAsync ReturnAsyncNotFuture InitAsyncStar
YieldAsyncStar ReturnAsyncStar InitSyncStar SuspendSyncStarAtStart
SuspendSyncStarAtYield AsyncExceptionHandler CloneSuspendState UnknownDartCode
""".split())

#: Dart 2.19.6. 160 stubs.
_VM_2_19_6 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateContext AllocateGrowableArray AllocateObject AllocateObjectParameterized
AllocateObjectSlow AllocateRecord AllocateRecord2 AllocateRecord2Named AllocateRecord3
AllocateRecord3Named AllocateUnhandledException BoxDouble BoxFloat32x4 BoxFloat64x2
CloneContext CallToRuntime LazyCompile CallBootstrapNative CallNoScopeNative
CallAutoScopeNative FixCallersTarget CallStaticFunction OptimizeFunction InvokeDartCode
DebugStepCheck SwitchableCallMiss MonomorphicSmiableCheck SingleTargetCall
ICCallThroughCode MegamorphicCall FixAllocationStubTarget
FixParameterizedAllocationStubTarget Deoptimize DeoptimizeLazyFromReturn
DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping TypeIsTopTypeForSubtypingNullSafe NullIsAssignableToType
NullIsAssignableToTypeNullSafe Subtype1TestCache Subtype3TestCache Subtype5TestCache
Subtype7TestCache DefaultTypeTest DefaultNullableTypeTest TopTypeTypeTest
UnreachableTypeTest TypeParameterTypeTest NullableTypeParameterTypeTest SlowTypeTest
LazySpecializeTypeTest LazySpecializeNullableTypeTest CallClosureNoSuchMethod
FrameAwaitingMaterialization AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs WriteErrorSharedWithFPURegs
WriteErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
ExitSafepointIgnoreUnwindInProgress CallNativeThroughSafepoint InitStaticField
InitLateStaticField InitLateFinalStaticField InitInstanceField InitLateInstanceField
InitLateFinalInstanceField Throw ReThrow AssertBoolean InstanceOf InstantiateType
InstantiateTypeNonNullableClassTypeParameter InstantiateTypeNullableClassTypeParameter
InstantiateTypeLegacyClassTypeParameter InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeLegacyFunctionTypeParameter
InstantiateTypeArguments InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await InitAsync Resume
ReturnAsync ReturnAsyncNotFuture InitAsyncStar YieldAsyncStar ReturnAsyncStar
InitSyncStar SuspendSyncStarAtStart SuspendSyncStarAtYield AsyncExceptionHandler
CloneSuspendState UnknownDartCode
""".split())

#: Dart 2.18.6 and 2.18.0. 151 stubs.
_VM_2_18_6 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateContext AllocateGrowableArray AllocateObject AllocateObjectParameterized
AllocateObjectSlow AllocateUnhandledException BoxDouble CloneContext CallToRuntime
LazyCompile CallBootstrapNative CallNoScopeNative CallAutoScopeNative FixCallersTarget
CallStaticFunction OptimizeFunction InvokeDartCode DebugStepCheck SwitchableCallMiss
MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode MegamorphicCall
FixAllocationStubTarget FixParameterizedAllocationStubTarget Deoptimize
DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow UnoptimizedIdenticalWithNumberCheck
OptimizedIdenticalWithNumberCheck ICCallBreakpoint UnoptStaticCallBreakpoint
RuntimeCallBreakpoint OneArgCheckInlineCache TwoArgsCheckInlineCache SmiAddInlineCache
SmiLessInlineCache SmiEqualInlineCache OneArgOptimizedCheckInlineCache
TwoArgsOptimizedCheckInlineCache ZeroArgsUnoptimizedStaticCall
OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall AssertSubtype AssertAssignable
TypeIsTopTypeForSubtyping TypeIsTopTypeForSubtypingNullSafe NullIsAssignableToType
NullIsAssignableToTypeNullSafe Subtype1TestCache Subtype3TestCache Subtype5TestCache
Subtype7TestCache DefaultTypeTest DefaultNullableTypeTest TopTypeTypeTest
UnreachableTypeTest TypeParameterTypeTest NullableTypeParameterTypeTest SlowTypeTest
LazySpecializeTypeTest LazySpecializeNullableTypeTest CallClosureNoSuchMethod
FrameAwaitingMaterialization AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
ExitSafepointIgnoreUnwindInProgress CallNativeThroughSafepoint InitStaticField
InitLateStaticField InitLateFinalStaticField InitInstanceField InitLateInstanceField
InitLateFinalInstanceField Throw ReThrow AssertBoolean InstanceOf InstantiateType
InstantiateTypeNonNullableClassTypeParameter InstantiateTypeNullableClassTypeParameter
InstantiateTypeLegacyClassTypeParameter InstantiateTypeNonNullableFunctionTypeParameter
InstantiateTypeNullableFunctionTypeParameter InstantiateTypeLegacyFunctionTypeParameter
InstantiateTypeArguments InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher Await InitAsync Resume
ReturnAsync ReturnAsyncNotFuture InitAsyncStar YieldAsyncStar ReturnAsyncStar
InitSyncStar YieldSyncStar ReturnSyncStar AsyncExceptionHandler CloneSuspendState
UnknownDartCode
""".split())

#: Dart 2.17.6. 131 stubs.
_VM_2_17_6 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateContext AllocateGrowableArray AllocateObject AllocateObjectParameterized
AllocateObjectSlow AllocateUnhandledException BoxDouble CloneContext CallToRuntime
LazyCompile CallBootstrapNative CallNoScopeNative CallAutoScopeNative FixCallersTarget
CallStaticFunction OptimizeFunction InvokeDartCode DebugStepCheck SwitchableCallMiss
MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode MegamorphicCall
FixAllocationStubTarget Deoptimize DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow
UnoptimizedIdenticalWithNumberCheck OptimizedIdenticalWithNumberCheck ICCallBreakpoint
UnoptStaticCallBreakpoint RuntimeCallBreakpoint OneArgCheckInlineCache
TwoArgsCheckInlineCache SmiAddInlineCache SmiLessInlineCache SmiEqualInlineCache
OneArgOptimizedCheckInlineCache TwoArgsOptimizedCheckInlineCache
ZeroArgsUnoptimizedStaticCall OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall
AssertSubtype AssertAssignable TypeIsTopTypeForSubtyping
TypeIsTopTypeForSubtypingNullSafe NullIsAssignableToType NullIsAssignableToTypeNullSafe
Subtype1TestCache Subtype3TestCache Subtype5TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
ExitSafepointIgnoreUnwindInProgress CallNativeThroughSafepoint InitStaticField
InitLateStaticField InitLateFinalStaticField InitInstanceField InitLateInstanceField
InitLateFinalInstanceField Throw ReThrow AssertBoolean InstanceOf InstantiateType
InstantiateTypeArguments InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher UnknownDartCode
""".split())

#: Dart 2.16.2. 129 stubs.
_VM_2_16_2 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateContext AllocateObject AllocateObjectParameterized AllocateObjectSlow
AllocateUnhandledException BoxDouble CloneContext CallToRuntime LazyCompile
CallBootstrapNative CallNoScopeNative CallAutoScopeNative FixCallersTarget
CallStaticFunction OptimizeFunction InvokeDartCode DebugStepCheck SwitchableCallMiss
MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode MegamorphicCall
FixAllocationStubTarget Deoptimize DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow
UnoptimizedIdenticalWithNumberCheck OptimizedIdenticalWithNumberCheck ICCallBreakpoint
UnoptStaticCallBreakpoint RuntimeCallBreakpoint OneArgCheckInlineCache
TwoArgsCheckInlineCache SmiAddInlineCache SmiLessInlineCache SmiEqualInlineCache
OneArgOptimizedCheckInlineCache TwoArgsOptimizedCheckInlineCache
ZeroArgsUnoptimizedStaticCall OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall
AssertSubtype AssertAssignable TypeIsTopTypeForSubtyping
TypeIsTopTypeForSubtypingNullSafe NullIsAssignableToType NullIsAssignableToTypeNullSafe
Subtype1TestCache Subtype3TestCache Subtype5TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
CallNativeThroughSafepoint InitStaticField InitLateStaticField InitLateFinalStaticField
InitInstanceField InitLateInstanceField InitLateFinalInstanceField Throw ReThrow
AssertBoolean InstanceOf InstantiateType InstantiateTypeArguments
InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher UnknownDartCode
""".split())

#: Dart 2.15.1. 127 stubs.
_VM_2_15_1 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateContext AllocateObject AllocateObjectParameterized AllocateObjectSlow
AllocateUnhandledException BoxDouble CloneContext CallToRuntime LazyCompile
CallBootstrapNative CallNoScopeNative CallAutoScopeNative FixCallersTarget
CallStaticFunction OptimizeFunction InvokeDartCode DebugStepCheck SwitchableCallMiss
MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode MegamorphicCall
FixAllocationStubTarget Deoptimize DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow
UnoptimizedIdenticalWithNumberCheck OptimizedIdenticalWithNumberCheck ICCallBreakpoint
UnoptStaticCallBreakpoint RuntimeCallBreakpoint OneArgCheckInlineCache
TwoArgsCheckInlineCache SmiAddInlineCache SmiLessInlineCache SmiEqualInlineCache
OneArgOptimizedCheckInlineCache TwoArgsOptimizedCheckInlineCache
ZeroArgsUnoptimizedStaticCall OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall
AssertSubtype AssertAssignable TypeIsTopTypeForSubtyping
TypeIsTopTypeForSubtypingNullSafe NullIsAssignableToType NullIsAssignableToTypeNullSafe
Subtype1TestCache Subtype3TestCache Subtype5TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs DoubleToInteger
OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
CallNativeThroughSafepoint InitStaticField InitInstanceField InitLateInstanceField
InitLateFinalInstanceField Throw ReThrow AssertBoolean InstanceOf InstantiateType
InstantiateTypeArguments InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher UnknownDartCode
""".split())

#: Dart 2.14.4. 125 stubs.
_VM_2_14_4 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateMint AllocateDouble
AllocateFloat32x4 AllocateFloat64x2 AllocateInt32x4 AllocateInt8Array AllocateUint8Array
AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array AllocateInt32Array
AllocateUint32Array AllocateInt64Array AllocateUint64Array AllocateFloat32Array
AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array AllocateFloat64x2Array
AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs AllocateClosure
AllocateContext AllocateObject AllocateObjectParameterized AllocateObjectSlow
AllocateUnhandledException CloneContext CallToRuntime LazyCompile CallBootstrapNative
CallNoScopeNative CallAutoScopeNative FixCallersTarget CallStaticFunction
OptimizeFunction InvokeDartCode DebugStepCheck SwitchableCallMiss
MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode MegamorphicCall
FixAllocationStubTarget Deoptimize DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow
UnoptimizedIdenticalWithNumberCheck OptimizedIdenticalWithNumberCheck ICCallBreakpoint
UnoptStaticCallBreakpoint RuntimeCallBreakpoint OneArgCheckInlineCache
TwoArgsCheckInlineCache SmiAddInlineCache SmiLessInlineCache SmiEqualInlineCache
OneArgOptimizedCheckInlineCache TwoArgsOptimizedCheckInlineCache
ZeroArgsUnoptimizedStaticCall OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall
AssertSubtype AssertAssignable TypeIsTopTypeForSubtyping
TypeIsTopTypeForSubtypingNullSafe NullIsAssignableToType NullIsAssignableToTypeNullSafe
Subtype1TestCache Subtype3TestCache Subtype5TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
CallNativeThroughSafepoint InitStaticField InitInstanceField InitLateInstanceField
InitLateFinalInstanceField Throw ReThrow AssertBoolean InstanceOf InstantiateType
InstantiateTypeArguments InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher UnknownDartCode
""".split())

#: Dart 2.13.4. 119 stubs.
_VM_2_13_4 = tuple("""
GetCStackPointer JumpToFrame RunExceptionHandler DeoptForRewind WriteBarrier
WriteBarrierWrappers ArrayWriteBarrier AllocateArray AllocateInt8Array
AllocateUint8Array AllocateUint8ClampedArray AllocateInt16Array AllocateUint16Array
AllocateInt32Array AllocateUint32Array AllocateInt64Array AllocateUint64Array
AllocateFloat32Array AllocateFloat64Array AllocateFloat32x4Array AllocateInt32x4Array
AllocateFloat64x2Array AllocateMintSharedWithFPURegs AllocateMintSharedWithoutFPURegs
AllocateContext AllocateObject AllocateObjectParameterized AllocateObjectSlow
AllocateUnhandledException CloneContext CallToRuntime LazyCompile CallBootstrapNative
CallNoScopeNative CallAutoScopeNative FixCallersTarget CallStaticFunction
OptimizeFunction InvokeDartCode DebugStepCheck SwitchableCallMiss
MonomorphicSmiableCheck SingleTargetCall ICCallThroughCode MegamorphicCall
FixAllocationStubTarget Deoptimize DeoptimizeLazyFromReturn DeoptimizeLazyFromThrow
UnoptimizedIdenticalWithNumberCheck OptimizedIdenticalWithNumberCheck ICCallBreakpoint
UnoptStaticCallBreakpoint RuntimeCallBreakpoint OneArgCheckInlineCache
TwoArgsCheckInlineCache SmiAddInlineCache SmiLessInlineCache SmiEqualInlineCache
OneArgOptimizedCheckInlineCache TwoArgsOptimizedCheckInlineCache
ZeroArgsUnoptimizedStaticCall OneArgUnoptimizedStaticCall TwoArgsUnoptimizedStaticCall
AssertSubtype AssertAssignable TypeIsTopTypeForSubtyping
TypeIsTopTypeForSubtypingNullSafe NullIsAssignableToType NullIsAssignableToTypeNullSafe
Subtype1TestCache Subtype3TestCache Subtype5TestCache Subtype7TestCache DefaultTypeTest
DefaultNullableTypeTest TopTypeTypeTest UnreachableTypeTest TypeParameterTypeTest
NullableTypeParameterTypeTest SlowTypeTest LazySpecializeTypeTest
LazySpecializeNullableTypeTest CallClosureNoSuchMethod FrameAwaitingMaterialization
AsynchronousGapMarker NotLoaded DispatchTableNullError
LateInitializationErrorSharedWithFPURegs LateInitializationErrorSharedWithoutFPURegs
NullErrorSharedWithFPURegs NullErrorSharedWithoutFPURegs NullArgErrorSharedWithFPURegs
NullArgErrorSharedWithoutFPURegs NullCastErrorSharedWithFPURegs
NullCastErrorSharedWithoutFPURegs RangeErrorSharedWithFPURegs
RangeErrorSharedWithoutFPURegs StackOverflowSharedWithFPURegs
StackOverflowSharedWithoutFPURegs OneArgCheckInlineCacheWithExactnessCheck
OneArgOptimizedCheckInlineCacheWithExactnessCheck EnterSafepoint ExitSafepoint
CallNativeThroughSafepoint InitStaticField InitInstanceField InitLateInstanceField
InitLateFinalInstanceField Throw ReThrow AssertBoolean InstanceOf InstantiateType
InstantiateTypeArguments InstantiateTypeArgumentsMayShareInstantiatorTA
InstantiateTypeArgumentsMayShareFunctionTA NoSuchMethodDispatcher UnknownDartCode
""".split())

#: SDK release -> its VM_STUB_CODE_LIST, in order.
VM_STUBS: dict[str, tuple] = {
    '2.13.4': _VM_2_13_4,
    '2.14.4': _VM_2_14_4,
    '2.15.1': _VM_2_15_1,
    '2.16.2': _VM_2_16_2,
    '2.17.6': _VM_2_17_6,
    '2.18.0': _VM_2_18_6,
    '2.18.6': _VM_2_18_6,
    '2.19.6': _VM_2_19_6,
    '3.0.6': _VM_3_0_6,
    '3.1.5': _VM_3_1_5,
    '3.10.9': _VM_3_10_9,
    '3.11.5': _VM_3_11_5,
    '3.12.0': _VM_3_12_2,
    '3.12.2': _VM_3_12_2,
    '3.2.6': _VM_3_3_4,
    '3.3.4': _VM_3_3_4,
    '3.4.4': _VM_3_4_4,
    '3.5.4': _VM_3_5_4,
    '3.6.2': _VM_3_6_2,
    '3.7.2': _VM_3_7_2,
    '3.9.2': _VM_3_9_2,
}


#: The stubs a body jumps to through the thread, in the order THREAD_JUMPS gives their
#: slots. Each pair is the slot's name in runtime_offsets_extracted.h
#: (`AOT_Thread_<slot>_offset`) and the stub's name in VM_STUBS.
THREAD_JUMP_STUBS = (
    ("slow_type_test_entry_point", "SlowTypeTest"),
    ("switchable_call_miss_entry", "SwitchableCallMiss"),
    ("allocate_object_entry_point", "AllocateObject"),
    ("allocate_object_slow_entry_point", "AllocateObjectSlow"),
)

#: SDK release -> the byte offset in the Thread of each slot of THREAD_JUMP_STUBS, for
#: compressed pointers and then for not. These are the `AOT_Thread_<slot>_offset`
#: constants of the PRODUCT TARGET_ARCH_ARM64 sections of
#: runtime/vm/compiler/runtime_offsets_extracted.h at each release's tag, for every
#: release versions.py registers. The Thread's layout moves from release to release, and
#: not always upward: 0x280 is SlowTypeTest's slot in 3.12.2 and holds another stub's
#: entry in 3.6.2.
#:
#: Only the slots a body jumps through are here, `ldr x16, [x26, #off]; br x16`, always in
#: tail position with no frame of its own open. SlowTypeTest ends a type-testing stub,
#: SwitchableCallMiss is the miss handler at a monomorphic entry
#: (disasm.AOT_ENTRY_OFFSET), and the two allocation stubs end a class's allocation stub.
#:
#: The compressed column was checked against arm64 binaries from 2.19.6 to 3.13.0. The
#: uncompressed one comes from the SDK alone.
THREAD_JUMPS: dict[str, tuple] = {
    '2.13.4': ((0x278, 0x258, 0x228, 0x238), (0x278, 0x258, 0x228, 0x238)),
    '2.14.4': ((0x278, 0x258, 0x228, 0x238), (0x278, 0x258, 0x228, 0x238)),
    '2.15.1': ((0x278, 0x258, 0x228, 0x238), (0x278, 0x258, 0x228, 0x238)),
    '2.16.2': ((0x280, 0x258, 0x228, 0x238), (0x280, 0x258, 0x228, 0x238)),
    '2.17.6': ((0x278, 0x250, 0x220, 0x230), (0x278, 0x250, 0x220, 0x230)),
    '2.18.0': ((0x2b0, 0x288, 0x258, 0x268), (0x2b0, 0x288, 0x258, 0x268)),
    '2.18.6': ((0x2b0, 0x288, 0x258, 0x268), (0x2b0, 0x288, 0x258, 0x268)),
    '2.19.0-444.2.beta': ((0x2c8, 0x2a0, 0x270, 0x280), (0x2c8, 0x2a0, 0x270, 0x280)),
    '2.19.6': ((0x2c8, 0x2a0, 0x270, 0x280), (0x2c8, 0x2a0, 0x270, 0x280)),
    '3.0.1': ((0x268, 0x240, 0x210, 0x220), (0x260, 0x238, 0x208, 0x218)),
    '3.0.6': ((0x268, 0x240, 0x210, 0x220), (0x260, 0x238, 0x208, 0x218)),
    '3.1.5': ((0x268, 0x240, 0x210, 0x220), (0x260, 0x238, 0x208, 0x218)),
    '3.2.6': ((0x268, 0x240, 0x210, 0x220), (0x260, 0x238, 0x208, 0x218)),
    '3.3.0-174.2.beta': ((0x268, 0x240, 0x210, 0x220), (0x260, 0x238, 0x208, 0x218)),
    '3.3.4': ((0x268, 0x240, 0x210, 0x220), (0x260, 0x238, 0x208, 0x218)),
    '3.4.4': ((0x270, 0x248, 0x218, 0x228), (0x268, 0x240, 0x210, 0x220)),
    '3.5.4': ((0x278, 0x250, 0x220, 0x230), (0x270, 0x248, 0x218, 0x228)),
    '3.6.2': ((0x278, 0x250, 0x220, 0x230), (0x270, 0x248, 0x218, 0x228)),
    '3.7.2': ((0x278, 0x250, 0x220, 0x230), (0x270, 0x248, 0x218, 0x228)),
    '3.8.1': ((0x270, 0x248, 0x218, 0x228), (0x268, 0x240, 0x210, 0x220)),
    '3.9.2': ((0x280, 0x258, 0x228, 0x238), (0x278, 0x250, 0x220, 0x230)),
    '3.10.9': ((0x278, 0x250, 0x220, 0x230), (0x270, 0x248, 0x218, 0x228)),
    '3.11.5': ((0x280, 0x258, 0x228, 0x238), (0x278, 0x250, 0x220, 0x230)),
    '3.12.0': ((0x280, 0x258, 0x228, 0x238), (0x278, 0x250, 0x220, 0x230)),
    '3.12.2': ((0x280, 0x258, 0x228, 0x238), (0x278, 0x250, 0x220, 0x230)),
    '3.13.0': ((0x280, 0x258, 0x228, 0x238), (0x278, 0x250, 0x220, 0x230)),
    '3.14.0-315.3.beta': ((0x280, 0x258, 0x228, 0x238), (0x278, 0x250, 0x220, 0x230)),
    '3.15.0-118.1.beta': ((0x280, 0x258, 0x228, 0x238), (0x278, 0x250, 0x220, 0x230)),
    '3.15.0-235.1.beta': ((0x280, 0x258, 0x228, 0x238), (0x278, 0x250, 0x220, 0x230)),
}


def thread_jumps(image) -> dict | None:
    """Thread slot offset -> the stub whose entry it holds, for `image`'s release and
    pointer model (expr.Lifter._thread_jump, #365).

    None where the release has no row here or the target is neither arm64 nor x86_64,
    whose slots are at the same offsets (#589)."""
    arch = getattr(image, "arch", None)
    row = THREAD_JUMPS.get(getattr(getattr(image, "epoch", None), "dart", None))
    compressed = getattr(arch, "compressed", None)
    if (row is None or getattr(arch, "name", None) not in ("arm64", "x64")
            or compressed is None):
        return None
    offs = row[0] if compressed else row[1]
    return {off: stub for off, (_slot, stub) in zip(offs, THREAD_JUMP_STUBS)}


#: SDK release -> the byte offsets of the Thread slots that expr.strip_boilerplate and the
#: lifter read, for compressed pointers and then for not.
#:
#: They are the `AOT_Thread_<slot>_offset` constants of the PRODUCT TARGET_ARCH_ARM64
#: sections of runtime/vm/compiler/runtime_offsets_extracted.h at each release's tag, for
#: every release versions.py registers, read by tools/gen_thread_slots.py. The VM refuses
#: a snapshot whose version hash is not its own, so the release fixes the layout, and
#: nothing is inferred from the binary's own rows (#509).
#:
#: - so_nofpu, so_fpu: the entries of the stack overflow stubs without and with FPU
#:   registers saved.
#: - stack_limit: the stack limit.
#: - top, end: the top and end of new space.
#: - field_table: the static field table, for a 32-bit compare
#:   (expr.Lifter._heap_ref).
#: - objects, objects_end: the block of object slots, from object_null_ up to the
#:   first address after it, write_barrier_entry_point_, for the same compare.
#: - call_to_runtime: call_to_runtime_entry_point_, the entry of the CallToRuntime
#:   stub.
#:
#: The block holds Thread's CACHED_VM_OBJECTS_LIST, object pointers only. thread.h
#: declares CACHED_CONSTANTS_LIST, those objects and then CACHED_ADDRESSES_LIST, whose
#: first member is write_barrier_entry_point_, at every release here. Every constant the
#: header places inside the block is object_null, bool_true, bool_false or a stub's Code.
#: The sentinel a late static is tested against is one of them (#415). The slot past
#: write_barrier_entry_point_ is array_write_barrier_entry_point_ at every release here,
#: for both pointer models (#575).
#:
#: A call into the runtime loads the entry it calls into R5 off the thread and its
#: argument count into R4, and calls through call_to_runtime (Assembler::CallRuntime,
#: runtime/vm/compiler/assembler/assembler_arm64.cc:1805-1808 at 3.12.2). So the lifter
#: names the call by the slot R5 was read from (expr.Lifter._runtime_call, #578).
THREAD_SLOTS: dict[str, tuple] = {
    # (so_nofpu, so_fpu, stack_limit, top, end, field_table,
    #  objects, objects_end, call_to_runtime)
    '2.13.4':
        ((0x240, 0x248, 0x40, 0x68, 0x70, 0x88, 0xc8, 0x200, 0x210),
         (0x240, 0x248, 0x40, 0x68, 0x70, 0x88, 0xc8, 0x200, 0x210)),
    '2.14.4':
        ((0x240, 0x248, 0x40, 0x68, 0x70, 0x88, 0xc8, 0x200, 0x210),
         (0x240, 0x248, 0x40, 0x68, 0x70, 0x88, 0xc8, 0x200, 0x210)),
    '2.15.1':
        ((0x240, 0x248, 0x38, 0x60, 0x68, 0x80, 0xc8, 0x200, 0x210),
         (0x240, 0x248, 0x38, 0x60, 0x68, 0x80, 0xc8, 0x200, 0x210)),
    '2.16.2':
        ((0x240, 0x248, 0x38, 0x60, 0x68, 0x80, 0xc8, 0x200, 0x210),
         (0x240, 0x248, 0x38, 0x60, 0x68, 0x80, 0xc8, 0x200, 0x210)),
    '2.17.6':
        ((0x238, 0x240, 0x38, 0x60, 0x68, 0x80, 0xc8, 0x1f8, 0x208),
         (0x238, 0x240, 0x38, 0x60, 0x68, 0x80, 0xc8, 0x1f8, 0x208)),
    '2.18.0':
        ((0x270, 0x278, 0x38, 0x60, 0x68, 0x80, 0xc8, 0x230, 0x240),
         (0x270, 0x278, 0x38, 0x60, 0x68, 0x80, 0xc8, 0x230, 0x240)),
    '2.18.6':
        ((0x270, 0x278, 0x38, 0x60, 0x68, 0x80, 0xc8, 0x230, 0x240),
         (0x270, 0x278, 0x38, 0x60, 0x68, 0x80, 0xc8, 0x230, 0x240)),
    '2.19.0-444.2.beta':
        ((0x288, 0x290, 0x38, 0x60, 0x68, 0x88, 0xd0, 0x248, 0x258),
         (0x288, 0x290, 0x38, 0x60, 0x68, 0x88, 0xd0, 0x248, 0x258)),
    '2.19.6':
        ((0x288, 0x290, 0x38, 0x60, 0x68, 0x88, 0xd0, 0x248, 0x258),
         (0x288, 0x290, 0x38, 0x60, 0x68, 0x88, 0xd0, 0x248, 0x258)),
    '3.0.1':
        ((0x228, 0x230, 0x38, 0x50, 0x58, 0x68, 0x70, 0x1e8, 0x1f8),
         (0x220, 0x228, 0x38, 0x48, 0x50, 0x60, 0x68, 0x1e0, 0x1f0)),
    '3.0.6':
        ((0x228, 0x230, 0x38, 0x50, 0x58, 0x68, 0x70, 0x1e8, 0x1f8),
         (0x220, 0x228, 0x38, 0x48, 0x50, 0x60, 0x68, 0x1e0, 0x1f0)),
    '3.1.5':
        ((0x228, 0x230, 0x38, 0x50, 0x58, 0x68, 0x70, 0x1e8, 0x1f8),
         (0x220, 0x228, 0x38, 0x48, 0x50, 0x60, 0x68, 0x1e0, 0x1f0)),
    '3.2.6':
        ((0x228, 0x230, 0x38, 0x50, 0x58, 0x68, 0x70, 0x1e8, 0x1f8),
         (0x220, 0x228, 0x38, 0x48, 0x50, 0x60, 0x68, 0x1e0, 0x1f0)),
    '3.3.0-174.2.beta':
        ((0x228, 0x230, 0x38, 0x50, 0x58, 0x68, 0x70, 0x1e8, 0x1f8),
         (0x220, 0x228, 0x38, 0x48, 0x50, 0x60, 0x68, 0x1e0, 0x1f0)),
    '3.3.4':
        ((0x228, 0x230, 0x38, 0x50, 0x58, 0x68, 0x70, 0x1e8, 0x1f8),
         (0x220, 0x228, 0x38, 0x48, 0x50, 0x60, 0x68, 0x1e0, 0x1f0)),
    '3.4.4':
        ((0x230, 0x238, 0x38, 0x50, 0x58, 0x68, 0x70, 0x1f0, 0x200),
         (0x228, 0x230, 0x38, 0x48, 0x50, 0x60, 0x68, 0x1e8, 0x1f8)),
    '3.5.4':
        ((0x238, 0x240, 0x38, 0x50, 0x58, 0x68, 0x78, 0x1f8, 0x208),
         (0x230, 0x238, 0x38, 0x48, 0x50, 0x60, 0x70, 0x1f0, 0x200)),
    '3.6.2':
        ((0x238, 0x240, 0x38, 0x50, 0x58, 0x68, 0x78, 0x1f8, 0x208),
         (0x230, 0x238, 0x38, 0x48, 0x50, 0x60, 0x70, 0x1f0, 0x200)),
    '3.7.2':
        ((0x238, 0x240, 0x38, 0x50, 0x58, 0x68, 0x78, 0x1f8, 0x208),
         (0x230, 0x238, 0x38, 0x48, 0x50, 0x60, 0x70, 0x1f0, 0x200)),
    '3.8.1':
        ((0x230, 0x238, 0x38, 0x50, 0x58, 0x68, 0x78, 0x1f0, 0x200),
         (0x228, 0x230, 0x38, 0x48, 0x50, 0x60, 0x70, 0x1e8, 0x1f8)),
    '3.9.2':
        ((0x240, 0x248, 0x38, 0x50, 0x58, 0x68, 0x78, 0x200, 0x210),
         (0x238, 0x240, 0x38, 0x48, 0x50, 0x60, 0x70, 0x1f8, 0x208)),
    '3.10.9':
        ((0x238, 0x240, 0x48, 0x60, 0x68, 0x78, 0x88, 0x1f8, 0x208),
         (0x230, 0x238, 0x48, 0x58, 0x60, 0x70, 0x80, 0x1f0, 0x200)),
    '3.11.5':
        ((0x240, 0x248, 0x48, 0x60, 0x68, 0x78, 0x88, 0x200, 0x210),
         (0x238, 0x240, 0x48, 0x58, 0x60, 0x70, 0x80, 0x1f8, 0x208)),
    '3.12.0':
        ((0x240, 0x248, 0x48, 0x60, 0x68, 0x78, 0x88, 0x200, 0x210),
         (0x238, 0x240, 0x48, 0x58, 0x60, 0x70, 0x80, 0x1f8, 0x208)),
    '3.12.2':
        ((0x240, 0x248, 0x48, 0x60, 0x68, 0x78, 0x88, 0x200, 0x210),
         (0x238, 0x240, 0x48, 0x58, 0x60, 0x70, 0x80, 0x1f8, 0x208)),
    '3.13.0':
        ((0x240, 0x248, 0x48, 0x60, 0x68, 0x78, 0x88, 0x200, 0x210),
         (0x238, 0x240, 0x48, 0x58, 0x60, 0x70, 0x80, 0x1f8, 0x208)),
    '3.14.0-315.3.beta':
        ((0x240, 0x248, 0x48, 0x60, 0x68, 0x78, 0x88, 0x200, 0x210),
         (0x238, 0x240, 0x48, 0x58, 0x60, 0x70, 0x80, 0x1f8, 0x208)),
    '3.15.0-118.1.beta':
        ((0x240, 0x248, 0x48, 0x60, 0x68, 0x78, 0x88, 0x200, 0x210),
         (0x238, 0x240, 0x48, 0x58, 0x60, 0x70, 0x80, 0x1f8, 0x208)),
    '3.15.0-235.1.beta':
        ((0x240, 0x248, 0x48, 0x60, 0x68, 0x78, 0x88, 0x200, 0x210),
         (0x238, 0x240, 0x48, 0x58, 0x60, 0x70, 0x80, 0x1f8, 0x208)),
}
#: The columns of THREAD_SLOTS, as tools/gen_thread_slots.py names them.
THREAD_SLOT_NAMES = ("so_nofpu", "so_fpu", "stack_limit", "top", "end", "field_table",
                     "objects", "objects_end", "call_to_runtime")


class ThreadSlots:
    """The Thread offsets `thread_slots` returns for one release and pointer model, by the
    column names of THREAD_SLOTS.

    `barriers` holds the entries of the write barrier stub and of the array's. `mint`
    is how a Mint's header word gives its class, (shift, width of the class id, Mint's
    id), or None where the release's profile does not say. `x64` is the release's
    X64_THREAD on x86_64, and None on arm64."""

    def __init__(self, row, mint=None, x64=None):
        for name, off in zip(THREAD_SLOT_NAMES, row):
            setattr(self, name, off)
        self.barriers = (self.objects_end, self.objects_end + 8)
        self.mint, self.x64 = mint, x64

    def mint_header(self, word: int) -> bool:
        """Whether `word`, the header that an inline Mint allocation stores, has Mint's
        class id. True where the class id cannot be read out of it."""
        if self.mint is None:
            return True
        shift, bits, cid = self.mint
        return (word >> shift) & ((1 << bits) - 1) == cid


def thread_slots(image) -> ThreadSlots | None:
    """THREAD_SLOTS for `image`'s release and pointer model, or None where the release has
    no row here or the target is neither arm64 nor x86_64, as `thread_jumps` (#509).

    A header's class id is read from 3.4 on, where the release's header is the one
    its cluster tags use (versions.TagLayout), and through 2.18, by
    Epoch.cid_tag_shift. From 2.19 to 3.3 it is not, as before the lifter read
    2.18."""
    arch, epoch = getattr(image, "arch", None), getattr(image, "epoch", None)
    row = THREAD_SLOTS.get(getattr(epoch, "dart", None))
    compressed = getattr(arch, "compressed", None)
    if (row is None or getattr(arch, "name", None) not in ("arm64", "x64")
            or compressed is None):
        return None
    tag, table = getattr(epoch, "tag", None), getattr(epoch, "cid_table", None)
    cid = table.get("MintCid") if table is not None else -1
    mint = ((tag.cid_shift, tag.cid_bits, cid)
            if getattr(tag, "packing", "") == "objectheader" and cid >= 0 else None)
    if mint is None and cid >= 0 and getattr(epoch, "cid_tag_bits", 20) == 16:
        mint = (epoch.cid_tag_shift, epoch.cid_tag_bits, cid)
    return ThreadSlots(row[0] if compressed else row[1], mint,
                       x64_thread(image) if arch.name == "x64" else None)


#: SDK release -> the byte offsets in the Thread of what x86_64 reads there and arm64
#: keeps in a register or builds off one: null, true and false, the heap base, the
#: dispatch table, the write barrier's mask, and the addresses of the masks a double is
#: negated and made positive with. Compressed pointers first, as in THREAD_SLOTS.
#:
#: The slots of THREAD_SLOTS and THREAD_JUMPS are at the same offsets on both machines at
#: every release here, which the generator checks. Read by `tools/gen_thread_slots.py
#: --x64` from the PRODUCT TARGET_ARCH_X64 sections of runtime_offsets_extracted.h (#589).
X64_THREAD: dict[str, tuple] = {
    # (null, true, false, heap_base, dispatch_table, barrier_mask,
    #  double_negate, double_abs)
    '2.13.4':
        ((0xc8, 0xd0, 0xd8, 0x50, 0x60, 0x48, 0x2a8, 0x2b0),
         (0xc8, 0xd0, 0xd8, 0x50, 0x60, 0x48, 0x2a8, 0x2b0)),
    '2.14.4':
        ((0xc8, 0xd0, 0xd8, 0x50, 0x60, 0x48, 0x2a8, 0x2b0),
         (0xc8, 0xd0, 0xd8, 0x50, 0x60, 0x48, 0x2a8, 0x2b0)),
    '2.15.1':
        ((0xc8, 0xd0, 0xd8, 0x48, 0x58, 0x40, 0x2a8, 0x2b0),
         (0xc8, 0xd0, 0xd8, 0x48, 0x58, 0x40, 0x2a8, 0x2b0)),
    '2.16.2':
        ((0xc8, 0xd0, 0xd8, 0x48, 0x58, 0x40, 0x2b0, 0x2b8),
         (0xc8, 0xd0, 0xd8, 0x48, 0x58, 0x40, 0x2b0, 0x2b8)),
    '2.17.6':
        ((0xc8, 0xd0, 0xd8, 0x48, 0x58, 0x40, 0x2a8, 0x2b0),
         (0xc8, 0xd0, 0xd8, 0x48, 0x58, 0x40, 0x2a8, 0x2b0)),
    '2.18.0':
        ((0xc8, 0xd0, 0xd8, 0x48, 0x58, 0x40, 0x2e0, 0x2e8),
         (0xc8, 0xd0, 0xd8, 0x48, 0x58, 0x40, 0x2e0, 0x2e8)),
    '2.18.6':
        ((0xc8, 0xd0, 0xd8, 0x48, 0x58, 0x40, 0x2e0, 0x2e8),
         (0xc8, 0xd0, 0xd8, 0x48, 0x58, 0x40, 0x2e0, 0x2e8)),
    '2.19.0-444.2.beta':
        ((0xd0, 0xd8, 0xe0, 0x48, 0x58, 0x40, 0x2f8, 0x300),
         (0xd0, 0xd8, 0xe0, 0x48, 0x58, 0x40, 0x2f8, 0x300)),
    '2.19.6':
        ((0xd0, 0xd8, 0xe0, 0x48, 0x58, 0x40, 0x2f8, 0x300),
         (0xd0, 0xd8, 0xe0, 0x48, 0x58, 0x40, 0x2f8, 0x300)),
    '3.0.1':
        ((0x70, 0x78, 0x80, 0x48, 0x60, 0x40, 0x298, 0x2a0),
         (0x68, 0x70, 0x78, None, 0x58, 0x40, 0x290, 0x298)),
    '3.0.6':
        ((0x70, 0x78, 0x80, 0x48, 0x60, 0x40, 0x298, 0x2a0),
         (0x68, 0x70, 0x78, None, 0x58, 0x40, 0x290, 0x298)),
    '3.1.5':
        ((0x70, 0x78, 0x80, 0x48, 0x60, 0x40, 0x298, 0x2a0),
         (0x68, 0x70, 0x78, None, 0x58, 0x40, 0x290, 0x298)),
    '3.2.6':
        ((0x70, 0x78, 0x80, 0x48, 0x60, 0x40, 0x298, 0x2a0),
         (0x68, 0x70, 0x78, None, 0x58, 0x40, 0x290, 0x298)),
    '3.3.0-174.2.beta':
        ((0x70, 0x78, 0x80, 0x48, 0x60, 0x40, 0x298, 0x2a0),
         (0x68, 0x70, 0x78, None, 0x58, 0x40, 0x290, 0x298)),
    '3.3.4':
        ((0x70, 0x78, 0x80, 0x48, 0x60, 0x40, 0x298, 0x2a0),
         (0x68, 0x70, 0x78, None, 0x58, 0x40, 0x290, 0x298)),
    '3.4.4':
        ((0x70, 0x78, 0x80, 0x48, 0x60, 0x40, 0x2a0, 0x2a8),
         (0x68, 0x70, 0x78, None, 0x58, 0x40, 0x298, 0x2a0)),
    '3.5.4':
        ((0x78, 0x80, 0x88, 0x48, 0x60, 0x40, 0x2a8, 0x2b0),
         (0x70, 0x78, 0x80, None, 0x58, 0x40, 0x2a0, 0x2a8)),
    '3.6.2':
        ((0x78, 0x80, 0x88, 0x48, 0x60, 0x40, 0x2b8, 0x2c0),
         (0x70, 0x78, 0x80, None, 0x58, 0x40, 0x2b0, 0x2b8)),
    '3.7.2':
        ((0x78, 0x80, 0x88, 0x48, 0x60, 0x40, 0x2b8, 0x2c0),
         (0x70, 0x78, 0x80, None, 0x58, 0x40, 0x2b0, 0x2b8)),
    '3.8.1':
        ((0x78, 0x80, 0x88, 0x48, 0x60, 0x40, 0x2b0, 0x2b8),
         (0x70, 0x78, 0x80, None, 0x58, 0x40, 0x2a8, 0x2b0)),
    '3.9.2':
        ((0x78, 0x80, 0x88, 0x48, 0x60, 0x40, 0x2c0, 0x2c8),
         (0x70, 0x78, 0x80, None, 0x58, 0x40, 0x2b8, 0x2c0)),
    '3.10.9':
        ((0x88, 0x90, 0x98, 0x58, 0x70, 0x50, 0x2b8, 0x2c0),
         (0x80, 0x88, 0x90, None, 0x68, 0x50, 0x2b0, 0x2b8)),
    '3.11.5':
        ((0x88, 0x98, 0xa0, 0x58, 0x70, 0x50, 0x2c0, 0x2c8),
         (0x80, 0x90, 0x98, None, 0x68, 0x50, 0x2b8, 0x2c0)),
    '3.12.0':
        ((0x88, 0x98, 0xa0, 0x58, 0x70, 0x50, 0x2c0, 0x2c8),
         (0x80, 0x90, 0x98, None, 0x68, 0x50, 0x2b8, 0x2c0)),
    '3.12.2':
        ((0x88, 0x98, 0xa0, 0x58, 0x70, 0x50, 0x2c0, 0x2c8),
         (0x80, 0x90, 0x98, None, 0x68, 0x50, 0x2b8, 0x2c0)),
    '3.13.0':
        ((0x88, 0x98, 0xa0, 0x58, 0x70, 0x50, 0x2c0, 0x2c8),
         (0x80, 0x90, 0x98, None, 0x68, 0x50, 0x2b8, 0x2c0)),
    '3.14.0-315.3.beta':
        ((0x88, 0x98, 0xa0, 0x58, 0x70, 0x50, 0x2c0, 0x2c8),
         (0x80, 0x90, 0x98, None, 0x68, 0x50, 0x2b8, 0x2c0)),
    '3.15.0-118.1.beta':
        ((0x88, 0x98, 0xa0, 0x58, 0x70, 0x50, 0x2c0, 0x2c8),
         (0x80, 0x90, 0x98, None, 0x68, 0x50, 0x2b8, 0x2c0)),
    '3.15.0-235.1.beta':
        ((0x88, 0x98, 0xa0, 0x58, 0x70, 0x50, 0x2c0, 0x2c8),
         (0x80, 0x90, 0x98, None, 0x68, 0x50, 0x2b8, 0x2c0)),
}
#: The columns of X64_THREAD, as tools/gen_thread_slots.py names them.
X64_THREAD_NAMES = ("null", "true", "false", "heap_base", "dispatch_table",
                    "barrier_mask", "double_negate", "double_abs")


def x64_thread(image) -> dict | None:
    """{column: Thread offset} of X64_THREAD for `image`'s release and pointer model, or
    None where the release has no row or the target is not x86_64 (#589)."""
    arch, epoch = getattr(image, "arch", None), getattr(image, "epoch", None)
    row = X64_THREAD.get(getattr(epoch, "dart", None))
    compressed = getattr(arch, "compressed", None)
    if row is None or getattr(arch, "name", None) != "x64" or compressed is None:
        return None
    return dict(zip(X64_THREAD_NAMES, row[0] if compressed else row[1]))
