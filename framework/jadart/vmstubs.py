"""The stubs a program calls that its own roots do not name, found through the vm
snapshot beside it.

Through Dart 3.12 an AOT library has every runtime stub twice. The vm snapshot holds
the VM isolate's, one Code for each entry of VM_STUB_CODE_LIST, and its roots end with
one ref for each of them in that list's order (VMSerializationRoots::WriteRoots,
`StubCode::EntryAt(i)`). The isolate snapshot holds the copies generated code calls,
the ObjectStore's, and its roots name them only as far as `slow_tts_stub`, where the
AOT root run ends (objstore.py). The stubs an async or a sync* function calls come
after that in object_store.h: InitAsync, Await, ReturnAsync, the suspend stubs. So a
`bl` to one printed as `sub_0x15765c();`, and `benchFetchToken` read as three calls to
nothing (#462).

Both copies are made by one generator from one description, so they are the same
bytes, give or take the pool slot a `ldr xN, [x27, #off]` names where the two pools
number an object differently. A stub of the isolate snapshot that its roots do not
name is given the name of the vm snapshot's stub it is a copy of.

What has to hold on the binary in hand before anything is named, each of them a
refusal that leaves every such stub as `sub_0x...`:

  the release has a list here (VM_STUBS), and the vm snapshot has exactly as many
    Code objects as the list has names, each with instructions of its own.
  every stub the isolate roots DO name, and the list names too, is the same code as
    the vm snapshot's stub at that name's position in the list, and there are at
    least MIN_ANCHORS of them (69 to 76 on a real build). The roots and the list are
    written by different code from different files, so a list that is one entry out
    anywhere before the last of them fails here.
  the range is a Code object nothing owns, which is what a stub is (85 of the clean
    fixture's 8,194 Codes, 76 of them named by the roots), it is at least MIN_SIZE
    bytes, and its bytes are those of one stub of the list and of no other, and no
    other range's are.

Measured on 26 corpus builds that keep a symbol table (13 releases from 2.19.6 to
3.12.0, arm64 and arm32), against the symbols: the vm snapshot's stubs carry the
list's names at 159 to 172 positions a build and differ at none, and the names given
here to isolate stubs are right where there is a symbol to compare, none wrong. The
3.12.2 builds keep no symbol; they are held to the same list as 3.12.0, which
stub_code_list.h says it is, and pass the checks above.

arm32 compares whole bytes only, so a stub whose pool slot differs there (InitAsync,
AwaitWithTypeCheck and InitSyncStar before 3.9) stays unnamed. Dart 3.13 has one
snapshot and names every stub from its roots.
"""
from __future__ import annotations

import re
import struct
from bisect import bisect_right

from .errors import JadartError

#: null, the owner of a stub's Code: the first base object of every snapshot before
#: 3.13 (Serializer::AddBaseObject(Object::null()), and baseobjects._check_roots).
NULL_REF = 1
#: The shortest stub that is named by its bytes. Some of the list are one instruction
#: and two of those are the same bytes (FrameAwaitingMaterialization and
#: AsynchronousGapMarker); eight instructions is past every one of that kind and
#: under the stubs this is for, which are 40 to 404 bytes on every build read.
MIN_SIZE = 32
#: The same floor on x86_64, whose instructions are shorter. Its stubs that share bytes
#: are four `int3`; every other one of the 173 is 8 bytes or more and unique (3.12.0),
#: and the six async entry and return stubs, which the floor above leaves out, are 28.
#: Their pool reads are the same slots in both snapshots, so they match exactly (#448).
MIN_SIZE_X64 = 24
#: How many of the stubs the isolate roots name have to be found in the vm snapshot at
#: their list positions. A real build has 69 to 76; fewer than this is not a build.
MIN_ANCHORS = 32
#: The longest stub that is named by its bytes, ten times the longest named on any
#: build read. It bounds the words `_pool_blind` walks one by one, which a crafted
#: table could otherwise make as many as the file has.
MAX_SIZE = 4096

_ROOTED = re.compile(r"_iso_stub_(\w+)Stub")
VM_INSTRUCTIONS = "_kDartVmSnapshotInstructions"


def read_stub_code(container, blob: bytes, end: int, vm, codes, stub_refs) -> tuple:
    """The instructions of each stub of the vm snapshot, in the order its roots list
    them, or () where they are not what the release's list says.

    `blob` is the vm snapshot's data and `end` where its stream ends, `codes` its
    Code objects as the fill read them, (ref, owner, code index), and `stub_refs` the
    refs its roots end with. Nothing here is fatal: with no stub code the isolate's
    stubs keep the names the roots give them and no more."""
    from .disasm import parse_instructions_table
    from .snapshot import VM_DATA

    names = VM_STUBS.get(getattr(vm.epoch, "dart", None))
    if names is None or len(names) != len(stub_refs):
        return ()
    try:
        text = container.symbol_bytes(VM_INSTRUCTIONS)
        pcs, first = parse_instructions_table(blob, end, vm.instr_table_rodata_offset,
                                              vm.arch, symbol=VM_DATA)
    except JadartError:
        return ()
    index = {ref: ci for ref, _owner, ci in codes}
    starts = []
    for ref in stub_refs:
        slot = first + index.get(ref, -1 - first)
        if not 0 <= slot < len(pcs):
            return ()
        starts.append(pcs[slot])
    # Each stub its own instructions. It is what every build has, and it is what
    # bounds the copies below to the image's own size: the ranges are disjoint.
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


def vm_stub_names(image, rooted: dict) -> dict:
    """pc_offset -> `_iso_stub_<Name>Stub` for the isolate's stubs that `rooted`, the
    names its own roots give (objstore.stub_names), leaves out. Empty wherever the
    module docstring's conditions do not all hold."""
    code = getattr(image, "vm_stubs", None) or ()
    epoch = getattr(image, "epoch", None)
    names = VM_STUBS.get(getattr(epoch, "dart", None)) if code and rooted else None
    if names is None or len(names) != len(code):
        return {}
    text = image.text
    arch = getattr(getattr(image, "arch", None), "name", None)
    blinder = _pool_blind if arch == "arm64" else None
    floor = MIN_SIZE_X64 if arch == "x64" else MIN_SIZE

    def same(a: bytes, b: bytes) -> bool:
        return a == b or (blinder is not None and len(a) == len(b) <= MAX_SIZE
                          and blinder(a) == blinder(b))

    size, free = {}, []
    for cr in image.all_ranges:
        if cr.pc_offset in rooted:
            size[cr.pc_offset] = cr.size
        elif cr.owner_ref == NULL_REF and floor <= cr.size <= MAX_SIZE:
            free.append(cr)
    at = {name: i for i, name in enumerate(names)}
    anchored = set()
    for pc, label in rooted.items():
        m = _ROOTED.fullmatch(label)
        i = at.get(m.group(1)) if m else None
        if i is None:
            continue                    # a stub the VM isolate has no copy of
        # The length first: what is copied is then no longer than the vm snapshot's
        # own stub, whatever size the table gives the range.
        n = size.get(pc, 0)
        if n != len(code[i]) or not same(bytes(text[pc:pc + n]), code[i]):
            return {}
        anchored.add(m.group(1))
    if len(anchored) < MIN_ANCHORS:
        return {}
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

#: SDK release -> its VM_STUB_CODE_LIST, in order.
VM_STUBS: dict[str, tuple] = {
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
#: slots. Each is named by its slot, as runtime_offsets_extracted.h names the slot
#: (`AOT_Thread_<slot>_offset`), and is the stub of that name in VM_STUBS above.
THREAD_JUMP_STUBS = (
    ("slow_type_test_entry_point", "SlowTypeTest"),
    ("switchable_call_miss_entry", "SwitchableCallMiss"),
    ("allocate_object_entry_point", "AllocateObject"),
    ("allocate_object_slow_entry_point", "AllocateObjectSlow"),
)

#: SDK release -> the byte offset in the Thread of each slot of THREAD_JUMP_STUBS, for
#: compressed pointers and then for not: the `AOT_Thread_<slot>_offset` constants of the
#: PRODUCT TARGET_ARCH_ARM64 sections of runtime/vm/compiler/runtime_offsets_extracted.h
#: at each release's tag, for every release versions.py registers. The Thread's layout
#: moves from release to release, so 0x280 is SlowTypeTest's slot in 3.12.2 and holds
#: another stub's entry in 3.6.2, and 3.8.1 sits below 3.7.2.
#:
#: Only the slots a body jumps through, `ldr x16, [x26, #off]; br x16`. On the nine
#: arm64 binaries read (2.19.6, 3.3.4, 3.5.4, 3.6.2, 3.11.5 twice, 3.12.2 twice and
#: 3.13.0, all compressed), every such pair, 12,187 of them, jumps through one of these
#: four at its release's offset and through no other slot; each is in tail position,
#: with no frame of its own open in the range, and no load of the four goes anywhere but
#: to the jump. SlowTypeTest ends a type-testing stub, SwitchableCallMiss is the miss
#: handler at a monomorphic entry (disasm.AOT_ENTRY_OFFSET), and the two allocation
#: stubs end a class's allocation stub. No binary read has uncompressed pointers, so
#: that column is the SDK's and no binary's.
THREAD_JUMPS: dict[str, tuple] = {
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
}


def thread_jumps(image) -> dict | None:
    """Thread slot offset -> the stub whose entry it holds, for `image`'s release and
    pointer model, or None where the release has no row here or the target is neither
    arm64 nor x86_64, whose slots are at the same offsets (expr.Lifter._thread_jump,
    #365, #589)."""
    arch = getattr(image, "arch", None)
    row = THREAD_JUMPS.get(getattr(getattr(image, "epoch", None), "dart", None))
    compressed = getattr(arch, "compressed", None)
    if (row is None or getattr(arch, "name", None) not in ("arm64", "x64")
            or compressed is None):
        return None
    offs = row[0] if compressed else row[1]
    return {off: stub for off, (_slot, stub) in zip(offs, THREAD_JUMP_STUBS)}


#: For each SDK release, the byte offsets in the Thread of the slots a cut of
#: expr.strip_boilerplate reads, for compressed pointers and then for not: the entries
#: of the stack overflow stubs without and with FPU registers saved, the stack limit,
#: and the top and end of new space, and for a 32-bit compare (expr.Lifter._heap_ref)
#: the static field table and the block of object slots, from object_null_ up to the
#: first address after it, write_barrier_entry_point_. They are the
#: `AOT_Thread_<slot>_offset` constants of the PRODUCT TARGET_ARCH_ARM64 sections of
#: runtime/vm/compiler/runtime_offsets_extracted.h at each release's tag, for every
#: release versions.py registers, read by tools/gen_thread_slots.py. The VM refuses a
#: snapshot whose version hash is not its own, so the release fixes the layout, where
#: the rows of a binary could say anything (#509).
#:
#: On the nine arm64 binaries read (all compressed), each of the 7,042 slow paths of a
#: stack check that calls through the thread does so through one of the two stack
#: overflow entries at its release's offset, and each of the 112 Mints allocated in
#: line bumps the top at its release's offset.
#:
#: The block holds Thread's CACHED_VM_OBJECTS_LIST, object pointers only: thread.h
#: declares CACHED_CONSTANTS_LIST, those objects and then CACHED_ADDRESSES_LIST, whose
#: first member is write_barrier_entry_point_, at every release here, and every
#: constant the header places inside the block is object_null, bool_true, bool_false
#: or a stub's Code. The sentinel a late static is tested against is one of them (#415).
#: The slot past write_barrier_entry_point_ is array_write_barrier_entry_point_ in the
#: header of every release here, for both pointer models (#575).
#:
#: The last column is call_to_runtime_entry_point_, the entry of the CallToRuntime stub.
#: A call into the runtime loads the entry it calls into R5 off the thread, its argument
#: count into R4, and calls through that slot (Assembler::CallRuntime,
#: runtime/vm/compiler/assembler/assembler_arm64.cc:1805-1808 at 3.12.2), so the lifter
#: names the call by the slot R5 was read from (expr.Lifter._runtime_call, #578). On the
#: clean fixture all 98 calls through it set R4 to a constant.
THREAD_SLOTS: dict[str, tuple] = {
    # (so_nofpu, so_fpu, stack_limit, top, end, field_table,
    #  objects, objects_end, call_to_runtime)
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
}
#: The columns of THREAD_SLOTS, as tools/gen_thread_slots.py names them.
THREAD_SLOT_NAMES = ("so_nofpu", "so_fpu", "stack_limit", "top", "end", "field_table",
                     "objects", "objects_end", "call_to_runtime")


class ThreadSlots:
    """What `thread_slots` returns: the Thread offsets of THREAD_SLOTS for one release
    and pointer model, by their column names, `barriers`, the entries of the write
    barrier stub and of the array's, and `mint`, how a Mint's header word says its
    class: the shift and width of the class id and Mint's id, or None where the
    release's profile does not give them. `x64` is the release's X64_THREAD, on x86_64,
    and None on arm64."""

    def __init__(self, row, mint=None, x64=None):
        for name, off in zip(THREAD_SLOT_NAMES, row):
            setattr(self, name, off)
        self.barriers = (self.objects_end, self.objects_end + 8)
        self.mint, self.x64 = mint, x64

    def mint_header(self, word: int) -> bool:
        """Whether `word`, the header a Mint allocated in line stores, says Mint, where
        the class id can be read out of it, and True where it cannot."""
        if self.mint is None:
            return True
        shift, bits, cid = self.mint
        return (word >> shift) & ((1 << bits) - 1) == cid


def thread_slots(image) -> ThreadSlots | None:
    """THREAD_SLOTS for `image`'s release and pointer model, or None where the release
    has no row here or the target is neither arm64 nor x86_64, as `thread_jumps`
    (#509). The class id of a header is read where the release's header is the one its
    cluster tags use, from 3.4 on (versions.TagLayout); before that the tag is packed
    another way and the profile does not say how the header holds it."""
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
    return ThreadSlots(row[0] if compressed else row[1], mint,
                       x64_thread(image) if arch.name == "x64" else None)


#: For each SDK release, the byte offsets in the Thread of what x86_64 reads there and
#: arm64 keeps in a register or builds off one: null, true and false, the heap base, the
#: dispatch table, the write barrier's mask, and the addresses of the masks a double is
#: negated and made positive with. Compressed pointers first, as THREAD_SLOTS, whose
#: slots and THREAD_JUMPS' are at the same offsets on both machines at every release
#: here, which the generator checks. Read by `tools/gen_thread_slots.py --x64` from the
#: PRODUCT TARGET_ARCH_X64 sections of runtime_offsets_extracted.h (#589).
#:
#: The clean-x64 fixture (3.12.0) holds the table to its source: benchWithdraw returns
#: what it loads from 0xa0 where the balance is short and from 0x98 where it is not.
X64_THREAD: dict[str, tuple] = {
    # (null, true, false, heap_base, dispatch_table, barrier_mask,
    #  double_negate, double_abs)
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
