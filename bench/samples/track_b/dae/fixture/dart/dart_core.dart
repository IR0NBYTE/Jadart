dynamic GrowableList_get_single() {
  dynamic BARRIER;
  dynamic SP;
  dynamic w0;
  dynamic x0;
  dynamic x1;
  dynamic x2;
  // frame: FP, LR, mem(SP, -0x10)! // 0x165ea8
  BARRIER = mem(THR, 0x48); // 0x165eb4
  // frame: FP = SP // 0x165eac
  x2 = x1; // 0x165eb0
  if (SP <= BARRIER) {
    StackOverflowSharedWithoutFpuRegsStub_0x2d5670() /* 0x2d5670 */; // 0x165f1c
  }
  x0 = w0 & 0xffffffff; // 0x165ec0
  x1 = ((w0 & 0xffffffff) >> 1) & 0x7fffffff; // 0x165ec4
  if (x1 != 1) {
    if (x1 != 0) {
      IterableElementError_tooMany() /* 0x165f28 */; // 0x165f10
      sub_0x2d3768(); // 0x165f14
      abort(); // brk #0x0
    }
    IterableElementError_noElement() /* 0x13e050 */; // 0x165f04
    sub_0x2d3768(); // 0x165f08
    abort(); // brk #0x0
  }
  gotoLabel(0x165ed0);
}
dynamic Iterable_get_length() {
  dynamic BARRIER;
  dynamic FP;
  dynamic LR;
  dynamic SP;
  dynamic x0;
  dynamic x1;
  dynamic x2;
  dynamic x3;
  // frame: FP, LR, mem(SP, -0x10)! // 0x295dcc
  BARRIER = mem(THR, 0x48); // 0x295dd8
  // frame: FP = SP // 0x295dd0
  // frame: SP = SP - 0x10 // 0x295dd4
  if (SP <= BARRIER) {
    StackOverflowSharedWithoutFpuRegsStub_0x2d5670() /* 0x2d5670 */; // 0x295e68
  }
  LR = mem(x21, (((mem(local_10, (-1) >> 12) & 0xfffff) + 0x975) << 3)); // 0x295df4
  x0 = (mem(local_10, -1) >> 12) & 0xfffff; // 0x295dec
  x1 = local_10; // 0x295de4
  callIndirect(LR); // 0x295df8
  x2 = x0; // 0x295dfc
  local_m10 = x2; // 0x295e00
  x3 = 0; // 0x295e04
  while (true) {
    local_m8 = x3; // 0x295e08
    BARRIER = mem(THR, 0x48); // 0x295e0c
    if (SP <= BARRIER) {
      StackOverflowSharedWithoutFpuRegsStub_0x2d5670() /* 0x2d5670 */; // 0x295e70
    }
    LR = mem(x21, (((mem(x2, (-1) >> 12) & 0xfffff) - 0x1000) << 3)); // 0x295e28
    x0 = (mem(x2, -1) >> 12) & 0xfffff; // 0x295e1c
    x1 = x2; // 0x295e20
    callIndirect(LR); // 0x295e2c
    if (x0 & (1 << 4) != 0) {
      break;
    }
    x2 = local_m10; // 0x295e3c
    x3 = local_m8 + 1; // 0x295e38
  }
  x0 = ((local_m8 & 0x7fffffff) << 1) /* signed */; // 0x295e48
  x2 = local_m8; // 0x295e44
  if (x2 == x0) {
  } else {
    AllocationStub__Mint() /* 0x2d57f0 */; // 0x295e54
    memSet(x0, 7, x2); // 0x295e58
  }
  SP = FP; // 0x295e5c
  // frame: FP, LR, mem(SP), 0x10 // 0x295e60
  return;
}
