dynamic TextPainter_ellipsis_assign() {
  dynamic BARRIER;
  dynamic FP;
  dynamic LR;
  dynamic SP;
  dynamic w0;
  dynamic w16;
  dynamic w17;
  dynamic x0;
  dynamic x1;
  dynamic x16;
  dynamic x17;
  dynamic x2;
  dynamic x3;
  // frame: FP, LR, mem(SP, -0x10)! // 0x16bccc
  // frame: FP = SP // 0x16bcd0
  // frame: SP = SP - 0x20 // 0x16bcd4
  local_m8 = x1; // 0x16bcd8
  BARRIER = x2; // 0x16bcdc
  x1 = x2; // 0x16bce4
  x2 = x1; // 0x16bce0
  local_m10 = x1; // 0x16bce8
  BARRIER = mem(THR, 0x48); // 0x16bcec
  if (SP <= BARRIER) {
    StackOverflowSharedWithoutFpuRegsStub_0x2d5670() /* 0x2d5670 */; // 0x16bd68
  }
  x0 = (w0 & 0xffffffff) + (HEAP << 32); // 0x16bcfc
  x3 = (mem(((w0 & 0xffffffff) + (HEAP << 32)), -1) >> 12) & 0xfffff; // 0x16bd04
  // frame: x1, x0, mem(SP) // 0x16bd08
  LR = mem(x21, (LR << 3)); // 0x16bd14
  x0 = x3; // 0x16bd0c
  callIndirect(LR); // 0x16bd18
  if (x0 & (1 << 4) == 0) {
    SP = FP; // 0x16bd24
    x0 = NULL; // 0x16bd20
    // frame: FP, LR, mem(SP), 0x10 // 0x16bd28
    return;
  }
  x0 = local_m10; // 0x16bd34
  x1 = local_m8; // 0x16bd30
  memSet(x1, 0x1f, w0); // 0x16bd38
  BARRIER = (mem(x0, -1) & 0xffffffff) & (BARRIER >> 2); // 0x16bd44
  w16 = mem(x1, -1); // 0x16bd3c
  w17 = mem(x0, -1); // 0x16bd40
  x16 = mem(x1, -1) & 0xffffffff; // 0x16bd3c
  x17 = mem(x0, -1) & 0xffffffff; // 0x16bd40
  if ((BARRIER & (HEAP >> 32)) == 0) {
  } else {
    WriteBarrierStub_x1() /* 0x2d3bd0 */; // 0x16bd50
  }
  TextPainter_markNeedsLayout() /* 0x16b534 */; // 0x16bd54
  SP = FP; // 0x16bd5c
  x0 = NULL; // 0x16bd58
  // frame: FP, LR, mem(SP), 0x10 // 0x16bd60
  return;
}
