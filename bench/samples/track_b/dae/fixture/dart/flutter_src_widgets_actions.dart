dynamic Action_updateCallingAction() {
  dynamic BARRIER;
  dynamic FP;
  dynamic SP;
  dynamic w16;
  dynamic w17;
  dynamic w2;
  dynamic x0;
  dynamic x1;
  dynamic x16;
  dynamic x17;
  dynamic x2;
  dynamic x3;
  dynamic x4;
  dynamic x8;
  dynamic x9;
  // frame: FP, LR, mem(SP, -0x10)! // 0x2a0cc8
  // frame: FP = SP // 0x2a0ccc
  // frame: SP = SP - 0x10 // 0x2a0cd0
  x3 = x2; // 0x2a0cd8
  x4 = x1; // 0x2a0cd4
  local_m8 = x1; // 0x2a0cdc
  local_m10 = x2; // 0x2a0ce0
  w2 = mem(x4, 7); // 0x2a0ce4
  x0 = x3; // 0x2a0cec
  x1 = NULL; // 0x2a0cf0
  x2 = (mem(x4, 7) & 0xffffffff) + (HEAP << 32); // 0x2a0ce8
  x3 = mem((PP + 0xf000), 0x728) /* Obj!? */; // 0x2a0d04
  x8 = mem((PP + 0xf000), 0x720) /* Type */; // 0x2a0cf8
  x9 = mem((mem((PP + 0xf000), 0x720) /* Type */), 7); // 0x2a0cfc
  callIndirect(x9); // 0x2a0d08
  x0 = local_m10; // 0x2a0d0c
  x1 = local_m8; // 0x2a0d10
  memSet(x1, 0xf, w0); // 0x2a0d14
  BARRIER = (mem(x0, -1) & 0xffffffff) & (BARRIER >> 2); // 0x2a0d20
  w16 = mem(x1, -1); // 0x2a0d18
  w17 = mem(x0, -1); // 0x2a0d1c
  x16 = mem(x1, -1) & 0xffffffff; // 0x2a0d18
  x17 = mem(x0, -1) & 0xffffffff; // 0x2a0d1c
  if ((BARRIER & (HEAP >> 32)) == 0) {
  } else {
    WriteBarrierStub_x1() /* 0x2d3bd0 */; // 0x2a0d2c
  }
  SP = FP; // 0x2a0d34
  x0 = NULL; // 0x2a0d30
  // frame: FP, LR, mem(SP), 0x10 // 0x2a0d38
  return;
}
