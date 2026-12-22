dynamic DynamicColor_getArgb() {
  dynamic BARRIER;
  dynamic FP;
  dynamic SP;
  dynamic w1;
  dynamic x0;
  dynamic x1;
  dynamic x9;
  // frame: FP, LR, mem(SP, -0x10)! // 0x181ffc
  BARRIER = mem(THR, 0x48); // 0x182004
  // frame: FP = SP // 0x182000
  if (SP <= BARRIER) {
    StackOverflowSharedWithoutFpuRegsStub_0x2d5670() /* 0x2d5670 */; // 0x182040
  }
  DynamicColor_getHct() /* 0x182050 */; // 0x182010
  BARRIER = mem(THR, 0x90); // 0x18201c
  w1 = mem(x0, 0x13); // 0x182014
  x1 = (mem(x0, 0x13) & 0xffffffff) + (HEAP << 32); // 0x182018
  if (w1 == w16) {
    x9 = mem(PP, 0x7970) /* Field */; // 0x182048
    LateInitializationErrorSharedWithoutFpuRegsStub_0x2d5f88() /* 0x2d5f88 */; // 0x18204c
  }
  x0 = (x1 >> 1) & 0x7fffffff; // 0x182028
  if (x1 & (1 << 0) == 0) {
  } else {
    x0 = mem(x1, 7); // 0x182030
  }
  SP = FP; // 0x182034
  // frame: FP, LR, mem(SP), 0x10 // 0x182038
  return;
}
