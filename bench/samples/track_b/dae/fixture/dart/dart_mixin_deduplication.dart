dynamic MixinApplication327_Animation_AnimationEagerListenerMixin_AnimationLocalListenersMixin_AnimationLocalStatusListenersMixin_removeStatusListener() {
  dynamic BARRIER;
  dynamic FP;
  dynamic SP;
  dynamic w0;
  dynamic x0;
  dynamic x1;
  // frame: FP, LR, mem(SP, -0x10)! // 0x2b5708
  BARRIER = mem(THR, 0x48); // 0x2b5710
  // frame: FP = SP // 0x2b570c
  if (SP <= BARRIER) {
    StackOverflowSharedWithoutFpuRegsStub_0x2d5670() /* 0x2d5670 */; // 0x2b573c
  }
  x0 = (w0 & 0xffffffff) + (HEAP << 32); // 0x2b5720
  x1 = (w0 & 0xffffffff) + (HEAP << 32); // 0x2b5724
  ObserverList_remove() /* 0x18d9f0 */; // 0x2b5728
  SP = FP; // 0x2b5730
  x0 = NULL; // 0x2b572c
  // frame: FP, LR, mem(SP), 0x10 // 0x2b5734
  return;
}
