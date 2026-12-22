dynamic CupertinoTextThemeDefaults_createDefaults() {
  dynamic FP;
  dynamic SP;
  dynamic x1;
  // frame: FP, LR, mem(SP, -0x10)! // 0x23223c
  // frame: FP = SP // 0x232240
  // frame: SP = SP - 8 // 0x232244
  local_m8 = x2; // 0x232248
  AllocationStub__DefaultCupertinoTextThemeData() /* 0x232270 */; // 0x23224c
  x1 = mem((PP + 0xc000), 0x6c8) /* Obj!_TextThemeDefaultsBuilder@9031  */; // 0x232254
  memSet(x0, 7, w1); // 0x232258
  x1 = local_m8; // 0x23225c
  memSet(x0, 0xb, w1); // 0x232260
  SP = FP; // 0x232264
  // frame: FP, LR, mem(SP), 0x10 // 0x232268
  return;
}
