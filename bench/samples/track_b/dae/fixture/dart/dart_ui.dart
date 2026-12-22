dynamic Rect_get_center() {
  dynamic FP;
  dynamic SP;
  dynamic d0;
  dynamic d1;
  dynamic d2;
  dynamic d3;
  dynamic d4;
  // frame: FP, LR, mem(SP, -0x10)! // 0x18fb48
  // frame: FP = SP // 0x18fb4c
  // frame: SP = SP - 0x10 // 0x18fb50
  d0 = 2.00000000 /* bits */; // 0x18fb54
  d1 = mem(x1, 7); // 0x18fb58
  d2 = (((mem(x1, 0x17) - mem(x1, 7)) /* float */) / (2.00000000 /* bits */)) /* float */; // 0x18fb64
  d3 = (mem(x1, 7) + ((((mem(x1, 0x17) - mem(x1, 7)) /* float */) / (2.00000000 /* bits */)) /* float */)) /* float */; // 0x18fb68
  local_m10 = d3; // 0x18fb6c
  d0 = (mem(x1, 0xf) + ((((mem(x1, 0x1f) - mem(x1, 0xf)) /* float */) / d0) /* float */)) /* float */; // 0x18fb80
  d1 = mem(x1, 0xf); // 0x18fb70
  d2 = (((mem(x1, 0x1f) - mem(x1, 0xf)) /* float */) / d0) /* float */; // 0x18fb7c
  d4 = (mem(x1, 0x1f) - mem(x1, 0xf)) /* float */; // 0x18fb78
  local_m8 = d0; // 0x18fb84
  AllocationStub_Offset() /* 0x137c98 */; // 0x18fb88
  d0 = local_m10; // 0x18fb8c
  memSet(x0, 7, d0); // 0x18fb90
  d0 = local_m8; // 0x18fb94
  memSet(x0, 0xf, d0); // 0x18fb98
  SP = FP; // 0x18fb9c
  // frame: FP, LR, mem(SP), 0x10 // 0x18fba0
  return;
}
