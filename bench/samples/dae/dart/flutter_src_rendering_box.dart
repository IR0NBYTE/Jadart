// BoxConstraints_lerp
// raw disassembly:
//  0x258768: stp FP, LR, [SP, #-0x10]!
//  0x25876c: mov FP, SP
//
dynamic BoxConstraints_lerp() {
  dynamic CODE_REG;
  dynamic FP;
  dynamic SP;
  dynamic x0;
  dynamic x1;
  dynamic x2;
  dynamic x3;
  dynamic x4;
  dynamic x6;
  // frame: FP, LR, mem(SP, -0x10)! // 0x258768
  // frame: FP = SP // 0x25876c
  if (x1 == 0) {
  } else {
    if (x4 == 0) {
    } else {
      x3 = mem(x20, 0x1f); // 0x258780
      x4 = x3 + 0x10; // 0x25877c
      if (x1 < x3) {
        // duplicated branch body (target 0x2587fc terminates; the same code is emitted below)
        x1 = x3; // 0x258800
        x6 = mem(x20, 0xf); // 0x2587fc
        Matrix4_clone() /* 0x137008 */; // 0x258804
        SP = FP; // 0x258810
        x0 = x4; // 0x25880c
        x3 = x0; // 0x258808
        // frame: FP, LR, mem(SP), 0x10 // 0x258814
        return;
      }
      x1 = x4 + x5; // 0x258790
      CODE_REG = x0 & 3; // 0x258794
      if (CODE_REG == 0) {
      } else {
        CODE_REG = CODE_REG - 1; // 0x25879c
      }
      memSet(x20, 0x1f, x4); // 0x2587a4
      if (x4 != 0) {
        SP = FP; // 0x2587b0
        x0 = x1; // 0x2587ac
        // frame: FP, LR, mem(SP), 0x10 // 0x2587b4
        return;
      }
      x2 = x4 + x1; // 0x2587bc
      if (x3 == 0) {
      } else {
        if (x1 != x4) {
        } else {
          x1 = CODE_REG; // 0x2587d0
          if (x3 != 0) {
            memSet(x20, 7, x4); // 0x2587d8
            SP = FP; // 0x2587e0
            x0 = x25; // 0x2587dc
            // frame: FP, LR, mem(SP), 0x10 // 0x2587e4
            return;
          }
        }
      }
      SP = FP; // 0x2587f0
      // frame: FP, LR, mem(SP), 0x10 // 0x2587f4
      return;
    }
    x1 = x3; // 0x258800
    x6 = mem(x20, 0xf); // 0x2587fc
    Matrix4_clone() /* 0x137008 */; // 0x258804
    SP = FP; // 0x258810
    x0 = x4; // 0x25880c
    x3 = x0; // 0x258808
    // frame: FP, LR, mem(SP), 0x10 // 0x258814
    return;
  }
}
