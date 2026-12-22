// TweenSequence_ctor
// raw disassembly:
//  0x1cdc70: ldur x0, [x20, #0x1f]
//  0x1cdc74: mov x1, #2
//
dynamic TweenSequence_ctor() {
  dynamic x0;
  dynamic x1;
  dynamic x23;
  dynamic x25;
  dynamic x5;
  x0 = mem(x20, 0x1f); // 0x1cdc70
  x1 = 2; // 0x1cdc74
  x23 = x23 & 3; // 0x1cdc78
  while (true) {
    if (x0 == 0) {
      x25 = x0 & 3; // 0x1cdcc8
      x5 = x5 + 4; // 0x1cdcc4
      if (x25 == 0) {
      } else {
        x25 = x25 - 1; // 0x1cdcd0
      }
    } else {
      if (x0 & (1 << 0) == 0) {
      } else {
        if (x0 == 0) {
        } else {
          gotoLabel(0x1cdcc4);
        }
      }
    }
    if (x23 == 0) {
      break;
    }
    x23 = x23 - 1; // 0x1cdcdc
  }
  return x0;
}
