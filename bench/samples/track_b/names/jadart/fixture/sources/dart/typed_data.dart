  [](...) {  // 0x2caf78, 148 bytes
    var t3;
    var t4;
    var t0 = FP.field_0x18;
    var t1 = FP.field_0x10;
    var t2 = t1.toSigned(32) >> 1;
    if (t1 & 1 != 0) {
      t2 = t1.field_0x8;
    }
    if (t2 u< (t0.field_0x14.toSigned(32) >> 1)) {
      L_0x19456c:
      return t0[t2] << 32 >> 32;
    } else {
      throw RangeError();
    }
    L_0x194564:
    t3.field_0x8 = t4 << 32 >> 32;
    goto L_0x19456c;
    L_0x19457c:
    var t5 = new int();
    var t6 = (FP - 8).field_0x0;
    t3 = t5;
    t4 = t6;
    goto L_0x194564;
  }
  []=(...) {  // 0x2b8800, 216 bytes
    var t0 = SP.field_0x10;
    var t1 = SP.field_0x8;
    L_0x181dc8: if (t1 & 1 == 0 && t1.toUnsigned(32) < t0.field_0x14) {
      var t2 = SP.field_0x0;
      var t3 = t2.toSigned(32) >> 1;
      if (t2 & 1 != 0) {
        if (((t2.tags >> 12) & 0xfffff) != 0x3d) {
          break L_0x181dc8;
        }
        t3 = t2.field_0x8;
      }
      t0[t1.toSigned(32) >> 1] = t3;
      return NULL;
    }
    var t4 = FP.field_0x10;
    if (t4 & 1 != 0 && (((t4.tags >> 12) & 0xfffff) - 60) u> 1) {
      sub_0x2f5168(...);
    }
    var t5 = FP.field_0x20;
    var t6 = FP.field_0x18;
    var t7 = t6.toSigned(32) >> 1;
    if (t6 & 1 != 0) {
      t7 = t6.field_0x8;
    }
    if (t7 u< (t5.field_0x14.toSigned(32) >> 1)) {
      var t8 = FP.field_0x10;
      var t9 = t8.toSigned(32) >> 1;
      if (t8 & 1 != 0) {
        t9 = t8.field_0x8;
      }
      t5[t7] = t9;
      return NULL;
    } else {
      throw RangeError();
    }
  }
