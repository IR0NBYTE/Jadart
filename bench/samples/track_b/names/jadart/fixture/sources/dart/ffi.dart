  _storeInt64@9050071(...) {  // 0x2f3e38, 52 bytes, the code of 4 functions
    var t0 = SP.field_0x8;
    var t1 = t0.toSigned(32) >> 1;
    if (t0 & 1 != 0) {
      t1 = t0.field_0x8;
    }
    var t2 = SP.field_0x0;
    var t3 = t2.toSigned(32) >> 1;
    if (t2 & 1 != 0) {
      t3 = t2.field_0x8;
    }
    var t4 = SP.field_0x10;
    t4.field_0x8[t1 / 8] = t3;
    return NULL;
  }
