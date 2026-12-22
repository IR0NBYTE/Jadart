  dynamic __59fe4() {
    x20.f23 = CODE;
    x20.f39 = x0;
    while ((CODE & 3) == 0) {
      if ((CODE & 3) == 0) {
        block_4:;
        if (arg3 != arg3) {
          block_13:;
          return CODE;
        } else if (arg3 == 0) {
          block_12:;
          goto block_13;
        } else {
          while ((CODE & 3) == 0) {
            if ((CODE & 3) == 0) {
              goto block_12;
            } else if (((CODE & 3) - 1 & 1) == 0) {
              block_11:;
              continue;
            } else if ((arg1 >> 1 & 1) == 0) {
              return x20.f23;
            } else {
              goto block_11;
            }
          }
        }
      } else if ((CODE & 3) - 1 == 0) {
        goto block_4;
      } else {
        continue;
      }
    }
    // --- code omitted by the structured walk, shown verbatim ---
    // orphan block 14 @ 0x190ac0
    x20.f15 = arg1;
    return CODE;
    // orphan block 16 @ 0x190ad4
  }
