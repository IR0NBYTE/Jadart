  dynamic setRange_ca4a8() {
    x20.f15 = arg1;
    x20.first_ce544 = CODE;
    while ((CODE & 3) == 0) {
      if ((CODE & 3) == 0) {
        block_25:;
        return arg1;
      } else if (((CODE & 3) - 1 >> 1 & 1) == 0) {
        block_12:;
        if (x0 != 0) {
          block_24:;
          continue;
        } else {
          while ((argsDesc & 3) == 0) {
            if ((argsDesc & 3) == 0) {
              if (arg2 == 0) {
                goto block_24;
              } else if ((CODE & 3) - 1 != 0) {
                if (x0 != 0) {
                  x20.f23 = x0;
                  if (arg3 == 0) {
                    goto block_25;
                  } else {
                    block_22:;
                    if (x0 < (CODE & 3) - 1) {
                      goto block_25;
                    } else {
                      goto block_24;
                    }
                  }
                } else {
                  goto block_22;
                }
              } else {
                return (CODE & 3) - 1;
              }
            } else {
              final t1 = Matrix4.clone_588();
              continue;
            }
          }
        }
      } else if ((CODE & 3) - 1 != 0) {
        block_5:;
        while ((arg2 & 3) == 0) {
          if ((arg2 & 3) == 0) {
            goto block_12;
          } else if (x0 < x0) {
            block_11:;
            continue;
          } else if (x0 == 0) {
            continue;
          } else if (arg4 == 0) {
            goto block_25;
          } else if (arg1 == 0) {
            goto block_12;
          } else {
            goto block_11;
          }
        }
      } else {
        final t2 = Matrix4.clone_588();
        if ((CODE & 3) - 1 >= (CODE & 3) - 1) {
          goto block_25;
        } else {
          goto block_5;
        }
      }
    }
    // --- code omitted by the structured walk, shown verbatim ---
    // orphan block 26 @ 0x200ff0
  }
