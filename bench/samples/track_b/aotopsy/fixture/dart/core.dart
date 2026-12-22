  dynamic get_length_15f34c() {
    block_1:;
    final accumulator = dispatchCall(selector: 6517, [local_16]);
    local_m16 = accumulator;
    while (true) {
      local_m8 = 0;
      block_3:;
      final flag = dispatchCall(selector: 4095, [accumulator, accumulator, 0]);
      if ((flag >> 4 & 1) != 0) {
        if (local_m8 == flag >> 1) {
          block_7:;
          return flag;
        } else {
          AllocateMintWithoutFpuRegs(accumulator, local_m8, 0).length_15f34c = local_m8;
          goto block_7;
        }
      } else {
        continue;
      }
    }
    // --- code omitted by the structured walk, shown verbatim ---
    // orphan block 8 @ 0x295e68
    final t4 = StackOverflowStubWithoutFpuRegs(accumulator, accumulator, 0);
    goto block_1;
    // orphan block 9 @ 0x295e70
    final t5 = StackOverflowStubWithoutFpuRegs(accumulator, accumulator, 0);
    goto block_3;
  }
  dynamic get_single_2f428() {
    if (arg0 != 1) {
      if (arg0 != 0) {
        block_6:;
        final t1 = IterableElementError.tooMany(arg0, arg0);
        final t2 = Throw(arg0, arg0);
        final t3 = StackOverflowStubWithoutFpuRegs(arg0, arg0);
        continue;
      } else {
        final t4 = IterableElementError.noElement(arg0, arg0);
        final t5 = Throw(arg0, arg0);
        goto block_6;
      }
    } else if (0 >= arg0) {
      final t6 = RangeErrorStubWithoutFpuRegs(0, arg0);
    } else {
      return arg0.single_2f428.single_2f428;
    }
  }
