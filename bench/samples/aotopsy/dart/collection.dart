  dynamic mapToString_dcdf0() {
    // 1 try region(s) recovered from PcDescriptors + ExceptionHandlers:
    //   try #0: PCs in [0x2138fc, 0x213a4c) -> catch (e, st) at 0x2139dc catch_all compiler_generated
    // NOTE ranges are block-aligned LOWER BOUNDS. PcDescriptors only mark call
    // sites, so a raw range can be one instruction; it is widened to whole basic
    // blocks (sound: a block has one entry). A try may therefore cover less than
    // the source's, and nested trys can merge, so region count != try-block count.
    // Handler code is emitted inside the catch; it is suppressed at its
    // natural CFG position to avoid duplication.
    local_m56 = arg0;
    final t1 = isToStringVisiting();
    if ((t1 >> 4 & 1) != 0) {
      final StringBuffer t2 = StringBuffer();
      local_m64 = t2;
      final t3 = new StringBuffer(t2);
      final accumulator = AllocateContext(2);
      local_m72 = accumulator;
      accumulator.f15 = local_m64;
      if (THR.shared_field_table_values != THR.f144) {
        try {
          block_5:;
          local_m64 = THR.shared_field_table_values;
          final t5 = FinalThreadLocal.get:value(THR.shared_field_table_values);
          stack_sp = local_m56;
          stack_p8 = t5;
          final t6 = dispatchCall(selector: 3008, [classId(t5)]);
          final t7 = StringBuffer.write(local_m72.f15, "{");
          local_m72.f19 = true;
          final t9 = dispatchCall(selector: 31, [local_m56, AllocateClosure(MapBase.mapToString.unresolved_anonymous_closure, local_m72), local_m56]);
          final t10 = StringBuffer.write(local_m72.f15, "}", local_m56);
          final t12 = dispatchCall([FinalThreadLocal.get:value(local_m64, "}", local_m56), "}", local_m56]);
          stack_sp = local_m72.f15;
          final result = StringBuffer.toString(local_m72.f15, "}", local_m56);
          return result;
        } catch (e, st) {
          // [still in try #0 -> catch (e, st) at 0x2139dc]
          local_m56 = result;
          local_m64 = local_m72.f15;
          if (THR.shared_field_table_values != THR.f144) {
            // [still in try #0 -> catch (e, st) at 0x2139dc]
            block_8:;
            final t15 = dispatchCall([FinalThreadLocal.get:value(THR.shared_field_table_values, "}", local_m56), "}", local_m56]);
            final t16 = ReThrow(local_m64, "}", local_m56);
            // [still in try #0 -> catch (e, st) at 0x2139dc]
            final t17 = StackOverflowStubWithoutFpuRegs(local_m64, "}", local_m56);
            continue;
          } else {
            // [still in try #0 -> catch (e, st) at 0x2139dc]
            final t18 = InitSharedLateStaticField(local_m72.f15, _toStringVisiting, local_m56);
            goto block_8;
          }
        }
      } else {
        final t19 = InitSharedLateStaticField(accumulator, _toStringVisiting);
        goto block_5;
      }
    } else {
      return "{...}";
    }
  }
