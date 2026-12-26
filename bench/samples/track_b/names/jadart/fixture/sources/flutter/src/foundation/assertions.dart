  init:onError() {  // 0x168b74, 72 bytes
    if (FlutterError.presentError == THR.field_0x90) {
      InitLateStaticField(FlutterError.presentError);
    }
    return const Closure{function: &dumpErrorToConsole};
  }
