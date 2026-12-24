# Test fixtures

Four builds of one small Flutter app, FluBench, whose source is in `app/`. The suite, the
CI gates and the README quick start all read them, so a fresh clone needs no Flutter
install.

| folder | target | Dart | build |
|---|---|---|---|
| `clean/lib/arm64-v8a/libapp.so` | Android arm64 | 3.12.2 | release |
| `obf/lib/arm64-v8a/libapp.so` | Android arm64 | 3.12.2 | release, `--obfuscate` |
| `clean-x64/lib/x86_64/libapp.so` | Android x86_64 | 3.12.0 | release |
| `obf-x64/lib/x86_64/libapp.so` | Android x86_64 | 3.12.0 | release, `--obfuscate` |

The paths below each folder are the ones inside an APK.

## The app

`app/lib/constructs.dart` holds one function or class per thing the decompiler has to
read, and `app/lib/main.dart` calls each of them so none is tree-shaken away.

| symbol | what it exercises |
|---|---|
| `benchCheckSecret` | a string literal and an equality test |
| `benchComputeChecksum` | tagged small-integer arithmetic, a loop, a branch |
| `benchMakeAdder` | a closure that captures a variable |
| `benchFirstOrDefault` | generics |
| `benchFetchToken` | `async` |
| `BenchAccount`, `benchWithdraw` | a class with fields and a method |
| `benchDecodeFlag` | a secret that is computed (base64 and xor), not a literal |
| `benchMakePair` | a record |

Two rules keep the app useful as ground truth:

- Every construct carries `@pragma('vm:never-inline')` and takes its input from a value
  the compiler cannot fold. Without that the optimizer removes the literals and inlines
  the functions, and the binary has nothing left to recover.
- `groundtruth.py` skips `import` lines and `@pragma(...)` arguments when it collects
  string literals. They are not data of the app.

`ground_truth.json` is the output of `groundtruth.py app/lib/constructs.dart`: the
classes, functions and strings the source declares.

## Rebuilding

```bash
bash tests/fixtures/build.sh
```

This needs `flutter` on PATH and a JDK that Gradle accepts. It builds the arm64 pair with
whatever Flutter is installed, writes the Dart version to `dart_version.txt`, and leaves
the obfuscation map in `symbols/`, which is not committed. The x86_64 pair comes from
`tools/build_corpus.py --build 3.44.0 --target x64 --out PATH`, with and without
`--obfuscate`.

`app/android/app/build.gradle.kts` pins `ndkVersion`, to avoid Gradle's automatic NDK
download, which arrived corrupt.

Tests pin byte-exact output on these four files. Replacing one changes addresses and
counts across the suite, so rebuild only when a test needs something the app lacks.

## The multi-version corpus

`tools/build_corpus.py` builds the same app once per Dart release into `tests/corpus/`,
which is not committed (about 400 MB). Tests that need it skip when it is absent.

## The programs

`programs/` holds three small Dart programs, `classic.dart`, `natives.dart` and
`ui.dart`, written at language level 2.19 so that every Dart release from 2.19 on
compiles them. An older Dart is given a copy that states level 2.12 and is the same text
otherwise. `tools/engine_corpus.py` builds them with the compilers of one Flutter
release and runs the gates on the result. No build of them is committed.

## The deferred app

`deferred/` is a program with two deferred imports, built for Android arm64 with the
compilers of Flutter 3.50.4 (Dart 3.14.4). `lib/arm64-v8a/libapp.so` is its root loading
unit and `libapp.so-2.part.so` beside it the unit of `vault.dart`, under the names an
APK gives them. The source is in `deferred/app/lib/`. It is a plain Dart program
compiled against Flutter's platform file, not a Flutter app.

The front end is the Dart SDK's. The platform file and `gen_snapshot` are the engine
artifacts `tools/engine_corpus.py` fetches (`flutter_patched_sdk_product.zip` and
`android-arm64-release/linux-x64.zip`). From `tests/fixtures/deferred/app`:

```bash
dart-sdk/bin/dartaotruntime dart-sdk/bin/snapshots/gen_kernel_aot.dart.snapshot \
    --target=flutter --platform flutter_patched_sdk_product/platform_strong.dill \
    --aot --tfa -Ddart.vm.product=true --packages package_config.json \
    -o app.dill package:deferred/main.dart
gen_snapshot --deterministic --snapshot_kind=app-aot-elf --elf=libapp.so --strip \
    --loading_unit_manifest=manifest.json app.dill
```

The third file it writes, `libapp.so-3.part.so`, is not committed.
