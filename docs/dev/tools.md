# Developer tools

Scripts in `tools/`. The package does not import them and a user does not need them.
Each prints its options with `--help`.

## Checks

| script | does | needs |
|---|---|---|
| `measure.py` | prints the measured tables of the docs; `--check` checks them | |
| `fencecheck.py` | checks that Markdown code fences pair up | |
| `cfgcheck.py` | compares the structured output with the control flow graph | capstone |
| `regcheck.py` | finds registers printed bare that no printed row wrote | capstone |
| `bench.py` | times whole-image workloads against the committed baseline | capstone |
| `quality.py` | counts registers, raw offsets and gotos in tier 3 output | capstone |
| `irfuzz.py` | runs generated code on an emulated CPU against printed text | unicorn |
| `irfuzz_x64.py` | the same for x86_64, run as `irfuzz.py --x64` | unicorn |
| `irfuzz_slots.py` | the same for values kept in the frame, run as `irfuzz.py --slots` | unicorn |
| `pbfuzz.py` | runs printed bodies of generated code on an emulated CPU | unicorn |
| `fncheck.py` | runs whole functions of a real binary against their text | unicorn |
| `parsefuzz.py` | damages a library or its archive and runs commands on it | fork |
| `semdiff.py` | holds the lift of the test app to its Dart source, per release | corpus |
| `ctfbench.py` | scores against binaries built by other people | those binaries |
| `tagwatch.py` | fails when a released Dart tag has an unregistered hash | network |

`./check.sh` runs what CI runs. `./check.sh --full` adds the timings.

## Generators

| script | does |
|---|---|
| `sdk_source.py` | fetches SDK source for a tag; computes or identifies a version hash |
| `gen_epoch.py` | prints a `versions.py` entry for a release |
| `gen_cids.py` | expands `CLASS_ID_LIST` to one release's class id table |
| `gen_objstore.py` | one release's object store roots |
| `gen_thread_slots.py` | one release's Thread offsets |
| `gen_engines.py` | the engine commit of each stable Flutter release |
| `gen_field_bits.py` | the bit of a shared static field in each release |
| `gen_descriptor_bits.py` | how each release packs a PcDescriptors entry |
| `build_corpus.py` | builds the test app with several pinned SDKs |
| `engine_corpus.py` | builds small programs with a Flutter release's own compilers |
| `appsweep.py` | fetches `libapp.so` of one ABI from published apps and runs the gates |

`build_corpus.py`, `engine_corpus.py` and `appsweep.py` download toolchains and apps, and
`gen_engines.py` reads Flutter's release list. Nothing else in the repository uses the
network.

## The benchmark

`bench/` has its own scripts and rules: [../../bench/README.md](../../bench/README.md).
