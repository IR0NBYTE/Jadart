# Finding and reporting security-relevant logic

For software you own or are authorised to review. The aim is to locate the logic that
matters (network endpoints, transport security, crypto, storage, auth and licence
checks, platform channels, embedded secrets) and write it up with the command and the
line of output behind each claim. The same discipline as everywhere: recover what the
binary states, mark what it does not, and never present a guess as a finding.

```
F=tests/fixtures/clean/lib/arm64-v8a/libapp.so
```

## `behavior`: the map of what the app reaches for

`behavior` sorts library code into categories and lists who calls into each from outside
Dart and Flutter, split into the app's own package and other packages:

```
$ jadart behavior $F
network   sockets, HTTP and WebSocket clients and servers
  dart:io  8 functions  _InternetAddress 8
  no call or reference from outside Dart, Flutter and its own libraries

TLS and certificates   security contexts, secure sockets, certificate callbacks and pinning
  dart:io  5 functions  X509Certificate 1, _SecureFilterImpl 4
  no call or reference from outside Dart, Flutter and its own libraries

crypto   hashes, ciphers, signatures and the secure random source
  no function the snapshot places in its libraries

base64   base64 codecs, which also turn stored bytes into keys at runtime
  dart:convert  16 functions  Base64Codec 4, Base64Decoder 1, ...
  Base64Codec.decode  0x1eeb00
    app
      0x1ee9f0  benchDecodeFlag  package:flubench_corpus/constructs.dart  call at 0x1eea10
...
// 1260 of 8194 functions have neither a name nor a library, so no category ... can claim them
```

Read it this way:

- On a real app the answer can be 470,000 characters. Give it `--budget 8000`: the last
  line names the categories further on and has the command that goes on.
- The category has library code present (`dart:io  8 functions`) but, for most categories
  here, **no caller from the app**. That line matters: the framework carries HTTP and TLS
  code whether or not the app uses it, so "present" is not "used". The `app` /
  other-package caller lines are the signal that the app's own code reaches the category.
- `base64` has a real app caller: `benchDecodeFlag` calls `Base64Codec.decode`. That is a
  concrete lead: lift it (the reading is worked in [reading-output.md](reading-output.md);
  it base64-decodes then XORs with `0x42`).
- `behavior` **never says a category is absent.** It reports what it placed and counts
  what it could not: the closing line here is 1260 functions with no name or library. On
  an obfuscated build that number is most of the binary, so `behavior` is weak there. Lead
  with `strings` and `functions --uses` instead ([obfuscated.md](obfuscated.md)).

`--full` lists every library function per category with its address, not just a count.
`behavior.json` in the repo is the category data (exact library URIs and class names).

## Network endpoints

The network section ends with the hosts the snapshot literally states, each with the
strings that state it and the functions that load them. Only the **form** of a string
makes it a host: a full `scheme://host/...` URL, or a bare dotted name ending in a known
TLD. A host the app assembles at runtime from parts is not listed, and a well-formed
string is listed whatever the app does with it. The exact rules (which TLDs, why
`com.example.app` and `10.0.2.2` and translation keys do not count) are in `docs/usage.md`
under `behavior`; read them before you call a listed string "an endpoint the app
contacts". The test app has no hosts; on a networked app the list is the fastest route to
its backends. Confirm a listed host is actually contacted by walking `xrefs` from the
string to a `network` caller.

## Transport security and pinning

The `TLS and certificates` category surfaces `SecurityContext`, secure sockets and
certificate-callback code (`X509Certificate`, `_SecureFilterImpl` above). Presence of a
certificate callback is where pinning lives, and where pinning is sometimes defeated by a
callback that returns true unconditionally. `behavior` points you at the functions; you
must `lift` the callback and read whether it actually compares a certificate or
fingerprint against an embedded value, or just accepts. Report the structure you read
("the bad-certificate callback returns true on every path") and quote the lifted lines; do
not infer intent you did not read.

## Crypto, keys and modes

Two complementary moves:

- `behavior` crypto category names the hash/cipher/signature classes the app reaches.
- `constants` finds the fixed tables even when no name survives: a 64-word SHA-256 round
  table, a 256-byte S-box, an embedded digest, a hard-coded key or IV. Read the table
  lengths first ([investigation.md](investigation.md)), pull the slot, then `xrefs pool`
  to the code and `lift` it. A key or IV stored as a literal is a `strings` hit; a key
  derived at runtime leaves its arithmetic in a liftable body, and the multiplier/mask/XOR
  come out exactly.

Honest limits are the valuable part of a crypto finding. "Input is SHA-256'd and compared
to an embedded digest at pool 0xb9d8; the digest is recoverable, the accepted input is
not, since a hash is not invertible" is a complete answer. The mode (ECB vs CBC and the IV
source) is often readable from how the cipher is set up; say so only if you read it.

## Storage, auth and licence checks

Find the check by its visible strings (an error message, a key name, a channel), walk
`xrefs` to the deciding function, and `lift` it. Report what the comparison is and what it
rests on: a literal, an embedded digest, a value from secure storage, a platform-channel
reply, a server response. The limit to state plainly: you can recover the comparison and
usually one side of it; you cannot always recover the accepted value (a hash), and you
must not invent the "password". Keep the scope rule in view: describe how a check works
and its weaknesses for a review; do not write a step-by-step defeat of a specific third
party's licensing.

## Platform channels and the native side

The `platform channels` category and the channel-name strings (`MethodChannel`,
`BasicMessageChannel`) show where Dart talks to Java/Kotlin/Swift/Objective-C. `strings
-g` on a channel name finds both ends' names; the **native** handler is in `classes.dex` /
the app's `.so` / the Mach-O, not in `libapp.so`, so note what crosses the boundary and
hand the native side to a native-code tool.

## The native boundary and embedded secrets

```
$ jadart ffi $F
jadart: no shared-object name in the ObjectPool, so nothing here says this snapshot
reaches native code. That is evidence, not proof: a name built at runtime, or passed in
from the Java side, leaves no literal to find
```

`ffi` lists shared-object names in the pool (`.so`, `.dylib`, a `.framework` path), the
functions that read each, and the lines carrying string literals (where looked-up symbol
names appear). A refusal like this is itself a finding: no native library is named
statically. Two string shapes are their own evidence of tampering: a name or literal
carrying a `\u202e`/`\u200b`/control escape (crafted to reorder or hide text), and any
secret that turns up as a plain `strings` hit.

## Writing it up

Lead with what the app does, then the limits, then what would close each gap. For every
claim, cite the command and the line: `jadart lift <path> <fn>` and the lifted statement,
`jadart behavior` and the caller line, `jadart constants @0x...` and the table. State once
what static AOT analysis does and does not show: it shows the code, the strings, the
constants and the call graph; it does not show runtime values, a host assembled from
parts, or anything behind a platform-channel reply or a network response. A review that
names its own blind spots is one a reader can act on.
