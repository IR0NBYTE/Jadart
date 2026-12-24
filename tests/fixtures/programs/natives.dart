// Dart 2.19 language level on purpose: every release from 2.19 on compiles it.
// @dart = 2.19
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';
import 'dart:math' as math;
import 'dart:typed_data';

class Pt extends Struct { @Int32() external int x; @Int32() external int y; }
typedef StrlenC = IntPtr Function(Pointer<Uint8>);
typedef StrlenD = int Function(Pointer<Uint8>);

abstract class Expr { num eval(); }
class Num extends Expr { final num v; Num(this.v); @override num eval() => v; }
class Add extends Expr { final Expr l, r; Add(this.l, this.r);
  @override num eval() => l.eval() + r.eval(); }
class Mul extends Expr { final Expr l, r; Mul(this.l, this.r);
  @override num eval() => l.eval() * r.eval(); }
class Neg extends Expr { final Expr e; Neg(this.e); @override num eval() => -e.eval(); }
extension Twice on String { String get twice => this + this; }
class Vec { final double x, y; const Vec(this.x, this.y);
  Vec operator +(Vec o) => Vec(x + o.x, y + o.y);
  double get len => math.sqrt(x * x + y * y);
  @override bool operator ==(Object o) => o is Vec && o.x == x && o.y == y;
  @override int get hashCode => Object.hash(x, y);
  @override String toString() => 'Vec($x, $y)'; }
const origin = Vec(0, 0);
const table = {'one': 1, 'two': 2, 'three': [1, 2, 3], 'big': 0x123456789abcdef};
class Node<T extends Comparable<T>> { T v; Node<T>? l, r; Node(this.v);
  void add(T x) { if (x.compareTo(v) < 0) { if (l == null) { l = Node(x); } else {
    l!.add(x); } }
    else { if (r == null) { r = Node(x); } else { r!.add(x); } } }
  Iterable<T> walk() sync* { if (l != null) { yield* l!.walk(); } yield v;
    if (r != null) { yield* r!.walk(); } } }
BigInt fact(int n) => n <= 1 ? BigInt.one : BigInt.from(n) * fact(n - 1);
int Function(int) compose(int Function(int) f, int Function(int) g) => (x) => f(g(x));
void worker(SendPort p) { p.send(List.generate(4, (i) => i * i)); }

Future<void> main(List<String> a) async {
  stdout.writeln(Add(Num(2), Mul(Num(3), Neg(Num(a.length + 1.5)))).eval());
  stdout.writeln((const Vec(1, 2) + origin).len);
  stdout.writeln(table['big']);
  stdout.writeln('ab'.twice);
  stdout.writeln(fact(25 + a.length));
  final t = Node<num>(5)..add(2)..add(9)..add(2.5);
  stdout.writeln(t.walk().toList());
  stdout.writeln(compose((x) => x * 2, (x) => x + a.length + 1)(20));
  final rp = ReceivePort(); await Isolate.spawn(worker, rp.sendPort);
  stdout.writeln(await rp.first);
  final f64 = Float64List(4)..[1] = 1.5; final i32 = Int32List.view(f64.buffer);
  stdout.writeln('${i32[3]} ${f64.fold<double>(0, (x, y) => x + y)}');
  final sb = StringBuffer();
  for (final ch in 'héllo wörld \u{1F600}'.runes) { sb.writeCharCode(ch ^ 1); }
  stdout.writeln(sb.toString().length);
  stdout.writeln(RegExp(r'(\d+)-(\d+)').firstMatch('tel 555-1234')?.group(2));
  stdout.writeln(Platform.environment['HOME']?.length ?? -1);
  stdout.writeln(sizeOf<Pt>());
  try { final lib = DynamicLibrary.open('libc.so.6');
    stdout.writeln(lib.lookupFunction<StrlenC, StrlenD>('strlen') == null);
  } catch (e) { stdout.writeln('no ffi'); }
  stdout.writeln(int.parse('0x7fffffffffffffff') + a.length);
  late final int lazy = fact(5).toInt();
  if (a.isEmpty) { stdout.writeln(lazy); }
}
