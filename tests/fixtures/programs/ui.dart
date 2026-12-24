// Dart 2.19 language level on purpose: every release from 2.19 on compiles it.
// @dart = 2.19
import 'dart:math' as math;
import 'dart:ui';

class Sprite { Offset pos; Size size; Color tint; Sprite(this.pos, this.size,
    this.tint);
  Rect get bounds => pos & size;
  bool hits(Sprite o) => bounds.overlaps(o.bounds);
  Sprite moved(Offset d) => Sprite(pos + d, size, tint); }
class Scene { final List<Sprite> items = []; int frame = 0;
  void tick(double dt) { frame++;
    for (var i = 0; i < items.length; i++) {
      items[i] = items[i].moved(Offset(math.cos(frame * dt),
    math.sin(frame * dt)) * 3.0); } }
  int collisions() { var n = 0;
    for (var i = 0; i < items.length; i++) { for (var j = i + 1; j < items.length;
    j++) {
      if (items[i].hits(items[j])) { n++; } } } return n; }
  Color blend() => items.fold(const Color(0xff000000),
      (c, s) => Color.lerp(c, s.tint, 0.5) ?? c); }
@pragma('vm:entry-point')
void main() {
  final s = Scene();
  for (var i = 0; i < 8; i++) {
    s.items.add(Sprite(Offset(i * 10.0, i * 4.0), const Size(16, 16),
        Color.fromARGB(255, i * 30, 255 - i * 30, 128))); }
  for (var f = 0; f < 5; f++) { s.tick(0.016); }
  print('${s.collisions()} ${s.blend()} ${s.frame}');
  final r = RRect.fromRectAndRadius(s.items.first.bounds, const Radius.circular(4));
  print(r.contains(s.items.first.pos + const Offset(8, 8)));
  PlatformDispatcher.instance.onError = (e, st) { print('err $e'); return true; };
}
