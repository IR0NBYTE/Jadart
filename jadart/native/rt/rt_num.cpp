// Numbers past the inline small int, and hashing, equality and order for every value.
#include "rt_int.h"
#include <math.h>

namespace rt {

// ------------------------------------------------------------------ big ints
//
// Sign and magnitude, 32-bit limbs, least first. A value that fits the inline form is
// always in it, so an inline int and a Big are never equal.

struct Mag { const uint32_t* d; uint32_t n; bool neg; uint32_t own[2]; };

static void mag_of(Val v, Mag* m) {
    if (!is_int(v)) {
        uint8_t k = O(v)->kind;
        if (k == K_BOOL) v = mk_int(O(v)->aux);
        else if (k == K_INTSUB) { mag_of(((IntSub*)v)->v, m); return; }
        else if (k == K_BIG) {
            m->d = ((Big*)v)->d; m->n = O(v)->aux; m->neg = O(v)->flags & F_NEG;
            return;
        } else refuse("an int was expected");
    }
    int64_t x = as_i(v);
    m->neg = x < 0;
    uint64_t u = x < 0 ? (uint64_t)0 - (uint64_t)x : (uint64_t)x;
    m->own[0] = (uint32_t)u; m->own[1] = (uint32_t)(u >> 32);
    m->d = m->own;
    m->n = m->own[1] ? 2 : m->own[0] ? 1 : 0;
}

Val big_new(bool neg, const uint32_t* d, uint32_t n) {
    while (n && d[n - 1] == 0) n--;
    if (n <= 2) {
        uint64_t u = n == 0 ? 0 : n == 1 ? d[0] : ((uint64_t)d[1] << 32 | d[0]);
        if (!neg && u <= (uint64_t)INT_MAX_) return mk_int((int64_t)u);
        if (neg && u <= (uint64_t)1 << 62) return mk_int(-(int64_t)u);
    }
    Big* b = (Big*)alloc(8 + round8((size_t)n * 4));
    hdr(&b->h, K_BIG, K_BIG, n);
    if (neg) b->h.flags |= F_NEG;
    cpy(b->d, d, (size_t)n * 4);
    return (Val)b;
}

static int mag_cmp(const uint32_t* a, uint32_t na, const uint32_t* b, uint32_t nb) {
    while (na && a[na - 1] == 0) na--;
    while (nb && b[nb - 1] == 0) nb--;
    if (na != nb) return na < nb ? -1 : 1;
    for (uint32_t i = na; i-- > 0;)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}

static uint32_t* tmp_limbs(uint32_t n) {
    return (uint32_t*)alloc_raw((size_t)(n ? n : 1) * 4);
}

static Val mag_add(const Mag& a, const Mag& b, bool neg) {
    uint32_t n = (a.n > b.n ? a.n : b.n) + 1;
    uint32_t* r = tmp_limbs(n);
    uint64_t c = 0;
    for (uint32_t i = 0; i < n; i++) {
        c += (uint64_t)(i < a.n ? a.d[i] : 0) + (i < b.n ? b.d[i] : 0);
        r[i] = (uint32_t)c;
        c >>= 32;
    }
    return big_new(neg, r, n);
}

// |a| - |b|, with the sign `neg` where |a| >= |b| and the other where not.
static Val mag_sub(const Mag& a, const Mag& b, bool neg) {
    const Mag* x = &a; const Mag* y = &b;
    if (mag_cmp(a.d, a.n, b.d, b.n) < 0) { x = &b; y = &a; neg = !neg; }
    uint32_t* r = tmp_limbs(x->n);
    int64_t c = 0;
    for (uint32_t i = 0; i < x->n; i++) {
        c += (int64_t)x->d[i] - (i < y->n ? y->d[i] : 0);
        r[i] = (uint32_t)c;
        c >>= 32;
    }
    return big_new(neg, r, x->n);
}

static Val big_addsub(Val a, Val b, bool sub) {
    Mag x, y;
    mag_of(a, &x); mag_of(b, &y);
    bool yn = sub ? !y.neg : y.neg;
    if (x.neg == yn) return mag_add(x, y, x.neg);
    return mag_sub(x, y, x.neg);
}

static Val big_mul(Val a, Val b) {
    Mag x, y;
    mag_of(a, &x); mag_of(b, &y);
    uint32_t n = x.n + y.n;
    uint32_t* r = tmp_limbs(n);
    memset(r, 0, (size_t)(n ? n : 1) * 4);
    for (uint32_t i = 0; i < x.n; i++) {
        uint64_t c = 0;
        for (uint32_t j = 0; j < y.n; j++) {
            c += (uint64_t)x.d[i] * y.d[j] + r[i + j];
            r[i + j] = (uint32_t)c;
            c >>= 32;
        }
        r[i + y.n] = (uint32_t)c;
    }
    return big_new(x.neg != y.neg, r, n);
}

// Knuth's algorithm D on magnitudes: q = a / b, r = a % b, both truncated.
static void mag_divmod(const Mag& a, const Mag& b, uint32_t** qo, uint32_t* qn,
                       uint32_t** ro, uint32_t* rn) {
    if (b.n == 0) raise_msg(E_ZeroDivisionError, "integer division or modulo by zero");
    if (mag_cmp(a.d, a.n, b.d, b.n) < 0) {
        *qo = tmp_limbs(1); (*qo)[0] = 0; *qn = 0;
        *ro = tmp_limbs(a.n); cpy(*ro, a.d, (size_t)a.n * 4); *rn = a.n;
        return;
    }
    if (b.n == 1) {
        uint32_t* q = tmp_limbs(a.n);
        uint64_t rem = 0;
        for (uint32_t i = a.n; i-- > 0;) {
            uint64_t cur = rem << 32 | a.d[i];
            q[i] = (uint32_t)(cur / b.d[0]);
            rem = cur % b.d[0];
        }
        *qo = q; *qn = a.n;
        *ro = tmp_limbs(1); (*ro)[0] = (uint32_t)rem; *rn = 1;
        return;
    }
    uint32_t n = b.n, m = a.n - b.n;
    int s = __builtin_clz(b.d[n - 1]);
    uint32_t* v = tmp_limbs(n);
    uint32_t* u = tmp_limbs(a.n + 1);
    for (uint32_t i = n - 1; i > 0; i--)
        v[i] = s ? (b.d[i] << s) | (b.d[i - 1] >> (32 - s)) : b.d[i];
    v[0] = b.d[0] << s;
    u[a.n] = s ? a.d[a.n - 1] >> (32 - s) : 0;
    for (uint32_t i = a.n - 1; i > 0; i--)
        u[i] = s ? (a.d[i] << s) | (a.d[i - 1] >> (32 - s)) : a.d[i];
    u[0] = a.d[0] << s;
    uint32_t* q = tmp_limbs(m + 1);
    for (uint32_t j = m + 1; j-- > 0;) {
        uint64_t num = (uint64_t)u[j + n] << 32 | u[j + n - 1];
        uint64_t qhat = num / v[n - 1], rhat = num % v[n - 1];
        while (qhat >> 32 || qhat * v[n - 2] > (rhat << 32 | u[j + n - 2])) {
            qhat--; rhat += v[n - 1];
            if (rhat >> 32) break;
        }
        int64_t borrow = 0; uint64_t carry = 0;
        for (uint32_t i = 0; i < n; i++) {
            uint64_t p = qhat * v[i] + carry;
            carry = p >> 32;
            int64_t t = (int64_t)u[i + j] - (int64_t)(uint32_t)p + borrow;
            u[i + j] = (uint32_t)t;
            borrow = t >> 32;
        }
        int64_t t = (int64_t)u[j + n] - (int64_t)carry + borrow;
        u[j + n] = (uint32_t)t;
        if (t < 0) {
            qhat--;
            uint64_t c = 0;
            for (uint32_t i = 0; i < n; i++) {
                c += (uint64_t)u[i + j] + v[i];
                u[i + j] = (uint32_t)c;
                c >>= 32;
            }
            u[j + n] += (uint32_t)c;
        }
        q[j] = (uint32_t)qhat;
    }
    uint32_t* r = tmp_limbs(n);
    for (uint32_t i = 0; i < n; i++)
        r[i] = s ? (u[i] >> s) | (i + 1 <= a.n ? u[i + 1] << (32 - s) : 0) : u[i];
    *qo = q; *qn = m + 1; *ro = r; *rn = n;
}

// Python's floor division and modulo: the remainder takes the divisor's sign.
static void big_divmod(Val a, Val b, Val* qv, Val* rv) {
    Mag x, y;
    mag_of(a, &x); mag_of(b, &y);
    uint32_t *q, *r, qn, rn;
    mag_divmod(x, y, &q, &qn, &r, &rn);
    Val qq = big_new(x.neg != y.neg, q, qn);
    Val rr = big_new(x.neg, r, rn);
    if (rr != mk_int(0) && x.neg != y.neg) {
        qq = sub(qq, mk_int(1));
        rr = add(rr, b);
    }
    if (qv) *qv = qq;
    if (rv) *rv = rr;
}

// Two's complement of a magnitude in `n` limbs, and back.
static void to_twos(const Mag& m, uint32_t* out, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) out[i] = i < m.n ? m.d[i] : 0;
    if (m.neg) {
        uint64_t c = 1;
        for (uint32_t i = 0; i < n; i++) {
            c += (uint32_t)~out[i];
            out[i] = (uint32_t)c;
            c >>= 32;
        }
    }
}

static Val from_twos(uint32_t* d, uint32_t n) {
    bool neg = d[n - 1] >> 31;
    if (neg) {
        uint64_t c = 1;
        for (uint32_t i = 0; i < n; i++) {
            c += (uint32_t)~d[i];
            d[i] = (uint32_t)c;
            c >>= 32;
        }
    }
    return big_new(neg, d, n);
}

static Val big_bitop(Val a, Val b, int op) {
    Mag x, y;
    mag_of(a, &x); mag_of(b, &y);
    uint32_t n = (x.n > y.n ? x.n : y.n) + 1;
    uint32_t* p = tmp_limbs(n);
    uint32_t* q = tmp_limbs(n);
    to_twos(x, p, n); to_twos(y, q, n);
    for (uint32_t i = 0; i < n; i++)
        p[i] = op == '&' ? p[i] & q[i] : op == '|' ? p[i] | q[i] : p[i] ^ q[i];
    return from_twos(p, n);
}

static Val big_shl(Val a, uint64_t s) {
    Mag x;
    mag_of(a, &x);
    if (x.n == 0) return mk_int(0);
    if (s > (uint64_t)1 << 24) refuse("a shift too large");
    uint32_t ws = (uint32_t)(s / 32), bs = (uint32_t)(s % 32);
    uint32_t n = x.n + ws + 1;
    uint32_t* r = tmp_limbs(n);
    memset(r, 0, (size_t)n * 4);
    for (uint32_t i = 0; i < x.n; i++) {
        r[i + ws] |= x.d[i] << bs;
        if (bs) r[i + ws + 1] |= x.d[i] >> (32 - bs);
    }
    return big_new(x.neg, r, n);
}

static Val big_shr(Val a, uint64_t s) {
    Mag x;
    mag_of(a, &x);
    if (x.neg) {
        // floor: -((|a| - 1) >> s) - 1
        Val m = sub(neg(a), mk_int(1));
        return sub(neg(big_shr(m, s)), mk_int(1));
    }
    uint64_t ws = s / 32; uint32_t bs = (uint32_t)(s % 32);
    if (ws >= x.n) return mk_int(0);
    uint32_t n = x.n - (uint32_t)ws;
    uint32_t* r = tmp_limbs(n);
    for (uint32_t i = 0; i < n; i++) {
        r[i] = x.d[i + ws] >> bs;
        if (bs && i + ws + 1 < x.n) r[i] |= x.d[i + ws + 1] << (32 - bs);
    }
    return big_new(false, r, n);
}

Val big_from_str(const char* digits, int base) {
    bool neg_ = false;
    if (*digits == '-') { neg_ = true; digits++; }
    Val v = mk_int(0);
    Val b = mk_int(base);
    for (; *digits; digits++) {
        int c = *digits;
        int dv = c >= '0' && c <= '9' ? c - '0' : (c | 32) - 'a' + 10;
        v = add(mul(v, b), mk_int(dv));
    }
    return neg_ ? neg(v) : v;
}

// ------------------------------------------------------------------ kinds of number

Val unwrap(Val v) {
    if (is_int(v)) return v;
    if (O(v)->kind == K_INTSUB) return ((IntSub*)v)->v;
    if (O(v)->kind == K_STRSUB) return ((StrSub*)v)->v;
    if (O(v)->kind == K_BOOL) return mk_int(O(v)->aux);
    return v;
}

bool is_intlike(Val v) {
    if (is_int(v)) return true;
    uint8_t k = O(v)->kind;
    return k == K_BIG || k == K_BOOL || k == K_INTSUB;
}

bool is_true_int(Val v) {
    return is_int(v) || O(v)->kind == K_BIG || O(v)->kind == K_INTSUB;
}

static bool is_float(Val v) { return !is_int(v) && O(v)->kind == K_FLOAT; }

int64_t to_i64(Val v, const char* what) {
    if (is_int(v)) return as_i(v);
    uint8_t k = O(v)->kind;
    if (k == K_BOOL) return O(v)->aux;
    if (k == K_INTSUB) return to_i64(((IntSub*)v)->v, what);
    if (k == K_BIG) refuse("an int past 63 bits where the engine wants a small one");
    raise_msg(E_TypeError, what);
}

double to_double(Val v) {
    if (is_int(v)) {
        int64_t x = as_i(v);
        if (x > ((int64_t)1 << 53) || x < -((int64_t)1 << 53))
            refuse("an int past 2**53 as a float");
        return (double)x;
    }
    uint8_t k = O(v)->kind;
    if (k == K_FLOAT) return ((Float*)v)->v;
    if (k == K_BOOL) return O(v)->aux;
    if (k == K_INTSUB) return to_double(((IntSub*)v)->v);
    if (k == K_BIG) refuse("a big int as a float");
    raise_msg(E_TypeError, "a number was expected");
}

static Val seq_concat(Val a, Val b);
static Val seq_repeat(Val a, Val n);
Val binop_user(Val a, Val b, uint32_t attr, const char* sym);

Val add_slow(Val a, Val b) {
    if (!is_int(a) && !is_int(b)) {
        uint8_t ka = O(a)->kind, kb = O(b)->kind;
        if (ka == K_STR && kb == K_STR) return str_concat(a, b);
        if (ka == K_STR || ka == K_LIST || ka == K_TUPLE || ka == K_BYTES
            || ka == K_STRSUB)
            return seq_concat(a, b);
    }
    if (is_intlike(a) && is_intlike(b)) return big_addsub(a, b, false);
    if (is_float(a) || is_float(b)) return float_new(to_double(a) + to_double(b));
    if (!is_int(a)) return seq_concat(a, b);
    raise_msg(E_TypeError, "unsupported operand types for +");
}

Val sub_slow(Val a, Val b) {
    if (is_intlike(a) && is_intlike(b)) return big_addsub(a, b, true);
    if (is_float(a) || is_float(b)) return float_new(to_double(a) - to_double(b));
    if (is_kind(a, K_SET) || is_kind(a, K_VIEW) || is_kind(b, K_VIEW))
        return set_op(a, b, '-');
    return binop_user(a, b, A___sub__, "-");
}

Val mul_slow(Val a, Val b) {
    if (is_intlike(a) && is_intlike(b)) return big_mul(a, b);
    if (is_float(a) || is_float(b)) return float_new(to_double(a) * to_double(b));
    if (is_intlike(b)) return seq_repeat(a, b);
    if (is_intlike(a)) return seq_repeat(b, a);
    raise_msg(E_TypeError, "unsupported operand types for *");
}

// floor(x / y) and what is left, as CPython has them (float_divmod): the remainder
// first, by fmod, and the quotient from it, so the two agree in every case.
static void float_divmod(double vx, double wx, double* fd, double* md) {
    double mod = fmod(vx, wx);
    double div = (vx - mod) / wx;
    if (mod) {
        if ((wx < 0) != (mod < 0)) { mod += wx; div -= 1.0; }
    } else mod = copysign(0.0, wx);
    if (div) {
        *fd = floor(div);
        if (div - *fd > 0.5) *fd += 1.0;
    } else *fd = copysign(0.0, vx / wx);
    *md = mod;
}

// x ** y of two floats as CPython's float_pow, where both are finite; with an
// infinity or a NaN it is left to Python.
static Val float_pow(double iv, double iw) {
    if (iw == 0) return float_new(1.0);
    if (!isfinite(iv) || !isfinite(iw)) refuse("a power of or to an infinity or a NaN");
    bool odd = fmod(fabs(iw), 2.0) == 1.0;
    if (iv == 0.0) {
        if (iw < 0.0)
            raise_msg(E_ZeroDivisionError, "0.0 cannot be raised to a negative power");
        return float_new(odd ? iv : 0.0);
    }
    bool negate = false;
    if (iv < 0.0) {
        if (iw != floor(iw)) refuse("a negative number to a power that is not whole");
        iv = -iv;
        negate = odd;
    }
    if (iv == 1.0) return float_new(negate ? -1.0 : 1.0);
    double r = pow(iv, iw);
    if (isinf(r)) raise_msg(E_OverflowError, "(34, 'Numerical result out of range')");
    return float_new(negate ? -r : r);
}

Val floordiv(Val a, Val b) {
    if (a & b & 1) {
        int64_t x = as_i(a), y = as_i(b);
        if (y == 0) raise_msg(E_ZeroDivisionError, "integer division or modulo by zero");
        int64_t q = x / y;
        if ((x % y != 0) && ((x < 0) != (y < 0))) q--;
        return fits(q) ? mk_int(q) : big_addsub(mk_int(q - 1), mk_int(1), false);
    }
    if (is_intlike(a) && is_intlike(b)) { Val q; big_divmod(a, b, &q, 0); return q; }
    if (is_float(a) || is_float(b)) {
        double x = to_double(a), y = to_double(b);
        if (y == 0) raise_msg(E_ZeroDivisionError, "float floor division by zero");
        double fd, md;
        float_divmod(x, y, &fd, &md);
        return float_new(fd);
    }
    raise_msg(E_TypeError, "unsupported operand types for //");
}

Val mod(Val a, Val b) {
    if (a & b & 1) {
        int64_t x = as_i(a), y = as_i(b);
        if (y == 0) raise_msg(E_ZeroDivisionError, "integer division or modulo by zero");
        int64_t r = x % y;
        if (r != 0 && ((r < 0) != (y < 0))) r += y;
        return mk_int(r);
    }
    if (!is_int(a) && (O(a)->kind == K_STR || O(a)->kind == K_STRSUB))
        return str_mod(a, b);
    if (is_intlike(a) && is_intlike(b)) { Val r; big_divmod(a, b, 0, &r); return r; }
    if (is_float(a) || is_float(b)) {
        double x = to_double(a), y = to_double(b);
        if (y == 0) raise_msg(E_ZeroDivisionError, "float modulo");
        double r = fmod(x, y);
        if (r) { if ((y < 0) != (r < 0)) r += y; }
        else r = copysign(0.0, y);              // the sign of the divisor, as float_rem
        return float_new(r);
    }
    raise_msg(E_TypeError, "unsupported operand types for %");
}

Val divmod_(Val a, Val b) {
    if (is_intlike(a) && is_intlike(b)) {
        if (a & b & 1) return tuple2(floordiv(a, b), mod(a, b));
        Val q, r;
        big_divmod(a, b, &q, &r);
        return tuple2(q, r);
    }
    if (is_float(a) || is_float(b)) {
        double x = to_double(a), y = to_double(b);
        if (y == 0) raise_msg(E_ZeroDivisionError, "float divmod()");
        double fd, md;
        float_divmod(x, y, &fd, &md);
        return tuple2(float_new(fd), float_new(md));
    }
    return tuple2(floordiv(a, b), mod(a, b));
}

Val truediv(Val a, Val b) {
    double y = to_double(b);
    if (y == 0) raise_msg(E_ZeroDivisionError, "division by zero");
    return float_new(to_double(a) / y);
}

Val pow_(Val a, Val b) {
    if (is_intlike(a) && is_intlike(b)) {
        int64_t e = to_i64(b, "pow");
        if (e < 0) return float_pow(to_double(a), (double)e);  // two floats to Python too
        if (e > 100000) refuse("a power too large");
        Val r = mk_int(1), base = unwrap(a);
        while (e) {
            if (e & 1) r = mul(r, base);
            e >>= 1;
            if (e) base = mul(base, base);
        }
        return r;
    }
    double x = to_double(a);
    return float_pow(x, to_double(b));
}

Val lshift_slow(Val a, Val b) {
    if (!is_intlike(a) || !is_intlike(b))
        raise_msg(E_TypeError, "unsupported operand types for <<");
    int64_t n = to_i64(b, "shift");
    if (n < 0) raise_msg(E_ValueError, "negative shift count");
    return big_shl(a, (uint64_t)n);
}

Val rshift_slow(Val a, Val b) {
    if (!is_intlike(a) || !is_intlike(b))
        raise_msg(E_TypeError, "unsupported operand types for >>");
    if (!is_int(b) && O(b)->kind == K_BIG) {
        Mag y; mag_of(b, &y);
        if (y.neg) raise_msg(E_ValueError, "negative shift count");
        Mag x; mag_of(a, &x);
        return mk_int(x.neg ? -1 : 0);
    }
    int64_t n = to_i64(b, "shift");
    if (n < 0) raise_msg(E_ValueError, "negative shift count");
    Val x = unwrap(a);
    if (is_int(x)) return mk_int(n >= 63 ? (as_i(x) < 0 ? -1 : 0) : as_i(x) >> n);
    return big_shr(x, (uint64_t)n);
}

static bool both_bool(Val a, Val b) { return is_kind(a, K_BOOL) && is_kind(b, K_BOOL); }

Val and_slow(Val a, Val b) {
    if (both_bool(a, b)) return mk_bool(O(a)->aux & O(b)->aux);
    if (is_intlike(a) && is_intlike(b)) return big_bitop(a, b, '&');
    if (!is_int(a) && (O(a)->kind == K_SET || O(a)->kind == K_VIEW))
        return set_op(a, b, '&');
    if (is_kind(b, K_VIEW)) return set_op(a, b, '&');
    return binop_user(a, b, A___and__, "&");
}

Val or_slow(Val a, Val b) {
    if (both_bool(a, b)) return mk_bool(O(a)->aux | O(b)->aux);
    if (is_intlike(a) && is_intlike(b)) return big_bitop(a, b, '|');
    if (!is_int(a) && (O(a)->kind == K_SET || O(a)->kind == K_VIEW))
        return set_op(a, b, '|');
    if (is_kind(b, K_VIEW)) return set_op(a, b, '|');
    if (!is_int(a) && O(a)->kind == K_DICT && is_kind(b, K_DICT)) {
        if ((O(a)->tid >= E_END && O(a)->tid < TID_USER)
            || (O(b)->tid >= E_END && O(b)->tid < TID_USER))
            refuse("| of a defaultdict or a Counter");
        return dict_merge_new(a, b);
    }
    return binop_user(a, b, A___or__, "|");
}

Val xor_slow(Val a, Val b) {
    if (both_bool(a, b)) return mk_bool(O(a)->aux ^ O(b)->aux);
    if (is_intlike(a) && is_intlike(b)) return big_bitop(a, b, '^');
    if (!is_int(a) && (O(a)->kind == K_SET || O(a)->kind == K_VIEW))
        return set_op(a, b, '^');
    if (is_kind(b, K_VIEW)) return set_op(a, b, '^');
    raise_msg(E_TypeError, "unsupported operand types for ^");
}

Val neg_slow(Val a) {
    if (is_intlike(a)) return big_addsub(mk_int(0), a, true);
    if (is_float(a)) return float_new(-((Float*)a)->v);
    raise_msg(E_TypeError, "bad operand type for unary -");
}

Val invert_slow(Val a) {
    if (is_intlike(a)) return big_addsub(big_addsub(mk_int(0), a, true), mk_int(1), true);
    raise_msg(E_TypeError, "bad operand type for unary ~");
}

Val pos(Val a) {
    if (is_intlike(a)) return unwrap(a);
    if (is_float(a)) return a;
    raise_msg(E_TypeError, "bad operand type for unary +");
}

Val abs_(Val a) {
    if (is_int(a)) return as_i(a) < 0 ? neg(a) : a;
    if (is_float(a)) return float_new(fabs(((Float*)a)->v));
    if (is_intlike(a)) {
        Mag x; mag_of(a, &x);
        return big_new(false, x.d, x.n);
    }
    raise_msg(E_TypeError, "bad operand type for abs()");
}

static Val seq_concat(Val a, Val b) {
    a = is_kind(a, K_STRSUB) ? unwrap(a) : a;
    b = is_kind(b, K_STRSUB) ? unwrap(b) : b;
    if (is_int(a) || is_int(b)) raise_msg(E_TypeError, "unsupported operand types for +");
    uint8_t ka = O(a)->kind, kb = O(b)->kind;
    if (ka == K_STR && kb == K_STR) return str_concat(a, b);
    if (ka == K_LIST && kb == K_LIST) return list_concat(a, b);
    if (ka == K_TUPLE && kb == K_TUPLE) {
        uint32_t na = O(a)->aux, nb = O(b)->aux;
        if (nb == 0 && O(a)->tid == K_TUPLE) return a;
        if (na == 0 && O(b)->tid == K_TUPLE) return b;
        Val t = tuple_new(na + nb);
        cpy(TU(t)->d, TU(a)->d, (size_t)na * 8);
        cpy(TU(t)->d + na, TU(b)->d, (size_t)nb * 8);
        return t;
    }
    if (ka == K_BYTES && kb == K_BYTES) {
        uint32_t na = O(a)->aux, nb = O(b)->aux;
        Val r = bytes_new(0, (size_t)na + nb);
        cpy(((Bytes*)r)->d, ((Bytes*)a)->d, na);
        cpy(((Bytes*)r)->d + na, ((Bytes*)b)->d, nb);
        return r;
    }
    return binop_user(a, b, A___add__, "+");
}

static Val seq_repeat(Val a, Val nv) {
    int64_t n = to_i64(nv, "repeat");
    if (n < 0) n = 0;
    if (is_int(a)) raise_msg(E_TypeError, "unsupported operand types for *");
    a = is_kind(a, K_STRSUB) ? unwrap(a) : a;
    uint8_t k = O(a)->kind;
    if (k == K_STR) return str_mul(a, mk_int(n));
    if (k == K_LIST) {
        uint32_t m = L(a)->len;
        if ((uint64_t)m * (uint64_t)n > 0x7fffffff) refuse("a list too long");
        Val r = list_new((uint32_t)(m * n));
        for (int64_t i = 0; i < n; i++) cpy(L(r)->d + i * m, L(a)->d, (size_t)m * 8);
        L(r)->len = (uint32_t)(m * n);
        return r;
    }
    if (k == K_TUPLE) {
        uint32_t m = O(a)->aux;
        if ((uint64_t)m * (uint64_t)n > 0x7fffffff) refuse("a tuple too long");
        Val r = tuple_new((uint32_t)(m * n));
        for (int64_t i = 0; i < n; i++) cpy(TU(r)->d + i * m, TU(a)->d, (size_t)m * 8);
        return r;
    }
    if (k == K_BYTES) {
        uint32_t m = O(a)->aux;
        if ((uint64_t)m * (uint64_t)n > 0x7fffffff) refuse("bytes too long");
        Val r = bytes_new(0, (size_t)m * n);
        for (int64_t i = 0; i < n; i++) cpy(((Bytes*)r)->d + i * m, ((Bytes*)a)->d, m);
        return r;
    }
    raise_msg(E_TypeError, "unsupported operand types for *");
}

// ------------------------------------------------------------------ int <-> text

Val int_to_str(Val v, int base, bool prefix, bool upper) {
    v = unwrap(v);
    char tmp[80];
    const char* digs = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    const char* pre = base == 16  ? (upper ? "0X" : "0x")
                      : base == 8 ? "0o"
                      : base == 2 ? "0b"
                                  : "";
    if (is_int(v)) {
        int64_t x = as_i(v);
        uint64_t u = x < 0 ? (uint64_t)0 - (uint64_t)x : (uint64_t)x;
        int i = 80;
        do { tmp[--i] = digs[u % base]; u /= base; } while (u);
        if (prefix) for (int j = (int)strlen(pre); j-- > 0;) tmp[--i] = pre[j];
        if (x < 0) tmp[--i] = '-';
        return str_new(tmp + i, 80 - i);
    }
    Mag m;
    mag_of(v, &m);
    Buf out;
    if (base == 10) {
        // As in int_parse: past 640 digits Python may refuse, by a limit that moves.
        if (m.n > 66) refuse("an int of more than 640 digits as text");
        uint32_t n = m.n;
        uint32_t* d = tmp_limbs(n);
        cpy(d, m.d, (size_t)n * 4);
        size_t cap = (size_t)n * 10 + 2, k = cap;
        char* s = (char*)alloc_raw(cap);
        while (n) {
            uint64_t rem = 0;
            for (uint32_t i = n; i-- > 0;) {
                uint64_t cur = rem << 32 | d[i];
                d[i] = (uint32_t)(cur / 1000000000u);
                rem = cur % 1000000000u;
            }
            while (n && d[n - 1] == 0) n--;
            for (int j = 0; j < 9; j++) {
                s[--k] = (char)('0' + rem % 10);
                rem /= 10;
                if (!n && !rem) break;
            }
        }
        while (k < cap - 1 && s[k] == '0') k++;
        if (m.neg) out.ch('-');
        out.add(s + k, cap - k);
        return out.done();
    }
    int bits = base == 16 ? 4 : base == 8 ? 3 : 1;
    size_t total = (size_t)m.n * 32;
    size_t cap = total / bits + 2, k = cap;
    char* s = (char*)alloc_raw(cap);
    for (size_t bit = 0; bit < total; bit += bits) {
        uint32_t dgt = 0;
        for (int j = 0; j < bits; j++) {
            size_t bb = bit + j;
            if (bb < total && (m.d[bb / 32] >> (bb % 32)) & 1) dgt |= 1u << j;
        }
        s[--k] = digs[dgt];
    }
    while (k < cap - 1 && s[k] == '0') k++;
    if (m.neg) out.ch('-');
    if (prefix) out.addz(pre);
    out.add(s + k, cap - k);
    return out.done();
}

// int(text, base) as Python parses it; ValueError where it does not.
Val int_parse(Val sv, int base) {
    Val s = unwrap(sv);
    if (!is_str(s))
        raise_msg(E_TypeError, "int() can't convert non-string with explicit base");
    uint32_t n = slen(s);
    const char* p = S(s)->d;
    if (is_wide(s)) {
        // As CPython reads it: a space of any script is a space, a character that is
        // neither a space nor a digit is no digit of any base. The value of a digit
        // of another script is not the engine's to know.
        char* t = (char*)alloc_raw((size_t)n + 1);
        for (uint32_t j = 0; j < n; j++) {
            uint32_t c = ch_at(s, j);
            if (c < 128) t[j] = (char)c;
            else if (re_is_space(c)) t[j] = ' ';
            else if (re_is_digit(c)) refuse("int() of a digit that is not ASCII");
            else t[j] = '?';
        }
        p = t;
    }
    uint32_t i = 0, e = n;
    // The file, group, record and unit separators are spaces to str.strip and not
    // to int(); the two spaces above 127 of a narrow str are.
    auto ws = [](uint8_t c) {
        return c == ' ' || (c >= 9 && c <= 13) || c == 0x85 || c == 0xa0;
    };
    while (i < e && ws((uint8_t)p[i])) i++;
    while (e > i && ws((uint8_t)p[e - 1])) e--;
    bool neg_ = false, ok = true;
    uint32_t st = i;
    if (i < e && (p[i] == '+' || p[i] == '-')) { neg_ = p[i] == '-'; i++; }
    int b = base;
    bool had_prefix = false;
    if (i + 1 < e && p[i] == '0') {
        char c = p[i + 1] | 32;
        int pb = c == 'x' ? 16 : c == 'o' ? 8 : c == 'b' ? 2 : 0;
        if (pb && (base == 0 || base == pb)) { b = pb; i += 2; had_prefix = true; }
    }
    if (b == 0) {
        b = 10;
        // A decimal literal with a leading zero is only ever zero.
        if (i < e && p[i] == '0') {
            for (uint32_t j = i; j < e; j++) if (p[j] != '0' && p[j] != '_') ok = false;
        }
    }
    if (had_prefix && i < e && p[i] == '_') i++;
    // Python refuses to read a number of more digits than a limit that the user may
    // move, and never sets under 640; a power of two as the base has no limit.
    if (e - i > 640 && (b & (b - 1))) refuse("an int of more than 640 digits from text");
    Val v = mk_int(0);
    bool any = false, last_us = false;
    uint64_t acc = 0; int accn = 0;
    // Gathered in runs that fit a word, so a short number costs no big arithmetic.
    uint64_t run_mul = 1;
    for (; ok && i < e; i++) {
        int c = (uint8_t)p[i];
        if (c == '_') {
            if (!any || last_us) ok = false;
            last_us = true;
            continue;
        }
        int dv = c >= '0' && c <= '9'                 ? c - '0'
                 : (c | 32) >= 'a' && (c | 32) <= 'z' ? (c | 32) - 'a' + 10
                                                      : 99;
        if (dv >= b) { ok = false; break; }
        any = true; last_us = false;
        acc = acc * b + dv; run_mul *= b; accn++;
        if (run_mul > ((uint64_t)1 << 56) / 36) {
            v = add(mul(v, mk_int((int64_t)run_mul)), mk_int((int64_t)acc));
            acc = 0; run_mul = 1; accn = 0;
        }
    }
    if (!any || last_us) ok = false;
    if (!ok) {
        // Above 255 the repr is not the engine's to know for every character: the
        // error is raised and its words may not be read.
        if (is_wide(s)) raise_msg(E_ValueError, "invalid literal for int()");
        Buf m;
        char t[64];
        snprintf(t, sizeof t, "invalid literal for int() with base %d: ", base);
        m.addz(t);
        Val r = repr(sv);
        // %.200R: the first 200 characters of the repr.
        if (slen(r) > 200) r = str_slice(r, 0, 200);
        m.add(r);
        (void)st;
        Val msg = m.done();
        raise(exc_new(E_ValueError, &msg, 1));
    }
    if (accn) v = add(mul(v, mk_int((int64_t)run_mul)), mk_int((int64_t)acc));
    return neg_ ? neg(v) : v;
}

// ------------------------------------------------------------------ hashing

// Any 64-bit number as an int: a hash uses all 64 bits, a small int holds 63.
Val int_i64(int64_t x) {
    if (x >= -((int64_t)1 << 62) && x < ((int64_t)1 << 62)) return mk_int(x);
    uint64_t u = x < 0 ? (uint64_t)0 - (uint64_t)x : (uint64_t)x;
    uint32_t* d = tmp_limbs(2);
    d[0] = (uint32_t)u; d[1] = (uint32_t)(u >> 32);
    return big_new(x < 0, d, 2);
}

// hash(None) is a number of its own from Python 3.12 on; before, it is where None
// lies in memory, which the running Python tells (jd_hash_none) or nobody knows.
static bool g_none_told = false;
static int64_t g_none_hash = 0;
void hash_none_told(int64_t h) { g_none_told = true; g_none_hash = h; }

int64_t hash_int(int64_t x) {
    uint64_t u = x < 0 ? (uint64_t)0 - (uint64_t)x : (uint64_t)x;
    int64_t h = (int64_t)(u % HASH_MOD);
    if (x < 0) h = -h;
    return h == -1 ? -2 : h;
}

int64_t tuple_hash(const Val* p, uint32_t n) {
    // CPython hashes a tuple inside a tuple with no count of the depth: its stack
    // decides. Here the engine's does, and the call is given up before it ends.
    if (RT_UNLIKELY((char*)__builtin_frame_address(0) < T.stack_limit)) stack_overflow();
    const uint64_t P1 = 11400714785074694791ull, P2 = 14029467366897019727ull,
                   P5 = 2870177450012600261ull;
    uint64_t acc = P5;
    for (uint32_t i = 0; i < n; i++) {
        uint64_t lane = (uint64_t)hash(p[i]);
        acc += lane * P2;
        acc = (acc << 31) | (acc >> 33);
        acc *= P1;
    }
    acc += n ^ (P5 ^ 3527539ull);
    if (acc == (uint64_t)-1) return 1546275796;
    return (int64_t)acc;
}

int64_t hash_double(double v, Val self) {
    if (!isfinite(v)) {
        if (isinf(v)) return v > 0 ? 314159 : -314159;
        if (g_py_version < 0x030A0000) return 0;        // every NaN, before 3.10
        uint64_t y = (uint64_t)self;
        y = (y >> 4) | (y << 60);
        return (int64_t)y == -1 ? -2 : (int64_t)y;
    }
    int e;
    double m = frexp(v, &e);
    int sign = 1;
    if (m < 0) { sign = -1; m = -m; }
    uint64_t x = 0;
    while (m) {
        x = ((x << 28) & HASH_MOD) | x >> (61 - 28);
        m *= 268435456.0;
        e -= 28;
        uint64_t y = (uint64_t)m;
        m -= y;
        x += y;
        if (x >= HASH_MOD) x -= HASH_MOD;
    }
    e = e >= 0 ? e % 61 : 61 - 1 - ((-1 - e) % 61);
    x = ((x << e) & HASH_MOD) | x >> (61 - e);
    int64_t r = (int64_t)x * sign;
    return r == -1 ? -2 : r;
}

static int64_t frozenset_hash(Set* s) {
    if (s->fhash != -1) return s->fhash;
    uint64_t h = 0;
    for (uint64_t i = 0; i <= s->mask; i++) {
        SEnt* e = &s->t[i];
        if (!e->k || e->k == (Val)&o_dummy) continue;
        uint64_t x = (uint64_t)e->h;
        h ^= ((x ^ 89869747ull) ^ (x << 16)) * 3644798167ull;
    }
    h ^= ((uint64_t)s->used + 1) * 1927868237ull;
    h ^= (h >> 11) ^ (h >> 25);
    h = h * 69069u + 907133923ull;
    if (h == (uint64_t)-1) h = 590923713ull;
    s->fhash = (int64_t)h;
    return (int64_t)h;
}

int64_t hash_slow(Val v);

int64_t hash(Val v) {
    if (is_int(v)) {
        int64_t x = as_i(v);
        // Below 2**61 - 1 an int is its own hash, but for -1.
        if (RT_LIKELY(x > -(int64_t)HASH_MOD && x < (int64_t)HASH_MOD))
            return x == -1 ? -2 : x;
        return hash_int(x);
    }
    if (O(v)->kind == K_STR) return (int64_t)str_hash(v);
    return hash_slow(v);
}

int64_t hash_slow(Val v) {
    if (is_int(v)) return hash(v);
    Obj* o = O(v);
    switch (o->kind) {
    case K_STR: return (int64_t)str_hash(v);
    case K_STRSUB: case K_INTSUB: return hash(unwrap(v));
    case K_NONE:
        if (g_none_told) return g_none_hash;
        if (g_py_version >= 0x030C0000) return 0xFCA86420;
        refuse("the hash of None, which this Python did not tell");
    case K_BOOL: return o->aux;
    case K_BIG: {
        Mag m; mag_of(v, &m);
        unsigned __int128 x = 0;
        for (uint32_t i = m.n; i-- > 0;) x = ((x << 32) + m.d[i]) % HASH_MOD;
        int64_t h = (int64_t)(uint64_t)x;
        if (m.neg) h = -h;
        return h == -1 ? -2 : h;
    }
    case K_FLOAT: return hash_double(((Float*)v)->v, v);
    case K_BYTES: {
        Bytes* b = (Bytes*)v;
        if (o->aux == 0) return 0;              // as the empty text: see str_hash
        if (!b->hash) {
            uint64_t h = 0xcbf29ce484222325ull;
            for (uint32_t i = 0; i < o->aux; i++) { h ^= b->d[i]; h *= 0x100000001b3ull; }
            h ^= h >> 31;
            if (h == 0 || h == (uint64_t)-1) h = 0x9e3779b97f4a7c15ull;
            b->hash = h;
        }
        return (int64_t)b->hash;
    }
    case K_TUPLE: {
        const ClassInfo* ci = o->tid >= TID_USER ? g_cls[o->tid] : 0;
        if (ci && ci->sm[SM_HASH]) break;
        return tuple_hash(TU(v)->d, o->aux);
    }
    case K_SET:
        if (o->flags & F_FROZEN) return frozenset_hash(SE(v));
        raise_msg(E_TypeError, "unhashable type: 'set'");
    case K_LIST: raise_msg(E_TypeError, "unhashable type: 'list'");
    case K_DICT: raise_msg(E_TypeError, "unhashable type: 'dict'");
    case K_REGEX: return re_hash(v);
    case K_RANGE: {
        // As CPython: of the tuple (length, start or None, step or None), so that two
        // ranges that are equal hash alike.
        Range* r = (Range*)v;
        int64_t n = len_slow(v);
        if (!fits(r->start) || !fits(r->step)) refuse("the hash of a range of long ints");
        Val t[3] = {mk_int(n), n ? mk_int(r->start) : vNone,
                    n > 1 ? mk_int(r->step) : vNone};
        return tuple_hash(t, 3);
    }
    case K_BOUND: {
        // Two are equal where they are the same function of the same object: hashed
        // by both, as nothing else is known of either.
        uint64_t y = (uint64_t)((Bound*)v)->self * 0x9E3779B97F4A7C15ull
                     + (uint64_t)((Bound*)v)->func;
        y = (y >> 4) | (y << 60);
        return (int64_t)y == -1 ? -2 : (int64_t)y;
    }
    case K_ARRAY: case K_BYTEARRAY: case K_DEQUE: case K_VIEW: case K_SLICE: case K_CELL:
    case K_WEAK:
        refuse("the hash of an object of a kind the engine does not hash");
    default: break;
    }
    if (o->tid >= TID_USER) {
        const ClassInfo* ci = g_cls[o->tid];
        if (ci->sm[SM_HASH]) {
            // What __hash__ answers is the hash where it fits 64 bits, as
            // slot_tp_hash has it; only a longer int is hashed again.
            Val h = slot_call(ci->sm[SM_HASH], 0, &v, 1, 0);
            if (is_int(h)) return as_i(h) == -1 ? -2 : as_i(h);
            if (O(h)->kind == K_BOOL) return O(h)->aux;
            if (O(h)->kind != K_BIG)
                raise_msg(E_TypeError, "__hash__ method should return an integer");
            Mag m; mag_of(h, &m);
            if (m.n <= 2) {
                uint64_t u = m.d[0] | (m.n > 1 ? (uint64_t)m.d[1] << 32 : 0);
                if (!m.neg && u <= (uint64_t)INT64_MAX) return (int64_t)u;
                if (m.neg && u <= (uint64_t)1 << 63) return (int64_t)((uint64_t)0 - u);
            }
            return hash(h);
        }
        if (ci->cflags & CF_HASH_NONE) raise_msg(E_TypeError, "unhashable type");
        if (ci->cflags & CF_HASH_FIELDS) {
            // A frozen dataclass hashes the tuple of the fields it compares, in a
            // __hash__ that is a function in Python, called as any other is.
            Frame level, body;
            Val tmp[64];
            if (ci->ncmp > 64) refuse("a dataclass with too many fields to hash");
            for (uint32_t i = 0; i < ci->ncmp; i++)
                tmp[i] = getattr(v, ci->cmp_fields[i]);
            return tuple_hash(tmp, ci->ncmp);
        }
    }
    // By identity, as object.__hash__.
    uint64_t y = (uint64_t)v;
    y = (y >> 4) | (y << 60);
    return (int64_t)y == -1 ? -2 : (int64_t)y;
}

// Whether hash(x) is a number the engine can know. Text is salted anew for every
// process, an object without a __hash__ of its own is hashed by where it lies, and
// so is a NaN from 3.10 on.
bool hash_known(Val x) {
    if (is_int(x)) return true;
    Obj* o = O(x);
    if (o->tid >= TID_USER) {
        const ClassInfo* ci = g_cls[o->tid];
        if (ci->sm[SM_HASH]) return true;           // the program's own
        if (ci->cflags & CF_HASH_NONE) return true; // hash() says it has none
        if (o->kind == K_INST && (ci->cflags & CF_HASH_FIELDS)) {
            // A frozen dataclass: the hash of the tuple of its fields.
            Frame level;
            for (uint32_t i = 0; i < ci->ncmp; i++)
                if (!hash_known(getattr(x, ci->cmp_fields[i]))) return false;
            return true;
        }
    }
    switch (o->kind) {
    case K_BOOL: case K_BIG: case K_NONE: case K_RANGE: case K_INTSUB: return true;
    case K_LIST: case K_DICT: return true;          // not hashable: hash() says so
    case K_FLOAT: {
        double d = ((Float*)x)->v;
        return d == d || g_py_version < 0x030A0000;
    }
    case K_STR: case K_BYTES: return o->aux == 0;
    case K_STRSUB: return slen(((StrSub*)x)->v) == 0;
    case K_TUPLE: {
        Frame level;
        for (uint32_t i = 0; i < o->aux; i++) if (!hash_known(TU(x)->d[i])) return false;
        return true;
    }
    case K_SET: {
        if (!(o->flags & F_FROZEN)) return true;
        Set* s = SE(x);
        Frame level;
        for (uint64_t i = 0; i <= s->mask; i++) {
            SEnt* e = &s->t[i];
            if (e->k && e->k != (Val)&o_dummy && !hash_known(e->k)) return false;
        }
        return true;
    }
    default: return false;
    }
}

// ------------------------------------------------------------------ equality and order

// An int of a word against a float, exactly: past 2**53 an int has no double of its
// own, and Python compares the two as the numbers they are.
static int int_float_cmp(int64_t i, double d) {         // 2 for unordered (NaN)
    if (d != d) return 2;
    if (i >= -((int64_t)1 << 53) && i <= ((int64_t)1 << 53)) {
        double x = (double)i;
        return x < d ? -1 : x > d ? 1 : 0;
    }
    if (d >= 9223372036854775808.0) return -1;
    if (d < -9223372036854775808.0) return 1;
    double t = trunc(d);
    int64_t ti = (int64_t)t;                // exact: t is whole and fits the word
    if (i != ti) return i < ti ? -1 : 1;
    return d > t ? -1 : d < t ? 1 : 0;      // what is behind the point decides
}

static int int_float_cmp_rev(double d, int64_t i) {
    int c = int_float_cmp(i, d);
    return c == 2 ? 2 : -c;
}

static int num_cmp(Val a, Val b) {      // both numbers; 2 for unordered (NaN)
    if (is_float(a) || is_float(b)) {
        if ((is_float(a) || is_int(a) || O(a)->kind == K_BOOL)
            && (is_float(b) || is_int(b) || O(b)->kind == K_BOOL)) {
            if (!is_float(b)) return int_float_cmp_rev(((Float*)a)->v, to_i64(b, ""));
            if (!is_float(a)) return int_float_cmp(to_i64(a, ""), ((Float*)b)->v);
            double x = ((Float*)a)->v, y = ((Float*)b)->v;
            if (x != x || y != y) return 2;
            return x < y ? -1 : x > y ? 1 : 0;
        }
        refuse("a big int compared with a float");
    }
    Mag x, y;
    mag_of(a, &x); mag_of(b, &y);
    if (x.n == 0 && y.n == 0) return 0;
    if (x.neg != y.neg) return x.neg ? -1 : 1;
    int c = mag_cmp(x.d, x.n, y.d, y.n);
    return x.neg ? -c : c;
}

static bool is_num(Val v) { return is_intlike(v) || is_float(v); }

static bool seq_eq(const Val* a, const Val* b, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        if (a[i] != b[i] && !eq(a[i], b[i])) return false;
    return true;
}

bool dict_eq(Val a, Val b);
Val user_richcmp(Val a, Val b, int op);     // 0 where neither side answers

// What a comparison of the program's own answered, where the engine holds only yes or
// no: Python hands on whatever object it was.
static bool cmp_bool(Val r) {
    if (r == vTrue) return true;
    if (r == vFalse) return false;
    refuse("a comparison method that answers neither True nor False");
}

bool eq_slow(Val a, Val b) {
    if (RT_UNLIKELY(is_foreign(a) || is_foreign(b))) {
        // What Python holds there has an equality of its own.
        if (a == b) return true;
        refuse("equality with an object the engine only carries");
    }
    if (is_int(a)) {
        if (is_int(b)) return a == b;
        uint8_t kb = O(b)->kind;
        if (kb == K_BOOL || kb == K_FLOAT || kb == K_INTSUB) return num_cmp(a, b) == 0;
        if (kb == K_INST) goto user;
        return false;
    }
    if (is_int(b)) {
        uint8_t ka = O(a)->kind;
        if (ka == K_BOOL || ka == K_FLOAT || ka == K_INTSUB) return num_cmp(a, b) == 0;
        if (ka == K_INST) goto user;
        return false;
    }
    {
        Obj* x = O(a); Obj* y = O(b);
        uint8_t ka = x->kind, kb = y->kind;
        if (ka == K_STRSUB) { a = ((StrSub*)a)->v; x = O(a); ka = K_STR; }
        if (kb == K_STRSUB) { b = ((StrSub*)b)->v; y = O(b); kb = K_STR; }
        if (ka == K_STR) return kb == K_STR && str_eq(a, b);
        if (kb == K_STR) return false;
        if (x->tid >= TID_USER || y->tid >= TID_USER) {
            const ClassInfo* ca = x->tid >= TID_USER ? g_cls[x->tid] : 0;
            const ClassInfo* cb = y->tid >= TID_USER ? g_cls[y->tid] : 0;
            if ((ca && (ca->sm[SM_EQ] || (ca->cflags & (CF_EQ_FIELDS | CF_MAPPING))))
                || (cb && (cb->sm[SM_EQ] || (cb->cflags & (CF_EQ_FIELDS | CF_MAPPING)))))
                goto user;
        }
        if (is_num(a) && is_num(b)) return num_cmp(a, b) == 0;
        if (ka != kb) {
            // bytes and a bytearray or a memoryview are equal by content, and so are a
            // set and the keys of a dict.
            if (ka == K_BYTEARRAY || kb == K_BYTEARRAY || ka == K_ARRAY || kb == K_ARRAY
                || ka == K_VIEW || kb == K_VIEW)
                refuse("equality of two objects of kinds the engine does not compare");
            return false;
        }
        switch (ka) {
        // Each container is a level of PyObject_RichCompare to CPython: rt.h, Frame.
        case K_TUPLE: {
            if (x->aux != y->aux) return false;
            Frame level;
            return seq_eq(TU(a)->d, TU(b)->d, x->aux);
        }
        case K_LIST: {
            if (L(a)->len != L(b)->len) return false;
            Frame level;
            return seq_eq(L(a)->d, L(b)->d, L(a)->len);
        }
        case K_DICT: {
            // Two Counters are equal where their counts are, the absent ones as zero
            // (from Python 3.10).
            if (x->tid == TID_COUNTER && y->tid == TID_COUNTER)
                refuse("equality of two Counters");
            Frame level;
            return dict_eq(a, b);
        }
        case K_SET: {
            if (SE(a)->used != SE(b)->used) return false;
            Frame level;
            return set_issubset(SE(a), SE(b));
        }
        case K_BYTES:
            return x->aux == y->aux
                   && memcmp(((Bytes*)a)->d, ((Bytes*)b)->d, x->aux) == 0;
        case K_RANGE: {
            // As sequences: the same length, then the same first, then the same step
            // where there is a second.
            Range* p = (Range*)a; Range* q = (Range*)b;
            int64_t n = len_slow(a);
            if (n != len_slow(b)) return false;
            if (n == 0) return true;
            if (p->start != q->start) return false;
            return n == 1 || p->step == q->step;
        }
        case K_BOUND:
            // The same method of the same object, however it was reached.
            return ((Bound*)a)->self == ((Bound*)b)->self
                && ((Bound*)a)->func == ((Bound*)b)->func;
        case K_REGEX: return a == b || re_eq(a, b);
        case K_ARRAY: case K_BYTEARRAY: case K_DEQUE: case K_VIEW: case K_SLICE:
        case K_CELL: case K_WEAK:
            // Python compares these by what they hold, and the engine does not.
            if (a == b) return true;
            refuse("equality of two objects of a kind the engine does not compare");
        default: return a == b;
        }
    }
user:
    {
        Val r = user_richcmp(a, b, 2);
        if (!r) return a == b;
        return cmp_bool(r);
    }
}

bool ne_slow(Val a, Val b) {
    // Only a class with a __ne__ of its own is asked by it; every other answers `!=`
    // by its `==`.
    bool own = false;
    if (!is_int(a) && O(a)->tid >= TID_USER && g_cls[O(a)->tid]->sm[SM_NE]) own = true;
    if (!is_int(b) && O(b)->tid >= TID_USER && g_cls[O(b)->tid]->sm[SM_NE]) own = true;
    if (!own) return !eq(a, b);
    if (is_foreign(a) || is_foreign(b))
        refuse("!= with an object the engine only carries");
    Val r = user_richcmp(a, b, 3);
    return cmp_bool(r);
}

static int seq_cmp(const Val* a, uint32_t na, const Val* b, uint32_t nb) {
    uint32_t n = na < nb ? na : nb;
    for (uint32_t i = 0; i < n; i++) {
        if (a[i] == b[i] || eq(a[i], b[i])) continue;
        return lt(a[i], b[i]) ? -1 : 1;
    }
    return na < nb ? -1 : na > nb ? 1 : 0;
}

// -1, 0, 1 for ordered values; raises TypeError where Python has no order.
static int cmp3(Val a, Val b, int op) {
    if (is_num(a) && is_num(b)) return num_cmp(a, b);
    if (!is_int(a) && !is_int(b)) {
        if (O(a)->kind == K_STRSUB) a = ((StrSub*)a)->v;
        if (O(b)->kind == K_STRSUB) b = ((StrSub*)b)->v;
        uint8_t ka = O(a)->kind, kb = O(b)->kind;
        if (O(a)->tid >= TID_USER || O(b)->tid >= TID_USER) {
            const ClassInfo* ca = O(a)->tid >= TID_USER ? g_cls[O(a)->tid] : 0;
            const ClassInfo* cb = O(b)->tid >= TID_USER ? g_cls[O(b)->tid] : 0;
            if ((ca && (ca->sm[SM_LT] || ca->sm[SM_GT] || ca->sm[SM_LE] || ca->sm[SM_GE]))
                || (cb
                    && (cb->sm[SM_LT] || cb->sm[SM_GT] || cb->sm[SM_LE]
                        || cb->sm[SM_GE]))) {
                Val r = user_richcmp(a, b, op);
                if (!r)
                    raise_msg(E_TypeError, "'<' not supported between these instances");
                return cmp_bool(r) ? -3 : 3;     // the answer to `op` itself
            }
        }
        if (ka == K_STR && kb == K_STR) return str_cmp(a, b);
        if (ka == K_TUPLE && kb == K_TUPLE) {
            Frame level;
            return seq_cmp(TU(a)->d, O(a)->aux, TU(b)->d, O(b)->aux);
        }
        if (ka == K_LIST && kb == K_LIST) {
            Frame level;
            return seq_cmp(L(a)->d, L(a)->len, L(b)->d, L(b)->len);
        }
        if (ka == K_BYTES && kb == K_BYTES) {
            uint32_t na = O(a)->aux, nb = O(b)->aux, n = na < nb ? na : nb;
            int c = memcmp(((Bytes*)a)->d, ((Bytes*)b)->d, n);
            return c ? (c < 0 ? -1 : 1) : na < nb ? -1 : na > nb ? 1 : 0;
        }
        if (ka == K_SET && kb == K_SET) {
            // Subset order: not a total order, answered for the operator asked.
            Set* x = SE(a); Set* y = SE(b);
            bool r = op == 0 ? x->used < y->used && set_issubset(x, y)
                   : op == 1 ? set_issubset(x, y)
                   : op == 4 ? y->used < x->used && set_issubset(y, x)
                   : set_issubset(y, x);
            return r ? -3 : 3;
        }
    }
    raise_msg(E_TypeError, "'<' not supported between instances of these types");
}

bool lt_slow(Val a, Val b) {
    int c = cmp3(a, b, 0);
    return c == -3 ? true : c == 3 ? false : c == -1;
}

bool le_slow(Val a, Val b) {
    int c = cmp3(a, b, 1);
    return c == -3 ? true : c == 3 ? false : (c == -1 || c == 0);
}

Val richcmp(Val a, Val b, int op) {
    switch (op) {
    case 0: return mk_bool(lt(a, b));
    case 1: return mk_bool(le(a, b));
    case 2: return mk_bool(eq(a, b));
    case 3: return mk_bool(!eq(a, b));
    case 4: return mk_bool(lt(b, a));
    default: return mk_bool(le(b, a));
    }
}

bool truthy_slow(Val v) {
    if (is_int(v)) return v != mk_int(0);
    Obj* o = O(v);
    if (o->tid >= TID_USER) {
        const ClassInfo* ci = g_cls[o->tid];
        if (ci->sm[SM_BOOL]) {
            Val r = slot_call(ci->sm[SM_BOOL], 0, &v, 1, 0);
            if (r != vTrue && r != vFalse)
                raise_msg(E_TypeError, "__bool__ should return bool");
            return r == vTrue;
        }
        if (ci->sm[SM_LEN]) return len_slow(v) != 0;
    }
    switch (o->kind) {
    case K_NONE: return false;
    case K_BOOL: return o->aux;
    case K_STR: case K_TUPLE: case K_BYTES: return o->aux != 0;
    case K_LIST: return L(v)->len != 0;
    case K_DICT: return D(v)->used != 0;
    case K_SET: return SE(v)->used != 0;
    case K_FLOAT: return ((Float*)v)->v != 0;
    case K_BIG: return true;
    case K_INTSUB: return ((IntSub*)v)->v != mk_int(0);
    case K_STRSUB: return slen(((StrSub*)v)->v) != 0;
    case K_RANGE: {
        Range* r = (Range*)v;
        return r->step > 0 ? r->start < r->stop : r->start > r->stop;
    }
    case K_BYTEARRAY: case K_DEQUE: case K_VIEW: case K_ARRAY: return len_slow(v) != 0;
    case K_WEAK:
        if (o->aux >= CTX_GEN) refuse("the truth of an object the engine only carries");
        return true;
    default: return true;
    }
}

}  // namespace rt
