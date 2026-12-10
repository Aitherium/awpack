/* awzeal_micromath.c — Freestanding zero-libc micro-agent for isolated math verification.
 * Compiles with zero libc, zero WASI, zero imports to:
 *   1. Static x86-64 Linux ELF (raw syscalls read=0, write=1, exit=60)
 *   2. Freestanding wasm32 module (isolated WebAssembly.Instance linear memory)
 * Performs exact 64-bit gcd, prime-factor radical rad(abc), integer log2-scaled abc quality,
 * and in-binary FIPS-180-4 SHA-256 execution proof over did:aither:micromath:<id>.
 */
typedef unsigned char      u8;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef long long          i64;

/* ---- In-binary FIPS-180-4 SHA-256 ---- */
static const u32 K256[64] = {
  0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
  0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
  0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
  0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
  0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
  0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
  0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
  0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};
static inline u32 rotr32(u32 x, u32 n) { return (x >> n) | (x << (32u - n)); }

static void sha256_transform(u32 st[8], const u8 blk[64]) {
  u32 w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = ((u32)blk[i*4]<<24) | ((u32)blk[i*4+1]<<16) | ((u32)blk[i*4+2]<<8) | (u32)blk[i*4+3];
  }
  for (int i = 16; i < 64; i++) {
    u32 s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
    u32 s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
    w[i] = w[i-16] + s0 + w[i-7] + s1;
  }
  u32 a=st[0], b=st[1], c=st[2], d=st[3], e=st[4], f=st[5], g=st[6], h=st[7];
  for (int i = 0; i < 64; i++) {
    u32 S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
    u32 ch = (e & f) ^ ((~e) & g);
    u32 t1 = h + S1 + ch + K256[i] + w[i];
    u32 S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
    u32 maj = (a & b) ^ (a & c) ^ (b & c);
    u32 t2 = S0 + maj;
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

static void sha256_compute(const u8 *msg, u32 len, u8 out[32]) {
  u32 st[8] = {
    0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
    0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
  };
  u8 blk[64];
  u32 off = 0;
  while (off + 64 <= len) { sha256_transform(st, msg + off); off += 64; }
  u32 rem = len - off;
  for (u32 i = 0; i < rem; i++) blk[i] = msg[off + i];
  blk[rem++] = 0x80;
  if (rem > 56) {
    while (rem < 64) blk[rem++] = 0;
    sha256_transform(st, blk);
    rem = 0;
  }
  while (rem < 56) blk[rem++] = 0;
  u64 bits = (u64)len * 8ULL;
  for (int i = 0; i < 8; i++) blk[56 + i] = (u8)(bits >> (56 - i*8));
  sha256_transform(st, blk);
  for (int i = 0; i < 8; i++) {
    out[i*4]   = (u8)(st[i] >> 24);
    out[i*4+1] = (u8)(st[i] >> 16);
    out[i*4+2] = (u8)(st[i] >> 8);
    out[i*4+3] = (u8)(st[i]);
  }
}

/* ---- Freestanding math primitives ---- */
static u64 gcd64(u64 a, u64 b) {
  while (b) { u64 t = a % b; a = b; b = t; }
  return a;
}

static u64 rad64(u64 n) {
  u64 r = 1;
  if ((n & 1ULL) == 0) {
    r *= 2;
    while ((n & 1ULL) == 0) n >>= 1;
  }
  for (u64 d = 3; d * d <= n; d += 2) {
    if (n % d == 0) {
      r *= d;
      while (n % d == 0) n /= d;
    }
  }
  if (n > 1) r *= n;
  return r;
}

/* Approximate ln(x) for x >= 1 using pure freestanding IEEE-754 bit extraction + Taylor */
static double ln_freestanding(u64 n) {
  if (n <= 1) return 0.0;
  double x = (double)n;
  int e = 0;
  while (x >= 2.0) { x *= 0.5; e++; }
  double y = (x - 1.0) / (x + 1.0);
  double y2 = y * y;
  double term = y;
  double sum = term;
  for (int k = 3; k <= 19; k += 2) {
    term *= y2;
    sum += term / (double)k;
  }
  return 2.0 * sum + (double)e * 0.693147180559945309417;
}

/* ---- Deterministic smooth-number generator per isolated agent_id ---- */
static const u32 PRIMES[14] = {2,3,5,7,11,13,17,19,23,29,31,37,41,43};
static u64 splitmix64(u64 *s) {
  u64 z = (*s += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

static u64 gen_smooth(u64 *rng) {
  u64 v = 1;
  u32 k = 1 + (u32)(splitmix64(rng) % 3);
  for (u32 i = 0; i < k; i++) {
    u32 p = PRIMES[splitmix64(rng) % 12];
    u32 e = 1 + (u32)(splitmix64(rng) % 12);
    for (u32 j = 0; j < e; j++) {
      if (v > 100000000000ULL / p) break;
      v *= p;
    }
  }
  return v;
}

/* ---- Core isolated micro-agent step ---- */
static u32 put_str(char *buf, u32 pos, const char *s) {
  while (*s) buf[pos++] = *s++;
  return pos;
}
static u32 put_u64(char *buf, u32 pos, u64 v) {
  char tmp[24]; int n = 0;
  if (v == 0) { buf[pos++] = '0'; return pos; }
  while (v) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
  while (n--) buf[pos++] = tmp[n];
  return pos;
}
static u32 put_hex(char *buf, u32 pos, const u8 *d, u32 n) {
  static const char H[16] = "0123456789abcdef";
  for (u32 i = 0; i < n; i++) {
    buf[pos++] = H[d[i] >> 4];
    buf[pos++] = H[d[i] & 15];
  }
  return pos;
}

static char g_out[512];
static u32 g_out_len = 0;

static u32 run_agent_core(u64 agent_id, u64 seed) {
  u64 rng = seed ^ (agent_id * 0x9e3779b97f4a7c15ULL + 1ULL);
  u64 a = gen_smooth(&rng);
  u64 b = gen_smooth(&rng);
  if (a > b) { u64 t = a; a = b; b = t; }
  u64 c = a + b;
  int coprime = (a != b && gcd64(a, b) == 1);
  u64 rad = 0;
  u64 q_micro = 0;
  if (coprime) {
    rad = rad64(a) * rad64(b) * rad64(c);
    if (rad > 1) {
      double q = ln_freestanding(c) / ln_freestanding(rad);
      if (q > 0.0) q_micro = (u64)(q * 1000000.0 + 0.5);
    }
  }
  /* Build canonical payload & compute FIPS-180-4 SHA-256 receipt */
  char canon[160];
  u32 cl = 0;
  cl = put_str(canon, cl, "did:aither:micromath:");
  cl = put_u64(canon, cl, agent_id);
  canon[cl++] = '|'; cl = put_u64(canon, cl, a);
  canon[cl++] = '|'; cl = put_u64(canon, cl, b);
  canon[cl++] = '|'; cl = put_u64(canon, cl, c);
  canon[cl++] = '|'; cl = put_u64(canon, cl, rad);
  canon[cl++] = '|'; cl = put_u64(canon, cl, q_micro);

  u8 hash[32];
  sha256_compute((const u8*)canon, cl, hash);

  u32 p = 0;
  p = put_str(g_out, p, "{\"did\":\"did:aither:micromath:");
  p = put_u64(g_out, p, agent_id);
  p = put_str(g_out, p, "\",\"a\":"); p = put_u64(g_out, p, a);
  p = put_str(g_out, p, ",\"b\":"); p = put_u64(g_out, p, b);
  p = put_str(g_out, p, ",\"c\":"); p = put_u64(g_out, p, c);
  p = put_str(g_out, p, ",\"rad\":"); p = put_u64(g_out, p, rad);
  p = put_str(g_out, p, ",\"q_micro\":"); p = put_u64(g_out, p, q_micro);
  p = put_str(g_out, p, ",\"proof_sha256\":\""); p = put_hex(g_out, p, hash, 32);
  p = put_str(g_out, p, "\"}\n");
  g_out_len = p;
  return (u32)q_micro;
}

#ifdef __wasm__
__attribute__((export_name("run_agent")))
u32 wasm_run_agent(u32 agent_id, u32 seed) {
  return run_agent_core((u64)agent_id, (u64)seed);
}
__attribute__((export_name("out_ptr")))
u32 wasm_out_ptr(void) { return (u32)(unsigned long)g_out; }
__attribute__((export_name("out_len")))
u32 wasm_out_len(void) { return g_out_len; }
#else
/* ---- Raw Linux x86-64 syscalls (zero libc, zero ld-linux) ---- */
static inline i64 sys_read(i64 fd, void *buf, u64 cnt) {
  i64 ret;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(0), "D"(fd), "S"(buf), "d"(cnt) : "rcx", "r11", "memory");
  return ret;
}
static inline i64 sys_write(i64 fd, const void *buf, u64 cnt) {
  i64 ret;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(1), "D"(fd), "S"(buf), "d"(cnt) : "rcx", "r11", "memory");
  return ret;
}
static inline void sys_exit(i64 code) {
  __asm__ volatile("syscall" : : "a"(60), "D"(code) : "rcx", "r11");
  __builtin_unreachable();
}

static u64 parse_u64(const char *s, u32 *idx, u32 len) {
  while (*idx < len && (s[*idx] < '0' || s[*idx] > '9')) (*idx)++;
  u64 v = 0;
  while (*idx < len && s[*idx] >= '0' && s[*idx] <= '9') {
    v = v * 10 + (u64)(s[*idx] - '0');
    (*idx)++;
  }
  return v;
}

void c_entry(void) {
  char inbuf[64];
  i64 n = sys_read(0, inbuf, sizeof(inbuf));
  u64 agent_id = 1, seed = 20261208ULL;
  if (n > 0) {
    u32 idx = 0;
    agent_id = parse_u64(inbuf, &idx, (u32)n);
    if (idx < (u32)n) seed = parse_u64(inbuf, &idx, (u32)n);
  }
  run_agent_core(agent_id, seed);
  sys_write(1, g_out, g_out_len);
  sys_exit(0);
}

__attribute__((naked)) void _start(void) {
  __asm__ volatile("andq $-16, %rsp\n call c_entry\n");
}
#endif
