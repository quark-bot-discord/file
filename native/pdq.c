/*
 * PDQ perceptual hash (Meta, ThreatExchange), written so that it gives the
 * same hash and the same quality, bit for bit, as Meta's C++ code at about a
 * tenth of the time.
 *
 * Meta's code blurs the whole picture four times (along rows, along columns,
 * and both again) in two full-size buffers and then keeps 64 x 64 values.
 * This code does the same additions, subtractions and divisions in the same
 * order for each value it needs, but:
 *   - eight rows go through the row blur together, one in each lane;
 *   - the column blur keeps only the rows inside its window, so the data stays
 *     in the processor's cache;
 *   - the second row blur writes only the 64 columns that are kept, and the
 *     second column blur runs only for those.
 *
 * Built by scripts/build-pdq.sh into src/scan/pdqBinary.ts.
 */

typedef unsigned char u8;
typedef float v4 __attribute__((vector_size(16)));
typedef float v4u __attribute__((vector_size(16), aligned(4)));
typedef int i4 __attribute__((vector_size(16)));
typedef float v8 __attribute__((vector_size(32)));
typedef float v8u __attribute__((vector_size(32), aligned(4)));

#define LANES 8
#define SIDE 64
#define DCT 16
#define SMALLEST 5
#define EXPORT(name) __attribute__((export_name(name)))

extern u8 __heap_base;

static float dct_matrix[DCT][SIDE];
static float kept[SIDE][SIDE];
static u8 hash[32];

EXPORT("matrix") float *matrix(void) { return &dct_matrix[0][0]; }

static int blur_window(int length) {
  return (length + 2 * SIDE - 1) / (2 * SIDE);
}

/* The hash of the last picture, most significant byte first. */
EXPORT("result") u8 *result(void) { return hash; }

/* The memory needed for the buffers of one picture, in bytes. */
static unsigned long row_bytes(int width) {
  return ((unsigned long)width * sizeof(float) + 31) & ~31ul;
}

static unsigned long buffers(int width, int height) {
  unsigned long rows = 2 * LANES + (unsigned long)blur_window(height) + 1;
  return row_bytes(width) * (rows + 2 * LANES + 1) +
         (unsigned long)(blur_window(height) + 1) * SIDE * sizeof(float);
}

/* Where to put the pixels; 0 if there is not enough memory. */
EXPORT("prepare") u8 *prepare(int width, int height, int channels) {
  unsigned long base = ((unsigned long)&__heap_base + 31) & ~31ul;
  unsigned long pixels = (unsigned long)width * height * channels + 16;
  unsigned long work = height < SMALLEST ? 0 : buffers(width, height);
  unsigned long end = base + work + pixels;
  unsigned long pages = (end + 65535) >> 16, now = __builtin_wasm_memory_size(0);
  if (pages > now && __builtin_wasm_memory_grow(0, pages - now) == (unsigned long)-1)
    return 0;
  return (u8 *)(base + work);
}

static inline v4 load4(const float *p) { return *(const v4u *)p; }

static void grey(const u8 *p, int width, int channels, float *out) {
  int j = 0;
  if (channels == 1) {
    for (; j < width; j++) out[j] = p[j];
    return;
  }
  const v4 r = {0.299f, 0.299f, 0.299f, 0.299f};
  const v4 g = {0.587f, 0.587f, 0.587f, 0.587f};
  const v4 b = {0.114f, 0.114f, 0.114f, 0.114f};
  typedef signed char b16 __attribute__((vector_size(16)));
  typedef signed char b16u __attribute__((vector_size(16), aligned(1)));
  const b16 zero = {0};
  if (channels == 3) {
    for (; j + 6 <= width; j += 4) {
      b16 x = *(const b16u *)(p + j * 3);
      i4 ri = (i4)__builtin_shufflevector(x, zero, 0, 16, 16, 16, 3, 16, 16, 16, 6, 16, 16, 16, 9, 16, 16, 16);
      i4 gi = (i4)__builtin_shufflevector(x, zero, 1, 16, 16, 16, 4, 16, 16, 16, 7, 16, 16, 16, 10, 16, 16, 16);
      i4 bi = (i4)__builtin_shufflevector(x, zero, 2, 16, 16, 16, 5, 16, 16, 16, 8, 16, 16, 16, 11, 16, 16, 16);
      *(v4 *)(out + j) = r * __builtin_convertvector(ri, v4) +
                         g * __builtin_convertvector(gi, v4) +
                         b * __builtin_convertvector(bi, v4);
    }
  }
  for (; j < width; j++) {
    const u8 *q = p + (long)j * channels;
    out[j] = 0.299f * q[0] + 0.587f * q[1] + 0.114f * q[2];
  }
}

static inline void turn4(v4 a, v4 b, v4 c, v4 d, v4 *o) {
  v4 ab = __builtin_shufflevector(a, b, 0, 4, 1, 5);
  v4 cd = __builtin_shufflevector(c, d, 0, 4, 1, 5);
  v4 AB = __builtin_shufflevector(a, b, 2, 6, 3, 7);
  v4 CD = __builtin_shufflevector(c, d, 2, 6, 3, 7);
  o[0] = __builtin_shufflevector(ab, cd, 0, 1, 4, 5);
  o[1] = __builtin_shufflevector(ab, cd, 2, 3, 6, 7);
  o[2] = __builtin_shufflevector(AB, CD, 0, 1, 4, 5);
  o[3] = __builtin_shufflevector(AB, CD, 2, 3, 6, 7);
}

/* Eight rows of floats into one row of eight lanes, and back. */
static void into_lanes(float *const *rows, int width, v8 *lanes) {
  int j = 0;
  for (; j + 4 <= width; j += 4) {
    v4 low[4], high[4];
    turn4(load4(rows[0] + j), load4(rows[1] + j), load4(rows[2] + j), load4(rows[3] + j), low);
    turn4(load4(rows[4] + j), load4(rows[5] + j), load4(rows[6] + j), load4(rows[7] + j), high);
    for (int k = 0; k < 4; k++)
      lanes[j + k] = __builtin_shufflevector(low[k], high[k], 0, 1, 2, 3, 4, 5, 6, 7);
  }
  for (; j < width; j++)
    for (int k = 0; k < LANES; k++) lanes[j][k] = rows[k][j];
}

static void out_of_lanes(const v8 *lanes, int width, float *const *rows) {
  int j = 0;
  for (; j + 4 <= width; j += 4) {
    v4 low[4], high[4];
#define LOW(v) __builtin_shufflevector(v, v, 0, 1, 2, 3)
#define HIGH(v) __builtin_shufflevector(v, v, 4, 5, 6, 7)
    turn4(LOW(lanes[j]), LOW(lanes[j + 1]), LOW(lanes[j + 2]), LOW(lanes[j + 3]), low);
    turn4(HIGH(lanes[j]), HIGH(lanes[j + 1]), HIGH(lanes[j + 2]), HIGH(lanes[j + 3]), high);
    for (int k = 0; k < 4; k++) {
      *(v4u *)(rows[k] + j) = low[k];
      *(v4u *)(rows[k + 4] + j) = high[k];
    }
  }
  for (; j < width; j++)
    for (int k = 0; k < LANES; k++) rows[k][j] = lanes[j][k];
}

/* The running mean along a row, for eight rows. */
static void blur_rows(const v8 *in, v8 *out, int width, int window) {
  int half = (window + 2) / 2, li = 0, ri = 0, oi = 0, size = 0;
  v8 sum = {0};
  for (int i = 0; i < half - 1; i++, size++) sum += in[ri++];
  for (int i = 0; i < window - half + 1; i++) {
    sum += in[ri++];
    size++;
    out[oi++] = sum / (float)size;
  }
  const float full = (float)size;
  for (int i = 0; i < width - window; i++) {
    sum += in[ri++];
    sum -= in[li++];
    out[oi++] = sum / full;
  }
  for (int i = 0; i < half - 1; i++) {
    sum -= in[li++];
    size--;
    out[oi++] = sum / (float)size;
  }
}

/* The same mean, written only where a column is kept. */
static void blur_rows_kept(const v8 *in, v8 *out, int width, int window,
                           const int *columns) {
  int half = (window + 2) / 2, li = 0, ri = 0, oi = 0, size = 0, next = 0;
  v8 sum = {0};
#define KEEP()                                                   \
  for (; next < SIDE && columns[next] == oi; next++)             \
    out[next] = sum / (float)size;                               \
  oi++;
  for (int i = 0; i < half - 1; i++, size++) sum += in[ri++];
  for (int i = 0; i < window - half + 1; i++) {
    sum += in[ri++];
    size++;
    KEEP()
  }
  for (int i = 0; i < width - window; i++) {
    sum += in[ri++];
    sum -= in[li++];
    KEEP()
  }
  for (int i = 0; i < half - 1; i++) {
    sum -= in[li++];
    size--;
    KEEP()
  }
#undef KEEP
}

/* The running mean along the columns, one row at a time. */
typedef struct {
  int width, height, window, half, stride;
  int in, out, size;
  float *sums, *ring;
} Columns;

static float *ring_row(const Columns *c, int row) {
  return c->ring + (long)(row % (c->window + 1)) * c->stride;
}

static void start(Columns *c, int width, int stride, int height, float *memory) {
  int window = blur_window(height);
  *c = (Columns){width, height, window, (window + 2) / 2, stride, 0, 0, 0, memory, memory + stride};
  for (int j = 0; j < stride; j++) c->sums[j] = 0;
}

/* Takes the row that was written to ring_row(c, c->in). */
static void take_row(Columns *c) {
  const float *new = ring_row(c, c->in);
  for (int j = 0; j < c->width; j += 4) *(v4u *)(c->sums + j) += load4(new + j);
  c->in++;
  c->size++;
  if (c->size > c->window) {
    const float *old = ring_row(c, c->in - 1 - c->window);
    for (int j = 0; j < c->width; j += 4) *(v4u *)(c->sums + j) -= load4(old + j);
    c->size--;
  }
}

/* After the last row, the window only gets smaller. */
static void drop_row(Columns *c) {
  const float *old = ring_row(c, c->in - c->size);
  for (int j = 0; j < c->width; j += 4) *(v4u *)(c->sums + j) -= load4(old + j);
  c->size--;
}

static int row_is_ready(const Columns *c) { return c->in >= c->out + c->half; }

static void write_row(Columns *c, float *out) {
  const float size = (float)c->size;
  for (int j = 0; j < c->width; j += 4) *(v4u *)(out + j) = load4(c->sums + j) / size;
  c->out++;
}

static int absolute(int x) { return x < 0 ? -x : x; }

static int quality_of(void) {
  int total = 0;
  for (int i = 0; i < SIDE - 1; i++)
    for (int j = 0; j < SIDE; j++)
      total += absolute((int)((kept[i][j] - kept[i + 1][j]) * 100 / 255));
  for (int i = 0; i < SIDE; i++)
    for (int j = 0; j < SIDE - 1; j++)
      total += absolute((int)((kept[i][j] - kept[i][j + 1]) * 100 / 255));
  int quality = total / 90;
  return quality > 100 ? 100 : quality;
}

static float median(const float *m, int n) {
  float min = m[0], max = m[0], guess, below, above;
  int less, more, equal;
  for (int i = 1; i < n; i++) {
    if (m[i] < min) min = m[i];
    if (m[i] > max) max = m[i];
  }
  for (;;) {
    guess = (min + max) / 2;
    less = more = equal = 0;
    below = min;
    above = max;
    for (int i = 0; i < n; i++) {
      if (m[i] < guess) {
        less++;
        if (m[i] > below) below = m[i];
      } else if (m[i] > guess) {
        more++;
        if (m[i] < above) above = m[i];
      } else equal++;
    }
    if (less <= (n + 1) / 2 && more <= (n + 1) / 2) break;
    if (less > more) max = below;
    else min = above;
  }
  if (less >= (n + 1) / 2) return below;
  if (less + equal >= (n + 1) / 2) return guess;
  return above;
}

static void write_hash(void) {
  static float half[DCT][SIDE], b[DCT][DCT];
  for (int i = 0; i < DCT; i++) {
    for (int j = 0; j < SIDE; j++) half[i][j] = 0;
    for (int k = 0; k < SIDE; k++)
      for (int j = 0; j < SIDE; j++) half[i][j] += dct_matrix[i][k] * kept[k][j];
  }
  for (int i = 0; i < DCT; i++)
    for (int j = 0; j < DCT; j++) {
      float sum = 0;
      for (int k = 0; k < SIDE; k++) sum += half[i][k] * dct_matrix[j][k];
      b[i][j] = sum;
    }
  const float middle = median(&b[0][0], DCT * DCT);
  for (int i = 0; i < DCT * DCT; i++)
    if (b[i / DCT][i % DCT] > middle) hash[31 - i / 8] |= (u8)(1 << (i % 8));
}

static int kept_index(int i, int length) {
  return (int)(((i + 0.5) * length) / SIDE);
}

/* Hashes the picture at `pixels` and returns its quality. */
EXPORT("run") int run(const u8 *pixels, int width, int height, int channels) {
  for (int i = 0; i < 32; i++) hash[i] = 0;
  if (width < SMALLEST || height < SMALLEST) return 0;
  /* Meta's code takes a picture of this size as it is. The blur would add and
     subtract each value once, which changes its last bits. */
  if (width == SIDE && height == SIDE) {
    for (int i = 0; i < SIDE; i++)
      grey(pixels + (long)i * SIDE * channels, SIDE, channels, kept[i]);
    write_hash();
    return quality_of();
  }
  const int stride = (int)(row_bytes(width) / sizeof(float));
  const int window = blur_window(width);
  float *memory = (float *)(((unsigned long)&__heap_base + 31) & ~31ul);
  float *rows[LANES], *smooth[LANES];
  for (int k = 0; k < LANES; k++, memory += stride) rows[k] = memory;
  for (int k = 0; k < LANES; k++, memory += stride) smooth[k] = memory;
  v8 *lanes = (v8 *)memory;
  memory += (long)stride * LANES;
  v8 *blurred = (v8 *)memory;
  memory += (long)stride * LANES;
  Columns first, second;
  start(&first, width, stride, height, memory);
  memory += (long)stride * (first.window + 2);
  static float narrow_memory[SIDE];
  start(&second, SIDE, SIDE, height, memory);
  second.sums = narrow_memory;
  second.ring = memory;
  for (int j = 0; j < SIDE; j++) narrow_memory[j] = 0;

  int columns[SIDE], wanted = 0, waiting = 0;
  for (int j = 0; j < SIDE; j++) columns[j] = kept_index(j, width);

  for (int row = 0; first.out < height;) {
    const int count = height - row < LANES ? height - row : LANES;
    if (count > 0) {
      for (int k = 0; k < count; k++)
        grey(pixels + (long)(row + k) * width * channels, width, channels, rows[k]);
      into_lanes(rows, width, lanes);
      blur_rows(lanes, blurred, width, window);
      out_of_lanes(blurred, width, rows);
      row += count;
    }
    for (int k = 0; k < count || (row >= height && first.out < height); k++) {
      if (k < count) {
        const float *from = rows[k];
        float *ring = ring_row(&first, first.in);
        for (int j = 0; j < width; j += 4) *(v4u *)(ring + j) = load4(from + j);
        take_row(&first);
        if (!row_is_ready(&first)) continue;
      } else drop_row(&first);
      write_row(&first, smooth[waiting++]);
      if (waiting < LANES && first.out < height) continue;
      into_lanes(smooth, width, lanes);
      v8 narrow[SIDE];
      blur_rows_kept(lanes, narrow, width, window, columns);
      for (int n = 0; n < waiting; n++) {
        float *ring = ring_row(&second, second.in);
        for (int j = 0; j < SIDE; j++) ring[j] = narrow[j][n];
        take_row(&second);
        if (!row_is_ready(&second)) continue;
        for (; wanted < SIDE && kept_index(wanted, height) == second.out; wanted++) {
          write_row(&second, kept[wanted]);
          second.out--;
        }
        second.out++;
      }
      waiting = 0;
    }
  }
  while (second.out < height) {
    drop_row(&second);
    for (; wanted < SIDE && kept_index(wanted, height) == second.out; wanted++) {
      write_row(&second, kept[wanted]);
      second.out--;
    }
    second.out++;
  }
  write_hash();
  return quality_of();
}
