#ifndef GFW_SHADOW_TCP_H
#define GFW_SHADOW_TCP_H

// Observation only, after gfw_shadow.h. One caller-locked, calloc'ed table
// per symmetric shard. Swap out all tables together with the immutable GFS2
// image and its HS database while workers are stopped. Never reuse streams
// across policies. Input is contiguous IPv4, with no Ethernet prefix.
enum {
  GFW_TCP_BUCKETS = 256, GFW_TCP_WAYS = 4, GFW_TCP_IDLE_MS = 120000,
  GFW_TCP_DATA = 1460, GFW_TCP_TAIL = 63
};
enum { GFW_TCP_SYN = 1, GFW_TCP_SYN_ACK, GFW_TCP_OPEN, GFW_TCP_BAD };

typedef struct {
  // All sequence arithmetic is modulo 2^32. Outstanding data < 2^31.
  uint32_t next, acked;
  uint16_t used, last_size;
  uint8_t fin, last_flags;
  uint8_t data[GFW_TCP_TAIL + GFW_TCP_DATA];
} gfw_shadow_tcp_half;

typedef struct {
  uint64_t endpoint[2], seen_ms;
  uint8_t phase, initiator, side;
  gfw_shadow_tcp_half half[2];
} gfw_shadow_tcp_flow;

typedef struct {
  uint64_t checked, unsupported, created, expired, full, missing, invalid;
  uint64_t replays, gaps, overlaps, bad_ack, wrong_side, handshake, ambiguous;
  uint64_t fin, rst, closed, prefilter_errors;
} gfw_shadow_tcp_stats;

typedef struct {
  gfw_shadow_tcp_stats stats;
  gfw_shadow_tcp_flow buckets[GFW_TCP_BUCKETS][GFW_TCP_WAYS];
} gfw_shadow_tcp_table;

_Static_assert (sizeof (gfw_shadow_tcp_table) <= 3200 * 1024, "TCP shard memory budget");

// Canonical IPv4/TCP key. The table stores both complete endpoints. A hash
// collision can only fill a bucket, never share history between two flows.
static inline uint64_t
gfw_shadow_tcp_key (const uint8_t *ip, const uint8_t *tcp, uint64_t key[2], unsigned *dir)
{
  uint64_t src = ((uint64_t) gfw_shadow_u32 (ip + 12) << 16) | gfw_shadow_u16 (tcp);
  uint64_t dst = ((uint64_t) gfw_shadow_u32 (ip + 16) << 16) | gfw_shadow_u16 (tcp + 2);
  *dir = src > dst;
  key[*dir] = src;
  key[1 - *dir] = dst;
  uint64_t h = key[0] * UINT64_C(0x9e3779b97f4a7c15) ^ key[1];
  h = (h ^ (h >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  h = (h ^ (h >> 27)) * UINT64_C(0x94d049bb133111eb);
  return h ^ (h >> 31);
}

static inline unsigned
gfw_shadow_tcp_shard (const uint8_t *ip, size_t n, unsigned shards)
{
  if (!ip || n < 20 || shards <= 1) return 0;
  unsigned off = (ip[0] & 15u) * 4, dir;
  uint64_t key[2];
  if (off < 20 || n < off + 4) return 0;
  return (unsigned) ((gfw_shadow_tcp_key (ip, ip + off, key, &dir) >> 32) % shards);
}

static inline int
gfw_shadow_tcp_unsupported (gfw_shadow_tcp_table *t, gfw_shadow_tcp_flow *f, uint64_t *reason)
{
  // Once bytes or the stream identity are ambiguous, later segments must
  // not be counted as clean just because they land on a familiar sequence.
  if (f) f->phase = GFW_TCP_BAD;
  t->stats.unsupported++;
  (*reason)++;
  return 0;
}

// Inspect exactly those occurrences whose final byte arrived in this
// segment. HS is a candidate filter over tail + payload, never a verdict.
static inline int
gfw_shadow_tcp_content (gfw_shadow_tcp_half *d, const gfw_shadow_policy *p,
                        const uint8_t *data, unsigned size, uint16_t src, uint16_t dst,
                        unsigned worker, gfw_shadow_prefilter filter, void *db, uint64_t *hits)
{
  unsigned keep = d->used < GFW_TCP_TAIL ? d->used : GFW_TCP_TAIL;
  memmove (d->data, d->data + d->used - keep, keep);
  memcpy (d->data + keep, data, size);
  d->used = keep + size;
  uint64_t candidates = UINT64_MAX;
  int ok = !filter || filter (db, worker, d->data, d->used, &candidates);
  if (!ok) candidates = UINT64_MAX;
  candidates &= p->tcp;
  while (candidates) {
    unsigned i = (unsigned) __builtin_ctzll (candidates);
    candidates &= candidates - 1;
    const gfw_shadow_rule *r = &p->rules[i];
    if ((r->src && r->src != src) || (r->dst && r->dst != dst)) continue;
    unsigned start = keep >= r->size ? keep - r->size + 1 : 0;
    if (gfw_shadow_contains (d->data + start, d->used - start, r))
      *hits |= UINT64_C(1) << i;
  }
  return ok ? 1 : -1;
}

// Optional observation of *new* initiator bytes after TCP checks. The
// borrowed payload is valid only for this packet. A SYN reusing a slot
// resets the application parser even when the previous flow expired.
typedef struct {
  const uint8_t *data;
  unsigned slot, size, created, closed;
  // Verified initiator retransmissions never re-enter application parsers.
  // 1 repeats the latest segment, 2 has older, byte-identical history.
  unsigned replay,reply_size;
} gfw_tcp_observation;

// Optional application-owned history. 'back' counts from the next
// expected sequence number to the start of a wholly received segment.
typedef int (*gfw_tcp_history)(const void *ctx,unsigned slot,uint32_t back,const uint8_t *data,unsigned n);

// 1: complete comparison, 0: unsupported, -1: HS failed but hits and
// stream state still reflect the complete scalar comparison. This bounded
// observer requires an in-order handshake and data, no TFO, URG, fragments
// or reassembly across holes. It does not validate checksums or TCP options.
static inline int
gfw_shadow_tcp_observe_history (gfw_shadow_tcp_table *table, const gfw_shadow_policy *policy,
                     const uint8_t *ip, size_t n, unsigned side, uint64_t now_ms,
                     unsigned worker, gfw_shadow_prefilter prefilter, void *db, uint64_t *hits,
                     gfw_tcp_observation *obs,gfw_tcp_history history,const void *ctx)
{
  enum { FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16, URG = 32 };
  if (hits) *hits = 0;
  if (obs) memset(obs,0,sizeof *obs);
  if (!table) return 0;
  gfw_shadow_tcp_stats *s = &table->stats;
  if ((!obs && (!policy || !policy->tcp)) || !hits || side > 1 || !ip || n < 20 ||
      ip[0] >> 4 != 4 || ip[9] != 6 || (ip[6] & 0xbf) || ip[7])
    return gfw_shadow_tcp_unsupported (table, NULL, &s->invalid);
  unsigned off = (ip[0] & 15u) * 4, len = gfw_shadow_u16 (ip + 2);
  if (off < 20 || n < off + 4 || len < off + 4)
    return gfw_shadow_tcp_unsupported (table, NULL, &s->invalid);
  const uint8_t *tcp = ip + off;
  uint64_t key[2];
  unsigned dir;
  uint64_t hash = gfw_shadow_tcp_key (ip, tcp, key, &dir);
  gfw_shadow_tcp_flow *bucket = table->buckets[hash % GFW_TCP_BUCKETS];
  gfw_shadow_tcp_flow *f = NULL, *empty = NULL;
  for (unsigned i = 0; i < GFW_TCP_WAYS; i++) {
    gfw_shadow_tcp_flow *e = bucket + i;
    if (e->phase && now_ms >= e->seen_ms && now_ms - e->seen_ms >= GFW_TCP_IDLE_MS) {
      e->phase = 0;
      s->expired++;
    }
    if (!e->phase) empty = e;
    else if (e->endpoint[0] == key[0] && e->endpoint[1] == key[1]) f = e;
  }
  if (f && f->phase == GFW_TCP_BAD)
    return gfw_shadow_tcp_unsupported (table, f, &s->ambiguous);
  if (f && (side ^ dir) != f->side)
    return gfw_shadow_tcp_unsupported (table, f, &s->wrong_side);
  if (len > n || len < off + 20 || key[0] == key[1] || !gfw_shadow_u16 (tcp) ||
      !gfw_shadow_u16 (tcp + 2) || (tcp[12] & 15))
    return gfw_shadow_tcp_unsupported (table, f, &s->invalid);
  unsigned head = (tcp[12] >> 4) * 4, flags = tcp[13];
  if (head < 20 || len < off + head || len - off - head > GFW_TCP_DATA || (flags & URG))
    return gfw_shadow_tcp_unsupported (table, f, &s->invalid);
  unsigned size = len - off - head;
  uint32_t seq = gfw_shadow_u32 (tcp + 4), ack = gfw_shadow_u32 (tcp + 8);
  int result = 1;
  if (flags & SYN) {
    if (size || (flags & (RST | FIN | PSH)))
      return gfw_shadow_tcp_unsupported (table, f, &s->handshake);
    if (!f) {
      if (flags & ACK) return gfw_shadow_tcp_unsupported (table, NULL, &s->missing);
      if (!empty) return gfw_shadow_tcp_unsupported (table, NULL, &s->full);
      f = empty;
      memset (f, 0, sizeof (*f));
      memcpy (f->endpoint, key, sizeof key);
      f->phase = GFW_TCP_SYN;
      f->initiator = dir;
      f->side = side ^ dir;
      f->half[dir].next = seq + 1;
      if (obs) obs->created=1;
      s->created++;
    } else if (f->phase == GFW_TCP_OPEN || !!(flags & ACK) != (dir != f->initiator)) {
      return gfw_shadow_tcp_unsupported (table, f, &s->handshake);
    } else if ((flags & ACK) && ack != f->half[1-dir].next) {
      return gfw_shadow_tcp_unsupported (table, f, &s->bad_ack);
    } else if ((flags & ACK) && f->phase == GFW_TCP_SYN) {
      f->phase = GFW_TCP_SYN_ACK;
      f->half[dir].next = seq + 1;
    } else if (f->half[dir].next != seq + 1) {
      return gfw_shadow_tcp_unsupported (table, f, &s->handshake);
    } else s->replays++;
    goto checked;
  }
  if (!f) return gfw_shadow_tcp_unsupported (table, NULL, &s->missing);
  gfw_shadow_tcp_half *d = &f->half[dir], *peer = &f->half[1-dir];
  if (flags & RST) {
    if (size || (flags & (FIN | PSH)) ||
        (f->phase == GFW_TCP_SYN ? (dir == f->initiator || !(flags & ACK)) : seq != d->next) ||
        ((flags & ACK) && ack != peer->next))
      return gfw_shadow_tcp_unsupported (table, f, &s->invalid);
    f->phase = 0;
    s->rst++;
    goto checked;
  }
  if (!(flags & ACK)) return gfw_shadow_tcp_unsupported (table, f, &s->invalid);
  if (f->phase != GFW_TCP_OPEN) {
    if (f->phase != GFW_TCP_SYN_ACK || dir != f->initiator || seq != d->next || ack != peer->next)
      return gfw_shadow_tcp_unsupported (table, f, &s->handshake);
    f->phase = GFW_TCP_OPEN;
    d->acked = seq;
    peer->acked = ack;
  }
  if (ack - peer->acked > peer->next - peer->acked)
    return gfw_shadow_tcp_unsupported (table, f, &s->bad_ack);
  peer->acked = ack;
  if (seq != d->next) {
    // Exactly the previous segment, including any FIN, with the same
    // payload. The generic scanner retains only the previous segment.
    if ((size || (flags & FIN)) && size == d->last_size && flags == d->last_flags &&
        seq + size + !!(flags & FIN) == d->next &&
        !memcmp (d->data + d->used - size, tcp + head, size)) {
      if (obs && size && dir==f->initiator) obs->replay=1;
      s->replays++;
      goto checked;
    }
    // Older, fully covered request bytes can be proved identical using
    // the parser's existing buffer. Never splice in a new tail or replay
    // bytes through the parser. Other consumers retain strict rejection.
    uint32_t back=d->next-seq;
    if (history && obs && !policy && dir==f->initiator && !d->fin && size && back>size &&
        (flags==ACK || flags==(ACK|PSH)) &&
        history(ctx,(hash%GFW_TCP_BUCKETS)*GFW_TCP_WAYS+(unsigned)(f-bucket),back,tcp+head,size)) {
      obs->replay=2;
      s->replays++;
      goto checked;
    }
    return gfw_shadow_tcp_unsupported (table, f,
        seq - d->next < UINT32_C(0x80000000) ? &s->gaps : &s->overlaps);
  }
  if (size || (flags & FIN)) {
    if (d->fin || d->next - d->acked + size + !!(flags & FIN) >= UINT32_C(0x80000000))
      return gfw_shadow_tcp_unsupported (table, f, &s->ambiguous);
    if (size) {
      if (policy)
        result = gfw_shadow_tcp_content (d, policy, tcp + head, size, gfw_shadow_u16 (tcp),
                                        gfw_shadow_u16 (tcp + 2), worker, prefilter, db, hits);
      else {
        memcpy(d->data,tcp+head,size);
        d->used=size;
      }
      if (obs && dir==f->initiator) {
        obs->data=tcp+head;
        obs->size=size;
      } else if (obs) obs->reply_size=size;
      if (result < 0) s->prefilter_errors++;
    }
    d->last_size = size;
    d->last_flags = flags;
    d->next += size + !!(flags & FIN);
    if (flags & FIN) {
      d->fin = 1;
      s->fin++;
    }
  }
  if (d->fin && peer->fin && d->next == d->acked && peer->next == peer->acked) {
    f->phase = 0;
    s->closed++;
  }
checked:
  if (obs) {
    obs->slot=(hash%GFW_TCP_BUCKETS)*GFW_TCP_WAYS+(unsigned)(f-bucket);
    obs->closed=!f->phase;
  }
  if (now_ms > f->seen_ms) f->seen_ms = now_ms;
  s->checked++;
  return result;
}

static inline int
gfw_shadow_tcp_observe (gfw_shadow_tcp_table *table, const gfw_shadow_policy *policy,
                     const uint8_t *ip, size_t n, unsigned side, uint64_t now_ms,
                     unsigned worker, gfw_shadow_prefilter prefilter, void *db, uint64_t *hits,
                     gfw_tcp_observation *obs)
{
  return gfw_shadow_tcp_observe_history(table,policy,ip,n,side,now_ms,worker,prefilter,db,hits,obs,NULL,NULL);
}

static inline int
gfw_shadow_tcp_scan (gfw_shadow_tcp_table *table, const gfw_shadow_policy *policy,
                     const uint8_t *ip, size_t n, unsigned side, uint64_t now_ms,
                     unsigned worker, gfw_shadow_prefilter prefilter, void *db, uint64_t *hits)
{
  return gfw_shadow_tcp_observe(table,policy,ip,n,side,now_ms,worker,prefilter,db,hits,NULL);
}

#endif
