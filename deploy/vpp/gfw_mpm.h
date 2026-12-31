#ifndef GFW_MPM_H
#define GFW_MPM_H

// Aho-Corasick for arbitrary byte strings. Two roots (exact and ASCII
// caseless) share an immutable arena. Only branching states get a dense
// dispatch table. Pattern IDs are independent of terminal states.
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

enum { GFW_MP_NOCASE=1, GFW_MP_MAX_NODES=2097152, GFW_MP_MAX_IDS=65536 };
typedef struct {
  uint32_t first, sibling, fail, suffix, emit, dense;
  uint8_t byte;
} gfw_mp_node;
typedef struct { uint32_t id, next; } gfw_mp_output;
typedef struct {
  gfw_mp_node *nodes;
  gfw_mp_output *out;
  uint32_t (*table)[256];
  uint32_t used, capacity, count, limit, tables;
  unsigned active, ready;
} gfw_mp;
typedef struct { uint64_t off; uint32_t at[2]; } gfw_mp_stream;
typedef void (*gfw_mp_hit)(void *, uint32_t, uint64_t);

static inline uint8_t
gfw_fold(uint8_t c)
{
  return (c>='A' && c<='Z') ? (uint8_t)(c+32) : c;
}

static inline void
gfw_mp_free(gfw_mp *m)
{
  free(m->nodes); free(m->out); free(m->table);
  memset(m,0,sizeof *m);
}

// Build only in a fresh arena. Discard the whole candidate on any error.
static inline int
gfw_mp_init(gfw_mp *m, unsigned patterns)
{
  if (!m || m->nodes || m->out || !patterns || patterns>GFW_MP_MAX_IDS) return 0;
  m->out=calloc(patterns+1,sizeof *m->out);
  m->nodes=calloc(256,sizeof *m->nodes);
  if (!m->out || !m->nodes) { gfw_mp_free(m); return 0; }
  m->capacity=256; m->limit=patterns; m->used=3;
  return 1;
}

static inline uint32_t
gfw_mp_edge(const gfw_mp *m, uint32_t s, uint8_t c)
{
  const gfw_mp_node *p=m->nodes+s;
  if (p->dense) return m->table[p->dense-1][c];
  for (uint32_t j=p->first;j;j=m->nodes[j].sibling)
    if (m->nodes[j].byte==c) return j;
  return 0;
}

static inline int
gfw_mp_add(gfw_mp *m, const uint8_t *p, size_t n, unsigned flags, uint32_t id)
{
  if (!m || !p || !n || n>65535 || flags>1 || m->ready || m->count>=m->limit) return 0;
  uint32_t s=1+flags;
  for (size_t i=0;i<n;i++) {
    uint8_t c=flags ? gfw_fold(p[i]):p[i];
    uint32_t j=gfw_mp_edge(m,s,c);
    if (!j) {
      if (m->used==m->capacity) {
        if (m->capacity>=GFW_MP_MAX_NODES) return 0;
        void *v=realloc(m->nodes,m->capacity*2*sizeof *m->nodes);
        if (!v) return 0;
        m->nodes=v; m->capacity*=2;
      }
      j=m->used++;
      m->nodes[j]=(gfw_mp_node){ .byte=c, .sibling=m->nodes[s].first };
      m->nodes[s].first=j;
    }
    s=j;
  }
  m->out[++m->count]=(gfw_mp_output){id,m->nodes[s].emit};
  m->nodes[s].emit=m->count;
  m->active|=1u<<flags;
  return 1;
}

static inline int
gfw_mp_finish(gfw_mp *m)
{
  if (!m || m->ready || m->table || !m->count || m->count!=m->limit) return 0;
  unsigned tables=0;
  for (unsigned i=1;i<m->used;i++) {
    unsigned degree=0;
    for (uint32_t j=m->nodes[i].first;j;j=m->nodes[j].sibling) degree++;
    if (degree>=10 || i<=2) m->nodes[i].dense=++tables;
  }
  if (tables>32768) return 0;
  m->table=calloc(tables,sizeof *m->table);
  if (!m->table) return 0;
  m->tables=tables;
  for (unsigned i=1;i<m->used;i++) {
    unsigned d=m->nodes[i].dense;
    if (d) for (uint32_t j=m->nodes[i].first;j;j=m->nodes[j].sibling)
      m->table[d-1][m->nodes[j].byte]=j;
  }
  uint32_t *bfs=malloc(m->used*sizeof *bfs);
  if (!bfs) return 0;
  unsigned head=0,tail=0;
  bfs[tail++]=1; bfs[tail++]=2;
  while (head<tail) {
    uint32_t s=bfs[head++];
    for (uint32_t j=m->nodes[s].first;j;j=m->nodes[j].sibling) {
      gfw_mp_node *p=&m->nodes[j];
      uint32_t f=m->nodes[s].fail;
      if (!f) f=s;
      else {
        uint32_t k;
        while (!(k=gfw_mp_edge(m,f,p->byte)) && f>2) f=m->nodes[f].fail;
        if (k) f=k;
      }
      p->fail=f;
      p->suffix=m->nodes[f].emit ? f : m->nodes[f].suffix;
      bfs[tail++]=j;
    }
  }
  // Resolve failures for the hot branching states once. Breadth-first
  // order guarantees every shorter dense failure row is already complete.
  // Leaves and narrow states keep the sparse representation.
  for (unsigned i=0;i<tail;i++) {
    uint32_t s=bfs[i], dense=m->nodes[s].dense;
    if (!dense) continue;
    uint32_t *row=m->table[dense-1];
    for (unsigned c=0;c<256;c++) {
      if (row[c]) continue;
      if (s<=2) { row[c]=s; continue; }
      uint32_t f=m->nodes[s].fail;
      while (!(row[c]=gfw_mp_edge(m,f,(uint8_t)c))) f=m->nodes[f].fail;
    }
  }
  free(bfs);
  m->ready=1;
  return 1;
}

// Cursor belongs to one ordered stream and one database generation.
// Zero it for a datagram, gap, flow reset or policy replacement. Callback
// offsets are exclusive, relative to the beginning of that stream.
static inline int
gfw_mp_scan(const gfw_mp *m, gfw_mp_stream *st, const uint8_t *p, size_t n,
            gfw_mp_hit hit, void *ctx)
{
  if (!m || !m->ready || !st || !hit || (n && !p) || n>UINT64_MAX-st->off ||
      st->at[0]>=m->used || st->at[1]>=m->used) return 0;
  unsigned begin=!(m->active&1), end=(m->active&2) ? 2 : 1;
  for (size_t i=0;i<n;i++) {
    for (unsigned a=begin;a<end;a++) {
      uint8_t c=a ? gfw_fold(p[i]):p[i];
      uint32_t s=st->at[a] ? st->at[a] : a+1;
      uint32_t j;
      while (!(j=gfw_mp_edge(m,s,c))) s=m->nodes[s].fail;
      st->at[a]=j;
      for (;j;j=m->nodes[j].suffix)
        for (uint32_t k=m->nodes[j].emit;k;k=m->out[k].next)
          hit(ctx,m->out[k].id,st->off+i+1);
    }
  }
  st->off+=n;
  return 1;
}
#endif
