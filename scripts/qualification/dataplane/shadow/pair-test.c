// Exercise the actual handoff with short-lived, repeatedly reused rows.
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <string.h>
#include "gfw_pair.h"

static gfw_pair_slot slot;
static unsigned stop;
static uint32_t ids[512];
static gfw_tx_ring ring={.ids=ids,.size=512};

static void *consumer(void *arg)
{
  uint32_t count=*(uint32_t *)arg;
  for (uint32_t at=0;at<count;) {
    uint32_t part[121];
    uint32_t n=gfw_tx_pop(&ring,part,121);
    if (!n) sched_yield();
    assert(n<=121 && at+n<=count);
    for (unsigned j=0;j<n;j++,at++) assert(part[j]==(at^0xfdeac890u));
  }
  return NULL;
}

static void check_ring(void)
{
  uint32_t in[512],out[512];
  for (unsigned i=0;i<512;i++) in[i]=i;
  ring.head=ring.tail=UINT64_MAX-237;
  assert(!gfw_tx_pop(&ring,out,512));
  assert(!gfw_tx_push(&ring,in,513));
  assert(gfw_tx_push(&ring,in,256));
  assert(gfw_tx_push(&ring,in+256,256));
  assert(!gfw_tx_push(&ring,in,1));
  assert(gfw_tx_pop(&ring,out,3)==3);
  assert(!gfw_tx_push(&ring,in,4));
  assert(gfw_tx_pop(&ring,out+3,509)==509);
  assert(!memcmp(in,out,sizeof in));
  assert(ring.head==ring.tail);
  pthread_t reader;
  uint32_t count=2000003;
  assert(!pthread_create(&reader,NULL,consumer,&count));
  for (uint32_t at=0;at<count;) {
    unsigned n=1+(at*37u)%256;
    if (n>count-at) n=count-at;
    for (unsigned i=0;i<n;i++) in[i]=(at+i)^0xfdeac890u;
    while (!gfw_tx_push(&ring,in,n)) sched_yield();
    at+=n;
  }
  assert(!pthread_join(reader,NULL));
  assert(ring.head==ring.tail && !gfw_tx_pop(&ring,out,512));
}

typedef struct {
  uint64_t serial;
  uint64_t check[8];
} work;

static void inspect(work *w)
{
  for (unsigned i=0;i<8;i++) {
    assert(w->check[i]==w->serial+i);
    w->check[i]=~(w->serial+i);
  }
}

static void *poll_worker(void *arg)
{
  (void)arg;
  while (!__atomic_load_n(&stop,__ATOMIC_ACQUIRE)) {
    work *w=gfw_pair_claim(&slot);
    if (!w) continue;
    inspect(w);
    gfw_pair_finish(&slot);
  }
  return NULL;
}

static void check_mailbox(void)
{
  work rows[2]={{0}};
  // Withdrawal and completed jobs have different semantics for the owner.
  assert(!gfw_pair_claim(&slot));
  gfw_pair_offer(&slot,rows);
  assert(gfw_pair_join(&slot));
  assert(!gfw_pair_claim(&slot));
  gfw_pair_offer(&slot,rows+1);
  assert(gfw_pair_claim(&slot)==rows+1);
  assert(!gfw_pair_claim(&slot));
  gfw_pair_finish(&slot);
  assert(!gfw_pair_join(&slot));

  pthread_t helper;
  assert(!pthread_create(&helper,NULL,poll_worker,NULL));
  unsigned helped=0;
  for (unsigned seq=1;seq<=100000;seq++) {
    work *w=rows+(seq&1);
    w->serial=seq;
    for (unsigned i=0;i<8;i++) w->check[i]=seq+i;
    gfw_pair_offer(&slot,w);
    if (seq%1000==0) {
      // Deterministically exercise a claimed job, even on a single CPU.
      while (__atomic_load_n(&slot.state,__ATOMIC_ACQUIRE)==GFW_OFFER) sched_yield();
    }
    if (gfw_pair_join(&slot)) inspect(w);
    else helped++;
    assert(w->serial==seq);
    for (unsigned i=0;i<8;i++) assert(w->check[i]==~((uint64_t)seq+i));
  }
  __atomic_store_n(&stop,1,__ATOMIC_RELEASE);
  assert(!pthread_join(helper,NULL));
  assert(helped>=100 && slot.state==GFW_FREE);
}

static void check_shards(void)
{
  uint8_t row[256]={0}, rev[256]={0};
  uint8_t seen[16384]={0};
  rev[1]=1;
  for (unsigned v=4;v<=6;v+=2) {
    for (unsigned p=6;p<=17;p+=11) {
      row[2]=rev[2]=v;row[3]=rev[3]=p;
      for (unsigned i=0;i<32;i++) {
        uint8_t b=v==4 && (i%16)>=4 ? 0:(uint8_t)(9*i+1);
        row[8+i]=rev[8+(i^16)]=b;
      }
      for (unsigned port=0;port<=65535;port++) {
        row[40]=rev[42]=port>>8;row[41]=rev[43]=port;
        row[42]=rev[40]=0;row[43]=rev[41]=53;
        uint32_t hash=2166136261u;
        uint8_t tuple[38]={v,p};
        memcpy(tuple+2,row+8,36);
        for (unsigned i=0;i<sizeof tuple;i++) hash=(hash^tuple[i])*16777619u;
        unsigned bucket=hash%16384,shard=gfw_pair_shard(row);
        assert(shard==bucket%2 && shard==gfw_pair_shard(rev));
        if (seen[bucket]) assert(seen[bucket]==shard+1);
        seen[bucket]=shard+1;
      }
    }
  }
  row[3]=1;
  assert(!gfw_pair_shard(row));
}

int main(void)
{
  check_shards();
  check_mailbox();
  check_ring();
  return 0;
}
