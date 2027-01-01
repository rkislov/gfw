// Isolated direct.py and rate.c DNS only. Load the normal nDPI path into a
// separate process. Replay the inside IP bytes, in original WAL order, with
// the same monotonic time and the same policy image as the native workers.
#ifdef GFW_NATIVE_LAB
#error "Reference replay must use the nDPI build"
#endif
#include <stdio.h>
#include <inttypes.h>
#include <arpa/inet.h>
#include "gfw_l7.h"

typedef struct {
    const char *rule;
    unsigned src, dst, side, action;
} expectation;

static const expectation cases[] = {
    {"dns-wan",      8044, 53,   0, 2},
    {"dns-lan",      53,   8044, 1, 1},
    {"dns-deny-wan", 8045, 53,   0, 3},
    {"dns-wan",      8053, 53,   0, 2},
    {"dns-deny-lan", 53,   8053, 1, 3},
};

typedef struct {
    uint64_t seq,ms;
    uint8_t tag[8], seen[64];
} replay;

static int compare(unsigned i, char *line, replay *last, int routed, int load)
{
    char *end;
    unsigned long seq=strtoul(line,&end,10);
    if (seq<=last->seq || seq>=UINT64_MAX || *end!=' ' ||
        (load ? seq<=5 : seq!=i+1)) return 0;
    last->seq=seq;
    uint64_t ms=strtoull(end+1,&end,10);
    if (!ms || ms<last->ms || ms==UINT64_MAX || *end!=' ') return 0;
    last->ms=ms;
    uint8_t sample[193+1428];
    const char *hex=end+1, *digits="0123456789abcdef";
    size_t n=strcspn(hex,"\n");
    if (strcmp(hex+n,"\n") || (n&1) || n>2*sizeof(sample) || n<2*(193+28)) return 0;
    for (size_t j=0;j<n;j+=2) {
        const char *hi=strchr(digits,hex[j]), *lo=strchr(digits,hex[j+1]);
        if (!hi || !lo) return 0;
        sample[j/2]=(uint8_t)(((hi-digits)<<4)|(lo-digits));
    }
    const uint8_t *pre=sample+65, *ip=sample+193;
    size_t length=n/2-193;
    expectation want_case;
    unsigned flow=0;
    if (load) {
        if (sample[0]>1 || length!=1428) return 0;
        unsigned reply=sample[0];
        flow=gfw_ndpi_be16(ip+20+2*reply)-20000u;
        if (flow>=64 || last->seen[flow]!=reply) return 0;
        last->seen[flow]++;
        const uint8_t *dns=ip+28;
        char id[9];
        snprintf(id,sizeof(id),"%08x",flow);
        if (!i) memcpy(last->tag,dns+22,8);
        if (gfw_ndpi_be16(dns) || (dns[2]>>7)!=reply || dns[12]!=8 ||
            memcmp(dns+13,id,8) || dns[21]!=8 || memcmp(dns+22,last->tag,8) ||
            memcmp(dns+30,"\005audit\007example",15)) return 0;
        for (unsigned j=0;j<8;j++)
            if (!last->tag[j] || !strchr(digits,last->tag[j])) return 0;
        want_case=cases[reply];
        if (reply) want_case.dst=20000+flow;
        else want_case.src=20000+flow;
    } else want_case=cases[i];
    unsigned side=want_case.side;
    const char *src=routed ? "10.50.0.2":"192.0.2.2";
    const char *dst=routed ? (!load && i==2?"10.2.0.16":"10.2.0.15") :
                             (!load && i==2?"198.51.100.3":"198.51.100.2");
    struct in_addr a,b;
    uint8_t row[256]={0}, want[128]={0};
    row[1]=side;
    strcpy((char *)row+48,want_case.rule);
    if (sample[0]!=side || memcmp(sample+1,row+48,64) ||
        ip[0]!=0x45 || ip[9]!=17 || gfw_ndpi_be16(ip+2)!=length ||
        gfw_ndpi_be16(ip+24)!=length-20 ||
        inet_pton(AF_INET,side?dst:src,&a)!=1 || inet_pton(AF_INET,side?src:dst,&b)!=1 ||
        memcmp(ip+12,&a,4) || memcmp(ip+16,&b,4) ||
        gfw_ndpi_be16(ip+20)!=want_case.src || gfw_ndpi_be16(ip+22)!=want_case.dst) return 0;

    gfw_l7_apply(ip,length,ms,row);
    want[0]=want_case.action;
    want[1]=1; // Second group matches too, and must never override the first.
    strcpy((char *)want+4,"DNS");
    strcpy((char *)want+68,side?"DNS lan":"DNS wan");
    int same=!memcmp(pre,row+128,128) && !memcmp(pre,want,128);
    if (load && same) {
        printf("%lu\t%s\t%s\t%u\t%u\tegress\tDNS\tDNS %s\t%s\t1\t%.8s%08x\n",
               seq,want_case.rule,side?"lan":"wan",want_case.src,want_case.dst,
               side?"lan":"wan",side?"allow":"log",last->tag,flow);
        return 1;
    }
    fprintf(stderr,"L7 serial=%lu rule=%s native=%.64s/%u/%u/%.60s ndpi=%.64s/%u/%u/%.60s match=%d\n",
           seq,want_case.rule,pre+4,pre[0],pre[1],pre+68,
           row+132,row[128],row[129],row+196,same);
    return same;
}

int main(int argc,char **argv)
{
    if (argc!=3) return 2;
    int load=!strcmp(argv[2],"rate");
    if (!load && strcmp(argv[2],"0") && strcmp(argv[2],"1")) return 2;
    static uint8_t image[(4<<20)+1];
    FILE *f=fopen(argv[1],"rb");
    if (!f) return 2;
    size_t size=fread(image,1,sizeof(image),f);
    if (ferror(f) || fclose(f)) return 2;
    const char *error=gfw_l7_load(image,size,2);
    if (error) { fprintf(stderr,"nDPI replay: %s\n",error); return 2; }
    char line[4096];
    replay last={0};
    unsigned count=0, total=load ? 128:sizeof(cases)/sizeof(cases[0]);
    for (unsigned i=0;i<total;i++) {
        if (!fgets(line,sizeof(line),stdin) || !compare(i,line,&last,argv[2][0]=='1',load))
            fprintf(stderr,"L7 missing, malformed or divergent record %u\n",i+1);
        else count++;
    }
    int ok=count==total && fgetc(stdin)==EOF && !ferror(stdin);
    gfw_l7_free(gfw_l7_live);
    return ok?0:1;
}
