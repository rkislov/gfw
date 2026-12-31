// Isolated test namespace only. A successful bind is a prerequisite,
// not proof of traffic. Never attach/replace an XDP program or redirect
// packets. One socket per queue; socket close releases the transient UMEM.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/if_xdp.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

static int probe(const char *port, unsigned q, unsigned chunk, int control)
{
    const size_t size=2u<<20;
    unsigned ring=256;
    int fd=socket(AF_XDP,SOCK_RAW|SOCK_CLOEXEC,0);
    if (fd<0) {perror("AF_XDP");return 1;}
    void *p=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_HUGETLB|MAP_POPULATE,-1,0);
    if (p==MAP_FAILED) {perror("HugeTLB");close(fd);return 1;}
    struct xdp_umem_reg umem={.addr=(uintptr_t)p,.len=size,.chunk_size=chunk,
        .headroom=chunk==4096?0:chunk==2304?256:128,
        .flags=chunk==4096?0:XDP_UMEM_UNALIGNED_CHUNK_FLAG};
    struct sockaddr_xdp a={.sxdp_family=AF_XDP,.sxdp_ifindex=if_nametoindex(port),
        .sxdp_flags=(control?XDP_COPY:XDP_ZEROCOPY)|XDP_USE_NEED_WAKEUP,.sxdp_queue_id=q};
    struct xdp_options opt={0};
    socklen_t len=sizeof opt;
    const char *reason=NULL;
    if (!a.sxdp_ifindex) reason="ifindex";
    else if (setsockopt(fd,SOL_XDP,XDP_UMEM_REG,&umem,sizeof umem)) reason="umem";
    else if (setsockopt(fd,SOL_XDP,XDP_UMEM_FILL_RING,&ring,sizeof ring) ||
             setsockopt(fd,SOL_XDP,XDP_UMEM_COMPLETION_RING,&ring,sizeof ring) ||
             setsockopt(fd,SOL_XDP,XDP_RX_RING,&ring,sizeof ring) ||
             setsockopt(fd,SOL_XDP,XDP_TX_RING,&ring,sizeof ring)) reason="rings";
    else if (bind(fd,(struct sockaddr *)&a,sizeof a)) reason="bind";
    else if (getsockopt(fd,SOL_XDP,XDP_OPTIONS,&opt,&len)) reason="options";
    else if (len!=sizeof opt || !!(opt.flags&XDP_OPTIONS_ZEROCOPY)!=!control) {errno=ENOTSUP;reason="unexpected mode";}
    int err=errno;
    close(fd);
    munmap(p,size);
    printf("%s queue=%u chunk=%u requested=%s XDP_OPTIONS_ZEROCOPY=%d step=%s errno=%d\n",
           port,q,chunk,control?"control-copy":"zero-copy",!!(opt.flags&XDP_OPTIONS_ZEROCOPY),reason?reason:"ok",reason?err:0);
    return !!reason;
}

int main(int argc,char **argv)
{
    int control=argc==4 && !strcmp(argv[3],"--copy-control");
    if ((!control && argc!=3) || !getenv("GFW_AUDIT_LAB") || strcmp(getenv("GFW_AUDIT_LAB"),"isolated") ||
        if_nametoindex("eth1") || if_nametoindex("eth0") ||
        !if_nametoindex("lanp") || !if_nametoindex("wanp")) return 2;
    unsigned n=atoi(argv[1]), chunk=atoi(argv[2]);
    if (n<1 || n>8 || (chunk!=4096 && chunk!=2048 && chunk!=2304)) return 2;
    int rc=0;
    for (unsigned q=0;q<n;q++) {
        rc|=probe("lanp",q,chunk,control);
        rc|=probe("wanp",q,chunk,control);
    }
    return rc;
}
