#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>
#include <limits.h>

#define FILE_BYTES (256ULL*1024*1024)
#define SEQ_BLOCK (1024*1024)
#define RAND_BLOCK 4096
#define RAND_OPS 1024
#define POOL_BYTES (8*1024*1024)
#define RESERVE_BYTES (1024ULL*1024*1024)
#define NS 1000000000ULL
static uint64_t deadline;
#ifdef __ANDROID__
static char cleanup_dir[PATH_MAX], cleanup_pid[PATH_MAX], cleanup_payload[PATH_MAX];
static volatile sig_atomic_t owns_payload;
static void cleanup(void){
    if(owns_payload)unlink(cleanup_payload);
    unlink(cleanup_pid);
    rmdir(cleanup_dir);
}
static void on_signal(int sig){cleanup();_exit(128+sig);}
#endif
static uint64_t stamp(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)!=0) return 0;
    return (uint64_t)t.tv_sec*NS+(uint64_t)t.tv_nsec;
}
static void finish(const char *reason) { printf("WT_DONE\t%s\n",reason); }
static void fail(const char *kind,int trial,const char *reason,int error) {
    printf("WT_TRIAL\t%s\t%d\t%s\t%d\n",kind,trial,reason,error);
}
// Verify that the tested inode has no resident file-cache pages. The inode is
// owned by this process; never flush global caches or inspect other files.
static int cache_empty(int fd) {
    long page=sysconf(_SC_PAGESIZE);
    if(page<=0) return -1;
    size_t count=(size_t)((FILE_BYTES+(uint64_t)page-1)/(uint64_t)page);
    unsigned char *vec=malloc(count);
    if(!vec) return -1;
    void *p=mmap(NULL,(size_t)FILE_BYTES,PROT_NONE,MAP_SHARED,fd,0);
    if(p==MAP_FAILED){free(vec);return -1;}
    int result=mincore(p,(size_t)FILE_BYTES,vec);
    if(result==0) for(size_t i=0;i<count;i++) if(vec[i]&1){result=1;break;}
    munmap(p,(size_t)FILE_BYTES);free(vec);
    return result;
}
static uint64_t prng(uint64_t *s) {
    uint64_t x=*s;x^=x>>12;x^=x<<25;x^=x>>27;*s=x;
    return x*UINT64_C(2685821657736338717);
}
static int trial(int fd,unsigned char *pool,const char *kind,int round,int write_op,int random_op,int *populated) {
    if(stamp()>=deadline){fail(kind,round,"time_limit",0);return 0;}
    if((!write_op||random_op)&&!*populated){fail(kind,round,"file_not_populated",0);return 0;}
    (void)posix_fadvise(fd,0,(off_t)FILE_BYTES,POSIX_FADV_DONTNEED);
    if(cache_empty(fd)!=0){fail(kind,round,"cache_unverified_before",0);return 0;}
    const size_t block=random_op?RAND_BLOCK:SEQ_BLOCK;
    const unsigned ops=random_op?RAND_OPS:(unsigned)(FILE_BYTES/SEQ_BLOCK);
    uint64_t io_ns=0,sync_ns=0;
    uint64_t limit=stamp()+(random_op?15ULL:25ULL)*NS;
    if(limit>deadline)limit=deadline;
    uint32_t index=(uint32_t)(0x9e3779b9u*(unsigned)round+(write_op?77u:11u))&65535u;
    for(unsigned i=0;i<ops;i++){
        if(stamp()>=limit){fail(kind,round,"trial_timeout",0);return 0;}
        // Full-period permutation of the 64K 4-KiB blocks; no repeated random
        // offsets within one trial, never a zero-filled or sparse read target.
        index=(1664525u*index+1013904223u)&65535u;
        off_t offset=(off_t)(random_op?(uint64_t)index*RAND_BLOCK:(uint64_t)i*SEQ_BLOCK);
        unsigned char *buf=pool+((size_t)i*block)%POOL_BYTES;
        if(write_op){
            // Distinguish each 4 KiB block across offsets/trials; data preparation
            // and PRNG CPU time are not included in the measured syscall time.
            for(size_t k=0;k<block;k+=RAND_BLOCK){
                uint64_t tag=((uint64_t)round<<52)^((uint64_t)offset+k)^((uint64_t)random_op<<61);
                memcpy(buf+k,&tag,sizeof(tag));
            }
        }
        uint64_t before=stamp();
        ssize_t n=write_op?pwrite(fd,buf,block,offset):pread(fd,buf,block,offset);
        int error=errno;
        uint64_t after=stamp();
        if(n!=(ssize_t)block){fail(kind,round,"direct_io_incomplete",n<0?error:0);return 0;}
        if(!before||after<=before){fail(kind,round,"clock_unreliable",0);return 0;}
        io_ns+=after-before;
    }
    if(write_op){
        uint64_t before=stamp();
        int rc=fdatasync(fd),error=errno;
        uint64_t after=stamp();
        if(rc||after<=before){fail(kind,round,"sync_failed",rc?error:0);return 0;}
        sync_ns=after-before;
        if(!random_op)*populated=1;
    }
    if(stamp()>limit){fail(kind,round,"trial_timeout",0);return 0;}
    // A filesystem can accept O_DIRECT but silently fall back to buffered I/O.
    // Check *before* advising away pages; any resident pages invalidate the run.
    if(cache_empty(fd)!=0){fail(kind,round,"cache_unverified_after",0);return 0;}
    printf("WT_TRIAL\t%s\t%d\tok\t%" PRIu64 "\t%u\t%" PRIu64 "\t%" PRIu64 "\n",
           kind,round,(uint64_t)block*ops,ops,io_ns,sync_ns);
    return 1;
}
int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IOLBF,0);
    if(argc!=2) return 2;
#ifdef __ANDROID__
    // Only operate in an exclusively created directory under shell's data partition.
    const char prefix[]="/data/local/tmp/wt-storage-";
    if(strncmp(argv[1],prefix,sizeof(prefix)-1)!=0 || strchr(argv[1]+sizeof(prefix)-1,'/'))return 2;
    // Delete our own executable as soon as it starts. Host still owns the directory.
    if(snprintf(cleanup_dir,sizeof(cleanup_dir),"%s",argv[1])>=(int)sizeof(cleanup_dir) ||
       snprintf(cleanup_pid,sizeof(cleanup_pid),"%s/pid",argv[1])>=(int)sizeof(cleanup_pid) ||
       snprintf(cleanup_payload,sizeof(cleanup_payload),"%s/payload",argv[1])>=(int)sizeof(cleanup_payload))return 2;
    atexit(cleanup);
    signal(SIGTERM,on_signal);signal(SIGINT,on_signal);signal(SIGHUP,on_signal);signal(SIGALRM,on_signal);
    if(unlink(argv[0])!=0){finish("executable_cleanup_failed");return 0;}
#endif
    // Hard limit also covers a syscall stalled by the filesystem; unlinked data
    // is automatically released by the kernel on exit or signal.
    alarm(145);
    deadline=stamp()+138ULL*NS;
    int dir=open(argv[1],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(dir<0){finish("directory_unavailable");return 0;}
    struct statvfs space;
    struct stat st, data;
    struct statfs fs;
    if(fstatvfs(dir,&space)||fstat(dir,&st)||fstatfs(dir,&fs)){finish("space_unverified");close(dir);return 0;}
    uint64_t free_bytes=(uint64_t)space.f_bavail*(uint64_t)space.f_frsize;
    int same_data=stat("/data",&data)==0?(st.st_dev==data.st_dev?1:0):-1;
    printf("WT_META\t%" PRIu64 "\t%lx\t%d\n",free_bytes,(unsigned long)fs.f_type,same_data);
#ifdef __ANDROID__
    if(same_data==0){finish("not_data_partition");close(dir);return 0;}
    if((unsigned long)fs.f_type!=0xef53UL&&(unsigned long)fs.f_type!=0xf2f52010UL){finish("unsupported_filesystem");close(dir);return 0;}
#endif
    if(free_bytes<RESERVE_BYTES+FILE_BYTES){finish("insufficient_space");close(dir);return 0;}
    int fd=openat(dir,"payload",O_CREAT|O_EXCL|O_NOFOLLOW|O_RDWR|O_DIRECT|O_CLOEXEC,0600);
    if(fd<0){finish("direct_open_failed");close(dir);return 0;}
    #ifdef __ANDROID__
    owns_payload=1;
#endif
    if(unlinkat(dir,"payload",0)){close(fd);finish("unlink_failed");close(dir);return 0;}
#ifdef __ANDROID__
    owns_payload=0;
#endif
    close(dir);
    int flags=fcntl(fd,F_GETFL);
    if(flags<0||!(flags&O_DIRECT)||ftruncate(fd,(off_t)FILE_BYTES)){finish("direct_setup_failed");close(fd);return 0;}
    unsigned char *pool=NULL;
    if(posix_memalign((void**)&pool,65536,POOL_BYTES)){finish("memory_unavailable");close(fd);return 0;}
    // Separate immutable write pool and aligned read scratch: don't overwrite
    // pseudorandom write data when benchmarking reads.
    uint64_t seed=UINT64_C(0xb90d6f44521973a5);
    for(size_t i=0;i<POOL_BYTES;i+=8){uint64_t v=prng(&seed);memcpy(pool+i,&v,8);}
    unsigned char *read_pool=NULL;
    if(posix_memalign((void**)&read_pool,65536,POOL_BYTES)){free(pool);finish("memory_unavailable");close(fd);return 0;}
    int populated=0;
    for(int i=1;i<=3;i++)trial(fd,pool,"seq_write",i,1,0,&populated);
    for(int i=1;i<=3;i++)trial(fd,read_pool,"seq_read",i,0,0,&populated);
    for(int i=1;i<=3;i++)trial(fd,read_pool,"rand_read",i,0,1,&populated);
    for(int i=1;i<=3;i++)trial(fd,pool,"rand_write",i,1,1,&populated);
    free(read_pool);free(pool);close(fd);
    finish("complete");
    return 0;
}
