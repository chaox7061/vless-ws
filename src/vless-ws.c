// vless-ws.c v5 — 纯 C: VLESS+WebSocket(置于 CDN/反代之后) 服务端, 单进程 poll + DNS 线程
// 编译: cc -O2 -pthread -o vless-ws vless-ws-v5.c
// 支持: TCP, ed= early data, 可选 VLESS Encryption(native/1rtt)。不支持: UDP / Vision / TLS / Mux
// conf: port= / uuid= / path= / enc_key=(可选) / allow_private=1(可选, 放行内网与回环目标)
// ./vless-ws genkey 生成密钥对
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

// ---------- SHA-1 (WS 握手用) ----------
typedef struct { uint32_t h[5]; uint64_t len; uint8_t buf[64]; size_t n; } sha1_t;
#define ROL(x,b) (((x)<<(b))|((x)>>(32-(b))))
static void sha1_block(sha1_t*s,const uint8_t*p){
  uint32_t w[80]; for(int i=0;i<16;i++) w[i]=((uint32_t)p[i*4]<<24)|(p[i*4+1]<<16)|(p[i*4+2]<<8)|p[i*4+3];
  for(int i=16;i<80;i++) w[i]=ROL(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
  uint32_t a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],e=s->h[4];
  for(int i=0;i<80;i++){ uint32_t f,k;
    if(i<20){f=(b&c)|(~b&d);k=0x5a827999;} else if(i<40){f=b^c^d;k=0x6ed9eba1;}
    else if(i<60){f=(b&c)|(b&d)|(c&d);k=0x8f1bbcdc;} else {f=b^c^d;k=0xca62c1d6;}
    uint32_t t=ROL(a,5)+f+e+k+w[i]; e=d;d=c;c=ROL(b,30);b=a;a=t; }
  s->h[0]+=a;s->h[1]+=b;s->h[2]+=c;s->h[3]+=d;s->h[4]+=e;
}
static void sha1(const uint8_t*data,size_t len,uint8_t out[20]){
  sha1_t s={{0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0},0,{0},0};
  while(len>=64){ sha1_block(&s,data); data+=64; len-=64; s.len+=64; }
  uint8_t tail[128]; size_t n=len; memcpy(tail,data,len); tail[n++]=0x80;
  size_t total=(n<=56)?64:128; memset(tail+n,0,total-n);
  uint64_t bits=(s.len+len)*8;
  for(int i=0;i<8;i++) tail[total-1-i]=(bits>>(i*8))&0xff;
  sha1_block(&s,tail); if(total==128) sha1_block(&s,tail+64);
  for(int i=0;i<5;i++){ out[i*4]=s.h[i]>>24; out[i*4+1]=s.h[i]>>16; out[i*4+2]=s.h[i]>>8; out[i*4+3]=s.h[i]; }
}
static void b64(const uint8_t*in,size_t len,char*out){
  static const char*T="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t o=0; for(size_t i=0;i<len;i+=3){ int r=len-i; uint32_t v=in[i]<<16|(r>1?in[i+1]<<8:0)|(r>2?in[i+2]:0);
    out[o++]=T[v>>18&63]; out[o++]=T[v>>12&63]; out[o++]=r>1?T[v>>6&63]:'='; out[o++]=r>2?T[v&63]:'='; }
  out[o]=0;
}

// ---------- Encryption 密码学原语(实现见文件末尾) ----------
void sha3_256(const uint8_t*,size_t,uint8_t[32]);
void sha3_512(const uint8_t*,size_t,uint8_t[64]);
void shake128(const uint8_t*,size_t,uint8_t*,size_t);
void shake256(const uint8_t*,size_t,uint8_t*,size_t);
void blake3_derive(const uint8_t*,size_t,const uint8_t*,size_t,uint8_t[32]);
int x25519(uint8_t[32],const uint8_t[32],const uint8_t[32]);
void x25519_base(uint8_t[32],const uint8_t[32]);
void chacha_seal(const uint8_t[32],const uint8_t[12],const uint8_t*,size_t,const uint8_t*,size_t,uint8_t*);
int chacha_open(const uint8_t[32],const uint8_t[12],const uint8_t*,size_t,const uint8_t*,size_t,uint8_t*);
void aesgcm_seal(const uint8_t[32],const uint8_t[12],const uint8_t*,size_t,const uint8_t*,size_t,uint8_t*);
int aesgcm_open(const uint8_t[32],const uint8_t[12],const uint8_t*,size_t,const uint8_t*,size_t,uint8_t*);
void mlkem768_encaps(const uint8_t[1184],const uint8_t[32],uint8_t[1088],uint8_t[32]);

// ---------- 参数 ----------
#define BUFSZ       16384
#define MAX_CONN    512     // 最大并发连接
#define HS_TIMEOUT  30      // 握手+解析+连接 总时限(秒)
#define CONN_MS     5000    // 单个地址 connect 时限
#define PING_SEC    30      // 下行静默多久发一次 ping
#define IDLE_SEC    300     // 双向无数据多久断开
#define LINGER_SEC  10      // 一端关闭后排空时限

// ---------- 工具 ----------
static int hexv(char c){ return isdigit((unsigned char)c)?c-'0':(tolower((unsigned char)c)-'a'+10); }
static int parse_uuid(const char*s,uint8_t out[16]){
  int n=0; for(;*s;s++){ if(*s=='-') continue;
    if(!isxdigit((unsigned char)s[0])||!isxdigit((unsigned char)s[1])||n>=16) return -1;
    out[n++]=hexv(s[0])*16+hexv(s[1]); s++; } return n==16?0:-1;
}
static time_t now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec; }
static int nonblock(int fd){ int f=fcntl(fd,F_GETFL,0); return f<0?-1:fcntl(fd,F_SETFL,f|O_NONBLOCK); }
static int again(void){ return errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR; }

// ---------- 连接状态与 WS 解帧 ----------
#define DNS_SEC     10      // DNS 解析时限
#define MAX_DNS     64      // 并发解析线程上限
struct dnsjob;
enum { ST_HS, ST_ENC, ST_VLESS, ST_DNS, ST_CONN, ST_RELAY, ST_DRAIN };
typedef struct conn {
  int c,t,stage,ceof,teof,fin,wdead,shut;
  struct dnsjob *job;
  char req[8192]; size_t req_n;
  uint8_t in[BUFSZ];      size_t in_n;
  uint8_t up[BUFSZ];      size_t up_n,up_off;
  uint8_t out[BUFSZ+512]; size_t out_n,out_off;
  uint64_t left; uint8_t mask[4]; unsigned mpos;
  struct addrinfo *res,*ai; time_t deadline,last,sent,closing,drain_end;
  // Encryption 状态
  uint8_t mid[BUFSZ]; size_t mid_n;              // WS 解帧后、解密前的字节
  uint8_t hsbuf[8192]; size_t hs_n; int hs_step; // 握手累积
  int use_aes; uint8_t nfs_raw[32],nfs_key[32],srv_key[32],peer_key[32];
  uint64_t nfs_ctr,srv_ctr,peer_ctr; size_t pad_need;
  struct conn *next;
} conn_t;

// 控制帧(<=125)追加到下行队列, 空间不够返回 -1
static int queue_ctl(conn_t*k,int op,const uint8_t*d,size_t len){
  if(k->out_off){ k->out_n-=k->out_off; memmove(k->out,k->out+k->out_off,k->out_n); k->out_off=0; }
  if(k->out_n+2+len>sizeof k->out) return -1;
  k->out[k->out_n++]=0x80|op; k->out[k->out_n++]=len;
  if(len) memcpy(k->out+k->out_n,d,len);
  k->out_n+=len; return 0;
}
// 流式解帧 in -> up, 支持任意大小的帧; 返回 -1 表示 close 帧或协议错误
static int parse(conn_t*k,uint8_t*dst,size_t*dst_n){
  size_t p=0; int rc=0;
  for(;;){
    size_t av=k->in_n-p;
    if(k->left){
      size_t m=av; if(m>k->left) m=k->left;
      if(m>BUFSZ-*dst_n) m=BUFSZ-*dst_n;
      if(!m) break;
      for(size_t i=0;i<m;i++) dst[(*dst_n)++]=k->in[p++]^k->mask[k->mpos++&3];
      k->left-=m; continue; }
    if(av<2) break;
    const uint8_t*h=k->in+p;
    int op=h[0]&0x0f, masked=h[1]&0x80; uint64_t len=h[1]&0x7f;
    size_t ext=len==126?2:len==127?8:0, hl=2+ext+(masked?4:0);
    if(!masked){ rc=-1; break; }                  // 客户端帧必须带掩码
    if(av<hl) break;
    if(ext){ len=0; for(size_t i=0;i<ext;i++) len=(len<<8)|h[2+i]; }
    uint8_t mask[4]; memcpy(mask,h+2+ext,4);
    if(op>=8){                                    // 控制帧
      if(len>125||op==8){ rc=-1; break; }
      if(av<hl+len) break;
      if(op==9){ uint8_t tmp[125]; for(size_t i=0;i<len;i++) tmp[i]=h[hl+i]^mask[i&3];
        if(queue_ctl(k,10,tmp,len)) break; }
      p+=hl+len; continue; }
    memcpy(k->mask,mask,4); k->mpos=0; k->left=len; p+=hl;
  }
  k->in_n-=p; memmove(k->in,k->in+p,k->in_n);
  return rc;
}
// VLESS 头: 返回头长度, 0=数据不够, -1=错误
static int vless_hdr(const uint8_t*b,size_t n,const uint8_t*uuid,char*host,int*port){
  if(n<18) return 0;
  if(b[0]!=0||memcmp(b+1,uuid,16)) return -1;
  size_t p=18+b[17];
  if(n<p+5) return 0;
  if(b[p]!=1) return -1;                          // 仅 TCP
  *port=(b[p+1]<<8)|b[p+2]; int atyp=b[p+3]; p+=4;
  size_t al=atyp==1?4:atyp==3?16:atyp==2?b[p++]:0;
  if(!al) return -1;
  if(n<p+al) return 0;
  if(atyp==2){ memcpy(host,b+p,al); host[al]=0; }
  else if(!inet_ntop(atyp==1?AF_INET:AF_INET6,b+p,host,256)) return -1;
  return p+al;
}
// ---------- 单进程事件循环 ----------
static uint8_t g_uuid[16]; static char g_path[256];
static conn_t *g_conns; static int g_live;

static void out_compact(conn_t*k){
  if(k->out_off){ k->out_n-=k->out_off; memmove(k->out,k->out+k->out_off,k->out_n); k->out_off=0; } }
static int queue_raw(conn_t*k,const void*d,size_t len){
  out_compact(k);
  if(k->out_n+len>sizeof k->out) return -1;
  memcpy(k->out+k->out_n,d,len); k->out_n+=len; return 0; }

struct dnsjob { conn_t*k; char host[256],port[8]; struct addrinfo*res; int rc; };
static void conn_free(conn_t*k){
  if(k->c>=0) close(k->c);
  if(k->t>=0) close(k->t);
  if(k->res) freeaddrinfo(k->res);
  if(k->job) k->job->k=NULL;
  conn_t**p=&g_conns; while(*p&&*p!=k) p=&(*p)->next;
  if(*p) *p=k->next;
  free(k); g_live--; }

// ---------- VLESS Encryption (native / 1-RTT, 服务端 X25519 长期密钥) ----------
static int g_enc; static uint8_t g_enc_priv[32];
static int g_rnd=-1;
static void rand_bytes(uint8_t*p,size_t n){
  if(g_rnd<0) g_rnd=open("/dev/urandom",O_RDONLY);
  while(n){ ssize_t r=g_rnd<0?-1:read(g_rnd,p,n);
    if(r<0&&errno==EINTR) continue;
    if(r<=0){ fprintf(stderr,"urandom 失败\n"); exit(1); }
    p+=r; n-=r; } }
static void nonce12(uint8_t nonce[12],uint64_t ctr){
  memset(nonce,0,12);
  for(int i=0;i<8;i++) nonce[11-i]=(ctr>>(8*i))&0xff; }
static void aead_seal_ctr(conn_t*k,const uint8_t key[32],uint64_t*ctr,
                          const uint8_t*aad,size_t aadlen,
                          const uint8_t*pt,size_t len,uint8_t*out){
  uint8_t nonce[12]; nonce12(nonce,++*ctr);
  if(k->use_aes) aesgcm_seal(key,nonce,aad,aadlen,pt,len,out);
  else chacha_seal(key,nonce,aad,aadlen,pt,len,out); }
static int aead_open_ctr(conn_t*k,const uint8_t key[32],uint64_t*ctr,
                         const uint8_t*aad,size_t aadlen,
                         const uint8_t*ct,size_t len,uint8_t*out){
  uint8_t nonce[12]; nonce12(nonce,++*ctr);
  if(k->use_aes) return aesgcm_open(key,nonce,aad,aadlen,ct,len,out);
  return chacha_open(key,nonce,aad,aadlen,ct,len,out); }
// 明文 -> 下行队列(Encryption 封 AEAD record, 否则普通 WS 帧); data 可与 out 重叠区外
static int queue_plain(conn_t*k,const uint8_t*data,size_t len){
  out_compact(k);
  size_t reclen=g_enc?5+len+16:len;
  uint8_t hdr[4]; size_t hl;
  if(reclen<126){ hdr[0]=0x82; hdr[1]=reclen; hl=2; }
  else { hdr[0]=0x82; hdr[1]=126; hdr[2]=reclen>>8; hdr[3]=reclen; hl=4; }
  if(k->out_n+hl+reclen>sizeof k->out) return -1;
  uint8_t*p=k->out+k->out_n;
  memcpy(p,hdr,hl); p+=hl;
  if(g_enc){
    p[0]=23;p[1]=3;p[2]=3;p[3]=(len+16)>>8;p[4]=len+16;
    aead_seal_ctr(k,k->srv_key,&k->srv_ctr,p,5,data,len,p+5);
  }else memcpy(p,data,len);
  k->out_n+=hl+reclen;
  return 0; }

// Encryption 握手: 从 mid 消费; 完成转 ST_VLESS; 返回 -1 关闭
static int enc_handshake(conn_t*k){
  size_t mv=sizeof k->hsbuf-k->hs_n; if(mv>k->mid_n) mv=k->mid_n;
  memcpy(k->hsbuf+k->hs_n,k->mid,mv); k->hs_n+=mv;
  k->mid_n-=mv; memmove(k->mid,k->mid+mv,k->mid_n);
  for(;;){
    if(k->hs_step==0){
      if(k->hs_n<66) return 0;
      if(x25519(k->nfs_raw,g_enc_priv,k->hsbuf+16)) return -1;
      blake3_derive(k->hsbuf,16,k->nfs_raw,32,k->nfs_key);
      uint8_t lenb[2];
      k->use_aes=1; k->nfs_ctr=0;
      if(aead_open_ctr(k,k->nfs_key,&k->nfs_ctr,NULL,0,k->hsbuf+48,18,lenb)){
        k->use_aes=0; k->nfs_ctr=0;
        if(aead_open_ctr(k,k->nfs_key,&k->nfs_ctr,NULL,0,k->hsbuf+48,18,lenb))
          return -1; }
      k->pad_need=(lenb[0]<<8)|lenb[1];
      if(k->pad_need<1232||k->pad_need>2048) return -1;
      memmove(k->hsbuf,k->hsbuf+66,k->hs_n-66); k->hs_n-=66;
      k->hs_step=1; continue; }
    if(k->hs_step==1){
      if(k->hs_n<k->pad_need) return 0;
      uint8_t pfs_pub[2048];   // 必须容得下 pad_need-16
      if(aead_open_ctr(k,k->nfs_key,&k->nfs_ctr,NULL,0,k->hsbuf,k->pad_need,pfs_pub))
        return -1;
      memmove(k->hsbuf,k->hsbuf+k->pad_need,k->hs_n-k->pad_need);
      k->hs_n-=k->pad_need;
      uint8_t m[32],ct[1088],mlkem_key[32],eph_priv[32],eph_pub[32],x_key[32];
      rand_bytes(m,32); rand_bytes(eph_priv,32);
      mlkem768_encaps(pfs_pub,m,ct,mlkem_key);
      x25519_base(eph_pub,eph_priv);
      if(x25519(x_key,eph_priv,pfs_pub+1184)) return -1;
      uint8_t united[96],srv_pub[1120];
      memcpy(united,mlkem_key,32); memcpy(united+32,x_key,32);
      memcpy(united+64,k->nfs_raw,32);
      memcpy(srv_pub,ct,1088); memcpy(srv_pub+1088,eph_pub,32);
      blake3_derive(srv_pub,1120,united,96,k->srv_key);
      blake3_derive(pfs_pub,1216,united,96,k->peer_key);
      k->srv_ctr=0; k->peer_ctr=0;
      // ServerHello: nfsAEAD(MaxNonce)封 srv_pub + srvAEAD封 ticket + padding
      uint8_t hello[1136+32+111];
      uint8_t maxnonce[12]; memset(maxnonce,0xff,12);
      if(k->use_aes) aesgcm_seal(k->nfs_key,maxnonce,NULL,0,srv_pub,1120,hello);
      else chacha_seal(k->nfs_key,maxnonce,NULL,0,srv_pub,1120,hello);
      uint8_t ticket[16]; rand_bytes(ticket,16); ticket[0]=0; ticket[1]=0; // seconds=0 不发 0-RTT 票据
      aead_seal_ctr(k,k->srv_key,&k->srv_ctr,NULL,0,ticket,16,hello+1136);
      uint8_t*pad=hello+1168;
      uint8_t padlenb[2]={0,111-18};
      aead_seal_ctr(k,k->srv_key,&k->srv_ctr,NULL,0,padlenb,2,pad);
      uint8_t zeros[111-34]={0};
      aead_seal_ctr(k,k->srv_key,&k->srv_ctr,NULL,0,zeros,sizeof zeros,pad+18);
      // hello 作为 WS 帧发出(queue_plain 在 enc 下会再封 record, 不能用)
      out_compact(k);
      if(k->out_n+4+sizeof hello>sizeof k->out) return -1;
      uint8_t*p=k->out+k->out_n;
      p[0]=0x82;p[1]=126;p[2]=sizeof hello>>8;p[3]=sizeof hello&0xff;
      memcpy(p+4,hello,sizeof hello); k->out_n+=4+sizeof hello;
      k->hs_step=2; continue; }
    if(k->hs_step==2){
      if(k->hs_n<18) return 0;
      uint8_t lenb[2];
      if(aead_open_ctr(k,k->nfs_key,&k->nfs_ctr,NULL,0,k->hsbuf,18,lenb))
        return -1;
      k->pad_need=(lenb[0]<<8)|lenb[1];
      if(k->pad_need>8000||(k->pad_need&&k->pad_need<17)) return -1;
      memmove(k->hsbuf,k->hsbuf+18,k->hs_n-18); k->hs_n-=18;
      k->hs_step=3; continue; }
    if(k->hs_step==3){
      if(k->hs_n<k->pad_need) return 0;
      uint8_t scratch[8000];
      if(k->pad_need&&
         aead_open_ctr(k,k->nfs_key,&k->nfs_ctr,NULL,0,k->hsbuf,k->pad_need,scratch))
        return -1;
      memmove(k->hsbuf,k->hsbuf+k->pad_need,k->hs_n-k->pad_need);
      k->hs_n-=k->pad_need;
      // hsbuf 残留是 record 字节, 退回 mid 头部
      if(k->hs_n){
        if(k->hs_n+k->mid_n>sizeof k->mid) return -1;
        memmove(k->mid+k->hs_n,k->mid,k->mid_n);
        memcpy(k->mid,k->hsbuf,k->hs_n); k->mid_n+=k->hs_n; k->hs_n=0; }
      k->stage=ST_VLESS;
      return 1; }
    return 0;
  }
}
// mid 中的 AEAD record 解密到 up; 返回 -1 关闭
static int enc_records(conn_t*k){
  for(;;){
    if(k->mid_n<5) return 0;
    if(k->mid[0]!=23||k->mid[1]!=3||k->mid[2]!=3) return -1;
    size_t l=(k->mid[3]<<8)|k->mid[4];
    if(l<17||l>sizeof k->mid-5) return -1;   // 超过缓冲会永久卡死
    if(k->mid_n<5+l) return 0;
    if(k->up_n+(l-16)>BUFSZ) return 0;      // up 满, 等排空
    if(aead_open_ctr(k,k->peer_key,&k->peer_ctr,k->mid,5,k->mid+5,l,k->up+k->up_n))
      return -1;
    k->up_n+=l-16;
    k->mid_n-=5+l; memmove(k->mid,k->mid+5+l,k->mid_n);
  }
}

static int g_allow_priv;
static int blocked4(uint32_t a){
  return (a>>24)==0||(a>>24)==10||(a>>24)==127||(a>>22)==(0x64400000u>>22)||
         (a>>16)==0xa9fe||(a>>20)==0xac1||(a>>16)==0xc0a8||(a>>28)>=14; }
static int blocked(const struct sockaddr*sa){
  if(g_allow_priv) return 0;
  if(sa->sa_family==AF_INET)
    return blocked4(ntohl(((const struct sockaddr_in*)sa)->sin_addr.s_addr));
  const uint8_t*a=((const struct sockaddr_in6*)sa)->sin6_addr.s6_addr;
  static const uint8_t z[12]={0},m[12]={0,0,0,0,0,0,0,0,0,0,0xff,0xff};
  if(!memcmp(a,m,12)) return blocked4((uint32_t)a[12]<<24|a[13]<<16|a[14]<<8|a[15]);
  if(!memcmp(a,z,12)) return 1;                  // ::, ::1, 兼容地址
  return (a[0]&0xfe)==0xfc||(a[0]==0xfe&&(a[1]&0xc0)==0x80)||a[0]==0xff; }
static void nodelay(int fd){ int on=1; setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&on,sizeof on); }
// 尝试连接下一个地址; 返回 1=已连上 0=进行中 -1=全部失败
static int dial_next(conn_t*k){
  for(;k->ai;k->ai=k->ai->ai_next){
    if(blocked(k->ai->ai_addr)) continue;
    int t=socket(k->ai->ai_family,SOCK_STREAM,0);
    if(t<0) continue;
    if(!nonblock(t)){
      nodelay(t);
      if(!connect(t,k->ai->ai_addr,k->ai->ai_addrlen)){ k->t=t; return 1; }
      if(errno==EINPROGRESS){ k->t=t; k->deadline=now()+CONN_MS/1000; return 0; }
    }
    close(t); }
  return -1; }
static void relay_start(conn_t*k){
  k->stage=ST_RELAY; queue_plain(k,(const uint8_t*)"\0\0",2); k->last=k->sent=now(); }
static int dial_start(conn_t*k){
  k->ai=k->res;
  int r=dial_next(k); if(r<0) return -1;
  if(r) relay_start(k); else k->stage=ST_CONN;
  return 0; }

// getaddrinfo 会阻塞, 放到分离线程, 结果指针经管道交回主循环
static int g_dnsfd[2],g_dns_live;
static void*dns_thread(void*arg){
  struct dnsjob*j=arg;
  struct addrinfo hints={.ai_socktype=SOCK_STREAM};
  j->rc=getaddrinfo(j->host,j->port,&hints,&j->res);
  while(write(g_dnsfd[1],&j,sizeof j)<0&&errno==EINTR){}
  return NULL; }
static void dns_done(void){
  struct dnsjob*j;
  while(read(g_dnsfd[0],&j,sizeof j)==sizeof j){
    conn_t*k=j->k; g_dns_live--;
    if(k){ k->job=NULL;
      if(k->stage==ST_DNS&&!j->rc){ k->res=j->res; j->res=NULL; j->rc=1;
        if(dial_start(k)<0){ k->stage=ST_DRAIN; k->drain_end=now(); } }
      else if(k->stage==ST_DNS){ k->stage=ST_DRAIN; k->drain_end=now(); } }
    if(!j->rc&&j->res) freeaddrinfo(j->res);
    free(j); } }
static int resolve(conn_t*k,const char*host,int port){
  struct addrinfo hints={.ai_socktype=SOCK_STREAM,.ai_flags=AI_NUMERICHOST};
  char ps[8]; snprintf(ps,sizeof ps,"%d",port);
  if(!getaddrinfo(host,ps,&hints,&k->res)) return dial_start(k);   // IP 直连不开线程
  k->res=NULL;
  if(g_dns_live>=MAX_DNS) return -1;
  struct dnsjob*j=calloc(1,sizeof *j); if(!j) return -1;
  j->k=k; snprintf(j->host,sizeof j->host,"%s",host); memcpy(j->port,ps,sizeof ps);
  pthread_t th; pthread_attr_t at; pthread_attr_init(&at);
  pthread_attr_setdetachstate(&at,PTHREAD_CREATE_DETACHED);
  int e=pthread_create(&th,&at,dns_thread,j); pthread_attr_destroy(&at);
  if(e){ free(j); return -1; }
  g_dns_live++; k->job=j; k->stage=ST_DNS; k->deadline=now()+DNS_SEC;
  return 0; }

// Xray "?ed=N": 首包以 base64url 放在 Sec-WebSocket-Protocol 头里; 返回长度, -1=非法
static int b64_early(const char*s,uint8_t*out,size_t cap){
  size_t n=0; uint32_t acc=0; int bits=0;
  for(;*s&&*s!='=';s++){ int v;
    if(*s>='A'&&*s<='Z') v=*s-'A'; else if(*s>='a'&&*s<='z') v=*s-'a'+26;
    else if(*s>='0'&&*s<='9') v=*s-'0'+52; else if(*s=='-') v=62;
    else if(*s=='_') v=63; else return -1;
    acc=(acc<<6)|v; bits+=6;
    if(bits>=8){ bits-=8; if(n>=cap) return -1; out[n++]=acc>>bits; } }
  return n; }

static int hs_done(conn_t*k){                    // 请求头齐了: 校验并回 101
  char*end=strstr(k->req,"\r\n\r\n"); if(!end) return 0;
  size_t hlen=end+4-k->req, extra=k->req_n-hlen;
  if(extra>sizeof k->in) return -1;
  memcpy(k->in,k->req+hlen,extra); k->in_n=extra; end[2]=0;
  char method[16],path[512];
  if(sscanf(k->req,"%15s %511s",method,path)!=2) return -1;
  char*key=NULL,*proto=NULL;
  for(char*line=strtok(k->req,"\r\n");line;line=strtok(NULL,"\r\n"))
    {
    if(!strncasecmp(line,"Sec-WebSocket-Key:",18)){ key=line+18; while(*key==' ')key++; }
    else if(!strncasecmp(line,"Sec-WebSocket-Protocol:",23)){ proto=line+23; while(*proto==' ')proto++; } }
  path[strcspn(path,"?")]=0;
  if(key&&strlen(key)>200){
    const char*r="HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    queue_raw(k,r,strlen(r)); k->stage=ST_DRAIN; k->drain_end=now()+2; return 1; }
  if(strcmp(method,"GET")||strcmp(path,g_path)||!key){
    const char*r="HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    queue_raw(k,r,strlen(r)); k->stage=ST_DRAIN; k->drain_end=now()+2; return 1; }
  char combo[256]; snprintf(combo,sizeof combo,"%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11",key);
  uint8_t digest[20]; sha1((uint8_t*)combo,strlen(combo),digest);
  char accept[64]; b64(digest,20,accept);
  int early=0;
  if(proto){ early=b64_early(proto,g_enc?k->mid:k->up,BUFSZ);
    if(early<0){ early=0; proto=NULL; } }
  if(g_enc) k->mid_n=early; else k->up_n=early;
  char resp[256];
  int rl=snprintf(resp,sizeof resp,
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
    "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n",accept);
  if(queue_raw(k,resp,rl)) return -1;
  if(proto&&(queue_raw(k,"Sec-WebSocket-Protocol: ",24)||queue_raw(k,proto,strlen(proto))||
             queue_raw(k,"\r\n",2))) return -1;
  if(queue_raw(k,"\r\n",2)) return -1;
  k->stage=g_enc?ST_ENC:ST_VLESS; return 1; }

static int vless_done(conn_t*k){                 // 解析 VLESS 头(up 已备好), 发起连接
  char host[256]; int port=0;
  int h=vless_hdr(k->up,k->up_n,g_uuid,host,&port);
  if(h<=0) return h;
  k->up_off=h; if(k->up_off==k->up_n) k->up_off=k->up_n=0;
  if(resolve(k,host,port)) return -1;
  return 1; }

// in -> (mid ->) up, 直到没有进展; 返回 -1 关闭
static int pump(conn_t*k){
  for(;;){
    size_t a=k->in_n,b=k->mid_n,c=k->up_n;
    if(parse(k,g_enc?k->mid:k->up,g_enc?&k->mid_n:&k->up_n)) k->ceof=1;
    if(g_enc&&enc_records(k)<0) return -1;
    if(k->wdead) k->up_n=k->up_off=0;             // 目标已不收, 丢弃上行
    if(a==k->in_n&&b==k->mid_n&&c==k->up_n) return 0; } }

// 每条连接的周期检查; 返回 -1 表示关闭
static int conn_tick(conn_t*k){
  time_t tm=now();
  if(k->stage==ST_HS){ if(tm>k->deadline) return -1; return 0; }
  if(k->stage==ST_ENC||k->stage==ST_VLESS){
    if(tm>k->deadline) return -1;
    if(parse(k,g_enc?k->mid:k->up,g_enc?&k->mid_n:&k->up_n)) k->ceof=1;
    if(k->stage==ST_ENC&&enc_handshake(k)<0) return -1;
    if(k->stage==ST_VLESS){
      if(g_enc&&enc_records(k)<0) return -1;
      if(vless_done(k)<0) return -1; }
    if(k->ceof&&(k->stage==ST_ENC||k->stage==ST_VLESS)) return -1;
    return 0; }
  if(k->stage==ST_DNS) return tm>k->deadline?-1:0;
  if(k->stage==ST_CONN){
    if(tm>k->deadline){ close(k->t); k->t=-1; k->ai=k->ai->ai_next;
      int r=dial_next(k); if(r<0) return -1;
      if(r) relay_start(k); }
    return 0; }
  if(k->stage==ST_DRAIN)   // 第二个条件: 对端不读时也必须回收
    return ((k->out_off>=k->out_n&&tm>k->drain_end)||tm>k->drain_end+LINGER_SEC)?-1:0;
  // ST_RELAY
  if(pump(k)) return -1;
  out_compact(k);
  int up_done=k->up_off>=k->up_n;
  if((k->ceof||k->teof)&&!k->closing) k->closing=tm;
  if(k->closing){
    if(up_done&&!k->shut){ shutdown(k->t,SHUT_WR); k->shut=1; }
    if(!k->out_n&&(up_done||tm-k->closing>=LINGER_SEC)){
      if(!k->fin){ uint8_t code[2]={0x03,0xe8}; queue_ctl(k,8,code,2); k->fin=1; }
      else { shutdown(k->c,SHUT_WR); k->stage=ST_DRAIN; k->drain_end=tm+2; }
      return 0; }
    return tm-k->closing>=LINGER_SEC?-1:0; }
  if(tm-k->last>=IDLE_SEC) return -1;
  if(!k->out_n&&tm-k->sent>=PING_SEC){ queue_ctl(k,9,NULL,0); k->sent=tm; }
  return 0; }

static void on_client_read(conn_t*k){
  if(k->stage==ST_HS){
    if(k->req_n>=sizeof k->req-1){ k->stage=ST_DRAIN; k->drain_end=now(); return; }
    ssize_t r=read(k->c,k->req+k->req_n,sizeof k->req-1-k->req_n);
    if(r>0){ k->req_n+=r; k->req[k->req_n]=0; if(hs_done(k)<0){ k->stage=ST_DRAIN; k->drain_end=now(); } }
    else if(!r||!again()){ k->stage=ST_DRAIN; k->drain_end=now(); }
    return; }
  if(k->stage==ST_DRAIN){ uint8_t buf[4096];
    if(read(k->c,buf,sizeof buf)<=0&&!again()) k->drain_end=0;
    return; }
  if(k->ceof||k->in_n==sizeof k->in) return;    // 长度 0 的 read 会被误判为 EOF
  ssize_t r=read(k->c,k->in+k->in_n,sizeof k->in-k->in_n);
  if(r>0){ k->in_n+=r;
    if(k->stage==ST_RELAY&&(k->left||(k->in[0]&0x0f)<8)) k->last=now(); } // pong 不算活跃
  else if(!r||!again()){
    if(k->stage==ST_RELAY) k->ceof=1;
    else { k->stage=ST_DRAIN; k->drain_end=now(); } } }

static void on_client_write(conn_t*k){
  ssize_t r=write(k->c,k->out+k->out_off,k->out_n-k->out_off);
  if(r>0){ k->out_off+=r; k->sent=now(); out_compact(k); }
  else if(!again()){ k->stage=ST_DRAIN; k->drain_end=0; k->out_n=k->out_off=0; } }

static void on_target(conn_t*k,int revents){
  if(k->stage==ST_CONN){
    int e=0; socklen_t el=sizeof e;
    if(getsockopt(k->t,SOL_SOCKET,SO_ERROR,&e,&el)||e){
      close(k->t); k->t=-1; k->ai=k->ai->ai_next;
      int r=dial_next(k);
      if(r<0){ k->stage=ST_DRAIN; k->drain_end=now(); return; }
      if(!r) return; }
    relay_start(k); return; }
  if(revents&POLLOUT){
    ssize_t r=write(k->t,k->up+k->up_off,k->up_n-k->up_off);
    if(r>0){ k->up_off+=r; k->last=now(); }
    else if(r<0&&!again()){ k->wdead=1; k->up_off=k->up_n; }  // 仍需读完下行
    if(k->up_off>=k->up_n) k->up_off=k->up_n=0; }
  if(k->teof) return;
  if(!(revents&(POLLIN|POLLHUP|POLLERR))) return;
  out_compact(k);
  if(k->out_n) return;
  if(g_enc){
    uint8_t buf[8192];
    ssize_t r=read(k->t,buf,sizeof buf);
    if(r>0){ k->last=now(); queue_plain(k,buf,r); }
    else if(!r||!again()) k->teof=1;
    return; }
  ssize_t r=read(k->t,k->out+4,BUFSZ);
  if(r>0){ k->last=now();
    if(r<126){ k->out[2]=0x82; k->out[3]=r; k->out_off=2; }
    else { k->out[0]=0x82; k->out[1]=126; k->out[2]=r>>8; k->out[3]=r; k->out_off=0; }
    k->out_n=r+4; }
  else if(!r||!again()) k->teof=1; }

static int b64url_decode(const char*s,uint8_t*out,size_t want){
  size_t n=0; uint32_t acc=0; int bits=0;
  for(;*s&&*s!='=';s++){
    int v;
    if(*s>='A'&&*s<='Z') v=*s-'A';
    else if(*s>='a'&&*s<='z') v=*s-'a'+26;
    else if(*s>='0'&&*s<='9') v=*s-'0'+52;
    else if(*s=='-') v=62;
    else if(*s=='_') v=63;
    else return -1;
    acc=(acc<<6)|v; bits+=6;
    if(bits>=8){ bits-=8; if(n>=want) return -1; out[n++]=(acc>>bits)&0xff; } }
  return n==want?0:-1; }
static void b64url_encode(const uint8_t*in,size_t len,char*out){
  static const char*T="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  size_t o=0;
  for(size_t i=0;i<len;i+=3){
    int r=len-i; uint32_t v=in[i]<<16|(r>1?in[i+1]<<8:0)|(r>2?in[i+2]:0);
    out[o++]=T[v>>18&63]; out[o++]=T[v>>12&63];
    if(r>1) out[o++]=T[v>>6&63];
    if(r>2) out[o++]=T[v&63]; }
  out[o]=0; }

int main(int argc,char**argv){
  if(argc==2&&!strcmp(argv[1],"genkey")){
    uint8_t priv[32],pub[32]; char ps[64],qs[64];
    rand_bytes(priv,32); x25519_base(pub,priv);
    b64url_encode(priv,32,ps); b64url_encode(pub,32,qs);
    printf("enc_key=%s\nencryption=mlkem768x25519plus.native.1rtt.%s\n",ps,qs);
    return 0; }
  char port_s[16]="",uuid_s[64]="",enc_s[128]="";
  if(argc==3&&!strcmp(argv[1],"-c")){
    FILE*f=fopen(argv[2],"r"); if(!f){ perror("open conf"); return 1; }
    char line[256];
    while(fgets(line,sizeof line,f)){
      char*k=strtok(line,"= \t\r\n"),*v=strtok(NULL," \t\r\n");
      if(!k||!v||k[0]=='#') continue;
      if(!strcmp(k,"port")) snprintf(port_s,sizeof port_s,"%s",v);
      else if(!strcmp(k,"uuid")) snprintf(uuid_s,sizeof uuid_s,"%s",v);
      else if(!strcmp(k,"path")) snprintf(g_path,sizeof g_path,"%s",v);
      else if(!strcmp(k,"allow_private")) g_allow_priv=atoi(v);
      else if(!strcmp(k,"enc_key")) snprintf(enc_s,sizeof enc_s,"%s",v);
    }
    fclose(f);
    if(!port_s[0]||!uuid_s[0]||!g_path[0]){ fprintf(stderr,"conf 缺 port/uuid/path\n"); return 1; }
  }else if(argc==4){
    snprintf(port_s,sizeof port_s,"%s",argv[1]);
    snprintf(uuid_s,sizeof uuid_s,"%s",argv[2]);
    snprintf(g_path,sizeof g_path,"%s",argv[3]);
  }else{ fprintf(stderr,"用法: %s -c <conf> | <port> <uuid> <path>\n",argv[0]); return 1; }
  if(parse_uuid(uuid_s,g_uuid)){ fprintf(stderr,"uuid 格式不对\n"); return 1; }
  if(enc_s[0]){
    if(b64url_decode(enc_s,g_enc_priv,32)){ fprintf(stderr,"enc_key 格式不对\n"); return 1; }
    g_enc=1; }
  if(g_path[0]!='/'){ fprintf(stderr,"path 必须以 / 开头\n"); return 1; }
  if(atoi(port_s)<1||atoi(port_s)>65535){ fprintf(stderr,"port 无效\n"); return 1; }
  signal(SIGPIPE,SIG_IGN);
  if(pipe(g_dnsfd)||nonblock(g_dnsfd[0])){ perror("pipe"); return 1; }
  if(g_enc){ uint8_t x; rand_bytes(&x,1); }
  int on=1,off=0,s=socket(AF_INET6,SOCK_STREAM,0);
  if(s>=0){
    setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);
    setsockopt(s,IPPROTO_IPV6,IPV6_V6ONLY,&off,sizeof off);
    struct sockaddr_in6 addr={.sin6_family=AF_INET6,.sin6_port=htons(atoi(port_s))};
    if(bind(s,(struct sockaddr*)&addr,sizeof addr)){ close(s); s=-1; } }
  if(s<0){
    s=socket(AF_INET,SOCK_STREAM,0);
    if(s>=0){ setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);
      struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(atoi(port_s))};
      if(bind(s,(struct sockaddr*)&addr,sizeof addr)){ close(s); s=-1; } } }
  if(s<0||listen(s,512)||nonblock(s)){ perror("bind/listen"); return 1; }
  printf("vless-ws listening :%s (single process%s)\n",port_s,g_enc?", encryption":""); fflush(stdout);

  time_t accept_pause=0;
  for(;;){
    struct pollfd pf[2+2*MAX_CONN]; conn_t*owner[2+2*MAX_CONN]; int is_tgt[2+2*MAX_CONN];
    int n=0;
    pf[n]=(struct pollfd){s,now()>=accept_pause?POLLIN:0,0}; owner[n]=NULL; is_tgt[n]=0; n++;
    pf[n]=(struct pollfd){g_dnsfd[0],POLLIN,0}; owner[n]=NULL; is_tgt[n]=0; n++;
    for(conn_t*k=g_conns;k;k=k->next){
      short ev=0;
      if(k->stage==ST_HS||k->stage==ST_DRAIN) ev|=POLLIN;
      else if(!k->ceof&&k->in_n<sizeof k->in) ev|=POLLIN;
      if(k->out_off<k->out_n) ev|=POLLOUT;
      if(ev){ pf[n]=(struct pollfd){k->c,ev,0}; owner[n]=k; is_tgt[n]=0; n++; }
      if(k->t>=0){
        short tev=0;
        if(k->stage==ST_CONN) tev|=POLLOUT;
        else if(k->stage==ST_RELAY){
          if(k->up_off<k->up_n) tev|=POLLOUT;
          if(!k->teof&&k->out_off>=k->out_n) tev|=POLLIN; }
        if(tev){ pf[n]=(struct pollfd){k->t,tev,0}; owner[n]=k; is_tgt[n]=1; n++; } }
    }
    int r=poll(pf,n,1000);
    if(r>0){
      if(pf[0].revents&POLLIN){
        int c;
        while((c=accept(s,NULL,NULL))>=0){
          if(g_live>=MAX_CONN||nonblock(c)){ close(c); continue; }
          conn_t*k=calloc(1,sizeof *k);
          if(!k){ close(c); continue; }
          nodelay(c); k->c=c; k->t=-1; k->stage=ST_HS; k->deadline=now()+HS_TIMEOUT;
          k->next=g_conns; g_conns=k; g_live++; }
        if(c<0&&!again()&&errno!=ECONNABORTED) accept_pause=now()+1; }   // EMFILE 时避免空转
      if(pf[1].revents) dns_done();
      for(int i=2;i<n;i++){
        if(!pf[i].revents) continue;
        conn_t*k=owner[i];
        if(is_tgt[i]) on_target(k,pf[i].revents);
        else{
          if(pf[i].revents&(POLLIN|POLLHUP|POLLERR)) on_client_read(k);
          if((pf[i].revents&POLLOUT)&&k->out_off<k->out_n) on_client_write(k); }
      }
    }
    for(conn_t*k=g_conns;k;){ conn_t*next=k->next;
      if(conn_tick(k)<0) conn_free(k);
      k=next; }
  }
}

// ===== keccak.c =====

// ---------- Keccak-f1600 ----------
static const uint64_t RC[24]={
 0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,0x8000000080008000ULL,
 0x000000000000808bULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,
 0x000000000000008aULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,
 0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,
 0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800aULL,0x800000008000000aULL,
 0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL};
static const int RHO[25]={0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14};
static const int PI[25]={0,10,20,5,15,16,1,11,21,6,7,17,2,12,22,23,8,18,3,13,14,24,9,19,4};
#define ROL64(x,n) ((n)?(((x)<<(n))|((x)>>(64-(n)))):(x))
static void keccak_f(uint64_t s[25]){
  for(int round=0;round<24;round++){
    uint64_t c[5],d[5],b[25];
    for(int x=0;x<5;x++) c[x]=s[x]^s[x+5]^s[x+10]^s[x+15]^s[x+20];
    for(int x=0;x<5;x++) d[x]=c[(x+4)%5]^ROL64(c[(x+1)%5],1);
    for(int i=0;i<25;i++) s[i]^=d[i%5];
    for(int i=0;i<25;i++) b[PI[i]]=ROL64(s[i],RHO[i]);
    for(int y=0;y<5;y++) for(int x=0;x<5;x++)
      s[x+5*y]=b[x+5*y]^((~b[(x+1)%5+5*y])&b[(x+2)%5+5*y]);
    s[0]^=RC[round];
  }
}
static void keccak(const uint8_t*in,size_t len,int rate,uint8_t suffix,uint8_t*out,size_t outlen){
  uint64_t s[25]={0};
  while(len>= (size_t)rate){
    for(int i=0;i<rate;i++) s[i/8]^=(uint64_t)in[i]<<((i%8)*8);
    keccak_f(s); in+=rate; len-=rate;
  }
  uint8_t block[200]={0};
  memcpy(block,in,len); block[len]=suffix; block[rate-1]|=0x80;
  for(int i=0;i<rate;i++) s[i/8]^=(uint64_t)block[i]<<((i%8)*8);
  keccak_f(s);
  while(outlen){
    size_t n=outlen<(size_t)rate?outlen:(size_t)rate;
    for(size_t i=0;i<n;i++) out[i]=(s[i/8]>>((i%8)*8))&0xff;
    out+=n; outlen-=n;
    if(outlen) keccak_f(s);
  }
}
void sha3_256(const uint8_t*in,size_t len,uint8_t out[32]){ keccak(in,len,136,0x06,out,32); }
void sha3_512(const uint8_t*in,size_t len,uint8_t out[64]){ keccak(in,len,72,0x06,out,64); }
void shake128(const uint8_t*in,size_t len,uint8_t*out,size_t outlen){ keccak(in,len,168,0x1f,out,outlen); }
void shake256(const uint8_t*in,size_t len,uint8_t*out,size_t outlen){ keccak(in,len,136,0x1f,out,outlen); }

// ===== blake3.c =====

// ---------- BLAKE3 (仅 DeriveKey 模式) ----------
static const uint32_t B3_IV[8]={0x6A09E667,0xBB67AE85,0x3C6EF372,0xA54FF53A,
                                0x510E527F,0x9B05688C,0x1F83D9AB,0x5BE0CD19};
static const uint8_t B3_PERM[16]={2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8};
enum { CHUNK_START=1, CHUNK_END=2, PARENT=4, ROOT=8, DERIVE_CTX=32, DERIVE_MAT=64 };
#define ROR32(x,n) (((x)>>(n))|((x)<<(32-(n))))
#define G(v,a,b,c,d,x,y) do{ \
  v[a]=v[a]+v[b]+(x); v[d]=ROR32(v[d]^v[a],16); \
  v[c]=v[c]+v[d];     v[b]=ROR32(v[b]^v[c],12); \
  v[a]=v[a]+v[b]+(y); v[d]=ROR32(v[d]^v[a],8);  \
  v[c]=v[c]+v[d];     v[b]=ROR32(v[b]^v[c],7); }while(0)

static uint32_t load32(const uint8_t*p){
  return p[0]|(p[1]<<8)|(p[2]<<16)|((uint32_t)p[3]<<24); }
static void store32(uint8_t*p,uint32_t v){
  p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24; }

// compress: cv8 + block64 + counter + blocklen + flags -> 16 words
static void b3_compress(const uint32_t cv[8],const uint8_t block[64],uint64_t counter,
                        uint32_t blocklen,uint32_t flags,uint32_t out[16]){
  uint32_t m[16],v[16];
  for(int i=0;i<16;i++) m[i]=load32(block+4*i);
  memcpy(v,cv,32); memcpy(v+8,B3_IV,16);
  v[12]=(uint32_t)counter; v[13]=(uint32_t)(counter>>32);
  v[14]=blocklen; v[15]=flags;
  for(int round=0;round<7;round++){
    G(v,0,4,8,12,m[0],m[1]);  G(v,1,5,9,13,m[2],m[3]);
    G(v,2,6,10,14,m[4],m[5]); G(v,3,7,11,15,m[6],m[7]);
    G(v,0,5,10,15,m[8],m[9]); G(v,1,6,11,12,m[10],m[11]);
    G(v,2,7,8,13,m[12],m[13]);G(v,3,4,9,14,m[14],m[15]);
    uint32_t p[16]; for(int i=0;i<16;i++) p[i]=m[B3_PERM[i]];
    memcpy(m,p,sizeof m);
  }
  for(int i=0;i<8;i++){ out[i]=v[i]^v[i+8]; out[i+8]=v[i+8]^cv[i]; }
}

typedef struct { uint32_t cv[8]; uint64_t counter; uint8_t buf[64];
                 uint8_t buflen,blocks; uint32_t flags; } b3_chunk;
static void chunk_init(b3_chunk*c,const uint32_t key[8],uint64_t counter,uint32_t flags){
  memcpy(c->cv,key,32); c->counter=counter; c->buflen=0; c->blocks=0; c->flags=flags; }
static size_t chunk_len(const b3_chunk*c){ return c->blocks*64+c->buflen; }
static void chunk_update(b3_chunk*c,const uint8_t*in,size_t len){
  while(len){
    if(c->buflen==64){
      uint32_t out[16];
      b3_compress(c->cv,c->buf,c->counter,64,
                  c->flags|(c->blocks==0?CHUNK_START:0),out);
      memcpy(c->cv,out,32); c->blocks++; c->buflen=0; }
    size_t n=64-c->buflen; if(n>len)n=len;
    memcpy(c->buf+c->buflen,in,n); c->buflen+=n; in+=n; len-=n; }
}
// output 对象: 求 cv 或 root 输出
typedef struct { uint32_t cv[8]; uint8_t block[64]; uint64_t counter;
                 uint32_t blocklen,flags; } b3_out;
static void out_cv(const b3_out*o,uint32_t cv[8]){
  uint32_t out[16]; b3_compress(o->cv,o->block,o->counter,o->blocklen,o->flags,out);
  memcpy(cv,out,32); }
static void out_root(const b3_out*o,uint8_t out32[32]){
  uint32_t out[16];
  b3_compress(o->cv,o->block,o->counter,o->blocklen,o->flags|ROOT,out);
  for(int i=0;i<8;i++) store32(out32+4*i,out[i]); }
static b3_out chunk_output(const b3_chunk*c){
  b3_out o; memcpy(o.cv,c->cv,32);
  memset(o.block,0,64); memcpy(o.block,c->buf,c->buflen);
  o.counter=c->counter; o.blocklen=c->buflen;
  o.flags=c->flags|CHUNK_END|(c->blocks==0?CHUNK_START:0);
  return o; }
static b3_out parent_output(const uint32_t left[8],const uint32_t right[8],
                            const uint32_t key[8],uint32_t flags){
  b3_out o; memcpy(o.cv,key,32);
  for(int i=0;i<8;i++){ store32(o.block+4*i,left[i]); store32(o.block+32+4*i,right[i]); }
  o.counter=0; o.blocklen=64; o.flags=flags|PARENT;
  return o; }

// 通用 hash: key=8 words, flags 含模式位; 输入任意长
static void b3_hash(const uint32_t key[8],uint32_t flags,
                    const uint8_t*in,size_t len,uint8_t out32[32]){
  b3_chunk chunk; chunk_init(&chunk,key,0,flags);
  uint32_t stack[54][8]; int sp=0;
  while(len>0){
    if(chunk_len(&chunk)==1024){
      uint32_t cv[8]; b3_out o=chunk_output(&chunk); out_cv(&o,cv);
      uint64_t total=chunk.counter+1;
      while((total&1)==0){
        b3_out po=parent_output(stack[--sp],cv,key,flags); out_cv(&po,cv);
        total>>=1; }
      memcpy(stack[sp++],cv,32);
      chunk_init(&chunk,key,chunk.counter+1,flags); }
    size_t n=1024-chunk_len(&chunk); if(n>len)n=len;
    chunk_update(&chunk,in,n); in+=n; len-=n; }
  b3_out o=chunk_output(&chunk);
  while(sp>0){
    uint32_t cv[8]; out_cv(&o,cv);
    o=parent_output(stack[--sp],cv,key,flags); }
  out_root(&o,out32);
}

void blake3_derive(const uint8_t*ctx,size_t ctxlen,
                   const uint8_t*key,size_t keylen,uint8_t out[32]){
  uint8_t ctxkey[32];
  b3_hash(B3_IV,DERIVE_CTX,ctx,ctxlen,ctxkey);
  uint32_t kw[8]; for(int i=0;i<8;i++) kw[i]=load32(ctxkey+4*i);
  b3_hash(kw,DERIVE_MAT,key,keylen,out);
}

// ===== x25519.c =====

// ---------- X25519 (8x32 肢, 非恒定时间优化版, 灵车自用) ----------
// p = 2^255-19
typedef uint32_t fe[8];
static void fe_copy(fe h,const fe f){ memcpy(h,f,sizeof(fe)); }
static void fe_0(fe h){ memset(h,0,sizeof(fe)); }
static void fe_1(fe h){ fe_0(h); h[0]=1; }
static void fe_add(fe h,const fe f,const fe g){
  uint64_t c=0;
  for(int i=0;i<8;i++){ c+=(uint64_t)f[i]+g[i]; h[i]=(uint32_t)c; c>>=32; }
  if(c){ // 2^256 = 38 (mod p)
    uint64_t v=(uint64_t)h[0]+38*c; h[0]=(uint32_t)v; c=v>>32;
    for(int i=1;i<8&&c;i++){ v=(uint64_t)h[i]+c; h[i]=(uint32_t)v; c=v>>32; }
    if(c) h[0]+=38; } }
static void fe_sub(fe h,const fe f,const fe g){
  int64_t c=0;
  for(int i=0;i<8;i++){ c+=(int64_t)f[i]-g[i]; h[i]=(uint32_t)c; c>>=32; }
  if(c){ // 借位: 结果加 2^256, mod p 等价减 38
    int64_t v=(int64_t)h[0]+38*c; h[0]=(uint32_t)v; c=v>>32;
    for(int i=1;i<8&&c;i++){ v=(int64_t)h[i]+c; h[i]=(uint32_t)v; c=v>>32; }
    if(c) h[0]-=38; } }
// 约减: 输入 16 肢(每肢<2^32 的乘积和用 128 位累加), 输出 8 肢 < 2^256
static void fe_reduce(fe h,const unsigned __int128 t[16]){
  unsigned __int128 s[16];
  for(int i=0;i<16;i++) s[i]=t[i];
  // 高 8 肢 * 19 加到低位 (2^256 = 38 mod p, 先折 2^255)
  for(int i=8;i<16;i++) s[i-8]+=s[i]*38;
  uint64_t c=0;
  for(int i=0;i<8;i++){ unsigned __int128 v=s[i]+c; h[i]=(uint32_t)v; c=(uint64_t)(v>>32); }
  // c < 38*2^32 量级, 再折一次
  unsigned __int128 v=(unsigned __int128)h[0]+(unsigned __int128)c*38;
  h[0]=(uint32_t)v; c=(uint64_t)(v>>32);
  for(int i=1;i<8&&c;i++){ v=(unsigned __int128)h[i]+c; h[i]=(uint32_t)v; c=(uint64_t)(v>>32); }
  if(c){ v=(unsigned __int128)h[0]+(unsigned __int128)c*38; h[0]=(uint32_t)v;
         c=(uint64_t)(v>>32);
         for(int i=1;i<8&&c;i++){ v=(unsigned __int128)h[i]+c; h[i]=(uint32_t)v; c=(uint64_t)(v>>32); } }
}
static void fe_mul(fe h,const fe f,const fe g){
  unsigned __int128 t[16]={0};
  for(int i=0;i<8;i++) for(int j=0;j<8;j++)
    t[i+j]+=(unsigned __int128)f[i]*g[j];
  fe_reduce(h,t);
}
static void fe_sq(fe h,const fe f){ fe_mul(h,f,f); }
static void fe_mul121665(fe h,const fe f){
  unsigned __int128 t[16]={0};
  for(int i=0;i<8;i++) t[i]=(unsigned __int128)f[i]*121665;
  fe_reduce(h,t);
}
static void fe_cswap(fe f,fe g,int b){
  uint32_t mask=-(uint32_t)b;
  for(int i=0;i<8;i++){ uint32_t x=mask&(f[i]^g[i]); f[i]^=x; g[i]^=x; } }
// 完全约减到 [0,p)
static void fe_canon(fe h){
  // 先保证 h < 2^255+ 余量: 折 bit255
  uint32_t top=h[7]>>31;
  h[7]&=0x7fffffff;
  unsigned __int128 v=(unsigned __int128)h[0]+top*19;
  h[0]=(uint32_t)v; uint64_t c=(uint64_t)(v>>32);
  for(int i=1;i<8&&c;i++){ v=(unsigned __int128)h[i]+c; h[i]=(uint32_t)v; c=(uint64_t)(v>>32); }
  // 若 h>=p 则减 p (至多两次)
  for(int k=0;k<2;k++){
    fe t; int64_t borrow=0;
    static const uint32_t P[8]={0xffffffed,0xffffffff,0xffffffff,0xffffffff,
                                0xffffffff,0xffffffff,0xffffffff,0x7fffffff};
    for(int i=0;i<8;i++){ borrow+=(int64_t)h[i]-P[i]; t[i]=(uint32_t)borrow; borrow>>=32; }
    if(borrow==0) fe_copy(h,t); else break;
  }
}
static void fe_invert(fe out,const fe in){
  // p-2 = 2^255-21
  fe r; fe_1(r);
  for(int i=254;i>=0;i--){
    fe_sq(r,r);
    int bit;
    if(i>=5) bit=1;                       // 2^255-21 的高位全 1
    else bit=(0xeb>>i)&1;                 // 低 5 位: 01011
    if(bit) fe_mul(r,r,in);
  }
  fe_copy(out,r);
}
static void fe_frombytes(fe h,const uint8_t s[32]){
  for(int i=0;i<8;i++)
    h[i]=s[4*i]|(s[4*i+1]<<8)|(s[4*i+2]<<16)|((uint32_t)s[4*i+3]<<24);
  h[7]&=0x7fffffff;
}
static void fe_tobytes(uint8_t s[32],fe h){
  fe_canon(h);
  for(int i=0;i<8;i++){ s[4*i]=h[i]; s[4*i+1]=h[i]>>8; s[4*i+2]=h[i]>>16; s[4*i+3]=h[i]>>24; }
}
int x25519(uint8_t out[32],const uint8_t scalar[32],const uint8_t u[32]){
  uint8_t k[32]; memcpy(k,scalar,32);
  k[0]&=248; k[31]&=127; k[31]|=64;
  fe x1,x2,z2,x3,z3;
  fe_frombytes(x1,u); fe_1(x2); fe_0(z2); fe_copy(x3,x1); fe_1(z3);
  int swap=0;
  for(int t=254;t>=0;t--){
    int bit=(k[t/8]>>(t%8))&1;
    swap^=bit;
    fe_cswap(x2,x3,swap); fe_cswap(z2,z3,swap);
    swap=bit;
    fe a,b,c,d,e,aa,bb,da,cb;
    fe_add(a,x2,z2); fe_sq(aa,a);
    fe_sub(b,x2,z2); fe_sq(bb,b);
    fe_sub(e,aa,bb);
    fe_add(c,x3,z3); fe_sub(d,x3,z3);
    fe_mul(da,d,a); fe_mul(cb,c,b);
    fe_add(a,da,cb); fe_sq(x3,a);
    fe_sub(a,da,cb); fe_sq(a,a); fe_mul(z3,x1,a);
    fe_mul(x2,aa,bb);
    fe_mul121665(a,e); fe_add(a,a,aa); fe_mul(z2,e,a);
  }
  fe_cswap(x2,x3,swap); fe_cswap(z2,z3,swap);
  fe zi; fe_invert(zi,z2); fe_mul(x2,x2,zi);
  fe_tobytes(out,x2);
  uint8_t acc=0; for(int i=0;i<32;i++) acc|=out[i];
  return acc?0:-1;
}
void x25519_base(uint8_t out[32],const uint8_t scalar[32]){
  static const uint8_t base[32]={9};
  x25519(out,scalar,base);
}

// ===== aead.c =====

// ---------- ChaCha20-Poly1305 ----------
static uint32_t ld32(const uint8_t*p){ return p[0]|(p[1]<<8)|(p[2]<<16)|((uint32_t)p[3]<<24); }
static void st32(uint8_t*p,uint32_t v){ p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24; }
#define ROL32(x,n) (((x)<<(n))|((x)>>(32-(n))))
#define QR(s,a,b,c,d) do{ \
  s[a]+=s[b]; s[d]=ROL32(s[d]^s[a],16); s[c]+=s[d]; s[b]=ROL32(s[b]^s[c],12); \
  s[a]+=s[b]; s[d]=ROL32(s[d]^s[a],8);  s[c]+=s[d]; s[b]=ROL32(s[b]^s[c],7); }while(0)
static void chacha_block(const uint32_t st[16],uint8_t out[64]){
  uint32_t s[16]; memcpy(s,st,64);
  for(int i=0;i<10;i++){
    QR(s,0,4,8,12); QR(s,1,5,9,13); QR(s,2,6,10,14); QR(s,3,7,11,15);
    QR(s,0,5,10,15); QR(s,1,6,11,12); QR(s,2,7,8,13); QR(s,3,4,9,14); }
  for(int i=0;i<16;i++) st32(out+4*i,s[i]+st[i]);
}
static void chacha_xor(const uint8_t key[32],const uint8_t nonce[12],uint32_t ctr,
                       const uint8_t*in,size_t len,uint8_t*out){
  uint32_t st[16]={0x61707865,0x3320646e,0x79622d32,0x6b206574};
  for(int i=0;i<8;i++) st[4+i]=ld32(key+4*i);
  st[12]=ctr;
  for(int i=0;i<3;i++) st[13+i]=ld32(nonce+4*i);
  while(len){
    uint8_t block[64]; chacha_block(st,block); st[12]++;
    size_t n=len<64?len:64;
    for(size_t i=0;i<n;i++) out[i]=in[i]^block[i];
    in+=n; out+=n; len-=n; }
}
// Poly1305 (26-bit 肢)
typedef struct { uint32_t r[5],h[5],pad[4]; uint8_t buf[16]; size_t buflen; } poly;
static void poly_init(poly*p,const uint8_t key[32]){
  uint32_t t0=ld32(key),t1=ld32(key+4),t2=ld32(key+8),t3=ld32(key+12);
  p->r[0]=t0&0x3ffffff;
  p->r[1]=((t0>>26)|(t1<<6))&0x3ffff03;
  p->r[2]=((t1>>20)|(t2<<12))&0x3ffc0ff;
  p->r[3]=((t2>>14)|(t3<<18))&0x3f03fff;
  p->r[4]=(t3>>8)&0x00fffff;
  memset(p->h,0,sizeof p->h); p->buflen=0;
  for(int i=0;i<4;i++) p->pad[i]=ld32(key+16+4*i);
}
static void poly_block(poly*p,const uint8_t m[16],int final){
  uint32_t t0=ld32(m),t1=ld32(m+4),t2=ld32(m+8),t3=ld32(m+12);
  p->h[0]+=t0&0x3ffffff;
  p->h[1]+=((t0>>26)|(t1<<6))&0x3ffffff;
  p->h[2]+=((t1>>20)|(t2<<12))&0x3ffffff;
  p->h[3]+=((t2>>14)|(t3<<18))&0x3ffffff;
  p->h[4]+=(t3>>8)|(final?0:(1u<<24));
  uint64_t s1=p->r[1]*5ULL,s2=p->r[2]*5ULL,s3=p->r[3]*5ULL,s4=p->r[4]*5ULL;
  uint64_t d0=(uint64_t)p->h[0]*p->r[0]+(uint64_t)p->h[1]*s4+(uint64_t)p->h[2]*s3+(uint64_t)p->h[3]*s2+(uint64_t)p->h[4]*s1;
  uint64_t d1=(uint64_t)p->h[0]*p->r[1]+(uint64_t)p->h[1]*p->r[0]+(uint64_t)p->h[2]*s4+(uint64_t)p->h[3]*s3+(uint64_t)p->h[4]*s2;
  uint64_t d2=(uint64_t)p->h[0]*p->r[2]+(uint64_t)p->h[1]*p->r[1]+(uint64_t)p->h[2]*p->r[0]+(uint64_t)p->h[3]*s4+(uint64_t)p->h[4]*s3;
  uint64_t d3=(uint64_t)p->h[0]*p->r[3]+(uint64_t)p->h[1]*p->r[2]+(uint64_t)p->h[2]*p->r[1]+(uint64_t)p->h[3]*p->r[0]+(uint64_t)p->h[4]*s4;
  uint64_t d4=(uint64_t)p->h[0]*p->r[4]+(uint64_t)p->h[1]*p->r[3]+(uint64_t)p->h[2]*p->r[2]+(uint64_t)p->h[3]*p->r[1]+(uint64_t)p->h[4]*p->r[0];
  uint64_t c;
  c=d0>>26; p->h[0]=d0&0x3ffffff;
  d1+=c; c=d1>>26; p->h[1]=d1&0x3ffffff;
  d2+=c; c=d2>>26; p->h[2]=d2&0x3ffffff;
  d3+=c; c=d3>>26; p->h[3]=d3&0x3ffffff;
  d4+=c; c=d4>>26; p->h[4]=d4&0x3ffffff;
  p->h[0]+=c*5; c=p->h[0]>>26; p->h[0]&=0x3ffffff; p->h[1]+=c;
}
static void poly_update(poly*p,const uint8_t*in,size_t len){
  if(p->buflen){
    size_t n=16-p->buflen; if(n>len)n=len;
    memcpy(p->buf+p->buflen,in,n); p->buflen+=n; in+=n; len-=n;
    if(p->buflen==16){ poly_block(p,p->buf,0); p->buflen=0; } }
  while(len>=16){ poly_block(p,in,0); in+=16; len-=16; }
  if(len){ memcpy(p->buf,in,len); p->buflen=len; }
}
static void poly_final(poly*p){
  if(p->buflen){ uint8_t buf[16]={0}; memcpy(buf,p->buf,p->buflen);
                 buf[p->buflen]=1; poly_block(p,buf,1); p->buflen=0; }
}
static void poly_tag(poly*p,uint8_t tag[16]){
  uint64_t c;
  c=p->h[1]>>26; p->h[1]&=0x3ffffff; p->h[2]+=c;
  c=p->h[2]>>26; p->h[2]&=0x3ffffff; p->h[3]+=c;
  c=p->h[3]>>26; p->h[3]&=0x3ffffff; p->h[4]+=c;
  c=p->h[4]>>26; p->h[4]&=0x3ffffff; p->h[0]+=c*5;
  c=p->h[0]>>26; p->h[0]&=0x3ffffff; p->h[1]+=c;
  // g = h + 5 - 2^130; 若 h>=p 选 g
  uint32_t g[5];
  c=p->h[0]+5; g[0]=c&0x3ffffff; c>>=26;
  c+=p->h[1]; g[1]=c&0x3ffffff; c>>=26;
  c+=p->h[2]; g[2]=c&0x3ffffff; c>>=26;
  c+=p->h[3]; g[3]=c&0x3ffffff; c>>=26;
  c+=p->h[4]; c-=(1u<<26); g[4]=(uint32_t)c;
  uint32_t mask=(uint32_t)(c>>63)-1;   // h>=p 时 c 不借位 -> mask=0xffffffff
  uint32_t nmask=~mask;
  for(int i=0;i<5;i++) p->h[i]=(p->h[i]&nmask)|(g[i]&mask);
  uint32_t f[4];
  f[0]=p->h[0]|(p->h[1]<<26);
  f[1]=(p->h[1]>>6)|(p->h[2]<<20);
  f[2]=(p->h[2]>>12)|(p->h[3]<<14);
  f[3]=(p->h[3]>>18)|(p->h[4]<<8);
  uint64_t acc=0;
  for(int i=0;i<4;i++){ acc+=(uint64_t)f[i]+p->pad[i]; st32(tag+4*i,(uint32_t)acc); acc>>=32; }
}
static void chacha_poly_tag(const uint8_t key[32],const uint8_t nonce[12],
                            const uint8_t*aad,size_t aadlen,
                            const uint8_t*ct,size_t ctlen,uint8_t tag[16]){
  uint8_t block[64]; uint32_t st[16]={0x61707865,0x3320646e,0x79622d32,0x6b206574};
  for(int i=0;i<8;i++) st[4+i]=ld32(key+4*i);
  st[12]=0; for(int i=0;i<3;i++) st[13+i]=ld32(nonce+4*i);
  chacha_block(st,block);
  poly p; poly_init(&p,block);
  poly_update(&p,aad,aadlen);
  if(aadlen%16){ uint8_t z[16]={0}; poly_update(&p,z,16-aadlen%16); }
  poly_update(&p,ct,ctlen);
  if(ctlen%16){ uint8_t z[16]={0}; poly_update(&p,z,16-ctlen%16); }
  uint8_t lens[16]; memset(lens,0,16);
  for(int i=0;i<8;i++){ lens[i]=(aadlen>>(8*i))&0xff; lens[8+i]=(ctlen>>(8*i))&0xff; }
  poly_update(&p,lens,16);
  poly_final(&p);
  poly_tag(&p,tag);
}
void chacha_seal(const uint8_t key[32],const uint8_t nonce[12],
                 const uint8_t*aad,size_t aadlen,const uint8_t*pt,size_t len,uint8_t*out){
  chacha_xor(key,nonce,1,pt,len,out);
  chacha_poly_tag(key,nonce,aad,aadlen,out,len,out+len);
}
int chacha_open(const uint8_t key[32],const uint8_t nonce[12],
                const uint8_t*aad,size_t aadlen,const uint8_t*ct,size_t len,uint8_t*out){
  if(len<16) return -1;
  uint8_t tag[16];
  chacha_poly_tag(key,nonce,aad,aadlen,ct,len-16,tag);
  uint8_t diff=0; for(int i=0;i<16;i++) diff|=tag[i]^ct[len-16+i];
  if(diff) return -1;
  chacha_xor(key,nonce,1,ct,len-16,out);
  return 0;
}

// ---------- AES-256-GCM ----------
static const uint8_t AES_SBOX[256]={
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};
static void aes256_expand(const uint8_t key[32],uint8_t rk[240]){
  memcpy(rk,key,32);
  static const uint8_t rcon[7]={1,2,4,8,16,32,64};
  for(int i=8;i<60;i++){
    uint8_t t[4]; memcpy(t,rk+4*(i-1),4);
    if(i%8==0){ uint8_t x=t[0];
      t[0]=AES_SBOX[t[1]]^rcon[i/8-1]; t[1]=AES_SBOX[t[2]];
      t[2]=AES_SBOX[t[3]]; t[3]=AES_SBOX[x]; }
    else if(i%8==4){ for(int j=0;j<4;j++) t[j]=AES_SBOX[t[j]]; }
    for(int j=0;j<4;j++) rk[4*i+j]=rk[4*(i-8)+j]^t[j]; }
}
static uint8_t xtime(uint8_t x){ return (x<<1)^((x>>7)*0x1b); }
static void aes256_block(const uint8_t rk[240],const uint8_t in[16],uint8_t out[16]){
  uint8_t s[16];
  for(int i=0;i<16;i++) s[i]=in[i]^rk[i];
  for(int round=1;round<14;round++){
    uint8_t t[16];
    for(int i=0;i<16;i++) t[i]=AES_SBOX[s[i]];
    // ShiftRows: state 按列存储 s[col*4+row]
    for(int r=0;r<4;r++) for(int c=0;c<4;c++)
      s[c*4+r]=t[((c+r)%4)*4+r];
    // MixColumns
    for(int c=0;c<4;c++){
      uint8_t*a=s+c*4;
      uint8_t a0=a[0],a1=a[1],a2=a[2],a3=a[3];
      a[0]=xtime(a0)^(xtime(a1)^a1)^a2^a3;
      a[1]=a0^xtime(a1)^(xtime(a2)^a2)^a3;
      a[2]=a0^a1^xtime(a2)^(xtime(a3)^a3);
      a[3]=(xtime(a0)^a0)^a1^a2^xtime(a3); }
    for(int i=0;i<16;i++) s[i]^=rk[round*16+i];
  }
  uint8_t t[16];
  for(int i=0;i<16;i++) t[i]=AES_SBOX[s[i]];
  for(int r=0;r<4;r++) for(int c=0;c<4;c++)
    s[c*4+r]=t[((c+r)%4)*4+r];
  for(int i=0;i<16;i++) out[i]=s[i]^rk[224+i];
}
// GHASH: GF(2^128), 4-bit 查表(比逐位实现快一个数量级)
typedef struct { uint64_t hi[16],lo[16]; } gkey;
static uint64_t be64(const uint8_t*p){ uint64_t v=0; for(int i=0;i<8;i++) v=v<<8|p[i]; return v; }
static void gkey_init(gkey*g,const uint8_t h[16]){
  uint64_t vh=be64(h),vl=be64(h+8);
  g->hi[0]=g->lo[0]=0; g->hi[8]=vh; g->lo[8]=vl;
  for(int i=4;i;i>>=1){ uint64_t r=(vl&1)*0xe100000000000000ULL;
    vl=vh<<63|vl>>1; vh=(vh>>1)^r; g->hi[i]=vh; g->lo[i]=vl; }
  for(int i=2;i<16;i<<=1) for(int j=1;j<i;j++){
    g->hi[i+j]=g->hi[i]^g->hi[j]; g->lo[i+j]=g->lo[i]^g->lo[j]; } }
static void ghash_mul(uint8_t x[16],const gkey*g){
  static const uint16_t R4[16]={0x0000,0x1c20,0x3840,0x2460,0x7080,0x6ca0,0x48c0,0x54e0,
                                0xe100,0xfd20,0xd940,0xc560,0x9180,0x8da0,0xa9c0,0xb5e0};
  uint64_t zh=0,zl=0;
  for(int i=31;i>=0;i--){
    int n=(i&1)?x[i/2]&15:x[i/2]>>4;
    if(i!=31){ int r=zl&15; zl=zh<<60|zl>>4; zh=(zh>>4)^((uint64_t)R4[r]<<48); }
    zh^=g->hi[n]; zl^=g->lo[n]; }
  for(int i=0;i<8;i++){ x[i]=zh>>(56-8*i); x[8+i]=zl>>(56-8*i); } }
static void ghash(const uint8_t h[16],const uint8_t*aad,size_t aadlen,
                  const uint8_t*ct,size_t ctlen,uint8_t out[16]){
  uint8_t y[16]={0}; gkey g; gkey_init(&g,h);
  const uint8_t*parts[2]={aad,ct}; size_t lens[2]={aadlen,ctlen};
  for(int part=0;part<2;part++){
    const uint8_t*p=parts[part]; size_t len=lens[part];
    while(len){
      size_t n=len<16?len:16;
      for(size_t i=0;i<n;i++) y[i]^=p[i];
      ghash_mul(y,&g); p+=n; len-=n; } }
  uint8_t lensb[16]={0};
  uint64_t ab=(uint64_t)aadlen*8,cb=(uint64_t)ctlen*8;
  for(int i=0;i<8;i++){ lensb[7-i]=(ab>>(8*i))&0xff; lensb[15-i]=(cb>>(8*i))&0xff; }
  for(int i=0;i<16;i++) y[i]^=lensb[i];
  ghash_mul(y,&g);
  memcpy(out,y,16);
}
static void aesgcm_crypt(const uint8_t rk[240],const uint8_t nonce[12],
                         const uint8_t*in,size_t len,uint8_t*out){
  uint8_t ctr[16]={0}; memcpy(ctr,nonce,12); ctr[15]=2;
  while(len){
    uint8_t ks[16]; aes256_block(rk,ctr,ks);
    size_t n=len<16?len:16;
    for(size_t i=0;i<n;i++) out[i]=in[i]^ks[i];
    in+=n; out+=n; len-=n;
    for(int i=15;i>=12;i--){ if(++ctr[i]) break; } }
}
static void aesgcm_tag(const uint8_t rk[240],const uint8_t nonce[12],
                       const uint8_t*aad,size_t aadlen,
                       const uint8_t*ct,size_t ctlen,uint8_t tag[16]){
  uint8_t h[16]={0},s[16],j0[16]={0},ej0[16];
  aes256_block(rk,h,h);
  ghash(h,aad,aadlen,ct,ctlen,s);
  memcpy(j0,nonce,12); j0[15]=1;
  aes256_block(rk,j0,ej0);
  for(int i=0;i<16;i++) tag[i]=s[i]^ej0[i];
}
void aesgcm_seal(const uint8_t key[32],const uint8_t nonce[12],
                 const uint8_t*aad,size_t aadlen,const uint8_t*pt,size_t len,uint8_t*out){
  uint8_t rk[240]; aes256_expand(key,rk);
  aesgcm_crypt(rk,nonce,pt,len,out);
  aesgcm_tag(rk,nonce,aad,aadlen,out,len,out+len);
}
int aesgcm_open(const uint8_t key[32],const uint8_t nonce[12],
                const uint8_t*aad,size_t aadlen,const uint8_t*ct,size_t len,uint8_t*out){
  if(len<16) return -1;
  uint8_t rk[240],tag[16]; aes256_expand(key,rk);
  aesgcm_tag(rk,nonce,aad,aadlen,ct,len-16,tag);
  uint8_t diff=0; for(int i=0;i<16;i++) diff|=tag[i]^ct[len-16+i];
  if(diff) return -1;
  aesgcm_crypt(rk,nonce,ct,len-16,out);
  return 0;
}

// ===== mlkem.c =====

// ---------- ML-KEM-768 封装 (FIPS 203, 仅 encapsulate) ----------
#define Q 3329
typedef int16_t mpoly[256];
static int modq(int x){ x%=Q; return x<0?x+Q:x; }
static int bitrev7(int i){ int r=0; for(int k=0;k<7;k++){ r=(r<<1)|((i>>k)&1); } return r; }
static int zeta_pow(int e){ int r=1,b=17; while(e){ if(e&1)r=r*b%Q; b=b*b%Q; e>>=1; } return r; }

static void ntt(mpoly r){
  int k=1;
  for(int len=128;len>=2;len>>=1)
    for(int start=0;start<256;start+=2*len){
      int zeta=zeta_pow(bitrev7(k++));
      for(int j=start;j<start+len;j++){
        int t=zeta*r[j+len]%Q;
        r[j+len]=modq(r[j]-t);
        r[j]=modq(r[j]+t); } }
}
static void invntt(mpoly r){
  int k=127;
  for(int len=2;len<=128;len<<=1)
    for(int start=0;start<256;start+=2*len){
      int zeta=zeta_pow(bitrev7(k--));
      for(int j=start;j<start+len;j++){
        int t=r[j];
        r[j]=modq(t+r[j+len]);
        r[j+len]=modq(zeta*(r[j+len]-t)); } }
  for(int i=0;i<256;i++) r[i]=r[i]*3303%Q;
}
static void basemul(int16_t r[2],const int16_t a[2],const int16_t b[2],int zeta){
  r[0]=modq(a[0]*b[0]+a[1]*b[1]%Q*zeta);
  r[1]=modq(a[0]*b[1]+a[1]*b[0]);
}
static void poly_mul_ntt(mpoly r,const mpoly a,const mpoly b){
  for(int i=0;i<64;i++){
    int zeta=zeta_pow(bitrev7(64+i));
    basemul(&r[4*i],&a[4*i],&b[4*i],zeta);
    basemul(&r[4*i+2],&a[4*i+2],&b[4*i+2],Q-zeta); }
}
static void poly_add(mpoly r,const mpoly a,const mpoly b){
  for(int i=0;i<256;i++) r[i]=modq(a[i]+b[i]); }

// A[i][j] = SampleNTT(rho || j || i)
static void sample_ntt(mpoly r,const uint8_t rho[32],int i,int j){
  uint8_t in[34]; memcpy(in,rho,32); in[32]=j; in[33]=i;
  uint8_t buf[168*8]; // XOF 流, 足够采满 256 个系数
  shake128(in,34,buf,sizeof buf);
  int n=0;
  for(size_t p=0;p+3<=sizeof buf&&n<256;p+=3){
    int d1=buf[p]|((buf[p+1]&0x0f)<<8);
    int d2=(buf[p+1]>>4)|(buf[p+2]<<4);
    if(d1<Q&&n<256) r[n++]=d1;
    if(d2<Q&&n<256) r[n++]=d2; }
}
// CBD eta=2: PRF = SHAKE256(sigma||nonce,128)
static void sample_cbd(mpoly r,const uint8_t sigma[32],int nonce){
  uint8_t in[33]; memcpy(in,sigma,32); in[32]=nonce;
  uint8_t buf[128]; shake256(in,33,buf,128);
  for(int i=0;i<256;i++){
    int byte=buf[i/2];
    int nib=(i%2)?byte>>4:byte&0x0f;
    int a=(nib&1)+((nib>>1)&1), b=((nib>>2)&1)+((nib>>3)&1);
    r[i]=modq(a-b); }
}
static void poly_frombytes(mpoly r,const uint8_t*in){  // 12-bit 打包, 384 字节
  for(int i=0;i<128;i++){
    r[2*i]=in[3*i]|((in[3*i+1]&0x0f)<<8);
    r[2*i+1]=(in[3*i+1]>>4)|(in[3*i+2]<<4); }
}
static int compress(int x,int d){
  return (int)(((uint32_t)x<<d)*2+Q)/(2*Q)&((1<<d)-1); }
static void poly_compress(uint8_t*out,const mpoly r,int d){
  // d=10: 320 字节; d=4: 128 字节
  uint32_t acc=0; int bits=0; size_t o=0;
  for(int i=0;i<256;i++){
    acc|=((uint32_t)compress(r[i],d))<<bits; bits+=d;
    while(bits>=8){ out[o++]=acc&0xff; acc>>=8; bits-=8; } }
  if(bits) out[o++]=acc&0xff;
}

void mlkem768_encaps(const uint8_t ek[1184],const uint8_t m[32],
                     uint8_t ct[1088],uint8_t ss[32]){
  uint8_t h[32],g_in[64],g[64];
  sha3_256(ek,1184,h);
  memcpy(g_in,m,32); memcpy(g_in+32,h,32);
  sha3_512(g_in,64,g);                 // K=g[0:32], coins=g[32:64]
  memcpy(ss,g,32);
  const uint8_t*coins=g+32;
  const uint8_t*rho=ek+1152;
  mpoly t[3],r[3],e1[3],e2,u[3],v;
  for(int i=0;i<3;i++){
    poly_frombytes(t[i],ek+384*i);
    sample_cbd(r[i],coins,i);
    sample_cbd(e1[i],coins,3+i);
    ntt(r[i]); }
  sample_cbd(e2,coins,6);
  for(int i=0;i<3;i++){
    mpoly acc={0};
    for(int j=0;j<3;j++){
      mpoly a,prod;
      sample_ntt(a,rho,j,i);           // A[j][i], u = A^T r
      poly_mul_ntt(prod,a,r[j]);
      poly_add(acc,acc,prod); }
    invntt(acc);
    poly_add(u[i],acc,e1[i]); }
  {
    mpoly acc={0};
    for(int i=0;i<3;i++){
      mpoly prod; poly_mul_ntt(prod,t[i],r[i]); poly_add(acc,acc,prod); }
    invntt(acc);
    poly_add(v,acc,e2);
    for(int i=0;i<256;i++){
      int bit=(m[i/8]>>(i%8))&1;
      v[i]=modq(v[i]+bit*1665); } }
  for(int i=0;i<3;i++) poly_compress(ct+320*i,u[i],10);
  poly_compress(ct+960,v,4);
}
