// vless-ws.c — 纯 C 原型: VLESS(明文) over WebSocket 服务端, TCP 转发
// 用法: ./vless-ws -c <conf>   或   ./vless-ws <port> <uuid> <path>
// conf 三行: port=18080 / uuid=<uuid> / path=/abc123 (# 注释)
// 无 Encryption / Vision / UDP / TLS。仅原型验证体积与内存, 勿直接公网裸奔。
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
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

// ---------- 参数 ----------
#define BUFSZ       16384
#define MAX_CONN    256     // 最大并发连接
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
static int writen(int fd,const void*buf,size_t n){
  const uint8_t*p=buf; while(n){ ssize_t r=write(fd,p,n); if(r<0&&errno==EINTR) continue;
    if(r<=0) return -1; p+=r; n-=r; } return 0;
}

// ---------- 连接状态与 WS 解帧 ----------
typedef struct {
  uint8_t in[BUFSZ];      size_t in_n;          // 客户端原始字节
  uint8_t up[BUFSZ];      size_t up_n,up_off;   // 已解包, 待写目标
  uint8_t out[BUFSZ+512]; size_t out_n,out_off; // 已封帧, 待写客户端
  uint64_t left; uint8_t mask[4]; unsigned mpos;
} conn_t;

// 控制帧(<=125)追加到下行队列, 空间不够返回 -1
static int queue_ctl(conn_t*k,int op,const uint8_t*d,size_t len){
  if(k->out_n+2+len>sizeof k->out) return -1;
  k->out[k->out_n++]=0x80|op; k->out[k->out_n++]=len;
  if(len) memcpy(k->out+k->out_n,d,len);
  k->out_n+=len; return 0;
}
// 流式解帧 in -> up, 支持任意大小的帧; 返回 -1 表示 close 帧或协议错误
static int parse(conn_t*k){
  size_t p=0; int rc=0;
  for(;;){
    size_t av=k->in_n-p;
    if(k->left){
      size_t m=av; if(m>k->left) m=k->left;
      if(m>sizeof k->up-k->up_n) m=sizeof k->up-k->up_n;
      if(!m) break;
      for(size_t i=0;i<m;i++) k->up[k->up_n++]=k->in[p++]^k->mask[k->mpos++&3];
      k->left-=m; continue; }
    if(av<2) break;
    const uint8_t*h=k->in+p;
    int op=h[0]&0x0f, masked=h[1]&0x80; uint64_t len=h[1]&0x7f;
    size_t ext=len==126?2:len==127?8:0, hl=2+ext+(masked?4:0);
    if(av<hl) break;
    if(ext){ len=0; for(size_t i=0;i<ext;i++) len=(len<<8)|h[2+i]; }
    uint8_t mask[4]={0}; if(masked) memcpy(mask,h+2+ext,4);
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
static int dial(const char*host,int port){
  struct addrinfo hints={.ai_socktype=SOCK_STREAM},*res=NULL;
  char ps[8]; snprintf(ps,sizeof ps,"%d",port);
  if(getaddrinfo(host,ps,&hints,&res)) return -1;
  int t=-1;
  for(struct addrinfo*ai=res;ai;ai=ai->ai_next){
    t=socket(ai->ai_family,SOCK_STREAM,0);
    if(t<0) continue;
    if(!nonblock(t)){
      if(!connect(t,ai->ai_addr,ai->ai_addrlen)) break;
      if(errno==EINPROGRESS){
        struct pollfd pf={t,POLLOUT,0}; int e=0; socklen_t el=sizeof e;
        if(poll(&pf,1,CONN_MS)==1&&!getsockopt(t,SOL_SOCKET,SO_ERROR,&e,&el)&&!e) break; } }
    close(t); t=-1; }
  freeaddrinfo(res);
  return t;
}

// ---------- 双向转发(非阻塞, 带背压) ----------
static void relay(conn_t*k,int c,int t){
  time_t last=now(),sent=last,closing=0;
  int ceof=0,teof=0,fin=0;
  for(;;){
    if(!ceof&&parse(k)) ceof=1;
    if(teof&&!fin&&!k->out_n){ uint8_t code[2]={0x03,0xe8}; queue_ctl(k,8,code,2); fin=1; }
    if(fin&&!k->out_n) break;                     // 下行和 close 帧已发完
    if(ceof&&k->up_off==k->up_n) break;           // 上行已发完
    time_t tm=now();
    if((ceof||teof)&&!closing) closing=tm;
    if(closing?tm-closing>=LINGER_SEC:tm-last>=IDLE_SEC) break;
    if(!closing&&!k->out_n&&tm-sent>=PING_SEC){ queue_ctl(k,9,NULL,0); sent=tm; }

    struct pollfd pf[2]={{c,0,0},{t,0,0}};
    if(!ceof&&k->in_n<sizeof k->in) pf[0].events|=POLLIN;
    if(k->out_n) pf[0].events|=POLLOUT;
    if(!teof&&!k->out_n) pf[1].events|=POLLIN;
    if(k->up_off<k->up_n) pf[1].events|=POLLOUT;
    for(int i=0;i<2;i++) if(!pf[i].events) pf[i].fd=-1; // 避免 HUP 空转
    if(poll(pf,2,1000)<0){ if(errno==EINTR) continue; break; }

    if((pf[0].events&POLLIN)&&pf[0].revents){
      ssize_t r=read(c,k->in+k->in_n,sizeof k->in-k->in_n);
      if(r>0){ k->in_n+=r; if(k->left||(k->in[0]&0x0f)<8) last=now(); } // pong 不算活跃
      else if(!r||!again()) ceof=1; }
    if((pf[0].events&POLLOUT)&&pf[0].revents){
      ssize_t r=write(c,k->out+k->out_off,k->out_n-k->out_off);
      if(r>0){ k->out_off+=r; sent=now(); if(k->out_off==k->out_n) k->out_off=k->out_n=0; }
      else if(!again()) break; }
    if((pf[1].events&POLLOUT)&&pf[1].revents){
      ssize_t r=write(t,k->up+k->up_off,k->up_n-k->up_off);
      if(r>0){ k->up_off+=r; last=now(); }
      else if(!again()){ k->up_off=k->up_n; teof=1; }
      if(k->up_off==k->up_n) k->up_off=k->up_n=0; }
    if((pf[1].events&POLLIN)&&pf[1].revents&&!k->out_n){
      ssize_t r=read(t,k->out+4,BUFSZ);
      if(r>0){ last=now();
        if(r<126){ k->out[2]=0x82; k->out[3]=r; k->out_off=2; }
        else { k->out[0]=0x82; k->out[1]=126; k->out[2]=r>>8; k->out[3]=r; k->out_off=0; }
        k->out_n=r+4; }
      else if(!r||!again()) teof=1; }
  }
  // 优雅关闭: 先发 FIN, 再读掉对端残留, 避免 RST 丢尾部数据
  shutdown(c,SHUT_WR); shutdown(t,SHUT_WR);
  struct pollfd pf={c,POLLIN,0}; time_t end=now()+2;
  while(!ceof&&now()<end&&poll(&pf,1,500)>=0)
    if(pf.revents&&read(c,k->in,sizeof k->in)<=0) break;
}

// ---------- 连接处理 ----------
static uint8_t g_uuid[16]; static char g_path[256];

static void handle(int c){
  static conn_t k;                                // fork 后每进程独立
  signal(SIGALRM,SIG_DFL); alarm(HS_TIMEOUT);     // 握手超时直接结束子进程
  char req[8192]; size_t n=0; char*end=NULL;
  while(!end){
    if(n>=sizeof req-1) return;
    ssize_t r=read(c,req+n,sizeof req-1-n); if(r<=0) return;
    n+=r; req[n]=0; end=strstr(req,"\r\n\r\n"); }
  size_t hlen=end+4-req, extra=n-hlen;            // 保留紧跟请求头的 WS 数据
  if(extra>sizeof k.in) return;
  memcpy(k.in,req+hlen,extra); k.in_n=extra; end[2]=0;
  char method[16],path[512];
  if(sscanf(req,"%15s %511s",method,path)!=2) return;
  char*key=NULL;
  for(char*line=strtok(req,"\r\n");line;line=strtok(NULL,"\r\n"))
    if(!strncasecmp(line,"Sec-WebSocket-Key:",18)){ key=line+18; while(*key==' ')key++; }
  if(strcmp(method,"GET")||strcmp(path,g_path)||!key){
    const char*r="HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    writen(c,r,strlen(r)); return; }
  char combo[256]; snprintf(combo,sizeof combo,"%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11",key);
  uint8_t digest[20]; sha1((uint8_t*)combo,strlen(combo),digest);
  char accept[64]; b64(digest,20,accept);
  char resp[512];
  int rl=snprintf(resp,sizeof resp,
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
    "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",accept);
  if(writen(c,resp,rl)) return;

  char host[256]; int port=0,h;
  for(;;){
    if(parse(&k)) return;
    if(k.out_n){ if(writen(c,k.out,k.out_n)) return; k.out_n=0; }
    h=vless_hdr(k.up,k.up_n,g_uuid,host,&port);
    if(h<0) return;
    if(h>0) break;
    ssize_t r=read(c,k.in+k.in_n,sizeof k.in-k.in_n); if(r<=0) return;
    k.in_n+=r; }
  k.up_off=h; if(k.up_off==k.up_n) k.up_off=k.up_n=0; // 头后的数据直接转发
  int t=dial(host,port);
  if(t<0) return;
  alarm(0);
  if(nonblock(c)){ close(t); return; }
  k.out[0]=0x82; k.out[1]=2; k.out[2]=0; k.out[3]=0; k.out_n=4; // VLESS 响应头
  relay(&k,c,t);
  close(t);
}

static void on_chld(int sig){ (void)sig; }

int main(int argc,char**argv){
  char port_s[16]="",uuid_s[64]="";
  if(argc==3&&!strcmp(argv[1],"-c")){
    FILE*f=fopen(argv[2],"r"); if(!f){ perror("open conf"); return 1; }
    char line[256];
    while(fgets(line,sizeof line,f)){
      char*k=strtok(line,"= \t\r\n"),*v=strtok(NULL," \t\r\n");
      if(!k||!v||k[0]=='#') continue;
      if(!strcmp(k,"port")) snprintf(port_s,sizeof port_s,"%s",v);
      else if(!strcmp(k,"uuid")) snprintf(uuid_s,sizeof uuid_s,"%s",v);
      else if(!strcmp(k,"path")) snprintf(g_path,sizeof g_path,"%s",v);
    }
    fclose(f);
    if(!port_s[0]||!uuid_s[0]||!g_path[0]){ fprintf(stderr,"conf 缺 port/uuid/path\n"); return 1; }
  }else if(argc==4){
    snprintf(port_s,sizeof port_s,"%s",argv[1]);
    snprintf(uuid_s,sizeof uuid_s,"%s",argv[2]);
    snprintf(g_path,sizeof g_path,"%s",argv[3]);
  }else{ fprintf(stderr,"用法: %s -c <conf> | <port> <uuid> <path>\n",argv[0]); return 1; }
  if(parse_uuid(uuid_s,g_uuid)){ fprintf(stderr,"uuid 格式不对\n"); return 1; }
  signal(SIGPIPE,SIG_IGN);
  struct sigaction sa={.sa_handler=on_chld}; sigaction(SIGCHLD,&sa,NULL); // 打断 accept/poll
  int on=1,off=0,s=socket(AF_INET6,SOCK_STREAM,0);
  if(s>=0){                                          // 双栈优先, 无 IPv6 的灵车落回 IPv4
    setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);
    setsockopt(s,IPPROTO_IPV6,IPV6_V6ONLY,&off,sizeof off);
    struct sockaddr_in6 addr={.sin6_family=AF_INET6,.sin6_port=htons(atoi(port_s))};
    if(bind(s,(struct sockaddr*)&addr,sizeof addr)){ close(s); s=-1; } }
  if(s<0){
    s=socket(AF_INET,SOCK_STREAM,0);
    if(s>=0){ setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);
      struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(atoi(port_s))};
      if(bind(s,(struct sockaddr*)&addr,sizeof addr)){ close(s); s=-1; } } }
  if(s<0||listen(s,128)){ perror("bind/listen"); return 1; }
  printf("vless-ws listening :%s\n",port_s); fflush(stdout);
  int live=0;
  for(;;){
    while(waitpid(-1,NULL,WNOHANG)>0) live--;
    int c=accept(s,NULL,NULL);
    if(c<0){ if(errno!=EINTR) sleep(1); continue; }   // fd 耗尽时不空转
    while(waitpid(-1,NULL,WNOHANG)>0) live--;
    if(live>=MAX_CONN){ close(c); continue; }
    pid_t pid=fork();
    if(pid==0){ close(s); handle(c); _exit(0); }
    if(pid>0) live++;
    close(c); }
}
