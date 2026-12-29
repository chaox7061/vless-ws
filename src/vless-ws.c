// vless-ws.c — 纯 C 原型: VLESS(明文) over WebSocket 服务端, TCP 转发
// 用法: ./vless-ws <port> <uuid> <path>   例: ./vless-ws 18080 <uuid> /abc123
// 无 Encryption / Vision / UDP / TLS。仅原型验证体积与内存, 勿直接公网裸奔。
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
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
#include <fcntl.h>
#include <sys/mman.h>
#include <time.h>
#include <sys/time.h>
#include <unistd.h>

// ---------- SHA-1 (WS 握手用) ----------
typedef struct { uint32_t h[5]; uint64_t len; uint8_t buf[64]; size_t n; } sha1_t;
#define ROL(x,b) (((x)<<(b))|((x)>>(32-(b))))
static void sha1_block(sha1_t*s,const uint8_t*p){
  uint32_t w[80]; for(int i=0;i<16;i++) w[i]=(p[i*4]<<24)|(p[i*4+1]<<16)|(p[i*4+2]<<8)|p[i*4+3];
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

// ---------- 工具 ----------
static int readn(int fd,void*buf,size_t n){
  uint8_t*p=buf; while(n){ ssize_t r=read(fd,p,n); if(r<=0) return -1; p+=r; n-=r; } return 0;
}
static int writen(int fd,const void*buf,size_t n){
  const uint8_t*p=buf; while(n){ ssize_t r=write(fd,p,n); if(r<=0) return -1; p+=r; n-=r; } return 0;
}
static void set_timeout(int fd,int sec){
  struct timeval tv={sec,0};
  setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
  setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof tv);
}
static int hexv(char c){ return isdigit(c)?c-'0':(tolower(c)-'a'+10); }
static int parse_uuid(const char*s,uint8_t out[16]){
  int n=0; for(;*s;s++){ if(*s=='-') continue; if(!isxdigit(s[0])||!isxdigit(s[1])||n>=16) return -1;
    out[n++]=hexv(s[0])*16+hexv(s[1]); s++; } return n==16?0:-1;
}

// ---------- WS 帧 ----------
typedef struct { int fd; uint8_t buf[65536]; size_t start,end; } ws_t;
static int ws_write_op(int fd,int opcode,const uint8_t*data,size_t len){
  uint8_t h[10]; size_t hn;
  h[0]=0x80|opcode;
  if(len<126){ h[1]=len; hn=2; }
  else if(len<65536){ h[1]=126; h[2]=len>>8; h[3]=len; hn=4; }
  else { h[1]=127; for(int i=0;i<8;i++) h[2+i]=(len>>((7-i)*8))&0xff; hn=10; }
  return writen(fd,h,hn)||writen(fd,data,len);
}
// 从 WS 读恰好 n 字节载荷(跨帧拼接), 返回 -1 失败
static int ws_readn(ws_t*w,void*out,size_t n){
  uint8_t*p=out;
  while(n){
    if(w->start<w->end){ size_t avail=w->end-w->start, take=avail<n?avail:n;
      memcpy(p,w->buf+w->start,take); w->start+=take; p+=take; n-=take; continue; }
    uint8_t h[2]; if(readn(w->fd,h,2)) return -1;
    int opcode=h[0]&0x0f; uint64_t len=h[1]&0x7f; int masked=h[1]&0x80;
    if(len==126){ uint8_t e[2]; if(readn(w->fd,e,2)) return -1; len=(e[0]<<8)|e[1]; }
    else if(len==127){ uint8_t e[8]; if(readn(w->fd,e,8)) return -1; len=0;
      for(int i=0;i<8;i++) len=(len<<8)|e[i]; }
    uint8_t mask[4]={0}; if(masked&&readn(w->fd,mask,4)) return -1;
    if(opcode==8) return -1;                       // close
    if(opcode==9||opcode==10){                     // ping 回 pong, pong 丢弃
      uint8_t tmp[125]; if(len>sizeof tmp) return -1;
      if(len&&readn(w->fd,tmp,len)) return -1;
      if(masked) for(uint64_t i=0;i<len;i++) tmp[i]^=mask[i%4];
      if(opcode==9&&ws_write_op(w->fd,10,tmp,len)) return -1;
      continue; }
    if(len>sizeof w->buf) return -1;               // 原型限制单帧 64K
    if(readn(w->fd,w->buf,len)) return -1;
    if(masked) for(uint64_t i=0;i<len;i++) w->buf[i]^=mask[i%4];
    w->start=0; w->end=len;
  }
  return 0;
}
static int ws_write(int fd,const uint8_t*data,size_t len){
  return ws_write_op(fd,2,data,len);                // FIN + binary
}

// ---------- 连接处理 ----------
static uint8_t g_uuid[16]; static char g_path[256];

static void handle(int c){
  set_timeout(c,15);                                 // 握手阶段超时, 防慢速挂连接
  // 读 HTTP 请求头
  char req[8192]; size_t n=0;
  while(n<sizeof req-1){ ssize_t r=read(c,req+n,sizeof req-1-n); if(r<=0) goto done;
    n+=r; req[n]=0; if(strstr(req,"\r\n\r\n")) break; }
  char method[16],path[512];
  if(sscanf(req,"%15s %511s",method,path)!=2) goto done;
  char*key=NULL;
  for(char*line=strtok(req,"\r\n");line;line=strtok(NULL,"\r\n"))
    if(!strncasecmp(line,"Sec-WebSocket-Key:",18)){ key=line+18; while(*key==' ')key++; }
  if(strcmp(method,"GET")||strcmp(path,g_path)||!key){
    const char*r="HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    writen(c,r,strlen(r)); goto done; }
  char combo[256]; snprintf(combo,sizeof combo,"%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11",key);
  uint8_t digest[20]; sha1((uint8_t*)combo,strlen(combo),digest);
  char accept[64]; b64(digest,20,accept);
  char resp[512];
  int rl=snprintf(resp,sizeof resp,
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
    "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",accept);
  if(writen(c,resp,rl)) goto done;

  ws_t w={.fd=c,.start=0,.end=0};
  // VLESS 头: ver(1) uuid(16) addonsLen(1) addons cmd(1) port(2) atyp(1) addr
  uint8_t hdr[2+16]; if(ws_readn(&w,hdr,18)) goto done;
  if(hdr[0]!=0||memcmp(hdr+1,g_uuid,16)) goto done;
  uint8_t alen=hdr[17]; uint8_t skip[256];
  if(alen&&ws_readn(&w,skip,alen)) goto done;
  uint8_t cp[4]; if(ws_readn(&w,cp,4)) goto done;   // cmd, port, atyp
  if(cp[0]!=1) goto done;                            // 仅 TCP
  int port=(cp[1]<<8)|cp[2]; char host[256];
  if(cp[3]==1){ uint8_t ip[4]; if(ws_readn(&w,ip,4)) goto done;
    snprintf(host,sizeof host,"%d.%d.%d.%d",ip[0],ip[1],ip[2],ip[3]); }
  else if(cp[3]==2){ uint8_t l; if(ws_readn(&w,&l,1)||ws_readn(&w,host,l)) goto done; host[l]=0; }
  else if(cp[3]==3){ uint8_t ip[16]; if(ws_readn(&w,ip,16)) goto done;
    inet_ntop(AF_INET6,ip,host,sizeof host); }
  else goto done;

  struct addrinfo hints={.ai_socktype=SOCK_STREAM},*res=NULL;
  char portstr[8]; snprintf(portstr,sizeof portstr,"%d",port);
  if(getaddrinfo(host,portstr,&hints,&res)) goto done;
  int t=-1;                                          // 逐个试, v6 不通的灵车自动落到 v4
  for(struct addrinfo*ai=res;ai;ai=ai->ai_next){
    t=socket(ai->ai_family,SOCK_STREAM,0);
    if(t<0) continue;
    int fl=fcntl(t,F_GETFL,0); fcntl(t,F_SETFL,fl|O_NONBLOCK);
    int cr=connect(t,ai->ai_addr,ai->ai_addrlen);
    if(cr&&errno==EINPROGRESS){ struct pollfd p={t,POLLOUT,0};
      cr=(poll(&p,1,10000)>0)?0:-1;
      if(!cr){ int e=0; socklen_t el=sizeof e;
        if(getsockopt(t,SOL_SOCKET,SO_ERROR,&e,&el)||e) cr=-1; } }
    fcntl(t,F_SETFL,fl);
    if(!cr) break;
    close(t); t=-1; }
  freeaddrinfo(res);
  if(t<0) goto done;
  uint8_t vresp[2]={0,0};                            // VLESS 响应头
  if(ws_write(c,vresp,2)){ close(t); goto done; }

  // 双向转发: WS 侧先排空已缓冲载荷, 再 poll
  uint8_t buf[32768];
  if(w.start<w.end){ if(writen(t,w.buf+w.start,w.end-w.start)){close(t);goto done;} w.start=w.end=0; }
  set_timeout(c,30); set_timeout(t,30);              // 阻塞写超时, 双向大流量不至于永久卡死
  struct pollfd pf[2]={{c,POLLIN,0},{t,POLLIN,0}};
  time_t last_rx=time(NULL);
  for(;;){
    int pr=poll(pf,2,30000);
    if(pr<0) break;
    if(pr==0){                                       // 空闲 30s 主动 ping, 防 CF 100s 断开
      if(time(NULL)-last_rx>120) break;              // 120s 无任何入站数据, 判定对端已死
      if(ws_write_op(c,9,NULL,0)) break;
      continue; }
    if(pf[0].revents&POLLIN) last_rx=time(NULL);
    if(pf[0].revents&POLLIN){                        // WS -> 目标: 逐帧解包
      // 复用 ws_readn 读一块: 先看一帧
      uint8_t h[2]; if(readn(c,h,2)) break;
      int opcode=h[0]&0x0f; uint64_t len=h[1]&0x7f; int masked=h[1]&0x80;
      if(len==126){ uint8_t e[2]; if(readn(c,e,2)) break; len=(e[0]<<8)|e[1]; }
      else if(len==127){ uint8_t e[8]; if(readn(c,e,8)) break; len=0;
        for(int i=0;i<8;i++) len=(len<<8)|e[i]; }
      uint8_t mask[4]={0}; if(masked&&readn(c,mask,4)) break;
      if(opcode==8) break;
      if(opcode==9){                                // ping 回 pong (心跳保活)
        uint8_t tmp[125]; if(len>sizeof tmp) break;
        if(len&&readn(c,tmp,len)) break;
        if(masked) for(uint64_t i=0;i<len;i++) tmp[i]^=mask[i%4];
        if(ws_write_op(c,10,tmp,len)) break;
        continue; }
      int bad=0; uint64_t off=0;
      while(len){ size_t take=len>sizeof buf?sizeof buf:len;
        if(readn(c,buf,take)){bad=1;break;}
        if(masked) for(size_t i=0;i<take;i++) buf[i]^=mask[(off+i)%4];
        off+=take; len-=take;
        if(opcode<=2) if(writen(t,buf,take)){bad=1;break;} }
      if(bad) break;
    }
    if(pf[1].revents&POLLIN){ ssize_t r=read(t,buf,sizeof buf);
      if(r<=0) break; if(ws_write(c,buf,r)) break; }
    if((pf[0].revents|pf[1].revents)&(POLLHUP|POLLERR)) break;
  }
  ws_write_op(c,8,NULL,0);                           // 礼貌关闭, 避免 RST 丢尾部数据
  shutdown(c,SHUT_WR);
  close(t);
done: close(c);
}

int main(int argc,char**argv){
  if(argc!=4){ fprintf(stderr,"用法: %s <port> <uuid> <path>\n",argv[0]); return 1; }
  if(parse_uuid(argv[2],g_uuid)){ fprintf(stderr,"uuid 格式不对\n"); return 1; }
  snprintf(g_path,sizeof g_path,"%s",argv[3]);
  signal(SIGPIPE,SIG_IGN); signal(SIGCHLD,SIG_IGN);
  int on=1,off=0,s=socket(AF_INET6,SOCK_STREAM,0);
  if(s>=0){                                          // 双栈优先, 无 IPv6 的灵车落回 IPv4
    setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);
    setsockopt(s,IPPROTO_IPV6,IPV6_V6ONLY,&off,sizeof off);
    struct sockaddr_in6 addr={.sin6_family=AF_INET6,.sin6_port=htons(atoi(argv[1]))};
    if(bind(s,(struct sockaddr*)&addr,sizeof addr)){ close(s); s=-1; } }
  if(s<0){
    s=socket(AF_INET,SOCK_STREAM,0);
    if(s>=0){ setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);
      struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(atoi(argv[1]))};
      if(bind(s,(struct sockaddr*)&addr,sizeof addr)){ close(s); s=-1; } } }
  if(s<0||listen(s,128)){ perror("bind/listen"); return 1; }
  printf("vless-ws listening :%s path %s\n",argv[1],g_path); fflush(stdout);
  int*children=mmap(NULL,sizeof(int),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
  for(;;){ int c=accept(s,NULL,NULL); if(c<0) continue;
    if(children&&*children>=256){ close(c); continue; }   // 连接上限, 防 fork 耗尽
    if(children) (*children)++;
    pid_t pid=fork();
    if(pid==0){ close(s); handle(c); if(children) (*children)--; _exit(0); }
    if(pid<0&&children) (*children)--;
    close(c); }
}
