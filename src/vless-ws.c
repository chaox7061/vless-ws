// vless-ws.c v3 — 纯 C: VLESS(明文) over WebSocket 服务端, 单进程 poll 事件循环
// 用法: ./vless-ws -c <conf>   或   ./vless-ws <port> <uuid> <path>
// conf 三行: port=18080 / uuid=<uuid> / path=/abc123 (# 注释)
// 无 Encryption / Vision / UDP / TLS。仅原型验证体积与内存, 勿直接公网裸奔。
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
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

// ---------- 连接状态与 WS 解帧 ----------
enum { ST_HS, ST_VLESS, ST_CONN, ST_RELAY, ST_DRAIN };
typedef struct conn {
  int c,t,stage,ceof,teof,fin,ws_frag,tshut,ws_active,ws_opcode,ws_close;
  uint64_t ws_left; uint8_t ws_mask[4],ws_moff;
  char req[8192]; size_t req_n;
  uint8_t in[BUFSZ];      size_t in_n;
  uint8_t up[BUFSZ];      size_t up_n,up_off;
  uint8_t out[BUFSZ+512]; size_t out_n,out_off;
  
  struct addrinfo *res,*ai; time_t deadline,last,sent,closing,drain_end;
  struct conn *next;
} conn_t;

// 控制帧(<=125)追加到下行队列。队列满时不消费输入帧，稍后重试。
static int queue_ctl(conn_t*k,int op,const uint8_t*d,size_t len){
  if(k->out_off){ k->out_n-=k->out_off; memmove(k->out,k->out+k->out_off,k->out_n); k->out_off=0; }
  if(k->out_n+2+len>sizeof k->out) return -1;
  k->out[k->out_n++]=(uint8_t)(0x80|op); k->out[k->out_n++]=(uint8_t)len;
  if(len) memcpy(k->out+k->out_n,d,len);
  k->out_n+=len; return 0;
}
// 增量/流式 WebSocket 解帧。大帧不要求一次装入 in[]；up[] 满时暂停，待目标端写出后继续。
// 返回 -1=协议错误，0=正常/需要更多数据，1=收到 Close（已排入 Close 应答）。
static int parse(conn_t*k){
  size_t p=0;
  for(;;){
    size_t av=k->in_n-p;
    if(!k->ws_active){
      if(av<2) break;
      const uint8_t *h=k->in+p;
      int fin=(h[0]&0x80)!=0, op=h[0]&0x0f;
      if((h[0]&0x70)!=0 || !(h[1]&0x80)) return -1;
      uint64_t len=h[1]&0x7f;
      size_t ext=len==126?2:len==127?8:0, hl=2+ext+4;
      if(av<hl) break;
      if(ext){
        len=0;
        if(ext==8 && (h[2]&0x80)) return -1;
        for(size_t i=0;i<ext;i++) len=(len<<8)|h[2+i];
        if((ext==2&&len<126)||(ext==8&&len<65536)) return -1;
      }
      int control=(op&8)!=0;
      if(control){
        if(!fin || len>125 || (op!=8&&op!=9&&op!=10)) return -1;
        if(av<hl+(size_t)len) break;
        uint8_t tmp[125], mask[4]; memcpy(mask,h+2+ext,4);
        const uint8_t *payload=h+hl;
        for(size_t i=0;i<(size_t)len;i++) tmp[i]=payload[i]^mask[i&3];
        if(op==9){ if(queue_ctl(k,10,tmp,(size_t)len)) break; }
        else if(op==8){
          if(len==1) return -1;
          if(len>=2){ unsigned code=((unsigned)tmp[0]<<8)|tmp[1];
            if(code<1000 || code==1004 || code==1005 || code==1006 || code==1015 || code>=5000) return -1; }
          if(queue_ctl(k,8,tmp,(size_t)len)) break;
          p+=hl+(size_t)len; k->ws_close=1;
          k->in_n-=p; memmove(k->in,k->in+p,k->in_n);
          return 1;
        }
        p+=hl+(size_t)len;
        continue;
      }
      if(op==2){ if(k->ws_frag) return -1; k->ws_frag=!fin; }
      else if(op==0){ if(!k->ws_frag) return -1; if(fin) k->ws_frag=0; }
      else return -1;
      memcpy(k->ws_mask,h+2+ext,4); k->ws_moff=0;
      k->ws_left=len; k->ws_active=1; k->ws_opcode=op;
      p+=hl;
      if(!k->ws_left){ k->ws_active=0; continue; }
    }
    av=k->in_n-p;
    if(!av) break;
    size_t room=sizeof(k->up)-k->up_n;
    if(!room) break;
    uint64_t take64=k->ws_left;
    if(take64>av) take64=av;
    if(take64>room) take64=room;
    size_t take=(size_t)take64;
    for(size_t i=0;i<take;i++) k->up[k->up_n+i]=k->in[p+i]^k->ws_mask[(k->ws_moff+i)&3];
    k->up_n+=take; p+=take; k->ws_moff=(uint8_t)((k->ws_moff+take)&3); k->ws_left-=take;
    if(!k->ws_left) k->ws_active=0;
    if(take==0 || k->up_n==sizeof(k->up)) break;
  }
  if(p){ k->in_n-=p; memmove(k->in,k->in+p,k->in_n); }
  return 0;
}
// VLESS 头: 返回头长度, 0=数据不够, -1=错误
static int vless_hdr(const uint8_t*b,size_t n,const uint8_t*uuid,char*host,int*port){
  if(n<18) return 0;
  if(b[0]!=0 || memcmp(b+1,uuid,16)) return -1;
  size_t p=18+(size_t)b[17];
  if(p>n) return 0;
  if(n-p<4) return 0;
  if(b[p]!=1) return -1;                       // 仅支持 TCP
  *port=((int)b[p+1]<<8)|b[p+2];
  if(*port==0) return -1;
  int atyp=b[p+3]; p+=4;
  size_t al=0;
  if(atyp==1) al=4;                            // IPv4
  else if(atyp==2){
    if(p>=n) return 0;
    al=b[p++];
    if(al==0) return -1;
  }else if(atyp==3) al=16;                     // IPv6
  else return -1;
  if(n-p<al) return 0;
  if(atyp==2){
    if(al>=256) return -1;
    memcpy(host,b+p,al); host[al]=0;
    for(size_t i=0;i<al;i++)
      if((unsigned char)host[i]<=0x20 || (unsigned char)host[i]>=0x7f) return -1;
  }else if(!inet_ntop(atyp==1?AF_INET:AF_INET6,b+p,host,256)) return -1;
  return (int)(p+al);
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

static void conn_free(conn_t*k){
  if(k->c>=0) close(k->c);
  if(k->t>=0) close(k->t);
  if(k->res) freeaddrinfo(k->res);
  conn_t**p=&g_conns; while(*p&&*p!=k) p=&(*p)->next;
  if(*p) *p=k->next;
  free(k); g_live--; }

// 尝试连接下一个地址; 返回 1=已连上 0=进行中 -1=全部失败
static int dial_next(conn_t*k){
  while(k->ai){
    int t=socket(k->ai->ai_family,SOCK_STREAM,0);
    if(t>=0&&!nonblock(t)){
      if(!connect(t,k->ai->ai_addr,k->ai->ai_addrlen)){ k->t=t; return 1; }
      if(errno==EINPROGRESS){ k->t=t; k->deadline=now()+CONN_MS/1000; return 0; }
    }
    if(t>=0) close(t);
    k->ai=k->ai->ai_next; }
  return -1; }

static int header_has_token(const char *value,const char *token){
  size_t n=strlen(token);
  while(*value){
    while(*value && (*value==',' || isspace((unsigned char)*value))) value++;
    const char *s=value;
    while(*value && *value!=',') value++;
    const char *e=value;
    while(e>s && isspace((unsigned char)e[-1])) e--;
    if((size_t)(e-s)==n && !strncasecmp(s,token,n)) return 1;
  }
  return 0;
}
static int valid_ws_key(const char *s){
  if(strlen(s)!=24 || s[22]!='=' || s[23]!='=') return 0;
  for(int i=0;i<22;i++)
    if(!(isalnum((unsigned char)s[i]) || s[i]=='+' || s[i]=='/')) return 0;
  return 1;
}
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
static int hs_done(conn_t*k){
  char *end=strstr(k->req,"\r\n\r\n");
  if(!end) return 0;
  size_t hlen=(size_t)(end+4-k->req), extra=k->req_n-hlen;
  if(extra>sizeof k->in) return -1;
  if(extra){ memcpy(k->in,k->req+hlen,extra); k->in_n=extra; }
  *end=0;
  char *save=NULL, *line=strtok_r(k->req,"\r\n",&save);
  if(!line) return -1;
  char method[8],path[512],version[16],key[64]="";
  if(sscanf(line,"%7s %511s %15s",method,path,version)!=3) return -1;
  int upgrade=0,connection=0,version_ok=0; char proto[4096]="";
  path[strcspn(path,"?")]=0; // ?ed=2048 等查询串不参与路径匹配
  while((line=strtok_r(NULL,"\r\n",&save))){
    char *colon=strchr(line,':'); if(!colon) return -1;
    *colon++=0;
    while(*colon==' '||*colon=='\t') colon++;
    char *v_end=colon+strlen(colon);
    while(v_end>colon && (v_end[-1]==' '||v_end[-1]=='\t')) *--v_end=0;
    if(!strcasecmp(line,"Upgrade")) upgrade=header_has_token(colon,"websocket");
    else if(!strcasecmp(line,"Connection")) connection=header_has_token(colon,"Upgrade");
    else if(!strcasecmp(line,"Sec-WebSocket-Version")) version_ok=!strcmp(colon,"13");
    else if(!strcasecmp(line,"Sec-WebSocket-Key")){
      if(key[0]) return -1;
      snprintf(key,sizeof key,"%s",colon);
    }
    else if(!strcasecmp(line,"Sec-WebSocket-Protocol"))
      snprintf(proto,sizeof proto,"%s",colon);
  }
  if(strcmp(method,"GET") || strcmp(version,"HTTP/1.1") ||
     strcmp(path,g_path) || !upgrade || !connection || !version_ok ||
     !valid_ws_key(key)){
    const char *r="HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    if(queue_raw(k,r,strlen(r))) return -1;
    k->stage=ST_DRAIN; k->drain_end=now()+2; return 1;
  }
  char combo[128];
  snprintf(combo,sizeof combo,"%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11",key);
  uint8_t digest[20]; sha1((uint8_t*)combo,strlen(combo),digest);
  char accept[64]; b64(digest,20,accept);
  int early=0;
  if(proto[0]){ early=b64_early(proto,k->up,BUFSZ);
    if(early<0){ early=0; proto[0]=0; } }
  k->up_n=early; k->up_off=0;
  char resp[512];
  int rl=snprintf(resp,sizeof resp,
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
    "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n",accept);
  if(rl<0 || (size_t)rl>=sizeof resp || queue_raw(k,resp,(size_t)rl)) return -1;
  if(proto[0]&&(queue_raw(k,"Sec-WebSocket-Protocol: ",24)||
                queue_raw(k,proto,strlen(proto))||queue_raw(k,"\r\n",2))) return -1;
  if(queue_raw(k,"\r\n",2)) return -1;
  k->stage=ST_VLESS; return 1;
}
static int vless_done(conn_t*k){
  int pr=parse(k); if(pr<0) return -1;
  char host[256]; int port=0;
  int h=vless_hdr(k->up,k->up_n,g_uuid,host,&port);
  if(h<=0) return (pr==1 || k->ws_close) ? -1 : h;
  k->up_off=(size_t)h;
  if(k->up_off==k->up_n) k->up_off=k->up_n=0;
  struct addrinfo hints={.ai_socktype=SOCK_STREAM,.ai_family=AF_UNSPEC};
  char ps[8]; snprintf(ps,sizeof ps,"%d",port);
  if(getaddrinfo(host,ps,&hints,&k->res)) return -1;
  k->ai=k->res;
  int r=dial_next(k);
  if(r<0) return -1;
  k->stage=r?ST_RELAY:ST_CONN;
  if(pr==1 || k->ws_close) k->ceof=1;
  if(r){
    uint8_t rh[4]={0x82,2,0,0};
    if(queue_raw(k,rh,sizeof rh)) return -1;
    k->last=k->sent=now();
  }
  return 1;
}
static int vless_done(conn_t*k);
// 每条连接的周期检查; 返回 -1 表示关闭
static int conn_tick(conn_t*k){
  time_t tm=now();
  if(k->stage==ST_HS){ if(tm>k->deadline) return -1; return 0; }
  if(k->stage==ST_VLESS){ if(tm>k->deadline) return -1; return vless_done(k)<0?-1:0; }
  if(k->stage==ST_CONN){
    if(tm>k->deadline){ close(k->t); k->t=-1; k->ai=k->ai->ai_next;
      int r=dial_next(k); if(r<0) return -1;
      if(r){ k->stage=ST_RELAY; uint8_t rh[4]={0x82,2,0,0}; queue_raw(k,rh,4); k->last=k->sent=tm; } }
    return 0; }
  if(k->stage==ST_DRAIN) return (k->out_off>=k->out_n&&tm>k->drain_end)?-1:0;
  // ST_RELAY：允许 TCP 半关闭，客户端停止上传后仍继续排空目标端下行
  { int pr=parse(k); if(pr<0 || pr>0) k->ceof=1; } // ceof 后继续解帧排空 in[] 残留, 否则半关闭丢尾
  out_compact(k);
  if(k->ceof && k->up_off>=k->up_n && !k->tshut && k->t>=0){
    shutdown(k->t,SHUT_WR); k->tshut=1;
  }
  if(k->teof && !k->fin && !k->out_n){
    uint8_t code[2]={0x03,0xe8};
    if(queue_ctl(k,8,code,2)) return -1;
    k->fin=1;
  }
  if(k->fin && !k->out_n){
    shutdown(k->c,SHUT_WR); k->stage=ST_DRAIN; k->drain_end=tm+2; return 0;
  }
  if((k->ceof||k->teof) && !k->closing) k->closing=tm;
  if(k->closing?tm-k->closing>=LINGER_SEC:tm-k->last>=IDLE_SEC) return -1;
  if(!k->closing&&!k->out_n&&tm-k->sent>=PING_SEC){ queue_ctl(k,9,NULL,0); k->sent=tm; }
  return 0; }

static void on_client_read(conn_t*k){
  if(k->stage==ST_HS){
    if(k->req_n>=sizeof k->req-1){ k->stage=ST_DRAIN; k->drain_end=now(); return; }
    ssize_t r=read(k->c,k->req+k->req_n,sizeof k->req-1-k->req_n);
    if(r>0){
      k->req_n+=(size_t)r; k->req[k->req_n]=0;
      int hr=hs_done(k);
      if(hr<0){ k->stage=ST_DRAIN; k->drain_end=now(); }
      else if(hr>0 && k->stage==ST_VLESS && k->in_n){
        if(vless_done(k)<0){ k->stage=ST_DRAIN; k->drain_end=now(); }
      }
    }
    else if(!r||!again()){ k->stage=ST_DRAIN; k->drain_end=now(); }
    return; }
  if(k->stage==ST_DRAIN){ uint8_t buf[4096];
    if(read(k->c,buf,sizeof buf)<=0&&!again()) k->drain_end=0;
    return; }
  if(k->in_n>=sizeof k->in) return;
  ssize_t r=read(k->c,k->in+k->in_n,sizeof k->in-k->in_n);
  if(r>0){
    k->in_n+=(size_t)r;
    if(k->stage==ST_VLESS){
      if(vless_done(k)<0){ k->stage=ST_DRAIN; k->drain_end=now(); }
    }else if(k->stage==ST_CONN || k->stage==ST_RELAY){
      int pr=parse(k); if(pr<0 || pr>0) k->ceof=1;
      if(k->up_n) k->last=now();
    }
  }
  else if(!r||!again()){
    if(k->stage==ST_RELAY) k->ceof=1;
    else { k->stage=ST_DRAIN; k->drain_end=now(); } } }

static void on_client_write(conn_t*k){
  ssize_t r=write(k->c,k->out+k->out_off,k->out_n-k->out_off);
  if(r>0){ k->out_off+=r; k->sent=now(); out_compact(k); }
  else if(!again()){ k->stage=ST_DRAIN; k->drain_end=0; k->out_n=k->out_off=0; } }

static void on_target(conn_t*k,short revents){
  if(k->stage==ST_CONN){
    if(!(revents&(POLLOUT|POLLERR|POLLHUP))) return;
    int e=0; socklen_t el=sizeof e;
    if(getsockopt(k->t,SOL_SOCKET,SO_ERROR,&e,&el)||e){
      close(k->t); k->t=-1; if(k->ai) k->ai=k->ai->ai_next;
      int r=dial_next(k);
      if(r<0){ k->stage=ST_DRAIN; k->drain_end=now(); return; }
      if(!r) return;
    }
    k->stage=ST_RELAY; uint8_t rh[4]={0x82,2,0,0};
    if(queue_raw(k,rh,4)){ k->stage=ST_DRAIN; k->drain_end=now(); return; }
    k->last=k->sent=now();
    // 不 return：本轮若同时可读/可写，继续处理，避免丢失边沿之外的进展。
  }
  if(k->stage!=ST_RELAY) return;
  if(revents&(POLLOUT|POLLERR|POLLHUP)){
    if(k->up_off<k->up_n){
      ssize_t w=write(k->t,k->up+k->up_off,k->up_n-k->up_off);
      if(w>0){ k->up_off+=(size_t)w; k->last=now(); }
      else if(w<0&&!again()){ k->up_off=k->up_n; k->teof=1; }
      if(k->up_off>=k->up_n) k->up_off=k->up_n=0;
    }
  }
  // 关键：目标 socket 同时订阅 POLLIN 与 POLLOUT；上传未写完也持续读取下行。
  if((revents&(POLLIN|POLLHUP|POLLERR)) && !k->teof){
    out_compact(k);
    size_t free_n=sizeof(k->out)-k->out_n;
    if(free_n>4){
      size_t cap=free_n-4; if(cap>BUFSZ) cap=BUFSZ;
      ssize_t rd=read(k->t,k->out+k->out_n+4,cap);
      if(rd>0){
        size_t hdr=(rd<126)?2:4;
        if(hdr==2){ memmove(k->out+k->out_n+2,k->out+k->out_n+4,(size_t)rd);
          k->out[k->out_n]=0x82; k->out[k->out_n+1]=(uint8_t)rd; }
        else { k->out[k->out_n]=0x82; k->out[k->out_n+1]=126;
          k->out[k->out_n+2]=(uint8_t)((unsigned)rd>>8); k->out[k->out_n+3]=(uint8_t)rd; }
        k->out_n+=hdr+(size_t)rd; k->last=now();
      }else if(rd==0 || (rd<0&&!again())) k->teof=1;
    }
  }
}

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
  char *port_end=NULL;
  errno=0; long port_num=strtol(port_s,&port_end,10);
  if(errno || !port_s[0] || !port_end || *port_end || port_num<1 || port_num>65535){
    fprintf(stderr,"port 必须是 1-65535 的整数\n"); return 1;
  }
  if(g_path[0]!='/' || strlen(g_path)>=sizeof g_path){
    fprintf(stderr,"path 必须以 / 开头且长度有效\n"); return 1;
  }
  if(parse_uuid(uuid_s,g_uuid)){ fprintf(stderr,"uuid 格式不对\n"); return 1; }
  signal(SIGPIPE,SIG_IGN);
  int on=1,off=0,s=socket(AF_INET6,SOCK_STREAM,0);
  if(s>=0){
    setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);
    setsockopt(s,IPPROTO_IPV6,IPV6_V6ONLY,&off,sizeof off);
    struct sockaddr_in6 addr={.sin6_family=AF_INET6,.sin6_port=htons((uint16_t)port_num)};
    if(bind(s,(struct sockaddr*)&addr,sizeof addr)){ close(s); s=-1; } }
  if(s<0){
    s=socket(AF_INET,SOCK_STREAM,0);
    if(s>=0){ setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);
      struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons((uint16_t)port_num)};
      if(bind(s,(struct sockaddr*)&addr,sizeof addr)){ close(s); s=-1; } } }
  if(s<0||listen(s,128)||nonblock(s)){ perror("bind/listen"); return 1; }
  printf("vless-ws listening :%s (single process)\n",port_s); fflush(stdout);

  for(;;){
    struct pollfd pf[1+2*MAX_CONN]; conn_t*owner[1+2*MAX_CONN]; int is_tgt[1+2*MAX_CONN];
    int n=0;
    pf[n]=(struct pollfd){s,POLLIN,0}; owner[n]=NULL; is_tgt[n]=0; n++;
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
          out_compact(k);
          if(!k->teof && sizeof(k->out)-k->out_n>4) tev|=POLLIN;
        }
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
          k->c=c; k->t=-1; k->stage=ST_HS; k->deadline=now()+HS_TIMEOUT;
          k->next=g_conns; g_conns=k; g_live++; } }
      for(int i=1;i<n;i++){
        if(!pf[i].revents) continue;
        conn_t*k=owner[i];
        // 连接可能已在本轮被释放: 确认仍在链表中
        conn_t*q=g_conns; while(q&&q!=k) q=q->next; if(!q) continue;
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
