/* 设备/配置等替代入口使用 __wrap_ 前缀，链接此测试时由 --wrap 接入。
 * used 保留 LTO 看不到的链接期入口；正式源码中的 us_* 定义保持唯一。
 * 调用点仍写 us_*，替代关系见 Makefile（独立 RDMA 工具见 five_class.mk）。 */
/* 用户态 RoCEv2 RC 响应器：基于 dpdk_io.c 裸帧收发，与 Linux rdma_rxe / 标准 libibverbs 客户端互通。
 * 独立处理 ARP、BTH/RETH/AETH、ICRC、RDMA READ/WRITE、累计 ACK、重传与 PSN 序校验；
 * 聚焦数据面 READ/WRITE 路径（不含 CM、SEND、原子操作与多 QP）。
 */
#include "roce_common.h"
#include "dpdk_io.h"
#include <arpa/inet.h>
#include <signal.h>
#include <libdeflate.h>

_Thread_local int us_internal; /* 独立设备程序也提供设备层使用的递归保护计数。 */
static uint8_t mac[6],peer_mac[6],memory[ROCE_BLOCK];
static uint32_t local_ip,peer_ip,peer_qpn,expected_psn,msn;
static uint32_t write_cursor,write_remaining;
static uint64_t received_packets,sent_packets,bad_crc,duplicates,sequence_naks,write_bytes,read_bytes;
static unsigned current_write_size;
static struct roce_meta metadata;
static volatile sig_atomic_t stopping;

static uint16_t get16(const uint8_t *p) { return (uint16_t)((unsigned)p[0]<<8|p[1]); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)get16(p)<<16|get16(p+2); }
static uint64_t get64(const uint8_t *p) { return (uint64_t)get32(p)<<32|get32(p+4); }
static void put16(uint8_t *p,uint16_t n) { p[0]=(uint8_t)(n>>8);p[1]=(uint8_t)n; }
static void put32(uint8_t *p,uint32_t n) { put16(p,(uint16_t)(n>>16));put16(p+2,(uint16_t)n); }

static uint32_t crc_update(uint32_t crc,const uint8_t *p,size_t n) {
    /* libdeflate 使用同一个 IEEE CRC-32 多项式，并优化连续数据块计算。
     * 它的接口自动处理首尾取反；转成 RXE 使用的中间状态后才能续算。
     * 不能用 x86 crc32 指令替换：该指令计算的是不同的 CRC-32C。 */
    return ~(uint32_t)libdeflate_crc32((uint32_t)~crc,p,n);
}

/* RoCE ICRC 包含实际 IPv4/UDP 首部；只掩码协议规定的不变量字段。
 * 因而这里必须接收完整帧，不能用丢失 IP ID 等字段的 recvfrom 正文重建。 */
static uint32_t icrc(const uint8_t *ip,size_t length) {
    uint8_t header[40];memcpy(header,ip,sizeof(header));
    header[1]=header[8]=header[10]=header[11]=255;
    header[26]=header[27]=255;header[32]=255;
    uint32_t crc=crc_update(0xdebb20e3U,header,sizeof(header));
    return ~crc_update(crc,ip+40,length-40-4);
}

static uint16_t checksum(const uint8_t *p,size_t n) {
    uint32_t sum=0;for (size_t i=0;i<n;i+=2) sum+=get16(p+i);
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return (uint16_t)~sum;
}

static void send_frame(const uint8_t *frame,size_t size) {
    if (us_frame_send(frame,size)) { us_dpdk_flush();if (us_frame_send(frame,size)) roce_die("RoCE TX queue"); }
    sent_packets++;
}

static void emit(uint8_t opcode,uint32_t psn,uint8_t syndrome,const uint8_t *data,unsigned size,int aeth) {
    uint8_t frame[1200]={0};
    memcpy(frame,peer_mac,6);memcpy(frame+6,mac,6);put16(frame+12,0x0800);
    uint8_t *ip=frame+14,*udp=ip+20,*bth=udp+8;
    unsigned pad=(4-size%4)%4;
    unsigned udp_size=8+12+(aeth?4:0)+size+pad+4,total=20+udp_size;
    ip[0]=0x45;put16(ip+2,(uint16_t)total);put16(ip+6,0x4000);ip[8]=64;ip[9]=17;
    memcpy(ip+12,&local_ip,4);memcpy(ip+16,&peer_ip,4);put16(ip+10,checksum(ip,20));
    put16(udp,0xc055);put16(udp+2,4791);put16(udp+4,(uint16_t)udp_size);
    bth[0]=opcode;bth[1]=(uint8_t)(pad<<4);put16(bth+2,0xffff);put32(bth+4,peer_qpn);put32(bth+8,psn&0xffffff);
    uint8_t *payload=bth+12;
    if (aeth) { put32(payload,(uint32_t)syndrome<<24|(msn&0xffffff));payload+=4; }
    if (size) memcpy(payload,data,size);
    uint32_t crc=icrc(ip,total);memcpy(ip+total-4,&crc,4);
    send_frame(frame,total+14);
}

static void ack(uint32_t psn,uint8_t syndrome) { emit(0x11,psn,syndrome,NULL,0,1); }

static int access_valid(uint64_t address,uint32_t key,uint32_t length) {
    return key==metadata.rkey && address>=metadata.address &&
        address-metadata.address<=ROCE_BLOCK && length<=ROCE_BLOCK-(address-metadata.address);
}

static void respond_read(uint32_t psn,uint64_t address,unsigned length) {
    unsigned offset=(unsigned)(address-metadata.address),done=0;
    do {
        unsigned size=length-done>ROCE_MTU?ROCE_MTU:length-done;
        int first=done==0,last=done+size==length;
        uint8_t opcode=first?(last?0x10:0x0d):(last?0x0f:0x0e);
        emit(opcode,psn++,0x1f,memory+offset+done,size,first||last);
        done+=size;
    } while (done<length);
}

static void handle_roce(const uint8_t *ip,size_t length) {
    const uint8_t *bth=ip+28;
    if (length<44 || (get32(bth+4)&0xffffff)!=metadata.qpn) return;
    uint32_t supplied;memcpy(&supplied,ip+length-4,4);
    if (icrc(ip,length)!=supplied) { bad_crc++;return; }
    received_packets++;
    uint32_t psn=get32(bth+8)&0xffffff;
    int32_t difference=(int32_t)((psn-expected_psn)<<8)>>8;
    uint8_t opcode=bth[0];
    if (difference>0) { sequence_naks++;ack(expected_psn,0x60);return; }
    if (difference<0) {
        duplicates++;
        if (opcode==0x0c && length>=60) {
            uint64_t addr=get64(bth+12);uint32_t key=get32(bth+20),n=get32(bth+24);
            if (access_valid(addr,key,n)) respond_read(psn,addr,n);
        } else ack((expected_psn-1)&0xffffff,0x1f);
        return;
    }
    unsigned pad=(bth[1]>>4)&3;
    if (opcode==0x0c) {
        if (length!=60) return;
        uint64_t addr=get64(bth+12);uint32_t key=get32(bth+20),n=get32(bth+24);
        if (!access_valid(addr,key,n)) { ack(psn,0x62);return; }
        ++msn;respond_read(psn,addr,n);read_bytes+=n;
        expected_psn=(psn+(n?((n+ROCE_MTU-1)/ROCE_MTU):1))&0xffffff;
        return;
    }
    int first=opcode==0x06||opcode==0x0a,last=opcode==0x08||opcode==0x0a;
    if (!(first||last||opcode==0x07)) { ack(psn,0x61);return; }
    unsigned header=12+(first?16:0);
    if (length<28+header+pad+4) return;
    unsigned data_size=(unsigned)length-28-header-pad-4;
    if (first) {
        uint64_t addr=get64(bth+12);uint32_t key=get32(bth+20),n=get32(bth+24);
        if (!access_valid(addr,key,n)) { ack(psn,0x62);return; }
        write_cursor=(uint32_t)(addr-metadata.address);write_remaining=n;current_write_size=n;
    }
    if (data_size>write_remaining || (last && data_size!=write_remaining)) { ack(psn,0x61);return; }
    memcpy(memory+write_cursor,bth+header,data_size);write_cursor+=data_size;write_remaining-=data_size;
    expected_psn=(expected_psn+1)&0xffffff;
    if (last) { ++msn;write_bytes+=current_write_size; }
    if (last || (bth[8]&0x80)) ack(psn,0x1f);
}

/* 设备层的同步回调：mbuf 只在本次调用期间有效，内存写入后由设备层释放。 */
__attribute__((used)) void __wrap_us_network_input_checked(const uint8_t *frame,size_t size,bool verified) {
    (void)verified;
    if (size<42) return;
    if (get16(frame+12)==0x0806 && get16(frame+20)==1 && !memcmp(frame+38,&local_ip,4)) {
        uint8_t reply[42];memcpy(reply,frame,sizeof(reply));
        memcpy(reply,frame+6,6);memcpy(reply+6,mac,6);put16(reply+20,2);
        memcpy(reply+32,frame+22,10);memcpy(reply+22,mac,6);memcpy(reply+28,&local_ip,4);
        send_frame(reply,sizeof(reply));return;
    }
    const uint8_t *ip=frame+14;
    if (get16(frame+12)!=0x0800 || ip[0]!=0x45 || ip[9]!=17 ||
        memcmp(ip+12,&peer_ip,4) || memcmp(ip+16,&local_ip,4) || get16(ip+22)!=4791) return;
    unsigned length=get16(ip+2);
    if (length+14>size || (get16(ip+6)&0x3fff) || checksum(ip,20)) return;
    memcpy(peer_mac,frame+6,6);handle_roce(ip,length);
}

static void stop_handler(int n) { (void)n;stopping=1; }

int main(int argc,char **argv) {
    if (argc!=9) {
        fprintf(stderr,"usage: %s IFACE CPU LOCAL_IP PEER_IP OWN_META PEER_META DONE read|write\n",argv[0]);return 2;
    }
    if (inet_pton(AF_INET,argv[3],&local_ip)!=1 || inet_pton(AF_INET,argv[4],&peer_ip)!=1) return 2;
    int read=!strcmp(argv[8],"read");
    for (size_t i=0;i<ROCE_BLOCK;++i) memory[i]=read?roce_pattern(i):0xcc;
    struct roce_meta peer;roce_meta_read(argv[6],&peer);peer_qpn=peer.qpn;
    metadata=(struct roce_meta){.qpn=0x55,.rkey=0x12345678,.address=(uintptr_t)memory};
    uint8_t gid[16]={0};gid[10]=gid[11]=255;memcpy(gid+12,&local_ip,4);
    for (int i=0;i<16;++i)snprintf(metadata.gid+i*2,3,"%02x",gid[i]);
    if (us_dpdk_start(argv[1],argv[2],US_BACKEND_AF_XDP,0,mac)) roce_die("DPDK RoCE device");
    signal(SIGINT,stop_handler);signal(SIGTERM,stop_handler);
    roce_meta_write(argv[5],&metadata);
    unsigned spins=0;double deadline=roce_now()+300;
    while (!stopping) {
        us_dpdk_receive();us_dpdk_flush();
        if (!(++spins&4095)) {
            if (!access(argv[7],F_OK)) break;
            if (roce_now()>deadline) {fprintf(stderr,"RoCE timeout\n");stopping=1;}
        }
    }
    int valid=1;for (size_t i=0;i<ROCE_BLOCK;++i)if (memory[i]!=roce_pattern(i))valid=0;
    printf("{\"engine\":\"DPDK RoCEv2 RC responder\",\"server_payload_verified\":%s,"
        "\"received_packets\":%"PRIu64",\"sent_packets\":%"PRIu64",\"bad_icrc\":%"PRIu64","
        "\"duplicates\":%"PRIu64",\"sequence_naks\":%"PRIu64",\"write_bytes\":%"PRIu64",\"read_bytes\":%"PRIu64"}\n",
        valid?"true":"false",received_packets,sent_packets,bad_crc,duplicates,sequence_naks,write_bytes,read_bytes);
    us_dpdk_stop();return valid&&!stopping?0:1;
}
