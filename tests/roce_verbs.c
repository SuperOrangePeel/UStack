/* 标准 libibverbs RC 测试端。
 * server 使用 Linux rdma_rxe 注册 MR/QP；client 两组使用同一个二进制、同一
 * Soft-RoCE 设备，发出真正的 RDMA READ/WRITE，并检查每个 completion。
 * 不使用 TCP/UDP 应用层复制来代替 RDMA 操作。 */
#include "roce_common.h"
#include <arpa/inet.h>
#include <infiniband/verbs.h>

struct endpoint {
    struct ibv_context *ctx; struct ibv_pd *pd; struct ibv_cq *cq;
    struct ibv_qp *qp; struct ibv_mr *mr; unsigned char *data;
    int gid_index; union ibv_gid gid;
};

static void init_endpoint(struct endpoint *e, const char *device, const char *ip, int source) {
    memset(e,0,sizeof(*e));
    int count=0; struct ibv_device **list=ibv_get_device_list(&count);
    if (!list) roce_die("ibv_get_device_list");
    for (int i=0;i<count;++i) if (!strcmp(ibv_get_device_name(list[i]),device)) e->ctx=ibv_open_device(list[i]);
    ibv_free_device_list(list); if (!e->ctx) roce_die("RDMA device open");
    struct ibv_port_attr port;
    if (ibv_query_port(e->ctx,1,&port)) roce_die("ibv_query_port");
    struct in_addr address; if (inet_pton(AF_INET,ip,&address)!=1) exit(2);
    e->gid_index=-1;
    for (int i=0;i<port.gid_tbl_len;++i) {
        struct ibv_gid_entry entry;
        if (!ibv_query_gid_ex(e->ctx,1,(uint32_t)i,&entry,0) && entry.gid_type==IBV_GID_TYPE_ROCE_V2 &&
            !memcmp(entry.gid.raw+12,&address.s_addr,4)) {
            e->gid=entry.gid;e->gid_index=i;break;
        }
    }
    if (e->gid_index<0) { fprintf(stderr,"IPv4 RoCEv2 GID not found for %s\n",ip);exit(1); }
    e->pd=ibv_alloc_pd(e->ctx); e->cq=ibv_create_cq(e->ctx,32,NULL,NULL,0);
    if (!e->pd || !e->cq) roce_die("PD/CQ");
    if (posix_memalign((void **)&e->data,4096,ROCE_BLOCK)) roce_die("aligned data");
    for (size_t i=0;i<ROCE_BLOCK;++i) e->data[i]=source?roce_pattern(i):0xcc;
    e->mr=ibv_reg_mr(e->pd,e->data,ROCE_BLOCK,IBV_ACCESS_LOCAL_WRITE|IBV_ACCESS_REMOTE_READ|IBV_ACCESS_REMOTE_WRITE);
    if (!e->mr) roce_die("ibv_reg_mr");
    struct ibv_qp_init_attr init={.send_cq=e->cq,.recv_cq=e->cq,.qp_type=IBV_QPT_RC,
        .cap={.max_send_wr=16,.max_recv_wr=16,.max_send_sge=1,.max_recv_sge=1}};
    e->qp=ibv_create_qp(e->pd,&init);if (!e->qp) roce_die("ibv_create_qp");
    struct ibv_qp_attr attr={.qp_state=IBV_QPS_INIT,.pkey_index=0,.port_num=1,
        .qp_access_flags=IBV_ACCESS_REMOTE_READ|IBV_ACCESS_REMOTE_WRITE};
    if (ibv_modify_qp(e->qp,&attr,IBV_QP_STATE|IBV_QP_PKEY_INDEX|IBV_QP_PORT|IBV_QP_ACCESS_FLAGS)) roce_die("QP INIT");
}

static struct roce_meta endpoint_meta(struct endpoint *e) {
    struct roce_meta m={.qpn=e->qp->qp_num,.rkey=e->mr->rkey,.address=(uintptr_t)e->data};
    for (int i=0;i<16;++i) snprintf(m.gid+i*2,3,"%02x",e->gid.raw[i]);
    return m;
}

static void connect_endpoint(struct endpoint *e, const struct roce_meta *peer) {
    struct ibv_qp_attr attr={.qp_state=IBV_QPS_RTR,.path_mtu=IBV_MTU_1024,.dest_qp_num=peer->qpn,
        .rq_psn=0,.max_dest_rd_atomic=1,.min_rnr_timer=12,
        .ah_attr={.is_global=1,.port_num=1,.grh={.sgid_index=(uint8_t)e->gid_index,.hop_limit=64}}};
    for (int i=0;i<16;++i) { unsigned byte; if (sscanf(peer->gid+i*2,"%2x",&byte)!=1) exit(1);attr.ah_attr.grh.dgid.raw[i]=(uint8_t)byte; }
    int flags=IBV_QP_STATE|IBV_QP_AV|IBV_QP_PATH_MTU|IBV_QP_DEST_QPN|IBV_QP_RQ_PSN|IBV_QP_MAX_DEST_RD_ATOMIC|IBV_QP_MIN_RNR_TIMER;
    if (ibv_modify_qp(e->qp,&attr,flags)) roce_die("QP RTR");
    memset(&attr,0,sizeof(attr));attr.qp_state=IBV_QPS_RTS;attr.timeout=14;attr.retry_cnt=3;
    attr.rnr_retry=7;attr.sq_psn=0;attr.max_rd_atomic=1;
    if (ibv_modify_qp(e->qp,&attr,IBV_QP_STATE|IBV_QP_TIMEOUT|IBV_QP_RETRY_CNT|IBV_QP_RNR_RETRY|IBV_QP_SQ_PSN|IBV_QP_MAX_QP_RD_ATOMIC)) roce_die("QP RTS");
    struct ibv_qp_attr queried;struct ibv_qp_init_attr initialized;
    if (ibv_query_qp(e->qp,&queried,IBV_QP_STATE,&initialized)) roce_die("QP query");
    fprintf(stderr,"QP=%u state=%d gid_index=%d peer=%u\n",e->qp->qp_num,queried.qp_state,e->gid_index,peer->qpn);
    if (queried.qp_state!=IBV_QPS_RTS) {fprintf(stderr,"QP did not enter RTS\n");exit(1);}
}

static void transfer(struct endpoint *e,const struct roce_meta *peer,int read,uint64_t sequence) {
    struct ibv_sge sge={.addr=(uintptr_t)e->data,.length=ROCE_BLOCK,.lkey=e->mr->lkey};
    struct ibv_send_wr wr={.wr_id=sequence,.sg_list=&sge,.num_sge=1,
        .opcode=read?IBV_WR_RDMA_READ:IBV_WR_RDMA_WRITE,.send_flags=IBV_SEND_SIGNALED,
        .wr.rdma={.remote_addr=peer->address,.rkey=peer->rkey}},*bad=NULL;
    int error=ibv_post_send(e->qp,&wr,&bad);
    if (error) { errno=error;roce_die("ibv_post_send"); }
    double deadline=roce_now()+15;struct ibv_wc wc;
    for (;;) {
        int n=ibv_poll_cq(e->cq,1,&wc);
        if (n<0) roce_die("ibv_poll_cq");
        if (n) {
            if (wc.status!=IBV_WC_SUCCESS || wc.wr_id!=sequence ||
                wc.opcode!=(read?IBV_WC_RDMA_READ:IBV_WC_RDMA_WRITE)) {
                fprintf(stderr,"RDMA completion failed: %s opcode=%d wr_id=%"PRIu64" vendor=%u\n",
                    ibv_wc_status_str(wc.status),wc.opcode,wc.wr_id,wc.vendor_err);exit(1);
            }
            return;
        }
        if (roce_now()>deadline) { fprintf(stderr,"RDMA completion timeout\n");exit(1); }
    }
}

static void verify(struct endpoint *e) {
    for (size_t i=0;i<ROCE_BLOCK;++i) if (e->data[i]!=roce_pattern(i)) {
        fprintf(stderr,"RDMA payload mismatch offset=%zu\n",i);exit(1);
    }
}

static void cleanup(struct endpoint *e) {
    ibv_destroy_qp(e->qp);ibv_dereg_mr(e->mr);ibv_destroy_cq(e->cq);
    ibv_dealloc_pd(e->pd);ibv_close_device(e->ctx);free(e->data);
}

int main(int argc,char **argv) {
    if (argc!=9) {
        fprintf(stderr,"usage: %s server|client DEVICE LOCAL_IP OWN_META PEER_META DONE read|write TOTAL_BYTES\n",argv[0]);return 2;
    }
    int client=!strcmp(argv[1],"client"),read=!strcmp(argv[7],"read");
    uint64_t bytes=strtoull(argv[8],NULL,10);
    if (!bytes || bytes%ROCE_BLOCK) return 2;
    struct endpoint e;init_endpoint(&e,argv[2],argv[3],client?!read:read);
    struct roce_meta own=endpoint_meta(&e),peer;
    if (client) roce_meta_write(argv[4],&own);
    roce_meta_read(argv[5],&peer);
    connect_endpoint(&e,&peer);
    if (!client) roce_meta_write(argv[4],&own);
    if (client) {
        /* 同一种 WR 先传 1MiB 预热，正式数据量在预热之后单独计时。 */
        uint64_t sequence=1;
        for (unsigned i=0;i<16;++i) transfer(&e,&peer,read,sequence++);
        double begin=roce_now();
        for (uint64_t sent=0;sent<bytes;sent+=ROCE_BLOCK) transfer(&e,&peer,read,sequence++);
        double elapsed=roce_now()-begin;
        if (!read) { memset(e.data,0,ROCE_BLOCK);transfer(&e,&peer,1,sequence++); }
        verify(&e);
        printf("{\"operation\":\"RDMA_%s\",\"bytes\":%"PRIu64",\"seconds\":%.9f,\"mib_per_s\":%.6f,"
            "\"block_bytes\":%u,\"outstanding_wr\":1,\"completions\":%"PRIu64",\"payload_verified\":true,\"standard_verbs\":true}\n",
            read?"READ":"WRITE",bytes,elapsed,bytes/elapsed/1048576.,ROCE_BLOCK,bytes/ROCE_BLOCK);
        fflush(stdout);
        FILE *done=fopen(argv[6],"w");if (!done) roce_die("done");fputs("done\n",done);fclose(done);
    } else {
        double deadline=roce_now()+300;
        while (access(argv[6],F_OK)) { if (roce_now()>deadline) {fprintf(stderr,"server timeout\n");return 1;}usleep(10000); }
        verify(&e);puts("{\"server_payload_verified\":true,\"engine\":\"Linux Soft-RoCE rdma_rxe\"}");
    }
    cleanup(&e);return 0;
}
