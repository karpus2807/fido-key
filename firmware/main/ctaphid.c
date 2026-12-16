#include "ctaphid.h"
#include "fido_engine.h"
#include "fido_crypto.h"
#include "ctapble.h"
#include <string.h>
#include "esp_timer.h"

#define CMD_PING    0x01
#define CMD_MSG     0x03
#define CMD_LOCK    0x04
#define CMD_INIT    0x06
#define CMD_WINK    0x08
#define CMD_CBOR    0x10
#define CMD_CANCEL  0x11
#define CMD_ERROR   0x3f
#define CMD_KEEPALIVE 0x3b
#define ERROR_INVALID_CMD 0x01
#define ERROR_INVALID_LEN 0x03
#define ERROR_INVALID_SEQ 0x04
#define ERROR_TIMEOUT 0x05
#define ERROR_BUSY 0x06
#define ERROR_INVALID_CHANNEL 0x0b

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
}
static void put_be32(uint8_t *p, uint32_t n) {
    p[0]=n>>24; p[1]=n>>16; p[2]=n>>8; p[3]=(uint8_t)n;
}
static bool known(const ctaphid_t *h, uint32_t cid) {
    for (unsigned i=0; i<CTAPHID_MAX_CHANNELS; ++i) {
        if (h->channels[i] && h->channels[i]==cid) return true;
    }
    return false;
}
static void reset_pending(ctaphid_t *h) {
    h->active_cid=0; h->received=0; h->expected=0; h->next_seq=0; h->pending_cmd=0;
    h->approval_nonce=0;
    h->waiting_for_touch=false;h->last_keepalive_ms=0;
    h->waiting_for_unlock=false;h->unlock_started_ms=0;
    memset(h->buffer,0,sizeof(h->buffer));
}
static void reply(ctaphid_t *h, uint32_t cid, uint8_t command, const uint8_t *buf, size_t size) {
    uint8_t packet[CTAPHID_FRAME_SIZE]={0};
    if (size>CTAPHID_MAX_MSG) return;
    put_be32(packet,cid);
    packet[4]=command|0x80;
    packet[5]=(uint8_t)(size>>8); packet[6]=(uint8_t)size;
    size_t off=0;
    size_t n=size<57?size:57;
    if (n) memcpy(packet+7,buf,n);
    h->emit(packet,h->ctx);
    off=n;
    uint8_t seq=0;
    while (off<size) {
        memset(packet,0,sizeof(packet));
        put_be32(packet,cid); packet[4]=seq++;
        n=(size-off)<59?(size-off):59;
        memcpy(packet+5,buf+off,n);
        h->emit(packet,h->ctx);
        off+=n;
    }
}
static void err(ctaphid_t *h,uint32_t cid,uint8_t value) {
    reply(h,cid,CMD_ERROR,&value,1);
}
/* Resource-bounded CID management: never evict an in-flight transaction.
 * When all slots are occupied, replace the oldest idle CID. The host may
 * reinitialize a channel if its stale CID was recycled. */
static uint32_t allocate(ctaphid_t *h, uint32_t ms) {
    int slot = -1;
    for (int i = 0; i < CTAPHID_MAX_CHANNELS; i++) {
        if (!h->channels[i]) {slot = i; break;}
    }
    if (slot < 0) {
        uint32_t max_age = 0;
        for (int i = 0; i < CTAPHID_MAX_CHANNELS; i++) {
            if (h->channels[i] == h->active_cid) continue;
            uint32_t age = (uint32_t)(ms - h->channel_last_seen_ms[i]);
            if (slot < 0 || age > max_age) {
                slot = i;
                max_age = age;
            }
        }
    }
    if (slot < 0) return 0;
    for (int attempt = 0; attempt < 32; attempt++) {
        uint32_t cid = h->random(h->ctx);
        if (cid != 0 && cid != CTAPHID_BROADCAST && !known(h, cid)) {
            h->channels[slot] = cid;
            h->channel_last_seen_ms[slot] = ms;
            return cid;
        }
    }
    return 0;
}
/* All CTAPHID transports (USB, BLE HID). The main loop runs them in one task,
 * so fido_execute never overlaps; only one may wait for user presence. */
#define MAX_HID_INSTANCES 2
static ctaphid_t *s_instances[MAX_HID_INSTANCES];
void ctaphid_init(ctaphid_t *h,ctaphid_emit_t emit,ctaphid_random_t random,void *ctx) {
    memset(h,0,sizeof(*h)); h->emit=emit; h->random=random; h->ctx=ctx;
    for (int i=0;i<MAX_HID_INSTANCES;i++) {
        if (s_instances[i]==h) return;
        if (!s_instances[i]) { s_instances[i]=h; return; }
    }
}
bool ctaphid_transport_busy(void){
    for (int i=0;i<MAX_HID_INSTANCES;i++) if (s_instances[i] && s_instances[i]->active_cid) return true;
    return false;
}
static bool other_waiting(const ctaphid_t *h){
    for (int i=0;i<MAX_HID_INSTANCES;i++)
        if (s_instances[i] && s_instances[i]!=h &&
            (s_instances[i]->waiting_for_touch || s_instances[i]->waiting_for_unlock)) return true;
    return false;
}
/* CTAPHID_KEEPALIVE(PROCESSING) while a long synchronous CBOR command (PIN
 * PBKDF2) runs in this task. Rate-limited to one per 100 ms. */
typedef struct { ctaphid_t *h; uint32_t cid; int64_t last_us; } ka_ctx_t;
static void ka_progress(void *arg) {
    ka_ctx_t *k = (ka_ctx_t *)arg;
    int64_t now = esp_timer_get_time();
    if (now - k->last_us < 100000) return;
    k->last_us = now;
    const uint8_t status = 0x01; /* PROCESSING */
    reply(k->h, k->cid, CMD_KEEPALIVE, &status, 1);
}
static void execute_with_keepalive(ctaphid_t *h, uint32_t cid, const uint8_t *p, uint16_t len,
                                   bool touch, uint8_t *out, size_t *out_n) {
    ka_ctx_t k = {.h = h, .cid = cid, .last_us = esp_timer_get_time()};
    fc_set_progress_cb(ka_progress, &k);
    fido_execute(p, len, touch, out, out_n);
    fc_set_progress_cb(NULL, NULL);
}
/* The user-presence wait is a non-blocking state machine. USB events and CANCEL
 * continue to be processed while CTAPHID_KEEPALIVE(UP_NEEDED) is emitted. */
static void process(ctaphid_t *h) {
    uint32_t cid=h->active_cid;
    const uint8_t *p=h->buffer;
    uint16_t len=h->expected;
    if(h->pending_cmd==CMD_CBOR){
        if(ctapble_active() || other_waiting(h)){
            /* A BLE request is running (one CTAP request at a time). */
            err(h,cid,ERROR_BUSY);
            reset_pending(h);
            return;
        }
        if(len>0 && (p[0]==0x01 || p[0]==0x02) && !fc_is_unlocked()){
            /* Locked: never ask the browser for a PIN. Hold the request until
             * the PIN is entered on the display (ctaphid_tick resumes it). */
            h->waiting_for_unlock=true;
            h->unlock_started_ms=h->started_ms;
            h->last_keepalive_ms=0;
            return;
        }
        if(fc_is_unlocked() && len>0 &&
           (p[0]==0x01 || (p[0]==0x02 && !fido_is_preflight(p,len)))){
            /* Validate the request before asking for touch: run it as a dry
             * check (touch_confirmed=false). Only CTAP2_ERR_UP_REQUIRED means
             * the request is well-formed and merely needs user presence. */
            uint8_t pre[CTAPHID_MAX_MSG];size_t pre_n=0;
            fido_execute(p,len,false,pre,&pre_n);
            if (pre_n==0 || pre[0]!=0x3b) {
                reply(h,cid,CMD_CBOR,pre,pre_n);
                reset_pending(h);
                return;
            }
            h->waiting_for_touch=true; /* Only a NEW edge can finish it. */
            h->approval_nonce = h->random(h->ctx);
            if (!h->approval_nonce) h->approval_nonce = 1;
            return;
        }
        uint8_t response[CTAPHID_MAX_MSG];size_t size=0;
        execute_with_keepalive(h,cid,p,len,false,response,&size);
        reply(h,cid,CMD_CBOR,response,size);
    }else if(h->pending_cmd==CMD_PING){reply(h,cid,CMD_PING,p,len);}
    else if(h->pending_cmd==CMD_WINK && len==0){
        reply(h,cid,CMD_WINK,NULL,0);
    }
    else if(h->pending_cmd==CMD_WINK){err(h,cid,ERROR_INVALID_LEN);}
    else{err(h,cid,ERROR_INVALID_CMD);}
    reset_pending(h);
}
void ctaphid_touch(ctaphid_t *h,uint32_t ms){
    ctaphid_touch_for_nonce(h, 0, ms);
}
bool ctaphid_touch_for_nonce(ctaphid_t *h,uint32_t nonce,uint32_t ms){
    if (nonce && nonce != h->approval_nonce) return false;
    if(!h->active_cid || !h->waiting_for_touch ||
       (uint32_t)(ms-h->started_ms)<120u)return false;
    uint8_t response[CTAPHID_MAX_MSG];size_t size=0;
    uint32_t cid=h->active_cid;
    uint8_t cmd=h->buffer[0];
    fido_execute(h->buffer,h->expected,true,response,&size);
    (void)cmd;
    reply(h,cid,CMD_CBOR,response,size);
    reset_pending(h);
    return true;
}
bool ctaphid_reject_for_nonce(ctaphid_t *h, uint32_t nonce) {
    if (!nonce || !h->active_cid || !h->waiting_for_touch ||
        nonce != h->approval_nonce) return false;
    uint32_t cid = h->active_cid;
    const uint8_t status = 0x27; /* CTAP2_ERR_OPERATION_DENIED */
    reply(h, cid, CMD_CBOR, &status, 1);
    reset_pending(h);
    return true;
}
void ctaphid_tick(ctaphid_t *h,uint32_t ms){
    if(!h->active_cid)return;
    if(h->waiting_for_unlock){
        if(fc_is_unlocked()){
            /* Unlocked on the display: resume the held request (dry check,
             * then the normal approval wait with a fresh 30 s window). */
            h->waiting_for_unlock=false;
            h->started_ms=ms;
            h->last_keepalive_ms=0;
            process(h);
            return;
        }
        if((uint32_t)(ms-h->unlock_started_ms)>CTAPHID_UNLOCK_WAIT_MS){
            uint32_t cid=h->active_cid;
            const uint8_t status=0x2f; /* CTAP2_ERR_USER_ACTION_TIMEOUT */
            reset_pending(h);
            reply(h,cid,CMD_CBOR,&status,1);return;
        }
        if((uint32_t)(ms-h->last_keepalive_ms)>=100u){
            uint8_t status=0x02; /* UP_NEEDED: user action on the display */
            reply(h,h->active_cid,CMD_KEEPALIVE,&status,1);
            h->last_keepalive_ms=ms;
        }
        return;
    }
    uint32_t elapsed=(uint32_t)(ms-h->started_ms);
    if(h->waiting_for_touch){
        if(elapsed>30000u){
            uint32_t cid=h->active_cid;
            const uint8_t status=0x2f; /* CTAP2_ERR_USER_ACTION_TIMEOUT */
            reset_pending(h);
            reply(h,cid,CMD_CBOR,&status,1);return;
        }
        if((uint32_t)(ms-h->last_keepalive_ms)>=100u){
            uint8_t status=0x02; /* UP_NEEDED */
            reply(h,h->active_cid,CMD_KEEPALIVE,&status,1);
            h->last_keepalive_ms=ms;
        }
    }else if(elapsed>3000u){
        uint32_t cid=h->active_cid;
        reset_pending(h);err(h,cid,ERROR_TIMEOUT);
    }
}
void ctaphid_receive(ctaphid_t *h,const uint8_t f[CTAPHID_FRAME_SIZE],uint32_t ms) {
    uint32_t cid=get_be32(f);
    ctaphid_tick(h,ms);
    /* A valid channel stays recent while its owner actually uses it. */
    for (int i = 0; i < CTAPHID_MAX_CHANNELS; i++) {
        if (h->channels[i] == cid) {
            h->channel_last_seen_ms[i] = ms;
            break;
        }
    }
    if (f[4]&0x80) {
        uint8_t cmd=f[4]&0x7f;
        uint16_t len=(uint16_t)((f[5]<<8)|f[6]);
        if (cmd==CMD_INIT) {
            if (len!=8) {err(h,cid,ERROR_INVALID_LEN);return;}
            if (cid!=CTAPHID_BROADCAST && !known(h,cid)) {err(h,cid,ERROR_INVALID_CHANNEL);return;}
            if (h->active_cid==cid) reset_pending(h);
            uint32_t allocated=(cid==CTAPHID_BROADCAST)?allocate(h,ms):cid;
            if (!allocated) {err(h,cid,ERROR_BUSY);return;}
            uint8_t v[17]={0}; memcpy(v,f+7,8); put_be32(v+8,allocated);
            v[12]=2; v[13]=0; v[14]=1; v[15]=0;
            v[16]=0x01|0x04|0x08; /* WINK + CBOR soportado, CTAP1_MSG no soportado */
            reply(h,cid,CMD_INIT,v,sizeof(v)); return;
        }
        if (!known(h,cid)) {err(h,cid,ERROR_INVALID_CHANNEL);return;}
        if (cmd==CMD_CANCEL) {
            if(cid==h->active_cid && (h->waiting_for_touch || h->waiting_for_unlock) && len==0) {
                /* CTAPHID_CANCEL while waiting for user presence: the pending
                 * CBOR request is answered with CTAP2_ERR_KEEPALIVE_CANCEL. */
                const uint8_t status=0x2d;
                reset_pending(h);
                reply(h,cid,CMD_CBOR,&status,1);
            }
            return;
        }
        if (h->active_cid) {err(h,cid,ERROR_BUSY);return;}
        if (len>CTAPHID_MAX_MSG) {err(h,cid,ERROR_INVALID_LEN);return;}
        h->active_cid=cid;h->started_ms=ms;h->last_keepalive_ms=ms;
        h->expected=len;h->next_seq=0;
        h->pending_cmd=cmd;
        h->received=len<57?len:57;
        if (h->received) memcpy(h->buffer,f+7,h->received);
        if (h->received==h->expected) process(h);
    } else {
        if (!known(h,cid)) {err(h,cid,ERROR_INVALID_CHANNEL);return;}
        /* Spec: a continuation packet for a channel that is not expecting one is ignored. */
        if (!h->active_cid || cid!=h->active_cid) {return;}
        /* Message already complete (e.g. waiting for touch/unlock): extra
         * continuation packets must not re-run process(). */
        if (h->received>=h->expected || h->waiting_for_touch || h->waiting_for_unlock) {return;}
        if (f[4]!=h->next_seq) {
            reset_pending(h);err(h,cid,ERROR_INVALID_SEQ);return;
        }
        h->next_seq++;
        uint16_t left=h->expected-h->received;
        uint16_t n=left<59?left:59;
        memcpy(h->buffer+h->received,f+5,n);
        h->received+=n;
        if (h->received==h->expected) process(h);
    }
}
