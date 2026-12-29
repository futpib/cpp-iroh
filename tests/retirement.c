/* Simulate a path closing while "hi" is still in flight. No network needed. */
#include <stdio.h>
#include <string.h>
#include <picoquic_internal.h>

int main(void) {
    uint64_t now = 1000000, next = UINT64_MAX;
    picoquic_quic_t *q = picoquic_create(4, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                                         NULL, NULL, now, &now, NULL, NULL, 0);
    if (!q) return 2;
    picoquic_cnx_t *c = picoquic_create_cnx(q, picoquic_null_connection_id,
        picoquic_null_connection_id, NULL, now, 1, NULL, "test", 1);
    if (!c) return 2;
    c->is_multipath_enabled = 1;
    c->cnx_state = picoquic_state_ready;
    struct sockaddr_storage peer = {0};
    if (picoquic_create_path(c, now, NULL, (struct sockaddr *)&peer, 0, 1) != 1 ||
        picoquic_add_to_stream(c, 0, NULL, 0, 0)) return 2;

    /* Send "hi" with FIN on the second path. */
    picoquic_stream_head_t *s = picoquic_find_stream(c, 0);
    picoquic_packet_t *p = picoquic_create_packet(q);
    if (!s || !p) return 2;
    s->sent_offset = 2;
    s->fin_sent = 1;
    const uint8_t frame[] = {0x0b, 0, 2, 'h', 'i'};
    p->ptype = picoquic_packet_1rtt_protected;
    p->pc = picoquic_packet_context_application;
    p->send_time = now;
    p->send_path = c->path[1];
    p->offset = 20;
    p->length = p->offset + sizeof(frame);
    memcpy(p->bytes + p->offset, frame, sizeof(frame));
    picoquic_queue_for_retransmit(c, c->path[1], p, p->length, now);

    /* Close that path before the packet is acknowledged. */
    picoquic_set_path_nb_retransmit(c->path[1], 4);
    picoquic_demote_path(c, 1, now, 0);
    now = c->path[1]->demotion_time;
    picoquic_delete_abandoned_paths(c, now, &next);
    if (c->nb_paths != 1) return 2;

    uint8_t buf[64] = {0};
    int more = 0, ack = 1, retry = 0;
    uint8_t *end = picoquic_copy_stream_frames_for_retransmit(c, c->path[0],
        buf, buf + sizeof(buf), UINT64_MAX, &more, &ack, &retry);
    int ok = end && end >= buf + 2 && !memcmp(end - 2, "hi", 2) && (buf[0] & 1);
    puts(ok ? "PASS: hi was queued again" : "FAIL: hi was lost");
    picoquic_free(q);
    return ok ? 0 : 1;
}
