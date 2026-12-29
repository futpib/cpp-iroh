/* Exercise the ACK-driven loss decision with synthetic packet timing. */
#include <assert.h>
#include <stdio.h>
#include <picoquic_internal.h>

static void check_gap(uint64_t previous_gap, uint64_t gap, uint64_t elapsed, int lost) {
    uint64_t now = 1000000;
    picoquic_quic_t *q = picoquic_create(4, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                                         NULL, NULL, now, &now, NULL, NULL, 0);
    assert(q);
    picoquic_cnx_t *c = picoquic_create_cnx(q, picoquic_null_connection_id,
        picoquic_null_connection_id, NULL, now, 1, NULL, "test", 1);
    assert(c);
    c->is_multipath_enabled = 1;
    c->cnx_state = picoquic_state_ready;
    picoquic_path_t *path = c->path[0];
    path->smoothed_rtt = 18000;
    path->rtt_sample = 20000;
    path->retransmit_timer = 60000;
    path->max_reorder_gap = previous_gap;
    picoquic_packet_t *p = picoquic_create_packet(q);
    assert(p);
    p->ptype = picoquic_packet_1rtt_protected;
    p->pc = picoquic_packet_context_application;
    p->send_time = now;
    p->send_path = path;
    p->sequence_number = 5;
    p->offset = 20;
    p->length = p->offset + 1;
    p->bytes[p->offset] = picoquic_frame_type_ping;
    picoquic_queue_for_retransmit(c, path, p, p->length, now);

    path->pkt_ctx.highest_acknowledged = p->sequence_number + gap;
    path->pkt_ctx.latest_time_acknowledged = now + 100;
    path->pkt_ctx.highest_acknowledged_time = now + 20000;
    picoquic_ack_frame_data_t ack = {0};
    now += elapsed;
    picoquic_queue_retransmit_on_ack(c, path, &ack, now);
    assert((path->pkt_ctx.pending_first == NULL) == lost);
    picoquic_free(q);
}

int main(void) {
    check_gap(0, 2, 20000, 0);
    check_gap(0, 3, 20000, 1);
    check_gap(8, 8, 20000, 0);
    check_gap(8, 9, 20000, 1);
    check_gap(100, 63, 20000, 0);
    check_gap(100, 64, 20000, 1);
    check_gap(8, 8, 22499, 0);
    check_gap(8, 8, 22500, 1);
    puts("Observed reordering, packet threshold and recovery deadline OK");
    return 0;
}
