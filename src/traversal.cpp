#include "traversal.hpp"
#include <algorithm>
#include <picotls.h>
#include <picotls/minicrypto.h>
#include <picoquic_internal.h>

namespace iroh::detail {
namespace {

bool loopback(const sockaddr* addr) {
    if (addr->sa_family == AF_INET)
        return ntohl(reinterpret_cast<const sockaddr_in*>(addr)->sin_addr.s_addr) >> 24 == 127;
    static const uint8_t v6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return !memcmp(&reinterpret_cast<const sockaddr_in6*>(addr)->sin6_addr, v6, 16);
}

bool validated(picoquic_path_t* p) {
    return !p->path_is_demoted && !p->is_abandon_requested && p->first_tuple->challenge_verified;
}

bool usable(picoquic_path_t* p) {
    return validated(p) && p->nb_retransmit < 2;
}

bool relayed(picoquic_path_t* p) {
    return relay_address(reinterpret_cast<sockaddr*>(&p->first_tuple->peer_addr));
}

bool direct_ip(picoquic_path_t* p) {
    return !synthetic(reinterpret_cast<sockaddr*>(&p->first_tuple->peer_addr));
}

}

void Traversal::init(picoquic_cnx_t* c, Bindings& sockets) {
    conn_ = c;
    sockets_ = &sockets;
}

bool Traversal::valid(const Address& a) const {
    NetAddr addr(a);
    if (synthetic(addr.ptr()) ||
        a.port < 1024 || picoquic_check_port_blocked(a.port)) return false;
    bool allowed = false;
    for (auto& port : sockets_->ports) {
        if (port->local.storage.ss_family != addr.storage.ss_family) continue;
        if (!picoquic_compare_addr(port->local.ptr(), addr.ptr())) return false;
        if (loopback(port->local.ptr()) == loopback(addr.ptr())) allowed = true;
    }
    if (!allowed) return false;
    if (addr.storage.ss_family == AF_INET) {
        auto ip = ntohl(reinterpret_cast<sockaddr_in*>(addr.ptr())->sin_addr.s_addr);
        return ip >> 24 && (ip >> 24) < 224 && ip % 256 != 255 && ip >> 16 != 0xa9fe;
    }
    auto ip = reinterpret_cast<sockaddr_in6*>(addr.ptr())->sin6_addr.s6_addr;
    return a.ip != "::" && ip[0] != 0xff && !(ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80) &&
           !a.ip.starts_with("::ffff:");
}

void Traversal::send_address(uint64_t type, uint64_t number, const Address& addr) {
    uint8_t frame[40];
    bool v6 = addr.ip.contains(':');
    if (type != picoquic_n0_remove && v6) ++type;
    size_t n = picoquic_varint_encode(frame, sizeof(frame), type);
    n += picoquic_varint_encode(frame + n, sizeof(frame) - n, number);
    if (type != picoquic_n0_remove) {
        if (inet_pton(v6 ? AF_INET6 : AF_INET, addr.ip.c_str(), frame + n) != 1) return;
        n += v6 ? 16 : 4;
        frame[n++] = uint8_t(addr.port >> 8);
        frame[n++] = uint8_t(addr.port);
    }
    picoquic_queue_misc_frame(conn_, frame, n, 0, picoquic_packet_context_application);
}

int Traversal::receive(uint64_t kind, const uint8_t* bytes, size_t size) {
    uint64_t seq = 0;
    auto n = picoquic_varint_decode(bytes, size, &seq);
    if (!n) return -1;
    auto& list = candidates_;
    if (kind == picoquic_n0_remove) {
        list.erase(std::remove_if(list.begin(), list.end(), [seq](auto& c) { return c.seq == seq; }), list.end());
        return 0;
    }
    if (size != n + ((kind & 1) ? 18 : 6)) return -1;
    char ip[INET6_ADDRSTRLEN]{};
    if (!inet_ntop((kind & 1) ? AF_INET6 : AF_INET, bytes + n, ip, sizeof(ip))) return -1;
    Address addr{ip, uint16_t((bytes[size-2] << 8) | bytes[size-1])};
    if (!valid(addr)) return 0;
    if (!conn_->client_mode) {
        if (seq < round_) return 0;
        if (seq > round_) {
            list.clear();
            round_ = seq;
        }
    }
    for (auto& candidate : list) {
        if (candidate.address == addr) {
            candidate.seq = std::max(candidate.seq, seq);
            return 0;
        }
    }
    if (list.size() >= limit) return 0;
    Candidate c;
    c.address = addr;
    c.seq = seq;
    list.push_back(std::move(c));
    changed_ = true;
    return 0;
}

void Traversal::update_local(const std::vector<Address>& addrs) {
    for (auto it = local_.begin(); it != local_.end();) {
        if (std::find(addrs.begin(), addrs.end(), it->address) == addrs.end()) {
            if (!conn_->client_mode) send_address(picoquic_n0_remove, it->seq, it->address);
            it = local_.erase(it);
            changed_ = true;
        } else ++it;
    }
    for (auto& addr : addrs) {
        if (local_.size() >= conn_->remote_parameters.n0_max_addresses) break;
        if (std::any_of(local_.begin(), local_.end(), [&](auto& c) { return c.address == addr; })) continue;
        Candidate c;
        c.address = addr;
        c.seq = next_seq_++;
        if (!conn_->client_mode) send_address(picoquic_n0_add_v4, c.seq, addr);
        local_.push_back(std::move(c));
        changed_ = true;
    }
}

// Match Noq's out-of-path probe convention. Use the existing CID and
// packet-number space. The challenge is not tracked as application traffic.
void Traversal::send_probe(uint64_t id, const Address& target, uint8_t kind, uint64_t nonce, UdpPort* source) {
    NetAddr to(target);
    if (!source) {
        for (auto& port : sockets_->ports) {
            if (port->local.storage.ss_family == to.storage.ss_family &&
                loopback(port->local.ptr()) == loopback(to.ptr()))
                send_probe(id, target, kind, nonce, port.get());
        }
        return;
    }
    auto t = picoquic_current_time();
    if (t >= budget_time_) {
        sent_ = 0;
        budget_time_ = t + 1000000;
    }
    if (sent_ >= 64) return;
    int index = picoquic_find_path_by_unique_id(conn_, id);
    if (index < 0) return;
    auto path = conn_->path[index];
    if (!usable(path) || !path->first_tuple->p_remote_cnxid) return;
    auto& ctx = path->pkt_ctx;
    auto& crypto = conn_->crypto_context[picoquic_epoch_1rtt];
    if (!crypto.aead_encrypt || !crypto.pn_enc) return;
    uint8_t payload[128]{}, packet[128]{};
    auto type = picoquic_packet_1rtt_protected;
    auto header = picoquic_predict_packet_header_length(conn_, type, &ctx);
    if (header > 64) return;
    payload[header] = kind;
    memcpy(payload + header + 1, &nonce, 8);
    auto n = picoquic_protect_packet(conn_, type, payload, ctx.send_sequence++, header + 9, header,
                                    packet, sizeof(packet), crypto.aead_encrypt, crypto.pn_enc,
                                    path, path->first_tuple, t);
    if (n && n <= sizeof(packet)) {
        ++sent_;
        sendto(source->fd.value, packet, n, MSG_DONTWAIT, to.ptr(), to.len);
    }
}

void Traversal::probe(uint64_t path, const uint8_t* bytes, size_t size, const sockaddr* from, UdpPort* port) {
    if (!port) return;
    auto address = NetAddr::decode(from);
    if (!valid(address)) return;
    for (size_t offset = 0; offset + 9 <= size && bytes[offset]; offset += 9) {
        uint64_t nonce;
        memcpy(&nonce, bytes + offset + 1, 8);
        if (bytes[offset] == picoquic_frame_type_path_challenge) {
            send_probe(path, address, picoquic_frame_type_path_response, nonce, port);
        } else if (bytes[offset] == picoquic_frame_type_path_response) {
            for (auto& c : candidates_) {
                if (c.address != address) continue;
                auto& sent = c.challenges;
                if (std::find(sent.begin(), sent.end(), nonce) != sent.end()) {
                    c.answered = port;
                    c.next = 0;
                    sent.clear();
                }
            }
        }
    }
}

bool Traversal::has_direct() const {
    for (int i = 0; i < conn_->nb_paths; ++i)
        if (usable(conn_->path[i]) && direct_ip(conn_->path[i])) return true;
    return false;
}

void Traversal::received_data() {
    if (conn_->is_multipath_enabled) check_after_ = picoquic_current_time() + 500000;
}

void Traversal::mapping_changed(UdpPort& port, uint64_t now) {
    if (!conn_->is_multipath_enabled) return;
    bool backup = false;
    for (int i = 0; i < conn_->nb_paths; ++i) {
        auto p = conn_->path[i];
        if (relayed(p) && usable(p) && p->first_tuple->p_remote_cnxid) backup = true;
    }
    if (!backup) return;
    for (int i = 0; i < conn_->nb_paths; ++i) {
        auto p = conn_->path[i];
        if (!p->path_is_demoted && !p->is_abandon_requested &&
            port.local.matches(reinterpret_cast<sockaddr*>(&p->first_tuple->local_addr)))
            picoquic_abandon_path(conn_, p->unique_path_id, 0, now);
    }
    next_round_ = 0;
}

void Traversal::network_change() {
    if (!conn_->is_multipath_enabled || has_direct()) return;
    next_round_ = 0;
    // Servers prompt a new round by refreshing their advertised candidates.
    if (!conn_->client_mode) {
        for (auto& c : local_) send_address(picoquic_n0_remove, c.seq, c.address);
        local_.clear();
    }
}

uint64_t Traversal::prefer_direct(uint64_t now, bool relay_online) {
    uint64_t next = UINT64_MAX;
    if (!conn_->is_multipath_enabled) return next;
    // A peer may still return ACKs over a broken direct path even when our
    // packets reach it via the relay. Retire that path on both sides after
    // repeated PTOs and a full grace period with no incoming packets.
    bool have_relay = false;
    for (int i = 0; i < conn_->nb_paths; ++i) {
        auto p = conn_->path[i];
        if (relayed(p) && validated(p) && p->first_tuple->p_remote_cnxid) have_relay = true;
    }
    if (have_relay && relay_online) {
        // A receiver sending only ACKs has no loss timer. Probe once after
        // a quiet interval so a failed direct path can start PTO recovery.
        if (check_after_ && now >= check_after_) {
            check_after_ = 0;
            if (has_direct()) {
                uint8_t ping = picoquic_frame_type_ping;
                picoquic_queue_misc_frame(conn_, &ping, 1, 0, picoquic_packet_context_application);
            }
        }
        if (check_after_) next = std::min(next, check_after_);
        for (int i = 0; i < conn_->nb_paths; ++i) {
            auto p = conn_->path[i];
            if (!direct_ip(p) || !validated(p) || !p->last_packet_received_at) continue;
            if (usable(p)) {
                // A full congestion window can leave the next engine wake at
                // the keepalive deadline. Recheck outstanding data sooner and
                // let QUIC decide whether to retransmit or probe this path.
                if (!p->bytes_in_transit || !p->pkt_ctx.pending_first) continue;
                auto interval = std::max<uint64_t>(250000, 4 * p->smoothed_rtt);
                auto due = std::max({p->last_packet_received_at, p->last_sent_time, last_recovery_wake_}) + interval;
                if (due > now) {
                    next = std::min(next, due);
                    continue;
                }
                auto packet = p->pkt_ctx.pending_first;
                while (packet && !picoquic_is_packet_ack_eliciting(packet)) packet = packet->packet_next;
                if (!packet) continue;
                if (conn_->next_wake_time > now) picoquic_reinsert_by_wake_time(conn_->quic, conn_, now);
                last_recovery_wake_ = now;
                next = std::min(next, now + interval);
                continue;
            }
            // Start the grace timer when we stop selecting the path. Once
            // traffic moves to the relay there may be no further direct PTO.
            auto expires = p->last_packet_received_at + std::max<uint64_t>(1000000, 8 * p->smoothed_rtt);
            if (now >= expires) picoquic_abandon_path(conn_, p->unique_path_id, 0, now);
            else next = std::min(next, expires);
        }
    }
    // A manual preference permits failover. A sticky stream is stricter
    // and is checked separately at STREAM frame selection.
    picoquic_path_t* selected = nullptr;
    picoquic_path_t* best = nullptr;
    picoquic_path_t* previous = nullptr;
    bool ip = false, custom = false, found = false;
    for (int i = 0; i < conn_->nb_paths; ++i) {
        auto path = conn_->path[i];
        if (!validated(path)) continue;
        if (preferred == path->unique_path_id) found = true;
        if (!usable(path) || (relayed(path) && !relay_online)) continue;
        if (direct_ip(path)) ip = true;
        else if (!relayed(path)) custom = true;
        if (preferred == path->unique_path_id) selected = path;
        if (fastest == path->unique_path_id) previous = path;
        if (!best || path->smoothed_rtt < best->smoothed_rtt) best = path;
    }
    if (!found) preferred.reset();
    if (!selected && best && policy == PathPolicy::lowest_rtt) {
        // Keep the current path when the RTT difference is within ten percent.
        selected = previous && previous->smoothed_rtt <= best->smoothed_rtt + best->smoothed_rtt / 10
                     ? previous : best;
        fastest = selected->unique_path_id;
    }
    for (int i = 0; i < conn_->nb_paths; ++i) {
        auto path = conn_->path[i];
        if (!validated(path)) continue;
        bool backup = selected ? selected != path :
            (policy == PathPolicy::prefer_direct && (ip ? !direct_ip(path) : custom && relayed(path)));
        if (backup != bool(path->path_is_backup))
            picoquic_set_path_status(conn_, path->unique_path_id,
                                     backup ? picoquic_path_status_backup : picoquic_path_status_available);
    }
    return next;
}

int Traversal::open(const Address& address, UdpPort* source) {
    if (!conn_->client_mode || !conn_->is_multipath_enabled) return -1;
    NetAddr to(address);
    if (!source) source = sockets_->find(to.storage.ss_family);
    if (!source || source->local.storage.ss_family != to.storage.ss_family || synthetic(to.ptr()) || !address.port)
        return -1;
    for (int i = 0; i < conn_->nb_paths; ++i) {
        auto p = conn_->path[i];
        if (!p->path_is_demoted && !p->is_abandon_requested && !picoquic_compare_addr(to.ptr(),
            reinterpret_cast<sockaddr*>(&p->first_tuple->peer_addr)) &&
            !picoquic_compare_addr(source->local.ptr(), reinterpret_cast<sockaddr*>(&p->first_tuple->local_addr))) return 0;
    }
    auto t = picoquic_current_time();
    int rc = picoquic_probe_new_path(conn_, to.ptr(), source->local.ptr(), t);
    // Probing changes the path list but does not reschedule an idle engine.
    if (!rc) picoquic_reinsert_by_wake_time(conn_->quic, conn_, t);
    return rc;
}

uint64_t Traversal::drive(const std::vector<Address>& local, uint64_t now, bool relay_online) {
    auto next = prefer_direct(now, relay_online);
    if (!conn_->is_multipath_enabled || !conn_->local_parameters.n0_max_addresses ||
        !conn_->remote_parameters.n0_max_addresses) return next;
    update_local(local);
    if (conn_->client_mode) {
        if (has_direct() || candidates_.empty() || local_.empty()) return next;
        if (changed_ || now >= next_round_) {
            ++round_;
            for (auto& c : local_) send_address(picoquic_n0_reach_v4, round_, c.address);
            for (auto& c : candidates_) {
                c.challenges.clear();
                c.next = 0;
                c.answered = nullptr;
                c.opened = false;
            }
            changed_ = false;
            next_round_ = now + 15000000;
        }
    }
    if (conn_->client_mode) next = std::min(next, next_round_);
    for (auto& c : candidates_) {
        if (c.opened || c.challenges.size() >= 9) continue;
        if (now >= c.next) {
            if (c.answered) {
                if (!conn_->client_mode || !open(c.address, c.answered)) {
                    c.opened = true;
                    continue;
                }
                c.next = now + 100000;
            } else {
                uint64_t nonce;
                ptls_minicrypto_random_bytes(&nonce, sizeof(nonce));
                send_probe(conn_->path[0]->unique_path_id, c.address, picoquic_frame_type_path_challenge, nonce);
                c.challenges.push_back(nonce);
                c.next = now + std::min<uint64_t>(1000000, 50000ULL << c.challenges.size());
            }
        }
        next = std::min(next, c.next);
    }
    return next;
}

}
