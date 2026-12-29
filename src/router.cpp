#include "iroh.hpp"

#include <map>
#include <mutex>
#include <thread>

namespace iroh {

struct Router::Impl {
    Endpoint endpoint;
    std::map<std::string, Handler> handlers;
    std::vector<std::thread> threads;
    std::mutex mutex;
    RouterStats stats;
    bool started = false, stopping = false;

    explicit Impl(Endpoint ep) : endpoint(std::move(ep)) {}

    void failed(const char* error) {
        std::lock_guard guard(mutex);
        ++stats.failed;
        stats.last_error = error;
    }

    void serve() {
        while (!endpoint.is_closed()) {
            try {
                auto conn = endpoint.accept();
                {
                    std::lock_guard guard(mutex);
                    ++stats.accepted;
                }
                // Do not hold the router lock while calling application code.
                try {
                    handlers.at(conn.alpn())(conn);
                    std::lock_guard guard(mutex);
                    ++stats.completed;
                } catch (const std::exception& e) {
                    conn.close(1, "protocol handler failed");
                    failed(e.what());
                } catch (...) {
                    conn.close(1, "protocol handler failed");
                    failed("unknown handler exception");
                }
            } catch (const Timeout&) {
                continue;
            } catch (const std::exception& e) {
                if (endpoint.is_closed()) break;
                failed(e.what());
            }
        }
    }
};

Router::Router(Endpoint ep) : impl_(std::make_shared<Impl>(std::move(ep))) {}
Router::~Router() { shutdown(); }

Router& Router::accept(std::string alpn, Handler handler) {
    std::lock_guard guard(impl_->mutex);
    if (impl_->started) throw Error("router already started");
    if (!handler || alpn.empty() || alpn.size() > 255) throw Error("invalid protocol handler");
    if (!impl_->handlers.emplace(std::move(alpn), std::move(handler)).second)
        throw Error("duplicate protocol handler");
    return *this;
}

void Router::start(size_t workers) {
    auto state = impl_;
    std::unique_lock lock(state->mutex);
    if (state->started) throw Error("router already started");
    if (state->handlers.empty() || !workers) throw Error("router requires protocols and workers");
    std::vector<std::string> protocols;
    for (auto& item : state->handlers) protocols.push_back(item.first);
    state->threads.reserve(workers);
    state->endpoint.listen(protocols);
    state->started = true;
    try {
        for (size_t i = 0; i < workers; ++i)
            state->threads.emplace_back([state] { state->serve(); });
    } catch (...) {
        lock.unlock();
        shutdown();
        throw;
    }
}

Endpoint Router::endpoint() const { return impl_->endpoint; }

RouterStats Router::stats() const {
    std::lock_guard guard(impl_->mutex);
    return impl_->stats;
}

void Router::shutdown() {
    auto state = impl_;
    {
        std::lock_guard guard(state->mutex);
        if (!state->started || state->stopping) return;
        state->stopping = true;
    }
    state->endpoint.close();
    for (auto& worker : state->threads) {
        // A handler can initiate shutdown. The worker keeps state alive
        // until it returns, and cannot join itself.
        if (worker.get_id() == std::this_thread::get_id()) worker.detach();
        else worker.join();
    }
}

}
