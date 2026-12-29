#include "iroh.hpp"

#include <map>
#include <mutex>
#include <thread>

namespace iroh {

struct Router::Impl {
    Endpoint endpoint;
    std::map<std::string, Handler> handlers;
    std::vector<std::string> protocols;
    std::vector<std::function<void()>> shutdown_handlers;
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
                    if (stopping) break;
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

    void shutdown_protocols() {
        std::vector<std::future<void>> pending;
        pending.reserve(shutdown_handlers.size());
        for (auto& handler : shutdown_handlers) {
            try {
                pending.emplace_back(std::async(std::launch::async, std::ref(handler)));
            } catch (const std::exception& e) {
                failed(e.what());
            }
        }
        for (auto& result : pending) {
            try { result.get(); }
            catch (const std::exception& e) { failed(e.what()); }
            catch (...) { failed("unknown shutdown exception"); }
        }
    }
};

Router::Router(Endpoint ep) : impl_(std::make_shared<Impl>(std::move(ep))) {}
Router::~Router() { shutdown(); }

Router& Router::accept(std::string alpn, Handler handler, std::function<void()> on_shutdown) {
    std::lock_guard guard(impl_->mutex);
    if (impl_->started) throw Error("router already started");
    if (!handler || alpn.empty() || alpn.size() > 255) throw Error("invalid protocol handler");
    if (!impl_->handlers.emplace(alpn, std::move(handler)).second)
        throw Error("duplicate protocol handler");
    impl_->protocols.push_back(std::move(alpn));
    if (on_shutdown) impl_->shutdown_handlers.push_back(std::move(on_shutdown));
    return *this;
}

void Router::start(size_t workers) {
    auto state = impl_;
    std::unique_lock lock(state->mutex);
    if (state->started) throw Error("router already started");
    if (state->handlers.empty() || !workers) throw Error("router requires protocols and workers");
    state->threads.reserve(workers);
    state->endpoint.listen(state->protocols);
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

bool Router::is_shutdown() const {
    std::lock_guard guard(impl_->mutex);
    return impl_->stopping;
}

void Router::shutdown() {
    auto state = impl_;
    {
        std::lock_guard guard(state->mutex);
        if (!state->started || state->stopping) return;
        state->stopping = true;
    }
    state->shutdown_protocols();
    state->endpoint.close();
    for (auto& worker : state->threads) {
        // A handler can initiate shutdown. The worker keeps state alive
        // until it returns, and cannot join itself.
        if (worker.get_id() == std::this_thread::get_id()) worker.detach();
        else worker.join();
    }
}

}
