#pragma once

#include <cassert>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <limits>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <iostream>
#include <coroutine>
#include <functional>
#include <mutex>
#include <vector>
#include <climits>
#include <queue>
#include <memory>
#include <set>
#include <deque>
#include <unistd.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <concepts>
#include <unordered_map>
#include <liburing.h>
#include <variant>
#include <atomic>
#include <thread>
#include <utility>
#include <type_traits>

#ifndef PRINT_STACK_ON_EXCEPTION
#define PRINT_STACK_ON_EXCEPTION 0
#endif

#if defined(__clang__)
# if __clang_major__ >= 7
#  define COMPILER_SUPPORTS_SYMMETRIC_TRANSFER 1
# endif
#endif

#ifndef COMPILER_SUPPORTS_SYMMETRIC_TRANSFER
# define COMPILER_SUPPORTS_SYMMETRIC_TRANSFER 0
#endif

#if PRINT_STACK_ON_EXCEPTION

#include <libunwind.h>
#include <cxxabi.h>
#include <sstream>

namespace yyasio
{

namespace detail
{
struct CoroDebugInfo
{
    void* caller = nullptr;
    std::string proc;
    unw_word_t ip = 0;
    unw_word_t off = 0;

    CoroDebugInfo()
    {
        proc.resize(256);
    }
};

inline void get_debuginfo(CoroDebugInfo* hint)
{
    unw_cursor_t cursor;
    unw_context_t ctx;

    unw_getcontext(&ctx);
    unw_init_local(&cursor, &ctx);

    if (unw_step(&cursor) <= 0)
    {
        return;
    }

    if (unw_step(&cursor) > 0)
    {
        unw_get_reg(&cursor, UNW_REG_IP, &hint->ip);
        unw_get_proc_name(&cursor, hint->proc.data(), hint->proc.size(), &hint->off);
    }
}

inline void print_hardware_stack()
{
    unw_context_t ctx;
    unw_cursor_t cursor;

    unw_getcontext(&ctx);
    unw_init_local(&cursor, &ctx);

    std::cerr << "==== Hardware stack (libunwind) ====\n";

    while (unw_step(&cursor) > 0)
    {
        unw_word_t ip, off;
        char sym[256]{};
        unw_get_reg(&cursor, UNW_REG_IP, &ip);

        int rc = unw_get_proc_name(&cursor, sym, sizeof(sym), &off);
        if (rc != 0)
        {
            std::cerr << "0x" << std::hex << ip << " : ???\n";
            continue;
        }

        // demangle the C++ symbol name
        int status;
        char* demangled = abi::__cxa_demangle(sym, nullptr, nullptr, &status);
        if (status == 0 && demangled)
        {
            std::cerr << "0x" << std::hex << ip << " : " << demangled << " +0x" << off << "\n";
            free(demangled);
        }
        else
        {
            std::cerr << "0x" << std::hex << ip << " : " << sym << " +0x" << off << "\n";
        }
    }
    std::cerr << "====================================\n\n";
}

class DebugInfoStore
{
public:
    static void store_debuginfo(void* coro_addr, detail::CoroDebugInfo debuginfo)
    {
        s_debuginfo[coro_addr] = std::move(debuginfo);
    }

    static void set_caller(void* callee, void* caller)
    {
        auto iter = s_debuginfo.find(callee);
        if (iter != s_debuginfo.end())
        {
            iter->second.caller = caller;
        }
    }

    static void remove_coro(void* coro_addr)
    {
        s_debuginfo.erase(coro_addr);
    }

    inline static std::unordered_map<void*, detail::CoroDebugInfo> s_debuginfo; // maps from coroutine address to frame hint
};

inline std::string get_demangle_debuginfo(const detail::CoroDebugInfo& debuginfo)
{
    int status;
    std::stringstream os;
    char* demangled = abi::__cxa_demangle(debuginfo.proc.c_str(), nullptr, nullptr, &status);
    if (status == 0 && demangled)
    {
        os << "0x" << std::hex << debuginfo.ip << " : " << demangled << " +0x" << debuginfo.off;
        free(demangled);
    }
    else
    {
        os << "0x" << std::hex << debuginfo.ip << " : " << debuginfo.proc << " +0x" << debuginfo.off;
    }
    return os.str();
}

inline void print_coroutine_stack(void* coro_addr)
{
    std::cerr << "==== Coroutine stack ====\n";
    while (coro_addr)
    {
        const auto iter = detail::DebugInfoStore::s_debuginfo.find(coro_addr);
        if (iter == detail::DebugInfoStore::s_debuginfo.end())
            break;

        std::cerr << detail::get_demangle_debuginfo(iter->second) << "\n";
        coro_addr = iter->second.caller;
    }
}

} // namespace detail

} // namespace yyasio

#else // !PRINT_STACKTRACE_ON_EXCEPTION

namespace yyasio
{

namespace detail
{
struct CoroDebugInfo {};

inline void get_debuginfo(CoroDebugInfo* hint) {}

inline void print_hardware_stack()
{
    std::cerr << "Dump hardware stack disabled, compile with -DPRINT_CORO_STACK_ON_EXCEPTION=1\n";
}

class DebugInfoStore
{
public:
    static void store_debuginfo(void* coro_addr, detail::CoroDebugInfo debuginfo) {}
    static void set_caller(void* callee, void* caller) {}
    static void remove_coro(void* coro_addr) {}
};

inline void print_coroutine_stack(void* coro_addr)
{
    std::cerr << "Dump coro stack disabled, compile with -DPRINT_CORO_STACK_ON_EXCEPTION=1\n";
}
}

}
#endif

// This macro is not defined by liburing <= 2.0
#ifndef IO_URING_VERSION_MAJOR
#define IO_URING_VERSION_MAJOR 0
#define IO_URING_VERSION_MINOR 0
#endif

#define YYASIO_LIBURING_AT_LEAST(major, minor) \
    (IO_URING_VERSION_MAJOR > (major) || \
     (IO_URING_VERSION_MAJOR == (major) && IO_URING_VERSION_MINOR >= (minor)))

// Cancel fd API not provided by liburing < 2.3
#if !YYASIO_LIBURING_AT_LEAST(2, 3)
#ifndef IORING_ASYNC_CANCEL_FD
#define IORING_ASYNC_CANCEL_FD (1U << 1)
#endif
#endif

#define PRINT_CORO_RUNTIMEINFO 0
#if PRINT_CORO_RUNTIMEINFO
#include <iomanip>
constexpr const char* _filename_only(const char* path) {
    const char* name = path;
    for (const char* p = path; *p; ++p) { if (*p == '/') name = p + 1; }
    return name;
}
#define debug_coro(hint, coro) \
    do { \
        struct timespec _ts; \
        clock_gettime(CLOCK_REALTIME, &_ts); \
        struct tm _tm; \
        localtime_r(&_ts.tv_sec, &_tm); \
        char _buf[32]; \
        strftime(_buf, sizeof(_buf), "%Y-%m-%d %H:%M:%S", &_tm); \
        std::cout << "[" << _buf << "." << std::setw(9) << std::setfill('0') << _ts.tv_nsec << "]" \
                  << " [" << _filename_only(__FILE__) << ":" << __LINE__ << "]" \
                  << " [Coro] " << hint << std::hex << coro.address() << std::dec << "(" << reinterpret_cast<uint64_t>(coro.address()) << ")\n"; \
    } while(0)
#else
// Both arguments stay name-checked even when logging is compiled out:
// sizeof(decltype(...)) is not evaluated, so there is no runtime cost, but a call
// site referencing a renamed or not-yet-declared variable still breaks the build
// here instead of only when PRINT_CORO_RUNTIMEINFO gets turned on.
#define debug_coro(hint, coro) \
    do { (void)sizeof(decltype(hint)); (void)sizeof(decltype(coro)); } while(0)
#endif

// Forward declaration for the statx() wrapper, same trick liburing.h uses for its
// io_uring_prep_statx: the wrapper only carries the pointer, so <sys/stat.h> stays
// out of this header. Whoever reads the result includes <sys/stat.h> (and needs it
// anyway for the AT_* flags and the STATX_* mask bits).
struct statx;

namespace yyasio
{

enum ErrorCode
{
    YYASIO_OK = 0,
    YYASIO_INIT_ERROR,
    YYASIO_SUBMIT_ERROR,
    YYASIO_SCHEDULER_STOPPED,
    YYASIO_CHILD_EXCEPT
};

namespace detail
{
struct CoroIdAwaiter {
    uint64_t id = 0;
    bool await_ready() const noexcept { return false; }
    template<typename promise_type>
    bool await_suspend(std::coroutine_handle<promise_type> handle) noexcept {
        id = reinterpret_cast<uint64_t>(handle.address());
        return false;
    }
    uint64_t await_resume() const noexcept { return id; }
};

} // namespace detail
inline detail::CoroIdAwaiter current_coro_id()
{
    return detail::CoroIdAwaiter();
}

namespace detail
{

// Worker pool used by Scheduler::run_in_thread to amortize pthread_create.
// The task queue is intentionally unbounded: submit() runs on the ring thread
// (SINGLE_ISSUER) and must NEVER block, otherwise the whole scheduler stalls.
// Callers rely on their own admission control (how many coroutines exist) to
// keep memory in check. stop() drains the queue before workers exit so that no
// already-submitted task is silently dropped.
class ThreadPool
{
public:
    explicit ThreadPool(size_t num_threads)
    {
        _threads.reserve(num_threads);
        for (size_t i = 0; i < num_threads; ++i)
        {
            _threads.emplace_back([this] {
                run();
            });
        }
    }

    ~ThreadPool() { stop(); }

    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;
    ThreadPool(ThreadPool&&) = delete;
    ThreadPool& operator=(ThreadPool&&) = delete;

    // Non-blocking: pushes under the queue mutex and returns. `_is_running` is
    // only read/written while holding _pending_tasks_mutex, so the mutex (not
    // an atomic) provides the happens-before with the workers' CV predicate.
    // Returns false only when the pool has already stopped; caller is expected
    // to fall back to spawning a dedicated thread so the task is not lost.
    bool submit(std::function<void()>&& task)
    {
        std::lock_guard<std::mutex> lock(_pending_tasks_mutex);
        if (!_is_running)
        {
            return false;
        }
        _pending_tasks.push(std::move(task));
        _pending_tasks_cv.notify_one();
        return true;
    }

    // Idempotent. Sets stop under the mutex so waiting workers observe it
    // through the CV predicate, wakes them all, then joins. Must NOT be
    // called from one of the worker threads (self-join would deadlock).
    void stop()
    {
        {
            std::lock_guard<std::mutex> lock(_pending_tasks_mutex);
            _is_running = false;
        }
        _pending_tasks_cv.notify_all();
        for (auto& t : _threads)
        {
            if (t.joinable())
                t.join();
        }
        _threads.clear();
    }

private:
    void run()
    {
        while (true)
        {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lock(_pending_tasks_mutex);
                _pending_tasks_cv.wait(lock, [this] {
                    return !_is_running || !_pending_tasks.empty();
                });
                if (_pending_tasks.empty())
                {
                    // !_is_running && drained -> exit. Any queued task has
                    // already been picked up by some worker, so nothing drops.
                    return;
                }
                task = std::move(_pending_tasks.front());
                _pending_tasks.pop();
            }
            // Run outside the queue lock: the ring thread must not wait on
            // _func() latency to submit, and unrelated tasks across workers
            // must not serialize on the queue mutex.
            //
            // Defensive try/catch: ThreadAwaiter tasks already swallow user
            // lambda throws inside their own body, so this fires only for
            // future/other task submitters. Swallowing here keeps the worker
            // alive -- an escaping exception would std::terminate the process
            // and strand every pending ticket in coros_waiting_for_extern_wakeup.
            try {
                task();
            } catch (const std::exception& e) {
                std::cerr << "yyasio ThreadPool: task threw std::exception: "
                          << e.what() << "\n";
            } catch (...) {
                std::cerr << "yyasio ThreadPool: task threw unknown exception\n";
            }
        }
    }

    bool _is_running = true;
    std::vector<std::thread> _threads;
    std::mutex _pending_tasks_mutex;
    std::condition_variable _pending_tasks_cv;
    std::queue<std::function<void()>> _pending_tasks;
};

} // namespace detail

struct FinalAwaiter {
    std::coroutine_handle<> continuation;

#if COMPILER_SUPPORTS_SYMMETRIC_TRANSFER
    FinalAwaiter(std::coroutine_handle<> continuation) : continuation(continuation) {}

    std::coroutine_handle<> await_suspend(std::coroutine_handle<> handle) noexcept {
        if (continuation)
        {
            /* Case1: this sub coroutine is not fire-and-forget,
             * the parent is waiting for its result
             * handle to the parent, the parent will destroy
             * frame of sub coroutine in await_resume.
             */
            debug_coro("switch to next coro:", continuation);
            return continuation;
        }
        else
        {
            /* Case2: this sub coroutine is fire-and-forget,
             * the parent does not care about its result,
             * just destroy the frame here.
             */
            debug_coro("destroy coro in final_awaiter(fire-and-forget mode):", handle);
            detail::DebugInfoStore::remove_coro(handle.address());
            handle.destroy();
            return std::noop_coroutine(); // return noop coroutine to avoid resuming null handle
        }
    }

#else
    std::atomic<bool>* state;
    
    FinalAwaiter(std::coroutine_handle<> continuation, std::atomic<bool>* state)
        :continuation(continuation)
        ,state(state) {}

    void await_suspend(std::coroutine_handle<> handle) noexcept {
        bool parent_awaiting = state->exchange(true, std::memory_order_acq_rel);

        if (continuation)
        {
            /* Case1: this sub coroutine is not fire-and-forget,
             * the parent is waiting for its result
             * handle to the parent, the parent will destroy
             * frame of sub coroutine in await_resume.
             */
            if (parent_awaiting)
            {
                // if parent_awaiting, which means the child coro is not run-to-complete,
                // it must have been suspended by some IO operation and resumed by scheduler
                // resume here will not cause stack overflow
                debug_coro("switch to next coro:", continuation);
                continuation.resume();
            }
        }
        else
        {
            assert (!parent_awaiting);
            /* Case2: this sub coroutine is fire-and-forget,
             * the parent does not care about its result,
             * just destroy the frame here.
             */
            debug_coro("destroy coro in final_awaiter(fire-and-forget mode):", handle);
            detail::DebugInfoStore::remove_coro(handle.address());
            handle.destroy();
        }
    }
#endif

    bool await_ready() const noexcept { return false; }
    
    void await_resume() const noexcept { }
};

// Helper base to provide return_value or return_void via specialization.
// GCC 11 doesn't support requires clauses to filter member functions in class templates.
template<typename T>
struct promise_return_base
{
    T result;
    // value arrives by value, so move it in: a copy assignment here would make
    // move-only results (unique_ptr and friends) fail to compile
    void return_value(T value) { result = std::move(value); }
};

template<>
struct promise_return_base<void>
{
    std::monostate result;
    void return_void() {}
};

template<typename T>
struct Task 
{
    struct promise_type: public promise_return_base<T>
    {
        std::suspend_always initial_suspend() noexcept { return {}; }
#if COMPILER_SUPPORTS_SYMMETRIC_TRANSFER
        FinalAwaiter final_suspend() noexcept { return {_caller}; }
#else
        // Initially false. Set to true when either a continuation is registered
        // or when the coroutine has run to completion. Whichever operation
        // successfully transitions from false->true got there first.
        std::atomic<bool> m_state {false};
        FinalAwaiter final_suspend() noexcept { return {_caller, &m_state}; }
#endif
        Task get_return_object() {
            auto coro = std::coroutine_handle<promise_type>::from_promise(*this);

            // This is the only position we can get coroutine's address
            // But we still cannot get parent coroutine's address here
            // Parent coroutine's address will be updated when co_await called (via await_suspend)
            detail::CoroDebugInfo debug_info;
            get_debuginfo(&debug_info);
            detail::DebugInfoStore::store_debuginfo(coro.address(), std::move(debug_info));
            return Task(coro, _done_guard);
        }

        void unhandled_exception() noexcept {
            auto coro = std::coroutine_handle<promise_type>::from_promise(*this);
            detail::print_hardware_stack();
            detail::print_coroutine_stack(coro.address());

            std::terminate();
        }

        ~promise_type()
        {
            *_done_guard = true;
        }

        std::shared_ptr<std::atomic<bool>> _done_guard = std::make_shared<std::atomic<bool>>(false);
        std::coroutine_handle<> _caller { nullptr };
    };

    std::coroutine_handle<promise_type> _callee = nullptr;
    std::shared_ptr<std::atomic<bool>> _done_guard = nullptr;

    Task() = default;

    Task(std::coroutine_handle<promise_type> handle, std::shared_ptr<std::atomic<bool>> done_guard) : _callee(handle), _done_guard(done_guard)
    {
        debug_coro("create coro for non-void task:", _callee);
    }

    Task(const Task& other) = delete;
    Task& operator=(const Task&) = delete;

    Task(Task&& other) noexcept : _callee(other._callee), _done_guard(std::move(other._done_guard))
    { other._callee = nullptr; }

    Task& operator=(Task&& other) noexcept
    {
        if (this == &other) [[unlikely]]
        {
            return *this;
        }
        _callee = other._callee;
        _done_guard = std::move(other._done_guard);
        other._callee = nullptr;
        return *this;
    }

    // Frame is self-destroyed in FinalAwaiter::await_suspend.
    // ~Task() is intentionally a no-op to support fire-and-forget usage.
    ~Task() = default;

    void detach()
    {
        assert(_callee);
        _callee.resume();
        _callee = nullptr;
    }

    // Returns true only after the coroutine frame has been destroyed
    // (~promise_type sets the shared done_guard to true). Combined with detach(),
    // this is the way to observe completion of a fire-and-forget coroutine.
    // Note: for `co_await task` / temporaries, the Task object usually dies
    // together with the frame, so there is no window to observe it.
    bool is_finished() const
    {
        return _done_guard && _done_guard->load();
    }

    // to support co_await on Task
    auto operator co_await() const noexcept {
        assert(_callee);
        struct Awaiter {
            std::coroutine_handle<promise_type> _callee;
            Awaiter(std::coroutine_handle<promise_type> callee) : _callee(callee) {}
            bool await_ready() const noexcept { return false; }
#if COMPILER_SUPPORTS_SYMMETRIC_TRANSFER
            std::coroutine_handle<> await_suspend(std::coroutine_handle<> caller) noexcept
            {
                _callee.promise()._caller = caller;
                detail::DebugInfoStore::set_caller(_callee.address(), caller.address());
                debug_coro("suspend coro:", caller);
                return _callee;
            }
#else
            bool await_suspend(std::coroutine_handle<> caller) noexcept
            {
                _callee.promise()._caller = caller;
                detail::DebugInfoStore::set_caller(_callee.address(), caller.address());
                debug_coro("child resumed:", caller);
                _callee.resume();
                bool child_finished = _callee.promise().m_state.exchange(true, std::memory_order_acq_rel);
                if (child_finished)
                    debug_coro("child finished and skip suspend:", caller);
                else
                    debug_coro("child suspended and parent wait for child:", caller);
                return !child_finished;
            }
#endif

            T await_resume() const requires (!std::same_as<T, void>)
            {
                // awaiter inside parent's frame,
                // can safely destroy sub coroutine's frame here
                debug_coro("subcoro finished:", _callee);
                auto result = std::move(_callee.promise().result);
                debug_coro("destroy coro:", _callee);
                detail::DebugInfoStore::remove_coro(_callee.address());
                _callee.destroy();
                return static_cast<T>(std::move(result));
            }
            void await_resume() const requires std::same_as<T, void>
            {
                debug_coro("subcoro finished:", _callee);
                debug_coro("destroy coro:", _callee);
                detail::DebugInfoStore::remove_coro(_callee.address());
                _callee.destroy();
            }
        };
        return Awaiter(_callee);
    }
};

using PrepSqeClosure = std::function<void(io_uring_sqe*)>;

class Scheduler
{
public:
    ErrorCode init(size_t entries) {
        if (status != Uninitialized)
        {
            std::cerr << "Scheduler already initialized" << std::endl;
            return YYASIO_INIT_ERROR;
        }

        // These two flags are supported by kernel >= 6.0
        if (io_uring_queue_init(entries, &ring, IORING_SETUP_SINGLE_ISSUER|IORING_SETUP_DEFER_TASKRUN) < 0 &&
            io_uring_queue_init(entries, &ring, 0) < 0)
        {
            return YYASIO_INIT_ERROR;
        }

        if (!init_control_pipe())
        {
            io_uring_queue_exit(&ring);
            return YYASIO_INIT_ERROR;
        }

        // io_uring is set up SINGLE_ISSUER: only this thread may submit. The plain
        // containers below (pending_queue/inflight_map/abandoned) are not thread-safe
        // either, so this thread is also the only one allowed on the IO paths.
        // A value-initialized std::thread::id denotes no thread at all, so it doubles
        // as the "no owner recorded yet" sentinel.
        ring_owner.store(std::this_thread::get_id(), std::memory_order_release);

        status = Initialized;

        return YYASIO_OK;
    }

    bool is_accepting_io()
    {
        assert (is_on_ring_thread() && "Scheduler::is_accepting_io() must run on the init()/run() thread");
        return status == Running || status == Initialized;
    }

    int schedule_io(std::coroutine_handle<> coro, PrepSqeClosure prep_seq_fn, int* presult, std::uint64_t* index = nullptr)
    {
        assert(is_on_ring_thread() && "Scheduler::schedule() must run on the init()/run() thread");
        if (!is_accepting_io()) [[unlikely]]
        {
            std::cerr << "Scheduler not running" << std::endl;
            return -ECANCELED;
        }

        debug_coro("schedule coro:", coro);
        uint64_t cancel_index = append_pending_queue(coro, prep_seq_fn, presult);
        if (index)
            *index = cancel_index;
        return 0;
    }
    
    void schedule(std::coroutine_handle<> coro)
    {
        assert(is_on_ring_thread() && "Scheduler::schedule() must run on the init()/run() thread");
        add_coro_to_wakeup_queue(coro);
    }

    // Calling abandon means the caller does not care about the io result and will 
    // take responsibility for resuming the coroutine. Thus, the scheduler will ignore
    // cqe for this io and will NOT call resume for the coroutine which is suspended
    // by inflight io.
    // abandon must be called inside some coroutine
    // (from hardware thread which calls scheduler.run())
    // return true if the io is pending or inflight,
    // if the io has been returned by kernel, and the coroutine has been pushed to wakeup queue, return false
    // on false returned, the caller should NOT resume the coroutine anymore
    bool abandon(uint64_t index)
    {
        assert(is_on_ring_thread() && "Scheduler::abandon() must run on the init()/run() thread");
        bool io_is_pending = !pending_queue.empty() && index >= pending_queue.front().index && index <= pending_queue.back().index;
        bool io_is_inflight = inflight_map.contains(index);
        if (!io_is_pending && !io_is_inflight)
        {
            return false;
        }

        if (io_is_inflight)
        {
            // submit a pending item into pending queue, set the coro address to nullptr
            // which the scheduler will not resume anything when cqe is peeked
            auto prep_cancel_fn = [index](io_uring_sqe* sqe) -> void {
                io_uring_prep_cancel64(sqe, index, 0);
            };

            // not care about result
            append_pending_queue(nullptr, prep_cancel_fn, nullptr);
        }

        abandoned.insert(index);
        return true;
    }

    // stop can be called from external thread
    void stop()
    { 
        ::write(control_pipe[1], &kStopTicket, sizeof(kStopTicket));
    }

    void run()
    {
        // Until init() succeeded the ring is zero-initialized, so every liburing call
        // below would dereference NULL ring pages and crash. Refuse to start instead.
        if (status != Initialized)
        {
            std::cerr << "Scheduler::run() called without a successful init()\n";
            return;
        }

        assert(is_on_ring_thread() && "Scheduler::run() must be called on the init() thread (SINGLE_ISSUER)");

        status = Running;
        while (true)
        {
            if (!run_once()) [[unlikely]]
                break;
            if (status != Running && 
                pending_queue.empty() && 
                inflight_map.empty() &&
                coros_waiting_for_extern_wakeup.empty() &&
                wakeup_coros.empty()) [[unlikely]]
                break;
        }

        do_recycle();
    }


    void do_stop()
    {
        status = Stopping;
    }

    // Create the persistent worker pool used by run_in_thread. Must be called
    // on the ring thread, typically right after init() and before run().
    // Idempotent-ish: a second call is a no-op with a warning rather than a
    // silent replacement (which would leave the old pool's threads dangling
    // until the Scheduler itself dies).
    void create_thread_pool(size_t thread_cnt)
    {
        assert(is_on_ring_thread() && "Scheduler::create_thread_pool() must be called on the init()/run() thread");
        if (thread_cnt == 0)
        {
            std::cerr << "Scheduler::create_thread_pool: thread_cnt must be > 0, ignored\n";
            return;
        }
        if (_thread_pool)
        {
            std::cerr << "Scheduler::create_thread_pool: thread pool already created, ignored\n";
            return;
        }
        _thread_pool = std::make_unique<detail::ThreadPool>(thread_cnt);
    }

    bool has_thread_pool() const noexcept { return static_cast<bool>(_thread_pool); }

    // Called from ThreadAwaiter::await_suspend, i.e. on the ring thread.
    // Never blocks: pushes into the unbounded queue under a short mutex. If
    // the pool is missing (user did not call create_thread_pool) or has
    // already stopped, returns false so the caller can fall back to spawning
    // a dedicated std::thread and still deliver the ticket.
    bool submit_thread_task(std::function<void()>&& task)
    {
        assert(is_on_ring_thread() && "Scheduler::submit_thread_task() must run on the init()/run() thread");
        if (!_thread_pool)
            return false;
        return _thread_pool->submit(std::move(task));
    }

    // register a coro waiting for a external wakeup.
    // Returns YYASIO_OK on success (ticket written into *ticket), or
    // YYASIO_SCHEDULER_STOPPED if the ring is no longer accepting IO.
    // ThreadAwaiter stores the return value directly as the await_resume rc.
    ErrorCode register_coro_waiting_extern(std::coroutine_handle<> coro, std::uint64_t* ticket)
    {
        assert(is_on_ring_thread() && "Scheduler::register_coro_waiting_for_thread() must be called on the init() thread (SINGLE_ISSUER)");

        if (!is_accepting_io())
        {
            return YYASIO_SCHEDULER_STOPPED;
        }
        auto index = wakeup_tickets++;
        coros_waiting_for_extern_wakeup[index] = coro;
        *ticket = index;
        return YYASIO_OK;
    }

    // This function is called from the external worker thread
    void wakeup_coro_by_ticket(std::uint64_t ticket)
    {
        // from man 7 pipe:
        // POSIX.1 says that write(2)s of less than PIPE_BUF bytes must be atomic:
        // the output data is written to the pipe as a contiguous sequence.
        static_assert(sizeof(std::uint64_t) < PIPE_BUF);
        while (true)
        {
            ssize_t ret = ::write(control_pipe[1], &ticket, sizeof(std::uint64_t));
            
            if (ret == (ssize_t)sizeof(ticket))
                return;

            if (ret < 0 && errno == EAGAIN)
            {
                std::this_thread::sleep_for(std::chrono::microseconds(10));
                continue;
            }

            int e = errno;
            std::cerr << "notify write failed errno = " << e << "\n";
            std::terminate();
        }
    }

    void print_sched_stats()
    {
        std::cout << "Total schedule time: " << tot_sched_time << " ns\n";
        std::cout << "Total schedule count: " << tot_sched_count << "\n";
        if (tot_sched_count > 0)
            std::cout << "Average schedule time: " << tot_sched_time / tot_sched_count << " ns\n";
        std::cout << "Total submit items: " << tot_submit_items << "\n";
        std::cout << "Total submit count: " << tot_submit_count << "\n";
        if (tot_submit_count > 0)
            std::cout << "Average submit items per submit: " << tot_submit_items / tot_submit_count << "\n";
        if (tot_pending_queue_sample_count > 0)
            std::cout << "Average pending queue size: " << tot_pending_queue_size / tot_pending_queue_sample_count << "\n";
    }

private:
    void handle_cqe(io_uring_cqe* cqe)
    {
        auto inflight_idx = io_uring_cqe_get_data64(cqe);
        if (inflight_idx == kUserDataControlPipe) [[unlikely]]
        {
            bool more = cqe->flags & IORING_CQE_F_MORE;
            int cqe_res = cqe->res;
            io_uring_cqe_seen(&ring, cqe);
            on_control_pipe_received();

            // if control_pipe[1] closed unexpectedly, polling pipe[0] will get POLLHUP
            // just print message as hint
            if (cqe_res & (POLLHUP | POLLERR | POLLNVAL))
                std::cerr << "control pipe got POLLHUP/ERR, stop() may never take effect\n";

            if (!more)
            {
                control_pipe_armed = false;
                std::cerr << "control pipe terminated unexpectedly, res=" << cqe_res << std::endl;
            }
            return;
        }

        int cqe_res = cqe->res;
        io_uring_cqe_seen(&ring, cqe);
        on_inflight_io_returned(inflight_idx, cqe_res);
    }

    bool run_once()
    {
        batch_prepare_sqe();

        int submitted = submit_sqe();
        if (submitted < 0)
        {
            return false;
        }

        tot_submit_items += submitted;
        tot_submit_count += 1;

        size_t cqe_cnt = 0;
        io_uring_cqe* cqe = nullptr;
        while (io_uring_peek_cqe(&ring, &cqe) == 0)
        {
            cqe_cnt++;
            handle_cqe(cqe);
        }

        // cqe_cnt == 0 means we did nothing in the loop,
        // not adding any new items to pending queue, so
        // there is no work to do, just block on wait_cqe.
        if (cqe_cnt == 0)
        {
            int ret = io_uring_wait_cqe(&ring, &cqe);
            if (ret < 0)
            {
                std::cerr << "io_uring_wait_cqe failed:, ret = " << ret << "\n";
                std::terminate();
            }
            handle_cqe(cqe);
        }
        
        std::coroutine_handle<> wakeuped;
        while ((wakeuped = peek_coro_from_wakeup_queue()) != nullptr)
        {
            wakeuped.resume();
        }

        return true;
    }

    int submit_sqe()
    {
        int submitted = 0;
        while(true)
        {
            submitted = io_uring_submit_and_wait(&ring, 1);
            if (submitted >= 0) [[likely]]
                return submitted;
            if (submitted == -EINTR || submitted == -EAGAIN)
            {
                continue;
            }
            std::cerr << "io_uring_submit_and_wait failed:, ret = " << submitted << "\n";
            return submitted;
        }
    }

    void on_ticket_received(uint64_t ticket)
    {
        if (ticket == kStopTicket)
        {
            do_stop();
            return;
        }

        // the ticket is sent by external worker thread, and maybe untrustworthy
        // just ignore it if invalid, instead of assert it
        auto iter = coros_waiting_for_extern_wakeup.find(ticket);
        if (iter == coros_waiting_for_extern_wakeup.end())
        {
            std::cerr << "WARNING: no coro waiting for thread finish with ticket " << ticket << "\n";
            return;
        }
        auto coro = iter->second;
        coros_waiting_for_extern_wakeup.erase(iter);
        add_coro_to_wakeup_queue(coro);
    }

    void on_inflight_io_returned(uint64_t index, int res)
    {
        auto iter = inflight_map.find(index);
        if (iter == inflight_map.end()) [[unlikely]]
        {
            std::cerr << "duplicate cqe for index = " << index << "\n";
            // Duplicate CQE: the SQE already completed and the coroutine may
            // have been resumed/destroyed. Skip this CQE and continue
            // processing the remaining ones.
            return;
        }

        auto [coro_addr, res_addr] = iter->second;
        inflight_map.erase(iter);
        if (check_abandoned_and_erase(index))
        {
            // the inflight io is abandoned, scheduler need not resume it
            return;
        }

        // Empty coroutine address means this IO is emitted by
        // scheduler itself, no coroutine need to be continued
        if (!coro_addr)
        {
            return;
        }

        auto handle = std::coroutine_handle<>::from_address(reinterpret_cast<void*>(coro_addr));
        debug_coro("io returned:", handle);
        if (res_addr) [[likely]]
        {
            *res_addr = res;
        }

        add_coro_to_wakeup_queue(handle);
    }

    void batch_prepare_sqe()
    {
        tot_pending_queue_size += pending_queue.size();
        tot_pending_queue_sample_count += 1;

        if (!control_pipe_armed)
        {
            control_pipe_armed = do_prep_control_pipe_sqe();
        }

        while (!pending_queue.empty())
        {
            const auto& item = pending_queue.front();
            if (check_abandoned_and_erase(item.index))
            {
                pending_queue.pop();
                continue;
            }

            auto* sqe = io_uring_get_sqe(&ring);
            if (!sqe)
            {
                std::cerr << "WARNING: io_uring_get_sqe returned NULL! pending_queue.size="
                          << pending_queue.size()
                          << ", ring_entries=" << ring.sq.ring_entries
                          << ", khead=" << *ring.sq.khead
                          << ", ktail=" << *ring.sq.ktail << "\n";
                break;
            }

            struct timespec sched_ts {};
            clock_gettime(CLOCK_MONOTONIC, &sched_ts);
            uint64_t cost_ns = (static_cast<uint64_t>(sched_ts.tv_sec) * 1000000000ULL + sched_ts.tv_nsec) -
                               (static_cast<uint64_t>(item.enter_ts.tv_sec) * 1000000000ULL + item.enter_ts.tv_nsec);
            tot_sched_time += cost_ns;
            tot_sched_count++;

            debug_coro("prepare sqe for coro:", item.coro);
            memset(sqe, 0, sizeof(*sqe)); // ensure SQE is clean before prep
            item.prep_sqe_fn(sqe);
            inflight_map.emplace(item.index, InflightItem {
                item.coro.address(), item.res_addr
            });
            io_uring_sqe_set_data64(sqe, item.index);
            pending_queue.pop();
        }
    }

    std::uint64_t append_pending_queue(std::coroutine_handle<> coro, PrepSqeClosure prep_sqe_fn, int* res_addr)
    {
        struct timespec enter_ts {};
        clock_gettime(CLOCK_MONOTONIC, &enter_ts);
        uint64_t index = last_index++;
        pending_queue.emplace(coro, std::move(prep_sqe_fn), res_addr, enter_ts, index);
        return index;
    }

    // return true if the index is canceled
    bool check_abandoned_and_erase(uint64_t index)
    {
        auto iter = abandoned.find(index);
        bool ret = iter != abandoned.end();
        if (ret)
            abandoned.erase(iter);
        return ret;
    }

    bool is_on_ring_thread() const noexcept
    {
        auto owner = ring_owner.load(std::memory_order_acquire);
        return owner == std::thread::id {} || owner == std::this_thread::get_id();
    }

    void add_coro_to_wakeup_queue(std::coroutine_handle<> coro)
    {
        wakeup_coros.push_back(coro);
    }

    std::coroutine_handle<> peek_coro_from_wakeup_queue()
    {
        if (wakeup_coros.empty())
            return nullptr;
        auto coro = wakeup_coros.front();
        wakeup_coros.pop_front();
        return coro;
    }

    void on_control_pipe_received()
    {
        uint64_t buf[32];
        std::vector<uint64_t> ready_tickets;
        // io uring cqe for poll multishot is edge-triggered,
        // need to read all available data
        while (true)
        {
            // control_pipe is created with O_NONBLOCK, so read may return EAGAIN
            // when no data available
            ssize_t n = ::read(control_pipe[0], buf, sizeof(buf));
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            {
                break;
            }
            if (n < 0)
            {
                int e = errno;
                std::cerr << "WARNING: read from control_pipe failed: " << strerror(e) << "\n";
                // some coroutine may forever block waiting for the pipe, terminate is better
                std::terminate();
            }
            if (n == 0)
                break;
            assert (n % (ssize_t)sizeof(uint64_t) == 0);
            for (ssize_t i = 0; i < n / (ssize_t)sizeof(uint64_t); i++)
                ready_tickets.push_back(buf[i]);
        }
        for (auto ticket : ready_tickets)
        {
            on_ticket_received(ticket);
        }
    }

    bool do_prep_control_pipe_sqe()
    {
        auto* sqe = io_uring_get_sqe(&ring);
        if (!sqe)
        {
            return false;
        }
        memset(sqe, 0, sizeof(*sqe));
        io_uring_sqe_set_data64(sqe, kUserDataControlPipe);
        io_uring_prep_poll_multishot(sqe, control_pipe[0], POLLIN);
        return true;
    }

    bool init_control_pipe()
    {        
        if (pipe2(control_pipe, O_CLOEXEC | O_NONBLOCK) < 0)
        {
            return false;
        }

        control_pipe_armed = do_prep_control_pipe_sqe();
        if (!control_pipe_armed)
        {
            ::close(control_pipe[0]);
            ::close(control_pipe[1]);
            return false;
        }

        return true;
    }

    // recycle all resouces
    void do_recycle()
    {
        assert (is_on_ring_thread() && "Scheduler::do_recycle() must run on the init()/run() thread");
        
        std::coroutine_handle<> coro;
        while ((coro = peek_coro_from_wakeup_queue()) != nullptr)
            coro.resume();

        // run() only drops here when coros_waiting_for_extern_wakeup is empty,
        // which implies every pool task has already finished _func() and
        // written its ticket. stop() has nothing left to drain; it just wakes
        // the idle workers and joins them. Do it while control_pipe is still
        // open in case the last ticket write is still settling.
        if (_thread_pool)
        {
            _thread_pool->stop();
            _thread_pool.reset();
        }

        io_uring_queue_exit(&ring);
        close(control_pipe[0]);
        close(control_pipe[1]);
        control_pipe[0] = -1;
        control_pipe[1] = -1;
        status = Uninitialized;
    }

    io_uring ring {};
    struct PendingItem {
        std::coroutine_handle<> coro;
        PrepSqeClosure prep_sqe_fn;
        int* res_addr;
        struct timespec enter_ts;
        uint64_t index;
    };

    std::queue<PendingItem> pending_queue;
    uint64_t last_index = 0;
    std::set<uint64_t> abandoned;

    struct InflightItem
    {
        void* coro_address;
        int* result_addr;
    };
    std::unordered_map<uint64_t, InflightItem> inflight_map; // io_idx -> <coro addr, result addr>

    // The control pipe is used to communicate between in-band coroutines
    // and out-of-band workers.
    // In-band coroutines: coroutines spawned by the scheduler and run in
    // single-thread mode.
    // Out-of-band(OOB) workers: they run in thread different from the
    // in-band thread. They can not visit/control the scheduler directly
    // and need to communicate with the scheduler through the control pipe.
    // By sending a uint64 byte to control_pipe[1], an OOB worker can notify
    // the scheduler to resume some coroutine or perform some specific actions.
    int control_pipe[2] {-1, -1};
    bool control_pipe_armed = false;

    std::deque<std::coroutine_handle<>> wakeup_coros;

    // Any in-band coroutine can register itself to wait for external signals.
    // After calling register_coro_waiting_extern, the caller will get a ticket
    // of type uint64, which can be handled to an external thread. If the extern
    // thread need to wakeup the coro, it only need to write this ticket to 
    // control_pipe[1], and the scheduler will resume the coro.
    // The scheduler is NOT responsible for passing return values. Values may be
    // passed by shared objects.
    std::unordered_map<uint64_t, std::coroutine_handle<>> coros_waiting_for_extern_wakeup;
    uint64_t wakeup_tickets = 0;
    
    // special ticket for control purpose
    static constexpr uint64_t kStopTicket = std::numeric_limits<uint64_t>::max() - 1;

    static constexpr __kernel_timespec kIdleTs {0, 1000000};
    // Some magic user data values to distinguish cqe for different purposes
    // They must be large enough to avoid conflict with other user trigger operations,
    // which carries user data values counted from 0
    static constexpr uint64_t kUserDataControlPipe = std::numeric_limits<uint64_t>::max() - 1;

    enum {
        Uninitialized,
        Initialized,
        Running,
        Stopping,
        Stopped
    } status = Uninitialized;

    // Thread that owns the ring, recorded by init(); value-initialized means "nobody yet".
    std::atomic<std::thread::id> ring_owner {};

    // Optional persistent worker pool for run_in_thread. nullptr means
    // run_in_thread falls back to spawning a dedicated std::thread per call.
    std::unique_ptr<detail::ThreadPool> _thread_pool;

    uint64_t tot_sched_time = 0;
    uint64_t tot_sched_count = 0;
    uint64_t tot_submit_items = 0;
    uint64_t tot_submit_count = 0;
    uint64_t tot_pending_queue_size = 0;
    uint64_t tot_pending_queue_sample_count = 0;
};

struct Mutex
{
    struct Awaiter
    {
        Awaiter(Mutex* mtx): _mtx(mtx) {}
        // Fast path: grab the lock here and now, co_await returns without suspending.
        // Otherwise leave _locked == true and fall through to await_suspend.
        bool await_ready() noexcept {
            if (!_mtx->_locked)
            {
                _mtx->_locked = true;
                return true;
            }
            return false;
        }
        bool await_suspend(std::coroutine_handle<> handle) noexcept {
            _mtx->_waiters.push(handle);
            return true;
        }
        void await_resume() const noexcept { }
        Mutex* _mtx;
    };

    struct LockGuard
    {
        LockGuard(Mutex& mtx): _mtx(mtx) {}
        LockGuard(const LockGuard&) = delete;
        LockGuard& operator=(const LockGuard&) = delete;
        LockGuard(LockGuard&&) = delete;
        LockGuard& operator=(LockGuard&&) = delete;
        ~LockGuard() { _mtx.unlock(); }
    private:
        Mutex& _mtx;
    };

    struct AwaiterWithGuard
    {
        AwaiterWithGuard(Mutex* mtx): _mtx(mtx) {}
        bool await_ready() noexcept
        {
            if (!_mtx->_locked)
            {
                _mtx->_locked = true;
                return true;
            }
            return false;
        }
        bool await_suspend(std::coroutine_handle<> handle) noexcept {
            _mtx->_waiters.push(handle);
            return true;
        }
        LockGuard await_resume() const noexcept
        {
            return {*_mtx};
        }
        Mutex* _mtx;
    };

    explicit Mutex(Scheduler* scheduler)
        : _scheduler(scheduler) {}

    Mutex(const Mutex& other) = delete;
    Mutex& operator=(const Mutex&) = delete;
    Mutex(Mutex&& other) = delete;
    Mutex& operator=(Mutex&& other) = delete;

    AwaiterWithGuard lock_guard() { return AwaiterWithGuard(this); }
    Awaiter lock() { return Awaiter(this); }

    // CONTRACT: like Event::set(), unlock() only enqueues the next waiter and returns;
    // that coroutine takes ownership on the scheduler's loop thread later, not on this
    // stack. Call it on the thread that runs the scheduler.
    void unlock()
    {
        if (_waiters.empty())
        {
            _locked = false;
            return;
        }
        // Keep _locked == true: ownership is transferred to the woken waiter,
        // its await_resume() completes without touching the flag.
        auto next = _waiters.front();
        _waiters.pop();
        _scheduler->schedule(next);
    }

    bool try_lock() noexcept
    {
        if (_locked)
        {
            return false;
        }
        _locked = true;
        return true;
    }

    // Number of coroutines currently suspended in lock()
    size_t waiter_count() const { return _waiters.size(); }

private:
    bool _locked = false;
    Scheduler* _scheduler = nullptr;
    std::queue<std::coroutine_handle<>> _waiters;
};

// One coroutine can co_await on this Event
// and another coroutine can set it to wakeup the first coroutine
template <typename T>
class Event
{
public:
    struct Awaiter
    {
        Awaiter(Event* event): _event(event) {}
        // Always suspend: a pending value is handed over through Scheduler::schedule()
        // in await_suspend, so every wait takes the same queue-based path and the
        // waiter is never resumed on the setter's stack.
        // NOTE: await_ready() has no implicit default for a custom awaiter, so this
        // cannot be dropped -- it must return false explicitly.
        bool await_ready() const noexcept { return false; }
        bool await_suspend(std::coroutine_handle<> handle) noexcept {
            assert (!_event->_coro);
            if (_event->_pending)
            {
                _event->_scheduler->schedule(handle);
                _event->_pending = false;
            }
            else
            {
                _event->_coro = handle;
            }
            return true;
        }
        T await_resume() const
        {
            return std::move(_event->_value);
        }
        Event* _event;
    };

    // CAUTION: only allow one coroutine waiting on this event
    Awaiter wait() { return Awaiter(this); }

    // CAUTION: if set() is called multiple times before the coroutine is resumed,
    // the last value will be returned and previous set values will be discarded.
    // CONTRACT: set() only hands the waiter to the scheduler's wakeup queue. The
    // coroutine is resumed by Scheduler::run_once() after the current batch of CQEs has
    // been handled, so set() returns before the waiter runs: nothing the waiter updates
    // is observable when set() comes back. It must be called on the thread that runs the
    // scheduler -- the queue is a plain container with no lock, and a loop blocked in
    // submit_and_wait() would never wake up for it. Resuming on the loop thread instead
    // of on the caller's stack is what keeps the waiter's Scheduler::schedule()/
    // abandon() calls (ring affinity) and every non-thread-safe object it touches on
    // the right thread.
    void set(T value)
    {
        _value = std::move(value);
        if (_coro)
        {
            _scheduler->schedule(_coro);
            _coro = nullptr;
            _pending = false;
        }
        else
        {
            _pending = true;
        }
    }

    explicit Event(Scheduler* scheduler): _scheduler(scheduler) {}
    Event(const Event& other) = delete;
    Event& operator=(const Event&) = delete;
    Event(Event&& other) = delete;
    Event& operator=(Event&& other) = delete;
private:
    Scheduler* _scheduler = nullptr;
    std::coroutine_handle<> _coro {};
    T _value {};
    bool _pending = false;
};

// CAUTION: Users of TimeoutEvent should check the result
// of wait_until: int ret = co_await event.wait_until(...)
// Returning any negative value means the scheduler is not
// working properly, the co_await is resumed immediately,
// The TimeoutEvent has not got a set() or a timeout signal
// before coroutine continues.
class TimeoutEvent
{
public:
    struct Awaiter
    {
        Awaiter(Scheduler* scheduler, struct __kernel_timespec* time_spec, TimeoutEvent* event):
            _scheduler(scheduler), _time_spec(time_spec), _event(event) {}

        bool await_ready() const noexcept {
            // Always suspend: a pending set() is handed over through Scheduler::schedule()
            // in await_suspend, so every wait takes the same queue-based path and the
            // waiter is never resumed on the setter's stack.
            return false;
        }

        bool await_suspend(std::coroutine_handle<> coro) noexcept {
            assert (!_event->_coro);
            if (_event->_pending)
            {
                _scheduler->schedule(coro);
                _event->_pending = false;
            }
            else
            {
                _event->_coro = coro;
                PrepSqeClosure prepare_sqe_cb = [ts = _time_spec](io_uring_sqe* sqe) -> void {
                    io_uring_prep_timeout(sqe, ts, 0, 0);
                };
                assert (_event->_cancel_index == std::numeric_limits<uint64_t>::max());
                int ret = _scheduler->schedule_io(coro, prepare_sqe_cb, nullptr, &_event->_cancel_index);
                if (ret < 0)
                {
                    _result = ret;
                    _event->_coro = nullptr;
                    return false;
                }
            }
            return true;
        }

        int await_resume() const
        {
            _event->_cancel_index = std::numeric_limits<uint64_t>::max();
            _event->_coro = nullptr;
            return _result;
        }

        Scheduler* _scheduler;
        struct __kernel_timespec* _time_spec;
        TimeoutEvent* _event;
        int _result = 0;
    };

public:
    explicit TimeoutEvent(Scheduler* scheduler): _scheduler(scheduler) {}
    TimeoutEvent(const TimeoutEvent& other) = delete;
    TimeoutEvent& operator=(const TimeoutEvent&) = delete;
    TimeoutEvent(TimeoutEvent&& other) = delete;
    TimeoutEvent& operator=(TimeoutEvent&& other) = delete;

    template<typename Rep, typename Period>
    Awaiter wait_until(std::chrono::duration<Rep, Period> duration) {
        auto secs = std::chrono::duration_cast<std::chrono::seconds>(duration);
        auto nsecs = std::chrono::duration_cast<std::chrono::nanoseconds>(duration - secs);
        _timespec.tv_sec = secs.count();
        _timespec.tv_nsec = nsecs.count();
        return {_scheduler, &_timespec, this};
    }

    // CONTRACT: like Event::set(), set() only enqueues the waiter, which is resumed by
    // the scheduler's loop thread afterwards. It must come from the thread running the
    // scheduler -- abandon() below asserts it, and the timeout SQE it cancels belongs to
    // the SINGLE_ISSUER ring.
    void set()
    {
        std::coroutine_handle<> coro = nullptr;
        std::swap(_coro, coro);
        if (coro)
        {
            if (_scheduler->abandon(_cancel_index))
            {
                // if abandon fails, the coroutine is wakedup by kernel timeout
                // and scheduled to wakeup queue, need not schedule it anymore
                _scheduler->schedule(coro);
            }
        }
        else
        {
            _pending = true;
        }
    }

private:
    std::coroutine_handle<> _coro;
    bool _pending = false;
    uint64_t _cancel_index = std::numeric_limits<uint64_t>::max();
    Scheduler* _scheduler;
    struct __kernel_timespec _timespec {};
};

struct UringAwaiter
{
public:
    explicit UringAwaiter(Scheduler* scheduler, PrepSqeClosure prepare_sqe_fn)
        : scheduler(scheduler), _prepare_sqe_fn(prepare_sqe_fn) {}
    
    UringAwaiter(const UringAwaiter&) = delete;
    UringAwaiter& operator=(const UringAwaiter&) = delete;
    UringAwaiter(UringAwaiter&&) = delete;
    UringAwaiter& operator=(UringAwaiter&&) = delete;

    // Non-virtual on purpose: an awaiter is only ever built as the co_await temporary
    // inside the awaiting coroutine's own scope and destroyed there after await_resume(),
    // so nothing deletes it through a UringAwaiter*. (Making this protected/private is not
    // an option either -- it would break every free function that returns an awaiter by
    // value, since the caller has to destroy the temporary it materializes.)
    ~UringAwaiter()
    {
        debug_coro("awaiter destroyed by coro:", _coro);
    }

    bool await_ready() const noexcept
    {
        return false;
    }

    bool await_suspend(std::coroutine_handle<> coro) noexcept
    {
        _coro = coro;
        int ret = scheduler->schedule_io(coro, _prepare_sqe_fn, &result);
        if (ret < 0)
        {
            result = ret;
            return false;
        }
        return true;
    }

    int await_resume() const noexcept
    {
        debug_coro("await_resume for coro:", _coro);
        return result;
    }

private:
    Scheduler* scheduler = nullptr;
    PrepSqeClosure _prepare_sqe_fn;
    std::coroutine_handle<> _coro{};
    int result = 0;
};

inline UringAwaiter accept(Scheduler* scheduler, int listen_fd, struct sockaddr* paddr, socklen_t* plen, int flags = SOCK_CLOEXEC | SOCK_NONBLOCK)
{
    PrepSqeClosure prepare_sqe_cb = [listen_fd, paddr, plen, flags](io_uring_sqe* sqe) -> void {
        io_uring_prep_accept(sqe, listen_fd, paddr, plen, flags);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

inline UringAwaiter read(Scheduler* scheduler, int fd, void* buffer, size_t buffer_size, size_t offset = 0)
{
    PrepSqeClosure prepare_sqe_cb = [fd, buffer, buffer_size, offset](io_uring_sqe* sqe) -> void {
        io_uring_prep_read(sqe, fd, buffer, buffer_size, offset);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

inline UringAwaiter write(Scheduler* scheduler, int fd, const void* buffer, size_t buffer_size, size_t offset = 0)
{
    PrepSqeClosure prepare_sqe_cb = [fd, buffer, buffer_size, offset](io_uring_sqe* sqe) -> void {
        io_uring_prep_write(sqe, fd, buffer, buffer_size, offset);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

// send(2) with its flags: the socket counterpart of write above. The flags are the point of it --
// a write to a peer that has already gone away fails with EPIPE *and* raises SIGPIPE, whose default
// action terminates the process. MSG_NOSIGNAL turns that into a negative result the caller handles
// like any other broken connection (verified on this kernel: io_uring prep_write dies on EPIPE,
// prep_send with MSG_NOSIGNAL returns -EPIPE). Only valid on socket descriptors.
inline UringAwaiter send(
    Scheduler* scheduler, int fd, const void* buffer, size_t buffer_size, int flags)
{
    PrepSqeClosure prepare_sqe_cb = [fd, buffer, buffer_size, flags](io_uring_sqe* sqe) -> void {
        io_uring_prep_send(sqe, fd, buffer, buffer_size, flags);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

inline UringAwaiter sync_file_range(Scheduler* scheduler, int fd, uint64_t offset, unsigned len, int flags)
{
    PrepSqeClosure prepare_sqe_cb = [fd, offset, len, flags](io_uring_sqe* sqe) -> void {
        io_uring_prep_sync_file_range(sqe, fd, len, offset, flags);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

// Requires: kernel >= 5.4 (IORING_OP_FSYNC). Flushes the file referred to by fd,
// mirroring fsync(2). Pass IORING_FSYNC_DATASYNC as `flags` for an fdatasync()-like
// flush that skips metadata not needed to access the data (e.g. mtime).
inline UringAwaiter fsync(Scheduler* scheduler, int fd, unsigned flags = 0)
{
    PrepSqeClosure prepare_sqe_cb = [fd, flags](io_uring_sqe* sqe) -> void {
        io_uring_prep_fsync(sqe, fd, flags);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

// Requires: kernel >= 6.11 (IORING_OP_FTRUNCATE); older kernels reject the opcode with
// -EOPNOTSUPP. Truncates (or extends) the file referred to by fd to exactly `len` bytes.
inline UringAwaiter ftruncate(Scheduler* scheduler, int fd, off_t len)
{
    PrepSqeClosure prepare_sqe_cb = [fd, len](io_uring_sqe* sqe) -> void {
#if YYASIO_LIBURING_AT_LEAST(2, 4)
        io_uring_prep_ftruncate(sqe, fd, len);
#else
        io_uring_prep_rw(IORING_OP_FTRUNCATE, sqe, fd, nullptr, 0, len);
#endif
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

// for kernel <= 5.9, time_spec should be valid until the operation completes
inline UringAwaiter timeout(Scheduler* scheduler, struct __kernel_timespec* time_spec, unsigned int count = 0, unsigned int flags = 0)
{
    PrepSqeClosure prepare_sqe_cb = [time_spec, count, flags](io_uring_sqe* sqe) -> void {
        io_uring_prep_timeout(sqe, time_spec, count, flags);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

inline UringAwaiter openat(Scheduler* scheduler, int dirfd, const char* pathname, int flags, mode_t mode = 0)
{
    PrepSqeClosure prepare_sqe_cb = [dirfd, pathname, flags, mode](io_uring_sqe* sqe) -> void {
        io_uring_prep_openat(sqe, dirfd, pathname, flags, mode);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

inline UringAwaiter cancel_fd(Scheduler* scheduler, int fd, unsigned flags = 0)
{
    PrepSqeClosure prepare_sqe_cb = [fd, flags](io_uring_sqe* sqe) -> void {
#if YYASIO_LIBURING_AT_LEAST(2, 3)
        io_uring_prep_cancel_fd(sqe, fd, flags);
#else
        // Requires: kernel >= 5.19
        io_uring_prep_cancel(sqe, nullptr, static_cast<int>(flags | IORING_ASYNC_CANCEL_FD));
        sqe->fd = fd;
#endif
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

inline UringAwaiter close(Scheduler* scheduler, int fd)
{
    PrepSqeClosure prepare_sqe_cb = [fd](io_uring_sqe* sqe) -> void {
        io_uring_prep_close(sqe, fd);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

inline UringAwaiter connect(Scheduler* scheduler, int fd, const struct sockaddr *addr, socklen_t len)
{
    PrepSqeClosure prepare_sqe_cb = [fd, addr, len](io_uring_sqe* sqe) -> void {
        io_uring_prep_connect(sqe, fd, addr, len);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

inline UringAwaiter listen(Scheduler* scheduler, int fd, int backlog = SOMAXCONN)
{
    PrepSqeClosure prepare_sqe_cb = [fd, backlog](io_uring_sqe* sqe) -> void {
        io_uring_prep_listen(sqe, fd, backlog);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

inline UringAwaiter renameat(Scheduler* scheduler, int olddirfd, const char* oldpath, int newdirfd, const char* newpath, unsigned int flags = 0)
{
    PrepSqeClosure prepare_sqe_cb = [olddirfd, oldpath, newdirfd, newpath, flags](io_uring_sqe* sqe) -> void {
        io_uring_prep_renameat(sqe, olddirfd, oldpath, newdirfd, newpath, flags);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

inline UringAwaiter unlinkat(Scheduler* scheduler, int dirfd, const char* pathname, int flags = 0)
{
    PrepSqeClosure prepare_sqe_cb = [dirfd, pathname, flags](io_uring_sqe* sqe) -> void {
        io_uring_prep_unlinkat(sqe, dirfd, pathname, flags);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

// Requires: kernel >= 5.15 (IORING_OP_MKDIRAT)
inline UringAwaiter mkdirat(Scheduler* scheduler, int dirfd, const char* pathname, mode_t mode = 0755)
{
    PrepSqeClosure prepare_sqe_cb = [dirfd, pathname, mode](io_uring_sqe* sqe) -> void {
        io_uring_prep_mkdirat(sqe, dirfd, pathname, mode);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

// Requires: kernel >= 5.6 (IORING_OP_STATX).
// Both path and statxbuf are captured by pointer, not copied, so -- like the path
// handed to openat/unlinkat -- they must stay alive until the completion arrives:
// keep them in the awaiting coroutine's own frame, not in a temporary std::string.
inline UringAwaiter statx(Scheduler* scheduler, int dfd, const char* path, struct statx* statxbuf,
                          int flags = 0, unsigned mask = 0x7ff /* STATX_BASIC_STATS */)
{
    PrepSqeClosure prepare_sqe_cb = [dfd, path, flags, mask, statxbuf](io_uring_sqe* sqe) -> void {
        io_uring_prep_statx(sqe, dfd, path, flags, mask, statxbuf);
    };
    return UringAwaiter{ scheduler, prepare_sqe_cb };
}

template <typename Rep, typename Period>
class SleepAwaiter : public UringAwaiter
{
    // The prepare-SQE closure below captures `this`, and the SQE carries &_timespec, so this
    // awaiter must stay exactly where the co_await expression built it (in the coroutine
    // frame) until the operation completes. UringAwaiter's deleted copy/move ctors are what
    // guarantees that; if they ever get relaxed, the kernel would read the timespec out of a
    // stale object, so make that a compile error instead of silent UB.
    static_assert(!std::is_copy_constructible_v<UringAwaiter> && !std::is_move_constructible_v<UringAwaiter>,
                  "UringAwaiter must stay non-copyable and non-movable: SleepAwaiter hands the kernel a pointer into itself");

public:
    SleepAwaiter(Scheduler* scheduler, std::chrono::duration<Rep, Period> duration, unsigned int count, unsigned int flags)
    : UringAwaiter(scheduler, [this](io_uring_sqe* sqe) { prepare_sqe(sqe);})
    , _count(count), _flags(flags)
    {
        // A negative duration would yield a timespec the kernel rejects with -EINVAL.
        // So "sleeping into the past" just expires immediately.
        if (duration < std::chrono::duration<Rep, Period>::zero())
            duration = std::chrono::duration<Rep, Period>::zero();
        auto secs = std::chrono::duration_cast<std::chrono::seconds>(duration);
        auto nsecs = std::chrono::duration_cast<std::chrono::nanoseconds>(duration - secs);
        _timespec.tv_sec = secs.count();
        _timespec.tv_nsec = nsecs.count();
    }

private:
    void prepare_sqe(io_uring_sqe* sqe)
    {
        io_uring_prep_timeout(sqe, &_timespec, _count, _flags);
    }
    unsigned int _count = 0;
    unsigned int _flags = 0;
    // preserve timespec data in awaiter's lifecycle, to fulfill old kernel's requirement
    struct __kernel_timespec _timespec {};
};

template <typename Rep, typename Period>
inline SleepAwaiter<Rep, Period> sleep(Scheduler* scheduler, std::chrono::duration<Rep, Period> duration)
{
    return SleepAwaiter<Rep, Period>(scheduler, duration, 0, 0);
}

template <typename T>
class ThreadAwaiter
{
    static_assert(
        std::is_void_v<T> || 
            (std::is_default_constructible_v<T> &&
            std::is_move_constructible_v<T> &&
            std::is_move_assignable_v<T>),
        "T must be void, or default constructible + move constructible + move assignable");

    using result_type = std::conditional_t<std::is_void_v<T>, std::monostate, T>;
    // await_resume() contract:
    //   T=void   -> ErrorCode (YYASIO_OK / YYASIO_SCHEDULER_STOPPED / YYASIO_CHILD_EXCEPT)
    //   T!=void  -> std::tuple<ErrorCode, T>; when rc != YYASIO_OK the T slot is
    //               default-constructed, so callers must check rc before touching it.
    using ret_type = std::conditional_t<std::is_void_v<T>,
                                        ErrorCode,
                                        std::tuple<ErrorCode, T>>;

public:
    explicit ThreadAwaiter(Scheduler* scheduler, std::function<T()>&& func)
    : _scheduler(scheduler), _func(std::move(func)) {}

    bool await_ready() const noexcept { return false; }
    bool await_suspend(std::coroutine_handle<> coro) noexcept
    {
        std::uint64_t ticket = 0;
        ret = _scheduler->register_coro_waiting_extern(coro, &ticket);
        if (ret != YYASIO_OK)
        {
            return false;
        }

        // Build two independent task closures rather than moving one into
        // submit_thread_task and reusing it in the fallback branch: the
        // temporary std::function passed by rvalue-ref may or may not have
        // been consumed by submit (it isn't when the pool is absent), which
        // would leave the local lambda in a moved-from state.
        if (_scheduler->submit_thread_task(std::function<void()>(
                [this, ticket] { run_and_notify(ticket); })))
        {
            // Pool owns execution; await_resume() must NOT join a thread we
            // never created.
            _used_pool = true;
        }
        else
        {
            // Fallback: pool absent or stopping. Dedicated std::thread,
            // joined in await_resume. Same run_and_notify body, so both
            // paths surface exceptions identically (as YYASIO_CHILD_EXCEPT).
            _thread = std::thread([this, ticket] { run_and_notify(ticket); });
        }
        return true;
    }

    ret_type await_resume() noexcept
    {
        // Only the fallback path spawns a per-call thread; pool tasks are
        // synchronized by the pipe write already consumed to resume us.
        // Skip join when _used_pool is set (nothing to join) and when
        // register_coro_waiting_extern rejected us (thread never started --
        // joinable() is false, but the guard is kept explicit).
        if (!_used_pool && _thread.joinable())
            _thread.join();
        if constexpr (std::is_void_v<T>)
            return ret;
        else
            return {ret, std::move(result)};
    }

private:
    // Shared body for pool + std::thread paths. Catches every throw so the
    // ticket write is unconditional -- a lost ticket would strand the coro
    // in coros_waiting_for_extern_wakeup and hang run(). On throw, ret is
    // overwritten with YYASIO_CHILD_EXCEPT; result stays default-constructed.
    void run_and_notify(std::uint64_t ticket)
    {
        try {
            if constexpr (std::is_void_v<T>)
                _func();
            else
                result = _func();
        } catch (const std::exception& e) {
            std::cerr << "yyasio run_in_thread worker threw std::exception: "
                      << e.what() << "\n";
            ret = YYASIO_CHILD_EXCEPT;
        } catch (...) {
            std::cerr << "yyasio run_in_thread worker threw unknown exception\n";
            ret = YYASIO_CHILD_EXCEPT;
        }
        // Last access to `this`/members. After this write returns the worker
        // forgets the awaiter entirely, so the coroutine frame can be safely
        // torn down once the ring thread resumes us.
        _scheduler->wakeup_coro_by_ticket(ticket);
    }

    Scheduler* _scheduler;
    result_type result {};
    ErrorCode ret = YYASIO_OK;
    std::thread _thread {};
    std::function<T()> _func;
    bool _used_pool = false;
};

template <typename T>
inline ThreadAwaiter<T> run_in_thread(Scheduler* s, std::function<T()>&& f)
{
    return ThreadAwaiter<T>(s, std::move(f));
}


} // namespace yyasio
