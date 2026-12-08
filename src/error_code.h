#pragma once

#include <cassert>
#include <cstdint>
#include <optional>
#include <utility>

namespace yyraft
{

/// \brief what a storage call refuses, shared by every module built on these files
/// One enum for the whole tree rather than one per module: the layers answer for each other -- a
/// segment load reports what the journal directory said -- and a caller should not have to translate
/// between two vocabularies. The values are deliberately few: a caller can act on "already there",
/// "not there", "the data is not what was written" and "the IO failed"; the rest is a bug in the call
enum class ErrCode : std::uint8_t
{
    /// the call did what it says
    Success = 0,
    /// the name is taken: something is already at the place this call would have created
    AlreadyExist,
    /// a read, write, sync or rename failed; nothing about what was there can be concluded
    IOError,
    /// there is nothing under the name that was asked for
    NotFound,
    /// the bytes are there but do not hold together: whatever is on disk is not what was written
    DataCorrupt,
    /// the request contradicts the state of the object, so no IO was attempted
    Invalid,
    /// submit request to non-leader node
    NotLeader,
    /// error when calling user code
    UserError,
    /// error when system busy
    Busy,
    /// error when not running
    NotRunning,
    /// apply transaction timeout
    Timeout,
    /// the transaction not applied as expected
    NotApplied,
    /// process transaction failed to apply
    Failed
};

/// \brief either the value a call produced, or the reason it produced none
/// The pair is deliberate: ErrCode says what a caller can act on, while the errno beside it says what
/// the kernel said, and neither is folded into the other. A failure that never reached a syscall keeps
/// 0 there, so "the disk answered EIO" stays distinguishable from "the caller asked for something
/// impossible" -- which is what a retry policy has to tell apart.
template <typename T>
class Result
{
public:
    /// \brief an Invalid refusal rather than a value
    /// Only the promise behind a Task builds one of these, before the coroutine has handed its value
    /// over, so an unfinished Task can never be read as a successful call.
    Result()
        : _code(ErrCode::Invalid) {}

    Result(T value)
        : _code(ErrCode::Success)
        , _value(std::move(value)) {}

    /// \brief refuse with <code>; <err> is the negative errno a syscall reported and only means
    ///        something for ErrCode::IOError
    Result(ErrCode code, int err = 0)
        : _code(code)
        , _err(err)
    {
        assert (code != ErrCode::Success);
    }

    bool ok() const { return _code == ErrCode::Success; }

    explicit operator bool() const { return ok(); }

    ErrCode code() const { return _code; }

    int err() const { return _err; }

    T& operator*()
    {
        assert (ok());
        return *_value;
    }

    const T& operator*() const
    {
        assert (ok());
        return *_value;
    }

    T* operator->() { return &**this; }

    const T* operator->() const { return &**this; }

private:
    // deliberately not const: a Task<Result<T>> moves its result out of the promise's frame and
    // assigns it there, so const members would delete both operations -- and for a move-only T
    // (unique_ptr) they would delete the move constructor too, leaving a result that can never
    // leave the coroutine. The value is still read-only through the interface above.
    ErrCode _code;
    int _err = 0;
    std::optional<T> _value;
};

/// \brief the same pair for a call that has nothing to return but whether it did its job
/// Success is the default here on purpose: a void call that returns without a refusal is one that did
/// what it says, and `co_return {}` is the ordinary way to say so.
template <>
class Result<void>
{
public:
    Result() = default;

    Result(ErrCode code, int err = 0)
        : _code(code)
        , _err(err)
    {
        assert (code != ErrCode::Success);
    }

    bool ok() const { return _code == ErrCode::Success; }

    explicit operator bool() const { return ok(); }

    ErrCode code() const { return _code; }

    int err() const { return _err; }

private:
    ErrCode _code = ErrCode::Success;
    int _err = 0;
};

} // namespace yyraft
