#include <algorithm>
#include <chrono>
#include <cerrno>
#include <cmath>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <arpa/inet.h>
#include "peer_db.h"

#include "nlohmann/json.hpp"
#include "io.h"
#include "log.h"

static auto sLogger = yyraft::log::get_logger("peer_db");

namespace yyraft
{

namespace p2p
{

namespace
{

// weights of the score components, see PeerDB::score_peer
constexpr double kScoreSuccessRate = 2.0;
constexpr double kScoreRecency = 1.5;
constexpr double kScoreActivity = 0.5;
constexpr double kScoreSource = 1.0;
constexpr double kScoreLastTry = 0.5;
constexpr double kScoreChurn = 1.0;
constexpr double kScoreExploration = 2.0;

// the last point in time at which this peer showed any sign of life
uint64_t last_alive_time_in_ms(const PeerRecord& record)
{
    return std::max({record.first_seen_time_in_ms,
                     record.last_recv_time_in_ms,
                     record.last_send_time_in_ms,
                     record.last_handshake_ok_time_in_ms,
                     record.last_connect_success_time_in_ms});
}

} // anonymous namespace

namespace detail
{

std::string peer_record_to_json(const PeerRecord& record)
{
    nlohmann::json res;
    res["node_id"] = record.node_id;
    res["ip"] = record.ip;
    res["port"] = record.port;
    nlohmann::json adv_arr = nlohmann::json::array();
    for (const auto& adv : record.advertisers)
    {
        nlohmann::json item;
        item["node_id"] = adv.node_id;
        item["advertise_time_in_ms"] = adv.advertise_time_in_ms;
        adv_arr.push_back(item);
    }
    res["advertisers"] = adv_arr;

    res["first_seen_time_in_ms"] = record.first_seen_time_in_ms;
    res["last_recv_time_in_ms"] = record.last_recv_time_in_ms;
    res["last_send_time_in_ms"] = record.last_send_time_in_ms;

    res["tot_message_send"] = record.tot_message_send;
    res["tot_message_recv"] = record.tot_message_recv;

    res["connect_success_count"] = record.connect_success_count;
    res["last_connect_success_time_in_ms"] = record.last_connect_success_time_in_ms;
    res["connect_fail_count"] = record.connect_fail_count;
    res["last_connect_fail_time_in_ms"] = record.last_connect_fail_time_in_ms;
    res["disconnect_count"] = record.disconnect_count;
    res["last_disconnect_time_in_ms"] = record.last_disconnect_time_in_ms;

    res["last_attempt_time_in_ms"] = record.last_attempt_time_in_ms;
    res["attempt_count"] = record.attempt_count;
    res["consecutive_connect_fail"] = record.consecutive_connect_fail;
    res["last_handshake_ok_time_in_ms"] = record.last_handshake_ok_time_in_ms;

    return res.dump();
}

}

uint64_t PeerDB::now_in_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

uint64_t PeerDB::elapsed_ms(uint64_t from, uint64_t now)
{
    return now > from ? now - from : 0;
}

void PeerDB::on_peer_handshaked(const PeerKey& key)
{
    PeerRecord* slot = search_or_insert_peer(key);
    if (slot == nullptr)
        return;
    slot->last_handshake_ok_time_in_ms = now_in_ms();
    _dirty = true;
}

void PeerDB::on_peer_advertised(const PeerKey& key, const std::string& advertiser)
{
    PeerRecord* slot = search_or_insert_peer(key);
    if (slot == nullptr)
        return;
    auto& record = *slot;
    uint64_t now = now_in_ms();

    if (!advertiser.empty())
    {
        // update advertise_time on multiple advertisements from the same advertiser
        auto it = std::find_if(record.advertisers.begin(), record.advertisers.end(),
            [&advertiser](const AdvertiserRecord& a) { return a.node_id == advertiser; });
        if (it != record.advertisers.end())
        {
            it->advertise_time_in_ms = now;
        }
        else
        {
            // replace the oldest advertiser if we have reached the max limit
            if (record.advertisers.size() >= _policy.max_advertisers_per_peer)
            {
                auto oldest = std::min_element(record.advertisers.begin(), record.advertisers.end(),
                    [](const AdvertiserRecord& a, const AdvertiserRecord& b) {
                        return a.advertise_time_in_ms < b.advertise_time_in_ms;
                    });
                *oldest = AdvertiserRecord{advertiser, now};
            }
            else
            {
                record.advertisers.push_back(AdvertiserRecord{advertiser, now});
            }
        }
    }
    if (record.first_seen_time_in_ms == 0)
    {
        record.first_seen_time_in_ms = now;
    }
    _dirty = true;
}

void PeerDB::on_peer_got_nodeid(const PeerKey& key, const std::string& node_id)
{
    PeerRecord* slot = search_or_insert_peer(key);
    if (slot == nullptr)
        return;
    auto& record = *slot;
    // a handshake-confirmed id that differs from what the record holds means the
    // address changed owner; set_record_node_id wipes and restarts the slot
    set_record_node_id(record, key, node_id);
    // a wipe reset first_seen to 0, so re-stamp it now that this is a fresh identity
    if (record.first_seen_time_in_ms == 0)
        record.first_seen_time_in_ms = now_in_ms();
    _dirty = true;
}

void PeerDB::on_peer_msg_received(const PeerKey& key)
{
    PeerRecord* slot = search_or_insert_peer(key);
    if (slot == nullptr)
        return;
    auto& record = *slot;

    record.tot_message_recv++;
    record.last_recv_time_in_ms = now_in_ms();
    _dirty = true;
}

void PeerDB::on_peer_msg_sent(const PeerKey& key)
{
    PeerRecord* slot = search_or_insert_peer(key);
    if (slot == nullptr)
        return;
    auto& record = *slot;

    record.tot_message_send++;
    record.last_send_time_in_ms = now_in_ms();
    _dirty = true;
}

void PeerDB::on_peer_connect_attempted(const PeerKey& key)
{
    PeerRecord* slot = search_or_insert_peer(key);
    if (slot == nullptr)
        return;
    auto& record = *slot;

    // recorded ahead of the outcome: an attempt costs a backoff window whether it succeeds or
    // fails, so a half-open connection (TCP up, handshake refused) is not redialled every tick
    record.last_attempt_time_in_ms = now_in_ms();
    record.attempt_count++;
    _dirty = true;
}

void PeerDB::on_peer_connect_fail(const PeerKey& key)
{
    PeerRecord* slot = search_or_insert_peer(key);
    if (slot == nullptr)
        return;
    auto& record = *slot;

    auto now_in_ms_value = now_in_ms();

    record.connect_fail_count++;
    record.last_connect_fail_time_in_ms = now_in_ms_value;
    // the backoff is measured from the last attempt; a caller that never registered one (or a
    // failure that lands after the attempt) falls back to the failure time so it never waits less
    if (record.last_attempt_time_in_ms < record.last_connect_fail_time_in_ms)
    {
        record.last_attempt_time_in_ms = record.last_connect_fail_time_in_ms;
    }
    record.consecutive_connect_fail++;
    _dirty = true;
}

void PeerDB::on_peer_connected(const PeerKey& key)
{
    PeerRecord* slot = search_or_insert_peer(key);
    if (slot == nullptr)
        return;
    auto& record = *slot;

    uint64_t now = now_in_ms();
    // reachable again: clear the backoff so this peer is an eligible candidate
    // once more, and bank a connect success for scoring. this deliberately does
    // not touch last_handshake_ok_time_in_ms, which on_peer_handshaked owns.
    record.connect_success_count++;
    record.last_connect_success_time_in_ms = now;
    record.consecutive_connect_fail = 0;
    if (record.first_seen_time_in_ms == 0)
        record.first_seen_time_in_ms = now;
    _dirty = true;
}

void PeerDB::on_peer_disconnected(const PeerKey& key)
{
    PeerRecord* slot = search_or_insert_peer(key);
    if (slot == nullptr)
        return;
    auto& record = *slot;

    // a live connection to this peer dropped. count it toward churn (a peer that
    // keeps falling over is more expensive than one that is merely slow to
    // reach); this is not a connect failure, so the backoff state is untouched.
    record.disconnect_count++;
    record.last_disconnect_time_in_ms = now_in_ms();
    _dirty = true;
}

// if peer exists (and not deleted), return its record; otherwise create a new slot
// and return its record.
// returns nullptr when the key cannot identify a peer: a connection that has not
// finished the handshake carries an empty peer key, and an address recommendation
// may come with port 0. recording events for those would burn a slot on a peer that
// does not exist (and once the table is full even evict a real one), so all callers
// are guarded here instead of checking the key on their own.
PeerRecord* PeerDB::search_or_insert_peer(const PeerKey& key)
{
    if (key.empty())
        return nullptr;

    auto it = _peer_index_by_address.find(key);
    if (it != _peer_index_by_address.end())
    {
        PeerRecord& record = _peers.at(it->second);
        assert (!record.is_deleted);
        return &record;
    }

    // search for an empty slot
    int idx = 0;
    for (; idx < TOT_SLOTS; idx++)
    {
        if (_peers.at(idx).is_deleted)
        {
            break;
        }
    }

    if (idx == TOT_SLOTS)
    {
        // no empty slot found. evict the peer with the oldest last_recv_time,
        // the caller is responsible for not having active connections to evicted peers
        auto min_it = std::min_element(_peers.begin(), _peers.end(),
            [](const PeerRecord& a, const PeerRecord& b)
            {
                return a.last_recv_time_in_ms < b.last_recv_time_in_ms;
            });

        int ret = _peer_index_by_address.erase(PeerKey{min_it->ip, min_it->port});
        assert (ret == 1);

        idx = min_it - _peers.begin();
    }

    auto& record = _peers.at(idx);
    record = PeerRecord{};
    record.is_deleted = false; // PeerRecord{} resets it to true (empty slot default)
    record.ip = key.ip;
    record.port = key.port;
    _peer_index_by_address[key] = idx;
    _dirty = true;

    return &record;
}

void PeerDB::set_record_node_id(PeerRecord& record, const PeerKey& key, const std::string& node_id)
{
    if (node_id.empty())
        return;

    // old id present and different: the machine behind this address changed
    // identity (ran as node1, now node2). every counter on the record belongs to
    // the previous peer, so wipe the slot and start clean, keeping only the new id.
    if (!record.node_id.empty() && record.node_id != node_id)
    {
        record = PeerRecord{};
        record.is_deleted = false; // PeerRecord{} resets it to true (empty slot default)
        record.ip = key.ip;
        record.port = key.port;
        record.node_id = node_id;
    }
    // old id empty: we are merely learning it for the first time, so keep all the
    // accumulated history and just fill the id in.
    else if (record.node_id.empty())
    {
        record.node_id = node_id;
    }
    // same id: nothing to do
}

// ============================================================================
// connect decision: eligibility / backoff / scoring are pure functions so that
// they can be unit tested without a scheduler, a file or a running clock
// ============================================================================

uint64_t PeerDB::backoff_in_ms(uint64_t consecutive_fail, const ConnectPolicy& policy)
{
    uint64_t initial = policy.initial_backoff_sec > 0
        ? static_cast<uint64_t>(policy.initial_backoff_sec) * 1000 : 1000;
    if (consecutive_fail == 0)
    {
        // even the first attempt has to wait this long, otherwise a peer whose TCP connects but
        // never completes the handshake would be redialled on every tick
        return initial;
    }

    uint64_t cap = policy.max_backoff_sec > 0
        ? static_cast<uint64_t>(policy.max_backoff_sec) * 1000 : initial;
    uint64_t wait = initial;
    for (uint64_t i = 1; i < consecutive_fail; i++)
    {
        wait *= 2;
        if (wait >= cap)
            return cap;
    }
    return std::min(wait, cap);
}

uint64_t PeerDB::next_retry_time_in_ms(const PeerRecord& record, const ConnectPolicy& policy)
{
    if (record.last_attempt_time_in_ms == 0)
        return 0; // never dialled on purpose, so it is eligible right away
    return record.last_attempt_time_in_ms + backoff_in_ms(record.consecutive_connect_fail, policy);
}

bool PeerDB::is_retry_due(const PeerRecord& record, uint64_t now, const ConnectPolicy& policy)
{
    if (record.last_attempt_time_in_ms == 0)
        return true;
    return elapsed_ms(record.last_attempt_time_in_ms, now)
        >= backoff_in_ms(record.consecutive_connect_fail, policy);
}

bool PeerDB::is_connect_candidate(const PeerRecord& record, const ConnectPolicy& policy)
{
    if (record.is_deleted)
        return false;
    if (record.ip.empty() || record.port == 0)
        return false;
    if (policy.max_connect_retries > 0 &&
        record.consecutive_connect_fail >= static_cast<uint64_t>(policy.max_connect_retries))
        return false;

    return true;
}

double PeerDB::score_peer(const PeerRecord& record, uint64_t now, const ConnectPolicy& policy)
{
    // Laplace smoothing: keeps 0/0 away and refuses to read a single success as a 100% rate
    double success = static_cast<double>(record.connect_success_count);
    double fail = static_cast<double>(record.connect_fail_count);
    double success_rate = (success + 1.0) / (success + fail + 2.0);

    double half_life = policy.score_half_life_in_ms > 0
        ? static_cast<double>(policy.score_half_life_in_ms) : 1.0;
    double recency = std::exp2(-static_cast<double>(elapsed_ms(last_alive_time_in_ms(record), now)) / half_life);

    // log compressed, otherwise a node running for half a year would outweigh every fresh address
    double activity = std::log1p(static_cast<double>(record.tot_message_recv));

    // four distinct sources already count as full confidence
    double source = std::min(1.0, static_cast<double>(record.advertisers.size()) / 4.0);

    double last_try_ok = record.last_connect_success_time_in_ms > record.last_connect_fail_time_in_ms ? 1.0 : 0.0;

    // how often a peer drops per successful connect: churning is dearer than never connecting at
    // all. log1p keeps outliers down; a peer that never connected gives no evidence, so it is not
    // charged twice -- its handicap already sits in the 0.5 floor of the smoothed success_rate
    double churn = success > 0
        ? std::log1p(static_cast<double>(record.disconnect_count) / success)
        : 0.0;

    // exploration bonus: fewer attempts score higher, so a new peer gets a chance to prove itself
    double exploration = 0.0;
    if (policy.exploration_attempts > 0 && record.attempt_count < policy.exploration_attempts)
    {
        exploration = static_cast<double>(policy.exploration_attempts - record.attempt_count)
                    / static_cast<double>(policy.exploration_attempts);
    }

    return kScoreSuccessRate * success_rate
        + kScoreRecency * recency
        + kScoreActivity * activity
        + kScoreSource * source
        + kScoreLastTry * last_try_ok
        - kScoreChurn * churn
        + kScoreExploration * exploration;
}

void PeerDB::get_peers_to_connect(
    const std::vector<PeerKey>& connected_peers,
    std::set<PeerKey>* peers_to_connect,
    size_t max_count)
{
    peers_to_connect->clear();
    if (max_count == 0)
        return;

    // build a set of already-connected addresses for O(1) exclusion
    std::set<PeerKey> connected_set(
        connected_peers.begin(), connected_peers.end());

    const uint64_t now = now_in_ms();
    struct Candidate
    {
        double score;
        int slot;
    };
    std::vector<Candidate> candidates;
    for (size_t i = 0; i < _peers.size(); i++)
    {
        const auto& record = _peers[i];
        if (!is_connect_candidate(record, _policy))
            continue;
        if (connected_set.count(PeerKey{record.ip, record.port}))
            continue;
        if (!is_retry_due(record, now, _policy))
            continue;
        candidates.push_back({score_peer(record, now, _policy), static_cast<int>(i)});
    }

    if (candidates.empty())
        return;

    std::sort(candidates.begin(), candidates.end(),
        [](const Candidate& a, const Candidate& b)
        {
            if (a.score != b.score)
                return a.score > b.score;
            return a.slot < b.slot;
        });

    size_t pool = std::max<size_t>(1, _policy.candidate_pool_size);
    while (peers_to_connect->size() < max_count)
    {
        size_t window = std::min(pool, candidates.size());
        std::uniform_int_distribution<size_t> dist(0, window - 1);
        size_t pick = dist(_rng);
        const auto& record = _peers[candidates[pick].slot];
        peers_to_connect->insert(PeerKey{record.ip, record.port});
        candidates.erase(candidates.begin() + pick);
        if (candidates.empty())
            break;
    }
}

// recommend connectable peers to another node: every eligible peer is picked
// with probability proportional to its score (roulette-wheel / fitness
// proportionate selection), sampled without replacement so the result is a set
// of distinct addresses.
void PeerDB::get_peers_to_advertise(std::set<PeerKey>* peers_to_advertise, size_t max_count)
{
    peers_to_advertise->clear();
    if (max_count == 0)
        return;

    const uint64_t now = now_in_ms();
    struct Candidate
    {
        double weight;
        int slot;
    };
    std::vector<Candidate> candidates;
    double total_weight = 0.0;
    for (size_t i = 0; i < _peers.size(); i++)
    {
        const auto& record = _peers[i];
        if (!is_connect_candidate(record, _policy))
            continue;
        // the churn penalty can outweigh the positive terms and push the score
        // negative; clamp to 0 so it stays a legal weight. a 0-weight peer is
        // only ever returned through the all-zero fallback below.
        double weight = score_peer(record, now, _policy);
        if (weight < 0.0)
            weight = 0.0;
        candidates.push_back({weight, static_cast<int>(i)});
        total_weight += weight;
    }

    if (candidates.empty())
        return;

    while (peers_to_advertise->size() < max_count)
    {
        size_t pick = 0;
        if (total_weight > 0.0)
        {
            // spin the roulette over the remaining pool
            std::uniform_real_distribution<double> dist(0.0, total_weight);
            double target = dist(_rng);
            double acc = 0.0;
            pick = candidates.size() - 1; // fall through to last if rounding misses
            for (size_t i = 0; i < candidates.size(); i++)
            {
                acc += candidates[i].weight;
                if (acc >= target)
                {
                    pick = i;
                    break;
                }
            }
        }
        else
        {
            // every candidate scored 0 (nothing looks good): pick uniformly so we
            // still share something instead of returning an empty set
            std::uniform_int_distribution<size_t> dist(0, candidates.size() - 1);
            pick = dist(_rng);
        }

        const auto& record = _peers[candidates[pick].slot];
        peers_to_advertise->insert(PeerKey{record.ip, record.port});
        total_weight -= candidates[pick].weight;
        candidates.erase(candidates.begin() + pick);
        if (candidates.empty())
            break;
    }
}

size_t PeerDB::connect_backoff_status(std::vector<ConnectBackoffStatus>* statuses) const
{
    if (statuses == nullptr)
        return 0;

    for (const auto& record : _peers)
    {
        if (record.is_deleted || record.consecutive_connect_fail == 0)
            continue;

        ConnectBackoffStatus status;
        status.node_id = record.node_id;
        status.ip = record.ip;
        status.port = record.port;
        status.consecutive_connect_fail = record.consecutive_connect_fail;
        status.last_attempt_time_in_ms = record.last_attempt_time_in_ms;
        status.next_retry_time_in_ms = next_retry_time_in_ms(record, _policy);
        statuses->push_back(std::move(status));
    }
    return statuses->size();
}

yyasio::Task<bool> PeerDB::store()
{
    if (!_dirty)
        co_return true;

    _dirty = false;
    bool ok = co_await do_store();
    if (!ok)
    {
        LOG_ERROR(sLogger)
            ("Event", "PeerDBStoreFailed")
            ("File", _db_file)
            ("PeerCount", size());
        _dirty = true;
    }
    else
    {
        LOG_DEBUG(sLogger)
            ("Event", "PeerDBStoreSuccess")
            ("File", _db_file)
            ("PeerCount", size());
    }
    co_return ok;
}

// store peers to file
// each line is a json string representing a valid peer
yyasio::Task<bool> PeerDB::do_store()
{
    std::string content;
    for (const auto& peer : _peers)
    {
        if (peer.is_deleted)
            continue;
        content += detail::peer_record_to_json(peer);
        content += "\n";
    }
    std::string tmp_file_name = _db_file + ".tmp";
    // O_TRUNC is required: the tmp file survives a crashed save, and writing a
    // shorter db into a longer stale file would leave garbage at the tail
    const Result<int> opened = co_await io::open(
        _scheduler, AT_FDCWD, tmp_file_name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (!opened.ok())
    {
        co_return false;
    }
    const int fd = *opened;

    // write_exact absorbs the short write, so success means the whole db is in the staging file
    const Result<std::size_t> written = co_await io::write_exact(
        _scheduler, fd, content.data(), content.size(), 0);
    if (!written.ok())
    {
        co_await io::close(_scheduler, fd);
        co_await io::unlink(_scheduler, AT_FDCWD, tmp_file_name);
        co_return false;
    }

    // the new content -- and the size that makes it readable -- has to be on disk before the
    // rename turns it into the db file, otherwise a crash can leave a shorter or empty
    // _db_file behind the save that was reported as successful
    const Result<void> synced = co_await io::fdatasync(_scheduler, fd);
    co_await io::close(_scheduler, fd);
    if (!synced.ok())
    {
        co_await io::unlink(_scheduler, AT_FDCWD, tmp_file_name);
        co_return false;
    }

    const Result<void> renamed = co_await io::rename(
        _scheduler, AT_FDCWD, tmp_file_name, AT_FDCWD, _db_file);
    if (!renamed.ok())
    {
        co_await io::unlink(_scheduler, AT_FDCWD, tmp_file_name);
        co_return false;
    }
    co_return true;
}

// load is a synchronous startup operation, so it uses blocking system calls
// instead of the yyasio coroutine io wrappers
bool PeerDB::load()
{
    int fd = ::open(_db_file.c_str(), O_RDONLY);
    if (fd < 0)
    {
        LOG_WARNING(sLogger)
            ("Event", "PeerDBFileNotFound")
            ("File", _db_file)
            ("Result", "UseEmptyPeerDB");
        return true;
    }

    struct stat st;
    int ret = ::fstat(fd, &st);
    if (ret < 0 || st.st_size == 0)
    {
        ::close(fd);
        if (ret < 0)
        {
            LOG_ERROR(sLogger)
                ("Event", "StatPeerDBFileError")
                ("File", _db_file)
                ("Errno", errno)
                ("Error", strerror(errno));
        }
        return ret == 0;
    }

    std::string content(st.st_size, '\0');
    size_t total_read = 0;
    while (total_read < content.size())
    {
        auto n = ::read(fd, content.data() + total_read, content.size() - total_read);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            LOG_ERROR(sLogger)
                ("Event", "ReadPeerDBFileError")
                ("File", _db_file)
                ("Errno", errno)
                ("Error", strerror(errno));
            ::close(fd);
            return false;
        }
        if (n == 0)
            break; // reached EOF earlier than expected
        total_read += static_cast<size_t>(n);
    }
    ::close(fd);
    content.resize(total_read);

    int next_slot = 0;
    size_t pos = 0;
    while (pos < content.size())
    {
        size_t end = content.find('\n', pos);
        if (end == std::string::npos)
            end = content.size();

        std::string line = content.substr(pos, end - pos);
        pos = end + 1;

        if (line.empty())
            continue;

        try
        {
            auto j = nlohmann::json::parse(line);

            if (next_slot >= TOT_SLOTS)
                break;

            PeerRecord record{};
            record.is_deleted = false;
            record.node_id = j.value("node_id", "");
            record.ip = j.value("ip", "");
            int raw_port = j.value("port", 0);
            if (record.ip.empty() || raw_port <= 0 || raw_port > 65535)
                continue;
            record.port = static_cast<uint16_t>(raw_port);

            // validate IP address format
            char buf[sizeof(struct in6_addr)];
            if (inet_pton(AF_INET, record.ip.c_str(), buf) != 1 &&
                inet_pton(AF_INET6, record.ip.c_str(), buf) != 1)
                continue;

            if (j.contains("advertisers") && j["advertisers"].is_array())
            {
                for (const auto& adv : j["advertisers"])
                {
                    if (record.advertisers.size() >= _policy.max_advertisers_per_peer)
                        break;
                    if (adv.is_object() && adv.contains("node_id") && adv["node_id"].is_string())
                    {
                        AdvertiserRecord a;
                        a.node_id = adv["node_id"].get<std::string>();
                        a.advertise_time_in_ms = adv.value("advertise_time_in_ms", (uint64_t)0);
                        if (!a.node_id.empty())
                            record.advertisers.push_back(std::move(a));
                    }
                }
            }

            record.first_seen_time_in_ms = j.value("first_seen_time_in_ms", (uint64_t)0);
            record.last_recv_time_in_ms = j.value("last_recv_time_in_ms", (uint64_t)0);
            record.last_send_time_in_ms = j.value("last_send_time_in_ms", (uint64_t)0);

            record.tot_message_send = j.value("tot_message_send", (uint64_t)0);
            record.tot_message_recv = j.value("tot_message_recv", (uint64_t)0);

            record.connect_success_count = j.value("connect_success_count", (uint64_t)0);
            record.last_connect_success_time_in_ms = j.value("last_connect_success_time_in_ms", (uint64_t)0);
            record.connect_fail_count = j.value("connect_fail_count", (uint64_t)0);
            record.last_connect_fail_time_in_ms = j.value("last_connect_fail_time_in_ms", (uint64_t)0);
            record.disconnect_count = j.value("disconnect_count", (uint64_t)0);
            record.last_disconnect_time_in_ms = j.value("last_disconnect_time_in_ms", (uint64_t)0);

            record.last_attempt_time_in_ms = j.value("last_attempt_time_in_ms", (uint64_t)0);
            record.attempt_count = j.value("attempt_count", (uint64_t)0);
            record.consecutive_connect_fail = j.value("consecutive_connect_fail", (uint64_t)0);
            record.last_handshake_ok_time_in_ms = j.value("last_handshake_ok_time_in_ms", (uint64_t)0);

            // if same (ip, port) already loaded, mark old slot as deleted
            PeerKey key{record.ip, record.port};
            auto it = _peer_index_by_address.find(key);
            if (it != _peer_index_by_address.end())
            {
                _peers[it->second].is_deleted = true;
            }

            _peers[next_slot] = std::move(record);
            _peer_index_by_address[key] = next_slot;
            next_slot++;
        }
        catch (const nlohmann::json::exception&)
        {
            // skip malformed line
            continue;
        }
    }

    LOG_INFO(sLogger)
        ("Event", "PeerDBLoaded")
        ("File", _db_file)
        ("PeerCount", next_slot);
    _dirty = false;
    return true;
}

} // namespace p2p

} // namespace yyraft
