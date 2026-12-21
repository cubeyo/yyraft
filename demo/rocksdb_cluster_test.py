#!/usr/bin/env python3
"""Run RocksDB-backed yyraft clusters and check node state convergence.

Scenarios:
  1. Feed 1000 random update/delete operations, then compare all nodes' RocksDB KV.
  2. Feed 100000 random operations, then compare all nodes' RocksDB KV.
  3. Feed 100000 random operations while a random node is SIGKILLed mid-feed. The feeder keeps
     checking the leader and switches to the new leader when it changes. The killed node is then
     restarted, allowed to catch up, and all nodes' RocksDB KV are compared.

The cluster layout and node startup mirror run_simple_cluster.py. RocksDB contents are read with a
tiny helper compiled on demand against RocksDB (located via --rocksdb-root, ROCKSDB_ROOT, the binary's
CMakeCache.txt, or the sibling YYFS prebuilt directory).

Usage:
  python3 rocksdb_cluster_test.py \
      --binary <yyraft>/build/demo/run_with_rocksdb \
      --genesis-tool <yyraft>/build/tools/make_genesis \
      --rocksdb-root <rocksdb-prefix> \
      [--work-dir <cluster-dir>] [--nodes 3] [--port-base 7200] \
      [--seed 3] [--keyspace 1000] \
      [--ops1 1000] [--ops2 100000] [--ops3 100000] \
      [--kill-index 0] [--helper <kv-dump-helper>]

Options:
  --binary PATH        run_with_rocksdb executable; auto-detected under the yyraft build tree if omitted
  --genesis-tool PATH  make_genesis executable; auto-detected from the binary or build tree
  --rocksdb-root PATH  RocksDB prefix containing include/ and lib/ (also honors ROCKSDB_ROOT)
  --helper PATH        prebuilt KV dump helper; otherwise compiled into the work directory
  --nodes N            node count, default 3 (must be an odd number >= 3)
  --port-base PORT     first p2p listen port, default 7200 (nodes use PORT, PORT+1, ...)
  --work-dir DIR       cluster working directory, default ./rocksdb_cluster_env
  --seed N             random seed, default random
  --keyspace N         number of distinct keys, default 1000
  --ops1 N             scenario 1 operation count, default 1000
  --ops2 N             scenario 2 operation count, default 100000
  --ops3 N             scenario 3 operation count, default 100000
  --kill-index N       scenario 3 node index to SIGKILL, default random node

The script exits 0 only if every scenario's RocksDB KV comparison succeeds.
"""

import argparse
import collections
import http.client
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import run_simple_cluster as ref


DEFAULT_ROOT_NAME = "rocksdb_cluster_env"
DEFAULT_PORT_BASE = 7200
DEFAULT_ROUND_OPS = 800
DEFAULT_PER_PIPE = 8
DEFAULT_KEYSPACE = 1000

REQUEST_TIMEOUT_SECONDS = 35.0
ROUND_APPLY_TIMEOUT_SECONDS = 40.0
LEADER_WAIT_TIMEOUT_SECONDS = 120.0
SYNC_WAIT_TIMEOUT_SECONDS = 240.0
FEED_TIMEOUT_SECONDS = 900.0

OP_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


class TestError(Exception):
    pass


def log(message):
    print(message, flush=True)


def short_text(text, keep=8):
    if not text:
        return "-"
    return text if len(text) <= keep else text[:keep] + "..."


# ---------------------------------------------------------------------------
# binaries, RocksDB lookup, KV dump helper
# ---------------------------------------------------------------------------

def find_binary(explicit):
    candidates = [explicit] if explicit else [
        os.path.join(SCRIPT_DIR, "..", "build", "demo", "run_with_rocksdb"),
        os.path.join(SCRIPT_DIR, "..", "build", "run_with_rocksdb"),
        os.path.join(os.getcwd(), "build", "demo", "run_with_rocksdb"),
        os.path.join(os.getcwd(), "build", "run_with_rocksdb"),
        "demo/run_with_rocksdb",
        "run_with_rocksdb",
    ]
    for candidate in candidates:
        if not candidate:
            continue
        path = os.path.abspath(candidate)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    raise TestError(
        "找不到 run_with_rocksdb，请用 --binary 指定路径"
        "（例如 build/demo/run_with_rocksdb）"
    )


def find_genesis_tool(explicit, binary):
    candidates = []
    if explicit:
        candidates.append(explicit)
    else:
        candidates += [
            os.path.join(os.path.dirname(binary), "..", "tools", "make_genesis"),
            os.path.join(SCRIPT_DIR, "..", "build", "tools", "make_genesis"),
            os.path.join(SCRIPT_DIR, "..", "build", "make_genesis"),
            os.path.join(os.getcwd(), "build", "tools", "make_genesis"),
            "build/tools/make_genesis",
            "tools/make_genesis",
            "make_genesis",
        ]
    for candidate in candidates:
        if not candidate:
            continue
        path = os.path.abspath(candidate)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    raise TestError("找不到 make_genesis，请先构建该目标，或用 --genesis-tool 指定路径")


def _rocksdb_from_root(root):
    root = os.path.abspath(os.path.expanduser(root))
    include_dir = os.path.join(root, "include")
    if not os.path.isfile(os.path.join(include_dir, "rocksdb", "db.h")):
        return None
    for lib_dir in ("lib", "lib64"):
        for lib_name in ("librocksdb.a", "librocksdb.so"):
            library = os.path.join(root, lib_dir, lib_name)
            if os.path.isfile(library):
                return include_dir, library
    return None


def _cmake_cache_values(build_dir):
    cache_path = os.path.join(build_dir, "CMakeCache.txt")
    if not os.path.isfile(cache_path):
        return {}
    values = {}
    try:
        with open(cache_path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                match = re.match(r"^([A-Za-z0-9_]+):[^=]*=(.*)$", line.strip())
                if match:
                    values[match.group(1)] = match.group(2)
    except OSError:
        return {}
    return values


def locate_rocksdb(binary, explicit_root):
    roots = []
    if explicit_root:
        roots.append(explicit_root)
    if os.environ.get("ROCKSDB_ROOT"):
        roots.append(os.environ["ROCKSDB_ROOT"])

    for root in roots:
        found = _rocksdb_from_root(root)
        if found:
            return found
    if explicit_root:
        raise TestError(
            f"--rocksdb-root={explicit_root} 下找不到 include/rocksdb/db.h 和 lib/librocksdb.a"
        )

    build_dirs = []
    if binary:
        build_dirs.append(os.path.dirname(os.path.dirname(binary)))
    build_dirs += [
        os.path.join(SCRIPT_DIR, "..", "build"),
        os.path.join(os.getcwd(), "build"),
    ]
    seen = set()
    for build_dir in build_dirs:
        build_dir = os.path.abspath(build_dir)
        if build_dir in seen:
            continue
        seen.add(build_dir)
        values = _cmake_cache_values(build_dir)
        include_dir = values.get("ROCKSDB_INCLUDE_DIR")
        library = values.get("ROCKSDB_LIBRARY")
        if (include_dir and library
                and not include_dir.endswith("-NOTFOUND")
                and not library.endswith("-NOTFOUND")
                and os.path.isfile(os.path.join(include_dir, "rocksdb", "db.h"))
                and os.path.isfile(library)):
            return include_dir, library
        root = values.get("ROCKSDB_ROOT")
        if root and not root.endswith("-NOTFOUND"):
            found = _rocksdb_from_root(root)
            if found:
                return found

    # sibling YYFS prebuilt directory: <workspace>/yyraft/demo -> <workspace>/YYFS/.deps/prebuilt
    workspace = os.path.dirname(os.path.dirname(SCRIPT_DIR))
    prebuilt = os.path.join(workspace, "YYFS", ".deps", "prebuilt")
    if os.path.isdir(prebuilt):
        for entry in sorted(os.listdir(prebuilt), reverse=True):
            if entry.startswith("rocksdb-"):
                found = _rocksdb_from_root(os.path.join(prebuilt, entry))
                if found:
                    return found

    raise TestError(
        "找不到 RocksDB 头文件和库，请用 --rocksdb-root 指定包含 include/ 和 lib/ 的目录"
    )


DUMP_HELPER_SOURCE = r'''
#include <rocksdb/db.h>
#include <rocksdb/options.h>

#include <cstdint>
#include <iostream>
#include <memory>
#include <string>

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: rocksdb_dump_helper <db_dir>\n";
        return 2;
    }

    rocksdb::Options options;
    options.create_if_missing = false;
    std::unique_ptr<rocksdb::DB> db;
    rocksdb::Status st = rocksdb::DB::Open(options, argv[1], &db);
    if (!st.ok())
    {
        std::cerr << "open " << argv[1] << " failed: " << st.ToString() << "\n";
        return 1;
    }

    std::unique_ptr<rocksdb::Iterator> iter(db->NewIterator(rocksdb::ReadOptions()));
    if (!iter)
    {
        std::cerr << "NewIterator failed\n";
        return 1;
    }

    auto write_u32 = [](std::uint32_t n) {
        unsigned char buf[4] = {
            static_cast<unsigned char>(n & 0xff),
            static_cast<unsigned char>((n >> 8) & 0xff),
            static_cast<unsigned char>((n >> 16) & 0xff),
            static_cast<unsigned char>((n >> 24) & 0xff),
        };
        std::cout.write(reinterpret_cast<const char*>(buf), 4);
    };

    for (iter->SeekToFirst(); iter->Valid(); iter->Next())
    {
        const rocksdb::Slice key = iter->key();
        const rocksdb::Slice value = iter->value();
        write_u32(static_cast<std::uint32_t>(key.size()));
        std::cout.write(key.data(), static_cast<std::streamsize>(key.size()));
        write_u32(static_cast<std::uint32_t>(value.size()));
        std::cout.write(value.data(), static_cast<std::streamsize>(value.size()));
        if (!std::cout)
        {
            std::cerr << "stdout write failed\n";
            return 1;
        }
    }
    if (!iter->status().ok())
    {
        std::cerr << "iterate failed: " << iter->status().ToString() << "\n";
        return 1;
    }
    if (!std::cout)
    {
        std::cerr << "stdout flush failed\n";
        return 1;
    }
    return 0;
}
'''


def build_dump_helper(root, binary, explicit_root, explicit_helper):
    if explicit_helper:
        path = os.path.abspath(explicit_helper)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
        raise TestError(f"--helper 指定的程序不可执行: {explicit_helper}")

    include_dir, library = locate_rocksdb(binary, explicit_root)
    log(f"RocksDB include: {include_dir}")
    log(f"RocksDB library: {library}")

    compiler = shutil.which("g++") or shutil.which("c++")
    if not compiler:
        raise TestError("找不到 g++/c++，无法编译 RocksDB KV 读取 helper")

    source = os.path.join(root, "rocksdb_dump_helper.cpp")
    helper = os.path.join(root, "rocksdb_dump_helper")
    with open(source, "w", encoding="utf-8") as handle:
        handle.write(DUMP_HELPER_SOURCE)

    command = [
        compiler, "-std=c++20", "-O2", "-I" + include_dir,
        source, library, "-lpthread", "-ldl", "-lm", "-o", helper,
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise TestError(f"编译 RocksDB KV helper 失败:\n{detail}")
    return helper


def parse_kv_dump(data, db_dir):
    pos = 0
    kv = {}
    total = len(data)
    while pos < total:
        if pos + 4 > total:
            raise TestError(f"{db_dir}: KV dump 在 key 长度处截断")
        key_len = int.from_bytes(data[pos:pos + 4], "little")
        pos += 4
        if pos + key_len > total:
            raise TestError(f"{db_dir}: KV dump 在 key 处截断")
        key = data[pos:pos + key_len]
        pos += key_len
        if pos + 4 > total:
            raise TestError(f"{db_dir}: KV dump 在 value 长度处截断")
        value_len = int.from_bytes(data[pos:pos + 4], "little")
        pos += 4
        if pos + value_len > total:
            raise TestError(f"{db_dir}: KV dump 在 value 处截断")
        value = data[pos:pos + value_len]
        pos += value_len
        if key in kv:
            raise TestError(f"{db_dir}: KV dump 中出现重复 key: {key!r}")
        kv[key] = value
    return kv


def dump_node_kv(helper, db_dir):
    if not os.path.isdir(db_dir):
        raise TestError(f"RocksDB 目录不存在: {db_dir}")
    result = subprocess.run([helper, db_dir], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise TestError(f"读取 RocksDB 失败 {db_dir}: {detail}")
    return parse_kv_dump(result.stdout, db_dir)


def printable_bytes(data, limit=80):
    text = data.decode("utf-8", "backslashreplace")
    return text if len(text) <= limit else text[:limit] + "..."


def compare_all_nodes(cluster, helper, label):
    nodes = cluster.nodes()
    states = {}
    log(f"[{label}] 读取所有节点 RocksDB 全量 KV：")
    for node in nodes:
        db_dir = os.path.join(cluster.node_dir(node), "user", "rocksdb")
        kv = dump_node_kv(helper, db_dir)
        states[node["index"]] = kv
        log(f"  [{node['index']}] {len(kv)} 个 KV  ({db_dir})")

    reference_node = nodes[0]
    reference = states[reference_node["index"]]
    consistent = True
    for node in nodes[1:]:
        current = states[node["index"]]
        missing = sorted(set(reference) - set(current))
        extra = sorted(set(current) - set(reference))
        differing = sorted(k for k in reference.keys() & current.keys() if reference[k] != current[k])
        if not missing and not extra and not differing:
            log(f"  [{node['index']}] 与 [{reference_node['index']}] 完全一致")
            continue

        consistent = False
        log(f"  [FAIL] [{node['index']}] 与基准 [{reference_node['index']}] 不一致: "
            f"缺失 {len(missing)}，多出 {len(extra)}，值不同 {len(differing)}")
        for key in missing[:ref.MAX_REPORT_ITEMS]:
            log(f"    缺失 key={printable_bytes(key)} 基准值={printable_bytes(reference[key])}")
        for key in extra[:ref.MAX_REPORT_ITEMS]:
            log(f"    多出 key={printable_bytes(key)} 本点值={printable_bytes(current[key])}")
        for key in differing[:ref.MAX_REPORT_ITEMS]:
            log(f"    值不同 key={printable_bytes(key)}: "
                f"基准={printable_bytes(reference[key])} 本点={printable_bytes(current[key])}")

    if consistent:
        log(f"[PASS] {label}: {len(nodes)} 个节点 RocksDB 终态完全一致，共 {len(reference)} 个 KV")
        return True
    log(f"[FAIL] {label}: 节点 RocksDB 终态不一致")
    return False


# ---------------------------------------------------------------------------
# cluster processes
# ---------------------------------------------------------------------------

def collect_root_pids(root):
    pids = set()
    config_path = os.path.join(root, "cluster.json")
    if os.path.isfile(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as handle:
                meta = json.load(handle)
            for node in meta.get("nodes", []):
                pid = ref.read_pid_file(os.path.join(root, node["node_id"], ref.PID_NAME))
                if pid:
                    pids.add(pid)
        except (OSError, ValueError, KeyError):
            pass
    if os.path.isdir(root):
        try:
            for name in os.listdir(root):
                pid = ref.read_pid_file(os.path.join(root, name, ref.PID_NAME))
                if pid:
                    pids.add(pid)
        except OSError:
            pass
    return pids


def kill_pids(pids, quiet=True):
    alive = [pid for pid in pids if ref.process_alive(pid)]
    if not alive:
        return
    for pid in alive:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not any(ref.process_alive(pid) for pid in alive):
            return
        time.sleep(0.1)
    if not quiet:
        left = [pid for pid in alive if ref.process_alive(pid)]
        if left:
            log(f"警告: 以下进程未退出: {left}")


def stop_previous_cluster(root):
    if not os.path.exists(root):
        return
    absolute = os.path.abspath(root)
    if absolute in ("/", os.path.expanduser("~")):
        raise TestError(f"拒绝清理危险目录: {absolute}")
    kill_pids(collect_root_pids(root))
    shutil.rmtree(root)


def stop_all_nodes(cluster):
    nodes = cluster.nodes()
    pids = {}
    for node in nodes:
        pid = cluster.read_pid(node)
        if pid and ref.process_alive(pid):
            pids[node["index"]] = pid
    if not pids:
        return
    for pid in pids.values():
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if not any(ref.process_alive(pid) for pid in pids.values()):
            return
        time.sleep(0.1)
    for pid in pids.values():
        if ref.process_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        left = [pid for pid in pids.values() if ref.process_alive(pid)]
        if not left:
            return
        time.sleep(0.1)
    raise TestError(f"节点进程没有退出: {[pid for pid in pids.values() if ref.process_alive(pid)]}")


def tail_node_log(cluster, node, lines=30):
    path = os.path.join(cluster.node_dir(node), ref.LOG_NAME)
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            content = handle.readlines()
        for line in content[-lines:]:
            log(f"    {line.rstrip()}")
    except OSError:
        pass


def wait_nodes_ready(cluster, nodes, timeout=30.0):
    pending = {node["node_id"]: node for node in nodes}
    deadline = time.monotonic() + timeout
    while pending and time.monotonic() < deadline:
        for node_id in list(pending):
            node = pending[node_id]
            pid = cluster.read_pid(node)
            if not ref.process_alive(pid):
                log(f"[{node['index']}] 进程已退出，日志末尾:")
                tail_node_log(cluster, node, 10)
                raise TestError(f"节点 [{node['index']}] 启动后退出了")
            try:
                code, _ = ref.http_json(cluster.sock_path(node), "GET", "/raft/status",
                                        timeout=1.0)
            except (OSError, http.client.HTTPException):
                continue
            if code == 200:
                log(f"[{node['index']}] HTTP 就绪 (pid {pid})")
                del pending[node_id]
        if pending:
            time.sleep(0.2)
    if pending:
        for node in pending.values():
            log(f"[{node['index']}] {timeout:.0f}s 内未就绪，日志末尾:")
            tail_node_log(cluster, node, 10)
        raise TestError("节点未在超时内就绪: " + ", ".join(
            str(node["index"]) for node in pending.values()))


def create_genesis(cluster):
    nodes = cluster.nodes()
    if len(nodes) % 2 == 0:
        raise TestError(f"节点数必须是奇数（当前 {len(nodes)}）")
    leader = nodes[0]
    witnesses = ",".join(node["pubkey"] for node in nodes)
    segment_name = "segment_00000000000000000000"
    for node in nodes:
        data_dir = os.path.join(cluster.node_dir(node), "data")
        if os.path.isdir(data_dir):
            shutil.rmtree(data_dir)
        os.makedirs(data_dir)
        command = [
            cluster.genesis_tool,
            "--data-dir", data_dir,
            "--leader", leader["pubkey"],
            "--witness", witnesses,
        ]
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            raise TestError(f"节点 [{node['index']}] 生成创世段失败: {detail}")
        log(f"[{node['index']}] 创世段已写入 data/segment/{segment_name}")


def launch_missing_nodes(cluster):
    nodes = cluster.nodes()
    for node in nodes:
        pid = cluster.read_pid(node)
        if ref.process_alive(pid):
            continue
        new_pid = cluster.launch_node(node)
        log(f"[{node['index']}] 启动 pid {new_pid}, port {node['port']}")
    wait_nodes_ready(cluster, nodes)


def launch_restarted_node(cluster, node, extra_peers):
    node_dir = cluster.node_dir(node)
    os.makedirs(os.path.join(node_dir, "data"), exist_ok=True)
    command = [
        cluster.binary,
        "--port", str(node["port"]),
        "--seckey-file", "key.bin",
        "--http-sock-file", ref.SOCK_NAME,
        "--peer-db-file", "peer_db.json",
    ]
    peer_indexes = {other["index"] for other in cluster.nodes() if other["index"] > node["index"]}
    peer_indexes.update(other["index"] for other in extra_peers)
    for other in cluster.nodes():
        if other["index"] in peer_indexes:
            command += ["--initial-peer", f"127.0.0.1:{other['port']}"]
    log_path = os.path.join(node_dir, ref.LOG_NAME)
    with open(log_path, "ab") as log_handle:
        process = subprocess.Popen(
            command,
            cwd=node_dir,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    with open(cluster.pid_path(node), "w", encoding="utf-8") as handle:
        handle.write(f"{process.pid}\n")
    return process.pid


def restart_killed_node(cluster, node):
    alive_others = [
        other for other in cluster.nodes()
        if other["index"] != node["index"]
        and ref.process_alive(cluster.read_pid(other))
    ]
    if not alive_others:
        raise TestError("重启被 kill 节点时没有存活的对端")
    higher_alive = [other for other in alive_others if other["index"] > node["index"]]
    if higher_alive:
        pid = cluster.launch_node(node)
    else:
        # the highest-numbered node has no automatically dialled peer in Cluster.launch_node;
        # give it one live peer so reconnection does not wait on the other side's peer-db timer
        pid = launch_restarted_node(cluster, node, alive_others[:1])
    log(f"重启被 kill 的节点 [{node['index']}] -> pid {pid}")
    wait_nodes_ready(cluster, [node])


# ---------------------------------------------------------------------------
# status / leader tracking
# ---------------------------------------------------------------------------

class LeaderTracker:
    def __init__(self, cluster):
        self.cluster = cluster
        self.current = None
        self.current_pubkey = None
        self.changes = 0

    def alive_nodes(self):
        return [
            node for node in self.cluster.nodes()
            if ref.process_alive(self.cluster.read_pid(node))
        ]

    def probe(self):
        for node in self.cluster.nodes():
            if not ref.process_alive(self.cluster.read_pid(node)):
                continue
            try:
                code, body = self.cluster.status(node, timeout=1.0)
            except (OSError, http.client.HTTPException):
                continue
            if code != 200 or not body:
                continue
            data = body.get("data") or {}
            state = data.get("state") or {}
            if not state.get("initialized"):
                continue
            if state.get("leader") and state.get("leader") == data.get("pubkey"):
                return node, body
        return None, None

    def wait_leader(self, timeout=LEADER_WAIT_TIMEOUT_SECONDS):
        deadline = time.monotonic() + timeout
        last_notice = 0.0
        while time.monotonic() < deadline:
            node, body = self.probe()
            if node:
                pubkey = (body.get("data") or {}).get("state", {}).get("leader")
                changed = (
                    self.current is None
                    or self.current["index"] != node["index"]
                    or self.current_pubkey != pubkey
                )
                if changed:
                    if self.current is not None:
                        self.changes += 1
                        log(f"leader 变更: [{self.current['index']}] -> [{node['index']}]")
                    self.current = node
                    self.current_pubkey = pubkey
                return node, body
            now = time.monotonic()
            if now - last_notice >= 5.0:
                log("等待 leader 选出...")
                last_notice = now
            time.sleep(0.2)
        raise TestError(f"等待 leader 超时（{timeout:.0f}s）")


def get_status_for_nodes(cluster, nodes):
    statuses = {}
    for node in nodes:
        pid = cluster.read_pid(node)
        if not ref.process_alive(pid):
            statuses[node["index"]] = None
            continue
        try:
            code, body = cluster.status(node, timeout=1.0)
        except (OSError, http.client.HTTPException):
            statuses[node["index"]] = None
            continue
        if code != 200 or not body:
            statuses[node["index"]] = None
            continue
        data = body.get("data") or {}
        state = data.get("state") or {}
        if not state.get("initialized"):
            statuses[node["index"]] = None
            continue
        statuses[node["index"]] = {
            "leader": state.get("leader"),
            "index": state.get("index") or 0,
            "pubkey": data.get("pubkey"),
        }
    return statuses


def wait_all_synchronized(cluster, min_index, timeout=SYNC_WAIT_TIMEOUT_SECONDS,
                          label="同步"):
    nodes = cluster.nodes()
    deadline = time.monotonic() + timeout
    stable_since = None
    last_signature = None
    last_notice = 0.0
    while time.monotonic() < deadline:
        statuses = get_status_for_nodes(cluster, nodes)
        if all(statuses.get(node["index"]) is not None for node in nodes):
            leaders = {item["leader"] for item in statuses.values()}
            indices = {item["index"] for item in statuses.values()}
            if len(leaders) == 1 and len(indices) == 1 and next(iter(indices)) >= min_index:
                signature = (next(iter(leaders)), next(iter(indices)))
                if signature == last_signature:
                    if stable_since is None:
                        stable_since = time.monotonic()
                    if time.monotonic() - stable_since >= 0.5:
                        return signature
                else:
                    last_signature = signature
                    stable_since = time.monotonic()
            else:
                last_signature = None
                stable_since = None
        else:
            last_signature = None
            stable_since = None

        now = time.monotonic()
        if now - last_notice >= 5.0:
            parts = []
            for node in nodes:
                item = statuses.get(node["index"])
                if item is None:
                    parts.append(f"[{node['index']}] unavailable")
                else:
                    parts.append(
                        f"[{node['index']}] leader={short_text(item['leader'], 8)}"
                        f" index={item['index']}"
                    )
            log(f"[{label}] 等待节点同步（目标 index >= {min_index}）: " + ", ".join(parts))
            last_notice = now
        time.sleep(0.2)
    raise TestError(
        f"[{label}] {timeout:.0f}s 内节点未达到一致状态（目标 index >= {min_index}）"
    )


def wait_peers_connected(cluster, timeout=30.0, label="连接"):
    nodes = cluster.nodes()
    needed = len(nodes) - 1
    deadline = time.monotonic() + timeout
    last_notice = 0.0
    while time.monotonic() < deadline:
        all_ok = True
        counts = {}
        for node in nodes:
            pid = cluster.read_pid(node)
            if not ref.process_alive(pid):
                all_ok = False
                counts[node["index"]] = "dead"
                continue
            try:
                code, body = cluster.status(node, timeout=1.0)
            except (OSError, http.client.HTTPException):
                all_ok = False
                counts[node["index"]] = "?"
                continue
            if code != 200 or not body:
                all_ok = False
                counts[node["index"]] = f"http{code}"
                continue
            data = body.get("data") or {}
            count = len(data.get("peers") or [])
            counts[node["index"]] = count
            if count < needed:
                all_ok = False
        if all_ok:
            log(f"[{label}] P2P 连接已建立（每个节点至少 {needed} 个 peer）")
            return
        now = time.monotonic()
        if now - last_notice >= 5.0:
            log(f"[{label}] 等待 P2P 连接: " + ", ".join(
                f"[{idx}]={value}" for idx, value in counts.items()))
            last_notice = now
        time.sleep(0.2)
    raise TestError(f"[{label}] {timeout:.0f}s 内节点 P2P 连接未建立")


def start_cluster(cluster, min_index, label):
    launch_missing_nodes(cluster)
    wait_peers_connected(cluster, label=label)
    tracker = LeaderTracker(cluster)
    leader, body = tracker.wait_leader()
    state = (body.get("data") or {}).get("state") or {}
    log(f"[{label}] leader=[{leader['index']}] index={state.get('index')}")
    leader_pubkey, index = wait_all_synchronized(cluster, min_index, label=label)
    return tracker, leader_pubkey, index


# ---------------------------------------------------------------------------
# feeding operations
# ---------------------------------------------------------------------------

def build_requests(rng, total, nonce_start, expire_index, keyspace):
    key_width = max(4, len(str(max(0, keyspace - 1))))
    requests = []
    for offset in range(total):
        key = "key_" + str(rng.randrange(keyspace)).zfill(key_width)
        value = "".join(rng.choice(OP_ALPHABET) for _ in range(16))
        if rng.getrandbits(1):
            encoded = f"update|{key}|{value}"
        else:
            encoded = f"delete|{key}|{value}"
        payload = json.dumps({
            "nonce": nonce_start + offset,
            "expire_index": expire_index,
            "encoded": encoded,
        }, separators=(",", ":")).encode("utf-8")
        header = (
            "POST /raft/submit HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n"
        ).encode("ascii")
        requests.append(header + payload)
    return requests


def read_http_response(sock, buffered):
    while True:
        pos = buffered.find(b"\r\n\r\n")
        if pos >= 0:
            break
        chunk = sock.recv(65536)
        if not chunk:
            raise EOFError("connection closed before response header")
        buffered += chunk
    head = buffered[:pos]
    match = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})", head)
    if not match:
        raise ValueError("invalid HTTP status line")
    status = int(match.group(1))
    length_match = re.search(rb"(?i)Content-Length:\s*(\d+)", head)
    length = int(length_match.group(1)) if length_match else 0
    end = pos + 4 + length
    while len(buffered) < end:
        chunk = sock.recv(65536)
        if not chunk:
            raise EOFError("connection closed before response body")
        buffered += chunk
    return status, buffered[pos + 4:end], buffered[end:]


def send_round(sock_path, requests, per_pipe, timeout, kill_action):
    results = [None] * len(requests)
    failures = {}
    chunks = []
    for start in range(0, len(requests), per_pipe):
        chunks.append((start, min(start + per_pipe, len(requests))))

    sockets = []
    for start, end in chunks:
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect(sock_path)
            sockets.append((sock, start, end))
        except OSError as err:
            key = f"connect: {type(err).__name__}: {err}"
            failures[key] = failures.get(key, 0) + 1
            try:
                sock.close()
            except OSError:
                pass

    active = []
    for sock, start, end in sockets:
        try:
            sock.sendall(b"".join(requests[start:end]))
            active.append((sock, start, end))
        except OSError as err:
            key = f"send: {type(err).__name__}: {err}"
            failures[key] = failures.get(key, 0) + 1
            try:
                sock.close()
            except OSError:
                pass

    if kill_action is not None:
        kill_action()

    for sock, start, end in active:
        buffered = b""
        try:
            for index in range(start, end):
                status, raw_body, buffered = read_http_response(sock, buffered)
                tx_index = None
                detail = None
                if status == 200:
                    try:
                        body = json.loads(raw_body) if raw_body else {}
                    except ValueError as err:
                        detail = f"invalid JSON response: {err}"
                        body = {}
                    if isinstance(body, dict) and body.get("status") == "ok":
                        data = body.get("data")
                        if (isinstance(data, dict)
                                and isinstance(data.get("index"), int)
                                and not isinstance(data.get("index"), bool)):
                            tx_index = data["index"]
                        else:
                            detail = f"HTTP 200 ok without data.index: {raw_body[:120]!r}"
                    elif detail is None:
                        detail = (
                            f"HTTP 200 error status={body.get('status')} "
                            f"code={body.get('code')} message={body.get('message')}"
                        )
                else:
                    detail = f"HTTP {status}"
                if tx_index is not None:
                    results[index] = tx_index
                else:
                    failures[detail] = failures.get(detail, 0) + 1
        except (OSError, EOFError, ValueError, socket.timeout) as err:
            key = f"read: {type(err).__name__}: {err}"
            failures[key] = failures.get(key, 0) + 1
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return results, failures


def wait_round_applied(cluster, leader_node, leader_pubkey, min_index,
                       timeout=ROUND_APPLY_TIMEOUT_SECONDS):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        pid = cluster.read_pid(leader_node)
        if not ref.process_alive(pid):
            return False
        try:
            code, body = cluster.status(leader_node, timeout=1.0)
        except (OSError, http.client.HTTPException):
            time.sleep(0.02)
            continue
        if code != 200 or not body:
            time.sleep(0.02)
            continue
        data = body.get("data") or {}
        state = data.get("state") or {}
        if (data.get("pubkey") != leader_pubkey
                or not state.get("initialized")
                or state.get("leader") != leader_pubkey):
            return False
        if (state.get("index") or 0) >= min_index:
            return True
        time.sleep(0.02)
    return False


def feed_operations(cluster, tracker, requests, label, kill_spec=None):
    total = len(requests)
    pending = collections.deque(range(total))
    confirmed = 0
    retries = 0
    failures = {}
    started = time.monotonic()
    next_progress = max(1, total // 10)
    kill_at = None
    kill_done = kill_spec is None
    killed_node = None
    changes_before = tracker.changes
    verified_max_index = 0

    if kill_spec is not None:
        kill_at = max(1, min(total - 1, int(total * kill_spec["ratio"])))

    log(f"[{label}] 开始灌入 {total} 个操作")
    round_ops = min(DEFAULT_ROUND_OPS, max(1, total // 20))

    while pending:
        if time.monotonic() - started > FEED_TIMEOUT_SECONDS:
            raise TestError(f"[{label}] 灌入超时（{FEED_TIMEOUT_SECONDS:.0f}s）")
        leader, leader_body = tracker.wait_leader()
        leader_pubkey = (leader_body.get("data") or {}).get("pubkey")
        sock_path = cluster.sock_path(leader)

        count = min(round_ops, len(pending))
        batch_indices = [pending.popleft() for _ in range(count)]
        batch_requests = [requests[index] for index in batch_indices]

        kill_action = None
        if not kill_done and (confirmed >= kill_at or len(pending) <= count):
            alive = tracker.alive_nodes()
            if not alive:
                raise TestError(f"[{label}] kill 时没有存活节点")
            wanted = kill_spec.get("index")
            if wanted is not None:
                matches = [node for node in alive if node["index"] == wanted]
                if not matches:
                    raise TestError(f"[{label}] --kill-index {wanted} 不是存活节点")
                target = matches[0]
            else:
                target = kill_spec["rng"].choice(alive)
            pid = cluster.read_pid(target)
            was_leader = tracker.current is not None and tracker.current["index"] == target["index"]
            log(
                f"[{label}] 已完成 {confirmed}/{total}，随机 SIGKILL 节点 [{target['index']}] "
                f"(pid {pid}{', 当前 leader' if was_leader else ''})"
            )
            killed_node = target
            kill_done = True

            def _do_kill(target_pid=pid):
                try:
                    os.kill(target_pid, signal.SIGKILL)
                except OSError:
                    pass

            kill_action = _do_kill

        results, round_failures = send_round(
            sock_path, batch_requests, DEFAULT_PER_PIPE,
            REQUEST_TIMEOUT_SECONDS, kill_action,
        )
        for reason, count_failed in round_failures.items():
            failures[reason] = failures.get(reason, 0) + count_failed

        assigned = [value for value in results if value is not None]
        round_ok = False
        if len(assigned) == len(batch_indices):
            # /raft/submit answers once the transaction is built and queued, not once it is
            # committed/applied: wait for the leader's applied index to cover this whole round
            min_index = max(assigned)
            if wait_round_applied(cluster, leader, leader_pubkey, min_index):
                round_ok = True
                verified_max_index = max(verified_max_index, min_index)

        if round_ok:
            confirmed += count
            if confirmed >= next_progress or not pending:
                elapsed = max(time.monotonic() - started, 1e-9)
                log(
                    f"[{label}] 已确认 {confirmed}/{total}"
                    f"  ({confirmed / elapsed:.0f} op/s, 失败重试 {retries})"
                )
                while next_progress <= confirmed:
                    next_progress += max(1, total // 10)
        else:
            pending.extendleft(reversed(batch_indices))
            retries += count
            if confirmed >= next_progress or not pending:
                elapsed = max(time.monotonic() - started, 1e-9)
                log(
                    f"[{label}] 第 {confirmed}/{total} 后本轮未确认，整轮重试"
                    f"  ({confirmed / elapsed:.0f} op/s, 重试 {retries})"
                )
            time.sleep(0.1)

    if not kill_done:
        raise TestError(f"[{label}] 操作已结束但未能触发 kill")
    if kill_spec is not None and killed_node is None:
        raise TestError(f"[{label}] 未记录被 kill 的节点")

    leader, body = tracker.wait_leader()
    state = (body.get("data") or {}).get("state") or {}
    target_index = max(state.get("index") or 0, verified_max_index)
    elapsed = max(time.monotonic() - started, 1e-9)
    log(
        f"[{label}] 灌入完成: {total} 个操作全部确认，用时 {elapsed:.1f}s，"
        f"leader=[{leader['index']}] index={target_index}，"
        f"leader 变更 {tracker.changes - changes_before} 次，失败重试 {retries}"
    )
    if failures:
        top = sorted(failures.items(), key=lambda item: -item[1])[:5]
        log(f"[{label}] 灌入过程失败统计: " + ", ".join(f"{count} 次 {reason}" for reason, count in top))
    return target_index, killed_node


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(description="RocksDB yyraft 集群一致性测试")
    parser.add_argument("--binary", help="run_with_rocksdb 路径")
    parser.add_argument("--genesis-tool", help="make_genesis 路径")
    parser.add_argument("--rocksdb-root", help="RocksDB prefix（包含 include/ 和 lib/）")
    parser.add_argument("--helper", help="已编译好的 RocksDB KV dump helper 路径")
    parser.add_argument("--nodes", type=int, default=3, help="节点数，默认 3（必须为奇数）")
    parser.add_argument("--port-base", type=int, default=DEFAULT_PORT_BASE,
                        help=f"端口起始值，默认 {DEFAULT_PORT_BASE}")
    parser.add_argument("--work-dir", default=DEFAULT_ROOT_NAME,
                        help=f"集群目录，默认当前目录下 {DEFAULT_ROOT_NAME}")
    parser.add_argument("--seed", type=int, default=None, help="随机种子（默认系统随机）")
    parser.add_argument("--keyspace", type=int, default=DEFAULT_KEYSPACE,
                        help=f"key 空间大小，默认 {DEFAULT_KEYSPACE}")
    parser.add_argument("--ops1", type=int, default=1000, help="场景 1 操作数，默认 1000")
    parser.add_argument("--ops2", type=int, default=100000, help="场景 2 操作数，默认 100000")
    parser.add_argument("--ops3", type=int, default=100000, help="场景 3 操作数，默认 100000")
    parser.add_argument("--kill-index", type=int, default=None,
                        help="场景 3 指定 kill 的节点序号（默认随机）")
    return parser.parse_args()


def run(args):
    if args.nodes <= 0 or args.nodes % 2 == 0 or args.nodes < 3:
        raise TestError("节点数必须是大于等于 3 的奇数")
    if args.keyspace <= 0:
        raise TestError("--keyspace 必须大于 0")
    for name in ("ops1", "ops2", "ops3"):
        if getattr(args, name) <= 0:
            raise TestError(f"--{name} 必须大于 0")

    root = os.path.abspath(args.work_dir)
    binary = find_binary(args.binary)
    genesis_tool = find_genesis_tool(args.genesis_tool, binary)

    stop_previous_cluster(root)
    os.makedirs(root, exist_ok=True)

    cluster = ref.Cluster(root, binary, args.port_base, args.nodes, genesis_tool)
    cluster.provision(reset=False)
    create_genesis(cluster)
    helper = build_dump_helper(root, binary, args.rocksdb_root, args.helper)

    os.chdir(root)
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(1 << 63)
    rng = random.Random(seed)
    log(f"随机种子: {seed}")
    log(f"节点二进制: {binary}")
    log(f"创世工具: {genesis_tool}")

    next_nonce = 1
    current_index = 0

    try:
        tracker, _, current_index = start_cluster(cluster, 0, "启动")

        # ---- scenario 1 -------------------------------------------------
        log("")
        log(f"=== 场景 1: {args.ops1} 个随机 update/delete ===")
        expire_index = current_index + args.ops1 + 100000
        requests = build_requests(rng, args.ops1, next_nonce, expire_index, args.keyspace)
        next_nonce += args.ops1
        tracker = LeaderTracker(cluster)
        target_index, _ = feed_operations(cluster, tracker, requests, "场景1")
        _, current_index = wait_all_synchronized(cluster, target_index, label="场景1")
        log(f"[场景1] 所有节点已同步到 index={current_index}，停止节点并对比 RocksDB")
        stop_all_nodes(cluster)
        if not compare_all_nodes(cluster, helper, "场景1"):
            return False

        # ---- scenario 2 -------------------------------------------------
        log("")
        log("重启集群准备场景 2")
        tracker, _, current_index = start_cluster(cluster, current_index, "场景1重启")
        log("")
        log(f"=== 场景 2: {args.ops2} 个随机操作 ===")
        expire_index = current_index + args.ops2 + 100000
        requests = build_requests(rng, args.ops2, next_nonce, expire_index, args.keyspace)
        next_nonce += args.ops2
        tracker = LeaderTracker(cluster)
        target_index, _ = feed_operations(cluster, tracker, requests, "场景2")
        _, current_index = wait_all_synchronized(cluster, target_index, label="场景2")
        log(f"[场景2] 所有节点已同步到 index={current_index}，停止节点并对比 RocksDB")
        stop_all_nodes(cluster)
        if not compare_all_nodes(cluster, helper, "场景2"):
            return False

        # ---- scenario 3 -------------------------------------------------
        log("")
        log("重启集群准备场景 3")
        tracker, _, current_index = start_cluster(cluster, current_index, "场景2重启")
        log("")
        log(f"=== 场景 3: {args.ops3} 个随机操作，中途随机 kill 1 个节点 ===")
        expire_index = current_index + args.ops3 + 100000
        requests = build_requests(rng, args.ops3, next_nonce, expire_index, args.keyspace)
        next_nonce += args.ops3
        tracker = LeaderTracker(cluster)
        kill_ratio = rng.uniform(0.2, 0.6)
        kill_spec = {"ratio": kill_ratio, "rng": rng, "index": args.kill_index}
        log(f"[场景3] kill 计划: 已完成约 {kill_ratio * 100:.0f}% 时触发")
        target_index, killed_node = feed_operations(
            cluster, tracker, requests, "场景3", kill_spec=kill_spec
        )
        if killed_node is None:
            raise TestError("场景3没有节点被 kill")
        log(
            f"[场景3] 被 kill 节点: [{killed_node['index']}]，"
            f"灌入结束 leader=[{tracker.current['index']}]"
        )

        restart_killed_node(cluster, killed_node)
        _, current_index = wait_all_synchronized(
            cluster, target_index, timeout=SYNC_WAIT_TIMEOUT_SECONDS, label="场景3恢复"
        )
        log(f"[场景3] 被 kill 节点已追平，所有节点 index={current_index}")
        stop_all_nodes(cluster)
        if not compare_all_nodes(cluster, helper, "场景3"):
            return False

        log("")
        log("全部场景通过")
        return True
    finally:
        try:
            stop_all_nodes(cluster)
        except Exception as err:
            log(f"清理节点时出错: {err}")


def main():
    args = parse_args()
    root = os.path.abspath(args.work_dir)
    try:
        ok = run(args)
    except TestError as err:
        log(f"错误: {err}")
        ok = False
    except KeyboardInterrupt:
        log("已中断")
        ok = False
    finally:
        kill_pids(collect_root_pids(root))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
