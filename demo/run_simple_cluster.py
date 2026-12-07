#!/usr/bin/env python3
"""Orchestrate and interactively manage a simple_node cluster.

The root directory is fixed to simple_cluster_env under the CWD:

    simple_cluster_env/
        cluster.json                 cluster metadata (binary path, ports, node table, next nonce)
        <node_id>/                   dir name = hexlify(sha256(compressed pubkey)), the NodeId
            key.bin                  32-byte secp256k1 private key
            yyraft.sock              this node's HTTP unix socket
            node.pid                 this node's PID
            node.log                 this node's stdout/stderr
            peer_db.json             the p2p neighbour db
            data/                    raft run dir (segment/ and journal_uc/ are created by the node itself)

A node's socket uses the relative path yyraft.sock: sun_path in a unix socket is only 108 bytes and
node_id is 64 characters, so an absolute path easily runs over the limit. The child's cwd is its own
directory and the script also connects with the root as cwd, so both sides resolve to the same file.

Depends only on the standard library plus cryptography (deriving the compressed pubkey from the private key is what makes the NodeId computable).

Menu 15 simulates a network partition between the running nodes. Each node is started inside its own cgroup and
a small iptables chain (or an nftables table) blocks the forbidden node-to-node pairs by sender cgroup, so the
policy only ever touches this cluster's traffic on 127.0.0.1.
"""

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import socket
import string
import subprocess
import sys
import threading
import time
import unicodedata

try:
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:
    sys.exit("缺少依赖: 请先安装 cryptography (pip3 install cryptography)")

ROOT_NAME = "simple_cluster_env"
CONFIG_NAME = "cluster.json"
SOCK_NAME = "yyraft.sock"
PID_NAME = "node.pid"
LOG_NAME = "node.log"
GENESIS_TOOL_NAME = "make_genesis"
# every node appends its applied user ops to <node_dir>/user/data; in steady state the file is
# byte-identical across nodes, which is what menu 14 checks
USER_DIR_NAME = "user"
USER_FILE_NAME = "data"

DEFAULT_PORT_BASE = 7100
BOOT_TIMEOUT_SECONDS = 15.0
HTTP_TIMEOUT_SECONDS = 5.0
# the code /raft/get_tx answers when the index is absent, i.e. ErrCode::NotFound: that means this node
# has no such record, so the comparison may skip it. Any other code (IOError, DataCorrupt) means the node could not answer, which must not be treated as a skip
ERR_NOT_FOUND = 3
# how many lines of each anomaly class a consistency check prints at most; the rest is only counted
MAX_REPORT_ITEMS = 20
# while feeding concurrently a single request queues waiting for the leader to persist, and 5s is not enough
FLOOD_REQUEST_TIMEOUT_SECONDS = 30.0
# content of each op: a 20-byte random string. encoded is an opaque string to a node, simple_node hands it
# straight to UserNode::apply(encoded), so only the byte count is stated here, never an encoding
OP_CONTENT_BYTES = 20
OP_ALPHABET = string.ascii_letters + string.digits

# ---- simulated network partition -------------------------------------------
# every node listens on 0.0.0.0 and reaches its peers at 127.0.0.1, so on loopback the sender cannot be
# told apart by source address. each node is therefore started inside its own cgroup and the rules match
# "this node's sockets -> those peers' ports": without that, a line (0-1-2) cannot be told from a full mesh
CGROUP_ROOT = "/sys/fs/cgroup"
TOPO_FULL = "full"
TOPO_LINE = "line"
TOPO_STAR = "star"
TOPO_CUSTOM = "custom"
# tcp-reset: the link dies on the spot and the peer redials. drop: silent blackhole, nothing dies until the heartbeat times out
TOPO_MODE_REJECT = "reject"
TOPO_MODE_DROP = "drop"
SUDO_OK = None


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def fail(message):
    print(f"错误: {message}")
    sys.exit(1)


def derive_identity(seckey):
    """derive the 33-byte compressed pubkey from a 32-byte private key, plus the sha256 that serves as the NodeId."""
    scalar = int.from_bytes(seckey, "big")
    if scalar == 0:
        raise ValueError("私钥标量不能为 0")
    private_key = ec.derive_private_key(scalar, ec.SECP256K1())
    numbers = private_key.public_key().public_numbers()
    prefix = b"\x02" if numbers.y % 2 == 0 else b"\x03"
    pubkey = prefix + numbers.x.to_bytes(32, "big")
    return pubkey, hashlib.sha256(pubkey).digest()


def find_binary(explicit):
    candidates = [explicit] if explicit else [
        "build/demo/simple_node",
        "build/simple_node",
        "demo/simple_node",
        "simple_node",
    ]
    for candidate in candidates:
        path = os.path.abspath(candidate)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    fail("找不到 simple_node，请用 --binary 指定路径")


def find_genesis_tool(binary):
    # same build tree as simple_node: build/demo/simple_node -> build/tools/make_genesis
    sibling = os.path.abspath(os.path.join(os.path.dirname(binary), "..", "tools", GENESIS_TOOL_NAME))
    candidates = [
        sibling,
        "build/tools/make_genesis",
        "build/make_genesis",
        "tools/make_genesis",
    ]
    for candidate in candidates:
        path = os.path.abspath(candidate)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    # a missing tool does not affect starting or querying, it only makes the create-genesis entry unusable
    return None


def port_is_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def process_alive(pid):
    if not pid:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False

    # a process that exited but was not yet waited on by its parent is a zombie: kill(pid, 0) still succeeds
    # although it no longer runs. Stopping the cluster without telling these apart reports stopped as not-exited
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as handle:
            state = handle.read().rsplit(")", 1)[-1].split()[0]
    except (OSError, IndexError):
        return True
    return state != "Z"


def read_pid_file(path):
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return int(handle.read().strip())
    except (OSError, ValueError):
        return None


def render_table(headers, rows):
    widths = [len(header) for header in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))

    line = "  ".join(header.ljust(widths[i]) for i, header in enumerate(headers))
    print(line)
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))


def short(text, keep=8):
    return text[:keep] if text else "-"


def shorten(text, keep=100):
    """truncate a long string for reporting, with an ellipsis when it exceeds the limit."""
    text = str(text)
    return text if len(text) <= keep else text[:keep] + "..."


def ask_positive_int(prompt):
    """read a positive integer; empty input, non-numeric or <=0 all count as giving up."""
    text = input(prompt).strip()
    if not text:
        print("没有输入，放弃")
        return None
    try:
        value = int(text)
    except ValueError:
        print(f"不是整数: {text}")
        return None
    if value <= 0:
        print("必须大于 0")
        return None
    return value


def random_op_content():
    """generate OP_CONTENT_BYTES characters drawn from OP_ALPHABET.

    ask the kernel for all the bytes at once and then map them, rather than secrets.choice per character: the
    latter costs a getrandom(2) for every character, so 20 characters are 20 syscalls, which while feeding
    transactions is dearer than the HTTP itself (measured at just over a third of the client CPU). The distribution bias from taking the modulus is meaningless for op content.
    """
    return "".join(OP_ALPHABET[b % len(OP_ALPHABET)]
                   for b in secrets.token_bytes(OP_CONTENT_BYTES))


def ensure_sudo():
    """make sure a later sudo needs no password; returns whether it worked.

    only nft/iptables/ss and moving a node into its cgroup want root, and sudo keeps a timestamp, so the
    password (when the machine asks for one) is read once here and reused afterwards.
    """
    global SUDO_OK
    if SUDO_OK:
        return True
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
        SUDO_OK = True
        return True
    print("拓扑控制需要 root 权限（nftables / ss / cgroup），请输入 sudo 密码:")
    try:
        subprocess.run(["sudo", "-v"])
    except OSError as err:
        print(f"sudo 不可用: {err}")
        return False
    SUDO_OK = subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
    if not SUDO_OK:
        print("sudo 仍然拿不到权限，拓扑控制不可用")
    return SUDO_OK


def sudo_available():
    """whether sudo already works without a password, i.e. a timestamp is live. never prompts."""
    try:
        return subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
    except OSError:
        return False


def sudo_run(argv, allow_fail=False):
    """run argv as root; None means sudo itself was unavailable, otherwise the completed process."""
    if not ensure_sudo():
        return None
    try:
        result = subprocess.run(["sudo", "-n"] + list(argv), capture_output=True, text=True)
    except OSError as err:
        print(f"命令启动失败: {argv[0]}: {err}")
        return None
    if result.returncode != 0 and not allow_fail:
        print(f"命令失败: {' '.join(argv)}: {(result.stderr or result.stdout).strip()}")
    return result


def topology_tag(root):
    """a stable per-cluster tag, so the same cluster directory always gets the same table and cgroups."""
    return hashlib.sha256(os.path.abspath(root).encode()).hexdigest()[:8]


def normalize_pair(a, b):
    return (a, b) if a < b else (b, a)


def allowed_pairs(indexes, kind, hub=None, custom=None):
    """the node pairs that may talk to each other, every pair normalised so that a < b."""
    if kind == TOPO_FULL:
        return {normalize_pair(a, b) for a in indexes for b in indexes if a < b}
    if kind == TOPO_LINE:
        ordered = sorted(indexes)
        return {normalize_pair(a, b) for a, b in zip(ordered, ordered[1:])}
    if kind == TOPO_STAR:
        return {normalize_pair(hub, b) for b in indexes if b != hub}
    return {normalize_pair(a, b) for a, b in (custom or []) if a != b}


def cgroup_self_path():
    """the cgroup v2 directory this process runs in, taken from /proc/self/cgroup."""
    try:
        with open("/proc/self/cgroup", "r", encoding="utf-8") as handle:
            for line in handle:
                fields = line.strip().split(":", 2)
                if len(fields) == 3 and fields[0] == "0":
                    return os.path.join(CGROUP_ROOT, fields[2].lstrip("/"))
    except OSError:
        return None
    return None


def pick_cgroup_parent():
    """a cgroup directory this user may create children in.

    our own cgroup comes first, but a login session sits in a root owned scope, so the usual answer is
    the user service directory systemd hands to the session.
    """
    candidates = []
    own = cgroup_self_path()
    if own:
        candidates.append(own)
    candidates.append(os.path.join(CGROUP_ROOT, "user.slice", f"user-{os.getuid()}.slice",
                                   f"user@{os.getuid()}.service"))
    for candidate in candidates:
        if os.path.isdir(candidate) and os.access(candidate, os.W_OK):
            return candidate
    return None


def cgroup_wrap_command(procs_path, command):
    """prefix command with a wrapper that moves itself into the cgroup and then execs the real command.

    $$ survives exec, so the pid file, SIGTERM and process_alive keep working unchanged, and the move
    happens before the process can create a single socket: there is no window in which the node's sockets
    end up outside the cgroup the rules name. writing cgroup.procs needs access to the source cgroup as
    well, which a session scope does not grant, hence the sudo fallback in the middle.
    """
    # both halves are quiet on failure: launch_node reports a node that did not make it into its cgroup, and a
    # stray sudo complaint in node.log would only be noise
    script = ('p="$1"; shift; '
              'printf %s "$$" 2>/dev/null > "$p" || printf %s "$$" | sudo -n tee "$p" >/dev/null 2>&1; '
              'exec "$@"')
    return ["/bin/sh", "-c", script, "sh", procs_path] + list(command)


class UnixHTTPConnection(http.client.HTTPConnection):
    """send an HTTP request over a unix socket."""

    def __init__(self, sock_path, timeout=HTTP_TIMEOUT_SECONDS):
        super().__init__("localhost", timeout=timeout)
        self._sock_path = sock_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._sock_path)
        self.sock = sock


def http_json(sock_path, method, path, payload=None, timeout=HTTP_TIMEOUT_SECONDS):
    conn = UnixHTTPConnection(sock_path, timeout)
    try:
        body = None if payload is None else json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        return response.status, (json.loads(raw) if raw else None)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# cluster
# ---------------------------------------------------------------------------

class Cluster:
    def __init__(self, root, binary, port_base, count, genesis_tool=None):
        self.root = root              # absolute path
        self.binary = binary          # absolute path
        self.port_base = port_base
        self.count = count
        self.genesis_tool = genesis_tool  # absolute path, None when the tool is not found
        self.config_path = os.path.join(root, CONFIG_NAME)
        self.meta = None
        # where the per-node cgroups hang; "" once we know they cannot be created here
        self.cgroup_root = None

    # ---- metadata ---------------------------------------------------------

    def load(self):
        if not os.path.isfile(self.config_path):
            return None
        with open(self.config_path, "r", encoding="utf-8") as handle:
            return json.load(handle)

    def save(self):
        with open(self.config_path, "w", encoding="utf-8") as handle:
            json.dump(self.meta, handle, indent=2)
            handle.write("\n")

    def provision(self, reset):
        os.makedirs(self.root, exist_ok=True)

        existing = self.load()
        if existing and reset:
            # node processes are only stopped through menu item 10. Removing directories here would turn a running
            # node into an orphan with no cwd and leave a socket nobody can connect to, so refuse while a process lives
            running = []
            for node in existing["nodes"]:
                pid = read_pid_file(os.path.join(self.root, node["node_id"], PID_NAME))
                if process_alive(pid):
                    running.append((node["index"], pid))
            if running:
                detail = ", ".join(f"[{index}] pid {pid}" for index, pid in running)
                fail(f"还有节点在运行（{detail}）；先运行本脚本用菜单 10 停掉，再 --reset")

            try:
                answer = input(f"{self.root} 已存在 {existing['count']} 个节点，删除并重建？输入 yes 确认: ")
            except (EOFError, KeyboardInterrupt):
                print()
                fail("已取消")
            if answer.strip() != "yes":
                fail("已取消")
            shutil.rmtree(self.root)
            os.makedirs(self.root, exist_ok=True)
            existing = None

        if existing:
            if existing["count"] != self.count:
                fail(f"已有集群是 {existing['count']} 个节点，与本次的 {self.count} 不一致；"
                     f"用 --reset 重建，或者删掉 {self.root}")
            for node in existing["nodes"]:
                key_path = os.path.join(self.root, node["node_id"], "key.bin")
                if not os.path.isfile(key_path):
                    fail(f"节点目录缺少私钥: {key_path}")
            existing["binary"] = self.binary
            existing["port_base"] = self.port_base
            self.meta = existing
            self.save()
            print(f"复用已有集群: {self.root} ({self.count} 个节点)")
            return

        nodes = []
        used_ports = set()
        for index in range(self.count):
            seckey = os.urandom(32)
            pubkey, node_id = derive_identity(seckey)
            node_id_hex = node_id.hex()

            port = self.port_base + index
            while port in used_ports or not port_is_free(port):
                port += 1
            used_ports.add(port)

            node_dir = os.path.join(self.root, node_id_hex)
            os.makedirs(os.path.join(node_dir, "data"), exist_ok=True)
            with open(os.path.join(node_dir, "key.bin"), "wb") as handle:
                handle.write(seckey)

            nodes.append({
                "index": index,
                "node_id": node_id_hex,
                "pubkey": pubkey.hex(),
                "port": port,
            })

        self.meta = {
            "version": 1,
            "count": self.count,
            "binary": self.binary,
            "port_base": self.port_base,
            "next_nonce": 1,
            "nodes": nodes,
        }
        self.save()

        print(f"新建集群: {self.root}")
        for node in nodes:
            print(f"  [{node['index']}] node_id={node['node_id']}")
            print(f"      pubkey ={node['pubkey']}")
            print(f"      port   ={node['port']}")

    # ---- paths --------------------------------------------------------------

    def nodes(self):
        return self.meta["nodes"]

    def node_dir(self, node):
        return os.path.join(self.root, node["node_id"])

    def sock_path(self, node):
        # relative to the root: the script's cwd is the root, which keeps the absolute path under the sun_path limit
        return os.path.join(node["node_id"], SOCK_NAME)

    def pid_path(self, node):
        return os.path.join(self.node_dir(node), PID_NAME)

    def user_file_path(self, node):
        return os.path.join(self.node_dir(node), USER_DIR_NAME, USER_FILE_NAME)

    def read_user_file(self, node):
        """return (path, exists, data) for a node's user file; data is b'' when it is absent or empty."""
        path = self.user_file_path(node)
        if not os.path.isfile(path):
            return path, False, b""
        try:
            with open(path, "rb") as handle:
                return path, True, handle.read()
        except OSError as err:
            return path, True, err

    def read_pid(self, node):
        return read_pid_file(self.pid_path(node))

    # ---- processes ----------------------------------------------------------

    def launch_node(self, node):
        """start the node process and write its pid file; the caller guarantees it is not currently running."""
        nodes = self.nodes()
        node_dir = self.node_dir(node)
        os.makedirs(os.path.join(node_dir, "data"), exist_ok=True)

        command = [
            self.binary,
            "--port", str(node["port"]),
            "--seckey-file", "key.bin",
            "--http-sock-file", SOCK_NAME,
            "--peer-db-file", "peer_db.json",
        ]
        for other in nodes:
            # each pair is only dialled by the lower-numbered side: both dialling the same peer at once trips the
            # duplicate-connection detection, each side then cleans one up and nothing is left
            if other["index"] > node["index"]:
                command += ["--initial-peer", f"127.0.0.1:{other['port']}"]

        # the node has to be inside its own cgroup before it opens the first socket, see cgroup_wrap_command
        procs_path = self.cgroup_procs(node["index"])
        if procs_path:
            command = cgroup_wrap_command(procs_path, command)
            if not sudo_available():
                print(f"提示: 现在没有有效的 sudo 授权，节点 [{node['index']}] 这次会留在登录 cgroup 里；"
                      "拓扑规则只认节点自己的 cgroup，要用拓扑的话先 sudo -v 再重启该节点（菜单 11 → 6）")

        log_path = os.path.join(node_dir, LOG_NAME)
        log_handle = open(log_path, "ab")
        try:
            process = subprocess.Popen(
                command,
                cwd=node_dir,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        finally:
            log_handle.close()

        with open(self.pid_path(node), "w", encoding="utf-8") as handle:
            handle.write(f"{process.pid}\n")

        if procs_path:
            self.warn_if_outside_cgroup(node)

        return process.pid

    def start(self):
        nodes = self.nodes()
        started = []
        already = []

        for node in nodes:
            pid = self.read_pid(node)
            if process_alive(pid):
                already.append((node, pid))
                continue

            pid = self.launch_node(node)
            started.append(node)
            print(f"[{node['index']}] 启动 pid {pid}，port {node['port']}")

        if already:
            print("已在运行: " + ", ".join(f"[{node['index']}] pid {pid}" for node, pid in already))
        if not started:
            print("没有需要启动的节点")

        # already-running ones are waited on too: starting everything has to be able to answer are they all up now
        if self.wait_until_ready(nodes):
            print(f"全部 {len(nodes)} 个节点已就绪")

    def start_one(self):
        node = self.pick_node()
        if not node:
            print("已取消")
            return

        pid = self.read_pid(node)
        if process_alive(pid):
            print(f"[{node['index']}] 已在运行，pid {pid}，忽略")
            return

        pid = self.launch_node(node)
        print(f"[{node['index']}] 启动 pid {pid}，port {node['port']}")
        if self.wait_until_ready([node]):
            print(f"[{node['index']}] 已就绪")

    def wait_until_ready(self, nodes):
        """wait until every inbound node answers /raft/status; returns whether all of them came up."""
        pending = {node["node_id"]: node for node in nodes}
        failed = []
        deadline = time.time() + BOOT_TIMEOUT_SECONDS

        while pending and time.time() < deadline:
            for node_id in list(pending):
                node = pending[node_id]
                pid = self.read_pid(node)
                if not process_alive(pid):
                    print(f"[{node['index']}] 进程已退出，日志末尾:")
                    self.tail_log(node, 5)
                    failed.append(node)
                    del pending[node_id]
                    continue
                try:
                    status, _ = http_json(self.sock_path(node), "GET", "/raft/status", timeout=1.0)
                except (OSError, http.client.HTTPException):
                    continue
                if status == 200:
                    print(f"[{node['index']}] 就绪")
                    del pending[node_id]
            if pending:
                time.sleep(0.2)

        if pending:
            for node in pending.values():
                print(f"[{node['index']}] 在 {BOOT_TIMEOUT_SECONDS:.0f} 秒内没有响应，日志末尾:")
                self.tail_log(node, 5)

        return not pending and not failed

    def tail_log(self, node, lines):
        path = os.path.join(self.node_dir(node), LOG_NAME)
        if not os.path.isfile(path):
            print("  (没有日志)")
            return
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            content = handle.readlines()
        for line in content[-lines:]:
            print(f"  {line.rstrip()}")

    def stop_all(self):
        for node in self.nodes():
            pid = self.read_pid(node)
            if not process_alive(pid):
                continue
            try:
                os.kill(pid, signal.SIGTERM)
                print(f"[{node['index']}] 已发送 SIGTERM 给 pid {pid}")
            except OSError as err:
                print(f"[{node['index']}] 停止失败: {err}")

    def stop_node(self, node, timeout=5.0):
        """stop one node and wait for it to really exit; the other nodes are unaffected."""
        pid = self.read_pid(node)
        if not process_alive(pid):
            print(f"[{node['index']}] 没有在运行")
            return
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError as err:
            print(f"[{node['index']}] 停止失败: {err}")
            return
        print(f"[{node['index']}] 已发送 SIGTERM 给 pid {pid}")

        deadline = time.time() + timeout
        while time.time() < deadline and process_alive(pid):
            time.sleep(0.2)
        if process_alive(pid):
            print(f"[{node['index']}] 没有在 {timeout:.0f} 秒内退出（pid {pid}）")
        else:
            print(f"[{node['index']}] 已停止")

    # ---- genesis segment ----------------------------------------------------

    def create_genesis(self):
        """write an index-0 segment for the chosen node, so it has an initial state to load.

        every node's genesis segment is identical, so writing one node is enough and the rest sync it from peers once they start.
        """
        if not self.genesis_tool:
            print(f"找不到 {GENESIS_TOOL_NAME}，请先构建:")
            print("  cmake -S . -B build && cmake --build build --target make_genesis")
            return

        nodes = self.nodes()

        running = [node for node in nodes if process_alive(self.read_pid(node))]
        if running:
            print("还有节点在运行，先停掉（菜单 10）再重建创世段:")
            for node in running:
                print(f"  [{node['index']}] pid {self.read_pid(node)}")
            return

        # the genesis witness set has to be odd, and the leader is part of it
        if len(nodes) % 2 == 0:
            print(f"节点数是偶数（{len(nodes)}），而创世段的见证者必须是奇数；")
            print("请用奇数个节点（例如 3 或 5）启动这个集群")
            return

        leader = nodes[0]
        witnesses = ",".join(node["pubkey"] for node in nodes)
        # SegmentHelper::segment_dir_name(0): segment_ plus a 20-digit decimal index
        segment_name = "segment_00000000000000000000"

        print("节点列表（已有创世段的节点会标出来）:")
        for node in nodes:
            has_segment = os.path.isdir(os.path.join(self.node_dir(node), "data", "segment", segment_name))
            print(f"  {node['index']}) {short(node['node_id'], 16)}  port={node['port']}"
                  f"  {'已有创世段' if has_segment else ''}")

        answer = input(f"给哪些节点创建创世段？（默认 {leader['index']}，多个用逗号隔开）: ")
        if answer.strip():
            targets = self.pick_nodes(answer)
            if targets is None:
                return
        else:
            targets = [leader]

        print(f"leader    [{leader['index']}] {leader['pubkey']}")
        print(f"witnesses {len(nodes)} 个")
        print(f"写入节点  {', '.join(str(node['index']) for node in targets)}")

        existing = [
            node for node in targets
            if os.path.isdir(os.path.join(self.node_dir(node), "data", "segment", segment_name))
        ]
        if existing:
            print(f"{len(existing)} 个选中的节点已经有创世段（连同目录下的其它数据）")
            answer = input("删除各自的 data/ 后重建？[y/N] ").strip().lower()
            if answer != "y":
                print("已取消")
                return

        for node in targets:
            data_dir = os.path.join(self.node_dir(node), "data")
            if os.path.isdir(data_dir):
                shutil.rmtree(data_dir)
            os.makedirs(data_dir)

            command = [
                self.genesis_tool,
                "--data-dir", data_dir,
                "--leader", leader["pubkey"],
                "--witness", witnesses,
            ]
            result = subprocess.run(command, capture_output=True, text=True)
            if result.returncode != 0:
                detail = (result.stderr or result.stdout).strip()
                print(f"[{node['index']}] 生成失败: {detail}")
                return
            print(f"[{node['index']}] 创世段已写入 data/segment/{segment_name}")

        print(f"完成：{len(targets)} 个节点有了创世段")
        missing = [node for node in nodes if node not in targets]
        if missing:
            # this is not a limit of the script: an empty node cannot currently fetch the index-0 segment.
            # raft.cpp choose_peer_to_fetch_segment() requires largest_segment_index > 0, and a node holding only the
            # genesis segment has exactly 0 there, so it can never be chosen as the peer to fetch from
            print(f"注意：{', '.join(str(node['index']) for node in missing)} 号节点没有创世段。")
            print("      当前实现里空节点会停在未初始化状态（FetchSegmentForEmptySegmentManager 选不到")
            print("      index 0 的对端），需要的话给它们也写一份创世段")

    # ---- queries ------------------------------------------------------------

    def status(self, node, timeout=HTTP_TIMEOUT_SECONDS):
        return http_json(self.sock_path(node), "GET", "/raft/status", timeout=timeout)

    def p2p_status(self, node, timeout=HTTP_TIMEOUT_SECONDS):
        return http_json(self.sock_path(node), "GET", "/p2p/status", timeout=timeout)

    def find_leader(self):
        """returns (node, raft_status_body); (None, None) when there is no initialised leader."""
        for node in self.nodes():
            try:
                status, body = self.status(node, timeout=2.0)
            except (OSError, http.client.HTTPException):
                continue
            if status != 200 or not body:
                continue
            data = body.get("data") or {}
            state = data.get("state") or {}
            if state.get("initialized") and state.get("leader") == data.get("pubkey"):
                return node, body
        return None, None

    def pick_node(self):
        nodes = self.nodes()
        print("节点列表:")
        for node in nodes:
            print(f"  {node['index']}) node_id={short(node['node_id'], 16)}  pubkey={short(node['pubkey'], 16)}"
                  f"  port={node['port']}")
        answer = input("选择节点（序号或 node_id 前缀）: ").strip()
        if not answer:
            return None
        return self.match_node(answer)

    def match_node(self, token):
        for node in self.nodes():
            if token == str(node["index"]):
                return node
        for node in self.nodes():
            if node["node_id"].startswith(token):
                return node
        return None

    def pick_nodes(self, answer):
        """parse "0,2" or "0 2" into a node list; returns None on any unrecognised entry other than empty ones."""
        picked = []
        for token in answer.replace(" ", ",").split(","):
            token = token.strip()
            if not token:
                continue
            node = self.match_node(token)
            if not node:
                print(f"没有匹配的节点: {token}")
                return None
            if node not in picked:
                picked.append(node)
        if not picked:
            print("没有选择任何节点")
            return None
        return picked

    # ---- menu actions -----------------------------------------------------

    def show_all(self):
        headers = ["IDX", "NODE", "PORT", "PID", "STATE", "INIT", "LEADER", "WIT",
                   "INDEX", "HEARTBEAT", "CACHE", "SEGMENTS", "PEERS"]
        rows = []
        initialized_count = 0

        for node in self.nodes():
            pid = self.read_pid(node)
            alive = process_alive(pid)
            body = None
            if alive:
                try:
                    status, body = self.status(node, timeout=2.0)
                    if status != 200:
                        body = None
                except (OSError, http.client.HTTPException):
                    body = None

            if not alive:
                state_label = "DEAD"
            elif body is None:
                state_label = "NOSOCK"
            else:
                state_label = "RUN"

            data = (body or {}).get("data") or {}
            state = data.get("state") or {}
            initialized = bool(state.get("initialized"))
            if initialized:
                initialized_count += 1

            pubkey = data.get("pubkey", "")
            is_witness = pubkey in (state.get("witnesses") or [])

            # the leader is only reported once the state machine is set up; the table only carries a
            # prefix, the full 66 hex chars are available through menu 2
            leader = state.get("leader") or ""
            if not leader:
                leader_text = "-"
            elif leader == pubkey:
                leader_text = f"{short(leader, 6)} (self)"
            else:
                leader_text = short(leader, 6)

            heartbeat = data.get("leader_hb") or {}
            if heartbeat.get("timestamp"):
                stamp = time.strftime("%H:%M:%S", time.localtime(heartbeat["timestamp"] / 1000.0))
                heartbeat_text = f"{stamp}@{short(heartbeat.get('signer', ''), 6)}"
            else:
                heartbeat_text = "-"

            # <entries>/<smallest_index>-<largest_index>: the entry count alone does not say which
            # window of the log the cache is holding
            cache = data.get("cache") or {}
            smallest = cache.get("smallest_index")
            largest = cache.get("largest_index")
            if smallest is None or largest is None:
                cache_window = "-"
            else:
                cache_window = f"{smallest}-{largest}"
            cache_text = f"{cache.get('size', 0)}/{cache_window}"

            # a segment's window runs from the snapshot it starts at to its journal's last index;
            # the newest segment is the one being written to, so it is the one the table carries
            segment_list = (data.get("segments") or {}).get("segments") or []
            if not segment_list:
                segments_text = "-"
            else:
                latest = max(segment_list, key=lambda item: item.get("index") or 0)
                snapshot_index = latest.get("index")
                last_index = (latest.get("journal") or {}).get("last_index")
                head = snapshot_index if snapshot_index is not None else "-"
                # a segment whose journal is not open yet has no upper end to report
                segments_text = f"{head}-{last_index if last_index is not None else '?'}"

            rows.append([
                node["index"],
                short(node["node_id"]),
                node["port"],
                pid if alive else "-",
                state_label,
                "yes" if initialized else "no",
                leader_text,
                "yes" if is_witness else "-",
                state.get("index", "-"),
                heartbeat_text,
                cache_text,
                segments_text,
                len(data.get("peers") or []),
            ])

        render_table(headers, rows)

        if initialized_count == 0:
            print()
            print("提示: 所有节点都还没有初始化。simple_node 没有创世段的自举入口，")
            print("      节点会停在等待快照的状态，不会产生 leader 或心跳。")

    def show_one(self):
        node = self.pick_node()
        if not node:
            return

        try:
            status, body = self.status(node)
        except (OSError, http.client.HTTPException) as err:
            print(f"请求失败: {err}")
            return
        if status != 200 or not body:
            print(f"节点没有返回状态: HTTP {status}")
            return

        data = body.get("data") or {}
        state = data.get("state") or {}
        heartbeat = data.get("leader_hb") or {}
        cache = data.get("cache") or {}
        witnesses = state.get("witnesses") or []

        print()
        print(f"== 节点 [{node['index']}] {node['node_id']} ==")
        print(f"pubkey          : {data.get('pubkey')}")
        print(f"port            : {node['port']}")
        print(f"initialized     : {state.get('initialized')}")
        print(f"applied index   : {state.get('index')}")
        print(f"leader          : {state.get('leader')}")
        print(f"is leader       : {state.get('initialized') and state.get('leader') == data.get('pubkey')}")
        print(f"is witness      : {data.get('pubkey') in witnesses}")
        print(f"witnesses       : {len(witnesses)} ({','.join(witnesses) if witnesses else '-'})")
        print(f"leader_hb       : index={heartbeat.get('index')} ts={heartbeat.get('timestamp')}"
              f" signer={heartbeat.get('signer')}")
        print(f"cache           : size={cache.get('size')} smallest={cache.get('smallest_index')}"
              f" largest={cache.get('largest_index')} pending_sigs={cache.get('pending_signatures')}")

        peers = data.get("peers") or []
        print()
        print(f"== peers ({len(peers)}) ==")
        if peers:
            rows = []
            for peer in peers:
                rows.append([
                    short(peer.get("node_id", "")),
                    peer.get("largest_applied_index"),
                    short((peer.get("leader_hb_they_advertised") or {}).get("signer") or "", 6),
                    peer.get("tx_we_advertised"),
                    peer.get("tx_they_advertised"),
                    peer.get("tx_sigs_we_advertised"),
                    peer.get("tx_sigs_they_advertised"),
                    peer.get("tx_they_want"),
                ])
            render_table(["NODE", "APPLIED", "HB_SIGNER", "TX_W", "TX_T", "SIG_W", "SIG_T", "TX_WANT"], rows)
            print()
            print("peer 明细（原始 JSON）:")
            print(json.dumps(peers, indent=2, ensure_ascii=False))
        else:
            print("(没有 peer)")

        segments = data.get("segments") or {}
        segment_list = segments.get("segments") or []
        print()
        print(f"== segments ({len(segment_list)}) ==")
        print(f"segment_gap={segments.get('segment_gap')} preserve_count={segments.get('preserve_count')}"
              f" preserve_seconds={segments.get('preserve_seconds')}")
        if segment_list:
            rows = []
            for segment in segment_list:
                journal = segment.get("journal") or {}
                rows.append([
                    segment.get("index"),
                    segment.get("pin_cnt"),
                    segment.get("reserve_until"),
                    len(segment.get("snapshot_files") or []),
                    journal.get("first_index"),
                    journal.get("last_index"),
                    journal.get("pin_cnt"),
                ])
            render_table(["INDEX", "PIN", "RESERVE_UNTIL", "SNAP_FILES", "J_FIRST", "J_LAST", "J_PIN"], rows)
            print()
            print("segment 明细（原始 JSON）:")
            print(json.dumps(segment_list, indent=2, ensure_ascii=False))
        else:
            print("(没有 segment)")

        try:
            p2p_code, p2p_body = self.p2p_status(node)
            if p2p_code == 200 and p2p_body:
                p2p_data = p2p_body.get("data") or {}
                print()
                print("== p2p ==")
                print(json.dumps(p2p_data, indent=2, ensure_ascii=False))
        except (OSError, http.client.HTTPException):
            pass

    def get_tx(self):
        """query the transaction at a given index and print the tx string form the node hands back."""
        node = self.pick_node()
        if not node:
            print("已取消")
            return

        index = ask_positive_int("要查询的交易 index（从 1 开始）: ")
        if index is None:
            return

        try:
            status, response = http_json(self.sock_path(node), "POST", "/raft/get_tx",
                                         {"index": index}, timeout=10.0)
        except (OSError, http.client.HTTPException) as err:
            print(f"请求失败: {err}")
            return

        if status != 200 or not response or response.get("status") != "ok":
            response = response or {}
            print(f"查询失败: {response.get('message') or f'HTTP {status}'}")
            if "code" in response:
                print(f"  code={response['code']}")
            print("提示: 节点可能还没同步到这条记录，或它已被快照回收；换一个节点或换 index 再试")
            return

        data = response.get("data") or {}
        print(f"[{node['index']}] index={data.get('index')} {data.get('tx')}")

    def fetch_tx(self, node, index, timeout=HTTP_TIMEOUT_SECONDS):
        """ask one node for the transaction at index, reporting the three outcomes separately.

        ("ok", tx)          the node holds this record
        ("missing", reason) the node answered that it has none: not synced yet, or reclaimed by a snapshot
        ("failed", reason)  the request never landed, or the error the node gave cannot count as "none"
        """
        try:
            status, response = http_json(self.sock_path(node), "POST", "/raft/get_tx",
                                         {"index": index}, timeout=timeout)
        except (OSError, http.client.HTTPException) as err:
            return "failed", f"{type(err).__name__}: {err}"

        response = response or {}
        if status == 200 and response.get("status") == "ok":
            tx = (response.get("data") or {}).get("tx")
            if isinstance(tx, str):
                return "ok", tx
            return "failed", "应答里没有 tx 字段"
        if status == 200 and response.get("code") == ERR_NOT_FOUND:
            return "missing", response.get("message") or "not found"
        return "failed", str(response.get("message") or f"HTTP {status}")

    def verify_tx_range(self):
        """compare, over every index in [start, end], whether the transactions all nodes hold are byte-identical.

        nodes may legitimately sit at different applied indexes, so one node not having this index (not synced
        yet, or reclaimed by a snapshot) is skipped and does not count as an inconsistency. A failed request is
        a different matter: the node did not answer that one, so it is listed apart and must not be merged into the skips.
        """
        start = ask_positive_int("起始 index（从 1 开始）: ")
        if start is None:
            return
        end = ask_positive_int("结束 index: ")
        if end is None:
            return
        if end < start:
            print(f"结束 index {end} 小于起始 {start}，放弃")
            return

        nodes = self.nodes()
        total = end - start + 1
        # what runs in parallel is indexes, not nodes: a node's http server is single threaded, so concurrent
        # requests to the same node only queue; what genuinely overlaps is waiting on different nodes
        if total > 200:
            answer = input(f"将查询 {total} 个 index × {len(nodes)} 个节点 = "
                           f"{total * len(nodes)} 次请求，继续吗 [y/N]: ").strip().lower()
            if answer not in ("y", "yes"):
                print("已取消")
                return

        def check_one(index):
            observed, failed = [], []
            for node in nodes:
                kind, payload = self.fetch_tx(node, index)
                if kind == "ok":
                    observed.append((node, payload))
                elif kind == "failed":
                    failed.append((node, payload))
                # "missing" means this node has no such record: skip it and keep it out of the comparison
            return index, observed, failed

        results = []
        step = max(1, total // 20)  # about 20 progress lines, so a long range does not flood the screen
        started = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, total)) as pool:
            futures = [pool.submit(check_one, index) for index in range(start, end + 1)]
            for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
                results.append(future.result())
                if done % step == 0 or done == total:
                    print(f"  已查 {done}/{total} 个 index")
        elapsed = time.time() - started
        results.sort(key=lambda item: item[0])

        match_cnt = 0
        thin_cnt = 0    # index held by exactly one node: the value agrees, but others may have reclaimed it or not synced it
        absent_cnt = 0  # no node holds it
        mismatches = []
        failures = []
        for index, observed, failed in results:
            for node, reason in failed:
                failures.append((index, node, reason))
            if not observed:
                if not failed:
                    absent_cnt += 1
                continue
            values = {tx for _, tx in observed}
            if len(values) > 1:
                mismatches.append((index, observed))
            else:
                match_cnt += 1
                if len(observed) == 1:
                    thin_cnt += 1

        print()
        if mismatches:
            print(f"== 不一致的 index: {len(mismatches)} 个 ==")
            for index, observed in mismatches[:MAX_REPORT_ITEMS]:
                print(f"index {index}:")
                for node, tx in observed:
                    print(f"  [{node['index']}] {shorten(tx)}")
            if len(mismatches) > MAX_REPORT_ITEMS:
                print(f"  ...还有 {len(mismatches) - MAX_REPORT_ITEMS} 个未打印")
            print()

        if failures:
            print(f"== 没答上来的请求: {len(failures)} 次 ==")
            for index, node, reason in failures[:MAX_REPORT_ITEMS]:
                print(f"  index {index} [{node['index']}]: {shorten(reason)}")
            if len(failures) > MAX_REPORT_ITEMS:
                print(f"  ...还有 {len(failures) - MAX_REPORT_ITEMS} 条未打印")
            print()

        print(f"index {start}..{end}: 共 {total} 条，{len(nodes)} 个节点参与，用时 {elapsed:.1f}s")
        print(f"  一致            : {match_cnt}" +
              (f"（其中 {thin_cnt} 条只有一个节点持有）" if thin_cnt else ""))
        print(f"  没有任何节点持有 : {absent_cnt}")
        print(f"  不一致          : {len(mismatches)}")
        print(f"  请求失败        : {len(failures)}")
        if mismatches:
            print("结论: 发现不一致")
        elif failures:
            print("结论: 没有发现不一致，但有请求失败，结果不完整")
        else:
            print("结论: 范围内所有节点持有的交易完全一致")

    def compare_user_files(self):
        """compare every node's user/data byte-for-byte.

        in steady state raft hands the same operations to every node in the same order, so the file
        a node writes has to be identical everywhere. a node that has not been started, or that has
        applied nothing yet, has an absent or empty file: that is not an inconsistency, it is reported
        apart so a half-set-up cluster does not read as a mismatch.
        """
        nodes = self.nodes()
        if not nodes:
            print("集群里没有节点")
            return

        entries = []  # (node, exists, data_or_err)
        for node in nodes:
            path, exists, data = self.read_user_file(node)
            entries.append((node, exists, data))

        def first_line_diff(reference, other):
            """the first line index where the two contents differ, plus both line texts, or None."""
            ref_lines = reference.splitlines()
            cur_lines = other.splitlines()
            for i in range(min(len(ref_lines), len(cur_lines))):
                if ref_lines[i] != cur_lines[i]:
                    return i, ref_lines[i], cur_lines[i]
            if len(ref_lines) != len(cur_lines):
                return min(len(ref_lines), len(cur_lines)), ref_lines, cur_lines
            return None

        # group only the readable, non-empty files by their digest; the reference is the most common one
        digests = {}
        for node, exists, data in entries:
            if exists and isinstance(data, bytes) and data:
                digests.setdefault(hashlib.sha256(data).hexdigest(), []).append(node)
        reference_hash = max(digests, key=lambda h: len(digests[h])) if digests else None
        reference_data = next(
            (data for _, exists, data in entries
             if exists and isinstance(data, bytes) and data
             and hashlib.sha256(data).hexdigest() == reference_hash),
            b"",
        ) if reference_hash else b""

        rows = []
        differing = []
        read_errors = []
        for node, exists, data in entries:
            if not isinstance(data, bytes):
                read_errors.append((node, data))
                rows.append([node["index"], "-", "-", f"读取失败: {data}"])
                continue
            if not exists:
                rows.append([node["index"], "-", "-", "文件不存在"])
                continue
            if not data:
                rows.append([node["index"], 0, "-", "空文件"])
                continue
            digest = hashlib.sha256(data).hexdigest()
            if reference_hash is None or digest == reference_hash:
                result = "一致" if reference_hash else "(无可比对基准)"
            else:
                result = "不一致"
                differing.append((node, reference_data, data))
            rows.append([node["index"], len(data), short(digest, 12), result])

        render_table(["IDX", "SIZE", "SHA256", "RESULT"], rows)

        missing = [node["index"] for node, exists, data in entries if isinstance(data, bytes) and not exists]
        empties = [node["index"] for node, exists, data in entries if isinstance(data, bytes) and exists and not data]
        if missing:
            print(f"\n文件不存在: {', '.join(str(i) for i in missing)}（节点未启动或未落任何 op）")
        if empties:
            print(f"空文件: {', '.join(str(i) for i in empties)}")
        if read_errors:
            print("读取失败:")
            for node, err in read_errors:
                print(f"  [{node['index']}] {err}")

        if differing:
            print(f"\n== 与基准不一致的节点: {len(differing)} 个（基准为出现最多的摘要 {short(reference_hash, 12)}）==")
            for node, ref, cur in differing[:MAX_REPORT_ITEMS]:
                print(f"[{node['index']}] 长度 {len(ref)} vs {len(cur)}（差 {len(cur) - len(ref)} 字节）")
                diff = first_line_diff(ref, cur)
                if diff is None:
                    print("  行内容相同，差异在行尾/字节级")
                else:
                    line_index, ref_line, cur_line = diff
                    if isinstance(ref_line, list):
                        print(f"  第 {line_index + 1} 行之后行数不同")
                    else:
                        print(f"  首个不同行 #{line_index + 1}:")
                        print(f"    基准: {shorten(ref_line.decode('utf-8', 'replace'), 80)}")
                        print(f"    本点: {shorten(cur_line.decode('utf-8', 'replace'), 80)}")
            if len(differing) > MAX_REPORT_ITEMS:
                print(f"  ...还有 {len(differing) - MAX_REPORT_ITEMS} 个未打印")

        comparable = [node for node, exists, data in entries
                      if isinstance(data, bytes) and exists and data]
        print()
        print(f"共 {len(nodes)} 个节点，{len(comparable)} 个有非空 user file。")
        if read_errors:
            print("结论: 有节点文件读取失败，结果不完整")
        elif differing:
            print("结论: 发现不一致")
        elif len(comparable) <= 1:
            print("结论: 只有一个（或没有）节点持有非空 user file，无法判断一致性")
        else:
            print("结论: 所有持有非空 user file 的节点内容完全一致")

    def switch_leader(self):
        leader, body = self.find_leader()
        if not leader:
            print("找不到已初始化的 leader（集群可能还没初始化），无法换主")
            return

        state = (body.get("data") or {}).get("state") or {}
        witnesses = sorted(state.get("witnesses") or [])
        current = state.get("leader")
        if current not in witnesses:
            print(f"当前 leader {current} 不在见证者列表里，拒绝换主")
            return

        next_leader = witnesses[(witnesses.index(current) + 1) % len(witnesses)]

        print(f"当前 leader : {current}")
        print(f"环上候选    : {next_leader}")
        answer = input("回车接受候选，或输入要换到的 pubkey（66 hex）: ").strip()
        target = answer or next_leader

        if len(target) != 66:
            print("pubkey 长度不是 66 个 hex 字符")
            return

        print(f"向节点 [{leader['index']}] 提交换主请求 -> {target}")
        try:
            status, response = http_json(self.sock_path(leader), "POST", "/raft/switch_leader",
                                         {"pubkey": target}, timeout=10.0)
        except (OSError, http.client.HTTPException) as err:
            print(f"请求失败: {err}")
            return

        print(f"HTTP {status}: {json.dumps(response, ensure_ascii=False)}")
        if response and response.get("status") == "ok":
            print("换主交易已提交（等待见证者签名后落定）")

    def submit_op(self):
        leader, body = self.find_leader()
        if not leader:
            print("找不到已初始化的 leader（集群可能还没初始化），无法提交")
            return

        state = (body.get("data") or {}).get("state") or {}
        applied = state.get("index") or 0

        encoded = input("输入要提交的 user op 字符串: ")
        if not encoded:
            print("内容为空，放弃提交")
            return

        nonce = self.meta.get("next_nonce", 1)
        expire_index = applied + 1000

        payload = {
            "nonce": nonce,
            "expire_index": expire_index,
            "encoded": encoded,
        }
        print(f"提交到节点 [{leader['index']}]: nonce={nonce} expire_index={expire_index}")

        try:
            status, response = http_json(self.sock_path(leader), "POST", "/raft/submit",
                                         payload, timeout=10.0)
        except (OSError, http.client.HTTPException) as err:
            print(f"请求失败: {err}")
            return

        print(f"HTTP {status}: {json.dumps(response, ensure_ascii=False)}")
        if response and response.get("status") == "ok":
            self.meta["next_nonce"] = nonce + 1
            self.save()

    def flood_ops(self):
        """feed a batch of user ops: total count and concurrency come from the user, op content is a 20-byte random string.

        the senders reuse connections: each connection carries a pipeline of requests whose
        responses are read back before it closes, so connect/accept/close are paid once per
        pipeline instead of once per op -- that per-op syscall cost is what capped the accept
        side. the submit queue holds at most submit_queue_max_size entries and refuses the rest
        with Busy, so the flood goes in bursts that fit the queue and each burst is drained
        before the next one starts.
        """
        leader, body = self.find_leader()
        if not leader:
            print("找不到已初始化的 leader（集群可能还没初始化），无法提交")
            return

        total = ask_positive_int("总共灌入多少个 submit 请求: ")
        if total is None:
            return
        # one sender is both enough and the fastest: connect on a unix socket returns as soon as the
        # backlog has room, so a single thread hands off pre-built requests at ~30k/s, while python
        # threads only serialise on the GIL and add lock contention (15 threads measured 8x slower)
        workers = 1

        state = (body.get("data") or {}).get("state") or {}
        applied = state.get("index") or 0
        nonce_base = self.meta.get("next_nonce", 1)
        # the nonce is the dedup key inside state, so a repeated op is silently dropped by State::apply
        # (UserOpNonceExists) -- every request therefore gets its own. expire_index leaves the whole batch enough of
        # a window, otherwise the part not settled yet is cleared early by remove_expired_nonce and becomes reusable again
        expire_index = applied + total + 1000
        sock_path = self.sock_path(leader)

        print(f"提交到节点 [{leader['index']}]: {total} 个请求 / {workers} 并发（开环，不等响应）")
        print(f"  nonce={nonce_base}..{nonce_base + total - 1}  expire_index={expire_index}")

        # every request is laid out before the flood starts, so the sender threads only do
        # socket/connect/sendall/close. building on the fly cost 0.675 ms of python per request, most of
        # it json.dumps and random_op_content, and the node sat waiting for a connection that the client
        # had not finished assembling yet; a pre-built request is one sendall of bytes that already exist
        print(f"构造 {total} 个请求包 ...")
        build_started = time.monotonic()
        requests = []
        build_step = max(1, total // 10)
        for index in range(total):
            payload = json.dumps({
                "nonce": nonce_base + index,
                "expire_index": expire_index,
                "encoded": random_op_content(),
            }).encode("utf-8")
            requests.append(
                (f"POST /raft/submit HTTP/1.1\r\n"
                 f"Host: localhost\r\n"
                 f"Content-Type: application/json\r\n"
                 f"Content-Length: {len(payload)}\r\n\r\n").encode("ascii") + payload)
            if (index + 1) % build_step == 0:
                print(f"  {index + 1}/{total} 已构造")
        print(f"构造完成: 用时 {time.monotonic() - build_started:.2f}s")

        # monotonic: the wall clock can be pinned or stepped by the time sync in a VM, and a gap of zero
        # used to be clamped to 1e-9, which turned a stalled clock into "150000000000 req/s"
        started = time.monotonic()
        lock = threading.Lock()
        sent = {"n": 0}
        failures = {}
        step = max(1, total // 20)  # about 20 progress lines, so 1000 requests do not flood the screen

        # keep-alive with several pipes open at once: each pipe carries `per_pipe` requests and all
        # pipes are opened before any is drained. the depth of the submit queue comes from the number
        # of pipes the server is splitting its attention over, so a single serial pipe leaves the
        # queue at one entry per round and turns every op into its own transaction (measured: batch
        # 1, 154 op/s). 8 requests per pipe keeps connect/accept/close at one eighth of the ops while
        # keeping enough pipes in flight for the queue to stay deep
        # FLOOD_PER_PIPE lets a sweep change the pipe length without editing this file
        per_pipe = int(os.environ.get("FLOOD_PER_PIPE", "8"))
        # coalescing puts a pipe's whole share into one write: the server's read(8192) then returns
        # several complete requests at once and the rest is parsed out of its `pending` buffer, so
        # one read syscall covers many ops instead of one. FLOOD_COALESCE=0 keeps the old form
        coalesce = os.environ.get("FLOOD_COALESCE", "1") != "0"
        # FLOOD_READ=0 never reads a response: the replies stay in the socket buffer. a burst is far
        # smaller than that buffer, so nothing blocks -- useful to tell whether reading back is what
        # keeps the feeder from running ahead of the commit path
        read_back = os.environ.get("FLOOD_READ", "1") != "0"

        def read_response(sock, buffered):
            """strip one response off buffered, pulling more bytes as needed; returns the remainder."""
            while True:
                pos = buffered.find(b"\r\n\r\n")
                if pos >= 0:
                    break
                chunk = sock.recv(65536)
                if not chunk:
                    raise EOFError("connection closed before the response header")
                buffered += chunk
            match = re.search(rb"Content-Length:\s*(\d+)", buffered[:pos])
            length = int(match.group(1)) if match else 0
            end = pos + 4 + length
            while len(buffered) < end:
                chunk = sock.recv(65536)
                if not chunk:
                    raise EOFError("connection closed before the response body")
                buffered += chunk
            return buffered[end:]

        def send_many(first, count):
            """push count pre-built requests over several keep-alive pipes opened at the same time."""
            shown = 0
            socks = []
            try:
                ranges = []
                index = 0
                while index < count:
                    take = min(per_pipe, count - index)
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sock.connect(sock_path)
                    socks.append(sock)
                    ranges.append((first + index, take))
                    index += take
                try:
                    for sock, (start, take) in zip(socks, ranges):
                        if coalesce:
                            sock.sendall(b"".join(requests[start:start + take]))
                        else:
                            for k in range(take):
                                sock.sendall(requests[start + k])
                    with lock:
                        sent["n"] += count
                        done = sent["n"]
                    if done >= shown + step or done == total:
                        shown = done
                        rate = f"{done / max(time.monotonic() - started, 1e-9):.0f} req/s"
                        print(f"  {done}/{total} 已发送  {rate}")
                    if read_back:
                        for sock, (_, take) in zip(socks, ranges):
                            buffered = b""
                            for _ in range(take):
                                buffered = read_response(sock, buffered)
                finally:
                    for sock in socks:
                        sock.close()
            except (OSError, EOFError) as err:
                with lock:
                    key = f"{type(err).__name__}: {err}"
                    failures[key] = failures.get(key, 0) + 1

        def progress_now():
            """(applied index, transactions still waiting in the cache); None when the leader cannot answer."""
            try:
                status, response = self.status(leader, timeout=2.0)
            except (OSError, http.client.HTTPException):
                return None
            if status != 200 or not response:
                return None
            data = response.get("data") or {}
            return ((data.get("state") or {}).get("index") or 0,
                    (data.get("cache") or {}).get("size") or 0)

        def drain(timeout):
            """wait for the burst to land: the applied index has to move and then stand still.

            an empty cache is not the signal: truncate() only runs at the head of do_process_transaction, which
            returns early once the submit queue is empty, so applied entries stay in the cache until the next
            submit arrives. a still index is what an idle leader shows.
            """
            deadline = time.monotonic() + timeout
            last_index = None
            quiet_since = None
            while time.monotonic() < deadline:
                progress = progress_now()
                now = time.monotonic()
                if progress:
                    if progress[0] != last_index:
                        last_index = progress[0]
                        quiet_since = now
                    elif quiet_since is not None and now - quiet_since >= 0.4 and last_index > applied:
                        return True
                time.sleep(0.02)
            return False

        # a burst may not exceed what the queue holds: 800 leaves room for the handlers still in flight
        batch = min(total, 800)
        drained = True
        send_seconds = 0.0
        for batch_first in range(0, total, batch):
            count = min(batch, total - batch_first)
            share = max(1, min(workers, count))
            bounds = [(i * count // share, (i + 1) * count // share) for i in range(share)]
            burst_started = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=share) as pool:
                futures = [pool.submit(send_many, batch_first + begin, end - begin)
                           for begin, end in bounds]
                for future in futures:
                    future.result()
            send_seconds += time.monotonic() - burst_started
            drained = drain(timeout=120.0) and drained

        elapsed = time.monotonic() - started
        final = progress_now()
        settled = (final[0] - applied) if final else 0
        self.meta["next_nonce"] = nonce_base + total
        self.save()

        print(f"完成: {sent['n']}/{total} 发送, {settled} 个 raft 条目落定, 用时 {elapsed:.1f}s "
              f"(发送 {send_seconds:.1f}s), {total / max(elapsed, 1e-9):.0f} op/s")
        if not drained:
            print("注意: 有批次在 120s 内没排空，落定条目可能少于发送数")
        if failures:
            print("失败原因:")
            for reason, count in sorted(failures.items(), key=lambda item: -item[1]):
                print(f"  {count} 次: {reason}")
            if any("leader" in reason.lower() for reason in failures):
                print("提示: 中途可能发生了换主，用菜单 7 确认 leader 后重跑")

    # ---- network topology ---------------------------------------------------

    def p2p_status(self, node, timeout=2.0):
        """fetch a node's p2p connection table; None when the node is down or cannot answer."""
        try:
            status, body = http_json(self.sock_path(node), "GET", "/p2p/status", timeout=timeout)
        except (OSError, http.client.HTTPException):
            return None
        if status != 200 or not body:
            return None
        return body.get("data") or {}

    def show_topology(self):
        """show the p2p connection graph: who is connected to whom, which side dialled out, and what state each link is in.

        the data comes from each node's GET /p2p/status, whose connections[] carries the peer node_id, the
        direction is_inbound from the local side's point of view, and the connection state. One TCP link leaves a
        record on each end (out on one, in on the other), so both ends have to be joined: a lone side means the other never registered it.
        """
        nodes = self.nodes()
        if not nodes:
            print("集群里没有节点")
            return

        state, expected_links = self.current_allowed()
        print(f"策略: {self.describe_topology(state)}"
              f"（允许 {len(expected_links)} 对，断链方式 {state['mode']}）")

        index_of = {node["node_id"]: node["index"] for node in nodes}
        indexes = [node["index"] for node in nodes]

        links = {}     # (local index, peer index) -> the connection the local side recorded
        blind = set()  # nodes that could not answer; every cell touching them is untrustworthy
        stray = []     # peer missing from the metadata, or a node linked to itself
        for node in nodes:
            index = node["index"]
            data = self.p2p_status(node)
            if data is None:
                alive = process_alive(self.read_pid(node))
                blind.add(index)
                stray.append(f"[{index}] {self.read_pid(node) or '-'}: "
                             + ("socket 答不上来" if alive else "进程没在跑"))
                continue
            for conn in data.get("connections") or []:
                peer_id = conn.get("node_id") or ""
                peer = index_of.get(peer_id)
                if peer is None:
                    stray.append(f"[{index}] 对端 {short(peer_id)} 不在本集群元数据里"
                                 f"（{conn.get('status')}）")
                elif peer == index:
                    stray.append(f"[{index}] 存了一条连到自己的连接（{conn.get('status')}）")
                else:
                    links[(index, peer)] = conn

        def up(conn):
            return conn is not None and conn.get("status") == "RUNNING"

        def silence(conn):
            """how long ago this side last heard from the peer; reaching the inactive threshold drops the connection."""
            stamp = conn.get("last_recv_time")
            if not stamp:
                return "从未收到"
            return f"静默 {max(0, int(time.time() - stamp))}s"

        def cell(a, b):
            """the (a, b) cell of the matrix; a pair of nodes fills both positions with their symbols."""
            if a in blind or b in blind:
                return "?"
            if a == b:
                return "-"
            mine, theirs = links.get((a, b)), links.get((b, a))
            if mine and theirs:
                return "O" if up(mine) and up(theirs) else "o"
            if mine:
                return "<" if mine.get("is_inbound") else ">"
            if theirs:
                return "x"
            return "."

        headers = ["NODE"] + [str(index) for index in indexes] + ["OUT", "IN", "ALL"]
        rows = []
        for i in indexes:
            row = [f"[{i}]"]
            row += [cell(i, j) for j in indexes]
            out_cnt = sum(1 for (a, _), conn in links.items()
                          if a == i and not conn.get("is_inbound"))
            in_cnt = sum(1 for (a, _), conn in links.items()
                         if a == i and conn.get("is_inbound"))
            row += [str(out_cnt), str(in_cnt), str(out_cnt + in_cnt)]
            rows.append(row)

        print("拓扑（格子从行节点的视角读）:")
        print("  O 两端都登记且 RUNNING   o 两端都登记但有非 RUNNING 状态")
        print("  > 只有本端登记、本端拨出   < 只有本端登记、对端拨入   x 只有对端登记了这条")
        print("  . 两端都没连接   ? 该节点没应答，这一格不可信   - 自己")
        render_table(headers, rows)

        pairs = [(a, b) for a in indexes for b in indexes if a < b]
        both_cnt = half_cnt = none_cnt = unknown_cnt = 0
        degraded = []
        print()
        print("连接明细:")
        for a, b in pairs:
            left, right = links.get((a, b)), links.get((b, a))
            if left is None and right is None:
                if a in blind or b in blind:
                    unknown_cnt += 1
                else:
                    none_cnt += 1
                    print(f"  [{a}] . [{b}]  两端都没有这条连接")
                continue

            both = left is not None and right is not None
            if both:
                both_cnt += 1
            else:
                half_cnt += 1
            if not all(up(conn) for conn in (left, right) if conn is not None):
                degraded.append((a, b))

            parts = []
            for side, conn in ((a, left), (b, right)):
                if conn is None:
                    parts.append(f"[{side}] 没应答" if side in blind
                                 else f"[{side}] 没有记录")
                else:
                    way = "in " if conn.get("is_inbound") else "out"
                    parts.append(f"[{side}] {way} {conn.get('status')}"
                                 f" ({silence(conn)}, {conn.get('remote_ip')})")
            flag = "" if both and (a, b) not in degraded else "   <-- 看一下"
            print(f"  [{a}] {'—' if both else '…'} [{b}]  " + " | ".join(parts) + flag)

        if stray:
            print()
            print("其它:")
            for item in stray:
                print(f"  {item}")

        print()
        print(f"统计: {len(indexes)} 个节点，{both_cnt} 对两端都登记，{half_cnt} 对单边，"
              f"{none_cnt} 对没连接" + (f"，{unknown_cnt} 对无法判断" if unknown_cnt else "")
              + f"；{len(degraded)} 对有非 RUNNING 状态")

        if blind:
            print(f"有 {len(blind)} 个节点没应答，上面的矩阵和连通性不完整")
        else:
            adjacency = {index: set() for index in indexes}
            for a, b in pairs:
                if links.get((a, b)) or links.get((b, a)):
                    adjacency[a].add(b)
                    adjacency[b].add(a)
            reached, queue = {indexes[0]}, [indexes[0]]
            while queue:
                for peer in adjacency[queue.pop()]:
                    if peer not in reached:
                        reached.add(peer)
                        queue.append(peer)
            if reached == set(indexes):
                print("连通: 所有节点都在同一张图上")
            else:
                print(f"警告: 图不连通，从 [{indexes[0]}] 出发到不了"
                      f" {sorted(set(indexes) - reached)}")

        if state["kind"] != TOPO_FULL:
            print()
            self.report_links(expected_links)

    # ---- simulated network partition ----------------------------------------

    def topology_tag(self):
        return topology_tag(self.root)

    def topology_table(self):
        """the nft table and the iptables chain share one name: per cluster, never shared with another one."""
        return f"yyraft_topo_{self.topology_tag()}"

    def cgroup_base(self):
        if not self.cgroup_root:
            return None
        return os.path.join(self.cgroup_root, f"yyraft-{self.topology_tag()}")

    def cgroup_dir(self, index):
        base = self.cgroup_base()
        return os.path.join(base, f"n{index}") if base else None

    def cgroup_procs(self, index):
        """the cgroup.procs the startup wrapper writes; None when the directory was never created."""
        path = self.cgroup_dir(index)
        if not path or not os.path.isdir(path):
            return None
        return os.path.join(path, "cgroup.procs")

    def ensure_cgroups(self):
        """create one cgroup per node before anything is launched into them."""
        if self.cgroup_root is None:
            parent = pick_cgroup_parent()
            if not parent:
                self.cgroup_root = ""
                print("警告: 找不到可写的 cgroup 父目录，拓扑控制不可用")
                return None
            self.cgroup_root = parent
        if not self.cgroup_root:
            return None
        for path in [self.cgroup_base()] + [self.cgroup_dir(node["index"]) for node in self.nodes()]:
            if os.path.isdir(path):
                continue
            try:
                os.makedirs(path, exist_ok=True)
            except OSError as err:
                print(f"警告: 创建 cgroup 失败 {path}: {err}，拓扑控制不可用")
                self.cgroup_root = ""
                return None
        return self.cgroup_base()

    def cgroup_id(self, index):
        """what nft matches on: a cgroup's id is the inode number of its directory."""
        path = self.cgroup_dir(index)
        if not path:
            return None
        try:
            return os.stat(path).st_ino
        except OSError:
            return None

    def cgroup_rel_path(self, index):
        """the form iptables' cgroup match wants: the path relative to the cgroup root."""
        path = self.cgroup_dir(index)
        if not path or not path.startswith(CGROUP_ROOT + "/"):
            return None
        return path[len(CGROUP_ROOT) + 1:]

    def node_in_cgroup(self, node):
        """whether the running process really sits in the cgroup the rules name."""
        pid = self.read_pid(node)
        if not pid:
            return False
        try:
            with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8") as handle:
                content = handle.read()
        except OSError:
            return False
        return f"/yyraft-{self.topology_tag()}/n{node['index']}" in content

    def warn_if_outside_cgroup(self, node):
        """the wrapper moves the node in before exec; a miss means no rule can ever match it."""
        deadline = time.time() + 1.0
        while time.time() < deadline:
            if self.node_in_cgroup(node):
                return
            time.sleep(0.05)
        print(f"警告: 节点 [{node['index']}] 没有进入自己的 cgroup，拓扑规则对它无效")

    def node_by_index(self, index):
        for node in self.nodes():
            if node["index"] == index:
                return node
        return None

    def migrate_node_into_cgroup(self, index):
        """move an already running node into its cgroup; only root may do it, a session scope refuses."""
        node = self.node_by_index(index)
        procs_path = self.cgroup_procs(index)
        pid = self.read_pid(node) if node else None
        if not procs_path or not pid:
            return False
        result = sudo_run(["sh", "-c", f'printf %s {pid} > "{procs_path}"'], allow_fail=True)
        if result is None or result.returncode != 0:
            return False
        return self.node_in_cgroup(node)

    def topology_state(self):
        """the persisted policy; anything unsupported or missing falls back to a full mesh."""
        state = self.meta.get("topology") or {}
        kind = state.get("kind") or TOPO_FULL
        if kind not in (TOPO_FULL, TOPO_LINE, TOPO_STAR, TOPO_CUSTOM):
            kind = TOPO_FULL
        mode = state.get("mode") or TOPO_MODE_REJECT
        if mode not in (TOPO_MODE_REJECT, TOPO_MODE_DROP):
            mode = TOPO_MODE_REJECT
        return {
            "kind": kind,
            "hub": int(state.get("hub") or 0),
            "pairs": [list(pair) for pair in (state.get("pairs") or [])],
            "mode": mode,
            # which cgroup match the rules were installed with; the cleanup hint needs it, and it is
            # not derivable from the policy alone: the backend is picked at apply time
            "backend": state.get("backend") or None,
        }

    def describe_topology(self, state):
        indexes = sorted(node["index"] for node in self.nodes())
        if state["kind"] == TOPO_FULL:
            return "全连接"
        if state["kind"] == TOPO_LINE:
            return "线性 " + "-".join(str(index) for index in indexes)
        if state["kind"] == TOPO_STAR:
            return f"单点瓶颈 hub=[{state['hub']}]"
        pairs = ",".join(f"{a}-{b}" for a, b in state["pairs"]) or "-"
        return f"自定义 {pairs}"

    def current_allowed(self):
        """(persisted state, the pairs it allows), so the menus and the reports agree."""
        state = self.topology_state()
        indexes = [node["index"] for node in self.nodes()]
        hub = state["hub"] if state["hub"] in indexes else (indexes[0] if indexes else 0)
        allowed = allowed_pairs(indexes, state["kind"], hub,
                                [tuple(pair) for pair in state["pairs"]])
        return state, allowed

    def blocked_by_sender(self, allowed):
        """{sender index: the peers it must not reach}. an allowed pair is allowed both ways."""
        blocked = {}
        indexes = [node["index"] for node in self.nodes()]
        for sender in indexes:
            peers = [peer for peer in indexes
                     if peer != sender and normalize_pair(sender, peer) not in allowed]
            if peers:
                blocked[sender] = peers
        return blocked

    def program_nft_rules(self, blocked, mode):
        """one output hook rule per sender: only that sender's sockets match, everything else is left alone."""

        table = self.topology_table()
        verdict = "reject with tcp reset" if mode == TOPO_MODE_REJECT else "drop"
        result = sudo_run(["nft", "add", "table", "ip", table], allow_fail=True)
        if result is None or result.returncode != 0:
            return None
        result = sudo_run(["nft", "add", "chain", "ip", table, "out",
                           "{ type filter hook output priority 0 ; policy accept ; }"], allow_fail=True)
        if result is None or result.returncode != 0:
            sudo_run(["nft", "delete", "table", "ip", table], allow_fail=True)
            return None
        rules = 0
        for sender, peers in sorted(blocked.items()):
            cid = self.cgroup_id(sender)
            if cid is None:
                print(f"警告: 节点 [{sender}] 没有 cgroup，跳过它的规则")
                continue
            ports = ", ".join(str(self.node_by_index(peer)["port"]) for peer in sorted(peers))
            expr = f"meta cgroup {cid} ip daddr 127.0.0.1 tcp dport {{ {ports} }} {verdict}"
            result = sudo_run(["nft", "add", "rule", "ip", table, "out", expr], allow_fail=True)
            if result is None or result.returncode != 0:
                detail = (result.stderr or result.stdout).strip() if result else "sudo 不可用"
                print(f"nft 规则没有装上: {detail}")
                sudo_run(["nft", "delete", "table", "ip", table], allow_fail=True)
                return None
            rules += 1
        return rules

    def program_iptables_rules(self, blocked, mode):
        """the policy through iptables' cgroup match, which resolves the cgroup by path."""

        chain = self.topology_table()
        verdict = (["-j", "REJECT", "--reject-with", "tcp-reset"] if mode == TOPO_MODE_REJECT
                   else ["-j", "DROP"])
        result = sudo_run(["iptables", "-N", chain], allow_fail=True)
        if result is None:
            return None
        if result.returncode != 0 and "exist" not in (result.stderr or "").lower():
            print(f"iptables 建链失败: {(result.stderr or result.stdout).strip()}")
            return None
        result = sudo_run(["iptables", "-I", "OUTPUT", "1", "-p", "tcp", "-d", "127.0.0.1",
                           "-m", "comment", "--comment", chain, "-j", chain], allow_fail=True)
        if result is None or result.returncode != 0:
            return None
        rules = 0
        for sender, peers in sorted(blocked.items()):
            rel_path = self.cgroup_rel_path(sender)
            if not rel_path:
                # without a path under the cgroup root this match can never name the sender
                print(f"警告: 节点 [{sender}] 没有可用作 cgroup 路径的目录，这条规则无从下手")
                self.clear_rules()
                return None
            ports = [self.node_by_index(peer)["port"] for peer in sorted(peers)]
            # multiport takes at most 15 ports per rule
            for offset in range(0, len(ports), 15):
                ports_text = ",".join(str(port) for port in ports[offset:offset + 15])
                rule = ["iptables", "-A", chain, "-m", "cgroup", "--path", rel_path,
                        "-d", "127.0.0.1", "-p", "tcp", "-m", "multiport", "--dports", ports_text]
                result = sudo_run(rule + verdict, allow_fail=True)
                if result is None or result.returncode != 0:
                    detail = (result.stderr or result.stdout).strip() if result else "sudo 不可用"
                    print(f"iptables 规则没有装上: {detail}")
                    self.clear_rules()
                    return None
                rules += 1
        return rules

    def program_rules(self, blocked, mode):
        """install the block rules and prove they bite; returns (rule count, backend) or (None, None).

        the path-based match goes first on purpose: on this machine's kernel (6.18, WSL2) nft's
        ``meta cgroup`` reports 0 for every socket -- identical rules count zero packets while
        ``iptables -m cgroup --path`` blocks exactly the right ones -- so whichever backend is tried
        second is only accepted after the probe below confirms it really drops the link.
        """
        if not self.clear_rules():
            return None, None
        if not blocked:
            return 0, None
        for label, install in (("iptables", self.program_iptables_rules),
                               ("nft", self.program_nft_rules)):
            rules = install(blocked, mode)
            if rules is None or not rules:
                self.clear_rules()
                continue
            if self.topology_selftest(blocked):
                return rules, label
            print(f"{label} 的规则装上了却没有拦住，回滚后换另一种 cgroup 匹配")
            self.clear_rules()
        return None, None

    def clear_rules(self):
        """remove whatever this cluster installed; a missing table or chain is not a failure."""
        ok = True
        table = self.topology_table()
        listed = sudo_run(["nft", "list", "table", "ip", table], allow_fail=True)
        if listed is None:
            return False
        if listed.returncode == 0:
            removed = sudo_run(["nft", "delete", "table", "ip", table], allow_fail=True)
            ok = removed is not None and removed.returncode == 0
        listed = sudo_run(["iptables", "-S", table], allow_fail=True)
        if listed is not None and listed.returncode == 0:
            sudo_run(["iptables", "-D", "OUTPUT", "-p", "tcp", "-d", "127.0.0.1",
                      "-m", "comment", "--comment", table, "-j", table], allow_fail=True)
            sudo_run(["iptables", "-F", table], allow_fail=True)
            sudo_run(["iptables", "-X", table], allow_fail=True)
        return ok

    def topology_selftest(self, blocked):
        """prove the rule bites inside a sender's cgroup and leaves every other process alone.

        the first probe runs in the cgroup of a sender and must not reach a blocked peer; the second
        runs here, outside every node cgroup, and must still reach it -- that is the isolation claim.
        """
        running = {node["index"] for node in self.nodes() if process_alive(self.read_pid(node))}
        candidates = [(sender, [peer for peer in peers if peer in running])
                      for sender, peers in sorted(blocked.items()) if sender in running]
        candidates = [(sender, peers) for sender, peers in candidates if peers]
        if not candidates:
            print("自检: 没有同时运行的两端，跳过")
            return True

        sender, peers = candidates[0]
        peer = sorted(peers)[0]
        port = self.node_by_index(peer)["port"]
        procs_path = self.cgroup_procs(sender)
        if not procs_path:
            print(f"自检: 节点 [{sender}] 没有 cgroup，跳过")
            return True

        # the probe moves itself into the sender's cgroup first, and says so when it cannot: a probe
        # left in the login cgroup would sail through the rule and look like a failure of the rules
        marker = f"/yyraft-{self.topology_tag()}/n{sender}"
        probe = ("import socket, sys\n"
                 "if sys.argv[2] not in open('/proc/self/cgroup').read():\n"
                 "    print('NOT-IN-CGROUP')\n"
                 "    sys.exit(2)\n"
                 "sock = socket.socket()\n"
                 "sock.settimeout(1.0)\n"
                 "try:\n"
                 "    sock.connect(('127.0.0.1', int(sys.argv[1])))\n"
                 "except OSError:\n"
                 "    sys.exit(0)\n"
                 "sys.exit(3)\n")
        command = cgroup_wrap_command(procs_path, [sys.executable, "-c", probe, str(port), marker])
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as err:
            print(f"自检: 探针没有跑起来（{err}），跳过")
            return True
        if result.returncode == 2:
            print(f"自检: 探针进不了节点 [{sender}] 的 cgroup（没有 sudo 权限？），自检跳过")
            return True
        if result.returncode != 0:
            print(f"自检失败: 节点 [{sender}] 的 cgroup 里仍然能连上节点 [{peer}] 的端口 {port}")
            return False
        print(f"自检: 节点 [{sender}] 的 cgroup 里连 {port} 已被阻断")

        # a process outside every node cgroup must still reach the port: that is the isolation claim.
        # when this script itself sits in a node's cgroup the check proves nothing, so it is skipped
        own = cgroup_self_path()
        if own and own in {self.cgroup_dir(node["index"]) for node in self.nodes()}:
            print("自检: 脚本自己就在节点 cgroup 里，外溢检查跳过")
            return True

        try:
            socket.create_connection(("127.0.0.1", port), timeout=1.0).close()
        except OSError:
            print(f"警告: 集群外连 {port} 也失败了；节点 [{peer}] 正在运行，这不应该发生，"
                  "请确认规则没有波及本集群之外的进程")
        else:
            print(f"自检: 集群外的进程照样能连 {port}（规则没有外溢）")
        return True

    def kick_blocked_links(self, blocked):
        """drop the TCP links the new policy forbids instead of waiting for the next heartbeat.

        the inbound side of a node reports the dialler's ephemeral port, and on loopback the pair
        (ephemeral, service port) names exactly one connection, so the forbidden pairs die at once
        while the allowed neighbours are untouched.
        """
        index_of = {node["node_id"]: node["index"] for node in self.nodes()}
        killed = 0
        blind = set()
        for node in self.nodes():
            receiver = node["index"]
            forbidden = blocked.get(receiver) or []
            if not forbidden:
                continue
            data = self.p2p_status(node)
            if data is None:
                blind.add(receiver)
                continue
            for conn in data.get("connections") or []:
                if not conn.get("is_inbound"):
                    continue
                if index_of.get(conn.get("node_id")) not in forbidden:
                    continue
                ephemeral = conn.get("remote_port")
                if not ephemeral:
                    blind.add(receiver)
                    continue
                result = sudo_run(["ss", "-K", f"sport = :{ephemeral}",
                                   f"dport = :{node['port']}"], allow_fail=True)
                if result is not None and result.returncode == 0:
                    killed += 1
        if blind:
            print(f"有 {len(blind)} 个节点没给出可踢的连接记录（{sorted(blind)}），"
                  "它们的链路要等心跳超时才断")
        return killed

    def observed_links(self):
        """{(a, b): the sides reporting a RUNNING connection}, plus the nodes that did not answer."""
        index_of = {node["node_id"]: node["index"] for node in self.nodes()}
        links = {}
        blind = set()
        for node in self.nodes():
            data = self.p2p_status(node)
            if data is None:
                blind.add(node["index"])
                continue
            for conn in data.get("connections") or []:
                if conn.get("status") != "RUNNING":
                    continue
                peer = index_of.get(conn.get("node_id"))
                if peer is None or peer == node["index"]:
                    continue
                links.setdefault(normalize_pair(node["index"], peer), set()).add(node["index"])
        return links, blind

    def report_links(self, allowed):
        """compare the policy with what the nodes actually report right now."""
        links, blind = self.observed_links()
        missing = sorted(pair for pair in allowed if pair not in links)
        extra = sorted(pair for pair in links if pair not in allowed)
        text = f"  实际已连 {len(links)} 对"
        if missing:
            text += "；允许但还没连上: " + ", ".join(f"{a}-{b}" for a, b in missing)
        if extra:
            text += "；该断还没断: " + ", ".join(f"{a}-{b}" for a, b in extra)
        print(text)
        if blind:
            print(f"  {len(blind)} 个节点没应答，上面的实际连接不完整: {sorted(blind)}")

    def apply_topology(self, kind=None, hub=None, pairs=None, mode=None, kick=True):
        """program the kernel so that only the allowed pairs can talk; returns whether it took effect."""
        state = self.topology_state()
        if kind:
            state["kind"] = kind
        if hub is not None:
            state["hub"] = hub
        if pairs is not None:
            state["pairs"] = [list(normalize_pair(a, b)) for a, b in pairs]
        if mode:
            state["mode"] = mode

        indexes = [node["index"] for node in self.nodes()]
        if indexes and state["hub"] not in indexes:
            state["hub"] = indexes[0]
        allowed = allowed_pairs(indexes, state["kind"], state["hub"],
                                [tuple(pair) for pair in state["pairs"]])
        blocked = self.blocked_by_sender(allowed)

        if not ensure_sudo():
            return False
        if blocked and self.ensure_cgroups() is None:
            print("没有可用的 cgroup，无法区分发送方，拓扑未改动")
            return False

        rules, backend = self.program_rules(blocked, state["mode"])
        if rules is None:
            print("拓扑没有生效，内核里的规则已清空")
            return False

        state["backend"] = backend
        self.meta["topology"] = state
        self.save()
        where = f"（{backend} 的 cgroup 匹配）" if backend else ""
        print(f"拓扑: {self.describe_topology(state)}，允许 {len(allowed)} 对，"
              f"规则 {rules} 条{where}，断链方式 {state['mode']}")

        uncovered = [node["index"] for node in self.nodes()
                     if process_alive(self.read_pid(node)) and not self.node_in_cgroup(node)]
        migrated = [index for index in uncovered if self.migrate_node_into_cgroup(index)]
        if migrated:
            print(f"已把节点 {migrated} 迁进各自的 cgroup，但它们先建的连接可能还带着旧身份；"
                  f"这几对链路没有立即生效就重启这些节点（菜单 11 → 6）")
        left_out = [index for index in uncovered if index not in migrated]
        if left_out:
            print(f"警告: 这些节点不在自己的 cgroup 里，规则对它们无效: {left_out}")

        running = [node["index"] for node in self.nodes() if process_alive(self.read_pid(node))]
        if blocked and running:
            if state["mode"] == TOPO_MODE_REJECT and kick:
                print(f"已踢掉 {self.kick_blocked_links(blocked)} 条被阻断的已建连接")
            else:
                print("drop 模式: 已建连接要等心跳超时（约 30-60 秒）才会断")
        if running:
            time.sleep(1.5)
            self.report_links(allowed)
        return True

    def show_topology_rules(self):
        state, allowed = self.current_allowed()
        blocked = self.blocked_by_sender(allowed)
        blocked_pairs = sorted({normalize_pair(sender, peer)
                                for sender, peers in blocked.items() for peer in peers})
        print()
        print(f"策略     : {self.describe_topology(state)}")
        print(f"断链方式 : {state['mode']}")
        print(f"允许对   : {len(allowed)}  " + (", ".join(f"{a}-{b}" for a, b in sorted(allowed)) or "-"))
        print(f"被阻断对 : {len(blocked_pairs)}  "
              + (", ".join(f"{a}-{b}" for a, b in blocked_pairs) or "-"))
        for node in self.nodes():
            mark = "在 cgroup 内" if self.node_in_cgroup(node) else "不在 cgroup 内"
            print(f"  [{node['index']}] port={node['port']} cgroup={self.cgroup_dir(node['index']) or '-'}"
                  f"  ({mark})")

        table = self.topology_table()
        print()
        listed = sudo_run(["nft", "list", "table", "ip", table], allow_fail=True)
        if listed is None:
            print("(sudo 不可用，无法读取内核里的规则)")
            return
        if listed.returncode == 0:
            print(listed.stdout.rstrip())
        else:
            print(f"内核里没有 nft 表 {table}")
        listed = sudo_run(["iptables", "-S", table], allow_fail=True)
        if listed is not None and listed.returncode == 0:
            print(listed.stdout.rstrip())
        elif listed is not None:
            print(f"内核里也没有 iptables 链 {table}")

    def pick_hub(self):
        indexes = sorted(node["index"] for node in self.nodes())
        print("节点序号: " + ", ".join(str(index) for index in indexes))
        answer = input(f"选择瓶颈中心节点（默认 {indexes[0]}）: ").strip()
        if not answer:
            return indexes[0]
        node = self.match_node(answer)
        if not node:
            print(f"没有匹配的节点: {answer}")
            return None
        return node["index"]

    def ask_pairs(self):
        """parse "0-1,1-2" into normalised pairs; None when the input cannot be used."""
        answer = input("输入允许相连的节点对（如 0-1,1-2）: ").strip()
        if not answer:
            print("没有输入，放弃")
            return None
        pairs = []
        for token in answer.replace(";", ",").replace(" ", ",").split(","):
            token = token.strip()
            if not token:
                continue
            left, sep, right = token.partition("-")
            if not sep:
                print(f"格式不对（要 a-b）: {token}")
                return None
            first, second = self.match_node(left.strip()), self.match_node(right.strip())
            if not first or not second:
                print(f"没有匹配的节点: {token}")
                return None
            if first["index"] == second["index"]:
                print(f"两端是同一个节点: {token}")
                return None
            pair = normalize_pair(first["index"], second["index"])
            if pair not in pairs:
                pairs.append(pair)
        if not pairs:
            print("没有解析出任何节点对")
            return None
        return pairs

    def switch_topology(self):
        """the menu: pick a topology, or only flip how a forbidden link is cut."""
        while True:
            state = self.topology_state()
            print()
            print(f"当前策略: {self.describe_topology(state)}"
                  f"  断链方式: {state['mode']}")
            print("  1. 全连接（清除规则）")
            print("  2. 线性连接（0-1-2-…）")
            print("  3. 单点瓶颈（指定中心节点）")
            print("  4. 自定义（输入允许的对）")
            print("  5. 切换断链方式（reject / drop）")
            print("  6. 查看策略与内核里的规则")
            print("  0. 返回")
            choice = input("请选择: ").strip()
            if choice in ("0", ""):
                return
            if choice == "1":
                if self.apply_topology(TOPO_FULL):
                    print("已恢复全连接")
                    print("提示: 被拒过的 peer 在 PeerDB 里有指数退避，重连可能需要几十秒；"
                          "要立刻恢复可以停掉再启动相关节点")
            elif choice == "2":
                self.apply_topology(TOPO_LINE)
            elif choice == "3":
                hub = self.pick_hub()
                if hub is not None:
                    self.apply_topology(TOPO_STAR, hub=hub)
            elif choice == "4":
                pairs = self.ask_pairs()
                if pairs is not None:
                    self.apply_topology(TOPO_CUSTOM, pairs=pairs)
            elif choice == "5":
                new_mode = (TOPO_MODE_DROP if state["mode"] == TOPO_MODE_REJECT
                            else TOPO_MODE_REJECT)
                if state["kind"] == TOPO_FULL:
                    state["mode"] = new_mode
                    self.meta["topology"] = state
                    self.save()
                    print(f"断链方式改为 {new_mode}（当前是全连接，下次切换拓扑时生效）")
                else:
                    self.apply_topology(mode=new_mode)
            elif choice == "6":
                self.show_topology_rules()
            else:
                print("没有这个选项")

    def stop_one(self):
        node = self.pick_node()
        if not node:
            print("已取消")
            return
        self.stop_node(node)


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

MENU_ITEMS = [
    "1. 展示所有节点状态",
    "2. 展示单个节点状态（详细）",
    "3. 查询指定 index 的交易",
    "4. 创建 genesis",
    "5. 启动集群",
    "6. 启动指定节点",
    "7. 换主",
    "8. 提交一个 user op",
    "9. 灌入一批 user op（并发）",
    "10. 停所有节点",
    "11. 停指定节点",
    "12. 校验 index 范围内的交易是否一致",
    "13. 展示 p2p 网络拓扑",
    "14. 对比所有节点的 user file",
    "15. 切换网络拓扑",
    "0. 退出",
]


def display_width(text):
    """terminal columns a string occupies: CJK/full-width counts 2, everything else 1."""
    return sum(2 if unicodedata.east_asian_width(ch) in ("F", "W") else 1 for ch in text)


def pad_display(text, width):
    return text + " " * max(0, width - display_width(text))


def build_menu(items, columns=3):
    """lay out the menu 3 per line, each column padded to the widest entry in that column."""
    rows = [items[i:i + columns] for i in range(0, len(items), columns)]
    widths = [0] * columns
    for row in rows:
        for col, cell in enumerate(row):
            widths[col] = max(widths[col], display_width(cell))
    lines = []
    for row in rows:
        lines.append("  " + "  ".join(pad_display(row[c], widths[c]) for c in range(len(row))))
    return "\n---- simple cluster ----\n" + "\n".join(lines) + "\n"


MENU = build_menu(MENU_ITEMS)


def stop_cluster(cluster):
    """stop every node and wait for them to really exit."""
    alive = [node for node in cluster.nodes() if process_alive(cluster.read_pid(node))]
    if not alive:
        print("没有节点在运行")
        return

    cluster.stop_all()

    deadline = time.time() + 5.0
    while time.time() < deadline:
        if not any(process_alive(cluster.read_pid(node)) for node in alive):
            break
        time.sleep(0.2)

    left = [node for node in alive if process_alive(cluster.read_pid(node))]
    if left:
        print("没有在 5 秒内退出: " + ", ".join(str(node["index"]) for node in left))
    else:
        print("所有节点已停止")


def topology_exit_hint(cluster):
    """leaving the script does not undo the policy: the rules only name cgroups and ports, so they keep
    biting for as long as the nodes run, and the next run of the script can take them over."""
    state = cluster.topology_state()
    if state["kind"] == TOPO_FULL:
        return
    table = cluster.topology_table()
    jump = (f"iptables -D OUTPUT -p tcp -d 127.0.0.1 -m comment --comment {table} -j {table}")
    print()
    print(f"提示: 拓扑策略 {cluster.describe_topology(state)} 还留在内核里（标识 {table}）")
    print("      运行中的节点继续受它约束；要恢复全连接，下次用菜单 15 → 1，或直接:")
    # the rules live either in an nft table or in an iptables chain: name the one that is actually
    # there, otherwise the hint sends the user to a table that does not exist
    backend = state.get("backend")
    if backend == "iptables":
        print(f"      sudo {jump}")
        print(f"      sudo iptables -F {table} && sudo iptables -X {table}")
    elif backend == "nft":
        print(f"      sudo nft delete table ip {table}")
    else:
        print(f"      sudo nft delete table ip {table}")
        print(f"      sudo {jump}")
        print(f"      sudo iptables -F {table} && sudo iptables -X {table}")
        print("      （不知道上次用的哪种匹配，三条里只有对应后端的那条会成功，其余报 not found 是正常的）")


def wait_for_exit(cluster, reason):
    """leaving the script does not touch the nodes: stopping the cluster is only ever menu item 10.

    nodes were started with start_new_session, so they keep running in the background after the script exits;
    the next run of this script reuses the directories and keys, start() skips any pid still alive, and the whole environment picks up unchanged.
    """
    topology_exit_hint(cluster)
    alive = [node for node in cluster.nodes() if process_alive(cluster.read_pid(node))]
    if not alive:
        return

    print()
    print(f"{len(alive)} 个节点仍在后台运行，{reason}不会停掉它们:")
    for node in alive:
        pid = cluster.read_pid(node)
        print(f"  [{node['index']}] pid {pid}  ({cluster.node_dir(node)})")
    print("下次运行本脚本会直接复用这些节点；要停止请用菜单 10")


def main():
    parser = argparse.ArgumentParser(description="启动并交互式管理一个 simple_node 集群")
    parser.add_argument("count", type=int, help="要启动的节点数")
    parser.add_argument("--binary", help="simple_node 的路径（默认自动在 build/ 下查找）")
    parser.add_argument("--port-base", type=int, default=DEFAULT_PORT_BASE,
                        help=f"p2p 监听端口的起始值（默认 {DEFAULT_PORT_BASE}）")
    parser.add_argument("--reset", action="store_true", help="删除已有的集群目录并重建")
    args = parser.parse_args()

    if args.count <= 0:
        fail("节点数必须大于 0")

    binary = find_binary(args.binary)
    root = os.path.abspath(os.path.join(os.getcwd(), ROOT_NAME))

    genesis_tool = find_genesis_tool(binary)
    cluster = Cluster(root, binary, args.port_base, args.count, genesis_tool)
    cluster.provision(args.reset)

    # every path from here is relative to the root, which is what keeps the socket paths short
    os.chdir(root)

    # the cgroups have to exist before the first node is launched, otherwise no rule could ever name it
    cluster.ensure_cgroups()
    restored = cluster.topology_state()
    if restored["kind"] != TOPO_FULL:
        print(f"恢复上次的拓扑策略: {cluster.describe_topology(restored)}")
        cluster.apply_topology()
    elif sudo_available():
        # a previous run may have died in the middle of a switch: drop what it left behind, without prompting
        cluster.clear_rules()

    print(f"simple_node: {binary}")

    while True:
        print(MENU)
        try:
            choice = input("请选择: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            wait_for_exit(cluster, "退出")
            return
        except Exception:
            wait_for_exit(cluster, "退出")
            return

        if choice == "0":
            wait_for_exit(cluster, "退出")
            return
        # menu actions still take input (choosing a node, confirming a rebuild). Ctrl-C or an exhausted input stream
        # only returns to the menu and does not stop nodes: stopping the cluster is only ever menu item 10
        try:
            if choice == "1":
                cluster.show_all()
            elif choice == "2":
                cluster.show_one()
            elif choice == "3":
                cluster.get_tx()
            elif choice == "4":
                cluster.create_genesis()
            elif choice == "5":
                cluster.start()
            elif choice == "6":
                cluster.start_one()
            elif choice == "7":
                cluster.switch_leader()
            elif choice == "8":
                cluster.submit_op()
            elif choice == "9":
                cluster.flood_ops()
            elif choice == "10":
                stop_cluster(cluster)
            elif choice == "11":
                cluster.stop_one()
            elif choice == "12":
                cluster.verify_tx_range()
            elif choice == "13":
                cluster.show_topology()
            elif choice == "14":
                cluster.compare_user_files()
            elif choice == "15":
                cluster.switch_topology()
            else:
                print("没有这个选项")
        except (EOFError, KeyboardInterrupt):
            print()
            print("已打断当前操作；节点进程不受影响（要停请用菜单 10）")


if __name__ == "__main__":
    main()