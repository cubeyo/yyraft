#!/usr/bin/env python3
"""直接跑一套 raft 集群并在其上压测，全程不需要交互。

    benchmark_cluster_env/
        cluster.json                     集群元数据（binary、端口表、节点表、拓扑策略）
        <node_id>/                       目录名 = hexlify(sha256(压缩公钥))，也就是 NodeId
            key.bin                      32 字节 secp256k1 私钥
            yyraft.sock                  本节点 HTTP 的 unix socket
            node.pid / node.log          进程号 / stdout+stderr
            peer_db.json                 p2p 邻居库
            data/                        raft 运行目录（segment/、journal_uc/ 由节点自己建）

压测路径：脚本构建并启动 N 个 benchmark 节点（每个进程就是一个 raft 节点），用 nft/iptables +
cgroup 把节点间连通性裁剪成指定拓扑，然后向 leader 的 POST /stress 提交
{"total": <op 数>, "concurrency": <并发量>}。节点在自己的调度线程上起 <并发量> 个协程，
每个协程调用 Node::process_user_op 把 op 灌进 raft 日志并等它真正被 apply，所以报告里的
延迟是完整的“提交 -> 落定”链路，闭环并发量就是 <并发量>；脚本拿到 response 后继续轮询各
节点的 applied_ops，直到 follower 也追平，最后打印报告。

节点的唯一接口就是 /stress：total=0 时它只回一份节点快照（是不是 leader、已应用多少 op、
有多少对端、计数器），脚本用它找 leader、等拓扑收敛、等落定。

拓扑与 run_simple_cluster.py 的菜单 15 完全一致（宿主 nft/iptables 按发送方 cgroup 拦截），
所以这里直接复用那份实现：full 全连接、line 线性 0-1-2-…、star/bottleneck 单点瓶颈。
"""

import argparse
import http.client
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO_DIR = os.path.abspath(os.path.join(HERE, "..", "demo"))
if DEMO_DIR not in sys.path:
    sys.path.insert(0, DEMO_DIR)

import run_simple_cluster as base

ROOT_NAME = "benchmark_cluster_env"
STRESS_PATH = "/stress"
DEFAULT_PORT_BASE = 7200
BOOT_TIMEOUT_SECONDS = 30.0
JOIN_TIMEOUT_SECONDS = 90.0
HTTP_TIMEOUT_SECONDS = 10.0
TOPO_CHOICES = ("full", "line", "star", "bottleneck")


def find_binary(explicit):
    candidates = [explicit] if explicit else [
        "build/benchmark/benchmark",
        "benchmark/benchmark",
        "benchmark",
    ]
    for candidate in candidates:
        path = os.path.abspath(candidate)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    base.fail("找不到 benchmark，请用 --binary 指定路径（cmake --build build --target benchmark）")


def topology_kind(name):
    """命令行里的形状名 -> run_simple_cluster 用的策略名。星形和单点瓶颈是同一种形状。"""
    if name in ("star", "bottleneck"):
        return base.TOPO_STAR
    return name


# ---------------------------------------------------------------------------
# 集群
# ---------------------------------------------------------------------------

class BenchCluster(base.Cluster):
    """节点管理与拓扑控制全部来自 run_simple_cluster.Cluster，这里只改掉要交互的那几处。"""

    def provision(self, keep):
        """建目录和私钥，或者按 --keep 复用上一次的环境。不提示、不确认。"""
        os.makedirs(self.root, exist_ok=True)

        existing = self.load()
        if existing:
            # 正在跑的节点不能被删掉目录：进程的 cwd 会消失，socket 也没人应答。
            # --keep 意图就是接着用这个环境，所以直接把它们停掉重拉；否则报错让人先处理
            live = [(node["index"], self.read_pid(node)) for node in existing["nodes"]
                    if base.process_alive(self.read_pid(node))]
            if live and not keep:
                detail = ", ".join(f"[{index}] pid {pid}" for index, pid in live)
                base.fail(f"还有节点在运行（{detail}）；先停掉它们再跑，或者用 --keep 复用这个环境")
            if live:
                print(f"停掉在运行的节点: {[index for index, _ in live]}")
                self.meta = existing
                self.stop()

            if keep:
                if existing["count"] != self.count:
                    base.fail(f"已有环境是 {existing['count']} 个节点，与本次的 {self.count} 不一致；"
                              f"去掉 --keep 重跑，或者删掉 {self.root}")
                for node in existing["nodes"]:
                    key_path = os.path.join(self.node_dir(node), "key.bin")
                    if not os.path.isfile(key_path):
                        base.fail(f"节点目录缺少私钥: {key_path}")
                existing["binary"] = self.binary
                existing["port_base"] = self.port_base
                self.meta = existing
                self.save()
                print(f"复用已有环境: {self.root}（{self.count} 个节点）")
                return

            print(f"删除上一次的环境目录: {self.root}")
            shutil.rmtree(self.root)
            os.makedirs(self.root, exist_ok=True)

        nodes = []
        used_ports = set()
        for index in range(self.count):
            seckey = os.urandom(32)
            pubkey, node_id = base.derive_identity(seckey)
            node_id_hex = node_id.hex()

            port = self.port_base + index
            while port in used_ports or not base.port_is_free(port):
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
            "nodes": nodes,
            # 规则名和 cgroup 目录都从这个策略推出来，所以启动前就得有一份默认值
            "topology": {"kind": base.TOPO_FULL, "hub": 0, "pairs": [],
                         "mode": base.TOPO_MODE_REJECT},
        }
        self.save()

        print(f"新建环境: {self.root}")
        for node in nodes:
            print(f"  [{node['index']}] port={node['port']} "
                  f"node_id={base.short(node['node_id'], 16)} pubkey={node['pubkey']}")

    def create_genesis(self):
        """给每个节点都写一份同样的创世段。

        只给 leader 写也能跑（其余节点靠拉段同步），但那要等段同步完成；每个节点自带一份
        创世段时集群一启动就是同一个 index，压测结果只反映要做的事情。
        """
        if not self.genesis_tool:
            base.fail("找不到 make_genesis，请先构建: cmake --build build --target make_genesis")

        nodes = self.nodes()
        # 创世段的见证者必须是奇数，leader 必须在其中：调用方已经保证节点数是奇数
        leader = nodes[0]
        witnesses = ",".join(node["pubkey"] for node in nodes)

        print(f"写创世段: leader=[{leader['index']}]，见证者 {len(nodes)} 个（每个节点一份）")
        for node in nodes:
            data_dir = os.path.join(self.node_dir(node), "data")
            if os.path.isdir(data_dir):
                shutil.rmtree(data_dir)
            os.makedirs(data_dir)

            command = [self.genesis_tool,
                       "--data-dir", data_dir,
                       "--leader", leader["pubkey"],
                       "--witness", witnesses]
            result = subprocess.run(command, capture_output=True, text=True)
            if result.returncode != 0:
                detail = (result.stderr or result.stdout).strip()
                base.fail(f"[{node['index']}] 生成创世段失败: {detail}")
            print(f"  [{node['index']}] 创世段已写入")

    def start(self):
        started = 0
        for node in self.nodes():
            pid = self.read_pid(node)
            if base.process_alive(pid):
                print(f"[{node['index']}] 已在运行 pid {pid}")
                continue
            pid = self.launch_node(node)
            print(f"[{node['index']}] 启动 pid {pid}，port {node['port']}")
            started += 1
        print(f"启动了 {started} 个节点")

    def stop(self):
        alive = [node for node in self.nodes() if base.process_alive(self.read_pid(node))]
        if not alive:
            print("没有节点在运行")
            return

        self.stop_all()
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if not any(base.process_alive(self.read_pid(node)) for node in alive):
                break
            time.sleep(0.2)

        left = [node["index"] for node in alive if base.process_alive(self.read_pid(node))]
        if left:
            print("没有在 10 秒内退出: " + ", ".join(str(index) for index in left))
        else:
            print("所有节点已停止")

    # ---- /stress ------------------------------------------------------------

    def report_of(self, node, total=0, timeout=HTTP_TIMEOUT_SECONDS):
        """POST /stress：total=0 时只拿节点快照，不提交任何 op。没有应答时返回 None。"""
        try:
            status, body = base.http_json(self.sock_path(node), "POST", STRESS_PATH,
                                          {"total": total}, timeout=timeout)
        except (OSError, http.client.HTTPException):
            return None
        if status != 200 or not body:
            return None
        return body

    def dry_run(self):
        """{节点序号: data}，只包含应答了的节点。"""
        reports = {}
        for node in self.nodes():
            body = self.report_of(node)
            if body and body.get("status") == "ok":
                reports[node["index"]] = body.get("data") or {}
        return reports

    def wait_initialized(self, timeout):
        """等到每个节点都应答、且状态机已经有创世段。"""
        pending = {node["index"]: node for node in self.nodes()}
        deadline = time.monotonic() + timeout

        while pending and time.monotonic() < deadline:
            for index in list(pending):
                node = pending[index]
                if not base.process_alive(self.read_pid(node)):
                    print(f"[{index}] 进程已退出，日志末尾:")
                    self.tail_log(node, 8)
                    del pending[index]
                    continue
                body = self.report_of(node, timeout=1.0)
                data = (body or {}).get("data") or {}
                if (body or {}).get("status") == "ok" and data.get("initialized"):
                    print(f"[{index}] 就绪 applied_index={data.get('applied_index')} "
                          f"applied_ops={data.get('applied_ops')}")
                    del pending[index]
            if pending:
                time.sleep(0.2)

        for index, node in pending.items():
            print(f"[{index}] 在 {timeout:.0f} 秒内没有就绪，日志末尾:")
            self.tail_log(node, 8)
        return not pending

    def expected_peers(self, kind, hub):
        """拓扑允许的每一对都会成为一条两端都登记的连接，所以每个节点应有几个对端是确定的。"""
        indexes = [node["index"] for node in self.nodes()]
        degree = {index: 0 for index in indexes}
        for first, second in base.allowed_pairs(indexes, kind, hub):
            degree[first] += 1
            degree[second] += 1
        return degree

    def wait_connected(self, expected, timeout):
        """等每个节点报告的对端数达到拓扑允许的数。返回 (是否全部达到, 最后一次观测)。"""
        deadline = time.monotonic() + timeout
        actual = {}
        while time.monotonic() < deadline:
            reports = self.dry_run()
            actual = {}
            lagging = []
            for index, degree in expected.items():
                data = reports.get(index) or {}
                have = data.get("peer_count")
                actual[index] = have
                if have is None or have < degree:
                    lagging.append(f"[{index}] {have}/{degree}")
            if not lagging:
                return True, actual
            time.sleep(0.5)
        return False, actual

    def watch_stress(self, leader, total, baseline_ops, started, stop):
        """压测请求还在等应答的时候，每秒打一行进度。

        /stress 是同步应答：一整批 op 提交完才返回，1M op 要几分钟，这期间脚本什么都看不到。
        这里在一根旁路线程里用 total=0 的快照请求看 leader 自己的 applied_ops。total=0 在路上
        就返回，不会碰压测的 running 标志，所以不会干扰正在跑的那一批。
        """
        while not stop.wait(1.0):
            data = (self.report_of(leader, timeout=2.0) or {}).get("data") or {}
            if not data:
                continue
            done_ops = max(data.get("applied_ops", 0) - baseline_ops, 0)
            elapsed = max(time.monotonic() - started, 1e-9)
            print(f"  提交中: leader 已落定 {done_ops}/{total}"
                  f"（{100.0 * done_ops / total if total else 0:.0f}%，{done_ops / elapsed:.0f} op/s），"
                  f"缓存交易 {data.get('cache_size', 0)}，用时 {elapsed:.0f}s")

    def run_stress(self, total, concurrency, leader_timeout, stress_timeout, baseline=None):
        """找到 leader，向它提交一整批 op，返回 (leader 节点, 节点回的报告, 开始时刻)。

        <baseline> 是压测前的快照 {节点序号: data}，只用来把旁路线程打印的进度换算成本次
        运行新增的 op 数；它可以是 None。
        """
        leader = None
        deadline = time.monotonic() + leader_timeout
        while leader is None and time.monotonic() < deadline:
            for node in self.nodes():
                body = self.report_of(node, timeout=2.0)
                data = (body or {}).get("data") or {}
                if (body or {}).get("status") == "ok" and data.get("is_leader"):
                    leader = node
                    break
            if leader is None:
                time.sleep(0.3)
        if leader is None:
            base.fail("找不到 leader：集群没有初始化，或者 leader 不在线")

        print(f"向 leader [{leader['index']}] 提交 {total} 个 op，并发 {concurrency}"
              f"（等待最多 {stress_timeout:.0f}s）")
        baseline_ops = ((baseline or {}).get(leader["index"]) or {}).get("applied_ops", 0)
        started = time.monotonic()
        stop = threading.Event()
        watcher = threading.Thread(target=self.watch_stress,
                                   args=(leader, total, baseline_ops, started, stop),
                                   daemon=True)
        watcher.start()
        try:
            status, body = base.http_json(self.sock_path(leader), "POST", STRESS_PATH,
                                          {"total": total, "concurrency": concurrency},
                                          timeout=stress_timeout)
        except (OSError, http.client.HTTPException) as err:
            base.fail(f"压测请求失败: {err}")
        finally:
            stop.set()
            watcher.join(timeout=2.0)

        if status != 200 or not body:
            base.fail(f"压测请求没有正常应答: HTTP {status}")
        if body.get("status") != "ok":
            base.fail(f"节点拒绝了这次的压测: {body.get('status')} {body.get('message')}")
        return leader, body.get("data") or {}, started

    def wait_committed(self, target_ops, timeout):
        """等所有节点都把 target_ops 个 user op 应用掉：applied_ops 是 UserNode::apply 的次数。"""
        deadline = time.monotonic() + timeout
        next_line = 0.0
        reports = {}
        while time.monotonic() < deadline:
            reports = self.dry_run()
            reached = [index for index, data in reports.items()
                       if data.get("applied_ops", 0) >= target_ops]
            now = time.monotonic()
            if len(reached) == len(self.nodes()):
                return True, reports
            if now >= next_line:
                next_line = now + 1.0
                best = max((data.get("applied_ops", 0) for data in reports.values()), default=0)
                print(f"  落定中: {len(reached)}/{len(self.nodes())} 个节点已应用完，"
                      f"最多 {best}/{target_ops}")
            time.sleep(0.2)
        return False, reports


# ---------------------------------------------------------------------------
# 报告
# ---------------------------------------------------------------------------

def delta(before, after, key, sub=None):
    """after 的计数减去 before 的计数；缺一边就给 '-'。"""
    got_before = before.get(key) if sub is None else (before.get(key) or {}).get(sub)
    got_after = after.get(key) if sub is None else (after.get(key) or {}).get(sub)
    if got_before is None or got_after is None:
        return "-"
    return got_after - got_before


def print_report(cluster, args, leader, data, before, after, commit_seconds,
                 committed, target_ops, expected, actual_peers, converged):
    latency = data.get("latency_us") or {}
    landed = data.get("landed", 0)
    failed = data.get("failed", 0)

    print()
    print("==================== 压测结果 ====================")
    print(f"拓扑      : {cluster.describe_topology(cluster.topology_state())}"
          f"{'' if converged else '（没有完全收敛）'}")
    print(f"节点      : {args.count} 个，leader [{leader['index']}] "
          f"{base.short(data.get('node_id') or '', 16)}")
    print(f"op        : {data.get('total', args.total)} 个，并发 {data.get('concurrency', args.concurrency)}")
    print(f"落定      : {landed} 成功 / {failed} 失败，leader 侧用时 "
          f"{data.get('elapsed_seconds', 0.0):.3f}s "
          f"（{data.get('landed_ops_per_second', 0.0):.0f} op/s）")
    print(f"端到端延迟: 平均 {latency.get('avg_us', 0):.0f}us  p50 {latency.get('p50_us', 0):.0f}us  "
          f"p90 {latency.get('p90_us', 0):.0f}us  p99 {latency.get('p99_us', 0):.0f}us  "
          f"max {latency.get('max_us', 0):.0f}us")
    failures = data.get("failures") or {}
    if failures:
        print("失败原因  : " + ", ".join(f"{reason} {count}" for reason, count in failures.items()))

    verdict = "全部节点都应用完了" if committed else f"有节点没在限定时间内应用完（目标 {target_ops}）"
    print(f"整簇落定  : {landed} 个 op 用时 {commit_seconds:.3f}s"
          f"（{landed / max(commit_seconds, 1e-9):.0f} op/s，从发起压测算起）；{verdict}")

    print()
    print("每节点（Δ 是相对压测前的快照）:")
    headers = ["NODE", "角色", "app_index", "opsΔ", "commitΔ", "tx_sentΔ", "sigsΔ",
               "feedΔ", "peers", "预期"]
    rows = []
    for node in cluster.nodes():
        index = node["index"]
        got_before = before.get(index) or {}
        got_after = after.get(index) or {}
        rows.append([
            f"[{index}]",
            "leader" if got_after.get("is_leader") else "follower",
            got_after.get("applied_index", "-"),
            delta(got_before, got_after, "applied_ops"),
            delta(got_before, got_after, "counters", "committed"),
            delta(got_before, got_after, "counters", "tx_msgs_sent"),
            delta(got_before, got_after, "counters", "sigs_received"),
            delta(got_before, got_after, "counters", "feed_rounds"),
            got_after.get("peer_count", actual_peers.get(index, "-")),
            expected.get(index, "-"),
        ])
    base.render_table(headers, rows)

    if not committed:
        print()
        print("提示: 落定不完整时先看节点日志（node.log），常见原因是拓扑把 quorum 切断了，")
        print("      或者并发量太大导致让 op 分散进了太多小交易")


def build_report(cluster, args, leader, data, before, after, commit_seconds,
                 committed, target_ops, expected, actual_peers, converged):
    landed = data.get("landed", 0)
    return {
        "topology": {
            "kind": cluster.topology_state()["kind"],
            "description": cluster.describe_topology(cluster.topology_state()),
            "converged": converged,
            "expected_peers": expected,
            "actual_peers": actual_peers,
        },
        "cluster": {
            "nodes": args.count,
            "port_base": args.port_base,
            "leader_index": leader["index"],
            "leader_node_id": data.get("node_id"),
        },
        "request": {"total": args.total, "concurrency": args.concurrency},
        "stress": data,
        "commit": {
            "seconds": commit_seconds,
            "ops_per_second": landed / max(commit_seconds, 1e-9),
            "completed": committed,
            "target_ops": target_ops,
        },
        "before": before,
        "after": after,
    }


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="拉起一套 benchmark 集群，按指定拓扑压测，跑完出报告")
    parser.add_argument("count", type=int, help="节点数量（必须奇数：创世段的见证者要奇数个）")
    parser.add_argument("total", type=int, help="灌入的 op 总数")
    parser.add_argument("topology", nargs="?", default="full", choices=list(TOPO_CHOICES),
                        help="网络拓扑形状（默认 full）：full 全连接、line 线性 0-1-2-…、"
                             "star / bottleneck 单点瓶颈")
    parser.add_argument("-c", "--concurrency", type=int, default=1,
                        help="同时提交的 op 数，也就是节点起的协程数（默认 1）")
    parser.add_argument("--hub", type=int, default=0,
                        help="star / bottleneck 的中心节点序号（默认 0）")
    parser.add_argument("--binary", help="benchmark 可执行文件路径（默认在 build/ 下查找）")
    parser.add_argument("--port-base", type=int, default=DEFAULT_PORT_BASE,
                        help=f"p2p 监听端口的起始值（默认 {DEFAULT_PORT_BASE}）")
    parser.add_argument("--keep", action="store_true",
                        help="复用已有的环境目录与创世段（默认重新创建，保证每次结果可比）")
    parser.add_argument("--keep-running", action="store_true",
                        help="跑完不停止节点（默认停掉）")
    parser.add_argument("--boot-timeout", type=float, default=BOOT_TIMEOUT_SECONDS,
                        help=f"等节点就绪的秒数（默认 {BOOT_TIMEOUT_SECONDS:.0f}）")
    parser.add_argument("--join-timeout", type=float, default=JOIN_TIMEOUT_SECONDS,
                        help=f"等拓扑收敛的秒数（默认 {JOIN_TIMEOUT_SECONDS:.0f}）")
    parser.add_argument("--stress-timeout", type=float, default=600.0,
                        help="等 /stress 应答的秒数（默认 600）")
    parser.add_argument("--commit-timeout", type=float, default=300.0,
                        help="等所有节点应用完的秒数（默认 300）")
    parser.add_argument("--report", help="把整份报告另存为这个 JSON 文件")
    args = parser.parse_args()

    if args.count <= 0:
        base.fail("节点数量必须大于 0")
    if args.count % 2 == 0:
        base.fail(f"节点数量是偶数（{args.count}），而创世段的见证者必须是奇数；请用 3、5、7 …")
    if args.total <= 0:
        base.fail("op 数量必须大于 0")
    if args.concurrency <= 0:
        base.fail("并发量必须大于 0")
    if args.topology in ("star", "bottleneck") and not 0 <= args.hub < args.count:
        base.fail(f"--hub 必须在 0..{args.count - 1} 之内")

    binary = find_binary(args.binary)
    root = os.path.abspath(os.path.join(os.getcwd(), ROOT_NAME))
    genesis_tool = base.find_genesis_tool(binary)

    cluster = BenchCluster(root, binary, args.port_base, args.count, genesis_tool)
    cluster.provision(args.keep)

    # 之后的路径都相对 root：sun_path 只有 108 字节，node_id 就有 64 个字符
    os.chdir(root)
    print(f"benchmark: {binary}")

    kind = topology_kind(args.topology)
    hub = args.hub if kind == base.TOPO_STAR else None

    # 拓扑要靠 cgroup 分辨发送方，节点必须在自己的 cgroup 里启动，所以先 sudo 到位
    if kind != base.TOPO_FULL and not base.ensure_sudo():
        base.fail("拓扑控制需要 root 权限（nftables / iptables / cgroup），而这里拿不到")
    cluster.ensure_cgroups()

    if not args.keep:
        cluster.create_genesis()

    # SIGTERM (timeout、systemd、kill) 也要走 finally：不然节点会被留在后台，下一次
    # 运行只能先手动清理
    signal.signal(signal.SIGTERM, lambda signum, _frame: sys.exit(128 + signum))

    try:
        cluster.start()
        if not cluster.wait_initialized(args.boot_timeout):
            base.fail("有节点没有在限定时间内就绪；看对应目录的 node.log")

        # 全连接本来就不需要规则；有 sudo 时顺手清掉上一次留下的
        if kind == base.TOPO_FULL and not base.sudo_available():
            print("提示: 没有 sudo，跳过拓扑规则（全连接不需要规则）")
        elif not cluster.apply_topology(kind=kind, hub=hub):
            base.fail("网络拓扑没有生效，压测结果不会反映该拓扑")

        expected = cluster.expected_peers(kind, hub if hub is not None else 0)
        print("每个节点期望的对端数: "
              + ", ".join(f"[{index}] {degree}" for index, degree in expected.items()))
        converged, actual_peers = cluster.wait_connected(expected, args.join_timeout)
        if converged:
            print("拓扑已收敛")
        else:
            print(f"警告: 拓扑没有在 {args.join_timeout:.0f}s 内收敛（实际 {actual_peers}），继续压测")

        # 压测前的快照：报告里的 Δ 和"是否全部应用完"都以它为基线
        before = cluster.dry_run()
        missing = [index for index in expected if index not in before]
        if missing:
            base.fail(f"这些节点没有应答快照请求: {missing}")

        leader, data, started = cluster.run_stress(args.total, args.concurrency,
                                                   args.join_timeout, args.stress_timeout,
                                                   baseline=before)
        target_ops = (data.get("before") or {}).get("applied_ops", 0) + data.get("landed", 0)
        committed, after = cluster.wait_committed(target_ops, args.commit_timeout)
        commit_seconds = time.monotonic() - started
        if not after:
            after = cluster.dry_run()

        print_report(cluster, args, leader, data, before, after, commit_seconds,
                     committed, target_ops, expected, actual_peers, converged)

        if args.report:
            report = build_report(cluster, args, leader, data, before, after, commit_seconds,
                                  committed, target_ops, expected, actual_peers, converged)
            with open(args.report, "w", encoding="utf-8") as handle:
                json.dump(report, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
            print(f"报告已写入 {args.report}")

        print(f"集群目录: {cluster.root}（每个节点目录下有 node.log）")
    finally:
        if not args.keep_running:
            cluster.stop()
            if kind != base.TOPO_FULL and base.sudo_available():
                cluster.clear_rules()
        else:
            print("节点保持运行；要停止可以杀掉这些 pid:")
            for node in cluster.nodes():
                print(f"  [{node['index']}] pid {cluster.read_pid(node)}")
            # 全连接没有规则，别提示一个不存在的表
            if kind != base.TOPO_FULL:
                print(f"拓扑规则还在内核里；要清除: sudo nft delete table ip {cluster.topology_table()}"
                      f" 或 sudo iptables -F {cluster.topology_table()} && "
                      f"sudo iptables -X {cluster.topology_table()}")


if __name__ == "__main__":
    main()
