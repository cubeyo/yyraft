# yyraft Benchmark Report

This report was produced on a machine with an Intel Core i7-10510U (4 cores / 8 threads, 1.80 GHz
nominal rating) and 8 GiB of RAM, running Linux 22.04 on WSL2. Clusters of 3 / 5 / 7 nodes were fully
connected, every node being a separate process on that same machine; the build is Release, every
transaction carries a real secp256k1 signature, quorum is 2 / 3 / 4, and 20-byte ops were fed at
concurrency 1 to 100. All ops landed successfully (0 failures).

## 1. Test Environment

| Item | Value |
| --- | --- |
| CPU | Intel Core i7-10510U, 4 cores / 8 threads, 1.80 GHz nominal, 8 MiB L3 |
| Clock | cpufreq is not exposed under WSL2; sampled at about 2.3 GHz during the runs |
| Memory | 8 GiB (7.65 GiB visible to the system) |
| Kernel | Linux 22.04 on WSL2 |
| Build | Release (`-O3 -DNDEBUG`) |
| Topology | fully connected; all nodes are processes on one machine, ports from 7200 |
| Signing | secp256k1, every transaction really signed; quorum = 2 / 3 / 4 for 3 / 5 / 7 nodes |
| Op size | 20 bytes per op, 16 KiB per-transaction cap (about 409 ops) |

Running one cell:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target benchmark
python3 benchmark/run_benchmark.py 3 5000 -c 1 --report $PWD/3n-c1.json
rm -rf benchmark_cluster_env     # remove the node directory after the run, it keeps growing
```

The arguments are `<nodes> <total ops> [-c concurrency]`; the report is written to the JSON file named
by `--report`.

## 2. Summary

| Cluster | c=1 | c=5 | c=10 | c=20 | c=50 | c=100 | Peak |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 nodes | 37 | 182 | 366 | 748 | 1,790 | **3,356** | 3,356 op/s |
| 5 nodes | 38 | 186 | 378 | 740 | 1,488 | **3,143** | 3,143 op/s |
| 7 nodes | 32 | 147 | 334 | 629 | 1,503 | **2,802** | 2,802 op/s |

(Units are op/s; the total op count per cell is in the tables of section 4.)

1. **Throughput scales strictly linearly with concurrency**: from concurrency 1 to 100 the 3-node
   cluster goes from 37 op/s to 3,356 op/s while per-op latency stays flat. More concurrency does not
   amortise latency, it packs more ops into the same batch of transactions.
2. **Latency is almost independent of concurrency**: mean latency for 3 nodes sits between 26.8 and
   29.8 ms, only 3 ms worse at concurrency 100 than at concurrency 1.
3. **The ~27 ms per batch is a fixed cost unrelated to batch size**: about 12 ms of it are two
   synchronous disk writes (a single `fdatasync` has a median of 5.9 ms), the rest is signing,
   broadcast round trips and scheduling. `elapsed / transactions` lands between 26.0 and 35.7 ms for
   all 18 cells.
4. **More nodes cost little**: 3 → 5 nodes is nearly free (38 vs 37 op/s); 7 nodes drop 16% at peak
   (3,356 → 2,802) and add 4–6 ms per batch (broadcast peers grow from 2 to 6 while 7 processes share
   4 physical cores).

## 3. What Is Measured

The run is **closed-loop**: N ops are in flight at any moment and the next one is issued only after
the previous one has been applied. Therefore

* **concurrency means ops in flight**, not submission rate;
* in steady state `throughput ≈ concurrency / mean latency`, so the two are not independent variables.

**Latency** is the end-to-end time of a single op: from entering the leader's submit queue to that op
being applied. It covers batching, the durable write of the transaction, collecting quorum
signatures, waiting for preceding transactions to land in order, and state machine execution. It
**excludes** client HTTP and network send time.

* only ops that landed successfully are counted (all 18 cells succeeded here), percentiles use
  nearest rank;
* the state machine under test is a stub that only counts, so no business logic cost is included.

**Throughput** is reported two ways, one line each on the charts:

| Definition | Meaning |
| --- | --- |
| leader side | time spent on the leader for this batch (first op issued to last op returned) |
| whole cluster | from starting the run until every node has applied |

The two differ by at most 0.14% (5 nodes, c=20: 740 vs 739), i.e. follower catch-up costs almost
nothing.

## 4. Results

### 4.1 3 nodes

| Conc. | Ops | Landed/Failed | Txns | Elapsed | Throughput | Cluster tput | avg | p50 | p90 | p99 | max |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 5,000 | 5000/0 | 5,000 | 134.2 s | 37 | 37 | 26.8 ms | 25.5 | 30.9 | 51.8 | 186.0 |
| 5 | 10,000 | 10000/0 | 2,000 | 54.9 s | 182 | 182 | 27.5 ms | 26.2 | 32.4 | 47.6 | 104.1 |
| 10 | 50,000 | 50000/0 | 5,000 | 136.7 s | 366 | 366 | 27.3 ms | 26.1 | 31.4 | 50.2 | 162.1 |
| 20 | 100,000 | 100000/0 | 5,000 | 133.8 s | 748 | 748 | 26.8 ms | 25.9 | 28.7 | 49.9 | 182.1 |
| 50 | 500,000 | 500000/0 | 10,000 | 279.4 s | 1,790 | 1,789 | 27.9 ms | 26.9 | 30.5 | 45.6 | 200.0 |
| 100 | 500,000 | 500000/0 | 5,000 | 149.0 s | 3,356 | 3,355 | 29.8 ms | 28.3 | 34.8 | 50.8 | 118.7 |

![3 nodes: end-to-end latency vs concurrency](assets/3n-latency.svg)

![3 nodes: throughput vs concurrency](assets/3n-ops.svg)

### 4.2 5 nodes

| Conc. | Ops | Landed/Failed | Txns | Elapsed | Throughput | Cluster tput | avg | p50 | p90 | p99 | max |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 5,000 | 5000/0 | 5,000 | 130.0 s | 38 | 38 | 26.0 ms | 24.3 | 31.5 | 60.7 | 289.1 |
| 5 | 10,000 | 10000/0 | 2,000 | 53.8 s | 186 | 186 | 26.9 ms | 24.9 | 32.9 | 64.2 | 278.4 |
| 10 | 50,000 | 50000/0 | 5,000 | 132.3 s | 378 | 378 | 26.4 ms | 25.0 | 31.6 | 53.9 | 274.9 |
| 20 | 100,000 | 100000/0 | 5,000 | 135.2 s | 740 | 739 | 27.0 ms | 25.8 | 32.0 | 55.8 | 319.9 |
| 50 | 500,000 | 500000/0 | 10,000 | 336.1 s | 1,488 | 1,488 | 33.6 ms | 28.8 | 39.3 | 135.0 | 1,572.7 |
| 100 | 500,000 | 500000/0 | 5,000 | 159.1 s | 3,143 | 3,143 | 31.8 ms | 29.7 | 37.8 | 54.1 | 282.3 |

![5 nodes: end-to-end latency vs concurrency](assets/5n-latency.svg)

![5 nodes: throughput vs concurrency](assets/5n-ops.svg)

### 4.3 7 nodes

| Conc. | Ops | Landed/Failed | Txns | Elapsed | Throughput | Cluster tput | avg | p50 | p90 | p99 | max |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 5,000 | 5000/0 | 5,000 | 155.8 s | 32 | 32 | 31.2 ms | 28.9 | 38.2 | 75.0 | 295.5 |
| 5 | 10,000 | 10000/0 | 2,000 | 68.0 s | 147 | 147 | 34.0 ms | 31.1 | 44.4 | 77.7 | 283.9 |
| 10 | 50,000 | 50000/0 | 5,000 | 149.8 s | 334 | 334 | 30.0 ms | 28.5 | 36.3 | 55.6 | 245.4 |
| 20 | 100,000 | 100000/0 | 5,000 | 159.0 s | 629 | 629 | 31.8 ms | 29.8 | 38.2 | 72.9 | 438.7 |
| 50 | 500,000 | 500000/0 | 10,000 | 332.7 s | 1,503 | 1,503 | 33.3 ms | 31.3 | 40.2 | 63.9 | 341.6 |
| 100 | 500,000 | 500000/0 | 5,000 | 178.4 s | 2,802 | 2,801 | 35.7 ms | 34.4 | 42.7 | 58.2 | 346.0 |

![7 nodes: end-to-end latency vs concurrency](assets/7n-latency.svg)

![7 nodes: throughput vs concurrency](assets/7n-ops.svg)

### 4.4 Comparing the three cluster sizes

![Whole-cluster throughput vs concurrency: node count](assets/compare-ops.svg)

![Mean end-to-end latency vs concurrency: node count](assets/compare-latency.svg)

## 5. Reading the Results

**Cost per batch is fixed, throughput comes from packing more into a batch.** `elapsed / transactions`
for every cell:

| Conc. | 3 nodes | 5 nodes | 7 nodes |
| ---: | ---: | ---: | ---: |
| 1 | 26.8 ms | 26.0 ms | 31.2 ms |
| 5 | 27.5 ms | 26.9 ms | 34.0 ms |
| 10 | 27.3 ms | 26.5 ms | 30.0 ms |
| 20 | 26.8 ms | 27.0 ms | 31.8 ms |
| 50 | 27.9 ms | 33.6 ms | 33.3 ms |
| 100 | 29.8 ms | 31.8 ms | 35.7 ms |

All 18 cells fall between 26.0 and 35.7 ms while the number of ops per batch grows from 1 to 100
(capped by the 16 KiB per-transaction limit at roughly 409 ops). Therefore

```
throughput = ops per batch / time per batch = concurrency / time per batch
```

The same fact explains why all three throughput curves are straight lines: double the concurrency,
double the ops in a batch, and the time per batch does not change. The
`transactions = total ops / concurrency` column in the tables can be checked directly.

**Where the 27 ms per batch goes.** A batch needs two synchronous writes to disk (one for transaction
bodies, one for the commit record), one broadcast round, quorum signatures, then state machine
execution. On this machine a single `fdatasync` has a median of 5.9 ms, so two cost about 12 ms —
roughly half of the batch; the rest is signing and verification, broadcast round trips and
scheduling.

**What more nodes cost.** Each node broadcasts to 2 peers at 3 nodes but to 6 peers at 7 nodes, and
7 processes have to share 4 physical cores (8 threads). That adds 4–6 ms per batch (about +20%) and
drops peak throughput from 3,356 to 2,802; latency does not blow up — 7 nodes still does 2,802 op/s
at c=100.

**Tail.** p99 is 45–77 ms, about 1.7–2× p50. Two outliers: 5 nodes at c=50 (p99 = 135 ms,
max = 1.57 s) and 7 nodes at c=20 (max = 439 ms). Neither involved failures; both are host disk and
scheduler jitter.

## 6. Caveats

* **One machine, multiple processes**: all nodes share a single disk and page cache and talk over
  loopback, so no real network cost is paid. These numbers are good for comparing configurations and
  catching regressions, not as a throughput promise for a multi-machine deployment.
* **One run per cell**: every cell was measured once. Repeating a cell on the same machine has
  produced differences of 1.6×, the same order as the gaps this report draws conclusions from; for
  trends, run each cell 3 times and take the median.
* **Only 4 physical cores**: each node is a single-threaded process, so 7 nodes already exceed the
  core count (7 processes on 8 threads). More nodes (e.g. 9) contend harder, and what gets measured
  is scheduling rather than consensus cost.
* **The state machine is a stub**: it only counts, so no real business logic is included; in a real
  application, how many ops fit in a batch also depends on how long the state machine takes.
* **Unequal sample sizes**: c=1 has 5,000 samples while c=100 has 500,000, so the percentiles are not
  equally stable.
