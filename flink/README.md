# Flink NDR Benchmark: Evaluating 300+ Security Use Cases at 30k EPS

![Flink Version](https://img.shields.io/badge/Flink-1.18+-blue?style=flat-square)
![Python Version](https://img.shields.io/badge/Python-3.x-green?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)

## Project Overview

This repository contains a benchmarking study evaluating Apache Flink for real-time
Network Detection and Response (NDR/XDR) workloads using PyFlink.

The goal is to compare different Flink execution approaches while running
300+ security detection use cases under a sustained input rate of ~30,000
events per second (EPS) on limited hardware.

This benchmark documents observed behavior under a controlled setup.
It is not intended to represent the maximum throughput capability of Apache Flink.

---

## Benchmark Summary (Observed Results)

Tests were executed on a fixed 100k-event dataset with 50 windowed aggregations
on a 4-vCPU GCP instance.

| Implementation | Total Time | Observed Throughput | Relative Performance |
|----------------|------------|---------------------|----------------------|
| Pure Flink SQL | ~12.5 s | ~8,000 EPS | Baseline |
| SQL + Light Python UDF | ~16.5 s | ~6,000 EPS | ~75% of baseline |
| SQL + Heavy Python UDF* | ~18.0 s | ~5,600 EPS | ~70% of baseline |
| DataStream API | ~27.5 s | ~3,600 EPS | ~45% of baseline |

\* Heavy UDF includes an intentional ~100× MD5 hash per call to separate
computation cost from serialization overhead.

> All values are rounded and represent observed results in this specific environment.

---

## Python UDF Overhead (Key Observation)

The benchmark highlights the relative cost of Python UDF execution:

- JVM ↔ Python serialization: ~4.0 s (~75%)
- Detection logic execution: ~1.4 s (~25%)

**Observation:**  
In this workload, cross-language serialization overhead was higher than
the actual detection logic cost.

---

## Input Schema & Detection Model

### Input Events (Zeek-style DNS telemetry)

| Field | Type | Purpose |
|------|------|---------|
| src_ip | STRING | Entity-based aggregation |
| query_length | INT | DNS tunneling indicators |
| response_code | INT | NXDOMAIN anomaly detection |
| bytes_sent | INT | Data exfiltration tracking |
| ttl | INT | Fast-flux indicators |

### Example Detection Logic (30s Windows)

- Tunneling: `AVG(query_length) > 200`
- Exfiltration: `SUM(bytes_sent) > 500000`
- DGA: `COUNT(DISTINCT query_domain) > 50`
- Threat score: weighted aggregation of triggered rules

---

## Execution Model Notes

Based on this benchmark:

- Flink SQL benefited from planner optimizations and JVM-only execution
- Python UDFs introduced additional overhead due to cross-language serialization
- DataStream API required more explicit state handling and showed lower observed throughput

Results are workload- and configuration-dependent.

---

## Scalability Notes (Illustrative Only)

| Metric | Flink SQL | DataStream API |
|-------|-----------|----------------|
| Estimated Parallelism | ~6 | ~30 |
| Relative Resource Cost | Lower | Higher |
| Implementation Effort | Lower | Higher |

These values are indicative and depend on tuning, hardware, and workload design.

---

## Test Environment

**Hardware**
- OS: Ubuntu 22.04.5 LTS
- CPU: 4 vCPU (Intel Xeon @ 2.20 GHz)
- RAM: 11 GB

**Software**
- Apache Flink: 1.18
- Runtime: PyFlink
- Deployment: Single-node / local cluster

---

## Reproducibility

All benchmark code and configurations are included in this repository.
Users are encouraged to run the benchmarks in their own environments
to observe performance under different conditions.

---

## Disclaimer

This repository reports rounded, observed benchmark results.
It does not claim performance limits or guarantees.
Apache Flink can achieve significantly higher throughput
with appropriate tuning and cluster sizing.
