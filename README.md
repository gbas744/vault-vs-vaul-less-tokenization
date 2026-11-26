# From Vault to Vault-less: Tokenization Benchmark

This repository contains the benchmarking scripts and synthetic data generation code for the paper:

**"From Vault to Vault-less: An Empirical Performance and Lifecycle Analysis of Format-Preserving Encryption for PCI DSS Scope Reduction in Payment Systems"**

## Overview
This project empirically compares a vault-based tokenization system (MySQL-backed) against a vault-less tokenization engine (NIST FF1 Format-Preserving Encryption) under single-transaction, concurrent, and scaled workloads.

## Prerequisites
- Python 3.12+
- Docker (for running the MySQL 8.4.13 instance)
- Install the required Python packages:
  ```bash
  pip install -r requirements.txt

#  Setup Instructions
Start the MySQL Database (Docker):
Run the following command to start the vault database:

docker run --name bench-mysql -e MYSQL_ROOT_PASSWORD=rootpass -e MYSQL_DATABASE=tokenization_bench -e MYSQL_USER=bench -e MYSQL_PASSWORD=benchpass -p 3306:3306 -d mysql:8

# Run the Benchmarks:
## Baseline Comparison (Single-Transaction):

python benchmark_v3_mysql.py

## Concurrency Analysis (Multiprocessing):

python benchmark_v4_concurrency.py

## Scaling Analysis (1k to 100k records):

python benchmark_v5_scaling.py

## Linkability Mitigation (Per-Merchant Tweak):

python benchmark_v6_tweak.py

## Key Rotation Lifecycle Cost:

python benchmark_v7_rotation.py

# Citation
If you use this code in your research, please cite our paper.
