# VN-MIFE: Verifiable Noisy Multi-Input Functional Encryption for Private Computation Offloading

## Overview

The implementation builds upon:

- A modified version of the [gofe](https://github.com/JasZal/gofe) functional encryption library.
- The [Google Differential Privacy library](https://github.com/google/differential-privacy).
- The go [ristretto255 implementation](https://github.com/gtank/ristretto255) of the [ristretto group](https://ristretto.group).
- The standard ed25519 implementation from the go crypto library to create and verify the signatures.
- The standard sha256 implementation from the go crypto library to create SHA-256 hashes.
- A modified version of [jTasklet](https://github.com/drasyl/drasyl/tree/jtasklet2) based on [drasyl](https://github.com/drasyl/drasyl).

### Extensions to `gofe`

This fork evaluates multiple noisy functional encryption schemes:

- **VN-MIFE** (proposed scheme)
- [**DyNo**](https://github.com/fentec-project/gofe)
- **DiffPipe**

### Extensions to `drasyl` and `jTasklet`.

[drasyl](https://github.com/drasyl/drasyl) is a high-performance framework for rapid development of distributed applications.
jTasklet is a Java implementation of the [Tasklet](https://ieeexplore.ieee.org/document/7756224) framework for distributed computation offloading build on top of drasyl.
Multiple publications have evaluated this implementation in real-world settings:

- https://doi.org/10.1109/SOSE52839.2021.00021
- https://doi.org/10.1109/ICC45041.2023.10279326
- https://doi.org/10.1109/PerComWorkshops56833.2023.10150261
- https://doi.org/10.1145/3578354.3592866
- https://doi.org/10.1145/3672608.3707729
- https://nbn-resolving.org/urn%3Anbn%3Ade%3Agbv%3A18-ediss-124485
- https://doi.org/10.1016/j.comcom.2025.108294

We extended the `jTasklet` computation offloading system to support the VN-MIFE scheme for privacy-preserving computation offloading.
To avoid introducing an additional entity, our implementation assigns the authority the role of the broker, which allocates computational resources in the system.


---

## Repository Structure
```text
VN-MIFE-Project/
├── tamarin-proofs/                 # Tamarin proof checks of output-soundness, query binding, and replay protection
├── gofe/                           # Modified version of gofe extended with the VN-MIFE scheme
├── vn-mife/                        # Benchmarks and CLI implementation of VN-MIFE
│   ├── artifact/
│   │   ├── benchmarking/           # Benchmarking for DyNo, VN-MIFE, and DIFFPipe
│   │   │   ├── datasets/           # DyNo fork datasets used for benchmarking
│   │   │   ├── benchmarking.go     # Benchmarking implementation in Go
│   │   │   ├── convert_datasets.py # Converts DyNo datasets into JSON inputs for offloading system
│   │   ├── results/                # Output directory for benchmark results
│   │   ├── compile-vnmife-cli.sh   # Cross-platform build script (Linux, macOS, Windows x64/ARM)
│   ├── cmd/                        # CLI for setup, encryption, aggregation, signing and verification
│   │                               # Used by the computation offloading system
├── computation-offloading/         # Fork of drasyl with extended jTasklet integrating VN-MIFE
│   │ docker-compose.yml            # Docker Compose configuration to run authority, analyst, aggregator and consumer
```

---

## Run the Benchmarks
1. Run the benchmarking:
```bash
cd vn-mife
go run ./artifact/benchmarking/benchmarking.go
```

Runtimes are stored in `./artifact/results/benchmarking_runtime.txt`.

Our measured runtimes from the paper are stored under `./artifact/results/paper/`.

The three signature checks and the complete cached-digest verification path can be benchmarked directly in Go:

```bash
cd gofe
go test ./innerprod/vnmife -run '^$' -bench 'BenchmarkVerify(ThreeSignatures|Envelope)$'
```

## Run the Computation Offloading

The easiest way to test our computation offloading implementation is to use our Docker Compose setup.

1. Navigate to the directory: `cd computation-offloading`
2. Start the Docker Compose setup:

```bash
docker compose up
```

This setup starts a broker/authority, an analyst VM, a commitment aggregator, and a consumer that offloads a function.
We provide five tasks that the consumer can offload into the system based on the datasets of DyNo. You can find them in `computation-offloading/tasks`.
If you want to change the task that is offloaded and computed, you must adjust the task in the `docker-compose.yml` for the `consumer` service, for example:

```yaml
  consumer:
    ...
    hostname: consumer-1
    ...
    command:
      - >
        ...
        exec jtasklet.sh offload
        ...
        --task /tasks/<THE-TASK>.json
    ...
```

You can find statistics of the computation offloading (e.g., timings) in the `computation-offloading/experiment` folder.

**Note:** The broker/authority, analyst VM, aggregator, and consumer do not have to run on the same system (they only need to be connected to the Internet). If you run them on different machines, pass the broker and aggregator public keys to the consumer using `--broker`, `--aggregator`, and `--peers`.

## Build the CLI
1. Use our script `compile-vnmife-cli.sh`:
```bash
./vn-mife/compile-vnmife-cli.sh
```

The script saves the compiled files in the same directory and cross-compiles them for Windows, Linux, and macOS (x64 and ARM).


**Acknowledgment:**
Generative AI assisted in the creation of non-critical boilerplate code components in this project.
The authors thoroughly reviewed, validated, and, where necessary, corrected all AI generated code prior to integration.
The authors exclusively developed the conceptual design and implementation of all core components, in particular the cryptographic primitives, protocols, and security relevant mechanisms.
The authors used generative AI to derive the Tamarin models and proofs from the formal model and proof sketches presented in the paper. All reported proof results were mechanically checked with Tamarin.
