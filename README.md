# FastTP and CommTP

C++ implementations of the TP-PSI, TP-PSD, and TP-PSI-CA protocols from
**Efficient Third-Party Private Set Operations under Maximal Semi-Honest Collusion**.

## Build

Requires Docker and an x86-64 CPU with AES, PCLMUL, AVX2, BMI2, and ADX support.
The Dockerfile installs the dependencies and builds the executable.

```bash
docker build --platform linux/amd64 -t tp-bench .
docker run --rm -it --name tp-bench tp-bench bash
```

## Run

Keep the container running. Run one command in each of three other terminals:

```bash
docker exec -it tp-bench tp --inputsize 12 --role p1 --protocol fast-psi
docker exec -it tp-bench tp --inputsize 12 --role p2 --protocol fast-psi
docker exec -it tp-bench tp --inputsize 12 --role q  --protocol fast-psi
```

All roles must use the same protocol and input size. `--inputsize` is an exponent:
12 means 2^12 elements, 16 means 2^16, and 20 means 2^20.

| Operation | FastTP | CommTP |
| --- | --- | --- |
| Intersection | `fast-psi` | `comm-psi` |
| Set difference (Y minus X) | `fast-psd` | `comm-psd` |
| Intersection cardinality | `fast-psi-ca` | `comm-psi-ca` |

Inputs are generated automatically with 20 common elements. Q prints the
verified result; each role reports its timings. Run one experiment at a time.
Exit the container shell when finished.
