# Independent candidate and digest checks

`kernel_parity.py` compiles the uniform-nonce wrapper once through its CPU path and compares every candidate with Python code that serializes the complete BIP143 preimage. The checked run examined 40,960 nonce samples across five public fixtures. Both paths returned the same 322 gate candidates. All 1,536 full digest comparisons, reduced modulo secp256k1's group order, also agreed.

The receipt is `receipts/kernel_parity.json`. It records the source archive, compiler flags, source and binary hashes, public transaction templates, nonce-buffer hashes, each candidate index, and the case outcomes. The lock fixtures derive their scalars from public labels placed inside separated cells. Their ordinary private key is the constant one. They belong only to conformance tests.

## Run

From the repository root:

```sh
python3 research/pqsb_01/kernel_parity.py \
  --source /path/to/PQSB-upstream \
  --count 8192 \
  --receipt research/pqsb_01/receipts/kernel_parity.json
python3 -m unittest discover -s research/pqsb_01 -p 'test_kernel_parity.py' -v
```

## Checks performed

Every fixture starts its nonce buffer with 32 zero bytes followed by 32 bytes of `ff`. Subsequent nonces are SHA-256 values of explicit public labels and counter encodings. The direct oracle checks every gate and requires a distinct opening at each position. The CPU kernel applies the same distinctness condition. Both sides exclude pins at this stage, matching the kernel's role as a candidate filter; final pin selection and transaction verification occur in the host signing runner.

Five transaction and lock shapes cover serialized-output hashing in one, two, three, and four SHA-256 blocks. The four-block case uses the advertised maximum of 247 output bytes. The largest lock fixture has ten positions and eleven digest contexts, exercising the array boundary supported by the kernel. Three other cases have two positions and one has three.

The four accompanying unit tests check the direct oracle's handling of a repeated opening with opposite signs, an assignment that requires choosing an alternative candidate, a missing gate match, and deterministic nonce replay. The executable compares the complete sets of accepted indexes and rejects any false positive, false negative, duplicate probe, missing probe, or empty positive-candidate fixture.

## Scope

This result covers CPU execution of the wrapper that also builds for CUDA. GPU compilation, device execution, and RTX 5080 throughput remain host measurements. The deterministic nonce buffers serve as public test vectors. The production search path obtains its nonce buffers from the operating-system random source.

Matching the finite candidate sets supplies evidence for the digest transport and gate filter. It leaves the security proof's assumptions and the full Script-to-predicate argument to their separate reviews. Gate candidates still require the host's pin checks, witness assembly, and consensus verification before becoming accepted spends.

## CUDA compile and link validation

The isolated CUDA 13.1.0 toolchain compiled and linked the kernel for `sm_120` successfully. NVCC reported version 13.1.80, and the build took 41.58 seconds. The 6,224,800-byte binary has SHA-256 `1d8b416535bfdd36cce56ad507e84728075fb276150e82441544548ebc1809e3`.

`receipts/cuda_compile.json` records `passed=true` and `gpu_executed=false`. The toolkit used unmodified official `cuda_nvcc`, `cuda_cudart`, `cuda_cccl`, `cuda_crt`, and `libnvvm` redistributables, whose archives total 77,537,568 bytes. Every archive matched its published and pinned hash. CUDA 13.1 packages the compiler's CRT headers and NVVM components separately, so this setup includes them explicitly.

For `nonce_kernel`, ptxas reports 93 registers, a 672-byte stack frame, and zero spill stores or loads. The compiler emitted no warnings. These resource counts describe generated code; device throughput remains unmeasured.

The compiler setup lives in `/workspace/scratch/f53913ea7765/cuda-13.1.0-pqsb`. Its binary was left unexecuted. The compile step can be reproduced with:

```sh
python3 research/pqsb_01/cuda_compile.py \
  --source /path/to/PQSB-upstream \
  --release 13.1.0 \
  --prefix /task/scratch/pqsb-cuda-13.1.0 \
  --receipt research/pqsb_01/receipts/cuda_compile.json
```

The runner verifies the source archive and downloads only the required official components. Temporary extraction directories are removed as components are installed. System libraries and driver files remain untouched. GPU parity and RTX 5080 performance require the separate device run.

### Recorded CUDA 12.9 host incompatibility

`cuda_compile.py` downloaded the official CUDA 12.9.1 `cuda_nvcc`, `cuda_cudart`, and `cuda_cccl` redistributables into a task-specific scratch prefix. Each archive matched both the published SHA-256 value and the expected hash embedded in the runner. The resulting compiler reported nvcc 12.9.86.

The initial `sm_120` compile stopped in the CUDA and host C-library headers. This host runs glibc 2.41. Its `cospi`, `sinpi`, `cospif`, and `sinpif` declarations have `noexcept(true)` specifications that conflict with the CUDA 12.9 declarations in `crt/math_functions.h`. NVCC returned status 2 with four errors before validating the kernel. `receipts/cuda_compile_12_9_failure.json` retains the complete diagnostics and records `passed=false` and `gpu_executed=false`.

The superseded CUDA 12.9 toolchain was removed after its receipt was saved. Its attempt can be reproduced on a suitable host with:

```sh
python3 research/pqsb_01/cuda_compile.py \
  --source /path/to/PQSB-upstream \
  --release 12.9.1 \
  --prefix /task/scratch/pqsb-cuda-12.9.1 \
  --receipt research/pqsb_01/receipts/cuda_compile_12_9_failure.json
```

The CUDA 13.1 retry resolved the observed host-header conflict using the official headers.
