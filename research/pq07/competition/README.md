# SHRINCS+ 2,998-byte baseline

The accepted competition entry at `7ba1e4bbf80913d835c2c1d3d56ee5643ed823ed` uses BGS-CC under a four-layer hypertree with heterogeneous WOTS+C. Its wire has 184 129-bit nodes, a 16-byte randomizer and 120 bits of counters, totaling 2,998 bytes. Its three RV64IM images total 8,700 bytes and its public key is 16 bytes. The pinned contest contract proves a single-user strong-unforgeability bound of `Q / 2^127` for a classical shared random oracle and at most `2^40` signing requests. [Accepted entry](https://github.com/Layr-Labs/shrincs.golf/pull/170) · [Pinned rules](https://github.com/Layr-Labs/shrincs.golf/blob/7ba1e4bbf80913d835c2c1d3d56ee5643ed823ed/RULES.md)

The independent probe executes the three published images using SHA-256 as a concrete oracle on one fixed synthetic key and message. It checks the signature digest, accepts the original message and rejects single-bit changes to the message and signature. It counts calls, virtual cycles and charged blocks under the competition cost model. The receipt records five timings for the same fixture. SHA-256 padding and host timings are outside the virtual cost model.

The upstream CI run is the historical certificate receipt. The local probe reproduces selected behavior and sizes. Its sampled execution gives no additional security proof or claim about quantum oracle access. [Upstream benchmark check](https://github.com/Layr-Labs/shrincs.golf/actions/runs/47340006568/job/145065103778)

To repeat the measurement from the project root on little-endian Linux with Git, Python 3, a C++20 compiler and OpenSSL development headers, run the following commands.

```sh
git clone --no-checkout https://github.com/Layr-Labs/shrincs.golf.git /tmp/shrincs-golf
python3 research/pq07/competition/reproduce.py /tmp/shrincs-golf
```
