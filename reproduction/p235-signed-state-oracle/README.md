# Worked signed-state oracle: source companion

This is the runnable source companion to Supplementary Data Sheet 9 of *Stateful Computation on Bitcoin's Base Layer: A Reply to a Scoping Review of Bitcoin Oracle Designs* (30 December 2026 approved revision). It is a synthetic experiment for separate, isolated local BSV 1.2.3 and Bitcoin Core 32.1 regtest nodes. It is not a claim of public-network settlement, production latency, oracle truth, historical Manager reproduction or general computability from finite tests.

## What is included

- `oracle_manager.py`: signed state transition construction, Rabin price report and per-event key derivation.
- `node_runtime.py` and `run_dual_regtest.sh`: local native node comparator and disposable loopback-only runner.
- `script_model_ctx.py`, `make_model.py`, and `model_guard.json`: the separate evaluation model and historical source-generation guard. The model is already present; the generator retains its original disposable working-directory path and is not required for normal execution.
- `replay_offline.py`, `v003_exact_replay_control.py`, and `verify_native_receipts.py`: offline checks and verification programs. Archived records are intentionally not duplicated here; obtain the exact recorded fixtures from Supplementary Data Sheet 9.
- `vendor/`: source dependencies. Five files are byte-identical to the MIT-licensed pinned sources already in this repository (commit 84d43f8bb464ca87d11ad1d5d76146adb4076d84) and in [original-bitcoin-script v1.1.0](https://github.com/prof-faustus/original-bitcoin-script/tree/v1.1.0) (commit 9deec3b43a05b3309023b8383625cf00873c860a). The four m3 modules are the author's independently developed local test/variant code, not a reviewer-supplied patch. The five upstream modules and the derived evaluator retain the original repository's MIT and Bitcoin 0.1.5 MIT/X11 attribution; see [the repository licence](../../LICENSE). Node executables are external dependencies and are not redistributed.

Exact source provenance: each source member is byte-identical to the approved Data Sheet 9 archive except the single removal of an internal task-description line from the module docstring of `oracle_manager.py`; an AST comparison excluding that docstring was exact. Original source SHA-256 d2652f3f19dd6ca3f169d7ce8b721a4c36a75335c601dd8f3457226ed7c33120; public source SHA-256 bc4d7f46c6cf3ad13438fcbbc7e3dc9a805e6bf1b804f459324fd698993facc7. `SHA256SUMS` covers all 18 source and guard files. No previous tag, commit, result or executable was changed.

## Reproduce

Python 3 with `cryptography` installed. Execute inside an isolated, disposable environment; no credentials or real funds are needed for the separate offline model:

```sh
sha256sum -c SHA256SUMS
python -B oracle_manager.py offline --out fresh-offline-result.json
python -B v003_exact_replay_control.py
```

For native regtest, independently obtain the stock release executables, verify their hashes against the Data Sheet 9 binary receipts, and use a fresh loopback-only Linux network namespace with iproute2 and unshare. Substitute the actual absolute paths to the four stock executables, the program folder and a new output directory:

```sh
unshare -Urn bash run_dual_regtest.sh BSV_BITCOIND BSV_CLI BTC_BITCOIND BTC_CLI 580ac61190154da31aac3f82d13c4254ef453d70e1bf2c39d338dac5129c92ac 83dad233fb62b1b2931efd446f7c66fe02585055143e0f0087c742732c75b52d PROGRAM_ROOT NEW_OUTPUT_DIR
```

The launcher requires a fresh isolated namespace, verifies the binary digests, generates fresh local test credentials, uses disposable datadirs, and stops its own processes. Never point it at existing datadirs or a public network. Compare the locally generated results only with the appropriate scope in the paper. Previous recorded native evidence is in the supplementary archive. To verify those exact records after obtaining the archive, call `python -B verify_native_receipts.py native-run-003` and `python -B replay_offline.py offline_extended.json` from its extracted root.

## Source release verification (30 December 2026)

All 16 Python source files compiled. An actual in-memory replay of the approved archived synthetic model using the published-source version reproduced 8 positive, 20 negative, and 8 unique derived event keys. A separate synthetic Merkle proof fixture passed, and all 3 tamper controls were rejected. No stock node was started or rerun for this source publication. The recorded native results and scope remain as described in the Data Sheet; no raw transactions, archived logs, data, binaries or private material have been added to this repository.
