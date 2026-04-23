# CrossChainBridgeTrap

> A Drosera trap that detects cross-chain bridge exploits at the moment reserves start draining, modeled after the **Kelp DAO / LayerZero $292M attack** of April 18, 2026.

## Table of Contents

- [The Exploit This Prevents](#the-exploit-this-prevents)
- [Detection Strategy](#detection-strategy)
- [Contract Architecture](#contract-architecture)
- [Configuration](#configuration)
- [Thresholds](#thresholds)
- [drosera.toml](#droseratoml)
- [Build & Test](#build--test)
- [Dryrun](#dryrun)
- [Deploy](#deploy)
- [Customizing for Your Bridge](#customizing-for-your-bridge)
- [Limitations](#limitations)
- [License](#license)

---

## The Exploit This Prevents

**Kelp DAO — $292,000,000 drained — April 18, 2026**

Kelp DAO is a liquid restaking protocol. Users deposit ETH, Kelp routes it through EigenLayer for extra yield, and issues `rsETH` as a receipt. rsETH ships to 20+ L2s (Base, Arbitrum, Linea, Blast, Mantle, Scroll) via LayerZero's OFT (Omnichain Fungible Token) standard.

Kelp's bridge held the rsETH reserves backing all L2 wrapped versions — making it a **single catastrophic point of failure**.

### How the attack worked

1. **Misconfiguration** — Kelp configured their LayerZero OApp with a **1-of-1 DVN** (Decentralized Verifier Network). One signer. No redundancy. Against LayerZero's own recommendations.

2. **Infrastructure compromise** — Attackers identified the RPC nodes that the DVN relied on to verify transactions. They compromised **two** of those RPC nodes (swapping binaries on independent clusters).

3. **DDoS forcing function** — The DVN also queried uncompromised external RPCs for cross-validation. Attackers ran a coordinated DDoS against the clean RPCs between 10:20–11:40 a.m. PT, forcing failover to the **poisoned** nodes.

4. **The forged message** — The poisoned nodes lied selectively about one specific transaction. The DVN approved a fraudulent "release 116,500 rsETH to 0xATTACKER" message.

5. **Cleanup** — The malicious node binaries self-destructed after success, wiping logs.

### Why audits didn't catch it

> "The attacker did not break the cryptography of the underlying blockchain, nor did they find a vulnerability in the core Kelp DAO smart contracts. Instead, they targeted the LayerZero bridge by manipulating the cross-chain messaging layer itself. The bridge worked as designed — it just believed the wrong information."

The smart contracts passed audits. The **trust assumptions underneath the contracts** were what failed.

### Contagion

- DeFi TVL dropped from $99.5B → $85.2B in a single day
- Aave and Compound V3 froze rsETH markets
- Lido paused earnETH
- Ethena paused OFT bridges
- Arbitrum Security Council froze 30,766 ETH (~$71M)
- Attackers still moved $175M to fresh wallets

---

## Detection Strategy

The trap fires on **any** of four layered signals:

### Layer 1 — Single-Block Reserve Drain

If the bridge's reserve token balance drops by **≥15%** between consecutive samples, this is a critical drain.

```
bps = (previous - current) * 10_000 / previous
if bps >= RESERVE_DRAIN_BPS (1500) → trigger CRITICAL:BRIDGE_DRAIN
```

### Layer 2 — Cumulative Drain

A patient attacker may drain 5% per block over a sample window. The trap sums drain across the last `block_sample_size` samples.

```
cumulative_bps = (oldest - current) * 10_000 / oldest
if cumulative_bps >= CUMULATIVE_DRAIN_BPS (2500) → trigger HIGH:CUMULATIVE_DRAIN
```

### Layer 3 — Wrapped Token Supply Spike

On the destination chain, if the wrapped token's `totalSupply()` inflates by **≥10%** between samples, the bridge may have minted against a forged message.

```
mint_bps = (supply_now - supply_prev) * 10_000 / supply_prev
if mint_bps >= SUPPLY_MINT_SPIKE_BPS (1000) → trigger HIGH:SUPPLY_MINT_SPIKE
```

### Layer 4 — DVN Configuration Drift

The trap calls `getSendLibrary(oApp, dstEid)` on the LayerZero endpoint and compares it to `defaultSendLibrary(dstEid)`. If they're **equal**, the OApp hasn't explicitly hardened its DVN set — that's the exact Kelp misconfiguration.

This layer fires **once** on the transition from "custom" to "default", so the response contract isn't spammed every block.

```
if prev.usingDefaultLib == 0 && cur.usingDefaultLib == 1 → trigger MEDIUM:DVN_DOWNGRADE
```

---

## Contract Architecture

```
┌─────────────────────────┐   every block   ┌────────────────────────┐
│ Drosera Network Operator │────────────────►│ CrossChainBridgeTrap   │
└─────────────────────────┘                  │ .collect() view        │
                                             │ .shouldRespond() pure  │
                                             └──────────┬─────────────┘
                                                        │ (true, data)
                                                        ▼
                                             ┌────────────────────────┐
                                             │CrossChainBridgeResponse│
                                             │ .handleIncident(data)  │
                                             ├────────────────────────┤
                                             │ • Emit IncidentDetected│
                                             │ • Emit AlertSent       │
                                             │ • if CRITICAL/HIGH:    │
                                             │     pause() target     │
                                             └────────────────────────┘
```

### Files

| File | Purpose |
|---|---|
| `src/CrossChainBridgeTrap.sol` | Trap logic (collect/shouldRespond) |
| `src/CrossChainBridgeResponse.sol` | Response handler (alerts + auto-pause) |
| `test/CrossChainBridgeTrap.t.sol` | 10 unit tests covering every trigger |
| `drosera.toml` | Hoodi testnet Drosera configuration |

---

## Configuration

Edit the constants at the top of `src/CrossChainBridgeTrap.sol`:

```solidity
address public constant MONITORED_TOKEN     = 0x...; // e.g. rsETH
address public constant BRIDGE_ADDRESS      = 0x...; // your OFT adapter
address public constant OAPP_ADDRESS        = 0x...; // your OApp
address public constant LZ_ENDPOINT         = 0x1a44076050125825900e736c501f859c50fE728c;
uint32  public constant DST_EID             = 30101; // destination endpoint id
```

Then rebuild: `forge build`.

---

## Thresholds

| Constant | Value | Meaning |
|---|---|---|
| `RESERVE_DRAIN_BPS` | 1500 (15%) | Single-block drain threshold |
| `CUMULATIVE_DRAIN_BPS` | 2500 (25%) | Multi-block drain threshold |
| `SUPPLY_MINT_SPIKE_BPS` | 1000 (10%) | Wrapped-token mint anomaly |
| `MIN_SAMPLES_FOR_CUMULATIVE` | 4 | Min samples before cumulative check |

### Tuning advice

- **Lower** values = stricter protection, more false positives
- **Higher** values = less noise, later detection
- Thresholds are **basis points** (10000 = 100%)

---

## drosera.toml

```toml
ethereum_rpc = "https://ethereum-hoodi-rpc.publicnode.com"
drosera_rpc  = "https://relay.hoodi.drosera.io"
eth_chain_id = 560048
drosera_address = "0x91cB447BaFc6e0EA0F4Fe056F5a9b1F14bb06e5D"

[traps.cross_chain_bridge]
path                  = "out/CrossChainBridgeTrap.sol/CrossChainBridgeTrap.json"
response_contract     = "0x...set after deploying Response..."
response_function     = "handleIncident(bytes)"
cooldown_period_blocks = 5
min_number_of_operators = 1
max_number_of_operators = 3
block_sample_size     = 10
private_trap          = false
whitelist             = []
```

---

## Build & Test

```bash
npm install           # installs drosera-contracts + forge-std
forge build           # compiles trap + response + tests
forge test -vv        # 10 tests, all must pass
```

Expected output:

```
Suite result: ok. 10 passed; 0 failed; 0 skipped
```

---

## Dryrun

```bash
export DROSERA_PRIVATE_KEY=<your_key_without_0x>
drosera dryrun
```

The dryrun fetches real blocks from the configured `ethereum_rpc` and runs one full `collect() + shouldRespond()` cycle.

> **Note**: The default addresses in the source point to production protocols on Ethereum mainnet. A dryrun against Hoodi testnet will revert on `collect()` because those contracts don't exist there. Either switch `ethereum_rpc` to mainnet, or set addresses to testnet equivalents.

---

## Deploy

```bash
# 1. Deploy the Response contract first
forge create src/CrossChainBridgeResponse.sol:CrossChainBridgeResponse \
  --rpc-url $ETH_RPC \
  --private-key $DEPLOYER_KEY \
  --broadcast

# 2. Update drosera.toml with the Response contract address

# 3. Register the trap with the Drosera network
drosera apply
```

---

## Customizing for Your Bridge

### LayerZero OFT (like Kelp DAO)
Set `LZ_ENDPOINT`, `DST_EID`, `MONITORED_TOKEN`, `BRIDGE_ADDRESS`, `OAPP_ADDRESS`.

### Circle CCTP
- Replace Layer 4 (DVN check) with CCTP attestation domain verification
- Other layers (reserve drain, supply spike) work unchanged

### Axelar GMP
- Replace Layer 4 with Axelar Gateway authorization checks
- Keep all other layers

### Connext / xERC20
- Same pattern — monitor reserves + supply, swap the misconfig check for Connext's governance config

---

## Limitations

1. **Latency** — Drosera operators execute each block but the trap itself doesn't fire until the *next* block after the attack begins. For billion-dollar bridges, pair with a pre-emptive circuit breaker in the bridge itself.

2. **Oracle dependency** — Layer 4 (DVN check) assumes LayerZero V2. Not applicable to other protocols.

3. **False positives** — A legitimate whale withdrawal > 15% will trigger Layer 1. Tune `RESERVE_DRAIN_BPS` based on your bridge's normal traffic.

4. **Response contract gas** — `pause()` is called from the response handler. If your protocol's pause function is gas-heavy, operators may drop the tx.

---

## References

- **LayerZero docs**: https://docs.layerzero.network
- **Drosera docs**: https://dev.drosera.io/
- **TRM Labs blog**: https://www.trmlabs.com/resources/blog

---

## License

MIT
