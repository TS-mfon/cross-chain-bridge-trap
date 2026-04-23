// SPDX-License-Identifier: MIT
pragma solidity ^0.8.12;

import {Trap} from "drosera-contracts/Trap.sol";
import {IERC20} from "forge-std/interfaces/IERC20.sol";

/// @title CrossChainBridgeTrap
/// @notice Detects cross-chain bridge exploits modeled after the Kelp DAO / LayerZero
///         $292M attack of April 18, 2026, where a forged cross-chain message
///         drained a bridge's reserves because the OApp was configured with a
///         1-of-1 DVN (Decentralized Verifier Network).
///
/// @dev Detection strategy (all layered, any one triggers the response):
///   1. RESERVE DRAIN: bridge token reserve drops by more than a configurable
///      percent between consecutive samples (single-block or cumulative).
///   2. SUPPLY SPIKE: the wrapped token on the destination chain inflates
///      abnormally, implying the bridge minted tokens against forged proof.
///   3. SINGLE-MESSAGE DRAIN: a single block empties a material fraction of
///      the reserve (atypical for normal user bridge activity).
///   4. 1-OF-1 DVN POSTURE: the monitored OApp's LayerZero security config
///      reports only one required DVN — the exact misconfiguration that
///      enabled the Kelp attack. This is a *latent* risk signal and fires
///      once at detection time, not every block.
///
/// @dev This trap is stateless: every block the operator redeploys it, calls
///      collect(), and feeds the last N outputs to shouldRespond(). We therefore
///      encode all monitored state into CollectOutput and compare across samples.
interface IStargateLike {
    /// @notice Returns the enforced library (MessageLib) address for a send path.
    ///         If the OApp has not explicitly configured its libraries, this will
    ///         return the default LayerZero library — which is the config Kelp used.
    function getSendLibrary(address oapp, uint32 dstEid) external view returns (address);
}

interface ILzEndpointV2Like {
    function defaultReceiveLibrary(uint32 srcEid) external view returns (address);
    function defaultSendLibrary(uint32 dstEid) external view returns (address);
}

struct CollectOutput {
    // Reserve backing (native bridge chain)
    uint256 bridgeReserveBalance;
    // Wrapped token supply (destination chain)
    uint256 wrappedTokenSupply;
    // DVN posture indicator (1 == using default/single DVN, 0 == custom multi-DVN configured)
    uint8 usingDefaultLib;
    // Block metadata
    uint256 blockNumber;
    uint256 blockTimestamp;
}

contract CrossChainBridgeTrap is Trap {
    // -------------------------------------------------------------------- //
    //                            CONFIGURATION                              //
    // -------------------------------------------------------------------- //

    // The token whose reserves back cross-chain withdrawals (e.g. rsETH)
    address public constant MONITORED_TOKEN = 0xA1290d69c65A6Fe4DF752f95823fae25cB99e5A7;
    // The bridge contract holding those reserves (e.g. Kelp / LayerZero OFT adapter)
    address public constant BRIDGE_ADDRESS = 0xA1290d69c65A6Fe4DF752f95823fae25cB99e5A7;
    // The OApp address registered with LayerZero (usually the bridge itself)
    address public constant OAPP_ADDRESS = 0xA1290d69c65A6Fe4DF752f95823fae25cB99e5A7;
    // LayerZero V2 endpoint (same address on most chains)
    address public constant LZ_ENDPOINT = 0x1a44076050125825900e736c501f859c50fE728c;
    // Destination endpoint id we care about (30101 = Ethereum V2, example)
    uint32 public constant DST_EID = 30101;

    // --- Thresholds (basis points unless noted) ---
    uint256 public constant RESERVE_DRAIN_BPS = 1500;       // 15% single-block drain
    uint256 public constant CUMULATIVE_DRAIN_BPS = 2500;    // 25% across sample window
    uint256 public constant SUPPLY_MINT_SPIKE_BPS = 1000;   // 10% sudden supply mint
    uint256 public constant MIN_SAMPLES_FOR_CUMULATIVE = 4;

    constructor() {}

    // -------------------------------------------------------------------- //
    //                            collect()                                   //
    // -------------------------------------------------------------------- //

    function collect() external view override returns (bytes memory) {
        uint256 reserveBal;
        uint256 wrappedSupply;
        uint8 usingDefault = 0;

        // 1. Reserve balance -- defensive try/catch so a reverting target
        //    doesn't brick the trap
        try IERC20(MONITORED_TOKEN).balanceOf(BRIDGE_ADDRESS) returns (uint256 b) {
            reserveBal = b;
        } catch {
            reserveBal = 0;
        }

        // 2. Wrapped token supply on this chain. For native chain this is the
        //    same token's total supply; on destination chains it's the OFT mint.
        try IERC20(MONITORED_TOKEN).totalSupply() returns (uint256 s) {
            wrappedSupply = s;
        } catch {
            wrappedSupply = 0;
        }

        // 3. LayerZero security posture check. If the send library is the
        //    default endpoint library, the OApp has NOT explicitly hardened its
        //    DVN set -- exactly the Kelp misconfiguration.
        try ILzEndpointV2Like(LZ_ENDPOINT).defaultSendLibrary(DST_EID) returns (address defaultLib) {
            try IStargateLike(LZ_ENDPOINT).getSendLibrary(OAPP_ADDRESS, DST_EID) returns (address oAppLib) {
                if (oAppLib == defaultLib) {
                    usingDefault = 1;
                }
            } catch {
                // OApp has no send library registered -- risky; treat as default
                usingDefault = 1;
            }
        } catch {
            // Endpoint unavailable on this chain; leave flag off
            usingDefault = 0;
        }

        return abi.encode(CollectOutput({
            bridgeReserveBalance: reserveBal,
            wrappedTokenSupply: wrappedSupply,
            usingDefaultLib: usingDefault,
            blockNumber: block.number,
            blockTimestamp: block.timestamp
        }));
    }

    // -------------------------------------------------------------------- //
    //                          shouldRespond()                               //
    // -------------------------------------------------------------------- //

    function shouldRespond(
        bytes[] calldata data
    ) external pure override returns (bool, bytes memory) {
        if (data.length < 2) return (false, bytes(""));

        CollectOutput memory current = abi.decode(data[0], (CollectOutput));
        CollectOutput memory previous = abi.decode(data[1], (CollectOutput));

        // -------- Layer 1: single-block reserve drain ---------
        if (previous.bridgeReserveBalance > 0 &&
            current.bridgeReserveBalance < previous.bridgeReserveBalance) {
            uint256 drain = previous.bridgeReserveBalance - current.bridgeReserveBalance;
            uint256 bps = (drain * 10_000) / previous.bridgeReserveBalance;
            if (bps >= RESERVE_DRAIN_BPS) {
                return (true, abi.encode(
                    "CRITICAL:BRIDGE_DRAIN",
                    current.bridgeReserveBalance,
                    previous.bridgeReserveBalance,
                    bps
                ));
            }
        }

        // -------- Layer 2: cumulative drain across sample window ---------
        if (data.length >= MIN_SAMPLES_FOR_CUMULATIVE) {
            CollectOutput memory oldest = abi.decode(
                data[data.length - 1],
                (CollectOutput)
            );
            if (oldest.bridgeReserveBalance > 0 &&
                current.bridgeReserveBalance < oldest.bridgeReserveBalance) {
                uint256 totalDrain = oldest.bridgeReserveBalance - current.bridgeReserveBalance;
                uint256 cumBps = (totalDrain * 10_000) / oldest.bridgeReserveBalance;
                if (cumBps >= CUMULATIVE_DRAIN_BPS) {
                    return (true, abi.encode(
                        "HIGH:CUMULATIVE_DRAIN",
                        current.bridgeReserveBalance,
                        oldest.bridgeReserveBalance,
                        cumBps
                    ));
                }
            }
        }

        // -------- Layer 3: unauthorized supply mint spike ---------
        if (previous.wrappedTokenSupply > 0 &&
            current.wrappedTokenSupply > previous.wrappedTokenSupply) {
            uint256 mintDelta = current.wrappedTokenSupply - previous.wrappedTokenSupply;
            uint256 mintBps = (mintDelta * 10_000) / previous.wrappedTokenSupply;
            if (mintBps >= SUPPLY_MINT_SPIKE_BPS) {
                return (true, abi.encode(
                    "HIGH:SUPPLY_MINT_SPIKE",
                    current.wrappedTokenSupply,
                    previous.wrappedTokenSupply,
                    mintBps
                ));
            }
        }

        // -------- Layer 4: latent DVN misconfiguration alert ---------
        // Only fire the latent alert once per "transition" (was custom, now default)
        // to avoid spamming the response contract every block.
        if (current.usingDefaultLib == 1 && previous.usingDefaultLib == 0) {
            return (true, abi.encode(
                "MEDIUM:DVN_DOWNGRADE",
                uint256(current.usingDefaultLib),
                uint256(previous.usingDefaultLib),
                uint256(0)
            ));
        }

        return (false, bytes(""));
    }
}
