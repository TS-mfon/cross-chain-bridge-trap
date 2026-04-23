// SPDX-License-Identifier: MIT
pragma solidity ^0.8.12;

/// @title CrossChainBridgeResponse
/// @notice Response contract triggered by CrossChainBridgeTrap when a
///         bridge drain, forged cross-chain message, or DVN misconfiguration
///         is detected.
///
/// @dev Two-phase response:
///   1. Emit a SEVERITY-tagged event for off-chain alerting (Discord/PagerDuty/ops).
///   2. Call `emergencyPause()` on the registered protocol target if
///      the severity is CRITICAL or HIGH.
interface IPausableProtocol {
    function pause() external;
}

contract CrossChainBridgeResponse {
    // Set by the deployer once
    address public immutable owner;
    address public protocolTarget;
    address public droseraProtocol;

    event IncidentDetected(
        string severity,
        string category,
        uint256 observed,
        uint256 expected,
        uint256 bpsDelta,
        uint256 timestamp
    );
    event ProtocolPaused(address indexed target, string reason, uint256 timestamp);
    event AlertSent(string category, uint256 timestamp);
    event ConfigUpdated(address protocolTarget, address droseraProtocol);

    modifier onlyOwner() {
        require(msg.sender == owner, "NOT_OWNER");
        _;
    }

    modifier onlyDroseraOrOwner() {
        require(msg.sender == droseraProtocol || msg.sender == owner, "NOT_AUTHORIZED");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /// @notice One-time config by the deployer
    function setConfig(address _protocolTarget, address _droseraProtocol) external onlyOwner {
        protocolTarget = _protocolTarget;
        droseraProtocol = _droseraProtocol;
        emit ConfigUpdated(_protocolTarget, _droseraProtocol);
    }

    /// @notice Handler invoked by Drosera when the trap triggers.
    /// @dev The first element of the trap's responseData is a severity string
    ///      like "CRITICAL:BRIDGE_DRAIN" or "HIGH:SUPPLY_MINT_SPIKE".
    function handleIncident(bytes calldata alertData) external onlyDroseraOrOwner {
        (
            string memory severityTag,
            uint256 observed,
            uint256 expected,
            uint256 bpsDelta
        ) = abi.decode(alertData, (string, uint256, uint256, uint256));

        // Split "SEVERITY:CATEGORY" into two pieces
        (string memory severity, string memory category) = _split(severityTag);

        emit IncidentDetected(severity, category, observed, expected, bpsDelta, block.timestamp);
        emit AlertSent(category, block.timestamp);

        // Only auto-pause on CRITICAL or HIGH
        if (_isCriticalOrHigh(severity) && protocolTarget != address(0)) {
            try IPausableProtocol(protocolTarget).pause() {
                emit ProtocolPaused(protocolTarget, category, block.timestamp);
            } catch {
                // Swallow; alerting still happened
            }
        }
    }

    // ------------------------------------------------------------------ //
    //                          INTERNAL UTILS                             //
    // ------------------------------------------------------------------ //

    function _split(string memory tag) private pure returns (string memory, string memory) {
        bytes memory b = bytes(tag);
        uint256 sepIdx = type(uint256).max;
        for (uint256 i = 0; i < b.length; i++) {
            if (b[i] == ":") { sepIdx = i; break; }
        }
        if (sepIdx == type(uint256).max) {
            return (tag, "");
        }
        bytes memory left = new bytes(sepIdx);
        for (uint256 i = 0; i < sepIdx; i++) left[i] = b[i];
        bytes memory right = new bytes(b.length - sepIdx - 1);
        for (uint256 i = 0; i < right.length; i++) right[i] = b[i + sepIdx + 1];
        return (string(left), string(right));
    }

    function _isCriticalOrHigh(string memory severity) private pure returns (bool) {
        bytes32 h = keccak256(bytes(severity));
        return h == keccak256("CRITICAL") || h == keccak256("HIGH");
    }
}
