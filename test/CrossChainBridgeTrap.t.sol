// SPDX-License-Identifier: MIT
pragma solidity ^0.8.12;

import {Test} from "forge-std/Test.sol";
import {CrossChainBridgeTrap, CollectOutput} from "../src/CrossChainBridgeTrap.sol";
import {CrossChainBridgeResponse} from "../src/CrossChainBridgeResponse.sol";

contract CrossChainBridgeTrapTest is Test {
    CrossChainBridgeTrap trap;
    CrossChainBridgeResponse response;

    function setUp() public {
        trap = new CrossChainBridgeTrap();
        response = new CrossChainBridgeResponse();
    }

    // ------------------------------------------------------------------ //
    //                     shouldRespond() coverage                         //
    // ------------------------------------------------------------------ //

    function _sample(
        uint256 reserve,
        uint256 supply,
        uint8 defaultLib,
        uint256 blk
    ) internal pure returns (bytes memory) {
        return abi.encode(CollectOutput({
            bridgeReserveBalance: reserve,
            wrappedTokenSupply: supply,
            usingDefaultLib: defaultLib,
            blockNumber: blk,
            blockTimestamp: blk * 12
        }));
    }

    function test_NoTrigger_OnSingleDatapoint() public view {
        bytes[] memory data = new bytes[](1);
        data[0] = _sample(100_000 ether, 100_000 ether, 0, 100);
        (bool should, ) = trap.shouldRespond(data);
        assertFalse(should);
    }

    function test_NoTrigger_OnHealthyBridge() public view {
        bytes[] memory data = new bytes[](3);
        data[0] = _sample(101_000 ether, 101_000 ether, 0, 103);
        data[1] = _sample(100_500 ether, 100_500 ether, 0, 102);
        data[2] = _sample(100_000 ether, 100_000 ether, 0, 101);
        (bool should, ) = trap.shouldRespond(data);
        assertFalse(should);
    }

    function test_Trigger_OnSingleBlockDrain() public view {
        // 20% drain in one block -> CRITICAL
        bytes[] memory data = new bytes[](2);
        data[0] = _sample(80_000 ether, 100_000 ether, 0, 101);
        data[1] = _sample(100_000 ether, 100_000 ether, 0, 100);
        (bool should, bytes memory payload) = trap.shouldRespond(data);
        assertTrue(should);
        (string memory sev, , , ) = abi.decode(payload, (string, uint256, uint256, uint256));
        assertEq(sev, "CRITICAL:BRIDGE_DRAIN");
    }

    function test_Trigger_OnCumulativeDrain() public view {
        // Each step -7%. Cumulative over 4 samples ~= 25%
        bytes[] memory data = new bytes[](4);
        data[0] = _sample(75_000 ether, 100_000 ether, 0, 104);
        data[1] = _sample(81_000 ether, 100_000 ether, 0, 103);
        data[2] = _sample(87_000 ether, 100_000 ether, 0, 102);
        data[3] = _sample(100_000 ether, 100_000 ether, 0, 100); // oldest
        (bool should, bytes memory payload) = trap.shouldRespond(data);
        assertTrue(should);
        (string memory sev, , , ) = abi.decode(payload, (string, uint256, uint256, uint256));
        // Either CRITICAL (if last step triggers first) or HIGH cumulative. Both acceptable.
        bytes32 h = keccak256(bytes(sev));
        assertTrue(
            h == keccak256("CRITICAL:BRIDGE_DRAIN") ||
            h == keccak256("HIGH:CUMULATIVE_DRAIN")
        );
    }

    function test_Trigger_OnSupplyMintSpike() public view {
        bytes[] memory data = new bytes[](2);
        data[0] = _sample(100_000 ether, 115_000 ether, 0, 101); // +15% mint
        data[1] = _sample(100_000 ether, 100_000 ether, 0, 100);
        (bool should, bytes memory payload) = trap.shouldRespond(data);
        assertTrue(should);
        (string memory sev, , , ) = abi.decode(payload, (string, uint256, uint256, uint256));
        assertEq(sev, "HIGH:SUPPLY_MINT_SPIKE");
    }

    function test_Trigger_OnDvnDowngrade() public view {
        // Previous block had custom libs (0), current block switched to default (1)
        bytes[] memory data = new bytes[](2);
        data[0] = _sample(100_000 ether, 100_000 ether, 1, 101);
        data[1] = _sample(100_000 ether, 100_000 ether, 0, 100);
        (bool should, bytes memory payload) = trap.shouldRespond(data);
        assertTrue(should);
        (string memory sev, , , ) = abi.decode(payload, (string, uint256, uint256, uint256));
        assertEq(sev, "MEDIUM:DVN_DOWNGRADE");
    }

    function test_NoTrigger_OnPersistentDefaultLib() public view {
        // Already in default -- don't spam alerts every block
        bytes[] memory data = new bytes[](2);
        data[0] = _sample(100_000 ether, 100_000 ether, 1, 101);
        data[1] = _sample(100_000 ether, 100_000 ether, 1, 100);
        (bool should, ) = trap.shouldRespond(data);
        assertFalse(should);
    }

    function test_NoTrigger_OnZeroPreviousReserve() public view {
        bytes[] memory data = new bytes[](2);
        data[0] = _sample(0, 100_000 ether, 0, 101);
        data[1] = _sample(0, 100_000 ether, 0, 100);
        (bool should, ) = trap.shouldRespond(data);
        assertFalse(should);
    }

    // ------------------------------------------------------------------ //
    //                   Response contract coverage                          //
    // ------------------------------------------------------------------ //

    function test_Response_EmitsIncidentEvent() public {
        response.setConfig(address(0), address(this)); // allow `this` to call handleIncident
        vm.expectEmit(true, true, true, true);
        emit CrossChainBridgeResponse.IncidentDetected(
            "HIGH",
            "SUPPLY_MINT_SPIKE",
            110_000,
            100_000,
            1000,
            block.timestamp
        );
        bytes memory alert = abi.encode("HIGH:SUPPLY_MINT_SPIKE", uint256(110_000), uint256(100_000), uint256(1000));
        response.handleIncident(alert);
    }

    function test_Response_RejectsUnauthorizedCaller() public {
        // Owner is this test contract (it deployed the response).
        // The response must reject calls from addresses that are not
        // the configured drosera protocol and not the owner.
        response.setConfig(address(0), address(0xBEEF));
        bytes memory alert = abi.encode("HIGH:X", uint256(1), uint256(1), uint256(1));
        vm.prank(address(0xCAFE));
        vm.expectRevert(bytes("NOT_AUTHORIZED"));
        response.handleIncident(alert);
    }
}
