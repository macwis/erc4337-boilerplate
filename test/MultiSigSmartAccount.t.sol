// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {MultiSigSmartAccount} from "../src/MultiSigSmartAccount.sol";

contract MultiSigSmartAccountFlowTest is Test {
    EntryPoint internal entryPoint;
    MultiSigSmartAccount internal smartAccount;

    uint256 internal owner1Pk = 0xA11CE;
    uint256 internal owner2Pk = 0xB0B;
    uint256 internal owner3Pk = 0xCAFE;
    address internal owner1;
    address internal owner2;
    address internal owner3;
    address internal nonOwner;

    function setUp() public {
        owner1 = vm.addr(owner1Pk);
        owner2 = vm.addr(owner2Pk);
        owner3 = vm.addr(owner3Pk);
        nonOwner = makeAddr("nonOwner");

        entryPoint = new EntryPoint();

        address[] memory owners = new address[](3);
        owners[0] = owner1;
        owners[1] = owner2;
        owners[2] = owner3;

        smartAccount = new MultiSigSmartAccount(entryPoint, owners, 2);

        vm.deal(address(smartAccount), 1 ether);
        vm.deal(address(this), 1 ether);
        entryPoint.depositTo{value: 0.5 ether}(address(smartAccount));
    }

    function testAllowsExecutionWithSufficientSignatures() public {
        uint256 value = 0.1 ether;
        uint256 balanceBefore = nonOwner.balance;

        PackedUserOperation memory userOp = _buildUserOp(nonOwner, value);
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);
        userOp.signature = bytes.concat(_sign(owner1Pk, userOpHash), _sign(owner2Pk, userOpHash));

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        vm.prank(owner1, owner1);
        entryPoint.handleOps(ops, payable(owner1));

        uint256 balanceAfter = nonOwner.balance;
        assertEq(balanceAfter - balanceBefore, value, "nonOwner should receive transferred ETH");
    }

    function testRejectsExecutionWithInsufficientSignatures() public {
        PackedUserOperation memory userOp = _buildUserOp(nonOwner, 0.1 ether);
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);
        userOp.signature = _sign(owner1Pk, userOpHash);

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        vm.prank(owner1, owner1);
        vm.expectRevert();
        entryPoint.handleOps(ops, payable(owner1));
    }

    function testRejectsDuplicateSignerInBatch() public {
        PackedUserOperation memory userOp = _buildUserOp(nonOwner, 0.1 ether);
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);
        userOp.signature = bytes.concat(_sign(owner1Pk, userOpHash), _sign(owner1Pk, userOpHash));

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        vm.prank(owner1, owner1);
        vm.expectRevert();
        entryPoint.handleOps(ops, payable(owner1));
    }

    function testRejectsNonOwnerSigner() public {
        uint256 attackerPk = 0xDEAD;
        PackedUserOperation memory userOp = _buildUserOp(nonOwner, 0.1 ether);
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);
        userOp.signature = bytes.concat(_sign(owner1Pk, userOpHash), _sign(attackerPk, userOpHash));

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        vm.prank(owner1, owner1);
        vm.expectRevert();
        entryPoint.handleOps(ops, payable(owner1));
    }

    function testCanGovernThroughSelfCallUserOp() public {
        bytes memory managementCall = abi.encodeWithSelector(
            smartAccount.changeRequiredSignatures.selector,
            1
        );
        PackedUserOperation memory userOp = _buildUserOp(address(smartAccount), 0, managementCall);
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);
        userOp.signature = bytes.concat(_sign(owner1Pk, userOpHash), _sign(owner2Pk, userOpHash));

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        vm.prank(owner1, owner1);
        entryPoint.handleOps(ops, payable(owner1));

        assertEq(smartAccount.requiredSignatures(), 1, "threshold should be updated through signed self-call");
    }

    function testCannotRemoveLastOwner() public {
        _removeOwnerViaUserOp(owner1, owner1Pk, owner2Pk);
        _removeOwnerViaUserOp(owner2, owner2Pk, owner3Pk);

        bytes memory managementCall = abi.encodeWithSelector(
            smartAccount.removeOwner.selector,
            owner3
        );
        PackedUserOperation memory userOp = _buildUserOp(address(smartAccount), 0, managementCall);
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);
        userOp.signature = bytes.concat(_sign(owner2Pk, userOpHash), _sign(owner3Pk, userOpHash));

        vm.expectRevert();
        _handleOps(userOp);
    }

    function testRejectsDirectGovernanceCallsFromEntryPointAddress() public {
        vm.prank(address(entryPoint));
        vm.expectRevert(MultiSigSmartAccount.Unauthorized.selector);
        smartAccount.addOwner(makeAddr("newOwner"));

        vm.prank(address(entryPoint));
        vm.expectRevert(MultiSigSmartAccount.Unauthorized.selector);
        smartAccount.removeOwner(owner1);

        vm.prank(address(entryPoint));
        vm.expectRevert(MultiSigSmartAccount.Unauthorized.selector);
        smartAccount.changeRequiredSignatures(1);
    }

    function testRejectsDirectGovernanceCallsFromOwnerEOA() public {
        vm.prank(owner1);
        vm.expectRevert(MultiSigSmartAccount.Unauthorized.selector);
        smartAccount.changeRequiredSignatures(1);
    }

    function testValidateUserOpReturnsSigFailOnMalformedSignature() public {
        PackedUserOperation memory userOp = _buildUserOp(nonOwner, 0.1 ether);
        userOp.signature = hex"1234";

        uint256 validationData = _validateAsEntryPoint(userOp);
        assertEq(validationData, 1, "malformed signatures must return SIG_VALIDATION_FAILED");
    }

    function testValidateUserOpReturnsSigFailOnDuplicateSigner() public {
        PackedUserOperation memory userOp = _buildUserOp(nonOwner, 0.1 ether);
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);
        userOp.signature = bytes.concat(_sign(owner1Pk, userOpHash), _sign(owner1Pk, userOpHash));

        uint256 validationData = _validateAsEntryPoint(userOp);
        assertEq(validationData, 1, "duplicate signer must return SIG_VALIDATION_FAILED");
    }

    function _buildUserOp(
        address target,
        uint256 value,
        bytes memory func
    ) internal view returns (PackedUserOperation memory userOp) {
        userOp.sender = address(smartAccount);
        userOp.nonce = entryPoint.getNonce(address(smartAccount), 0);
        userOp.initCode = "";
        userOp.callData = abi.encodeWithSelector(smartAccount.execute.selector, target, value, func);
        userOp.accountGasLimits = _pack128(500000, 100000);
        userOp.preVerificationGas = 50000;
        userOp.gasFees = _pack128(1 gwei, 10 gwei);
        userOp.paymasterAndData = "";
        userOp.signature = "";
    }

    function _buildUserOp(address target, uint256 value) internal view returns (PackedUserOperation memory userOp) {
        return _buildUserOp(target, value, bytes(""));
    }

    function _handleOps(PackedUserOperation memory userOp) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;
        vm.prank(owner1, owner1);
        entryPoint.handleOps(ops, payable(owner1));
    }

    function _removeOwnerViaUserOp(address ownerToRemove, uint256 signer1Pk, uint256 signer2Pk) internal {
        bytes memory managementCall = abi.encodeWithSelector(
            smartAccount.removeOwner.selector,
            ownerToRemove
        );
        PackedUserOperation memory userOp = _buildUserOp(address(smartAccount), 0, managementCall);
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);
        userOp.signature = bytes.concat(_sign(signer1Pk, userOpHash), _sign(signer2Pk, userOpHash));
        _handleOps(userOp);
    }

    function _validateAsEntryPoint(PackedUserOperation memory userOp) internal returns (uint256 validationData) {
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);
        vm.prank(address(entryPoint));
        validationData = smartAccount.validateUserOp(userOp, userOpHash, 0);
    }

    function _sign(uint256 privateKey, bytes32 userOpHash) internal pure returns (bytes memory) {
        bytes32 digest = MessageHashUtils.toEthSignedMessageHash(userOpHash);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _pack128(uint128 high, uint128 low) internal pure returns (bytes32) {
        return bytes32((uint256(high) << 128) | uint256(low));
    }
}
