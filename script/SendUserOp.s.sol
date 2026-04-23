// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {Script} from "forge-std/Script.sol";
import {console2} from "forge-std/console2.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {MultiSigSmartAccount} from "../src/MultiSigSmartAccount.sol";

interface IMultiSigSmartAccount {
    function execute(address dest, uint256 value, bytes calldata func) external;
}

contract SendUserOpScript is Script {
    struct Config {
        address entryPointAddress;
        address smartAccountAddress;
        uint256 privateKey1;
        uint256 privateKey2;
        address owner2;
        uint256 requiredSignatures;
        address create2Deployer;
        bytes32 entryPointSalt;
        bytes32 smartAccountSalt;
    }

    function run() external {
        Config memory cfg = _loadConfig();
        PackedUserOperation memory userOp = _buildSignedUserOp(cfg);
        _submit(cfg, userOp);

        console2.log("UserOperation executed successfully");
    }

    function _sign(uint256 privateKey, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _loadConfig() internal view returns (Config memory cfg) {
        cfg.entryPointAddress = vm.envOr("ENTRY_POINT_ADDRESS", address(0));
        cfg.smartAccountAddress = vm.envOr("SMART_ACCOUNT_ADDRESS", address(0));
        cfg.privateKey1 = vm.envUint("PRIVATE_KEY_1");
        cfg.privateKey2 = vm.envUint("PRIVATE_KEY_2");
        cfg.owner2 = vm.envAddress("OWNER_2");
        cfg.requiredSignatures = vm.envUint("REQUIRED_SIGNATURES");
        cfg.create2Deployer = vm.envOr("CREATE2_DEPLOYER", address(0));
        cfg.entryPointSalt = vm.envOr("ENTRYPOINT_SALT", bytes32(0));
        cfg.smartAccountSalt = vm.envOr("SMART_ACCOUNT_SALT", bytes32(0));

        if (cfg.entryPointAddress == address(0) || cfg.smartAccountAddress == address(0)) {
            _resolveDeterministicAddresses(cfg);
        }
    }

    function _resolveDeterministicAddresses(Config memory cfg) internal pure {
        require(cfg.create2Deployer != address(0), "CREATE2_DEPLOYER missing");
        require(cfg.entryPointSalt != bytes32(0), "ENTRYPOINT_SALT missing");
        require(cfg.smartAccountSalt != bytes32(0), "SMART_ACCOUNT_SALT missing");

        bytes memory entryPointInitCode = type(EntryPoint).creationCode;
        cfg.entryPointAddress =
            _computeCreate2(cfg.create2Deployer, cfg.entryPointSalt, keccak256(entryPointInitCode));

        address[] memory owners = new address[](2);
        owners[0] = vm.addr(cfg.privateKey1);
        owners[1] = cfg.owner2;
        bytes memory smartAccountInitCode = abi.encodePacked(
            type(MultiSigSmartAccount).creationCode,
            abi.encode(IEntryPoint(cfg.entryPointAddress), owners, cfg.requiredSignatures)
        );
        cfg.smartAccountAddress =
            _computeCreate2(cfg.create2Deployer, cfg.smartAccountSalt, keccak256(smartAccountInitCode));
    }

    function _buildSignedUserOp(Config memory cfg) internal returns (PackedUserOperation memory userOp) {
        IEntryPoint entryPoint = IEntryPoint(cfg.entryPointAddress);
        IMultiSigSmartAccount smartAccount = IMultiSigSmartAccount(cfg.smartAccountAddress);

        bytes memory callData = abi.encodeCall(smartAccount.execute, (address(0), 0.1 ether, bytes("")));

        userOp.sender = cfg.smartAccountAddress;
        userOp.callData = callData;
        userOp.nonce = entryPoint.getNonce(cfg.smartAccountAddress, 0);
        userOp.initCode = "";
        userOp.accountGasLimits = _pack128(500000, 100000);
        userOp.preVerificationGas = 50000;
        userOp.gasFees = _pack128(1 gwei, 10 gwei);
        userOp.paymasterAndData = "";
        userOp.signature = "";

        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);
        bytes32 digest = MessageHashUtils.toEthSignedMessageHash(userOpHash);
        userOp.signature = bytes.concat(_sign(cfg.privateKey1, digest), _sign(cfg.privateKey2, digest));
    }

    function _submit(Config memory cfg, PackedUserOperation memory userOp) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        vm.startBroadcast(cfg.privateKey1);
        IEntryPoint(cfg.entryPointAddress).handleOps(ops, payable(vm.addr(cfg.privateKey1)));
        vm.stopBroadcast();
    }

    function _pack128(uint128 high, uint128 low) internal pure returns (bytes32) {
        return bytes32((uint256(high) << 128) | uint256(low));
    }

    function _computeCreate2(address deployer, bytes32 salt, bytes32 initCodeHash) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), deployer, salt, initCodeHash)))));
    }
}
