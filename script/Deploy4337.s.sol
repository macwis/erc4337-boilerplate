// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {Script} from "forge-std/Script.sol";
import {console2} from "forge-std/console2.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {MultiSigSmartAccount} from "../src/MultiSigSmartAccount.sol";

contract Create2Deployer {
    error DeployFailed();

    function deploy(bytes32 salt, bytes memory creationCode) external returns (address deployed) {
        assembly {
            deployed := create2(0, add(creationCode, 0x20), mload(creationCode), salt)
        }
        if (deployed == address(0) || deployed.code.length == 0) revert DeployFailed();
    }

    function computeAddress(bytes32 salt, bytes32 initCodeHash) external view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initCodeHash)))));
    }
}

contract Deploy4337Script is Script {
    function run() external {
        uint256 privateKey = vm.envUint("PRIVATE_KEY");
        address owner2 = vm.envAddress("OWNER_2");
        uint256 requiredSignatures = vm.envUint("REQUIRED_SIGNATURES");
        bytes32 entryPointSalt = vm.envBytes32("ENTRYPOINT_SALT");
        bytes32 smartAccountSalt = vm.envBytes32("SMART_ACCOUNT_SALT");
        address create2DeployerAddr = vm.envOr("CREATE2_DEPLOYER", address(0));

        vm.startBroadcast(privateKey);

        Create2Deployer deployer;
        if (create2DeployerAddr == address(0)) {
            deployer = new Create2Deployer();
            console2.log("CREATE2 deployer deployed to:", address(deployer));
        } else {
            require(create2DeployerAddr.code.length > 0, "CREATE2_DEPLOYER has no code");
            deployer = Create2Deployer(create2DeployerAddr);
            console2.log("Using existing CREATE2 deployer:", address(deployer));
        }

        address[] memory owners = new address[](2);
        owners[0] = vm.addr(privateKey);
        owners[1] = owner2;

        bytes memory entryPointInitCode = type(EntryPoint).creationCode;
        address predictedEntryPoint =
            deployer.computeAddress(entryPointSalt, keccak256(entryPointInitCode));
        console2.log("Predicted EntryPoint:", predictedEntryPoint);
        address entryPointAddr = predictedEntryPoint.code.length == 0
            ? deployer.deploy(entryPointSalt, entryPointInitCode)
            : predictedEntryPoint;
        console2.log("EntryPoint deployed to:", entryPointAddr);

        bytes memory smartAccountInitCode = abi.encodePacked(
            type(MultiSigSmartAccount).creationCode,
            abi.encode(IEntryPoint(entryPointAddr), owners, requiredSignatures)
        );
        address predictedSmartAccount =
            deployer.computeAddress(smartAccountSalt, keccak256(smartAccountInitCode));
        console2.log("Predicted MultiSigSmartAccount:", predictedSmartAccount);
        address smartAccountAddr = predictedSmartAccount.code.length == 0
            ? deployer.deploy(smartAccountSalt, smartAccountInitCode)
            : predictedSmartAccount;
        console2.log("MultiSigSmartAccount deployed to:", smartAccountAddr);

        vm.stopBroadcast();
    }
}
