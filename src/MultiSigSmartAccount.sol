// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "./SmartAccount.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

contract MultiSigSmartAccount is SmartAccount {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;
    address[] public owners;
    mapping(address => bool) public isOwner;
    // owner => index in owners array + 1 (0 means not present)
    mapping(address => uint256) private ownerIndexPlusOne;
    uint256 public requiredSignatures;
    
    event OwnerAdded(address indexed owner);
    event OwnerRemoved(address indexed owner);
    event RequiredSignaturesChanged(uint256 required);
    event TransactionConfirmed(bytes32 indexed operationHash, address indexed owner);

    error Unauthorized();
    error InvalidOwnerAddress();
    error NotAnOwner();
    error AlreadyAnOwner();
    error TooManyOwners();
    error InvalidRequiredSignatures();
    error CannotRemoveLastOwner();
    
    constructor(
        IEntryPoint entryPoint_,
        address[] memory owners_,
        uint256 requiredSignatures_
    ) SmartAccount(entryPoint_, address(0)) {
        if (owners_.length == 0) revert InvalidRequiredSignatures();
        if (owners_.length > 256) revert TooManyOwners();
        if (requiredSignatures_ == 0 || requiredSignatures_ > owners_.length) revert InvalidRequiredSignatures();
        
        for (uint256 i = 0; i < owners_.length; i++) {
            address owner = owners_[i];
            if (owner == address(0)) revert InvalidOwnerAddress();
            if (isOwner[owner]) revert AlreadyAnOwner();
            
            isOwner[owner] = true;
            owners.push(owner);
            ownerIndexPlusOne[owner] = owners.length;
            emit OwnerAdded(owner);
        }
        
        requiredSignatures = requiredSignatures_;
        emit RequiredSignaturesChanged(requiredSignatures_);
    }
    
    // Override the signature validation to support multiple signatures
    function _validateSignature(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) internal view override returns (uint256) {
        bytes32 hash = userOpHash.toEthSignedMessageHash();
        
        // Split the signature into multiple signatures
        // Signature format: [signature1, signature2, ...]
        // Each signature is 65 bytes: r (32 bytes) + s (32 bytes) + v (1 byte)
        if (userOp.signature.length % 65 != 0) {
            return SIG_VALIDATION_FAILED;
        }
        uint256 sigCount = userOp.signature.length / 65;
        if (sigCount < requiredSignatures || sigCount > owners.length) {
            return SIG_VALIDATION_FAILED;
        }

        // Bit i set => owners[i] already used for this UserOp.
        uint256 usedBitmap;
        uint256 validSignatures;

        // Validate each signature with a cheap EOA path first, then ERC-1271 fallback.
        for (uint256 i = 0; i < sigCount; i++) {
            bytes memory signature = extractSignature(userOp.signature, i);

            bool matched;
            (address recovered, ECDSA.RecoverError err, ) = ECDSA.tryRecover(hash, signature);
            if (err == ECDSA.RecoverError.NoError && isOwner[recovered]) {
                // Mapping stores index+1 so 0 remains the sentinel for "not an owner".
                uint256 ownerIndex = ownerIndexPlusOne[recovered] - 1;
                uint256 ownerBit = uint256(1) << ownerIndex;
                // Reject duplicates if this owner's bit is already set.
                if ((usedBitmap & ownerBit) != 0) {
                    return SIG_VALIDATION_FAILED;
                }
                // Mark owner as used for this operation.
                usedBitmap |= ownerBit;
                validSignatures++;
                matched = true;
            } else {
                // Fallback for contract owners that validate via ERC-1271.
                for (uint256 j = 0; j < owners.length; j++) {
                    uint256 ownerBit = uint256(1) << j;
                    // Skip owners already counted in this UserOp.
                    if ((usedBitmap & ownerBit) != 0) continue;
                    if (owners[j].code.length == 0) continue;

                    if (_isValidSignatureNow(owners[j], hash, signature)) {
                        // Mark matched contract owner as used.
                        usedBitmap |= ownerBit;
                        validSignatures++;
                        matched = true;
                        break;
                    }
                }
            }

            if (!matched) {
                return SIG_VALIDATION_FAILED;
            }
        }

        if (validSignatures < requiredSignatures) {
            return SIG_VALIDATION_FAILED;
        }
        return 0; // Valid signature
    }
    
    // Helper function to extract a single signature from a batch
    function extractSignature(bytes calldata signatures, uint256 index) internal pure returns (bytes memory) {
        uint256 start = index * 65;
        require(start + 65 <= signatures.length, "Signature out of bounds");
        
        bytes memory signature = new bytes(65);
        for (uint256 i = 0; i < 65; i++) {
            signature[i] = signatures[start + i];
        }
        
        return signature;
    }
    
    // Add a new owner
    function addOwner(address newOwner) external {
        if (msg.sender != address(this)) revert Unauthorized();
        if (newOwner == address(0)) revert InvalidOwnerAddress();
        if (isOwner[newOwner]) revert AlreadyAnOwner();
        if (owners.length >= 256) revert TooManyOwners();
        
        isOwner[newOwner] = true;
        owners.push(newOwner);
        ownerIndexPlusOne[newOwner] = owners.length;
        emit OwnerAdded(newOwner);
    }
    
    // Remove an owner
    function removeOwner(address ownerToRemove) external {
        if (msg.sender != address(this)) revert Unauthorized();
        if (!isOwner[ownerToRemove]) revert NotAnOwner();
        if (owners.length == 1) revert CannotRemoveLastOwner();
        
        isOwner[ownerToRemove] = false;
        uint256 removeIndex = ownerIndexPlusOne[ownerToRemove] - 1;
        uint256 lastIndex = owners.length - 1;
        address lastOwner = owners[lastIndex];
        if (removeIndex != lastIndex) {
            owners[removeIndex] = lastOwner;
            ownerIndexPlusOne[lastOwner] = removeIndex + 1;
        }
        owners.pop();
        delete ownerIndexPlusOne[ownerToRemove];
        
        // Adjust required signatures if needed
        if (requiredSignatures > owners.length) {
            requiredSignatures = owners.length;
            emit RequiredSignaturesChanged(requiredSignatures);
        }
        
        emit OwnerRemoved(ownerToRemove);
    }
    
    // Change required signatures
    function changeRequiredSignatures(uint256 newRequired) external {
        if (msg.sender != address(this)) revert Unauthorized();
        if (newRequired == 0 || newRequired > owners.length) revert InvalidRequiredSignatures();
        
        requiredSignatures = newRequired;
        emit RequiredSignaturesChanged(newRequired);
    }
    
    // Get the number of owners
    function getOwnersCount() external view returns (uint256) {
        return owners.length;
    }
    
    // Get all owners
    function getOwners() external view returns (address[] memory) {
        return owners;
    }
}
