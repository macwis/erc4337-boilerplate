// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "account-abstraction/core/BaseAccount.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import "@openzeppelin/contracts/interfaces/IERC1271.sol";

contract SmartAccount is BaseAccount {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    address public owner;
    IEntryPoint private immutable _entryPoint;

    // Event emitted when owner is updated
    event OwnerUpdated(address indexed previousOwner, address indexed newOwner);

    constructor(IEntryPoint entryPoint_, address owner_) {
        _entryPoint = entryPoint_;
        owner = owner_;
        emit OwnerUpdated(address(0), owner_);
    }

    // Return the entryPoint used by this account
    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    // Validate user's signature and nonce
    function _validateSignature(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) internal view virtual override returns (uint256) {
        bytes32 hash = userOpHash.toEthSignedMessageHash();
        if (!_isValidSignatureNow(owner, hash, userOp.signature)) {
            return SIG_VALIDATION_FAILED;
        }

        return 0; // Valid signature
    }

    /**
     * @dev Check if the signature is valid for the given signer and hash. If the signer is a smart contract, the
     * signature is validated using ERC-1271, otherwise it's validated using ECDSA.
     * 
     * NOTE: Unlike ECDSA signatures, contract signatures are revocable, and the outcome of this function can thus
     * change through time. It could return true at block N and false at block N+1 (or the opposite).
     */
    function _isValidSignatureNow(address signer, bytes32 hash, bytes memory signature) internal view returns (bool) {
        (address recovered, ECDSA.RecoverError err, ) = ECDSA.tryRecover(hash, signature);
        if (err == ECDSA.RecoverError.NoError && recovered == signer) {
            return true;
        }

        (bool success, bytes memory result) =
            signer.staticcall(abi.encodeWithSelector(IERC1271.isValidSignature.selector, hash, signature));

        return
            success &&
            result.length == 32 &&
            abi.decode(result, (bytes32)) == bytes32(IERC1271.isValidSignature.selector);
    }

    // Execute a transaction
    function execute(address dest, uint256 value, bytes calldata func) external override {
        require(msg.sender == address(entryPoint()) || msg.sender == owner, "Only EntryPoint or owner can execute");
        (bool success, ) = dest.call{value: value}(func);
        require(success, "Transaction execution failed");
    }

    // Required function to receive deposits
    receive() external payable {}
}
