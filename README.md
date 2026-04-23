## ERC-4337 Boilerplate (Foundry)

### Prerequisites

- [Foundry](https://book.getfoundry.sh/)
- Anvil running locally (`chainId=31337`)
- `.env` configured (see `.env` in repo root)

### Build

```shell
forge build
```

### Test

```shell
forge test
```

## Deterministic Deploy (CREATE2)

`script/Deploy4337.s.sol` deploys both contracts with CREATE2:

- `EntryPoint`
- `MultiSigSmartAccount`

Required env vars:

- `PRIVATE_KEY`
- `OWNER_2`
- `REQUIRED_SIGNATURES`
- `ENTRYPOINT_SALT` (bytes32 hex)
- `SMART_ACCOUNT_SALT` (bytes32 hex)

Optional:

- `CREATE2_DEPLOYER` (reuse this to keep deterministic addresses stable across reruns)

Run:

```shell
source .env
forge script script/Deploy4337.s.sol:Deploy4337Script --rpc-url $RPC_URL --broadcast
```

The script prints:

- CREATE2 deployer address
- predicted and actual `EntryPoint` address
- predicted and actual `MultiSigSmartAccount` address

## Send UserOperation

`script/SendUserOp.s.sol` supports two modes:

1. Direct mode via explicit addresses:
   - `ENTRY_POINT_ADDRESS`
   - `SMART_ACCOUNT_ADDRESS`
2. Deterministic mode via CREATE2 inputs:
   - `CREATE2_DEPLOYER`
   - `ENTRYPOINT_SALT`
   - `SMART_ACCOUNT_SALT`
   - `OWNER_2`
   - `REQUIRED_SIGNATURES`
   - `PRIVATE_KEY_1`
   - `PRIVATE_KEY_2`

Run:

```shell
source .env
forge script script/SendUserOp.s.sol:SendUserOpScript --rpc-url $RPC_URL --broadcast
```

## UI

`ui/index.html` can use query params for runtime configuration:

```text
?smartAccount=0x...&entryPoint=0x...&chainId=31337
```

Example:

```text
http://localhost:8000/ui/index.html?smartAccount=0x...&entryPoint=0x...&chainId=31337
```
