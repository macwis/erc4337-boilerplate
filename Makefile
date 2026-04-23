build:
	forge build

deploy:
	forge script script/Deploy4337.s.sol:Deploy4337Script --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast

chain:
	anvil --code-size-limit 50000

test:
	forge test -vvv

lint:
	forge fmt --check

lint-fix:
	forge fmt --fix
