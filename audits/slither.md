'forge clean' running (wd: F:\Work\pq-dojo)
'forge config --json' running
'forge build --build-info --deny never --skip ./test/** ./script/** --force' running (wd: F:\Work\pq-dojo)
**THIS CHECKLIST IS NOT COMPLETE**. Use `--show-ignored-findings` to show all the results.
Summary
 - [assembly](#assembly) (7 results) (Informational)
## assembly
Impact: Informational
Confidence: High
 - [ ] ID-0
[RollingAccount4337.validateUserOp(PackedUserOperation,bytes32,uint256)](src/accounts/RollingAccount4337.sol#L75-L94) uses assembly
	- [INLINE ASM](src/accounts/RollingAccount4337.sol#L89-L91)

src/accounts/RollingAccount4337.sol#L75-L94


 - [ ] ID-1
[RollingAccountClone.entryPoint()](src/accounts/RollingAccountClone.sol#L56-L61) uses assembly
	- [INLINE ASM](src/accounts/RollingAccountClone.sol#L57-L60)

src/accounts/RollingAccountClone.sol#L56-L61


 - [ ] ID-2
[TSXMSS.verify(bytes32,uint256,bytes32,bytes32,bytes)](src/libraries/TSXMSS.sol#L78-L229) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L83-L228)

src/libraries/TSXMSS.sol#L78-L229


 - [ ] ID-3
[RollingAccountClone._config()](src/accounts/RollingAccountClone.sol#L64-L78) uses assembly
	- [INLINE ASM](src/accounts/RollingAccountClone.sol#L70-L77)

src/accounts/RollingAccountClone.sol#L64-L78


 - [ ] ID-4
[RollingAccountFactory.createAccount(bytes32,bytes32,uint8,bytes32,uint8,address)](src/factory/RollingAccountFactory.sol#L42-L63) uses assembly
	- [INLINE ASM](src/factory/RollingAccountFactory.sol#L57-L59)

src/factory/RollingAccountFactory.sol#L42-L63


 - [ ] ID-5
[TSXMSS.verify.asm_0.walk()](src/libraries/TSXMSS.sol#L92-L175) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L92-L175)

src/libraries/TSXMSS.sol#L92-L175


 - [ ] ID-6
[TSXMSS.verify.asm_0.climb()](src/libraries/TSXMSS.sol#L178-L198) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L178-L198)

src/libraries/TSXMSS.sol#L178-L198


