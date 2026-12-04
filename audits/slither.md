'forge config --json' running
**THIS CHECKLIST IS NOT COMPLETE**. Use `--show-ignored-findings` to show all the results.
Summary
 - [assembly](#assembly) (8 results) (Informational)
## assembly
Impact: Informational
Confidence: High
 - [ ] ID-0
[RollingAccount4337.validateUserOp(PackedUserOperation,bytes32,uint256)](src/accounts/RollingAccount4337.sol#L75-L94) uses assembly
	- [INLINE ASM](src/accounts/RollingAccount4337.sol#L89-L91)

src/accounts/RollingAccount4337.sol#L75-L94


 - [ ] ID-1
[RollingAccount._epochSeed(bytes32,uint256)](src/accounts/RollingAccount.sol#L381-L388) uses assembly
	- [INLINE ASM](src/accounts/RollingAccount.sol#L383-L387)

src/accounts/RollingAccount.sol#L381-L388


 - [ ] ID-2
[RollingAccountClone.entryPoint()](src/accounts/RollingAccountClone.sol#L56-L61) uses assembly
	- [INLINE ASM](src/accounts/RollingAccountClone.sol#L57-L60)

src/accounts/RollingAccountClone.sol#L56-L61


 - [ ] ID-3
[TSXMSS.verify(bytes32,uint256,bytes32,bytes32,bytes)](src/libraries/TSXMSS.sol#L78-L229) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L83-L228)

src/libraries/TSXMSS.sol#L78-L229


 - [ ] ID-4
[RollingAccountClone._config()](src/accounts/RollingAccountClone.sol#L64-L78) uses assembly
	- [INLINE ASM](src/accounts/RollingAccountClone.sol#L70-L77)

src/accounts/RollingAccountClone.sol#L64-L78


 - [ ] ID-5
[RollingAccountFactory.createAccount(bytes32,bytes32,uint8,bytes32,uint8,address)](src/factory/RollingAccountFactory.sol#L42-L65) uses assembly
	- [INLINE ASM](src/factory/RollingAccountFactory.sol#L57-L59)

src/factory/RollingAccountFactory.sol#L42-L65


 - [ ] ID-6
[TSXMSS.verify.asm_0.walk()](src/libraries/TSXMSS.sol#L92-L175) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L92-L175)

src/libraries/TSXMSS.sol#L92-L175


 - [ ] ID-7
[TSXMSS.verify.asm_0.climb()](src/libraries/TSXMSS.sol#L178-L198) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L178-L198)

src/libraries/TSXMSS.sol#L178-L198


