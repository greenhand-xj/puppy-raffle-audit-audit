# PuppyRaffle Audit Report

> Security audit findings for [`PuppyRaffle.sol`](./src/PuppyRaffle.sol), a puppy NFT raffle contract written in **Solidity 0.7.6** (no built-in overflow protection).
> Each finding is paired with a Foundry PoC test in [`test/PuppyRaffleAuditTest.t.sol`](./test/PuppyRaffleAuditTest.t.sol).

---

## Summary

| # | Severity | Finding | Type |
|---|----------|---------|------|
| 1 | High | `enterRaffle` accepts underpayment via integer overflow | Arithmetic |
| 2 | High | `selectWinner` has no `onlyOwner`, callable by anyone | Access Control |
| 3 | Critical | `refund` is vulnerable to reentrancy | Reentrancy |
| 4 | High | `withdrawFees` permanently DoS-able via `selfdestruct` force-feeding | DoS |
| 5 | High | `withdrawFees` permanently DoS-able via integer division dust | DoS |
| 6 | Medium | `getActivePlayerIndex` returns 0 for both "index 0" and "not found" | Logic |
| 7 | Medium | `enterRaffle` O(n²) duplicate check enables gas DoS | DoS / Gas |
| 8 | High | `selectWinner` randomness is fully predictable (miner-manipulable) | Randomness |
| 9 | High | `totalFees` (uint64) silently overflows after ~24 rounds | Arithmetic |

All 9 findings have passing PoC tests. Run with:

```bash
forge test --match-path test/PuppyRaffleAuditTest.t.sol -vv
```

---

## 1. Integer overflow in `entranceFee * newPlayers.length`

**Severity:** High
**Location:** `enterRaffle`, line 80

```solidity
require(msg.value == entranceFee * newPlayers.length, "PuppyRaffle: Must send enough to enter raffle");
```

In Solidity 0.7.6, arithmetic operations wrap on overflow instead of reverting. If `entranceFee * newPlayers.length` overflows `uint256`, the comparison can pass for a tiny `msg.value`.

**PoC:** [`testOverflowEnterRafflePaysLess`](./test/PuppyRaffleAuditTest.t.sol)
Deploys a raffle with `entranceFee = uint256.max / 2 + 1` and enters 2 players with `value: 0` — the multiplication wraps to 0 and the require passes.

**Fix:**
- Upgrade to `pragma solidity ^0.8.0` (built-in overflow checks), or
- Use OpenZeppelin `SafeMath.mul`.

---

## 2. `selectWinner` lacks `onlyOwner` modifier

**Severity:** High
**Location:** `selectWinner`, line 125

```solidity
function selectWinner() external {       // ← no onlyOwner
    require(block.timestamp >= raffleStartTime + raffleDuration, "PuppyRaffle: Raffle not over");
    require(players.length >= 4, "PuppyRaffle: Need at least 4 players");
    ...
}
```

Any address can call this once the duration has elapsed. Beyond the obvious griefing, the result also depends on `msg.sender` (see Finding #8), so the caller can predict and influence the outcome.

**PoC:** [`testSelectWinnerIsNotOwnerOnly`](./test/PuppyRaffleAuditTest.t.sol)
A non-owner address successfully calls `selectWinner`.

**Fix:** Add `onlyOwner`.

---

## 3. Reentrancy in `refund`

**Severity:** Critical
**Location:** `refund`, lines 96–105

```solidity
function refund(uint256 playerIndex) public {
    address playerAddress = players[playerIndex];
    require(playerAddress == msg.sender, "...");
    require(playerAddress != address(0), "...");

    payable(msg.sender).sendValue(entranceFee);  // ← external call first

    players[playerIndex] = address(0);          // ← state update AFTER
    emit RaffleRefunded(playerAddress);
}
```

Violates Checks-Effects-Interactions. `sendValue` is a `call` that triggers `receive()`/`fallback()` on the recipient, allowing it to re-enter `refund` before `players[playerIndex]` is zeroed.

**PoC:** [`testReentrancyRefundDrainsContract`](./test/PuppyRaffleAuditTest.t.sol)
Attacker contract re-enters 3 times, draining `4 × entranceFee` from the contract.

**Fix:** Move the state update before the external call (CEI pattern), or add `nonReentrant` (OpenZeppelin ReentrancyGuard).

---

## 4. `withdrawFees` DoS via forced ETH (selfdestruct)

**Severity:** High
**Location:** `withdrawFees`, line 158

```solidity
require(address(this).balance == uint256(totalFees), "PuppyRaffle: There are currently players active!");
```

`selfdestruct` from another contract can force ETH into `PuppyRaffle` without triggering any code path. If even 1 wei lands this way, the equality check fails **forever** and fees are unrecoverable.

**PoC:** [`testWithdrawFeesDoSForcedEth`](./test/PuppyRaffleAuditTest.t.sol)
Deploys a `ForceSender` that `selfdestruct`s 1 wei into the raffle. `withdrawFees` reverts on the equality check.

**Fix:** Don't compare exact balances. Either:
- Withdraw `totalFees` unconditionally, or
- Use `address(this).balance >= uint256(totalFees)` and a `withdrawable` accounting variable.

---

## 5. `withdrawFees` DoS via integer division dust

**Severity:** High
**Location:** `selectWinner`, lines 132–134

```solidity
uint256 prizePool = (totalAmountCollected * 80) / 100;
uint256 fee       = (totalAmountCollected * 20) / 100;
totalFees = totalFees + uint64(fee);
```

Integer division truncates. `prizePool + fee` does **not** always equal `totalAmountCollected` — the dust stays in the contract. For example, with `entranceFee = 1` and 4 players: `totalAmountCollected = 4`, `prizePool = 3`, `fee = 0`, leaving 1 wei. Over many rounds this dust accumulates, breaking the `address(this).balance == totalFees` check in `withdrawFees`.

**PoC:** [`testWithdrawFeesDoSRounding`](./test/PuppyRaffleAuditTest.t.sol)
Uses `entranceFee = 1` for 4 players, demonstrates the 1 wei dust that bricks `withdrawFees`.

**Fix:** Compute the fee first, derive the prize as the remainder:
```solidity
uint256 fee       = (totalAmountCollected * 20) / 100;
uint256 prizePool = totalAmountCollected - fee;
```

---

## 6. `getActivePlayerIndex` returns 0 for both states

**Severity:** Medium (UX footgun, not directly exploitable)
**Location:** `getActivePlayerIndex`, line 110

```solidity
function getActivePlayerIndex(address player) external view returns (uint256) {
    for (uint256 i = 0; i < players.length; i++) {
        if (players[i] == player) {
            return i;
        }
    }
    return 0;  // ← ambiguous: "index 0" and "not found" both return 0
}
```

**PoC:** [`testGetActivePlayerIndexAmbiguity`](./test/PuppyRaffleAuditTest.t.sol)
Confirms both `playerOne` (at index 0) and an unknown address return 0.

**Fix:** Revert when not found, or return `type(uint256).max` as a sentinel.

---

## 7. Gas DoS in `enterRaffle` O(n²) duplicate check

**Severity:** Medium (DoS, requires the array to grow large)
**Location:** `enterRaffle`, lines 86–90

```solidity
for (uint256 i = 0; i < players.length - 1; i++) {
    for (uint256 j = i + 1; j < players.length; j++) {
        require(players[i] != players[j], "...");
    }
}
```

Every call re-checks the **entire** existing array. Gas grows quadratically. As the array grows, new entries eventually run out of gas and revert, blocking fresh players.

**PoC:** [`testEnterRaffleGasDoS`](./test/PuppyRaffleAuditTest.t.sol)
Enters 50 vs 100 players on a fresh contract and confirms the 100-player batch uses more than 2× the gas of the 50-player batch (super-linear growth).

**Fix:** Use a `mapping(address => bool) registered` and check only the new batch, or use a one-way accumulator structure.

---

## 8. Predictable / miner-manipulable randomness

**Severity:** High
**Location:** `selectWinner`, lines 128–129, 139

```solidity
uint256 winnerIndex =
    uint256(keccak256(abi.encodePacked(msg.sender, block.timestamp, block.difficulty))) % players.length;
```

All three inputs are on-chain and partially miner-controlled (`block.timestamp` can be rolled within a small window, `block.difficulty` is publicly known, `msg.sender` is the caller). A miner who is also a player can grind `block.timestamp` to land `winnerIndex` on themselves.

**PoC:** [`testPredictableRandomnessMinerCanControlWinner`](./test/PuppyRaffleAuditTest.t.sol)
Searches 200 consecutive timestamps and confirms at least one yields a target winner index.

**Fix:** Use Chainlink VRF, or a commit-reveal scheme with on-chain challenge period.

---

## 9. `totalFees` (uint64) silent overflow

**Severity:** High
**Location:** `selectWinner`, line 134; state variable line 30

```solidity
uint64 public totalFees = 0;
...
totalFees = totalFees + uint64(fee);
```

`uint64` maxes out at `~1.84e19`. With `entranceFee = 1e18` and 4 players, each round adds `~8e17` to `totalFees`, so it overflows after ~24 rounds. Once wrapped, `withdrawFees` cannot reconcile `address(this).balance` with the corrupted `totalFees`.

**PoC:** [`testTotalFeesUint64Overflow`](./test/PuppyRaffleAuditTest.t.sol)
Runs 25 rounds and verifies that real accumulated fees exceed `type(uint64).max` while the stored value has wrapped.

**Fix:** Use `uint256` for `totalFees` and drop the explicit `uint64(fee)` cast.

---

## Recommended remediations (quick list)

1. Bump pragma to `^0.8.0` (kills both overflow findings).
2. Add `onlyOwner` to `selectWinner`.
3. Add OpenZeppelin `ReentrancyGuard` (or use CEI in `refund`).
4. Replace exact-balance equality in `withdrawFees` with `>=` or unconditional withdraw.
5. Compute `prizePool = totalAmountCollected - fee` to avoid dust.
6. Use a mapping for duplicate checks.
7. Revert on `getActivePlayerIndex` miss.
8. Replace `keccak256(...)` RNG with Chainlink VRF.
9. Change `totalFees` to `uint256`.

---

Expected: **27 tests passed** (18 original + 9 PoC).
