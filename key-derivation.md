# Multi-Scheme Key Derivation Standard

## Abstract

This document standardizes key derivation for multiple signature algorithms from a single seed. It defines a new extended key version whose semantics specify how to expand key material for a given signature algorithm, including algorithms that do not use elliptic curve cryptography.

## Background

[BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) defines a hierarchy of secp256k1 keys derived from a single seed. Its unhardened mode derives child public keys from a parent public key alone, which lets watch-only wallets (as well as other use cases) generate addresses without the private key.

Path standards built on BIP32 fix the tree layout for each output type and/or application specific usecase. [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) defines the purpose, coin type, account, change and index levels. [BIP49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki), [BIP84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) and [BIP86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) reuse that layout for nested SegWit, native SegWit and Taproot outputs.

Other standards extend derivation beyond secp256k1. [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) applies BIP32 to other elliptical curves and restricts ed25519 to hardened derivation. [EIP-2333](https://eips.ethereum.org/EIPS/eip-2333) derives BLS12-381 keys with hardened derivation only. [SLIP-21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md) derives uniform symmetric keys by label rather than by index.

New derivation constructions for post-quantum cryptographic schemes, such as [Project Eleven's construction](https://www.projecteleven.com/blog/generating-post-quantum-keypairs-from-a-single-24word-seed-phrase), only derive keys for post-quantum cryptographic schemes that do not have keys that exceed 64 bytes (i.e the output of HMAC-SHA512).

[BIP360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) defines P2MR, an output that commits to a Merkle tree of script leaves. Each leaf sets its own spending condition, and different leaves MAY use different signature algorithms. These algorithms MAY break two assumptions BIP32 makes.

- **Lack of key re-randomization.** Hash-based schemes such as SLH-DSA and SHRINCS have none, so they support only hardened derivation.
- **More than 64 bytes.** Some algorithms need more key material than one HMAC-SHA512 output. P-521, for example, needs 74 bytes to generate a FIPS 186-5 compliant scalar.

This document addresses both without requiring users to replace their seed or their backups.

## Design Rational

- Wallets derive keys for new algorithms from their existing seed.
- Key material can exceed one HMAC-SHA512 output.
- Elliptic curve algorithms MAY keep unhardened derivation.
- One output can combine a static key, reused across addresses, with keys derived fresh per address. Nothing in this document precludes either.
- Keys derived for distinct cryptographic schemes should be have domain separation such that a leaked key for one scheme does not reveal the key for another scheme. P2MR design is built for redundancy and resellience against weak cryptographic constructions. I.e if one cryptographic scheme is weaked the user can still sign with others. Under the same logic, if one extended key is leaked and the underlying cryptographic scheme is weaked, an advesary should not be able to derive keys for the other cryptographic schemes.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" in this document are to be interpreted as described in RFC 2119.

This document does not assume specific cryptographic schemes. It is designed to be agnostic to the underlying cryptographic schemes.

This document, uses language and conventions borrowed from BIP32.

This document specification can be broken down into the following subsections:

- [Extended Key Version](#extended-key-version)
- [Key Derivation](#key-derivation)
- [Key Expansion](#key-expansion)
- [Combining](#combining)

### Extended Key Version

Extended keys define how to derive a number of child keys from a parent key. BIP32 uses a additional extra 256 Bits of entropy to derive child keys called the chain code as to prevent an indentical correspondence between parent and child keys. This document leaves this unchanged.

We define a new extended key serialization format with separate version families for secret and public keys.

Extended keys are serialized as follows:

| Bytes | Name | Content |
| --- | --- | --- |
| 4 | version | `X ‖ key_version` |
| 1 | depth | `0x00` for master nodes, `0x01` for level-1 derived keys, … |
| 4 | parent fingerprint | fingerprint of the parent's key (`0x00000000` if master key) |
| 4 | child number | `ser32(i)` for `x_i = x_par/i` (`0x00000000` if master key) |
| 32 | chain code | the chain code |
| L | key data | secret key material; each `key_version` MUST define its own `L` |

Each version is 4 bytes: a 3-byte prefix that is human readable in X plus a 1-byte `key_version`. The `key_version` identifies the signature algorithm.

This document defines two version families for secret (xsk) and public keys (xpk). The prefix, identifies if the key material is sensative or not.

// TODO Foot note about  privacy and security liabilities. Weaked cryptography means this is definetly not as secure as a public key in many ways.

Some signature algorithms MAY support unhardened derivaation. Meaning deriving a child public key without access to the parent private key while others will prohibit it.

Each key version MUST specify if it supports unhardened derivaation. If it does NOT, only the secret key version family is supported.

The fourth character follows `key_version` only loosely. Implementations MUST read the algorithm from the version bytes, never from the string prefix.

<!-- This `45 + L` byte structure is encoded like other Bitcoin data in Base58Check: append 32 checksum bits (the first 32 bits of `SHA256(SHA256(payload))`), then convert to Base58. -->

#### Key Version Specification

Each `key_version` MUST specify the following fields:

| `key_version` | `L` | Expand Mode | `info` | Combine mode | Suports Unhardened Derivation | master node tag |
| --- | --- | --- | --- | --- | --- | --- |

// TODO: what must future key versions specify in order to be valid?

Open questions:

- Concrete mainnet values for `TODO_SK` and `TODO_PK`.
- Version bytes for testnet, signet and regtest (for example `tsk` / `tpk` prefixes).
- Whether Base58Check remains the right encoding. Bech32m is more extendible! and is becoming convension.
- the key version could align with checkmux

#### Master Node Derivation

Master keys are derived from BIP39 seed by applying the BIP32 master key derivation function using tag specific for a key version.
Each key version MUST specify an unused tag used for master node derivation.

All other rules apply from BIP32.

#### Key Derivation

Key derivation in this document generalizes two steps of BIP32.
Expansion turns pseudo random bytes from HMAC-SHA512 into variable length uniform key material for a given signature algorithm.
Combining merges the output of expansion with a parent key to produce a child key.

```mermaid
flowchart TB
  subgraph parent["Parent Extended Key"]
    direction LR
    PK["Key<br/>Material"]
    PCC["Chain<br/>Code"]
  end

  HMAC["HMAC-<br/>SHA512"]
  PK -->|"data ‖ Index"| HMAC
  PCC -->|"key"| HMAC

  HMAC -->|"Left 32 B"| HKDF["Expand<br/>→ L bytes"]
  HMAC -->|"Right 32 B"| CCC["Chain<br/>Code"]

  HKDF --> COMB["Combine<br/>(parent, L)"]
  PK --> COMB
  COMB --> CKM["Key<br/>Material"]

  subgraph child["Child Extended Key"]
    direction LR
    CKM
    CCC
  end
```

##### Key Expansion

Key expansion operates in two modes:

- Direct expansion. For when key lengths are <= 64 Bytes
- HKDF expansion. For when key lengths are > 64 Bytes

Key versions MUST specify if they are a direct expansion or an HKDF expansion. This following mode is NOT encoded in the extended key serialization format.

// TODO: direct expansion means chaincode is no longer 32 Bytes / 256 bits of randomness. Does this sufficently weaken the security of the scheme?

###### Direct Expansion

Some signing algorithms MAY obtain pseudo random key materials directly from the output of HMAC-SHA512. This is the case for SHRINCS and SLH-DSA. Since the chaincode is not used for further child key derivation, at the leaf of a HD tree we can up to 64 Bytes of HMAC-SHA512 output as key material.

  // TODO: same todo as above. this may not be true. intermediate nodes will still be using the chaincode for intermediate nodes but the chaincode is now truncated. And we specify no limit to this.

###### HKDF Expansion

If the signing algorithm requires more than 64 Bytes (as is the case for P-521), derivation MUST apply key expansion.

Key expansion MUST take the leftmost 32 bytes of the HMAC-SHA512 output as input. Expansion runs HKDF-Expand as defined in [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) with a output length and info string specified by the key version.
// TODO: info string rationale

##### Combining

Combining takes the parent key material and the output of the key expansion step as input. Each signature algorithm MUST specify how it combines the two, to derive child key material. Combining MUST be a pure function of the parent key and L outputs of expansion. And MUST be a deterministic function. The child key MUST NOT reveal anything about its inputs (i.e the parent key).

For SHRINCS and SLH-DSA, the key expansion output replaces the parent key material.

For p521, combining adds the key expansion output to the parent private key modulo the curve order, similar to what BIP32 does.

Open question: should we have two modes for combining. EC scalar add and replace? Future crypto may specify new ways of doing this but at least there is a bit more structure to it

<!-- ### Derivation Paths

This document defines two new derivation paths for two primary use cases. Both assume P2MR outputs whose leaves MAY mix ECC and hash-based signature algorithms.

In use case 1, every leaf derives fresh keys for every signature algorithm at every address. If the wallet is mixing ECC with cryptographic construnctions such as hash based schemes, un-hardened derivation cannot be supported.

In use case 2, some keys act as an emergency fallback (e.g hash based schemes) that a wallet exercises only when elliptic curve signatures become unsafe or perhaps unavailable, so the wallet derives one static hash-based key per account and reuses it across addresses for that account.

// TODO: footnote about address randomization in the tapscript to mitigate clustering risks.

Path indices follow two rules in both use cases.

// TODO: do we need either one of tehse

- `leaf_index` is the leaf's position in the P2MR output. Reordering or rebalancing the tree MUST NOT change which keys a leaf gets.// TODO: do we need this?

#### Use Case 1: Dynamic Keys for All Signing Algorithms

This document defines a new BIP44 path for use case 1.

```
m / X' / network' / account' / change' / address_index' / leaf_index (')*
```

Every level MAY be hardened, depending on which signature algorithms are used.
However if one signature algorithm used requires hardened derivation, then all other siganture algirithms used at that level MUST also be hardened. // This is bc it reqiures access to the some parent key material? is this overkill? Theoretically you could just have a SHRINCS be hardened and other algs unhardened?

For example, take an output with two leaves, a SHRINCS leaf and a hybrid leaf where P-521, secp256k1 and SHRINCS must all verify. Its first receive address derives these keys.

| Leaf | Algorithm | Path |
| --- | --- | --- |
| 0 | SHRINCS | `m/X'/network'/0'/0'/0'/0'` |
| 1 | SHRINCS | `m/X'/network'/0'/0'/0'/1'` |
| 1 | P-521 | `m/X'/network'/0'/0'/0'/1'` |

// TODO replace P521 and SHRINCS with the actual key versions or labled it differently.

The two SHRINCS keys come from different `leaf_index'` values, so the leaves do not shared keys.

Only the holder of the extended private key derives new addresses. Watch-only wallets receive finished public keys per address.

#### Use Case 2: Static Keys for Hash-Based Signing Algorithms

```
static fallback key   m / X' / network' / account' / STATIC' 
elliptic curve keys     m / X' / network' / account' / change / address_index / leaf_index / key_version
```

The static key sits under a reserved hardened index `STATIC'`, one per account and algorithm.

Elliptic curve keys select their algorithm at the hardened `key_version'` node, then use unhardened derivation for `change` and `address_index`. Public derivation needs a group element at the parent, so the algorithm switch MUST happen above the first unhardened level. A watch-only wallet holds the extended public key at `key_version'` together with the static hash-based public key, and derives every address from them.

An identical static leaf has the same hash in every address. Any spend through another leaf reveals that hash as a Merkle sibling and links every address in the account. Each address MUST commit a per-address nonce in the static leaf. Or use a random nonce per address as used [here](https://hackmd.io/@conduition/HkyM7uJtZg).

<!-- TODO: move someting similar to footer Shared state. A stateful scheme such as SHRINCS shares one signature counter across every address in the account. A wallet restored from seed MUST sign through the stateless path. -->

TODO

<!-- - The value of `STATIC'`. -->

<!-- ### Address Derivation

TODO: how do we take the keys derived from each path, fit them to the leaves, and then generate the address? THis might be a place for a new output descriptor BIP to be created --> -->
<!-- 
### Examples

#### Dynamic SHRINCS AND (p521 + SHRINCS hybrid )

An example where we have new keys derived for two different leaves in a P2MR construction. Just using SHRINCS for the first leaf and a hybrid of p521 and SHRINCS for the second leaf. In both the first and second we want different SHRINCS seeds.

The first leaf would derive its key using the following path:

`m/X'/network'/0'/0'/0'/0'/0'/SHRINCS_KEY_VERSION'`

And the second leaf would derive its key using the following path:

`m/X'/network'/0'/0'/0'/0'/1'/P521_KEY_VERSION'`

and

`m/X'/network'/0'/0'/0'/0'/1'/SHRINCS_KEY_VERSION'`

Notice that all the keys are deriving using a hardened mode because SHRINCS does not support unhardened derivation.

#### Static SHRINCS and p521 keys

An example where we treat SHRINCS as a static fallback option that is never expected to be exercised unless an emergency situation arises. And the application would like to derive new public keys using p521 using unhardened derivation.

`m/X'/network'/0'/0'/0'/0/LEAF_INDEX/P521_KEY_VERSION`

and a new static key MUST be derived using the the child key at the account level:

`m/X'/network'/0'/0'/0'/`

This key represnets the static key that MAY be used for the entire account.

//TODO: privacy risks -->

### Rationale

#### Why not use a different PRF instead of HMAC-SHA512?

### Backwards Compatibility

This BIP is not backwards compatible by design. An incompatible wallet will not derive new accounts. Keys derived for new signing algorithms will not be able to be generated using an intermediate key. A new master key will be required but not a new BIP39 seed.

Older clients will not be able to derive new keys for newer signature algorithms since the key version is not backwards compatible.

### Test Vectors

TODO:
