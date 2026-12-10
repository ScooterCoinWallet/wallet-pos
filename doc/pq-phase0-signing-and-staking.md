# Phase 0: message signing and staking exposure

These wallet-only measures reduce unnecessary classical public-key exposure.
They do not change consensus and do not make an already revealed key secret
again.

## Message signing with a funded key

A compact recoverable message signature reveals the public key. The wallet RPC
`signmessage` therefore refuses to sign when its key currently has any unspent
wallet output, including an immature or zero-confirmation output. The check is
key-based rather than address-string-based: P2PK, P2PKH, P2WPKH and known
P2SH-P2WPKH outputs on the same key all count. Funding only a bech32 or nested
SegWit form therefore cannot bypass the guard through the legacy address. Use a
separate, empty identity address instead.

The refusal can be overridden explicitly with `allow_funded_key=true`, either
as the third positional argument or as a named argument. This opt-in accepts the
key exposure; it does not reduce it. `signmessagewithprivkey` remains unchanged
apart from its warning because it has no wallet with which to check funds.

Every successful wallet `signmessage` call stores the destination metadata key
`message_signed` in the wallet database. `CWallet::HasSignedMessage` reads this
marker for other wallet code, and `getaddressinfo` reports it as the boolean
field `message_signed`. The marker survives a wallet reload. It does not block
later receives to the address, and it does not itself reveal anything on chain.

Successful `signmessage` calls retain the existing base64 string result. An
unfunded address signs exactly as before; no warning object is substituted for
the string. The behavior and exposure warning are in the RPC help instead.

## Public-key and wallet exports

`getaddressinfo` can return a raw public key and descriptor. These are sensitive
when the address protects funds: do not publish them or send them through
insecure channels. The same caution applies to public keys and BIP32 derivation
data included by the wallet PSBT RPCs.

`dumpwallet` writes highly sensitive public and private key material to a local
file. Protect that file with appropriate access controls and secure handling;
never treat it as ordinary address-sharing material.

## Staking-only unlock is not cold staking

`walletpassphrase <passphrase> <timeout> true` blocks ordinary wallet spending
and message signing, but leaves decrypted keys in the same wallet so that the
staker can use them. This is not cold staking.

Every staked block reveals the stake key. With the current proof-of-stake path,
a P2PKH stake output is also converted to a P2PK coinstake output, exposing the
key directly in the new output. A separate staking wallet with separate keys can
limit the blast radius of a compromised staking environment for **other**
savings, but it does not protect the stake funds or stake key.

This code base has no cold-staking or delegation protocol. Phase 0 cannot remove
proof-of-stake key exposure; changing that requires a separate consensus and
wallet design. Until then, operators must choose between classical staking with
its exposure and not staking those funds.
