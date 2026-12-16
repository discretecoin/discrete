# Public testnet

`--testnet` is all a node or wallet needs. It selects the testnet genesis,
network id, seed nodes, ports, data folder and upgrade schedule. You don't
need to patch any heights or pass extra flags.

## What runs on testnet

| | Testnet | Mainnet |
|---|---|---|
| Genesis id | `fa8828f3f38fa6f91842dec9a837e1ad33d920aa55f989e2baf1d1058d4f4251` | `06c4df2c…d7bd` |
| Addresses | `tdisc1…` | `disc1…` |
| Transcript v2 signing + canonical free-registration extra | from height **100** (`PQ_TRANSCRIPT_V2_HEIGHT_TESTNET`) | not scheduled |
| Grouped input authorization (tag 0x13) | from height **100** (`PQ_GROUPED_AUTH_HEIGHT_TESTNET`) | not scheduled |
| Delivery declaration `TX_PQ_V2` | from height **100** (`PQ_DELIVERY_V2_HEIGHT_TESTNET`, defined as the transcript v2 height) | not scheduled |
| Minimum difficulty | 1, so a single CPU can start the chain | 100000 |
| Checkpoints | none (built-in and DNS are both skipped) | built-in + DNS |
| Seed nodes | `testnet-seed1/2.discrete.cash:19330` | `seed1/2.discrete.cash:9330` |
| Default data folder | `<data dir>/testnet` (`~/.Discrete/testnet`, `%APPDATA%\Discrete\testnet`) | `<data dir>` |

Blocks below 100 use the version-1 rules. From block 100, transfers must be
`TX_PQ_V2` (plain `TX_PQ` is refused) and every signature must be version 2,
and a node without this schedule stops at the first such transaction.
Wallets switch on their own: they sign by the height of the next block. The
web wallet does the same, using `transcriptV2HeightTestnet` in its
`config.ts`.

## Ports

| | Testnet | Mainnet |
|---|---|---|
| P2P | 19330 | 9330 |
| Node RPC / HTTPS | 19331 / 19332 | 9331 / 9332 |
| simplewallet RPC HTTPS | 19334 | 9334 |
| walletd RPC / HTTPS | 19335 / 19336 | 9335 / 9336 |

With `--testnet`, these are the defaults for any port option you don't set,
and `simplewallet`, `walletd` and `greenwallet` look for the local daemon on
19331. A testnet node and a mainnet node can therefore share a host. Ports you
pass explicitly always win. One exception: simplewallet's RPC mode only starts
when you give `--rpc-bind-port`, so it has no default port on either network.

## Join

```
discreted --testnet
simplewallet --testnet --generate-new-wallet alice.wallet
simplewallet --testnet --wallet-file alice.wallet
```

For `walletd`, create an owner-only `walletd-testnet.conf` before adding any
secrets. On Linux or macOS, set mode `0600`:

```sh
(umask 077; touch walletd-testnet.conf) && chmod 600 walletd-testnet.conf
```

On Windows, restrict the file's permissions to the walletd account. Add the
following settings and replace the two password placeholders with separate secrets:

```ini
container-file=pay.wallet
container-password=replace-with-wallet-password
bind-address=127.0.0.1
rpc-user=walletd
rpc-password=replace-with-rpc-password
```

Create the wallet offline:

```sh
walletd --testnet --config walletd-testnet.conf --generate-container
```

Once the testnet daemon is running, start the authenticated wallet RPC server:

```sh
walletd --testnet --config walletd-testnet.conf
```

Mine to a wallet. Use a copy of the wallet file, because a wallet that is
open in walletd can't also be the mining wallet:

```
discreted --testnet --mining-wallet miner.wallet --mining-password-file miner.pw --start-mining --mining-threads 4
```

Mined coins unlock after 10 blocks. Account numbers resolve once the
registration is 10 blocks deep (finality depth).

## Run a seed node

1. On each seed VPS, open TCP **19330**. Point the DNS A records
   `testnet-seed1.discrete.cash` and `testnet-seed2.discrete.cash` at the two
   hosts. These names are compiled into the node as `TESTNET_SEED_NODES`, so
   once they resolve, any `discreted --testnet` finds the network on its own.
2. Start from genesis with an empty testnet data folder. The chain saved on
   2026-11-30 (tip 115) carries plain `TX_PQ` transfers at blocks 101 and
   103, mined before the delivery declaration joined the height-100 fork, so
   current nodes refuse it from block 101. Delete
   `~/.Discrete/testnet/blockchain.lmdb` on a seed that ran it.
3. Start the node:

   ```
   discreted --testnet --no-console --rpc-bind-ip 0.0.0.0 --restricted-rpc --enable-cors "*"
   ```

   Add `--rpc-bind-ssl-enable` with `rpc_server.crt` / `rpc_server.key` in the
   testnet data folder to serve HTTPS on 19332 for the web wallet.
4. At least one node has to mine, or the chain stops. A node only starts
   mining (`--start-mining` or `start_mining`) once it counts as synchronized,
   and a node with no peers never does. So bring up both seeds so they find
   each other, or give the miner `--add-peer <other-seed-ip>:19330`.

A node that can't resolve the seed names keeps running without them. Point it
at a known peer with `--add-peer <ip>:19330` or `--seed-node <host>:19330`.

## Rehearsal checklist

Checked on the saved chain, before the delivery declaration moved to height
100 (that chain is retired; repeat these on the reset testnet):

- before height 100: v1 transfer from walletd accepted and mined;
- after height 100: v2 transfer, multi-input (grouped) transfer, and free
  account registration accepted and mined; both nodes agree on the tip;
- a node built without the testnet schedule stalls at the first
  version-2 transaction (expected hard-fork split).

Still to check on the public testnet:

- `TX_PQ_V2` transfers and registration from the web wallet and simplewallet;
- a node that starts from scratch syncs across height 100.

## Changing the testnet height

Change `PQ_TRANSCRIPT_V2_HEIGHT_TESTNET` in `src/CryptoNoteConfig.h` and
`transcriptV2HeightTestnet` in the web wallet's `src/config.ts` together. A
web wallet test checks that they match. Moving the height forks every testnet
chain that is already past the old or the new value, including the saved one,
so after launch only move it on a fresh testnet.
