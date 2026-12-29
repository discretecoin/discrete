// Copyright (c) 2026, The Discrete developers
//
// This file is part of Discrete.

#pragma once

#include "IWallet.h"
#include "Wallet/WalletLedger.h"

namespace CryptoNote {

// Build the native IWallet transaction that walletd and other IWallet
// consumers see from one PQ ledger history row.
WalletTransaction pqRowToWalletTx(const PqWalletTransaction& h);

}  // namespace CryptoNote
