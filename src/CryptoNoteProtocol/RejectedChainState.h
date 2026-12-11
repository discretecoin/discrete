// Copyright (c) 2026, The Discrete developers
//
// This file is part of Discrete.
//
// Discrete is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

#pragma once

#include <cstdint>

namespace CryptoNote {

// Operator messaging for a node that keeps refusing a longer chain its peers
// offer while its own chain does not move: what an outdated node sees after the
// network activates an upgrade it does not know. A heuristic for the human,
// never an input to validation.
struct RejectedChainState {
  bool active = false;              // warning raised (see the handler for the rule)
  uint32_t localTopIndex = 0;       // our tip when the refusals started
  uint32_t rejectedBlockHeight = 0; // height of the block we refused
  uint32_t offeredTopIndex = 0;     // highest tip offered by the refused peers
  uint32_t rejections = 0;          // refusals at this tip
  uint32_t peers = 0;               // distinct peer addresses refused
  uint64_t stalledSeconds = 0;      // since the first refusal at this tip
};

} // namespace CryptoNote
