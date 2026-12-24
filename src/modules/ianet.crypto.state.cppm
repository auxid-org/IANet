// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// What the handles of ianet.crypto hold.

module;

#include <memory>

module ianet.crypto:state;

import ianet;
import :types;
import :ssl;

namespace ianet::crypto
{
  using namespace au;

  struct ContextState
  {
    detail::SslContextPtr native;
    TlsRole role{};
    TlsPeerVerification peer_verification{TlsPeerVerification::certificate_and_identity};
    TlsProfile profile;
    Vec<String> allowed_peer_names;
    TlsIdentityMatching identity_matching{TlsIdentityMatching::exact};
  };

  struct SessionState
  {
    detail::SslPtr native;
    TlsPeerVerification peer_verification{TlsPeerVerification::certificate_and_identity};
    TlsProfile profile;
    Vec<String> expected_peer_names;
    TlsIdentityMatching identity_matching{TlsIdentityMatching::exact};
    String peer_identity;
    bool authenticated{};
  };

  struct SealerState
  {
    detail::AeadPtr seal_key; // For what this endpoint sends,
    detail::AeadPtr open_key; // and for what it receives.
  };
} // namespace ianet::crypto
