// Copyright 2025 International Digital Economy Academy
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// A host-installed entropy source, for backends where the platform has none
// (wasm-gc today). Two things must hold, and both are cheap to check:
//
//   1. an installed source is *the* source — bytes come from it verbatim, so
//      key generation on such a backend becomes reproducible and testable;
//   2. an installed source that cannot serve raises through unchanged — the
//      injection hook must never become a silent pseudo-random fallback.

///|
/// A source that returns `length` copies of one byte: the simplest thing whose
/// output is predictable enough to assert on.
fn fill_source(value : Byte) -> RandomSource {
  fn(length) raise CryptoError {
    guard length >= 0 else { raise InvalidCrypto(msg="negative length") }
    Bytes::make(length, value)
  }
}

///|
test "installed_source_is_the_source" {
  set_random_source(fill_source(b'\xab'))
  assert_true(random_source_installed())
  let got = random_bytes(7)
  assert_eq(got.length(), 7)
  assert_true(bytes_to_hex_string(got[:]) == "ababababababab")
  // The GCM nonce helper goes through the same hook.
  let nonce = random_gcm_nonce()
  assert_true(bytes_to_hex_string(nonce[:]) == "abababababababababababab")
  reset_random_source()
  assert_false(random_source_installed())
}

///|
test "installed_source_error_passes_through" {
  set_random_source(fn(_length) raise CryptoError {
    raise InvalidCrypto(msg="host says no")
  })
  let msg = try {
    let _ = random_bytes(4)
    "no error"
  } catch {
    InvalidCrypto(msg~) => msg
    _ => "other error"
  }
  reset_random_source()
  assert_true(msg == "host says no")
}

///|
test "installed_source_makes_keygen_reproducible" {
  // Two key generations under the same installed source must agree byte for
  // byte: that is what lets a wasm-gc host test the whole pipeline.
  set_random_source(fill_source(b'\x42'))
  let first = try {
    let (ek, _dk) = mlkem768_keygen()
    bytes_to_hex_string(ek[:])
  } catch {
    _ => "raised"
  }
  let second = try {
    let (ek, _dk) = mlkem768_keygen()
    bytes_to_hex_string(ek[:])
  } catch {
    _ => "raised"
  }
  reset_random_source()
  assert_true(first == second)
  assert_true(first != "raised")
}

///|
test "reset_restores_platform_behaviour" {
  // After a reset, a backend without platform entropy must fail closed again;
  // a backend with entropy must keep working. Both branches assert something
  // real, so this test cannot pass vacuously on either backend.
  set_random_source(fill_source(b'\x00'))
  reset_random_source()
  let expected = if entropy_available() { "ok" } else { "raised" }
  let outcome = try {
    let _ = random_bytes(16)
    "ok"
  } catch {
    _ => "raised"
  }
  assert_true(outcome == expected)
}
