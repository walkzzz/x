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

// The vectors below pin the label frozen by moonseal spec v2.0 section 5; they were produced by an
// independent Python reference implementation (cryptography 51.0.1, HKDF-SHA256), not by this code.

///|
test "moonseal_hybrid_label_bytes" {
  assert_eq(
    @crypto.bytes_to_hex_string(@crypto.moonseal_hybrid_label()[:]),
    "6d6f6f6e7365616c2f6879627269642f76322e30",
  )
}

///|
test "moonseal_label_vector" {
  let pq : Bytes = b"\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11" +
    b"\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11"
  let cl : Bytes = b"\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22" +
    b"\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22"
  let label : Bytes = @crypto.moonseal_hybrid_label()
  let k = @crypto.hybrid_kem_combine(pq[:], cl[:], label[:]) catch {
    _ => Bytes::make(0, b'\x00')
  }
  assert_true(
    @crypto.bytes_to_hex_string(k[:]) ==
    "88e1fd33130772d1a94cd53058376041650cf47dc9176d9ed5e6d3edd8c18e0a",
  )
}

///|
test "moonseal_label_swapped_secrets_change_key" {
  let pq : Bytes = b"\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11" +
    b"\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11"
  let cl : Bytes = b"\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22" +
    b"\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22"
  let label : Bytes = @crypto.moonseal_hybrid_label()
  let forward = @crypto.hybrid_kem_combine(pq[:], cl[:], label[:]) catch {
    _ => Bytes::make(0, b'\x00')
  }
  let swapped = @crypto.hybrid_kem_combine(cl[:], pq[:], label[:]) catch {
    _ => Bytes::make(0, b'\x00')
  }
  assert_false(
    @crypto.bytes_to_hex_string(forward[:]) == @crypto.bytes_to_hex_string(swapped[:]),
  )
}

///|
test "utf16_label_is_not_the_spec_label" {
  // Regression guard: `String::to_bytes()` is UTF-16LE, so feeding a label built from a String
  // silently doubles it (zero bytes interleaved) and yields a different key. The spec label is
  // ASCII bytes; this case pins that the two are not interchangeable.
  let pq : Bytes = b"\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11" +
    b"\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11"
  let cl : Bytes = b"\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22" +
    b"\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22"
  let utf16 : Bytes = "moonseal/hybrid/v2.0".to_bytes()
  let spec = @crypto.hybrid_kem_combine(pq[:], cl[:], @crypto.moonseal_hybrid_label()[:]) catch {
    _ => Bytes::make(0, b'\x00')
  }
  let wrong = @crypto.hybrid_kem_combine(pq[:], cl[:], utf16[:]) catch {
    _ => Bytes::make(0, b'\x00')
  }
  assert_false(@crypto.bytes_to_hex_string(spec[:]) == @crypto.bytes_to_hex_string(wrong[:]))
}
