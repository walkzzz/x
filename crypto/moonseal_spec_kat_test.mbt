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

// KAT table for the hybrid combine step frozen by moonseal spec v2.0 section 5
// (`moonseal/hybrid/v2.0`). Expected values come from an independent reference implementation:
// Python `cryptography` 51.0.1, HKDF-SHA256 with salt=b"" and info=b"moonseal/hybrid/v2.0".
// The generator lives in the moonseal repo at `_tools/kat_hybrid_label.py`.

///|
fn spec_kat_combine(pq : Bytes, cl : Bytes) -> String {
  let k = @crypto.hybrid_kem_combine(pq[:], cl[:], @crypto.moonseal_hybrid_label()[:]) catch {
    _ => Bytes::make(0, b'\x00')
  }
  @crypto.bytes_to_hex_string(k[:])
}

///|
test "kat/hybrid-zero" {
  assert_eq(
    spec_kat_combine(Bytes::make(32, b'\x00'), Bytes::make(32, b'\x00')),
    "81c09db4373c4f34e358ce8b4ddc9bb0d97c4c3e149690c3f5b5bdf9a4c84575",
  )
}

///|
test "kat/hybrid-11-22" {
  assert_eq(
    spec_kat_combine(Bytes::make(32, b'\x11'), Bytes::make(32, b'\x22')),
    "88e1fd33130772d1a94cd53058376041650cf47dc9176d9ed5e6d3edd8c18e0a",
  )
}

///|
test "kat/hybrid-seq" {
  // pq = 00 01 .. 1f, cl = 80 81 .. 9f
  let pq : Bytes = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f" +
    b"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"
  let cl : Bytes = b"\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f" +
    b"\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9a\x9b\x9c\x9d\x9e\x9f"
  assert_eq(
    spec_kat_combine(pq, cl),
    "38d2938c0bba48a19bd64f9ed180d3f8786c8eaf1569a29b99f5ce2aa08e5ee3",
  )
}
