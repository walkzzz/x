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

///|
/// A byte provider a host can install when the platform cannot supply
/// entropy: `length` in, exactly that many bytes out. Raising `CryptoError`
/// means "this source cannot serve the request", and the error reaches the
/// caller unchanged — an installed source never degrades into a silent
/// pseudo-random fallback.
///
/// 宿主在平台没有熵可用时（典型是 wasm-gc）安装的随机源：给长度、还这么多字节；
/// 抛 `CryptoError` 表示这个源供不上，错误原样上抛，绝不静默降级成伪随机。
pub type RandomSource = (Int32) -> Bytes raise CryptoError

///|
/// The installed source, if any. `None` means "use the platform entropy".
let installed_source : Ref[RandomSource?] = Ref(None)

///|
/// Installs `source` as the process-wide entropy provider. Call it once at
/// start-up, before any key generation or nonce creation.
///
/// 安装进程级随机源。在任何密钥生成 / nonce 创建之前调用一次。
pub fn set_random_source(source : RandomSource) -> Unit {
  installed_source.val = Some(source)
}

///|
/// Removes the installed source; entropy requests go back to the platform.
///
/// 卸下已安装的随机源，退回到平台熵。
pub fn reset_random_source() -> Unit {
  installed_source.val = None
}

///|
/// Whether an entropy source is currently installed.
///
/// 当前是否装着一个随机源。
pub fn random_source_installed() -> Bool {
  installed_source.val is Some(_)
}

///|
/// Whether the *platform* can supply entropy on this backend, regardless of any
/// installed source. A host that gets `false` is the one that must install a
/// source before asking for keys or nonces.
///
/// 本后端平台是否自带熵（与是否已安装随机源无关）。拿到 `false` 的宿主，
/// 在要密钥或 nonce 之前必须自己安装随机源。
pub fn entropy_available() -> Bool {
  match @env.rand(1) {
    Some(_) => true
    None => false
  }
}

///|
/// Fills `length` bytes from the installed source when one is present,
/// otherwise from the platform: WASI `random_get` on `wasm`, the OS CSPRNG on
/// `native`, and `crypto.getRandomValues` on JS.
///
/// Raises `InvalidCrypto(msg="platform entropy source unavailable")` when no
/// source is installed and the host cannot supply entropy. There is **no**
/// fallback to a weak PRNG: a silent downgrade would be worse than a hard
/// failure for keys and nonces.
pub fn random_bytes(length : Int32) -> Bytes raise CryptoError {
  guard length >= 0 else {
    raise InvalidCrypto(msg="random length must be non-negative")
  }
  match installed_source.val {
    Some(source) => source(length)
    None =>
      match @env.rand(length) {
        Some(bytes) => bytes
        None => raise InvalidCrypto(msg="platform entropy source unavailable")
      }
  }
}

///|
/// A fresh 12-byte nonce, the size AES-GCM requires.
///
/// Call it once per message: reusing a nonce under the same key breaks GCM
/// confidentiality and authenticity at the same time.
pub fn random_gcm_nonce() -> Bytes raise CryptoError {
  random_bytes(12)
}
