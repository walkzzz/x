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
/// The expectation must come from the compiled target, never from a CI
/// environment variable: `OS_PLATFORM` is unset on a developer machine, so the
/// old test asserted `false` on Windows while `is_windows()` correctly returned
/// `true`, and the failure looked like a platform bug.
///
/// Native targets are the only ones where the answer is known at compile time.
/// On `wasm`/`js` it comes from the host process at runtime, so the expectation
/// there is taken from the OS-reported platform instead: Windows exports
/// `OS=Windows_NT`, while Linux and macOS leave `OS` unset.
#cfg(all(target="native", platform="windows"))
test "is_windows is true on windows natives" {
  assert_true(@ffi.is_windows())
}

///|
#cfg(all(target="native", not(platform="windows")))
test "is_windows is false on non-windows natives" {
  assert_false(@ffi.is_windows())
}

///|
test "is_windows agrees with the host-reported OS" {
  let host_is_windows = match @env.get_env_vars().get("OS") {
    Some(value) => value == "Windows_NT"
    None => false
  }
  assert_eq(@ffi.is_windows(), host_is_windows)
}
