# encrypt.h

A single header, C++20, that keeps strings and constants encrypted in your binary. Values are encrypted at compile time, decrypted only when used, and wiped from memory after use.

No external dependency. One `#include <encrypt.h>`.

## How it works

- `obf( value )` builds a `constexpr` object that contains the encrypted bytes. The clear value never appears in the binary.
- At runtime, the value is decrypted in a local buffer. Strings stay in a small stack buffer that is zeroed by `wipe( )` or the destructor.
- The key depends on the build time, a unique salt per call site, the byte index and the previous cipher byte.
- The decryption path is obfuscated: flattened state machines, opaque predicates, decoy branches and anti-emulator checks.

Detailed notes are in [docs/how-it-works.md](docs/how-it-works.md).

## Quick start

```cpp
#include <encrypt.h>

#include <cstdio>

auto main( ) -> int
{
	auto greeting = obf( "hello from the encrypted binary" );
	std::printf( "%s\n", greeting.c_str( ) );
	return 0;
}
```

Compile with C++20. With CMake:

```cmake
add_executable( my_app main.cpp )
target_include_directories( my_app PRIVATE path/to/encrypt )
target_compile_features( my_app PRIVATE cxx_std_20 )
```

## Examples

### Strings

```cpp
auto text = obf( "secret password" );
std::printf( "%s\n", text.c_str( ) );
```

### Wide, UTF-8 and raw strings

```cpp
auto wide = obf( L"wide secret" );
auto utf8 = obf( u8"utf8 secret" );
auto raw = obf( R"(raw "quoted" text)" );

std::wcscmp( wide.c_str( ), L"wide secret" );
std::strcmp( reinterpret_cast<const char*>( utf8.c_str( ) ), "utf8 secret" );
std::strcmp( raw.c_str( ), "raw \"quoted\" text" );
```

### Use a string as a pointer

```cpp
// The text object converts to const char* and outlives the call.
std::printf( "%s\n", static_cast<const char*>( obf( "ptr use" ) ) );
```

An implicit conversion also works when a `const char*` is expected:

```cpp
std::strcmp( obf( "ptr use" ), "ptr use" );
```

### Read one character at a time

```cpp
auto letters = obf( "char by char" );
const char third = letters[ 2 ];

// Out of range and negative indexes return 0.
const char none = letters[ 99 ];
```

`operator[]` decrypts only that character. No full clear buffer is kept.

### Wipe the clear buffer

```cpp
auto token = obf( "temporary token" );
const char* clear = token.c_str( );
token.wipe( );
// token.c_str( ) decrypts again on the next call.
```

The destructor wipes the buffer automatically when the object leaves the scope.

The buffer of `obf( ... )` lives for the current statement only. To keep a string longer, assign it to a variable:

```cpp
std::printf( "%s\n", obf( "temporary" ) );
auto kept = obf( "kept until end of scope" );
```

### Scalars

```cpp
const int32_t number = obf( 123456 );
const int64_t big = obf( static_cast<int64_t>( -1234567890123LL ) );
const bool flag = obf( true );
const float ratio = obf( 3.25f );
const double pi = obf( 3.14159265358979 );
```

### Enums and macros

```cpp
enum class mode : int32_t {
	stealth = 42,
	fast = 1337
};

#define RETRIES 5

const mode m = obf( mode::fast );
const int retries = obf( RETRIES );
```

### Binary data

A `constexpr` array of any trivially copyable element type works:

```cpp
inline constexpr uint8_t payload[ 6 ] = { 0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0x7F };

auto data = obf( payload );
if ( data[ 0 ] == 0xDE && data[ 5 ] == 0x7F ) {
	// use data.c_str( ) as a byte buffer
}
```

### Inspect where the ciphertext lives

```cpp
auto greeting = obf( "hello" );
const void* encrypted = greeting.encrypted_address( );
```

This is the address of the encrypted constant in `.rdata`, not the clear buffer.

### Use inside a DLL

`obf` works in a DLL export:

```cpp
#include <encrypt.h>

#include <cstring>

extern "C" __declspec( dllexport ) auto check( ) -> int
{
	auto text = obf( "dll encrypted string" );
	return std::strcmp( text.c_str( ), "dll encrypted string" ) == 0 ? 0 : 1;
}
```

## Supported types

| Input | Path |
|-------|------|
| `char`, `wchar_t`, `char8_t` strings, raw strings | `text` |
| `char16_t`, `char32_t` strings | `text` |
| `bool`, `char`, `wchar_t` | scalar |
| 8 to 64 bit signed and unsigned integers | scalar |
| `float`, `double` | scalar |
| `enum`, `enum class` | scalar |
| `constexpr` arrays of char-like elements (`char`, `wchar_t`, `char8_t`, `uint8_t`) | `text` |
| pointers | not supported as `obf( ptr )`, an address is only known at runtime |

## Limits

- The clear value exists in memory while you use it. A debugger or an emulator can read it at that moment.
- The decryption code is in the binary. A patient analyst can rebuild it. The goal is to make static analysis expensive, not impossible.
- The anti-emulator checks (`cpuid`, `rdtsc`) corrupt the output under some emulators. They can fail on an unusual CPU or VM setup. They do not break normal debugging.
- C++20 is required. x86 and x64 only.

## Tests

```sh
cmake -S tests -B build/test -A x64
cmake --build build/test --config Release
ctest --test-dir build/test -C Release --output-on-failure
```

The test suite checks:

- cipher roundtrip at compile time and that ciphertext differs from plaintext;
- all string kinds, char by char reading, bounds, pointer conversion, wipe and re-decryption;
- all scalar, enum, macro and binary cases;
- that no clear value is present in the binary file or in process memory before, during (except the active buffer) and after use;
- use of the header from a DLL through `LoadLibraryA` and `GetProcAddress`.

Tested with 4/4 passing on:

- MSVC x64 and x86
- clang-cl x64 and Win32
- Clang GNU (MinGW) x64 and x86
- GCC (MinGW) x64

There is also a small demo in [demo/main.cpp](demo/main.cpp):

```sh
cmake -S demo -B build/demo -A x64
cmake --build build/demo --config Release
./build/demo/Release/encrypt_demo.exe
```
