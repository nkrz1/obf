#include <encrypt.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>

using namespace obf_impl;

inline constexpr auto roundtrip_single( uint64_t salt, size_t index, uint8_t prev ) -> bool
{
	const key k = key_at( salt, index, prev );
	for ( unsigned value = 0; value < 256; ++value ) {
		const uint8_t plain = static_cast<uint8_t>( value );
		if ( dec_byte( enc_byte( plain, k ), k ) != plain )
			return false;
	}
	return true;
}

inline constexpr auto roundtrip_sample( ) -> bool
{
	for ( unsigned salt = 0; salt < 1; ++salt ) {
		for ( size_t index = 0; index < 2; ++index ) {
			for ( uint8_t prev = 0; prev < 2; ++prev ) {
				if ( !roundtrip_single( salt * 0x123456789ull, index, prev ) )
					return false;
			}
		}
	}
	return true;
}

inline constexpr auto sample_cipher = encrypt_text( "hello world12345", site_salt( 5 ) );

inline constexpr auto cipher_differs_from_plain( ) -> bool
{
	constexpr char sample[ 17 ] = "hello world12345";
	for ( size_t i = 0; i < 16; ++i ) {
		if ( sample_cipher.data.bytes[ i ] == static_cast<uint8_t>( sample[ i ] ) )
			return false;
	}
	return true;
}

static_assert( roundtrip_sample( ) );
static_assert( cipher_differs_from_plain( ) );

inline auto check_full_string( ) -> bool
{
	auto hello = obf( "hello world12345" );
	if ( std::strcmp( hello.c_str( ), "hello world12345" ) != 0 )
		return false;
	hello.wipe( );
	if ( std::strcmp( hello.c_str( ), "hello world12345" ) != 0 )
		return false;
	return true;
}

inline auto check_char_by_char( ) -> bool
{
	const char* expected = "char by char";
	auto letters = obf( "char by char" );
	for ( size_t i = 0; i < 12; ++i ) {
		if ( letters[ i ] != expected[ i ] )
			return false;
	}
	return true;
}

inline auto check_wide_string( ) -> bool
{
	auto wide = obf( L"wide text" );
	return std::wcscmp( wide.c_str( ), L"wide text" ) == 0;
}

inline auto check_utf8_string( ) -> bool
{
	auto utf8 = obf( u8"utf8 text" );
	return std::strcmp( reinterpret_cast<const char*>( utf8.c_str( ) ), "utf8 text" ) == 0;
}

inline auto check_pointer_use( ) -> bool
{
	return std::strcmp( obf( "ptr use" ), "ptr use" ) == 0;
}

inline auto check_raw_string( ) -> bool
{
	auto raw = obf( R"(raw "quoted" text)" );
	return std::strcmp( raw.c_str( ), "raw \"quoted\" text" ) == 0;
}

inline auto check_raw_wide_string( ) -> bool
{
	auto raw = obf( LR"(raw wide "quoted" text)" );
	return std::wcscmp( raw.c_str( ), L"raw wide \"quoted\" text" ) == 0;
}

auto main( ) -> int
{
	if ( !check_full_string( ) ) {
		std::printf( "full string: FAIL\n" );
		return 1;
	}
	if ( !check_char_by_char( ) ) {
		std::printf( "char by char: FAIL\n" );
		return 1;
	}
	if ( !check_wide_string( ) ) {
		std::printf( "wstring: FAIL\n" );
		return 1;
	}
	if ( !check_utf8_string( ) ) {
		std::printf( "u8 string: FAIL\n" );
		return 1;
	}
	if ( !check_pointer_use( ) ) {
		std::printf( "pointer use: FAIL\n" );
		return 1;
	}
	if ( !check_raw_string( ) ) {
		std::printf( "raw string: FAIL\n" );
		return 1;
	}
	if ( !check_raw_wide_string( ) ) {
		std::printf( "raw wstring: FAIL\n" );
		return 1;
	}
	std::printf( "phase1: ok\n" );
	return 0;
}
