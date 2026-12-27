#include <encrypt.h>

#include <cstdint>
#include <cstdio>

#define TEST_NUMBER 1337

enum color {
	red = 7,
	blue = 300
};

enum class shade : int16_t {
	dark = -12,
	light = 1234
};

inline auto check_integers( ) -> bool
{
	if ( obf( static_cast<int8_t>( -100 ) ) != -100 )
		return false;
	if ( obf( static_cast<int16_t>( -32000 ) ) != -32000 )
		return false;
	if ( obf( static_cast<int32_t>( 123456789 ) ) != 123456789 )
		return false;
	if ( obf( static_cast<int64_t>( -1234567890123LL ) ) != -1234567890123LL )
		return false;
	if ( obf( static_cast<uint8_t>( 255 ) ) != 255 )
		return false;
	if ( obf( static_cast<uint16_t>( 65535 ) ) != 65535 )
		return false;
	if ( obf( static_cast<uint32_t>( 0xDEADBEEF ) ) != 0xDEADBEEF )
		return false;
	if ( obf( static_cast<uint64_t>( 0xDEADBEEFCAFEBABEull ) ) != 0xDEADBEEFCAFEBABEull )
		return false;
	return true;
}

inline auto check_characters( ) -> bool
{
	if ( obf( 'Z' ) != 'Z' )
		return false;
	if ( obf( L'Q' ) != L'Q' )
		return false;
	if ( obf( true ) != true )
		return false;
	return true;
}

inline auto check_floating( ) -> bool
{
	if ( obf( 3.25f ) != 3.25f )
		return false;
	if ( obf( 2.718281828 ) != 2.718281828 )
		return false;
	return true;
}

inline auto check_enums( ) -> bool
{
	if ( obf( blue ) != blue )
		return false;
	if ( obf( shade::dark ) != shade::dark )
		return false;
	return true;
}

inline auto check_macro( ) -> bool
{
	return obf( TEST_NUMBER ) == 1337;
}

inline constexpr uint8_t payload[ 6 ] = { 0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0x7F };

inline auto check_binary( ) -> bool
{
	auto data = obf( payload );
	for ( size_t i = 0; i < 6; ++i ) {
		if ( data[ i ] != payload[ i ] )
			return false;
	}
	if ( data.c_str( )[ 0 ] != 0xDE || data.c_str( )[ 5 ] != 0x7F )
		return false;
	return true;
}

auto main( ) -> int
{
	if ( !check_integers( ) ) {
		std::printf( "integers: FAIL\n" );
		return 1;
	}
	if ( !check_characters( ) ) {
		std::printf( "characters: FAIL\n" );
		return 1;
	}
	if ( !check_floating( ) ) {
		std::printf( "floating: FAIL\n" );
		return 1;
	}
	if ( !check_enums( ) ) {
		std::printf( "enums: FAIL\n" );
		return 1;
	}
	if ( !check_macro( ) ) {
		std::printf( "macro: FAIL\n" );
		return 1;
	}
	if ( !check_binary( ) ) {
		std::printf( "binary: FAIL\n" );
		return 1;
	}
	std::printf( "types: ok\n" );
	return 0;
}
