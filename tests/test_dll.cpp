#include <encrypt.h>

#include <cstdint>
#include <cstring>
#include <cwchar>

inline auto dll_check_text( ) -> bool
{
	auto text = obf( "dll encrypted string" );
	if ( std::strcmp( text.c_str( ), "dll encrypted string" ) != 0 )
		return false;
	if ( text[ 0 ] != 'd' || text[ 5 ] != 'n' )
		return false;
	text.wipe( );
	return std::strcmp( text.c_str( ), "dll encrypted string" ) == 0;
}

inline auto dll_check_wide( ) -> bool
{
	auto wide = obf( L"dll wide text" );
	return std::wcscmp( wide.c_str( ), L"dll wide text" ) == 0;
}

inline auto dll_check_values( ) -> bool
{
	if ( obf( static_cast<int32_t>( 123456789 ) ) != 123456789 )
		return false;
	if ( obf( static_cast<int64_t>( -1234567890123LL ) ) != -1234567890123LL )
		return false;
	if ( obf( 3.25f ) != 3.25f )
		return false;
	if ( obf( 2.718281828 ) != 2.718281828 )
		return false;
	return true;
}

inline constexpr uint8_t dll_payload[ 6 ] = { 0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0x7F };

inline auto dll_check_binary( ) -> bool
{
	auto data = obf( dll_payload );
	for ( size_t i = 0; i < 6; ++i ) {
		if ( data[ i ] != dll_payload[ i ] )
			return false;
	}
	return true;
}

extern "C" __declspec( dllexport ) auto obf_dll_self_test( ) -> int
{
	if ( !dll_check_text( ) )
		return 1;
	if ( !dll_check_wide( ) )
		return 2;
	if ( !dll_check_values( ) )
		return 3;
	if ( !dll_check_binary( ) )
		return 4;
	return 0;
}
