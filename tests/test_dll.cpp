#include <encrypt.h>

#include <cstdint>
#include <cstring>

inline auto dll_check_text( ) -> bool
{
	auto text = obf( "dll encrypted string" );
	if ( std::strcmp( text.c_str( ), "dll encrypted string" ) != 0 )
		return false;
	text.wipe( );
	return std::strcmp( text.c_str( ), "dll encrypted string" ) == 0;
}

inline auto dll_check_value( ) -> bool
{
	return obf( static_cast<int32_t>( 123456789 ) ) == 123456789;
}

extern "C" __declspec( dllexport ) auto obf_dll_self_test( ) -> int
{
	if ( !dll_check_text( ) )
		return 1;
	if ( !dll_check_value( ) )
		return 2;
	return 0;
}
