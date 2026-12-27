#include <cstdio>
#include <windows.h>

using self_test_t = int ( * ) ( );

auto main( int argc, char** argv ) -> int
{
	if ( argc < 2 ) {
		std::printf( "loader: missing dll path\n" );
		return 2;
	}
	HMODULE module = LoadLibraryA( argv[ 1 ] );
	if ( module == nullptr ) {
		std::printf( "loader: LoadLibrary failed %lu\n", GetLastError( ) );
		return 3;
	}
	auto self_test = reinterpret_cast<self_test_t>( GetProcAddress( module, "obf_dll_self_test" ) );
	if ( self_test == nullptr ) {
		std::printf( "loader: GetProcAddress failed\n" );
		FreeLibrary( module );
		return 4;
	}
	const int result = self_test( );
	FreeLibrary( module );
	if ( result != 0 ) {
		std::printf( "dll: FAIL %d\n", result );
		return 1;
	}
	std::printf( "dll: ok\n" );
	return 0;
}
