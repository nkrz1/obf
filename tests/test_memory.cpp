#include <encrypt.h>

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>

inline constexpr uint8_t needle_key = 0x5A;

inline constexpr uint8_t needle_encoded[ 31 ] = {
	0x32, 0x3F, 0x36, 0x36, 0x35, 0x7A, 0x3C, 0x28, 0x35, 0x37, 0x7A, 0x2E, 0x32, 0x3F, 0x7A, 0x3F,
	0x34, 0x39, 0x28, 0x23, 0x2A, 0x2E, 0x3F, 0x3E, 0x7A, 0x38, 0x33, 0x34, 0x3B, 0x28, 0x23
};

inline auto is_scannable( const MEMORY_BASIC_INFORMATION& info ) -> bool
{
	if ( info.State != MEM_COMMIT )
		return false;
	if ( ( info.Protect & ( PAGE_NOACCESS | PAGE_GUARD ) ) != 0 )
		return false;
	const DWORD protect = info.Protect & 0xFFu;
	return protect == PAGE_READONLY
		|| protect == PAGE_READWRITE
		|| protect == PAGE_WRITECOPY
		|| protect == PAGE_EXECUTE_READ
		|| protect == PAGE_EXECUTE_READWRITE
		|| protect == PAGE_EXECUTE_WRITECOPY;
}

inline auto matches_at( const uint8_t* base, size_t offset ) -> bool
{
	for ( size_t i = 0; i < sizeof( needle_encoded ); ++i ) {
		if ( base[ offset + i ] != static_cast<uint8_t>( needle_encoded[ i ] ^ needle_key ) )
			return false;
	}
	return true;
}

inline auto count_region( const uint8_t* base, size_t size ) -> size_t
{
	if ( size < sizeof( needle_encoded ) )
		return 0;
	size_t hits = 0;
	for ( size_t i = 0; i + sizeof( needle_encoded ) <= size; ++i ) {
		if ( matches_at( base, i ) )
			++hits;
	}
	return hits;
}

inline auto count_matches( ) -> size_t
{
	size_t hits = 0;
	const uint8_t* address = nullptr;
	MEMORY_BASIC_INFORMATION info{};
	while ( VirtualQuery( address, &info, sizeof( info ) ) != 0 ) {
		const uint8_t* base = static_cast<const uint8_t*>( info.BaseAddress );
		const size_t size = info.RegionSize;
		if ( is_scannable( info ) )
			hits += count_region( base, size );
		const uint8_t* next = base + size;
		if ( next <= address )
			break;
		address = next;
	}
	return hits;
}

inline auto load_own_binary( ) -> std::vector<uint8_t>
{
	char path[ MAX_PATH ]{ };
	if ( GetModuleFileNameA( nullptr, path, MAX_PATH ) == 0 )
		return { };
	std::FILE* file = nullptr;
	if ( fopen_s( &file, path, "rb" ) != 0 || file == nullptr )
		return { };
	std::fseek( file, 0, SEEK_END );
	const long size = std::ftell( file );
	std::fseek( file, 0, SEEK_SET );
	if ( size <= 0 ) {
		std::fclose( file );
		return { };
	}
	std::vector<uint8_t> data( static_cast<size_t>( size ) );
	const size_t read = std::fread( data.data( ), 1, data.size( ), file );
	std::fclose( file );
	data.resize( read );
	return data;
}

inline auto count_file_matches( ) -> size_t
{
	const std::vector<uint8_t> data = load_own_binary( );
	if ( data.size( ) < sizeof( needle_encoded ) )
		return static_cast<size_t>( -1 );
	return count_region( data.data( ), data.size( ) );
}

auto main( ) -> int
{
	const size_t in_file = count_file_matches( );
	const size_t before = count_matches( );
	size_t during = 0;
	size_t after_wipe = 0;
	size_t after_char = 0;
	{
		auto greeting = obf( "hello from the encrypted binary" );
		if ( greeting.c_str( )[ 0 ] != 'h' )
			return 2;
		during = count_matches( );
		greeting.wipe( );
		after_wipe = count_matches( );
		if ( greeting[ 0 ] != 'h' )
			return 2;
		after_char = count_matches( );
	}
	const size_t after = count_matches( );
	std::printf( "in file: %zu\n", in_file );
	std::printf( "before: %zu\n", before );
	std::printf( "during: %zu\n", during );
	std::printf( "after wipe: %zu\n", after_wipe );
	std::printf( "after char: %zu\n", after_char );
	std::printf( "after: %zu\n", after );
	if ( in_file != 0 )
		return 1;
	if ( before != 0 )
		return 1;
	if ( during == 0 )
		return 1;
	if ( after_wipe != 0 )
		return 1;
	if ( after_char != 0 )
		return 1;
	if ( after != 0 )
		return 1;
	return 0;
}
