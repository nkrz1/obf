#include <encrypt.h>

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <vector>

inline constexpr uint8_t needle_key = 0x5A;

struct needle {
	const uint8_t* data;
	size_t length;
};

inline constexpr uint8_t encoded_ascii[ 31 ] = {
	0x32, 0x3F, 0x36, 0x36, 0x35, 0x7A, 0x3C, 0x28, 0x35, 0x37, 0x7A, 0x2E, 0x32, 0x3F, 0x7A, 0x3F,
	0x34, 0x39, 0x28, 0x23, 0x2A, 0x2E, 0x3F, 0x3E, 0x7A, 0x38, 0x33, 0x34, 0x3B, 0x28, 0x23
};

inline constexpr uint8_t encoded_wide[ 36 ] = {
	0x29, 0x5A, 0x3F, 0x5A, 0x39, 0x5A, 0x28, 0x5A, 0x3F, 0x5A, 0x2E, 0x5A, 0x7A, 0x5A, 0x2D, 0x5A,
	0x33, 0x5A, 0x3E, 0x5A, 0x3F, 0x5A, 0x7A, 0x5A, 0x29, 0x5A, 0x2E, 0x5A, 0x28, 0x5A, 0x33, 0x5A,
	0x34, 0x5A, 0x3D, 0x5A
};

inline constexpr uint8_t encoded_raw[ 17 ] = {
	0x28, 0x3B, 0x2D, 0x7A, 0x78, 0x29, 0x2E, 0x28, 0x33, 0x34, 0x3D, 0x78, 0x7A, 0x32, 0x3F, 0x28, 0x3F
};

inline constexpr uint8_t encoded_u8[ 16 ] = {
	0x2F, 0x2E, 0x3C, 0x62, 0x7A, 0x29, 0x3F, 0x39, 0x28, 0x3F, 0x2E, 0x7A, 0x2E, 0x3F, 0x22, 0x2E
};

inline constexpr needle needles[ 4 ] = {
	{ encoded_ascii, sizeof( encoded_ascii ) },
	{ encoded_wide, sizeof( encoded_wide ) },
	{ encoded_raw, sizeof( encoded_raw ) },
	{ encoded_u8, sizeof( encoded_u8 ) }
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

inline auto matches_at( const uint8_t* base, size_t offset, const needle& pattern ) -> bool
{
	for ( size_t i = 0; i < pattern.length; ++i ) {
		if ( base[ offset + i ] != static_cast<uint8_t>( pattern.data[ i ] ^ needle_key ) )
			return false;
	}
	return true;
}

inline auto count_region( const uint8_t* base, size_t size, const needle& pattern ) -> size_t
{
	if ( size < pattern.length )
		return 0;
	size_t hits = 0;
	for ( size_t i = 0; i + pattern.length <= size; ++i ) {
		if ( matches_at( base, i, pattern ) )
			++hits;
	}
	return hits;
}

inline auto count_memory( const needle& pattern ) -> size_t
{
	size_t hits = 0;
	const uint8_t* address = nullptr;
	MEMORY_BASIC_INFORMATION info{};
	while ( VirtualQuery( address, &info, sizeof( info ) ) != 0 ) {
		const uint8_t* base = static_cast<const uint8_t*>( info.BaseAddress );
		const size_t size = info.RegionSize;
		if ( is_scannable( info ) )
			hits += count_region( base, size, pattern );
		const uint8_t* next = base + size;
		if ( next <= address )
			break;
		address = next;
	}
	return hits;
}

inline auto count_all_memory( ) -> size_t
{
	size_t total = 0;
	for ( const needle& pattern : needles )
		total += count_memory( pattern );
	return total;
}

inline auto count_only_memory( size_t index ) -> size_t
{
	size_t total = 0;
	for ( size_t i = 0; i < 4; ++i ) {
		if ( i != index )
			total += count_memory( needles[ i ] );
	}
	return total;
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
	if ( data.empty( ) )
		return static_cast<size_t>( -1 );
	size_t total = 0;
	for ( const needle& pattern : needles )
		total += count_region( data.data( ), data.size( ), pattern );
	return total;
}

inline auto text_byte_sum( const void* data, size_t size ) -> size_t
{
	const uint8_t* bytes = static_cast<const uint8_t*>( data );
	volatile size_t sum = 0;
	for ( size_t i = 0; i < size; ++i )
		sum += bytes[ i ];
	return sum;
}

inline auto needle_byte_sum( size_t index ) -> size_t
{
	size_t sum = 0;
	for ( size_t i = 0; i < needles[ index ].length; ++i )
		sum += static_cast<uint8_t>( needles[ index ].data[ i ] ^ needle_key );
	return sum;
}

inline auto check_ascii( size_t& during, size_t& wiped, size_t& char_access ) -> bool
{
	{
		auto text = obf( "hello from the encrypted binary" );
		if ( text_byte_sum( text.c_str( ), needles[ 0 ].length ) != needle_byte_sum( 0 ) )
			return false;
		during = count_memory( needles[ 0 ] );
		if ( count_only_memory( 0 ) != 0 )
			return false;
		text.wipe( );
		wiped = count_all_memory( );
		if ( text[ 0 ] != 'h' )
			return false;
		char_access = count_all_memory( );
	}
	return count_all_memory( ) == 0;
}

inline auto check_wide( size_t& during ) -> bool
{
	{
		auto text = obf( L"secret wide string" );
		if ( text_byte_sum( text.c_str( ), needles[ 1 ].length ) != needle_byte_sum( 1 ) )
			return false;
		during = count_memory( needles[ 1 ] );
		if ( count_only_memory( 1 ) != 0 )
			return false;
	}
	return count_all_memory( ) == 0;
}

inline auto check_raw( size_t& during ) -> bool
{
	{
		auto text = obf( R"(raw "string" here)" );
		if ( text_byte_sum( text.c_str( ), needles[ 2 ].length ) != needle_byte_sum( 2 ) )
			return false;
		during = count_memory( needles[ 2 ] );
		if ( count_only_memory( 2 ) != 0 )
			return false;
	}
	return count_all_memory( ) == 0;
}

inline auto check_u8( size_t& during ) -> bool
{
	{
		auto text = obf( u8"utf8 secret text" );
		if ( text_byte_sum( text.c_str( ), needles[ 3 ].length ) != needle_byte_sum( 3 ) )
			return false;
		during = count_memory( needles[ 3 ] );
		if ( count_only_memory( 3 ) != 0 )
			return false;
	}
	return count_all_memory( ) == 0;
}

auto main( ) -> int
{
	const size_t in_file = count_file_matches( );
	const size_t before = count_all_memory( );
	size_t ascii_during = 0;
	size_t ascii_wiped = 0;
	size_t ascii_char = 0;
	const bool ascii_ok = check_ascii( ascii_during, ascii_wiped, ascii_char );
	size_t wide_during = 0;
	const bool wide_ok = check_wide( wide_during );
	size_t raw_during = 0;
	const bool raw_ok = check_raw( raw_during );
	size_t u8_during = 0;
	const bool u8_ok = check_u8( u8_during );
	const size_t after = count_all_memory( );
	std::printf( "in file: %zu\n", in_file );
	std::printf( "before: %zu\n", before );
	std::printf( "ascii during: %zu  wiped: %zu  char: %zu\n", ascii_during, ascii_wiped, ascii_char );
	std::printf( "wide during: %zu\n", wide_during );
	std::printf( "raw during: %zu\n", raw_during );
	std::printf( "u8 during: %zu\n", u8_during );
	std::printf( "after: %zu\n", after );
	if ( in_file != 0 || before != 0 || after != 0 )
		return 1;
	if ( !ascii_ok || !wide_ok || !raw_ok || !u8_ok )
		return 1;
	if ( ascii_during != 1 || ascii_wiped != 0 || ascii_char != 0 )
		return 1;
	if ( wide_during != 1 || raw_during != 1 || u8_during != 1 )
		return 1;
	return 0;
}
