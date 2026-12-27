#include <encrypt.h>

#include <windows.h>

#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>

#if defined( _MSC_VER )
#define TEST_NOINLINE __declspec( noinline )
#else
#define TEST_NOINLINE __attribute__( ( noinline ) )
#endif

inline constexpr uint8_t needle_key = 0x5A;

struct needle {
	const uint8_t* data;
	size_t length;
};

inline constexpr uint8_t encoded_0[ 31 ] = {
	0x32, 0x3F, 0x36, 0x36, 0x35, 0x7A, 0x3C, 0x28, 0x35, 0x37, 0x7A, 0x2E, 0x32, 0x3F, 0x7A, 0x3F,
	0x34, 0x39, 0x28, 0x23, 0x2A, 0x2E, 0x3F, 0x3E, 0x7A, 0x38, 0x33, 0x34, 0x3B, 0x28, 0x23
};

inline constexpr uint8_t encoded_1[ 36 ] = {
	0x29, 0x5A, 0x3F, 0x5A, 0x39, 0x5A, 0x28, 0x5A, 0x3F, 0x5A, 0x2E, 0x5A, 0x7A, 0x5A, 0x2D, 0x5A,
	0x33, 0x5A, 0x3E, 0x5A, 0x3F, 0x5A, 0x7A, 0x5A, 0x29, 0x5A, 0x2E, 0x5A, 0x28, 0x5A, 0x33, 0x5A,
	0x34, 0x5A, 0x3D, 0x5A
};

inline constexpr uint8_t encoded_2[ 17 ] = {
	0x28, 0x3B, 0x2D, 0x7A, 0x78, 0x29, 0x2E, 0x28, 0x33, 0x34, 0x3D, 0x78, 0x7A, 0x32, 0x3F, 0x28, 0x3F
};

inline constexpr uint8_t encoded_3[ 16 ] = {
	0x2F, 0x2E, 0x3C, 0x62, 0x7A, 0x29, 0x3F, 0x39, 0x28, 0x3F, 0x2E, 0x7A, 0x2E, 0x3F, 0x22, 0x2E
};

inline constexpr uint8_t encoded_4[ 7 ] = {
	0x2A, 0x2E, 0x28, 0x7A, 0x2F, 0x29, 0x3F
};

inline constexpr uint8_t encoded_5[ 44 ] = {
	0x28, 0x5A, 0x3B, 0x5A, 0x2D, 0x5A, 0x7A, 0x5A, 0x2D, 0x5A, 0x33, 0x5A, 0x3E, 0x5A, 0x3F, 0x5A,
	0x7A, 0x5A, 0x78, 0x5A, 0x2B, 0x5A, 0x2F, 0x5A, 0x35, 0x5A, 0x2E, 0x5A, 0x3F, 0x5A, 0x3E, 0x5A,
	0x78, 0x5A, 0x7A, 0x5A, 0x2E, 0x5A, 0x3F, 0x5A, 0x22, 0x5A, 0x2E, 0x5A
};

inline constexpr uint8_t encoded_6[ 8 ] = {
	0xCA, 0xB5, 0x22, 0x0C, 0x97, 0xF1, 0x6E, 0x48
};

inline constexpr uint8_t encoded_7[ 8 ] = {
	0x4B, 0x77, 0x1E, 0x0E, 0xA1, 0x7B, 0x53, 0x1A
};

inline constexpr uint8_t encoded_8[ 4 ] = {
	0xC1, 0xFB, 0xA9, 0x9C
};

inline constexpr uint8_t encoded_9[ 4 ] = {
	0x4D, 0x65, 0x07, 0x31
};

inline constexpr uint8_t encoded_10[ 6 ] = {
	0x84, 0xF7, 0x5A, 0xE4, 0xB5, 0x25
};

inline constexpr size_t needle_count = 11;

inline constexpr needle needles[ needle_count ] = {
	{ encoded_0, sizeof( encoded_0 ) },
	{ encoded_1, sizeof( encoded_1 ) },
	{ encoded_2, sizeof( encoded_2 ) },
	{ encoded_3, sizeof( encoded_3 ) },
	{ encoded_4, sizeof( encoded_4 ) },
	{ encoded_5, sizeof( encoded_5 ) },
	{ encoded_6, sizeof( encoded_6 ) },
	{ encoded_7, sizeof( encoded_7 ) },
	{ encoded_8, sizeof( encoded_8 ) },
	{ encoded_9, sizeof( encoded_9 ) },
	{ encoded_10, sizeof( encoded_10 ) }
};

inline constexpr uint8_t payload[ 6 ] = { 0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0x7F };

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

inline auto count_memory( size_t index ) -> size_t
{
	size_t hits = 0;
	const uint8_t* address = nullptr;
	MEMORY_BASIC_INFORMATION info{};
	while ( VirtualQuery( address, &info, sizeof( info ) ) != 0 ) {
		const uint8_t* base = static_cast<const uint8_t*>( info.BaseAddress );
		const size_t size = info.RegionSize;
		if ( is_scannable( info ) )
			hits += count_region( base, size, needles[ index ] );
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
	for ( size_t i = 0; i < needle_count; ++i )
		total += count_memory( i );
	return total;
}

inline auto count_others_memory( size_t index ) -> size_t
{
	size_t total = 0;
	for ( size_t i = 0; i < needle_count; ++i ) {
		if ( i != index )
			total += count_memory( i );
	}
	return total;
}

inline auto needle_byte_sum( size_t index ) -> size_t
{
	size_t sum = 0;
	for ( size_t i = 0; i < needles[ index ].length; ++i )
		sum += static_cast<uint8_t>( needles[ index ].data[ i ] ^ needle_key );
	return sum;
}

inline auto needle_value( size_t index ) -> uint64_t
{
	uint64_t value = 0;
	for ( size_t i = 0; i < needles[ index ].length; ++i )
		value |= static_cast<uint64_t>( needle_byte_sum( index ) );
	const uint8_t* data = needles[ index ].data;
	value = 0;
	for ( size_t i = 0; i < needles[ index ].length; ++i )
		value |= static_cast<uint64_t>( static_cast<uint8_t>( data[ i ] ^ needle_key ) ) << ( 8 * i );
	return value;
}

inline auto text_byte_sum( const void* data, size_t size ) -> size_t
{
	const uint8_t* bytes = static_cast<const uint8_t*>( data );
	volatile size_t sum = 0;
	for ( size_t i = 0; i < size; ++i )
		sum += bytes[ i ];
	return sum;
}

template <class text_t>
inline auto probe_text( const text_t& text, size_t index, size_t& during ) -> bool
{
	if ( text_byte_sum( text.c_str( ), needles[ index ].length ) != needle_byte_sum( index ) )
		return false;
	during = count_memory( index );
	if ( count_others_memory( index ) != 0 )
		return false;
	return true;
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
	for ( size_t i = 0; i < needle_count; ++i )
		total += count_region( data.data( ), data.size( ), needles[ i ] );
	return total;
}

TEST_NOINLINE inline auto check_strings( size_t& ascii_during, size_t& ascii_wiped, size_t& ascii_char, size_t& wide, size_t& raw, size_t& u8, size_t& ptr, size_t& wide_raw ) -> bool
{
	{
		auto text = obf( "hello from the encrypted binary" );
		if ( !probe_text( text, 0, ascii_during ) )
			return false;
		text.wipe( );
		ascii_wiped = count_all_memory( );
		if ( text[ 0 ] != 'h' )
			return false;
		ascii_char = count_all_memory( );
	}
	if ( count_all_memory( ) != 0 )
		return false;
	{
		auto text = obf( L"secret wide string" );
		if ( !probe_text( text, 1, wide ) )
			return false;
	}
	if ( count_all_memory( ) != 0 )
		return false;
	{
		auto text = obf( R"(raw "string" here)" );
		if ( !probe_text( text, 2, raw ) )
			return false;
	}
	if ( count_all_memory( ) != 0 )
		return false;
	{
		auto text = obf( u8"utf8 secret text" );
		if ( !probe_text( text, 3, u8 ) )
			return false;
	}
	if ( count_all_memory( ) != 0 )
		return false;
	{
		auto text = obf( "ptr use" );
		const char* pointer = text.c_str( );
		if ( text_byte_sum( pointer, needles[ 4 ].length ) != needle_byte_sum( 4 ) )
			return false;
		ptr = count_memory( 4 );
	}
	if ( count_all_memory( ) != 0 )
		return false;
	{
		auto text = obf( LR"(raw wide "quoted" text)" );
		if ( !probe_text( text, 5, wide_raw ) )
			return false;
	}
	return count_all_memory( ) == 0;
}

TEST_NOINLINE inline auto check_binary( size_t& during ) -> bool
{
	{
		auto text = obf( payload );
		if ( !probe_text( text, 10, during ) )
			return false;
	}
	return count_all_memory( ) == 0;
}

TEST_NOINLINE inline auto check_int64( ) -> bool
{
	const int64_t value = obf( static_cast<int64_t>( 0x1234ABCD5678EF90ull ) );
	return static_cast<uint64_t>( value ) == needle_value( 6 );
}

TEST_NOINLINE inline auto check_double( ) -> bool
{
	const double value = obf( 3.14159265358979 );
	return std::bit_cast<uint64_t>( value ) == needle_value( 7 );
}

TEST_NOINLINE inline auto check_float( ) -> bool
{
	const float value = obf( std::bit_cast<float>( 0xC6F3A19Bu ) );
	return std::bit_cast<uint32_t>( value ) == static_cast<uint32_t>( needle_value( 8 ) );
}

TEST_NOINLINE inline auto check_int32( ) -> bool
{
	const int32_t value = obf( static_cast<int32_t>( 0x6B5D3F17 ) );
	return static_cast<uint32_t>( value ) == static_cast<uint32_t>( needle_value( 9 ) );
}

TEST_NOINLINE inline auto scrub_stack( ) -> void
{
	volatile uint8_t buffer[ 0x4000 ]{};
	for ( size_t i = 0; i < sizeof( buffer ); i += 0x200 )
		buffer[ i ] = 0;
}

auto main( ) -> int
{
	const size_t in_file = count_file_matches( );
	const size_t before = count_all_memory( );
	size_t ascii_during = 0;
	size_t ascii_wiped = 0;
	size_t ascii_char = 0;
	size_t wide = 0;
	size_t raw = 0;
	size_t u8 = 0;
	size_t ptr = 0;
	size_t wide_raw = 0;
	const bool strings_ok = check_strings( ascii_during, ascii_wiped, ascii_char, wide, raw, u8, ptr, wide_raw );
	size_t binary_during = 0;
	const bool binary_ok = check_binary( binary_during );
	const bool scalars_ok = check_int64( ) && check_double( ) && check_float( ) && check_int32( );
	scrub_stack( );
	const size_t after = count_all_memory( );
	std::printf( "in file: %zu\n", in_file );
	std::printf( "before: %zu\n", before );
	std::printf( "ascii during: %zu  wiped: %zu  char: %zu\n", ascii_during, ascii_wiped, ascii_char );
	std::printf( "wide during: %zu\n", wide );
	std::printf( "raw during: %zu\n", raw );
	std::printf( "u8 during: %zu\n", u8 );
	std::printf( "ptr during: %zu\n", ptr );
	std::printf( "wide raw during: %zu\n", wide_raw );
	std::printf( "binary during: %zu\n", binary_during );
	std::printf( "after: %zu\n", after );
	if ( in_file != 0 || before != 0 || after != 0 )
		return 1;
	if ( !strings_ok || !binary_ok || !scalars_ok )
		return 1;
	if ( ascii_during != 1 || ascii_wiped != 0 || ascii_char != 0 )
		return 1;
	if ( wide != 1 || raw != 1 || u8 != 1 || ptr != 1 || wide_raw != 1 || binary_during != 1 )
		return 1;
	return 0;
}
