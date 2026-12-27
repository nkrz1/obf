#include <encrypt.h>

#include <windows.h>

#include <cstdint>
#include <cstdio>

enum class mode : int32_t {
	stealth = 42,
	fast = 1337
};

auto encrypted_rva( const void* address ) -> std::uintptr_t
{
	const auto base = reinterpret_cast<std::uintptr_t>( GetModuleHandleA( nullptr ) );
	return reinterpret_cast<std::uintptr_t>( address ) - base;
}

auto print_text( const char* name, const char* decrypted, const void* encrypted ) -> void
{
	std::printf( "%s\n", name );
	std::printf( "  encrypted: %p  rva: $%llX\n", encrypted, static_cast<unsigned long long>( encrypted_rva( encrypted ) ) );
	std::printf( "  decrypted: %p\n", static_cast<const void*>( decrypted ) );
}

auto main( ) -> int
{
	auto greeting = obf( "hello from the encrypted binary" );
	std::printf( "%s\n", greeting.c_str( ) );
	print_text( "greeting", greeting.c_str( ), greeting.encrypted_address( ) );

	auto wide = obf( L"secret wide string" );
	std::printf( "%ls\n", wide.c_str( ) );
	print_text( "wide", reinterpret_cast<const char*>( wide.c_str( ) ), wide.encrypted_address( ) );

	auto utf8 = obf( u8"utf8 secret text" );
	std::printf( "%s\n", reinterpret_cast<const char*>( utf8.c_str( ) ) );
	print_text( "utf8", reinterpret_cast<const char*>( utf8.c_str( ) ), utf8.encrypted_address( ) );

	auto raw = obf( R"(raw "string" here)" );
	std::printf( "%s\n", raw.c_str( ) );
	print_text( "raw", raw.c_str( ), raw.encrypted_address( ) );

	std::printf( "number: %d\n", obf( 123456 ) );
	std::printf( "float: %.3f\n", static_cast<double>( obf( 3.5f ) ) );
	std::printf( "double: %.3f\n", obf( 2.718281828 ) );
	std::printf( "enum: %d\n", static_cast<int>( obf( mode::fast ) ) );
	return 0;
}
