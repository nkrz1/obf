#pragma once

#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#if defined( _MSC_VER )
#include <intrin.h>
#endif

namespace obf_impl {

	inline constexpr auto mix( uint64_t x ) -> uint64_t
	{
		x += 0x9E3779B97F4A7C15ull;
		x = ( x ^ ( x >> 30 ) ) * 0xBF58476D1CE4E5B9ull;
		x = ( x ^ ( x >> 27 ) ) * 0x94D049BB133111EBull;
		return x ^ ( x >> 31 );
	}

	inline constexpr auto fnv1a( const char* text ) -> uint64_t
	{
		uint64_t hash = 0xCBF29CE484222325ull;
		for ( ; *text != '\0'; ++text ) {
			hash ^= static_cast<uint8_t>( *text );
			hash *= 0x100000001B3ull;
		}
		return hash;
	}

	static constexpr uint64_t build_seed = mix( fnv1a( __DATE__ ) ^ ( fnv1a( __TIME__ ) << 1 ) );

	inline constexpr auto site_salt( unsigned site ) -> uint64_t
	{
		return mix( build_seed ^ ( static_cast<uint64_t>( site ) * 0x9E3779B97F4A7C15ull ) );
	}

	static constexpr uint64_t opaque_seed0 = mix( build_seed ^ 0x452821E638D01377ull );
	static constexpr uint64_t opaque_seed1 = mix( build_seed ^ 0x243F6A8885A308D3ull );

	inline auto cpu_id( int ( &regs )[ 4 ], int leaf, int subleaf ) -> void
	{
#if defined( _M_IX86 ) || defined( _M_X64 ) || defined( __i386__ ) || defined( __x86_64__ )
#if defined( _MSC_VER )
		__cpuidex( regs, leaf, subleaf );
#else
		__asm__ volatile( "cpuid"
			: "=a"( regs[ 0 ] ), "=b"( regs[ 1 ] ), "=c"( regs[ 2 ] ), "=d"( regs[ 3 ] )
			: "a"( leaf ), "c"( subleaf ) );
#endif
#else
		( void )leaf;
		( void )subleaf;
		for ( int& r : regs )
			r = 0;
#endif
	}

	inline auto read_tsc( ) -> uint64_t
	{
#if defined( _M_IX86 ) || defined( _M_X64 ) || defined( __i386__ ) || defined( __x86_64__ )
#if defined( _MSC_VER )
		return __rdtsc( );
#else
		unsigned int lo = 0;
		unsigned int hi = 0;
		__asm__ volatile( "rdtsc" : "=a"( lo ), "=d"( hi ) );
		return ( static_cast<uint64_t>( hi ) << 32 ) | lo;
#endif
#else
		return 1;
#endif
	}

#if defined( _MSC_VER )
#define OBF_NOINLINE __declspec( noinline )
#elif defined( __GNUC__ )
#define OBF_NOINLINE __attribute__( ( noinline ) )
#else
#define OBF_NOINLINE
#endif

	inline constexpr auto opaque_flag_link( uint64_t value ) -> uint64_t
	{
		uint64_t x = ( value ^ opaque_seed0 ) * 0xA24BAED4963EE407ull;
		x ^= x >> 33;
		x *= 0xF39CC0605CEDC834ull;
		return x ^ ( x >> 29 );
	}

	OBF_NOINLINE inline auto opaque_flag_cells( unsigned slot ) -> volatile uint64_t&
	{
		static volatile uint64_t cells[ 2 ] = {
			opaque_seed0,
			opaque_flag_link( opaque_seed0 )
		};
		return cells[ slot & 1u ];
	}

	OBF_NOINLINE inline auto opaque_flag( ) -> bool
	{
		volatile uint64_t mixed = opaque_flag_cells( 0u );
		const uint64_t second = opaque_flag_cells( 1u );
		volatile unsigned state = 0;
		for ( ;;) {
			switch ( state ) {
			case 0:
				mixed ^= opaque_seed0;
				mixed *= 0xA24BAED4963EE407ull;
				state = 1u;
				break;
			case 1:
				mixed ^= mixed >> 33;
				mixed *= 0xF39CC0605CEDC834ull;
				state = 2u;
				break;
			case 2:
				mixed ^= mixed >> 29;
				mixed ^= second;
				state = 3u;
				break;
			case 3:
				return ( ( mixed + 1ull ) >> 1 ) == 0;
			case 4:
				mixed = ~mixed;
				state = 1u;
				break;
			case 5:
				mixed += second;
				state = 0u;
				break;
			default:
				state = 5u;
				break;
			}
		}
	}

	inline constexpr auto opaque_link( uint64_t value ) -> uint64_t
	{
		uint64_t lo = value;
		uint64_t hi = value >> 29;
		lo ^= opaque_seed1;
		hi += 0x9E3779B97F4A7C15ull;
		hi ^= lo >> 17;
		lo *= 0xE7037ED1A0B428DBull;
		lo ^= hi << 13;
		hi ^= lo >> 7;
		hi *= 0x8EBC6AF09C88C6E3ull;
		lo += hi;
		hi ^= hi >> 31;
		lo ^= hi >> 32;
		return lo ^ hi;
	}

	OBF_NOINLINE inline auto opaque_mix( uint64_t value ) -> uint64_t
	{
		volatile uint64_t lo = value;
		volatile uint64_t hi = value >> 29;
		volatile unsigned state = 0;
		for ( ;;) {
			switch ( state ) {
			case 0:
				lo ^= opaque_seed1;
				hi += 0x9E3779B97F4A7C15ull;
				state = opaque_flag( ) ? 1u : 8u;
				break;
			case 1:
				hi ^= lo >> 17;
				lo *= 0xE7037ED1A0B428DBull;
				state = opaque_flag( ) ? 2u : 9u;
				break;
			case 2:
				lo ^= hi << 13;
				hi ^= lo >> 7;
				state = opaque_flag( ) ? 3u : 10u;
				break;
			case 3:
				hi *= 0x8EBC6AF09C88C6E3ull;
				lo += hi;
				state = opaque_flag( ) ? 4u : 0u;
				break;
			case 4:
				hi ^= hi >> 31;
				lo ^= hi >> 32;
				state = 5u;
				break;
			case 5:
				return lo ^ hi;
			case 6:
			case 7:
				hi += lo;
				state = opaque_flag( ) ? 0u : 5u;
				break;
			case 8:
				lo = ~lo;
				state = opaque_flag( ) ? 6u : 0u;
				break;
			case 9:
				hi = ~hi;
				state = opaque_flag( ) ? 7u : 1u;
				break;
			case 10:
				lo ^= 0x5Au;
				state = opaque_flag( ) ? 6u : 2u;
				break;
			default:
				state = opaque_flag( ) ? 0u : 5u;
				break;
			}
		}
	}

	OBF_NOINLINE inline auto opaque_cell( unsigned slot ) -> volatile uint64_t&
	{
		static volatile uint64_t cells[ 2 ] = {
			opaque_seed1,
			opaque_link( opaque_seed1 )
		};
		return cells[ slot & 1u ];
	}

	OBF_NOINLINE inline auto opaque_zero( ) -> uint64_t
	{
		volatile uint64_t first = opaque_cell( 0u );
		volatile uint64_t second = opaque_cell( 1u );
		const uint64_t mixed = opaque_mix( first );
		return mixed ^ second;
	}

	OBF_NOINLINE inline auto opaque_true( ) -> bool
	{
		const uint64_t first = opaque_cell( 0u );
		const uint64_t second = opaque_cell( 1u );
		const uint64_t left = opaque_mix( first );
		const uint64_t diff = left ^ second;
		return ( ( diff + 1ull ) >> 1 ) == 0;
	}

	inline auto cpuid_ok( ) -> bool
	{
#if defined( _M_IX86 ) || defined( _M_X64 ) || defined( __i386__ ) || defined( __x86_64__ )
		int regs[ 4 ]{};
		cpu_id( regs, 0, 0 );
		if ( regs[ 0 ] < 1 )
			return false;
		cpu_id( regs, 1, 0 );
		if ( ( regs[ 3 ] & ( 1 << 25 ) ) == 0 )
			return false;
		if ( ( regs[ 3 ] & ( 1 << 26 ) ) == 0 )
			return false;
		cpu_id( regs, static_cast<int>( 0x80000000u ), 0 );
		if ( static_cast<unsigned int>( regs[ 0 ] ) < 0x80000001u )
			return false;
		cpu_id( regs, static_cast<int>( 0x80000004u ), 0 );
		if ( ( regs[ 0 ] & 0x7F7F7F7F ) == 0 )
			return false;
		if ( ( regs[ 1 ] & 0x7F7F7F7F ) == 0 )
			return false;
#endif
		return true;
	}

	inline auto timing_ok( ) -> bool
	{
		volatile uint64_t state = 0x9E3779B97F4A7C15ull;
		const uint64_t start = read_tsc( );
		for ( int i = 0; i < 64; ++i ) {
			state = mix( state ^ static_cast<uint64_t>( i ) );
		}
		const uint64_t end = read_tsc( );
		const uint64_t delta = end - start;
		if ( delta == 0 )
			return false;
		if ( delta > ( 1ull << 40 ) )
			return false;
		return state != 0;
	}

	inline auto environment_mask( ) -> uint8_t
	{
		if ( !cpuid_ok( ) )
			return 0xA5u;
		if ( !timing_ok( ) )
			return 0x5Au;
		return 0;
	}

	inline constexpr auto rol8( uint8_t value, uint8_t count ) -> uint8_t
	{
		count &= 7u;
		if ( count == 0 )
			return value;
		return static_cast<uint8_t>( ( value << count ) | ( value >> ( 8u - count ) ) );
	}

	inline constexpr auto ror8( uint8_t value, uint8_t count ) -> uint8_t
	{
		count &= 7u;
		if ( count == 0 )
			return value;
		return static_cast<uint8_t>( ( value >> count ) | ( value << ( 8u - count ) ) );
	}

	inline constexpr auto mul_inv( uint8_t value ) -> uint8_t
	{
		uint8_t inv = value;
		inv = static_cast<uint8_t>( inv * ( 2u - value * inv ) );
		inv = static_cast<uint8_t>( inv * ( 2u - value * inv ) );
		inv = static_cast<uint8_t>( inv * ( 2u - value * inv ) );
		return inv;
	}

	struct key {
		uint8_t add0;
		uint8_t rot0;
		uint8_t xr0;
		uint8_t mul0;
		uint8_t add1;
		uint8_t rot1;
		uint8_t xr1;
		uint8_t mul1;
		uint8_t sbox;
	};

	inline constexpr auto key_at( uint64_t salt, size_t index, uint8_t prev ) -> key
	{
		const uint64_t h = mix( salt
			^ ( static_cast<uint64_t>( index ) * 0xD6E8FEB86659FD93ull )
			^ ( static_cast<uint64_t>( prev ) * 0xA0761D6478BD642Full ) );
		return key{
			static_cast<uint8_t>( h >> 56 ),
			static_cast<uint8_t>( ( h >> 53 ) & 7u ),
			static_cast<uint8_t>( ( h >> 45 ) & 0xFFu ),
			static_cast<uint8_t>( ( ( h >> 37 ) & 0xFFu ) | 1u ),
			static_cast<uint8_t>( ( h >> 29 ) & 0xFFu ),
			static_cast<uint8_t>( ( h >> 26 ) & 7u ),
			static_cast<uint8_t>( ( h >> 18 ) & 0xFFu ),
			static_cast<uint8_t>( ( ( h >> 10 ) & 0xFFu ) | 1u ),
			static_cast<uint8_t>( ( h >> 2 ) & 0xFFu )
		};
	}

	inline constexpr auto nibble_mix( uint8_t nibble, uint8_t sbox_key, unsigned round ) -> uint8_t
	{
		const uint64_t h = mix( ( static_cast<uint64_t>( nibble ) << 56 )
			^ ( static_cast<uint64_t>( sbox_key ) << 40 )
			^ ( static_cast<uint64_t>( round ) << 24 ) );
		return static_cast<uint8_t>( h & 0x0Fu );
	}

	inline constexpr auto sbox_forward( uint8_t value, uint8_t sbox_key ) -> uint8_t
	{
		uint8_t lo = static_cast<uint8_t>( value & 0x0Fu );
		uint8_t hi = static_cast<uint8_t>( value >> 4 );
		for ( unsigned round = 0; round < 4; ++round ) {
			if ( ( round & 1u ) == 0 )
				lo ^= nibble_mix( hi, sbox_key, round );
			else
				hi ^= nibble_mix( lo, sbox_key, round );
		}
		return static_cast<uint8_t>( ( hi << 4 ) | lo );
	}

	inline constexpr auto sbox_inverse( uint8_t value, uint8_t sbox_key ) -> uint8_t
	{
		uint8_t lo = static_cast<uint8_t>( value & 0x0Fu );
		uint8_t hi = static_cast<uint8_t>( value >> 4 );
		for ( unsigned round = 4; round-- > 0; ) {
			if ( ( round & 1u ) == 0 )
				lo ^= nibble_mix( hi, sbox_key, round );
			else
				hi ^= nibble_mix( lo, sbox_key, round );
		}
		return static_cast<uint8_t>( ( hi << 4 ) | lo );
	}

	inline auto key_at_obf( uint64_t salt, size_t index, uint8_t prev ) -> key
	{
		const uint64_t noise = opaque_zero( );
		if ( !opaque_true( ) )
			return key_at( salt ^ noise ^ 0x5A5A5A5A5A5A5A5Aull, index, prev );
		return key_at( salt ^ noise, index, prev );
	}

	inline constexpr auto round_forward( uint8_t value, uint8_t add, uint8_t rot, uint8_t xr, uint8_t mul ) -> uint8_t
	{
		value = static_cast<uint8_t>( value + add );
		value = rol8( value, rot );
		value ^= xr;
		return static_cast<uint8_t>( value * mul );
	}

	inline constexpr auto round_inverse( uint8_t value, uint8_t add, uint8_t rot, uint8_t xr, uint8_t mul ) -> uint8_t
	{
		value = static_cast<uint8_t>( value * mul_inv( mul ) );
		value ^= xr;
		value = ror8( value, rot );
		return static_cast<uint8_t>( value - add );
	}

	inline auto sbox_inverse_obf( uint8_t value, uint8_t sbox_key ) -> uint8_t
	{
		volatile uint8_t lo = static_cast<uint8_t>( value & 0x0Fu );
		volatile uint8_t hi = static_cast<uint8_t>( value >> 4 );
		volatile unsigned state = static_cast<unsigned>( opaque_zero( ) & 7ull );
		for ( ;;) {
			switch ( state ) {
			case 0:
				hi ^= nibble_mix( lo, sbox_key, 3 );
				state = opaque_true( ) ? 1u : 8u;
				break;
			case 1:
				lo ^= nibble_mix( hi, sbox_key, 2 );
				state = opaque_true( ) ? 2u : 9u;
				break;
			case 2:
				hi ^= nibble_mix( lo, sbox_key, 1 );
				state = opaque_true( ) ? 3u : 10u;
				break;
			case 3:
				lo ^= nibble_mix( hi, sbox_key, 0 );
				state = opaque_true( ) ? 4u : 0u;
				break;
			case 4:
				return static_cast<uint8_t>( ( hi << 4 ) | lo );
			case 8:
				hi ^= 0x0Fu;
				state = opaque_true( ) ? 5u : 1u;
				break;
			case 9:
				lo ^= 0x0Fu;
				state = opaque_true( ) ? 6u : 2u;
				break;
			case 10:
				lo = static_cast<uint8_t>( lo + 1u );
				state = opaque_true( ) ? 7u : 3u;
				break;
			case 5:
			case 6:
			case 7:
				state = opaque_true( ) ? 0u : 4u;
				break;
			default:
				state = opaque_true( ) ? 4u : 0u;
				break;
			}
		}
	}

	inline auto dec_byte_obf( uint8_t value, const key& k ) -> uint8_t
	{
		volatile uint8_t current = value;
		volatile unsigned state = static_cast<unsigned>( opaque_zero( ) & 7ull );
		for ( ;;) {
			switch ( state ) {
			case 0:
				current = round_inverse( current, k.add1, k.rot1, k.xr1, k.mul1 );
				state = opaque_true( ) ? 1u : 8u;
				break;
			case 1:
				current = sbox_inverse_obf( current, k.sbox );
				state = opaque_true( ) ? 2u : 9u;
				break;
			case 2:
				current = round_inverse( current, k.add0, k.rot0, k.xr0, k.mul0 );
				state = 3;
				break;
			case 3:
				return current;
			case 4:
			case 5:
				state = 3;
				break;
			case 8:
				current = static_cast<uint8_t>( current ^ 0xA5u );
				state = opaque_true( ) ? 4u : 0u;
				break;
			case 9:
				current = static_cast<uint8_t>( current + 0x3Cu );
				state = opaque_true( ) ? 5u : 0u;
				break;
			default:
				state = opaque_true( ) ? 0u : 3u;
				break;
			}
		}
	}

	inline constexpr auto enc_byte( uint8_t value, const key& k ) -> uint8_t
	{
		value = round_forward( value, k.add0, k.rot0, k.xr0, k.mul0 );
		value = sbox_forward( value, k.sbox );
		return round_forward( value, k.add1, k.rot1, k.xr1, k.mul1 );
	}

	inline constexpr auto dec_byte( uint8_t value, const key& k ) -> uint8_t
	{
		value = round_inverse( value, k.add1, k.rot1, k.xr1, k.mul1 );
		value = sbox_inverse( value, k.sbox );
		return round_inverse( value, k.add0, k.rot0, k.xr0, k.mul0 );
	}

	template <size_t N>
	struct store {
		uint8_t bytes[ N ];
		uint64_t salt;
	};

	template <size_t N>
	inline constexpr auto encrypt_bytes( const uint8_t ( &input )[ N ], uint64_t salt ) -> store< N >
	{
		store< N > out{};
		out.salt = salt;
		uint8_t prev = 0;
		for ( size_t i = 0; i < N; ++i ) {
			prev = enc_byte( input[ i ], key_at( salt, i, prev ) );
			out.bytes[ i ] = prev;
		}
		return out;
	}

	template <size_t N>
	inline auto decrypt_bytes( const store< N >& input, uint8_t ( &out )[ N ] ) -> void
	{
		const uint8_t mask = environment_mask( );
		volatile size_t index = 0;
		volatile uint8_t prev = 0;
		volatile unsigned state = static_cast<unsigned>( opaque_zero( ) & 7ull );
		for ( ;;) {
			switch ( state ) {
			case 0:
				state = opaque_true( ) ? 1u : 7u;
				break;
			case 1:
				state = ( index >= N ) ? 5u : 2u;
				break;
			case 2: {
				const volatile uint8_t current = input.bytes[ index ];
				const uint8_t cipher = current;
				out[ index ] = static_cast<uint8_t>( dec_byte_obf( cipher, key_at_obf( input.salt, index, prev ) ) ^ mask );
				prev = cipher;
				index = index + 1;
				state = opaque_true( ) ? 1u : 6u;
				break;
			}
			case 4:
				state = opaque_true( ) ? 5u : 1u;
				break;
			case 5:
				return;
			case 6:
				out[ index % N ] = static_cast<uint8_t>( out[ index % N ] ^ 0x5Au );
				state = opaque_true( ) ? 4u : 1u;
				break;
			case 7:
				state = opaque_true( ) ? 1u : 4u;
				break;
			default:
				state = opaque_true( ) ? 0u : 5u;
				break;
			}
		}
	}

	template <size_t N>
	inline auto decrypt_byte_at( const store< N >& input, size_t position ) -> uint8_t
	{
		const uint8_t mask = environment_mask( );
		volatile size_t index = 0;
		volatile uint8_t prev = 0;
		volatile uint8_t plain = 0;
		volatile unsigned state = static_cast<unsigned>( opaque_zero( ) & 7ull );
		for ( ;;) {
			switch ( state ) {
			case 0:
				state = opaque_true( ) ? 1u : 8u;
				break;
			case 1:
				state = ( index > position ) ? 5u : 2u;
				break;
			case 2: {
				const volatile uint8_t current = input.bytes[ index ];
				const uint8_t cipher = current;
				plain = dec_byte_obf( cipher, key_at_obf( input.salt, index, prev ) );
				prev = cipher;
				index = index + 1;
				state = opaque_true( ) ? 1u : 6u;
				break;
			}
			case 4:
				state = opaque_true( ) ? 5u : 1u;
				break;
			case 5:
				return static_cast<uint8_t>( plain ^ mask );
			case 6:
				plain = static_cast<uint8_t>( plain ^ 0x5Au );
				state = opaque_true( ) ? 4u : 1u;
				break;
			case 7:
				index = 0;
				state = opaque_true( ) ? 1u : 4u;
				break;
			case 8:
				state = opaque_true( ) ? 1u : 7u;
				break;
			default:
				state = opaque_true( ) ? 0u : 5u;
				break;
			}
		}
	}

	inline constexpr auto encode_char( char32_t value, size_t width, uint8_t* out ) -> void
	{
		for ( size_t b = 0; b < width; ++b ) {
			out[ b ] = static_cast<uint8_t>( value >> ( 8 * b ) );
		}
	}

	inline auto decode_char( const uint8_t* raw, size_t width ) -> char32_t
	{
		uint32_t code = 0;
		for ( size_t b = 0; b < width; ++b ) {
			code |= static_cast<uint32_t>( raw[ b ] ) << ( 8 * b );
		}
		return static_cast<char32_t>( code );
	}

	inline auto wipe_raw( uint8_t* raw, size_t size ) -> void
	{
		volatile uint8_t* p = raw;
		for ( size_t i = 0; i < size; ++i ) {
			p[ i ] = 0;
		}
	}

	template <class t>
	inline constexpr auto to_bits( t value ) -> uint64_t
	{
		if constexpr ( std::is_floating_point_v< t > ) {
			if constexpr ( sizeof( t ) == 4 )
				return static_cast<uint64_t>( std::bit_cast< uint32_t >( value ) );
			else
				return std::bit_cast< uint64_t >( value );
		}
		else if constexpr ( std::is_same_v< t, bool > ) {
			return value ? 1u : 0u;
		}
		else if constexpr ( std::is_enum_v< t > ) {
			using underlying = std::underlying_type_t< t >;
			return static_cast<uint64_t>( static_cast<std::make_unsigned_t<underlying>>( static_cast<underlying>( value ) ) );
		}
		else {
			return static_cast<uint64_t>( static_cast<std::make_unsigned_t<t>>( value ) );
		}
	}

	template <class t>
	inline auto from_bits( uint64_t bits ) -> t
	{
		if constexpr ( std::is_floating_point_v< t > ) {
			if constexpr ( sizeof( t ) == 4 )
				return std::bit_cast< t >( static_cast<uint32_t>( bits ) );
			else
				return std::bit_cast< t >( bits );
		}
		return static_cast<t>( bits );
	}

	template <class char_t, size_t N>
	struct text_store {
		store< N * sizeof( char_t ) > data;
	};

	template <class t>
	struct value_store {
		store< sizeof( t ) > data;
	};

	template <class char_t, size_t N>
	inline constexpr auto encrypt_text( const char_t ( &input )[ N ], uint64_t salt ) -> text_store< char_t, N >
	{
		uint8_t raw[ N * sizeof( char_t ) ]{};
		for ( size_t i = 0; i < N; ++i ) {
			encode_char( static_cast<char32_t>( input[ i ] ), sizeof( char_t ), raw + i * sizeof( char_t ) );
		}
		return text_store< char_t, N >{ encrypt_bytes( raw, salt ) };
	}

	template <class t>
		requires( !std::is_array_v<t> && std::is_trivially_copyable_v<t> &&
			!std::is_pointer_v<t> && !std::is_member_pointer_v<t> )
	inline constexpr auto encrypt_value( t value, uint64_t salt ) -> value_store< t >
	{
		if constexpr ( sizeof( t ) <= 8 && ( std::is_arithmetic_v<t> || std::is_enum_v<t> ) ) {
			uint8_t raw[ sizeof( t ) ]{};
			const uint64_t bits = to_bits( value );
			for ( size_t i = 0; i < sizeof( t ); ++i ) {
				raw[ i ] = static_cast<uint8_t>( bits >> ( 8 * i ) );
			}
			return value_store< t >{ encrypt_bytes( raw, salt ) };
		} else {
			const auto raw_arr = std::bit_cast<std::array<uint8_t, sizeof( t )>>( value );
			uint8_t raw[ sizeof( t ) ]{};
			for ( size_t i = 0; i < sizeof( t ); ++i ) {
				raw[ i ] = raw_arr[ i ];
			}
			return value_store< t >{ encrypt_bytes( raw, salt ) };
		}
	}

	template <class char_t, size_t N>
	inline constexpr auto encrypt( const char_t ( &input )[ N ], uint64_t salt ) -> text_store< char_t, N >
	{
		return encrypt_text( input, salt );
	}

	template <class t>
		requires( !std::is_array_v<t> && std::is_trivially_copyable_v<t> &&
			!std::is_pointer_v<t> && !std::is_member_pointer_v<t> )
	inline constexpr auto encrypt( t value, uint64_t salt ) -> value_store< t >
	{
		return encrypt_value( value, salt );
	}

	enum class lock_state : uint8_t {
		locked,
		clear,
		wiped
	};

	template <class char_t, size_t N>
	class text {
	public:
		explicit text( const text_store< char_t, N >& encrypted )
			: buf{ }, source( &encrypted ), status( lock_state::locked )
		{
		}

		text( const text& ) = delete;
		text& operator=( const text& ) = delete;

		~text( )
		{
			wipe( );
		}

		auto operator[]( int index ) const -> char_t
		{
			if ( index < 0 )
				return char_t{ };
			return ( *this )[ static_cast<size_t>( index ) ];
		}

		auto operator[]( size_t index ) const -> char_t
		{
			if ( index >= N )
				return char_t{ };
			if ( status == lock_state::clear )
				return buf[ index ];
			return decode_at( index );
		}

		auto c_str( ) const -> const char_t*
		{
			ensure_clear( );
			return buf;
		}

		auto data( ) const -> char_t*
		{
			ensure_clear( );
			return buf;
		}

		auto encrypted_address( ) const -> const void*
		{
			return source;
		}

		auto wipe( ) const -> void
		{
			while ( guard.test_and_set( std::memory_order_acquire ) )
				;
			volatile char_t* p = buf;
			for ( size_t i = 0; i < N; ++i ) {
				p[ i ] = char_t{ };
			}
			status = lock_state::wiped;
			guard.clear( std::memory_order_release );
		}

		operator char_t*( )
		{
			ensure_clear( );
			return buf;
		}

		operator const char_t*( ) const
		{
			ensure_clear( );
			return buf;
		}

	private:
		auto ensure_clear( ) const -> void
		{
			while ( guard.test_and_set( std::memory_order_acquire ) )
				;
			if ( status != lock_state::clear ) {
				uint8_t raw[ N * sizeof( char_t ) ]{};
				decrypt_bytes( source->data, raw );
				for ( size_t i = 0; i < N; ++i ) {
					const char32_t code = decode_char( raw + i * sizeof( char_t ), sizeof( char_t ) );
					buf[ i ] = static_cast<char_t>( code );
				}
				wipe_raw( raw, sizeof( raw ) );
				status = lock_state::clear;
			}
			guard.clear( std::memory_order_release );
		}

		auto decode_at( size_t index ) const -> char_t
		{
			uint8_t raw[ sizeof( char_t ) ]{};
			for ( size_t b = 0; b < sizeof( char_t ); ++b ) {
				const size_t position = index * sizeof( char_t ) + b;
				const uint8_t plain = decrypt_byte_at( source->data, position );
				raw[ b ] = plain;
			}
			const char32_t code = decode_char( raw, sizeof( char_t ) );
			return static_cast<char_t>( code );
		}

		mutable char_t buf[ N ];
		const text_store< char_t, N >* source;
		mutable lock_state status;
		mutable std::atomic_flag guard = ATOMIC_FLAG_INIT;
	};

	template <class char_t, size_t N>
	inline auto decrypt( const text_store< char_t, N >& encrypted ) -> text< char_t, N >
	{
		return text< char_t, N >( encrypted );
	}

	template <class t>
	inline auto decrypt( const value_store< t >& encrypted ) -> t
	{
		uint8_t raw[ sizeof( t ) ]{};
		decrypt_bytes( encrypted.data, raw );
		if constexpr ( sizeof( t ) <= 8 && ( std::is_arithmetic_v<t> || std::is_enum_v<t> ) ) {
			uint64_t bits = 0;
			for ( size_t i = 0; i < sizeof( t ); ++i ) {
				bits |= static_cast<uint64_t>( raw[ i ] ) << ( 8 * i );
			}
			wipe_raw( raw, sizeof( raw ) );
			return from_bits< t >( bits );
		} else {
			std::array<uint8_t, sizeof( t )> arr{};
			for ( size_t i = 0; i < sizeof( t ); ++i ) {
				arr[ i ] = raw[ i ];
			}
			wipe_raw( raw, sizeof( raw ) );
			return std::bit_cast<t>( arr );
		}
	}

}

#define obf( ... ) ( obf_impl::decrypt( [ ]( ) -> const auto& { \
	static constexpr auto encrypted = obf_impl::encrypt( ( __VA_ARGS__ ), obf_impl::site_salt( __COUNTER__ ) ); \
	return encrypted; \
}( ) ) )
