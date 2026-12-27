#pragma once

#include <cstddef>
#include <cstdint>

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
		uint8_t add;
		uint8_t rot;
		uint8_t xr;
		uint8_t mul;
		uint8_t sbox;
	};

	inline constexpr auto key_at( uint64_t salt, size_t index, uint8_t prev ) -> key
	{
		const uint64_t h = mix( salt
			^ ( static_cast<uint64_t>( index ) * 0xD6E8FEB86659FD93ull )
			^ ( static_cast<uint64_t>( prev ) * 0xA0761D6478BD642Full ) );
		return key{
			static_cast<uint8_t>( h >> 56 ),
			static_cast<uint8_t>( ( h >> 48 ) & 7u ),
			static_cast<uint8_t>( h >> 40 ),
			static_cast<uint8_t>( ( h >> 32 ) | 1u ),
			static_cast<uint8_t>( h >> 24 )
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

	inline constexpr auto enc_byte( uint8_t value, const key& k ) -> uint8_t
	{
		value = static_cast<uint8_t>( value + k.add );
		value = rol8( value, k.rot );
		value ^= k.xr;
		value = static_cast<uint8_t>( value * k.mul );
		return sbox_forward( value, k.sbox );
	}

	inline constexpr auto dec_byte( uint8_t value, const key& k ) -> uint8_t
	{
		value = sbox_inverse( value, k.sbox );
		value = static_cast<uint8_t>( value * mul_inv( k.mul ) );
		value ^= k.xr;
		value = ror8( value, k.rot );
		return static_cast<uint8_t>( value - k.add );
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
		uint8_t prev = 0;
		for ( size_t i = 0; i < N; ++i ) {
			const volatile uint8_t current = input.bytes[ i ];
			const uint8_t cipher = current;
			out[ i ] = dec_byte( cipher, key_at( input.salt, i, prev ) );
			prev = cipher;
		}
	}

	template <size_t N>
	inline auto decrypt_byte_at( const store< N >& input, size_t position ) -> uint8_t
	{
		uint8_t prev = 0;
		uint8_t plain = 0;
		for ( size_t i = 0; i <= position; ++i ) {
			const volatile uint8_t current = input.bytes[ i ];
			const uint8_t cipher = current;
			plain = dec_byte( cipher, key_at( input.salt, i, prev ) );
			prev = cipher;
		}
		return plain;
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

	template <class char_t, size_t N>
	struct text_store {
		store< N * sizeof( char_t ) > data;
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
			volatile char_t* p = buf;
			for ( size_t i = 0; i < N; ++i ) {
				p[ i ] = char_t{ };
			}
			status = lock_state::wiped;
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
			if ( status == lock_state::clear )
				return;
			uint8_t raw[ N * sizeof( char_t ) ]{};
			decrypt_bytes( source->data, raw );
			for ( size_t i = 0; i < N; ++i ) {
				const char32_t code = decode_char( raw + i * sizeof( char_t ), sizeof( char_t ) );
				buf[ i ] = static_cast<char_t>( code );
			}
			wipe_raw( raw, sizeof( raw ) );
			status = lock_state::clear;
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

		static auto wipe_raw( uint8_t* raw, size_t size ) -> void
		{
			volatile uint8_t* p = raw;
			for ( size_t i = 0; i < size; ++i ) {
				p[ i ] = 0;
			}
		}

		mutable char_t buf[ N ];
		const text_store< char_t, N >* source;
		mutable lock_state status;
	};

	template <class char_t, size_t N>
	inline auto decrypt( const text_store< char_t, N >& encrypted ) -> text< char_t, N >
	{
		return text< char_t, N >( encrypted );
	}

}

#define obf( ... ) ( obf_impl::decrypt( [ ]( ) -> const auto& { \
	static constexpr auto encrypted = obf_impl::encrypt_text( ( __VA_ARGS__ ), obf_impl::site_salt( __COUNTER__ ) ); \
	return encrypted; \
}( ) ) )
