cmake_minimum_required( VERSION 3.20 )
project( encrypt_demo LANGUAGES CXX )

set( CMAKE_CXX_STANDARD 20 )
set( CMAKE_CXX_STANDARD_REQUIRED ON )
set( CMAKE_CXX_EXTENSIONS OFF )

add_executable( encrypt_demo main.cpp )
target_include_directories( encrypt_demo PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.." )

if ( MSVC )
	target_compile_options( encrypt_demo PRIVATE /W4 /EHsc )
else()
	target_compile_options( encrypt_demo PRIVATE -Wall -Wextra )
endif()
