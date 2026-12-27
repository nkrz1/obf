cmake_minimum_required( VERSION 3.20 )
project( encrypt_tests LANGUAGES CXX )

set( CMAKE_CXX_STANDARD 20 )
set( CMAKE_CXX_STANDARD_REQUIRED ON )
set( CMAKE_CXX_EXTENSIONS OFF )

add_executable( test_phase1 test_phase1.cpp )
target_include_directories( test_phase1 PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.." )

add_executable( test_memory test_memory.cpp )
target_include_directories( test_memory PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.." )

add_executable( test_types test_types.cpp )
target_include_directories( test_types PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.." )

add_library( test_dll SHARED test_dll.cpp )
target_include_directories( test_dll PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.." )

add_executable( test_loader test_loader.cpp )
target_include_directories( test_loader PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.." )

if ( MSVC )
	target_compile_options( test_phase1 PRIVATE /W4 /EHsc )
	target_compile_options( test_memory PRIVATE /W4 /EHsc )
	target_compile_options( test_types PRIVATE /W4 /EHsc )
	target_compile_options( test_dll PRIVATE /W4 /EHsc )
	target_compile_options( test_loader PRIVATE /W4 /EHsc )
else()
	target_compile_options( test_phase1 PRIVATE -Wall -Wextra )
	target_compile_options( test_memory PRIVATE -Wall -Wextra )
	target_compile_options( test_types PRIVATE -Wall -Wextra )
	target_compile_options( test_dll PRIVATE -Wall -Wextra )
	target_compile_options( test_loader PRIVATE -Wall -Wextra )
endif()

enable_testing()
add_test( NAME phase1 COMMAND test_phase1 )
add_test( NAME memory COMMAND test_memory )
add_test( NAME types COMMAND test_types )
add_test( NAME dll COMMAND test_loader $<TARGET_FILE:test_dll> )
