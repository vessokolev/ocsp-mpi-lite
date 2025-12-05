cmake_minimum_required(VERSION 3.15)
project(ocsp-mpi-lite VERSION 0.9.2 LANGUAGES CXX)

# Default install prefix with version
if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    set(CMAKE_INSTALL_PREFIX "/opt/ocsp-mpi-lite-${PROJECT_VERSION}" CACHE PATH "Install path prefix" FORCE)
endif()

# Set C++ standard
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Build type
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# Compiler-specific options
# Prefer clang++ for LTO support
if(NOT CMAKE_CXX_COMPILER)
    find_program(CLANGXX clang++)
    if(CLANGXX)
        set(CMAKE_CXX_COMPILER ${CLANGXX} CACHE STRING "C++ compiler" FORCE)
        message(STATUS "Using clang++: ${CLANGXX}")
    endif()
endif()


# Enable LTO with jobserver and FULL LTO optimization
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra --sysroot=/")
    set(CMAKE_CXX_FLAGS_RELEASE "-O3 -flto=full")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fuse-ld=lld -flto=full -flto=jobserver")
    message(STATUS "LTO enabled: -flto=full -flto=jobserver with lld linker")
elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra")
    set(CMAKE_CXX_FLAGS_RELEASE "-O3 -flto=full")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -flto=full -flto=jobserver")
    message(STATUS "LTO enabled: -flto=full -flto=jobserver (GCC)")
else()
    message(WARNING "LTO not configured for compiler ${CMAKE_CXX_COMPILER_ID}")
endif()

# Find required packages
# Try to find mpic++ in PATH
find_program(MPICXX mpic++ mpicxx)
if(MPICXX)
    message(STATUS "Found MPI compiler wrapper: ${MPICXX}")
endif()

# Find MPI
find_package(MPI REQUIRED)
if(NOT MPI_FOUND)
    message(FATAL_ERROR "MPI not found! Please ensure MPI is in your PATH.")
    message(FATAL_ERROR "Check that mpic++ is available: which mpic++")
endif()

# Find OpenSSL
find_package(OpenSSL REQUIRED)

# Find systemd (optional - for journal logging)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SYSTEMD systemd)

# Helper function to link OpenSSL
function(link_openssl target)
    if(OpenSSL_FOUND)
        if(TARGET OpenSSL::SSL AND TARGET OpenSSL::Crypto)
            target_link_libraries(${target} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
        else()
            target_link_libraries(${target} PRIVATE ${OPENSSL_LIBRARIES})
            target_include_directories(${target} PRIVATE ${OPENSSL_INCLUDE_DIR})
        endif()
    endif()
endfunction()

# ============================================
# MPI-based OCSP Server (uses std::thread)
# ============================================
add_executable(ocsp_mpi_server src/ocsp_server.cpp)

# Link MPI
if(MPI_FOUND)
    if(MPI_CXX_FOUND)
        target_link_libraries(ocsp_mpi_server PRIVATE ${MPI_CXX_LIBRARIES})
        target_include_directories(ocsp_mpi_server PRIVATE ${MPI_CXX_INCLUDE_PATH})
        target_compile_options(ocsp_mpi_server PRIVATE ${MPI_CXX_COMPILE_OPTIONS})
    else()
        target_link_libraries(ocsp_mpi_server PRIVATE ${MPI_LIBRARIES})
        target_include_directories(ocsp_mpi_server PRIVATE ${MPI_INCLUDE_PATH})
    endif()
endif()

link_openssl(ocsp_mpi_server)

# Link systemd for journal logging
if(SYSTEMD_FOUND)
    target_link_libraries(ocsp_mpi_server PRIVATE ${SYSTEMD_LIBRARIES})
    target_include_directories(ocsp_mpi_server PRIVATE ${SYSTEMD_INCLUDE_DIRS})
    target_compile_options(ocsp_mpi_server PRIVATE ${SYSTEMD_CFLAGS_OTHER})
    target_compile_definitions(ocsp_mpi_server PRIVATE HAVE_SYSTEMD)
    message(STATUS "systemd journal logging enabled")
    message(STATUS "  SYSTEMD_LIBRARIES: ${SYSTEMD_LIBRARIES}")
    message(STATUS "  SYSTEMD_INCLUDE_DIRS: ${SYSTEMD_INCLUDE_DIRS}")
    # Ensure systemd library is linked (fallback if pkg-config doesn't provide it)
    if(NOT SYSTEMD_LIBRARIES)
        target_link_libraries(ocsp_mpi_server PRIVATE systemd)
        message(STATUS "  Using fallback: linking systemd library directly")
    endif()
else()
    message(WARNING "systemd not found - falling back to std::cout logging")
endif()

# Explicitly enable LTO and libc++ for ocsp_mpi_server target
# Use libc++ (LLVM's C++ standard library) instead of libstdc++
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    # Test if libc++ is available
    include(CheckCXXCompilerFlag)
    check_cxx_compiler_flag("-stdlib=libc++" HAVE_LIBCXX)
    
    if(HAVE_LIBCXX)
        # Test if libc++ headers are actually available by trying to compile
        # Find libc++ include directory (typically in include/c++/v1)
        find_path(LIBCXX_INCLUDE_DIR 
            NAMES queue
            PATHS 
                ${CMAKE_CXX_COMPILER}/../../include/c++/v1
                ${CMAKE_CXX_COMPILER}/../../../include/c++/v1
                /usr/include/c++/v1
                ${CMAKE_SYSROOT}/usr/include/c++/v1
            NO_DEFAULT_PATH
        )
        
        # Also check in standard include paths
        if(NOT LIBCXX_INCLUDE_DIR)
            find_path(LIBCXX_INCLUDE_DIR NAMES queue PATH_SUFFIXES c++/v1)
        endif()
        
        # Test compilation with libc++
        if(LIBCXX_INCLUDE_DIR)
            set(CMAKE_REQUIRED_FLAGS "-stdlib=libc++")
            set(CMAKE_REQUIRED_INCLUDES ${LIBCXX_INCLUDE_DIR}/..)
            include(CheckIncludeFileCXX)
            check_include_file_cxx("queue" HAVE_LIBCXX_HEADERS)
            unset(CMAKE_REQUIRED_FLAGS)
            unset(CMAKE_REQUIRED_INCLUDES)
        endif()
        
        if(HAVE_LIBCXX_HEADERS OR LIBCXX_INCLUDE_DIR)
            target_compile_options(ocsp_mpi_server PRIVATE -flto=full -stdlib=libc++)
            # Find libc++ library directory
            get_filename_component(COMPILER_DIR ${CMAKE_CXX_COMPILER} DIRECTORY)
            get_filename_component(COMPILER_PREFIX ${COMPILER_DIR} DIRECTORY)
            find_library(LIBCXX_LIB 
                NAMES c++ libc++
                PATHS 
                    ${COMPILER_PREFIX}/lib
                    ${CMAKE_SYSROOT}/usr/lib
                    ${CMAKE_SYSROOT}/usr/lib64
                NO_DEFAULT_PATH
            )
            # Also check in standard library paths
            if(NOT LIBCXX_LIB)
                find_library(LIBCXX_LIB NAMES c++ libc++)
            endif()
            
            if(LIBCXX_LIB)
                get_filename_component(LIBCXX_LIB_DIR ${LIBCXX_LIB} DIRECTORY)
                target_link_options(ocsp_mpi_server PRIVATE -flto=full -flto=jobserver -stdlib=libc++ -L${LIBCXX_LIB_DIR})
                message(STATUS "Using libc++ (LLVM C++ standard library) for ocsp_mpi_server")
                message(STATUS "  Found libc++ headers at: ${LIBCXX_INCLUDE_DIR}")
                message(STATUS "  Found libc++ library at: ${LIBCXX_LIB}")
            else()
                # Fallback: use -stdlib=libc++ and let the linker find it via LD_LIBRARY_PATH
                target_link_options(ocsp_mpi_server PRIVATE -flto=full -flto=jobserver -stdlib=libc++)
                message(STATUS "Using libc++ (LLVM C++ standard library) for ocsp_mpi_server")
                message(STATUS "  Found libc++ headers at: ${LIBCXX_INCLUDE_DIR}")
                message(STATUS "  Note: libc++ library will be found via LD_LIBRARY_PATH")
            endif()
        else()
            message(WARNING "libc++ flag accepted but headers not found - using default C++ library")
            target_compile_options(ocsp_mpi_server PRIVATE -flto=full)
            target_link_options(ocsp_mpi_server PRIVATE -flto=full -flto=jobserver)
        endif()
    else()
        message(WARNING "libc++ not available - using default C++ library (install libc++-dev or libcxx)")
        target_compile_options(ocsp_mpi_server PRIVATE -flto=full)
        target_link_options(ocsp_mpi_server PRIVATE -flto=full -flto=jobserver)
    endif()
    
    # Use lld linker for better LTO performance (if available)
    find_program(LLD_LINKER lld)
    if(LLD_LINKER)
        target_link_options(ocsp_mpi_server PRIVATE -fuse-ld=lld)
        message(STATUS "Using lld linker for ocsp_mpi_server: ${LLD_LINKER}")
    endif()
elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU")
    target_compile_options(ocsp_mpi_server PRIVATE -flto=full)
    target_link_options(ocsp_mpi_server PRIVATE -flto=full -flto=jobserver)
endif()

# Set linker language
set_target_properties(ocsp_mpi_server PROPERTIES
    LINKER_LANGUAGE CXX
)

# Installation
install(TARGETS ocsp_mpi_server
    RUNTIME DESTINATION bin
)

# Install scripts to bin/ directory
install(DIRECTORY scripts/
    DESTINATION bin
    FILES_MATCHING
    PATTERN "*.sh"
    PATTERN "*.py"
)

# Install test scripts to share/doc/ocsp-mpi-lite/
# Exclude TBB-specific legacy benchmark scripts
install(DIRECTORY tests/
    DESTINATION share/doc/ocsp-mpi-lite
    FILES_MATCHING
    PATTERN "*.py"
    PATTERN "*.sh"
    PATTERN "__pycache__" EXCLUDE
    PATTERN "*.pyc" EXCLUDE
    PATTERN "benchmark_continuous_mpi_tbb.py" EXCLUDE
    PATTERN "benchmark_ocsp_http_mpi_tbb.py" EXCLUDE
)

# Install documentation (FHS compliant: share/doc/)
install(FILES
    README.md
    LICENSE
    NOTICE
    ACKNOWLEDGMENTS
    DESTINATION share/doc/ocsp-mpi-lite
)

# Print configuration summary
message(STATUS "")
message(STATUS "==========================================")
message(STATUS "OCSP Server - CMake Configuration")
message(STATUS "==========================================")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "C++ Compiler: ${CMAKE_CXX_COMPILER}")
message(STATUS "C++ Flags: ${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_RELEASE}")
message(STATUS "")
message(STATUS "Executables to build:")
message(STATUS "  1. ocsp_mpi_server (MPI + std::thread)")
message(STATUS "")
message(STATUS "MPI Found: ${MPI_FOUND}")
if(MPI_CXX_COMPILER)
    message(STATUS "MPI CXX Compiler: ${MPI_CXX_COMPILER}")
endif()
message(STATUS "OpenSSL Found: ${OPENSSL_FOUND}")
message(STATUS "OpenSSL Version: ${OPENSSL_VERSION}")
message(STATUS "==========================================")
message(STATUS "")

