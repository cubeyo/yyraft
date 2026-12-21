set(Boost_USE_STATIC_LIBS ON)
find_package(Boost REQUIRED COMPONENTS program_options)

# Find static liburing - prefer /usr/lib (source-built) over /usr/lib/x86_64-linux-gnu
# (Ubuntu package) to avoid header/library version mismatch.
find_library(LIBURING_STATIC NAMES liburing.a
    PATHS /usr/lib /usr/local/lib /usr/lib/x86_64-linux-gnu
    NO_DEFAULT_PATH
    REQUIRED)
message(STATUS "Using liburing.a: ${LIBURING_STATIC}")

add_executable(simple_node simple_node.cpp)
target_link_options(simple_node PRIVATE -static-libstdc++)
target_link_libraries(simple_node PRIVATE yyraft Boost::program_options ${LIBURING_STATIC} unwind unwind-x86_64)

# RocksDB is only needed by run_with_rocksdb. Look it up directly with find_library/find_path,
# e.g. -DROCKSDB_ROOT=/path/to/rocksdb-prefix
set(ROCKSDB_ROOT "" CACHE PATH "RocksDB prefix containing include/ and lib/")

if(ROCKSDB_ROOT)
    find_path(ROCKSDB_INCLUDE_DIR NAMES rocksdb/db.h
        HINTS "${ROCKSDB_ROOT}/include"
        NO_DEFAULT_PATH)
    find_library(ROCKSDB_LIBRARY NAMES rocksdb
        HINTS "${ROCKSDB_ROOT}/lib"
        NO_DEFAULT_PATH)
else()
    find_path(ROCKSDB_INCLUDE_DIR NAMES rocksdb/db.h)
    find_library(ROCKSDB_LIBRARY NAMES rocksdb)
endif()

if(ROCKSDB_INCLUDE_DIR AND ROCKSDB_LIBRARY)
    find_package(Threads REQUIRED)
    add_executable(run_with_rocksdb run_with_rocksdb.cpp)
    target_include_directories(run_with_rocksdb PRIVATE ${ROCKSDB_INCLUDE_DIR})
    target_link_options(run_with_rocksdb PRIVATE -static-libstdc++)
    target_link_libraries(run_with_rocksdb PRIVATE
        yyraft ${ROCKSDB_LIBRARY} Boost::program_options ${LIBURING_STATIC}
        Threads::Threads dl unwind unwind-x86_64)
    message(STATUS "Using RocksDB: ${ROCKSDB_LIBRARY}")
elseif(ROCKSDB_ROOT)
    message(FATAL_ERROR "RocksDB not found under ROCKSDB_ROOT=${ROCKSDB_ROOT} "
        "(expected include/rocksdb/db.h and lib/librocksdb.a)")
else()
    message(STATUS "RocksDB not found; skipping run_with_rocksdb "
        "(pass -DROCKSDB_ROOT=<prefix> to build it)")
endif()

