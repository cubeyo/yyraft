find_package(Boost REQUIRED COMPONENTS unit_test_framework)

# libcrypto lives here, not in the yyraft library: the encryption tests use openssl as an
# independent oracle (sha256 digests, pubkey derivation, DER signature verification). The
# library itself never links it.
find_library(LIBCRYPTO_STATIC NAMES libcrypto.a REQUIRED)

find_library(LIBURING_STATIC NAMES liburing.a
    PATHS /usr/lib /usr/local/lib /usr/lib/x86_64-linux-gnu
    NO_DEFAULT_PATH
    REQUIRED)

add_executable(encryption_unittest encryption_unittest.cpp)
target_link_libraries(encryption_unittest PRIVATE yyraft ${LIBCRYPTO_STATIC} Boost::unit_test_framework)
# the oracle in these tests reaches for openssl's deprecated EC_KEY/ECDSA_* family, which
# is the only way to check our secp256k1 signatures and sha256 against a second, fully
# independent implementation. the warning is noise there, and it is silenced for this
# target only: the library itself keeps the diagnostic, so it will still complain if it
# ever starts using those calls.
target_compile_options(encryption_unittest PRIVATE -Wno-deprecated-declarations)
add_test(NAME encryption_unittest COMMAND encryption_unittest)

# message.h is header-only over encryption.h, which only reaches out to the vendored
# secp256k1 -- so this target does not link yyraft and stays buildable (and the
# serialization contract stays covered) while other parts of the library are work in
# progress. The secp256k1 target carries its own include dir, PUBLIC, which is how
# <secp256k1.h> resolves here.
add_executable(message_unittest message_unittest.cpp)
target_include_directories(message_unittest PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/thirdparty)
target_link_libraries(message_unittest PRIVATE secp256k1 Boost::unit_test_framework)
add_test(NAME message_unittest COMMAND message_unittest)

add_executable(peer_db_unittest peer_db_unittest.cpp)
target_link_libraries(peer_db_unittest PRIVATE yyraft Boost::unit_test_framework ${LIBURING_STATIC})
add_test(NAME peer_db_unittest COMMAND peer_db_unittest)

# black-box single-node integration test over real loopback + real io_uring.
# both test cases take the node down through the shutdown chain, so every coroutine
# frame is reclaimed at teardown and the leak detector is left enabled on purpose.
add_executable(p2p_unittest p2p_unittest.cpp)
target_link_libraries(p2p_unittest PRIVATE yyraft Boost::unit_test_framework ${LIBURING_STATIC})
add_test(NAME p2p_unittest COMMAND p2p_unittest)

# io.h is the thin layer over yyasio (exact reads/writes, sync, truncate): io.cpp lives in the
# library, and the awaiter bodies it instantiates come from liburing.
add_executable(io_unittest io_unittest.cpp)
target_link_libraries(io_unittest PRIVATE yyraft Boost::unit_test_framework ${LIBURING_STATIC})
add_test(NAME io_unittest COMMAND io_unittest)

# JournalFile / JournalManager are compiled into the library too (journal.cpp drives io_uring
# for every read, write, fsync and rename), so this target links libyyraft as well.
add_executable(journal_unittest journal_unittest.cpp)
target_link_libraries(journal_unittest PRIVATE yyraft Boost::unit_test_framework ${LIBURING_STATIC})
add_test(NAME journal_unittest COMMAND journal_unittest)

# TransactionCache is header-only bookkeeping and needs nothing, but UnappliedTxManager drives a real
# journal directory through io_uring and recycles fork-repaired files through a real bin -- so this
# target needs libyyraft and liburing like the journal one, and its own tmp root next to the binary.
add_executable(unapplied_unittest unapplied_unittest.cpp)
target_link_libraries(unapplied_unittest PRIVATE yyraft Boost::unit_test_framework ${LIBURING_STATIC})
add_test(NAME unapplied_unittest COMMAND unapplied_unittest)

# raft::Node owns the journal, the segment manager and the recycle bin, so this target needs libyyraft
# and liburing like the two above it. raft.h reaches encryption.h, whose <secp256k1.h> comes from the
# vendored sources, hence the explicit include dirs and the secp256k1 link.
add_executable(raft_unittest raft_unittest.cpp)
target_include_directories(raft_unittest PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/thirdparty)
target_link_libraries(raft_unittest PRIVATE yyraft secp256k1 Boost::unit_test_framework ${LIBURING_STATIC})
add_test(NAME raft_unittest COMMAND raft_unittest)

# TxSegment / SegmentHelper live in segment.cpp and resolve every directory and file operation
# through io_uring, so this target needs libyyraft and liburing like the journal one. The user
# state machine is the stub defined in the test (TestUserNode): a segment takes snapshots of it and
# validates them later, but never applies a transaction itself.
add_executable(segment_unittest segment_unittest.cpp)
target_include_directories(segment_unittest PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/thirdparty)
target_link_libraries(segment_unittest PRIVATE yyraft secp256k1 Boost::unit_test_framework ${LIBURING_STATIC})
add_test(NAME segment_unittest COMMAND segment_unittest)

# FileContentBitmap is header-only bookkeeping, but SegmentFetcher lives in segment_fetcher.cpp and
# drives io_uring, real files and the recycle bin, so this target needs libyyraft like the segment
# one does. The include dirs are what lets segment_fetcher.h -> segment.h -> state.h -> message.h ->
# encryption.h resolve, including the vendored <secp256k1.h>.
add_executable(segment_fetcher_unittest segment_fetcher_unittest.cpp)
target_include_directories(segment_fetcher_unittest PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/thirdparty)
target_link_libraries(segment_fetcher_unittest PRIVATE yyraft secp256k1 Boost::unit_test_framework ${LIBURING_STATIC})
add_test(NAME segment_fetcher_unittest COMMAND segment_fetcher_unittest)

# tool.h is header-only over yyasio.h, but the header + crc file format and the crc32 reader live
# in tool.cpp now, so this target needs libyyraft as well (and liburing for yyasio's inline bodies).
add_executable(tool_unittest tool_unittest.cpp)
target_include_directories(tool_unittest PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/thirdparty)
# tool.h now pulls message.h -> encryption.h, whose <secp256k1.h> lives with the vendored
# sources; linking the target is what puts that include dir on the path.
target_link_libraries(tool_unittest PRIVATE yyraft secp256k1 Boost::unit_test_framework ${LIBURING_STATIC})
add_test(NAME tool_unittest COMMAND tool_unittest)

# RecycleBin drives io_uring through yyasio and shells out to tar/gzip, so it needs the library
# and liburing. The cases wait on real background rounds (the bin runs with a 1s interval), which
# is why the whole file stays under one target: a case that finished early would hide exactly the
# queue/scan/retention races these are here to catch.
add_executable(recycle_unittest recycle_unittest.cpp)
target_include_directories(recycle_unittest PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/thirdparty)
target_link_libraries(recycle_unittest PRIVATE yyraft Boost::unit_test_framework ${LIBURING_STATIC})
add_test(NAME recycle_unittest COMMAND recycle_unittest)
