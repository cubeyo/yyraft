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

