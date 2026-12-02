set(Boost_USE_STATIC_LIBS ON)
find_package(Boost REQUIRED COMPONENTS program_options)

# See demo/CMakeLists.txt: /usr/lib (source-built) is preferred over the Ubuntu package, whose
# headers and library do not always match.
find_library(LIBURING_STATIC NAMES liburing.a
    PATHS /usr/lib /usr/local/lib /usr/lib/x86_64-linux-gnu
    NO_DEFAULT_PATH
    REQUIRED)

add_executable(make_genesis make_genesis.cpp)
target_link_options(make_genesis PRIVATE -static-libstdc++)
target_link_libraries(make_genesis PRIVATE yyraft Boost::program_options ${LIBURING_STATIC} unwind unwind-x86_64)