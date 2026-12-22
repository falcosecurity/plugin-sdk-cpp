# SPDX-License-Identifier: Apache-2.0
#
# Copyright (C) 2025 The Falco Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

include(FetchContent)

# Fetch Google Test
FetchContent_Declare(
    googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG        v1.14.0
)

# For Windows: Prevent overriding the parent project's compiler/linker settings
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

# Include Google Test's CMake functions
include(GoogleTest)

# Codec test
add_executable(codec_test codec_test.cpp)
target_link_libraries(codec_test PRIVATE
    plugin-sdk-cpp
    GTest::gtest_main
)

# Table test
add_executable(table_test table_test.cpp)
target_link_libraries(table_test PRIVATE
    plugin-sdk-cpp
    GTest::gtest_main
)

# Extract request test
add_executable(extract_request_test extract_request_test.cpp)
target_link_libraries(extract_request_test PRIVATE
    plugin-sdk-cpp
    GTest::gtest_main
)

# Discover tests
gtest_discover_tests(codec_test)
gtest_discover_tests(table_test)
gtest_discover_tests(extract_request_test)
