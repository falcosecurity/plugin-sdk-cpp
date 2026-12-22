// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2026 The Falco Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

*/

#include <falcosecurity/sdk.h>
#include <gtest/gtest.h>

#include <string>
#include <vector>

// Short strings keep their characters inside the std::string object, so the
// exported pointers dangle if the stored strings move while the list grows.
TEST(extract_request, list_of_short_strings)
{
    falcosecurity::_internal::ss_plugin_extract_field field{};
    field.ftype = static_cast<uint32_t>(
            falcosecurity::field_value_type::FTYPE_STRING);
    field.flist = 1;

    const std::vector<std::string> values = {"app:web", "tier:front", "a", "",
                                             "env:prod"};
    falcosecurity::extract_request req(&field);
    req.set_value(values.begin(), values.end());

    ASSERT_EQ(field.res_len, values.size());
    for(size_t i = 0; i < values.size(); i++)
    {
        EXPECT_STREQ(field.res.str[i], values[i].c_str()) << "index " << i;
    }
}

TEST(extract_request, list_of_c_strings)
{
    falcosecurity::_internal::ss_plugin_extract_field field{};
    field.ftype = static_cast<uint32_t>(
            falcosecurity::field_value_type::FTYPE_STRING);
    field.flist = 1;

    const std::vector<const char*> values = {
            "app:web", "", "a string too long to be stored inline"};
    falcosecurity::extract_request req(&field);

    req.set_value(values.begin(), values.end());
    ASSERT_EQ(field.res_len, values.size());
    for(size_t i = 0; i < values.size(); i++)
    {
        EXPECT_NE(field.res.str[i], values[i]) << "index " << i;
        EXPECT_STREQ(field.res.str[i], values[i]) << "index " << i;
    }

    // Without copy, the original pointers are exported.
    req.set_value(values.begin(), values.end(), false);
    ASSERT_EQ(field.res_len, values.size());
    for(size_t i = 0; i < values.size(); i++)
    {
        EXPECT_EQ(field.res.str[i], values[i]) << "index " << i;
    }
}
