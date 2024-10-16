/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "hashmap.h"
#include "journal-header-util.h"
#include "tests.h"

TEST(header_put) {
        _cleanup_ordered_hashmap_free_ OrderedHashmap *headers = NULL;

        assert_se(header_put(&headers, "NewName", "Val") > 0);
        assert_se(header_put(&headers, "Name", "FirstName") > 0);
        assert_se(header_put(&headers, "Name", "Override") > 0);
        assert_se(header_put(&headers, "Name", "FirstName") == 0);
        assert_se(header_put(&headers, "InvalidN@me", "test") == -EINVAL);
        assert_se(header_put(&headers, "Name", NULL) == -EINVAL);
        assert_se(header_put(&headers, NULL, "Value") == -EINVAL);
        assert_se(header_put(&headers, "Name", "") > 0);
        assert_se(header_put(&headers, "", "Value") == -EINVAL);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
