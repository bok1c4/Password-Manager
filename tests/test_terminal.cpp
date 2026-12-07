// redact_conn: the Manage-DB screen prints connection strings through it, so
// no part of a password may survive, whatever form the string takes.
#include <string>

#include "terminal.h"
#include "test_framework.h"

using pwmgr::cli::redact_conn;

TEST_CASE("redact_conn masks a bare key=value password") {
  CHECK_EQ(redact_conn("host=db dbname=pwmgr password=x user=pwmgr"),
           std::string("host=db dbname=pwmgr password=**** user=pwmgr"));
}

TEST_CASE("redact_conn masks a whole single-quoted password, spaces included") {
  CHECK_EQ(redact_conn("host=db password='two words' user=pwmgr"),
           std::string("host=db password=**** user=pwmgr"));
}

TEST_CASE("redact_conn masks a quoted password with escaped quotes") {
  CHECK_EQ(redact_conn("password='it\\'s x' sslmode=verify-full"),
           std::string("password=**** sslmode=verify-full"));
}

TEST_CASE("redact_conn masks the password in a postgres:// URI") {
  CHECK_EQ(redact_conn("postgres://pwmgr:x@db:5432/pwmgr"),
           std::string("postgres://pwmgr:****@db:5432/pwmgr"));
}

TEST_CASE("redact_conn leaves a string without a password unchanged") {
  CHECK_EQ(redact_conn("host=db dbname=pwmgr user=pwmgr"),
           std::string("host=db dbname=pwmgr user=pwmgr"));
}
