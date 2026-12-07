"""Regression checks for the Rust release test-count gate."""
import io
import sys
import unittest
from contextlib import redirect_stdout

from check_rust_test_count import check_log, count_suite, run_suite


NESTED = """     Running unittests src/lib.rs (target/debug/deps/narsil)
running 2 tests
test first ... ok
test subprocess_fixture ...
running 1 test
test subprocess_fixture ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.1s
ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1s
   Doc-tests narsil_mcp
running 3 tests
test result: ok. 1 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 1s
"""


class CountTests(unittest.TestCase):
    def test_nested_and_ignored_cases_do_not_inflate_the_total(self):
        self.assertEqual(count_suite(NESTED.splitlines()), (3, 1, 2))

    def test_missing_outer_summary_is_rejected(self):
        incomplete = NESTED.replace("test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1s", "")
        with self.assertRaises(ValueError):
            count_suite(incomplete.splitlines())

    def test_missing_doctests_is_rejected(self):
        with self.assertRaises(ValueError):
            count_suite(NESTED.split("Doc-tests")[0].splitlines())

    def test_dropping_below_the_minimum_fails(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(check_log("fixture", 4, NESTED.splitlines()), 1)

    def test_cargo_failure_cannot_be_masked_by_a_passing_count(self):
        with redirect_stdout(io.StringIO()):
            result = run_suite("fixture", 1, [
                sys.executable, "-c", f"print({NESTED!r}); raise SystemExit(23)"
            ])
        self.assertEqual(result, 23)


if __name__ == "__main__":
    unittest.main()
