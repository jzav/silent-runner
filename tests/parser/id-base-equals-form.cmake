include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Accepts --id-base=value and rejects an empty inline value.")
sr_run(r ARGS --id-base=ctest-equals "${SR_OK}")
sr_assert_exit(r 0)
# An explicitly empty inline value must not consume the next argument.
sr_run(empty_inline ARGS --id-base= ctest-equals "${SR_STDOUT_CMD}")
sr_assert_exit(empty_inline "${SR_TEST_EXIT_CLI_ERROR}")
sr_assert_stdout_empty(empty_inline)
sr_assert_stderr_contains(empty_inline "Missing value for --id-base")
