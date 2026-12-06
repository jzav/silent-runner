include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Rejects duplicate --debug options and inline values for flags.")
sr_run(r ARGS --debug --debug "${SR_OK}")
sr_assert_exit(r "${SR_TEST_EXIT_CLI_ERROR}")
# Apply the same rule to aliases and case-insensitive option names.
sr_run(inline_alias ARGS --UTF-8=false "${SR_STDOUT_CMD}")
sr_assert_exit(inline_alias "${SR_TEST_EXIT_CLI_ERROR}")
sr_assert_stdout_empty(inline_alias)
sr_assert_stderr_contains(inline_alias "Unexpected value for --utf8")

# Flags must not accept inline values, including empty values.
foreach(flag IN ITEMS --debug --verbose --inherit-stdin --utf8 --abort-on-runtime-failure)
    foreach(value IN ITEMS "true" "false" "")
        sr_run(inline_flag ARGS "${flag}=${value}" "${SR_STDOUT_CMD}")
        sr_assert_exit(inline_flag "${SR_TEST_EXIT_CLI_ERROR}")
        sr_assert_stdout_empty(inline_flag)
        sr_assert_stderr_contains(inline_flag "Unexpected value for ${flag}")
    endforeach()
endforeach()
