include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Rejects missing command strings and inline values for Command-string mode.")
sr_run(r ARGS -c)
sr_assert_exit(r "${SR_TEST_EXIT_CLI_ERROR}")
# Command-string mode requires a separate command argument.
# Reject inline values for both spellings, including empty values.
foreach(option IN ITEMS -c /c -C /C)
    foreach(value IN ITEMS "echo UNEXPECTED" "")
        sr_run(inline_command ARGS "${option}=${value}")
        sr_assert_exit(inline_command "${SR_TEST_EXIT_CLI_ERROR}")
        sr_assert_stdout_empty(inline_command)
        sr_assert_stderr_contains(inline_command "Unexpected value for -c")
    endforeach()
endforeach()

# An empty inline value must not consume the next argument.
sr_run(empty_inline_command ARGS -c= "echo UNEXPECTED")
sr_assert_exit(empty_inline_command "${SR_TEST_EXIT_CLI_ERROR}")
sr_assert_stdout_empty(empty_inline_command)
sr_assert_stderr_contains(empty_inline_command "Unexpected value for -c")
