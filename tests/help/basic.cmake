include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Prints help successfully, lists the public CLI surface, and verifies help syntax and precedence.")
sr_run(r ARGS --help)
sr_assert_exit(r 0)
sr_assert_stdout_contains(r "Usage of v")
sr_assert_stderr_empty(r)
foreach(entry IN LISTS SR_TEST_PUBLIC_CLI_HELP_ENTRIES)
    sr_assert_stdout_contains(r "${entry}")
endforeach()
    
sr_assert_stdout_contains(r "Output Presentation:\n  --txt-header-pattern <pattern>")
sr_assert_stdout_contains(r "Explicitly specifying a header pattern makes Headered TXT logs ineligible")
sr_assert_stdout_contains(r "replay sources, even if the pattern produces the same headers as the default format.")
sr_run(help_valid_first ARGS --help --help=false)
sr_assert_exit(help_valid_first 0)
sr_assert_stdout_contains(help_valid_first "Usage of v")
sr_assert_stderr_empty(help_valid_first)

# A valid help flag retains precedence regardless of the position
# of a malformed help flag.
sr_run(help_valid_last ARGS --help=false --help)
sr_assert_exit(help_valid_last 0)
sr_assert_stdout_contains(help_valid_last "Usage of v")
sr_assert_stderr_empty(help_valid_last)

# A valid help flag retains precedence over other parsing errors.
sr_run(help_precedence ARGS --debug=false --help)
sr_assert_exit(help_precedence 0)
sr_assert_stdout_contains(help_precedence "Usage of v")
sr_assert_stderr_empty(help_precedence)

# A malformed help flag must not activate help.
foreach(value IN ITEMS "true" "false" "")
    sr_run(inline_help ARGS "--help=${value}")
    sr_assert_exit(inline_help "${SR_TEST_EXIT_CLI_ERROR}")
    sr_assert_stdout_empty(inline_help)
    sr_assert_stderr_contains(inline_help "Unexpected value for --help")
endforeach()
