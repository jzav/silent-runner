include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Validates custom TXT header pattern tokens, metadata fields and separators.")

# Reject invalid TXT header patterns before starting the child.
foreach(pattern IN ITEMS
    "--txt-header-pattern="
    "--txt-header-pattern=+type"
    "--txt-header-pattern=type+"
    "--txt-header-pattern=type++lf"
    "--txt-header-pattern=unknown+type"
    "--txt-header-pattern=type+unknown+lf"
    "--txt-header-pattern=type+unknown"
    "--txt-header-pattern=lf+s"
    "--txt-header-pattern=payloadText"
    "--txt-header-pattern=payloadBase64"
    "--txt-header-pattern=payloadRepresentation"
    "--txt-header-pattern=lf+type+crlf"
    "--txt-header-pattern=LF+tsUtc+CRLF"
)
    sr_run(pattern_invalid ARGS
        "${pattern}"
        "${SR_STDOUT_CMD}"
    )

    sr_assert_exit(pattern_invalid "${SR_TEST_EXIT_CLI_ERROR}")
    sr_assert_stdout_empty(pattern_invalid)
    sr_assert_stderr_contains(pattern_invalid "--txt-header-pattern")
endforeach()

# Accept case-insensitive tokens, repeated fields and separators.
foreach(pattern IN ITEMS
    "TYPE+S+type+LF"
    "severity"
    "lf+severity+s"
    "tsUtc+s+severity+lf"
    "s+lf+tsUtc+s"
    "lf+s+tsUtc+s"
    "TSUTC+S+tsUtc"
    "type+s+s+type"
    "crlf+type+crlf"
    "parsingToken"
)
    sr_run(pattern_valid ARGS
        --txt-header-pattern "${pattern}"
        "${SR_OK}"
    )

    sr_assert_exit(pattern_valid 0)
endforeach()

# Reject a missing pattern value.
sr_run(pattern_missing ARGS --txt-header-pattern)
sr_assert_exit(pattern_missing "${SR_TEST_EXIT_CLI_ERROR}")
sr_assert_stdout_empty(pattern_missing)
sr_assert_stderr_contains(pattern_missing "Missing value for --txt-header-pattern")

# Accept a non-empty inline pattern.
sr_run(pattern_inline_valid ARGS --txt-header-pattern=tsUtc+s "${SR_OK}")
sr_assert_exit(pattern_inline_valid 0)

# An explicitly empty inline value must not consume the next argument.
sr_run(pattern_inline_empty ARGS --txt-header-pattern= tsUtc "${SR_STDOUT_CMD}")
sr_assert_exit(pattern_inline_empty "${SR_TEST_EXIT_CLI_ERROR}")
sr_assert_stdout_empty(pattern_inline_empty)
sr_assert_stderr_contains(pattern_inline_empty "Missing value for --txt-header-pattern")

# Reject duplicate pattern arguments.
sr_run(pattern_duplicate ARGS
    --txt-header-pattern "type+s"
    --txt-header-pattern "type+lf"
    "${SR_OK}"
)
sr_assert_exit(pattern_duplicate "${SR_TEST_EXIT_CLI_ERROR}")
sr_assert_stdout_empty(pattern_duplicate)
sr_assert_stderr_contains(pattern_duplicate "Duplicate --txt-header-pattern")
# Report the explicit pattern, preserving its original token spelling.
sr_run(pattern_debug_custom ARGS
    --debug
    --stderr-emit-sr stream
    --txt-header-pattern "TSUTC+s+type+S"
    "${SR_OK}"
)
sr_assert_exit(pattern_debug_custom 0)
sr_assert_stderr_contains(pattern_debug_custom "TXT_HEADER_PATTERN=TSUTC+s+type+S")

# Report the default TXT header pattern in Runtime DEBUG diagnostics.
sr_run(pattern_debug_default ARGS
    --debug
    --stderr-emit-sr stream
    "${SR_OK}"
)
sr_assert_exit(pattern_debug_default 0)
sr_assert_stderr_contains(pattern_debug_default "TXT_HEADER_PATTERN=(default)")
