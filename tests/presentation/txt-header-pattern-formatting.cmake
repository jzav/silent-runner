include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Verifies byte-exact custom TXT header presentation in parent output and persistent TXT logs.")

# Exercise custom TXT patterns with deterministic metadata and payload bytes.
set(pattern_payload "${SR_TEST_ROOT}/pattern-payload.bin")
set(pattern_child "${SR_TEST_ROOT}/pattern-child.cmd")

file(WRITE "${pattern_payload}" "ABCDEF")
sr_write_type_emitter_cmd(
    "${pattern_child}"
    "${pattern_payload}"
    stdout
)

# A three-byte framing threshold produces two unterminated child events.
# Compare parent output and FileSink output against the same expected bytes.
function(check_txt_pattern case_name pattern expected)
    set(case_dir "${SR_TEST_ROOT}/${case_name}")
    set(case_id "ctest-${case_name}")
    set(parent_output "${SR_TEST_ROOT}/${case_name}-parent.bin")
    set(log_output "${case_dir}/${case_id}_stdout_success.log")

    # Compare expected bytes directly to avoid host newline conversion.
    string(HEX "${expected}" expected_hex)

    sr_run(pattern_result OUTPUT_FILE "${parent_output}" ARGS
        --id-base "${case_id}"
        --txt-header-pattern "${pattern}"
        --stdout-dir "${case_dir}"
        --stdout-emit stream
        --stderr-emit never
        --stdout-event-framing lf
        --stdout-event-newline-max-bytes 3
        "${pattern_child}"
    )

    sr_assert_exit(pattern_result 0)
    sr_assert_file_hex("${parent_output}" "${expected_hex}")
    sr_assert_file_hex("${log_output}" "${expected_hex}")
    sr_assert_directory_file_count("${case_dir}" 1)
endfunction()

set(type_field "[type=CHILDSTDOUT]")
set(size_field "[payloadByteCount=3]")

# Inline payloads and automatic LF between unterminated events.
check_txt_pattern(
    pattern-inline
    "type+s"
    "${type_field} ABC\n${type_field} DEF"
)

# Field order and adjacent metadata fields without implicit separators.
check_txt_pattern(
    pattern-order
    "payloadByteCount+type+lf"
    "${size_field}${type_field}\nABC\n${size_field}${type_field}\nDEF"
)

# Case-insensitive lookup must preserve canonical metadata field names.
check_txt_pattern(
    pattern-duplicate
    "TYPE+S+type+s"
    "${type_field} ${type_field} ABC\n${type_field} ${type_field} DEF"
)

# Preserve repeated internal separators.
check_txt_pattern(
    pattern-repeated-separators
    "type+s+s+payloadByteCount+s"
    "${type_field}  ${size_field} ABC\n${type_field}  ${size_field} DEF"
)

# Rule 2 - Omit unavailable leading fields and preceding internal separators.
check_txt_pattern(
    pattern-unavailable-field
    "severity+s+type+lf"
    "${type_field}\nABC\n${type_field}\nDEF"
)

# Rule 4 - Omit unavailable trailing fields and preserve the original suffix.
check_txt_pattern(
    pattern-unavailable-last-field
    "type+s+severity+lf"
    "${type_field}\nABC\n${type_field}\nDEF"
)

# Omit internal separators before multiple unavailable trailing fields.
check_txt_pattern(
    pattern-unavailable-trailing-fields
    "type+s+s+severity+lf+severity+s"
    "${type_field} ABC\n${type_field} DEF"
)

# Omit internal separators after the last available field even without a suffix.
check_txt_pattern(
    pattern-unavailable-last-field-no-suffix
    "type+s+severity"
    "${type_field}ABC\n${type_field}DEF"
)

# Rule 3 - Preserve only the separators immediately preceding the next supported field.
check_txt_pattern(
    pattern-unavailable-middle-field
    "type+s+s+severity+lf+payloadByteCount+s"
    "${type_field}\n${size_field} ABC\n${type_field}\n${size_field} DEF"
)

# Rule 1 - A valid pattern may contain no supported child metadata fields.
check_txt_pattern(
    pattern-severity-only
    "severity"
    "ABC\nDEF"
)

# Rule 1 - Omit all separators when no metadata fields are supported.
check_txt_pattern(
    pattern-severity-with-separators
    "lf+severity+s"
    "ABC\nDEF"
)

# Rule 1 - Automatic CRLF remains independent of an empty projection.
check_txt_pattern(
    pattern-empty-projection-crlf
    "s+crlf+severity+s+severity+s+crlf"
    "ABC\r\nDEF"
)

# Rule 2 - Preserve original leading separators, but omit all internal
# separators before the first supported metadata field.
check_txt_pattern(
    pattern-unavailable-leading-fields
    "lf+s+severity+s+s+severity+lf+type+s"
    "${type_field} ABC\n\n ${type_field} DEF"
)

# Rule 3 - Do not retain earlier separators when the next supported
# metadata field has no immediately preceding separators.
check_txt_pattern(
    pattern-unavailable-middle-field-no-separator
    "type+s+severity+payloadByteCount+s"
    "${type_field}${size_field} ABC\n${type_field}${size_field} DEF"
)

# Rule 3 - Preserve the complete separator sequence immediately
# preceding a supported field after multiple unavailable fields.
check_txt_pattern(
    pattern-unavailable-middle-fields
    "type+lf+severity+s+severity+s+s+payloadByteCount+lf"
    "${type_field}  ${size_field}\nABC\n${type_field}  ${size_field}\nDEF"
)

# Combine Rules 2, 3 and 4 with repeated supported and unsupported
# metadata fields and distinct leading, internal and trailing separators.
check_txt_pattern(
    pattern-combined-projection-rules
    "s+lf+severity+s+s+type+s+severity+lf+s+payloadByteCount+severity+s+s+type+lf+severity+s+lf"
    "${type_field}\n ${size_field}  ${type_field} \nABC\n \n${type_field}\n ${size_field}  ${type_field} \nDEF"
)

# Suppress the entire leading separator sequence on the first block.
check_txt_pattern(
    pattern-leading-space-lf
    "s+lf+type+s"
    "${type_field} ABC\n \n${type_field} DEF"
)

check_txt_pattern(
    pattern-leading-lf-space
    "lf+s+type+s"
    "${type_field} ABC\n\n ${type_field} DEF"
)

# Multiple header lines and automatic CRLF between unterminated events.
check_txt_pattern(
    pattern-crlf
    "crlf+type+crlf+payloadByteCount+crlf"
    "${type_field}\r\n${size_field}\r\nABC\r\n\r\n${type_field}\r\n${size_field}\r\nDEF"
)

# Preserve existing LF bytes, including consecutive LF bytes.
set(payload_prefix "${SR_TEST_ROOT}/payload-prefix.bin")
set(payload_suffix "${SR_TEST_ROOT}/payload-suffix.bin")

sr_write_lf_terminated_fixture("${payload_prefix}" "A\n")
file(WRITE "${payload_suffix}" "B")
sr_concat_files("${pattern_payload}" "${payload_prefix}" "${payload_suffix}")
sr_assert_file_hex("${pattern_payload}" "410a0a42")
sr_write_type_emitter_cmd(
    "${pattern_child}"
    "${pattern_payload}"
    stdout
)

check_txt_pattern(
    pattern-existing-lf
    "type+crlf"
    "${type_field}\r\nA\n${type_field}\r\n\n${type_field}\r\nB"
)

# Preserve an existing CRLF at the end of a child event.
sr_write_crlf_terminated_fixture("${payload_prefix}" "A")
sr_concat_files("${pattern_payload}" "${payload_prefix}" "${payload_suffix}")
sr_assert_file_hex("${pattern_payload}" "410d0a42")
sr_write_type_emitter_cmd(
    "${pattern_child}"
    "${pattern_payload}"
    stdout
)

check_txt_pattern(
    pattern-existing-crlf
    "type+crlf"
    "${type_field}\r\nA\r\n${type_field}\r\nB"
)

# Verify the independent ChildStderr pattern configuration.
set(stderr_dir "${SR_TEST_ROOT}/pattern-stderr")
set(stderr_id "ctest-pattern-stderr")
set(stderr_output "${SR_TEST_ROOT}/pattern-stderr-parent.bin")
set(stderr_log "${stderr_dir}/${stderr_id}_stderr_child_success.log")

file(WRITE "${pattern_payload}" "ABCDEF")
sr_write_type_emitter_cmd(
    "${pattern_child}"
    "${pattern_payload}"
    stderr
)

sr_run(pattern_stderr ERROR_FILE "${stderr_output}" ARGS
    --id-base "${stderr_id}"
    --txt-header-pattern "lf+severity+s+type+s+s+severity+lf+payloadByteCount+s"
    --stdout-emit never
    --stderr-emit-child stream
    --stderr-dir-child "${stderr_dir}"
    --stderr-child-event-framing lf
    --stderr-child-event-newline-max-bytes 3
    "${pattern_child}"
)

set(stderr_header "[type=CHILDSTDERR]\n[payloadByteCount=3] ")
string(HEX "${stderr_header}ABC\n\n${stderr_header}DEF" stderr_expected_hex)

sr_assert_exit(pattern_stderr 0)
sr_assert_stdout_empty(pattern_stderr)
sr_assert_file_hex("${stderr_output}" "${stderr_expected_hex}")
sr_assert_file_hex("${stderr_log}" "${stderr_expected_hex}")
sr_assert_directory_file_count("${stderr_dir}" 1)

# Verify diagnostic presentation and automatic diagnostic line endings.
foreach(newline_token IN ITEMS lf crlf)
    set(diag_dir "${SR_TEST_ROOT}/pattern-diagnostic-${newline_token}")
    set(diag_id "ctest-pattern-diagnostic-${newline_token}")
    set(diag_output "${SR_TEST_ROOT}/pattern-diagnostic-${newline_token}-parent.bin")
    set(diag_log "${diag_dir}/${diag_id}_stderr_sr_success.log")

    sr_run(pattern_diag ERROR_FILE "${diag_output}" ARGS
        --debug
        --id-base "${diag_id}"
        --txt-header-pattern "${newline_token}+type+s+severity+s"
        --stdout-emit never
        --stderr-emit-sr stream
        --stderr-dir-sr "${diag_dir}"
        "${SR_OK}"
    )

    sr_assert_exit(pattern_diag 0)
    sr_assert_stdout_empty(pattern_diag)
    sr_assert_file_not_empty("${diag_output}")
    sr_assert_files_equal_bytes("${diag_output}" "${diag_log}")

    file(READ "${diag_output}" diag_hex HEX)

    string(HEX "[type=SRDIAGEVENT] [severity=" diag_prefix_hex)
    string(FIND "${diag_hex}" "${diag_prefix_hex}" diag_prefix_position)

    if(NOT diag_prefix_position EQUAL 0)
        message(FATAL_ERROR
            "Expected diagnostic header without leading separators: ${diag_output}"
        )
    endif()

    if(newline_token STREQUAL "crlf")
        set(expected_newline_hex "0d0a")
    else()
        set(expected_newline_hex "0a")
    endif()

    if(NOT diag_hex MATCHES "${expected_newline_hex}$")
        message(FATAL_ERROR
            "Unexpected diagnostic payload line ending: ${diag_output}"
        )
    endif()

    if(newline_token STREQUAL "lf" AND diag_hex MATCHES "0d0a$")
        message(FATAL_ERROR
            "Unexpected CRLF in LF diagnostic presentation: ${diag_output}"
        )
    endif()

    sr_assert_file_contains("${diag_output}" "[severity=INFO]")
    sr_assert_file_contains("${diag_output}" "[severity=DEBUG]")
    sr_assert_directory_file_count("${diag_dir}" 1)
endforeach()

# Verify that chunk framing preserves a single header for a continuous
# block spanning multiple underlying read chunks.
set(chunk_dir "${SR_TEST_ROOT}/pattern-chunk")
set(chunk_id "ctest-pattern-chunk")
set(chunk_output "${SR_TEST_ROOT}/pattern-chunk-parent.bin")
set(chunk_log "${chunk_dir}/${chunk_id}_stdout_success.log")

string(REPEAT "0123456789ABCDEF" 8192 chunk_payload)
file(WRITE "${pattern_payload}" "${chunk_payload}")
sr_write_type_emitter_cmd(
    "${pattern_child}"
    "${pattern_payload}"
    stdout
)

sr_run(pattern_chunk OUTPUT_FILE "${chunk_output}" ARGS
    --id-base "${chunk_id}"
    --txt-header-pattern "lf+type+s"
    --stdout-dir "${chunk_dir}"
    --stdout-emit stream
    --stderr-emit never
    --stdout-event-framing chunk
    "${pattern_child}"
)

string(HEX "[type=CHILDSTDOUT] ${chunk_payload}" chunk_expected_hex)

sr_assert_exit(pattern_chunk 0)
sr_assert_file_hex("${chunk_output}" "${chunk_expected_hex}")
sr_assert_file_hex("${chunk_log}" "${chunk_expected_hex}")
sr_assert_directory_file_count("${chunk_dir}" 1)

# Verify metadata formatting with deterministic values and dynamic fields.
set(metadata_dir "${SR_TEST_ROOT}/pattern-metadata")
set(metadata_id "ctest-pattern-metadata")
set(metadata_output "${SR_TEST_ROOT}/pattern-metadata-parent.bin")
set(metadata_log "${metadata_dir}/${metadata_id}_stdout_success.log")

sr_run(pattern_metadata OUTPUT_FILE "${metadata_output}" ARGS
    --id-base "${metadata_id}"
    --txt-header-pattern "executionId+s+phase+s+phaseOrderNo+s+eventOrderNo+s+tsUtc+s+payloadDropped+s+payloadByteCount+s+parsingToken+s+type+lf"
    --stdout-dir "${metadata_dir}"
    --stdout-emit stream
    --stderr-emit never
    --stdout-event-framing lf
    "${SR_STDOUT_CMD}"
)

sr_assert_exit(pattern_metadata 0)
sr_assert_files_equal_bytes("${metadata_output}" "${metadata_log}")

file(READ "${metadata_output}" metadata_text)

string(REGEX MATCH
    "^\\[executionId=${metadata_id}\\] \\[phase=RUNTIME\\] \\[phaseOrderNo=[0-9]+\\] \\[eventOrderNo=[0-9]+\\] \\[tsUtc=[0-9TZ:.-]+\\] \\[payloadDropped=FALSE\\] \\[payloadByteCount=[1-9][0-9]*\\] \\[parsingToken=[0-9a-f]+\\] \\[type=CHILDSTDOUT\\]"
    metadata_header
    "${metadata_text}"
)

if(metadata_header STREQUAL "")
    message(FATAL_ERROR
        "Unexpected custom metadata header:\n${metadata_text}"
    )
endif()

sr_assert_file_occurrence_count(
    "${metadata_output}"
    "${SR_TEST_CHILD_STDOUT_MARKER}"
    1
)

# An empty child stream must not produce a standalone child header.
set(empty_dir "${SR_TEST_ROOT}/pattern-empty")
set(empty_id "ctest-pattern-empty")
set(empty_output "${SR_TEST_ROOT}/pattern-empty-parent.bin")
set(empty_log "${empty_dir}/${empty_id}_stdout_success.log")

sr_run(pattern_empty OUTPUT_FILE "${empty_output}" ARGS
    --id-base "${empty_id}"
    --txt-header-pattern "lf+type+s+lf"
    --stdout-dir "${empty_dir}"
    --stdout-emit stream
    --stderr-emit never
    -c "exit /b 0"
)

sr_assert_exit(pattern_empty 0)
sr_assert_file_hex("${empty_output}" "")
sr_assert_file_hex("${empty_log}" "")

# Verify event-type-specific projection across all three event types
# within the same Headered presentation.
set(combined_dir "${SR_TEST_ROOT}/pattern-combined")
set(combined_id "ctest-pattern-combined")
set(combined_output "${SR_TEST_ROOT}/pattern-combined-parent.bin")
set(combined_log "${combined_dir}/${combined_id}_stderr_incl_stdout_success.log")

sr_run(pattern_combined ERROR_FILE "${combined_output}" ARGS
    --id-base "${combined_id}"
    --txt-header-pattern "lf+severity+s+type+s+s+severity+lf+type+s+severity+s"
    --debug
    --stdout-emit never
    --stderr-emit-incl-stdout stream
    --stderr-dir-incl-stdout "${combined_dir}"
    "${SR_BOTH_CMD}"
)

sr_assert_exit(pattern_combined 0)
sr_assert_stdout_empty(pattern_combined)
sr_assert_files_equal_bytes("${combined_output}" "${combined_log}")

sr_assert_file_contains(
    "${combined_output}"
    "[type=CHILDSTDOUT]\n[type=CHILDSTDOUT] ${SR_TEST_CHILD_STDOUT_MARKER}"
)
sr_assert_file_contains(
    "${combined_output}"
    "[type=CHILDSTDERR]\n[type=CHILDSTDERR] ${SR_TEST_CHILD_STDERR_MARKER}"
)
sr_assert_file_contains(
    "${combined_output}"
    "[severity=INFO] [type=SRDIAGEVENT]  [severity=INFO]\n[type=SRDIAGEVENT] [severity=INFO] "
)
sr_assert_file_contains(
    "${combined_output}"
    "[severity=DEBUG] [type=SRDIAGEVENT]  [severity=DEBUG]\n[type=SRDIAGEVENT] [severity=DEBUG] "
)

sr_assert_file_occurrence_count(
    "${combined_output}"
    "${SR_TEST_CHILD_STDOUT_MARKER}"
    1
)
sr_assert_file_occurrence_count(
    "${combined_output}"
    "${SR_TEST_CHILD_STDERR_MARKER}"
    1
)

# Verify empty child header projections within combined Headered output.
# Use unterminated child payloads to exercise automatic newline insertion
# even when the projected header contains no metadata or separators.
set(combined_empty_dir "${SR_TEST_ROOT}/pattern-combined-empty")
set(combined_empty_id "ctest-pattern-combined-empty")
set(combined_empty_output "${SR_TEST_ROOT}/pattern-combined-empty-parent.bin")
set(combined_empty_txt "${combined_empty_dir}/${combined_empty_id}_stderr_incl_stdout_success.log")
set(combined_empty_jsonl "${combined_empty_dir}/${combined_empty_id}_stderr_incl_stdout_success.jsonl")
set(combined_empty_child "${SR_TEST_ROOT}/pattern-combined-empty-child.cmd")

file(WRITE "${SR_TEST_ROOT}/combined-empty-stdout.bin" "ABCDEF")
file(WRITE "${SR_TEST_ROOT}/combined-empty-stderr.bin" "UVWXYZ")
file(WRITE
    "${combined_empty_child}"
    "@echo off\r\ntype \"%~dp0combined-empty-stdout.bin\"\r\ntype \"%~dp0combined-empty-stderr.bin\" 1>&2\r\nexit /b 0\r\n"
)

sr_run(pattern_combined_empty ERROR_FILE "${combined_empty_output}" ARGS
    --id-base "${combined_empty_id}"
    --txt-header-pattern "lf+severity+s"
    --debug
    --stdout-emit never
    --stderr-emit-incl-stdout stream
    --stderr-dir-incl-stdout "${combined_empty_dir}"
    --stderr-dir-incl-stdout-jsonl "${combined_empty_dir}"
    --jsonl-payload-representation text
    --stdout-event-framing lf
    --stdout-event-newline-max-bytes 3
    --stderr-child-event-framing lf
    --stderr-child-event-newline-max-bytes 3
    "${combined_empty_child}"
)

sr_assert_exit(pattern_combined_empty 0)
sr_assert_stdout_empty(pattern_combined_empty)
sr_assert_directory_file_count("${combined_empty_dir}" 2)

# Validate the child event sequences independently of the TXT presentation.
sr_assert_jsonl_text_event_sequence(
    "${combined_empty_jsonl}"
    "ChildStdout"
    "ABC"
    "DEF"
)
sr_assert_jsonl_text_event_sequence(
    "${combined_empty_jsonl}"
    "ChildStderr"
    "UVW"
    "XYZ"
)

# Reconstruct the expected TXT bytes from JSONL records in their actual order.
# Do not assume a deterministic ordering between the independent child
# streams and diagnostics, or require all possible event-type transitions.
file(STRINGS "${combined_empty_jsonl}" combined_empty_records ENCODING UTF-8)
set(combined_empty_expected "")
set(first_block TRUE)
set(at_line_start TRUE)
set(seen_diagnostic FALSE)
set(seen_stdout FALSE)
set(seen_stderr FALSE)

foreach(record IN LISTS combined_empty_records)
    string(JSON event_type GET "${record}" type)
    string(JSON payload GET "${record}" payloadText)
    string(JSON payload_representation GET "${record}" payloadRepresentation)
    string(JSON payload_dropped GET "${record}" payloadDropped)

    if(NOT payload_representation STREQUAL "text" OR payload_dropped)
        message(FATAL_ERROR "Unexpected payload representation or dropped payload: ${record}")
    endif()

    # All events require a new block with the selected LF framing.
    # Automatic newline insertion is independent of header projection.
    if(NOT at_line_start)
        string(APPEND combined_empty_expected "\n")
    endif()

    if(event_type STREQUAL "SrDiagEvent")
        set(seen_diagnostic TRUE)
        string(JSON severity GET "${record}" severity)
        string(TOUPPER "${severity}" severity)

        if(NOT first_block)
            string(APPEND combined_empty_expected "\n")
        endif()

        string(APPEND combined_empty_expected "[severity=${severity}] ${payload}\n")
        set(at_line_start TRUE)
    elseif(event_type STREQUAL "ChildStdout" OR event_type STREQUAL "ChildStderr")
        if(event_type STREQUAL "ChildStdout")
            set(seen_stdout TRUE)
        else()
            set(seen_stderr TRUE)
        endif()

        # Rule 1 removes the entire child header, including both separators.
        string(APPEND combined_empty_expected "${payload}")

        if(payload MATCHES "\n$")
            set(at_line_start TRUE)
        else()
            set(at_line_start FALSE)
        endif()
    else()
        message(FATAL_ERROR "Unexpected event type: ${event_type}")
    endif()

    set(first_block FALSE)
endforeach()

if(NOT seen_diagnostic OR NOT seen_stdout OR NOT seen_stderr)
    message(FATAL_ERROR "Expected all three event types in ${combined_empty_jsonl}")
endif()

string(HEX "${combined_empty_expected}" combined_empty_expected_hex)
sr_assert_file_hex("${combined_empty_output}" "${combined_empty_expected_hex}")
sr_assert_file_hex("${combined_empty_txt}" "${combined_empty_expected_hex}")

# Verify actual parsing token generation independently of TXT presentation.
# JSONL diagnostics expose PARSINGTOKEN without requiring a token themselves.
function(check_parsing_token_generation case_name expected)
    set(case_dir "${SR_TEST_ROOT}/${case_name}")
    set(case_id "ctest-${case_name}")
    set(diag_log "${case_dir}/${case_id}_stderr_sr_success.jsonl")

    sr_run(token_result ARGS
        --debug
        --id-base "${case_id}"
        --jsonl-payload-representation text
        --stderr-dir-sr-jsonl "${case_dir}"
        ${ARGN}
        "${SR_STDOUT_CMD}"
    )

    sr_assert_exit(token_result 0)
    sr_assert_file_contains("${diag_log}" "TXT_HEADER_PATTERN=")

    if(expected)
        sr_assert_file_contains("${diag_log}" "PARSINGTOKEN=")
    else()
        sr_assert_file_not_contains("${diag_log}" "PARSINGTOKEN=")
    endif()
endfunction()

# Default pattern with an enabled Headered parent target.
check_parsing_token_generation(
    token-default-parent TRUE
    --stdout-emit stream
    --stderr-emit never
)

# Custom pattern without a parsing token.
check_parsing_token_generation(
    token-custom-excluded FALSE
    --txt-header-pattern tsUtc+s
    --stdout-emit stream
    --stderr-emit never
)

# Custom pattern with a case-insensitive parsing token field.
check_parsing_token_generation(
    token-custom-included TRUE
    --txt-header-pattern PARSINGTOKEN+s
    --stdout-emit stream
    --stderr-emit never
)

# A Headered TXT log alone requires a token for the default pattern.
check_parsing_token_generation(
    token-default-file TRUE
    --stdout-dir "${SR_TEST_ROOT}/token-default-file"
    --stdout-emit never
    --stderr-emit never
)

# A custom pattern without a token also applies to persistent TXT logs.
check_parsing_token_generation(
    token-custom-file-excluded FALSE
    --txt-header-pattern tsUtc+s
    --stdout-dir "${SR_TEST_ROOT}/token-custom-file-excluded"
    --stdout-emit never
    --stderr-emit never
)

# Raw and JSONL targets do not require a token, even with the default pattern.
check_parsing_token_generation(
    token-default-raw FALSE
    --stdout-emit-raw stream
    --stderr-emit never
)

# An explicit token field does not require generation without a Headered target.
check_parsing_token_generation(
    token-custom-raw FALSE
    --txt-header-pattern parsingToken+s
    --stdout-emit-raw stream
    --stderr-emit never
)
