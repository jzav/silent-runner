include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Verifies child payload integrity and per-stream ordering across Headered, JSONL, and Raw outputs.")

set(events_per_stream 128)
set(child_cmd "${SR_TEST_ROOT}/payload-integrity.cmd")
set(stdout_fixture "${SR_TEST_ROOT}/expected-stdout.bin")
set(stderr_fixture "${SR_TEST_ROOT}/expected-stderr.bin")

set(expected_stdout_payloads)
set(expected_stderr_payloads)
set(expected_stdout_text "")
set(expected_stderr_text "")

# Construct independent reference payloads in their original stream order.
foreach(event_no RANGE 1 ${events_per_stream})
    set(stdout_payload "ORDER_PAYLOAD_STDOUT_${event_no}\r\n")
    set(stderr_payload "ORDER_PAYLOAD_STDERR_${event_no}\r\n")

    list(APPEND expected_stdout_payloads "${stdout_payload}")
    list(APPEND expected_stderr_payloads "${stderr_payload}")

    string(APPEND expected_stdout_text "${stdout_payload}")
    string(APPEND expected_stderr_text "${stderr_payload}")
endforeach()

# Normalize fixture line endings independently of the host platform.
string(REPLACE "\r\n" "\n" stdout_fixture_content "${expected_stdout_text}")
string(REPLACE "\r\n" "\n" stderr_fixture_content "${expected_stderr_text}")

file(WRITE "${stdout_fixture}.sr-stage" "${stdout_fixture_content}")
file(WRITE "${stderr_fixture}.sr-stage" "${stderr_fixture_content}")

configure_file("${stdout_fixture}.sr-stage" "${stdout_fixture}" @ONLY NEWLINE_STYLE CRLF)
configure_file("${stderr_fixture}.sr-stage" "${stderr_fixture}" @ONLY NEWLINE_STYLE CRLF)

file(REMOVE "${stdout_fixture}.sr-stage" "${stderr_fixture}.sr-stage")

# Generate both streams independently of the reference files.
# Place stderr redirection before echo to avoid trailing payload spaces.
file(WRITE "${child_cmd}"
    "@echo off\r\n"
    "for /L %%I in (1,1,${events_per_stream}) do (\r\n"
    "    echo ORDER_PAYLOAD_STDOUT_%%I\r\n"
    "    1>&2 echo ORDER_PAYLOAD_STDERR_%%I\r\n"
    ")\r\n"
    "exit /b 0\r\n"
)

# Validate the ordered payload sequence of a child-only Headered TXT output.
# Remove only the canonical event headers, preserving the payload order.
function(assert_headered_payload_sequence path payload_type expected_text)
    sr_assert_file_not_empty("${path}")
    file(READ "${path}" actual_text)

    string(REGEX MATCHALL
        "(^|\n)\\[type=${payload_type}\\][^\n]*\n"
        headers
        "${actual_text}"
    )

    list(LENGTH headers header_count)

    if(NOT header_count EQUAL events_per_stream)
        message(FATAL_ERROR
            "Unexpected ${payload_type} header count in ${path}.\n"
            "Expected: ${events_per_stream}\n"
            "Actual:   ${header_count}"
        )
    endif()

    string(REGEX REPLACE
        "(^|\n)\\[type=${payload_type}\\][^\n]*\n"
        "\\1"
        actual_payload
        "${actual_text}"
    )

    # CMake text reads may normalize CRLF to LF.
    # Exact original stream bytes are verified by the Raw assertions.
    string(REPLACE "\r\n" "\n" actual_payload "${actual_payload}")
    string(REPLACE "\r\n" "\n" expected_payload "${expected_text}")

    if(NOT "${actual_payload}" STREQUAL "${expected_payload}")
        message(FATAL_ERROR
            "Unexpected ${payload_type} payload sequence in ${path}.\n"
            "Expected:\n${expected_payload}\n"
            "Actual:\n${actual_payload}"
        )
    endif()
endfunction()

foreach(presentation IN ITEMS headered raw)
    set(log_dir "${SR_TEST_ROOT}/logs-${presentation}")
    set(execution_id "ctest-ordering-payload-${presentation}")
    set(parent_stdout "${SR_TEST_ROOT}/parent-stdout-${presentation}.bin")
    set(parent_stderr "${SR_TEST_ROOT}/parent-stderr-${presentation}.bin")

    set(stdout_txt_log "${log_dir}/${execution_id}_stdout_success.log")
    set(stderr_txt_log "${log_dir}/${execution_id}_stderr_child_success.log")
    set(stdout_raw_log "${log_dir}/${execution_id}_stdout_raw_success.log")
    set(stderr_raw_log "${log_dir}/${execution_id}_stderr_child_raw_success.log")
    set(combined_jsonl_log "${log_dir}/${execution_id}_stderr_incl_stdout_success.jsonl")

    if(presentation STREQUAL "headered")
        set(parent_args
            --stdout-emit stream
            --stderr-emit-child stream
        )
    else()
        set(parent_args
            --stdout-emit-raw stream
            --stderr-emit-child-raw stream
        )
    endif()

    sr_run(r
        OUTPUT_FILE "${parent_stdout}"
        ERROR_FILE "${parent_stderr}"
        ARGS
            --debug
            --id-base "${execution_id}"
            ${parent_args}
            --stdout-dir "${log_dir}"
            --stderr-dir-child "${log_dir}"
            --stdout-dir-raw "${log_dir}"
            --stderr-dir-child-raw "${log_dir}"
            --stderr-dir-incl-stdout-jsonl "${log_dir}"
            --stdout-event-framing lf
            --stderr-child-event-framing lf
            --jsonl-payload-representation text
            "${child_cmd}"
    )

    sr_assert_exit(r 0)

    # Verify persistent Headered TXT payloads against the reference.
    assert_headered_payload_sequence(
        "${stdout_txt_log}" "CHILDSTDOUT" "${expected_stdout_text}"
    )
    assert_headered_payload_sequence(
        "${stderr_txt_log}" "CHILDSTDERR" "${expected_stderr_text}"
    )

    # Verify JSONL event boundaries, payload bytes, metadata, and order.
    sr_assert_jsonl_text_event_sequence(
        "${combined_jsonl_log}"
        "ChildStdout"
        ${expected_stdout_payloads}
    )
    sr_assert_jsonl_text_event_sequence(
        "${combined_jsonl_log}"
        "ChildStderr"
        ${expected_stderr_payloads}
    )

    # Raw persistent logs must preserve the original stream bytes.
    sr_assert_files_equal_bytes("${stdout_raw_log}" "${stdout_fixture}")
    sr_assert_files_equal_bytes("${stderr_raw_log}" "${stderr_fixture}")

    if(presentation STREQUAL "headered")
        assert_headered_payload_sequence(
            "${parent_stdout}" "CHILDSTDOUT" "${expected_stdout_text}"
        )
        assert_headered_payload_sequence(
            "${parent_stderr}" "CHILDSTDERR" "${expected_stderr_text}"
        )

        sr_assert_files_equal_bytes("${parent_stdout}" "${stdout_txt_log}")
        sr_assert_files_equal_bytes("${parent_stderr}" "${stderr_txt_log}")
    else()
        sr_assert_files_equal_bytes("${parent_stdout}" "${stdout_fixture}")
        sr_assert_files_equal_bytes("${parent_stderr}" "${stderr_fixture}")
    endif()

    sr_assert_directory_file_count("${log_dir}" 5)
endforeach()
