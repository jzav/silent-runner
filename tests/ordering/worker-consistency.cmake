include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Verifies consistent event ordering across ParentEmit and FileSink worker outputs.")

set(log_dir "${SR_TEST_ROOT}/logs")
set(execution_id "ctest-ordering-worker-consistency")
set(parent_output "${SR_TEST_ROOT}/parent-stderr.bin")
set(txt_log "${log_dir}/${execution_id}_stderr_incl_stdout_success.log")
set(jsonl_log "${log_dir}/${execution_id}_stderr_incl_stdout_success.jsonl")
set(child_cmd "${SR_TEST_ROOT}/worker-consistency.cmd")

file(WRITE "${child_cmd}"
    "@echo off\r\n"
    "echo ORDER_STDOUT_ONE\r\n"
    "echo ORDER_STDERR_ONE 1>&2\r\n"
    "echo ORDER_STDOUT_TWO\r\n"
    "echo ORDER_STDERR_TWO 1>&2\r\n"
    "exit /b 0\r\n"
)

sr_run(r ERROR_FILE "${parent_output}" ARGS
    --debug
    --id-base "${execution_id}"
    --stdout-emit never
    --stderr-emit-incl-stdout stream
    --stderr-dir-incl-stdout "${log_dir}"
    --stderr-dir-incl-stdout-jsonl "${log_dir}"
    --stdout-event-framing lf
    --stderr-child-event-framing lf
    --jsonl-payload-representation text
    "${child_cmd}"
)

sr_assert_exit(r 0)
sr_assert_stdout_empty(r)
sr_assert_file_not_empty("${parent_output}")
sr_assert_file_not_empty("${txt_log}")
sr_assert_file_not_empty("${jsonl_log}")

file(READ "${parent_output}" parent_text)
file(READ "${txt_log}" txt_text)

# Compare complete event key sequences from the same execution.
# The shared assertion also checks strict ordering in both sequences.
sr_extract_txt_event_keys(
    "${parent_text}" "ALL" "ParentEmit combined output" parent_keys
)
sr_extract_txt_event_keys(
    "${txt_text}" "ALL" "FileSink combined TXT log" txt_keys
)
sr_extract_jsonl_event_keys(
    "${jsonl_log}" "ALL" jsonl_keys
)

sr_assert_event_key_sequences_equal(
    "${parent_keys}"
    "${txt_keys}"
    "ParentEmit and FileSink TXT ordering"
)
sr_assert_event_key_sequences_equal(
    "${parent_keys}"
    "${jsonl_keys}"
    "ParentEmit and FileSink JSONL ordering"
)

# Verify that each event type is represented consistently.
# Do not assume a deterministic order between independent producers.
foreach(payload_type IN ITEMS ChildStdout ChildStderr SrDiagEvent)
    sr_extract_txt_event_keys(
        "${parent_text}" "${payload_type}" "ParentEmit" parent_type_keys
    )
    sr_extract_txt_event_keys(
        "${txt_text}" "${payload_type}" "FileSink TXT" txt_type_keys
    )
    sr_extract_jsonl_event_keys(
        "${jsonl_log}" "${payload_type}" jsonl_type_keys
    )

    sr_assert_event_key_sequences_equal(
        "${parent_type_keys}"
        "${txt_type_keys}"
        "${payload_type}: ParentEmit and FileSink TXT"
    )
    sr_assert_event_key_sequences_equal(
        "${parent_type_keys}"
        "${jsonl_type_keys}"
        "${payload_type}: ParentEmit and FileSink JSONL"
    )

    if(NOT payload_type STREQUAL "SrDiagEvent")
        list(LENGTH parent_type_keys event_count)
        if(NOT event_count EQUAL 2)
            message(FATAL_ERROR
                "Expected two ${payload_type} events, got ${event_count}."
            )
        endif()
    endif()
endforeach()

# Matching event keys alone do not guarantee identical TXT output.
sr_assert_files_equal_bytes("${parent_output}" "${txt_log}")

sr_assert_directory_file_count("${log_dir}" 2)
