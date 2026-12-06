include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Verifies consistent timeline ordering under concurrent child output and diagnostic event production.")

set(child_cmd "${SR_TEST_ROOT}/concurrent-producers.cmd")
set(events_per_stream 256)

# Produce a burst of alternating stdout and stderr lines.
# Independent reader threads and lifecycle diagnostics compete
# for timeline routing without a prescribed cross-pipe order.
file(WRITE "${child_cmd}"
    "@echo off\r\n"
    "for /L %%I in (1,1,${events_per_stream}) do (\r\n"
    "    echo ORDER_CONCURRENT_STDOUT_%%I\r\n"
    "    echo ORDER_CONCURRENT_STDERR_%%I 1>&2\r\n"
    ")\r\n"
    "exit /b 0\r\n"
)

foreach(diagnostic_level IN ITEMS debug verbose)
    set(log_dir "${SR_TEST_ROOT}/logs-${diagnostic_level}")
    set(execution_id "ctest-ordering-concurrent-${diagnostic_level}")
    set(parent_output "${SR_TEST_ROOT}/parent-${diagnostic_level}.bin")
    set(txt_log "${log_dir}/${execution_id}_stderr_incl_stdout_success.log")
    set(jsonl_log "${log_dir}/${execution_id}_stderr_incl_stdout_success.jsonl")

    sr_run(r ERROR_FILE "${parent_output}" ARGS
        --${diagnostic_level}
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

    # Verify the complete timeline ordering across both workers.
    sr_extract_txt_event_keys(
        "${parent_text}" "ALL" "${diagnostic_level} ParentEmit" parent_keys
    )
    sr_extract_txt_event_keys(
        "${txt_text}" "ALL" "${diagnostic_level} FileSink TXT" txt_keys
    )
    sr_extract_jsonl_event_keys(
        "${jsonl_log}" "ALL" jsonl_keys
    )

    sr_assert_event_key_sequences_equal(
        "${parent_keys}"
        "${txt_keys}"
        "${diagnostic_level}: ParentEmit and FileSink TXT ordering"
    )
    sr_assert_event_key_sequences_equal(
        "${parent_keys}"
        "${jsonl_keys}"
        "${diagnostic_level}: ParentEmit and FileSink JSONL ordering"
    )

    # Verify identity and ordering independently for each event type.
    foreach(payload_type IN ITEMS ChildStdout ChildStderr SrDiagEvent)
        sr_extract_txt_event_keys(
            "${parent_text}" "${payload_type}" "${diagnostic_level} ParentEmit" parent_type_keys
        )
        sr_extract_txt_event_keys(
            "${txt_text}" "${payload_type}" "${diagnostic_level} FileSink TXT" txt_type_keys
        )
        sr_extract_jsonl_event_keys(
            "${jsonl_log}" "${payload_type}" jsonl_type_keys
        )

        sr_assert_event_key_sequences_equal(
            "${parent_type_keys}"
            "${txt_type_keys}"
            "${diagnostic_level}/${payload_type}: ParentEmit and FileSink TXT"
        )
        sr_assert_event_key_sequences_equal(
            "${parent_type_keys}"
            "${jsonl_type_keys}"
            "${diagnostic_level}/${payload_type}: ParentEmit and FileSink JSONL"
        )

        if(NOT payload_type STREQUAL "SrDiagEvent")
            list(LENGTH parent_type_keys event_count)

            if(NOT event_count EQUAL events_per_stream)
                message(FATAL_ERROR
                    "Unexpected ${payload_type} event count under --${diagnostic_level}.\n"
                    "Expected: ${events_per_stream}\n"
                    "Actual:   ${event_count}"
                )
            endif()
        endif()
    endforeach()

    # Both Headered TXT destinations must also be byte-identical.
    sr_assert_files_equal_bytes("${parent_output}" "${txt_log}")

    sr_assert_directory_file_count("${log_dir}" 2)
endforeach()
