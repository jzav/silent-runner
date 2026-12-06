include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Validates strictly increasing event keys across all event types and lifecycle phases.")

set(log_dir "${SR_TEST_ROOT}/logs")
set(execution_id "ctest-ordering-event-identity")
set(expected_log "${log_dir}/${execution_id}_stderr_incl_stdout_success.jsonl")
set(child_cmd "${SR_TEST_ROOT}/event-identity.cmd")

file(WRITE "${child_cmd}"
    "@echo off\r\n"
    "echo ORDER_STDOUT_ONE\r\n"
    "echo ORDER_STDERR_ONE 1>&2\r\n"
    "echo ORDER_STDOUT_TWO\r\n"
    "echo ORDER_STDERR_TWO 1>&2\r\n"
    "exit /b 0\r\n"
)

sr_run(r ARGS
    --debug
    --id-base "${execution_id}"
    --stdout-emit never
    --stderr-emit never
    --stderr-dir-incl-stdout-jsonl "${log_dir}"
    --stdout-event-framing lf
    --stderr-child-event-framing lf
    --jsonl-payload-representation text
    "${child_cmd}"
)

sr_assert_exit(r 0)
sr_assert_file_not_empty("${expected_log}")

# Validate the global event ordering before examining individual event types.
sr_extract_jsonl_event_keys("${expected_log}" "ALL" event_keys)
sr_assert_event_keys_strictly_increasing(
    "${event_keys}"
    "combined JSONL execution timeline"
)

file(STRINGS "${expected_log}" records ENCODING UTF-8)

set(stdout_count 0)
set(stderr_count 0)
set(prepare_diag_count 0)
set(runtime_diag_count 0)

foreach(record IN LISTS records)
    if("${record}" STREQUAL "")
        continue()
    endif()

    string(JSON payload_type GET "${record}" type)
    string(JSON record_execution_id GET "${record}" executionId)
    string(JSON phase GET "${record}" phase)
    string(JSON phase_order_no GET "${record}" phaseOrderNo)

    if(NOT record_execution_id STREQUAL execution_id)
        message(FATAL_ERROR
            "Unexpected execution ID in combined JSONL log.\n"
            "Record: ${record}"
        )
    endif()

    # Verify the semantic mapping between phase names and phase order numbers.
    if(phase STREQUAL "prepare")
        if(NOT phase_order_no EQUAL 1)
            message(FATAL_ERROR "Invalid Prepare phaseOrderNo: ${record}")
        endif()
    elseif(phase STREQUAL "runtime")
        if(NOT phase_order_no EQUAL 2)
            message(FATAL_ERROR "Invalid Runtime phaseOrderNo: ${record}")
        endif()
    else()
        message(FATAL_ERROR "Unexpected lifecycle phase: ${record}")
    endif()

    if(payload_type STREQUAL "SrDiagEvent")
        if(phase STREQUAL "prepare")
            math(EXPR prepare_diag_count "${prepare_diag_count} + 1")
        else()
            math(EXPR runtime_diag_count "${runtime_diag_count} + 1")
        endif()
    elseif(payload_type STREQUAL "ChildStdout"
        OR payload_type STREQUAL "ChildStderr")
        if(NOT phase STREQUAL "runtime")
            message(FATAL_ERROR "Child event outside Runtime: ${record}")
        endif()

        if(payload_type STREQUAL "ChildStdout")
            math(EXPR stdout_count "${stdout_count} + 1")
        else()
            math(EXPR stderr_count "${stderr_count} + 1")
        endif()
    else()
        message(FATAL_ERROR "Unexpected JSONL event type: ${record}")
    endif()
endforeach()

# Require actual coverage of all three event types and both lifecycle phases.
if(NOT stdout_count EQUAL 2 OR NOT stderr_count EQUAL 2)
    message(FATAL_ERROR
        "Expected exactly two events from each child stream.\n"
        "ChildStdout: ${stdout_count}\n"
        "ChildStderr: ${stderr_count}"
    )
endif()

if(prepare_diag_count EQUAL 0 OR runtime_diag_count EQUAL 0)
    message(FATAL_ERROR
        "Expected SilentRunner diagnostics in both lifecycle phases.\n"
        "Prepare: ${prepare_diag_count}\n"
        "Runtime: ${runtime_diag_count}"
    )
endif()

# Ensure that every record participated in the global ordering assertion.
math(EXPR expected_key_count
    "${stdout_count} + ${stderr_count} + ${prepare_diag_count} + ${runtime_diag_count}"
)
list(LENGTH event_keys actual_key_count)

if(NOT actual_key_count EQUAL expected_key_count)
    message(FATAL_ERROR
        "Unexpected event key count.\n"
        "Expected: ${expected_key_count}\n"
        "Actual:   ${actual_key_count}"
    )
endif()

sr_assert_directory_file_count("${log_dir}" 1)
