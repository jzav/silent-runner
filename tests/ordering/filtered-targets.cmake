include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Verifies that event filtering preserves event identity and relative timeline ordering.")

set(log_dir "${SR_TEST_ROOT}/logs")
set(execution_id "ctest-ordering-filtered-targets")
set(reference_log "${log_dir}/${execution_id}_stderr_incl_stdout_success.jsonl")
set(child_cmd "${SR_TEST_ROOT}/filtered-targets.cmd")

file(WRITE "${child_cmd}"
    "@echo off\r\n"
    "echo ORDER_STDOUT_ONE\r\n"
    "echo ORDER_STDERR_ONE 1>&2\r\n"
    "echo ORDER_STDOUT_TWO\r\n"
    "echo ORDER_STDERR_TWO 1>&2\r\n"
    "echo ORDER_STDOUT_THREE\r\n"
    "echo ORDER_STDERR_THREE 1>&2\r\n"
    "exit /b 0\r\n"
)

sr_run(r ARGS
    --debug
    --id-base "${execution_id}"
    --stdout-emit stream
    --stderr-emit stream
    --stdout-dir "${log_dir}"
    --stdout-dir-jsonl "${log_dir}"
    --stderr-dir "${log_dir}"
    --stderr-dir-jsonl "${log_dir}"
    --stderr-dir-child "${log_dir}"
    --stderr-dir-child-jsonl "${log_dir}"
    --stderr-dir-sr "${log_dir}"
    --stderr-dir-sr-jsonl "${log_dir}"
    --stderr-dir-incl-stdout-jsonl "${log_dir}"
    --stdout-event-framing lf
    --stderr-child-event-framing lf
    --jsonl-payload-representation text
    "${child_cmd}"
)

sr_assert_exit(r 0)
sr_assert_file_not_empty("${reference_log}")

# Establish the reference ordering from the combined JSONL target.
sr_extract_jsonl_event_keys("${reference_log}" "ALL" reference_keys)
sr_assert_event_keys_strictly_increasing(
    "${reference_keys}"
    "combined JSONL reference"
)

set(expected_stdout_keys)
set(expected_stderr_child_keys)
set(expected_stderr_sr_keys)
set(expected_stderr_keys)

file(STRINGS "${reference_log}" records ENCODING UTF-8)

# Project the reference sequence onto each event filter.
# Append keys in record order without sorting or renumbering.
foreach(record IN LISTS records)
    if("${record}" STREQUAL "")
        continue()
    endif()

    string(JSON payload_type GET "${record}" type)
    string(JSON phase_order_no GET "${record}" phaseOrderNo)
    string(JSON event_order_no GET "${record}" eventOrderNo)
    set(event_key "${phase_order_no}:${event_order_no}")

    if(payload_type STREQUAL "ChildStdout")
        list(APPEND expected_stdout_keys "${event_key}")
    elseif(payload_type STREQUAL "ChildStderr")
        list(APPEND expected_stderr_child_keys "${event_key}")
        list(APPEND expected_stderr_keys "${event_key}")
    elseif(payload_type STREQUAL "SrDiagEvent")
        list(APPEND expected_stderr_sr_keys "${event_key}")
        list(APPEND expected_stderr_keys "${event_key}")
    else()
        message(FATAL_ERROR "Unexpected reference event type: ${record}")
    endif()
endforeach()

# Require all event types to be represented in the reference.
list(LENGTH expected_stdout_keys stdout_count)
list(LENGTH expected_stderr_child_keys stderr_child_count)

if(NOT stdout_count EQUAL 3 OR NOT stderr_child_count EQUAL 3)
    message(FATAL_ERROR
        "Expected three events from each child stream.\n"
        "ChildStdout: ${stdout_count}\n"
        "ChildStderr: ${stderr_child_count}"
    )
endif()

if(NOT expected_stderr_sr_keys)
    message(FATAL_ERROR "Expected SilentRunner diagnostic events.")
endif()

# Compare all records from each filtered target, not just records
# of the expected type, so unexpected events also cause failure.
foreach(target IN ITEMS stdout stderr_child stderr_sr stderr)
    set(txt_log "${log_dir}/${execution_id}_${target}_success.log")
    set(jsonl_log "${log_dir}/${execution_id}_${target}_success.jsonl")
    set(expected_keys "${expected_${target}_keys}")

    sr_assert_file_not_empty("${txt_log}")
    sr_assert_file_not_empty("${jsonl_log}")

    file(READ "${txt_log}" txt_text)

    sr_extract_txt_event_keys(
        "${txt_text}" "ALL" "${target} TXT log" txt_keys
    )
    sr_extract_jsonl_event_keys(
        "${jsonl_log}" "ALL" jsonl_keys
    )

    sr_assert_event_key_sequences_equal(
        "${txt_keys}"
        "${expected_keys}"
        "${target} TXT filter projection"
    )
    sr_assert_event_key_sequences_equal(
        "${jsonl_keys}"
        "${expected_keys}"
        "${target} JSONL filter projection"
    )
endforeach()

# Verify independent parent stdout/stderr filter projections.
sr_extract_txt_event_keys(
    "${r_STDOUT}" "ALL" "parent stdout" parent_stdout_keys
)
sr_extract_txt_event_keys(
    "${r_STDERR}" "ALL" "parent stderr" parent_stderr_keys
)

sr_assert_event_key_sequences_equal(
    "${parent_stdout_keys}"
    "${expected_stdout_keys}"
    "parent stdout filter projection"
)
sr_assert_event_key_sequences_equal(
    "${parent_stderr_keys}"
    "${expected_stderr_keys}"
    "parent stderr filter projection"
)

sr_assert_directory_file_count("${log_dir}" 9)
