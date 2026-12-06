include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Verifies event identity and ordering across Timeline, TXT, and JSONL parent replay.")

# Use the same deterministic LF-framed stdout fixture for all replay sources.
set(stdout_payload "${SR_TEST_ROOT}/replay-stdout.bin")
set(stdout_first "${SR_TEST_ROOT}/replay-stdout-first.bin")
set(stdout_second "${SR_TEST_ROOT}/replay-stdout-second.bin")
set(stdout_third "${SR_TEST_ROOT}/replay-stdout-third.bin")
set(stdout_cmd "${SR_TEST_ROOT}/replay-stdout.cmd")

sr_write_lf_terminated_fixture("${stdout_first}" "N4_TL_ONE")
sr_write_lf_terminated_fixture("${stdout_second}" "N4_TL_TWO")
sr_write_lf_terminated_fixture("${stdout_third}" "N4_TL_TRI")

sr_concat_files(
    "${stdout_payload}"
    "${stdout_first}"
    "${stdout_second}"
    "${stdout_third}"
)

sr_write_type_emitter_cmd(
    "${stdout_cmd}"
    "${stdout_payload}"
    stdout
)

# Stdout replay consistency.
foreach(replay_source IN ITEMS Timeline Txt Jsonl)
    string(TOLOWER "${replay_source}" source_name)
    set(log_dir "${SR_TEST_ROOT}/stdout-${source_name}")
    set(execution_id "ctest-ordering-stdout-${source_name}")

    set(source_args)

    if(replay_source STREQUAL "Timeline")
        # An explicit TXT header pattern makes Headered TXT ineligible
        # for persistent replay while retaining a reference log.
        list(APPEND source_args
            --stdout-dir "${log_dir}"
            --txt-header-pattern "type+s+phaseOrderNo+s+eventOrderNo+s+payloadByteCount+lf"
        )
        set(log_extension "log")
        set(expected_replay_path "<none>")
    elseif(replay_source STREQUAL "Txt")
        list(APPEND source_args
            --stdout-dir "${log_dir}"
        )
        set(log_extension "log")
    else()
        list(APPEND source_args
            --stdout-dir-jsonl "${log_dir}"
            --jsonl-payload-representation text
        )
        set(log_extension "jsonl")
    endif()

    set(expected_log
        "${log_dir}/${execution_id}_stdout_success.${log_extension}"
    )

    if(NOT replay_source STREQUAL "Timeline")
        set(expected_running_log
            "${log_dir}/${execution_id}_stdout_running.${log_extension}"
        )
        cmake_path(
            NATIVE_PATH expected_running_log
            NORMALIZE expected_replay_path
        )
    endif()

    sr_run(r ARGS
        --debug
        --id-base "${execution_id}"
        --stdout-event-framing lf
        --stdout-event-newline-max-bytes 64
        --stdout-emit end
        --stderr-emit-sr stream
        ${source_args}
        "${stdout_cmd}"
    )

    sr_assert_exit(r 0)
    sr_assert_file_not_empty("${expected_log}")

    # Verify the actual replay source, not just the resulting output.
    sr_assert_stderr_contains(
        r
        "PARENT-REPLAY: Replay completed with result ok using plan: "
    )
    sr_assert_stderr_contains(
        r
        "stdout={target=StdoutParent source=${replay_source} path=${expected_replay_path}}"
    )

    # Extract the complete reference sequence from the same execution.
    if(replay_source STREQUAL "Jsonl")
        sr_extract_jsonl_event_keys(
            "${expected_log}" "ALL" reference_keys
        )
    else()
        file(READ "${expected_log}" reference_text)
        sr_extract_txt_event_keys(
            "${reference_text}"
            "ALL"
            "${replay_source} stdout reference"
            reference_keys
        )
    endif()

    sr_extract_txt_event_keys(
        "${r_STDOUT}"
        "ALL"
        "${replay_source} stdout replay"
        replay_keys
    )

    sr_assert_event_key_sequences_equal(
        "${replay_keys}"
        "${reference_keys}"
        "${replay_source} stdout replay ordering"
    )

    list(LENGTH reference_keys event_count)
    if(NOT event_count EQUAL 3)
        message(FATAL_ERROR
            "Expected three stdout events for ${replay_source}, got ${event_count}."
        )
    endif()

    # Preserve the existing LF framing and payload size assertions.
    sr_assert_stdout_occurrence_count(r "[type=CHILDSTDOUT]" 3)
    sr_assert_stdout_occurrence_count(r "[payloadByteCount=10]" 3)

    # Preserve canonical TXT header validation from the original replay test.
    if(NOT replay_source STREQUAL "Timeline")
        sr_assert_stdout_txt_header(r "CHILDSTDOUT")
    endif()

    if(NOT replay_source STREQUAL "Jsonl")
        sr_assert_file_occurrence_count(
            "${expected_log}" "[type=CHILDSTDOUT]" 3
        )
        sr_assert_file_occurrence_count(
            "${expected_log}" "[payloadByteCount=10]" 3
        )
    endif()

    foreach(marker IN ITEMS N4_TL_ONE N4_TL_TWO N4_TL_TRI)
        sr_assert_stdout_occurrence_count(r "${marker}" 1)
        sr_assert_file_occurrence_count("${expected_log}" "${marker}" 1)
    endforeach()

    if(replay_source STREQUAL "Jsonl")
        sr_assert_jsonl_text_event_sequence(
            "${expected_log}"
            "ChildStdout"
            "N4_TL_ONE\n"
            "N4_TL_TWO\n"
            "N4_TL_TRI\n"
        )
    endif()

    sr_assert_directory_file_count("${log_dir}" 1)
endforeach()

# Combined replay consistency across both child streams and SR diagnostics.
# Reuse the stdout fixture from the stdout-only replay scenarios.
set(stderr_payload "${SR_TEST_ROOT}/replay-stderr.bin")
set(stderr_first "${SR_TEST_ROOT}/replay-stderr-first.bin")
set(stderr_second "${SR_TEST_ROOT}/replay-stderr-second.bin")
set(combined_cmd "${SR_TEST_ROOT}/replay-combined.cmd")

sr_write_lf_terminated_fixture("${stderr_first}" "N4_ERR_ONE")
sr_write_lf_terminated_fixture("${stderr_second}" "N4_ERR_TWO")

sr_concat_files(
    "${stderr_payload}"
    "${stderr_first}"
    "${stderr_second}"
)

file(WRITE "${combined_cmd}"
    "@echo off\r\n"
    "type \"%~dp0replay-stdout.bin\"\r\n"
    "type \"%~dp0replay-stderr.bin\" 1>&2\r\n"
    "exit /b 0\r\n"
)

foreach(replay_source IN ITEMS Timeline Txt Jsonl)
    string(TOLOWER "${replay_source}" source_name)
    set(log_dir "${SR_TEST_ROOT}/combined-${source_name}")
    set(execution_id "ctest-ordering-combined-${source_name}")

    set(source_args)

    if(replay_source STREQUAL "Timeline")
        list(APPEND source_args
            --stderr-dir-incl-stdout "${log_dir}"
            --txt-header-pattern "type+s+phaseOrderNo+s+eventOrderNo+s+payloadByteCount+lf"
        )
        set(log_extension "log")
        set(expected_replay_path "<none>")
    elseif(replay_source STREQUAL "Txt")
        list(APPEND source_args
            --stderr-dir-incl-stdout "${log_dir}"
        )
        set(log_extension "log")
    else()
        list(APPEND source_args
            --stderr-dir-incl-stdout-jsonl "${log_dir}"
            --jsonl-payload-representation text
        )
        set(log_extension "jsonl")
    endif()

    set(expected_log
        "${log_dir}/${execution_id}_stderr_incl_stdout_success.${log_extension}"
    )

    if(NOT replay_source STREQUAL "Timeline")
        set(expected_running_log
            "${log_dir}/${execution_id}_stderr_incl_stdout_running.${log_extension}"
        )
        cmake_path(
            NATIVE_PATH expected_running_log
            NORMALIZE expected_replay_path
        )
    endif()

    sr_run(r ARGS
        --debug
        --id-base "${execution_id}"
        --stdout-emit never
        --stderr-emit-incl-stdout end
        --stdout-event-framing lf
        --stdout-event-newline-max-bytes 64
        --stderr-child-event-framing lf
        --stderr-child-event-newline-max-bytes 64
        ${source_args}
        "${combined_cmd}"
    )

    sr_assert_exit(r 0)
    sr_assert_stdout_empty(r)
    sr_assert_file_not_empty("${expected_log}")

    set(replay_completed_marker
        "PARENT-REPLAY: Replay completed with result ok using plan: "
    )

    sr_assert_stderr_occurrence_count(r "${replay_completed_marker}" 1)
    sr_assert_stderr_contains(
        r
        "stderr={target=StderrSrAndChildInclStdoutParent source=${replay_source} path=${expected_replay_path}}"
    )

    if(replay_source STREQUAL "Jsonl")
        sr_extract_jsonl_event_keys(
            "${expected_log}" "ALL" reference_keys
        )
    else()
        file(READ "${expected_log}" reference_text)
        sr_extract_txt_event_keys(
            "${reference_text}"
            "ALL"
            "${replay_source} combined reference"
            reference_keys
        )
    endif()

    sr_extract_txt_event_keys(
        "${r_STDERR}"
        "ALL"
        "${replay_source} combined parent output"
        parent_keys
    )

    # Buffered parent emission switches to Stream before replay.
    # Subsequent lifecycle diagnostics must also preserve timeline ordering.
    sr_assert_event_key_sequences_equal(
        "${parent_keys}"
        "${reference_keys}"
        "${replay_source} combined output ordering"
    )

    # Check both child streams independently without assuming a
    # deterministic cross-pipe chronology.
    foreach(payload_type IN ITEMS ChildStdout ChildStderr SrDiagEvent)
        if(replay_source STREQUAL "Jsonl")
            sr_extract_jsonl_event_keys(
                "${expected_log}" "${payload_type}" reference_type_keys
            )
        else()
            sr_extract_txt_event_keys(
                "${reference_text}"
                "${payload_type}"
                "${replay_source} combined reference"
                reference_type_keys
            )
        endif()

        sr_extract_txt_event_keys(
            "${r_STDERR}"
            "${payload_type}"
            "${replay_source} combined parent output"
            parent_type_keys
        )

        sr_assert_event_key_sequences_equal(
            "${parent_type_keys}"
            "${reference_type_keys}"
            "${replay_source} combined ${payload_type} ordering"
        )

        list(LENGTH parent_type_keys event_count)

        if(payload_type STREQUAL "ChildStdout")
            if(NOT event_count EQUAL 3)
                message(FATAL_ERROR
                    "Expected three ChildStdout events for ${replay_source}, got ${event_count}."
                )
            endif()
        elseif(payload_type STREQUAL "ChildStderr")
            if(NOT event_count EQUAL 2)
                message(FATAL_ERROR
                    "Expected two ChildStderr events for ${replay_source}, got ${event_count}."
                )
            endif()
        else()
            # Require diagnostic events from both lifecycle phases.
            set(prepare_diag_count 0)
            set(runtime_diag_count 0)

            foreach(event_key IN LISTS parent_type_keys)
                if(event_key MATCHES "^1:")
                    math(EXPR prepare_diag_count "${prepare_diag_count} + 1")
                elseif(event_key MATCHES "^2:")
                    math(EXPR runtime_diag_count "${runtime_diag_count} + 1")
                else()
                    message(FATAL_ERROR "Unexpected diagnostic event key: ${event_key}")
                endif()
            endforeach()

            if(prepare_diag_count EQUAL 0 OR runtime_diag_count EQUAL 0)
                message(FATAL_ERROR
                    "Expected diagnostics in both lifecycle phases for ${replay_source}."
                )
            endif()
        endif()
    endforeach()

    # All child payloads must have been emitted before replay completion.
    string(FIND "${r_STDERR}" "${replay_completed_marker}" completion_position)

    foreach(marker IN ITEMS
        N4_TL_ONE
        N4_TL_TWO
        N4_TL_TRI
        N4_ERR_ONE
        N4_ERR_TWO
    )
        sr_assert_stderr_occurrence_count(r "${marker}" 1)
        sr_assert_file_occurrence_count("${expected_log}" "${marker}" 1)

        string(FIND "${r_STDERR}" "${marker}" marker_position)

        if(marker_position LESS 0 OR marker_position GREATER_EQUAL completion_position)
            message(FATAL_ERROR
                "Child payload ${marker} was not replayed before completion for ${replay_source}."
            )
        endif()
    endforeach()

    if(replay_source STREQUAL "Jsonl")
        sr_assert_jsonl_text_event_sequence(
            "${expected_log}"
            "ChildStdout"
            "N4_TL_ONE\n"
            "N4_TL_TWO\n"
            "N4_TL_TRI\n"
        )
        sr_assert_jsonl_text_event_sequence(
            "${expected_log}"
            "ChildStderr"
            "N4_ERR_ONE\n"
            "N4_ERR_TWO\n"
        )
    endif()

    sr_assert_directory_file_count("${log_dir}" 1)
endforeach()
