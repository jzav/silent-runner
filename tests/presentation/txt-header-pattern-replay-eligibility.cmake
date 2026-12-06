include("${SR_TESTS_SOURCE_DIR}/helpers/SRTest.cmake")
sr_test_init(DESCRIPTION "Verifies custom TXT header pattern replay-source eligibility, timeline buffering and unaffected Raw TXT and JSONL replay.")

set(expected_payload "${SR_TEST_CHILD_STDOUT_MARKER}\r\n")
set(raw_expected "${SR_TEST_ROOT}/raw-expected.bin")
sr_write_crlf_terminated_fixture(
    "${raw_expected}"
    "${SR_TEST_CHILD_STDOUT_MARKER}"
)

# Custom Headered TXT logs cannot serve as persistent replay sources.
# With no compatible alternative, delayed output requires timeline buffering.
set(custom_txt_dir "${SR_TEST_ROOT}/custom-txt")
set(custom_txt_id "ctest-custom-txt-buffer")
set(custom_txt_output "${SR_TEST_ROOT}/custom-txt-parent.bin")
set(custom_txt_log "${custom_txt_dir}/${custom_txt_id}_stdout_success.log")

# Compare expected bytes directly to avoid host newline conversion.
string(HEX "[type=CHILDSTDOUT] ${expected_payload}" custom_txt_expected_hex)

sr_run(custom_txt OUTPUT_FILE "${custom_txt_output}" ARGS
    --debug
    --id-base "${custom_txt_id}"
    --txt-header-pattern "type+s"
    --stdout-dir "${custom_txt_dir}"
    --stdout-emit end
    --stderr-emit-sr stream
    "${SR_STDOUT_CMD}"
)

sr_assert_exit(custom_txt 0)
sr_assert_stderr_contains(custom_txt
    "stdout={target=StdoutParent source=Timeline"
)
sr_assert_stderr_contains(custom_txt
    "Stdout buffering is enabled because the matching Headered TXT log file is not replayable with a custom header pattern."
)
sr_assert_stderr_contains(custom_txt
    "For replayable stdout logging, consider using --stdout-dir or --stdout-dir-jsonl."
)
sr_assert_stderr_contains(custom_txt
    "However, when --txt-header-pattern is specified, only --stdout-dir-jsonl can provide a compatible replay source for Headered stdout emission."
)
sr_assert_stderr_contains(custom_txt
    "Otherwise, consider using --stdout-max-buffer-bytes or --std-total-max-buffer-bytes."
)
sr_assert_file_hex("${custom_txt_output}" "${custom_txt_expected_hex}")
sr_assert_file_hex("${custom_txt_log}" "${custom_txt_expected_hex}")
sr_assert_directory_file_count("${custom_txt_dir}" 1)

# An incompatible custom TXT source must not bypass buffer limits.
sr_run(custom_txt_limit ARGS
    --debug
    --id-base "ctest-custom-txt-buffer-limit"
    --txt-header-pattern "type+s"
    --stdout-dir "${SR_TEST_ROOT}/custom-txt-limit"
    --stdout-emit end
    --stdout-max-buffer-bytes 1
    --stderr-emit-sr stream
    "${SR_STDOUT_CMD}"
)

sr_assert_exit(custom_txt_limit 125)
sr_assert_stderr_contains(custom_txt_limit
    "Runtime stop: Buffer limit exceeded"
)
sr_assert_stderr_contains(custom_txt_limit
    "Stdout buffering is enabled because the matching Headered TXT log file is not replayable with a custom header pattern."
)
sr_assert_stderr_not_contains(custom_txt_limit
    "Otherwise, consider using --stdout-max-buffer-bytes or --std-total-max-buffer-bytes."
)

# JSONL remains eligible when custom Headered TXT logging is enabled.
set(custom_jsonl_dir "${SR_TEST_ROOT}/custom-jsonl")
set(custom_jsonl_id "ctest-custom-jsonl-replay")
set(custom_jsonl_output "${SR_TEST_ROOT}/custom-jsonl-parent.bin")
set(custom_jsonl_log "${custom_jsonl_dir}/${custom_jsonl_id}_stdout_success.jsonl")
set(custom_jsonl_txt "${custom_jsonl_dir}/${custom_jsonl_id}_stdout_success.log")

sr_run(custom_jsonl OUTPUT_FILE "${custom_jsonl_output}" ARGS
    --debug
    --id-base "${custom_jsonl_id}"
    --txt-header-pattern "type+s"
    --stdout-dir "${custom_jsonl_dir}"
    --stdout-dir-jsonl "${custom_jsonl_dir}"
    --stdout-emit end
    --stdout-max-buffer-bytes 1
    --std-total-max-buffer-bytes 1
    --stderr-emit-sr stream
    "${SR_STDOUT_CMD}"
)

sr_assert_exit(custom_jsonl 0)
sr_assert_stderr_contains(custom_jsonl
    "stdout={target=StdoutParent source=Jsonl"
)
sr_assert_stderr_not_contains(custom_jsonl
    "Runtime stop: Buffer limit exceeded"
)
sr_assert_stderr_not_contains(custom_jsonl
    "Stdout buffering is enabled"
)
sr_assert_file_hex("${custom_jsonl_output}" "${custom_txt_expected_hex}")
sr_assert_file_hex("${custom_jsonl_txt}" "${custom_txt_expected_hex}")
sr_assert_jsonl_default_text_payload(
    "${custom_jsonl_log}"
    "ChildStdout"
    "${expected_payload}"
)
sr_assert_directory_file_count("${custom_jsonl_dir}" 2)

# Verify multiline custom headers during persistent JSONL replay.
# Two unterminated three-byte events exercise leading separator suppression,
# automatic newline insertion, and explicit LF/CRLF header separators.
set(multiline_payload "${SR_TEST_ROOT}/custom-multiline-payload.bin")
set(multiline_child "${SR_TEST_ROOT}/custom-multiline-child.cmd")

file(WRITE "${multiline_payload}" "ABCDEF")
sr_write_type_emitter_cmd(
    "${multiline_child}"
    "${multiline_payload}"
    stdout
)

foreach(newline_token IN ITEMS lf crlf)
    set(multiline_dir "${SR_TEST_ROOT}/custom-multiline-${newline_token}")
    set(multiline_id "ctest-custom-multiline-${newline_token}")
    set(multiline_output "${SR_TEST_ROOT}/custom-multiline-${newline_token}-parent.bin")
    set(multiline_txt "${multiline_dir}/${multiline_id}_stdout_success.log")
    set(multiline_jsonl "${multiline_dir}/${multiline_id}_stdout_success.jsonl")

    if(newline_token STREQUAL "crlf")
        set(expected_newline "\r\n")
    else()
        set(expected_newline "\n")
    endif()

    # Build the expected bytes independently of the TXT formatter.
    set(expected_header "[type=CHILDSTDOUT]${expected_newline}[payloadByteCount=3]${expected_newline}")
    string(HEX
        "${expected_header}ABC${expected_newline}${expected_newline}${expected_header}DEF"
        multiline_expected_hex
    )

    sr_run(custom_multiline OUTPUT_FILE "${multiline_output}" ARGS
        --debug
        --id-base "${multiline_id}"
        --txt-header-pattern "${newline_token}+type+${newline_token}+payloadByteCount+${newline_token}"
        --stdout-dir "${multiline_dir}"
        --stdout-dir-jsonl "${multiline_dir}"
        --stdout-emit end
        --stdout-event-framing lf
        --stdout-event-newline-max-bytes 3
        --stdout-max-buffer-bytes 1
        --std-total-max-buffer-bytes 1
        --stderr-emit-sr stream
        "${multiline_child}"
    )

    sr_assert_exit(custom_multiline 0)
    sr_assert_stderr_contains(custom_multiline
        "stdout={target=StdoutParent source=Jsonl"
    )
    sr_assert_stderr_not_contains(custom_multiline
        "Runtime stop: Buffer limit exceeded"
    )
    sr_assert_stderr_not_contains(custom_multiline
        "Stdout buffering is enabled"
    )

    sr_assert_file_hex("${multiline_output}" "${multiline_expected_hex}")
    sr_assert_file_hex("${multiline_txt}" "${multiline_expected_hex}")
    sr_assert_jsonl_text_event_sequence(
        "${multiline_jsonl}"
        "ChildStdout"
        "ABC"
        "DEF"
    )
    sr_assert_directory_file_count("${multiline_dir}" 2)
endforeach()

# Verify conditional Headered parent emission with a custom header pattern.
# Cover both replay sources, both conditional emit modes, and both
# execution outcomes. Persistent logging must remain independent of
# the parent emission condition.
set(conditional_child "${SR_TEST_ROOT}/custom-conditional-child.cmd")
file(WRITE
    "${conditional_child}"
    "@echo off\r\necho ${SR_TEST_CHILD_STDOUT_MARKER}\r\nexit /b %1\r\n"
)

foreach(replay_source IN ITEMS Timeline Jsonl)
    string(TOLOWER "${replay_source}" source_name)

    foreach(emit_mode IN ITEMS success failure)
        foreach(child_exit_code IN ITEMS 0 7)
            set(case_name "custom-conditional-${source_name}-${emit_mode}-${child_exit_code}")
            set(case_dir "${SR_TEST_ROOT}/${case_name}")
            set(case_id "ctest-${case_name}")
            set(case_output "${SR_TEST_ROOT}/${case_name}-parent.bin")

            if(child_exit_code EQUAL 0)
                set(log_outcome success)
            else()
                set(log_outcome failure)
            endif()

            set(case_txt "${case_dir}/${case_id}_stdout_${log_outcome}.log")
            set(case_jsonl "${case_dir}/${case_id}_stdout_${log_outcome}.jsonl")
            set(replay_args)

            if(replay_source STREQUAL "Jsonl")
                list(APPEND replay_args
                    --stdout-dir-jsonl "${case_dir}"
                    --stdout-max-buffer-bytes 1
                    --std-total-max-buffer-bytes 1
                )
            endif()

            sr_run(custom_conditional OUTPUT_FILE "${case_output}" ARGS
                --debug
                --id-base "${case_id}"
                --txt-header-pattern "type+s"
                --stdout-dir "${case_dir}"
                --stdout-dir-keep-log always
                --stdout-emit "${emit_mode}"
                --stdout-event-framing lf
                --stderr-emit-sr stream
                ${replay_args}
                "${conditional_child}"
                "${child_exit_code}"
            )

            sr_assert_exit(custom_conditional "${child_exit_code}")
            sr_assert_stderr_not_contains(custom_conditional
                "Runtime stop: Buffer limit exceeded"
            )

            if(emit_mode STREQUAL log_outcome)
                sr_assert_stderr_contains(custom_conditional
                    "stdout={target=StdoutParent source=${replay_source}"
                )
                sr_assert_file_hex("${case_output}" "${custom_txt_expected_hex}")
            else()
                sr_assert_stderr_not_contains(custom_conditional
                    "PARENT-REPLAY: Replay completed"
                )
                sr_assert_file_hex("${case_output}" "")
            endif()

            # The Headered TXT log must retain the payload regardless
            # of whether conditional parent emission was performed.
            sr_assert_file_hex("${case_txt}" "${custom_txt_expected_hex}")

            if(replay_source STREQUAL "Jsonl")
                sr_assert_stderr_not_contains(custom_conditional
                    "Stdout buffering is enabled"
                )
                sr_assert_jsonl_text_event_sequence(
                    "${case_jsonl}"
                    "ChildStdout"
                    "${expected_payload}"
                )
                sr_assert_directory_file_count("${case_dir}" 2)
            else()
                sr_assert_stderr_contains(custom_conditional
                    "Stdout buffering is enabled because the matching Headered TXT log file is not replayable with a custom header pattern."
                )
                sr_assert_directory_file_count("${case_dir}" 1)
            endif()
        endforeach()
    endforeach()
endforeach()

# Custom patterns must not affect compatible Raw TXT replay.
set(custom_raw_dir "${SR_TEST_ROOT}/custom-raw")
set(custom_raw_id "ctest-custom-raw-replay")
set(custom_raw_output "${SR_TEST_ROOT}/custom-raw-parent.bin")
set(custom_raw_log "${custom_raw_dir}/${custom_raw_id}_stdout_raw_success.log")

sr_run(custom_raw OUTPUT_FILE "${custom_raw_output}" ARGS
    --debug
    --id-base "${custom_raw_id}"
    --txt-header-pattern "type+crlf"
    --stdout-dir-raw "${custom_raw_dir}"
    --stdout-emit-raw end
    --stdout-max-buffer-bytes 1
    --std-total-max-buffer-bytes 1
    --stderr-emit-sr stream
    "${SR_STDOUT_CMD}"
)

sr_assert_exit(custom_raw 0)
sr_assert_stderr_contains(custom_raw
    "stdout={target=StdoutParentRaw source=Txt"
)
sr_assert_stderr_not_contains(custom_raw
    "Runtime stop: Buffer limit exceeded"
)
sr_assert_stderr_not_contains(custom_raw
    "Stdout buffering is enabled"
)
sr_assert_files_equal_bytes("${custom_raw_output}" "${raw_expected}")
sr_assert_files_equal_bytes("${custom_raw_log}" "${raw_expected}")
sr_assert_directory_file_count("${custom_raw_dir}" 1)

# Even an explicitly specified canonical pattern disables Headered TXT
# persistent replay. Eligibility depends on explicit configuration,
# not on comparison with the default presentation.
sr_run(explicit_default_pattern ARGS
    --debug
    --id-base "ctest-explicit-default-pattern"
    --txt-header-pattern "type+s+tsUtc+s+executionId+phase+phaseOrderNo+eventOrderNo+s+payloadDropped+payloadByteCount+s+severity+s+parsingToken+lf"
    --stdout-dir "${SR_TEST_ROOT}/explicit-default-pattern"
    --stdout-emit end
    --stdout-max-buffer-bytes 1
    --stderr-emit-sr stream
    "${SR_STDOUT_CMD}"
)

sr_assert_exit(explicit_default_pattern 125)
sr_assert_stderr_contains(
    explicit_default_pattern
    "Runtime stop: Buffer limit exceeded"
)
sr_assert_stderr_contains(explicit_default_pattern
    "Stdout buffering is enabled because the matching Headered TXT log file is not replayable with a custom header pattern."
)

# Select replay sources independently for stdout and stderr.
# Custom Headered TXT stdout requires Timeline replay.
# Compatible stderr-child JSONL remains eligible for persistent replay.
set(mixed_dir "${SR_TEST_ROOT}/custom-mixed-replay")
set(mixed_id "ctest-custom-mixed-replay")
set(mixed_stdout "${SR_TEST_ROOT}/custom-mixed-stdout.bin")
set(mixed_stderr "${SR_TEST_ROOT}/custom-mixed-stderr.bin")
set(mixed_stdout_log "${mixed_dir}/${mixed_id}_stdout_success.log")
set(mixed_stderr_log "${mixed_dir}/${mixed_id}_stderr_child_success.jsonl")
set(mixed_diag_log "${mixed_dir}/${mixed_id}_stderr_sr_success.log")

sr_run(custom_mixed
    OUTPUT_FILE "${mixed_stdout}"
    ERROR_FILE "${mixed_stderr}"
    ARGS
        --debug
        --id-base "${mixed_id}"
        --txt-header-pattern "type+s"
        --stdout-dir "${mixed_dir}"
        --stderr-dir-child-jsonl "${mixed_dir}"
        --stderr-dir-sr "${mixed_dir}"
        --stdout-emit end
        --stderr-emit-child end
        --stderr-max-buffer-bytes 1
        "${SR_BOTH_CMD}"
)

sr_assert_exit(custom_mixed 0)
sr_assert_file_contains(
    "${mixed_diag_log}"
    "stdout={target=StdoutParent source=Timeline"
)
sr_assert_file_contains(
    "${mixed_diag_log}"
    "stderr={target=StderrChildParent source=Jsonl"
)
sr_assert_file_not_contains(
    "${mixed_diag_log}"
    "Runtime stop: Buffer limit exceeded"
)

sr_assert_file_contains(
    "${mixed_diag_log}"
    "Stdout buffering is enabled because the matching Headered TXT log file is not replayable with a custom header pattern."
)
sr_assert_file_not_contains(
    "${mixed_diag_log}"
    "Stderr buffering is enabled"
)

string(HEX
    "[type=CHILDSTDERR] ${SR_TEST_CHILD_STDERR_MARKER}\r\n"
    mixed_stderr_expected_hex
)

sr_assert_file_hex("${mixed_stdout}" "${custom_txt_expected_hex}")
sr_assert_file_hex("${mixed_stdout_log}" "${custom_txt_expected_hex}")
sr_assert_file_hex("${mixed_stderr}" "${mixed_stderr_expected_hex}")

sr_assert_jsonl_default_text_payload(
    "${mixed_stderr_log}"
    "ChildStderr"
    "${SR_TEST_CHILD_STDERR_MARKER}\r\n"
)

sr_assert_directory_file_count("${mixed_dir}" 3)

# Without an explicit pattern, the canonical TXT format must remain
# unchanged and eligible for persistent replay.
set(canonical_dir "${SR_TEST_ROOT}/canonical-txt")
set(canonical_id "ctest-canonical-txt")
set(canonical_stdout "${SR_TEST_ROOT}/canonical-stdout.bin")
set(canonical_stderr "${SR_TEST_ROOT}/canonical-stderr.bin")
set(canonical_stdout_log "${canonical_dir}/${canonical_id}_stdout_success.log")
set(canonical_stderr_log "${canonical_dir}/${canonical_id}_stderr_child_success.log")
set(canonical_diag_log "${canonical_dir}/${canonical_id}_stderr_sr_success.log")

sr_run(canonical_txt
    OUTPUT_FILE "${canonical_stdout}"
    ERROR_FILE "${canonical_stderr}"
    ARGS
        --debug
        --id-base "${canonical_id}"
        --stdout-dir "${canonical_dir}"
        --stderr-dir-child "${canonical_dir}"
        --stderr-dir-sr "${canonical_dir}"
        --stdout-emit end
        --stderr-emit-child end
        --stdout-event-framing lf
        --stderr-child-event-framing lf
        --stdout-max-buffer-bytes 1
        --stderr-max-buffer-bytes 1
        --std-total-max-buffer-bytes 1
        "${SR_BOTH_CMD}"
)

sr_assert_exit(canonical_txt 0)
sr_assert_file_contains(
    "${canonical_diag_log}"
    "PARENT-REPLAY: Replay completed with result ok using plan: "
)
sr_assert_file_contains(
    "${canonical_diag_log}"
    "stdout={target=StdoutParent source=Txt"
)
sr_assert_file_contains(
    "${canonical_diag_log}"
    "stderr={target=StderrChildParent source=Txt"
)
sr_assert_file_not_contains(
    "${canonical_diag_log}"
    "Runtime stop: Buffer limit exceeded"
)

sr_assert_file_not_contains(
    "${canonical_diag_log}"
    "Stdout buffering is enabled"
)
sr_assert_file_not_contains(
    "${canonical_diag_log}"
    "Stderr buffering is enabled"
)

# Describe the canonical metadata order and separators independently
# of the schema tables and the custom pattern builder.
string(CONCAT canonical_metadata
    "\\[tsUtc=[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9][.][0-9][0-9][0-9]Z\\]"
    " \\[executionId=${canonical_id}\\]"
    "\\[phase=(PREPARE|RUNTIME)\\]"
    "\\[phaseOrderNo=[0-9]+\\]"
    "\\[eventOrderNo=[0-9]+\\]"
    " \\[payloadDropped=FALSE\\]"
)

# Verify the complete canonical child header and the exact payload
# bytes. Persistent replay must produce the same bytes as FileSink.
foreach(stream IN ITEMS stdout stderr)
    if(stream STREQUAL "stdout")
        set(payload_type "CHILDSTDOUT")
        set(payload "${SR_TEST_CHILD_STDOUT_MARKER}\r\n")
    else()
        set(payload_type "CHILDSTDERR")
        set(payload "${SR_TEST_CHILD_STDERR_MARKER}\r\n")
    endif()

    set(log_path "${canonical_${stream}_log}")
    set(parent_path "${canonical_${stream}}")
    string(LENGTH "${payload}" payload_size)
    file(READ "${log_path}" content)

    string(REGEX MATCH
        "^\\[type=${payload_type}\\] ${canonical_metadata}\\[payloadByteCount=${payload_size}\\] \\[parsingToken=[0-9a-f]+\\]"
        header
        "${content}"
    )

    if(header STREQUAL "")
        message(FATAL_ERROR
            "Unexpected canonical TXT header in ${log_path}:\n${content}"
        )
    endif()

    # The header terminator must be LF, while the child payload
    # must retain its original CRLF terminator.
    string(HEX "${header}\n${payload}" expected_hex)
    sr_assert_file_hex("${log_path}" "${expected_hex}")
    sr_assert_file_hex("${parent_path}" "${expected_hex}")
    sr_assert_files_equal_bytes("${parent_path}" "${log_path}")
endforeach()

# Verify the canonical SR diagnostic layout, including the spaces
# before severity and parsingToken and the terminating LF.
file(READ "${canonical_diag_log}" diag_content LIMIT 4096)
string(REGEX MATCH
    "^\\[type=SRDIAGEVENT\\] ${canonical_metadata}\\[payloadByteCount=[1-9][0-9]*\\] \\[severity=[A-Z]+\\] \\[parsingToken=[0-9a-f]+\\]"
    diag_header
    "${diag_content}"
)

if(diag_header STREQUAL "")
    message(FATAL_ERROR
        "Unexpected canonical diagnostic TXT header:\n${diag_content}"
    )
endif()

string(HEX "${diag_header}\n" diag_header_hex)
file(READ "${canonical_diag_log}" diag_hex HEX)
string(FIND "${diag_hex}" "${diag_header_hex}" diag_header_position)

if(NOT diag_header_position EQUAL 0)
    message(FATAL_ERROR
        "Unexpected canonical diagnostic header bytes: ${canonical_diag_log}"
    )
endif()

sr_assert_directory_file_count("${canonical_dir}" 3)

# A matching custom Headered TXT stderr log requires buffering
# even when a buffer limit is configured.
set(custom_stderr_dir "${SR_TEST_ROOT}/custom-stderr-buffer")
set(custom_stderr_id "ctest-custom-stderr-buffer")
set(custom_stderr_diag_log "${custom_stderr_dir}/${custom_stderr_id}_stderr_sr_success.log")

sr_run(custom_stderr_buffer ARGS
    --debug
    --id-base "${custom_stderr_id}"
    --txt-header-pattern "type+s"
    --stderr-dir-child "${custom_stderr_dir}"
    --stderr-dir-sr "${custom_stderr_dir}"
    --stderr-emit-child end
    --stderr-max-buffer-bytes 4096
    "${SR_BOTH_CMD}"
)
sr_assert_exit(custom_stderr_buffer 0)
sr_assert_file_contains(
    "${custom_stderr_diag_log}"
    "Stderr buffering is enabled for StderrChildParent because the matching Headered TXT log file is not replayable with a custom header pattern."
)
sr_assert_file_contains(
    "${custom_stderr_diag_log}"
    "However, when --txt-header-pattern is specified, only --stderr-dir-child-jsonl can provide a compatible replay source for Headered stderr emission."
)
sr_assert_file_not_contains(
    "${custom_stderr_diag_log}"
    "Otherwise, consider using --stderr-max-buffer-bytes or --std-total-max-buffer-bytes."
)

# An unrelated TXT log must not be reported as an excluded
# matching replay source.
sr_run(custom_unrelated_txt ARGS
    --debug
    --id-base "ctest-custom-unrelated-txt"
    --txt-header-pattern "type+s"
    --stderr-dir-child "${SR_TEST_ROOT}/custom-unrelated-txt"
    --stdout-emit end
    --stderr-emit-sr stream
    "${SR_STDOUT_CMD}"
)
sr_assert_exit(custom_unrelated_txt 0)
sr_assert_stderr_contains(custom_unrelated_txt
    "Stdout buffering is enabled without a replayable stdout log file and without a buffer limit."
)
sr_assert_stderr_contains(custom_unrelated_txt
    "However, when --txt-header-pattern is specified, only --stdout-dir-jsonl can provide a compatible replay source for Headered stdout emission."
)
sr_assert_stderr_not_contains(custom_unrelated_txt
    "because the matching Headered TXT log file is not replayable"
)

# Raw stdout buffering must recommend Raw TXT logging,
# independently of the configured header pattern.
sr_run(custom_raw_buffer ARGS
    --debug
    --id-base "ctest-custom-raw-buffer"
    --txt-header-pattern "type+s"
    --stdout-dir "${SR_TEST_ROOT}/custom-raw-buffer"
    --stdout-emit-raw end
    --stderr-emit-sr stream
    "${SR_STDOUT_CMD}"
)
sr_assert_exit(custom_raw_buffer 0)
sr_assert_stderr_contains(custom_raw_buffer
    "For replayable stdout logging, consider using --stdout-dir-raw."
)
sr_assert_stderr_not_contains(custom_raw_buffer
    "because the matching Headered TXT log file is not replayable"
)
sr_assert_stderr_not_contains(custom_raw_buffer
    "can provide a compatible replay source for Headered stdout emission."
)
