SilentRunner CMake/CTest regression suite
=============================================

This repository contains the SilentRunner build and its black-box regression suite.
It uses standard CMake/CTest orchestration and CMake script-mode tests.

The repository-root CMakeLists.txt builds SilentRunner and includes tests/ when
BUILD_TESTING is enabled. tests/CMakeLists.txt can also be configured standalone
against an existing SilentRunner.exe.

Current registered test count: 295



Directory layout
----------------

    CMakeLists.txt
    README.txt
    TEST-PLAN.txt
    src/
    tests/
        CMakeLists.txt
        helpers/
            SRTest.cmake
        fixtures/
            *.cmd
        parser/
        id/
        path/
        cwd/
        hooks/
        command/
        utf8/
        timeout/
        emit/
        framing/
        presentation/
        replay/
        logging/
        retention/
        buffer/
        comspec/
        help/
        defaults/
        cross/
        ordering/


How it works
------------

The repository-root CMakeLists.txt builds SilentRunner and includes the tests/
subdirectory in integrated mode. tests/CMakeLists.txt registers every CTest case
with add_test(). Each CTest case starts CMake in script mode (-P) for one .cmake
test file. The test script creates an isolated sandbox, uses or creates its
fixtures, runs SilentRunner.exe with execute_process(), and asserts
exit code/output/files.


Runtime supervision checks
--------------------------
The timeout.completes-before-timeout test verifies that normal completion waits
for a descendant even after the main child exits. It also confirms that enabling
--abort-on-runtime-failure does not alter a successful execution.

The timeout.exit-124 test verifies that a timeout after the main child exits
returns 124, emits the timeout diagnostic, and terminates the remaining
descendant. A delayed marker check detects a descendant that survives.

Both scenarios use CMake-generated .cmd fixtures. The help regression test also
checks that --abort-on-runtime-failure appears in the public CLI reference.


Custom TXT header presentation checks
-------------------------------------
The presentation category contains three dedicated regression tests:

- presentation.txt-header-pattern-validation
  Validates pattern syntax, metadata fields, separators, case-insensitive tokens,
  repeated tokens, and missing or duplicate CLI arguments.

- presentation.txt-header-pattern-formatting
  Verifies custom header formatting for all three event types, field ordering,
  unavailable metadata fields, separator handling, LF/CRLF behavior, chunk and
  LF framing, empty child streams, and combined output. Deterministic output
  is checked byte-for-byte in parent output and persistent TXT logs.

- presentation.txt-header-pattern-replay-eligibility
  Verifies that explicitly configured custom patterns exclude Headered TXT logs
  from persistent replay, while compatible JSONL and Raw TXT sources remain
  eligible. Also checks Timeline buffering, buffer-limit enforcement, and
  independent stdout/stderr replay-source selection.

Run this category separately in standalone mode:

    ctest --test-dir build-tests -L presentation --output-on-failure


Event ordering and payload integrity checks
-------------------------------------------
The ordering category contains six dedicated regression tests:

- ordering.event-identity
  Verifies event identity, phase metadata, and strictly increasing event keys
  across Prepare and Runtime for all three event types.

- ordering.worker-consistency
  Verifies identical event ordering across ParentEmit and FileSink,
  including combined Headered TXT and JSONL output.

- ordering.filtered-targets
  Verifies that independent event filters preserve the relative ordering
  established by the common execution timeline.

- ordering.replay-consistency
  Verifies event identity and ordering for Timeline, Headered TXT, and
  JSONL replay, covering stdout-only and combined parent output.

- ordering.concurrent-producers
  Exercises concurrent event production with 256 events per child stream
  under both --debug and --verbose, checking ordering and worker consistency.

- ordering.payload-integrity
  Compares 128 numbered events per child stream against independent
  reference payloads, including Headered, JSONL, and byte-exact Raw output.

Ordering checks use the pair (phaseOrderNo, eventOrderNo) rather than
timestamps. Filtered outputs may contain gaps in event order numbers.
The tests do not assume a deterministic relative order between independent
child stdout, child stderr, and SilentRunner diagnostic event producers.

Run this category separately in standalone mode:

    ctest --test-dir build-tests -L "^ordering$" --output-on-failure

Repeat the ordering tests to increase the probability of detecting
concurrency-related regressions:

    ctest --test-dir build-tests -L "^ordering$" --repeat until-fail:50 --output-on-failure

Repeated execution does not provide deterministic coverage of all
possible thread interleavings.


Configure and run
-----------------

Integrated mode - build SilentRunner and run its tests:

1. Configure from the repository root:

    cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_CXX_COMPILER=g++ -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON

2. Build SilentRunner:

    cmake --build build

3. Run all tests:

    ctest --test-dir build --output-on-failure

For a multi-config generator, use the same configuration for both build and
CTest, for example:

    cmake --build build --config Release
    ctest --test-dir build -C Release --output-on-failure

Standalone mode - test an already existing SilentRunner.exe without building it:

1. From the tests/ directory, configure the test suite:

    cmake -S . -B build-tests -DSILENTRUNNER_EXE=SilentRunner.exe

   If SR_EXE is not an environment variable, provide the executable path directly.

2. Run all tests:

    ctest --test-dir build-tests --output-on-failure


Useful CTest commands (standalone mode)

---------------------

List all registered tests without running them:
	ctest --test-dir build-tests -N


Run tests in verbose mode. Displays each test's behavioral description
and full test output:
	ctest --test-dir build-tests -V


Run tests whose names match a regular expression:
	ctest --test-dir build-tests -R "hooks\."


Run all tests with a given label and show output for failed tests:
	ctest --test-dir build-tests -L logging --output-on-failure


Run tests in parallel using up to 8 jobs and show output for failed tests:
	ctest --test-dir build-tests -j 8 --output-on-failure


Rerun only tests that failed in the previous CTest run and show their
output if they fail again:
	ctest --test-dir build-tests --rerun-failed --output-on-failure


Notes
-----

- Every test gets a clean work directory under build/tests/work/.
- Run hooks are detached, so hook tests poll for their marker/output file.
- TXT log files use the current SilentRunner .log naming convention.
- JSONL tests use CMake's string(JSON) support when exact schema fields, metadata, or decoded payload values need validation.
- The suite intentionally does not require PowerShell or a custom test-runner EXE.
- Monitoring fault injection, blocked-reader CancelIoEx scenarios, persistent
  replay-source loss, and direct formatter/configuration unit tests remain deferred;
  see TEST-PLAN.txt for the rationale and other deferred cases.
