#pragma once

#include <cstddef>

#include <cstdint>
#include <string>
#include <vector>
#include <string_view>


namespace TextHelpers {
bool EqualsOrdinalIgnoreCase(
    std::wstring_view value,
    std::wstring_view expected
) noexcept;

// Narrow strings are interpreted as UTF-8.
// Invalid UTF-8 input is rejected.
bool EqualsOrdinalIgnoreCase(
    std::string_view value,
    std::string_view expected
);

bool EqualsOrdinalIgnoreCase(
    std::wstring_view value,
    std::string_view expected
);

bool EqualsOrdinalIgnoreCase(
    std::string_view value,
    std::wstring_view expected
);

bool StartsWith(
    std::string_view text,
    std::string_view prefix
) noexcept;
bool StartsWith(
    std::wstring_view text,
    std::wstring_view prefix
) noexcept;

bool EndsWith(
    std::string_view text,
    std::string_view suffix
) noexcept;
bool EndsWith(
    std::wstring_view text,
    std::wstring_view suffix
) noexcept;
bool TryParseUInt32(std::wstring_view text, uint32_t& value) noexcept;

bool TryParseUInt64(std::wstring_view text, uint64_t& value) noexcept;
void TrimTrailingNewlines(std::wstring& value);


std::string Utf16ToUtf8(std::wstring_view text);

// Strict UTF-8 conversion.
bool TryUtf8ToUtf16(std::string_view text, std::wstring& value);

// Try strict UTF-8 first, then fall back to the system ANSI code page.
std::wstring Utf8ToUtf16WithAnsiFallback(std::string_view text);
std::wstring Utf8ToUtf16WithAnsiFallback(const std::vector<char>& bytes);


size_t Utf16ToUtf8ByteCount(std::wstring_view text) noexcept;
bool IsValidUtf8(const std::vector<char>& bytes) noexcept;
uint64_t PayloadByteCountFromBytes(const std::vector<char>& bytes) noexcept;
std::string PayloadBase64FromBytes(const std::vector<char>& bytes);

void AppendJsonEscaped(std::string& out, const std::string& value);
void AppendJsonStringField(std::string& out, const char* name, const std::string& value);
void AppendJsonWideStringField(std::string& out, const char* name, const std::wstring& value);
void AppendJsonBoolField(std::string& out, const char* name, bool value);
void AppendJsonUInt64Field(std::string& out, const char* name, uint64_t value);




bool TryParseJsonStringField(
    std::string_view text,
    std::size_t& position,
    const char* name,
    std::string& value
);
bool TryParseJsonWideStringField(
    std::string_view text,
    std::size_t& position,
    const char* name,
    std::wstring& value
);
bool TryParseJsonBoolField(
    std::string_view text,
    std::size_t& position,
    const char* name,
    bool& value
);
bool TryParseJsonUInt64Field(
    std::string_view text,
    std::size_t& position,
    const char* name,
    uint64_t& value
);



void AppendTxtStringField(std::string& out, const char* name, const std::string& value);
void AppendTxtUpperStringField(std::string& out, const char* name, const std::string& value);
void AppendTxtWideStringField(std::string& out, const char* name, const std::wstring& value);
void AppendTxtUpperWideStringField(std::string& out, const char* name, const std::wstring& value);
void AppendTxtBoolField(std::string& out, const char* name, bool value);
void AppendTxtUpperBoolField(std::string& out, const char* name, bool value);

void AppendTxtUInt64Field(std::string& out, const char* name, uint64_t value);

bool TryParseTxtStringField(
    std::string_view field,
    const char* name,
    std::string& value
);
bool TryParseTxtWideStringField(
    std::string_view field,
    const char* name,
    std::wstring& value
);
bool TryParseTxtBoolField(
    std::string_view field,
    const char* name,
    bool& value
);
bool TryParseTxtUInt64Field(
    std::string_view field,
    const char* name,
    uint64_t& value
);






} // namespace TextHelpers
