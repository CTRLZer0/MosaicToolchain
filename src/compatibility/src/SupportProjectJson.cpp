/*
 * Mosaic — portable compatibility support project codec.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: bounded schema-aware JSON parser/encoder for .mosaicproj documents.
 * Changelog:
 * - 2026-08-30: initial portable codec shared by GUI, CLI and mobile engine.
 */
#include <mosaic/compatibility/SupportProject.h>

#include <charconv>
#include <limits>
#include <system_error>

namespace mosaic::compatibility {
namespace {

constexpr size_t kMaxJsonDepth = 64;

void setError(SupportProjectError* error, SupportProjectError value) {
    if (error != nullptr) *error = value;
}

bool isWhitespace(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

void appendUtf8(std::string& out, uint32_t codePoint) {
    if (codePoint <= 0x7f) {
        out.push_back(static_cast<char>(codePoint));
    } else if (codePoint <= 0x7ff) {
        out.push_back(static_cast<char>(0xc0 | (codePoint >> 6)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3f)));
    } else if (codePoint <= 0xffff) {
        out.push_back(static_cast<char>(0xe0 | (codePoint >> 12)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3f)));
    } else {
        out.push_back(static_cast<char>(0xf0 | (codePoint >> 18)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 12) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3f)));
    }
}

int hexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

class JsonReader {
public:
    explicit JsonReader(std::string_view input) : current_(input.data()), end_(input.data() + input.size()) {}

    void skipWhitespace() {
        while (current_ < end_ && isWhitespace(*current_)) ++current_;
    }

    bool atEnd() {
        skipWhitespace();
        return current_ == end_;
    }

    bool consume(char expected) {
        skipWhitespace();
        if (current_ == end_ || *current_ != expected) return false;
        ++current_;
        return true;
    }

    bool parseString(std::string& out) {
        skipWhitespace();
        if (current_ == end_ || *current_ != '"') return false;
        ++current_;
        out.clear();
        while (current_ < end_) {
            const unsigned char c = static_cast<unsigned char>(*current_++);
            if (c == '"') return true;
            if (c < 0x20) return false;
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (current_ == end_) return false;
            const char escape = *current_++;
            switch (escape) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t codePoint = 0;
                    if (!parseHex4(codePoint)) return false;
                    if (codePoint >= 0xd800 && codePoint <= 0xdbff) {
                        if (end_ - current_ < 6 || current_[0] != '\\' || current_[1] != 'u') return false;
                        current_ += 2;
                        uint32_t low = 0;
                        if (!parseHex4(low) || low < 0xdc00 || low > 0xdfff) return false;
                        codePoint = 0x10000 + ((codePoint - 0xd800) << 10) + (low - 0xdc00);
                    } else if (codePoint >= 0xdc00 && codePoint <= 0xdfff) {
                        return false;
                    }
                    appendUtf8(out, codePoint);
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    bool parseUnsigned(uint32_t& out) {
        skipWhitespace();
        if (current_ == end_ || *current_ == '-') return false;
        const char* begin = current_;
        while (current_ < end_ && *current_ >= '0' && *current_ <= '9') ++current_;
        if (begin == current_) return false;
        uint64_t value = 0;
        const auto result = std::from_chars(begin, current_, value);
        if (result.ec != std::errc{} || result.ptr != current_ ||
            value > std::numeric_limits<uint32_t>::max()) {
            return false;
        }
        out = static_cast<uint32_t>(value);
        return true;
    }

    bool skipValue(size_t depth = 0) {
        if (depth > kMaxJsonDepth) return false;
        skipWhitespace();
        if (current_ == end_) return false;
        if (*current_ == '"') {
            std::string ignored;
            return parseString(ignored);
        }
        if (*current_ == '{') {
            ++current_;
            skipWhitespace();
            if (current_ < end_ && *current_ == '}') {
                ++current_;
                return true;
            }
            while (current_ < end_) {
                std::string key;
                if (!parseString(key) || !consume(':') || !skipValue(depth + 1)) return false;
                skipWhitespace();
                if (current_ < end_ && *current_ == '}') {
                    ++current_;
                    return true;
                }
                if (!consume(',')) return false;
            }
            return false;
        }
        if (*current_ == '[') {
            ++current_;
            skipWhitespace();
            if (current_ < end_ && *current_ == ']') {
                ++current_;
                return true;
            }
            while (current_ < end_) {
                if (!skipValue(depth + 1)) return false;
                skipWhitespace();
                if (current_ < end_ && *current_ == ']') {
                    ++current_;
                    return true;
                }
                if (!consume(',')) return false;
            }
            return false;
        }
        for (const std::string_view literal : {std::string_view("true"), std::string_view("false"), std::string_view("null")}) {
            if (static_cast<size_t>(end_ - current_) >= literal.size() &&
                std::string_view(current_, literal.size()) == literal) {
                current_ += literal.size();
                return true;
            }
        }
        const char* begin = current_;
        if (*current_ == '-') ++current_;
        const char* integerBegin = current_;
        while (current_ < end_ && *current_ >= '0' && *current_ <= '9') ++current_;
        if (integerBegin == current_) {
            current_ = begin;
            return false;
        }
        if (current_ < end_ && *current_ == '.') {
            ++current_;
            const char* fractionBegin = current_;
            while (current_ < end_ && *current_ >= '0' && *current_ <= '9') ++current_;
            if (fractionBegin == current_) {
                current_ = begin;
                return false;
            }
        }
        if (current_ < end_ && (*current_ == 'e' || *current_ == 'E')) {
            ++current_;
            if (current_ < end_ && (*current_ == '+' || *current_ == '-')) ++current_;
            const char* exponentBegin = current_;
            while (current_ < end_ && *current_ >= '0' && *current_ <= '9') ++current_;
            if (exponentBegin == current_) {
                current_ = begin;
                return false;
            }
        }
        return true;
    }

private:
    bool parseHex4(uint32_t& out) {
        if (end_ - current_ < 4) return false;
        uint32_t value = 0;
        for (int i = 0; i < 4; ++i) {
            const int digit = hexDigit(current_[i]);
            if (digit < 0) return false;
            value = (value << 4) | static_cast<uint32_t>(digit);
        }
        current_ += 4;
        out = value;
        return true;
    }

    const char* current_;
    const char* end_;
};

bool parseShim(JsonReader& reader, ShimDescriptor& out) {
    if (!reader.consume('{')) return false;
    bool haveSdk = false;
    bool haveCategory = false;
    bool haveComponent = false;
    bool haveInstallName = false;
    bool haveImplementation = false;
    bool haveMaturity = false;
    reader.skipWhitespace();
    if (reader.consume('}')) return false;
    while (true) {
        std::string key;
        if (!reader.parseString(key) || !reader.consume(':')) return false;
        if (key == "sdk") {
            if (!reader.parseString(out.sdk)) return false;
            haveSdk = true;
        } else if (key == "category") {
            if (!reader.parseString(out.category)) return false;
            haveCategory = true;
        } else if (key == "component") {
            if (!reader.parseString(out.component)) return false;
            haveComponent = true;
        } else if (key == "runtimeInstallName") {
            if (!reader.parseString(out.runtimeInstallName)) return false;
            haveInstallName = true;
        } else if (key == "implementation") {
            std::string value;
            if (!reader.parseString(value) || !parseSupportProjectImplementation(value, out.implementation)) return false;
            haveImplementation = true;
        } else if (key == "maturity") {
            std::string value;
            if (!reader.parseString(value) || !parseSupportProjectMaturity(value, out.maturity)) return false;
            haveMaturity = true;
        } else if (key == "notes") {
            if (!reader.parseString(out.notes)) return false;
        } else if (!reader.skipValue()) {
            return false;
        }
        reader.skipWhitespace();
        if (reader.consume('}')) break;
        if (!reader.consume(',')) return false;
    }
    return haveSdk && haveCategory && haveComponent && haveInstallName &&
           haveImplementation && haveMaturity;
}

bool parseShims(JsonReader& reader, std::vector<ShimDescriptor>& out) {
    if (!reader.consume('[')) return false;
    out.clear();
    reader.skipWhitespace();
    if (reader.consume(']')) return true;
    while (true) {
        if (out.size() >= kSupportProjectMaxShims) return false;
        ShimDescriptor shim;
        if (!parseShim(reader, shim)) return false;
        out.push_back(std::move(shim));
        reader.skipWhitespace();
        if (reader.consume(']')) return true;
        if (!reader.consume(',')) return false;
    }
}

void appendEscaped(std::string& out, std::string_view value) {
    constexpr char hex[] = "0123456789abcdef";
    out.push_back('"');
    for (const unsigned char c : value) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(hex[(c >> 4) & 0xf]);
                    out.push_back(hex[c & 0xf]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

void appendField(std::string& out, std::string_view key, std::string_view value,
                 std::string_view indent, bool comma = true) {
    out += indent;
    appendEscaped(out, key);
    out += ": ";
    appendEscaped(out, value);
    if (comma) out.push_back(',');
    out.push_back('\n');
}

}  // namespace

bool SupportProjectCodec::decode(std::string_view json, SupportProjectDocument& out,
                                 SupportProjectError* error) {
    setError(error, SupportProjectError::None);
    if (json.size() > kSupportProjectMaxBytes) {
        setError(error, SupportProjectError::TooLarge);
        return false;
    }

    JsonReader reader(json);
    if (!reader.consume('{')) {
        setError(error, SupportProjectError::MalformedJson);
        return false;
    }

    SupportProjectDocument project;
    bool haveFormat = false;
    bool haveName = false;
    bool haveIdentifier = false;
    bool haveVersion = false;
    bool haveMinimumVersion = false;
    bool haveShims = false;

    reader.skipWhitespace();
    if (reader.consume('}')) {
        setError(error, SupportProjectError::InvalidField);
        return false;
    }
    while (true) {
        std::string key;
        if (!reader.parseString(key) || !reader.consume(':')) {
            setError(error, SupportProjectError::MalformedJson);
            return false;
        }
        if (key == "formatVersion") {
            if (!reader.parseUnsigned(project.formatVersion)) {
                setError(error, SupportProjectError::MalformedJson);
                return false;
            }
            haveFormat = true;
        } else if (key == "name") {
            if (!reader.parseString(project.name)) {
                setError(error, SupportProjectError::MalformedJson);
                return false;
            }
            haveName = true;
        } else if (key == "identifier") {
            if (!reader.parseString(project.identifier)) {
                setError(error, SupportProjectError::MalformedJson);
                return false;
            }
            haveIdentifier = true;
        } else if (key == "version") {
            if (!reader.parseString(project.version)) {
                setError(error, SupportProjectError::MalformedJson);
                return false;
            }
            haveVersion = true;
        } else if (key == "minimumMosaicVersion") {
            if (!reader.parseString(project.minimumMosaicVersion)) {
                setError(error, SupportProjectError::MalformedJson);
                return false;
            }
            haveMinimumVersion = true;
        } else if (key == "shims") {
            if (!parseShims(reader, project.shims)) {
                setError(error, SupportProjectError::MalformedJson);
                return false;
            }
            haveShims = true;
        } else if (!reader.skipValue()) {
            setError(error, SupportProjectError::MalformedJson);
            return false;
        }
        reader.skipWhitespace();
        if (reader.consume('}')) break;
        if (!reader.consume(',')) {
            setError(error, SupportProjectError::MalformedJson);
            return false;
        }
    }
    if (!reader.atEnd()) {
        setError(error, SupportProjectError::MalformedJson);
        return false;
    }
    if (!haveFormat || !haveName || !haveIdentifier || !haveVersion ||
        !haveMinimumVersion || !haveShims) {
        setError(error, SupportProjectError::InvalidField);
        return false;
    }
    if (project.formatVersion != kSupportProjectFormatVersion) {
        setError(error, SupportProjectError::UnsupportedVersion);
        return false;
    }
    if (!validate(project, error)) return false;
    out = std::move(project);
    return true;
}

std::string SupportProjectCodec::encode(const SupportProjectDocument& project) {
    if (!validate(project, nullptr)) return {};
    std::string out;
    out.reserve(256 + project.shims.size() * 256);
    out += "{\n  \"formatVersion\": ";
    out += std::to_string(project.formatVersion);
    out += ",\n";
    appendField(out, "identifier", project.identifier, "  ");
    appendField(out, "minimumMosaicVersion", project.minimumMosaicVersion, "  ");
    appendField(out, "name", project.name, "  ");
    out += "  \"shims\": [";
    if (!project.shims.empty()) out.push_back('\n');
    for (size_t i = 0; i < project.shims.size(); ++i) {
        const auto& shim = project.shims[i];
        out += "    {\n";
        appendField(out, "category", shim.category, "      ");
        appendField(out, "component", shim.component, "      ");
        appendField(out, "implementation", supportProjectImplementationName(shim.implementation), "      ");
        appendField(out, "maturity", supportProjectMaturityName(shim.maturity), "      ");
        appendField(out, "notes", shim.notes, "      ");
        appendField(out, "runtimeInstallName", shim.runtimeInstallName, "      ");
        appendField(out, "sdk", shim.sdk, "      ", false);
        out += "    }";
        if (i + 1 != project.shims.size()) out.push_back(',');
        out.push_back('\n');
    }
    out += "  ],\n";
    appendField(out, "version", project.version, "  ", false);
    out += "}\n";
    return out;
}

}  // namespace mosaic::compatibility
