/*
 * Mosaic — deterministic semantic recipe VM implementation.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 * Module: verifies and executes bounded semantic recipes without heap work in
 * the execution path.
 * Changelog:
 * - 2026-08-30 — initial verifier, value codec and linear recipe executor.
 */
#include <mosaic/compatibility/SemanticRecipe.h>

#include <array>
#include <bit>
#include <cstring>

namespace mosaic::compatibility {
namespace {

template <typename T>
SemanticValue makeScalar(SemanticValueKind kind, T value) noexcept {
    static_assert(sizeof(T) <= kSemanticValueMaxBytes);
    SemanticValue out;
    out.kind = kind;
    out.size = static_cast<uint8_t>(sizeof(T));
    std::memcpy(out.bytes.data(), &value, sizeof(T));
    return out;
}

template <typename T>
bool readScalar(const SemanticValue& value, SemanticValueKind kind, T& out) noexcept {
    if (value.kind != kind || value.size != sizeof(T)) return false;
    std::memcpy(&out, value.bytes.data(), sizeof(T));
    return true;
}

bool terminalOpcode(SemanticRecipeOpcode opcode) noexcept {
    return opcode == SemanticRecipeOpcode::ReturnTop ||
           opcode == SemanticRecipeOpcode::ReturnVoid ||
           opcode == SemanticRecipeOpcode::Fault;
}

bool validOpcode(SemanticRecipeOpcode opcode) noexcept {
    return static_cast<uint8_t>(opcode) <= static_cast<uint8_t>(SemanticRecipeOpcode::Fault);
}

}  // namespace

SemanticValue SemanticValue::null() noexcept {
    SemanticValue out;
    out.kind = SemanticValueKind::Null;
    return out;
}

SemanticValue SemanticValue::boolean(bool value) noexcept {
    const uint8_t encoded = value ? 1U : 0U;
    return makeScalar(SemanticValueKind::Boolean, encoded);
}

SemanticValue SemanticValue::signedInteger(int64_t value) noexcept {
    return makeScalar(SemanticValueKind::SignedInteger, value);
}

SemanticValue SemanticValue::unsignedInteger(uint64_t value) noexcept {
    return makeScalar(SemanticValueKind::UnsignedInteger, value);
}

SemanticValue SemanticValue::float64(double value) noexcept {
    return makeScalar(SemanticValueKind::Float64, value);
}

SemanticValue SemanticValue::pointer(uintptr_t value, bool object) noexcept {
    return makeScalar(object ? SemanticValueKind::Object : SemanticValueKind::Pointer, value);
}

bool SemanticValue::asBoolean(bool& out) const noexcept {
    uint8_t encoded = 0;
    if (!readScalar(*this, SemanticValueKind::Boolean, encoded)) return false;
    out = encoded != 0;
    return true;
}

bool SemanticValue::asSignedInteger(int64_t& out) const noexcept {
    return readScalar(*this, SemanticValueKind::SignedInteger, out);
}

bool SemanticValue::asUnsignedInteger(uint64_t& out) const noexcept {
    return readScalar(*this, SemanticValueKind::UnsignedInteger, out);
}

bool SemanticValue::asFloat64(double& out) const noexcept {
    return readScalar(*this, SemanticValueKind::Float64, out);
}

bool SemanticValue::asPointer(uintptr_t& out) const noexcept {
    if (kind != SemanticValueKind::Pointer && kind != SemanticValueKind::Object) return false;
    if (size != sizeof(uintptr_t)) return false;
    std::memcpy(&out, bytes.data(), sizeof(uintptr_t));
    return true;
}

bool SemanticRecipeVM::verify(const SemanticRecipeProgram& program) noexcept {
    if (program.instructions.empty() ||
        program.instructions.size() > kSemanticRecipeMaxInstructions) {
        return false;
    }

    size_t depth = 0;
    for (size_t pc = 0; pc < program.instructions.size(); ++pc) {
        const auto& instruction = program.instructions[pc];
        if (!validOpcode(instruction.opcode) || instruction.reserved != 0) return false;

        switch (instruction.opcode) {
            case SemanticRecipeOpcode::PushArgument:
            case SemanticRecipeOpcode::PushReceiver:
            case SemanticRecipeOpcode::PushNull:
            case SemanticRecipeOpcode::PushBoolean:
            case SemanticRecipeOpcode::PushSignedInteger:
            case SemanticRecipeOpcode::PushUnsignedInteger:
            case SemanticRecipeOpcode::PushFloat64:
            case SemanticRecipeOpcode::LoadState:
                ++depth;
                break;

            case SemanticRecipeOpcode::StoreState:
                if (depth == 0) return false;
                --depth;
                break;

            case SemanticRecipeOpcode::CallHostSelector:
            case SemanticRecipeOpcode::CallHostFunction: {
                const size_t argumentCount = instruction.argument;
                if (argumentCount > kSemanticRecipeMaxCallArguments || depth < argumentCount) {
                    return false;
                }
                depth = depth - argumentCount + 1;
                break;
            }

            case SemanticRecipeOpcode::TranslateEnum:
                if (depth == 0) return false;
                break;

            case SemanticRecipeOpcode::ReturnTop:
                if (depth == 0 || pc + 1 != program.instructions.size()) return false;
                --depth;
                break;

            case SemanticRecipeOpcode::ReturnVoid:
            case SemanticRecipeOpcode::Fault:
                if (pc + 1 != program.instructions.size()) return false;
                break;
        }

        if (depth > kSemanticRecipeMaxStack) return false;
        if (terminalOpcode(instruction.opcode) && pc + 1 != program.instructions.size()) return false;
    }

    return terminalOpcode(program.instructions.back().opcode);
}

SemanticRecipeResult SemanticRecipeVM::execute(const SemanticRecipeProgram& program,
                                                SemanticRecipeHost& host) noexcept {
    SemanticRecipeResult result;
    if (!verify(program)) {
        result.status = SemanticRecipeStatus::InvalidProgram;
        return result;
    }

    std::array<SemanticValue, kSemanticRecipeMaxStack> stack{};
    std::array<SemanticValue, kSemanticRecipeMaxCallArguments> callArguments{};
    size_t depth = 0;

    const auto push = [&stack, &depth](SemanticValue value) noexcept {
        if (depth >= stack.size()) return false;
        stack[depth++] = value;
        return true;
    };

    for (size_t pc = 0; pc < program.instructions.size(); ++pc) {
        result.programCounter = static_cast<uint32_t>(pc);
        const auto& instruction = program.instructions[pc];
        SemanticValue value;
        bool ok = true;

        switch (instruction.opcode) {
            case SemanticRecipeOpcode::PushArgument:
                ok = host.argument(instruction.argument, value) && push(value);
                break;
            case SemanticRecipeOpcode::PushReceiver:
                ok = host.receiver(value) && push(value);
                break;
            case SemanticRecipeOpcode::PushNull:
                ok = push(SemanticValue::null());
                break;
            case SemanticRecipeOpcode::PushBoolean:
                ok = push(SemanticValue::boolean(instruction.argument != 0));
                break;
            case SemanticRecipeOpcode::PushSignedInteger:
                ok = push(SemanticValue::signedInteger(static_cast<int64_t>(instruction.immediate)));
                break;
            case SemanticRecipeOpcode::PushUnsignedInteger:
                ok = push(SemanticValue::unsignedInteger(instruction.immediate));
                break;
            case SemanticRecipeOpcode::PushFloat64:
                ok = push(SemanticValue::float64(std::bit_cast<double>(instruction.immediate)));
                break;
            case SemanticRecipeOpcode::LoadState:
                ok = host.loadState(instruction.operand, value) && push(value);
                break;
            case SemanticRecipeOpcode::StoreState:
                if (depth == 0) {
                    result.status = SemanticRecipeStatus::StackUnderflow;
                    return result;
                }
                value = stack[--depth];
                ok = host.storeState(instruction.operand, value);
                break;
            case SemanticRecipeOpcode::CallHostSelector:
            case SemanticRecipeOpcode::CallHostFunction: {
                const size_t count = instruction.argument;
                if (depth < count || count > callArguments.size()) {
                    result.status = SemanticRecipeStatus::StackUnderflow;
                    return result;
                }
                const size_t base = depth - count;
                for (size_t index = 0; index < count; ++index) {
                    callArguments[index] = stack[base + index];
                }
                depth = base;
                const std::span<const SemanticValue> arguments(callArguments.data(), count);
                ok = instruction.opcode == SemanticRecipeOpcode::CallHostSelector
                    ? host.callSelector(instruction.operand, arguments, value)
                    : host.callFunction(instruction.operand, arguments, value);
                ok = ok && push(value);
                break;
            }
            case SemanticRecipeOpcode::TranslateEnum:
                if (depth == 0) {
                    result.status = SemanticRecipeStatus::StackUnderflow;
                    return result;
                }
                ok = host.translateEnum(instruction.operand, stack[depth - 1]);
                break;
            case SemanticRecipeOpcode::ReturnTop:
                if (depth == 0) {
                    result.status = SemanticRecipeStatus::StackUnderflow;
                    return result;
                }
                result.value = stack[--depth];
                result.status = SemanticRecipeStatus::Success;
                return result;
            case SemanticRecipeOpcode::ReturnVoid:
                result.value = {};
                result.status = SemanticRecipeStatus::Success;
                return result;
            case SemanticRecipeOpcode::Fault:
                result.status = SemanticRecipeStatus::ExplicitFault;
                return result;
        }

        if (!ok) {
            result.status = SemanticRecipeStatus::HostFailure;
            return result;
        }
        if (depth > stack.size()) {
            result.status = SemanticRecipeStatus::StackOverflow;
            return result;
        }
    }

    result.status = SemanticRecipeStatus::MissingReturn;
    return result;
}

const char* semanticRecipeStatusName(SemanticRecipeStatus status) noexcept {
    switch (status) {
        case SemanticRecipeStatus::Success: return "success";
        case SemanticRecipeStatus::InvalidProgram: return "invalid-program";
        case SemanticRecipeStatus::StackUnderflow: return "stack-underflow";
        case SemanticRecipeStatus::StackOverflow: return "stack-overflow";
        case SemanticRecipeStatus::HostFailure: return "host-failure";
        case SemanticRecipeStatus::ExplicitFault: return "explicit-fault";
        case SemanticRecipeStatus::MissingReturn: return "missing-return";
    }
    return "unknown";
}

}  // namespace mosaic::compatibility
