#include "ContentFingerprint.h"

#include <array>
#include <bit>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <span>
#include <system_error>
#include <vector>

#if defined(__APPLE__) && !defined(MOSAIC_FORCE_PORTABLE_SHA256)
#include <CommonCrypto/CommonDigest.h>
#endif

namespace mosaic::dependency::detail {
namespace {

core::Status ioError(std::string message) {
    return core::Status::error(core::StatusCode::InternalError, std::move(message));
}

#if !defined(__APPLE__) || defined(MOSAIC_FORCE_PORTABLE_SHA256)
constexpr std::array<std::uint32_t, 64> kRound{{
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U}};

class PortableSha256 {
public:
    PortableSha256() : state_{0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,
                              0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U} {}

    void update(const void* data, std::size_t size) {
        const auto* bytes = static_cast<const std::uint8_t*>(data);
        total_ += size;
        if (used_ != 0U) {
            const auto take = std::min(size, block_.size() - used_);
            std::memcpy(block_.data() + used_, bytes, take);
            used_ += take; bytes += take; size -= take;
            if (used_ == block_.size()) { transform(block_.data()); used_ = 0U; }
        }
        while (size >= block_.size()) { transform(bytes); bytes += block_.size(); size -= block_.size(); }
        if (size != 0U) { std::memcpy(block_.data(), bytes, size); used_ = size; }
    }

    std::array<std::uint8_t, 32> finish() {
        const std::uint64_t bits = static_cast<std::uint64_t>(total_) * 8U;
        block_[used_++] = 0x80U;
        if (used_ > 56U) { std::fill(block_.begin() + static_cast<std::ptrdiff_t>(used_), block_.end(), 0U); transform(block_.data()); used_ = 0U; }
        std::fill(block_.begin() + static_cast<std::ptrdiff_t>(used_), block_.begin() + 56, 0U);
        for (unsigned i = 0; i < 8U; ++i) block_[63U - i] = static_cast<std::uint8_t>(bits >> (i * 8U));
        transform(block_.data());
        std::array<std::uint8_t, 32> out{};
        for (std::size_t i = 0; i < state_.size(); ++i)
            for (unsigned j = 0; j < 4U; ++j) out[i * 4U + j] = static_cast<std::uint8_t>(state_[i] >> ((3U - j) * 8U));
        return out;
    }

private:
    static std::uint32_t load32(const std::uint8_t* p) {
        return (static_cast<std::uint32_t>(p[0]) << 24U) | (static_cast<std::uint32_t>(p[1]) << 16U) |
               (static_cast<std::uint32_t>(p[2]) << 8U) | static_cast<std::uint32_t>(p[3]);
    }
    void transform(const std::uint8_t* block) {
        std::array<std::uint32_t, 64> w{};
        for (std::size_t i = 0; i < 16U; ++i) w[i] = load32(block + i * 4U);
        for (std::size_t i = 16U; i < w.size(); ++i) {
            const auto s0 = std::rotr(w[i-15U],7) ^ std::rotr(w[i-15U],18) ^ (w[i-15U] >> 3U);
            const auto s1 = std::rotr(w[i-2U],17) ^ std::rotr(w[i-2U],19) ^ (w[i-2U] >> 10U);
            w[i] = w[i-16U] + s0 + w[i-7U] + s1;
        }
        auto a=state_[0],b=state_[1],c=state_[2],d=state_[3],e=state_[4],f=state_[5],g=state_[6],h=state_[7];
        for (std::size_t i=0;i<64U;++i) {
            const auto s1=std::rotr(e,6)^std::rotr(e,11)^std::rotr(e,25); const auto ch=(e&f)^((~e)&g);
            const auto t1=h+s1+ch+kRound[i]+w[i]; const auto s0=std::rotr(a,2)^std::rotr(a,13)^std::rotr(a,22);
            const auto maj=(a&b)^(a&c)^(b&c); const auto t2=s0+maj;
            h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
        }
        state_[0]+=a;state_[1]+=b;state_[2]+=c;state_[3]+=d;state_[4]+=e;state_[5]+=f;state_[6]+=g;state_[7]+=h;
    }
    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, 64> block_{};
    std::size_t used_ = 0;
    std::size_t total_ = 0;
};
#endif

std::filesystem::path normalizedAbsolutePath(const std::filesystem::path& path) {
    std::error_code ec; auto absolute=std::filesystem::absolute(path,ec);
    return (ec?path:absolute).lexically_normal();
}

}  // namespace

core::Status fingerprintArtifact(const std::filesystem::path& artifact, std::string_view domainSalt,
                                 bool includeNormalizedPath, std::string& out, std::uint64_t* bytesRead) {
    std::ifstream input(artifact,std::ios::binary); if(!input) return core::Status::error(core::StatusCode::NotFound,"cannot fingerprint dependency artifact");
#if defined(__APPLE__) && !defined(MOSAIC_FORCE_PORTABLE_SHA256)
    CC_SHA256_CTX context; CC_SHA256_Init(&context);
    auto update=[&](const void* data,std::size_t size){ CC_SHA256_Update(&context,data,static_cast<CC_LONG>(size)); };
#else
    PortableSha256 context; auto update=[&](const void* data,std::size_t size){ context.update(data,size); };
#endif
    update(domainSalt.data(),domainSalt.size());
    if(includeNormalizedPath){const auto path=normalizedAbsolutePath(artifact).generic_string();update(path.data(),path.size());}
    // Keep the streaming buffer off the stack: worker threads can have much
    // smaller stacks than the process main thread.
    std::vector<char> buffer(1024U * 1024U); std::uint64_t total=0;
    while(input){input.read(buffer.data(),static_cast<std::streamsize>(buffer.size()));const auto got=input.gcount();if(got>0){update(buffer.data(),static_cast<std::size_t>(got));total+=static_cast<std::uint64_t>(got);}}
    if(!input.eof())return ioError("failed while fingerprinting dependency artifact");
    std::array<std::uint8_t,32> digest{};
#if defined(__APPLE__) && !defined(MOSAIC_FORCE_PORTABLE_SHA256)
    CC_SHA256_Final(digest.data(),&context);
#else
    digest=context.finish();
#endif
    std::ostringstream text;text<<std::hex<<std::setfill('0');for(const auto byte:digest)text<<std::setw(2)<<static_cast<unsigned>(byte);text<<'-'<<std::setw(16)<<total;out=text.str();
    if(bytesRead)*bytesRead=total;return core::Status::ok();
}


core::Status fingerprintBytes(const std::filesystem::path& artifact,
                              std::span<const std::byte> bytes,
                              std::string_view domainSalt,
                              bool includeNormalizedPath,
                              std::string& out) {
#if defined(__APPLE__) && !defined(MOSAIC_FORCE_PORTABLE_SHA256)
    CC_SHA256_CTX context; CC_SHA256_Init(&context);
    auto update=[&](const void* data,std::size_t size){ CC_SHA256_Update(&context,data,static_cast<CC_LONG>(size)); };
#else
    PortableSha256 context; auto update=[&](const void* data,std::size_t size){ context.update(data,size); };
#endif
    update(domainSalt.data(),domainSalt.size());
    if(includeNormalizedPath){const auto path=normalizedAbsolutePath(artifact).generic_string();update(path.data(),path.size());}
    if(!bytes.empty()) update(bytes.data(), bytes.size());
    std::array<std::uint8_t,32> digest{};
#if defined(__APPLE__) && !defined(MOSAIC_FORCE_PORTABLE_SHA256)
    CC_SHA256_Final(digest.data(),&context);
#else
    digest=context.finish();
#endif
    std::ostringstream text; text<<std::hex<<std::setfill('0');
    for(const auto byte:digest) text<<std::setw(2)<<static_cast<unsigned>(byte);
    text<<'-'<<std::setw(16)<<static_cast<std::uint64_t>(bytes.size());
    out=text.str();
    return core::Status::ok();
}

}  // namespace mosaic::dependency::detail
