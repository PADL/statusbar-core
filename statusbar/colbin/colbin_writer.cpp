// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

#include "statusbar/colbin/colbin_writer.hpp"

#include "statusbar/colbin/colbin.hpp"
#include "statusbar/safe_arith/safe_arith.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>

#include <sys/mman.h>
#include <sys/stat.h>

namespace statusbar::colbin {

namespace {

// Header field offsets — see colbin.hpp for the layout.
constexpr uint32_t OFFSET_MAGIC = 0;
constexpr uint32_t OFFSET_VERSION = 8;
constexpr uint32_t OFFSET_ENDIAN = 12;
constexpr uint32_t OFFSET_HEADER_TOTAL = 16;
constexpr uint32_t OFFSET_ROW_SIZE = 20;
constexpr uint32_t OFFSET_COMMITTED_ROWS = 24;
constexpr uint32_t OFFSET_SCHEMA_LEN = 32;

auto io_failure() noexcept -> std::error_code
{
    return {errno, std::generic_category()};
}

auto page_size_bytes() noexcept -> uint64_t
{
    long const ps = ::sysconf(_SC_PAGESIZE);
    return ps > 0 ? static_cast<uint64_t>(ps) : 4096;
}

// x rounded up to a multiple of a, a power of two. Nothing when the result
// is more than a uint64_t holds.
auto round_up(uint64_t x, uint64_t a) noexcept -> std::optional<uint64_t>
{
    if (!can_add(x, a - 1)) {
        return std::nullopt;
    }
    return (x + (a - 1)) & ~(a - 1);
}

// The size of the header of a schema text of schema_len bytes: the preamble
// and the text, rounded up to header_align. Nothing when that is more than
// the header's 32-bit fields hold.
auto header_total_for(uint64_t schema_len, uint32_t header_align) noexcept -> std::optional<uint32_t>
{
    constexpr uint64_t FIELD_MAX = std::numeric_limits<uint32_t>::max();
    if (schema_len > FIELD_MAX) {
        return std::nullopt;
    }
    auto const total = round_up(uint64_t{HEADER_PREAMBLE_BYTES} + schema_len, header_align);
    if ((!total.has_value()) || (*total > FIELD_MAX)) {
        return std::nullopt;
    }
    return static_cast<uint32_t>(*total);
}

// A size that was formed and is in [low, high]; nothing otherwise.
auto size_within(std::optional<uint64_t> size, uint64_t low, uint64_t high) noexcept -> std::optional<uint64_t>
{
    if (!size.has_value()) {
        return std::nullopt;
    }
    return ((*size >= low) && (*size <= high)) ? size : std::nullopt;
}

// The size create() maps for a file of cur_size bytes: the whole capacity in
// preallocate mode, else the initial capacity or what the file and one more
// row need, whichever is larger, in whole pages. Nothing when a size cannot
// be formed, has no room for one more row, or is over the capacity.
auto first_mapped_size(uint64_t cur_size, uint32_t row_size, WriterConfig const& cfg) noexcept -> std::optional<uint64_t>
{
    uint64_t const page = page_size_bytes();
    auto const cap_rounded = round_up(cfg.max_capacity_bytes, page);
    if ((!cap_rounded.has_value()) || (!can_add(cur_size, uint64_t{row_size}))) {
        return std::nullopt;
    }
    uint64_t const needed = cur_size + row_size;
    auto const wanted = cfg.preallocate ? cap_rounded : round_up(std::max<uint64_t>(cfg.initial_capacity_bytes, needed), page);
    return size_within(wanted, needed, *cap_rounded);
}

// The offset of the row that follows `rows` rows of row_size bytes. Nothing
// when it is more than a uint64_t holds: the count comes from a file.
auto offset_after_rows(uint32_t header_total, uint64_t rows, uint32_t row_size) noexcept -> std::optional<uint64_t>
{
    if (!can_multiply(rows, uint64_t{row_size})) {
        return std::nullopt;
    }
    uint64_t const row_bytes = rows * row_size;
    if (!can_add(uint64_t{header_total}, row_bytes)) {
        return std::nullopt;
    }
    return header_total + row_bytes;
}

// The size a mapping of mapped_size bytes grows to: grow_factor times as
// large, in whole pages, or the capacity rounded up to a page when that is
// less. Nothing when the mapping is at its capacity or the size cannot be
// formed.
auto grown_size(uint64_t mapped_size, uint32_t grow_factor, uint64_t max_capacity) noexcept -> std::optional<uint64_t>
{
    if (mapped_size >= max_capacity) {
        return std::nullopt;
    }
    uint64_t const page = page_size_bytes();
    if (can_multiply(mapped_size, uint64_t{grow_factor})) {
        auto const wanted = round_up(mapped_size * grow_factor, page);
        if (size_within(wanted, mapped_size, max_capacity).has_value()) {
            return wanted;
        }
    }
    return round_up(max_capacity, page);
}

void store_u32_le(uint8_t* p, uint32_t v) noexcept
{
    std::memcpy(p, &v, sizeof(v));
}

void store_u64_le_atomic(uint8_t* p, uint64_t v) noexcept
{
    // x86_64 / aarch64 guarantee atomicity of aligned 8-byte stores;
    // atomic_ref makes that contract explicit for thread-sanitizer.
    // Reinterpreting memory-mapped file bytes as uint64_t for atomic store — the mapping is 8-byte aligned at this offset by construction.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    std::atomic_ref<uint64_t> const ref{*reinterpret_cast<uint64_t*>(p)};
    ref.store(v, std::memory_order_release);
}

auto write_full(int fd, void const* buf, size_t n) noexcept -> Status
{
    auto const* p = static_cast<uint8_t const*>(buf);
    while (n > 0) {
        ssize_t const w = ::write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return failure(io_failure());
        }
        p += w;
        n -= static_cast<size_t>(w);
    }
    return success();
}

}  // namespace

auto Writer::create(std::filesystem::path const& path, std::span<ColumnSpec const> schema, WriterConfig const& cfg)
    -> StatusValue<Writer>
{  // NOLINT(statusbar-block-statements) a long block that waits for a split
    auto resolved = resolve_schema(schema);
    if (resolved.row_size == 0) {
        return std::unexpected{make_error_code(ColbinError::invalid_schema)};
    }

    std::string const schema_text = serialize_schema(schema);
    // Round header up to the row alignment so the first row is naturally
    // aligned, and to at least 64 B for cache-line friendliness.
    auto const header_size = header_total_for(schema_text.size(), std::max<uint32_t>(64, resolved.row_align));
    if (!header_size.has_value()) {
        return std::unexpected{make_error_code(ColbinError::invalid_schema)};
    }
    uint32_t const header_total = *header_size;

    // Open / create the file. We use O_RDWR rather than O_WRONLY so we
    // can mmap PROT_READ|PROT_WRITE.
    int const fd = ::open(path.c_str(), O_RDWR | O_CREAT, 0644);
    if (fd < 0) {
        return std::unexpected{io_failure()};
    }

    struct stat st{};
    if (::fstat(fd, &st) < 0) {
        auto const ec = io_failure();
        ::close(fd);
        return std::unexpected{ec};
    }

    bool const fresh = (st.st_size < static_cast<off_t>(header_total));

    if (fresh) {
        // Brand-new file (or one too small to be valid). Truncate to 0,
        // then write the preamble + schema, then ftruncate to capacity.
        if (::ftruncate(fd, 0) < 0) {
            auto const ec = io_failure();
            ::close(fd);
            return std::unexpected{ec};
        }
        // Build the header in a small stack buffer.
        std::array<uint8_t, HEADER_PREAMBLE_BYTES> preamble{};
        std::memcpy(preamble.data() + OFFSET_MAGIC, MAGIC.data(), MAGIC.size());
        store_u32_le(preamble.data() + OFFSET_VERSION, FORMAT_VERSION);
        store_u32_le(preamble.data() + OFFSET_ENDIAN, ENDIAN_MARKER);
        store_u32_le(preamble.data() + OFFSET_HEADER_TOTAL, header_total);
        store_u32_le(preamble.data() + OFFSET_ROW_SIZE, resolved.row_size);
        store_u64_le_atomic(preamble.data() + OFFSET_COMMITTED_ROWS, 0);
        store_u32_le(preamble.data() + OFFSET_SCHEMA_LEN, static_cast<uint32_t>(schema_text.size()));
        if (auto s = write_full(fd, preamble.data(), preamble.size()); !s) {
            ::close(fd);
            return std::unexpected{s.error()};
        }
        if (auto s = write_full(fd, schema_text.data(), schema_text.size()); !s) {
            ::close(fd);
            return std::unexpected{s.error()};
        }
        // Zero-pad to header_total.
        if (uint64_t const pad = header_total - HEADER_PREAMBLE_BYTES - schema_text.size(); pad > 0) {
            std::vector<uint8_t> const zeros(pad, 0);
            if (auto s = write_full(fd, zeros.data(), zeros.size()); !s) {
                ::close(fd);
                return std::unexpected{s.error()};
            }
        }
    } else {
        // Append-mode: validate magic / version / endian / row_size /
        // schema match what we're being asked to write.
        std::array<uint8_t, HEADER_PREAMBLE_BYTES> preamble{};
        if (::pread(fd, preamble.data(), preamble.size(), 0) != static_cast<ssize_t>(preamble.size())) {
            ::close(fd);
            return std::unexpected{make_error_code(ColbinError::truncated_header)};
        }
        if (std::memcmp(preamble.data() + OFFSET_MAGIC, MAGIC.data(), MAGIC.size()) != 0) {
            ::close(fd);
            return std::unexpected{make_error_code(ColbinError::bad_magic)};
        }
        uint32_t version = 0;
        std::memcpy(&version, preamble.data() + OFFSET_VERSION, sizeof(version));
        if (version != FORMAT_VERSION) {
            ::close(fd);
            return std::unexpected{make_error_code(ColbinError::unsupported_version)};
        }
        uint32_t endian = 0;
        std::memcpy(&endian, preamble.data() + OFFSET_ENDIAN, sizeof(endian));
        if (endian != ENDIAN_MARKER) {
            ::close(fd);
            return std::unexpected{make_error_code(ColbinError::endian_mismatch)};
        }
        uint32_t existing_row_size = 0;
        std::memcpy(&existing_row_size, preamble.data() + OFFSET_ROW_SIZE, sizeof(existing_row_size));
        if (existing_row_size != resolved.row_size) {
            ::close(fd);
            return std::unexpected{make_error_code(ColbinError::schema_row_size_mismatch)};
        }
        uint32_t existing_header_total = 0;
        std::memcpy(&existing_header_total, preamble.data() + OFFSET_HEADER_TOTAL, sizeof(existing_header_total));
        if (existing_header_total != header_total) {
            ::close(fd);
            return std::unexpected{make_error_code(ColbinError::invalid_schema)};
        }
    }

    // Compute the mmap size and ftruncate to it. Normal mode starts at
    // initial_capacity_bytes (with room for at least one row past any existing
    // content, so a resumed file need not grow immediately) and grows on
    // demand. Preallocate mode maps the FULL max_capacity_bytes up front and
    // never grows — no mid-run mremap.
    off_t const file_end = ::lseek(fd, 0, SEEK_END);
    if (file_end < 0) {
        auto const ec = io_failure();
        ::close(fd);
        return std::unexpected{ec};
    }
    uint64_t const cur_size = static_cast<uint64_t>(file_end);
    auto const first_size = first_mapped_size(cur_size, resolved.row_size, cfg);
    if (!first_size.has_value()) {
        ::close(fd);
        return std::unexpected{make_error_code(ColbinError::capacity_exceeded)};
    }
    uint64_t mapped_size = *first_size;
    if (mapped_size > cur_size) {
        if (::ftruncate(fd, static_cast<off_t>(mapped_size)) < 0) {
            auto const ec = io_failure();
            ::close(fd);
            return std::unexpected{ec};
        }
#if defined(__linux__)
        if (cfg.preallocate) {
            // Reserve the backing blocks now so we fail fast (e.g. a tmpfs that
            // cannot hold the whole run) at create instead of OOM-ing or
            // SIGBUS-ing mid-stream. Best-effort: filesystems without fallocate
            // (EOPNOTSUPP/ENOSYS) fall back to the sparse ftruncate above.
            // posix_fallocate is Linux-only here; other platforms get the
            // sparse mapping (host-side test builds, not the deployed target).
            int const rc = ::posix_fallocate(fd, 0, static_cast<off_t>(mapped_size));
            if ((rc != 0) && (rc != EOPNOTSUPP) && (rc != ENOSYS)) {
                ::close(fd);
                return std::unexpected{std::error_code{rc, std::generic_category()}};
            }
        }
#endif
    } else {
        mapped_size = cur_size;
    }

    int mmap_flags = MAP_SHARED;
#if defined(__linux__)
    if (cfg.preallocate) {
        // Pre-fault the whole mapping at create so no page fault lands on the
        // hot write_row path. MAP_POPULATE is best-effort and never fails mmap.
        mmap_flags |= MAP_POPULATE;
    }
#endif
    void* mapped = ::mmap(nullptr, mapped_size, PROT_READ | PROT_WRITE, mmap_flags, fd, 0);
    if (mapped == MAP_FAILED) {
        auto const ec = io_failure();
        ::close(fd);
        return std::unexpected{ec};
    }
    auto* base = static_cast<uint8_t*>(mapped);

    // Resume cursor from committed_rows when re-opening; on fresh files
    // committed_rows is zero so cursor starts at header_total.
    uint64_t committed = 0;
    std::memcpy(&committed, base + OFFSET_COMMITTED_ROWS, sizeof(committed));
    auto const resume_at = offset_after_rows(header_total, committed, resolved.row_size);
    if ((!resume_at.has_value()) || (*resume_at > mapped_size)) {
        ::munmap(mapped, mapped_size);
        ::close(fd);
        return std::unexpected{make_error_code(ColbinError::committed_rows_overflow)};
    }

    Writer w;
    w.fd_ = fd;
    w.base_ = base;
    w.mapped_size_ = mapped_size;
    w.cursor_ = *resume_at;
    w.max_capacity_ = cfg.max_capacity_bytes;
    w.grow_factor_ = cfg.grow_factor < 2 ? 2 : cfg.grow_factor;
    w.fixed_capacity_ = cfg.preallocate;
    w.header_total_ = header_total;
    w.row_size_ = resolved.row_size;
    w.row_count_ = committed;
    w.path_ = path.string();
    return w;
}

Writer::Writer(Writer&& other) noexcept
    : fd_(other.fd_)
    , base_(other.base_)
    , mapped_size_(other.mapped_size_)
    , cursor_(other.cursor_)
    , max_capacity_(other.max_capacity_)
    , grow_factor_(other.grow_factor_)
    , fixed_capacity_(other.fixed_capacity_)
    , header_total_(other.header_total_)
    , row_size_(other.row_size_)
    , row_count_(other.row_count_)
    , path_(std::move(other.path_))
{
    other.fd_ = -1;
    other.base_ = nullptr;
    other.mapped_size_ = 0;
}

auto Writer::operator=(Writer&& other) noexcept -> Writer&
{
    if (this != &other) {
        destroy();
        fd_ = other.fd_;
        base_ = other.base_;
        mapped_size_ = other.mapped_size_;
        cursor_ = other.cursor_;
        max_capacity_ = other.max_capacity_;
        grow_factor_ = other.grow_factor_;
        fixed_capacity_ = other.fixed_capacity_;
        header_total_ = other.header_total_;
        row_size_ = other.row_size_;
        row_count_ = other.row_count_;
        path_ = std::move(other.path_);
        other.fd_ = -1;
        other.base_ = nullptr;
        other.mapped_size_ = 0;
    }
    return *this;
}

Writer::~Writer() noexcept
{
    destroy();
}

void Writer::destroy() noexcept
{
    if (base_ != nullptr) {
        // Publish final row count.
        store_u64_le_atomic(base_ + OFFSET_COMMITTED_ROWS, row_count_);
        // Best-effort msync; ignore errors during teardown.
        (void)::msync(base_, mapped_size_, MS_SYNC);
        ::munmap(base_, mapped_size_);
        base_ = nullptr;
    }
    if (fd_ >= 0) {
        // Truncate the file to the actual high-water mark so the
        // tail of the mmap region (which we over-allocated) doesn't
        // appear as zero-filled garbage rows to the reader.
        (void)::ftruncate(fd_, static_cast<off_t>(cursor_));
        ::close(fd_);
        fd_ = -1;
    }
    mapped_size_ = 0;
    cursor_ = 0;
}

auto Writer::grow() noexcept -> Status
{
    if (base_ == nullptr) {
        // An earlier grow lost the mapping: the file is left as it is.
        return failure(make_error_code(ColbinError::grow_failed));
    }
    auto const grown = grown_size(mapped_size_, grow_factor_, max_capacity_);
    if (!grown.has_value()) {
        return failure(make_error_code(ColbinError::capacity_exceeded));
    }
    if (::ftruncate(fd_, static_cast<off_t>(*grown)) < 0) {
        return failure(io_failure());
    }
    return remap(*grown);
}

auto Writer::remap(uint64_t const new_size) noexcept -> Status
{
#if defined(__linux__)
    void* p = ::mremap(base_, mapped_size_, new_size, MREMAP_MAYMOVE);
    if (p == MAP_FAILED) {
        return failure(make_error_code(ColbinError::grow_failed));
    }
#else
    // Darwin / BSD have no mremap. The file is the source of truth for
    // a MAP_SHARED mapping, so munmap the old region and mmap the file
    // fresh at the new size. The kernel may pick a different base
    // address; all subsequent row writes go through base_ so this is
    // safe. If the fresh mmap fails after we've already unmapped, the
    // writer is unrecoverable — callers see grow_failed.
    if (::munmap(base_, mapped_size_) != 0) {
        base_ = nullptr;
        mapped_size_ = 0;
        return failure(make_error_code(ColbinError::grow_failed));
    }
    void* p = ::mmap(nullptr, new_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
    if (p == MAP_FAILED) {
        base_ = nullptr;
        mapped_size_ = 0;
        return failure(make_error_code(ColbinError::grow_failed));
    }
#endif
    base_ = static_cast<uint8_t*>(p);
    mapped_size_ = new_size;
    return success();
}

auto Writer::row_fits() const noexcept -> bool
{
    return (cursor_ <= mapped_size_) && (row_size_ <= (mapped_size_ - cursor_));
}

auto Writer::write_row(std::span<uint8_t const> row) noexcept -> Status
{
    if (row.size() != row_size_) {
        return failure(make_error_code(ColbinError::invalid_schema));
    }
    if (!row_fits()) [[unlikely]] {
        if (fixed_capacity_) {
            // Preallocate mode: the region is fixed; never mremap on the hot
            // path. The caller sized max_capacity_bytes for the run.
            return failure(make_error_code(ColbinError::capacity_exceeded));
        }
        if (auto s = grow(); !s) {
            return s;
        }
        // The capacity can end a grow short of a whole row.
        if (!row_fits()) {
            return failure(make_error_code(ColbinError::capacity_exceeded));
        }
    }
    std::memcpy(base_ + cursor_, row.data(), row_size_);
    cursor_ += row_size_;
    ++row_count_;
    return success();
}

auto Writer::commit() noexcept -> Status
{
    if (base_ == nullptr) {
        return failure(make_error_code(ColbinError::io_error));
    }
    store_u64_le_atomic(base_ + OFFSET_COMMITTED_ROWS, row_count_);
    // msync just the header page — cheap and enough to make
    // committed_rows visible after a crash.
    if (::msync(base_, page_size_bytes(), MS_ASYNC) < 0) {
        return failure(io_failure());
    }
    return success();
}

auto Writer::sync() noexcept -> Status
{
    if (base_ == nullptr) {
        return failure(make_error_code(ColbinError::io_error));
    }
    if (::msync(base_, cursor_, MS_ASYNC) < 0) {
        return failure(io_failure());
    }
    return success();
}

}  // namespace statusbar::colbin
