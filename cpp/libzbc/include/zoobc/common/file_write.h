// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// A file written whole, or not there. A stream keeps what it was given in memory until it is closed, so a disk without room
// often shows only then, and a check made before the close calls a file written that is empty or cut short. Everything that
// writes a file it later answers for, or tells somebody about, writes it here.
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace zoobc {

// Room for `bytes` in the open file, 0 or the reason there is none. macOS has no posix_fallocate: there the file is asked itself.
inline int ReserveRoom(int fd, off_t bytes) {
#ifdef __APPLE__
    fstore_t want{};
    want.fst_flags = F_ALLOCATEALL;
    want.fst_posmode = F_PEOFPOSMODE;
    want.fst_length = bytes;
    return ::fcntl(fd, F_PREALLOCATE, &want) == -1 ? errno : 0;
#else
    return ::posix_fallocate(fd, 0, bytes);
#endif
}

// Whether this process can write `bytes` more in `folder`, whose file system reports `space`. What is there for everybody is
// room for anybody. The super-user has what a file system keeps back too (5 % of an ext4), but not everywhere it is reported
// (a container's root, a full btrfs): that room is tried, with a file that is gone again before this returns.
inline bool HasRoom(const std::filesystem::path& folder, std::uintmax_t bytes, const std::filesystem::space_info& space, bool super_user = ::geteuid() == 0) {
    if (space.available >= bytes) return true;
    if (!super_user || space.free < bytes) return false;
    std::string name = (folder / ".room-XXXXXX").string();
    const int fd = ::mkostemp(name.data(), O_CLOEXEC);
    if (fd < 0) return errno != ENOSPC && errno != EDQUOT;   // another reason is no full disk: whoever opens a file there next says it
    ::unlink(name.c_str());
    int refused;
    do refused = ReserveRoom(fd, static_cast<off_t>(bytes)); while (refused == EINTR);
    ::close(fd);
    return refused != ENOSPC && refused != EDQUOT && refused != EFBIG;
}

// True when every byte is in the file at `path` (and, when `durable`, on the disk: it is there after a power cut). Otherwise
// no file is left there.
inline bool WriteFileWhole(const std::string& path, const void* data, size_t size, bool durable = false) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);   // the umask decides, as for a stream
    if (fd < 0) return false;
    const char* at = static_cast<const char*>(data);
    size_t left = size;
    while (left > 0) {
        const ssize_t n = ::write(fd, at, left);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        at += n;
        left -= static_cast<size_t>(n);
    }
    bool whole = left == 0 && (!durable || ::fsync(fd) == 0 || errno == EINVAL || errno == ENOTSUP);   // those two: a pipe, a terminal
    whole = ::close(fd) == 0 && whole;
    struct stat st {};
    if (!whole && ::lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode)) ::unlink(path.c_str());   // never a device, never a link
    return whole;
}
inline bool WriteFileWhole(const std::string& path, const std::string& text, bool durable = false) {
    return WriteFileWhole(path, text.data(), text.size(), durable);
}

// The file at `path` becomes `text`, durably, or stays what it was: written beside it (`path`.tmp) and renamed over it.
inline bool ReplaceFileWhole(const std::string& path, const std::string& text) {
    const std::string tmp = path + ".tmp";
    if (!WriteFileWhole(tmp, text, true)) return false;
    if (::rename(tmp.c_str(), path.c_str()) == 0) return true;
    ::unlink(tmp.c_str());
    return false;
}

}  // namespace zoobc
