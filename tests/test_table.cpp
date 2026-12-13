// test_table.cpp - parsing of the SYSTEM_PROCESS_INFORMATION table, built as
// real bytes with real offsets, including the truncated and out-of-range
// shapes the parser is required to reject.
#include "harness.h"
#include "nt_api.h"
#include "process.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace test_table {
namespace {

struct RawThread {
    DWORD tid;
    ULONG state;
    ULONG waitReason;
    ULONGLONG creationTime;
};

struct RawProcess {
    DWORD pid;
    std::wstring name;
    std::vector<RawThread> threads;
};

// One name patch: where the UNICODE_STRING.Buffer field lives in the table,
// and where its string data lives, resolved once the table address is known.
struct NamePatch {
    std::size_t fieldOffset;
    std::size_t stringOffset;
};

std::vector<std::uint8_t> MakeTable(const std::vector<RawProcess>& processes,
                                    std::vector<NamePatch>* patches) {
    constexpr std::size_t kBase = offsetof(nt::ProcessInformation, Threads);

    std::size_t total = 0;
    std::vector<std::size_t> stringOffsets(processes.size(), 0);
    for (std::size_t i = 0; i < processes.size(); ++i) {
        const std::size_t threadBytes =
            processes[i].threads.size() * sizeof(nt::ThreadInformation);
        const std::size_t nameBytes = processes[i].name.size() * sizeof(wchar_t);
        total += kBase + threadBytes + nameBytes;
        // Names sit after each entry's thread array, inside the entry's span.
        stringOffsets[i] = total - nameBytes;
    }
    std::vector<std::uint8_t> table(total, 0);

    std::size_t offset = 0;
    for (std::size_t i = 0; i < processes.size(); ++i) {
        const RawProcess& process = processes[i];
        const std::size_t threadBytes =
            process.threads.size() * sizeof(nt::ThreadInformation);
        const std::size_t nameBytes = process.name.size() * sizeof(wchar_t);

        nt::ProcessInformation info{};
        const bool hasSuccessor = i + 1 < processes.size();
        info.NextEntryOffset = static_cast<ULONG>(
            hasSuccessor ? kBase + threadBytes + nameBytes : 0);
        info.NumberOfThreads = static_cast<ULONG>(process.threads.size());
        info.CreateTime.QuadPart = 1234567;
        info.UniqueProcessId =
            reinterpret_cast<HANDLE>(
                static_cast<ULONG_PTR>(process.pid));
        info.SessionId = 1;
        info.ImageName.Length = static_cast<USHORT>(nameBytes);
        info.ImageName.MaximumLength = static_cast<USHORT>(nameBytes);
        // Buffer is patched below, once the table's address is known.

        std::memcpy(table.data() + offset, &info, kBase);
        for (std::size_t t = 0; t < process.threads.size(); ++t) {
            nt::ThreadInformation thread{};
            thread.Client.UniqueThread = reinterpret_cast<HANDLE>(
                static_cast<ULONG_PTR>(process.threads[t].tid));
            thread.State = process.threads[t].state;
            thread.WaitReason = process.threads[t].waitReason;
            thread.CreateTime.QuadPart =
                static_cast<LONGLONG>(process.threads[t].creationTime);
            std::memcpy(table.data() + offset + kBase + t * sizeof(thread),
                        &thread, sizeof(thread));
        }
        if (nameBytes > 0) {
            std::memcpy(table.data() + offset + kBase + threadBytes,
                        process.name.data(), nameBytes);
            if (patches) {
                patches->push_back(NamePatch{
                    offset + offsetof(nt::ProcessInformation, ImageName) +
                        offsetof(nt::UString, Buffer),
                    stringOffsets[i]});
            }
        }
        offset += kBase + threadBytes + nameBytes;
    }

    if (patches) {
        for (const NamePatch& patch : *patches) {
            const void* address = table.data() + patch.stringOffset;
            std::memcpy(table.data() + patch.fieldOffset, &address,
                        sizeof(address));
        }
    }
    return table;
}

}  // namespace

void Run() {
    using loonie::ParseProcessTable;
    using loonie::ParseThreadsForPid;

    // Two processes, one with threads and a name, one without either.
    {
        const std::vector<RawProcess> raw = {
            {4242, L"testhost.exe",
             {{1111, nt::kThreadRunning, 0, 999},
              {2222, nt::kThreadWaiting, nt::kWaitSuspended, 888}}},
            {65534, L"", {}}};
        std::vector<NamePatch> patches;
        const auto table = MakeTable(raw, &patches);

        std::vector<loonie::ProcessInfo> processes;
        std::wstring error;
        CHECK(ParseProcessTable(table.data(), table.size(), &processes, &error));
        CHECK_EQ(processes.size(), std::size_t{2});
        CHECK_EQ(processes[0].pid, 4242u);
        CHECK(processes[0].imageName == L"testhost.exe");
        CHECK_EQ(processes[0].threads, 2u);
        CHECK_EQ(processes[0].creationTime, 1234567ull);
        CHECK(processes[1].imageName.empty());
        CHECK_EQ(processes[1].threads, 0u);

        std::vector<loonie::ThreadInfo> threads;
        CHECK(ParseThreadsForPid(table.data(), table.size(), 4242, &threads,
                                 &error));
        CHECK_EQ(threads.size(), std::size_t{2});
        CHECK_EQ(threads[0].tid, 1111u);
        CHECK_EQ(threads[0].state, nt::kThreadRunning);
        CHECK_EQ(threads[0].creationTime, 999ull);
        CHECK_EQ(threads[1].tid, 2222u);
        CHECK_EQ(threads[1].waitReason, nt::kWaitSuspended);

        // A present process with no threads parses to an empty list.
        threads.clear();
        CHECK(ParseThreadsForPid(table.data(), table.size(), 65534, &threads,
                                 &error));
        CHECK(threads.empty());

        // An absent pid is an error, not an empty success.
        CHECK(!ParseThreadsForPid(table.data(), table.size(), 7, &threads,
                                  &error));
    }

    // A thread array the header claims is larger than the buffer provides.
    {
        std::vector<RawProcess> raw = {{100, L"a.exe",
                                        {{1, 2, 5, 10},
                                         {2, 2, 5, 10}}}};
        std::vector<NamePatch> patches;
        auto table = MakeTable(raw, &patches);
        // Overwrite NumberOfThreads to claim one more thread than exists.
        *reinterpret_cast<ULONG*>(table.data() + 4) = 3;
        std::vector<loonie::ProcessInfo> processes;
        std::wstring error;
        CHECK(!ParseProcessTable(table.data(), table.size(), &processes,
                                 &error));
    }

    // A next-entry offset that skips the required thread array.
    {
        const std::vector<RawProcess> raw = {
            {100, L"a.exe", {{1, 2, 5, 10}}}};
        std::vector<NamePatch> patches;
        auto table = MakeTable(raw, &patches);
        // Claim two threads: the real entry now ends before the second one.
        *reinterpret_cast<ULONG*>(table.data() + 4) = 2;
        std::vector<loonie::ProcessInfo> processes;
        std::wstring error;
        CHECK(!ParseProcessTable(table.data(), table.size(), &processes,
                                 &error));
    }

    // An image-name buffer pointing outside the table.
    {
        const std::vector<RawProcess> raw = {
            {100, L"a.exe", {}}};
        std::vector<NamePatch> patches;
        auto table = MakeTable(raw, &patches);
        for (const NamePatch& patch : patches) {
            const void* outside = table.data() + table.size() + 64;
            std::memcpy(table.data() + patch.fieldOffset, &outside,
                        sizeof(outside));
        }
        std::vector<loonie::ProcessInfo> processes;
        std::wstring error;
        CHECK(!ParseProcessTable(table.data(), table.size(), &processes,
                                 &error));
    }

    // An image-name length that is not a whole number of code units.
    {
        const std::vector<RawProcess> raw = {{100, L"abc", {}}};
        std::vector<NamePatch> patches;
        auto table = MakeTable(raw, &patches);
        // Length lives at ImageName+0; odd byte length is malformed.
        *reinterpret_cast<USHORT*>(
            table.data() +
            offsetof(nt::ProcessInformation, ImageName)) = 5;
        std::vector<loonie::ProcessInfo> processes;
        std::wstring error;
        CHECK(!ParseProcessTable(table.data(), table.size(), &processes,
                                 &error));
    }

    // Null input with nonzero size is refused, and so is an empty table: the
    // kernel never returns zero bytes, so an empty buffer is truncated input,
    // not an empty process list.
    {
        std::vector<loonie::ProcessInfo> processes;
        std::wstring error;
        CHECK(!ParseProcessTable(nullptr, 8, &processes, &error));
        error.clear();
        CHECK(!ParseProcessTable(nullptr, 0, &processes, &error));
    }
}

}  // namespace test_table
