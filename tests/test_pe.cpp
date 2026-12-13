// test_pe.cpp - PE header inspection over synthetic header blobs, including
// the malformed shapes the parser is required to reject.
#include "harness.h"
#include "pe.h"

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <vector>

namespace test_pe {
namespace {

// Assemble a minimal DOS + NT + optional + section-table header region.
std::vector<std::uint8_t> MakeHeaders(WORD machine,
                                      WORD optionalMagic,
                                      WORD characteristics,
                                      WORD sections,
                                      WORD sizeOfOptionalHeader = 0) {
    const WORD optionalSize =
        sizeOfOptionalHeader
            ? sizeOfOptionalHeader
            : static_cast<WORD>(optionalMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC
                                    ? sizeof(IMAGE_OPTIONAL_HEADER64)
                                    : sizeof(IMAGE_OPTIONAL_HEADER32));

    const DWORD dosSize = 0x40;
    const DWORD ntSize = 4 + sizeof(IMAGE_FILE_HEADER);
    const DWORD sectionTableSize =
        static_cast<DWORD>(sections) * sizeof(IMAGE_SECTION_HEADER);
    std::vector<std::uint8_t> blob(dosSize + ntSize + optionalSize +
                                   sectionTableSize, 0);

    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(blob.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = static_cast<LONG>(dosSize);

    DWORD at = dosSize;
    blob[at] = 'P'; blob[at + 1] = 'E'; blob[at + 2] = 0; blob[at + 3] = 0;
    at += 4;

    auto fileHeader = reinterpret_cast<IMAGE_FILE_HEADER*>(blob.data() + at);
    fileHeader->Machine = machine;
    fileHeader->NumberOfSections = sections;
    fileHeader->SizeOfOptionalHeader = optionalSize;
    fileHeader->Characteristics = characteristics;
    at += sizeof(IMAGE_FILE_HEADER);

    auto optional = reinterpret_cast<IMAGE_OPTIONAL_HEADER*>(blob.data() + at);
    optional->Magic = optionalMagic;
    at += optionalSize;

    // One plausible section header so a full table looks real.
    if (sections > 0) {
        auto section = reinterpret_cast<IMAGE_SECTION_HEADER*>(
            blob.data() + at);
        std::memcpy(section->Name, ".text", 6);
    }
    return blob;
}

}  // namespace

void Run() {
    using loonie::InspectPeImage;
    using loonie::PeStatus;

    // A well-formed x64 DLL header region parses fully.
    {
        const auto blob = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                      IMAGE_NT_OPTIONAL_HDR64_MAGIC,
                                      IMAGE_FILE_DLL, 1);
        const loonie::PeInfo info =
            InspectPeImage(blob.data(), blob.size());
        CHECK_EQ(info.status, PeStatus::Ok);
        CHECK_EQ(info.machine, loonie::PeMachine::Amd64);
        CHECK(info.is64Bit);
        CHECK(info.isDll);
    }

    // Policy-adjacent shapes the parser accepts but the tool refuses.
    {
        const auto exe = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                     IMAGE_NT_OPTIONAL_HDR64_MAGIC,
                                     IMAGE_FILE_EXECUTABLE_IMAGE, 1);
        CHECK_EQ(InspectPeImage(exe.data(), exe.size()).status, PeStatus::NotDll);

        const auto x86 = MakeHeaders(IMAGE_FILE_MACHINE_I386,
                                     IMAGE_NT_OPTIONAL_HDR32_MAGIC,
                                     IMAGE_FILE_DLL, 1);
        const loonie::PeInfo info = InspectPeImage(x86.data(), x86.size());
        CHECK_EQ(info.status, PeStatus::Ok);
        CHECK_EQ(info.machine, loonie::PeMachine::I386);
        CHECK(!info.is64Bit);
    }

    // Machine/optional-header disagreements are rejected.
    {
        const auto mixed = MakeHeaders(IMAGE_FILE_MACHINE_I386,
                                       IMAGE_NT_OPTIONAL_HDR64_MAGIC,
                                       IMAGE_FILE_DLL, 1);
        CHECK_EQ(InspectPeImage(mixed.data(), mixed.size()).status,
                 PeStatus::Malformed);

        const auto reversed = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                          IMAGE_NT_OPTIONAL_HDR32_MAGIC,
                                          IMAGE_FILE_DLL, 1);
        CHECK_EQ(InspectPeImage(reversed.data(), reversed.size()).status,
                 PeStatus::Malformed);

        const auto arm = MakeHeaders(IMAGE_FILE_MACHINE_ARM64,
                                     IMAGE_NT_OPTIONAL_HDR64_MAGIC,
                                     IMAGE_FILE_DLL, 1);
        CHECK_EQ(InspectPeImage(arm.data(), arm.size()).status,
                 PeStatus::UnsupportedMachine);

        const auto zero = MakeHeaders(0, IMAGE_NT_OPTIONAL_HDR64_MAGIC,
                                      IMAGE_FILE_DLL, 1);
        CHECK_EQ(InspectPeImage(zero.data(), zero.size()).status,
                 PeStatus::UnsupportedMachine);
    }

    // Signatures.
    {
        auto noMz = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_FILE_DLL,
                                1);
        reinterpret_cast<IMAGE_DOS_HEADER*>(noMz.data())->e_magic = 0;
        CHECK_EQ(InspectPeImage(noMz.data(), noMz.size()).status,
                 PeStatus::NotPe);

        auto noPe = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_FILE_DLL,
                                1);
        noPe[0x40] = 0;
        CHECK_EQ(InspectPeImage(noPe.data(), noPe.size()).status,
                 PeStatus::NotPe);
    }

    // Offset and size bounds.
    {
        auto inside = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                  IMAGE_NT_OPTIONAL_HDR64_MAGIC,
                                  IMAGE_FILE_DLL, 1);
        reinterpret_cast<IMAGE_DOS_HEADER*>(inside.data())->e_lfanew = 4;
        CHECK_EQ(InspectPeImage(inside.data(), inside.size()).status,
                 PeStatus::Malformed);

        auto beyond = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                  IMAGE_NT_OPTIONAL_HDR64_MAGIC,
                                  IMAGE_FILE_DLL, 1);
        reinterpret_cast<IMAGE_DOS_HEADER*>(beyond.data())->e_lfanew =
            static_cast<LONG>(beyond.size() + 8);
        CHECK_EQ(InspectPeImage(beyond.data(), beyond.size()).status,
                 PeStatus::Malformed);

        auto tiny = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_FILE_DLL,
                                1);
        CHECK_EQ(InspectPeImage(tiny.data(), 8).status, PeStatus::Malformed);
        CHECK_EQ(InspectPeImage(nullptr, 0).status, PeStatus::Malformed);
    }

    // Optional header bounds.
    {
        auto small = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                 IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_FILE_DLL,
                                 1, 16);
        CHECK_EQ(InspectPeImage(small.data(), small.size()).status,
                 PeStatus::Malformed);

        // A larger-than-required optional header is accepted (real images
        // carry data-directory tails).
        const auto padded = MakeHeaders(
            IMAGE_FILE_MACHINE_AMD64, IMAGE_NT_OPTIONAL_HDR64_MAGIC,
            IMAGE_FILE_DLL, 1, sizeof(IMAGE_OPTIONAL_HEADER64) + 16);
        CHECK_EQ(InspectPeImage(padded.data(), padded.size()).status,
                 PeStatus::Ok);
    }

    // Section table bounds.
    {
        auto none = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_FILE_DLL,
                                0);
        CHECK_EQ(InspectPeImage(none.data(), none.size()).status,
                 PeStatus::Malformed);

        const auto many = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                      IMAGE_NT_OPTIONAL_HDR64_MAGIC,
                                      IMAGE_FILE_DLL, 96);
        CHECK_EQ(InspectPeImage(many.data(), many.size()).status, PeStatus::Ok);

        auto tooMany = MakeHeaders(IMAGE_FILE_MACHINE_AMD64,
                                   IMAGE_NT_OPTIONAL_HDR64_MAGIC,
                                   IMAGE_FILE_DLL, 97);
        CHECK_EQ(InspectPeImage(tooMany.data(), tooMany.size()).status,
                 PeStatus::Malformed);
    }

    // Bad optional-header magic.
    {
        const auto bad = MakeHeaders(IMAGE_FILE_MACHINE_AMD64, 0x1234,
                                     IMAGE_FILE_DLL, 1);
        CHECK_EQ(InspectPeImage(bad.data(), bad.size()).status,
                 PeStatus::Malformed);
    }
}

}  // namespace test_pe
