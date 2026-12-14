#include "ue4ss_abi.hpp"

#include <Windows.h>
#include <MinHook.h>

#include <array>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <cstring>
#include <initializer_list>
#include <intrin.h>
#include <span>

using RC::CppUserModBase;

namespace
{
    constexpr std::uintptr_t inventory_admit_rva = 0x609BC0;
    constexpr std::uintptr_t find_unused_slot_rva = 0x6052B0;
    constexpr std::uintptr_t assign_remove_slot_rva = 0x60C9B0;
    constexpr std::uintptr_t active_weapon_slot_rva = 0x6121A0;
    constexpr std::uint32_t expected_image_size = 0x2CE1000;
    constexpr std::uint32_t microsoft_store_timestamp = 0x6A641022;
    constexpr std::uint32_t microsoft_store_august_update_timestamp = 0x6A7A741D;
    constexpr std::uint32_t steam_timestamp = 0x6A6413B4;
    constexpr std::uint32_t steam_august_update_timestamp = 0x6A7A740A;
    constexpr std::uint32_t max_trace_entries = 256;
    constexpr bool enable_stowed_hook = true;
    constexpr bool enable_native_visibility_tasks = false;
    constexpr bool enable_blueprint_visibility_hook = true;
    constexpr std::uintptr_t uobject_outer_offset = 0x20;
    constexpr std::uintptr_t actor_flags_offset = 0x58;
    constexpr std::uint8_t actor_hidden_mask = 0x40;
    constexpr std::uintptr_t weapon_state_flags_offset = 0x3F8;
    constexpr std::uint32_t weapon_stowed_mask = 0x2;
    constexpr std::uintptr_t blam_object_index_offset = 0xF8;
    constexpr std::uintptr_t parent_object_index_offset = 0x100;

    SRWLOCK log_lock = SRWLOCK_INIT;
    RC::Unreal::UFunction::NativeFunc original_is_stowed = nullptr;
    RC::Unreal::UFunction* is_stowed_function = nullptr;
    RC::Unreal::UFunction::NativeFunc original_inventory_state_change = nullptr;
    RC::Unreal::UFunction::NativeFunc original_camera_perspective_change = nullptr;
    RC::Unreal::UFunction* inventory_state_change_function = nullptr;
    RC::Unreal::UFunction* camera_perspective_change_function = nullptr;
    RC::Unreal::UFunction* get_camera_perspective_function = nullptr;
    RC::Unreal::UFunction* get_inventory_state_function = nullptr;
    RC::Unreal::UFunction* belongs_to_player_function = nullptr;
    RC::Unreal::UFunction* is_first_person_actor_function = nullptr;
    RC::Unreal::UClass* item_component_class = nullptr;
    RC::Unreal::UClass* weapon_component_class = nullptr;
    std::atomic_bool native_first_person{true};
    std::atomic_bool pending_inventory_visibility_correction{false};
    std::uint32_t last_blueprint_dependency_mask = UINT32_MAX;
    void* is_stowed_target = nullptr;
    RC::Unreal::UFunction* get_owner_function = nullptr;
    RC::Unreal::UFunction* get_component_by_class_function = nullptr;
    RC::Unreal::UFunction* set_visibility_function = nullptr;
    RC::Unreal::UFunction* set_actor_hidden_function = nullptr;
    RC::Unreal::UClass* synchronization_component_class = nullptr;
    RC::Unreal::UClass* skeletal_mesh_component_class = nullptr;
    std::uint32_t last_stowed_dependency_mask = UINT32_MAX;
    struct VisibilityTask
    {
        std::int32_t datum{-1};
        bool visible{true};
        std::uint16_t attempts{0};
    };
    SRWLOCK visibility_task_lock = SRWLOCK_INIT;
    std::array<VisibilityTask, 16> visibility_tasks{};
    std::size_t visibility_task_count = 0;

    void write_diagnostic(const char* message);
    bool is_readable_memory(const void* address, std::size_t size);

    using DirectFindObjectFunction = RC::Unreal::UObject* (*)(
        RC::Unreal::UClass*, RC::Unreal::UObject*, const wchar_t*, bool, void*);
    using SetFuncPtrFunction = void (*)(
        RC::Unreal::UFunction*, RC::Unreal::UFunction::NativeFunc);

    DirectFindObjectFunction get_direct_find_object()
    {
        static const auto function = reinterpret_cast<DirectFindObjectFunction>(
            GetProcAddress(GetModuleHandleW(L"UE4SS.dll"),
                "?FindObject@UObjectGlobals@Unreal@RC@@YAPEAVUObject@23@PEAVUClass@23@PEAV423@PEB_W_NPEAUObjectSearcher@23@@Z"));
        return function;
    }

    SetFuncPtrFunction get_set_func_ptr()
    {
        static const auto function = reinterpret_cast<SetFuncPtrFunction>(
            GetProcAddress(GetModuleHandleW(L"UE4SS.dll"),
                "?SetFuncPtr@UFunction@Unreal@RC@@QEAAXP6AXPEAVUObject@23@AEAUFFrame@23@PEAX@Z@Z"));
        return function;
    }

    bool set_func_ptr(RC::Unreal::UFunction* function,
                      RC::Unreal::UFunction::NativeFunc target)
    {
        const auto setter = get_set_func_ptr();
        if (!setter || !function || !target)
        {
            return false;
        }
        setter(function, target);
        return true;
    }

    void log_native_thunk(const char* name, void* target)
    {
        HMODULE owner_module = nullptr;
        wchar_t owner_path[MAX_PATH]{};
        unsigned long long owner_rva = 0;
        if (target)
        {
            MEMORY_BASIC_INFORMATION information{};
            if (VirtualQuery(target, &information, sizeof(information)) &&
                information.AllocationBase)
            {
                owner_module = static_cast<HMODULE>(information.AllocationBase);
                owner_rva = reinterpret_cast<const std::uint8_t*>(target) -
                            reinterpret_cast<const std::uint8_t*>(owner_module);
                GetModuleFileNameW(owner_module, owner_path, MAX_PATH);
            }
        }

        char bytes[3 * 64 + 1]{};
        std::size_t cursor = 0;
        if (is_readable_memory(target, 64))
        {
            const auto* source = static_cast<const std::uint8_t*>(target);
            for (std::size_t index = 0; index < 64 && cursor + 3 < sizeof(bytes); ++index)
            {
                cursor += static_cast<std::size_t>(std::snprintf(
                    bytes + cursor, sizeof(bytes) - cursor, "%02X%s",
                    source[index], index == 63 ? "" : " "));
            }
        }

        char line[1024]{};
        std::snprintf(
            line, sizeof(line),
            "[MoreWeaponSlots] Native thunk %s target=%p module_rva=0x%llX module=%ls bytes=%s.\r\n",
            name, target, owner_rva, owner_path[0] ? owner_path : L"<unknown>",
            bytes[0] ? bytes : "<unreadable>");
        write_diagnostic(line);
    }

    void write_diagnostic(const char* message)
    {
        OutputDebugStringA(message);
        AcquireSRWLockExclusive(&log_lock);

        HANDLE file = CreateFileW(L"MoreWeaponSlots_native.log",
                                  FILE_APPEND_DATA,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  nullptr,
                                  OPEN_ALWAYS,
                                  FILE_ATTRIBUTE_NORMAL,
                                  nullptr);
        if (file != INVALID_HANDLE_VALUE)
        {
            DWORD written = 0;
            WriteFile(file,
                      message,
                      static_cast<DWORD>(std::strlen(message)),
                      &written,
                      nullptr);
            CloseHandle(file);
        }

        ReleaseSRWLockExclusive(&log_lock);
    }

    bool is_readable_memory(const void* address, std::size_t size)
    {
        if (!address || size == 0)
        {
            return false;
        }
        MEMORY_BASIC_INFORMATION information{};
        if (VirtualQuery(address, &information, sizeof(information)) == 0 ||
            information.State != MEM_COMMIT ||
            (information.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0)
        {
            return false;
        }
        const auto start = reinterpret_cast<std::uintptr_t>(address);
        const auto region_end =
            reinterpret_cast<std::uintptr_t>(information.BaseAddress) +
            information.RegionSize;
        return start <= region_end && size <= region_end - start;
    }

    RC::Unreal::UObject* find_first_object(
        const std::initializer_list<std::pair<const wchar_t*, const wchar_t*>>& candidates)
    {
        for (const auto& [class_name, object_name] : candidates)
        {
            if (auto* object = RC::Unreal::UObjectGlobals::FindObject(
                    class_name, object_name, 0, 0))
            {
                return object;
            }
        }
        const auto direct_find_object = get_direct_find_object();
        for (const auto& [class_name, object_name] : candidates)
        {
            (void)class_name;
            if (!object_name || !direct_find_object)
            {
                continue;
            }
            const wchar_t* path = object_name;
            if (std::wcsncmp(path, L"Function ", 9) == 0)
            {
                path += 9;
            }
            else if (std::wcsncmp(path, L"Class ", 6) == 0)
            {
                path += 6;
            }
            if (auto* object = direct_find_object(
                    nullptr, nullptr, path, false, nullptr))
            {
                return object;
            }
        }
        return nullptr;
    }

    bool resolve_extra_slot_stowed_state()
    {
        constexpr std::array candidates{
            std::pair{static_cast<const wchar_t*>(nullptr),
                      L"Function /Script/BlamSynchronization.BlamWeaponComponent:IsStowed"},
            std::pair{static_cast<const wchar_t*>(nullptr),
                      L"/Script/BlamSynchronization.BlamWeaponComponent:IsStowed"},
            std::pair{L"Function",
                      L"/Script/BlamSynchronization.BlamWeaponComponent:IsStowed"},
            std::pair{L"/Script/CoreUObject.Function",
                      L"/Script/BlamSynchronization.BlamWeaponComponent:IsStowed"},
            std::pair{static_cast<const wchar_t*>(nullptr), L"IsStowed"},
        };

        RC::Unreal::UObject* object = nullptr;
        for (const auto& [class_name, object_name] : candidates)
        {
            object = RC::Unreal::UObjectGlobals::FindObject(
                class_name, object_name, 0, 0);
            if (object)
            {
                break;
            }
        }
        if (!object)
        {
            is_stowed_target = nullptr;
        }
        else
        {
            is_stowed_function = reinterpret_cast<RC::Unreal::UFunction*>(object);
            is_stowed_target = reinterpret_cast<void*>(is_stowed_function->GetFuncPtr());
        }

        get_owner_function = reinterpret_cast<RC::Unreal::UFunction*>(
            find_first_object({
                {nullptr, L"Function /Script/Engine.ActorComponent:GetOwner"},
                {nullptr, L"/Script/Engine.ActorComponent:GetOwner"},
                {L"Function", L"/Script/Engine.ActorComponent:GetOwner"},
                {nullptr, L"GetOwner"},
            }));
        get_component_by_class_function = reinterpret_cast<RC::Unreal::UFunction*>(
            find_first_object({
                {nullptr, L"Function /Script/Engine.Actor:GetComponentByClass"},
                {nullptr, L"/Script/Engine.Actor:GetComponentByClass"},
                {L"Function", L"/Script/Engine.Actor:GetComponentByClass"},
                {nullptr, L"GetComponentByClass"},
            }));
        synchronization_component_class = reinterpret_cast<RC::Unreal::UClass*>(
            find_first_object({
                {nullptr, L"Class /Script/BlamSynchronization.BlamObjectSynchronizationComponent"},
                {nullptr, L"/Script/BlamSynchronization.BlamObjectSynchronizationComponent"},
                {L"Class", L"/Script/BlamSynchronization.BlamObjectSynchronizationComponent"},
                {nullptr, L"BlamObjectSynchronizationComponent"},
            }));
        skeletal_mesh_component_class = reinterpret_cast<RC::Unreal::UClass*>(
            find_first_object({
                {nullptr, L"Class /Script/Engine.SkeletalMeshComponent"},
                {nullptr, L"/Script/Engine.SkeletalMeshComponent"},
                {L"Class", L"/Script/Engine.SkeletalMeshComponent"},
            }));
        set_visibility_function = reinterpret_cast<RC::Unreal::UFunction*>(
            find_first_object({
                {nullptr, L"Function /Script/Engine.SceneComponent:SetVisibility"},
                {nullptr, L"/Script/Engine.SceneComponent:SetVisibility"},
                {L"Function", L"/Script/Engine.SceneComponent:SetVisibility"},
            }));
        set_actor_hidden_function = reinterpret_cast<RC::Unreal::UFunction*>(
            find_first_object({
                {nullptr, L"Function /Script/Engine.Actor:SetActorHiddenInGame"},
                {nullptr, L"/Script/Engine.Actor:SetActorHiddenInGame"},
                {L"Function", L"/Script/Engine.Actor:SetActorHiddenInGame"},
            }));

        const std::uint32_t missing_mask = !is_stowed_target ? 1u : 0u;
        if (missing_mask != last_stowed_dependency_mask)
        {
            last_stowed_dependency_mask = missing_mask;
            char line[640]{};
            HMODULE owner_module = nullptr;
            wchar_t owner_path[MAX_PATH]{};
            unsigned long long owner_rva = 0;
            if (is_stowed_target)
            {
                MEMORY_BASIC_INFORMATION information{};
                if (VirtualQuery(is_stowed_target, &information, sizeof(information)) &&
                    information.AllocationBase)
                {
                    owner_module = static_cast<HMODULE>(information.AllocationBase);
                    owner_rva = reinterpret_cast<const std::uint8_t*>(is_stowed_target) -
                                reinterpret_cast<const std::uint8_t*>(owner_module);
                    GetModuleFileNameW(owner_module, owner_path, MAX_PATH);
                }
            }
            std::snprintf(
                line,
                sizeof(line),
                "[MoreWeaponSlots] Direct stowed dependency status: IsStowed=%s target=%p module_rva=0x%llX module=%ls.\r\n",
                is_stowed_target ? "ready" : "missing",
                is_stowed_target,
                owner_rva,
                owner_path[0] ? owner_path : L"<unknown>");
            write_diagnostic(line);
            log_native_thunk(
                "SceneComponent.SetVisibility",
                set_visibility_function
                    ? reinterpret_cast<void*>(set_visibility_function->GetFuncPtr())
                    : nullptr);
        }
        return missing_mask == 0;
    }

    struct FunctionSignature
    {
        const char* name;
        std::uintptr_t rva;
        std::array<std::uint8_t, 32> bytes;
    };

    constexpr std::array signatures{
        FunctionSignature{"get_weapon_by_slot", 0x604FC0,
                          {0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74,
                           0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x65,
                           0x48, 0x8B, 0x04, 0x25, 0x58, 0x00, 0x00, 0x00,
                           0x44, 0x8B, 0x05, 0x51, 0xD7, 0x76, 0x00, 0x48}},
        FunctionSignature{"find_unused_slot", 0x6052B0,
                          {0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83,
                           0xEC, 0x20, 0x65, 0x48, 0x8B, 0x04, 0x25, 0x58,
                           0x00, 0x00, 0x00, 0x8B, 0x15, 0x67, 0xD4, 0x76,
                           0x00, 0x8B, 0xF9, 0x48, 0x8B, 0x1C, 0xD0, 0xB8}},
        FunctionSignature{"inventory_admit_item", inventory_admit_rva,
                          {0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57,
                           0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                           0x48, 0x8D, 0x6C, 0x24, 0xD9, 0x48, 0x81, 0xEC,
                           0xB0, 0x00, 0x00, 0x00, 0x44, 0x8B, 0x0D, 0x4D}},
        FunctionSignature{"cycle_valid_slot", 0x60B790,
                          {0x48, 0x89, 0x5C, 0x24, 0x18, 0x89, 0x54, 0x24,
                           0x10, 0x89, 0x4C, 0x24, 0x08, 0x55, 0x56, 0x57,
                           0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                           0x48, 0x83, 0xEC, 0x30, 0x65, 0x48, 0x8B, 0x04}},
        FunctionSignature{"active_weapon_slot", active_weapon_slot_rva,
                          {0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C,
                           0x24, 0x18, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41,
                           0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x8B,
                           0x15, 0x73, 0x05, 0x76, 0x00, 0x65, 0x48, 0x8B}},
        FunctionSignature{"assign_remove_slot", 0x60C9B0,
                          {0x40, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41,
                           0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC,
                           0x28, 0x44, 0x8B, 0x15, 0x68, 0x5D, 0x76, 0x00,
                           0x41, 0x8B, 0xE9, 0x65, 0x48, 0x8B, 0x04, 0x25}},
    };
    std::array<std::uintptr_t, signatures.size()> resolved_signature_rvas{};

    std::pair<std::uintptr_t, std::size_t> find_unique_executable_signature(
        const std::uint8_t* module, const IMAGE_NT_HEADERS64* nt,
        const std::array<std::uint8_t, 32>& bytes)
    {
        std::uintptr_t match_rva = 0;
        std::size_t match_count = 0;
        const auto* section = IMAGE_FIRST_SECTION(nt);
        for (std::uint16_t index = 0;
             index < nt->FileHeader.NumberOfSections; ++index, ++section)
        {
            if ((section->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0)
            {
                continue;
            }
            const auto section_rva = static_cast<std::uintptr_t>(
                section->VirtualAddress);
            const auto requested_size = static_cast<std::size_t>(
                std::max(section->Misc.VirtualSize, section->SizeOfRawData));
            if (section_rva >= nt->OptionalHeader.SizeOfImage)
            {
                continue;
            }
            const auto section_size = std::min<std::size_t>(
                requested_size,
                nt->OptionalHeader.SizeOfImage - section_rva);
            for (std::size_t offset = 0;
                 offset + bytes.size() <= section_size; ++offset)
            {
                if (std::memcmp(module + section_rva + offset,
                                bytes.data(), bytes.size()) == 0)
                {
                    match_rva = section_rva + offset;
                    ++match_count;
                    if (match_count > 1)
                    {
                        return {0, match_count};
                    }
                }
            }
        }
        return {match_rva, match_count};
    }

    enum class ValidationResult
    {
        not_loaded,
        rejected,
        matched,
    };

    using GetWeaponBySlotFunction = std::int32_t(__fastcall*)(std::int32_t unit_datum,
                                                              std::int32_t slot);
    using InventoryAdmitFunction = bool(__fastcall*)(std::int32_t unit_datum,
                                                      std::int32_t item_datum,
                                                      std::int32_t action);
    using FindUnusedSlotFunction = std::int32_t(__fastcall*)(std::int32_t unit_datum);
    using CycleValidSlotFunction = std::uint16_t(__fastcall*)(std::int32_t unit_datum,
                                                              std::int32_t criterion,
                                                              std::int32_t start_slot,
                                                              std::int32_t direction);
    using AssignRemoveSlotFunction = void(__fastcall*)(std::int32_t unit_datum,
                                                       std::int32_t slot,
                                                       std::int32_t item_datum,
                                                       std::int32_t reason);
    using ActiveWeaponSlotFunction = std::uint16_t(__fastcall*)(
        std::int32_t unit_datum);

    GetWeaponBySlotFunction get_weapon_by_slot = nullptr;
    InventoryAdmitFunction original_inventory_admit = nullptr;
    FindUnusedSlotFunction original_find_unused_slot = nullptr;
    AssignRemoveSlotFunction original_assign_remove_slot = nullptr;
    CycleValidSlotFunction original_cycle_valid_slot = nullptr;
    ActiveWeaponSlotFunction original_active_weapon_slot = nullptr;
    void* active_weapon_slot_target = nullptr;
    void* inventory_admit_target = nullptr;
    void* find_unused_slot_target = nullptr;
    void* assign_remove_slot_target = nullptr;
    void* cycle_valid_slot_target = nullptr;
    const std::uint8_t* validated_module = nullptr;
    std::atomic_uint32_t trace_count{0};
    std::atomic_int32_t observed_player_unit{-1};
    std::atomic_int32_t last_active_unit{-1};
    std::atomic_int32_t last_active_slot{-1};
    std::atomic_int32_t pending_restore_unit{-1};
    std::atomic_int32_t pending_restore_slot{-1};
    std::atomic_int32_t pending_restore_item{-1};
    std::atomic_uint64_t pending_restore_due{0};
    std::atomic_int32_t completed_skull_unit{-1};
    std::atomic_int32_t completed_skull_item{-1};
    std::atomic_uint64_t completed_skull_until{0};
    std::atomic_uint32_t cycle_trace_count{0};
    std::atomic_int32_t pending_equip_unit{-1};
    std::atomic_int32_t pending_equip_item{-1};
    std::atomic_int32_t pending_equip_slot{-1};
    std::atomic_uint64_t pending_equip_due{0};
    std::atomic_int32_t initialized_visibility_unit{-1};
    std::atomic_int32_t initialized_visibility_datum{-1};
    bool hook_initialized = false;
    bool hook_installed = false;
    thread_local bool trace_slot_query = false;
    thread_local std::int32_t traced_unit_datum = -1;
    thread_local std::int32_t traced_inventory_action = -1;
    thread_local bool allow_active_slot_replacement = false;
    thread_local bool native_npc_trade_active = false;
    thread_local std::int32_t native_npc_trade_unit = -1;
    thread_local std::int32_t native_npc_trade_slot = -1;
    thread_local std::int32_t native_npc_trade_outgoing = -1;

    void is_stowed_detour(RC::Unreal::UObject* component,
                          RC::Unreal::FFrame& frame,
                          void* result)
    {
        original_is_stowed(component, frame, result);
        if (!component || !result || *static_cast<bool*>(result))
        {
            return;
        }

        // IsStowed's verified Steam implementation reads bit 1 of the dword at
        // UBlamWeaponComponent+0x3F8.  UObject::Outer at +0x20 is this
        // component's weapon actor; AActor::bHidden is bit 6 at +0x58.  Extra
        // inventory weapons are already hidden actors, so promote that stable
        // presentation state into the actual stowed flag.  This path performs
        // no ProcessEvent calls and dereferences no guessed synchronization
        // object pointers.
        auto* component_bytes = reinterpret_cast<std::uint8_t*>(component);
        if (!is_readable_memory(component_bytes + uobject_outer_offset,
                                sizeof(void*)) ||
            !is_readable_memory(component_bytes + weapon_state_flags_offset,
                                sizeof(std::uint32_t)))
        {
            return;
        }

        const auto* owner_actor = *reinterpret_cast<const std::uint8_t* const*>(
            component_bytes + uobject_outer_offset);
        if (!owner_actor ||
            !is_readable_memory(owner_actor + actor_flags_offset,
                                sizeof(std::uint8_t)) ||
            (owner_actor[actor_flags_offset] & actor_hidden_mask) == 0)
        {
            return;
        }

        auto* state_flags = reinterpret_cast<std::uint32_t*>(
            component_bytes + weapon_state_flags_offset);
        *state_flags |= weapon_stowed_mask;
        *static_cast<bool*>(result) = true;
    }

    bool try_install_stowed_hook()
    {
        if (original_is_stowed)
        {
            return true;
        }
        if (!hook_initialized || !get_weapon_by_slot ||
            !resolve_extra_slot_stowed_state())
        {
            return false;
        }

        const auto create_status = MH_CreateHook(
            is_stowed_target,
            reinterpret_cast<void*>(&is_stowed_detour),
            reinterpret_cast<void**>(&original_is_stowed));
        if (create_status != MH_OK)
        {
            original_is_stowed = nullptr;
            write_diagnostic(
                "[MoreWeaponSlots] Extra-slot stowed-state hook creation failed; will retry.\r\n");
            return false;
        }
        if (MH_EnableHook(is_stowed_target) != MH_OK)
        {
            MH_RemoveHook(is_stowed_target);
            original_is_stowed = nullptr;
            write_diagnostic(
                "[MoreWeaponSlots] Extra-slot stowed-state hook enable failed; will retry.\r\n");
            return false;
        }

        write_diagnostic(
            "[MoreWeaponSlots] Extra-slot stowed-state correction enabled.\r\n");
        return true;
    }

    void queue_slot_two_visibility(std::int32_t datum, bool visible)
    {
        if (!enable_native_visibility_tasks)
        {
            return;
        }
        if (datum == -1)
        {
            return;
        }
        AcquireSRWLockExclusive(&visibility_task_lock);
        if (visibility_task_count < visibility_tasks.size())
        {
            visibility_tasks[visibility_task_count++] = {datum, visible, 0};
        }
        ReleaseSRWLockExclusive(&visibility_task_lock);
        char line[192]{};
        std::snprintf(line, sizeof(line),
                      "[MoreWeaponSlots] queued native visibility datum=0x%08X visible=%d.\r\n",
                      static_cast<unsigned int>(datum), visible ? 1 : 0);
        write_diagnostic(line);
    }

    RC::Unreal::UObject* get_component(
        RC::Unreal::UObject* actor, RC::Unreal::UClass* component_class)
    {
        if (!actor || !component_class || !get_component_by_class_function)
        {
            return nullptr;
        }
        struct Params
        {
            RC::Unreal::UClass* component_class;
            RC::Unreal::UObject* return_value;
        } params{component_class, nullptr};
        actor->ProcessEvent(get_component_by_class_function, &params);
        return params.return_value;
    }

    bool frame_contains_function(RC::Unreal::FFrame& frame,
                                 RC::Unreal::UFunction* function)
    {
        if (!function || !is_readable_memory(&frame, 0x100))
        {
            return false;
        }
        const auto* words = reinterpret_cast<void* const*>(&frame);
        for (std::size_t index = 0; index < 0x100 / sizeof(void*); ++index)
        {
            if (words[index] == function)
            {
                return true;
            }
        }
        return false;
    }

    bool call_bool(RC::Unreal::UObject* object, RC::Unreal::UFunction* function)
    {
        if (!object || !function)
        {
            return false;
        }
        struct Params { bool return_value; } params{false};
        object->ProcessEvent(function, &params);
        return params.return_value;
    }

    std::uint8_t call_byte(RC::Unreal::UObject* object,
                           RC::Unreal::UFunction* function)
    {
        if (!object || !function)
        {
            return 0;
        }
        struct Params { std::uint8_t return_value; } params{0};
        object->ProcessEvent(function, &params);
        return params.return_value;
    }

    void set_component_visibility(RC::Unreal::UObject* component, bool visible)
    {
        if (!component || !set_visibility_function)
        {
            return;
        }
        struct Params
        {
            bool new_visibility;
            bool propagate_to_children;
        } params{visible, true};
        component->ProcessEvent(set_visibility_function, &params);
    }

    bool is_player_holstered_weapon_actor(RC::Unreal::UObject* actor)
    {
        if (!actor || !item_component_class || !weapon_component_class ||
            !get_inventory_state_function || !belongs_to_player_function ||
            !is_stowed_function)
        {
            return false;
        }
        if (is_first_person_actor_function &&
            call_bool(actor, is_first_person_actor_function))
        {
            return false;
        }
        auto* item = get_component(actor, item_component_class);
        auto* weapon = get_component(actor, weapon_component_class);
        return item && weapon &&
               call_byte(item, get_inventory_state_function) == 3 &&
               call_bool(item, belongs_to_player_function) &&
               call_bool(weapon, is_stowed_function);
    }

    void correct_live_weapon_actor(RC::Unreal::UObject* actor, bool visible)
    {
        if (!actor || !skeletal_mesh_component_class)
        {
            return;
        }
        if (!is_player_holstered_weapon_actor(actor))
        {
            return;
        }
        set_component_visibility(
            get_component(actor, skeletal_mesh_component_class), visible);
    }

    void correct_all_player_holstered_weapons(bool visible)
    {
        std::vector<RC::Unreal::UObject*> actors;
        RC::Unreal::UObjectGlobals::FindAllOf(L"BP_BaseWeaponActor_C", actors);
        for (auto* actor : actors)
        {
            correct_live_weapon_actor(actor, visible);
        }
    }

    void inventory_state_change_detour(RC::Unreal::UObject* context,
                                       RC::Unreal::FFrame& frame,
                                       void* result)
    {
        original_inventory_state_change(context, frame, result);
        if (native_first_person.load(std::memory_order_relaxed))
        {
            correct_live_weapon_actor(context, false);
            pending_inventory_visibility_correction.store(
                true, std::memory_order_release);
        }
    }

    void camera_perspective_change_detour(RC::Unreal::UObject* context,
                                          RC::Unreal::FFrame& frame,
                                          void* result)
    {
        original_camera_perspective_change(context, frame, result);
        if (context && get_camera_perspective_function)
        {
            const bool first_person =
                call_byte(context, get_camera_perspective_function) == 1;
            native_first_person.store(first_person, std::memory_order_relaxed);
            correct_all_player_holstered_weapons(!first_person);
        }
    }

    bool try_install_blueprint_visibility_hook()
    {
        if (original_inventory_state_change &&
            original_camera_perspective_change)
        {
            return true;
        }
        inventory_state_change_function = reinterpret_cast<RC::Unreal::UFunction*>(
            find_first_object({
                {nullptr, L"Function /Game/_Prototypes/SynchronizationTestContent/BaseTestActors/BP_BaseWeaponActor.BP_BaseWeaponActor_C:BndEvt__BP_BaseWeaponActor_BlamItem_K2Node_ComponentBoundEvent_3_OnInventoryStateChanged__DelegateSignature"},
                {L"Function", L"/Game/_Prototypes/SynchronizationTestContent/BaseTestActors/BP_BaseWeaponActor.BP_BaseWeaponActor_C:BndEvt__BP_BaseWeaponActor_BlamItem_K2Node_ComponentBoundEvent_3_OnInventoryStateChanged__DelegateSignature"},
                {nullptr, L"Function /Game/_Prototypes/SynchronizationTestContent/BaseTestActors/BP_BaseWeaponActor.BP_BaseWeaponActor_C:HandleInventoryStateChange"},
                {nullptr, L"/Game/_Prototypes/SynchronizationTestContent/BaseTestActors/BP_BaseWeaponActor.BP_BaseWeaponActor_C:HandleInventoryStateChange"},
                {L"Function", L"/Game/_Prototypes/SynchronizationTestContent/BaseTestActors/BP_BaseWeaponActor.BP_BaseWeaponActor_C:HandleInventoryStateChange"},
            }));
        camera_perspective_change_function = reinterpret_cast<RC::Unreal::UFunction*>(
            find_first_object({
                {nullptr, L"Function /Game/_Prototypes/SynchronizationTestContent/Assets/Equipments/BP_Flashlight_EquipmentActor.BP_Flashlight_EquipmentActor_C:HandleCameraPerspectiveChange"},
                {nullptr, L"/Game/_Prototypes/SynchronizationTestContent/Assets/Equipments/BP_Flashlight_EquipmentActor.BP_Flashlight_EquipmentActor_C:HandleCameraPerspectiveChange"},
                {L"Function", L"/Game/_Prototypes/SynchronizationTestContent/Assets/Equipments/BP_Flashlight_EquipmentActor.BP_Flashlight_EquipmentActor_C:HandleCameraPerspectiveChange"},
            }));
        get_camera_perspective_function = reinterpret_cast<RC::Unreal::UFunction*>(
            find_first_object({
                {nullptr, L"Function /Game/_Prototypes/SynchronizationTestContent/Assets/Equipments/BP_Flashlight_EquipmentActor.BP_Flashlight_EquipmentActor_C:GetCameraPerspective"},
                {L"Function", L"/Game/_Prototypes/SynchronizationTestContent/Assets/Equipments/BP_Flashlight_EquipmentActor.BP_Flashlight_EquipmentActor_C:GetCameraPerspective"},
            }));
        is_first_person_actor_function = reinterpret_cast<RC::Unreal::UFunction*>(
            find_first_object({
                {nullptr, L"Function /Game/_Prototypes/SynchronizationTestContent/BaseTestActors/BP_BaseWeaponActor.BP_BaseWeaponActor_C:isFirstPersonActor?"},
                {L"Function", L"/Game/_Prototypes/SynchronizationTestContent/BaseTestActors/BP_BaseWeaponActor.BP_BaseWeaponActor_C:isFirstPersonActor?"},
            }));
        get_inventory_state_function = reinterpret_cast<RC::Unreal::UFunction*>(
            find_first_object({
                {nullptr, L"Function /Script/BlamSynchronization.BlamItemComponent:GetInventoryState"},
                {nullptr, L"/Script/BlamSynchronization.BlamItemComponent:GetInventoryState"},
                {L"Function", L"/Script/BlamSynchronization.BlamItemComponent:GetInventoryState"},
            }));
        belongs_to_player_function = reinterpret_cast<RC::Unreal::UFunction*>(
            find_first_object({
                {nullptr, L"Function /Script/BlamSynchronization.BlamItemComponent:BelongsToPlayer"},
                {nullptr, L"/Script/BlamSynchronization.BlamItemComponent:BelongsToPlayer"},
                {L"Function", L"/Script/BlamSynchronization.BlamItemComponent:BelongsToPlayer"},
            }));
        item_component_class = reinterpret_cast<RC::Unreal::UClass*>(
            find_first_object({
                {nullptr, L"Class /Script/BlamSynchronization.BlamItemComponent"},
                {nullptr, L"/Script/BlamSynchronization.BlamItemComponent"},
                {L"Class", L"/Script/BlamSynchronization.BlamItemComponent"},
            }));
        weapon_component_class = reinterpret_cast<RC::Unreal::UClass*>(
            find_first_object({
                {nullptr, L"Class /Script/BlamSynchronization.BlamWeaponComponent"},
                {nullptr, L"/Script/BlamSynchronization.BlamWeaponComponent"},
                {L"Class", L"/Script/BlamSynchronization.BlamWeaponComponent"},
            }));

        const std::uint32_t missing_mask =
            (!inventory_state_change_function ? 1u : 0u) |
            (!camera_perspective_change_function ? 2u : 0u) |
            (!get_camera_perspective_function ? 4u : 0u) |
            (!get_inventory_state_function ? 8u : 0u) |
            (!belongs_to_player_function ? 16u : 0u) |
            (!item_component_class ? 32u : 0u) |
            (!weapon_component_class ? 64u : 0u) |
            (!set_visibility_function ? 128u : 0u) |
            (!skeletal_mesh_component_class ? 256u : 0u) |
            (!is_stowed_function ? 512u : 0u);
        if (missing_mask != last_blueprint_dependency_mask)
        {
            last_blueprint_dependency_mask = missing_mask;
            char line[512]{};
            std::snprintf(line, sizeof(line),
                "[MoreWeaponSlots] Native visibility dependencies mask=0x%03X inventory=%p camera=%p camera_get=%p inventory_get=%p belongs=%p item_class=%p weapon_class=%p set_visibility=%p mesh_class=%p stowed=%p.\r\n",
                missing_mask, inventory_state_change_function,
                camera_perspective_change_function,
                get_camera_perspective_function, get_inventory_state_function,
                belongs_to_player_function, item_component_class,
                weapon_component_class, set_visibility_function,
                skeletal_mesh_component_class, is_stowed_function);
            write_diagnostic(line);
        }
        if (missing_mask != 0)
        {
            return false;
        }
        const auto inventory_target = inventory_state_change_function->GetFuncPtr();
        const auto camera_target = camera_perspective_change_function->GetFuncPtr();
        if (!inventory_target || !camera_target)
        {
            char line[256]{};
            std::snprintf(line, sizeof(line),
                "[MoreWeaponSlots] Event wrapper targets missing inventory=%p camera=%p.\r\n",
                reinterpret_cast<void*>(inventory_target),
                reinterpret_cast<void*>(camera_target));
            write_diagnostic(line);
            return false;
        }

        original_inventory_state_change = inventory_target;
        original_camera_perspective_change = camera_target;
        if (!set_func_ptr(inventory_state_change_function,
                          &inventory_state_change_detour) ||
            !set_func_ptr(camera_perspective_change_function,
                          &camera_perspective_change_detour))
        {
            if (original_inventory_state_change)
            {
                set_func_ptr(inventory_state_change_function,
                             original_inventory_state_change);
            }
            if (original_camera_perspective_change)
            {
                set_func_ptr(camera_perspective_change_function,
                             original_camera_perspective_change);
            }
            original_inventory_state_change = nullptr;
            original_camera_perspective_change = nullptr;
            write_diagnostic(
                "[MoreWeaponSlots] UE4SS event-function setter unavailable; will retry.\r\n");
            return false;
        }
        write_diagnostic(
            "[MoreWeaponSlots] Native event-driven first-person visibility wrappers enabled.\r\n");
        return true;
    }

    void process_slot_two_visibility_tasks()
    {
        if (!enable_native_visibility_tasks)
        {
            return;
        }
        std::array<VisibilityTask, 16> tasks{};
        std::size_t task_count = 0;
        AcquireSRWLockExclusive(&visibility_task_lock);
        task_count = visibility_task_count;
        std::copy_n(visibility_tasks.begin(), task_count, tasks.begin());
        visibility_task_count = 0;
        ReleaseSRWLockExclusive(&visibility_task_lock);

        if (task_count == 0)
        {
            return;
        }

        std::vector<RC::Unreal::UObject*> synchronization_components;
        RC::Unreal::UObjectGlobals::FindAllOf(
            L"BlamObjectSynchronizationComponent", synchronization_components);
        for (const auto& task : std::span(tasks.data(), task_count))
        {
            bool applied = false;
            for (auto* synchronization_component : synchronization_components)
            {
                const auto* sync_bytes = reinterpret_cast<const std::uint8_t*>(
                    synchronization_component);
                if (!sync_bytes ||
                    !is_readable_memory(sync_bytes + blam_object_index_offset,
                                        sizeof(std::int32_t)))
                {
                    continue;
                }
                const auto synchronized_datum =
                    *reinterpret_cast<const std::int32_t*>(
                        sync_bytes + blam_object_index_offset);
                if ((synchronized_datum & 0xFFFF) != (task.datum & 0xFFFF))
                {
                    continue;
                }
                if (!is_readable_memory(sync_bytes + uobject_outer_offset,
                                        sizeof(void*)))
                {
                    continue;
                }
                auto* owner = *reinterpret_cast<std::uint8_t* const*>(
                    sync_bytes + uobject_outer_offset);
                if (!owner ||
                    !is_readable_memory(owner + actor_flags_offset,
                                        sizeof(std::uint8_t)))
                {
                    continue;
                }

                if (!set_actor_hidden_function)
                {
                    continue;
                }
                struct HiddenParams
                {
                    bool new_hidden;
                } params{!task.visible};
                reinterpret_cast<RC::Unreal::UObject*>(owner)->ProcessEvent(
                    set_actor_hidden_function, &params);

                char line[224]{};
                std::snprintf(line, sizeof(line),
                              "[MoreWeaponSlots] native slot-1 actor datum=0x%08X hidden=%d.\r\n",
                              static_cast<unsigned int>(task.datum),
                              task.visible ? 0 : 1);
                write_diagnostic(line);
                applied = true;
                break;
            }
            if (!applied && task.attempts < 120)
            {
                auto retry = task;
                ++retry.attempts;
                AcquireSRWLockExclusive(&visibility_task_lock);
                if (visibility_task_count < visibility_tasks.size())
                {
                    visibility_tasks[visibility_task_count++] = retry;
                }
                ReleaseSRWLockExclusive(&visibility_task_lock);
            }
            else if (!applied)
            {
                char line[320]{};
                std::snprintf(line, sizeof(line),
                              "[MoreWeaponSlots] native visibility resolution exhausted datum=0x%08X visible=%d synchronization_components=%zu.\r\n",
                              static_cast<unsigned int>(task.datum),
                              task.visible ? 1 : 0,
                              synchronization_components.size());
                write_diagnostic(line);
                const auto unit_datum =
                    initialized_visibility_unit.load(std::memory_order_relaxed);
                std::size_t attached_logged = 0;
                RC::Unreal::UObject* fallback_owner = nullptr;
                std::uint16_t fallback_index = 0;
                const auto working_two = get_weapon_by_slot
                    ? get_weapon_by_slot(unit_datum, 2) : -1;
                const auto working_three = get_weapon_by_slot
                    ? get_weapon_by_slot(unit_datum, 3) : -1;
                for (auto* component : synchronization_components)
                {
                    const auto* bytes = reinterpret_cast<const std::uint8_t*>(component);
                    if (!bytes || !is_readable_memory(
                            bytes + parent_object_index_offset,
                            sizeof(std::int32_t)) ||
                        !is_readable_memory(bytes + blam_object_index_offset,
                                            sizeof(std::int32_t)))
                    {
                        continue;
                    }
                    const auto parent = *reinterpret_cast<const std::int32_t*>(
                        bytes + parent_object_index_offset);
                    if ((parent & 0xFFFF) != (unit_datum & 0xFFFF))
                    {
                        continue;
                    }
                    const auto object = *reinterpret_cast<const std::int32_t*>(
                        bytes + blam_object_index_offset);
                    const auto object_index = static_cast<std::uint16_t>(object);
                    if (object != working_two && object != working_three &&
                        object_index > fallback_index &&
                        is_readable_memory(bytes + uobject_outer_offset,
                                           sizeof(void*)))
                    {
                        auto* candidate_owner = *reinterpret_cast<RC::Unreal::UObject* const*>(
                            bytes + uobject_outer_offset);
                        if (candidate_owner)
                        {
                            fallback_index = object_index;
                            fallback_owner = candidate_owner;
                        }
                    }
                    char attached_line[256]{};
                    std::snprintf(attached_line, sizeof(attached_line),
                                  "[MoreWeaponSlots] attached presentation candidate object=0x%08X parent=0x%08X component=%p.\r\n",
                                  static_cast<unsigned int>(object),
                                  static_cast<unsigned int>(parent), component);
                    write_diagnostic(attached_line);
                    if (++attached_logged >= 16) break;
                }
                if (fallback_owner && set_actor_hidden_function)
                {
                    struct HiddenParams
                    {
                        bool new_hidden;
                    } params{!task.visible};
                    fallback_owner->ProcessEvent(set_actor_hidden_function, &params);
                    char fallback_line[256]{};
                    std::snprintf(fallback_line, sizeof(fallback_line),
                                  "[MoreWeaponSlots] native slot-1 wrapper index=0x%04X hidden=%d.\r\n",
                                  fallback_index, task.visible ? 0 : 1);
                    write_diagnostic(fallback_line);
                }
            }
        }
    }

    bool __fastcall inventory_admit_detour(std::int32_t unit_datum,
                                           std::int32_t item_datum,
                                           std::int32_t action)
    {
        const auto return_address =
            reinterpret_cast<const std::uint8_t*>(_ReturnAddress());
        const auto caller_rva =
            validated_module && return_address >= validated_module
                ? static_cast<unsigned long long>(return_address - validated_module)
                : 0ULL;
        const bool skull_admission_path = caller_rva == 0x65BDD0ULL;

        if (action == 3 || action == 4)
        {
            observed_player_unit.store(unit_datum, std::memory_order_relaxed);
        }
        const bool should_trace_slot = action == 3 || action == 4;
        std::array<std::int32_t, 4> slots_before{-1, -1, -1, -1};
        if ((action == 3 || action == 4) && get_weapon_by_slot)
        {
            for (std::int32_t slot = 0; slot < 4; ++slot)
            {
                slots_before[slot] = get_weapon_by_slot(unit_datum, slot);
            }
        }
        if (should_trace_slot)
        {
            traced_unit_datum = unit_datum;
            traced_inventory_action = action;
            trace_slot_query = true;
        }

        std::int32_t actual_free_slot = -1;
        if (action == 3 || action == 4)
        {
            for (std::int32_t slot = 0; slot < 4; ++slot)
            {
                if (slots_before[slot] == -1)
                {
                    actual_free_slot = slot;
                    break;
                }
            }
        }

        const bool inventory_full =
            should_trace_slot && actual_free_slot < 0 &&
            slots_before[0] != -1 && slots_before[1] != -1 &&
            slots_before[2] != -1 && slots_before[3] != -1;

        bool result = false;
        const auto remembered_unit =
            last_active_unit.load(std::memory_order_relaxed);
        const auto remembered_slot =
            last_active_slot.load(std::memory_order_relaxed);

        const bool suppress_completed_skull =
            inventory_full && action == 3 && skull_admission_path &&
            unit_datum == completed_skull_unit.load(std::memory_order_relaxed) &&
            item_datum == completed_skull_item.load(std::memory_order_relaxed) &&
            GetTickCount64() <= completed_skull_until.load(std::memory_order_acquire);

        if (suppress_completed_skull)
        {
            result = true;
        }
        else if (inventory_full && action == 3 && skull_admission_path &&
            remembered_unit == unit_datum &&
            remembered_slot >= 0 && remembered_slot < 4)
        {
            // This is intentionally atomic.  The native admission sees a real
            // vacancy and records the skull pickup, then the prior weapon is
            // restored before first-person presentation can attach the skull or
            // begin a drop transition.  No skull animation is attempted here.
            const auto bridge_slot = remembered_slot;
            const auto previous_item = slots_before[bridge_slot];
            pending_restore_due.store(0, std::memory_order_release);
            original_assign_remove_slot(unit_datum, bridge_slot, -1, -1);
            result = original_inventory_admit(unit_datum, item_datum, 3);
            if (result)
            {
                original_assign_remove_slot(unit_datum,
                                            bridge_slot,
                                            previous_item,
                                            -1);
                completed_skull_unit.store(unit_datum, std::memory_order_relaxed);
                completed_skull_item.store(item_datum, std::memory_order_relaxed);
                completed_skull_until.store(GetTickCount64() + 2000,
                                            std::memory_order_release);
            }
            else
            {
                original_assign_remove_slot(unit_datum,
                                            bridge_slot,
                                            previous_item,
                                            -1);
            }
            char line[320]{};
            std::snprintf(line, sizeof(line),
                          "[MoreWeaponSlots] function-driven skull transaction caller=0x%llX slot=%d previous=0x%08X skull=0x%08X admitted=%d.\r\n",
                          caller_rva,
                          bridge_slot,
                          static_cast<unsigned int>(previous_item),
                          static_cast<unsigned int>(item_datum),
                          result ? 1 : 0);
            write_diagnostic(line);
        }
        else if (inventory_full && action == 4 && caller_rva == 0x65C2D5ULL &&
                 remembered_unit == unit_datum &&
                 remembered_slot >= 0 && remembered_slot < 4)
        {
            const auto outgoing = slots_before[remembered_slot];
            native_npc_trade_active = true;
            native_npc_trade_unit = unit_datum;
            native_npc_trade_slot = -1;
            native_npc_trade_outgoing = -1;
            result = original_inventory_admit(unit_datum, item_datum, action);
            native_npc_trade_active = false;
            native_npc_trade_unit = -1;

            const auto removed_slot = native_npc_trade_slot;
            const auto actual_outgoing = native_npc_trade_outgoing;
            const auto item_after_native = removed_slot >= 0 && removed_slot < 4
                ? get_weapon_by_slot(unit_datum, removed_slot)
                : -2;
            if (!result && removed_slot >= 0 && removed_slot < 4 &&
                item_after_native == -1)
            {
                original_assign_remove_slot(unit_datum,
                                            removed_slot,
                                            item_datum,
                                            -1);
                result = true;
                write_diagnostic(
                    "[MoreWeaponSlots] native NPC trade needed vacancy-fill fallback; preserving native continuation.\r\n");
            }
            char line[320]{};
            std::snprintf(line, sizeof(line),
                          "[MoreWeaponSlots] native NPC trade bridge slot=%d outgoing=0x%08X incoming=0x%08X result=%d.\r\n",
                          removed_slot,
                          static_cast<unsigned int>(actual_outgoing != -1
                              ? actual_outgoing : outgoing),
                          static_cast<unsigned int>(item_datum),
                          result ? 1 : 0);
            write_diagnostic(line);
        }
        else if (action == 4 && actual_free_slot >= 0)
        {
            char direct_line[288]{};
            std::snprintf(direct_line,
                          sizeof(direct_line),
                          "[MoreWeaponSlots] actual free slot=%d; directly assigning item=0x%08X for unit=0x%08X.\r\n",
                          actual_free_slot,
                          static_cast<unsigned int>(item_datum),
                          static_cast<unsigned int>(unit_datum));
            write_diagnostic(direct_line);
            original_assign_remove_slot(unit_datum,
                                        actual_free_slot,
                                        item_datum,
                                        -1);
            if (actual_free_slot == 1)
            {
                queue_slot_two_visibility(item_datum, false);
            }

            pending_equip_unit.store(unit_datum, std::memory_order_relaxed);
            pending_equip_item.store(item_datum, std::memory_order_relaxed);
            pending_equip_slot.store(actual_free_slot, std::memory_order_relaxed);
            pending_equip_due.store(GetTickCount64() + 250,
                                    std::memory_order_release);
            write_diagnostic(
                "[MoreWeaponSlots] queued verified deferred equip after slot assignment.\r\n");
            result = true;
        }
        else
        {
            if (inventory_full)
            {
                const auto remembered_unit =
                    last_active_unit.load(std::memory_order_relaxed);
                const auto active_slot =
                    last_active_slot.load(std::memory_order_relaxed);
                if (remembered_unit == unit_datum &&
                    active_slot >= 0 && active_slot < 4 &&
                    slots_before[active_slot] != -1)
                {
                    allow_active_slot_replacement = true;
                    char replacement_line[288]{};
                    std::snprintf(
                        replacement_line,
                        sizeof(replacement_line),
                        "[MoreWeaponSlots] inventory full; allowing native action=%d swap through active slot=%d item=0x%08X unit=0x%08X.\r\n",
                        action,
                        active_slot,
                        static_cast<unsigned int>(item_datum),
                        static_cast<unsigned int>(unit_datum));
                    write_diagnostic(replacement_line);
                }
            }
            result = original_inventory_admit(unit_datum, item_datum, action);
            allow_active_slot_replacement = false;
        }

        if (action == 3 || action == 4)
        {
            std::array<std::int32_t, 4> slots_after{-1, -1, -1, -1};
            for (std::int32_t slot = 0; slot < 4; ++slot)
            {
                slots_after[slot] = get_weapon_by_slot(unit_datum, slot);
            }
            char slots_line[448]{};
            std::snprintf(slots_line,
                          sizeof(slots_line),
                          "[MoreWeaponSlots] action=%d unit=0x%08X slots before=[%08X,%08X,%08X,%08X] after=[%08X,%08X,%08X,%08X].\r\n",
                          action,
                          static_cast<unsigned int>(unit_datum),
                          static_cast<unsigned int>(slots_before[0]),
                          static_cast<unsigned int>(slots_before[1]),
                          static_cast<unsigned int>(slots_before[2]),
                          static_cast<unsigned int>(slots_before[3]),
                          static_cast<unsigned int>(slots_after[0]),
                          static_cast<unsigned int>(slots_after[1]),
                          static_cast<unsigned int>(slots_after[2]),
                          static_cast<unsigned int>(slots_after[3]));
            write_diagnostic(slots_line);
        }

        if (should_trace_slot)
        {
            trace_slot_query = false;
            traced_unit_datum = -1;
            traced_inventory_action = -1;
        }

        const auto entry = trace_count.fetch_add(1, std::memory_order_relaxed);
        if (entry < max_trace_entries)
        {
            char line[320]{};
            std::snprintf(line,
                          sizeof(line),
                          "[MoreWeaponSlots] inventory_admit #%u unit=0x%08X item=0x%08X action=%d result=%d caller_rva=0x%llX.\r\n",
                          entry + 1,
                          static_cast<unsigned int>(unit_datum),
                          static_cast<unsigned int>(item_datum),
                          action,
                          result ? 1 : 0,
                          caller_rva);
            write_diagnostic(line);
        }
        return result;
    }

    std::int32_t __fastcall find_unused_slot_detour(std::int32_t unit_datum)
    {
        auto slot = original_find_unused_slot(unit_datum);
        if (slot == 0 && allow_active_slot_replacement &&
            unit_datum == traced_unit_datum)
        {
            slot = 1;
            char replacement_line[224]{};
            std::snprintf(
                replacement_line,
                sizeof(replacement_line),
                "[MoreWeaponSlots] native full-inventory action=%d reports replacement space for remembered active slot=%d unit=0x%08X.\r\n",
                traced_inventory_action,
                last_active_slot.load(std::memory_order_relaxed),
                static_cast<unsigned int>(unit_datum));
            write_diagnostic(replacement_line);
        }
        if (trace_slot_query && unit_datum == traced_unit_datum)
        {
            char line[192]{};
            std::snprintf(line,
                          sizeof(line),
                          "[MoreWeaponSlots] action=%d find_unused_slot unit=0x%08X returned=%d.\r\n",
                          traced_inventory_action,
                          static_cast<unsigned int>(unit_datum),
                          slot);
            write_diagnostic(line);
        }
        return slot;
    }

    void __fastcall assign_remove_slot_detour(std::int32_t unit_datum,
                                               std::int32_t slot,
                                               std::int32_t item_datum,
                                               std::int32_t reason)
    {
        if (trace_slot_query && unit_datum == traced_unit_datum)
        {
            char line[256]{};
            std::snprintf(line,
                          sizeof(line),
                          "[MoreWeaponSlots] action=%d assign_remove_slot unit=0x%08X slot=%d item=0x%08X reason=%d.\r\n",
                          traced_inventory_action,
                          static_cast<unsigned int>(unit_datum),
                          slot,
                          static_cast<unsigned int>(item_datum),
                          reason);
            write_diagnostic(line);
        }
        if (native_npc_trade_active &&
            unit_datum == native_npc_trade_unit &&
            item_datum == -1 && reason == 0)
        {
            native_npc_trade_slot = slot;
            native_npc_trade_outgoing = get_weapon_by_slot
                ? get_weapon_by_slot(unit_datum, slot)
                : -1;
            write_diagnostic(
                "[MoreWeaponSlots] suppressed native NPC trade ground drop while retaining transaction ownership.\r\n");
            original_assign_remove_slot(unit_datum, slot, item_datum, -1);
            return;
        }
        const auto outgoing = slot == 1 && get_weapon_by_slot
            ? get_weapon_by_slot(unit_datum, slot)
            : -1;
        original_assign_remove_slot(unit_datum, slot, item_datum, reason);
        if (slot == 1)
        {
            queue_slot_two_visibility(outgoing, true);
            queue_slot_two_visibility(item_datum, false);
        }
    }

    std::uint16_t __fastcall cycle_valid_slot_detour(std::int32_t unit_datum,
                                                      std::int32_t criterion,
                                                      std::int32_t start_slot,
                                                      std::int32_t direction)
    {
        const auto result = original_cycle_valid_slot(unit_datum,
                                                       criterion,
                                                       start_slot,
                                                       direction);
        if (unit_datum == observed_player_unit.load(std::memory_order_relaxed))
        {
            const auto signed_result = static_cast<std::int32_t>(
                static_cast<std::int16_t>(result));
            if (signed_result >= 0 && signed_result < 4 &&
                get_weapon_by_slot &&
                get_weapon_by_slot(unit_datum, signed_result) != -1)
            {
                last_active_unit.store(unit_datum, std::memory_order_relaxed);
                last_active_slot.store(signed_result, std::memory_order_relaxed);
            }

            const auto entry = cycle_trace_count.fetch_add(1, std::memory_order_relaxed);
            if (entry < 128)
            {
                const auto return_address = reinterpret_cast<const std::uint8_t*>(_ReturnAddress());
                const auto caller_rva =
                    validated_module && return_address >= validated_module
                        ? static_cast<unsigned long long>(return_address - validated_module)
                        : 0ULL;
                char line[320]{};
                std::snprintf(line,
                              sizeof(line),
                              "[MoreWeaponSlots] cycle #%u unit=0x%08X criterion=%d start=%d direction=%d returned=%d caller_rva=0x%llX.\r\n",
                              entry + 1,
                              static_cast<unsigned int>(unit_datum),
                              criterion,
                              start_slot,
                              direction,
                              static_cast<int>(static_cast<std::int16_t>(result)),
                              caller_rva);
                write_diagnostic(line);
            }
        }
        return result;
    }

    std::uint16_t __fastcall active_weapon_slot_detour(
        std::int32_t unit_datum)
    {
        const auto restore_due = pending_restore_due.load(std::memory_order_acquire);
        if (restore_due != 0 && GetTickCount64() >= restore_due &&
            unit_datum == pending_restore_unit.load(std::memory_order_relaxed))
        {
            const auto restore_slot =
                pending_restore_slot.load(std::memory_order_relaxed);
            const auto restore_item =
                pending_restore_item.load(std::memory_order_relaxed);
            pending_restore_due.store(0, std::memory_order_release);
            original_assign_remove_slot(unit_datum, restore_slot, restore_item, -1);
            write_diagnostic(
                "[MoreWeaponSlots] restored pre-skull weapon after native pickup state.\r\n");
        }
        const auto original_slot = original_active_weapon_slot(unit_datum);
        if (get_weapon_by_slot)
        {
            const auto slot_one_datum = get_weapon_by_slot(unit_datum, 1);
            if (slot_one_datum != -1 &&
                (initialized_visibility_unit.load(std::memory_order_relaxed) != unit_datum ||
                 initialized_visibility_datum.load(std::memory_order_relaxed) != slot_one_datum))
            {
                initialized_visibility_unit.store(unit_datum, std::memory_order_relaxed);
                initialized_visibility_datum.store(slot_one_datum, std::memory_order_relaxed);
                queue_slot_two_visibility(slot_one_datum, false);
                write_diagnostic(
                    "[MoreWeaponSlots] queued existing native slot-1 actor during active-slot initialization.\r\n");
            }
        }
        const auto signed_original_slot = static_cast<std::int32_t>(
            static_cast<std::int16_t>(original_slot));
        if (signed_original_slot >= 0 && signed_original_slot < 4 &&
            get_weapon_by_slot &&
            get_weapon_by_slot(unit_datum, signed_original_slot) != -1)
        {
            last_active_unit.store(unit_datum, std::memory_order_relaxed);
            last_active_slot.store(signed_original_slot, std::memory_order_relaxed);
        }
        if (allow_active_slot_replacement &&
            unit_datum == traced_unit_datum &&
            (signed_original_slot < 0 || signed_original_slot >= 4))
        {
            const auto remembered_unit =
                last_active_unit.load(std::memory_order_relaxed);
            const auto remembered_slot =
                last_active_slot.load(std::memory_order_relaxed);
            if (remembered_unit == unit_datum &&
                remembered_slot >= 0 && remembered_slot < 4)
            {
                char line[256]{};
                std::snprintf(
                    line,
                    sizeof(line),
                    "[MoreWeaponSlots] native action=%d requested invalid active slot=%d; supplying remembered slot=%d unit=0x%08X.\r\n",
                    traced_inventory_action,
                    signed_original_slot,
                    remembered_slot,
                    static_cast<unsigned int>(unit_datum));
                write_diagnostic(line);
                return static_cast<std::uint16_t>(remembered_slot);
            }
        }
        const auto return_address =
            reinterpret_cast<const std::uint8_t*>(_ReturnAddress());
        const auto caller_rva =
            validated_module && return_address >= validated_module
                ? static_cast<unsigned long long>(return_address - validated_module)
                : 0ULL;

        const auto pending_unit =
            pending_equip_unit.load(std::memory_order_relaxed);
        const auto pending_item =
            pending_equip_item.load(std::memory_order_relaxed);
        const auto pending_slot =
            pending_equip_slot.load(std::memory_order_relaxed);

        if (caller_rva == 0x2753B5ULL &&
            unit_datum == pending_unit &&
            pending_slot >= 2 && pending_slot < 4 &&
            pending_equip_due.load(std::memory_order_acquire) != 0 &&
            get_weapon_by_slot &&
            get_weapon_by_slot(unit_datum, pending_slot) == pending_item)
        {
            pending_equip_due.store(0, std::memory_order_release);
            char line[256]{};
            std::snprintf(
                line,
                sizeof(line),
                "[MoreWeaponSlots] player-state requested newly filled slot=%d item=0x%08X original_active=%d caller_rva=0x%llX.\r\n",
                pending_slot,
                static_cast<unsigned int>(pending_item),
                static_cast<int>(static_cast<std::int16_t>(original_slot)),
                caller_rva);
            write_diagnostic(line);
            return static_cast<std::uint16_t>(pending_slot);
        }

        return original_slot;
    }

    ValidationResult validate_halo_simulation(const std::uint8_t*& module_out)
    {
        const auto module = reinterpret_cast<const std::uint8_t*>(
            GetModuleHandleW(L"HaloSimulation_tag_release.dll"));
        if (!module)
        {
            return ValidationResult::not_loaded;
        }

        const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        {
            write_diagnostic("[MoreWeaponSlots] HaloSimulation DOS header is invalid.\r\n");
            return ValidationResult::rejected;
        }

        const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(module + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE)
        {
            write_diagnostic("[MoreWeaponSlots] HaloSimulation NT header is invalid.\r\n");
            return ValidationResult::rejected;
        }

        const char* platform =
            (nt->FileHeader.TimeDateStamp == steam_timestamp ||
             nt->FileHeader.TimeDateStamp == steam_august_update_timestamp)
                ? "Steam"
                : (nt->FileHeader.TimeDateStamp == microsoft_store_timestamp ||
                   nt->FileHeader.TimeDateStamp == microsoft_store_august_update_timestamp)
                    ? "Microsoft Store" : "signature-compatible unknown build";

        char line[320]{};
        std::snprintf(line,
                      sizeof(line),
                      "[MoreWeaponSlots] HaloSimulation loaded: platform=%s base=%p image_size=0x%X timestamp=0x%X.\r\n",
                      platform,
                      static_cast<const void*>(module),
                      nt->OptionalHeader.SizeOfImage,
                      nt->FileHeader.TimeDateStamp);
        write_diagnostic(line);

        bool all_match = true;
        for (std::size_t index = 0; index < signatures.size(); ++index)
        {
            const auto& signature = signatures[index];
            const bool in_image =
                signature.rva + signature.bytes.size() <= nt->OptionalHeader.SizeOfImage;
            const bool fixed_match = in_image &&
                std::memcmp(module + signature.rva,
                            signature.bytes.data(),
                            signature.bytes.size()) == 0;
            std::uintptr_t resolved_rva = fixed_match ? signature.rva : 0;
            std::size_t match_count = fixed_match ? 1 : 0;
            if (!fixed_match)
            {
                const auto scanned = find_unique_executable_signature(
                    module, nt, signature.bytes);
                resolved_rva = scanned.first;
                match_count = scanned.second;
            }
            const bool match = resolved_rva != 0 && match_count == 1;
            resolved_signature_rvas[index] = match ? resolved_rva : 0;
            all_match = all_match && match;

            std::snprintf(line,
                          sizeof(line),
                          "[MoreWeaponSlots] signature %-20s source=%s resolved_RVA=0x%06llX matches=%zu: %s.\r\n",
                          signature.name,
                          fixed_match ? "expected-RVA" : "scan",
                          static_cast<unsigned long long>(resolved_rva),
                          match_count,
                          match ? "MATCH" : "MISMATCH");
            write_diagnostic(line);
        }

        if (!all_match)
        {
            write_diagnostic("[MoreWeaponSlots] Signature validation failed. No hook installed.\r\n");
            return ValidationResult::rejected;
        }

        module_out = module;
        write_diagnostic("[MoreWeaponSlots] All native signatures resolved uniquely. Installing four-slot hooks.\r\n");
        return ValidationResult::matched;
    }

    bool install_observation_hook(const std::uint8_t* module)
    {
        const auto init_status = MH_Initialize();
        if (init_status != MH_OK && init_status != MH_ERROR_ALREADY_INITIALIZED)
        {
            write_diagnostic("[MoreWeaponSlots] MinHook initialization failed. No hook installed.\r\n");
            return false;
        }
        hook_initialized = true;

        get_weapon_by_slot = reinterpret_cast<GetWeaponBySlotFunction>(
            const_cast<std::uint8_t*>(module + resolved_signature_rvas[0]));
        if (enable_stowed_hook)
        {
            try_install_stowed_hook();
        }
        else
        {
            write_diagnostic(
                "[MoreWeaponSlots] Extra-slot stowed-state correction disabled for crash safety.\r\n");
        }
        active_weapon_slot_target =
            const_cast<std::uint8_t*>(module + resolved_signature_rvas[4]);
        const auto active_create_status = MH_CreateHook(
            active_weapon_slot_target,
            reinterpret_cast<void*>(&active_weapon_slot_detour),
            reinterpret_cast<void**>(&original_active_weapon_slot));
        if (active_create_status != MH_OK)
        {
            write_diagnostic(
                "[MoreWeaponSlots] Active-slot state hook creation failed.\r\n");
            original_active_weapon_slot =
                reinterpret_cast<ActiveWeaponSlotFunction>(active_weapon_slot_target);
        }
        else if (MH_EnableHook(active_weapon_slot_target) != MH_OK)
        {
            MH_RemoveHook(active_weapon_slot_target);
            write_diagnostic(
                "[MoreWeaponSlots] Active-slot state hook enable failed.\r\n");
            original_active_weapon_slot =
                reinterpret_cast<ActiveWeaponSlotFunction>(active_weapon_slot_target);
        }
        else
        {
            write_diagnostic(
                "[MoreWeaponSlots] Guarded player-state equip bridge enabled.\r\n");
        }

        find_unused_slot_target = const_cast<std::uint8_t*>(
            module + resolved_signature_rvas[1]);
        const auto find_create_status = MH_CreateHook(
            find_unused_slot_target,
            reinterpret_cast<void*>(&find_unused_slot_detour),
            reinterpret_cast<void**>(&original_find_unused_slot));
        if (find_create_status != MH_OK)
        {
            write_diagnostic("[MoreWeaponSlots] Unused-slot trace hook creation failed.\r\n");
            return false;
        }

        assign_remove_slot_target = const_cast<std::uint8_t*>(
            module + resolved_signature_rvas[5]);
        const auto assign_create_status = MH_CreateHook(
            assign_remove_slot_target,
            reinterpret_cast<void*>(&assign_remove_slot_detour),
            reinterpret_cast<void**>(&original_assign_remove_slot));
        if (assign_create_status != MH_OK)
        {
            MH_RemoveHook(find_unused_slot_target);
            write_diagnostic("[MoreWeaponSlots] Slot-assignment trace hook creation failed.\r\n");
            return false;
        }

        cycle_valid_slot_target = const_cast<std::uint8_t*>(
            module + resolved_signature_rvas[3]);
        const auto cycle_create_status = MH_CreateHook(
            cycle_valid_slot_target,
            reinterpret_cast<void*>(&cycle_valid_slot_detour),
            reinterpret_cast<void**>(&original_cycle_valid_slot));
        if (cycle_create_status != MH_OK)
        {
            MH_RemoveHook(assign_remove_slot_target);
            MH_RemoveHook(find_unused_slot_target);
            write_diagnostic("[MoreWeaponSlots] Cycle trace hook creation failed.\r\n");
            return false;
        }

        inventory_admit_target = const_cast<std::uint8_t*>(
            module + resolved_signature_rvas[2]);
        const auto create_status = MH_CreateHook(
            inventory_admit_target,
            reinterpret_cast<void*>(&inventory_admit_detour),
            reinterpret_cast<void**>(&original_inventory_admit));
        if (create_status != MH_OK)
        {
            MH_RemoveHook(cycle_valid_slot_target);
            MH_RemoveHook(assign_remove_slot_target);
            MH_RemoveHook(find_unused_slot_target);
            write_diagnostic("[MoreWeaponSlots] Observation hook creation failed.\r\n");
            return false;
        }

        if (MH_EnableHook(find_unused_slot_target) != MH_OK)
        {
            MH_RemoveHook(inventory_admit_target);
            MH_RemoveHook(find_unused_slot_target);
            write_diagnostic("[MoreWeaponSlots] Unused-slot trace hook enable failed.\r\n");
            return false;
        }

        if (MH_EnableHook(assign_remove_slot_target) != MH_OK)
        {
            MH_DisableHook(find_unused_slot_target);
            MH_RemoveHook(inventory_admit_target);
            MH_RemoveHook(cycle_valid_slot_target);
            MH_RemoveHook(assign_remove_slot_target);
            MH_RemoveHook(find_unused_slot_target);
            write_diagnostic("[MoreWeaponSlots] Slot-assignment trace hook enable failed.\r\n");
            return false;
        }

        if (MH_EnableHook(cycle_valid_slot_target) != MH_OK)
        {
            MH_DisableHook(cycle_valid_slot_target);
            MH_DisableHook(assign_remove_slot_target);
            MH_DisableHook(find_unused_slot_target);
            MH_RemoveHook(inventory_admit_target);
            MH_RemoveHook(cycle_valid_slot_target);
            MH_RemoveHook(assign_remove_slot_target);
            MH_RemoveHook(find_unused_slot_target);
            write_diagnostic("[MoreWeaponSlots] Cycle trace hook enable failed.\r\n");
            return false;
        }

        if (MH_EnableHook(inventory_admit_target) != MH_OK)
        {
            MH_DisableHook(assign_remove_slot_target);
            MH_DisableHook(find_unused_slot_target);
            MH_RemoveHook(cycle_valid_slot_target);
            MH_RemoveHook(assign_remove_slot_target);
            MH_RemoveHook(find_unused_slot_target);
            MH_RemoveHook(inventory_admit_target);
            write_diagnostic("[MoreWeaponSlots] Observation hook enable failed.\r\n");
            return false;
        }

        hook_installed = true;
        write_diagnostic(
            "[MoreWeaponSlots] Actual four-slot scan enabled for action=4 pickups.\r\n");
        return true;
    }

    void uninstall_observation_hook()
    {
        if (hook_installed && validated_module == reinterpret_cast<const std::uint8_t*>(
                GetModuleHandleW(L"HaloSimulation_tag_release.dll")))
        {
            if (is_stowed_target && original_is_stowed)
            {
                MH_DisableHook(is_stowed_target);
                MH_RemoveHook(is_stowed_target);
            }
            if (inventory_state_change_function && original_inventory_state_change)
            {
                set_func_ptr(inventory_state_change_function,
                             original_inventory_state_change);
            }
            if (camera_perspective_change_function &&
                original_camera_perspective_change)
            {
                set_func_ptr(camera_perspective_change_function,
                             original_camera_perspective_change);
            }
            if (active_weapon_slot_target &&
                original_active_weapon_slot &&
                original_active_weapon_slot !=
                    reinterpret_cast<ActiveWeaponSlotFunction>(active_weapon_slot_target))
            {
                MH_DisableHook(active_weapon_slot_target);
                MH_RemoveHook(active_weapon_slot_target);
            }
            MH_DisableHook(inventory_admit_target);
            MH_DisableHook(cycle_valid_slot_target);
            MH_DisableHook(assign_remove_slot_target);
            MH_DisableHook(find_unused_slot_target);
            MH_RemoveHook(inventory_admit_target);
            MH_RemoveHook(assign_remove_slot_target);
            MH_RemoveHook(find_unused_slot_target);
        }
        hook_installed = false;
        inventory_admit_target = nullptr;
        find_unused_slot_target = nullptr;
        assign_remove_slot_target = nullptr;
        cycle_valid_slot_target = nullptr;
        get_weapon_by_slot = nullptr;
        active_weapon_slot_target = nullptr;
        original_active_weapon_slot = nullptr;
        pending_equip_due.store(0, std::memory_order_release);
        original_inventory_admit = nullptr;
        original_find_unused_slot = nullptr;
        original_assign_remove_slot = nullptr;
        original_cycle_valid_slot = nullptr;
        original_is_stowed = nullptr;
        is_stowed_function = nullptr;
        is_stowed_target = nullptr;
        original_inventory_state_change = nullptr;
        original_camera_perspective_change = nullptr;
        inventory_state_change_function = nullptr;
        camera_perspective_change_function = nullptr;
        get_camera_perspective_function = nullptr;
        get_inventory_state_function = nullptr;
        belongs_to_player_function = nullptr;
        is_first_person_actor_function = nullptr;
        item_component_class = nullptr;
        weapon_component_class = nullptr;
        get_owner_function = nullptr;
        get_component_by_class_function = nullptr;
        synchronization_component_class = nullptr;
        last_stowed_dependency_mask = UINT32_MAX;

        if (hook_initialized)
        {
            MH_Uninitialize();
            hook_initialized = false;
        }
    }
}

class MoreWeaponSlotsMod final : public CppUserModBase
{
  public:
    MoreWeaponSlotsMod()
    {
        ModName = L"MoreWeaponSlots";
        ModVersion = L"1.6.1";
        ModDescription = L"Four-weapon pickup and animated automatic equip for Halo Campaign Evolved";
        ModAuthors = L"N3R3V4R117 and Codex";
        ModIntendedSDKVersion = L"3.0.1";

        write_diagnostic(
            "[MoreWeaponSlots] Four-slot inventory with player-state automatic equip loaded.\r\n");
    }

    ~MoreWeaponSlotsMod() override
    {
        uninstall_observation_hook();
    }

    auto on_unreal_init() -> void override
    {
        write_diagnostic(
            "[MoreWeaponSlots] Unreal initialization confirmed. Waiting for HaloSimulation_tag_release.dll.\r\n");
        // Resolve and log the getter address for read-only native analysis.
        // The hook remains disabled; this performs no gameplay mutation.
        resolve_extra_slot_stowed_state();
        probe_for_module();
        next_probe_at_ = GetTickCount64() + 1000;
    }

    auto on_update() -> void override
    {
        process_slot_two_visibility_tasks();
        if (pending_inventory_visibility_correction.exchange(
                false, std::memory_order_acq_rel) &&
            native_first_person.load(std::memory_order_relaxed))
        {
            correct_all_player_holstered_weapons(false);
        }
        const auto now = GetTickCount64();
        if (!probe_complete_ && now >= next_probe_at_)
        {
            next_probe_at_ = now + 1000;
            probe_for_module();
        }
        else if (enable_stowed_hook && hook_installed &&
                 !original_is_stowed && now >= next_stowed_probe_at_)
        {
            next_stowed_probe_at_ = now + 1000;
            try_install_stowed_hook();
        }
        if (enable_blueprint_visibility_hook && hook_installed &&
            (!original_inventory_state_change ||
             !original_camera_perspective_change) &&
            now >= next_visibility_probe_at_)
        {
            next_visibility_probe_at_ = now + 1000;
            resolve_extra_slot_stowed_state();
            try_install_blueprint_visibility_hook();
        }
    }

  private:
    void probe_for_module()
    {
        const auto validation = validate_halo_simulation(validated_module);
        if (validation == ValidationResult::not_loaded)
        {
            return;
        }

        probe_complete_ = true;
        if (validation == ValidationResult::matched)
        {
            install_observation_hook(validated_module);
        }
    }

    bool probe_complete_{false};
    ULONGLONG next_probe_at_{0};
    ULONGLONG next_stowed_probe_at_{0};
    ULONGLONG next_visibility_probe_at_{0};
};

#define MORE_WEAPON_SLOTS_API __declspec(dllexport)

extern "C"
{
    MORE_WEAPON_SLOTS_API CppUserModBase* start_mod()
    {
        return new MoreWeaponSlotsMod();
    }

    MORE_WEAPON_SLOTS_API void uninstall_mod(CppUserModBase* mod)
    {
        delete mod;
    }
}
