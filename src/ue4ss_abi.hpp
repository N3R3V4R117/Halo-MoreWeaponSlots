#pragma once

#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace RC
{
    using StringType = std::wstring;
    using StringViewType = std::wstring_view;

    namespace GUI
    {
        class GUITab;
    }

    namespace LuaMadeSimple
    {
        class Lua;
    }

    namespace Unreal
    {
        class UObject;
        class UClass;
        class UFunction;
        struct FFrame;

        class UObject
        {
          public:
            __declspec(dllimport) auto ProcessEvent(UFunction* function,
                                                    void* params) -> void;
        };

        class UFunction
        {
          public:
            using NativeFunc = void (*)(UObject*, FFrame&, void*);
            __declspec(dllimport) auto GetFuncPtr() -> NativeFunc;
        };

        namespace UObjectGlobals
        {
            __declspec(dllimport) auto FindObject(const wchar_t* class_name,
                                                  const wchar_t* object_name,
                                                  int required_flags,
                                                  int banned_flags) -> UObject*;
            __declspec(dllimport) auto FindAllOf(
                const wchar_t* class_name,
                std::vector<UObject*>& objects) -> void;
        }
    }

    // ABI mirror for UE4SS commit c838a8acaade1a0f860bdf249f039e58f4e10088.
    // Keep the data members and virtual method order unchanged.
    class CppUserModBase
    {
      protected:
        std::vector<std::shared_ptr<GUI::GUITab>> GUITabs{};

      public:
        StringType ModName{};
        StringType ModVersion{};
        StringType ModDescription{};
        StringType ModAuthors{};
        StringType ModIntendedSDKVersion{};

        __declspec(dllimport) CppUserModBase();
        __declspec(dllimport) virtual ~CppUserModBase();

        virtual auto on_update() -> void {}
        virtual auto on_unreal_init() -> void {}
        virtual auto on_ui_init() -> void {}
        virtual auto on_program_start() -> void {}

        virtual auto on_lua_start(StringViewType,
                                  LuaMadeSimple::Lua&,
                                  LuaMadeSimple::Lua&,
                                  LuaMadeSimple::Lua&,
                                  std::vector<LuaMadeSimple::Lua*>&) -> void {}
        virtual auto on_lua_start(LuaMadeSimple::Lua&,
                                  LuaMadeSimple::Lua&,
                                  LuaMadeSimple::Lua&,
                                  std::vector<LuaMadeSimple::Lua*>&) -> void {}
        virtual auto on_lua_stop(StringViewType,
                                 LuaMadeSimple::Lua&,
                                 LuaMadeSimple::Lua&,
                                 LuaMadeSimple::Lua&,
                                 std::vector<LuaMadeSimple::Lua*>&) -> void {}
        virtual auto on_lua_stop(LuaMadeSimple::Lua&,
                                 LuaMadeSimple::Lua&,
                                 LuaMadeSimple::Lua&,
                                 std::vector<LuaMadeSimple::Lua*>&) -> void {}

        virtual auto on_dll_load(StringViewType) -> void {}
        virtual auto render_tab() -> void {}

        virtual auto on_lua_start(StringViewType,
                                  LuaMadeSimple::Lua&,
                                  LuaMadeSimple::Lua&,
                                  LuaMadeSimple::Lua&,
                                  LuaMadeSimple::Lua*) -> void {}
        virtual auto on_lua_start(LuaMadeSimple::Lua&,
                                  LuaMadeSimple::Lua&,
                                  LuaMadeSimple::Lua&,
                                  LuaMadeSimple::Lua*) -> void {}
        virtual auto on_lua_stop(StringViewType,
                                 LuaMadeSimple::Lua&,
                                 LuaMadeSimple::Lua&,
                                 LuaMadeSimple::Lua&,
                                 LuaMadeSimple::Lua*) -> void {}
        virtual auto on_lua_stop(LuaMadeSimple::Lua&,
                                 LuaMadeSimple::Lua&,
                                 LuaMadeSimple::Lua&,
                                 LuaMadeSimple::Lua*) -> void {}

        virtual auto on_cpp_mods_loaded() -> void {}
    };
}
