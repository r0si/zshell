cmake_minimum_required(VERSION 3.24)

project(zshell-qt VERSION 2.7.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

find_package(Qt6 6.8 REQUIRED COMPONENTS
    Core
    Gui
    Widgets
    Network
    WebSockets
    Svg
    Test
)

add_library(zshell_qt_core STATIC
    resources/resources.qrc
    src/core/app_state.cpp
    src/core/app_state.h
    src/core/models.cpp
    src/core/models.h
    src/core/version.cpp
    src/core/version.h
    src/models/beacon_table_model.cpp
    src/models/beacon_table_model.h
    src/models/event_list_model.cpp
    src/models/event_list_model.h
    src/models/file_tree_model.cpp
    src/models/file_tree_model.h
    src/models/task_table_model.cpp
    src/models/task_table_model.h
    src/net/api_client.cpp
    src/net/api_client.h
    src/net/live_desktop_client.cpp
    src/net/live_desktop_client.h
    src/net/server_launcher.cpp
    src/net/server_launcher.h
    src/net/sse_parser.cpp
    src/net/sse_parser.h
    src/net/transport_iface.h
    src/net/ws_client.cpp
    src/net/ws_client.h
    src/ui/beacon_interaction_actions.cpp
    src/ui/beacon_interaction_actions.h
    src/ui/dialogs/connect_dialog.cpp
    src/ui/dialogs/connect_dialog.h
    src/ui/dialogs/listener_dialog.cpp
    src/ui/dialogs/listener_dialog.h
    src/ui/dialogs/payload_dialog.cpp
    src/ui/dialogs/payload_dialog.h
    src/ui/main_window.cpp
    src/ui/main_window.h
    src/ui/theme/light_palette.cpp
    src/ui/theme/light_palette.h
    src/ui/theme/page_header.cpp
    src/ui/theme/page_header.h
    src/ui/theme/pill_delegate.cpp
    src/ui/theme/pill_delegate.h
    src/ui/theme/svg_icon_provider.cpp
    src/ui/theme/svg_icon_provider.h
    src/ui/theme/theme_tokens.h
    src/ui/views/ai_console_view.cpp
    src/ui/views/ai_console_view.h
    src/ui/views/infra_payloads_view.cpp
    src/ui/views/infra_payloads_view.h
    src/ui/views/ops_loot_view.cpp
    src/ui/views/ops_loot_view.h
    src/ui/views/screen_wall_view.cpp
    src/ui/views/screen_wall_view.h
    src/ui/views/sessions_view.cpp
    src/ui/views/sessions_view.h
    src/ui/views/settings_view.cpp
    src/ui/views/settings_view.h
    src/ui/views/topology_view.cpp
    src/ui/views/topology_view.h
    src/ui/workspaces/beacon_manage_workspace.cpp
    src/ui/workspaces/beacon_manage_workspace.h
    src/ui/workspaces/file_browser_workspace.cpp
    src/ui/workspaces/file_browser_workspace.h
    src/ui/workspaces/media_capture_workspace.cpp
    src/ui/workspaces/media_capture_workspace.h
    src/ui/workspaces/process_tree_workspace.cpp
    src/ui/workspaces/process_tree_workspace.h
    src/ui/workspaces/remote_desktop_workspace.cpp
    src/ui/workspaces/remote_desktop_workspace.h
    src/ui/workspaces/screen_canvas_widget.cpp
    src/ui/workspaces/screen_canvas_widget.h
    src/ui/workspaces/terminal_workspace.cpp
    src/ui/workspaces/terminal_workspace.h
    src/ui/workspaces/workspace_window.cpp
    src/ui/workspaces/workspace_window.h
)

target_include_directories(zshell_qt_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(zshell_qt_core PUBLIC
    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    Qt6::Network
    Qt6::WebSockets
    Qt6::Svg
)

add_executable(zshell-qt WIN32
    src/main.cpp
)

target_link_libraries(zshell-qt PRIVATE
    zshell_qt_core
    Qt6::Widgets
)

enable_testing()

set(_qt_bin_dir "")
if(TARGET Qt6::qmake)
    get_target_property(_qt_qmake_location Qt6::qmake IMPORTED_LOCATION)
    if(_qt_qmake_location)
        get_filename_component(_qt_bin_dir "${_qt_qmake_location}" DIRECTORY)
    endif()
endif()
if(NOT _qt_bin_dir AND Qt6_DIR)
    get_filename_component(_qt_prefix "${Qt6_DIR}/../../.." ABSOLUTE)
    if(EXISTS "${_qt_prefix}/bin")
        set(_qt_bin_dir "${_qt_prefix}/bin")
    endif()
endif()
get_filename_component(_cxx_bin_dir "${CMAKE_CXX_COMPILER}" DIRECTORY)

function(zshell_configure_test test_name)
    set(_env "QT_QPA_PLATFORM=offscreen" "QT_FORCE_STDERR_LOGGING=1" "QT_ASSUME_STDERR_HAS_CONSOLE=1")
    if(WIN32)
        set(_path_mods "")
        if(_cxx_bin_dir)
            list(APPEND _path_mods "PATH=path_list_prepend:${_cxx_bin_dir}")
        endif()
        if(_qt_bin_dir)
            list(APPEND _path_mods "PATH=path_list_prepend:${_qt_bin_dir}")
        endif()
        if(_path_mods)
            set_tests_properties(${test_name} PROPERTIES
                ENVIRONMENT "${_env}"
                ENVIRONMENT_MODIFICATION "${_path_mods}"
            )
            return()
        endif()
    endif()
    set_tests_properties(${test_name} PROPERTIES ENVIRONMENT "${_env}")
endfunction()

add_executable(test_smoke
    src/tests/test_smoke.cpp
)

target_link_libraries(test_smoke PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_smoke COMMAND test_smoke)
zshell_configure_test(test_smoke)

add_executable(test_theme
    src/tests/test_theme.cpp
)

target_link_libraries(test_theme PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_theme COMMAND test_theme)
zshell_configure_test(test_theme)

add_executable(test_net_protocol
    src/tests/test_net_protocol.cpp
)

target_link_libraries(test_net_protocol PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_net_protocol COMMAND test_net_protocol)
zshell_configure_test(test_net_protocol)

add_executable(test_app_state
    src/tests/test_app_state.cpp
)

target_link_libraries(test_app_state PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_app_state COMMAND test_app_state)
zshell_configure_test(test_app_state)

add_executable(test_main_window
    src/tests/test_main_window.cpp
)

target_link_libraries(test_main_window PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_main_window COMMAND test_main_window)
zshell_configure_test(test_main_window)

add_executable(test_beacon_table
    src/tests/test_beacon_table.cpp
)

target_link_libraries(test_beacon_table PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_beacon_table COMMAND test_beacon_table)
zshell_configure_test(test_beacon_table)

add_executable(test_terminal_workspace
    src/tests/test_terminal_workspace.cpp
)

target_link_libraries(test_terminal_workspace PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_terminal_workspace COMMAND test_terminal_workspace)
zshell_configure_test(test_terminal_workspace)

add_executable(test_file_and_process
    src/tests/test_file_and_process.cpp
)

target_link_libraries(test_file_and_process PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_file_and_process COMMAND test_file_and_process)
zshell_configure_test(test_file_and_process)

add_executable(test_remote_desktop
    src/tests/test_remote_desktop.cpp
)

target_link_libraries(test_remote_desktop PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_remote_desktop COMMAND test_remote_desktop)
zshell_configure_test(test_remote_desktop)

add_executable(test_topology_view
    src/tests/test_topology_view.cpp
)

target_link_libraries(test_topology_view PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_topology_view COMMAND test_topology_view)
zshell_configure_test(test_topology_view)

add_executable(test_domain_views
    src/tests/test_domain_views.cpp
)

target_link_libraries(test_domain_views PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_domain_views COMMAND test_domain_views)
zshell_configure_test(test_domain_views)

add_executable(test_ai_console
    src/tests/test_ai_console.cpp
)

target_link_libraries(test_ai_console PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_ai_console COMMAND test_ai_console)
zshell_configure_test(test_ai_console)

add_executable(test_media_capture
    src/tests/test_media_capture.cpp
)

target_link_libraries(test_media_capture PRIVATE
    zshell_qt_core
    Qt6::Test
)

add_test(NAME test_media_capture COMMAND test_media_capture)
zshell_configure_test(test_media_capture)
