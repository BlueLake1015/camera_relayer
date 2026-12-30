# Setup and monitoring with Qt. Everything except main() is a library, which the test uses as well.
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
find_package(Qt6 6.4 REQUIRED COMPONENTS Core Gui Widgets Network)

add_library(relay_ui STATIC
  src/Api.cpp src/Api.h src/Audio.cpp src/Audio.h src/ControlPanel.cpp src/ControlPanel.h src/Chart.cpp src/Chart.h src/Dialogs.cpp src/Dialogs.h src/FindDialog.cpp src/FindDialog.h src/Format.cpp src/Format.h
  src/MainWindow.cpp src/MainWindow.h src/Pages.cpp src/Pages.h src/Theme.cpp src/Theme.h src/VideoView.cpp src/VideoView.h resources/ui.qrc)
target_include_directories(relay_ui PUBLIC src)
if(NOT WIN32)
  target_link_libraries(relay_ui PRIVATE ${CMAKE_DL_LIBS} m)  # miniaudio loads the sound system itself
endif()
target_link_libraries(relay_ui PUBLIC relay_core Qt6::Core Qt6::Gui Qt6::Widgets Qt6::Network)

add_executable(camera-relayer-ui src/main.cpp)
target_link_libraries(camera-relayer-ui PRIVATE relay_ui)
relay_copy_runtime(camera-relayer-ui)
if(WIN32)
  target_sources(camera-relayer-ui PRIVATE resources/app.rc)
  set_target_properties(camera-relayer-ui PROPERTIES WIN32_EXECUTABLE ON)
  # The DLLs and plugins of Qt next to the program
  find_program(WINDEPLOYQT windeployqt HINTS "${Qt6_DIR}/../../../bin" REQUIRED)
  set(RELAY_DEPLOY_QT "${WINDEPLOYQT}" --no-translations --no-system-d3d-compiler --no-opengl-sw --no-compiler-runtime
      --skip-plugin-types generic,imageformats,iconengines --verbose 0 PARENT_SCOPE)
  set(RELAY_DEPLOY_QT "${WINDEPLOYQT}" --no-translations --no-system-d3d-compiler --no-opengl-sw --no-compiler-runtime
      --skip-plugin-types generic,imageformats,iconengines --verbose 0)
  add_custom_command(TARGET camera-relayer-ui POST_BUILD COMMAND ${RELAY_DEPLOY_QT} "$<TARGET_FILE:camera-relayer-ui>" VERBATIM)
else()
  # RPATH instead of RUNPATH: it also applies to the plugins of Qt in the package
  target_link_options(camera-relayer-ui PRIVATE -Wl,--disable-new-dtags)
  set_target_properties(camera-relayer-ui PROPERTIES BUILD_RPATH "${RELAY_SDK}/lib" INSTALL_RPATH "$ORIGIN/../lib")
endif()
install(TARGETS camera-relayer-ui RUNTIME DESTINATION bin)
