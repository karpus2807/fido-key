cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# cryptoauthlib: enable the custom HAL so atecc.c can drive the ATECC608B over
# the shared I2C0 master bus instead of the stock HAL creating its own driver.
idf_build_set_property(COMPILE_DEFINITIONS "ATCA_HAL_CUSTOM" APPEND)
project(fidokey)

# Upstream atca_hal.c assigns the void*-typed custom HAL callbacks to typed
# pointers; GCC 14 makes that an error. Same ABI, so relax it for that lib only.
idf_component_get_property(atca_lib espressif__esp-cryptoauthlib COMPONENT_LIB)
target_compile_options(${atca_lib} PRIVATE -Wno-incompatible-pointer-types)
