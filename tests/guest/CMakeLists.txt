# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
#
# The integration suite's guest tools (they run in the test VM):
#   blktest.exe  raw block patterns against a model, edges, TRIM, benchmarks, an ack log
#   fsx.exe      file exerciser, durability journal, fill, memory hog, handle counts, paging file
#   ejector.exe  asks for a disk's safe removal, as the tray icon does
#   e4diag.exe   WinExt4's counters and debug log (its control device)
# Built by make build into build/guest.

cmake_minimum_required(VERSION 3.16)

project(guest_tools C)

if(NOT MINGW)
    message(FATAL_ERROR "the guest tools are built with MinGW-w64 (see the Makefile)")
endif()

set(CMAKE_C_STANDARD 11)

foreach(tool blktest fsx ejector e4diag)
    add_executable(${tool} ${tool}.c)
    target_compile_definitions(${tool} PRIVATE _WIN32_WINNT=0x0A00)
    target_compile_options(${tool} PRIVATE -Wall -Wextra -Wno-unused-parameter -O2 -municode)
    target_link_options(${tool} PRIVATE -municode -static -static-libgcc)
    target_link_libraries(${tool} setupapi cfgmgr32)
endforeach()
