# Copyright (C) 2026 PQCA
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.15)
project(digest C CXX)
add_library(digest hash.c cipher.cpp)
