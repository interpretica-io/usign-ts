# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# fuzz_sig.c is not listed here: it is the libFuzzer harness, compiled on the
# agent against usign's in-tree base64 decoder by the group prologue, not a
# TE test.

tests = [
    'prologue',
    'epilogue',
    'parse_drive',
    'fuzz_parse',
]

foreach test : tests
    test_exe = test
    test_c = test + '.c'
    package_tests_c += [ test_c ]
    executable(test_exe, test_c, install: true, install_dir: package_dir,
               dependencies: test_deps)
endforeach

install_data(['package.xml'], install_dir: package_dir)
