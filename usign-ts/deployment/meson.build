# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# consumer.c is not listed here: it is the minimal consumer, compiled on the
# agent against the DUT verify primitives by the group prologue, not a TE test.

tests = [
    'prologue',
    'epilogue',
    'build',
    'smoke',
]

foreach test : tests
    test_exe = test
    test_c = test + '.c'
    package_tests_c += [ test_c ]
    executable(test_exe, test_c, install: true, install_dir: package_dir,
               dependencies: test_deps)
endforeach

install_data(['package.xml'], install_dir: package_dir)
