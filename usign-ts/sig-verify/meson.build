# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# sig_check.c is not listed here: it is the checker, compiled on the agent
# against the DUT verify primitives by the group prologue, not a TE test. The
# fixtures/ directory holds the signature test vectors.

tests = [
    'prologue',
    'epilogue',
    'verify',
]

foreach test : tests
    test_exe = test
    test_c = test + '.c'
    package_tests_c += [ test_c ]
    executable(test_exe, test_c, install: true, install_dir: package_dir,
               dependencies: test_deps)
endforeach

install_data(['package.xml'], install_dir: package_dir)
install_subdir('fixtures', install_dir: package_dir)
