# Copyright (C) 2025-2026 Interpretica Unipessoal Lda
project('usign-ts', 'c',
    version: '1.0.0',
    default_options: 'werror=true'
)
te_path = get_option('te_path')
te_libdir = get_option('te_libdir')
add_project_arguments(get_option('te_cflags').split(), language: 'c')
add_project_link_arguments(get_option('te_ldflags').split(), language: 'c')

cc = meson.get_compiler('c')

te_tests_info_sh = find_program(join_paths(te_path, 'te_tests_info.sh'))

test_deps = [
    dependency('threads'),
    dependency('openssl'),
    dependency('zlib'),
    cc.find_library('m'),
]

te_libs = [
    # tsf-* TAPIs (dependents before the libraries they build on)
    'tapi_fuzz',
    'tapi_fs',
    'tapi_cybersec',
    'tapi_kernel',
    'tapi_devtool',
    # TE-internal
    'tapi_env',
    'tapi_job',
    'tapi_rpc',
    'rcfrpc',
    'tapi',
    'confapi',
    'conf_oid',
    'rcfapi',
    'rpcxdr',
    'rpc_types',
    'logger_ten',
    'ipc',
    'tools',
    'tapi_tad',
    'ndn',
    'asn',
    'logger_core',
]

foreach lib : te_libs
    test_deps += cc.find_library(lib, dirs: te_libdir)
endforeach

lib_dir = include_directories('lib')

# The line below would produce empty dependencies on systems
# having no tirpc - it is not a problem.
dep_tirpc = dependency('libtirpc', required: false)

test_deps += [ dep_tirpc ]

subdir('lib')

test_deps += declare_dependency(include_directories: lib_dir,
                                link_with: [ ts_lib ])


tests = [ 'prologue', 'epilogue' ]

package_dir = 'usign-ts'
package_tests_c = []

foreach test : tests
    test_exe = test
    test_c = test + '.c'
    package_tests_c += [ test_c ]
    executable(test_exe, test_c, install: true, install_dir: package_dir,
               dependencies: test_deps)
endforeach

install_data([ 'mainpage.dox', 'package.xml' ],
             install_dir: package_dir)

# --- test groups ---
mydir = package_dir

package_dir = join_paths(mydir, 'host-baseline')
package_tests_c = []
subdir('host-baseline')

package_dir = join_paths(mydir, 'deployment')
package_tests_c = []
subdir('deployment')

package_dir = join_paths(mydir, 'sig-safety')
package_tests_c = []
subdir('sig-safety')

package_dir = join_paths(mydir, 'security-verify')
package_tests_c = []
subdir('security-verify')

package_dir = join_paths(mydir, 'security-keys')
package_tests_c = []
subdir('security-keys')

package_dir = join_paths(mydir, 'security-io')
package_tests_c = []
subdir('security-io')

package_dir = join_paths(mydir, 'known-bugs')
package_tests_c = []
subdir('known-bugs')

package_dir = join_paths(mydir, 'analyzer')
package_tests_c = []
subdir('analyzer')
