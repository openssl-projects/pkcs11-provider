conf_env = environment({
  'LIBSPATH': meson.project_build_root() / 'src',
  'TESTSSRCDIR': meson.current_source_dir(),
  'TESTBLDDIR': meson.current_build_dir(),
  'SHARED_EXT': shlext,
})

nss_softokn = dependency('nss-softokn', required: false)
if not nss_softokn.found()
  nss_softokn = dependency('nss', required: false)
endif
softokendir = ''
softokensubdir = ''
if nss_softokn.found()
  fs = import('fs')
  softokendir = nss_softokn.get_variable(pkgconfig: 'libdir')
  if fs.exists(softokendir / 'libsoftokn3@0@'.format(shlext))
    conf_env.set('SOFTOKNPATH', softokendir)
  elif fs.exists(softokendir / 'nss' / 'libsoftokn3@0@'.format(shlext))
    conf_env.set('SOFTOKNPATH', softokendir / 'nss')
  else
    warning('Softoken library missing, tests will be skipped!')
  endif
endif

if get_option('enable_explicit_EC_test')
  conf_env.set('ENABLE_EXPLICIT_EC_TEST', '1')
endif

test_env = environment({
  'TEST_PATH': meson.current_source_dir(),
  'TESTBLDDIR': meson.current_build_dir(),
  'LIBSPATH': meson.project_build_root() / 'src',
})

if get_option('enable_explicit_EC_test')
  test_env.set('ENABLE_EXPLICIT_EC_TEST', '1')
endif

valgrind = find_program('valgrind', required: false)
if valgrind.found()
  add_test_setup('valgrind',
    exe_wrapper: [
      valgrind,
      '--num-callers=30',
      '-q',
      '--keep-debuginfo=yes',
    ],
    env: test_env,
    timeout_multiplier: 20,
  )
endif

setup_deps = []
if get_option('b_sanitize') == 'address'
  preload_libasan = get_option('preload_libasan')
  if preload_libasan == 'auto'
    preload_libasan = run_command(
      [cc.cmd_array()[0], '-print-file-name=libasan.so'],
      check: true,
      capture: true,
    ).stdout().strip()
  endif

  # Avoids closing dlopened libraries for ASan to be able to print usable traces
  fake_dlclose = shared_library(
    'fake_dlclose',
    'fake_dlclose.c',
    name_prefix: '',
  )
  setup_deps += [fake_dlclose]

  preload_env_var = 'LD_PRELOAD'
  if host_machine.system() == 'darwin'
    preload_env_var = 'DYLD_INSERT_LIBRARIES'
  endif

  # LD_PRELOAD is needed before invoking openssl as it is not instrumented with
  # asan and asan needs to be loaded as a first dynamic library of the process.
  if preload_libasan != 'no'
    checker = 'env @0@=@1@:@2@'.format(preload_env_var, preload_libasan, fake_dlclose.full_path())
  else
    checker = 'env @0@=@1@'.format(preload_env_var, fake_dlclose.full_path())
  endif

  lsan_supp_conf = configuration_data()
  crypto_version = libcrypto.version()
  if crypto_version.version_compare('<= 4.0.3') or crypto_version.version_compare('== 4.1.0')
    # Fixed upstream in master's PR: https://github.com/openssl/openssl/pull/33643
    lsan_supp_conf.set('EXTRA_LEAK_SUPPRESSIONS', 'leak:skeymgmt_from_algorithm')
  else
    lsan_supp_conf.set('EXTRA_LEAK_SUPPRESSIONS', '')
  endif
  lsan_supp = configure_file(
    input: 'lsan.supp.in',
    output: 'lsan.supp',
    configuration: lsan_supp_conf,
  )
  add_env = {
    'ASAN_OPTIONS': 'fast_unwind_on_malloc=0:detect_leaks=1',
    'LSAN_OPTIONS': 'suppressions=@0@'.format(lsan_supp.full_path()),
    'CHECKER': checker,
  }

  foreach name, value : add_env
    conf_env.set(name, value)
    test_env.set(name, value)
  endforeach
endif

test_programs = {
  'tsession': ['tsession.c'],
  'tsigbuf': ['tsigbuf.c', 'util.c'],
  'tgenkey': ['tgenkey.c', 'util.c'],
  'tlsctx': ['tlsctx.c', 'util.c'],
  'tlssetkey': ['tlssetkey.c', 'util.c'],
  'tdigests': ['tdigests.c'],
  'tdigest_dupctx': ['tdigest_dupctx.c'],
  'treadkeys': ['treadkeys.c'],
  'tcmpkeys': ['tcmpkeys.c', 'util.c'],
  'tdupkey': ['tdupkey.c', 'util.c'],
  'tecpubparams': ['tecpubparams.c', 'util.c'],
  'tcachekeys': ['tcachekeys.c', 'util.c'],
  'tephemeral': ['tephemeral.c', 'util.c'],
  'tfork': ['tfork.c', 'util.c'],
  'tforkslot': ['tforkslot.c', 'util.c'],
  'tstorepubkey': ['tstorepubkey.c', 'util.c'],
  'tstorepubkeyfree': ['tstorepubkeyfree.c', 'util.c'],
  'tpkey': ['tpkey.c', 'util.c'],
  'pincache': ['pincache.c'],
  'ccerts': ['ccerts.c', 'util.c'],
  'tecx': ['tecx.c', 'util.c'],
  'tskey-kdf': ['tskey_kdf.c', 'util.c'],
  'taead': ['taead.c', 'util.c'],
  'ttlsmac': ['ttlsmac.c'],
  'tsshkdf': ['tsshkdf.c', 'util.c'],
  'thkdfextract': ['thkdfextract.c', 'util.c'],
  'loadprov': ['loadprov.c', 'util.c'],
  'trsaraw': ['trsaraw.c', 'util.c'],
  'tsignmsg': ['tsignmsg.c', 'util.c'],
  'tthreads': ['tthreads.c', 'util.c'],
}

test_executables = []
foreach t, sources : test_programs
  t = executable(t, sources,
                 build_by_default: false,
                 include_directories: [configinc],
                 dependencies: [libcrypto, libssl, pthread_dep])
  test_executables += [t]
endforeach

ec_point_test = executable(
  'tecpoint',
  ['tecpoint.c', '../src/obj/ec_point.c'],
  build_by_default: false,
  include_directories: [configinc, include_directories('../src')],
  dependencies: [libcrypto],
)
uri_parse_test = executable(
  'turi_parse',
  ['turi_parse.c'],
  objects: pkcs11_provider.extract_all_objects(),
  include_directories: [configinc, include_directories('../src')],
  dependencies: [libcrypto, dl_dep, pthread_dep],
)

setup_script=find_program('setup.sh')
all_suites=['softokn', 'softhsm', 'kryoptic', 'kryoptic.nss', 'freehsm']
test(
  'ec-point-decode',
  ec_point_test,
  suite: ['unittests'] + all_suites,
)
test(
  'uri-parse',
  uri_parse_test,
  suite: ['unittests'] + all_suites,
)
foreach suite : all_suites + ['kryoptic.multislot']
  test(
    'setup',
    setup_script,
    args: suite,
    suite: suite,
    env: conf_env,
    is_parallel: false,
    depends: setup_deps,
  )
endforeach

tests = {
  'basic': {'suites': all_suites},
  'mlkem': {'suites': ['kryoptic', 'freehsm']},
  'mldsa': {'suites': ['kryoptic', 'freehsm']},
  'slhdsa': {'suites': ['kryoptic', 'freehsm']},
  'pubkey': {'suites': all_suites},
  'certs': {'suites': all_suites},
  'ecc': {'suites': all_suites},
  'edwards': {'suites': ['softhsm', 'kryoptic', 'kryoptic.nss', 'freehsm']},
  'ecdh': {'suites': all_suites},
  'democa': {'suites': all_suites, 'is_parallel': false},
  'digest': {'suites': all_suites},
  'fork': {'suites': all_suites},
  'threads': {'suites': all_suites, 'timeout': 60},
  'oaepsha2': {'suites': ['softokn', 'kryoptic', 'kryoptic.nss', 'freehsm']},
  'hkdf': {'suites': ['softokn', 'kryoptic', 'kryoptic.nss', 'freehsm']},
  'hkdfextract': {'suites': ['softokn', 'kryoptic', 'kryoptic.nss', 'freehsm']},
  'sshkdf': {'suites': all_suites},
  'imported' : {'suites': ['softokn', 'kryoptic', 'kryoptic.nss', 'freehsm']},
  'pem_encoder': {'suites': all_suites},
  'rsa': {'suites': all_suites},
  'rsaraw': {'suites': ['softokn', 'freehsm']},
  'rsapss': {'suites': all_suites},
  'rsapssam': {'suites': ['softhsm', 'kryoptic', 'freehsm']},
  'genkey': {'suites': all_suites},
  'cachekeys': {'suites': all_suites},
  'ephemeral': {'suites': all_suites},
  'pkey': {'suites': all_suites},
  'pkey_provider': {'suites': ['kryoptic', 'kryoptic.nss', 'softokn', 'freehsm']},
  'session': {'suites': all_suites},
  'sigbuf': {'suites': ['softokn', 'freehsm']},
  'skey': {'suites': ['softokn', 'kryoptic', 'kryoptic.nss', 'freehsm'], 'timeout': 90},
  'rand': {'suites': all_suites},
  'readkeys': {'suites': all_suites},
  'tls': {'suites': all_suites, 'is_parallel': false, 'timeout': 60},
  'tlsfuzzer': {'suites': all_suites, 'timeout': 90},
  'uri': {'suites': ['softokn', 'kryoptic', 'kryoptic.nss', 'freehsm'], 'timeout': 90},
  'ecxc': {'suites': ['softhsm', 'kryoptic', 'kryoptic.nss', 'freehsm']},
  'cms': {'suites': ['softokn', 'kryoptic', 'kryoptic.nss', 'freehsm']},
  'pinlock': {'suites': ['kryoptic', 'freehsm'], 'timeout': 60},
  'aead': {'suites': ['softokn', 'kryoptic', 'kryoptic.nss', 'freehsm']},
  'tlsmac': {'suites': ['softokn', 'kryoptic', 'kryoptic.nss', 'freehsm']},
  'op_state': {'suites': all_suites},
  'defaultslot': {'suites': ['kryoptic.multislot']},
  'slotpin': {'suites': ['kryoptic.multislot']},
  'signmsgrsa': {'suites': all_suites},
  'signmsgecdsa': {'suites': ['softokn', 'kryoptic', 'kryoptic.nss', 'freehsm'] },
}

# Tests not run against FreeHSM: with the provider forced for all server
# operations, every handshake generates its ephemeral key pair as token
# objects (CKA_TOKEN=TRUE), which are never destroyed. tlsfuzzer runs over a
# thousand handshakes, more than the 1024 objects a FreeHSM token holds.
# https://github.com/openssl-projects/pkcs11-provider/issues/850
freehsm_skip = ['tlsfuzzer']

test_wrapper = find_program('test-wrapper')

foreach t, extra_args : tests
  is_parallel = extra_args.get('is_parallel', true)
  timeout = extra_args.get('timeout', 30)
  foreach suite : extra_args.get('suites', [])
    if suite == 'freehsm' and t in freehsm_skip
      continue
    endif
    test_timeout = timeout
    if suite == 'freehsm'
      # FreeHSM runs its self-tests in every C_Initialize, and tests such as
      # skey and uri start hundreds of processes
      test_timeout = timeout * 3
    endif
    test(
      t,
      test_wrapper,
      args: '@0@-@1@.t'.format(t, suite),
      suite: suite,
      env: test_env,
      depends: test_executables,
      is_parallel: false,
      timeout: test_timeout,
    )
  endforeach
endforeach
